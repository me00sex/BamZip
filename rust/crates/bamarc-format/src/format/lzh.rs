//! LZH / LHA archive reader.
//!
//! Supported compression methods:
//!
//! * `-lh0-` / `-lhx-` / `-lhd-` stored,
//! * `-lh1-` LZSS + adaptive Huffman,
//! * `-lh2-` LZSS + dynamic Huffman,
//! * `-lh3-` LZSS + block-static Huffman,
//! * `-lh4-` … `-lh7-` LZSS + canonical Huffman,
//! * `-lz4-`, `-lz5-`, `-lzs-` legacy LZSS.
//!
//! Header levels 0, 1 and 2 are parsed, including `-lhd-` directory
//! entries and the `0x40`/`0x50` OS extension headers (Unix modes).
//!
//! The decoder is a port of 7-Zip's `LzhDecoder.cpp` (`ReadTP` / `ReadC`
//! / `CodeReal`), which is itself the reference implementation of the
//! LHA `-lh5-` method.

use std::io::{Read, Seek, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

const NC: usize = 510;
const NT: usize = 19;
const NP: usize = 17;
const DICT_SIZE: usize = 1 << 16;
const MATCH_MIN_LEN: usize = 3;
const NUM_C_BITS: u32 = 9;

/// MSB-first bit reader (matches 7-Zip's `CBitlInBufferStream`).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: i32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }
    fn fill(&mut self) -> bool {
        if self.pos >= self.data.len() {
            return false;
        }
        self.bitbuf = (self.bitbuf << 8) | self.data[self.pos] as u32;
        self.pos += 1;
        self.bitcnt += 8;
        true
    }
    #[inline]
    fn get(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        while self.bitcnt < n as i32 {
            if !self.fill() {
                return Err(Error::corrupted("lzh: truncated stream"));
            }
        }
        self.bitcnt -= n as i32;
        Ok((self.bitbuf >> self.bitcnt) & ((1u32 << n) - 1))
    }
    /// Peek 16 bits without consuming (returns shifted-left fill like 7-Zip).
    fn peek16(&mut self) -> Result<u32> {
        while self.bitcnt < 16 {
            if !self.fill() {
                return Err(Error::corrupted("lzh: truncated stream"));
            }
        }
        Ok((self.bitbuf >> (self.bitcnt - 16)) & 0xFFFF)
    }
    fn skip(&mut self, n: u32) {
        self.bitcnt -= n as i32;
    }
    // 소비하지 않고 다음 비트들을 미리 봅니다. 끝을 넘으면 0으로 채웁니다.
    fn peek_bits_padded(&mut self, n: u32) -> u32 {
        let saved = (self.pos, self.bitbuf, self.bitcnt);
        let mut value = 0u32;
        for _ in 0..n {
            if self.bitcnt == 0 && !self.fill() {
                value <<= 1;
                continue;
            }
            self.bitcnt -= 1;
            value = (value << 1) | ((self.bitbuf >> self.bitcnt) & 1);
        }
        (self.pos, self.bitbuf, self.bitcnt) = saved;
        value
    }
}

struct Huffman {
    counts: [u16; 17],
    symbols: Vec<u16>,
    max_len: u32,
}

impl Huffman {
    fn build(lens: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 17];
        for &l in lens {
            if l as usize > 16 {
                return Err(Error::corrupted("lzh: code length > 16"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i32 = 1;
        for c in counts.iter().skip(1) {
            left <<= 1;
            left -= *c as i32;
            if left < 0 {
                return Err(Error::corrupted("lzh: over-subscribed code"));
            }
        }
        let mut offs = [0usize; 18];
        for i in 1..=16 {
            offs[i + 1] = offs[i] + counts[i] as usize;
        }
        let mut symbols = vec![0u16; offs[17]];
        for (sym, &l) in lens.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize]] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        let max_len = (1..=16).rev().find(|&i| counts[i] > 0).unwrap_or(1) as u32;
        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }

    fn decode(&self, br: &mut BitReader) -> Result<usize> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=self.max_len {
            code = (code << 1) | br.get(1)? as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                let i = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(i)
                    .map(|&s| s as usize)
                    .ok_or_else(|| Error::corrupted("lzh: bad code"));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(Error::corrupted("lzh: invalid huffman code"))
    }
}

fn read_tp(br: &mut BitReader, num: usize, num_bits: u32, spec: i32) -> Result<(Huffman, i32)> {
    let n = br.get(num_bits)? as usize;
    if n == 0 {
        let s = br.get(num_bits)? as i32;
        return Ok((Huffman::build(&[0u8; 1])?, s));
    }
    if n > num {
        return Err(Error::corrupted("lzh: bad TP count"));
    }
    let mut lens = [0u8; 19];
    let mut i = 0usize;
    loop {
        let val = br.peek16()?;
        let mut c = val >> 13;
        let mut mov = 3u32;
        if c == 7 {
            let mut v = val;
            while v & (1 << 12) != 0 {
                v = v.wrapping_add(v);
                c += 1;
            }
            if c > 16 {
                return Err(Error::corrupted("lzh: TP code too long"));
            }
            mov = c - 3;
        }
        if i >= 19 {
            return Err(Error::corrupted("lzh: TP overflow"));
        }
        lens[i] = c as u8;
        i += 1;
        br.skip(mov);
        if i as i32 == spec {
            i += br.get(2)? as usize;
        }
        if i >= n {
            break;
        }
    }
    Ok((Huffman::build(&lens)?, -1))
}

fn read_c(br: &mut BitReader, dec_t: &Huffman, symbol_t: i32) -> Result<(Huffman, i32)> {
    let n = br.get(NUM_C_BITS)? as usize;
    if n == 0 {
        let s = br.get(NUM_C_BITS)? as i32;
        return Ok((Huffman::build(&[0u8; 1])?, s));
    }
    if n > NC {
        return Err(Error::corrupted("lzh: bad C count"));
    }
    let mut lens = vec![0u8; NC];
    let mut i = 0usize;
    loop {
        let mut c = symbol_t;
        if c < 0 {
            c = dec_t.decode(br)? as i32;
        }
        if c <= 2 {
            let mut count = if c == 0 {
                1
            } else if c == 1 {
                br.get(4)? as usize + 3
            } else {
                br.get(NUM_C_BITS)? as usize + 20
            };
            if i + count > n {
                return Err(Error::corrupted("lzh: C overflow"));
            }
            while count > 0 {
                lens[i] = 0;
                i += 1;
                count -= 1;
            }
        } else {
            lens[i] = (c - 2) as u8;
            i += 1;
        }
        if i >= n {
            break;
        }
    }
    Ok((Huffman::build(&lens)?, -1))
}

pub struct LzhReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<Vec<u8>>,
    pos: usize,
    finished: bool,
}

impl<R: Read + Seek> LzhReader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Lzh,
                volume_count: 1,
                ..Default::default()
            },
            current: None,
            pos: 0,
            finished: false,
        })
    }

    fn header_byte(&mut self) -> Result<Option<u8>> {
        let mut b = [0u8; 1];
        match self.inner.read_exact(&mut b) {
            Ok(()) => Ok(Some(b[0])),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(Error::from(e)),
        }
    }
}

struct LhaHeader {
    method: [u8; 5],
    comp_size: u32,
    orig_size: u32,
    crc: u16,
    name: String,
    is_dir: bool,
    unix_mode: u32,
    mtime: i64,
}

impl<R: Read + Seek> FormatReader for LzhReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        let Some(size) = self.header_byte()? else {
            self.finished = true;
            return Ok(None);
        };
        if size == 0 {
            self.finished = true;
            return Ok(None);
        }
        let mut buf = vec![0u8; size as usize];
        self.inner.read_exact(&mut buf)?;
        let h = if buf.len() >= 2 && buf[0] == b'-' {
            parse_level1(&buf)?
        } else {
            parse_level0(&buf)?
        };
        let mut data = vec![0u8; h.comp_size as usize];
        self.inner.read_exact(&mut data)?;
        let mut meta = EntryMetadata::file(h.name.clone());
        if h.is_dir {
            meta.kind = crate::entry::EntryKind::Directory;
        }
        let plain = decode_lha(&h.method, &data, h.orig_size as usize)?;
        meta.size = plain.len() as u64;
        meta.compressed_size = h.comp_size as u64;
        meta.crc32 = h.crc as u32;
        meta.times.mtime = h.mtime;
        meta.permissions = if h.unix_mode != 0 {
            if h.is_dir {
                crate::metadata::Permissions::directory(h.unix_mode & 0o7777)
            } else {
                crate::metadata::Permissions::regular(h.unix_mode & 0o7777)
            }
        } else if h.is_dir {
            crate::metadata::Permissions::directory(0o755)
        } else {
            crate::metadata::Permissions::regular(0o644)
        };
        self.meta.entry_count += 1;
        self.meta.total_size += meta.size;
        self.meta.compressed_size += meta.compressed_size;
        self.current = Some(plain);
        self.pos = 0;
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(data) = self.current.as_ref() else {
            return Ok(0);
        };
        let n = buf.len().min(data.len().saturating_sub(self.pos));
        buf[..n].copy_from_slice(&data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let out = self
            .current
            .as_ref()
            .map(|d| d[self.pos..].to_vec())
            .unwrap_or_default();
        self.pos = self.current.as_ref().map(|d| d.len()).unwrap_or(0);
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

fn le16(b: &[u8]) -> u32 {
    u16::from_le_bytes([b[0], b[1]]) as u32
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn parse_level1(buf: &[u8]) -> Result<LhaHeader> {
    if buf.len() < 22 {
        return Err(Error::invalid_header("lzh: short header"));
    }
    let mut method = [0u8; 5];
    method.copy_from_slice(&buf[0..5]);
    let comp_size = le32(&buf[5..9]);
    let orig_size = le32(&buf[9..13]);
    let mtime = u32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]) as i64;
    let name_len = buf[21] as usize;
    if 22 + name_len + 2 > buf.len() {
        return Err(Error::invalid_header("lzh: bad name length"));
    }
    let name: String = buf[22..22 + name_len].iter().map(|&b| b as char).collect();
    let mut pos = 22 + name_len;
    let crc = le16(&buf[pos..pos + 2]) as u16;
    pos += 2;
    let mut unix_mode = 0u32;
    if pos + 3 <= buf.len() && buf[pos] == 0x40 {
        let ext = le16(&buf[pos + 1..pos + 3]) as usize;
        pos += 3 + ext;
        if pos + 5 <= buf.len() && buf[pos] == 0x50 {
            let ext2 = le16(&buf[pos + 1..pos + 3]) as usize;
            if pos + 3 + ext2 <= buf.len() {
                unix_mode = le16(&buf[pos + 3..pos + 5]);
            }
        }
    }
    let is_dir = &method == b"-lhd-";
    Ok(LhaHeader {
        method,
        comp_size,
        orig_size,
        crc,
        name,
        is_dir,
        unix_mode,
        mtime,
    })
}

fn parse_level0(buf: &[u8]) -> Result<LhaHeader> {
    // Level 0 (and level 2) headers start with the method id.
    if buf.len() < 22 {
        return Err(Error::invalid_header("lzh: short level-0 header"));
    }
    let mut method = [0u8; 5];
    method.copy_from_slice(&buf[0..5]);
    let comp_size = le32(&buf[5..9]);
    let orig_size = le32(&buf[9..13]);
    let mtime = u32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]) as i64;
    let name: String = buf[21..]
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let is_dir = &method == b"-lhd-";
    Ok(LhaHeader {
        method,
        comp_size,
        orig_size,
        crc: 0,
        name,
        is_dir,
        unix_mode: 0,
        mtime,
    })
}

fn decode_lha(method: &[u8; 5], data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    match method {
        b"-lh0-" | b"-lhx-" | b"-lhd-" | b"-pm0-" => Ok(data.to_vec()),
        b"-lh1-" => decode_lh1(data, orig_size),
        b"-lh2-" => decode_lh2(data, orig_size),
        b"-lh3-" => decode_lh3(data, orig_size),
        b"-lh5-" | b"-lh6-" | b"-lh7-" | b"-lh4-" => decode_lhz(data, orig_size),
        b"-lz4-" | b"-lz5-" | b"-lzs-" => decode_lzs(data, orig_size),
        other => Err(Error::UnsupportedCompression(
            String::from_utf8_lossy(other).into_owned(),
        )),
    }
}

/// Port of 7-Zip `LzhDecoder.cpp::CCoder::CodeReal`.
pub(crate) fn decode_lhz(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    // 원본 크기는 헤더가 선언한 값이라서 그대로 예약하지 않고 복호화한 만큼만 늘립니다.
    let mut out: Vec<u8> = Vec::new();
    let mut block_size: u32 = 0;
    let mut dec_t: Option<Huffman> = None;
    let mut dec_c: Option<Huffman> = None;
    let mut symbol_t: i32 = -1;
    let mut symbol_c: i32 = -1;

    while out.len() < orig_size {
        if block_size == 0 {
            block_size = br.get(16)?;
            if block_size == 0 {
                break;
            }
            let (t, st) = read_tp(&mut br, NT, 5, 3)?;
            dec_t = Some(t);
            symbol_t = st;
            let (c, sc) = read_c(&mut br, dec_t.as_ref().unwrap(), symbol_t)?;
            dec_c = Some(c);
            symbol_c = sc;
            let pbit = if DICT_SIZE <= (1 << 14) { 4 } else { 5 };
            let (p, sp) = read_tp(&mut br, NP, pbit, -1)?;
            dec_t = Some(p);
            symbol_t = sp;
        }
        block_size -= 1;

        let number = if symbol_c < 0 {
            dec_c.as_ref().unwrap().decode(&mut br)?
        } else {
            symbol_c as usize
        };

        if number < 256 {
            out.push(number as u8);
        } else {
            let len = number - 256 + MATCH_MIN_LEN;
            let mut dist = if symbol_t < 0 {
                dec_t.as_ref().unwrap().decode(&mut br)? as u32
            } else {
                symbol_t as u32
            };
            if dist > 1 {
                dist -= 1;
                dist = (1u32 << dist) + br.get(dist)?;
            }
            if dist == 0 {
                return Err(Error::corrupted("lzh: zero distance"));
            }
            let dist = dist as usize;
            if dist >= DICT_SIZE {
                return Err(Error::corrupted("lzh: distance out of range"));
            }
            if out.len() > orig_size || len > orig_size - out.len() {
                return Err(Error::corrupted("lzh: match exceeds output size"));
            }
            if dist > out.len() {
                return Err(Error::corrupted("lzh: distance before start"));
            }
            let start = out.len() - dist;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
        // Symbols are re-decoded every iteration (7-Zip caches the first
        // symbol of a block and reuses it as the T-table replacement; we
        // simply reset both to "decode from the table").
        symbol_c = -1;
        symbol_t = -1;
    }
    Ok(out)
}

// lh1 적응형 허프만 트리의 노드입니다.
#[derive(Clone, Copy)]
struct Lh1Node {
    leaf: bool,
    child_index: u16,
    parent: u16,
    freq: u16,
    group: u16,
}

const LH1_NUM_CODES: usize = 314;
const LH1_NUM_NODES: usize = LH1_NUM_CODES * 2 - 1;

struct Lh1Decoder {
    nodes: Vec<Lh1Node>,
    leaf_nodes: [u16; LH1_NUM_CODES],
    groups: Vec<u16>,
    num_groups: usize,
    group_leader: Vec<u16>,
    offset_lookup: [u8; 256],
    offset_lengths: [u8; 64],
}

impl Lh1Decoder {
    fn new() -> Self {
        let mut decoder = Self {
            nodes: vec![
                Lh1Node {
                    leaf: false,
                    child_index: 0,
                    parent: 0,
                    freq: 0,
                    group: 0
                };
                LH1_NUM_NODES
            ],
            leaf_nodes: [0; LH1_NUM_CODES],
            groups: vec![0; LH1_NUM_NODES],
            num_groups: 0,
            group_leader: vec![0; LH1_NUM_NODES],
            offset_lookup: [0; 256],
            offset_lengths: [0; 64],
        };
        decoder.init_groups();
        decoder.init_tree();
        decoder.init_offset_table();
        decoder
    }

    fn alloc_group(&mut self) -> u16 {
        let result = self.groups[self.num_groups];
        self.num_groups += 1;
        result
    }

    fn free_group(&mut self, group: u16) {
        self.num_groups -= 1;
        self.groups[self.num_groups] = group;
    }

    fn init_groups(&mut self) {
        for i in 0..LH1_NUM_NODES {
            self.groups[i] = i as u16;
        }
        self.num_groups = 0;
    }

    fn init_tree(&mut self) {
        let mut node_index = LH1_NUM_NODES as i32 - 1;
        let leaf_group = self.alloc_group();
        for i in 0..LH1_NUM_CODES {
            let idx = node_index as usize;
            self.nodes[idx] = Lh1Node {
                leaf: true,
                child_index: i as u16,
                parent: 0,
                freq: 1,
                group: leaf_group,
            };
            self.group_leader[leaf_group as usize] = node_index as u16;
            self.leaf_nodes[i] = node_index as u16;
            node_index -= 1;
        }
        let mut child = LH1_NUM_NODES as i32 - 1;
        while node_index >= 0 {
            let idx = node_index as usize;
            let freq = self.nodes[child as usize].freq + self.nodes[child as usize - 1].freq;
            let group = if freq == self.nodes[idx + 1].freq {
                self.nodes[idx + 1].group
            } else {
                self.alloc_group()
            };
            self.nodes[idx] = Lh1Node {
                leaf: false,
                child_index: child as u16,
                parent: self.nodes[idx].parent,
                freq,
                group,
            };
            self.nodes[child as usize].parent = node_index as u16;
            self.nodes[child as usize - 1].parent = node_index as u16;
            self.group_leader[group as usize] = node_index as u16;
            node_index -= 1;
            child -= 2;
        }
    }

    fn init_offset_table(&mut self) {
        let fdist = [1u32, 3, 8, 12, 24, 16];
        let mut code = 0u32;
        let mut offset = 0u32;
        for (i, &count) in fdist.iter().enumerate() {
            let len = (i + 3) as u32;
            let iterbit = 1u32 << (8 - len);
            for _ in 0..count {
                let mask = iterbit - 1;
                let mut j = 0u32;
                while j & !mask == 0 {
                    self.offset_lookup[(code | j) as usize] = offset as u8;
                    j += 1;
                }
                self.offset_lengths[offset as usize] = len as u8;
                code += iterbit;
                offset += 1;
            }
        }
    }

    fn make_group_leader(&mut self, node_index: u16) -> u16 {
        let group = self.nodes[node_index as usize].group;
        let leader_index = self.group_leader[group as usize];
        if leader_index == node_index {
            return node_index;
        }
        let node_copy = self.nodes[node_index as usize];
        let leader_copy = self.nodes[leader_index as usize];
        self.nodes[node_index as usize].leaf = leader_copy.leaf;
        self.nodes[node_index as usize].child_index = leader_copy.child_index;
        self.nodes[leader_index as usize].leaf = node_copy.leaf;
        self.nodes[leader_index as usize].child_index = node_copy.child_index;
        self.fix_node_links(node_index);
        self.fix_node_links(leader_index);
        leader_index
    }

    fn fix_node_links(&mut self, node_index: u16) {
        let node = self.nodes[node_index as usize];
        if node.leaf {
            self.leaf_nodes[node.child_index as usize] = node_index;
        } else {
            let child = node.child_index as usize;
            self.nodes[child].parent = node_index;
            self.nodes[child - 1].parent = node_index;
        }
    }

    fn increment_node_freq(&mut self, node_index: u16) {
        let idx = node_index as usize;
        self.nodes[idx].freq += 1;
        let freq = self.nodes[idx].freq;
        if idx == 0 {
            return;
        }
        let other_freq = self.nodes[idx - 1].freq;
        if idx < LH1_NUM_NODES - 1 && self.nodes[idx].group == self.nodes[idx + 1].group {
            let group = self.nodes[idx].group;
            self.group_leader[group as usize] += 1;
            if freq == other_freq {
                self.nodes[idx].group = self.nodes[idx - 1].group;
            } else {
                let new_group = self.alloc_group();
                self.nodes[idx].group = new_group;
                self.group_leader[new_group as usize] = node_index;
            }
        } else if freq == other_freq {
            let old_group = self.nodes[idx].group;
            self.free_group(old_group);
            self.nodes[idx].group = self.nodes[idx - 1].group;
        }
    }

    fn reconstruct_tree(&mut self) {
        // 리프를 앞으로 모으고 빈도를 절반으로 줄입니다.
        let mut leaf_pos = 0usize;
        for i in 0..LH1_NUM_NODES {
            if self.nodes[i].leaf {
                let mut node = self.nodes[i];
                node.freq = node.freq.div_ceil(2);
                self.nodes[leaf_pos] = node;
                leaf_pos += 1;
            }
        }
        let mut leaf_idx = (LH1_NUM_CODES - 1) as i64;
        let mut child = (LH1_NUM_NODES - 1) as i64;
        let mut i = (LH1_NUM_NODES - 1) as i64;
        while i >= 0 {
            while child - i < 2 {
                self.nodes[i as usize] = self.nodes[leaf_idx as usize];
                let ci = self.nodes[i as usize].child_index;
                self.leaf_nodes[ci as usize] = i as u16;
                i -= 1;
                leaf_idx -= 1;
            }
            let freq = self.nodes[child as usize].freq as u32
                + self.nodes[(child - 1) as usize].freq as u32;
            while leaf_idx >= 0 && freq >= self.nodes[leaf_idx as usize].freq as u32 {
                self.nodes[i as usize] = self.nodes[leaf_idx as usize];
                let ci = self.nodes[i as usize].child_index;
                self.leaf_nodes[ci as usize] = i as u16;
                i -= 1;
                leaf_idx -= 1;
            }
            self.nodes[i as usize].leaf = false;
            self.nodes[i as usize].freq = freq as u16;
            self.nodes[i as usize].child_index = child as u16;
            self.nodes[child as usize].parent = i as u16;
            self.nodes[(child - 1) as usize].parent = i as u16;
            i -= 1;
            child -= 2;
        }
        self.init_groups();
        let mut group = self.alloc_group();
        self.nodes[0].group = group;
        self.group_leader[group as usize] = 0;
        for idx in 1..LH1_NUM_NODES {
            if self.nodes[idx].freq == self.nodes[idx - 1].freq {
                self.nodes[idx].group = self.nodes[idx - 1].group;
            } else {
                group = self.alloc_group();
                self.nodes[idx].group = group;
                self.group_leader[group as usize] = idx as u16;
            }
        }
    }

    fn increment_for_code(&mut self, code: u16) {
        if self.nodes[0].freq >= 32 * 1024 {
            self.reconstruct_tree();
        }
        self.nodes[0].freq += 1;
        let mut node_index = self.leaf_nodes[code as usize];
        while node_index != 0 {
            node_index = self.make_group_leader(node_index);
            self.increment_node_freq(node_index);
            node_index = self.nodes[node_index as usize].parent;
        }
    }

    fn read_code(&mut self, br: &mut BitReader) -> Result<u16> {
        let mut idx = 0usize;
        while !self.nodes[idx].leaf {
            let bit = br.get(1)? as usize;
            idx = (self.nodes[idx].child_index as usize)
                .checked_sub(bit)
                .ok_or_else(|| Error::corrupted("lzh: bad lh1 tree"))?;
            if idx >= LH1_NUM_NODES {
                return Err(Error::corrupted("lzh: bad lh1 tree"));
            }
        }
        let result = self.nodes[idx].child_index;
        self.increment_for_code(result);
        Ok(result)
    }

    fn read_offset(&mut self, br: &mut BitReader) -> Result<u32> {
        let future = br.peek_bits_padded(8) as usize;
        let offset = self.offset_lookup[future] as u32;
        br.get(self.offset_lengths[offset as usize] as u32)?;
        let offset2 = br.get(6)?;
        Ok((offset << 6) | offset2)
    }
}

fn decode_lh1(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    let mut decoder = Lh1Decoder::new();
    let mut br = BitReader::new(data);
    let mut ring = vec![b' '; 4096];
    let mut ring_pos = 0usize;
    let mut out: Vec<u8> = Vec::new();
    while out.len() < orig_size {
        let code = decoder.read_code(&mut br)?;
        if code < 256 {
            out.push(code as u8);
            ring[ring_pos] = code as u8;
            ring_pos = (ring_pos + 1) % 4096;
        } else {
            let offset = decoder.read_offset(&mut br)? as usize;
            let count = (code - 256) as usize + 3;
            let start = (ring_pos as i64 - offset as i64 - 1).rem_euclid(4096) as usize;
            for i in 0..count {
                let b = ring[(start + i) % 4096];
                out.push(b);
                ring[ring_pos] = b;
                ring_pos = (ring_pos + 1) % 4096;
            }
        }
    }
    Ok(out)
}

// lh2 적응형 트리입니다. dhuf.c의 동적 트리 규칙을 따릅니다.
const LH2_N_CHAR: usize = 314;
const LH2_TREESIZE_C: usize = LH2_N_CHAR * 2;
const LH2_TREESIZE_P: usize = 128 * 2;
const LH2_TREESIZE: usize = LH2_TREESIZE_C + LH2_TREESIZE_P;
const LH2_ROOT_P: usize = LH2_TREESIZE_C;

struct Lh2DynTree {
    child: Vec<i32>,
    parent: Vec<u32>,
    block: Vec<u32>,
    edge: Vec<u32>,
    stock: Vec<u32>,
    s_node: Vec<u32>,
    freq: Vec<u16>,
    avail: usize,
    n1: usize,
    n_max: usize,
    most_p: usize,
    total_p: u16,
    nn: u64,
    next_count: u64,
}

impl Lh2DynTree {
    fn new_lh2() -> Self {
        let mut tree = Self {
            child: vec![0; LH2_TREESIZE],
            parent: vec![0; LH2_TREESIZE],
            block: vec![0; LH2_TREESIZE],
            edge: vec![0; LH2_TREESIZE],
            stock: vec![0; LH2_TREESIZE],
            s_node: vec![0; LH2_TREESIZE / 2],
            freq: vec![0; LH2_TREESIZE],
            avail: 0,
            n1: 0,
            n_max: 286,
            most_p: 0,
            total_p: 0,
            nn: 1 << 13,
            next_count: 64,
        };
        tree.start_c();
        tree.start_p();
        tree
    }

    fn escape_symbol(&self) -> usize {
        self.n1
    }

    fn start_c(&mut self) {
        let n_max = self.n_max;
        self.n1 = if n_max > 256 + 256 - 3 {
            512
        } else {
            n_max - 1
        };
        for index in 0..LH2_TREESIZE_C {
            self.stock[index] = index as u32;
            self.block[index] = 0;
        }
        let mut node = n_max * 2 - 2;
        for symbol in 0..n_max {
            self.freq[node] = 1;
            self.child[node] = !(symbol as i32);
            self.s_node[symbol] = node as u32;
            self.block[node] = 1;
            node -= 1;
        }
        self.avail = 2;
        self.edge[1] = (n_max - 1) as u32;
        let mut lower = n_max * 2 - 2;
        let mut current = n_max as isize - 2;
        while current >= 0 {
            let slot = current as usize;
            let combined = self.freq[lower] + self.freq[lower - 1];
            self.freq[slot] = combined;
            self.child[slot] = lower as i32;
            self.parent[lower] = slot as u32;
            self.parent[lower - 1] = slot as u32;
            if combined == self.freq[slot + 1] {
                let existing = self.block[slot + 1];
                self.block[slot] = existing;
                self.edge[existing as usize] = slot as u32;
            } else {
                let fresh = self.stock[self.avail];
                self.avail += 1;
                self.block[slot] = fresh;
                self.edge[fresh as usize] = slot as u32;
            }
            lower -= 2;
            current -= 1;
        }
    }

    fn start_p(&mut self) {
        self.freq[LH2_ROOT_P] = 1;
        self.child[LH2_ROOT_P] = !(LH2_N_CHAR as i32);
        self.s_node[LH2_N_CHAR] = LH2_ROOT_P as u32;
        let fresh = self.stock[self.avail];
        self.avail += 1;
        self.block[LH2_ROOT_P] = fresh;
        self.edge[fresh as usize] = LH2_ROOT_P as u32;
        self.most_p = LH2_ROOT_P;
        self.total_p = 0;
        self.next_count = 64;
    }

    fn reconst(&mut self, start: usize, end: usize) {
        let mut write = start;
        for read in start..end {
            let node = self.child[read];
            if node < 0 {
                self.freq[write] = self.freq[read].div_ceil(2);
                self.child[write] = node;
                write += 1;
            }
            let block_id = self.block[read] as usize;
            if self.edge[block_id] as usize == read {
                self.avail -= 1;
                self.stock[self.avail] = block_id as u32;
            }
        }
        let mut source = write as isize - 1;
        let mut target = end as isize - 1;
        let mut pair = end as isize - 2;
        while target >= start as isize {
            while target >= pair {
                self.freq[target as usize] = self.freq[source as usize];
                self.child[target as usize] = self.child[source as usize];
                target -= 1;
                source -= 1;
            }
            let combined = self.freq[pair as usize] + self.freq[(pair + 1) as usize];
            let mut boundary = start;
            while (combined as usize) < self.freq[boundary] as usize {
                boundary += 1;
            }
            while source >= boundary as isize {
                self.freq[target as usize] = self.freq[source as usize];
                self.child[target as usize] = self.child[source as usize];
                target -= 1;
                source -= 1;
            }
            self.freq[target as usize] = combined;
            self.child[target as usize] = (pair + 1) as i32;
            target -= 1;
            pair -= 2;
        }
        let mut previous_freq = 0u16;
        let mut block_id: u32 = 0;
        for node in start..end {
            let value = self.child[node];
            if value < 0 {
                self.s_node[(!value) as usize] = node as u32;
            } else {
                let even = value as usize;
                self.parent[even] = node as u32;
                self.parent[even - 1] = node as u32;
            }
            let current_freq = self.freq[node];
            if current_freq == previous_freq {
                self.block[node] = block_id;
            } else {
                block_id = self.stock[self.avail];
                self.avail += 1;
                self.block[node] = block_id;
                self.edge[block_id as usize] = node as u32;
                previous_freq = current_freq;
            }
        }
    }

    fn swap_inc(&mut self, node: usize) -> usize {
        let block_id = self.block[node] as usize;
        let leader = self.edge[block_id] as usize;
        let mut position = node;
        let mut adjust = false;
        if leader != position {
            let node_child = self.child[position];
            let leader_child = self.child[leader];
            self.child[position] = leader_child;
            self.child[leader] = node_child;
            if node_child >= 0 {
                let even = node_child as usize;
                self.parent[even] = leader as u32;
                self.parent[even - 1] = leader as u32;
            } else {
                self.s_node[(!node_child) as usize] = leader as u32;
            }
            if leader_child >= 0 {
                let even = leader_child as usize;
                self.parent[even] = position as u32;
                self.parent[even - 1] = position as u32;
            } else {
                self.s_node[(!leader_child) as usize] = position as u32;
            }
            position = leader;
            adjust = true;
        } else if (block_id as u32) == self.block[position + 1] {
            adjust = true;
        }
        if adjust {
            self.edge[block_id] += 1;
            self.freq[position] += 1;
            if self.freq[position] == self.freq[position - 1] {
                self.block[position] = self.block[position - 1];
            } else {
                let fresh = self.stock[self.avail];
                self.avail += 1;
                self.block[position] = fresh;
                self.edge[fresh as usize] = position as u32;
            }
        } else {
            self.freq[position] += 1;
            if self.freq[position] == self.freq[position - 1] {
                self.avail -= 1;
                self.stock[self.avail] = block_id as u32;
                self.block[position] = self.block[position - 1];
            }
        }
        self.parent[position] as usize
    }

    fn update_c(&mut self, symbol: usize) {
        if self.freq[0] == 0x8000 {
            self.reconst(0, self.n_max * 2 - 1);
        }
        self.freq[0] += 1;
        let mut node = self.s_node[symbol] as usize;
        loop {
            node = self.swap_inc(node);
            if node == 0 {
                break;
            }
        }
    }

    fn update_p(&mut self, group: usize) {
        if self.total_p == 0x8000 {
            self.reconst(LH2_ROOT_P, self.most_p + 1);
            self.total_p = self.freq[LH2_ROOT_P];
            self.freq[LH2_ROOT_P] = 0xFFFF;
        }
        let mut node = self.s_node[group + LH2_N_CHAR] as usize;
        while node != LH2_ROOT_P {
            node = self.swap_inc(node);
        }
        self.total_p += 1;
    }

    fn make_new_node(&mut self, group: usize) {
        let moved = self.most_p + 1;
        let fresh = moved + 1;
        self.child[moved] = self.child[self.most_p];
        self.s_node[(!self.child[moved]) as usize] = moved as u32;
        self.child[fresh] = !((group + LH2_N_CHAR) as i32);
        self.child[self.most_p] = fresh as i32;
        self.freq[moved] = self.freq[self.most_p];
        self.freq[fresh] = 0;
        self.block[moved] = self.block[self.most_p];
        if self.most_p == LH2_ROOT_P {
            self.freq[LH2_ROOT_P] = 0xFFFF;
            let root_block = self.block[LH2_ROOT_P] as usize;
            self.edge[root_block] += 1;
        }
        self.parent[moved] = self.most_p as u32;
        self.parent[fresh] = self.most_p as u32;
        let block_id = self.stock[self.avail];
        self.avail += 1;
        self.block[fresh] = block_id;
        self.edge[block_id as usize] = fresh as u32;
        self.s_node[group + LH2_N_CHAR] = fresh as u32;
        self.most_p = fresh;
        self.update_p(group);
    }

    fn grow_positions(&mut self, produced: u64) {
        while produced > self.next_count {
            let group = (self.next_count / 64) as usize;
            self.make_new_node(group);
            self.next_count += 64;
            if self.next_count >= self.nn {
                self.next_count = u64::MAX;
            }
        }
    }

    fn walk(&self, br: &mut BitReader, root: usize) -> Result<usize> {
        let mut node = self.child[root];
        let mut steps = 0usize;
        while node > 0 {
            steps += 1;
            if steps > 64 {
                return Err(Error::corrupted("lzh: lh2 walk too long"));
            }
            let index = node as usize - br.get(1)? as usize;
            node = *self
                .child
                .get(index)
                .ok_or_else(|| Error::corrupted("lzh: lh2 index out of range"))?;
        }
        Ok((!node) as usize)
    }

    fn decode_c(&mut self, br: &mut BitReader) -> Result<usize> {
        let symbol = self.walk(br, 0)?;
        if symbol >= self.n_max {
            return Err(Error::corrupted("lzh: lh2 symbol out of range"));
        }
        self.update_c(symbol);
        Ok(symbol)
    }

    fn decode_p(&mut self, br: &mut BitReader) -> Result<usize> {
        let symbol = self.walk(br, LH2_ROOT_P)?;
        if !(LH2_N_CHAR..LH2_N_CHAR + 128).contains(&symbol) {
            return Err(Error::corrupted("lzh: lh2 position out of range"));
        }
        let group = symbol - LH2_N_CHAR;
        self.update_p(group);
        Ok(group)
    }
}

fn decode_lh2(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut tree = Lh2DynTree::new_lh2();
    let mut out: Vec<u8> = Vec::new();
    while out.len() < orig_size {
        let mut symbol = tree.decode_c(&mut br)?;
        if symbol == tree.escape_symbol() {
            symbol += br.get(8)? as usize;
        }
        if symbol < 256 {
            out.push(symbol as u8);
            continue;
        }
        let length = symbol - 253;
        tree.grow_positions(out.len() as u64);
        let group = tree.decode_p(&mut br)?;
        let distance = (group << 6) + br.get(6)? as usize + 1;
        for _ in 0..length {
            if out.len() >= orig_size {
                break;
            }
            let b = if distance <= out.len() {
                out[out.len() - distance]
            } else {
                b' '
            };
            out.push(b);
        }
    }
    Ok(out)
}

// lh3의 단일 심볼 또는 테이블 트리입니다.
enum Lh3Tree {
    Single(u16),
    Table(Huffman),
}

impl Lh3Tree {
    fn decode(&self, br: &mut BitReader) -> Result<usize> {
        match self {
            Lh3Tree::Single(symbol) => Ok(*symbol as usize),
            Lh3Tree::Table(table) => table.decode(br),
        }
    }
}

fn lh3_ready_made_lengths() -> Vec<u8> {
    const STEPS: [usize; 7] = [1, 1, 3, 6, 13, 31, 78];
    let mut length = 2u8;
    let mut cursor = 0usize;
    let mut lengths = Vec::with_capacity(128);
    for group in 0..128 {
        while cursor < STEPS.len() && STEPS[cursor] == group {
            length += 1;
            cursor += 1;
        }
        lengths.push(length);
    }
    lengths
}

fn read_lh3_code_tree(br: &mut BitReader) -> Result<Lh3Tree> {
    let mut lengths = vec![0u8; 286];
    for index in 0..286 {
        lengths[index] = if br.get(1)? == 1 {
            br.get(4)? as u8 + 1
        } else {
            0
        };
        if index == 2 && lengths[0] == 1 && lengths[1] == 1 && lengths[2] == 1 {
            let symbol = br.get(9)? as usize;
            if symbol >= 286 {
                return Err(Error::corrupted("lzh: lh3 degenerate symbol out of range"));
            }
            return Ok(Lh3Tree::Single(symbol as u16));
        }
    }
    Ok(Lh3Tree::Table(Huffman::build(&lengths)?))
}

fn read_lh3_position_tree(br: &mut BitReader) -> Result<Lh3Tree> {
    let mut lengths = vec![0u8; 128];
    for index in 0..128 {
        lengths[index] = br.get(4)? as u8;
        if index == 2 && lengths[0] == 1 && lengths[1] == 1 && lengths[2] == 1 {
            let group = br.get(7)? as usize;
            if group >= 128 {
                return Err(Error::corrupted("lzh: lh3 degenerate group out of range"));
            }
            return Ok(Lh3Tree::Single(group as u16));
        }
    }
    Ok(Lh3Tree::Table(Huffman::build(&lengths)?))
}

fn decode_lh3(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    let mut block_remaining: u32 = 0;
    let mut code_tree = Lh3Tree::Single(0);
    let mut position_tree = Lh3Tree::Single(0);
    while out.len() < orig_size {
        if block_remaining == 0 {
            block_remaining = br.get(16)?;
            if block_remaining == 0 {
                return Err(Error::corrupted("lzh: lh3 zero block size"));
            }
            code_tree = read_lh3_code_tree(&mut br)?;
            position_tree = if br.get(1)? == 1 {
                read_lh3_position_tree(&mut br)?
            } else {
                Lh3Tree::Table(Huffman::build(&lh3_ready_made_lengths())?)
            };
        }
        block_remaining -= 1;
        let mut symbol = code_tree.decode(&mut br)?;
        if symbol == 285 {
            symbol += br.get(8)? as usize;
        }
        if symbol < 256 {
            out.push(symbol as u8);
            continue;
        }
        let length = symbol - 253;
        let group = position_tree.decode(&mut br)?;
        if group >= 128 {
            return Err(Error::corrupted("lzh: lh3 group out of range"));
        }
        let distance = (group << 6) + br.get(6)? as usize + 1;
        for _ in 0..length {
            if out.len() >= orig_size {
                break;
            }
            let b = if distance <= out.len() {
                out[out.len() - distance]
            } else {
                b' '
            };
            out.push(b);
        }
    }
    Ok(out)
}

fn decode_lzs(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    // 원본 크기는 헤더가 선언한 값이라서 그대로 예약하지 않고 복호화한 만큼만 늘립니다.
    let mut out: Vec<u8> = Vec::new();
    while out.len() < orig_size {
        if br.get(1)? == 1 {
            out.push(br.get(8)? as u8);
        } else {
            let p = br.get(4)? as usize;
            let len = br.get(3)? as usize + 3;
            let dist = if p == 15 {
                br.get(8)? as usize + 16
            } else {
                p + 1
            };
            if dist > out.len() {
                return Err(Error::corrupted("lzs: distance out of range"));
            }
            for _ in 0..len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
    Ok(out)
}

// LZH 쓰기 기록기입니다. 저장 방식(-lh0-)으로만 씁니다.
pub struct LzhWriter<W: Write> {
    // 출력 흐름이다.
    inner: Option<W>,
    // 현재 항목의 메타데이터이다.
    meta: Option<EntryMetadata>,
    // 현재 항목 본문 모음이다.
    buf: Vec<u8>,
    // 끝 표시를 썼는지 여부이다.
    finished: bool,
}

impl<W: Write> LzhWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), finished: false }
    }
}

impl<W: Write> crate::format::FormatWriter for LzhWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.meta = Some(meta.clone());
        self.buf.clear();
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        let meta = self
            .meta
            .take()
            .ok_or_else(|| Error::invalid_state("lzh writer: no current entry"))?;
        let is_dir = meta.kind == crate::entry::EntryKind::Directory;
        let name = meta.name.trim_end_matches('/');
        let name_bytes = name.as_bytes();
        if name_bytes.len() > 231 {
            return Err(Error::unsupported_format("lzh: filename too long"));
        }
        let data_len = if is_dir { 0 } else { self.buf.len() };
        let mut header: Vec<u8> = Vec::with_capacity(24 + name_bytes.len());
        header.extend_from_slice(if is_dir { b"-lhd-" } else { b"-lh0-" });
        header.extend_from_slice(&(data_len as u32).to_le_bytes());
        header.extend_from_slice(&(data_len as u32).to_le_bytes());
        let mtime = if meta.times.mtime > 0 {
            meta.times.mtime as u32
        } else {
            0
        };
        header.extend_from_slice(&mtime.to_le_bytes());
        header.push(0);
        header.push(0);
        header.extend_from_slice(&[0, 0]);
        header.push(name_bytes.len() as u8);
        header.extend_from_slice(name_bytes);
        header.extend_from_slice(&(crate::util::crc32(&self.buf) as u16).to_le_bytes());
        let w = self.inner.as_mut().unwrap();
        w.write_all(&[header.len() as u8])?;
        w.write_all(&header)?;
        if !is_dir {
            w.write_all(&self.buf)?;
        }
        self.buf.clear();
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let w = self.inner.as_mut().unwrap();
        w.write_all(&[0])?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn expected_lh_text() -> Vec<u8> {
        // 픽스처를 만들 때 쓴 원본을 그대로 재구성합니다.
        let mut orig = Vec::new();
        orig.extend_from_slice(b"The quick brown fox jumps over the lazy dog. ");
        orig.extend((0u8..=255).cycle().take(3000));
        orig.extend_from_slice(b"End of lh test data. End of lh test data.");
        orig
    }

    #[test]
    fn lh1_fixture_roundtrip() {
        // lh1으로 압축한 실제 파일을 풀어 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/lh1.lha");
        let mut reader = LzhReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "test.txt");
        assert_eq!(reader.read_to_end().unwrap(), expected_lh_text());
    }

    #[test]
    fn lh2_fixture_roundtrip() {
        // lh2로 압축한 실제 파일을 풀어 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/lh2.lha");
        let mut reader = LzhReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "test.txt");
        assert_eq!(reader.read_to_end().unwrap(), expected_lh_text());
    }

    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 LZH를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Lzh)).unwrap();
        writer.add_data("dir/hello.txt", b"hello lzh world").unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = LzhReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "dir/hello.txt");
        assert_eq!(reader.read_to_end().unwrap(), b"hello lzh world");
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "empty.bin");
        assert_eq!(reader.read_to_end().unwrap(), b"");
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn lh3_fixture_roundtrip() {
        // lh3으로 압축한 실제 파일을 풀어 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/lh3.lha");
        let mut reader = LzhReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "test.txt");
        assert_eq!(reader.read_to_end().unwrap(), expected_lh_text());
    }
}
