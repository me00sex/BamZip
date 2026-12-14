// SquashFS 4.0 이미지의 읽기와 쓰기를 담당하는 백엔드

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result, ZipMethod};

use crate::common::{collect_inputs, enforce_limits, ensure_parent, entry_path, safe_join};

const MAGIC: u32 = 0x7371_7368;
const META_BLOCK: usize = 8192;
const BLOCK_SIZE: u32 = 4096;
const INVALID_FRAG: u32 = 0xFFFF_FFFF;
const FLAG_UNCOMPRESSED_INODES: u16 = 0x0001;
const FLAG_NO_FRAGMENTS: u16 = 0x0010;

const T_DIR: u16 = 1;
const T_FILE: u16 = 2;
const T_SYMLINK: u16 = 3;
const T_LSYMLINK: u16 = 10;
const T_LDIR: u16 = 8;
const T_LREG: u16 = 9;

/// 리틀엔디언 u16을 읽는다.
fn le16(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(off)?, *d.get(off + 1)?]))
}

/// 리틀엔디언 u32를 읽는다.
fn le32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*d.get(off)?, *d.get(off + 1)?, *d.get(off + 2)?, *d.get(off + 3)?]))
}

/// 리틀엔디언 u64를 읽는다.
fn le64(d: &[u8], off: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    b.copy_from_slice(d.get(off..off + 8)?);
    Some(u64::from_le_bytes(b))
}

/// 슈퍼블록에서 읽은 값들이다.
#[derive(Clone)]
struct Super {
    block_size: u32,
    compression: u16,
    flags: u16,
    fragments: u32,
    root_inode: u64,
    inode_table: u64,
    directory_table: u64,
    fragment_table: u64,
    id_table: u64,
}

/// 슈퍼블록을 읽고 검증한다.
fn parse_super(data: &[u8]) -> Result<Super> {
    if data.len() < 96 || le32(data, 0) != Some(MAGIC) {
        return Err(Error::InvalidArchive("squashfs: 매직이 없다".into()));
    }
    let major = le16(data, 28).unwrap_or(0);
    if major != 4 {
        return Err(Error::InvalidArchive("squashfs: 버전 4가 아니다".into()));
    }
    let block_size = le32(data, 12).unwrap_or(0);
    if block_size == 0 || block_size > 1_048_576 || block_size & (block_size - 1) != 0 {
        return Err(Error::InvalidArchive("squashfs: 블록 크기가 잘못됐다".into()));
    }
    Ok(Super {
        block_size,
        compression: le16(data, 20).unwrap_or(0),
        flags: le16(data, 24).unwrap_or(0),
        fragments: le32(data, 16).unwrap_or(0),
        root_inode: le64(data, 32).unwrap_or(0),
        inode_table: le64(data, 64).unwrap_or(0),
        directory_table: le64(data, 72).unwrap_or(0),
        fragment_table: le64(data, 80).unwrap_or(0),
        id_table: le64(data, 48).unwrap_or(0),
    })
}

/// 작은 입력에 쓰는 표준 LZO1X 해제이다. 실패하면 None이다.
fn lzo1x_decompress(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    fn zero_len(input: &[u8], ip: &mut usize, limit: usize) -> Option<usize> {
        let mut length = 0usize;
        loop {
            let byte = *input.get(*ip)?;
            if byte != 0 {
                return Some(length);
            }
            length += 255;
            *ip += 1;
            if length > limit + 510 {
                return None;
            }
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut ip = 0usize;
    let mut state = 0usize;
    let first = *input.first()?;
    if first >= 18 {
        let len = (first - 17) as usize;
        ip = 1;
        if len > limit || ip + len + 3 > input.len() {
            return None;
        }
        out.extend_from_slice(&input[ip..ip + len]);
        ip += len;
        state = len.min(4);
    }
    loop {
        if state == 0 && input.len().saturating_sub(ip) < 3 {
            return None;
        }
        let inst = *input.get(ip)?;
        ip += 1;
        let (distance, len, next_state);
        if inst & 0xC0 != 0 {
            distance = ((*input.get(ip)? as usize) << 3) + ((inst >> 2) & 0x7) as usize + 1;
            ip += 1;
            len = (inst >> 5) as usize + 1;
            next_state = (inst & 0x3) as usize;
        } else if inst & 0x20 != 0 {
            let base = match (inst & 0x1F) as usize {
                0 => {
                    let zeros = zero_len(input, &mut ip, limit)?;
                    let extra = *input.get(ip)? as usize;
                    ip += 1;
                    zeros + 31 + extra
                }
                l => l,
            };
            len = base + 2;
            let le = u16::from_le_bytes([*input.get(ip)?, *input.get(ip + 1)?]) as usize;
            ip += 2;
            distance = (le >> 2) + 1;
            next_state = le & 0x3;
        } else if inst & 0x10 != 0 {
            let base = match (inst & 0x7) as usize {
                0 => {
                    let zeros = zero_len(input, &mut ip, limit)?;
                    let extra = *input.get(ip)? as usize;
                    ip += 1;
                    zeros + 7 + extra
                }
                l => l,
            };
            len = base + 2;
            let le = u16::from_le_bytes([*input.get(ip)?, *input.get(ip + 1)?]) as usize;
            ip += 2;
            let far = ((inst & 0x8) as usize) * 2048 + (le >> 2);
            if far == 0 {
                return if ip == input.len() { Some(out) } else { None };
            }
            distance = far + 16384;
            next_state = le & 0x3;
        } else if state == 0 {
            let base = match inst as usize {
                0 => {
                    let zeros = zero_len(input, &mut ip, limit)?;
                    let extra = *input.get(ip)? as usize;
                    ip += 1;
                    zeros + 15 + extra
                }
                l => l,
            };
            let run = base + 3;
            if run > limit.saturating_sub(out.len()) || ip + run + 3 > input.len() {
                return None;
            }
            out.extend_from_slice(&input[ip..ip + run]);
            ip += run;
            state = 4;
            continue;
        } else if state != 4 {
            distance = (inst >> 2) as usize + ((*input.get(ip)? as usize) << 2) + 1;
            ip += 1;
            len = 2;
            next_state = (inst & 0x3) as usize;
        } else {
            distance = (inst >> 2) as usize + ((*input.get(ip)? as usize) << 2) + 2049;
            ip += 1;
            len = 3;
            next_state = (inst & 0x3) as usize;
        }
        if distance == 0 || distance > out.len() || len > limit.saturating_sub(out.len()) {
            return None;
        }
        let start = out.len() - distance;
        for i in 0..len {
            let b = out[start + i];
            out.push(b);
        }
        state = next_state;
        if next_state != 0 {
            if next_state > limit.saturating_sub(out.len()) || ip + next_state > input.len() {
                return None;
            }
            out.extend_from_slice(&input[ip..ip + next_state]);
            ip += next_state;
        }
    }
}

/// 원본 LZ4 블록 해제이다. 프레임이 아닌 블록 형식을 받는다.
fn lz4_block_decompress(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut ip = 0usize;
    loop {
        let token = *input.get(ip)?;
        ip += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *input.get(ip)?;
                ip += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if lit_len > limit.saturating_sub(out.len()) || ip + lit_len > input.len() {
            return None;
        }
        out.extend_from_slice(&input[ip..ip + lit_len]);
        ip += lit_len;
        if ip >= input.len() {
            break;
        }
        let offset = u16::from_le_bytes([*input.get(ip)?, *input.get(ip + 1)?]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let mut match_len = (token & 0xF) as usize;
        if match_len == 15 {
            loop {
                let b = *input.get(ip)?;
                ip += 1;
                match_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        match_len += 4;
        if match_len > limit.saturating_sub(out.len()) {
            return None;
        }
        let start = out.len() - offset;
        for i in 0..match_len {
            let b = out[start + i];
            out.push(b);
        }
    }
    Some(out)
}

/// 블록 코덱으로 해제하고 상한을 지킨다.
fn decompress_block(codec: u16, input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut decode = |reader: Box<dyn Read>| -> Result<Vec<u8>> {
        let mut r = reader.take((limit as u64).saturating_add(1));
        r.read_to_end(&mut out).map_err(|e| Error::Backend(format!("squashfs 해제 실패: {e}")))?;
        if out.len() > limit {
            return Err(Error::InvalidArchive("squashfs: 블록이 상한보다 크게 풀렸다".into()));
        }
        Ok(std::mem::take(&mut out))
    };
    match codec {
        1 => decode(Box::new(bamarc_codec::zlib::ZlibDecoder::new(std::io::Cursor::new(input)))),
        2 => decode(Box::new(bamarc_codec::lzma::LzmaDecoder::new(std::io::Cursor::new(input)))),
        3 => lzo1x_decompress(input, limit).ok_or_else(|| Error::InvalidArchive("squashfs: LZO 블록이 깨졌다".to_string())),
        4 => decode(Box::new(bamarc_codec::xz::XzDecoder::new(std::io::Cursor::new(input)))),
        5 => lz4_block_decompress(input, limit).ok_or_else(|| Error::InvalidArchive("squashfs: LZ4 블록이 깨졌다".to_string())),
        6 => decode(Box::new(zstd::stream::read::Decoder::new(std::io::Cursor::new(input)).map_err(|e| Error::Backend(format!("squashfs zstd 준비 실패: {e}")))?)),
        other => Err(Error::UnsupportedMethod(format!("squashfs: 알 수 없는 압축기 {other}"))),
    }
}

/// 메타데이터 블록 하나를 읽는다. 반환값은 해제된 바이트와 다음 블록 위치이다.
fn load_meta_block(data: &[u8], sup: &Super, table: u64, block_pos: u64) -> Result<(Vec<u8>, u64)> {
    let pos = (table + block_pos) as usize;
    let header = le16(data, pos).ok_or_else(|| Error::InvalidArchive("squashfs: 메타데이터 블록이 없다".to_string()))?;
    let stored = header & 0x8000 != 0;
    let mut size = (header & 0x7FFF) as usize;
    if size == 0 {
        size = 0x8000;
    }
    let start = pos + 2;
    let payload = data.get(start..start + size)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 메타데이터 블록이 잘렸다".to_string()))?;
    let out = if stored {
        payload.to_vec()
    } else {
        decompress_block(sup.compression, payload, META_BLOCK)?
    };
    Ok((out, block_pos + 2 + size as u64))
}

/// 메타데이터 커서이다. 블록을 오가며 연속 바이트를 읽는다.
struct MdCursor {
    block_pos: u64,
    next_pos: u64,
    block: Vec<u8>,
    off: usize,
}

impl MdCursor {
    /// 메타데이터 참조 위치에서 커서를 연다.
    fn at(data: &[u8], sup: &Super, table: u64, meta_ref: u64) -> Result<Self> {
        let block_pos = meta_ref >> 16;
        let (block, next_pos) = load_meta_block(data, sup, table, block_pos)?;
        Ok(Self { block_pos, next_pos, block, off: (meta_ref & 0xFFFF) as usize })
    }

    /// 현재 커서 위치의 메타데이터 참조를 구한다.
    fn meta_ref(&self) -> u64 {
        (self.block_pos << 16) | (self.off as u64)
    }

    /// n바이트를 순서대로 읽는다.
    fn read_exact(&mut self, data: &[u8], sup: &Super, table: u64, n: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        let mut guard = 0usize;
        while out.len() < n {
            guard += 1;
            if guard > 8192 {
                return Err(Error::InvalidArchive("squashfs: 메타데이터가 너무 길다".into()));
            }
            if self.off >= self.block.len() {
                let (block, next_pos) = load_meta_block(data, sup, table, self.next_pos)?;
                self.block_pos = self.next_pos;
                self.next_pos = next_pos;
                self.block = block;
                self.off = 0;
                if self.block.is_empty() {
                    return Err(Error::InvalidArchive("squashfs: 빈 메타데이터 블록이다".into()));
                }
                continue;
            }
            let take = (self.block.len() - self.off).min(n - out.len());
            out.extend_from_slice(&self.block[self.off..self.off + take]);
            self.off += take;
        }
        Ok(out)
    }

    /// 현재 커서가 가리키는 위치에서 n바이트 슬라이스를 읽는 편의 함수이다.
    fn read_array(&mut self, data: &[u8], sup: &Super, table: u64, n: usize) -> Result<Vec<u8>> {
        self.read_exact(data, sup, table, n)
    }
}

/// 아이노드 종류별 필드이다.
#[derive(Clone)]
enum NodeKind {
    Dir { start_block: u32, offset: u16, size: u32 },
    File { start_block: u64, frag_idx: u32, frag_off: u32, file_size: u64, blocks: Vec<u32> },
    Symlink { target: Vec<u8> },
    Other,
}

/// 읽은 아이노드이다.
#[derive(Clone)]
struct Inode {
    ty: u16,
    mode: u16,
    mtime: u32,
    number: u32,
    kind: NodeKind,
}

impl Inode {
    /// 목록에 쓸 크기를 구한다.
    fn entry_size(&self) -> u64 {
        match &self.kind {
            NodeKind::File { file_size, .. } => *file_size,
            NodeKind::Symlink { target } => target.len() as u64,
            _ => 0,
        }
    }

    fn is_dir(&self) -> bool {
        matches!(self.ty, T_DIR | T_LDIR)
    }
}

/// 블록 수 계산 규칙이다.
fn block_count(file_size: u64, frag_idx: u32, block_size: u32) -> usize {
    let bs = block_size as u64;
    if frag_idx == INVALID_FRAG {
        file_size.div_ceil(bs) as usize
    } else {
        (file_size / bs) as usize
    }
}

/// 메타데이터 참조에서 아이노드를 읽는다.
fn read_inode(data: &[u8], sup: &Super, meta_ref: u64) -> Result<Inode> {
    let mut cur = MdCursor::at(data, sup, sup.inode_table, meta_ref)?;
    let base = cur.read_array(data, sup, sup.inode_table, 16)?;
    let ty = le16(&base, 0).unwrap_or(0);
    let mode = le16(&base, 2).unwrap_or(0);
    let mtime = le32(&base, 8).unwrap_or(0);
    let number = le32(&base, 12).unwrap_or(0);
    let kind = match ty {
        T_FILE => {
            let rest = cur.read_array(data, sup, sup.inode_table, 16)?;
            let start_block = le32(&rest, 0).unwrap_or(0) as u64;
            let frag_idx = le32(&rest, 4).unwrap_or(INVALID_FRAG);
            let frag_off = le32(&rest, 8).unwrap_or(0);
            let file_size = le32(&rest, 12).unwrap_or(0) as u64;
            let count = block_count(file_size, frag_idx, sup.block_size);
            let raw = cur.read_array(data, sup, sup.inode_table, count * 4)?;
            let blocks = (0..count).map(|i| le32(&raw, i * 4).unwrap_or(0)).collect();
            NodeKind::File { start_block, frag_idx, frag_off, file_size, blocks }
        }
        T_LREG => {
            let rest = cur.read_array(data, sup, sup.inode_table, 40)?;
            let start_block = le64(&rest, 0).unwrap_or(0);
            let file_size = le64(&rest, 8).unwrap_or(0);
            let frag_idx = le32(&rest, 28).unwrap_or(INVALID_FRAG);
            let frag_off = le32(&rest, 32).unwrap_or(0);
            let count = block_count(file_size, frag_idx, sup.block_size);
            let raw = cur.read_array(data, sup, sup.inode_table, count * 4)?;
            let blocks = (0..count).map(|i| le32(&raw, i * 4).unwrap_or(0)).collect();
            NodeKind::File { start_block, frag_idx, frag_off, file_size, blocks }
        }
        T_DIR => {
            let rest = cur.read_array(data, sup, sup.inode_table, 16)?;
            NodeKind::Dir {
                start_block: le32(&rest, 0).unwrap_or(0),
                size: le16(&rest, 8).unwrap_or(0) as u32,
                offset: le16(&rest, 10).unwrap_or(0),
            }
        }
        T_LDIR => {
            let rest = cur.read_array(data, sup, sup.inode_table, 24)?;
            let size = le32(&rest, 4).unwrap_or(0);
            let start_block = le32(&rest, 8).unwrap_or(0);
            let idx_count = le16(&rest, 16).unwrap_or(0) as usize;
            let offset = le16(&rest, 18).unwrap_or(0);
            // 디렉터리 색인을 건너뛰어 다음 아이노드 경계를 맞춘다.
            for _ in 0..idx_count {
                let idx = cur.read_array(data, sup, sup.inode_table, 12)?;
                let name_len = le32(&idx, 8).unwrap_or(0) as usize + 1;
                let _ = cur.read_array(data, sup, sup.inode_table, name_len)?;
            }
            NodeKind::Dir { start_block, offset, size }
        }
        T_SYMLINK | T_LSYMLINK => {
            let rest = cur.read_array(data, sup, sup.inode_table, 8)?;
            let size = le32(&rest, 4).unwrap_or(0) as usize;
            if size > 4096 {
                return Err(Error::InvalidArchive("squashfs: 심볼릭 링크가 너무 길다".into()));
            }
            let target = cur.read_array(data, sup, sup.inode_table, size)?;
            if ty == T_LSYMLINK {
                let _ = cur.read_array(data, sup, sup.inode_table, 4)?;
            }
            NodeKind::Symlink { target }
        }
        4 | 5 => {
            let _ = cur.read_array(data, sup, sup.inode_table, 8)?;
            NodeKind::Other
        }
        11 | 12 => {
            let _ = cur.read_array(data, sup, sup.inode_table, 12)?;
            NodeKind::Other
        }
        6 | 7 => {
            let _ = cur.read_array(data, sup, sup.inode_table, 4)?;
            NodeKind::Other
        }
        13 | 14 => {
            let _ = cur.read_array(data, sup, sup.inode_table, 8)?;
            NodeKind::Other
        }
        other => {
            return Err(Error::InvalidArchive(format!("squashfs: 알 수 없는 아이노드 형식 {other}")));
        }
    };
    Ok(Inode { ty, mode, mtime, number, kind })
}

/// 프래그먼트 표 항목을 읽는다. 반환값은 시작 위치와 크기 필드이다.
fn fragment_entry(data: &[u8], sup: &Super, idx: u32) -> Result<(u64, u32)> {
    if idx == INVALID_FRAG || sup.fragments == 0 || idx >= sup.fragments {
        return Err(Error::InvalidArchive("squashfs: 프래그먼트가 없다".into()));
    }
    // 프래그먼트 표 항목은 파일 절대 위치를 가리키는 메타데이터 블록 참조이다.
    let entry_pos = idx as u64 * 16;
    let block_index = entry_pos / META_BLOCK as u64;
    let ref_pos = sup.fragment_table + block_index * 8;
    let block_abs = le64(data, ref_pos as usize)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 프래그먼트 표가 잘렸다".to_string()))?;
    let header = le16(data, block_abs as usize)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 프래그먼트 블록이 없다".to_string()))?;
    let stored = header & 0x8000 != 0;
    let mut size = (header & 0x7FFF) as usize;
    if size == 0 {
        size = 0x8000;
    }
    let start = block_abs as usize + 2;
    let payload = data.get(start..start + size)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 프래그먼트 블록이 잘렸다".to_string()))?;
    let block = if stored { payload.to_vec() } else { decompress_block(sup.compression, payload, META_BLOCK)? };
    let off_in_block = (entry_pos % META_BLOCK as u64) as usize;
    let raw = block.get(off_in_block..off_in_block + 12)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 프래그먼트 항목이 잘렸다".to_string()))?;
    Ok((le64(raw, 0).unwrap_or(0), le32(raw, 8).unwrap_or(0)))
}

/// 데이터 블록 헤더를 해석해 해제한다.
fn read_data_block(data: &[u8], sup: &Super, pos: u64, hdr: u32, limit: usize) -> Result<Vec<u8>> {
    let size = (hdr & 0x00FF_FFFF) as usize;
    let stored = hdr & 0x0100_0000 != 0;
    if size == 0 {
        return Ok(vec![0u8; limit]);
    }
    let start = pos as usize;
    let slice = data.get(start..start + size)
        .ok_or_else(|| Error::InvalidArchive("squashfs: 데이터 블록이 잘렸다".to_string()))?;
    if stored {
        Ok(slice.to_vec())
    } else {
        decompress_block(sup.compression, slice, limit)
    }
}

/// 정규 파일의 전체 내용을 조립한다.
fn read_file_data(data: &[u8], sup: &Super, inode: &Inode) -> Result<Vec<u8>> {
    let NodeKind::File { start_block, frag_idx, frag_off, file_size, blocks } = &inode.kind else {
        return Err(Error::InvalidArchive("squashfs: 파일이 아니다".into()));
    };
    let bs = sup.block_size as u64;
    let frag_tail = if *frag_idx != INVALID_FRAG { file_size % bs } else { 0 };
    let mut out: Vec<u8> = Vec::new();
    let mut pos = *start_block;
    for entry in blocks {
        if *entry == 0 {
            let remaining = file_size.saturating_sub(frag_tail).saturating_sub(out.len() as u64);
            let zeros = (bs).min(remaining) as usize;
            out.resize(out.len() + zeros, 0);
            continue;
        }
        let decoded = read_data_block(data, sup, pos, *entry, sup.block_size as usize)?;
        out.extend_from_slice(&decoded);
        pos += (*entry & 0x00FF_FFFF) as u64;
    }
    out.truncate(file_size.saturating_sub(frag_tail) as usize);
    if frag_tail > 0 {
        let (fstart, fsize) = fragment_entry(data, sup, *frag_idx)?;
        let decoded = read_data_block(data, sup, fstart, fsize, sup.block_size as usize)?;
        let from = *frag_off as usize;
        let end = from + frag_tail as usize;
        if end > decoded.len() {
            return Err(Error::InvalidArchive("squashfs: 프래그먼트가 잘렸다".into()));
        }
        out.extend_from_slice(&decoded[from..end]);
    }
    out.truncate(*file_size as usize);
    Ok(out)
}

/// 디렉터리 아이노드의 항목 목록을 읽는다.
fn read_dir(data: &[u8], sup: &Super, inode: &Inode) -> Result<Vec<(String, u64, u16)>> {
    let NodeKind::Dir { start_block, offset, size } = &inode.kind else {
        return Err(Error::InvalidArchive("squashfs: 디렉터리가 아니다".into()));
    };
    let meta_ref = ((*start_block as u64) << 16) | (*offset as u64);
    let mut cur = MdCursor::at(data, sup, sup.directory_table, meta_ref)?;
    let total = size.saturating_sub(3) as usize;
    let mut consumed = 0usize;
    let mut out = Vec::new();
    let mut guard = 0usize;
    while consumed < total {
        guard += 1;
        if guard > 1_000_000 {
            return Err(Error::InvalidArchive("squashfs: 디렉터리 목록이 너무 길다".into()));
        }
        let header = cur.read_array(data, sup, sup.directory_table, 12)?;
        consumed += 12;
        let count = le32(&header, 0).unwrap_or(0) as usize + 1;
        let header_start = le32(&header, 4).unwrap_or(0) as u64;
        for _ in 0..count {
            if consumed >= total {
                break;
            }
            let entry = cur.read_array(data, sup, sup.directory_table, 8)?;
            consumed += 8;
            let child_off = le16(&entry, 0).unwrap_or(0) as u64;
            let ty = le16(&entry, 4).unwrap_or(0);
            let name_len = le16(&entry, 6).unwrap_or(0) as usize + 1;
            let name_bytes = cur.read_array(data, sup, sup.directory_table, name_len)?;
            consumed += name_len;
            let name = String::from_utf8_lossy(&name_bytes).into_owned();
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            out.push((name, (header_start << 16) | child_off, ty));
        }
    }
    Ok(out)
}

/// 걸어둔 항목 하나이다.
struct WalkItem {
    path: String,
    inode: Inode,
}

/// 루트부터 모든 항목을 모은다.
fn walk(data: &[u8], sup: &Super) -> Result<Vec<WalkItem>> {
    let mut items = Vec::new();
    let mut stack: Vec<(String, u64, u32)> = vec![(String::new(), sup.root_inode, 0)];
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    let mut guard = 0usize;
    while let Some((prefix, meta_ref, depth)) = stack.pop() {
        guard += 1;
        if guard > 1_000_000 || depth > 64 {
            return Err(Error::InvalidArchive("squashfs: 순회 범위를 벗어났다".into()));
        }
        if !visited_dirs.insert(meta_ref) {
            continue;
        }
        let dir_inode = read_inode(data, sup, meta_ref)?;
        if !dir_inode.is_dir() {
            continue;
        }
        let entries = read_dir(data, sup, &dir_inode)?;
        let mut subdirs: Vec<(String, u64, u32)> = Vec::new();
        for (name, child_ref, _ty) in entries {
            if name.contains('/') || name.contains('\\') {
                continue;
            }
            let child = read_inode(data, sup, child_ref)?;
            let full = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            if child.is_dir() {
                subdirs.push((full.clone(), child_ref, depth + 1));
            }
            items.push(WalkItem { path: full, inode: child });
        }
        // 목록 순서를 유지하려고 뒤에서부터 밀어 넣는다.
        for item in subdirs.into_iter().rev() {
            stack.push(item);
        }
    }
    Ok(items)
}

/// 메타데이터 흐름을 블록들로 만든다. 코덱으로 줄면 압축 블록을 낸다.
fn meta_blocks(stream: &[u8], codec: u16, compress: bool) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut blocks = Vec::new();
    for chunk in stream.chunks(META_BLOCK) {
        if compress {
            let encoded = compress_block(codec, chunk)?;
            if encoded.len() < chunk.len() {
                blocks.push((encoded.len() as u16, encoded));
                continue;
            }
        }
        blocks.push((0x8000u16 | (chunk.len() as u16), chunk.to_vec()));
    }
    Ok(blocks)
}

/// 블록별 디스크 시작 위치를 표 시작 기준 상대값으로 구한다.
fn meta_prefix(blocks: &[(u16, Vec<u8>)]) -> Vec<u64> {
    let mut pos = 0u64;
    let mut out = Vec::with_capacity(blocks.len());
    for (_, payload) in blocks {
        out.push(pos);
        pos += 2 + payload.len() as u64;
    }
    out
}

fn meta_disk_len(blocks: &[(u16, Vec<u8>)]) -> u64 {
    blocks.iter().map(|(_, payload)| 2 + payload.len() as u64).sum()
}

fn meta_bytes(blocks: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (header, payload) in blocks {
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(payload);
    }
    out
}

/// 흐름 오프셋이 속한 블록의 디스크 위치를 구한다.
fn meta_stream_blockpos(prefix: &[u64], stream_off: usize) -> u32 {
    prefix.get(stream_off / META_BLOCK).copied().unwrap_or(0) as u32
}

/// 흐름 오프셋을 메타데이터 참조로 바꾼다.
fn meta_ref_for(prefix: &[u64], stream_off: usize) -> u64 {
    ((meta_stream_blockpos(prefix, stream_off) as u64) << 16) | ((stream_off % META_BLOCK) as u64)
}

/// 파일 시각을 유닉스 초로 바꾼다.
fn mtime_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// 생성용 트리 노드이다.
struct BuildNode {
    name: String,
    children: BTreeMap<String, BuildNode>,
    source: Option<PathBuf>,
    size: u64,
    mtime: u32,
}

/// 평탄화한 생성 노드이다.
struct FlatNode {
    name: String,
    parent: usize,
    children: Vec<usize>,
    is_dir: bool,
    source: Option<PathBuf>,
    size: u64,
    mtime: u32,
    number: u32,
    stream_off: usize,
    blocks: Vec<u32>,
    rel_data_off: u64,
    frag_idx: u32,
    frag_off: u32,
}


/// 데이터 블록 하나를 코덱으로 압축한다.
fn compress_block(codec: u16, chunk: &[u8]) -> Result<Vec<u8>> {
    match codec {
        4 => {
            let mut encoder = bamarc_codec::xz::XzEncoder::new(Vec::new(), 6);
            encoder.write_all(chunk).map_err(|e| Error::Backend(format!("squashfs xz 압축 실패: {e}")))?;
            encoder.finish().map_err(|e| Error::Backend(format!("squashfs xz 압축 실패: {e}")))
        }
        6 => zstd::stream::encode_all(std::io::Cursor::new(chunk), 3)
            .map_err(|e| Error::Backend(format!("squashfs zstd 압축 실패: {e}"))),
        _ => {
            let mut encoder = bamarc_codec::zlib::ZlibEncoder::new(Vec::new(), 6);
            encoder.write_all(chunk).map_err(|e| Error::Backend(format!("squashfs 압축 실패: {e}")))?;
            encoder.finish().map_err(|e| Error::Backend(format!("squashfs 압축 실패: {e}")))
        }
    }
}

/// 쌓인 꼬리를 프래그먼트 블록으로 비운다.
fn flush_fragment(frag_buf: &mut Vec<u8>, frag_area: &mut Vec<u8>, entries: &mut Vec<(u64, u32)>, codec: u16) -> Result<()> {
    if frag_buf.is_empty() {
        return Ok(());
    }
    let encoded = compress_block(codec, frag_buf)?;
    let rel = frag_area.len() as u64;
    let field = if encoded.len() < frag_buf.len() {
        frag_area.extend_from_slice(&encoded);
        encoded.len() as u32
    } else {
        frag_area.extend_from_slice(frag_buf);
        (frag_buf.len() as u32) | 0x0100_0000
    };
    entries.push((rel, field));
    frag_buf.clear();
    Ok(())
}
/// SquashFS 백엔드이다.
pub struct SquashfsBackend;

impl ArchiveBackend for SquashfsBackend {
    fn id(&self) -> &'static str {
        "squashfs"
    }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        let collected = collect_inputs(inputs)?;
        // 경로 컴포넌트로 트리를 만든다.
        let mut root = BuildNode { name: String::new(), children: BTreeMap::new(), source: None, size: 0, mtime: 0 };
        for (source, arcname) in &collected {
            let parts: Vec<&str> = arcname.split('/').filter(|p| !p.is_empty()).collect();
            let last = parts.len().saturating_sub(1);
            let mut node = &mut root;
            for (i, part) in parts.iter().enumerate() {
                node = node.children.entry((*part).to_string()).or_insert_with(|| BuildNode {
                    name: (*part).to_string(), children: BTreeMap::new(), source: None, size: 0, mtime: 0,
                });
                if i == last {
                    node.source = Some(source.clone());
                    node.size = std::fs::metadata(source).map(|m| m.len()).unwrap_or(0);
                    node.mtime = mtime_of(source);
                }
            }
        }
        // 전위 순서로 평탄화한다.
        fn flatten(node: &BuildNode, parent: usize, out: &mut Vec<FlatNode>) -> usize {
            let index = out.len();
            let is_dir = node.source.is_none();
            out.push(FlatNode {
                name: node.name.clone(),
                parent,
                children: Vec::new(),
                is_dir,
                source: node.source.clone(),
                size: node.size,
                mtime: node.mtime,
                number: 0,
                stream_off: 0,
                blocks: Vec::new(),
                rel_data_off: 0,
                frag_idx: INVALID_FRAG,
                frag_off: 0,
            });
            let mut child_indices = Vec::new();
            for child in node.children.values() {
                child_indices.push(flatten(child, index, out));
            }
            out[index].children = child_indices;
            index
        }
        let mut flat: Vec<FlatNode> = Vec::new();
        flatten(&root, usize::MAX, &mut flat);
        for (i, node) in flat.iter_mut().enumerate() {
            node.number = (i + 1) as u32;
        }

        // 코덱을 고른다. 메서드가 Zstd면 6, LZMA면 xz 4, 나머지는 zlib 1이다.
        let codec_id: u16 = match options.method {
            ZipMethod::Zstd => 6,
            ZipMethod::Lzma => 4,
            _ => 1,
        };
        // 파일 데이터를 블록 단위로 압축해 데이터 영역을 만든다. 마지막 꼬리는 프래그먼트에 담는다.
        let mut data_area: Vec<u8> = Vec::new();
        let mut frag_area: Vec<u8> = Vec::new();
        let mut frag_entries: Vec<(u64, u32)> = Vec::new();
        let mut frag_buf: Vec<u8> = Vec::new();
        let mut total_size = 0u64;
        for node in flat.iter_mut() {
            if node.is_dir {
                continue;
            }
            let content = std::fs::read(node.source.as_ref().expect("파일 소스"))?;
            total_size += content.len() as u64;
            if total_size > options.limits.max_uncompressed {
                return Err(Error::LimitExceeded("squashfs: 원본 크기가 너무 크다".into()));
            }
            node.rel_data_off = data_area.len() as u64;
            let full_len = content.len() - content.len() % (BLOCK_SIZE as usize);
            for chunk in content[..full_len].chunks(BLOCK_SIZE as usize) {
                if chunk.iter().all(|b| *b == 0) {
                    node.blocks.push(0);
                    continue;
                }
                let encoded = compress_block(codec_id, chunk)?;
                if encoded.len() < chunk.len() {
                    node.blocks.push(encoded.len() as u32);
                    data_area.extend_from_slice(&encoded);
                } else {
                    node.blocks.push((chunk.len() as u32) | 0x0100_0000);
                    data_area.extend_from_slice(chunk);
                }
            }
            let tail = &content[full_len..];
            if !tail.is_empty() {
                if frag_buf.len() + tail.len() > BLOCK_SIZE as usize {
                    flush_fragment(&mut frag_buf, &mut frag_area, &mut frag_entries, codec_id)?;
                }
                node.frag_idx = frag_entries.len() as u32;
                node.frag_off = frag_buf.len() as u32;
                frag_buf.extend_from_slice(tail);
                if frag_buf.len() == BLOCK_SIZE as usize {
                    flush_fragment(&mut frag_buf, &mut frag_area, &mut frag_entries, codec_id)?;
                }
            }
        }
        flush_fragment(&mut frag_buf, &mut frag_area, &mut frag_entries, codec_id)?;

        // 디렉터리 목록 구조를 정한다. 항목마다 헤더 하나를 쓴다.
        // 큰 디렉터리는 확장(LDIR) 아이노드를 쓰고 메타 블록 경계마다 색인을 단다.
        #[derive(Clone)]
        struct DirPlan {
            listing_len: usize,
            is_ldir: bool,
            indexes: Vec<(usize, String)>,
        }
        let mut plans: Vec<DirPlan> = vec![DirPlan { listing_len: 0, is_ldir: false, indexes: Vec::new() }; flat.len()];
        for idx in 0..flat.len() {
            if !flat[idx].is_dir {
                continue;
            }
            options.check_cancel()?;
            let mut offset = 0usize;
            let mut index_count_offset = 0usize;
            let mut indexes: Vec<(usize, String)> = Vec::new();
            let mut byte_count = 0usize;
            for &child_idx in &flat[idx].children {
                let child = &flat[child_idx];
                let name_len = child.name.len();
                if name_len == 0 || name_len > 256 {
                    return Err(Error::InvalidArchive("squashfs: 이름이 너무 길다".into()));
                }
                byte_count += 8 + name_len;
                if offset != 0 && (offset + 8 + name_len).saturating_sub(index_count_offset) > META_BLOCK {
                    indexes.push((offset, child.name.clone()));
                    index_count_offset = offset;
                }
                offset += 12 + 8 + name_len;
            }
            let is_ldir = !(flat[idx].children.len() < 257 && byte_count < META_BLOCK) || offset + 3 > 0xFFFF;
            plans[idx] = DirPlan { listing_len: offset, is_ldir, indexes: if is_ldir { indexes } else { Vec::new() } };
        }
        // 아이노드 흐름 오프셋을 정한다.
        let mut inode_stream_len = 0usize;
        for (idx, node) in flat.iter_mut().enumerate() {
            node.stream_off = inode_stream_len;
            inode_stream_len += if node.is_dir {
                if plans[idx].is_ldir {
                    40 + plans[idx].indexes.iter().map(|(_, n)| 12 + n.len()).sum::<usize>()
                } else {
                    32
                }
            } else {
                32 + node.blocks.len() * 4
            };
        }
        let dir_stream_len: usize = plans.iter().map(|p| p.listing_len).sum();
        let mut dir_listing_off: Vec<usize> = vec![0; flat.len()];
        {
            let mut at = 0usize;
            for (idx, plan) in plans.iter().enumerate() {
                dir_listing_off[idx] = at;
                at += plan.listing_len;
            }
        }
        let frag_stream_len = frag_entries.len() * 16;
        let frag_ref_count = frag_stream_len.div_ceil(META_BLOCK);
        let frag_refs_len = (frag_ref_count * 8) as u64;
        const INODE_TABLE_START: u64 = 96;
        // 저장 블록 배치를 기준으로 초기 위치를 잡는다.
        let stored_prefix = |stream_len: usize| -> Vec<u64> {
            (0..stream_len.div_ceil(META_BLOCK)).map(|i| (i * (META_BLOCK + 2)) as u64).collect()
        };
        let stored_disk_len = |stream_len: usize| -> u64 {
            stream_len as u64 + 2 * stream_len.div_ceil(META_BLOCK) as u64
        };
        let mut inode_prefix = stored_prefix(inode_stream_len);
        let mut dir_prefix = stored_prefix(dir_stream_len);
        let initial_data_start = INODE_TABLE_START
            + stored_disk_len(inode_stream_len)
            + stored_disk_len(dir_stream_len)
            + frag_refs_len
            + stored_disk_len(frag_stream_len)
            + 14;
        let mut frag_abs: Vec<u64> = frag_entries
            .iter()
            .map(|(rel, _)| initial_data_start + data_area.len() as u64 + rel)
            .collect();
        // 메타 블록 압축 배치를 고정점으로 찾는다. 참조값이 블록 크기를 바꾸므로 반복한다.
        let mut compress_meta = true;
        let mut inode_blocks: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut dir_blocks: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut frag_blocks: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut directory_table_start = 0u64;
        let mut fragment_table_start = 0u64;
        let mut id_table_start = 0u64;
        let mut data_start = 0u64;
        let mut bytes_used = 0u64;
        let mut converged = false;
        for phase in 0..2 {
            if phase == 1 {
                // 압축 배치가 수렴하지 않으면 저장 배치로 되돌린다.
                compress_meta = false;
                inode_prefix = stored_prefix(inode_stream_len);
                dir_prefix = stored_prefix(dir_stream_len);
                let ds = INODE_TABLE_START
                    + stored_disk_len(inode_stream_len)
                    + stored_disk_len(dir_stream_len)
                    + frag_refs_len
                    + stored_disk_len(frag_stream_len)
                    + 14;
                for (entry, (rel, _)) in frag_abs.iter_mut().zip(frag_entries.iter()) {
                    *entry = ds + data_area.len() as u64 + rel;
                }
            }
            for _iter in 0..16 {
                // 디렉터리 흐름을 만든다.
                let mut dir_stream: Vec<u8> = Vec::with_capacity(dir_stream_len);
                for idx in 0..flat.len() {
                    if !flat[idx].is_dir {
                        continue;
                    }
                    for &child_idx in &flat[idx].children {
                        let child = &flat[child_idx];
                        dir_stream.extend_from_slice(&0u32.to_le_bytes());
                        dir_stream.extend_from_slice(&meta_stream_blockpos(&inode_prefix, child.stream_off).to_le_bytes());
                        dir_stream.extend_from_slice(&child.number.to_le_bytes());
                        dir_stream.extend_from_slice(&((child.stream_off % META_BLOCK) as u16).to_le_bytes());
                        dir_stream.extend_from_slice(&0i16.to_le_bytes());
                        dir_stream.extend_from_slice(&(if child.is_dir { T_DIR } else { T_FILE }).to_le_bytes());
                        dir_stream.extend_from_slice(&((child.name.len() - 1) as u16).to_le_bytes());
                        dir_stream.extend_from_slice(child.name.as_bytes());
                    }
                }
                // 아이노드 흐름을 만든다.
                let mut inode_stream: Vec<u8> = Vec::with_capacity(inode_stream_len);
                for (idx, node) in flat.iter().enumerate() {
                    if node.is_dir {
                        let subdirs = node.children.iter().filter(|c| flat[**c].is_dir).count() as u32;
                        let parent_no = if node.parent == usize::MAX { node.number } else { flat[node.parent].number };
                        if plans[idx].is_ldir {
                            inode_stream.extend_from_slice(&T_LDIR.to_le_bytes());
                            inode_stream.extend_from_slice(&0o755u16.to_le_bytes());
                            inode_stream.extend_from_slice(&0u16.to_le_bytes());
                            inode_stream.extend_from_slice(&0u16.to_le_bytes());
                            inode_stream.extend_from_slice(&node.mtime.to_le_bytes());
                            inode_stream.extend_from_slice(&node.number.to_le_bytes());
                            inode_stream.extend_from_slice(&(subdirs + 2).to_le_bytes());
                            inode_stream.extend_from_slice(&((plans[idx].listing_len + 3) as u32).to_le_bytes());
                            inode_stream.extend_from_slice(&meta_stream_blockpos(&dir_prefix, dir_listing_off[idx]).to_le_bytes());
                            inode_stream.extend_from_slice(&parent_no.to_le_bytes());
                            inode_stream.extend_from_slice(&(plans[idx].indexes.len() as u16).to_le_bytes());
                            inode_stream.extend_from_slice(&((dir_listing_off[idx] % META_BLOCK) as u16).to_le_bytes());
                            inode_stream.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                            for (off, name) in &plans[idx].indexes {
                                inode_stream.extend_from_slice(&(*off as u32).to_le_bytes());
                                inode_stream.extend_from_slice(&meta_stream_blockpos(&dir_prefix, dir_listing_off[idx] + off).to_le_bytes());
                                inode_stream.extend_from_slice(&((name.len() - 1) as u32).to_le_bytes());
                                inode_stream.extend_from_slice(name.as_bytes());
                            }
                        } else {
                            inode_stream.extend_from_slice(&T_DIR.to_le_bytes());
                            inode_stream.extend_from_slice(&0o755u16.to_le_bytes());
                            inode_stream.extend_from_slice(&0u16.to_le_bytes());
                            inode_stream.extend_from_slice(&0u16.to_le_bytes());
                            inode_stream.extend_from_slice(&node.mtime.to_le_bytes());
                            inode_stream.extend_from_slice(&node.number.to_le_bytes());
                            inode_stream.extend_from_slice(&meta_stream_blockpos(&dir_prefix, dir_listing_off[idx]).to_le_bytes());
                            inode_stream.extend_from_slice(&(subdirs + 2).to_le_bytes());
                            inode_stream.extend_from_slice(&((plans[idx].listing_len + 3) as u16).to_le_bytes());
                            inode_stream.extend_from_slice(&((dir_listing_off[idx] % META_BLOCK) as u16).to_le_bytes());
                            inode_stream.extend_from_slice(&parent_no.to_le_bytes());
                        }
                    } else {
                        if node.size > u32::MAX as u64 {
                            return Err(Error::LimitExceeded("squashfs: 파일이 너무 크다".into()));
                        }
                        inode_stream.extend_from_slice(&T_FILE.to_le_bytes());
                        inode_stream.extend_from_slice(&0o644u16.to_le_bytes());
                        inode_stream.extend_from_slice(&0u16.to_le_bytes());
                        inode_stream.extend_from_slice(&0u16.to_le_bytes());
                        inode_stream.extend_from_slice(&node.mtime.to_le_bytes());
                        inode_stream.extend_from_slice(&node.number.to_le_bytes());
                        inode_stream.extend_from_slice(&((data_start + node.rel_data_off) as u32).to_le_bytes());
                        inode_stream.extend_from_slice(&node.frag_idx.to_le_bytes());
                        inode_stream.extend_from_slice(&node.frag_off.to_le_bytes());
                        inode_stream.extend_from_slice(&(node.size as u32).to_le_bytes());
                        for block in &node.blocks {
                            inode_stream.extend_from_slice(&block.to_le_bytes());
                        }
                    }
                }
                // 프래그먼트 표 흐름을 만든다.
                let mut frag_stream = vec![0u8; frag_stream_len];
                for (i, (_, field)) in frag_entries.iter().enumerate() {
                    let off = i * 16;
                    frag_stream[off..off + 8].copy_from_slice(&frag_abs[i].to_le_bytes());
                    frag_stream[off + 8..off + 12].copy_from_slice(&field.to_le_bytes());
                }
                inode_blocks = meta_blocks(&inode_stream, codec_id, compress_meta)?;
                dir_blocks = meta_blocks(&dir_stream, codec_id, compress_meta)?;
                frag_blocks = meta_blocks(&frag_stream, codec_id, compress_meta)?;
                let new_inode_prefix = meta_prefix(&inode_blocks);
                let new_dir_prefix = meta_prefix(&dir_blocks);
                directory_table_start = INODE_TABLE_START + meta_disk_len(&inode_blocks);
                fragment_table_start = directory_table_start + meta_disk_len(&dir_blocks);
                id_table_start = fragment_table_start + frag_refs_len + meta_disk_len(&frag_blocks);
                data_start = id_table_start + 14;
                bytes_used = data_start + data_area.len() as u64 + frag_area.len() as u64;
                if bytes_used > u32::MAX as u64 {
                    return Err(Error::LimitExceeded("squashfs: 이미지가 너무 크다".into()));
                }
                let new_frag_abs: Vec<u64> = frag_entries
                    .iter()
                    .map(|(rel, _)| data_start + data_area.len() as u64 + rel)
                    .collect();
                let stable = new_inode_prefix == inode_prefix && new_dir_prefix == dir_prefix && new_frag_abs == frag_abs;
                inode_prefix = new_inode_prefix;
                dir_prefix = new_dir_prefix;
                frag_abs = new_frag_abs;
                if stable {
                    converged = true;
                    break;
                }
            }
            if converged {
                break;
            }
        }
        // 프래그먼트 표 참조를 만든다. 항목은 파일 절대 위치이다.
        let frag_prefix = meta_prefix(&frag_blocks);
        let mut frag_refs: Vec<u8> = Vec::new();
        for bi in 0..frag_ref_count {
            let pos = fragment_table_start + frag_refs_len + frag_prefix.get(bi).copied().unwrap_or(0);
            frag_refs.extend_from_slice(&pos.to_le_bytes());
        }
        // 슈퍼블록을 만든다.
        let mut sb = vec![0u8; 96];
        sb[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        sb[4..8].copy_from_slice(&(flat.len() as u32).to_le_bytes());
        sb[12..16].copy_from_slice(&BLOCK_SIZE.to_le_bytes());
        sb[16..20].copy_from_slice(&(frag_entries.len() as u32).to_le_bytes());
        sb[20..22].copy_from_slice(&codec_id.to_le_bytes());
        sb[22..24].copy_from_slice(&12u16.to_le_bytes());
        let flags = if frag_entries.is_empty() {
            FLAG_NO_FRAGMENTS
        } else {
            0
        };
        sb[24..26].copy_from_slice(&flags.to_le_bytes());
        sb[26..28].copy_from_slice(&1u16.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes());
        sb[30..32].copy_from_slice(&0u16.to_le_bytes());
        let root_ref = meta_ref_for(&inode_prefix, flat[0].stream_off);
        sb[32..40].copy_from_slice(&root_ref.to_le_bytes());
        sb[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        sb[48..56].copy_from_slice(&id_table_start.to_le_bytes());
        sb[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        sb[64..72].copy_from_slice(&INODE_TABLE_START.to_le_bytes());
        sb[72..80].copy_from_slice(&directory_table_start.to_le_bytes());
        sb[80..88].copy_from_slice(&fragment_table_start.to_le_bytes());
        sb[88..96].copy_from_slice(&u64::MAX.to_le_bytes());

        ensure_parent(output)?;
        let mut file = File::create(output)?;
        file.write_all(&sb)?;
        file.write_all(&meta_bytes(&inode_blocks))?;
        file.write_all(&meta_bytes(&dir_blocks))?;
        file.write_all(&frag_refs)?;
        file.write_all(&meta_bytes(&frag_blocks))?;
        // ID 표는 작은 저장 블록으로 둔다.
        file.write_all(&(id_table_start + 8).to_le_bytes())?;
        file.write_all(&((0x8000u16) | 4).to_le_bytes())?;
        file.write_all(&0u32.to_le_bytes())?;
        file.write_all(&data_area)?;
        file.write_all(&frag_area)?;
        Ok(())
    }
    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let data = std::fs::read(archive)?;
        let sup = parse_super(&data)?;
        let items = walk(&data, &sup)?;
        std::fs::create_dir_all(destination)?;
        let mut total = 0u64;
        let mut result = Vec::new();
        for item in &items {
            options.check_cancel()?;
            let relative = entry_path(&item.path)?;
            let is_dir = item.inode.is_dir();
            let entry = Entry {
                path: relative.clone(),
                size: item.inode.entry_size(),
                compressed_size: 0,
                is_dir,
                crc32: None,
                encrypted: false,
            };
            enforce_limits(&entry, &mut total, options)?;
            if options.limits.max_entries > 0 && result.len() >= options.limits.max_entries {
                return Err(Error::LimitExceeded("too many entries".into()));
            }
            match &item.inode.kind {
                NodeKind::Dir { .. } => {
                    result.push(entry);
                    std::fs::create_dir_all(safe_join(destination, &crate::common::sanitize_rel_path(&relative))?)?;
                }
                NodeKind::File { .. } => {
                    let content = read_file_data(&data, &sup, &item.inode)?;
                    result.push(entry);
                    let target = safe_join(destination, &crate::common::sanitize_rel_path(&relative))?;
                    ensure_parent(&target)?;
                    File::create(&target)?.write_all(&content)?;
                }
                NodeKind::Symlink { target } => {
                    // 심볼릭 링크는 대상 경로를 담은 파일로 쓴다.
                    result.push(entry);
                    let target_path = safe_join(destination, &crate::common::sanitize_rel_path(&relative))?;
                    ensure_parent(&target_path)?;
                    File::create(&target_path)?.write_all(target)?;
                }
                NodeKind::Other => {}
            }
        }
        Ok(result)
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        let data = std::fs::read(archive)?;
        let sup = parse_super(&data)?;
        let items = walk(&data, &sup)?;
        Ok(items.iter().map(|item| Entry {
            path: PathBuf::from(&item.path),
            size: item.inode.entry_size(),
            compressed_size: 0,
            is_dir: item.inode.is_dir(),
            crc32: None,
            encrypted: false,
        }).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo_hello_vector() {
        let block = [0x18, b'h', b'e', b'l', b'l', b'o', b',', b' ', 0x3f, 0x19, 0x00, b'\n', 0x11, 0x00, 0x00];
        let out = lzo1x_decompress(&block, 64).unwrap();
        assert_eq!(out, b"hello, hello, hello, hello, hello, hello\n");
    }

    #[test]
    fn create_zstd_with_fragments_round_trip() {
        let base = std::env::temp_dir().join(format!("bamarclib-squashfs-zstd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let in_dir = base.join("in");
        std::fs::create_dir_all(&in_dir).unwrap();
        let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, size) in [("empty.txt", 0usize), ("small.txt", 100), ("mid.txt", 5000), ("big.txt", 9000)] {
            let data: Vec<u8> = (0..size).map(|i| ((i * 37 + 11) % 251) as u8).collect();
            std::fs::write(in_dir.join(name), &data).unwrap();
            expected.push((name.to_string(), data));
        }
        let archive = base.join("test.squashfs");
        let inputs: Vec<PathBuf> = expected.iter().map(|(name, _)| in_dir.join(name)).collect();
        let mut options = Options::default();
        options.method = ZipMethod::Zstd;
        SquashfsBackend.create(&archive, &inputs, &options).unwrap();
        let out_dir = base.join("out");
        SquashfsBackend.extract(&archive, &out_dir, &Options::default()).unwrap();
        for (name, data) in &expected {
            assert_eq!(&std::fs::read(out_dir.join(name)).unwrap(), data, "{name}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn create_big_dir_ldir_round_trip() {
        let base = std::env::temp_dir().join(format!("bamarclib-squashfs-bigdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let in_dir = base.join("in");
        let big = in_dir.join("big");
        std::fs::create_dir_all(&big).unwrap();
        for i in 0..600 {
            std::fs::write(big.join(format!("file-{i:04}.txt")), format!("payload {i}\n")).unwrap();
        }
        std::fs::write(in_dir.join("hello.txt"), b"hello big dir").unwrap();
        for method in [None, Some(ZipMethod::Zstd)] {
            let archive = base.join(format!("test-{:?}.squashfs", method.is_some()));
            let mut options = Options::default();
            if let Some(m) = method {
                options.method = m;
            }
            SquashfsBackend.create(&archive, &[in_dir.clone()], &options).unwrap();
            let listed = SquashfsBackend.list(&archive, &Options::default()).unwrap();
            assert!(listed.iter().any(|e| e.path.to_string_lossy() == "big/file-0599.txt"), "{method:?}");
            let out_dir = base.join(format!("out-{:?}", method.is_some()));
            SquashfsBackend.extract(&archive, &out_dir, &Options::default()).unwrap();
            assert_eq!(std::fs::read(out_dir.join("big/file-0000.txt")).unwrap(), b"payload 0\n");
            assert_eq!(std::fs::read(out_dir.join("big/file-0599.txt")).unwrap(), b"payload 599\n");
            assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"hello big dir");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn create_then_extract_round_trip() {
        let base = std::env::temp_dir().join(format!("bamarclib-squashfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let in_dir = base.join("in");
        std::fs::create_dir_all(in_dir.join("sub")).unwrap();
        std::fs::write(in_dir.join("hello.txt"), b"hello squashfs world").unwrap();
        std::fs::write(in_dir.join("sub/data.txt"), b"squashfs data payload ".repeat(30)).unwrap();
        let archive = base.join("test.squashfs");
        let inputs = vec![in_dir.join("hello.txt"), in_dir.join("sub")];
        SquashfsBackend.create(&archive, &inputs, &Options::default()).unwrap();
        let listed = SquashfsBackend.list(&archive, &Options::default()).unwrap();
        assert!(listed.iter().any(|e| e.path.to_string_lossy().contains("hello.txt")), "{listed:?}");
        let out_dir = base.join("out");
        SquashfsBackend.extract(&archive, &out_dir, &Options::default()).unwrap();
        assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"hello squashfs world");
        // 입력 수집 규칙상 폴더 인자는 내용이 루트로 평탄해진다.
        fn find(dir: &Path, name: &str) -> PathBuf {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() { let f = find(&p, name); if f.exists() { return f; } }
                else if p.file_name().is_some_and(|n| n == name) { return p; }
            }
            dir.join(name)
        }
        assert_eq!(std::fs::read(find(&out_dir, "data.txt")).unwrap(), b"squashfs data payload ".repeat(30));
        let _ = std::fs::remove_dir_all(&base);
    }
}