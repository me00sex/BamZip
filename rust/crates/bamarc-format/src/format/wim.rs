//! WIM (Windows Imaging Format) reader.
//!
//! Parses the 208-byte header and the offset (lookup) table, decompresses
//! every metadata resource (security data + directory tree) and flattens
//! the tree into `EntryMetadata` paths.  File data is resolved through
//! the SHA-1 hash stored in each directory entry / alternate-stream
//! record and decompressed lazily on `read`.
//!
//! Supported: stored resources, chunked XPRESS-Huffman resources
//! (the MS-XCA Huffman variant used by WIM), chunked LZX resources
//! (single-block chunks, rewritten to CAB form for the `lzxd` decoder)
//! and chunked LZMS resources (raw LZMS blocks; output is
//! SHA-1-verified).  Solid (ESD) resources and spanned volumes return
//! an explicit `unsupported_format` error when their data is read.
//! Pre-1.11 ("old") WIM headers are rejected with `unsupported_format`.
//!
//! Layout references: MS-WIM structure and the 7-Zip sources in
//! `CPP/7zip/Archive/Wim/WimIn.{h,cpp}` and
//! `CPP/7zip/Compress/XpressDecoder.cpp`.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};

use crate::codec::CompressionMethod;
use crate::entry::EntryKind;
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes};

// WIM constants (verified against 7-Zip WimIn.h).
/// WIM header signature: `MSWIM\0\0\0`.
pub const WIM_HEADER: [u8; 8] = [0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x00];

const RES_METADATA: u8 = 1 << 1;
const RES_COMPRESSED: u8 = 1 << 2;
const RES_SOLID: u8 = 1 << 4;
const HEADER_COMPRESSION: u32 = 1 << 1;
const METHOD_MASK: u32 = 0xFFFE_0000;
const DIR_RECORD_SIZE: usize = 102;
const ALT_STREAM_HEADER: usize = 38;
const STREAM_INFO_SIZE: usize = 50;
const VERSION_SOLID: u32 = 0xE00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WimMethod {
    Stored,
    Xpress,
    Lzx,
    Lzms,
}

/// A WIM resource header (`RESHDR_DISK`, 24 bytes): the low 56 bits of the
/// first word are the packed size, the top byte holds the flags.
#[derive(Debug, Clone, Copy, Default)]
struct Resource {
    pack_size: u64,
    offset: u64,
    unpack_size: u64,
    flags: u8,
}

impl Resource {
    fn is_metadata(&self) -> bool {
        self.flags & RES_METADATA != 0
    }
    fn is_compressed(&self) -> bool {
        self.flags & RES_COMPRESSED != 0
    }
    fn is_solid(&self) -> bool {
        self.flags & RES_SOLID != 0
    }
    fn is_empty(&self) -> bool {
        self.pack_size == 0 && self.unpack_size == 0
    }
}

#[derive(Debug, Clone)]
struct StreamInfo {
    res: Resource,
    part: u16,
    ref_count: u32,
    hash: [u8; 20],
}

#[derive(Debug, Clone)]
struct ParsedEntry {
    meta: EntryMetadata,
    stream: Option<usize>,
    reparse_tag: u32,
    /// Decoded symlink target bytes (also stored in `meta.link_target`).
    target_data: Option<Vec<u8>>,
}

struct Current {
    stream: Option<usize>,
    data: Option<Vec<u8>>,
    pos: usize,
}

/// WIM reader.  The metadata index is parsed eagerly in [`WimReader::new`];
/// file contents are decompressed into memory on first read of an entry.
pub struct WimReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    entries: Vec<ParsedEntry>,
    streams: Vec<StreamInfo>,
    method: WimMethod,
    chunk_bits: u32,
    part_number: u16,
    next_idx: usize,
    current: Option<Current>,
}

impl<R: Read + Seek> WimReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        inner.seek(SeekFrom::Start(0))?;
        let mut hdr = vec![0u8; 208];
        inner.read_exact(&mut hdr)?;
        if hdr[..8] != WIM_HEADER {
            return Err(Error::invalid_header("wim: bad signature"));
        }
        let header_size = rd32(&hdr, 8)?;
        let version = rd32(&hdr, 12)?;
        let flags = rd32(&hdr, 16)?;
        let chunk_size = rd32(&hdr, 20)?;
        // Header layout: new (1.13+ / solid) puts dwImageCount at 44 and the
        // three resource headers at 48/72/96; 1.11-1.12 puts them at 44/68/92.
        let (new_layout, base) = if version == VERSION_SOLID {
            (true, 48usize)
        } else if version < 0x10_900 {
            return Err(Error::invalid_header("wim: unsupported version"));
        } else if version < 0x10_B00 || (version == 0x10_B00 && header_size == 0x60) {
            return Err(Error::unsupported_format("wim: old version"));
        } else if version >= 0x10_D00 {
            (true, 48usize)
        } else {
            (false, 44usize)
        };
        if new_layout {
            if header_size < 0xD0 {
                return Err(Error::invalid_header("wim: header size"));
            }
        } else if header_size < 0x74 {
            return Err(Error::invalid_header("wim: header size"));
        }
        let part_number = rd16(&hdr, 40)?;
        let num_parts = rd16(&hdr, 42)?;
        if num_parts == 0 || part_number == 0 || part_number > num_parts {
            return Err(Error::invalid_header("wim: part number"));
        }
        if part_number != 1 {
            return Err(Error::unsupported_format("wim: spanned volume"));
        }
        let method = if flags & HEADER_COMPRESSION == 0 {
            WimMethod::Stored
        } else {
            match flags & METHOD_MASK {
                0x0002_0000 | 0x0020_0000 => WimMethod::Xpress, // 1<<17, 1<<21
                0x0004_0000 => WimMethod::Lzx,                  // 1<<18
                0x0008_0000 => WimMethod::Lzms,                 // 1<<19
                _ => return Err(Error::invalid_header("wim: compression method")),
            }
        };
        let chunk_bits = if chunk_size == 0 {
            15
        } else if chunk_size.is_power_of_two()
            && chunk_size >= 4096
            && chunk_size.trailing_zeros() <= 30
        {
            chunk_size.trailing_zeros()
        } else {
            return Err(Error::invalid_header("wim: chunk size"));
        };
        let offset_res = resource_at(&hdr, base)?;
        let boot_res = resource_at(&hdr, base + 48)?;
        if offset_res.is_empty() {
            return Err(Error::corrupted("wim: missing offset table"));
        }
        // ---- offset (lookup) table ----
        let table = read_resource_at(&mut inner, &offset_res, method, chunk_bits, None)?;
        if table.len() % STREAM_INFO_SIZE != 0 {
            return Err(Error::corrupted("wim: offset table size"));
        }
        let mut data_streams: Vec<StreamInfo> = Vec::new();
        let mut meta_streams: Vec<StreamInfo> = Vec::new();
        for chunk in table.chunks_exact(STREAM_INFO_SIZE) {
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&chunk[30..50]);
            let s = StreamInfo {
                res: resource_at(chunk, 0)?,
                part: rd16(chunk, 24)?,
                ref_count: rd32(chunk, 26)?,
                hash,
            };
            if s.res.is_metadata() {
                if s.ref_count == 0 {
                    continue; // deleted metadata stream (seen in some WIMs)
                }
                if s.ref_count > 1 {
                    return Err(Error::corrupted("wim: metadata refcount"));
                }
                if s.res.is_solid() {
                    return Err(Error::unsupported_format("wim: solid metadata"));
                }
                if s.part == 1 {
                    meta_streams.push(s);
                }
            } else {
                data_streams.push(s);
            }
        }
        drop(table);
        if meta_streams.is_empty() {
            // Fall back to the boot metadata resource in the header.
            if boot_res.is_empty() {
                return Err(Error::corrupted("wim: no metadata resource"));
            }
            meta_streams.push(StreamInfo {
                res: boot_res,
                part: 1,
                ref_count: 1,
                hash: [0u8; 20],
            });
        }
        let mut by_hash: HashMap<[u8; 20], usize> = HashMap::new();
        for (i, s) in data_streams.iter().enumerate() {
            if s.hash != [0u8; 20] {
                by_hash.entry(s.hash).or_insert(i);
            }
        }
        // ---- metadata resources -> flattened directory entries ----
        let multi = meta_streams.len() > 1;
        let mut entries: Vec<ParsedEntry> = Vec::new();
        for (i, ms) in meta_streams.iter().enumerate() {
            let meta_bytes =
                read_resource_at(&mut inner, &ms.res, method, chunk_bits, Some(&ms.hash))?;
            let prefix = if multi {
                format!("{}/", i + 1)
            } else {
                String::new()
            };
            let mut parser = ImageParser {
                data: &meta_bytes,
                streams: &data_streams,
                by_hash: &by_hash,
                method,
                entries: Vec::new(),
                visited: HashSet::new(),
            };
            parser.parse(&prefix)?;
            entries.extend(parser.entries);
        }
        // Best-effort symlink target decoding (never fail listing for it).
        for e in entries.iter_mut() {
            if e.meta.kind != EntryKind::Symlink {
                continue;
            }
            let Some(si) = e.stream else { continue };
            let s = data_streams[si].clone();
            if s.part != part_number {
                continue;
            }
            if let Ok(raw) = read_resource_at(&mut inner, &s.res, method, chunk_bits, Some(&s.hash))
            {
                if let Some(target) = decode_reparse_target(e.reparse_tag, &raw) {
                    e.meta.size = target.len() as u64;
                    e.target_data = Some(target.clone().into_bytes());
                    e.meta.link_target = Some(target);
                }
            }
        }
        let entry_count = entries.len() as u64;
        let total_size: u64 = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.meta.size));
        let compressed_size: u64 = entries.iter().map(|e| e.meta.compressed_size).sum();
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Wim,
                volume_count: num_parts as u32,
                entry_count,
                total_size,
                compressed_size,
                ..Default::default()
            },
            entries,
            streams: data_streams,
            method,
            chunk_bits,
            part_number,
            next_idx: 0,
            current: None,
        })
    }

    fn load_stream(&mut self, idx: usize) -> Result<Vec<u8>> {
        let s = self.streams[idx].clone();
        if s.part != self.part_number {
            return Err(Error::unsupported_format("wim: spanned stream"));
        }
        if s.res.is_solid() {
            return Err(Error::unsupported_format("wim: solid resource"));
        }
        read_resource_at(
            &mut self.inner,
            &s.res,
            self.method,
            self.chunk_bits,
            Some(&s.hash),
        )
    }
}

impl<R: Read + Seek> FormatReader for WimReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        let Some(e) = self.entries.get(self.next_idx).cloned() else {
            self.current = None;
            return Ok(None);
        };
        self.next_idx += 1;
        self.current = Some(Current {
            stream: e.stream,
            data: e.target_data.clone(),
            pos: 0,
        });
        Ok(Some(e.meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let need = match &self.current {
            None => return Ok(0),
            Some(c) => {
                if c.data.is_none() {
                    Some(c.stream)
                } else {
                    None
                }
            }
        };
        if let Some(pend) = need {
            let data = match pend {
                Some(si) => self.load_stream(si)?,
                None => Vec::new(),
            };
            if let Some(c) = &mut self.current {
                c.data = Some(data);
                c.pos = 0;
            }
        }
        let Some(c) = &mut self.current else {
            return Ok(0);
        };
        let Some(data) = &c.data else { return Ok(0) };
        let n = buf.len().min(data.len().saturating_sub(c.pos));
        buf[..n].copy_from_slice(&data[c.pos..c.pos + n]);
        c.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

// ---------------------------------------------------------------------------
// Little-endian field readers (bounds-checked -> corrupted)
// ---------------------------------------------------------------------------

fn rd16(d: &[u8], o: usize) -> Result<u16> {
    let b = d
        .get(o..o + 2)
        .ok_or_else(|| Error::corrupted("wim: truncated"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn rd32(d: &[u8], o: usize) -> Result<u32> {
    let b = d
        .get(o..o + 4)
        .ok_or_else(|| Error::corrupted("wim: truncated"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd64(d: &[u8], o: usize) -> Result<u64> {
    let b = d
        .get(o..o + 8)
        .ok_or_else(|| Error::corrupted("wim: truncated"))?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn resource_at(d: &[u8], o: usize) -> Result<Resource> {
    let v = rd64(d, o)?;
    Ok(Resource {
        pack_size: v & ((1u64 << 56) - 1),
        flags: (v >> 56) as u8,
        offset: rd64(d, o + 8)?,
        unpack_size: rd64(d, o + 16)?,
    })
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn sha1_of(data: &[u8]) -> [u8; 20] {
    crate::crypto::sha1(data)
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// FILETIME (100 ns ticks since 1601) -> Unix seconds.  0 stays "unknown".
fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    let s = (ft / 10_000_000) as i128 - 11_644_473_600;
    s.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn stream_unpack_size(s: &StreamInfo) -> u64 {
    if s.res.is_solid() {
        // Solid-small marker: unpack_size == 0 and pack_size is the real
        // size.  Solid-big is a container pseudo-stream; not referenced
        // by directory entries in practice.
        if s.res.unpack_size == 0 || s.res.unpack_size == (1u64 << 32) {
            s.res.pack_size
        } else {
            s.res.unpack_size
        }
    } else {
        s.res.unpack_size
    }
}

fn entry_method(s: &StreamInfo, hdr: WimMethod) -> CompressionMethod {
    if !s.res.is_compressed() {
        return CompressionMethod::Store;
    }
    match hdr {
        WimMethod::Stored => CompressionMethod::Store,
        WimMethod::Xpress => CompressionMethod::Lz77Huff,
        WimMethod::Lzx => CompressionMethod::Lz77Huff,
        WimMethod::Lzms => CompressionMethod::Lzma,
    }
}

fn resolve_stream(
    hash: [u8; 20],
    streams: &[StreamInfo],
    by_hash: &HashMap<[u8; 20], usize>,
    method: WimMethod,
) -> Result<(Option<usize>, u64, u64, CompressionMethod)> {
    if hash == [0u8; 20] {
        return Ok((None, 0, 0, CompressionMethod::Store));
    }
    let &si = by_hash
        .get(&hash)
        .ok_or_else(|| Error::corrupted("wim: stream not found"))?;
    let s = &streams[si];
    Ok((
        Some(si),
        stream_unpack_size(s),
        s.res.pack_size,
        entry_method(s, method),
    ))
}

// ---------------------------------------------------------------------------
// Metadata (security data + directory tree) parsing
// ---------------------------------------------------------------------------

struct ImageParser<'a> {
    data: &'a [u8],
    streams: &'a [StreamInfo],
    by_hash: &'a HashMap<[u8; 20], usize>,
    method: WimMethod,
    entries: Vec<ParsedEntry>,
    visited: HashSet<usize>,
}

impl<'a> ImageParser<'a> {
    fn parse(&mut self, prefix: &str) -> Result<()> {
        let data = self.data;
        if data.len() < 8 {
            return Err(Error::corrupted("wim: metadata too short"));
        }
        // Security data block (new layout): u32 total length, u32 count,
        // count * u64 descriptor lengths, then the descriptors.  Skipped.
        let total = rd32(data, 0)? as u64;
        let mut dir_start = 8usize;
        if total != 0 {
            if total < 8 || total > data.len() as u64 {
                return Err(Error::corrupted("wim: security block size"));
            }
            let num = rd32(data, 4)? as usize;
            if num > (((total - 8) >> 3) as usize) {
                return Err(Error::corrupted("wim: security entry count"));
            }
            let mut sum = 8u64 + num as u64 * 8;
            for i in 0..num {
                sum = sum
                    .checked_add(rd64(data, 8 + i * 8)?)
                    .ok_or_else(|| Error::corrupted("wim: security block overflow"))?;
                if sum > total {
                    return Err(Error::corrupted("wim: security block overflow"));
                }
            }
            dir_start = align8(sum as usize);
            if dir_start > data.len() {
                return Err(Error::corrupted("wim: security block overflow"));
            }
        }
        self.walk(dir_start, prefix, 0, true)
    }

    fn walk(&mut self, off: usize, parent: &str, depth: usize, is_root: bool) -> Result<()> {
        if depth > 256 {
            return Err(Error::corrupted("wim: directory depth"));
        }
        if !self.visited.insert(off) {
            return Err(Error::corrupted("wim: directory cycle"));
        }
        let data = self.data;
        let streams = self.streams;
        let by_hash = self.by_hash;
        let method = self.method;
        let mut pos = off;
        let mut first = true;
        loop {
            if pos > data.len() || data.len() - pos < 8 {
                return Err(Error::corrupted("wim: truncated directory"));
            }
            let rec_len64 = rd64(data, pos)?;
            if rec_len64 == 0 {
                break;
            }
            if rec_len64 < DIR_RECORD_SIZE as u64
                || rec_len64 % 8 != 0
                || rec_len64 > data.len() as u64
                || pos + rec_len64 as usize > data.len()
            {
                return Err(Error::corrupted("wim: directory entry length"));
            }
            let rec_len = rec_len64 as usize;
            let rec_end = pos + rec_len;
            let attrib = rd32(data, pos + 8)?;
            let subdir = rd64(data, pos + 16)? as usize;
            if subdir > data.len() {
                return Err(Error::corrupted("wim: subdirectory offset"));
            }
            let ctime = rd64(data, pos + 40)?;
            let atime = rd64(data, pos + 48)?;
            let mtime = rd64(data, pos + 56)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&data[pos + 64..pos + 84]);
            let tag = rd32(data, pos + 88)?;
            let nalt = rd16(data, pos + 96)? as usize;
            let short_len = rd16(data, pos + 98)? as usize;
            let file_len = rd16(data, pos + 100)? as usize;
            if file_len % 2 == 1 || short_len % 2 == 1 {
                return Err(Error::corrupted("wim: name length"));
            }
            let name_off = pos + DIR_RECORD_SIZE;
            if name_off + file_len > rec_end {
                return Err(Error::corrupted("wim: name overflow"));
            }
            let long_name = decode_utf16(&data[name_off..name_off + file_len])
                .trim_end_matches('\0')
                .to_string();
            // Long name is followed by a 2-byte NUL in most writers (but
            // not all); skip it only when actually present.
            let short_off = if file_len == 0 {
                name_off
            } else if name_off + file_len + 2 <= rec_end
                && rd16(data, name_off + file_len).unwrap_or(1) == 0
            {
                name_off + file_len + 2
            } else {
                name_off + file_len
            };
            if short_off + short_len > rec_end {
                return Err(Error::corrupted("wim: name overflow"));
            }
            let short_name = decode_utf16(&data[short_off..short_off + short_len])
                .trim_end_matches('\0')
                .to_string();
            let name_raw = if !long_name.is_empty() {
                long_name
            } else {
                short_name
            };
            let is_dir = attrib & 0x10 != 0;
            let is_reparse = attrib & 0x400 != 0;
            let dir_nonreparse = is_dir && !is_reparse;
            // Alternate stream records follow the main record.
            let mut apos = rec_end;
            let mut alts: Vec<(String, [u8; 20])> = Vec::new();
            for _ in 0..nalt {
                if apos > data.len() || data.len() - apos < ALT_STREAM_HEADER {
                    return Err(Error::corrupted("wim: truncated alt stream"));
                }
                let alen = rd64(data, apos)? as usize;
                if alen < ALT_STREAM_HEADER
                    || alen % 8 != 0
                    || alen > data.len()
                    || apos + alen > data.len()
                {
                    return Err(Error::corrupted("wim: alt stream length"));
                }
                let aname_len = rd16(data, apos + 36)? as usize;
                if aname_len % 2 == 1 || ALT_STREAM_HEADER + aname_len > alen {
                    return Err(Error::corrupted("wim: alt stream name"));
                }
                let mut ah = [0u8; 20];
                ah.copy_from_slice(&data[apos + 16..apos + 36]);
                let aname = decode_utf16(
                    &data[apos + ALT_STREAM_HEADER..apos + ALT_STREAM_HEADER + aname_len],
                )
                .trim_end_matches('\0')
                .to_string();
                alts.push((aname, ah));
                apos += alen;
            }
            let next_pos = apos;
            let empty_name = name_raw.is_empty() || name_raw == ".";
            let peek_zero = next_pos + 8 <= data.len() && rd64(data, next_pos).unwrap_or(1) == 0;
            // Dummy root directory (WIM 1.12+): single unnamed dir entry in
            // the root list; its children live at its subdirectory offset.
            if is_root && first && dir_nonreparse && empty_name && peek_zero {
                let mut child = subdir;
                if child == 0 {
                    let cand = next_pos + 8;
                    if cand < data.len() {
                        child = cand;
                    }
                }
                if child != 0 && child < data.len() {
                    self.walk(child, parent, depth + 1, false)?;
                }
                first = false;
                pos = next_pos;
                continue;
            }
            first = false;
            if !empty_name {
                // An unnamed alt stream supplies the main stream hash when
                // the main entry hash is empty (common for reparse points).
                let mut eff_hash = hash;
                if !dir_nonreparse && eff_hash == [0u8; 20] {
                    for (an, ah) in &alts {
                        if an.is_empty() && *ah != [0u8; 20] {
                            eff_hash = *ah;
                            break;
                        }
                    }
                }
                let (stream_idx, size, comp, emethod) = if dir_nonreparse {
                    (None, 0, 0, CompressionMethod::Store)
                } else {
                    resolve_stream(eff_hash, streams, by_hash, method)?
                };
                let full = format!("{}{}", parent, name_raw.replace('/', "_"));
                let times = FileTimes {
                    mtime: filetime_to_unix(mtime),
                    atime: filetime_to_unix(atime),
                    ctime: filetime_to_unix(ctime),
                };
                let mut meta = if is_reparse {
                    let mut m = EntryMetadata::symlink(full.clone(), "");
                    m.link_target = None;
                    m
                } else if is_dir {
                    EntryMetadata::directory(full.clone())
                } else {
                    EntryMetadata::file(full.clone())
                };
                meta.size = if dir_nonreparse { 0 } else { size };
                meta.compressed_size = comp;
                meta.method = emethod;
                meta.times = times;
                self.entries.push(ParsedEntry {
                    meta,
                    stream: stream_idx,
                    reparse_tag: if is_reparse { tag } else { 0 },
                    target_data: None,
                });
                // Named alternate streams are exposed as `path:stream`.
                for (an, ah) in &alts {
                    if an.is_empty() {
                        continue;
                    }
                    let (asi, asize, acomp, amethod) =
                        resolve_stream(*ah, streams, by_hash, method)?;
                    let mut am = EntryMetadata::file(format!("{}:{}", full, an.replace('/', "_")));
                    am.size = asize;
                    am.compressed_size = acomp;
                    am.method = amethod;
                    am.times = times;
                    self.entries.push(ParsedEntry {
                        meta: am,
                        stream: asi,
                        reparse_tag: 0,
                        target_data: None,
                    });
                }
                if dir_nonreparse && subdir != 0 {
                    self.walk(subdir, &format!("{full}/"), depth + 1, false)?;
                }
            } else if dir_nonreparse && subdir != 0 {
                // Unnamed entry: keep its children at the same path level.
                self.walk(subdir, parent, depth + 1, false)?;
            }
            pos = next_pos;
        }
        Ok(())
    }
}

/// Best-effort decode of an NTFS symlink/junction reparse blob (the form
/// stored in a WIM resource: the reparse buffer without its 8-byte
/// tag/length header; a leading header is also tolerated).
fn decode_reparse_target(tag: u32, buf: &[u8]) -> Option<String> {
    if tag != 0xA000_000C && tag != 0xA000_0003 {
        return None;
    }
    for base in [0usize, 8] {
        if buf.len() < base + 12 {
            continue;
        }
        let print_off = u16::from_le_bytes([buf[base + 4], buf[base + 5]]) as usize;
        let print_len = u16::from_le_bytes([buf[base + 6], buf[base + 7]]) as usize;
        let start = base + 12 + print_off;
        let end = start + print_len;
        if print_len == 0 || end > buf.len() {
            continue;
        }
        let s = decode_utf16(&buf[start..end]);
        let s = s.trim_end_matches('\0');
        if s.is_empty() {
            continue;
        }
        let s = s
            .strip_prefix("\\??\\UNC\\")
            .map(|r| format!("\\\\{r}"))
            .or_else(|| s.strip_prefix("\\??\\").map(str::to_string))
            .unwrap_or_else(|| s.to_string());
        return Some(s);
    }
    None
}

// ---------------------------------------------------------------------------
// LZMS chunk decompression (MS-XCA / wimlib-compatible algorithm)
// ---------------------------------------------------------------------------

include!("lzms_tables.rs");

// LZMS 앞으로 읽는 범위 디코더입니다.
struct LzmsRangeDecoder<'a> {
    data: &'a [u8],
    next: usize,
    range: u32,
    code: u32,
}

impl<'a> LzmsRangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let code = ((u16::from_le_bytes([data[0], data[1]]) as u32) << 16)
            | u16::from_le_bytes([data[2], data[3]]) as u32;
        Self {
            data,
            next: 4,
            range: 0xFFFF_FFFF,
            code,
        }
    }

    fn decode_bit(&mut self, state: &mut u32, num_states: u32, probs: &mut [LzmsProbEntry]) -> u32 {
        let entry_idx = *state as usize;
        *state = (*state << 1) & (num_states - 1);
        let prob = lzms_get_probability(&probs[entry_idx]);
        if self.range & 0xFFFF_0000 == 0 {
            self.range <<= 16;
            self.code <<= 16;
            if self.next + 1 < self.data.len() {
                self.code |=
                    u16::from_le_bytes([self.data[self.next], self.data[self.next + 1]]) as u32;
                self.next += 2;
            }
        }
        let bound = (self.range >> 6) * prob;
        if self.code < bound {
            self.range = bound;
            lzms_update_probability(&mut probs[entry_idx], 0);
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            lzms_update_probability(&mut probs[entry_idx], 1);
            *state |= 1;
            1
        }
    }
}

// 뒤로 읽는 LZMS 비트 입력입니다.
struct LzmsBackBits<'a> {
    data: &'a [u8],
    next: usize,
    bitbuf: u64,
    bitsleft: u32,
}

impl<'a> LzmsBackBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            next: data.len(),
            bitbuf: 0,
            bitsleft: 0,
        }
    }

    fn ensure(&mut self, num_bits: u32) {
        if self.bitsleft >= num_bits {
            return;
        }
        let avail = 64 - self.bitsleft;
        if self.next >= 2 {
            self.next -= 2;
            let v = u16::from_le_bytes([self.data[self.next], self.data[self.next + 1]]);
            self.bitbuf |= (v as u64) << (avail - 16);
        }
        if self.next >= 2 {
            self.next -= 2;
            let v = u16::from_le_bytes([self.data[self.next], self.data[self.next + 1]]);
            self.bitbuf |= (v as u64) << (avail - 32);
        }
        self.bitsleft += 32;
    }

    fn peek_bits(&self, num_bits: u32) -> u32 {
        if num_bits == 0 {
            return 0;
        }
        (self.bitbuf >> (64 - num_bits)) as u32
    }

    fn read_bits(&mut self, num_bits: u32) -> u32 {
        self.ensure(num_bits);
        let value = self.peek_bits(num_bits);
        self.bitbuf <<= num_bits;
        self.bitsleft -= num_bits;
        value
    }
}

// LZMS 확률 항목 하나입니다.
#[derive(Clone, Copy)]
struct LzmsProbEntry {
    num_zero: u32,
    recent: u64,
}

fn lzms_get_probability(entry: &LzmsProbEntry) -> u32 {
    let mut prob = entry.num_zero;
    prob = prob.wrapping_add(prob.wrapping_sub(1) >> 31);
    prob -= prob >> 6;
    prob
}

fn lzms_update_probability(entry: &mut LzmsProbEntry, bit: u32) {
    let delta = ((entry.recent >> 63) as i64) - bit as i64;
    entry.num_zero = (entry.num_zero as i64 + delta) as u32;
    entry.recent = (entry.recent << 1) | bit as u64;
}

fn lzms_prob_entries(count: usize) -> Vec<LzmsProbEntry> {
    vec![
        LzmsProbEntry {
            num_zero: 48,
            recent: 0x5555_5555
        };
        count
    ]
}

// 길이만으로 만든 정규 허프만 표입니다.
struct LzmsCanonical {
    counts: [u32; 16],
    symbols: Vec<u16>,
    max_len: u32,
}

impl LzmsCanonical {
    fn build(lens: &[u8]) -> Self {
        let mut counts = [0u32; 16];
        for &l in lens {
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offs = [0usize; 17];
        for len in 1..16 {
            offs[len + 1] = offs[len] + counts[len] as usize;
        }
        let mut symbols = vec![0u16; offs[16]];
        let mut next = offs;
        for (sym, &l) in lens.iter().enumerate() {
            if l > 0 {
                symbols[next[l as usize]] = sym as u16;
                next[l as usize] += 1;
            }
        }
        let max_len = (1..16).rev().find(|&l| counts[l] > 0).unwrap_or(1) as u32;
        Self {
            counts,
            symbols,
            max_len,
        }
    }

    fn decode(&self, br: &mut LzmsBackBits) -> Result<usize> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | br.read_bits(1) as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                let i = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(i)
                    .map(|&s| s as usize)
                    .ok_or_else(|| Error::corrupted("wim: bad lzms code"));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(Error::corrupted("wim: bad lzms code"))
    }
}

// 빈도에서 코드 길이를 만듭니다. 정렬과 트리 구성은 wimlib 규칙을 따릅니다.
fn lzms_make_lengths(freqs: &[u32]) -> Result<Vec<u8>> {
    const SYMBOL_MASK: u32 = (1 << 10) - 1;
    const FREQ_MASK: u32 = !SYMBOL_MASK;
    let num_syms = freqs.len();
    let mut lens = vec![0u8; num_syms];
    let mut packed: Vec<u32> = freqs
        .iter()
        .enumerate()
        .filter(|&(_, &f)| f > 0)
        .map(|(sym, &f)| (f << 10) | sym as u32)
        .collect();
    packed.sort_unstable();
    let num_used = packed.len();
    if num_used == 0 {
        return Ok(lens);
    }
    if num_used == 1 {
        let sym = (packed[0] & SYMBOL_MASK) as usize;
        let other = if sym == 0 { 1 } else { 0 };
        if other >= num_syms {
            return Err(Error::corrupted("wim: bad lzms alphabet"));
        }
        lens[0] = 1;
        lens[other] = 1;
        return Ok(lens);
    }

    let last_idx = num_used - 1;
    let mut i = 0usize;
    let mut b = 0usize;
    let mut e = 0usize;
    loop {
        let new_freq =
            if i < last_idx && (b == e || (packed[i + 1] & FREQ_MASK) <= (packed[b] & FREQ_MASK)) {
                let f = (packed[i] & FREQ_MASK) + (packed[i + 1] & FREQ_MASK);
                i += 2;
                f
            } else if b + 2 <= e
                && (i > last_idx || (packed[b + 1] & FREQ_MASK) < (packed[i] & FREQ_MASK))
            {
                let f = (packed[b] & FREQ_MASK) + (packed[b + 1] & FREQ_MASK);
                packed[b] = ((e as u32) << 10) | (packed[b] & SYMBOL_MASK);
                packed[b + 1] = ((e as u32) << 10) | (packed[b + 1] & SYMBOL_MASK);
                b += 2;
                f
            } else {
                let f = (packed[i] & FREQ_MASK) + (packed[b] & FREQ_MASK);
                packed[b] = ((e as u32) << 10) | (packed[b] & SYMBOL_MASK);
                i += 1;
                b += 1;
                f
            };
        packed[e] = new_freq | (packed[e] & SYMBOL_MASK);
        e += 1;
        if e >= last_idx {
            break;
        }
    }

    let root_idx = num_used - 2;
    let mut len_counts = [0u32; 16];
    len_counts[1] = 2;
    packed[root_idx] &= SYMBOL_MASK;
    for node in (0..root_idx).rev() {
        let parent = (packed[node] >> 10) as usize;
        let parent_depth = packed[parent] >> 10;
        let depth = parent_depth + 1;
        packed[node] = (packed[node] & SYMBOL_MASK) | (depth << 10);
        let mut len = depth as usize;
        if len >= 15 {
            len = 15;
            loop {
                len -= 1;
                if len_counts[len] > 0 {
                    break;
                }
            }
        }
        len_counts[len] -= 1;
        len_counts[len + 1] += 2;
    }

    let mut idx = 0usize;
    for len in (1..=15usize).rev() {
        for _ in 0..len_counts[len] {
            if idx >= packed.len() {
                return Err(Error::corrupted("wim: bad lzms lengths"));
            }
            let sym = (packed[idx] & SYMBOL_MASK) as usize;
            if sym >= num_syms {
                return Err(Error::corrupted("wim: bad lzms symbol"));
            }
            lens[sym] = len as u8;
            idx += 1;
        }
    }
    Ok(lens)
}

// 적응형 허프만 코드 하나입니다.
struct LzmsHuff {
    freqs: Vec<u32>,
    until_rebuild: usize,
    rebuild_freq: usize,
    table: LzmsCanonical,
}

impl LzmsHuff {
    fn new(num_syms: usize, rebuild_freq: usize) -> Result<Self> {
        let freqs = vec![1u32; num_syms];
        let table = LzmsCanonical::build(&lzms_make_lengths(&freqs)?);
        Ok(Self {
            freqs,
            until_rebuild: rebuild_freq,
            rebuild_freq,
            table,
        })
    }

    fn decode_symbol(&mut self, br: &mut LzmsBackBits) -> Result<usize> {
        let symbol = self.table.decode(br)?;
        if symbol >= self.freqs.len() {
            return Err(Error::corrupted("wim: lzms symbol out of range"));
        }
        self.freqs[symbol] += 1;
        self.until_rebuild -= 1;
        if self.until_rebuild == 0 {
            self.table = LzmsCanonical::build(&lzms_make_lengths(&self.freqs)?);
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
            self.until_rebuild = self.rebuild_freq;
        }
        Ok(symbol)
    }
}

fn lzms_num_offset_slots(uncompressed_size: usize) -> usize {
    if uncompressed_size < 2 {
        return 0;
    }
    let value = (uncompressed_size - 1) as u32;
    let slot = LZMS_OFFSET_SLOT_BASE.partition_point(|&b| b <= value) - 1;
    1 + slot
}

fn lzms_x86_filter(data: &mut [u8]) {
    if data.len() <= 17 {
        return;
    }
    let mut usages = vec![-65536i32; 65536];
    let mut last_x86_pos: i32 = -1024;
    let tail = data.len() - 16;
    let mut p = 1usize;
    while p < tail {
        let start =
            match (p..tail).find(|&i| matches!(data[i], 0x48 | 0x4C | 0xE8 | 0xE9 | 0xF0 | 0xFF)) {
                Some(s) => s,
                None => break,
            };
        p = start;
        let b0 = data[p];
        let mut opcode_nbytes: Option<usize> = None;
        let mut max_trans_offset: i32 = 1023;
        if b0 >= 0xF0 {
            if b0 & 0x0F != 0 {
                if data[p + 1] == 0x15 {
                    opcode_nbytes = Some(2);
                }
            } else if data[p + 1] == 0x83 && data[p + 2] == 0x05 {
                opcode_nbytes = Some(3);
            }
        } else if b0 <= 0x4C {
            if (data[p + 2] & 0x07) == 0x05
                && (data[p + 1] == 0x8D
                    || (data[p + 1] == 0x8B && (b0 & 0x04) == 0 && (data[p + 2] & 0xF0) == 0))
            {
                opcode_nbytes = Some(3);
            }
        } else if b0 & 0x01 != 0 {
            p += 4;
            continue;
        } else {
            opcode_nbytes = Some(1);
            max_trans_offset >>= 1;
        }
        let Some(opcode_nbytes) = opcode_nbytes else {
            p += 1;
            continue;
        };
        let i = p as i32;
        let addr_pos = p + opcode_nbytes;
        if i - last_x86_pos <= max_trans_offset {
            let n = u32::from_le_bytes(data[addr_pos..addr_pos + 4].try_into().unwrap());
            data[addr_pos..addr_pos + 4].copy_from_slice(&n.wrapping_sub(i as u32).to_le_bytes());
        }
        let target16 = (i + u16::from_le_bytes([data[addr_pos], data[addr_pos + 1]]) as i32) as u16;
        let i2 = i + opcode_nbytes as i32 + 3;
        if i2 - usages[target16 as usize] <= 65535 {
            last_x86_pos = i2;
        }
        usages[target16 as usize] = i2;
        p = addr_pos + 4;
    }
}

fn decode_lzms_chunk(input: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if input.len() % 2 != 0 || input.len() < 4 {
        return Err(Error::corrupted("wim: bad lzms chunk size"));
    }
    if out_len == 0 {
        return Ok(Vec::new());
    }
    let num_offset_slots = lzms_num_offset_slots(out_len);
    let mut rd = LzmsRangeDecoder::new(input);
    let mut is = LzmsBackBits::new(input);
    let mut literal_huff = LzmsHuff::new(256, 1024)?;
    let mut lz_offset_huff = LzmsHuff::new(num_offset_slots, 1024)?;
    let mut length_huff = LzmsHuff::new(54, 512)?;
    let mut delta_offset_huff = LzmsHuff::new(num_offset_slots, 1024)?;
    let mut delta_power_huff = LzmsHuff::new(8, 512)?;
    let mut probs_main = lzms_prob_entries(16);
    let mut probs_match = lzms_prob_entries(32);
    let mut probs_lz = lzms_prob_entries(64);
    let mut probs_delta = lzms_prob_entries(64);
    let mut probs_lz_rep: [Vec<LzmsProbEntry>; 2] = [lzms_prob_entries(64), lzms_prob_entries(64)];
    let mut probs_delta_rep: [Vec<LzmsProbEntry>; 2] =
        [lzms_prob_entries(64), lzms_prob_entries(64)];
    let (mut main_state, mut match_state, mut lz_state, mut delta_state) = (0u32, 0u32, 0u32, 0u32);
    let (mut lz_rep0, mut lz_rep1) = (0u32, 0u32);
    let (mut delta_rep0, mut delta_rep1) = (0u32, 0u32);
    let mut recent_lz: [u32; 4] = [1, 2, 3, 4];
    let mut recent_delta: [u64; 4] = [1, 2, 3, 4];
    let mut prev_item_type: u32 = 0;
    let mut out: Vec<u8> = Vec::new();

    while out.len() < out_len {
        if rd.decode_bit(&mut main_state, 16, &mut probs_main) == 0 {
            let byte = literal_huff.decode_symbol(&mut is)? as u8;
            out.push(byte);
            prev_item_type = 0;
            continue;
        }
        if rd.decode_bit(&mut match_state, 32, &mut probs_match) == 0 {
            let offset: u32 = if rd.decode_bit(&mut lz_state, 64, &mut probs_lz) == 0 {
                let slot = lz_offset_huff.decode_symbol(&mut is)?;
                let off =
                    LZMS_OFFSET_SLOT_BASE[slot] + is.read_bits(LZMS_EXTRA_OFFSET_BITS[slot] as u32);
                recent_lz[3] = recent_lz[2];
                recent_lz[2] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
                off
            } else if rd.decode_bit(&mut lz_rep0, 64, &mut probs_lz_rep[0]) == 0 {
                let idx = (prev_item_type & 1) as usize;
                let off = recent_lz[idx];
                recent_lz[idx] = recent_lz[0];
                off
            } else if rd.decode_bit(&mut lz_rep1, 64, &mut probs_lz_rep[1]) == 0 {
                let idx = 1 + (prev_item_type & 1) as usize;
                let off = recent_lz[idx];
                recent_lz[idx] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
                off
            } else {
                let idx = 2 + (prev_item_type & 1) as usize;
                let off = recent_lz[idx];
                recent_lz[idx] = recent_lz[2];
                recent_lz[2] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
                off
            };
            recent_lz[0] = offset;
            prev_item_type = 1;
            let length_slot = length_huff.decode_symbol(&mut is)?;
            let length = (LZMS_LENGTH_SLOT_BASE[length_slot]
                + is.read_bits(LZMS_EXTRA_LENGTH_BITS[length_slot] as u32))
                as usize;
            if offset == 0 || offset as usize > out.len() || length > out_len - out.len() {
                return Err(Error::corrupted("wim: bad lzms match"));
            }
            for _ in 0..length {
                let b = out[out.len() - offset as usize];
                out.push(b);
            }
        } else {
            let pair: u64 = if rd.decode_bit(&mut delta_state, 64, &mut probs_delta) == 0 {
                let power = delta_power_huff.decode_symbol(&mut is)? as u64;
                let slot = delta_offset_huff.decode_symbol(&mut is)?;
                let raw =
                    LZMS_OFFSET_SLOT_BASE[slot] + is.read_bits(LZMS_EXTRA_OFFSET_BITS[slot] as u32);
                let pair = (power << 32) | raw as u64;
                recent_delta[3] = recent_delta[2];
                recent_delta[2] = recent_delta[1];
                recent_delta[1] = recent_delta[0];
                pair
            } else if rd.decode_bit(&mut delta_rep0, 64, &mut probs_delta_rep[0]) == 0 {
                let idx = (prev_item_type >> 1) as usize;
                let pair = recent_delta[idx];
                recent_delta[idx] = recent_delta[0];
                pair
            } else if rd.decode_bit(&mut delta_rep1, 64, &mut probs_delta_rep[1]) == 0 {
                let idx = 1 + (prev_item_type >> 1) as usize;
                let pair = recent_delta[idx];
                recent_delta[idx] = recent_delta[1];
                recent_delta[1] = recent_delta[0];
                pair
            } else {
                let idx = 2 + (prev_item_type >> 1) as usize;
                let pair = recent_delta[idx];
                recent_delta[idx] = recent_delta[2];
                recent_delta[2] = recent_delta[1];
                recent_delta[1] = recent_delta[0];
                pair
            };
            recent_delta[0] = pair;
            prev_item_type = 2;
            let power = (pair >> 32) as u32;
            let raw_offset = pair as u32;
            let length_slot = length_huff.decode_symbol(&mut is)?;
            let length = (LZMS_LENGTH_SLOT_BASE[length_slot]
                + is.read_bits(LZMS_EXTRA_LENGTH_BITS[length_slot] as u32))
                as usize;
            if power >= 32 {
                return Err(Error::corrupted("wim: bad lzms delta power"));
            }
            let span = 1usize << power;
            let offset64 = (raw_offset as u64) << power;
            if offset64 > u32::MAX as u64 {
                return Err(Error::corrupted("wim: lzms delta overflow"));
            }
            let offset = offset64 as usize;
            if offset + span > out.len() || length > out_len - out.len() {
                return Err(Error::corrupted("wim: bad lzms delta match"));
            }
            for _ in 0..length {
                let idx = out.len() - offset;
                let b = out[idx]
                    .wrapping_add(out[out.len() - span])
                    .wrapping_sub(out[idx - span]);
                out.push(b);
            }
        }
    }

    lzms_x86_filter(&mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Resource decompression (stored / chunked XPRESS, LZX and LZMS)
// ---------------------------------------------------------------------------

fn read_at<R: Read + Seek>(inner: &mut R, offset: u64, len: u64) -> Result<Vec<u8>> {
    let lenz = usize::try_from(len).map_err(|_| Error::corrupted("wim: resource too large"))?;
    let mut v: Vec<u8> = Vec::new();
    v.try_reserve_exact(lenz)
        .map_err(|_| Error::corrupted("wim: allocation"))?;
    v.resize(lenz, 0);
    inner.seek(SeekFrom::Start(offset))?;
    inner.read_exact(&mut v)?;
    Ok(v)
}

fn read_resource_at<R: Read + Seek>(
    inner: &mut R,
    res: &Resource,
    method: WimMethod,
    chunk_bits: u32,
    hash: Option<&[u8; 20]>,
) -> Result<Vec<u8>> {
    if res.is_solid() {
        return Err(Error::unsupported_format("wim: solid resource"));
    }
    if res.unpack_size == 0 {
        return if res.pack_size == 0 {
            Ok(Vec::new())
        } else {
            Err(Error::corrupted("wim: resource size"))
        };
    }
    let out = if !res.is_compressed() {
        if res.pack_size != res.unpack_size {
            return Err(Error::corrupted("wim: stored resource size"));
        }
        read_at(inner, res.offset, res.pack_size)?
    } else if method == WimMethod::Stored {
        return Err(Error::corrupted("wim: compressed resource without method"));
    } else {
        if !(1..=30).contains(&chunk_bits) {
            return Err(Error::corrupted("wim: chunk size"));
        }
        let chunk_sz = 1u64 << chunk_bits;
        let unpack = res.unpack_size;
        let nchunks = unpack.div_ceil(chunk_sz);
        let entry_size: u64 = if unpack < (1u64 << 32) { 4 } else { 8 };
        let table_size = (nchunks - 1) * entry_size;
        if table_size > res.pack_size {
            return Err(Error::corrupted("wim: chunk table size"));
        }
        let packed = read_at(inner, res.offset, res.pack_size)?;
        let data_end = res.pack_size - table_size;
        let mut cum: Vec<u64> = Vec::new();
        cum.try_reserve_exact((nchunks - 1) as usize)
            .map_err(|_| Error::corrupted("wim: allocation"))?;
        let mut prev = 0u64;
        for i in 0..(nchunks - 1) {
            let o = (i * entry_size) as usize;
            let v = if entry_size == 4 {
                u32::from_le_bytes([packed[o], packed[o + 1], packed[o + 2], packed[o + 3]]) as u64
            } else {
                rd64(&packed, o)?
            };
            if v < prev || v > data_end {
                return Err(Error::corrupted("wim: chunk table entry"));
            }
            prev = v;
            cum.push(v);
        }
        let unpack_z =
            usize::try_from(unpack).map_err(|_| Error::corrupted("wim: resource too large"))?;
        let mut outv: Vec<u8> = Vec::new();
        outv.try_reserve_exact(unpack_z)
            .map_err(|_| Error::corrupted("wim: allocation"))?;
        let mut prev = 0u64;
        for ci in 0..nchunks {
            let end = if ci < nchunks - 1 {
                cum[ci as usize]
            } else {
                data_end
            };
            if end < prev {
                return Err(Error::corrupted("wim: chunk table entry"));
            }
            let inchunk = &packed[(table_size + prev) as usize..(table_size + end) as usize];
            let remaining = unpack - outv.len() as u64;
            let out_len = remaining.min(chunk_sz) as usize;
            if inchunk.len() == out_len {
                outv.extend_from_slice(inchunk);
            } else {
                match method {
                    WimMethod::Xpress => {
                        let dec = xpress_decompress_chunk(inchunk, out_len)?;
                        outv.extend_from_slice(&dec);
                    }
                    WimMethod::Lzx => {
                        let dec = lzx_decompress_chunk_wim(inchunk, out_len, chunk_bits)?;
                        outv.extend_from_slice(&dec);
                    }
                    WimMethod::Lzms => {
                        let dec = decode_lzms_chunk(inchunk, out_len)?;
                        outv.extend_from_slice(&dec);
                    }
                    WimMethod::Stored => return Err(Error::corrupted("wim: compressed resource")),
                }
            }
            prev = end;
        }
        outv
    };
    if let Some(h) = hash {
        if *h != [0u8; 20] && sha1_of(&out) != *h {
            return Err(Error::corrupted("wim: resource hash mismatch"));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// XPRESS Huffman chunk decompression (MS-XCA), ported from the 7-Zip
// XpressDecoder register logic so the extra-length byte interleave and
// the 16-bit-word bit order match real encoders exactly.
// ---------------------------------------------------------------------------

struct Huff {
    counts: [u32; 16],
    first_code: [u32; 16],
    first_idx: [usize; 16],
    order: Vec<u16>,
}

impl Huff {
    fn build(lens: &[u8; 512]) -> Option<Self> {
        let mut counts = [0u32; 16];
        for &l in lens.iter() {
            counts[l as usize] += 1;
        }
        // Reject oversubscribed codes; incomplete codes are tolerated.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return None;
            }
        }
        let mut first_code = [0u32; 16];
        let mut first_idx = [0usize; 16];
        let mut code = 0u32;
        let mut idx = 0usize;
        for len in 1..16 {
            first_code[len] = code;
            first_idx[len] = idx;
            idx += counts[len] as usize;
            code = (code + counts[len]) << 1;
        }
        let mut order = Vec::with_capacity(idx);
        for len in 1..16u8 {
            for sym in 0..512u16 {
                if lens[sym as usize] == len {
                    order.push(sym);
                }
            }
        }
        Some(Self {
            counts,
            first_code,
            first_idx,
            order,
        })
    }

    fn decode(&self, value: u32) -> Option<(u16, u32)> {
        let mut code: u32 = 0;
        for len in 1..16u32 {
            code = (code << 1) | ((value >> (32 - len)) & 1);
            let cnt = self.counts[len as usize];
            if cnt > 0
                && code >= self.first_code[len as usize]
                && code < self.first_code[len as usize] + cnt
            {
                let sym = self.order[self.first_idx[len as usize]
                    + (code - self.first_code[len as usize]) as usize];
                return Some((sym, len));
            }
        }
        None
    }
}

fn xpress_decompress_chunk(input: &[u8], out_size: usize) -> Result<Vec<u8>> {
    const NUM_SYMS: usize = 512;
    if input.len() < NUM_SYMS / 2 + 4 {
        return Err(Error::codec("xpress", "chunk too short"));
    }
    let mut lens = [0u8; NUM_SYMS];
    for i in 0..NUM_SYMS / 2 {
        let b = input[i];
        lens[i * 2] = b & 0xF;
        lens[i * 2 + 1] = b >> 4;
    }
    let huff =
        Huff::build(&lens).ok_or_else(|| Error::codec("xpress", "bad huffman code lengths"))?;
    let get16 = |p: usize| -> u32 { u16::from_le_bytes([input[p], input[p + 1]]) as u32 };
    let lim = input.len() - 1;
    let mut pos = NUM_SYMS / 2 + 4;
    let mut value: u32 = (get16(NUM_SYMS / 2) << 16) | get16(NUM_SYMS / 2 + 2);
    let mut bitpos: u32 = 0;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(out_size)
        .map_err(|_| Error::codec("xpress", "allocation"))?;
    // Refill the 32-bit register with the next 16-bit word.  At end of
    // input the missing word reads as zero (7-Zip decodes from a buffer
    // padded past the chunk; some encoders only pad the bit stream to a
    // 16-bit boundary).  Genuinely truncated chunks still fail later via
    // the end-marker / overrun checks.
    macro_rules! normalize {
        () => {
            if bitpos > 16 {
                bitpos -= 16;
                let word = if pos + 1 < input.len() {
                    get16(pos)
                } else if pos < input.len() {
                    input[pos] as u32
                } else {
                    0
                };
                value |= word << bitpos;
                pos = (pos + 2).min(input.len());
            }
        };
    }
    let mut guard = 0usize;
    loop {
        guard += 1;
        if guard > out_size + 2 {
            return Err(Error::codec("xpress", "chunk overrun"));
        }
        let (sym, bits) = huff
            .decode(value)
            .ok_or_else(|| Error::codec("xpress", "invalid huffman code"))?;
        value <<= bits;
        bitpos += bits;
        if out.len() >= out_size {
            return if sym == 256 {
                Ok(out)
            } else {
                Err(Error::codec("xpress", "missing end marker"))
            };
        }
        normalize!();
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let dist_bits = (sym as u32 - 256) >> 4;
        let mut len = (sym as u32 & 0xF) as usize;
        if len == 15 {
            if pos > lim {
                return Err(Error::codec("xpress", "unexpected end of chunk"));
            }
            let b = input[pos] as usize;
            pos += 1;
            if b == 0xFF {
                if pos >= lim {
                    return Err(Error::codec("xpress", "unexpected end of chunk"));
                }
                len = get16(pos) as usize;
                pos += 2;
            } else {
                len = b + 15;
            }
        }
        len += 3;
        if len > out_size - out.len() {
            return Err(Error::codec("xpress", "match overruns chunk"));
        }
        if dist_bits == 0 {
            let byte = *out
                .last()
                .ok_or_else(|| Error::codec("xpress", "match with empty history"))?;
            for _ in 0..len {
                out.push(byte);
            }
        } else {
            let d = (value >> (32 - dist_bits)) + (1u32 << dist_bits);
            value <<= dist_bits;
            bitpos += dist_bits;
            normalize!();
            if d as usize > out.len() {
                return Err(Error::codec("xpress", "match offset too far"));
            }
            let from = out.len() - d as usize;
            for k in 0..len {
                let byte = out[from + k];
                out.push(byte);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// WIM LZX chunks via the CAB `lzxd` decoder.
//
// WIM LZX differs from CAB LZX in the stream header: there is no
// leading Intel-E8 flag/size field (WIM always uses E8 preprocessing
// with translation size 12,000,000), and each block header carries a
// 1-bit "is this a full 32 KiB block" flag instead of an explicit
// 24-bit size (7-Zip `LzxDecoder` WIM mode).  Blocks are written one
// per chunk, so rewriting that first block header into CAB form (E8
// flag + size, 3-bit block type, 24-bit size, payload verbatim) lets
// a fresh `lzxd` decoder decode the chunk.  Output is always verified
// against the stream SHA-1 by the caller, so a chunk layout this
// transform does not handle surfaces as an error, never wrong data.
// ---------------------------------------------------------------------------

fn lzx_window(chunk_bits: u32) -> Result<u32> {
    match chunk_bits {
        15..=21 => Ok(chunk_bits),
        _ => Err(Error::unsupported_format("wim: LZX chunk size")),
    }
}

fn lzx_decompress_chunk_wim(input: &[u8], out_len: usize, chunk_bits: u32) -> Result<Vec<u8>> {
    let window = lzx_window(chunk_bits)?;
    // Unpack to a plain bit vector (16-bit LE words, MSB first).
    let mut bits: Vec<bool> = Vec::with_capacity(input.len() * 8);
    for pair in input.chunks(2) {
        let lo = pair[0] as u32;
        let hi = if pair.len() > 1 { pair[1] as u32 } else { 0 };
        let word = lo | (hi << 8);
        for i in (0..16).rev() {
            bits.push((word >> i) & 1 == 1);
        }
    }
    let get = |from: usize, n: usize, bits: &[bool]| -> u32 {
        let mut v = 0u32;
        for i in 0..n {
            v = (v << 1) | (bits.get(from + i).copied().unwrap_or(false) as u32);
        }
        v
    };
    if bits.len() < 4 {
        return Err(Error::codec("lzx", "chunk too short"));
    }
    let block_type = get(0, 3, &bits);
    if !(1..=3).contains(&block_type) {
        return Err(Error::codec("lzx", "bad block type"));
    }
    let (block_size, header_len) = if get(3, 1, &bits) == 1 {
        (32768u32, 4usize)
    } else if chunk_bits >= 16 {
        ((get(4, 16, &bits) << 8) | get(20, 8, &bits), 28usize)
    } else {
        (get(4, 16, &bits), 20usize)
    };
    if block_size == 0 {
        return Err(Error::codec("lzx", "bad block size"));
    }
    // CAB form: E8 flag set with the fixed WIM translation size
    // (12,000,000, per 7-Zip's WIM-mode LZX decoder), block type,
    // 24-bit size, payload verbatim.
    let mut out_bits: Vec<bool> = Vec::with_capacity(bits.len() + 24);
    out_bits.push(true);
    for i in (0..32).rev() {
        out_bits.push((12_000_000u32 >> i) & 1 == 1);
    }
    out_bits.extend_from_slice(&bits[0..3]);
    for i in (0..24).rev() {
        out_bits.push((block_size >> i) & 1 == 1);
    }
    out_bits.extend_from_slice(&bits[header_len.min(bits.len())..]);
    let mut cab: Vec<u8> = Vec::with_capacity(out_bits.len() / 8 + 2);
    for word_bits in out_bits.chunks(16) {
        let mut word: u32 = 0;
        for (i, b) in word_bits.iter().enumerate() {
            if *b {
                word |= 1 << (15 - i);
            }
        }
        cab.extend_from_slice(&(word as u16).to_le_bytes());
    }
    let mut dec = crate::codec::lzx_impl::LzxDecoder::new(window);
    let plain = dec
        .decompress_next(&cab, out_len)
        .map_err(|e| Error::codec("lzx", e))?;
    if plain.len() != out_len {
        return Err(Error::codec("lzx", "short output"));
    }
    Ok(plain)
}

// WIM 쓰기용 트리 노드이다.
#[derive(Clone)]
struct WimNode {
    name: String,
    short: String,
    is_dir: bool,
    data: Vec<u8>,
    mtime: i64,
    atime: i64,
    ctime: i64,
    children: Vec<WimNode>,
}

impl WimNode {
    fn new_dir(name: &str) -> Self {
        Self { name: name.to_string(), short: String::new(), is_dir: true, data: Vec::new(), mtime: 0, atime: 0, ctime: 0, children: Vec::new() }
    }

    fn child_dir_mut(&mut self, name: &str) -> &mut WimNode {
        if let Some(pos) = self.children.iter().position(|c| c.is_dir && c.name == name) {
            return &mut self.children[pos];
        }
        self.children.push(WimNode::new_dir(name));
        self.children.last_mut().unwrap()
    }
}

// 짧은 이름을 만든다.
fn wim_make_short(name: &str, used: &mut Vec<[u8; 11]>) -> String {
    let upper = name.to_ascii_uppercase();
    let (stem_src, ext_src) = match upper.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, e),
        _ => (upper.as_str(), ""),
    };
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '(' | ')' | '-' | '@' | '^' | '_' | '`' | '{' | '}' | '~'))
            .collect()
    };
    let stem_clean = clean(stem_src);
    let ext_clean = clean(ext_src);
    for n in 0..1000u32 {
        let candidate = if n == 0 && stem_clean.len() <= 8 {
            if ext_clean.is_empty() {
                stem_clean.clone()
            } else {
                format!("{stem_clean}.{ext_clean}")
            }
        } else {
            let suffix = format!("~{n}");
            let keep = 8usize.saturating_sub(suffix.len());
            let stem_part = &stem_clean[..stem_clean.len().min(keep)];
            format!("{stem_part}{suffix}")
        };
        let mut short = [b' '; 11];
        let (stem, ext) = match candidate.rsplit_once('.') {
            Some((s, e)) => (s, e),
            None => (candidate.as_str(), ""),
        };
        short[..stem.len().min(8)].copy_from_slice(&stem.as_bytes()[..stem.len().min(8)]);
        short[8..8 + ext.len().min(3)].copy_from_slice(&ext.as_bytes()[..ext.len().min(3)]);
        if !used.contains(&short) {
            used.push(short);
            return candidate;
        }
    }
    name.to_string()
}

// 자식들의 짧은 이름을 정한다.
fn wim_assign_shorts(node: &mut WimNode) {
    let mut used: Vec<[u8; 11]> = Vec::new();
    for child in node.children.iter_mut() {
        child.short = wim_make_short(&child.name, &mut used);
    }
    for child in node.children.iter_mut() {
        if child.is_dir {
            wim_assign_shorts(child);
        }
    }
}

// 디렉터리 항목 하나를 쓴다.
fn wim_ser_entry(buf: &mut Vec<u8>, n: &WimNode) -> usize {
    let abs = buf.len();
    let fname = wim_utf16le(&n.name);
    let sname = wim_utf16le(&n.short);
    let names = fname.len()
        + if fname.is_empty() { 0 } else { 2 }
        + sname.len()
        + if sname.is_empty() { 0 } else { 2 };
    let rec_len = align8(DIR_RECORD_SIZE + names);
    let attrib: u32 = if n.is_dir { 0x10 } else { 0x80 };
    buf.extend_from_slice(&(rec_len as u64).to_le_bytes());
    buf.extend_from_slice(&attrib.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&unix_to_filetime_wim(if n.ctime > 0 { n.ctime } else { 1_700_000_000 }).to_le_bytes());
    buf.extend_from_slice(&unix_to_filetime_wim(if n.atime > 0 { n.atime } else { 1_700_000_000 }).to_le_bytes());
    buf.extend_from_slice(&unix_to_filetime_wim(if n.mtime > 0 { n.mtime } else { 1_700_000_000 }).to_le_bytes());
    let hash: [u8; 20] = if n.is_dir || n.data.is_empty() {
        [0u8; 20]
    } else {
        sha1_of(&n.data)
    };
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(sname.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    buf.extend_from_slice(&fname);
    if !fname.is_empty() {
        buf.extend_from_slice(&[0u8; 2]);
    }
    buf.extend_from_slice(&sname);
    if !sname.is_empty() {
        buf.extend_from_slice(&[0u8; 2]);
    }
    while buf.len() < abs + rec_len {
        buf.push(0);
    }
    abs
}

fn wim_utf16le(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

fn unix_to_filetime_wim(secs: i64) -> u64 {
    if secs <= 0 {
        0
    } else {
        ((secs + 11_644_473_600) as u64).saturating_mul(10_000_000)
    }
}

// 항목 목록을 쓴다. 디렉터리의 하위 목록 위치를 뒤에 채운다.
fn wim_emit_list(buf: &mut Vec<u8>, nodes: &[WimNode]) -> usize {
    let start = buf.len();
    let mut abs_list = Vec::new();
    for n in nodes {
        abs_list.push(wim_ser_entry(buf, n));
    }
    buf.extend_from_slice(&[0u8; 8]);
    for (abs, n) in abs_list.iter().zip(nodes.iter()) {
        if n.is_dir && !n.children.is_empty() {
            let child = buf.len();
            buf[abs + 16..abs + 24].copy_from_slice(&(child as u64).to_le_bytes());
            wim_emit_list(buf, &n.children);
        }
    }
    start
}

// 메타데이터 자원을 만든다.
fn wim_build_metadata(roots: &[WimNode]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&8u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    let mut dummy = WimNode::new_dir("");
    dummy.children = roots.to_vec();
    wim_emit_list(&mut buf, &[dummy]);
    buf
}

// 자원 헤더를 만든다.
fn wim_reshdr(pack: u64, offset: u64, unpack: u64, flags: u8) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&(pack | ((flags as u64) << 56)).to_le_bytes());
    b[8..16].copy_from_slice(&offset.to_le_bytes());
    b[16..24].copy_from_slice(&unpack.to_le_bytes());
    b
}

/// WIM archive writer (stored resources only).
pub struct WimWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> WimWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    // 트리를 만들고 이미지 전체를 쓴다.
    fn write_archive(&mut self) -> Result<()> {
        let mut root = WimNode::new_dir("");
        for (meta, data) in &self.entries {
            let parts: Vec<&str> = meta.name.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            if parts.is_empty() {
                continue;
            }
            let mut node = &mut root;
            for part in &parts[..parts.len() - 1] {
                node = node.child_dir_mut(part);
            }
            let last = parts[parts.len() - 1];
            if meta.kind == crate::entry::EntryKind::Directory {
                let dir = node.child_dir_mut(last);
                dir.mtime = meta.times.mtime;
                dir.atime = meta.times.atime;
                dir.ctime = meta.times.ctime;
            } else {
                node.children.push(WimNode {
                    name: last.to_string(),
                    short: String::new(),
                    is_dir: false,
                    data: data.clone(),
                    mtime: meta.times.mtime,
                    atime: meta.times.atime,
                    ctime: meta.times.ctime,
                    children: Vec::new(),
                });
            }
        }
        wim_assign_shorts(&mut root);
        let metadata = wim_build_metadata(&root.children);
        // 고유한 자료 자원들을 모은다.
        struct Res {
            hash: [u8; 20],
            data: Vec<u8>,
            refs: u32,
        }
        let mut resources: Vec<Res> = Vec::new();
        fn collect(
            nodes: &[WimNode],
            resources: &mut Vec<Res>,
        ) {
            for n in nodes {
                if !n.is_dir && !n.data.is_empty() {
                    let h = sha1_of(&n.data);
                    if let Some(r) = resources.iter_mut().find(|r| r.hash == h) {
                        r.refs += 1;
                    } else {
                        resources.push(Res { hash: h, data: n.data.clone(), refs: 1 });
                    }
                }
                collect(&n.children, resources);
            }
        }
        collect(&root.children, &mut resources);
        let mut out = vec![0u8; 208];
        let mut data_off: Vec<u64> = Vec::new();
        for r in &resources {
            while out.len() % 8 != 0 {
                out.push(0);
            }
            data_off.push(out.len() as u64);
            out.extend_from_slice(&r.data);
        }
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let meta_off = out.len() as u64;
        out.extend_from_slice(&metadata);
        // XML 자료를 만든다.
        let xml_text = "<WIM><IMAGE INDEX=\"1\"><NAME>ziplib</NAME><DESCRIPTION>ziplib</DESCRIPTION><DISPLAYNAME>ziplib</DISPLAYNAME></IMAGE></WIM>";
        let mut xml_bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in xml_text.encode_utf16() {
            xml_bytes.extend_from_slice(&u.to_le_bytes());
        }
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let xml_off = out.len() as u64;
        out.extend_from_slice(&xml_bytes);
        // 조회 표를 만든다. 항목들은 해시 순으로 정렬한다.
        let mut table_entries: Vec<([u8; 20], Vec<u8>)> = Vec::new();
        for (i, r) in resources.iter().enumerate() {
            let mut entry: Vec<u8> = Vec::new();
            entry.extend_from_slice(&wim_reshdr(r.data.len() as u64, data_off[i], r.data.len() as u64, 0));
            entry.extend_from_slice(&1u16.to_le_bytes());
            entry.extend_from_slice(&r.refs.to_le_bytes());
            entry.extend_from_slice(&r.hash);
            table_entries.push((r.hash, entry));
        }
        {
            let mut entry: Vec<u8> = Vec::new();
            entry.extend_from_slice(&wim_reshdr(
                metadata.len() as u64,
                meta_off,
                metadata.len() as u64,
                RES_METADATA,
            ));
            entry.extend_from_slice(&1u16.to_le_bytes());
            entry.extend_from_slice(&1u32.to_le_bytes());
            let mh = sha1_of(&metadata);
            entry.extend_from_slice(&mh);
            table_entries.push((mh, entry));
        }
        {
            let mut entry: Vec<u8> = Vec::new();
            entry.extend_from_slice(&wim_reshdr(xml_bytes.len() as u64, xml_off, xml_bytes.len() as u64, 0));
            entry.extend_from_slice(&1u16.to_le_bytes());
            entry.extend_from_slice(&1u32.to_le_bytes());
            let xh = sha1_of(&xml_bytes);
            entry.extend_from_slice(&xh);
            table_entries.push((xh, entry));
        }
        table_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut table: Vec<u8> = Vec::new();
        for (_, entry) in &table_entries {
            table.extend_from_slice(entry);
        }
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let ot_off = out.len() as u64;
        out.extend_from_slice(&table);
        // 헤더를 채운다.
        out[..8].copy_from_slice(&WIM_HEADER);
        out[8..12].copy_from_slice(&208u32.to_le_bytes());
        out[12..16].copy_from_slice(&0x10D00u32.to_le_bytes());
        out[16..20].copy_from_slice(&0u32.to_le_bytes());
        out[20..24].copy_from_slice(&0u32.to_le_bytes());
        out[40..42].copy_from_slice(&1u16.to_le_bytes());
        out[42..44].copy_from_slice(&1u16.to_le_bytes());
        out[44..48].copy_from_slice(&1u32.to_le_bytes());
        let guid = sha1_of(&metadata);
        out[24..40].copy_from_slice(&guid[..16]);
        let ot = wim_reshdr(table.len() as u64, ot_off, table.len() as u64, 0);
        out[48..72].copy_from_slice(&ot);
        let xml_resh = wim_reshdr(xml_bytes.len() as u64, xml_off, xml_bytes.len() as u64, 0);
        out[72..96].copy_from_slice(&xml_resh);
        let boot = wim_reshdr(metadata.len() as u64, meta_off, metadata.len() as u64, RES_METADATA);
        out[96..120].copy_from_slice(&boot);
        out[120..124].copy_from_slice(&1u32.to_le_bytes());
        let w = self.inner.as_mut().unwrap();
        w.write_all(&out)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for WimWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("wim writer: no current entry"))?;
        let data = if meta.kind == crate::entry::EntryKind::Directory {
            Vec::new()
        } else {
            std::mem::take(&mut self.buf)
        };
        self.entries.push((meta, data));
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.write_archive()?;
        self.inner.as_mut().unwrap().flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    // ---------------- synthetic WIM builder ----------------

    #[derive(Clone, Copy, PartialEq)]
    enum Comp {
        Stored,
        Xpress,
        LzxFake,
        LzmsFake,
    }

    #[derive(Clone)]
    struct TNode {
        name: String,
        short: String,
        is_dir: bool,
        is_reparse: bool,
        tag: u32,
        data: Vec<u8>,
        alts: Vec<(String, Vec<u8>)>,
        children: Vec<TNode>,
        empty: bool,
        hash_zero: bool,
        subdir_zero: bool,
    }

    fn tnode(name: &str) -> TNode {
        TNode {
            name: name.to_string(),
            short: String::new(),
            is_dir: false,
            is_reparse: false,
            tag: 0,
            data: Vec::new(),
            alts: Vec::new(),
            children: Vec::new(),
            empty: false,
            hash_zero: false,
            subdir_zero: false,
        }
    }

    fn tf(name: &str, data: &[u8]) -> TNode {
        let mut n = tnode(name);
        n.data = data.to_vec();
        n
    }

    fn tf_alt(name: &str, data: &[u8], alts: Vec<(&str, &[u8])>) -> TNode {
        let mut n = tf(name, data);
        n.alts = alts
            .into_iter()
            .map(|(s, d)| (s.to_string(), d.to_vec()))
            .collect();
        n
    }

    fn tf_altmain(name: &str, alt_data: &[u8]) -> TNode {
        let mut n = tnode(name);
        n.hash_zero = true;
        n.alts = vec![(String::new(), alt_data.to_vec())];
        n
    }

    fn tdir(name: &str, children: Vec<TNode>) -> TNode {
        let mut n = tnode(name);
        n.is_dir = true;
        n.children = children;
        n
    }

    fn tempty_dir_zero(name: &str) -> TNode {
        let mut n = tnode(name);
        n.is_dir = true;
        n.subdir_zero = true;
        n
    }

    fn tempty(name: &str) -> TNode {
        let mut n = tnode(name);
        n.empty = true;
        n
    }

    fn tsymlink(name: &str, blob: Vec<u8>, tag: u32) -> TNode {
        let mut n = tnode(name);
        n.is_reparse = true;
        n.tag = tag;
        n.data = blob;
        n
    }

    fn utf16le(s: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for u in s.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    fn symlink_blob(substitute: &str, print: &str) -> Vec<u8> {
        // 12-byte header (subOff, subLen, printOff, printLen, flags) + names.
        let sub = utf16le(substitute);
        let pr = utf16le(print);
        let mut v = Vec::new();
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        v.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        v.extend_from_slice(&(pr.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&sub);
        v.extend_from_slice(&pr);
        v
    }

    fn ft(unix: i64) -> u64 {
        ((unix + 11_644_473_600) * 10_000_000) as u64
    }

    fn node_hash(n: &TNode) -> [u8; 20] {
        if (n.is_dir && !n.is_reparse) || n.empty || n.hash_zero {
            [0u8; 20]
        } else {
            sha1_of(&n.data)
        }
    }

    fn ser_entry(buf: &mut Vec<u8>, n: &TNode, has_security: bool) -> usize {
        let abs = buf.len();
        let fname = utf16le(&n.name);
        let sname = utf16le(&n.short);
        let names = fname.len()
            + if fname.is_empty() { 0 } else { 2 }
            + sname.len()
            + if sname.is_empty() { 0 } else { 2 };
        let rec_len = align8(DIR_RECORD_SIZE + names);
        let attrib: u32 = if n.is_reparse {
            0x400
        } else if n.is_dir {
            0x10
        } else {
            0x80
        };
        buf.extend_from_slice(&(rec_len as u64).to_le_bytes());
        buf.extend_from_slice(&attrib.to_le_bytes());
        buf.extend_from_slice(&(if has_security { 0u32 } else { u32::MAX }).to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // subdir (patched later)
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&ft(1_600_000_000).to_le_bytes()); // ctime
        buf.extend_from_slice(&ft(1_650_000_000).to_le_bytes()); // atime
        buf.extend_from_slice(&ft(1_700_000_000).to_le_bytes()); // mtime
        buf.extend_from_slice(&node_hash(n));
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&n.tag.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(n.alts.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(sname.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        buf.extend_from_slice(&fname);
        if !fname.is_empty() {
            buf.extend_from_slice(&[0u8; 2]);
        }
        buf.extend_from_slice(&sname);
        if !sname.is_empty() {
            buf.extend_from_slice(&[0u8; 2]);
        }
        while buf.len() < abs + rec_len {
            buf.push(0);
        }
        for (aname, adata) in &n.alts {
            let ab = utf16le(aname);
            let alen = align8(ALT_STREAM_HEADER + ab.len() + if ab.is_empty() { 0 } else { 2 });
            let aabs = buf.len();
            buf.extend_from_slice(&(alen as u64).to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&sha1_of(adata));
            buf.extend_from_slice(&(ab.len() as u16).to_le_bytes());
            buf.extend_from_slice(&ab);
            if !ab.is_empty() {
                buf.extend_from_slice(&[0u8; 2]);
            }
            while buf.len() < aabs + alen {
                buf.push(0);
            }
        }
        abs
    }

    fn emit_list(buf: &mut Vec<u8>, nodes: &[TNode], has_security: bool) -> usize {
        let start = buf.len();
        let mut abs_list = Vec::new();
        for n in nodes {
            abs_list.push(ser_entry(buf, n, has_security));
        }
        buf.extend_from_slice(&[0u8; 8]); // list terminator (Len == 0)
        for (abs, n) in abs_list.iter().zip(nodes.iter()) {
            let need = n.is_dir && !n.is_reparse && (!n.children.is_empty() || !n.subdir_zero);
            if need {
                let child = buf.len();
                buf[abs + 16..abs + 24].copy_from_slice(&(child as u64).to_le_bytes());
                emit_list(buf, &n.children, has_security);
            }
        }
        start
    }

    fn build_metadata(roots: &[TNode], security: Option<&[u8]>) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        if let Some(sec) = security {
            let total = 8 + 8 + sec.len();
            buf.extend_from_slice(&(total as u32).to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&(sec.len() as u64).to_le_bytes());
            buf.extend_from_slice(sec);
            while buf.len() < align8(total) {
                buf.push(0);
            }
        } else {
            buf.extend_from_slice(&[0u8; 8]);
        }
        let mut dummy = tnode("");
        dummy.is_dir = true;
        dummy.children = roots.to_vec();
        emit_list(&mut buf, &[dummy], security.is_some());
        buf
    }

    fn collect_payloads(nodes: &[TNode], out: &mut Vec<Vec<u8>>) {
        for n in nodes {
            if !n.is_dir && !n.is_reparse && !n.data.is_empty() {
                out.push(n.data.clone());
            }
            if n.is_reparse && !n.data.is_empty() {
                out.push(n.data.clone());
            }
            for (_, d) in &n.alts {
                out.push(d.clone());
            }
            collect_payloads(&n.children, out);
        }
    }

    // Minimal literal/match XPRESS encoder (all code lengths 9, greedy
    // 3-byte-hash matches with length capped at 17 so no extra-length
    // bytes are needed).  Falls back to a stored chunk when not smaller.
    struct XpW {
        out: Vec<u8>,
        cur: u32,
        n: u32,
    }

    impl XpW {
        fn bits(&mut self, value: u32, count: u32) {
            for i in (0..count).rev() {
                self.cur = (self.cur << 1) | ((value >> i) & 1);
                self.n += 1;
                if self.n == 16 {
                    self.out.extend_from_slice(&(self.cur as u16).to_le_bytes());
                    self.cur = 0;
                    self.n = 0;
                }
            }
        }
        fn code(&mut self, sym: u32) {
            self.bits(sym, 9);
        }
        fn flush(&mut self) {
            if self.n > 0 {
                self.cur <<= 16 - self.n;
                self.out.extend_from_slice(&(self.cur as u16).to_le_bytes());
                self.cur = 0;
                self.n = 0;
            }
        }
    }

    fn xp_insert(table: &mut HashMap<[u8; 3], Vec<usize>>, chunk: &[u8], p: usize) {
        if p + 2 < chunk.len() {
            let v = table
                .entry([chunk[p], chunk[p + 1], chunk[p + 2]])
                .or_default();
            v.push(p);
            if v.len() > 16 {
                v.remove(0);
            }
        }
    }

    fn xpress_encode_chunk(chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut w = XpW {
            out: vec![0x99u8; 256],
            cur: 0,
            n: 0,
        };
        let mut table: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
        let mut pos = 0usize;
        while pos < chunk.len() {
            let mut best_len = 0usize;
            let mut best_off = 0usize;
            if pos + 2 < chunk.len() {
                if let Some(cands) = table
                    .get(&[chunk[pos], chunk[pos + 1], chunk[pos + 2]])
                    .cloned()
                {
                    for cand in cands {
                        if cand >= pos {
                            continue;
                        }
                        let off = pos - cand;
                        let maxl = (chunk.len() - pos).min(17);
                        let mut l = 0usize;
                        while l < maxl && chunk[cand + l] == chunk[pos + l] {
                            l += 1;
                        }
                        if l > best_len || (l == best_len && l >= 3 && off < best_off) {
                            best_len = l;
                            best_off = off;
                        }
                    }
                }
            }
            if best_len >= 3 {
                let slot: u32 = if best_off <= 1 {
                    0
                } else {
                    31 - (best_off as u32).leading_zeros()
                };
                w.code(256 + (slot << 4) + (best_len as u32 - 3));
                if slot > 0 {
                    w.bits((best_off as u32) - (1u32 << slot), slot);
                }
                for p in pos..pos + best_len {
                    xp_insert(&mut table, chunk, p);
                }
                pos += best_len;
            } else {
                w.code(chunk[pos] as u32);
                xp_insert(&mut table, chunk, pos);
                pos += 1;
            }
        }
        w.code(256);
        w.flush();
        if w.out.len() >= chunk.len() {
            chunk.to_vec()
        } else {
            w.out
        }
    }

    fn chunked_encode(data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        let enc: Vec<Vec<u8>> = data.chunks(32768).map(xpress_encode_chunk).collect();
        let mut out = Vec::new();
        let mut cum = 0u32;
        for c in enc.iter().take(enc.len().saturating_sub(1)) {
            cum += c.len() as u32;
            out.extend_from_slice(&cum.to_le_bytes());
        }
        for c in &enc {
            out.extend_from_slice(c);
        }
        out
    }

    fn encode_res(data: &[u8], mode: Comp, is_meta: bool) -> (Vec<u8>, u8) {
        let mflag = if is_meta { RES_METADATA } else { 0 };
        match mode {
            Comp::Stored => (data.to_vec(), mflag),
            Comp::Xpress => (chunked_encode(data), mflag | RES_COMPRESSED),
            Comp::LzxFake | Comp::LzmsFake => {
                if is_meta {
                    (data.to_vec(), mflag)
                } else {
                    (
                        data[..data.len().saturating_sub(1)].to_vec(),
                        mflag | RES_COMPRESSED,
                    )
                }
            }
        }
    }

    fn reshdr(pack: u64, offset: u64, unpack: u64, flags: u8) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&(pack | ((flags as u64) << 56)).to_le_bytes());
        b[8..16].copy_from_slice(&offset.to_le_bytes());
        b[16..24].copy_from_slice(&unpack.to_le_bytes());
        b
    }

    fn pad8(out: &mut Vec<u8>) {
        while out.len() % 8 != 0 {
            out.push(0);
        }
    }

    fn h16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn h32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn build_wim(roots: &[TNode], mode: Comp, security: Option<&[u8]>) -> Vec<u8> {
        let metadata = build_metadata(roots, security);
        // Unique data resources keyed by content hash (hardlinks share).
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        collect_payloads(roots, &mut payloads);
        struct R {
            hash: [u8; 20],
            data: Vec<u8>,
            refs: u32,
        }
        let mut resources: Vec<R> = Vec::new();
        for p in payloads {
            let h = sha1_of(&p);
            if let Some(r) = resources.iter_mut().find(|r| r.hash == h) {
                r.refs += 1;
            } else {
                resources.push(R {
                    hash: h,
                    data: p,
                    refs: 1,
                });
            }
        }
        let mut out = vec![0u8; 208];
        // 인코딩한 자료의 묶음을 나타내는 테스트 전용 타입 별칭입니다.
        type EncData = (Vec<u8>, u8, u64, [u8; 20], u32); // bytes, flags, unpack, hash, refs
        let mut enc_data: Vec<EncData> = Vec::new();
        for r in &resources {
            let (bytes, fl) = encode_res(&r.data, mode, false);
            pad8(&mut out);
            out.extend_from_slice(&bytes);
            enc_data.push((bytes, fl, r.data.len() as u64, r.hash, r.refs));
        }
        // Resource offsets in the order they were appended above.
        let mut data_off: Vec<u64> = Vec::new();
        {
            let mut cur = 208usize;
            for (bytes, _, _, _, _) in &enc_data {
                cur = align8(cur);
                data_off.push(cur as u64);
                cur += bytes.len();
            }
        }
        let (meta_bytes, meta_flags) = encode_res(&metadata, mode, true);
        pad8(&mut out);
        let meta_off = out.len() as u64;
        out.extend_from_slice(&meta_bytes);
        // Offset table.
        let mut table: Vec<u8> = Vec::new();
        for (i, (bytes, fl, unpack, hash, refs)) in enc_data.iter().enumerate() {
            table.extend_from_slice(&reshdr(bytes.len() as u64, data_off[i], *unpack, *fl));
            table.extend_from_slice(&1u16.to_le_bytes());
            table.extend_from_slice(&refs.to_le_bytes());
            table.extend_from_slice(hash);
        }
        table.extend_from_slice(&reshdr(
            meta_bytes.len() as u64,
            meta_off,
            metadata.len() as u64,
            meta_flags,
        ));
        table.extend_from_slice(&1u16.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&sha1_of(&metadata));
        pad8(&mut out);
        let ot_off = out.len() as u64;
        out.extend_from_slice(&table);
        // Header.
        let hdr_flags: u32 = match mode {
            Comp::Stored => 0,
            Comp::Xpress => HEADER_COMPRESSION | (1 << 17),
            Comp::LzxFake => HEADER_COMPRESSION | (1 << 18),
            Comp::LzmsFake => HEADER_COMPRESSION | (1 << 19),
        };
        out[..8].copy_from_slice(&WIM_HEADER);
        h32(&mut out, 8, 208);
        h32(&mut out, 12, 0x10D00);
        h32(&mut out, 16, hdr_flags);
        h32(&mut out, 20, 32768);
        h16(&mut out, 40, 1);
        h16(&mut out, 42, 1);
        h32(&mut out, 44, 1);
        let ot = reshdr(table.len() as u64, ot_off, table.len() as u64, 0);
        out[48..72].copy_from_slice(&ot);
        let boot = reshdr(
            meta_bytes.len() as u64,
            meta_off,
            metadata.len() as u64,
            meta_flags,
        );
        out[96..120].copy_from_slice(&boot);
        h32(&mut out, 120, 1);
        out
    }

    type Listed = Vec<(String, EntryKind, u64, Vec<u8>)>;

    fn read_all(bytes: &[u8]) -> (WimReader<Cursor<Vec<u8>>>, Listed) {
        let mut r = WimReader::new(Cursor::new(bytes.to_vec())).unwrap();
        let mut out = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            let data = r.read_to_end().unwrap();
            out.push((m.name.clone(), m.kind, m.size, data));
        }
        (r, out)
    }

    fn names(list: &Listed) -> Vec<&str> {
        list.iter().map(|e| e.0.as_str()).collect()
    }

    #[test]
    fn stored_listing_and_extract() {
        let blob = symlink_blob("\\??\\C:\\hello.txt", "hello.txt");
        let inner: Vec<u8> = (0u32..256).map(|i| (i % 251) as u8).collect();
        let mut long_named = tf("longfilename.txt", b"long");
        long_named.short = "LONGFI~1.TXT".to_string();
        let roots = vec![
            tf("hello.txt", b"Hello, WIM!\n"),
            tf("copy.txt", b"Hello, WIM!\n"), // hardlink: shared stream
            tdir(
                "sub",
                vec![tf("inner.bin", &inner), tempty("nested-empty.txt")],
            ),
            tempty("empty.txt"),
            tempty_dir_zero("emptydir"),
            tf_alt(
                "data.txt",
                b"main-data",
                vec![("Zone.Identifier", b"zoned")],
            ),
            tf_altmain("altmain.txt", b"via-alt"),
            long_named,
            tsymlink("link", blob, 0xA000_000C),
        ];
        let bytes = build_wim(&roots, Comp::Stored, Some(b"SECD"));
        let (r, list) = read_all(&bytes);
        assert_eq!(r.archive_metadata().format, Format::Wim);
        assert_eq!(
            names(&list),
            vec![
                "hello.txt",
                "copy.txt",
                "sub",
                "sub/inner.bin",
                "sub/nested-empty.txt",
                "empty.txt",
                "emptydir",
                "data.txt",
                "data.txt:Zone.Identifier",
                "altmain.txt",
                "longfilename.txt",
                "link",
            ]
        );
        assert_eq!(r.archive_metadata().entry_count as usize, list.len());
        let get = |n: &str| list.iter().find(|e| e.0 == n).unwrap();
        assert_eq!(get("hello.txt").2, 12);
        assert_eq!(get("hello.txt").3, b"Hello, WIM!\n");
        assert_eq!(get("copy.txt").3, b"Hello, WIM!\n");
        assert_eq!(get("sub").1, EntryKind::Directory);
        assert_eq!(get("sub").3, Vec::<u8>::new());
        assert_eq!(get("sub/inner.bin").3, inner);
        assert_eq!(get("empty.txt").3, Vec::<u8>::new());
        assert_eq!(get("data.txt").3, b"main-data");
        assert_eq!(get("data.txt:Zone.Identifier").3, b"zoned");
        assert_eq!(get("altmain.txt").3, b"via-alt");
        assert_eq!(get("longfilename.txt").3, b"long");
        assert_eq!(get("link").1, EntryKind::Symlink);
        // Times: builder mtime/atime/ctime are known constants.
        let mut r2 = WimReader::new(Cursor::new(bytes.clone())).unwrap();
        let m = r2.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "hello.txt");
        assert_eq!(m.times.mtime, 1_700_000_000);
        assert_eq!(m.times.atime, 1_650_000_000);
        assert_eq!(m.times.ctime, 1_600_000_000);
        // Chunked read() path.
        let mut got = Vec::new();
        let mut buf = [0u8; 4];
        loop {
            let n = r2.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"Hello, WIM!\n");
        // Symlink target is exposed.
        let mut r3 = WimReader::new(Cursor::new(bytes)).unwrap();
        while let Some(m) = r3.next_entry().unwrap() {
            if m.name == "link" {
                assert_eq!(m.link_target.as_deref(), Some("hello.txt"));
                assert_eq!(r3.read_to_end().unwrap(), b"hello.txt");
            } else {
                let _ = r3.read_to_end().unwrap();
            }
        }
    }

    #[test]
    fn xpress_metadata_and_files() {
        let pattern: Vec<u8> = (0..2000usize)
            .map(|i| b"abcd"[i % 4] ^ if i % 500 == 0 { 0xFF } else { 0 })
            .collect();
        let mut state = 0x1234_5678u32;
        let random: Vec<u8> = (0..5000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect();
        let roots = vec![
            tf("big.txt", &pattern),
            tf("small.txt", b"hi"),
            tdir("d", vec![tf("x.bin", &random)]),
        ];
        let bytes = build_wim(&roots, Comp::Xpress, None);
        let (_r, list) = read_all(&bytes);
        assert_eq!(names(&list), vec!["big.txt", "small.txt", "d", "d/x.bin"]);
        assert_eq!(list[0].3, pattern);
        assert_eq!(list[1].3, b"hi");
        assert_eq!(list[3].3, random);
    }

    #[test]
    fn xpress_multichunk_metadata() {
        let roots: Vec<TNode> = (0..300)
            .map(|i| {
                tf(
                    &format!("file{i:03}.txt"),
                    format!("content-{i}").as_bytes(),
                )
            })
            .collect();
        let bytes = build_wim(&roots, Comp::Xpress, None);
        let (_r, list) = read_all(&bytes);
        assert_eq!(list.len(), 300);
        assert_eq!(list[0].0, "file000.txt");
        assert_eq!(list[0].3, b"content-0");
        assert_eq!(list[299].0, "file299.txt");
        assert_eq!(list[299].3, b"content-299");
    }

    #[test]
    fn xpress_stored_chunk_file() {
        // Incompressible-ish data in one chunk: stored raw inside an
        // XPRESS-compressed resource (in_size == out_size path).
        let mut state = 0x9E37_79B9u32;
        let data: Vec<u8> = (0..4000)
            .map(|_| {
                state = state.wrapping_mul(2_654_435_761);
                (state >> 24) as u8
            })
            .collect();
        let roots = vec![
            tf("rand.bin", &data),
            tf("rep.txt", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ];
        let bytes = build_wim(&roots, Comp::Xpress, None);
        let (_r, list) = read_all(&bytes);
        assert_eq!(list[0].3, data);
        assert_eq!(list[1].3, b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }

    #[test]
    fn lzx_read_errors_but_listing_works() {
        // Fake LZX payload (truncated plain bytes): listing succeeds,
        // reading the entry fails explicitly (codec error), never
        // silently returns wrong data.  Real LZX support is covered by
        // the ignored `real_wimlib_fixtures` test.
        let roots = vec![tf("a.txt", b"hello world"), tf("b.txt", b"second file")];
        let bytes = build_wim(&roots, Comp::LzxFake, None);
        let mut r = WimReader::new(Cursor::new(bytes)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "a.txt");
        assert_eq!(m.size, 11);
        assert!(r.read_to_end().is_err());
        let m2 = r.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "b.txt");
        assert!(r.read_to_end().is_err());
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn lzms_read_errors_but_listing_works() {
        // 가짜 LZMS 자원은 목록은 되지만 본문 디코딩에서 오류가 납니다.
        let roots = vec![tf("a.txt", b"hello world"), tf("b.txt", b"second file")];
        let bytes = build_wim(&roots, Comp::LzmsFake, None);
        let mut r = WimReader::new(Cursor::new(bytes)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "a.txt");
        assert_eq!(m.size, 11);
        assert!(r.read_to_end().is_err());
        let m2 = r.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "b.txt");
        assert!(r.read_to_end().is_err());
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn lzms_raw_chunk_roundtrip() {
        // Windows 압축 API로 만든 실제 LZMS 블록을 풀어 확인합니다.
        let compressed = include_bytes!("../../tests/fixtures/lzms_raw.bin");
        let expected = include_bytes!("../../tests/fixtures/lzms_expected.bin");
        let decoded = decode_lzms_chunk(compressed, expected.len()).unwrap();
        assert_eq!(decoded.as_slice(), &expected[..]);
    }

    #[test]
    fn empty_image_lists_nothing() {
        let bytes = build_wim(&[], Comp::Stored, None);
        let mut r = WimReader::new(Cursor::new(bytes)).unwrap();
        assert!(r.next_entry().unwrap().is_none());
        assert_eq!(r.archive_metadata().entry_count, 0);
    }

    #[test]
    fn xpress_chunk_roundtrip() {
        for (label, data) in [
            (
                "literal-ish",
                (0..1000u32).map(|i| (i % 256) as u8).collect::<Vec<u8>>(),
            ),
            (
                "pattern",
                (0..2000usize).map(|i| b"abcd"[i % 4]).collect::<Vec<u8>>(),
            ),
            ("zeros", vec![0u8; 5000]),
        ] {
            let enc = xpress_encode_chunk(&data);
            eprintln!(
                "{label}: in {} enc {} firstbytes {:?}",
                data.len(),
                enc.len(),
                &enc[256..260.min(enc.len())]
            );
            if enc.len() == data.len() {
                eprintln!("{label}: stored fallback, skip");
                continue;
            }
            match xpress_decompress_chunk(&enc, data.len()) {
                Ok(dec) => {
                    assert_eq!(dec.len(), data.len(), "{label}");
                    if dec != data {
                        let at = dec
                            .iter()
                            .zip(data.iter())
                            .position(|(a, b)| a != b)
                            .unwrap();
                        panic!(
                            "{label}: mismatch at {at}: got {:?} want {:?}",
                            &dec[at.saturating_sub(4)..at + 4],
                            &data[at.saturating_sub(4)..at + 4]
                        );
                    }
                }
                Err(e) => panic!("{label}: decode error {e:?}"),
            }
        }
    }

    /// Cross-check against wimlib-generated fixtures (the same files the
    /// sibling `newtua-core` test-suite uses).  Location comes from the
    /// `WIM_FIXTURES` environment variable; skips when absent there.
    #[test]
    #[ignore = "needs wimlib-generated .wim fixtures (WIM_FIXTURES env var)"]
    fn real_wimlib_fixtures() {
        let dir = std::env::var("WIM_FIXTURES")
            .unwrap_or_else(|_| r"D:\AI\zip_lib\newtua-core-main\tests\fixtures".to_string());
        let load = |name: &str| std::fs::read(format!("{dir}\\{name}")).ok();
        let Some(none_bytes) = load("wim_none.wim") else {
            eprintln!("skipping real_wimlib_fixtures: no fixtures in {dir}");
            return;
        };
        let standard = |bytes: Vec<u8>| {
            let (_r, list) = read_all(&bytes);
            let by_name: HashMap<&str, &[u8]> = list
                .iter()
                .map(|e| (e.0.as_str(), e.3.as_slice()))
                .collect();
            assert_eq!(by_name["a.txt"], b"hello wim\n");
            assert_eq!(by_name["sub/b.txt"], b"nested\n");
            assert_eq!(by_name["empty.txt"], b"");
            assert!(list
                .iter()
                .any(|e| e.0 == "sub" && e.1 == EntryKind::Directory));
        };
        standard(none_bytes);
        standard(load("wim_xpress.wim").expect("wim_xpress.wim fixture"));
        standard(load("wim_lzx.wim").expect("wim_lzx.wim fixture"));
        // Solid ESD data is unsupported: opening must fail explicitly.
        if let Some(esd) = load("wim_lzms.esd") {
            assert!(
                WimReader::new(Cursor::new(esd)).is_err(),
                "solid ESD should be unsupported"
            );
        }
        if let Some(corrupt) = load("wim_corrupt.wim") {
            assert!(
                WimReader::new(Cursor::new(corrupt)).is_err(),
                "corrupt fixture must error"
            );
        }
        // UNIX_DATA tagged items (wimlib --unix-data) must not break listing.
        if let Some(modes) = load("wim_modes.wim") {
            let (_r, list) = read_all(&modes);
            let got: Vec<&str> = list.iter().map(|e| e.0.as_str()).collect();
            assert_eq!(got, vec!["dir", "dir/plain.txt", "private.txt", "run.sh"]);
            assert_eq!(list[3].3, b"run\n");
        }
    }

    #[test]
    fn bad_signature_rejected() {
        let mut bytes = build_wim(&[tf("a.txt", b"x")], Comp::Stored, None);
        bytes[0] = b'X';
        let err = WimReader::new(Cursor::new(bytes)).err().unwrap();
        assert!(matches!(err, Error::InvalidHeader(_)), "{err:?}");
    }

    #[test]
    fn truncated_archive_errors() {
        let bytes = build_wim(&[tf("a.txt", b"hello")], Comp::Stored, None);
        let cut = bytes[..100].to_vec();
        assert!(WimReader::new(Cursor::new(cut)).is_err());
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 WIM을 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Wim)).unwrap();
        writer.add_data("dir/hello.txt", b"hello wim world").unwrap();
        writer.add_data("copy.txt", b"hello wim world").unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = WimReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            if meta.kind == crate::entry::EntryKind::File {
                seen.push((meta.name.clone(), data));
            }
        }
        assert!(seen.iter().any(|(n, d)| n == "dir/hello.txt" && d == b"hello wim world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "copy.txt" && d == b"hello wim world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "empty.bin" && d.is_empty()), "{seen:?}");
    }

}
