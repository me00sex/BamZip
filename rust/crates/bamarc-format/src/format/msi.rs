//! MSI (Microsoft Installer) reader.
//!
//! An MSI file is an OLE Compound File Binary (CFB) database (MS-CFB), so
//! this is a container-level CFB reader: it lists the directory streams and
//! storages of the compound file and returns their raw contents. It does
//! not decode MSI database tables or CAB streams embedded in those streams;
//! callers that want usable installer files can feed an extracted CAB
//! stream to the CAB reader themselves.
//!
//! Scope:
//! * header parsing/validation (major versions 3 and 4),
//! * the DIFAT chain (109 inline entries plus linked DIFAT sectors),
//! * FAT chain assembly and regular (FAT-chained) streams,
//! * the MiniFAT and the root entry's mini stream for streams smaller than
//!   the header's mini-stream cutoff (usually 4096 bytes),
//! * the directory subtree walk (child/left/right links from the root
//!   entry; the red-black ordering itself is ignored).
//!
//! Storage objects are emitted as directory entries and used as path
//! prefixes for their children (`storage/stream`). The root entry (the
//! mini-stream container) is not emitted.
//!
//! Entry-name sanitization, per path component: the UTF-16LE name is
//! decoded lossily, then every character below U+0020, U+007F, `/` and
//! `\` is replaced by `_`. Leading characters that required replacement
//! are dropped rather than kept as `_`, which removes MSI's leading
//! control-character prefixes (for example `\x05SummaryInformation`
//! becomes `SummaryInformation`); genuine leading characters (including
//! `_`, as in the `_Tables` stream) and internal replacements are kept
//! (`a\x01b` becomes `a_b`). A component that is empty afterwards, or is
//! `.`/`..`, is replaced by `unnamed_<id>` using its directory-entry id,
//! so names stay non-empty and cannot traverse out of the extraction
//! directory.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes};

/// CFB file signature (`D0CF11E0A1B11AE1`).
pub const CFB_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const FREESECT: u32 = 0xFFFF_FFFF;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
/// First reserved sector id; ids at or above this are never data sectors.
const MAXREGSECT: u32 = 0xFFFF_FFFA;
const NOSTREAM: u32 = FREESECT;

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// FILETIME (100 ns intervals since 1601-01-01) to Unix seconds; 0 if unset.
fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    let secs = ft / 10_000_000;
    match secs.checked_sub(11_644_473_600) {
        Some(v) => v.min(i64::MAX as u64) as i64,
        None => 0,
    }
}

fn sanitize_component(raw: &str, id: usize) -> String {
    let mut mapped = String::new();
    let mut leading = true;
    for c in raw.chars() {
        let v = c as u32;
        let bad = v < 0x20 || v == 0x7F || c == '/' || c == '\\';
        if leading && bad {
            continue; // drop control-char prefixes instead of keeping '_'
        }
        leading = false;
        mapped.push(if bad { '_' } else { c });
    }
    if mapped.is_empty() || mapped == "." || mapped == ".." {
        format!("unnamed_{id}")
    } else {
        mapped
    }
}

/// Follow a FAT chain from `start`, guarding against cycles and
/// out-of-range / reserved sector ids.
fn fat_chain(fat: &[u32], start: u32) -> Result<Vec<u32>> {
    let mut chain = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut cur = start;
    while cur != ENDOFCHAIN {
        if cur >= MAXREGSECT {
            return Err(Error::corrupted("msi: reserved sector id in chain"));
        }
        if cur as usize >= fat.len() {
            return Err(Error::corrupted("msi: sector id out of range"));
        }
        if !seen.insert(cur) {
            return Err(Error::corrupted("msi: sector chain cycle"));
        }
        chain.push(cur);
        cur = fat[cur as usize];
    }
    Ok(chain)
}

fn read_sector<R: Read + Seek>(
    inner: &mut R,
    sector_size: usize,
    sector_shift: u32,
    file_len: u64,
    id: u32,
) -> Result<Vec<u8>> {
    let offset = ((id as u64) + 1) << sector_shift;
    let end = offset
        .checked_add(sector_size as u64)
        .ok_or_else(|| Error::corrupted("msi: sector offset overflow"))?;
    if end > file_len {
        return Err(Error::corrupted("msi: sector out of bounds"));
    }
    inner.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; sector_size];
    inner.read_exact(&mut buf)?;
    Ok(buf)
}

#[derive(Debug, Clone)]
struct Header {
    major: u16,
    sector_shift: u32,
    sector_size: usize,
    mini_sector_size: usize,
    mini_cutoff: u32,
    num_fat_sectors: u32,
    first_dir_sector: u32,
    first_mini_fat_sector: u32,
    num_mini_fat_sectors: u32,
    first_difat_sector: u32,
    num_difat_sectors: u32,
    difat_inline: Vec<u32>,
}

fn parse_header(h: &[u8]) -> Result<Header> {
    if h.len() < 512 || h[0..8] != CFB_SIGNATURE {
        return Err(Error::invalid_header("msi: bad CFB signature"));
    }
    let major = le16(h, 26);
    let byte_order = le16(h, 28);
    let sector_shift = le16(h, 30) as u32;
    let mini_shift = le16(h, 32) as u32;
    if byte_order != 0xFFFE {
        return Err(Error::invalid_header("msi: bad CFB byte order"));
    }
    match (major, sector_shift) {
        (3, 9) | (4, 12) => {}
        (3, _) | (4, _) => return Err(Error::invalid_header("msi: sector shift mismatch")),
        _ => return Err(Error::invalid_header("msi: unsupported CFB major version")),
    }
    let sector_size = 1usize << sector_shift;
    if mini_shift >= 31 || (1usize << mini_shift) > sector_size {
        return Err(Error::invalid_header("msi: bad mini sector shift"));
    }
    let mut difat_inline = Vec::with_capacity(109);
    for i in 0..109 {
        difat_inline.push(le32(h, 76 + i * 4));
    }
    Ok(Header {
        major,
        sector_shift,
        sector_size,
        mini_sector_size: 1usize << mini_shift,
        mini_cutoff: le32(h, 56),
        num_fat_sectors: le32(h, 44),
        first_dir_sector: le32(h, 48),
        first_mini_fat_sector: le32(h, 60),
        num_mini_fat_sectors: le32(h, 64),
        first_difat_sector: le32(h, 68),
        num_difat_sectors: le32(h, 72),
        difat_inline,
    })
}

#[derive(Debug, Clone)]
struct RawDir {
    name: String,
    obj_type: u8,
    left: u32,
    right: u32,
    child: u32,
    start_sector: u32,
    stream_size: u64,
    created: u64,
    modified: u64,
}

fn stream_size(e: &RawDir, major: u16) -> u64 {
    // In version 3 files the high half of the 8-byte field must be zero;
    // masking keeps a stray high half from inflating the size.
    if major == 3 {
        e.stream_size & 0xFFFF_FFFF
    } else {
        e.stream_size
    }
}

/// Decode a Windows Installer stream name.
///
/// MSI packs names made of `0-9 A-Z a-z . _` two characters per UTF-16 code
/// unit in U+3800..=U+47FF (6-bit values: `0-9`->0..9, `A-Z`->10..35,
/// `a-z`->36..61, `.`->62, `_`->63; value = `0x3800 + first + (second << 6)`).
/// A lone trailing character becomes U+4800+value, and table streams carry a
/// U+4840 prefix unit.  Units outside these ranges are literal characters.
/// (Per libmsi's `encode_streamname`/`decode_streamname`.)
fn decode_msi_name(units: &[u16]) -> String {
    fn alpha(v: u16) -> char {
        match v {
            0..=9 => (b'0' + v as u8) as char,
            10..=35 => (b'A' + (v - 10) as u8) as char,
            36..=61 => (b'a' + (v - 36) as u8) as char,
            62 => '.',
            _ => '_',
        }
    }
    let mut out = String::new();
    let mut iter = units.iter().copied();
    if units.first() == Some(&0x4840) {
        iter.next(); // table-stream prefix
    }
    // Rebuild a String from literal units with surrogate handling via lossy
    // conversion per segment: collect literal runs as units first.
    let mut literal: Vec<u16> = Vec::new();
    let flush = |lit: &mut Vec<u16>, out: &mut String| {
        if !lit.is_empty() {
            out.push_str(&String::from_utf16_lossy(lit));
            lit.clear();
        }
    };
    for u in iter {
        match u {
            0x3800..=0x47FF => {
                flush(&mut literal, &mut out);
                let v = u - 0x3800;
                out.push(alpha(v & 0x3F));
                out.push(alpha(v >> 6));
            }
            0x4800..=0x483F => {
                flush(&mut literal, &mut out);
                out.push(alpha(u - 0x4800));
            }
            _ => literal.push(u),
        }
    }
    flush(&mut literal, &mut out);
    out
}

fn parse_directory(bytes: &[u8]) -> Result<Vec<RawDir>> {
    let mut dirs = Vec::with_capacity(bytes.len() / 128);
    for chunk in bytes.chunks_exact(128) {
        let obj_type = chunk[66];
        let name = if obj_type == 0 {
            String::new()
        } else {
            let name_len = le16(chunk, 64) as usize;
            if !(2..=64).contains(&name_len) || name_len % 2 != 0 {
                return Err(Error::corrupted("msi: bad directory name length"));
            }
            let units: Vec<u16> = (0..name_len / 2 - 1).map(|i| le16(chunk, i * 2)).collect();
            decode_msi_name(&units)
        };
        dirs.push(RawDir {
            name,
            obj_type,
            left: le32(chunk, 68),
            right: le32(chunk, 72),
            child: le32(chunk, 76),
            created: le64(chunk, 100),
            modified: le64(chunk, 108),
            start_sector: le32(chunk, 116),
            stream_size: le64(chunk, 120),
        });
    }
    Ok(dirs)
}

#[derive(Debug, Clone)]
struct IndexedEntry {
    meta: EntryMetadata,
    start_sector: u32,
    mini: bool,
}

fn make_entry(e: &RawDir, path: String, major: u16, mini_cutoff: u32) -> IndexedEntry {
    let mut meta = if e.obj_type == 1 {
        EntryMetadata::directory(path)
    } else {
        EntryMetadata::file(path)
    };
    meta.times = FileTimes {
        mtime: filetime_to_unix(e.modified),
        atime: 0,
        ctime: filetime_to_unix(e.created),
    };
    let size = stream_size(e, major);
    if e.obj_type == 2 {
        meta.size = size;
        meta.compressed_size = size;
    }
    let mini = e.obj_type == 2 && size > 0 && size < mini_cutoff as u64;
    IndexedEntry {
        meta,
        start_sector: e.start_sector,
        mini,
    }
}

/// Walk the directory sibling trees from the root entry's child, emitting
/// storages as directories and streams as files. Any stream/storage not
/// reachable from the root is appended afterwards under its own name, so
/// a broken tree link never silently drops entries.
fn build_entries(
    dirs: &[RawDir],
    root_idx: usize,
    major: u16,
    mini_cutoff: u32,
) -> Result<Vec<IndexedEntry>> {
    let mut visited = vec![false; dirs.len()];
    visited[root_idx] = true;
    let mut out: Vec<IndexedEntry> = Vec::new();
    let mut stack: Vec<(u32, String)> = Vec::new();
    if dirs[root_idx].child != NOSTREAM {
        stack.push((dirs[root_idx].child, String::new()));
    }
    while let Some((id, prefix)) = stack.pop() {
        if id == NOSTREAM {
            continue;
        }
        let idx = id as usize;
        if idx >= dirs.len() {
            return Err(Error::corrupted("msi: directory id out of range"));
        }
        if visited[idx] {
            return Err(Error::corrupted("msi: directory tree cycle"));
        }
        visited[idx] = true;
        let e = &dirs[idx];
        let comp = sanitize_component(&e.name, idx);
        let path = if prefix.is_empty() {
            comp
        } else {
            format!("{prefix}/{comp}")
        };
        let child_prefix = match e.obj_type {
            5 => prefix.clone(),
            1 => {
                out.push(make_entry(e, path.clone(), major, mini_cutoff));
                path
            }
            2 => {
                out.push(make_entry(e, path, major, mini_cutoff));
                prefix.clone()
            }
            _ => prefix.clone(),
        };
        // Pushed last, the child subtree is popped (and emitted) first,
        // then the left and right sibling subtrees.
        if e.right != NOSTREAM {
            stack.push((e.right, prefix.clone()));
        }
        if e.left != NOSTREAM {
            stack.push((e.left, prefix.clone()));
        }
        if (e.obj_type == 1 || e.obj_type == 5) && e.child != NOSTREAM {
            stack.push((e.child, child_prefix));
        }
    }
    for (idx, e) in dirs.iter().enumerate() {
        if visited[idx] || (e.obj_type != 1 && e.obj_type != 2) {
            continue;
        }
        out.push(make_entry(
            e,
            sanitize_component(&e.name, idx),
            major,
            mini_cutoff,
        ));
    }
    Ok(out)
}

/// MSI (OLE compound file) archive reader.
///
/// The header, FAT, MiniFAT and directory are parsed eagerly in
/// [`MsiReader::new`]; each stream's bytes are read from the underlying
/// reader when its entry is produced.
pub struct MsiReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    entries: Vec<IndexedEntry>,
    cursor: usize,
    current: Option<Vec<u8>>,
    pos: usize,
    sector_shift: u32,
    sector_size: usize,
    mini_sector_size: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    root_chain: Vec<u32>,
    file_len: u64,
}

impl<R: Read + Seek> MsiReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let file_len = inner.seek(SeekFrom::End(0))?;
        if file_len < 512 {
            return Err(Error::invalid_header("msi: truncated CFB header"));
        }
        inner.seek(SeekFrom::Start(0))?;
        let mut hdr = [0u8; 512];
        inner.read_exact(&mut hdr)?;
        let header = parse_header(&hdr)?;
        let sector_size = header.sector_size;
        let sector_shift = header.sector_shift;

        // DIFAT: 109 inline entries, then the DIFAT sector chain (each such
        // sector holds sector_size/4 - 1 FAT sector ids, the last word
        // being the next DIFAT sector or ENDOFCHAIN).
        let mut fat_sector_ids: Vec<u32> = header
            .difat_inline
            .iter()
            .copied()
            .filter(|v| *v != FREESECT)
            .collect();
        let mut difat_seen: HashSet<u32> = HashSet::new();
        let mut cur_difat = header.first_difat_sector;
        while cur_difat != ENDOFCHAIN {
            if cur_difat >= MAXREGSECT {
                return Err(Error::corrupted("msi: bad DIFAT sector id"));
            }
            if !difat_seen.insert(cur_difat) {
                return Err(Error::corrupted("msi: DIFAT chain cycle"));
            }
            // A sane header count bounds the walk; never walk past it by
            // more than the chain itself claims.
            if header.num_difat_sectors > 0 && difat_seen.len() as u32 > header.num_difat_sectors {
                break;
            }
            let sector = read_sector(&mut inner, sector_size, sector_shift, file_len, cur_difat)?;
            let per_sector = sector_size / 4;
            for i in 0..per_sector - 1 {
                let v = le32(&sector, i * 4);
                if v != FREESECT {
                    fat_sector_ids.push(v);
                }
            }
            cur_difat = le32(&sector, (per_sector - 1) * 4);
        }
        if header.num_fat_sectors > 0 && fat_sector_ids.len() > header.num_fat_sectors as usize {
            fat_sector_ids.truncate(header.num_fat_sectors as usize);
        }

        // FAT: the concatenation of the FAT sectors, in DIFAT order.
        let mut fat: Vec<u32> = Vec::new();
        for id in &fat_sector_ids {
            let sector = read_sector(&mut inner, sector_size, sector_shift, file_len, *id)?;
            for chunk in sector.chunks_exact(4) {
                fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }

        // MiniFAT: a regular FAT chain of u32 mini-sector links.
        let mut mini_fat: Vec<u32> = Vec::new();
        if header.first_mini_fat_sector != ENDOFCHAIN {
            let mut chain = fat_chain(&fat, header.first_mini_fat_sector)?;
            if header.num_mini_fat_sectors > 0 && chain.len() > header.num_mini_fat_sectors as usize
            {
                chain.truncate(header.num_mini_fat_sectors as usize);
            }
            for id in chain {
                let sector = read_sector(&mut inner, sector_size, sector_shift, file_len, id)?;
                for chunk in sector.chunks_exact(4) {
                    mini_fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
        }

        // Directory: a regular FAT chain of 128-byte entries.
        let dir_chain = fat_chain(&fat, header.first_dir_sector)?;
        if dir_chain.is_empty() {
            return Err(Error::corrupted("msi: missing directory chain"));
        }
        let mut dir_bytes: Vec<u8> = Vec::new();
        for id in dir_chain {
            dir_bytes.extend_from_slice(&read_sector(
                &mut inner,
                sector_size,
                sector_shift,
                file_len,
                id,
            )?);
        }
        let dirs = parse_directory(&dir_bytes)?;
        let root_idx = dirs
            .iter()
            .position(|d| d.obj_type == 5)
            .ok_or_else(|| Error::corrupted("msi: missing root entry"))?;
        let root_size = stream_size(&dirs[root_idx], header.major);
        let root_chain = if root_size == 0 {
            Vec::new()
        } else {
            fat_chain(&fat, dirs[root_idx].start_sector)?
        };

        let entries = build_entries(&dirs, root_idx, header.major, header.mini_cutoff)?;
        let mut meta = ArchiveMetadata {
            format: Format::Msi,
            volume_count: 1,
            ..Default::default()
        };
        meta.entry_count = entries.len() as u64;
        meta.total_size = entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.meta.size));
        meta.compressed_size = entries.iter().map(|e| e.meta.compressed_size).sum();

        Ok(Self {
            inner,
            meta,
            entries,
            cursor: 0,
            current: None,
            pos: 0,
            sector_shift,
            sector_size,
            mini_sector_size: header.mini_sector_size,
            fat,
            mini_fat,
            root_chain,
            file_len,
        })
    }

    fn read_regular(&mut self, start: u32, size: u64) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let needed = size.div_ceil(self.sector_size as u64);
        let chain = fat_chain(&self.fat, start)?;
        if (chain.len() as u64) < needed {
            return Err(Error::corrupted("msi: stream chain too short"));
        }
        let mut out: Vec<u8> = Vec::new();
        for id in chain.iter().take(needed as usize) {
            let sector = read_sector(
                &mut self.inner,
                self.sector_size,
                self.sector_shift,
                self.file_len,
                *id,
            )?;
            out.extend_from_slice(&sector);
        }
        let len = usize::try_from(size).map_err(|_| Error::corrupted("msi: stream too large"))?;
        out.truncate(len);
        Ok(out)
    }

    /// Read one mini sector from the mini stream (the root entry's stream,
    /// itself a regular FAT chain indexed by logical sector).
    fn read_mini_sector(&mut self, mini_id: u32) -> Result<Vec<u8>> {
        let mut pos = mini_id as u64 * self.mini_sector_size as u64;
        let mut remaining = self.mini_sector_size as u64;
        let mut out: Vec<u8> = Vec::with_capacity(self.mini_sector_size);
        while remaining > 0 {
            let sec_idx = (pos / self.sector_size as u64) as usize;
            let phys = match self.root_chain.get(sec_idx) {
                Some(v) => *v,
                None => return Err(Error::corrupted("msi: mini stream too short")),
            };
            let within = pos % self.sector_size as u64;
            let take = remaining.min(self.sector_size as u64 - within);
            let offset = (((phys as u64) + 1) << self.sector_shift) + within;
            if offset + take > self.file_len {
                return Err(Error::corrupted("msi: mini sector out of bounds"));
            }
            self.inner.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; take as usize];
            self.inner.read_exact(&mut buf)?;
            out.extend_from_slice(&buf);
            pos += take;
            remaining -= take;
        }
        Ok(out)
    }

    fn read_mini(&mut self, start: u32, size: u64) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let needed = size.div_ceil(self.mini_sector_size as u64);
        if needed > self.mini_fat.len() as u64 {
            return Err(Error::corrupted("msi: mini stream chain too short"));
        }
        let mut out: Vec<u8> = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut cur = start;
        while cur != ENDOFCHAIN {
            if cur >= MAXREGSECT || cur as usize >= self.mini_fat.len() {
                return Err(Error::corrupted("msi: mini sector id out of range"));
            }
            if !seen.insert(cur) {
                return Err(Error::corrupted("msi: miniFAT chain cycle"));
            }
            let chunk = self.read_mini_sector(cur)?;
            out.extend_from_slice(&chunk);
            if (seen.len() as u64) >= needed {
                break;
            }
            cur = self.mini_fat[cur as usize];
        }
        if seen.len() as u64 != needed {
            return Err(Error::corrupted("msi: miniFAT chain too short"));
        }
        let len = usize::try_from(size).map_err(|_| Error::corrupted("msi: stream too large"))?;
        out.truncate(len);
        Ok(out)
    }
}

impl<R: Read + Seek> FormatReader for MsiReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        let Some(entry) = self.entries.get(self.cursor).cloned() else {
            self.current = None;
            self.pos = 0;
            return Ok(None);
        };
        self.cursor += 1;
        let mut meta = entry.meta.clone();
        let data = if meta.kind == crate::entry::EntryKind::Directory || meta.size == 0 {
            Vec::new()
        } else if entry.mini {
            self.read_mini(entry.start_sector, meta.size)?
        } else {
            self.read_regular(entry.start_sector, meta.size)?
        };
        if meta.kind != crate::entry::EntryKind::Directory {
            meta.crc32 = crate::codec::crc32::crc32(&data);
        }
        self.pos = 0;
        self.current = Some(data);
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

// MSI 쓰기용 트리 노드이다.
struct MsiNode {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
    ctime: i64,
    mtime: i64,
    children: Vec<MsiNode>,
}

impl MsiNode {
    fn new_dir(name: &str) -> Self {
        Self {
            name: name.to_string(),
            is_dir: true,
            data: Vec::new(),
            ctime: 0,
            mtime: 0,
            children: Vec::new(),
        }
    }

    fn child_dir_mut(&mut self, name: &str) -> &mut MsiNode {
        if let Some(pos) = self.children.iter().position(|c| c.is_dir && c.name == name) {
            return &mut self.children[pos];
        }
        self.children.push(MsiNode::new_dir(name));
        self.children.last_mut().unwrap()
    }
}

// MSI 이름 인코딩에서 한 글자의 여섯 비트 값이다.
fn msi_alpha_value(c: char) -> Option<u16> {
    match c {
        '0'..='9' => Some(c as u16 - '0' as u16),
        'A'..='Z' => Some(c as u16 - 'A' as u16 + 10),
        'a'..='z' => Some(c as u16 - 'a' as u16 + 36),
        '.' => Some(62),
        '_' => Some(63),
        _ => None,
    }
}

// 이름을 MSI 방식으로 인코딩한 코드 단위를 만든다. 넣을 수 있는 글자만으로
// 이뤄진 이름은 두 글자를 한 코드 단위에 넣어 압축하고, 나머지는 리터럴
// UTF-16으로 쓴다.
fn msi_name_units(name: &str) -> Vec<u16> {
    let values: Option<Vec<u16>> = name.chars().map(msi_alpha_value).collect();
    match values {
        Some(vals) if !vals.is_empty() => {
            let mut out = Vec::new();
            let mut i = 0;
            while i + 1 < vals.len() {
                out.push(0x3800 + vals[i] + (vals[i + 1] << 6));
                i += 2;
            }
            if i < vals.len() {
                out.push(0x4800 + vals[i]);
            }
            out
        }
        _ => name.encode_utf16().collect(),
    }
}

fn msi_encode_name(name: &str) -> Result<Vec<u16>> {
    let units = msi_name_units(name);
    if units.is_empty() || units.len() > 31 {
        return Err(Error::corrupted("msi: stream name too long"));
    }
    Ok(units)
}

// 디렉터리 항목 비교 키이다. 저장된 코드 단위를 글자로 보고 길이와 대문자
// 순으로 비교한다. MSI 압축 이름은 코드 단위 자체가 크기 때문에 원래 이름
// 기준 정렬과 달라진다.
fn msi_name_key(name: &str) -> (usize, String) {
    let units = msi_name_units(name);
    let stored = String::from_utf16_lossy(&units);
    (
        units.len(),
        stored
            .chars()
            .map(|c| c.to_uppercase().next().unwrap_or(c))
            .collect(),
    )
}

fn msi_filetime(secs: i64) -> u64 {
    if secs <= 0 {
        0
    } else {
        ((secs + 11_644_473_600) as u64).saturating_mul(10_000_000)
    }
}

const CFB_SECTOR: usize = 512;
const CFB_MINI_SECTOR: usize = 64;
const CFB_MINI_CUTOFF: u32 = 4096;
const CFB_FATSECT: u32 = 0xFFFF_FFFD;
const CFB_DIFSECT: u32 = 0xFFFF_FFFC;

// 평평하게 만든 디렉터리 노드이다.
struct MsiFlat {
    name: String,
    is_root_storage: bool,
    obj_type: u8,
    left: u32,
    right: u32,
    child: u32,
    start_sector: u32,
    size: u64,
    created: u64,
    modified: u64,
    child_ids: Vec<usize>,
    data: Vec<u8>,
}

/// MSI archive writer (OLE compound file container).
pub struct MsiWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> MsiWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner: Some(inner),
            meta: None,
            buf: Vec::new(),
            entries: Vec::new(),
            finished: false,
        }
    }

    fn write_archive(&mut self) -> Result<()> {
        // 경로 트리를 만든다.
        let mut root = MsiNode::new_dir("");
        for (meta, data) in &self.entries {
            let parts: Vec<&str> = meta
                .name
                .split('/')
                .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                .collect();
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
                dir.ctime = meta.times.ctime;
            } else {
                node.children.push(MsiNode {
                    name: last.to_string(),
                    is_dir: false,
                    data: data.clone(),
                    mtime: meta.times.mtime,
                    ctime: meta.times.ctime,
                    children: Vec::new(),
                });
            }
        }

        // 노드를 평평하게 펼쳐 아이디를 정한다. 0번은 루트 항목이다.
        let mut flat: Vec<MsiFlat> = Vec::new();
        flat.push(MsiFlat {
            name: "Root Entry".to_string(),
            is_root_storage: true,
            obj_type: 5,
            left: NOSTREAM,
            right: NOSTREAM,
            child: NOSTREAM,
            start_sector: ENDOFCHAIN,
            size: 0,
            created: 0,
            modified: 0,
            child_ids: Vec::new(),
            data: Vec::new(),
        });
        fn flatten(node: &MsiNode, flat: &mut Vec<MsiFlat>) -> usize {
            flat.push(MsiFlat {
                name: node.name.clone(),
                is_root_storage: false,
                obj_type: if node.is_dir { 1 } else { 2 },
                left: NOSTREAM,
                right: NOSTREAM,
                child: NOSTREAM,
                start_sector: ENDOFCHAIN,
                size: if node.is_dir { 0 } else { node.data.len() as u64 },
                created: msi_filetime(node.ctime),
                modified: msi_filetime(node.mtime),
                child_ids: Vec::new(),
                data: if node.is_dir {
                    Vec::new()
                } else {
                    node.data.clone()
                },
            });
            let my_id = flat.len() - 1;
            let mut ids = Vec::new();
            for child in &node.children {
                ids.push(flatten(child, flat));
            }
            flat[my_id].child_ids = ids;
            my_id
        }
        let mut top_ids = Vec::new();
        for child in &root.children {
            top_ids.push(flatten(child, &mut flat));
        }
        flat[0].child_ids = top_ids;

        // 각 저장소의 자식들을 비교 키 순으로 이진 탐색 트리로 연결한다.
        fn link_bst(flat: &mut Vec<MsiFlat>, sorted: &[usize]) -> u32 {
            if sorted.is_empty() {
                return NOSTREAM;
            }
            let mid = sorted.len() / 2;
            let root_id = sorted[mid];
            let left_root = link_bst(flat, &sorted[..mid]);
            let right_root = link_bst(flat, &sorted[mid + 1..]);
            flat[root_id].left = left_root;
            flat[root_id].right = right_root;
            root_id as u32
        }
        for idx in 0..flat.len() {
            if flat[idx].obj_type == 1 || flat[idx].is_root_storage {
                let mut ids = flat[idx].child_ids.clone();
                ids.sort_by(|a, b| msi_name_key(&flat[*a].name).cmp(&msi_name_key(&flat[*b].name)));
                let tree_root = link_bst(&mut flat, &ids);
                flat[idx].child = tree_root;
            }
        }

        // 미니 스트림과 일반 스트림에 섹터를 배정한다.
        let mut ministream: Vec<u8> = Vec::new();
        let mut mini_starts: Vec<(usize, usize)> = Vec::new(); // 평평 아이디, 미니 섹터 수
        let mut total_mini: usize = 0;
        for idx in 0..flat.len() {
            if flat[idx].obj_type == 2 && flat[idx].size > 0 && flat[idx].size < CFB_MINI_CUTOFF as u64 {
                let count = (flat[idx].size as usize).div_ceil(CFB_MINI_SECTOR);
                mini_starts.push((idx, count));
                flat[idx].start_sector = total_mini as u32;
                total_mini += count;
                ministream.resize(total_mini * CFB_MINI_SECTOR, 0);
                let off = flat[idx].start_sector as usize * CFB_MINI_SECTOR;
                let data_len = flat[idx].data.len();
                ministream[off..off + data_len].copy_from_slice(&flat[idx].data.clone());
            }
        }
        let entries_per_sector = CFB_SECTOR / 4;
        let dir_sectors = (flat.len() * 128).div_ceil(CFB_SECTOR).max(1);
        let minifat_sectors = if total_mini > 0 {
            total_mini.div_ceil(entries_per_sector)
        } else {
            0
        };
        let ministream_sectors = ministream.len().div_ceil(CFB_SECTOR);
        let mut next_sector: u32 = 0;
        let dir_start = next_sector;
        next_sector += dir_sectors as u32;
        let minifat_start = if minifat_sectors > 0 {
            let s = next_sector;
            next_sector += minifat_sectors as u32;
            s
        } else {
            ENDOFCHAIN
        };
        let ministream_start = if ministream_sectors > 0 {
            let s = next_sector;
            next_sector += ministream_sectors as u32;
            s
        } else {
            ENDOFCHAIN
        };
        flat[0].start_sector = ministream_start;
        flat[0].size = ministream.len() as u64;
        // 일반 스트림 시작 섹터이다.
        let mut regular_chains: Vec<(u32, usize)> = Vec::new();
        for node in flat.iter_mut() {
            if node.obj_type == 2 && node.size >= CFB_MINI_CUTOFF as u64 {
                let count = (node.size as usize).div_ceil(CFB_SECTOR);
                node.start_sector = next_sector;
                regular_chains.push((next_sector, count));
                next_sector += count as u32;
            }
        }
        // FAT 섹터와 DIFAT 섹터 수를 구한다.
        let data_sectors = next_sector as usize;
        let (mut fat_sectors, mut difat_sectors) = (0usize, 0usize);
        loop {
            let total = data_sectors + fat_sectors + difat_sectors;
            let need_fat = total.div_ceil(entries_per_sector).max(1);
            let need_difat = if need_fat <= 109 {
                0
            } else {
                (need_fat - 109).div_ceil(entries_per_sector - 1)
            };
            if need_fat == fat_sectors && need_difat == difat_sectors {
                break;
            }
            fat_sectors = need_fat;
            difat_sectors = need_difat;
        }
        let fat_start = next_sector;
        next_sector += fat_sectors as u32;
        let difat_start = if difat_sectors > 0 {
            let s = next_sector;
            next_sector += difat_sectors as u32;
            s
        } else {
            ENDOFCHAIN
        };
        let total_sectors = next_sector as usize;

        // FAT 표를 만든다.
        let mut fat = vec![FREESECT; fat_sectors * entries_per_sector];
        let mut mark_chain = |fat: &mut Vec<u32>, start: u32, count: usize| {
            for i in 0..count {
                fat[(start as usize) + i] = if i + 1 == count {
                    ENDOFCHAIN
                } else {
                    start + i as u32 + 1
                };
            }
        };
        mark_chain(&mut fat, dir_start, dir_sectors);
        if minifat_sectors > 0 {
            mark_chain(&mut fat, minifat_start, minifat_sectors);
        }
        if ministream_sectors > 0 {
            mark_chain(&mut fat, ministream_start, ministream_sectors);
        }
        for (start, count) in &regular_chains {
            mark_chain(&mut fat, *start, *count);
        }
        for i in 0..fat_sectors {
            fat[fat_start as usize + i] = CFB_FATSECT;
        }
        for i in 0..difat_sectors {
            fat[difat_start as usize + i] = CFB_DIFSECT;
        }

        // MiniFAT 표를 만든다.
        let mut mini_fat = vec![FREESECT; minifat_sectors * entries_per_sector];
        for (idx, count) in &mini_starts {
            let start = flat[*idx].start_sector as usize;
            for i in 0..*count {
                mini_fat[start + i] = if i + 1 == *count {
                    ENDOFCHAIN
                } else {
                    (start + i + 1) as u32
                };
            }
        }

        // 디렉터리 항목 바이트를 만든다.
        let mut dir_bytes = vec![0u8; dir_sectors * CFB_SECTOR];
        for (idx, node) in flat.iter().enumerate() {
            let base = idx * 128;
            let units = msi_encode_name(&node.name)?;
            for (i, u) in units.iter().enumerate() {
                dir_bytes[base + i * 2..base + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            let name_len = ((units.len() + 1) * 2) as u16;
            dir_bytes[base + 64..base + 66].copy_from_slice(&name_len.to_le_bytes());
            dir_bytes[base + 66] = node.obj_type;
            dir_bytes[base + 67] = 1;
            dir_bytes[base + 68..base + 72].copy_from_slice(&node.left.to_le_bytes());
            dir_bytes[base + 72..base + 76].copy_from_slice(&node.right.to_le_bytes());
            dir_bytes[base + 76..base + 80].copy_from_slice(&node.child.to_le_bytes());
            // 규격상 스트림의 생성·수정 시간은 0이어야 하고 저장소의 시작
            // 섹터와 크기도 0이어야 한다.
            let (created, modified, start_sector, size) = if node.obj_type == 2 {
                (0, 0, node.start_sector, node.size)
            } else if node.obj_type == 1 {
                (node.created, node.modified, 0, node.size)
            } else {
                (node.created, node.modified, node.start_sector, node.size)
            };
            dir_bytes[base + 100..base + 108].copy_from_slice(&created.to_le_bytes());
            dir_bytes[base + 108..base + 116].copy_from_slice(&modified.to_le_bytes());
            dir_bytes[base + 116..base + 120].copy_from_slice(&start_sector.to_le_bytes());
            dir_bytes[base + 120..base + 128].copy_from_slice(&size.to_le_bytes());
        }

        // 파일 전체를 만든다.
        let mut out = vec![0u8; (total_sectors + 1) * CFB_SECTOR];
        // 헤더이다.
        out[0..8].copy_from_slice(&CFB_SIGNATURE);
        out[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        out[26..28].copy_from_slice(&3u16.to_le_bytes());
        out[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        out[30..32].copy_from_slice(&9u16.to_le_bytes());
        out[32..34].copy_from_slice(&6u16.to_le_bytes());
        out[44..48].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
        out[48..52].copy_from_slice(&dir_start.to_le_bytes());
        out[56..60].copy_from_slice(&CFB_MINI_CUTOFF.to_le_bytes());
        out[60..64].copy_from_slice(&minifat_start.to_le_bytes());
        out[64..68].copy_from_slice(&(minifat_sectors as u32).to_le_bytes());
        out[68..72].copy_from_slice(&difat_start.to_le_bytes());
        out[72..76].copy_from_slice(&(difat_sectors as u32).to_le_bytes());
        let fat_ids: Vec<u32> = (0..fat_sectors).map(|i| fat_start + i as u32).collect();
        for i in 0..109 {
            let v = fat_ids.get(i).copied().unwrap_or(FREESECT);
            out[76 + i * 4..80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        let place = |out: &mut Vec<u8>, sector: u32, data: &[u8]| {
            let off = (sector as usize + 1) * CFB_SECTOR;
            out[off..off + data.len()].copy_from_slice(data);
        };
        place(&mut out, dir_start, &dir_bytes[..CFB_SECTOR.min(dir_bytes.len())]);
        for (i, chunk) in dir_bytes.chunks(CFB_SECTOR).enumerate().skip(1) {
            place(&mut out, dir_start + i as u32, chunk);
        }
        let fat_bytes: Vec<u8> = fat.iter().flat_map(|v| v.to_le_bytes()).collect();
        for (i, chunk) in fat_bytes.chunks(CFB_SECTOR).enumerate() {
            place(&mut out, fat_start + i as u32, chunk);
        }
        if minifat_sectors > 0 {
            let mini_fat_bytes: Vec<u8> =
                mini_fat.iter().flat_map(|v| v.to_le_bytes()).collect();
            for (i, chunk) in mini_fat_bytes.chunks(CFB_SECTOR).enumerate() {
                place(&mut out, minifat_start + i as u32, chunk);
            }
            for (i, chunk) in ministream.chunks(CFB_SECTOR).enumerate() {
                place(&mut out, ministream_start + i as u32, chunk);
            }
        }
        for node in &flat {
            if node.obj_type == 2 && node.size >= CFB_MINI_CUTOFF as u64 {
                for (i, chunk) in node.data.chunks(CFB_SECTOR).enumerate() {
                    place(&mut out, node.start_sector + i as u32, chunk);
                }
            }
        }
        // DIFAT 섹터이다.
        for d in 0..difat_sectors {
            let mut sector = vec![0xFFu8; CFB_SECTOR];
            let base = 109 + d * (entries_per_sector - 1);
            for i in 0..entries_per_sector - 1 {
                let v = fat_ids.get(base + i).copied().unwrap_or(FREESECT);
                sector[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            let next_difat = if d + 1 < difat_sectors {
                difat_start + (d as u32) + 1
            } else {
                ENDOFCHAIN
            };
            let last = (entries_per_sector - 1) * 4;
            sector[last..last + 4].copy_from_slice(&next_difat.to_le_bytes());
            place(&mut out, difat_start + d as u32, &sector);
        }

        let w = self.inner.as_mut().unwrap();
        w.write_all(&out)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for MsiWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("msi writer: no current entry"))?;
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
    use crate::entry::EntryKind;
    use std::io::Cursor;

    const SECTOR: usize = 512;
    const DIFSECT: u32 = 0xFFFF_FFFC;
    const FATSECT_TEST: u32 = 0xFFFF_FFFD;
    const TEST_UNIX: i64 = 1_700_000_000;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn unix_to_filetime(unix: i64) -> u64 {
        ((unix + 11_644_473_600) as u64) * 10_000_000
    }

    fn dir_entry(
        name: &str,
        obj_type: u8,
        left: u32,
        right: u32,
        child: u32,
        start: u32,
        size: u64,
    ) -> Vec<u8> {
        let mut e = vec![0u8; 128];
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_len = ((units.len() + 1) * 2) as u16;
        assert!(name_len <= 64, "test name too long");
        for (i, u) in units.iter().enumerate() {
            put_u16(&mut e, i * 2, *u);
        }
        put_u16(&mut e, 64, name_len);
        e[66] = obj_type;
        e[67] = 1;
        put_u32(&mut e, 68, left);
        put_u32(&mut e, 72, right);
        put_u32(&mut e, 76, child);
        put_u64(&mut e, 100, unix_to_filetime(TEST_UNIX - 60));
        put_u64(&mut e, 108, unix_to_filetime(TEST_UNIX));
        put_u32(&mut e, 116, start);
        put_u64(&mut e, 120, size);
        e
    }

    fn place(file: &mut [u8], sector: usize, data: &[u8]) {
        let off = (sector + 1) * SECTOR;
        file[off..off + data.len()].copy_from_slice(data);
    }

    /// Build a minimal spec-shaped v3 CFB file:
    /// sectors 0-1 directory (5 entries), 2 FAT, 3 MiniFAT, 4 mini
    /// stream, 5..14 the 5000-byte regular stream; optionally sector 15
    /// as a DIFAT sector through which sector 2 is listed instead of
    /// inline.
    fn build_cfb(small_name: &str, via_difat_sector: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let small = b"hello mini stream!".to_vec();
        let inside = b"inside the storage".to_vec();
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();

        // Mini stream: mini sector 0 = small stream, mini sector 1 = the
        // stream inside the storage.
        let mut mini_stream = vec![0u8; SECTOR];
        mini_stream[0..small.len()].copy_from_slice(&small);
        mini_stream[64..64 + inside.len()].copy_from_slice(&inside);

        // Directory tree (in-order by name length, as a writer would lay
        // it out): root child = storage1, left = big.bin, right = the
        // small stream; storage1's child = inside.txt.
        let mut dir: Vec<u8> = Vec::new();
        dir.extend(dir_entry("Root Entry", 5, NOSTREAM, NOSTREAM, 2, 4, 128));
        dir.extend(dir_entry(
            small_name,
            2,
            NOSTREAM,
            NOSTREAM,
            NOSTREAM,
            0,
            small.len() as u64,
        ));
        dir.extend(dir_entry("storage1", 1, 3, 1, 4, ENDOFCHAIN, 0));
        dir.extend(dir_entry(
            "big.bin",
            2,
            NOSTREAM,
            NOSTREAM,
            NOSTREAM,
            5,
            big.len() as u64,
        ));
        dir.extend(dir_entry(
            "inside.txt",
            2,
            NOSTREAM,
            NOSTREAM,
            NOSTREAM,
            1,
            inside.len() as u64,
        ));
        assert_eq!(dir.len(), 5 * 128);
        // Directory spans two sectors (4 entries each); the rest of the
        // second sector is empty (zero) entries.
        dir.resize(2 * SECTOR, 0);

        let mut fat = vec![FREESECT; SECTOR / 4];
        fat[0] = 1; // directory sector 0 -> 1
        fat[1] = ENDOFCHAIN;
        fat[2] = FATSECT_TEST;
        fat[3] = ENDOFCHAIN;
        fat[4] = ENDOFCHAIN;
        for s in 5..14 {
            fat[s] = (s + 1) as u32;
        }
        fat[14] = ENDOFCHAIN;
        let mut mini_fat = vec![FREESECT; SECTOR / 4];
        mini_fat[0] = ENDOFCHAIN;
        mini_fat[1] = ENDOFCHAIN;

        let sector_count = if via_difat_sector { 16 } else { 15 };
        let mut file = vec![0u8; (sector_count + 1) * SECTOR];

        // Header (512 bytes).
        file[0..8].copy_from_slice(&CFB_SIGNATURE);
        put_u16(&mut file, 24, 0x003E); // minor
        put_u16(&mut file, 26, 3); // major: 512-byte sectors
        put_u16(&mut file, 28, 0xFFFE); // byte order
        put_u16(&mut file, 30, 9); // sector shift
        put_u16(&mut file, 32, 6); // mini sector shift
        put_u32(&mut file, 40, 0); // num dir sectors (v4 only)
        put_u32(&mut file, 44, 1); // num FAT sectors
        put_u32(&mut file, 48, 0); // first dir sector
        put_u32(&mut file, 56, 4096); // mini stream cutoff
        put_u32(&mut file, 60, 3); // first miniFAT sector
        put_u32(&mut file, 64, 1); // num miniFAT sectors
        if via_difat_sector {
            put_u32(&mut file, 68, 15); // first DIFAT sector
            put_u32(&mut file, 72, 1); // num DIFAT sectors
                                       // Inline DIFAT stays all FREESECT.
            fat[15] = DIFSECT;
        } else {
            put_u32(&mut file, 68, ENDOFCHAIN);
            put_u32(&mut file, 72, 0);
            put_u32(&mut file, 76, 2); // inline DIFAT[0] = FAT sector 2
        }
        for i in if via_difat_sector { 0 } else { 1 }..109 {
            put_u32(&mut file, 76 + i * 4, FREESECT);
        }

        place(&mut file, 0, &dir[..SECTOR]);
        place(&mut file, 1, &dir[SECTOR..]);
        let fat_bytes: Vec<u8> = fat.iter().flat_map(|v| v.to_le_bytes()).collect();
        place(&mut file, 2, &fat_bytes);
        let mini_fat_bytes: Vec<u8> = mini_fat.iter().flat_map(|v| v.to_le_bytes()).collect();
        place(&mut file, 3, &mini_fat_bytes);
        place(&mut file, 4, &mini_stream);
        for (i, chunk) in big.chunks(SECTOR).enumerate() {
            place(&mut file, 5 + i, chunk);
        }
        if via_difat_sector {
            let mut difat = vec![FREESECT; SECTOR / 4];
            difat[0] = 2; // FAT sector, reached only via the DIFAT chain
            difat[SECTOR / 4 - 1] = ENDOFCHAIN;
            let difat_bytes: Vec<u8> = difat.iter().flat_map(|v| v.to_le_bytes()).collect();
            place(&mut file, 15, &difat_bytes);
        }
        (file, small, inside, big)
    }

    fn collect(file: Vec<u8>) -> (Vec<(EntryMetadata, Vec<u8>)>, ArchiveMetadata) {
        let mut r = MsiReader::new(Cursor::new(file)).expect("valid CFB must parse");
        let meta = r.archive_metadata().clone();
        let mut out = Vec::new();
        while let Some(m) = r.next_entry().expect("next_entry") {
            let data = r.read_to_end().expect("read_to_end");
            out.push((m, data));
        }
        (out, meta)
    }

    fn find<'a>(
        entries: &'a [(EntryMetadata, Vec<u8>)],
        name: &str,
    ) -> &'a (EntryMetadata, Vec<u8>) {
        entries
            .iter()
            .find(|(m, _)| m.name == name)
            .unwrap_or_else(|| panic!("entry {name:?} not listed: {:?}", names(entries)))
    }

    fn names(entries: &[(EntryMetadata, Vec<u8>)]) -> Vec<String> {
        entries.iter().map(|(m, _)| m.name.clone()).collect()
    }

    fn check_contents(via_difat_sector: bool) {
        let (file, small, inside, big) = build_cfb("hello.txt", via_difat_sector);
        let (entries, archive) = collect(file);

        assert_eq!(
            archive.entry_count,
            entries.len() as u64,
            "entry_count must match the listed entries"
        );
        assert_eq!(archive.format, Format::Msi);
        assert_eq!(
            archive.total_size,
            (small.len() + inside.len() + big.len()) as u64
        );

        // Storage emitted as a directory; root entry not emitted.
        let storage = find(&entries, "storage1");
        assert_eq!(storage.0.kind, EntryKind::Directory);
        assert_eq!(storage.0.size, 0);
        assert!(storage.1.is_empty());
        assert!(!names(&entries).iter().any(|n| n == "Root Entry"));

        // Small stream lives in the mini stream (MiniFAT).
        let hello = find(&entries, "hello.txt");
        assert_eq!(hello.0.kind, EntryKind::File);
        assert_eq!(hello.0.size, small.len() as u64);
        assert_eq!(hello.1, small);
        assert_eq!(hello.0.times.mtime, TEST_UNIX);
        assert_eq!(hello.0.times.ctime, TEST_UNIX - 60);

        // Child of the storage is listed under the storage path prefix.
        let nested = find(&entries, "storage1/inside.txt");
        assert_eq!(nested.1, inside);

        // >= cutoff stream lives in regular FAT sectors.
        let big_entry = find(&entries, "big.bin");
        assert_eq!(big_entry.0.size, big.len() as u64);
        assert_eq!(big_entry.1, big);
    }

    #[test]
    fn lists_and_extracts_mini_regular_and_storage_entries() {
        check_contents(false);
    }

    #[test]
    fn follows_difat_sector_chain() {
        check_contents(true);
    }

    #[test]
    fn chunked_read_matches_read_to_end() {
        let (file, small, _, _) = build_cfb("hello.txt", false);
        let mut r = MsiReader::new(Cursor::new(file)).unwrap();
        let mut data = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            if m.name != "hello.txt" {
                let _ = r.read_to_end().unwrap();
                continue;
            }
            let mut buf = [0u8; 5];
            loop {
                let n = r.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(data, small);
    }

    #[test]
    fn sanitizes_control_characters_in_names() {
        for (raw, expected) in [
            ("\u{5}SummaryInformation", "SummaryInformation"),
            ("a\u{1}b.txt", "a_b.txt"),
            ("___lead.txt", "___lead.txt"), // genuine underscores are kept
            ("\u{5}_Tables", "_Tables"),
        ] {
            let (file, ..) = build_cfb(raw, false);
            let (entries, _) = collect(file);
            assert!(
                names(&entries).iter().any(|n| n == expected),
                "{raw:?} should sanitize to {expected:?}, got {:?}",
                names(&entries)
            );
            for (m, _) in &entries {
                assert!(
                    m.name.chars().all(|c| c as u32 >= 0x20 && c != '\\'),
                    "unsanitized name {:?}",
                    m.name
                );
            }
        }
    }

    #[test]
    fn rejects_bad_signature_and_truncated_files() {
        let (mut file, ..) = build_cfb("hello.txt", false);
        file[0] ^= 0xFF;
        assert!(
            MsiReader::new(Cursor::new(file)).is_err(),
            "bad signature must error"
        );

        let (file, ..) = build_cfb("hello.txt", false);
        assert!(
            MsiReader::new(Cursor::new(Vec::new())).is_err(),
            "empty must error"
        );
        assert!(
            MsiReader::new(Cursor::new(file[..256].to_vec())).is_err(),
            "truncated header must error"
        );
    }

    #[test]
    fn rejects_fat_chain_cycle() {
        let (mut file, ..) = build_cfb("hello.txt", false);
        // FAT sector 2, entry for sector 5 (big.bin's first): self-loop.
        put_u32(&mut file, (2 + 1) * SECTOR + 5 * 4, 5);
        let mut r = MsiReader::new(Cursor::new(file)).unwrap();
        let mut saw_error = false;
        loop {
            match r.next_entry() {
                Ok(Some(_)) => {
                    let _ = r.read_to_end().unwrap();
                }
                Ok(None) => break,
                Err(_) => {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(
            saw_error,
            "cyclic FAT chain for big.bin must error, not hang"
        );
    }

    #[test]
    fn decodes_encoded_stream_names() {
        // Real-world encoding for the "Property" table stream (prefix +
        // packed pairs), as found in actual .msi directory entries.
        assert_eq!(
            decode_msi_name(&[0x4840, 0x4559, 0x44F2, 0x4568, 0x4737]),
            "Property"
        );
        // Lone trailing character: U+4800 + value('_')=63 -> 0x483F.
        // "_Tables": '_'=63, 'T'=29, 'a'=36, 'b'=37, 'l'=47, 'e'=40, 's'=54
        let pair = |a: u16, b: u16| 0x3800 + a + (b << 6);
        assert_eq!(
            decode_msi_name(&[
                0x4840,
                pair(63, 29),
                pair(36, 37),
                pair(47, 40),
                0x4800 + 54
            ]),
            "_Tables"
        );
        // Plain names pass through unchanged.
        let plain: Vec<u16> = "hello.txt".encode_utf16().collect();
        assert_eq!(decode_msi_name(&plain), "hello.txt");
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 MSI를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Msi)).unwrap();
        writer.add_data("hello.txt", b"hello msi world").unwrap();
        writer.add_data("dir/big.bin", &vec![7u8; 5000]).unwrap();
        writer.add_data("dir/empty.bin", b"").unwrap();
        writer.add_data("a/b/c.txt", b"nested data").unwrap();
        writer.add_data("문서.txt", "한글 이름 자료".as_bytes()).unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = MsiReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            if meta.kind == crate::entry::EntryKind::File {
                seen.push((meta.name.clone(), data));
            }
        }
        assert!(seen.iter().any(|(n, d)| n == "hello.txt" && d == b"hello msi world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/big.bin" && d.len() == 5000 && d.iter().all(|v| *v == 7)), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/empty.bin" && d.is_empty()), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "a/b/c.txt" && d == b"nested data"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "문서.txt" && d == "한글 이름 자료".as_bytes()), "{seen:?}");
    }

}
