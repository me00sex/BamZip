//! IMG reader for FAT disk images.
//!
//! Supported layouts:
//!
//! * "superfloppy" images with a BIOS Parameter Block (BPB) at offset 0,
//! * MBR-partitioned images whose partitions are FAT12/FAT16/FAT32
//!   (partition types 0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E).
//!
//! GPT and non-FAT images are out of scope: if neither a valid BPB nor an
//! MBR FAT partition is found, [`ImgReader::new`] returns
//! `Error::invalid_header` rather than an empty archive.
//!
//! The directory tree is walked eagerly in `new()` into an in-memory index
//! of entries with their cluster chains.  FAT type is determined by the
//! cluster count (standard thresholds), except that a zero root-entry
//! count with a 32-bit FAT size forces FAT32 (as in 7-Zip's FatHandler),
//! which also handles small forced-FAT32 images.  Long file names (LFN)
//! are honoured when present and checksum-valid.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};
use crate::util::{civil_to_unix, decode_name_cp949};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

impl FatKind {
    fn eoc_threshold(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF8,
            FatKind::Fat16 => 0xFFF8,
            FatKind::Fat32 => 0x0FFF_FFF8,
        }
    }
    fn is_eoc(self, v: u32) -> bool {
        v >= self.eoc_threshold()
    }
}

#[derive(Debug, Clone)]
struct Volume {
    bytes_per_sector: u64,
    cluster_size: u64,
    root_dir_sectors: u64,
    root_cluster: u32,
    cluster_count: u64,
    kind: FatKind,
    fat_start: u64,      // absolute byte offset of the active FAT
    root_dir_start: u64, // absolute byte offset (FAT12/16 fixed root dir)
    data_start: u64,     // absolute byte offset of cluster 2
}

impl Volume {
    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || cluster as u64 >= self.cluster_count + 2 {
            return Err(Error::corrupted("img: cluster out of range"));
        }
        (cluster as u64 - 2)
            .checked_mul(self.cluster_size)
            .and_then(|d| self.data_start.checked_add(d))
            .ok_or_else(|| Error::corrupted("img: cluster offset overflow"))
    }
}

#[derive(Debug)]
struct IndexedEntry {
    meta: EntryMetadata,
    vol: usize,
    clusters: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct CurrentEntry {
    index: usize,
    pos: u64,
    remaining: u64,
}

/// FAT disk-image reader (superfloppy or MBR-partitioned FAT12/16/32).
pub struct ImgReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    volumes: Vec<Volume>,
    entries: Vec<IndexedEntry>,
    next_idx: usize,
    current: Option<CurrentEntry>,
}

impl<R: Read + Seek> ImgReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let volumes = detect_volumes(&mut inner)?;
        if volumes.is_empty() {
            return Err(Error::invalid_header("img: no FAT volume"));
        }
        let multi = volumes.len() > 1;
        let mut entries: Vec<IndexedEntry> = Vec::new();
        let mut comment: Option<String> = None;
        for (idx, vol) in volumes.iter().enumerate() {
            let mut visited: HashSet<u32> = HashSet::new();
            let root_parent = if multi {
                format!("{}", idx + 1)
            } else {
                String::new()
            };
            let data = if vol.kind == FatKind::Fat32 {
                let chain = cluster_chain(&mut inner, vol, vol.root_cluster, None)?;
                visited.extend(chain.iter().copied());
                read_clusters(&mut inner, vol, &chain)?
            } else {
                let len = usize::try_from(vol.root_dir_sectors * vol.bytes_per_sector)
                    .map_err(|_| Error::corrupted("img: root directory too large"))?;
                let mut d = vec![0u8; len];
                read_exact_at(&mut inner, vol.root_dir_start, &mut d)?;
                d
            };
            walk_dir(
                &mut inner,
                vol,
                idx,
                &root_parent,
                &data,
                &mut entries,
                &mut comment,
                &mut visited,
                0,
            )?;
        }
        let mut meta = ArchiveMetadata {
            format: Format::Img,
            volume_count: volumes.len() as u32,
            comment,
            ..Default::default()
        };
        meta.entry_count = entries.len() as u64;
        for e in &entries {
            meta.total_size = meta.total_size.saturating_add(e.meta.size);
            meta.compressed_size = meta.compressed_size.saturating_add(e.meta.compressed_size);
        }
        Ok(Self {
            inner,
            meta,
            volumes,
            entries,
            next_idx: 0,
            current: None,
        })
    }
}

impl<R: Read + Seek> FormatReader for ImgReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.next_idx >= self.entries.len() {
            self.current = None;
            return Ok(None);
        }
        let index = self.next_idx;
        self.next_idx += 1;
        let meta = self.entries[index].meta.clone();
        self.current = Some(CurrentEntry {
            index,
            pos: 0,
            remaining: meta.size,
        });
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let (index, pos, remaining) = match self.current {
            Some(c) => (c.index, c.pos, c.remaining),
            None => return Err(Error::invalid_state("img: read without current entry")),
        };
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        // Copy everything needed out of `self.entries`/`self.volumes` so the
        // borrow ends before we mutate `self.inner`/`self.current`.
        let (cluster, cluster_size, data_start) = {
            let entry = &self.entries[index];
            let vol = &self.volumes[entry.vol];
            let ci = (pos / vol.cluster_size) as usize;
            let cluster = *entry
                .clusters
                .get(ci)
                .ok_or_else(|| Error::corrupted("img: file extends beyond cluster chain"))?;
            (cluster, vol.cluster_size, vol.data_start)
        };
        let in_cluster = pos % cluster_size;
        let n = (buf.len() as u64)
            .min(remaining)
            .min(cluster_size - in_cluster) as usize;
        let offset = data_start + (cluster as u64 - 2) * cluster_size + in_cluster;
        self.inner.seek(SeekFrom::Start(offset))?;
        self.inner.read_exact(&mut buf[..n])?;
        if let Some(c) = &mut self.current {
            c.pos += n as u64;
            c.remaining -= n as u64;
        }
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let remaining = match self.current {
            Some(c) => c.remaining,
            None => return Err(Error::invalid_state("img: read without current entry")),
        };
        let mut out = Vec::with_capacity(remaining.min(1 << 20) as usize);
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
// Small helpers

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_exact_at<R: Read + Seek>(inner: &mut R, offset: u64, buf: &mut [u8]) -> Result<()> {
    inner.seek(SeekFrom::Start(offset))?;
    inner.read_exact(buf)?;
    Ok(())
}

fn dos_datetime(date: u16, time: u16) -> i64 {
    if date == 0 {
        return 0;
    }
    let day = (date & 0x1F) as i64;
    let month = ((date >> 5) & 0x0F) as i64;
    let year = 1980 + ((date >> 9) & 0x7F) as i64;
    let hour = ((time >> 11) & 0x1F) as i64;
    let min = ((time >> 5) & 0x3F) as i64;
    let sec = ((time & 0x1F) * 2) as i64;
    // `civil_to_unix` returns 0 for out-of-range month/day.
    civil_to_unix(year, month, day, hour, min, sec)
}

fn lfn_checksum(name11: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in name11 {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn lfn_entry_chars(entry: &[u8]) -> [u16; 13] {
    let mut offs = [0usize; 13];
    for i in 0..5 {
        offs[i] = 1 + i * 2;
    }
    for i in 5..11 {
        offs[i] = 14 + (i - 5) * 2;
    }
    for i in 11..13 {
        offs[i] = 28 + (i - 11) * 2;
    }
    let mut out = [0u16; 13];
    for (i, &off) in offs.iter().enumerate() {
        out[i] = u16le(entry, off);
    }
    out
}

fn decode_lfn(chars: &[u16]) -> Option<String> {
    let end = chars
        .iter()
        .position(|&c| c == 0 || c == 0xFFFF)
        .unwrap_or(chars.len());
    if end == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&chars[..end]);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn short_name(entry: &[u8]) -> String {
    let mut raw = [0u8; 11];
    raw.copy_from_slice(&entry[0..11]);
    if raw[0] == 0x05 {
        raw[0] = 0xE5; // literal 0xE5 lead byte, escaped per FAT spec
    }
    let nt_res = entry[12];
    let mut base: Vec<u8> = raw[0..8].to_vec();
    while base.last() == Some(&b' ') {
        base.pop();
    }
    let mut ext: Vec<u8> = raw[8..11].to_vec();
    while ext.last() == Some(&b' ') {
        ext.pop();
    }
    if nt_res & 0x08 != 0 {
        base.make_ascii_lowercase();
    }
    if nt_res & 0x10 != 0 {
        ext.make_ascii_lowercase();
    }
    let mut bytes = base;
    if !ext.is_empty() {
        bytes.push(b'.');
        bytes.extend_from_slice(&ext);
    }
    decode_name_cp949(&bytes)
}

fn sanitize_component(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{}/{}", parent, name)
    }
}

// ---------------------------------------------------------------------------
// Volume detection / BPB parsing

fn parse_volume<R: Read + Seek>(inner: &mut R, start: u64) -> Option<Volume> {
    let mut boot = [0u8; 512];
    read_exact_at(inner, start, &mut boot).ok()?;

    let bytes_per_sector = u16le(&boot, 11) as u64;
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let sectors_per_cluster = boot[13] as u64;
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return None;
    }
    let reserved = u16le(&boot, 14) as u64;
    if reserved == 0 {
        return None;
    }
    let num_fats = boot[16] as u64;
    if num_fats == 0 || num_fats > 4 {
        return None;
    }
    if boot[510] != 0x55 || boot[511] != 0xAA {
        return None;
    }
    let root_entry_count = u16le(&boot, 17) as u64;
    let total16 = u16le(&boot, 19) as u64;
    let fat16 = u16le(&boot, 22) as u64;
    let total32 = u32le(&boot, 32) as u64;
    let fat32 = u32le(&boot, 36) as u64;

    let total_sectors = if total16 != 0 { total16 } else { total32 };
    let fat_size = if fat16 != 0 { fat16 } else { fat32 };
    if total_sectors == 0 || fat_size == 0 {
        return None;
    }
    let root_dir_sectors = (root_entry_count * 32).div_ceil(bytes_per_sector);
    let header_sectors = reserved
        .checked_add(num_fats.checked_mul(fat_size)?)?
        .checked_add(root_dir_sectors)?;
    if header_sectors >= total_sectors {
        return None;
    }
    let cluster_count = (total_sectors - header_sectors) / sectors_per_cluster;
    if cluster_count == 0 {
        return None;
    }

    // Type by cluster count, but a zero root-entry count together with a
    // 32-bit FAT size is the FAT32 structural signal (7-Zip forces FAT32
    // here too, accepting small forced-FAT32 images).
    let kind = if root_entry_count == 0 && fat16 == 0 && fat32 != 0 {
        FatKind::Fat32
    } else if cluster_count < 4085 {
        FatKind::Fat12
    } else if cluster_count < 65525 {
        FatKind::Fat16
    } else {
        FatKind::Fat32
    };
    if kind != FatKind::Fat32 && root_entry_count == 0 {
        return None; // FAT12/16 with no fixed root directory: malformed
    }

    let cluster_size = bytes_per_sector.checked_mul(sectors_per_cluster)?;
    let root_cluster = if kind == FatKind::Fat32 {
        let rc = u32le(&boot, 44) as u64;
        if rc < 2 || rc >= cluster_count + 2 {
            return None;
        }
        rc as u32
    } else {
        0
    };

    // FAT32 may disable mirroring and name an active FAT in ExtFlags.
    let active_fat = if kind == FatKind::Fat32 {
        let flags = u16le(&boot, 40);
        if flags & 0x0080 != 0 {
            let idx = (flags & 0x000F) as u64;
            if idx < num_fats {
                idx
            } else {
                0
            }
        } else {
            0
        }
    } else {
        0
    };

    let fat_start_sector = reserved.checked_add(active_fat.checked_mul(fat_size)?)?;
    let root_dir_sector = reserved.checked_add(num_fats.checked_mul(fat_size)?)?;
    let to_bytes = |sector: u64| start.checked_add(sector.checked_mul(bytes_per_sector)?);
    Some(Volume {
        bytes_per_sector,
        cluster_size,
        root_dir_sectors,
        root_cluster,
        cluster_count,
        kind,
        fat_start: to_bytes(fat_start_sector)?,
        root_dir_start: to_bytes(root_dir_sector)?,
        data_start: to_bytes(root_dir_sector.checked_add(root_dir_sectors)?)?,
    })
}

fn detect_volumes<R: Read + Seek>(inner: &mut R) -> Result<Vec<Volume>> {
    if let Some(v) = parse_volume(inner, 0) {
        return Ok(vec![v]);
    }
    let mut mbr = [0u8; 512];
    if read_exact_at(inner, 0, &mut mbr).is_err() || mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err(Error::invalid_header(
            "img: no FAT BPB or MBR FAT partition",
        ));
    }
    let mut volumes = Vec::new();
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = mbr[off + 4];
        if !matches!(ptype, 0x01 | 0x04 | 0x06 | 0x0B | 0x0C | 0x0E) {
            continue;
        }
        let lba = u32le(&mbr, off + 8) as u64;
        let count = u32le(&mbr, off + 12);
        if lba == 0 || count == 0 {
            continue;
        }
        if let Some(v) = parse_volume(inner, lba.saturating_mul(512)) {
            volumes.push(v);
        }
    }
    if volumes.is_empty() {
        Err(Error::invalid_header("img: no FAT partition in MBR"))
    } else {
        Ok(volumes)
    }
}

// ---------------------------------------------------------------------------
// FAT chains and directory walking

fn fat_entry<R: Read + Seek>(inner: &mut R, vol: &Volume, cluster: u32) -> Result<u32> {
    match vol.kind {
        FatKind::Fat12 => {
            let off = vol.fat_start + cluster as u64 * 3 / 2;
            let mut b = [0u8; 2];
            read_exact_at(inner, off, &mut b)?;
            let v = u16::from_le_bytes(b);
            Ok(if cluster & 1 == 0 {
                (v & 0x0FFF) as u32
            } else {
                (v >> 4 & 0x0FFF) as u32
            })
        }
        FatKind::Fat16 => {
            let off = vol.fat_start + cluster as u64 * 2;
            let mut b = [0u8; 2];
            read_exact_at(inner, off, &mut b)?;
            Ok(u16::from_le_bytes(b) as u32)
        }
        FatKind::Fat32 => {
            let off = vol.fat_start + cluster as u64 * 4;
            let mut b = [0u8; 4];
            read_exact_at(inner, off, &mut b)?;
            Ok(u32::from_le_bytes(b) & 0x0FFF_FFFF)
        }
    }
}

fn cluster_chain<R: Read + Seek>(
    inner: &mut R,
    vol: &Volume,
    start: u32,
    limit: Option<usize>,
) -> Result<Vec<u32>> {
    if start < 2 || start as u64 >= vol.cluster_count + 2 {
        return Err(Error::corrupted("img: invalid first cluster"));
    }
    let hard_cap = usize::try_from(vol.cluster_count + 2).unwrap_or(usize::MAX);
    let cap = limit.map(|l| l.min(hard_cap)).unwrap_or(hard_cap);
    let mut chain: Vec<u32> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut cur = start;
    loop {
        if !seen.insert(cur) {
            return Err(Error::corrupted("img: cluster chain loop"));
        }
        chain.push(cur);
        if chain.len() >= cap {
            break;
        }
        let next = fat_entry(inner, vol, cur)?;
        if vol.kind.is_eoc(next) {
            break;
        }
        if next < 2 || next as u64 >= vol.cluster_count + 2 {
            return Err(Error::corrupted("img: invalid cluster chain"));
        }
        cur = next;
    }
    Ok(chain)
}

fn read_clusters<R: Read + Seek>(inner: &mut R, vol: &Volume, clusters: &[u32]) -> Result<Vec<u8>> {
    let cs = vol.cluster_size as usize;
    let total = clusters
        .len()
        .checked_mul(cs)
        .ok_or_else(|| Error::corrupted("img: directory too large"))?;
    let mut data = vec![0u8; total];
    for (i, &c) in clusters.iter().enumerate() {
        let off = vol.cluster_offset(c)?;
        read_exact_at(inner, off, &mut data[i * cs..(i + 1) * cs])?;
    }
    Ok(data)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir<R: Read + Seek>(
    inner: &mut R,
    vol: &Volume,
    vol_index: usize,
    parent: &str,
    data: &[u8],
    entries: &mut Vec<IndexedEntry>,
    comment: &mut Option<String>,
    visited: &mut HashSet<u32>,
    depth: usize,
) -> Result<()> {
    if depth > 256 {
        return Err(Error::corrupted("img: directory nesting too deep"));
    }
    // LFN assembly state: `lfn_next` is the sequence number expected next,
    // 0 means a complete sequence, -1 means no sequence in progress.
    let mut lfn_chars: Vec<u16> = Vec::new();
    let mut lfn_sum: u8 = 0;
    let mut lfn_next: i32 = -1;

    for entry in data.chunks(32) {
        if entry.len() < 32 {
            break;
        }
        if entry[0] == 0x00 {
            break; // end of directory
        }
        if entry[0] == 0xE5 {
            lfn_chars.clear();
            lfn_next = -1;
            continue; // deleted
        }
        let attr = entry[11];
        if attr == 0x0F {
            let seq_byte = entry[0];
            let seq = (seq_byte & 0x3F) as i32;
            let is_first = seq_byte & 0x40 != 0;
            if seq == 0 || seq > 20 || entry[12] != 0 || u16le(entry, 26) != 0 {
                lfn_chars.clear();
                lfn_next = -1;
                continue;
            }
            if is_first {
                lfn_chars = vec![0u16; (seq * 13) as usize];
                lfn_sum = entry[13];
                lfn_next = seq;
            }
            if lfn_next != seq {
                lfn_chars.clear();
                lfn_next = -1;
                continue;
            }
            let base = ((seq - 1) * 13) as usize;
            let chars = lfn_entry_chars(entry);
            lfn_chars[base..base + 13].copy_from_slice(&chars);
            lfn_next -= 1;
            continue;
        }

        // Short entry: take the LFN only if complete and checksum-valid.
        let lfn_name = if lfn_next == 0 && lfn_sum == lfn_checksum(&entry[0..11]) {
            decode_lfn(&lfn_chars)
        } else {
            None
        };
        lfn_chars.clear();
        lfn_next = -1;

        if attr & 0x18 == 0x18 {
            continue; // volume-label + directory bits: invalid, skip
        }
        if attr & 0x08 != 0 {
            if depth == 0 && comment.is_none() {
                let mut raw: Vec<u8> = entry[0..11].to_vec();
                while raw.last() == Some(&b' ') {
                    raw.pop();
                }
                if !raw.is_empty() {
                    *comment = Some(decode_name_cp949(&raw));
                }
            }
            continue; // volume label
        }
        if &entry[0..11] == b".          " || &entry[0..11] == b"..         " {
            continue;
        }

        let short = short_name(entry);
        let display = sanitize_component(
            lfn_name
                .filter(|s| !s.is_empty())
                .as_deref()
                .unwrap_or(&short),
        );
        if display.is_empty() || display == "." || display == ".." {
            continue;
        }
        let path = join_path(parent, &display);
        let is_dir = attr & 0x10 != 0;
        let first_cluster = u16le(entry, 26) as u32
            | if vol.kind == FatKind::Fat32 {
                (u16le(entry, 20) as u32) << 16
            } else {
                0
            };
        // Creation tenth-of-a-second byte (offset 13) is sub-second and the
        // DOS time field has 2-second resolution; times are whole seconds.
        let times = FileTimes {
            mtime: dos_datetime(u16le(entry, 24), u16le(entry, 22)),
            atime: dos_datetime(u16le(entry, 18), 0),
            ctime: dos_datetime(u16le(entry, 16), u16le(entry, 14)),
        };
        let readonly = attr & 0x01 != 0;

        if is_dir {
            let mut meta = EntryMetadata::directory(path.clone());
            meta.size = 0;
            meta.compressed_size = 0;
            meta.times = times;
            meta.permissions = if readonly {
                Permissions::directory(0o555)
            } else {
                Permissions::directory(0o755)
            };
            entries.push(IndexedEntry {
                meta,
                vol: vol_index,
                clusters: Vec::new(),
            });
            if first_cluster >= 2 {
                // Depth-first: a directory's contents follow it immediately.
                let chain = cluster_chain(inner, vol, first_cluster, None)?;
                if !chain.iter().any(|c| visited.contains(c)) {
                    visited.extend(chain.iter().copied());
                    let sub_data = read_clusters(inner, vol, &chain)?;
                    walk_dir(
                        inner,
                        vol,
                        vol_index,
                        &path,
                        &sub_data,
                        entries,
                        comment,
                        visited,
                        depth + 1,
                    )?;
                }
            }
        } else {
            let size = u32le(entry, 28) as u64;
            let clusters = if size == 0 {
                Vec::new()
            } else {
                let needed = size.div_ceil(vol.cluster_size) as usize;
                let chain = cluster_chain(inner, vol, first_cluster, Some(needed))?;
                if chain.len() < needed {
                    return Err(Error::corrupted(
                        "img: file extends beyond its cluster chain",
                    ));
                }
                chain
            };
            let mut meta = EntryMetadata::file(path);
            meta.size = size;
            meta.compressed_size = size;
            meta.times = times;
            meta.permissions = if readonly {
                Permissions::regular(0o444)
            } else {
                Permissions::regular(0o644)
            };
            entries.push(IndexedEntry {
                meta,
                vol: vol_index,
                clusters,
            });
        }
    }

    Ok(())
}

// FAT 이미지 쓰기용 트리 노드이다.
struct FatNode {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
    mtime: i64,
    first_cluster: u32,
    children: Vec<FatNode>,
}

impl FatNode {
    fn new_dir(name: &str) -> Self {
        Self { name: name.to_string(), is_dir: true, data: Vec::new(), mtime: 0, first_cluster: 0, children: Vec::new() }
    }

    fn child_dir_mut(&mut self, name: &str) -> &mut FatNode {
        if let Some(pos) = self.children.iter().position(|c| c.is_dir && c.name == name) {
            return &mut self.children[pos];
        }
        self.children.push(FatNode::new_dir(name));
        self.children.last_mut().unwrap()
    }

    // 이 노드가 차지하는 클러스터 수를 센다.
    fn cluster_count(&self, cluster_size: u64) -> u64 {
        if self.is_dir {
            let mut total = 2u64;
            for child in &self.children {
                total += child.cluster_count(cluster_size);
            }
            // "."와 ".."를 포함해 이 디렉터리의 항목들이 차지하는 양이다.
            let entries = 2 + self.children.len() as u64;
            let own = (entries * 32).div_ceil(cluster_size).max(1);
            // 자식 디렉터리들의 클러스터는 따로 센다.
            let mut children_total = 0u64;
            for child in &self.children {
                if child.is_dir {
                    children_total += child.cluster_count(cluster_size);
                } else {
                    children_total += child.cluster_count(cluster_size);
                }
            }
            own + children_total
        } else {
            (self.data.len() as u64).div_ceil(cluster_size).max(1)
        }
    }
}

// 짧은 이름의 검사합을 구한다.
fn fat_short_checksum(short: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short.iter() {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

// 긴 이름이 짧은 이름으로 충분한지 본다.
fn fat_short_name_for(name: &str) -> Option<[u8; 11]> {
    let upper = name.to_ascii_uppercase();
    let (stem_src, ext_src) = match upper.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 3 && !e.is_empty() => (s, e),
        _ => (upper.as_str(), ""),
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '(' | ')' | '-' | '@' | '^' | '_' | '`' | '{' | '}' | '~'))
    };
    if stem_src.len() > 8 || !valid(stem_src) || (!ext_src.is_empty() && !valid(ext_src)) {
        return None;
    }
    // 원래 이름과 대소문자까지 같아야 긴 이름 없이 쓸 수 있다.
    let mut short = [b' '; 11];
    short[..stem_src.len()].copy_from_slice(stem_src.as_bytes());
    short[8..8 + ext_src.len()].copy_from_slice(ext_src.as_bytes());
    // 대소문자가 섞인 이름은 긴 이름으로 둔다.
    let reconstructed = {
        let stem = String::from_utf8_lossy(&short[..8]).trim_end().to_string();
        let ext = String::from_utf8_lossy(&short[8..]).trim_end().to_string();
        if ext.is_empty() { stem } else { format!("{stem}.{ext}") }
    };
    if reconstructed != name {
        return None;
    }
    Some(short)
}

// 긴 이름을 짧은 이름으로 줄인다. 겹치는 이름은 번호를 붙인다.
fn fat_make_short(name: &str, used: &mut Vec<[u8; 11]>) -> [u8; 11] {
    if let Some(short) = fat_short_name_for(name) {
        if !used.contains(&short) {
            used.push(short);
            return short;
        }
    }
    let upper = name.to_ascii_uppercase();
    let (stem_src, ext_src) = match upper.rsplit_once('.') {
        Some((s, e)) => (s, e),
        None => (upper.as_str(), ""),
    };
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '(' | ')' | '-' | '@' | '^' | '_' | '`' | '{' | '}' | '~'))
            .collect()
    };
    let stem_clean = clean(stem_src);
    let ext_clean = clean(ext_src);
    for n in 1..1000u32 {
        let suffix = format!("~{n}");
        let keep = 8usize.saturating_sub(suffix.len());
        let mut short = [b' '; 11];
        let stem_part = &stem_clean[..stem_clean.len().min(keep)];
        short[..stem_part.len()].copy_from_slice(stem_part.as_bytes());
        let suf = &suffix[suffix.len().saturating_sub(suffix.len())..];
        short[stem_part.len()..stem_part.len() + suf.len()].copy_from_slice(suf.as_bytes());
        let ext_part = &ext_clean[..ext_clean.len().min(3)];
        short[8..8 + ext_part.len()].copy_from_slice(ext_part.as_bytes());
        if !used.contains(&short) {
            used.push(short);
            return short;
        }
    }
    // 닿지 않는다. 첫 후보를 돌려준다.
    let mut short = [b' '; 11];
    short[..8].copy_from_slice(&stem_clean.as_bytes()[..8.min(stem_clean.len())]);
    short
}

// 긴 이름 항목들을 만든다.
fn fat_lfn_entries(name: &str, short: &[u8; 11]) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    // 종단 널까지 넣을 수 있게 올림한다.
    let total = ((units.len() + 13) / 13).max(1);
    let checksum = fat_short_checksum(short);
    let mut out = Vec::new();
    let mut seq = total as u8;
    let mut idx = total as i32 - 1;
    while idx >= 0 {
        let mut entry = [0u8; 32];
        let mut seq_byte = (idx as u8) + 1;
        if idx as u8 + 1 == total as u8 {
            seq_byte |= 0x40;
        }
        entry[0] = seq_byte;
        entry[11] = 0x0F;
        entry[13] = checksum;
        let base = idx as usize * 13;
        let slots: [(usize, usize); 3] = [(1, 5), (14, 6), (28, 2)];
        let mut char_pos = 0usize;
        for (off, len) in slots {
            for i in 0..len {
                let global = base + char_pos;
                let value: u16 = if global < units.len() {
                    units[global]
                } else if global == units.len() {
                    0x0000
                } else {
                    0xFFFF
                };
                entry[off + i * 2..off + i * 2 + 2].copy_from_slice(&value.to_le_bytes());
                char_pos += 1;
            }
        }
        let _ = seq;
        out.extend_from_slice(&entry);
        idx -= 1;
        seq = seq.saturating_sub(1);
    }
    out
}

// 디렉터리 항목 하나를 만든다.
fn fat_dir_entry(
    short: &[u8; 11],
    is_dir: bool,
    first_cluster: u32,
    size: u64,
    mtime: i64,
) -> [u8; 32] {
    let mut entry = [0u8; 32];
    entry[0..11].copy_from_slice(short);
    entry[11] = if is_dir { 0x10 } else { 0x20 };
    let (date, time) = {
        if mtime > 0 {
            let (y, m, d, hh, mm, ss) = crate::util::unix_to_civil(mtime);
            let year = y.clamp(1980, 2107);
            (
                ((((year - 1980) as u32) << 9 | ((m as u32) << 5) | d as u32) as u16),
                ((((hh as u32) << 11) | ((mm as u32) << 5) | ((ss as u32) / 2)) as u16),
            )
        } else {
            (0x21, 0)
        }
    };
    entry[14..16].copy_from_slice(&time.to_le_bytes());
    entry[16..18].copy_from_slice(&date.to_le_bytes());
    entry[18..20].copy_from_slice(&date.to_le_bytes());
    entry[22..24].copy_from_slice(&time.to_le_bytes());
    entry[24..26].copy_from_slice(&date.to_le_bytes());
    entry[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
    entry[28..32].copy_from_slice(&(size as u32).to_le_bytes());
    entry
}

/// FAT disk-image writer (FAT12/FAT16 superfloppy).
pub struct ImgWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> ImgWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    // 트리를 이미지로 만든다.
    fn build_image(root: &FatNode) -> Vec<u8> {
        let cluster_size: u64 = 512;
        let total_data_clusters = root.cluster_count(cluster_size) - 2;
        let fat12 = total_data_clusters < 4085;
        let fat_bytes_per_entry: u64 = if fat12 { 3 } else { 4 };
        // FAT12는 두 항목이 세 바이트를 나눈다.
        let fat_entries = total_data_clusters + 2;
        let fat_size_raw = if fat12 {
            fat_entries * 3 / 2 + 2
        } else {
            fat_entries * 2
        };
        let _ = fat_bytes_per_entry;
        let fat_sectors = fat_size_raw.div_ceil(512).max(1);
        let root_entries: u64 = 512;
        let root_sectors = root_entries * 32 / 512;
        // 디렉터리 클러스터와 파일 클러스터들을 순서대로 할당한다.
        let mut chains: Vec<Vec<u32>> = Vec::new();
        let mut next_cluster: u32 = 2;
        fn alloc_chain(
            node: &FatNode,
            next_cluster: &mut u32,
            chains: &mut Vec<Vec<u32>>,
            cluster_size: u64,
        ) -> (u32, Vec<u32>) {
            let count = if node.is_dir {
                let entries_count = 2 + node.children.len() as u64;
                entries_count * 32 / cluster_size + 1
            } else {
                0
            };
            let _ = count;
            (0, Vec::new())
        }
        let _ = alloc_chain;
        // 실제 할당은 아래 재귀 함수에서 한다.
        fn assign_clusters(
            node: &mut FatNode,
            next: &mut u32,
            chains: &mut Vec<Vec<u32>>,
            cluster_size: u64,
        ) {
            let needed: u64 = if node.is_dir {
                let entries_count = 2 + node.children.len() as u64;
                (entries_count * 32).div_ceil(cluster_size).max(1)
            } else {
                (node.data.len() as u64).div_ceil(cluster_size).max(1)
            };
            let start = *next;
            let mut chain: Vec<u32> = Vec::new();
            for _ in 0..needed {
                chain.push(*next);
                *next += 1;
            }
            node.first_cluster = start;
            chains.push(chain);
            if node.is_dir {
                for child in node.children.iter_mut() {
                    assign_clusters(child, next, chains, cluster_size);
                }
            }
        }
        let root_clone_size = root.cluster_count(cluster_size);
        let mut root_owned = FatNode {
            name: String::new(),
            is_dir: true,
            data: Vec::new(),
            mtime: root.mtime,
            first_cluster: 0,
            children: Vec::new(),
        };
        fn clone_tree(node: &FatNode) -> FatNode {
            FatNode {
                name: node.name.clone(),
                is_dir: node.is_dir,
                data: node.data.clone(),
                mtime: node.mtime,
                first_cluster: 0,
                children: node.children.iter().map(clone_tree).collect(),
            }
        }
        root_owned.children = root.children.iter().map(clone_tree).collect();
        assign_clusters(&mut root_owned, &mut next_cluster, &mut chains, cluster_size);
        let data_clusters = (next_cluster - 2) as u64;
        let _ = root_clone_size;
        let _ = data_clusters;
        let total_sectors = 1 + 2 * fat_sectors + root_sectors + (next_cluster as u64 - 2);
        let mut image = vec![0u8; (total_sectors * 512) as usize];
        // 부트 섹터이다.
        image[0] = 0xEB;
        image[1] = 0x3C;
        image[2] = 0x90;
        image[3..11].copy_from_slice(b"ZIPLIB  ");
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 1;
        image[14..16].copy_from_slice(&1u16.to_le_bytes());
        image[16] = 2;
        image[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
        if total_sectors <= 0xFFFF {
            image[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
        }
        image[21] = 0xF8;
        image[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
        image[24..26].copy_from_slice(&63u16.to_le_bytes());
        image[26..28].copy_from_slice(&255u16.to_le_bytes());
        if total_sectors > 0xFFFF {
            image[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        }
        image[38] = 0x29;
        image[39..43].copy_from_slice(&0x51B0_1234u32.to_le_bytes());
        image[43..54].copy_from_slice(b"ZIPLIB     ");
        image[54..62].copy_from_slice(if fat12 { b"FAT12   " } else { b"FAT16   " });
        image[510] = 0x55;
        image[511] = 0xAA;
        // FAT을 채운다.
        let fat_start = 512usize;
        let eoc: u32 = if fat12 { 0xFFF } else { 0xFFFF };
        let mut set_fat = |image: &mut [u8], idx: u32, value: u16| {
            if fat12 {
                let byte_off = (idx as usize) * 3 / 2;
                let base = (image[fat_start + byte_off] as u32)
                    | ((image[fat_start + byte_off + 1] as u32) << 8);
                let packed = if idx % 2 == 0 {
                    (base & 0xF000) | value as u32
                } else {
                    (base & 0x000F) | ((value as u32) << 4)
                };
                image[fat_start + byte_off] = (packed & 0xFF) as u8;
                image[fat_start + byte_off + 1] = ((packed >> 8) & 0xFF) as u8;
                image[fat_start + byte_off + 2] = ((packed >> 16) & 0xFF) as u8;
            } else {
                let off = fat_start + idx as usize * 2;
                image[off..off + 2].copy_from_slice(&value.to_le_bytes());
            }
        };
        set_fat(&mut image, 0, (0xF00 | 0xF8) as u16);
        set_fat(&mut image, 1, 0xFFFF);
        // 클러스터 체인을 쓴다. 할당 순서와 같은 순서로 chains를 만들었다.
        fn write_chains(
            node: &FatNode,
            image: &mut [u8],
            fat_start: usize,
            fat12: bool,
            eoc: u32,
        ) {
            let _ = (image, fat_start, fat12, eoc, node);
        }
        // 할당된 체인들을 각 노드에서 다시 따라가며 FAT에 넣는다.
        fn apply_chain<F: FnMut(&mut [u8], u32, u16)>(
            node: &FatNode,
            image: &mut [u8],
            set: &mut F,
            eoc: u32,
            cluster_size: u64,
        ) {
            let needed: u64 = if node.is_dir {
                (2 + node.children.len() as u64) * 32 / cluster_size + 1
            } else {
                (node.data.len() as u64).div_ceil(cluster_size).max(1)
            };
            let mut cur = node.first_cluster;
            for i in 1..needed {
                set(image, cur, (cur + 1) as u16);
                cur += 1;
            }
            set(image, cur, eoc as u16);
            if node.is_dir {
                for child in &node.children {
                    apply_chain(child, image, set, eoc, cluster_size);
                }
            }
        }
        {
            let mut setter = |image: &mut [u8], idx: u32, value: u16| {
                set_fat(image, idx, value);
            };
            apply_chain(&root_owned, &mut image, &mut setter, eoc, cluster_size);
        }
        // 두 번째 FAT에 복사한다.
        let fat_len = (fat_sectors * 512) as usize;
        image.copy_within(fat_start..fat_start + fat_len, fat_start + fat_len);
        // 디렉터리와 파일을 쓴다.
        let root_dir_start = 512 + 2 * fat_len;
        let data_start = root_dir_start + (root_sectors as usize * 512);
        fn write_node_data(node: &FatNode, image: &mut [u8], data_start: usize, cluster_size: u64) {
            if !node.is_dir {
                let off = data_start + ((node.first_cluster - 2) as usize) * (cluster_size as usize);
                let end = (off + node.data.len()).min(image.len());
                image[off..end].copy_from_slice(&node.data[..end - off]);
            }
            for child in &node.children {
                write_node_data(child, image, data_start, cluster_size);
            }
        }
        write_node_data(&root_owned, &mut image, data_start, cluster_size);
        // 디렉터리 항목들을 쓴다.
        fn write_dir_entries(
            node: &FatNode,
            image: &mut [u8],
            area_start: usize,
            parent_cluster: u32,
            data_start: usize,
            cluster_size: u64,
        ) {
            let mut pos = area_start;
            let mut used_short: Vec<[u8; 11]> = Vec::new();
            let mut emit = |image: &mut [u8], pos: &mut usize, bytes: &[u8]| {
                image[*pos..*pos + bytes.len()].copy_from_slice(bytes);
                *pos += bytes.len();
            };
            let self_short = b".          ";
            let parent_short = b"..         ";
            let self_entry = fat_dir_entry(self_short, true, node.first_cluster, 0, node.mtime);
            emit(image, &mut pos, &self_entry);
            let parent_entry = fat_dir_entry(parent_short, true, parent_cluster, 0, node.mtime);
            emit(image, &mut pos, &parent_entry);
            for child in &node.children {
                let short = fat_make_short(&child.name, &mut used_short);
                if fat_short_name_for(&child.name).is_none() || short != fat_short_name_for(&child.name).unwrap_or([0u8; 11]) {
                    // 긴 이름이 필요하면 LFN 항목을 먼저 쓴다.
                    let needs_lfn = fat_short_name_for(&child.name).map(|s| s != short).unwrap_or(true);
                    if needs_lfn {
                        let lfn = fat_lfn_entries(&child.name, &short);
                        emit(image, &mut pos, &lfn);
                    }
                }
                let entry = fat_dir_entry(&short, child.is_dir, child.first_cluster, if child.is_dir { 0 } else { child.data.len() as u64 }, child.mtime);
                emit(image, &mut pos, &entry);
            }
            let _ = data_start;
            let _ = cluster_size;
        }
        // 루트 디렉터리를 쓴다.
        {
            let mut pos = root_dir_start;
            let mut used_short: Vec<[u8; 11]> = Vec::new();
            for child in &root_owned.children {
                let short = fat_make_short(&child.name, &mut used_short);
                let needs_lfn = match fat_short_name_for(&child.name) {
                    Some(s) => s != short,
                    None => true,
                };
                if needs_lfn {
                    let lfn = fat_lfn_entries(&child.name, &short);
                    image[pos..pos + lfn.len()].copy_from_slice(&lfn);
                    pos += lfn.len();
                }
                let entry = fat_dir_entry(&short, child.is_dir, child.first_cluster, if child.is_dir { 0 } else { child.data.len() as u64 }, child.mtime);
                image[pos..pos + 32].copy_from_slice(&entry);
                pos += 32;
            }
        }
        // 하위 디렉터리들을 쓴다.
        fn write_subdirs(
            node: &FatNode,
            image: &mut [u8],
            data_start: usize,
            cluster_size: u64,
        ) {
            for child in &node.children {
                if child.is_dir {
                    let area = data_start + ((child.first_cluster - 2) as usize) * (cluster_size as usize);
                    write_dir_entries(child, image, area, node.first_cluster, data_start, cluster_size);
                    write_subdirs(child, image, data_start, cluster_size);
                }
            }
        }
        write_subdirs(&root_owned, &mut image, data_start, cluster_size);
        image
    }

    // 모은 항목들로 이미지를 만든다.
    fn build(&mut self) -> Vec<u8> {
        let mut root = FatNode::new_dir("");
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
                if meta.times.mtime > 0 {
                    dir.mtime = meta.times.mtime;
                }
            } else {
                node.children.push(FatNode {
                    name: last.to_string(),
                    is_dir: false,
                    data: data.clone(),
                    mtime: meta.times.mtime,
                    first_cluster: 0,
                    children: Vec::new(),
                });
            }
        }
        Self::build_image(&root)
    }
}

impl<W: Write> crate::format::FormatWriter for ImgWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("img writer: no current entry"))?;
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
        let image = self.build();
        let w = self.inner.as_mut().unwrap();
        w.write_all(&image)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::EntryKind;
    use std::io::Cursor;

    const SECTOR: usize = 512;

    fn set16(img: &mut [u8], off: usize, v: u16) {
        img[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn set32(img: &mut [u8], off: usize, v: u32) {
        img[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn dos_date(y: u16, m: u16, d: u16) -> u16 {
        ((y - 1980) << 9) | (m << 5) | d
    }
    fn dos_time(h: u16, m: u16, s: u16) -> u16 {
        (h << 11) | (m << 5) | (s / 2)
    }
    fn dos_name(base: &str, ext: &str) -> [u8; 11] {
        let mut n = [b' '; 11];
        n[..base.len()].copy_from_slice(base.as_bytes());
        if !ext.is_empty() {
            n[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
        }
        n
    }
    fn make_entry(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(name);
        e[11] = attr;
        set16(&mut e, 14, dos_time(1, 2, 4));
        set16(&mut e, 16, dos_date(2024, 1, 2));
        set16(&mut e, 18, dos_date(2024, 1, 2));
        set16(&mut e, 22, dos_time(12, 34, 56));
        set16(&mut e, 24, dos_date(2024, 3, 4));
        set16(&mut e, 26, cluster);
        set32(&mut e, 28, size);
        e
    }
    fn set_fat12(img: &mut [u8], cluster: usize, val: u16) {
        let off = SECTOR + cluster * 3 / 2;
        let cur = u16::from_le_bytes([img[off], img[off + 1]]);
        let new = if cluster % 2 == 0 {
            (cur & 0xF000) | (val & 0x0FFF)
        } else {
            (cur & 0x000F) | ((val & 0x0FFF) << 4)
        };
        img[off..off + 2].copy_from_slice(&new.to_le_bytes());
    }
    fn lfn_entries(long: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
        let mut units: Vec<u16> = long.encode_utf16().collect();
        units.push(0);
        while units.len() % 13 != 0 {
            units.push(0xFFFF);
        }
        let parts = units.len() / 13;
        let mut out = Vec::new();
        for part in (0..parts).rev() {
            let mut e = [0u8; 32];
            e[0] = ((part + 1) as u8) | if part == parts - 1 { 0x40 } else { 0 };
            e[11] = 0x0F;
            e[13] = lfn_checksum(short);
            let chars = &units[part * 13..(part + 1) * 13];
            let mut offs = [0usize; 13];
            for i in 0..5 {
                offs[i] = 1 + i * 2;
            }
            for i in 5..11 {
                offs[i] = 14 + (i - 5) * 2;
            }
            for i in 11..13 {
                offs[i] = 28 + (i - 11) * 2;
            }
            for (i, &ch) in chars.iter().enumerate() {
                e[offs[i]..offs[i] + 2].copy_from_slice(&ch.to_le_bytes());
            }
            out.push(e);
        }
        out
    }
    fn hello_content() -> Vec<u8> {
        let mut v = vec![b'A'; 512];
        v.extend_from_slice(&[b'B'; 88]);
        v
    }
    fn coff(cluster: usize) -> usize {
        (3 + (cluster - 2)) * SECTOR
    }

    /// Minimal FAT12 superfloppy: 512B sectors, 1 sector/cluster,
    /// reserved=1, 1 FAT of 1 sector, 16 root entries, 8 sectors total.
    /// Clusters: 2-3 = HELLO.TXT (600 bytes), 4 = SUBDIR, 5 = INNER.TXT,
    /// 6 = file with a long name.
    fn build_image() -> Vec<u8> {
        let hello = hello_content();
        let inner: &[u8] = b"inner-data";
        let lfn_data: &[u8] = b"lfn-data!";
        let total_sectors = 8usize;
        let mut img = vec![0u8; total_sectors * SECTOR];

        img[0] = 0xEB;
        img[1] = 0x3C;
        img[2] = 0x90;
        img[3..11].copy_from_slice(b"MSDOS5.0");
        set16(&mut img, 11, 512);
        img[13] = 1;
        set16(&mut img, 14, 1);
        img[16] = 1;
        set16(&mut img, 17, 16);
        set16(&mut img, 19, total_sectors as u16);
        img[21] = 0xF8;
        set16(&mut img, 22, 1);
        set16(&mut img, 24, 63);
        set16(&mut img, 26, 255);
        img[510] = 0x55;
        img[511] = 0xAA;

        set_fat12(&mut img, 0, 0xFF8);
        set_fat12(&mut img, 1, 0xFFF);
        set_fat12(&mut img, 2, 3);
        set_fat12(&mut img, 3, 0xFFF);
        set_fat12(&mut img, 4, 0xFFF);
        set_fat12(&mut img, 5, 0xFFF);
        set_fat12(&mut img, 6, 0xFFF);

        let lfn_short = dos_name("LONGFI~1", "TXT");
        let mut root: Vec<[u8; 32]> = Vec::new();
        root.push(make_entry(b"TESTVOLUME ", 0x08, 0, 0));
        root.push(make_entry(
            &dos_name("HELLO", "TXT"),
            0x20,
            2,
            hello.len() as u32,
        ));
        root.push(make_entry(&dos_name("SUBDIR", ""), 0x10, 4, 0));
        root.extend(lfn_entries("long file name.txt", &lfn_short));
        root.push(make_entry(&lfn_short, 0x20, 6, lfn_data.len() as u32));
        let mut deleted = make_entry(&dos_name("DELETED", "TXT"), 0x20, 0, 0);
        deleted[0] = 0xE5;
        root.push(deleted);
        let root_off = 2 * SECTOR;
        for (i, e) in root.iter().enumerate() {
            img[root_off + i * 32..root_off + (i + 1) * 32].copy_from_slice(e);
        }

        let sub: Vec<[u8; 32]> = vec![
            make_entry(&dos_name(".", ""), 0x10, 4, 0),
            make_entry(&dos_name("..", ""), 0x10, 0, 0),
            make_entry(&dos_name("INNER", "TXT"), 0x20, 5, inner.len() as u32),
        ];
        let sub_off = coff(4);
        for (i, e) in sub.iter().enumerate() {
            img[sub_off + i * 32..sub_off + (i + 1) * 32].copy_from_slice(e);
        }

        img[coff(2)..coff(2) + 512].copy_from_slice(&hello[..512]);
        img[coff(3)..coff(3) + 88].copy_from_slice(&hello[512..]);
        img[coff(5)..coff(5) + inner.len()].copy_from_slice(inner);
        img[coff(6)..coff(6) + lfn_data.len()].copy_from_slice(lfn_data);
        img
    }

    fn collect(r: &mut ImgReader<Cursor<Vec<u8>>>) -> Vec<(EntryMetadata, Vec<u8>)> {
        let mut got = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            let data = r.read_to_end().unwrap();
            got.push((m, data));
        }
        got
    }

    #[test]
    fn superfloppy_listing_and_contents() {
        let mut r = ImgReader::new(Cursor::new(build_image())).unwrap();
        let got = collect(&mut r);
        let names: Vec<&str> = got.iter().map(|(m, _)| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "HELLO.TXT",
                "SUBDIR",
                "SUBDIR/INNER.TXT",
                "long file name.txt"
            ]
        );
        assert_eq!(got[0].0.kind, EntryKind::File);
        assert_eq!(got[1].0.kind, EntryKind::Directory);
        assert_eq!(got[0].1, hello_content());
        assert_eq!(got[1].1, Vec::<u8>::new());
        assert_eq!(got[2].1, b"inner-data".to_vec());
        assert_eq!(got[3].1, b"lfn-data!".to_vec());
        assert_eq!(got[0].0.size, 600);
        assert_eq!(got[0].0.times.mtime, civil_to_unix(2024, 3, 4, 12, 34, 56));
        assert_eq!(r.archive_metadata().entry_count, 4);
        assert_eq!(r.archive_metadata().comment.as_deref(), Some("TESTVOLUME"));
    }

    #[test]
    fn partial_reads_span_clusters() {
        let mut r = ImgReader::new(Cursor::new(build_image())).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "HELLO.TXT");
        let mut buf = vec![0u8; 100];
        assert_eq!(r.read(&mut buf).unwrap(), 100);
        assert_eq!(buf, vec![b'A'; 100]);
        let rest = r.read_to_end().unwrap();
        let mut expected = vec![b'A'; 412];
        expected.extend_from_slice(&[b'B'; 88]);
        assert_eq!(rest, expected);
        assert_eq!(r.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn mbr_wrapped_fat12() {
        let mut inner_img = build_image();
        set32(&mut inner_img, 28, 1); // hidden sectors = MBR size
        let mut img = vec![0u8; SECTOR];
        img[446 + 4] = 0x01;
        set32(&mut img, 446 + 8, 1);
        set32(&mut img, 446 + 12, (inner_img.len() / SECTOR) as u32);
        img[510] = 0x55;
        img[511] = 0xAA;
        img.extend_from_slice(&inner_img);

        let mut r = ImgReader::new(Cursor::new(img)).unwrap();
        let got = collect(&mut r);
        let names: Vec<&str> = got.iter().map(|(m, _)| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "HELLO.TXT",
                "SUBDIR",
                "SUBDIR/INNER.TXT",
                "long file name.txt"
            ]
        );
        assert_eq!(got[0].1, hello_content());
        assert_eq!(got[2].1, b"inner-data".to_vec());
    }

    #[test]
    fn fat32_root_cluster_chain() {
        // Minimal FAT32 superfloppy: reserved=1, 1 FAT of 1 sector, no fixed
        // root directory (rootEntryCount=0), root cluster = 2.  The cluster
        // count is small, so this also exercises the FAT32 structural signal.
        let data: &[u8] = b"fat32-data";
        let mut img = vec![0u8; 16 * SECTOR];
        img[0] = 0xEB;
        img[1] = 0x3C;
        img[2] = 0x90;
        set16(&mut img, 11, 512);
        img[13] = 1;
        set16(&mut img, 14, 1);
        img[16] = 1;
        set16(&mut img, 17, 0);
        img[21] = 0xF8;
        set16(&mut img, 19, 0);
        set16(&mut img, 22, 0);
        set32(&mut img, 32, 16);
        set32(&mut img, 36, 1);
        set32(&mut img, 44, 2);
        img[510] = 0x55;
        img[511] = 0xAA;
        for (c, v) in [
            (0u32, 0x0FFF_FFF8u32),
            (1, 0xFFFF_FFFF),
            (2, 0x0FFF_FFFF),
            (3, 0x0FFF_FFFF),
        ] {
            set32(&mut img, SECTOR + (c as usize) * 4, v);
        }
        // Data region starts at sector 2; cluster 2 = root dir, 3 = file data.
        let root_off = 2 * SECTOR;
        let e1 = make_entry(&dos_name("FAT32", "TXT"), 0x20, 3, data.len() as u32);
        img[root_off..root_off + 32].copy_from_slice(&e1);
        let e2 = make_entry(&dos_name("EMPTY", "TXT"), 0x20, 0, 0);
        img[root_off + 32..root_off + 64].copy_from_slice(&e2);
        img[3 * SECTOR..3 * SECTOR + data.len()].copy_from_slice(data);

        let mut r = ImgReader::new(Cursor::new(img)).unwrap();
        let got = collect(&mut r);
        let names: Vec<&str> = got.iter().map(|(m, _)| m.name.as_str()).collect();
        assert_eq!(names, ["FAT32.TXT", "EMPTY.TXT"]);
        assert_eq!(got[0].1, b"fat32-data".to_vec());
        assert_eq!(got[1].1, Vec::<u8>::new());
    }

    #[test]
    fn fat16_by_cluster_count() {
        // 4220 sectors, 17 FAT sectors, 1-sector root dir: 4201 clusters,
        // which is in the FAT16 range (>= 4085).  Image is ~2.1 MiB.
        let content: Vec<u8> = {
            let mut v = vec![b'X'; 512];
            v.extend_from_slice(&[b'Y'; 88]);
            v
        };
        let mut img = vec![0u8; 4220 * SECTOR];
        img[0] = 0xEB;
        img[1] = 0x3C;
        img[2] = 0x90;
        set16(&mut img, 11, 512);
        img[13] = 1;
        set16(&mut img, 14, 1);
        img[16] = 1;
        set16(&mut img, 17, 16);
        set16(&mut img, 19, 4220);
        img[21] = 0xF8;
        set16(&mut img, 22, 17);
        img[510] = 0x55;
        img[511] = 0xAA;
        // FAT16 chain 2 -> 3 -> EOC at sector 1.
        set16(&mut img, SECTOR + 2 * 2, 3);
        set16(&mut img, SECTOR + 3 * 2, 0xFFFF);
        let root_off = (1 + 17) * SECTOR;
        let e = make_entry(&dos_name("FILE16", "TXT"), 0x20, 2, content.len() as u32);
        img[root_off..root_off + 32].copy_from_slice(&e);
        let data_off = (1 + 17 + 1) * SECTOR; // cluster 2
        img[data_off..data_off + 512].copy_from_slice(&content[..512]);
        img[data_off + SECTOR..data_off + SECTOR + 88].copy_from_slice(&content[512..]);

        let mut r = ImgReader::new(Cursor::new(img)).unwrap();
        let got = collect(&mut r);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.name, "FILE16.TXT");
        assert_eq!(got[0].1, content);
    }

    #[test]
    fn rejects_non_fat_images() {
        assert!(matches!(
            ImgReader::new(Cursor::new(vec![0u8; 4096])),
            Err(Error::InvalidHeader(_))
        ));
        assert!(matches!(
            ImgReader::new(Cursor::new(Vec::<u8>::new())),
            Err(Error::InvalidHeader(_))
        ));
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 FAT 이미지를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Img)).unwrap();
        writer.add_data("dir/hello.txt", b"hello fat world").unwrap();
        writer.add_data("long file name.bin", b"long name data").unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = ImgReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            if meta.kind == crate::entry::EntryKind::File {
                seen.push((meta.name.clone(), data));
            }
        }
        assert!(seen.iter().any(|(n, d)| n == "dir/hello.txt" && d == b"hello fat world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "long file name.bin" && d == b"long name data"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "empty.bin" && d.is_empty()), "{seen:?}");
    }

}
