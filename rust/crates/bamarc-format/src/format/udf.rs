//! UDF (Universal Disk Format, ECMA-167) reader.
//!
//! The directory tree is walked eagerly in [`UdfReader::new`] into an
//! in-memory index of file byte ranges, matching the style of the ISO 9660
//! reader.  Supported:
//!
//! * Anchor Volume Descriptor Pointer (tag 2) at sector 256 (trailing anchors
//!   are tried as a fallback), with the main or reserve Volume Descriptor
//!   Sequence containing Primary Volume (1), Partition (5), Logical Volume (6)
//!   and Terminating (8) descriptors,
//! * type 1 partition maps (volume sequence / partition number); the
//!   partition-reference -> partition-start mapping is honoured,
//! * the (first) File Set Descriptor (256) and its root directory ICB,
//! * File Entries (261) and Extended File Entries (266) with short (8-byte),
//!   long (16-byte) and extended (20-byte) allocation descriptors, plus
//!   inline data descriptors,
//! * recursive directory walking over File Identifier Descriptors (257),
//!   skipping parent (0x08) and deleted (0x04) entries.
//!
//! Descriptor CRCs / tag checksums are ignored, as readers commonly accept
//! images with bad or absent CRCs.  Explicitly unsupported (reported as
//! `Error::unsupported_format`, never silently skipped): type 2 partition
//! maps (virtual / sparable / metadata partitions), multi-volume sets,
//! multiple logical volumes, chained allocation extents (allocation
//! descriptor type 3 with a non-zero length), and a logical block size that
//! differs from the sector size discovered from the anchor.
//!
//! Reference: ECMA-167 parts 3/4 and the 7-Zip UDF reader
//! (`CPP/7zip/Archive/Udf/UdfIn.cpp`), whose field offsets are followed here.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

// Descriptor tags (ECMA-167 / 7-Zip DESC_TYPE_*).
const TAG_PRIMARY_VOLUME: u16 = 1;
const TAG_ANCHOR: u16 = 2;
const TAG_PARTITION: u16 = 5;
const TAG_LOGICAL_VOLUME: u16 = 6;
const TAG_TERMINATING: u16 = 8;
const TAG_FILE_SET: u16 = 256;
const TAG_FILE_ID: u16 = 257;
const TAG_FILE_ENTRY: u16 = 261;
const TAG_EXTENDED_FILE_ENTRY: u16 = 266;

// ICB file types (ECMA 4/14.6.6).
const ICB_FILE_TYPE_DIRECTORY: u8 = 4;
const ICB_FILE_TYPE_REGULAR: u8 = 5;
const ICB_FILE_TYPE_REAL_TIME: u8 = 249;

// File Identifier Descriptor characteristics (ECMA 4/14.4.3).
const FID_CHAR_DELETED: u8 = 1 << 2;
const FID_CHAR_PARENT: u8 = 1 << 3;

/// Cap on eagerly indexed entries, guarding against corrupt images.
const MAX_ENTRIES: usize = 1_000_000;
/// Cap on directory nesting depth.
const MAX_DEPTH: u32 = 64;

/// A `long_ad` / `ext_ad` location: length, logical block, partition ref.
#[derive(Debug, Clone, Copy)]
struct LongAd {
    len: u32,
    pos: u32,
    part_ref: u16,
}

/// A resolved byte range in the underlying image.
#[derive(Debug, Clone, Copy)]
struct Extent {
    offset: u64,
    len: u64,
    sparse: bool,
}

#[derive(Debug, Clone)]
struct Partition {
    number: u16,
    pos: u32,
    len: u32,
}

#[derive(Debug, Clone)]
struct RawLogVol {
    file_set: LongAd,
    /// Logical block size in bytes from the descriptor.
    block_size: u64,
    /// Partition numbers in partition-map order (index = partition ref).
    map_partitions: Vec<u16>,
}

#[derive(Debug, Default)]
struct VdsInfo {
    partitions: Vec<Partition>,
    log_vols: Vec<RawLogVol>,
    comment: Option<String>,
    max_volume_sequence: u16,
}

/// Sector / logical-block geometry plus partitions indexed by reference.
struct Layout {
    sector_size: u64,
    block_size: u64,
    partitions: Vec<Partition>,
}

impl Layout {
    fn partition(&self, reference: u16) -> Result<&Partition> {
        self.partitions
            .get(reference as usize)
            .ok_or_else(|| Error::corrupted("udf: invalid partition reference"))
    }

    fn block_offset(&self, part: &Partition, block: u32) -> Result<u64> {
        let part_bytes = (part.pos as u64)
            .checked_mul(self.sector_size)
            .ok_or_else(|| Error::corrupted("udf: offset overflow"))?;
        let block_bytes = (block as u64)
            .checked_mul(self.block_size)
            .ok_or_else(|| Error::corrupted("udf: offset overflow"))?;
        part_bytes
            .checked_add(block_bytes)
            .ok_or_else(|| Error::corrupted("udf: offset overflow"))
    }
}

/// Parsed File Entry (261) / Extended File Entry (266).
struct FileEntryInfo {
    file_type: u8,
    size: u64,
    extents: Vec<Extent>,
    inline: Option<Vec<u8>>,
    mtime: i64,
    atime: i64,
    ctime: i64,
    uid: u32,
    gid: u32,
    perms: u32,
}

impl FileEntryInfo {
    fn is_directory(&self) -> bool {
        self.file_type == ICB_FILE_TYPE_DIRECTORY
    }

    fn is_regular(&self) -> bool {
        self.file_type == ICB_FILE_TYPE_REGULAR || self.file_type == ICB_FILE_TYPE_REAL_TIME
    }
}

struct IndexEntry {
    meta: EntryMetadata,
    extents: Vec<Extent>,
    inline: Option<Vec<u8>>,
}

enum CurrentKind {
    Extents {
        extents: Vec<Extent>,
        extent_idx: usize,
        extent_off: u64,
    },
    Inline {
        data: Vec<u8>,
        pos: usize,
    },
}

struct Current {
    remaining: u64,
    kind: CurrentKind,
}

/// UDF reader.  The whole directory tree is indexed by [`UdfReader::new`];
/// entry bodies are then streamed from their recorded allocation extents.
pub struct UdfReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    entries: Vec<IndexEntry>,
    idx: usize,
    current: Option<Current>,
}

impl<R: Read + Seek> UdfReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let file_len = inner.seek(SeekFrom::End(0))?;
        if file_len == 0 {
            return Err(Error::invalid_header("udf: empty image"));
        }

        // Anchor Volume Descriptor Pointer (tag 2): logical sector 256 in a
        // 2048-byte sector (or 512-byte sector), falling back to the anchors
        // near the end of the volume.
        let mut candidates: Vec<(u64, u64)> = vec![(256 * 2048, 2048), (256 * 512, 512)];
        if file_len >= 2048 {
            candidates.push((file_len - 2048, 2048));
        }
        if file_len >= 256 * 2048 {
            candidates.push((file_len - 256 * 2048, 2048));
        }
        let mut anchor: Option<(u64, Vec<u8>)> = None;
        for (offset, sector) in candidates {
            if offset.saturating_add(sector) > file_len {
                continue;
            }
            let mut buf = vec![0u8; sector as usize];
            if read_at(&mut inner, offset, &mut buf).is_err() {
                continue;
            }
            if tag_id(&buf) == TAG_ANCHOR {
                anchor = Some((sector, buf));
                break;
            }
        }
        let (sector_size, anchor_buf) = anchor.ok_or_else(|| {
            Error::invalid_header("udf: anchor volume descriptor pointer not found")
        })?;

        // Main (and, as fallback, reserve) volume descriptor sequence extents:
        // ECMA 3/7.1 extent = length u32, location u32.
        let (main_len, main_pos) = parse_extent(&anchor_buf, 16)?;
        let (reserve_len, reserve_pos) = parse_extent(&anchor_buf, 24)?;
        let mut vds = parse_vds(&mut inner, main_pos, main_len, sector_size)?;
        if vds.log_vols.is_empty()
            && reserve_len > 0
            && (reserve_pos != main_pos || reserve_len != main_len)
        {
            let reserve = parse_vds(&mut inner, reserve_pos, reserve_len, sector_size)?;
            if !reserve.log_vols.is_empty() {
                vds = reserve;
            }
        }
        if vds.log_vols.is_empty() {
            return Err(Error::invalid_header("udf: no logical volume descriptor"));
        }
        let VdsInfo {
            partitions,
            log_vols,
            comment,
            max_volume_sequence,
        } = vds;
        let mut entries: Vec<IndexEntry> = Vec::new();
        // 논리 볼륨마다 파일 집합을 따로 순회합니다.
        for raw in &log_vols {
            if raw.map_partitions.is_empty() {
                return Err(Error::corrupted(
                    "udf: logical volume has no partition maps",
                ));
            }
            // Resolve partition references (map order) to Partition descriptors.
            let mut resolved = Vec::with_capacity(raw.map_partitions.len());
            for number in &raw.map_partitions {
                let part = partitions
                    .iter()
                    .find(|p| p.number == *number)
                    .ok_or_else(|| {
                        Error::corrupted("udf: partition map references unknown partition")
                    })?;
                resolved.push(part.clone());
            }
            let layout = Layout {
                sector_size,
                block_size: raw.block_size,
                partitions: resolved,
            };

            // File Set Descriptor (tag 256): root directory ICB is a long_ad.
            if raw.file_set.len == 0 {
                return Err(Error::corrupted("udf: empty file set location"));
            }
            let fsd_part = layout.partition(raw.file_set.part_ref)?;
            let fsd_offset = layout.block_offset(fsd_part, raw.file_set.pos)?;
            let mut fsd = vec![0u8; layout.block_size as usize];
            read_at(&mut inner, fsd_offset, &mut fsd)?;
            if tag_id(&fsd) != TAG_FILE_SET {
                return Err(Error::corrupted("udf: file set descriptor not found"));
            }
            let root_icb = parse_long_ad(&fsd, 400)?;

            let root_info = read_file_entry(&mut inner, &layout, &root_icb)?;
            if !root_info.is_directory() {
                return Err(Error::corrupted("udf: root file entry is not a directory"));
            }
            let mut ancestors: HashSet<(u16, u32)> = HashSet::new();
            ancestors.insert((root_icb.part_ref, root_icb.pos));
            walk_directory(
                &mut inner,
                &layout,
                root_info,
                "",
                0,
                &mut entries,
                &mut ancestors,
            )?;
        }

        let mut meta = ArchiveMetadata {
            format: Format::Udf,
            volume_count: u32::from(max_volume_sequence.max(1)),
            comment,
            ..Default::default()
        };
        meta.entry_count = entries.len() as u64;
        for entry in &entries {
            meta.total_size += entry.meta.size;
            meta.compressed_size += entry.meta.compressed_size;
        }
        Ok(Self {
            inner,
            meta,
            entries,
            idx: 0,
            current: None,
        })
    }
}

impl<R: Read + Seek> FormatReader for UdfReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        let Some(entry) = self.entries.get(self.idx) else {
            self.current = None;
            return Ok(None);
        };
        let meta = entry.meta.clone();
        let extents = entry.extents.clone();
        let inline = entry.inline.clone();
        let size = entry.meta.size;
        self.idx += 1;
        self.current = Some(match inline {
            Some(data) => Current {
                remaining: size,
                kind: CurrentKind::Inline { data, pos: 0 },
            },
            None => Current {
                remaining: size,
                kind: CurrentKind::Extents {
                    extents,
                    extent_idx: 0,
                    extent_off: 0,
                },
            },
        });
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(current) = self.current.as_mut() else {
            return Ok(0);
        };
        if current.remaining == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(current.remaining) as usize;
        match &mut current.kind {
            CurrentKind::Inline { data, pos } => {
                if *pos >= data.len() {
                    current.remaining = 0;
                    return Ok(0);
                }
                let n = want.min(data.len() - *pos);
                buf[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
                current.remaining -= n as u64;
                Ok(n)
            }
            CurrentKind::Extents {
                extents,
                extent_idx,
                extent_off,
            } => loop {
                if *extent_idx >= extents.len() {
                    current.remaining = 0;
                    return Ok(0);
                }
                let extent = extents[*extent_idx];
                let ext_remaining = extent.len - *extent_off;
                if ext_remaining == 0 {
                    *extent_idx += 1;
                    *extent_off = 0;
                    continue;
                }
                if extent.sparse {
                    let n = want.min(ext_remaining as usize);
                    buf[..n].fill(0);
                    *extent_off += n as u64;
                    current.remaining -= n as u64;
                    if *extent_off >= extent.len {
                        *extent_idx += 1;
                        *extent_off = 0;
                    }
                    return Ok(n);
                }
                let n = want.min(ext_remaining as usize);
                let offset = extent.offset + *extent_off;
                self.inner.seek(SeekFrom::Start(offset))?;
                let got = self.inner.read(&mut buf[..n])?;
                if got == 0 {
                    current.remaining = 0;
                    return Err(Error::corrupted("udf: unexpected end of file data"));
                }
                *extent_off += got as u64;
                current.remaining -= got as u64;
                if *extent_off >= extent.len {
                    *extent_idx += 1;
                    *extent_off = 0;
                }
                return Ok(got);
            },
        }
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

/// Read a whole volume descriptor sequence (one descriptor per sector).
/// ECMA 3/10.x offsets follow 7-Zip's `UdfIn.cpp` parse code.
fn parse_vds<R: Read + Seek>(
    inner: &mut R,
    extent_pos: u32,
    extent_len: u32,
    sector: u64,
) -> Result<VdsInfo> {
    let mut info = VdsInfo::default();
    if extent_len == 0 {
        return Ok(info);
    }
    let count = extent_len as u64 / sector;
    if count > 1_000_000 {
        return Err(Error::corrupted(
            "udf: volume descriptor sequence too large",
        ));
    }
    for i in 0..count {
        let offset = (extent_pos as u64)
            .checked_mul(sector)
            .and_then(|b| b.checked_add(i.saturating_mul(sector)))
            .ok_or_else(|| Error::corrupted("udf: offset overflow"))?;
        let mut buf = vec![0u8; sector as usize];
        read_at(inner, offset, &mut buf)?;
        match tag_id(&buf) {
            TAG_TERMINATING => break,
            TAG_PRIMARY_VOLUME => {
                // MaximumVolumeSequenceNumber @58을 기록만 하고 이 이미지의 파티션은 그대로 읽습니다.
                info.max_volume_sequence = info.max_volume_sequence.max(rd16(&buf, 58)?);
                if info.comment.is_none() {
                    let label = decode_fixed(buf.get(24..56).unwrap_or(&[]));
                    if !label.is_empty() {
                        info.comment = Some(label);
                    }
                }
            }
            TAG_PARTITION => {
                // Flags @20, Number @22, AccessType @184, Pos @188, Len @192.
                info.partitions.push(Partition {
                    number: rd16(&buf, 22)?,
                    pos: rd32(&buf, 188)?,
                    len: rd32(&buf, 192)?,
                });
            }
            TAG_LOGICAL_VOLUME => {
                let block_size = rd32(&buf, 212)? as u64;
                if block_size == 0 {
                    return Err(Error::corrupted("udf: zero logical block size"));
                }
                if block_size > (1 << 20) {
                    return Err(Error::unsupported_format(
                        "udf: logical block size too large",
                    ));
                }
                let file_set = parse_long_ad(&buf, 248)?;
                let map_table_len = rd32(&buf, 264)? as usize;
                let num_maps = rd32(&buf, 268)?;
                if num_maps > 64 {
                    return Err(Error::corrupted("udf: too many partition maps"));
                }
                let maps_start = 440usize;
                let maps_end = maps_start
                    .checked_add(map_table_len)
                    .ok_or_else(|| Error::corrupted("udf: partition map overflow"))?;
                if maps_end > buf.len() {
                    return Err(Error::corrupted(
                        "udf: partition map table exceeds descriptor",
                    ));
                }
                let mut map_partitions = Vec::with_capacity(num_maps as usize);
                let mut pos = maps_start;
                for _ in 0..num_maps {
                    if pos + 2 > maps_end || pos + 2 > buf.len() {
                        return Err(Error::corrupted("udf: truncated partition map"));
                    }
                    let map_type = buf[pos];
                    let map_len = buf[pos + 1] as usize;
                    if map_len < 2 || pos + map_len > maps_end {
                        return Err(Error::corrupted("udf: invalid partition map length"));
                    }
                    match map_type {
                        1 => {
                            if map_len < 6 {
                                return Err(Error::corrupted("udf: short type 1 partition map"));
                            }
                            // VolumeSequenceNumber @+2, PartitionNumber @+4.
                            // 이 이미지 안의 파티션이면 볼륨 번호와 관계없이 읽습니다.
                            map_partitions.push(rd16(&buf, pos + 4)?);
                        }
                        2 => {
                            return Err(Error::unsupported_format(
                                "udf: type 2 partition map (virtual/sparable/metadata)",
                            ));
                        }
                        _ => {
                            return Err(Error::unsupported_format(
                                "udf: unknown partition map type",
                            ))
                        }
                    }
                    pos += map_len;
                }
                info.log_vols.push(RawLogVol {
                    file_set,
                    block_size,
                    map_partitions,
                });
            }
            _ => {}
        }
    }
    Ok(info)
}

/// 할당 디스크립터들을 파싱하고 연속 확장이 있으면 이어서 읽습니다.
#[allow(clippy::too_many_arguments)]
fn collect_extents<R: Read + Seek>(
    inner: &mut R,
    layout: &Layout,
    lad: &LongAd,
    buf: &[u8],
    stride: usize,
    desc_type: u16,
    info: &mut FileEntryInfo,
    total: &mut u64,
    depth: u32,
    visited: &mut HashSet<(u16, u32)>,
) -> Result<()> {
    if depth > 32 {
        return Err(Error::corrupted("udf: chained allocation too deep"));
    }
    let mut pos = 0usize;
    while pos + stride <= buf.len() {
        let raw_len = rd32(buf, pos)?;
        let alloc_type = raw_len >> 30;
        let elen = (raw_len & 0x3fff_ffff) as u64;
        if elen == 0 {
            pos += stride;
            continue;
        }
        let (epos, part_ref) = if desc_type == 0 {
            (rd32(buf, pos + 4)?, lad.part_ref)
        } else {
            (rd32(buf, pos + 4)?, rd16(buf, pos + 8)?)
        };
        if alloc_type == 3 {
            // 연속 확장은 다음 디스크립터 블록을 읽어서 재귀적으로 파싱합니다.
            if !visited.insert((part_ref, epos)) {
                return Err(Error::corrupted("udf: chained allocation cycle"));
            }
            let cpart = layout.partition(part_ref)?;
            let coff = layout.block_offset(cpart, epos)?;
            let mut chain: Vec<u8> = Vec::new();
            let mut done = 0u64;
            while done < elen {
                let chunk = (elen - done).min(8192) as usize;
                let start = chain.len();
                chain.resize(start + chunk, 0);
                read_at(inner, coff + done, &mut chain[start..])?;
                done += chunk as u64;
            }
            collect_extents(
                inner,
                layout,
                lad,
                &chain,
                stride,
                desc_type,
                info,
                total,
                depth + 1,
                visited,
            )?;
            pos += stride;
            continue;
        }
        *total += elen;
        let epart = layout.partition(part_ref)?;
        let eoffset = layout.block_offset(epart, epos)?;
        if alloc_type == 0 {
            // Recorded and allocated: must lie inside the partition.
            let end = (epos as u64)
                .checked_mul(layout.block_size)
                .and_then(|b| b.checked_add(elen))
                .ok_or_else(|| Error::corrupted("udf: allocation extent overflow"))?;
            if end > epart.len as u64 * layout.sector_size {
                return Err(Error::corrupted("udf: allocation extent outside partition"));
            }
        }
        info.extents.push(Extent {
            offset: eoffset,
            len: elen,
            sparse: alloc_type != 0,
        });
        pos += stride;
    }
    Ok(())
}

/// Parse and resolve the File Entry at `lad` (one logical block).
fn read_file_entry<R: Read + Seek>(
    inner: &mut R,
    layout: &Layout,
    lad: &LongAd,
) -> Result<FileEntryInfo> {
    if lad.len == 0 {
        return Err(Error::corrupted("udf: empty file entry location"));
    }
    let part = layout.partition(lad.part_ref)?;
    let offset = layout.block_offset(part, lad.pos)?;
    let mut buf = vec![0u8; layout.block_size as usize];
    read_at(inner, offset, &mut buf)?;

    let tag = tag_id(&buf);
    let extended = match tag {
        TAG_FILE_ENTRY => false,
        TAG_EXTENDED_FILE_ENTRY => true,
        _ => return Err(Error::corrupted("udf: expected file entry descriptor")),
    };
    // ICBTag @16: FileType @+11, Flags @+18 (bits 0-1: allocation desc type).
    let file_type = *buf
        .get(27)
        .ok_or_else(|| Error::corrupted("udf: truncated file entry"))?;
    let desc_type = rd16(&buf, 34)? & 3;

    // Extended File Entry inserts ObjectSize and CreationTime (+40 bytes).
    let ext_off: usize = if extended { 40 } else { 0 };
    let size = rd64(&buf, 56)?;
    // Access / Modification / Attribute times (@72/@84/@96, shifted if
    // extended, which also carries CreationTime between Modification and
    // Attribute).
    let (atime_off, mtime_off, create_off) = if extended {
        (80usize, 92usize, Some(104usize))
    } else {
        (72usize, 84usize, None)
    };
    let atime = decode_timestamp(buf.get(atime_off..atime_off + 12).unwrap_or(&[]));
    let mtime = decode_timestamp(buf.get(mtime_off..mtime_off + 12).unwrap_or(&[]));
    // CreationTime exists only in Extended File Entries; plain File Entries
    // have no creation time (@96 there is AttributeTime), so report 0.
    let ctime = match create_off {
        Some(off) => decode_timestamp(buf.get(off..off + 12).unwrap_or(&[])),
        None => 0,
    };
    let uid = rd32(&buf, 36)?;
    let gid = rd32(&buf, 40)?;
    let perms = rd32(&buf, 44)?;

    // L_EA @168+ext, L_AD @172+ext; descriptors follow EA at 176+ext.
    let l_ea = rd32(&buf, 168 + ext_off)? as usize;
    let l_ad = rd32(&buf, 172 + ext_off)? as usize;
    let alloc_start = 176 + ext_off + l_ea;
    let alloc_end = alloc_start
        .checked_add(l_ad)
        .ok_or_else(|| Error::corrupted("udf: allocation descriptor overflow"))?;
    if alloc_end > buf.len() {
        return Err(Error::corrupted(
            "udf: allocation descriptors exceed file entry block",
        ));
    }

    let mut info = FileEntryInfo {
        file_type,
        size,
        extents: Vec::new(),
        inline: None,
        mtime,
        atime,
        ctime,
        uid,
        gid,
        perms,
    };

    if desc_type == 3 {
        // Inline data: the "allocation descriptors" area holds the data.
        info.inline = Some(buf[alloc_start..alloc_end].to_vec());
        return Ok(info);
    }
    let stride: usize = match desc_type {
        0 => 8,  // short_ad
        1 => 16, // long_ad
        _ => 20, // extended_ad (desc_type == 2)
    };
    let mut total: u64 = 0;
    let mut visited: HashSet<(u16, u32)> = HashSet::new();
    collect_extents(
        inner,
        layout,
        lad,
        &buf[alloc_start..alloc_end],
        stride,
        desc_type,
        &mut info,
        &mut total,
        0,
        &mut visited,
    )?;
    if total < size {
        return Err(Error::corrupted(
            "udf: allocation descriptors shorter than file size",
        ));
    }
    Ok(info)
}

/// Read an entry's data (used for directories during the walk).
fn read_entry_data<R: Read + Seek>(inner: &mut R, info: &FileEntryInfo) -> Result<Vec<u8>> {
    if let Some(data) = &info.inline {
        let n = (info.size as usize).min(data.len());
        return Ok(data[..n].to_vec());
    }
    let mut out = Vec::with_capacity(info.size.min(1 << 20) as usize);
    let mut remaining = info.size;
    for extent in &info.extents {
        if remaining == 0 {
            break;
        }
        let take = extent.len.min(remaining);
        if extent.sparse {
            let mut left = take;
            while left > 0 {
                let chunk = left.min(8192) as usize;
                out.resize(out.len() + chunk, 0);
                left -= chunk as u64;
            }
        } else {
            // Chunked so a corrupt huge extent cannot force a huge
            // up-front allocation before the underlying EOF check.
            let mut done: u64 = 0;
            while done < take {
                let chunk = (take - done).min(8192) as usize;
                let start = out.len();
                out.resize(start + chunk, 0);
                read_at(inner, extent.offset + done, &mut out[start..])?;
                done += chunk as u64;
            }
        }
        remaining -= take;
    }
    Ok(out)
}

fn entry_meta(name: String, info: &FileEntryInfo, is_dir: bool) -> EntryMetadata {
    let mut meta = if is_dir {
        EntryMetadata::directory(name)
    } else {
        EntryMetadata::file(name)
    };
    if !is_dir {
        meta.size = info.size;
        meta.compressed_size = info.size;
    }
    meta.times.mtime = info.mtime;
    meta.times.atime = info.atime;
    meta.times.ctime = info.ctime;
    if info.uid != u32::MAX {
        meta.uid = info.uid;
    }
    if info.gid != u32::MAX {
        meta.gid = info.gid;
    }
    // ECMA Permissions low bits mirror POSIX mode bits (owner rwx = bits
    // 8/7/6, group = 5/4/3, other = 2/1/0).
    let mode = info.perms & 0o777;
    if mode != 0 {
        meta.permissions = if is_dir {
            Permissions::directory(mode)
        } else {
            Permissions::regular(mode)
        };
    }
    meta
}

/// Depth-first walk of one directory `FileEntry` and its subtree.
#[allow(clippy::too_many_arguments)]
fn walk_directory<R: Read + Seek>(
    inner: &mut R,
    layout: &Layout,
    dir_info: FileEntryInfo,
    prefix: &str,
    depth: u32,
    entries: &mut Vec<IndexEntry>,
    ancestors: &mut HashSet<(u16, u32)>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::corrupted("udf: directory nesting too deep"));
    }
    let data = read_entry_data(inner, &dir_info)?;
    let block = layout.block_size as usize;
    let mut pos = 0usize;
    while pos + 38 <= data.len() {
        if tag_id(&data[pos..]) == 0 {
            if data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            // FIDs never cross a logical block: skip block padding.
            let next = (pos / block + 1) * block;
            if next <= pos {
                break;
            }
            pos = next;
            continue;
        }
        if tag_id(&data[pos..]) != TAG_FILE_ID {
            return Err(Error::corrupted("udf: invalid file identifier descriptor"));
        }
        // FileCharacteristics @18, L_FI @19, ICB (long_ad) @20, L_IU @36.
        let characteristics = data[pos + 18];
        let id_len = data[pos + 19] as usize;
        let icb = parse_long_ad(&data, pos + 20)?;
        let imp_len = rd16(&data, pos + 36)? as usize;
        let name_start = pos + 38 + imp_len;
        let name_end = name_start + id_len;
        if name_end > data.len() {
            return Err(Error::corrupted(
                "udf: file identifier exceeds directory data",
            ));
        }
        let next_pos = pos + ((38 + imp_len + id_len + 3) & !3);
        if characteristics & (FID_CHAR_DELETED | FID_CHAR_PARENT) != 0
            || id_len == 0
            || icb.len == 0
        {
            pos = next_pos;
            continue;
        }
        let name = decode_dstring(&data[name_start..name_end]);
        if name.is_empty() || name == "." || name == ".." {
            pos = next_pos;
            continue;
        }
        if entries.len() >= MAX_ENTRIES {
            return Err(Error::corrupted("udf: too many entries"));
        }
        let child_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let info = read_file_entry(inner, layout, &icb)?;
        pos = next_pos;
        if info.is_directory() {
            entries.push(IndexEntry {
                meta: entry_meta(format!("{child_path}/"), &info, true),
                extents: Vec::new(),
                inline: None,
            });
            let key = (icb.part_ref, icb.pos);
            if !ancestors.contains(&key) {
                ancestors.insert(key);
                let result = walk_directory(
                    inner,
                    layout,
                    info,
                    &child_path,
                    depth + 1,
                    entries,
                    ancestors,
                );
                ancestors.remove(&key);
                result?;
            }
        } else if info.is_regular() {
            let meta = entry_meta(child_path, &info, false);
            entries.push(IndexEntry {
                meta,
                extents: info.extents,
                inline: info.inline,
            });
        }
        // Other ICB file types (FIFO, devices, symlinks, ...) are not listed.
    }
    Ok(())
}

fn read_at<R: Read + Seek>(inner: &mut R, offset: u64, buf: &mut [u8]) -> Result<()> {
    inner.seek(SeekFrom::Start(offset))?;
    inner.read_exact(buf)?;
    Ok(())
}

fn tag_id(buf: &[u8]) -> u16 {
    rd16(buf, 0).unwrap_or(0)
}

fn parse_extent(buf: &[u8], offset: usize) -> Result<(u32, u32)> {
    Ok((rd32(buf, offset)?, rd32(buf, offset + 4)?))
}

fn parse_long_ad(buf: &[u8], offset: usize) -> Result<LongAd> {
    Ok(LongAd {
        len: rd32(buf, offset)?,
        pos: rd32(buf, offset + 4)?,
        part_ref: rd16(buf, offset + 8)?,
    })
}

fn rd16(buf: &[u8], offset: usize) -> Result<u16> {
    let s = buf
        .get(offset..offset + 2)
        .ok_or_else(|| Error::corrupted("udf: truncated descriptor"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(buf: &[u8], offset: usize) -> Result<u32> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or_else(|| Error::corrupted("udf: truncated descriptor"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd64(buf: &[u8], offset: usize) -> Result<u64> {
    let s = buf
        .get(offset..offset + 8)
        .ok_or_else(|| Error::corrupted("udf: truncated descriptor"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Decode an ECMA d-string: compression byte 8 (8-bit) or 16 (UTF-16BE).
/// Byte-to-char mapping for the 8-bit form is Latin-1, matching ECMA's
/// 8-bit character set for the common (ASCII) case and preserving >=0x80.
fn decode_dstring(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut s = match bytes[0] {
        16 => {
            let units: Vec<u16> = bytes[1..]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => bytes[1..].iter().map(|&b| b as char).collect(),
    };
    while s.ends_with('\0') {
        s.pop();
    }
    s
}

/// Decode a fixed-size d-string field (length in its last byte).
fn decode_fixed(field: &[u8]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let declared = field[field.len() - 1] as usize;
    if declared == 0 {
        return String::new();
    }
    let n = declared.min(field.len() - 1);
    decode_dstring(&field[..n])
}

/// Decode an ECMA 12-byte timestamp as UTC; zero/invalid fields yield 0.
fn decode_timestamp(b: &[u8]) -> i64 {
    if b.len() < 12 {
        return 0;
    }
    let year = rd16(b, 2).unwrap_or(0) as i64;
    let (month, day, hour, minute, second) = (
        b[4] as i64,
        b[5] as i64,
        b[6] as i64,
        b[7] as i64,
        b[8] as i64,
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return 0;
    }
    // TimeZone @0: signed 12-bit minutes east of UTC (-2048 = undefined);
    // wall-clock fields are local, so UTC = fields - offset.
    let tz_raw = rd16(b, 0).unwrap_or(0) & 0xfff;
    let tz = if tz_raw & 0x800 != 0 {
        tz_raw as i64 - 4096
    } else {
        tz_raw as i64
    };
    let tz = if (-1440..=1440).contains(&tz) { tz } else { 0 };
    crate::util::civil_to_unix(year, month, day, hour, minute, second) - tz * 60
}

// UDF 쓰기용 트리 노드이다.
struct UdfNode {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
    times: FileTimes,
    perms: u32,
    uid: u32,
    gid: u32,
    children: Vec<UdfNode>,
    fe_block: u32,
    data_block: u32,
    dir_size: u64,
}

impl UdfNode {
    fn new_dir(name: &str) -> Self {
        Self {
            name: name.to_string(),
            is_dir: true,
            data: Vec::new(),
            times: FileTimes::default(),
            perms: 0o755,
            uid: 0,
            gid: 0,
            children: Vec::new(),
            fe_block: 0,
            data_block: 0,
            dir_size: 0,
        }
    }

    fn child_dir_mut(&mut self, name: &str) -> &mut UdfNode {
        if let Some(pos) = self.children.iter().position(|c| c.is_dir && c.name == name) {
            return &mut self.children[pos];
        }
        self.children.push(UdfNode::new_dir(name));
        self.children.last_mut().unwrap()
    }
}

const UDF_SECTOR: usize = 2048;
const UDF_BLOCK: usize = 2048;
const UDF_PART_POS: u32 = 300;

// ECMA-167 설명자 CRC를 계산한다.
fn udf_ecma_crc(data: &[u8]) -> u16 {
    let mut crc: u32 = 0;
    for &byte in data {
        crc ^= (byte as u32) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
            } else {
                crc = (crc << 1) & 0xFFFF;
            }
        }
    }
    crc as u16
}

// 설명자 태그를 마무리한다. 태그 식별자와 버전은 이미 채워져 있어야 한다.
fn udf_finish_tag(buf: &mut [u8], location: u32) {
    buf[2..4].copy_from_slice(&2u16.to_le_bytes());
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());
    buf[12..16].copy_from_slice(&location.to_le_bytes());
    let crc_len = buf.len().saturating_sub(16);
    let crc = udf_ecma_crc(&buf[16..]);
    buf[8..10].copy_from_slice(&crc.to_le_bytes());
    buf[10..12].copy_from_slice(&(crc_len as u16).to_le_bytes());
    let checksum: u8 = buf[..16]
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 4)
        .map(|(_, b)| *b)
        .fold(0u8, |a, b| a.wrapping_add(b));
    buf[4] = checksum;
}

fn udf_put16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn udf_put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn udf_put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn udf_put_long_ad(buf: &mut [u8], off: usize, len: u32, pos: u32, part_ref: u16) {
    udf_put32(buf, off, len);
    udf_put32(buf, off + 4, pos);
    udf_put16(buf, off + 8, part_ref);
}

// ECMA 12바이트 타임스탬프를 쓴다.
fn udf_encode_ts(buf: &mut [u8], off: usize, secs: i64) {
    let (year, month, day, hour, minute, second) = crate::util::unix_to_civil(secs.max(0));
    udf_put16(buf, off, 0x0800);
    udf_put16(buf, off + 2, year.clamp(0, 65535) as u16);
    buf[off + 4] = month.clamp(0, 255) as u8;
    buf[off + 5] = day.clamp(0, 255) as u8;
    buf[off + 6] = hour.clamp(0, 255) as u8;
    buf[off + 7] = minute.clamp(0, 255) as u8;
    buf[off + 8] = second.clamp(0, 255) as u8;
}

// 이름을 d-string으로 인코딩한다.
fn udf_encode_name(name: &str) -> Vec<u8> {
    if name.is_ascii() {
        let mut v = vec![8u8];
        v.extend_from_slice(name.as_bytes());
        v
    } else {
        let mut v = vec![16u8];
        for u in name.encode_utf16() {
            v.extend_from_slice(&u.to_be_bytes());
        }
        v
    }
}

// 파일 식별 설명자 레코드 하나를 만든다.
fn udf_fid(name_enc: &[u8], chars: u8, icb_pos: u32, location: u32) -> Vec<u8> {
    let mut v = vec![0u8; 38];
    udf_put16(&mut v, 0, TAG_FILE_ID);
    udf_put16(&mut v, 16, 1);
    v[18] = chars;
    v[19] = name_enc.len() as u8;
    udf_put_long_ad(&mut v, 20, UDF_BLOCK as u32, icb_pos, 0);
    udf_put16(&mut v, 36, 0);
    v.extend_from_slice(name_enc);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    udf_finish_tag(&mut v, location);
    v
}

// 레코드를 블록 경계를 넘지 않게 덧붙인다.
fn udf_push_fid(buf: &mut Vec<u8>, rec: &[u8]) {
    let within = buf.len() % UDF_BLOCK;
    if within != 0 && rec.len() > UDF_BLOCK - within {
        buf.resize(buf.len() + (UDF_BLOCK - within), 0);
    }
    buf.extend_from_slice(rec);
}

// 디렉터리 자료 길이를 잰다.
fn udf_dir_len(node: &UdfNode) -> u64 {
    let mut buf: Vec<u8> = Vec::new();
    let parent: Vec<u8> = Vec::new();
    udf_push_fid(&mut buf, &udf_fid(&parent, 0x09, 0, 0));
    for child in &node.children {
        let enc = udf_encode_name(&child.name);
        let chars = if child.is_dir { 0x03 } else { 0x01 };
        udf_push_fid(&mut buf, &udf_fid(&enc, chars, child.fe_block, 0));
    }
    buf.len() as u64
}

// 블록을 배정한다.
fn udf_assign(node: &mut UdfNode, next: &mut u32) {
    node.fe_block = *next;
    *next += 1;
    if node.is_dir {
        node.dir_size = udf_dir_len(node);
        let blocks = node.dir_size.div_ceil(UDF_BLOCK as u64) as u32;
        node.data_block = *next;
        *next += blocks;
    } else {
        let blocks = (node.data.len() as u64).div_ceil(UDF_BLOCK as u64) as u32;
        node.data_block = *next;
        *next += blocks;
    }
    for child in node.children.iter_mut() {
        udf_assign(child, next);
    }
}

// 파일 항목 블록을 만든다.
fn udf_file_entry(node: &UdfNode, physical: u32) -> Vec<u8> {
    let mut buf = vec![0u8; UDF_BLOCK];
    udf_put16(&mut buf, 0, TAG_FILE_ENTRY);
    udf_put16(&mut buf, 20, 4);
    buf[27] = if node.is_dir { ICB_FILE_TYPE_DIRECTORY } else { ICB_FILE_TYPE_REGULAR };
    udf_put32(&mut buf, 36, node.uid);
    udf_put32(&mut buf, 40, node.gid);
    let perms = if node.perms & 0o777 != 0 {
        node.perms & 0o777
    } else if node.is_dir {
        0o755
    } else {
        0o644
    };
    udf_put32(&mut buf, 44, perms);
    udf_put16(&mut buf, 48, 1);
    let size = if node.is_dir { node.dir_size } else { node.data.len() as u64 };
    udf_put64(&mut buf, 56, size);
    udf_put64(&mut buf, 64, size.div_ceil(UDF_BLOCK as u64));
    udf_encode_ts(&mut buf, 72, node.times.atime);
    udf_encode_ts(&mut buf, 84, node.times.mtime);
    udf_encode_ts(&mut buf, 96, node.times.mtime);
    let data_blocks = size.div_ceil(UDF_BLOCK as u64);
    if data_blocks > 0 {
        udf_put32(&mut buf, 172, 8);
        udf_put32(&mut buf, 176, (data_blocks * UDF_BLOCK as u64) as u32);
        udf_put32(&mut buf, 180, node.data_block);
    }
    udf_finish_tag(&mut buf, physical);
    buf
}

// 디렉터리 자료를 만든다.
fn udf_dir_data(node: &UdfNode, parent_fe: u32) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    let loc_of = |buf: &Vec<u8>, data_block: u32| -> u32 {
        UDF_PART_POS + data_block + (buf.len() / UDF_BLOCK) as u32
    };
    let parent = udf_fid(&[], 0x09, parent_fe, loc_of(&buf, node.data_block));
    udf_push_fid(&mut buf, &parent);
    for child in &node.children {
        let enc = udf_encode_name(&child.name);
        let chars = if child.is_dir { 0x03 } else { 0x01 };
        let loc = loc_of(&buf, node.data_block);
        let rec = udf_fid(&enc, chars, child.fe_block, loc);
        udf_push_fid(&mut buf, &rec);
    }
    buf
}

fn udf_write_node(out: &mut Vec<u8>, node: &UdfNode, parent_fe: u32) {
    let fe_off = ((UDF_PART_POS + node.fe_block) as usize) * UDF_SECTOR;
    let fe = udf_file_entry(node, UDF_PART_POS + node.fe_block);
    out[fe_off..fe_off + UDF_BLOCK].copy_from_slice(&fe);
    let data_off = ((UDF_PART_POS + node.data_block) as usize) * UDF_SECTOR;
    if node.is_dir {
        let data = udf_dir_data(node, parent_fe);
        out[data_off..data_off + data.len()].copy_from_slice(&data);
        for child in &node.children {
            udf_write_node(out, child, node.fe_block);
        }
    } else {
        out[data_off..data_off + node.data.len()].copy_from_slice(&node.data);
    }
}

/// UDF archive writer (readable subset: anchor, VDS, one partition).
pub struct UdfWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> UdfWriter<W> {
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
        let mut root = UdfNode::new_dir("");
        for (meta, data) in &self.entries {
            let parts: Vec<&str> = meta
                .name
                .split('/')
                .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                .collect();
            if parts.is_empty() {
                continue;
            }
            for part in &parts {
                if udf_encode_name(part).len() > 255 {
                    return Err(Error::corrupted("udf: file name too long"));
                }
            }
            let mut node = &mut root;
            for part in &parts[..parts.len() - 1] {
                node = node.child_dir_mut(part);
            }
            let last = parts[parts.len() - 1];
            if meta.kind == crate::entry::EntryKind::Directory {
                let dir = node.child_dir_mut(last);
                dir.times = meta.times;
                if meta.permissions.0 & 0o777 != 0 {
                    dir.perms = meta.permissions.0 & 0o777;
                }
            } else {
                node.children.push(UdfNode {
                    name: last.to_string(),
                    is_dir: false,
                    data: data.clone(),
                    times: meta.times,
                    perms: meta.permissions.0 & 0o777,
                    uid: meta.uid,
                    gid: meta.gid,
                    children: Vec::new(),
                    fe_block: 0,
                    data_block: 0,
                    dir_size: 0,
                });
            }
        }
        let mut next: u32 = 1;
        udf_assign(&mut root, &mut next);
        let partition_blocks = next;
        let total_sectors = (UDF_PART_POS + partition_blocks) as usize;
        let mut out = vec![0u8; total_sectors * UDF_SECTOR];
        let sector_off = |sec: u32| -> usize { sec as usize * UDF_SECTOR };

        // 앵커이다.
        {
            let mut buf = vec![0u8; UDF_SECTOR];
            udf_put16(&mut buf, 0, TAG_ANCHOR);
            udf_put32(&mut buf, 16, 4 * UDF_SECTOR as u32);
            udf_put32(&mut buf, 20, 257);
            udf_put32(&mut buf, 24, 4 * UDF_SECTOR as u32);
            udf_put32(&mut buf, 28, 257);
            udf_finish_tag(&mut buf, 256);
            let off = sector_off(256);
            out[off..off + UDF_SECTOR].copy_from_slice(&buf);
        }
        // 기본 볼륨 설명자이다.
        {
            let mut buf = vec![0u8; UDF_SECTOR];
            udf_put16(&mut buf, 0, TAG_PRIMARY_VOLUME);
            let vol = udf_encode_name("ziplib");
            buf[24..24 + vol.len()].copy_from_slice(&vol);
            buf[24 + 31] = vol.len() as u8;
            udf_put16(&mut buf, 56, 1);
            udf_put16(&mut buf, 58, 1);
            udf_finish_tag(&mut buf, 257);
            let off = sector_off(257);
            out[off..off + UDF_SECTOR].copy_from_slice(&buf);
        }
        // 파티션 설명자이다.
        {
            let mut buf = vec![0u8; UDF_SECTOR];
            udf_put16(&mut buf, 0, TAG_PARTITION);
            udf_put16(&mut buf, 20, 1);
            udf_put16(&mut buf, 22, 0);
            udf_put32(&mut buf, 184, 1);
            udf_put32(&mut buf, 188, UDF_PART_POS);
            udf_put32(&mut buf, 192, partition_blocks);
            udf_finish_tag(&mut buf, 258);
            let off = sector_off(258);
            out[off..off + UDF_SECTOR].copy_from_slice(&buf);
        }
        // 논리 볼륨 설명자이다.
        {
            let mut buf = vec![0u8; UDF_SECTOR];
            udf_put16(&mut buf, 0, TAG_LOGICAL_VOLUME);
            udf_put32(&mut buf, 212, UDF_BLOCK as u32);
            udf_put_long_ad(&mut buf, 248, UDF_BLOCK as u32, 0, 0);
            udf_put32(&mut buf, 264, 6);
            udf_put32(&mut buf, 268, 1);
            buf[440] = 1;
            buf[441] = 6;
            udf_put16(&mut buf, 442, 1);
            udf_put16(&mut buf, 444, 0);
            udf_finish_tag(&mut buf, 259);
            let off = sector_off(259);
            out[off..off + UDF_SECTOR].copy_from_slice(&buf);
        }
        // 종료 설명자이다.
        {
            let mut buf = vec![0u8; UDF_SECTOR];
            udf_put16(&mut buf, 0, TAG_TERMINATING);
            udf_finish_tag(&mut buf, 260);
            let off = sector_off(260);
            out[off..off + UDF_SECTOR].copy_from_slice(&buf);
        }
        // 파일 집합 설명자이다.
        {
            let mut buf = vec![0u8; UDF_BLOCK];
            udf_put16(&mut buf, 0, TAG_FILE_SET);
            udf_encode_ts(&mut buf, 16, root.times.mtime);
            udf_put_long_ad(&mut buf, 400, UDF_BLOCK as u32, root.fe_block, 0);
            udf_finish_tag(&mut buf, UDF_PART_POS);
            let off = sector_off(UDF_PART_POS);
            out[off..off + UDF_BLOCK].copy_from_slice(&buf);
        }
        udf_write_node(&mut out, &root, root.fe_block);

        let w = self.inner.as_mut().unwrap();
        w.write_all(&out)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for UdfWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("udf writer: no current entry"))?;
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

    const SECTOR: usize = 2048;
    const PART_POS: usize = 300; // first sector of partition 0
    const HELLO: &[u8] = b"Hello, UDF!\x00\xffbinary";
    const NESTED: &[u8] = b"nested-content-12345";
    const INLINE: &[u8] = b"inline-data!";
    const DEEP: &[u8] = b"deep bytes";

    fn off(sec: usize) -> usize {
        sec * SECTOR
    }

    fn put16(img: &mut [u8], at: usize, v: u16) {
        img[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(img: &mut [u8], at: usize, v: u32) {
        img[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(img: &mut [u8], at: usize, v: u64) {
        img[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn put_tag(img: &mut [u8], sec: usize, id: u16) {
        put16(img, off(sec), id);
        put16(img, off(sec) + 2, 2); // version; CRC fields stay zero (ignored)
        put32(img, off(sec) + 12, sec as u32); // TagLocation
    }

    fn put_long_ad(img: &mut [u8], at: usize, len: u32, pos: u32, part_ref: u16) {
        put32(img, at, len);
        put32(img, at + 4, pos);
        put16(img, at + 8, part_ref);
    }

    // 테스트 픽스처를 만드는 헬퍼라서 인자 개수가 많습니다.
    #[allow(clippy::too_many_arguments)]
    fn put_timestamp(img: &mut [u8], at: usize, year: u16, mo: u8, d: u8, h: u8, mi: u8, s: u8) {
        put16(img, at + 2, year);
        img[at + 4] = mo;
        img[at + 5] = d;
        img[at + 6] = h;
        img[at + 7] = mi;
        img[at + 8] = s;
    }

    fn enc8(s: &str) -> Vec<u8> {
        let mut v = vec![8u8];
        v.extend_from_slice(s.as_bytes());
        v
    }

    fn enc16(s: &str) -> Vec<u8> {
        let mut v = vec![16u8];
        for u in s.encode_utf16() {
            v.extend_from_slice(&u.to_be_bytes());
        }
        v
    }

    fn fid(name_enc: &[u8], chars: u8, icb_pos: u32) -> Vec<u8> {
        let mut v = vec![0u8; 38];
        put16(&mut v, 0, TAG_FILE_ID);
        put16(&mut v, 2, 2);
        put16(&mut v, 16, 1); // FileVersionNumber
        v[18] = chars;
        v[19] = name_enc.len() as u8;
        put_long_ad(&mut v, 20, SECTOR as u32, icb_pos, 0);
        put16(&mut v, 36, 0); // L_IU
        v.extend_from_slice(name_enc);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    /// Write a FileEntry at physical sector `sec` (tag 261).
    /// `desc_type`: 0 short_ad, 1 long_ad, 2 ext_ad, 3 inline data.
    /// `allocs` are (len, logical block, partition ref); ignored for inline.
    // 테스트 픽스처를 만드는 헬퍼라서 인자 개수가 많습니다.
    #[allow(clippy::too_many_arguments)]
    fn file_entry(
        img: &mut [u8],
        sec: usize,
        file_type: u8,
        desc_type: u16,
        size: u64,
        allocs: &[(u32, u32, u16)],
        inline: Option<&[u8]>,
        mtime: (u16, u8, u8, u8, u8, u8),
    ) {
        let b = off(sec);
        put_tag(img, sec, TAG_FILE_ENTRY);
        put16(img, b + 20, 4); // strategy type
        img[b + 27] = file_type;
        put16(img, b + 34, desc_type); // ICBTag flags
        put32(img, b + 36, 1000); // uid
        put32(img, b + 40, 100); // gid
        put32(img, b + 44, 0o644); // permissions
        put16(img, b + 48, 1);
        put64(img, b + 56, size);
        put64(img, b + 64, size.div_ceil(2048));
        put_timestamp(img, b + 72, 2020, 1, 2, 3, 4, 5);
        put_timestamp(
            img,
            b + 84,
            mtime.0,
            mtime.1,
            mtime.2,
            mtime.3,
            mtime.4,
            mtime.5,
        );
        put_timestamp(img, b + 96, 2020, 1, 3, 0, 0, 0);
        put32(img, b + 168, 0); // L_EA
        let stride: usize = match desc_type {
            0 => 8,
            1 => 16,
            2 => 20,
            _ => 0,
        };
        let l_ad: u32 = match inline {
            Some(data) => data.len() as u32,
            None => (allocs.len() * stride) as u32,
        };
        put32(img, b + 172, l_ad);
        let a = b + 176;
        match inline {
            Some(data) => img[a..a + data.len()].copy_from_slice(data),
            None => {
                for (i, &(len, pos, pref)) in allocs.iter().enumerate() {
                    let at = a + i * stride;
                    put32(img, at, len);
                    put32(img, at + 4, pos);
                    if stride >= 16 {
                        put16(img, at + 8, pref);
                    }
                }
            }
        }
    }

    fn build_image() -> Vec<u8> {
        let mut img = vec![0u8; 400 * SECTOR];
        // Partition-relative blocks (physical sector = PART_POS + block):
        // 0 FSD, 1 root FE, 2 root data, 3 hello FE, 4 hello data,
        // 5 sub FE, 6 sub data, 7 nested FE, 8 nested data,
        // 9 inline FE, 10 deep FE, 11 deep data, 12 deep-file FE, 13 deep data.

        // Anchor at sector 256 -> main VDS at sector 257, length 4 sectors.
        put_tag(&mut img, 256, TAG_ANCHOR);
        put32(&mut img, off(256) + 16, 4 * SECTOR as u32);
        put32(&mut img, off(256) + 20, 257);
        put32(&mut img, off(256) + 24, 4 * SECTOR as u32);
        put32(&mut img, off(256) + 28, 257);

        // Primary volume (257).
        put_tag(&mut img, 257, TAG_PRIMARY_VOLUME);
        let vol = enc8("TESTVOL");
        img[off(257) + 24..off(257) + 24 + vol.len()].copy_from_slice(&vol);
        img[off(257) + 24 + 31] = vol.len() as u8;
        put16(&mut img, off(257) + 56, 1);
        put16(&mut img, off(257) + 58, 1);

        // Partition (258): number 0, starts at PART_POS, 100 sectors.
        put_tag(&mut img, 258, TAG_PARTITION);
        put16(&mut img, off(258) + 20, 1);
        put16(&mut img, off(258) + 22, 0);
        put32(&mut img, off(258) + 184, 1);
        put32(&mut img, off(258) + 188, PART_POS as u32);
        put32(&mut img, off(258) + 192, 100);

        // Logical volume (259): block 2048, one type-1 map -> partition 0.
        put_tag(&mut img, 259, TAG_LOGICAL_VOLUME);
        put32(&mut img, off(259) + 212, SECTOR as u32);
        put_long_ad(&mut img, off(259) + 248, SECTOR as u32, 0, 0); // FSD at block 0
        put32(&mut img, off(259) + 264, 6); // map table length
        put32(&mut img, off(259) + 268, 1); // number of partition maps
        img[off(259) + 440] = 1; // map type 1
        img[off(259) + 441] = 6; // map length
        put16(&mut img, off(259) + 442, 1); // volume sequence number
        put16(&mut img, off(259) + 444, 0); // partition number

        // Terminating (260).
        put_tag(&mut img, 260, TAG_TERMINATING);

        // File Set Descriptor (block 0): root ICB -> block 1.
        put_tag(&mut img, PART_POS, TAG_FILE_SET);
        put_long_ad(&mut img, off(PART_POS) + 400, SECTOR as u32, 1, 0);

        // Directory data.
        let mut root_data: Vec<u8> = Vec::new();
        root_data.extend(fid(&[], 0x09, 1)); // parent (existence|parent), unnamed
        root_data.extend(fid(&enc8("deleted.txt"), 0x04, 999)); // deleted: skipped, ICB bogus
        root_data.extend(fid(&enc16("hello.txt"), 0x01, 3));
        root_data.extend(fid(&enc8("inline.txt"), 0x01, 9));
        root_data.extend(fid(&enc8("sub"), 0x03, 5)); // existence|directory

        let mut sub_data: Vec<u8> = Vec::new();
        sub_data.extend(fid(&[], 0x08, 1));
        sub_data.extend(fid(&enc16("nested.txt"), 0x01, 7));
        sub_data.extend(fid(&enc8("deep"), 0x03, 10));

        let mut deep_data: Vec<u8> = Vec::new();
        deep_data.extend(fid(&[], 0x08, 5));
        deep_data.extend(fid(&enc8("deep.txt"), 0x01, 12));

        file_entry(
            &mut img,
            PART_POS + 1,
            4,
            0,
            root_data.len() as u64,
            &[(SECTOR as u32, 2, 0)],
            None,
            (2021, 6, 7, 8, 9, 10),
        );
        img[off(PART_POS + 2)..off(PART_POS + 2) + root_data.len()].copy_from_slice(&root_data);

        file_entry(
            &mut img,
            PART_POS + 3,
            5,
            0,
            HELLO.len() as u64,
            &[(SECTOR as u32, 4, 0)],
            None,
            (2022, 2, 3, 4, 5, 6),
        );
        img[off(PART_POS + 4)..off(PART_POS + 4) + HELLO.len()].copy_from_slice(HELLO);

        file_entry(
            &mut img,
            PART_POS + 5,
            4,
            1,
            sub_data.len() as u64,
            &[(SECTOR as u32, 6, 0)],
            None,
            (2021, 1, 1, 0, 0, 0),
        );
        img[off(PART_POS + 6)..off(PART_POS + 6) + sub_data.len()].copy_from_slice(&sub_data);

        file_entry(
            &mut img,
            PART_POS + 7,
            5,
            2,
            NESTED.len() as u64,
            &[(SECTOR as u32, 8, 0)],
            None,
            (2023, 3, 4, 5, 6, 7),
        );
        img[off(PART_POS + 8)..off(PART_POS + 8) + NESTED.len()].copy_from_slice(NESTED);

        file_entry(
            &mut img,
            PART_POS + 9,
            5,
            3,
            INLINE.len() as u64,
            &[],
            Some(INLINE),
            (2024, 4, 5, 6, 7, 8),
        );

        file_entry(
            &mut img,
            PART_POS + 10,
            4,
            0,
            deep_data.len() as u64,
            &[(SECTOR as u32, 11, 0)],
            None,
            (2021, 1, 1, 0, 0, 0),
        );
        img[off(PART_POS + 11)..off(PART_POS + 11) + deep_data.len()].copy_from_slice(&deep_data);

        // deep.txt as an Extended File Entry (tag 266) at block 12: shifted
        // timestamp / L_EA / L_AD / allocation offsets, creation time @104.
        {
            let b = off(PART_POS + 12);
            put_tag(&mut img, PART_POS + 12, TAG_EXTENDED_FILE_ENTRY);
            img[b + 27] = 5;
            put16(&mut img, b + 34, 0);
            put32(&mut img, b + 36, 1000);
            put32(&mut img, b + 40, 100);
            put32(&mut img, b + 44, 0o644);
            put16(&mut img, b + 48, 1);
            put64(&mut img, b + 56, DEEP.len() as u64);
            put_timestamp(&mut img, b + 80, 2020, 1, 2, 3, 4, 5);
            put_timestamp(&mut img, b + 92, 2021, 2, 3, 4, 5, 6);
            put_timestamp(&mut img, b + 104, 2019, 12, 31, 23, 59, 58);
            put_timestamp(&mut img, b + 116, 2020, 1, 3, 0, 0, 0);
            put32(&mut img, b + 208, 0); // L_EA
            put32(&mut img, b + 212, 8); // L_AD (one short_ad @216)
            put32(&mut img, b + 216, SECTOR as u32);
            put32(&mut img, b + 220, 13);
        }
        img[off(PART_POS + 13)..off(PART_POS + 13) + DEEP.len()].copy_from_slice(DEEP);

        img
    }

    #[test]
    fn lists_and_extracts() {
        // Chunked streaming read of the first entry.
        let mut reader = UdfReader::new(Cursor::new(build_image())).unwrap();
        let first = reader.next_entry().unwrap().unwrap();
        assert_eq!(first.name, "hello.txt");
        assert_eq!(first.size, HELLO.len() as u64);
        let mut got = Vec::new();
        let mut chunk = [0u8; 5];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got, HELLO);

        // Full walk.
        let mut reader = UdfReader::new(Cursor::new(build_image())).unwrap();
        assert_eq!(reader.archive_metadata().format, Format::Udf);
        assert_eq!(reader.archive_metadata().entry_count, 6);
        assert_eq!(
            reader.archive_metadata().comment.as_deref(),
            Some("TESTVOL")
        );

        let mut names = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            match meta.name.as_str() {
                "hello.txt" => {
                    assert_eq!(meta.kind, EntryKind::File);
                    assert_eq!(
                        meta.times.mtime,
                        crate::util::civil_to_unix(2022, 2, 3, 4, 5, 6)
                    );
                    assert_eq!(meta.uid, 1000);
                    assert_eq!(meta.gid, 100);
                    assert_eq!(reader.read_to_end().unwrap(), HELLO);
                }
                "inline.txt" => assert_eq!(reader.read_to_end().unwrap(), INLINE),
                "sub/" => {
                    assert_eq!(meta.kind, EntryKind::Directory);
                    assert_eq!(meta.size, 0);
                    assert!(reader.read_to_end().unwrap().is_empty());
                }
                "sub/nested.txt" => assert_eq!(reader.read_to_end().unwrap(), NESTED),
                "sub/deep/" => assert_eq!(meta.kind, EntryKind::Directory),
                "sub/deep/deep.txt" => {
                    assert_eq!(
                        meta.times.ctime,
                        crate::util::civil_to_unix(2019, 12, 31, 23, 59, 58)
                    );
                    assert_eq!(reader.read_to_end().unwrap(), DEEP)
                }
                other => panic!("unexpected entry {other}"),
            }
            names.push(meta.name);
        }
        assert_eq!(
            names,
            [
                "hello.txt",
                "inline.txt",
                "sub/",
                "sub/nested.txt",
                "sub/deep/",
                "sub/deep/deep.txt"
            ]
        );
    }

    #[test]
    fn invalid_images_error_instead_of_empty_listing() {
        assert!(UdfReader::new(Cursor::new(Vec::new())).is_err());
        assert!(UdfReader::new(Cursor::new(vec![0u8; 8192])).is_err());
    }

    #[test]
    fn chained_allocation_extents_extract() {
        // hello 파일 항목의 할당 디스크립터를 연속 확장으로 바꿉니다.
        let mut img = build_image();
        let alloc_at = off(PART_POS + 3) + 176;
        put32(&mut img, alloc_at, (3u32 << 30) | 8);
        put32(&mut img, alloc_at + 4, 20);
        // 블록 20에 실제 할당 디스크립터를 넣습니다.
        put32(&mut img, off(PART_POS + 20), SECTOR as u32);
        put32(&mut img, off(PART_POS + 20) + 4, 4);

        let mut reader = UdfReader::new(Cursor::new(img)).unwrap();
        let mut found = false;
        while let Some(meta) = reader.next_entry().unwrap() {
            if meta.name == "hello.txt" {
                assert_eq!(reader.read_to_end().unwrap(), HELLO);
                found = true;
            }
        }
        assert!(found);
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 UDF를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Udf)).unwrap();
        writer.add_data("hello.txt", b"hello udf world").unwrap();
        writer.add_data("dir/big.bin", &vec![9u8; 5000]).unwrap();
        writer.add_data("dir/empty.bin", b"").unwrap();
        writer.add_data("a/b/c.txt", b"nested data").unwrap();
        writer.add_data("문서.txt", "한글 이름 자료".as_bytes()).unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = UdfReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            if meta.kind == crate::entry::EntryKind::File {
                seen.push((meta.name.clone(), data));
            }
        }
        assert!(seen.iter().any(|(n, d)| n == "hello.txt" && d == b"hello udf world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/big.bin" && d.len() == 5000 && d.iter().all(|v| *v == 9)), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/empty.bin" && d.is_empty()), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "a/b/c.txt" && d == b"nested data"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "문서.txt" && d == "한글 이름 자료".as_bytes()), "{seen:?}");
    }

}
