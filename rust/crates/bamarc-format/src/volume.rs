//! Split-volume support.
//!
//! A finished archive is chopped into byte-exact volumes. Concatenating
//! the volumes in order reproduces the original archive byte for byte,
//! so any seekable format reader can work on the stitched stream. The
//! naming follows the conventions readers expect:
//!
//! * 7Z: name.7z.001, name.7z.002, ...
//! * ZIP: name.z01, name.z02, ..., name.zip (last volume keeps .zip)
//! * RAR: name.part1.rar, name.part2.rar, ...
//! * everything else: name.tar.gz, name.tar.z01, name.tar.z02, ...

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::format::Format;

/// Information about a single volume in a split archive.
#[derive(Debug, Clone)]
pub struct VolumeInfo {
    /// Path of the volume file.
    pub path: PathBuf,
    /// Volume index (0 = first volume).
    pub index: u32,
    /// Size of the volume in bytes.
    pub size: u64,
}

/// The file names for count volumes of an archive at pattern.
pub fn volume_file_names(pattern: &Path, format: Format, count: usize) -> Vec<PathBuf> {
    let stem = pattern
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive")
        .to_owned();
    let parent = pattern.parent().map(Path::to_path_buf).unwrap_or_default();
    let join = |name: String| {
        if parent.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            parent.join(name)
        }
    };
    match format {
        Format::SevenZ => (0..count)
            .map(|i| join(format!("{stem}.7z.{:03}", i + 1)))
            .collect(),
        Format::Rar => (0..count)
            .map(|i| join(format!("{stem}.part{}.rar", i + 1)))
            .collect(),
        Format::Zip => {
            let mut names: Vec<PathBuf> = (0..count.saturating_sub(1))
                .map(|i| join(format!("{stem}.z{:02}", i + 1)))
                .collect();
            names.push(pattern.to_path_buf());
            names
        }
        _ => {
            let mut names = vec![pattern.to_path_buf()];
            for i in 1..count {
                names.push(join(format!("{stem}.z{:02}", i)));
            }
            names
        }
    }
}

/// Split a finished archive file into volumes of at most size bytes and
/// return the volume paths in order. The original file is replaced by the
/// volumes (or removed when its name is not itself a volume).
pub fn split_file_named(path: &Path, size: u64, format: Format) -> Result<Vec<PathBuf>> {
    if size == 0 {
        return Ok(vec![path.to_path_buf()]);
    }
    if format == Format::Zip {
        return split_spanned_zip(path, size);
    }
    let total = std::fs::metadata(path)?.len();
    let count = total.div_ceil(size).max(1) as usize;
    if count <= 1 {
        return Ok(vec![path.to_path_buf()]);
    }
    let names = volume_file_names(path, format, count);
    // Write to temporary names first so renaming the first volume over the
    // source path cannot truncate data that is still being read.
    let mut source = File::open(path)?;
    let mut written_tmp: Vec<PathBuf> = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let mut tmp_os = name.clone().into_os_string();
        tmp_os.push(".tmp");
        let tmp_name = PathBuf::from(tmp_os);
        let mut out = File::create(&tmp_name)?;
        let mut remaining = if index + 1 == count {
            total - size * (count as u64 - 1)
        } else {
            size
        };
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let read = source.read(&mut buf[..want])?;
            if read == 0 {
                break;
            }
            out.write_all(&buf[..read])?;
            remaining -= read as u64;
        }
        drop(out);
        written_tmp.push(tmp_name);
    }
    drop(source);
    for (tmp, name) in written_tmp.iter().zip(names.iter()) {
        std::fs::rename(tmp, name)?;
    }
    if !names.iter().any(|n| n == path) {
        let _ = std::fs::remove_file(path);
    }
    Ok(names)
}


// ZIP spanned 변환: 완성 ZIP에 spanning 서명(PK0708)을 넣고
// 디스크 번호와 오프셋을 보정해 볼륨 경계에서 나눈다.
fn split_spanned_zip(path: &Path, size: u64) -> Result<Vec<PathBuf>> {
    let data = std::fs::read(path)?;
    let total = data.len() as u64 + 4;
    let count = total.div_ceil(size).max(1) as usize;
    if count <= 1 {
        return Ok(vec![path.to_path_buf()]);
    }
    let transformed = spanned_zip_bytes(&data, size)?;
    let names = volume_file_names(path, Format::Zip, count);
    let mut written_tmp: Vec<PathBuf> = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let mut tmp_os = name.clone().into_os_string();
        tmp_os.push(".tmp");
        let tmp_name = PathBuf::from(tmp_os);
        let start = index * size as usize;
        let end = ((index + 1) * size as usize).min(transformed.len());
        std::fs::write(&tmp_name, &transformed[start..end])?;
        written_tmp.push(tmp_name);
    }
    for (tmp, name) in written_tmp.iter().zip(names.iter()) {
        std::fs::rename(tmp, name)?;
    }
    if !names.iter().any(|n| n == path) {
        let _ = std::fs::remove_file(path);
    }
    Ok(names)
}

fn spanned_zip_bytes(data: &[u8], volume_size: u64) -> Result<Vec<u8>> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const EOCD64_SIG: u32 = 0x0606_4b50;
    const EOCD64_LOC_SIG: u32 = 0x0706_4b50;
    if data.len() < 22 {
        return Err(Error::corrupted("zip: missing EOCD"));
    }
    // 이미 spanned면 그대로 둔다.
    if data[..4] == [0x50, 0x4b, 0x07, 0x08] {
        return Ok(data.to_vec());
    }
    let search_start = data.len().saturating_sub(65536 + 22);
    let mut eocd_pos = None;
    for i in search_start..=data.len() - 22 {
        if u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) == EOCD_SIG {
            let comment_len = u16::from_le_bytes(data[i + 20..i + 22].try_into().unwrap()) as usize;
            if i + 22 + comment_len == data.len() {
                eocd_pos = Some(i);
            }
        }
    }
    let eocd_pos = eocd_pos.ok_or_else(|| Error::corrupted("zip: missing EOCD"))?;
    let entry_count = u16::from_le_bytes(data[eocd_pos + 10..eocd_pos + 12].try_into().unwrap()) as u64;
    let cd_offset = u32::from_le_bytes(data[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as u64;

    let mut out: Vec<u8> = Vec::with_capacity(data.len() + 4);
    out.extend_from_slice(&[0x50, 0x4b, 0x07, 0x08]);
    out.extend_from_slice(data);
    let shift = 4u64;
    let total_len = out.len() as u64;
    let count = total_len.div_ceil(volume_size).max(1);
    let last_disk = count - 1;
    let disk_of = |offset: u64| -> u64 { offset / volume_size };

    // ZIP64 존재 여부
    let mut zip64_pos: Option<usize> = None;
    if eocd_pos >= 20 {
        let loc = eocd_pos - 20;
        if u32::from_le_bytes(out[loc + shift as usize..loc + shift as usize + 4].try_into().unwrap())
            == EOCD64_LOC_SIG
        {
            let eocd64_off = u64::from_le_bytes(
                out[loc + shift as usize + 8..loc + shift as usize + 16]
                    .try_into()
                    .unwrap(),
            ) as usize;
            zip64_pos = Some(eocd64_off);
            // 로케이터 패치: 디스크(eocd64 위치 디스크=마지막), 오프셋+4
            let loc_new = loc + shift as usize;
            out[loc_new + 4..loc_new + 8]
                .copy_from_slice(&(last_disk as u32).to_le_bytes());
            let new_off = eocd64_off as u64 + shift;
            out[loc_new + 8..loc_new + 16].copy_from_slice(&new_off.to_le_bytes());
        }
    }
    let (total_entries, cd_offset_use) = if let Some(pos64) = zip64_pos {
        let p = pos64 + shift as usize;
        if u32::from_le_bytes(out[p..p + 4].try_into().unwrap()) != EOCD64_SIG {
            return Err(Error::corrupted("zip: bad ZIP64 EOCD"));
        }
        let total = u64::from_le_bytes(out[p + 32..p + 40].try_into().unwrap());
        let off = u64::from_le_bytes(out[p + 48..p + 56].try_into().unwrap());
        (total, off)
    } else {
        (entry_count, cd_offset)
    };

    // 중앙 디렉터리 레코드 패치
    let mut entries_on_last = 0u64;
    let mut rec = (cd_offset_use + shift) as usize;
    for _ in 0..total_entries {
        if rec + 46 > out.len() {
            return Err(Error::corrupted("zip: central directory truncated"));
        }
        if disk_of(rec as u64) == last_disk {
            entries_on_last += 1;
        }
        let name_len = u16::from_le_bytes(out[rec + 28..rec + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(out[rec + 30..rec + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(out[rec + 32..rec + 34].try_into().unwrap()) as usize;
        let lfh_field = u32::from_le_bytes(out[rec + 42..rec + 46].try_into().unwrap());
        let disk_field = u16::from_le_bytes(out[rec + 34..rec + 36].try_into().unwrap());
        // ZIP64 추가 필드에서 실제 오프셋과 디스크를 찾는다.
        let mut lfh_offset = u64::from(lfh_field);
        let mut disk_start = u64::from(disk_field);
        if lfh_field == 0xffff_ffff || disk_field == 0xffff {
            let uncomp = u32::from_le_bytes(out[rec + 24..rec + 28].try_into().unwrap());
            let comp = u32::from_le_bytes(out[rec + 20..rec + 24].try_into().unwrap());
            let mut p = rec + 46 + name_len;
            let extra_end = p + extra_len;
            while p + 4 <= extra_end && p + 4 <= out.len() {
                let tag = u16::from_le_bytes(out[p..p + 2].try_into().unwrap());
                let size = u16::from_le_bytes(out[p + 2..p + 4].try_into().unwrap()) as usize;
                if tag == 0x0001 {
                    let mut q = p + 4;
                    let mut take = |out: &[u8], q: &mut usize| -> u64 {
                        let v = u64::from_le_bytes(out[*q..*q + 8].try_into().unwrap());
                        *q += 8;
                        v
                    };
                    if uncomp == 0xffff_ffff {
                        let _ = take(&out, &mut q);
                    }
                    if comp == 0xffff_ffff {
                        let _ = take(&out, &mut q);
                    }
                    if lfh_field == 0xffff_ffff {
                        let value = take(&out, &mut q) + shift;
                        out[q - 8..q].copy_from_slice(&value.to_le_bytes());
                        lfh_offset = value;
                    }
                    if disk_field == 0xffff {
                        let value = disk_of(lfh_offset);
                        out[q..q + 4].copy_from_slice(&(value as u32).to_le_bytes());
                        disk_start = value;
                    }
                    break;
                }
                p += 4 + size;
            }
        } else {
            lfh_offset += shift;
            out[rec + 42..rec + 46].copy_from_slice(&(lfh_offset as u32).to_le_bytes());
            disk_start = disk_of(lfh_offset);
            if disk_start > u64::from(u16::MAX) {
                return Err(Error::corrupted("zip: too many spanned disks"));
            }
            out[rec + 34..rec + 36].copy_from_slice(&(disk_start as u16).to_le_bytes());
        }
        rec += 46 + name_len + extra_len + comment_len;
    }

    let cd_new_offset = cd_offset_use + shift;
    if let Some(pos64) = zip64_pos {
        let p = pos64 + shift as usize;
        out[p + 16..p + 20].copy_from_slice(&(last_disk as u32).to_le_bytes());
        out[p + 20..p + 24]
            .copy_from_slice(&(disk_of(cd_new_offset) as u32).to_le_bytes());
        out[p + 24..p + 32].copy_from_slice(&entries_on_last.to_le_bytes());
        out[p + 48..p + 56].copy_from_slice(&cd_new_offset.to_le_bytes());
    }
    let eocd_new = eocd_pos + shift as usize;
    out[eocd_new + 4..eocd_new + 6].copy_from_slice(&(last_disk as u16).to_le_bytes());
    out[eocd_new + 6..eocd_new + 8]
        .copy_from_slice(&(disk_of(cd_new_offset) as u16).to_le_bytes());
    out[eocd_new + 8..eocd_new + 10].copy_from_slice(&(entries_on_last as u16).to_le_bytes());
    if u32::from_le_bytes(out[eocd_new + 16..eocd_new + 20].try_into().unwrap()) != 0xffff_ffff {
        out[eocd_new + 16..eocd_new + 20].copy_from_slice(&(cd_new_offset as u32).to_le_bytes());
    }
    Ok(out)
}

/// Reader that stitches together multiple split volumes into a single
/// contiguous, seekable byte stream.
pub struct SplitReader {
    volumes: Vec<VolumeInfo>,
    starts: Vec<u64>,
    total: u64,
    pos: u64,
    cache_index: Option<usize>,
    cache: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuffixKind {
    /// stem.z01 parts; the plain-extension file is the last volume.
    ZipParts,
    /// base.001 numeric volumes.
    Numeric,
    /// stem.part1.rar volumes.
    Part,
    /// stem.rar first, then stem.r00, stem.r01, ...
    OldRar,
    /// Plain first file, then stem.z01 parts.
    Generic,
}

fn classify(name: &str, format: Option<Format>) -> Option<(String, SuffixKind, u64)> {
    let lower = name.to_ascii_lowercase();
    let digits = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
            None
        } else {
            s.parse().ok()
        }
    };
    if let Some(rest) = lower.strip_suffix(".rar") {
        if let Some(idx) = rest.rfind(".part") {
            if let Some(n) = digits(&rest[idx + 6..]) {
                return Some((format!("{}.rar", &rest[..idx]), SuffixKind::Part, n));
            }
        }
        if let Some(idx) = rest.rfind(".r") {
            let tail = &rest[idx + 2..];
            if tail.len() == 2 {
                if let Some(n) = digits(tail) {
                    return Some((format!("{}.rar", &rest[..idx]), SuffixKind::OldRar, n + 2));
                }
            }
        }
        return Some((lower.clone(), SuffixKind::OldRar, 1));
    }
    if let Some(idx) = lower.rfind('.') {
        let ext = &lower[idx + 1..];
        if ext.len() >= 2
            && ext.len() <= 4
            && ext.starts_with('z')
            && ext[1..].chars().all(|c| c.is_ascii_digit())
        {
            if let Some(n) = digits(&ext[1..]) {
                let kind = if format == Some(Format::Zip) {
                    SuffixKind::ZipParts
                } else {
                    SuffixKind::Generic
                };
                return Some((lower[..idx].to_owned(), kind, n));
            }
        }
        if ext.len() >= 3 {
            if let Some(n) = digits(ext) {
                return Some((lower[..idx].to_owned(), SuffixKind::Numeric, n));
            }
        }
    }
    let kind = if format == Some(Format::Zip) {
        // ZIP 마지막 볼륨만 멤버다. 같은 줄기의 다른 파일은 제외한다.
        if !lower.ends_with(".zip") {
            return None;
        }
        SuffixKind::ZipParts
    } else if lower.ends_with(".rar") {
        SuffixKind::OldRar
    } else {
        SuffixKind::Generic
    };
    let order = if kind == SuffixKind::ZipParts { u64::MAX / 2 } else { 0 };
    Some((lower.clone(), kind, order))
}

impl SplitReader {
    /// Open the split set containing path, if there is one. Returns None
    /// when path is a standalone archive.
    pub fn open_if_split(path: &Path, format: Option<Format>) -> Result<Option<Self>> {
        let parent = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            return Ok(None);
        };
        let Some((base, kind, _)) = classify(name, format) else {
            return Ok(None);
        };
        let mut members: Vec<(u64, PathBuf)> = Vec::new();
        let entries = match std::fs::read_dir(&parent) {
            Ok(entries) => entries,
            Err(_) => return Ok(None),
        };
        for entry in entries.flatten() {
            let candidate = entry.path();
            let Some(candidate_name) = candidate.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if candidate_name.ends_with(".tmp") {
                continue;
            }
            let Some((candidate_base, candidate_kind, order)) = classify(candidate_name, format)
            else {
                continue;
            };
            if candidate_kind != kind {
                continue;
            }
            let same_group = match kind {
                SuffixKind::ZipParts | SuffixKind::Generic => {
                    let plain_stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(&base);
                    let cand_stem = candidate_base
                        .rsplit_once('.')
                        .map(|(s, _)| s)
                        .unwrap_or(&candidate_base);
                    plain_stem == cand_stem || plain_stem == candidate_base.as_str()
                }
                SuffixKind::Numeric | SuffixKind::Part | SuffixKind::OldRar => {
                    candidate_base == base
                }
            };
            if same_group {
                members.push((order, candidate));
            }
        }
        if members.len() < 2 {
            return Ok(None);
        }
        members.sort_by_key(|(order, _)| *order);
        // 볼륨 번호가 연속이어야 한다. 중간이 빠진 집합은 붙이지 않는다.
        let contiguous = match kind {
            SuffixKind::Numeric | SuffixKind::Part => members
                .iter()
                .enumerate()
                .all(|(index, (order, _))| *order == index as u64 + 1),
            SuffixKind::OldRar => members
                .iter()
                .enumerate()
                .all(|(index, (order, _))| *order == index as u64 + 1),
            SuffixKind::Generic => members
                .iter()
                .enumerate()
                .all(|(index, (order, _))| *order == index as u64),
            SuffixKind::ZipParts => {
                let last = members.len() - 1;
                members.iter().enumerate().all(|(index, (order, _))| {
                    if index == last {
                        *order == u64::MAX / 2
                    } else {
                        *order == index as u64 + 1
                    }
                })
            }
        };
        if !contiguous {
            return Ok(None);
        }
        let mut volumes = Vec::new();
        let mut starts = Vec::new();
        let mut total = 0u64;
        for (index, (_, member_path)) in members.iter().enumerate() {
            let size = std::fs::metadata(member_path)?.len();
            starts.push(total);
            total += size;
            volumes.push(VolumeInfo {
                path: member_path.clone(),
                index: index as u32,
                size,
            });
        }
        Ok(Some(Self {
            volumes,
            starts,
            total,
            pos: 0,
            cache_index: None,
            cache: Vec::new(),
        }))
    }

    /// Open a split archive by detecting volumes in the same directory.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_if_split(path.as_ref(), None)?
            .ok_or_else(|| Error::SplitVolume("no split volumes found".into()))
    }

    /// Get the list of detected volumes.
    pub fn volumes(&self) -> &[VolumeInfo] {
        &self.volumes
    }

    fn volume_at(&self, pos: u64) -> Option<usize> {
        if pos >= self.total {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.starts.len();
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if self.starts[mid] <= pos {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }

    fn ensure_loaded(&mut self, index: usize) -> Result<()> {
        if self.cache_index == Some(index) {
            return Ok(());
        }
        let mut buf = Vec::new();
        File::open(&self.volumes[index].path)?.read_to_end(&mut buf)?;
        self.cache = buf;
        self.cache_index = Some(index);
        Ok(())
    }
}

impl Read for SplitReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total {
            return Ok(0);
        }
        let index = self.volume_at(self.pos).unwrap_or(0);
        self.ensure_loaded(index)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let within = (self.pos - self.starts[index]) as usize;
        let available = self.cache.len().saturating_sub(within);
        let count = available.min(buf.len());
        buf[..count].copy_from_slice(&self.cache[within..within + count]);
        self.pos += count as u64;
        Ok(count)
    }
}

impl Seek for SplitReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(offset) => offset as i64,
            SeekFrom::Current(delta) => self.pos as i64 + delta,
            SeekFrom::End(delta) => self.total as i64 + delta,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "split reader: seek before start",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Writer that emits split volumes.
pub struct SplitWriter {
    /// Output pattern.
    pattern: PathBuf,
    /// Maximum size per volume.
    max_size: u64,
    /// Volumes created so far.
    volumes_created: u32,
    /// Current open file.
    current: Option<File>,
    /// Bytes written to current volume.
    current_size: u64,
}

impl SplitWriter {
    /// Create a split writer that produces volumes of at most max_size
    /// bytes each. pattern is the path of the first volume; subsequent
    /// volumes are written with .z01, .z02, ... extensions.
    pub fn new<P: AsRef<Path>>(pattern: P, max_size: u64) -> Result<Self> {
        Ok(Self {
            pattern: pattern.as_ref().to_path_buf(),
            max_size,
            volumes_created: 0,
            current: None,
            current_size: 0,
        })
    }

    /// Total bytes written so far.
    pub fn bytes_written(&self) -> u64 {
        if self.volumes_created == 0 {
            0
        } else {
            (self.volumes_created as u64 - 1) * self.max_size + self.current_size
        }
    }

    /// Current volume index (0-based).
    pub fn current_volume(&self) -> u32 {
        self.volumes_created.saturating_sub(1)
    }

    fn open_next(&mut self) -> Result<()> {
        if let Some(mut f) = self.current.take() {
            f.flush()?;
        }
        let path = if self.volumes_created == 0 {
            self.pattern.clone()
        } else {
            self.pattern
                .with_extension(format!("z{:02}", self.volumes_created))
        };
        self.current = Some(File::create(&path)?);
        self.current_size = 0;
        self.volumes_created += 1;
        Ok(())
    }
}

impl Write for SplitWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.current.is_none() {
            self.open_next()
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let mut written = 0;
        let mut remaining = buf;
        while !remaining.is_empty() {
            if self.current_size >= self.max_size {
                self.open_next()
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
            let space = self.max_size - self.current_size;
            let n = (remaining.len() as u64).min(space) as usize;
            let f = self.current.as_mut().unwrap();
            f.write_all(&remaining[..n])?;
            self.current_size += n as u64;
            written += n;
            remaining = &remaining[n..];
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = self.current.as_mut() {
            f.flush()?;
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{Archive, ArchiveWriter, VolumeMode, WriteOptions};
    use crate::format::Format;
    use std::io::Read as _;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ziplib-split-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 37 + 11) % 251) as u8).collect()
    }

    fn write_archive(path: &Path, format: Format, volume_size: u64) {
        let mut writer = ArchiveWriter::create(
            path,
            WriteOptions::new(format).volume(VolumeMode::On { size: volume_size }),
        )
        .unwrap();
        writer.add_data("a.txt", &payload(5000)).unwrap();
        writer.add_data("dir/b.bin", &payload(3000)).unwrap();
        writer.finish().unwrap();
    }

    fn read_back(path: &Path) -> Vec<(String, Vec<u8>)> {
        let mut archive = Archive::open(path).unwrap();
        let mut out = Vec::new();
        while let Some(meta) = archive.next_entry().unwrap() {
            let data = archive.read_to_end().unwrap();
            out.push((meta.name.clone(), data));
        }
        out
    }

    #[test]
    fn zip_split_roundtrip() {
        let dir = temp_dir("zip");
        let first = dir.join("a.zip");
        write_archive(&first, Format::Zip, 512);
        assert!(dir.join("a.z01").is_file());
        assert!(first.is_file());
        let expected = vec![
            ("a.txt".to_owned(), payload(5000)),
            ("dir/b.bin".to_owned(), payload(3000)),
        ];
        assert_eq!(read_back(&dir.join("a.z01")), expected);
        assert_eq!(read_back(&first), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sevenz_split_roundtrip() {
        let dir = temp_dir("7z");
        let first = dir.join("a.7z.001");
        write_archive(&dir.join("a.7z"), Format::SevenZ, 512);
        assert!(first.is_file());
        assert!(dir.join("a.7z.002").is_file());
        assert!(!dir.join("a.7z").exists());
        let got = read_back(&first);
        assert_eq!(got[0], ("a.txt".to_owned(), payload(5000)));
        assert_eq!(got[1], ("dir/b.bin".to_owned(), payload(3000)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn targz_split_roundtrip() {
        let dir = temp_dir("targz");
        let first = dir.join("a.tar.gz");
        write_archive(&first, Format::TarGzip, 512);
        assert!(dir.join("a.tar.z01").is_file());
        let got = read_back(&first);
        assert_eq!(got[0].1, payload(5000));
        assert_eq!(got[1].1, payload(3000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spanned_zip_roundtrip() {
        // 완성 ZIP을 spanned로 나눈 뒤 볼륨 파일로 열고, 이어 붙인 단일 파일로도 엽니다.
        let dir = temp_dir("spanned");
        let path = dir.join("a.zip");
        write_archive(&path, Format::Zip, u64::MAX);
        let names = split_file_named(&path, 512, Format::Zip).unwrap();
        assert!(names.len() >= 2, "볼륨이 두 개 이상이어야 한다: {names:?}");
        assert_eq!(names.last().unwrap(), &path);
        let first_bytes = std::fs::read(&names[0]).unwrap();
        assert_eq!(&first_bytes[..4], b"PK\x07\x08");
        let expected = vec![
            ("a.txt".to_owned(), payload(5000)),
            ("dir/b.bin".to_owned(), payload(3000)),
        ];
        assert_eq!(read_back(&names[0]), expected);
        assert_eq!(read_back(&path), expected);
        // 이어 붙인 단일 spanned 파일도 읽는다.
        let mut joined = Vec::new();
        for name in &names {
            joined.extend_from_slice(&std::fs::read(name).unwrap());
        }
        let single = dir.join("joined.zip");
        std::fs::write(&single, &joined).unwrap();
        assert_eq!(read_back(&single), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_reader_seek() {
        let dir = temp_dir("seek");
        let path = dir.join("a.bin");
        std::fs::write(&path, payload(1000)).unwrap();
        let names = split_file_named(&path, 300, Format::Tar).unwrap();
        assert_eq!(names.len(), 4);
        let mut reader = SplitReader::open_if_split(&names[0], None).unwrap().unwrap();
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, payload(1000));
        reader.seek(SeekFrom::Start(999)).unwrap();
        let mut last = [0u8; 1];
        reader.read_exact(&mut last).unwrap();
        assert_eq!(last[0], payload(1000)[999]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

impl Drop for SplitWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}
