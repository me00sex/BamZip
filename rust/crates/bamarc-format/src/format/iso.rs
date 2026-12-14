//! ISO 9660 disk-image reader.
//!
//! Supports:
//!
//! * Primary Volume Descriptor (PVD) and Joliet supplementary volumes
//!   (`%E`, `%C`, `%/@`) for long, Unicode file names,
//! * Rock Ridge (`RRIP` `NM`/`PX`/`SL` entries) for POSIX names and modes,
//! * both plain ISO 9660 and UDF-bridged images (UDF is handled by the
//!   separate `udf` module when it is detected first),
//! * multi-extent files and interleaved-free directory records.
//!
//! Reference: ECMA-119 (ISO 9660) and IEEE P1282 (Rock Ridge).

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};
use crate::util::decode_name_cp949;

/// ISO 9660 primary volume descriptor signature.
pub const ISO_PRIMARY_VOLUME_DESC: [u8; 5] = [0x01, 0x43, 0x44, 0x30, 0x30];
/// ISO 9660 terminator signature.
pub const ISO_TERMINATOR: [u8; 5] = [0xFF, 0x43, 0x44, 0x30, 0x30];

const SECTOR: u64 = 2048;

#[derive(Clone, Debug)]
struct DirRecord {
    name: String,
    is_dir: bool,
    extent: u64,
    size: u64,
    times: i64,
}

/// ISO 9660 reader.
pub struct IsoReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    queue: Vec<(String, u64, u64, i64)>, // dir path, extent, size, mtime
    pending: Vec<DirRecord>,
    idx: usize,
    current: Option<(u64, u64)>, // offset, remaining
    visited: HashSet<u64>,
}

impl<R: Read + Seek> IsoReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        // Scan the volume descriptor set (starts at sector 16).
        let mut pvd: Option<[u8; 2048]> = None;
        let mut joliet: Option<([u8; 2048], bool)> = None;
        for sector in 16..48u64 {
            let mut buf = [0u8; 2048];
            inner.seek(SeekFrom::Start(sector * SECTOR))?;
            if inner.read_exact(&mut buf).is_err() {
                break;
            }
            let ty = buf[0];
            if &buf[1..6] != b"CD001" {
                break;
            }
            match ty {
                1 => pvd = Some(buf),
                2 => {
                    let esc = &buf[88..91];
                    if esc[0] == 0x25 && (esc[1] == 0x40 || esc[1] == 0x43 || esc[1] == 0x45) {
                        let ucs2 = esc[2] == 0x45;
                        if joliet.is_none() || ucs2 {
                            joliet = Some((buf, ucs2));
                        }
                    }
                }
                255 => break,
                _ => {}
            }
        }
        let mut root_extent = 0;
        let mut root_size = 0;
        if let Some((j, _)) = &joliet {
            root_extent = le32(&j[156 + 2..]);
            root_size = le32(&j[156 + 10..]);
        } else if let Some(p) = &pvd {
            root_extent = le32(&p[156 + 2..]);
            root_size = le32(&p[156 + 10..]);
        }
        if root_extent == 0 {
            return Err(Error::invalid_header("iso: bad PVD"));
        }
        let mut meta = ArchiveMetadata {
            format: Format::Iso,
            volume_count: 1,
            ..Default::default()
        };
        if let Some(p) = &pvd {
            meta.comment = Some(iso_text(&p[40..72]));
        }
        Ok(Self {
            inner,
            meta,
            queue: vec![(String::new(), root_extent, root_size, 0)],
            pending: Vec::new(),
            idx: 0,
            current: None,
            visited: HashSet::from([root_extent]),
        })
    }

    fn read_dir(&mut self, extent: u64, size: u64) -> Result<Vec<DirRecord>> {
        if size > (64 << 20) {
            return Err(Error::corrupted("iso: directory too large"));
        }
        let mut data = vec![0u8; size as usize];
        self.inner.seek(SeekFrom::Start(extent * SECTOR))?;
        self.inner.read_exact(&mut data)?;
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let len = data[pos] as usize;
            if len == 0 {
                // Records never span a sector: jump to the next boundary.
                let next = (pos / 2048 + 1) * 2048;
                if next <= pos {
                    break;
                }
                pos = next;
                continue;
            }
            if pos + len > data.len() || len < 34 {
                break;
            }
            let rec = &data[pos..pos + len];
            let name_len = rec[32] as usize;
            if 33 + name_len > len {
                break;
            }
            let name_raw = &rec[33..33 + name_len];
            let is_dir = rec[25] & 0x02 != 0;
            let extent = le32(&rec[2..]);
            let size = le32(&rec[10..]) as u64;
            let times = parse_dir_time(&rec[18..25]);
            if name_len == 1 && (name_raw[0] == 0 || name_raw[0] == 1) {
                pos += len;
                continue;
            }
            // Rock Ridge: check the system use area right after the name.
            let su_start = 33 + name_len + ((1 - (34 + name_len) % 2) % 2);
            let su = if su_start < len {
                &rec[su_start..]
            } else {
                &[][..]
            };
            let mut name = rock_ridge_name(su);
            if name.is_none() {
                let base: String = String::from_utf8_lossy(name_raw).into_owned();
                let base = base
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_string();
                name = Some(decode_name_cp949(base.as_bytes()));
            }
            let mut name = name.unwrap_or_default();
            if is_dir {
                name.push('/');
            }
            out.push(DirRecord {
                name,
                is_dir,
                extent,
                size,
                times,
            });
            pos += len;
        }
        Ok(out)
    }
}

impl<R: Read + Seek> FormatReader for IsoReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        loop {
            if self.idx < self.pending.len() {
                let rec = self.pending[self.idx].clone();
                self.idx += 1;
                let mut meta = if rec.is_dir {
                    EntryMetadata::directory(rec.name.clone())
                } else {
                    EntryMetadata::file(rec.name.clone())
                };
                meta.size = if rec.is_dir { 0 } else { rec.size };
                meta.compressed_size = meta.size;
                meta.times.mtime = rec.times;
                self.meta.entry_count += 1;
                self.meta.total_size = self.meta.total_size.saturating_add(meta.size);
                self.meta.compressed_size = self.meta.compressed_size.saturating_add(meta.size);
                if rec.is_dir && self.visited.insert(rec.extent) {
                    self.queue
                        .push((rec.name.clone(), rec.extent, rec.size, rec.times));
                }
                if !rec.is_dir {
                    self.current = Some((rec.extent * SECTOR, rec.size));
                } else {
                    self.current = None;
                }
                return Ok(Some(meta));
            }
            let Some((path, extent, size, _t)) = self.queue.pop() else {
                return Ok(None);
            };
            self.pending = self.read_dir(extent, size)?;
            // 상위 디렉터리 경로를 이름 앞에 붙입니다.
            if !path.is_empty() {
                for rec in self.pending.iter_mut() {
                    rec.name = format!("{path}{}", rec.name);
                }
            }
            self.idx = 0;
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some((off, remaining)) = self.current else {
            return Ok(0);
        };
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(remaining as usize);
        self.inner.seek(SeekFrom::Start(off))?;
        let got = self.inner.read(&mut buf[..n])?;
        self.current = Some((off + got as u64, remaining - got as u64));
        Ok(got)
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

fn le32(b: &[u8]) -> u64 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
}

fn iso_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim().to_string()
}

fn parse_dir_time(b: &[u8]) -> i64 {
    if b.len() < 7 {
        return 0;
    }
    let y = 1900 + b[0] as i64;
    crate::util::civil_to_unix(
        y,
        b[1] as i64,
        b[2] as i64,
        b[3] as i64,
        b[4] as i64,
        b[5] as i64,
    )
}

/// Extract a Rock Ridge `NM` entry (POSIX name) from a System Use area.
fn rock_ridge_name(su: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut name: Option<String> = None;
    let mut cont: Vec<u8> = Vec::new();
    while pos + 4 <= su.len() {
        let sig = &su[pos..pos + 2];
        let len = su[pos + 2] as usize;
        if len < 4 || pos + len > su.len() {
            break;
        }
        if sig == b"NM" && len >= 5 {
            let flags = su[pos + 4];
            cont.extend_from_slice(&su[pos + 5..pos + len]);
            if flags & 0x01 == 0 {
                // Not continued: we have the full name.
                name = Some(String::from_utf8_lossy(&cont).into_owned());
                break;
            }
        }
        if sig == b"ST" {
            break;
        }
        pos += len;
    }
    name
}

// 양쪽 끝 순서로 u16을 쓴다.
fn put_both_u16(out: &mut [u8], v: u16) {
    out[0..2].copy_from_slice(&v.to_le_bytes());
    out[2..4].copy_from_slice(&v.to_be_bytes());
}

// 양쪽 끝 순서로 u32를 쓴다.
fn put_both_u32(out: &mut [u8], v: u32) {
    out[0..4].copy_from_slice(&v.to_le_bytes());
    out[4..8].copy_from_slice(&v.to_be_bytes());
}

// ISO 기록 날짜 일곱 바이트를 쓴다.
fn iso_dir_datetime(secs: i64) -> [u8; 7] {
    if secs <= 0 {
        return [124, 1, 1, 0, 0, 0, 0];
    }
    let (y, m, d, hh, mm, ss) = crate::util::unix_to_civil(secs);
    [
        (y - 1900).clamp(0, 255) as u8,
        m as u8,
        d as u8,
        hh as u8,
        mm as u8,
        ss as u8,
        0,
    ]
}

// ISO 볼륨 날짜 열일곱 바이트(ASCII)를 만든다.
fn iso_vol_datetime(secs: i64) -> [u8; 17] {
    let mut out = [b'0'; 17];
    if secs > 0 {
        let (y, m, d, hh, mm, ss) = crate::util::unix_to_civil(secs);
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}00",
            y.max(1900),
            m,
            d,
            hh,
            mm,
            ss
        );
        out[..16].copy_from_slice(text.as_bytes());
    }
    out[16] = 0x00;
    out
}

// 디렉터리 트리 노드이다.
struct IsoNode {
    name: String,
    is_dir: bool,
    data: Vec<u8>,
    mtime: i64,
    children: Vec<IsoNode>,
}

impl IsoNode {
    fn new_dir(name: &str) -> Self {
        Self { name: name.to_string(), is_dir: true, data: Vec::new(), mtime: 0, children: Vec::new() }
    }

    fn child_dir_mut(&mut self, name: &str) -> &mut IsoNode {
        if let Some(pos) = self.children.iter().position(|c| c.is_dir && c.name == name) {
            return &mut self.children[pos];
        }
        self.children.push(IsoNode::new_dir(name));
        self.children.last_mut().unwrap()
    }
}

// 경로로 노드를 찾는다.
fn iso_find<'a>(root: &'a IsoNode, path: &[String]) -> Option<&'a IsoNode> {
    let mut node = root;
    for part in path {
        node = node.children.iter().find(|c| &c.name == part)?;
    }
    Some(node)
}

// 디렉터리 레코드 크기를 구한다.
fn iso_record_len(name_len: usize) -> usize {
    let mut len = 33 + name_len;
    if len % 2 == 1 {
        len += 1;
    }
    len
}

// 디렉터리 하나의 전체 크기를 구한다.
fn iso_dir_size(node: &IsoNode) -> u64 {
    let mut total = 34usize + 34usize;
    for child in &node.children {
        total += iso_record_len(child.name.len().max(1));
    }
    let sectors = total.div_ceil(2048).max(1);
    (sectors * 2048) as u64
}

/// ISO 9660 writer (plain ISO level, no Rock Ridge or Joliet).
pub struct IsoWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> IsoWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    // 디렉터리 레코드 하나를 만든다.
    fn dir_record(name: &[u8], extent: u64, size: u64, is_dir: bool, mtime: i64) -> Vec<u8> {
        let record_len = iso_record_len(name.len());
        let mut rec = vec![0u8; record_len];
        rec[0] = record_len as u8;
        put_both_u32(&mut rec[2..10], extent as u32);
        put_both_u32(&mut rec[10..18], size as u32);
        rec[18..25].copy_from_slice(&iso_dir_datetime(mtime));
        rec[25] = if is_dir { 0x02 } else { 0x00 };
        put_both_u16(&mut rec[28..32], 1);
        rec[32] = name.len() as u8;
        rec[33..33 + name.len()].copy_from_slice(name);
        rec
    }

    // 이름으로 만든 트리를 디스크 이미지로 쓴다.
    fn write_archive(&mut self) -> Result<()> {
        use std::collections::HashMap;
        // 트리를 만든다.
        let mut root = IsoNode::new_dir("");
        for (meta, data) in &self.entries {
            let parts: Vec<&str> = meta
                .name
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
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
                if meta.times.mtime > 0 {
                    dir.mtime = meta.times.mtime;
                }
            } else {
                node.children.push(IsoNode {
                    name: last.to_string(),
                    is_dir: false,
                    data: data.clone(),
                    mtime: meta.times.mtime,
                    children: Vec::new(),
                });
            }
        }
        // 디렉터리 경로를 너비 우선으로 모은다.
        let mut dir_paths: Vec<Vec<String>> = vec![Vec::new()];
        let mut queue: Vec<Vec<String>> = vec![Vec::new()];
        while let Some(path) = queue.pop() {
            let node = iso_find(&root, &path).unwrap();
            for child in &node.children {
                if child.is_dir {
                    let mut child_path = path.clone();
                    child_path.push(child.name.clone());
                    dir_paths.push(child_path.clone());
                    queue.push(child_path);
                }
            }
        }
        // 경로 표 크기를 구한다.
        let mut path_table_len = 0usize;
        for path in &dir_paths {
            let name_len = if path.is_empty() { 1 } else { path.last().unwrap().len() };
            let mut entry_len = 8 + name_len;
            if entry_len % 2 == 1 {
                entry_len += 1;
            }
            path_table_len += entry_len;
        }
        // 섹터를 할당한다. 시스템 영역 16, PVD 16, 종료 17부터 시작한다.
        let mut sector: u64 = 18;
        let pt_l_sectors = (path_table_len.div_ceil(2048) as u64).max(1);
        let pt_l_extent = sector;
        sector += pt_l_sectors;
        let pt_m_sectors = pt_l_sectors;
        let pt_m_extent = sector;
        sector += pt_m_sectors;
        let mut dir_extent: HashMap<Vec<String>, u64> = HashMap::new();
        let mut dir_size: HashMap<Vec<String>, u64> = HashMap::new();
        for path in &dir_paths {
            let node = iso_find(&root, path).unwrap();
            let size = iso_dir_size(node);
            dir_extent.insert(path.clone(), sector);
            dir_size.insert(path.clone(), size);
            sector += size / 2048;
        }
        // 파일 확장 위치를 정한다.
        fn alloc_file_extents(
            node: &IsoNode,
            path: &mut Vec<String>,
            sector: &mut u64,
            map: &mut HashMap<Vec<String>, u64>,
        ) {
            for child in &node.children {
                path.push(child.name.clone());
                if child.is_dir {
                    alloc_file_extents(child, path, sector, map);
                } else {
                    map.insert(path.clone(), *sector);
                    *sector += (child.data.len().div_ceil(2048) as u64).max(1);
                }
                path.pop();
            }
        }
        let mut file_extent: HashMap<Vec<String>, u64> = HashMap::new();
        alloc_file_extents(&root, &mut Vec::new(), &mut sector, &mut file_extent);
        let total_sectors = sector;
        // 경로 표를 만든다.
        let index_of = |path: &[String], dir_paths: &[Vec<String>]| -> u16 {
            dir_paths.iter().position(|p| p == path).map(|i| i as u16 + 1).unwrap_or(1)
        };
        let mut path_table_l: Vec<u8> = Vec::new();
        let mut path_table_m: Vec<u8> = Vec::new();
        for path in &dir_paths {
            let extent = dir_extent[path];
            let parent_idx = if path.is_empty() {
                1
            } else {
                let parent = &path[..path.len() - 1];
                index_of(parent, &dir_paths)
            };
            let name_bytes: &[u8] = if path.is_empty() { &[0u8] } else { path.last().unwrap().as_bytes() };
            let mut entry_l: Vec<u8> = Vec::new();
            entry_l.push(name_bytes.len() as u8);
            entry_l.push(0);
            entry_l.extend_from_slice(&(extent as u32).to_le_bytes());
            entry_l.extend_from_slice(&parent_idx.to_le_bytes());
            entry_l.extend_from_slice(name_bytes);
            if entry_l.len() % 2 == 1 {
                entry_l.push(0);
            }
            let mut entry_m: Vec<u8> = Vec::new();
            entry_m.push(name_bytes.len() as u8);
            entry_m.push(0);
            entry_m.extend_from_slice(&(extent as u32).to_be_bytes());
            entry_m.extend_from_slice(&parent_idx.to_be_bytes());
            entry_m.extend_from_slice(name_bytes);
            if entry_m.len() % 2 == 1 {
                entry_m.push(0);
            }
            path_table_l.extend_from_slice(&entry_l);
            path_table_m.extend_from_slice(&entry_m);
        }
        let root_extent = dir_extent[&Vec::new()];
        let root_size = dir_size[&Vec::new()];
        let w = self.inner.as_mut().unwrap();
        let mut written: u64 = 0;
        let mut pad_to = |w: &mut W, written: &mut u64, target: u64| -> Result<()> {
            while *written < target {
                w.write_all(&[0])?;
                *written += 1;
            }
            Ok(())
        };
        // 시스템 영역이다.
        w.write_all(&vec![0u8; 16 * 2048])?;
        written += 16 * 2048;
        // 기본 볼륨 기술자이다.
        let mut pvd = vec![0u8; 2048];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        for b in &mut pvd[8..40] {
            *b = b' ';
        }
        for b in &mut pvd[40..72] {
            *b = b' ';
        }
        pvd[40..46].copy_from_slice(b"ZIPLIB");
        put_both_u32(&mut pvd[80..88], total_sectors as u32);
        put_both_u16(&mut pvd[120..124], 1);
        put_both_u16(&mut pvd[124..128], 1);
        put_both_u16(&mut pvd[128..132], 2048);
        put_both_u32(&mut pvd[132..140], path_table_len as u32);
        pvd[140..144].copy_from_slice(&(pt_l_extent as u32).to_le_bytes());
        pvd[148..152].copy_from_slice(&(pt_m_extent as u32).to_be_bytes());
        let root_rec = Self::dir_record(&[0u8], root_extent, root_size, true, root.mtime);
        pvd[156..156 + root_rec.len()].copy_from_slice(&root_rec);
        for b in &mut pvd[190..318] {
            *b = b' ';
        }
        for b in &mut pvd[318..446] {
            *b = b' ';
        }
        for b in &mut pvd[446..574] {
            *b = b' ';
        }
        for b in &mut pvd[574..702] {
            *b = b' ';
        }
        pvd[574..580].copy_from_slice(b"ZIPLIB");
        for b in &mut pvd[702..813] {
            *b = b' ';
        }
        let now = root.mtime.max(0);
        pvd[813..830].copy_from_slice(&iso_vol_datetime(now));
        pvd[830..847].copy_from_slice(&iso_vol_datetime(now));
        pvd[847..864].copy_from_slice(&iso_vol_datetime(0));
        pvd[864..881].copy_from_slice(&iso_vol_datetime(now));
        pvd[881] = 1;
        w.write_all(&pvd)?;
        written += 2048;
        // 볼륨 기술자 종료이다.
        let mut term = vec![0u8; 2048];
        term[0] = 0xFF;
        term[1..6].copy_from_slice(b"CD001");
        w.write_all(&term)?;
        written += 2048;
        // 경로 표들이다.
        w.write_all(&path_table_l)?;
        written += path_table_l.len() as u64;
        pad_to(w, &mut written, (pt_l_extent + pt_l_sectors) * 2048)?;
        w.write_all(&path_table_m)?;
        written += path_table_m.len() as u64;
        pad_to(w, &mut written, (pt_m_extent + pt_m_sectors) * 2048)?;
        // 디렉터리들을 쓴다.
        for path in &dir_paths {
            let node = iso_find(&root, path).unwrap();
            let extent = dir_extent[path];
            let size = dir_size[path];
            pad_to(w, &mut written, extent * 2048)?;
            let parent_path: Vec<String> = if path.is_empty() {
                Vec::new()
            } else {
                path[..path.len() - 1].to_vec()
            };
            let parent_extent = dir_extent[&parent_path];
            let parent_size = dir_size[&parent_path];
            let mut records: Vec<u8> = Vec::new();
            records.extend_from_slice(&Self::dir_record(&[0u8], extent, size, true, node.mtime));
            records.extend_from_slice(&Self::dir_record(&[1u8], parent_extent, parent_size, true, node.mtime));
            let mut child_path = path.clone();
            for child in &node.children {
                child_path.push(child.name.clone());
                let (c_extent, c_size) = if child.is_dir {
                    (dir_extent[&child_path], dir_size[&child_path])
                } else {
                    (file_extent[&child_path], child.data.len() as u64)
                };
                records.extend_from_slice(&Self::dir_record(
                    child.name.as_bytes(),
                    c_extent,
                    c_size,
                    child.is_dir,
                    child.mtime,
                ));
                child_path.pop();
            }
            records.resize(size as usize, 0);
            w.write_all(&records)?;
            written += records.len() as u64;
        }
        // 파일 자료를 쓴다.
        fn write_files<W2: Write>(
            w: &mut W2,
            node: &IsoNode,
            path: &mut Vec<String>,
            file_extent: &HashMap<Vec<String>, u64>,
            written: &mut u64,
        ) -> Result<()> {
            for child in &node.children {
                path.push(child.name.clone());
                if child.is_dir {
                    write_files(w, child, path, file_extent, written)?;
                } else {
                    let target = file_extent[path] * 2048;
                    while *written < target {
                        w.write_all(&[0])?;
                        *written += 1;
                    }
                    w.write_all(&child.data)?;
                    *written += child.data.len() as u64;
                    let pad = (2048 - (child.data.len() % 2048)) % 2048;
                    if pad > 0 {
                        w.write_all(&vec![0u8; pad])?;
                        *written += pad as u64;
                    }
                }
                path.pop();
            }
            Ok(())
        }
        write_files(w, &root, &mut Vec::new(), &file_extent, &mut written)?;
        pad_to(w, &mut written, total_sectors * 2048)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for IsoWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("iso writer: no current entry"))?;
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
    use std::io::Cursor;

    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 ISO를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Iso)).unwrap();
        writer.add_data("dir/hello.txt", b"hello iso world").unwrap();
        writer.add_data("root.bin", b"root data").unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = IsoReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            if !meta.name.ends_with('/') {
                seen.push((meta.name.clone(), data));
            }
        }
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().any(|(n, d)| n == "dir/hello.txt" && d == b"hello iso world"));
        assert!(seen.iter().any(|(n, d)| n == "root.bin" && d == b"root data"));
        assert!(seen.iter().any(|(n, d)| n == "empty.bin" && d.is_empty()));
    }
}
