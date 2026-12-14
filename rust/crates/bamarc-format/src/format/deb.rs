//! DEB (Debian binary package) reader.
//!
//! A `.deb` file is an `ar` archive holding `debian-binary`, a
//! `control.tar.*` member and a `data.tar.*` member.  This reader exposes
//! the payload files from `data.tar.*` (the same view `dpkg-deb
//! --fsys-tarfile` produces), transparently handling the tar member's
//! compression (gzip / bzip2 / xz / zstd / uncompressed).
//!
//! The `ar` container follows the GNU/SVR4 variant: 60-byte member
//! headers, a `//` long-name string table, `/<offset>` name references and
//! BSD-style `#1/<len>` prefixed names are all understood.

use std::io::{Cursor, Read, Seek, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

/// DEB (ar archive) magic.
pub const DEB_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Debian package reader.  The payload (`data.tar.*`) is unpacked eagerly
/// into memory.
pub struct DebReader<R: Read + Seek> {
    _phantom: std::marker::PhantomData<R>,
    meta: ArchiveMetadata,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    idx: usize,
    pos: usize,
}

struct ArMember<'a> {
    name: String,
    data: &'a [u8],
}

fn parse_ar(bytes: &[u8]) -> Result<Vec<ArMember<'_>>> {
    if bytes.len() < 8 || &bytes[..8] != DEB_MAGIC {
        return Err(Error::invalid_header("deb: bad ar magic"));
    }
    let mut members = Vec::new();
    let mut long_names: &[u8] = b"";
    let mut pos = 8usize;
    while pos + 60 <= bytes.len() {
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(Error::invalid_header("deb: bad ar member header"));
        }
        let name_field = String::from_utf8_lossy(&hdr[0..16]).trim().to_string();
        let size: usize = String::from_utf8_lossy(&hdr[48..58])
            .trim()
            .parse()
            .map_err(|_| Error::corrupted("deb: bad ar member size"))?;
        let data_start = pos + 60;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| Error::corrupted("deb: member size overflow"))?;
        if data_end > bytes.len() {
            return Err(Error::corrupted("deb: truncated member"));
        }
        // BSD-style long name: "#1/<len>" prefixes the member data.
        let (name, payload) = if let Some(len_str) = name_field.strip_prefix("#1/") {
            let nlen: usize = len_str
                .trim()
                .parse()
                .map_err(|_| Error::corrupted("deb: bad BSD name length"))?;
            if nlen > size || data_start + nlen > bytes.len() {
                return Err(Error::corrupted("deb: truncated BSD name"));
            }
            (
                String::from_utf8_lossy(&bytes[data_start..data_start + nlen]).into_owned(),
                &bytes[data_start + nlen..data_start + size],
            )
        } else if name_field == "//" {
            // GNU long-name string table; not a real member.
            long_names = &bytes[data_start..data_start + size];
            pos = data_start + size + (size % 2);
            continue;
        } else if name_field == "/" {
            // Symbol table; skip it.
            pos = data_start + size + (size % 2);
            continue;
        } else if let Some(off_str) = name_field.strip_prefix('/') {
            let off: usize = off_str
                .trim()
                .parse()
                .map_err(|_| Error::corrupted("deb: bad long-name offset"))?;
            let rest = &long_names[off.min(long_names.len())..];
            let end = rest
                .iter()
                .position(|&b| b == b'\n' || b == 0)
                .unwrap_or(rest.len());
            (
                String::from_utf8_lossy(&rest[..end])
                    .trim_end_matches('/')
                    .to_string(),
                &bytes[data_start..data_start + size],
            )
        } else {
            // GNU ar terminates plain names with '/'.
            (
                name_field.trim_end_matches('/').to_string(),
                &bytes[data_start..data_start + size],
            )
        };
        members.push(ArMember {
            name,
            data: payload,
        });
        pos = data_start + size + (size % 2);
    }
    Ok(members)
}

fn decompress_member(name: &str, data: &[u8]) -> Result<Cursor<Vec<u8>>> {
    let mut out = Vec::new();
    let cur = Cursor::new(data);
    #[cfg(feature = "deflate")]
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        crate::codec::gzip::GzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(Cursor::new(out));
    }
    #[cfg(feature = "bzip2")]
    if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") {
        crate::codec::bzip2::BzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(Cursor::new(out));
    }
    if name.ends_with(".tar.xz") || name.ends_with(".txz") {
        crate::codec::xz::XzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(Cursor::new(out));
    }
    #[cfg(feature = "zstd")]
    if name.ends_with(".tar.zst") || name.ends_with(".tar.zstd") || name.ends_with(".tzst") {
crate::codec::zstd::ZstdDecoder::new(cur)
            .read_to_end(&mut out)?;
        return Ok(Cursor::new(out));
    }
    #[cfg(feature = "lzma")]
    if name.ends_with(".tar.lzma") {
        out = crate::codec::lzma::decode_alone(data)?;
        return Ok(Cursor::new(out));
    }
    if name.ends_with(".tar.gz")
        || name.ends_with(".tgz")
        || name.ends_with(".tar.bz2")
        || name.ends_with(".tbz2")
        || name.ends_with(".tar.zst")
        || name.ends_with(".tar.zstd")
        || name.ends_with(".tzst")
        || name.ends_with(".tar.lzma")
    {
        return Err(Error::unsupported_format(
            "deb: payload compression support disabled",
        ));
    }
    out.extend_from_slice(data);
    Ok(Cursor::new(out))
}

impl<R: Read + Seek> DebReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        #[cfg(not(feature = "fmt-tar"))]
        {
            return Err(Error::unsupported_format("deb: tar support disabled"));
        }
        #[cfg(feature = "fmt-tar")]
        {
            let mut bytes = Vec::new();
            inner.read_to_end(&mut bytes)?;
            let members = parse_ar(&bytes)?;
            let data_member = members
                .iter()
                .find(|m| m.name == "data.tar" || m.name.starts_with("data.tar."))
                .ok_or_else(|| Error::corrupted("deb: missing data.tar member"))?;
            let tar = decompress_member(&data_member.name, data_member.data)?;
            let mut reader = crate::format::tar::TarReader::new(tar);
            let mut entries: Vec<(EntryMetadata, Vec<u8>)> = Vec::new();
            while let Some(meta) = reader.next_entry()? {
                let data = reader.read_to_end()?;
                entries.push((meta, data));
            }
            let mut meta = ArchiveMetadata {
                format: Format::Deb,
                ..Default::default()
            };
            meta.entry_count = entries.len() as u64;
            meta.total_size = entries.iter().map(|(m, _)| m.size).sum();
            meta.compressed_size = bytes.len() as u64;
            // Package name from the control member header, if present.
            if let Some(ctrl) = members
                .iter()
                .find(|m| m.name == "control.tar" || m.name.starts_with("control.tar."))
            {
                if let Ok(tar_bytes) =
                    decompress_member(&ctrl.name, ctrl.data).map(|c| c.into_inner())
                {
                    meta.comment = control_package_field(&tar_bytes);
                }
            }
            Ok(Self {
                _phantom: std::marker::PhantomData,
                meta,
                entries,
                idx: 0,
                pos: 0,
            })
        }
    }
}

/// Extract "Package: <name>" from the control tarball's ./control file.
fn control_package_field(tar_bytes: &[u8]) -> Option<String> {
    #[cfg(not(feature = "fmt-tar"))]
    {
        return None;
    }
    #[cfg(feature = "fmt-tar")]
    {
        let mut reader = crate::format::tar::TarReader::new(Cursor::new(tar_bytes));
        while let Some(m) = reader.next_entry().ok()? {
            let base = m.name.rsplit('/').next().unwrap_or(&m.name);
            if base == "control" {
                let data = reader.read_to_end().ok()?;
                let text = String::from_utf8_lossy(&data).into_owned();
                for line in text.lines() {
                    if let Some(v) = line.strip_prefix("Package:") {
                        return Some(v.trim().to_string());
                    }
                }
                return None;
            }
        }
        None
    }
}

impl<R: Read + Seek> FormatReader for DebReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.idx >= self.entries.len() {
            return Ok(None);
        }
        self.pos = 0;
        self.idx += 1;
        Ok(Some(self.entries[self.idx - 1].0.clone()))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.idx == 0 || self.idx > self.entries.len() {
            return Ok(0);
        }
        let data = &self.entries[self.idx - 1].1;
        let n = buf.len().min(data.len() - self.pos);
        buf[..n].copy_from_slice(&data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        if self.idx == 0 || self.idx > self.entries.len() {
            return Ok(Vec::new());
        }
        let data = self.entries[self.idx - 1].1[self.pos..].to_vec();
        self.pos = self.entries[self.idx - 1].1.len();
        Ok(data)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

// ar 멤버 하나를 쓴다.
#[cfg(feature = "fmt-tar")]
fn write_ar_member<W: Write>(w: &mut W, name: &str, data: &[u8]) -> Result<()> {
    let name_field = format!("{name}/");
    let mut header = [b' '; 60];
    header[..name_field.len()].copy_from_slice(name_field.as_bytes());
    let mtime = b"0";
    header[16..16 + mtime.len()].copy_from_slice(mtime);
    header[28] = b'0';
    header[34] = b'0';
    header[40..48].copy_from_slice(b"100644  ");
    let size_text = format!("{}", data.len());
    header[48..48 + size_text.len()].copy_from_slice(size_text.as_bytes());
    header[58] = b'`';
    header[59] = b'\n';
    w.write_all(&header)?;
    w.write_all(data)?;
    if data.len() % 2 == 1 {
        w.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(feature = "fmt-tar")]
/// DEB writer.  The payload is emitted as `data.tar.gz` next to a minimal
/// `control.tar.gz` whose control file names this package `ziplib`.
pub struct DebWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

#[cfg(feature = "fmt-tar")]
impl<W: Write> DebWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    // control.tar.gz를 만든다.
    fn control_tar_gz() -> Result<Vec<u8>> {
        let control = b"Package: ziplib\nVersion: 1.0\nArchitecture: all\nMaintainer: ziplib\nDescription: Created by ziplib\n";
        let mut gz = crate::codec::gzip::GzEncoder::new(Vec::<u8>::new(), 6);
        {
            let mut tw = crate::format::tar::TarWriter::new(&mut gz);
            let mut meta = EntryMetadata::file("./control");
            meta.size = control.len() as u64;
            tw.start_entry(&meta)?;
            tw.write(control)?;
            tw.finish_entry()?;
            tw.finish()?;
        }
        Ok(gz.finish()?)
    }
}

#[cfg(feature = "fmt-tar")]
impl<W: Write> crate::format::FormatWriter for DebWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("deb writer: no current entry"))?;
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
        // data.tar.gz를 만든다.
        let mut gz = crate::codec::gzip::GzEncoder::new(Vec::<u8>::new(), 6);
        {
            let mut tw = crate::format::tar::TarWriter::new(&mut gz);
            for (meta, data) in &self.entries {
                tw.start_entry(meta)?;
                if meta.kind != crate::entry::EntryKind::Directory {
                    tw.write(data)?;
                }
                tw.finish_entry()?;
            }
            tw.finish()?;
        }
        let data_tar_gz = gz.finish()?;
        let control_tar_gz = Self::control_tar_gz()?;
        let w = self.inner.as_mut().unwrap();
        w.write_all(DEB_MAGIC)?;
        write_ar_member(w, "debian-binary", b"2.0\n")?;
        write_ar_member(w, "control.tar.gz", &control_tar_gz)?;
        write_ar_member(w, "data.tar.gz", &data_tar_gz)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(all(test, feature = "fmt-tar"))]
mod tests {
    use super::*;
    use crate::format::{tar::TarWriter, FormatWriter};
    use std::io::Write as _;

    fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut w = TarWriter::new(&mut out);
        for (name, data) in entries {
            let mut m = EntryMetadata::file(*name);
            m.size = data.len() as u64;
            w.start_entry(&m).unwrap();
            w.write(data).unwrap_or(0);
            w.finish_entry().unwrap();
        }
        w.finish().unwrap();
        out
    }

    fn ar_member(name: &str, data: &[u8], out: &mut Vec<u8>) {
        let mut hdr = [b' '; 60];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        let ts = b"1700000000";
        hdr[16..16 + ts.len()].copy_from_slice(ts);
        hdr[24..26].copy_from_slice(b"0 ");
        hdr[30..32].copy_from_slice(b"0 ");
        let mode = b"100644  ";
        hdr[36..36 + mode.len()].copy_from_slice(mode);
        let size_str = format!("{:<10}", data.len());
        hdr[48..58].copy_from_slice(size_str.as_bytes());
        hdr[58] = b'`';
        hdr[59] = b'\n';
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    fn make_deb(data_tar: &[u8], compress_gz: bool) -> Vec<u8> {
        let payload: Vec<u8> = if compress_gz {
            let mut enc = crate::codec::gzip::GzEncoder::new(Vec::new(), 1);
            enc.write_all(data_tar).unwrap();
            enc.finish().unwrap()
        } else {
            data_tar.to_vec()
        };
        let data_name = if compress_gz {
            "data.tar.gz"
        } else {
            "data.tar"
        };
        let control_tar = make_tar(&[("./control", b"Package: demo\nVersion: 1.2.3\n")]);
        let mut ctrl_gz: Vec<u8> = Vec::new();
        {
            let mut enc = crate::codec::gzip::GzEncoder::new(&mut ctrl_gz, 1);
            enc.write_all(&control_tar).unwrap();
            enc.finish().unwrap();
        }
        let mut out = DEB_MAGIC.to_vec();
        ar_member("debian-binary", b"2.0\n", &mut out);
        ar_member("control.tar.gz", &ctrl_gz, &mut out);
        ar_member(data_name, &payload, &mut out);
        out
    }

    #[test]
    fn reads_payload_files_gz() {
        let tar = make_tar(&[
            ("./usr/bin/hello", b"hello deb\n"),
            ("./etc/demo.conf", b"key=val\n"),
        ]);
        let deb = make_deb(&tar, true);
        let mut r = DebReader::new(Cursor::new(deb)).unwrap();
        let m1 = r.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "./usr/bin/hello");
        assert_eq!(r.read_to_end().unwrap(), b"hello deb\n");
        let m2 = r.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "./etc/demo.conf");
        assert_eq!(r.read_to_end().unwrap(), b"key=val\n");
        assert!(r.next_entry().unwrap().is_none());
        assert_eq!(r.archive_metadata().comment.as_deref(), Some("demo"));
    }

    #[test]
    fn reads_payload_files_uncompressed() {
        let tar = make_tar(&[("./odd.bin", b"abc")]); // odd size exercises ar padding
        let deb = make_deb(&tar, false);
        let mut r = DebReader::new(Cursor::new(deb)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "./odd.bin");
        assert_eq!(r.read_to_end().unwrap(), b"abc");
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(DebReader::new(Cursor::new(b"not a deb at all".to_vec())).is_err());
    }

    #[test]
    #[cfg(feature = "lzma")]
    fn reads_payload_files_lzma() {
        // tar을 LZMA 단독 형식으로 압축해서 데이터 멤버에 넣습니다.
        let tar = make_tar(&[("./lzma.bin", b"lzma payload")]);
        let payload =
            crate::codec::lzma::encode_alone(&tar, &crate::codec::lzma::LzmaParams::default())
                .unwrap();
        let mut deb = DEB_MAGIC.to_vec();
        ar_member("debian-binary", b"2.0\n", &mut deb);
        ar_member("data.tar.lzma", &payload, &mut deb);
        let mut r = DebReader::new(Cursor::new(deb)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "./lzma.bin");
        assert_eq!(r.read_to_end().unwrap(), b"lzma payload");
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 DEB를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Deb)).unwrap();
        writer.add_data("./usr/bin/hello", b"hello deb\n").unwrap();
        writer.add_data("./etc/demo.conf", b"key=val\n").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = DebReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "./usr/bin/hello");
        assert_eq!(reader.read_to_end().unwrap(), b"hello deb\n");
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "./etc/demo.conf");
        assert_eq!(reader.read_to_end().unwrap(), b"key=val\n");
        assert!(reader.next_entry().unwrap().is_none());
    }

}
