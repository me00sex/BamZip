//! RPM (Red Hat Package Manager) reader.
//!
//! Layout: a 96-byte lead, a signature header, a main header, then the
//! payload — a (usually compressed) cpio archive holding the package
//! files.  This reader parses both headers (keeping the package
//! name-version-release for the archive comment), detects the payload
//! compression from its magic bytes, decompresses it and exposes the
//! cpio entries.

use std::io::{Cursor, Read, Seek, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

/// RPM lead signature.
pub const RPM_MAGIC: [u8; 4] = [0xED, 0xAB, 0xEE, 0xDB];
const HEADER_MAGIC: [u8; 8] = [0x8E, 0xAD, 0xE8, 0x01, 0x00, 0x00, 0x00, 0x00];

struct RpmHeader {
    tags: Vec<(u32, u32, i32, u32)>, // tag, type, offset, count
    store: Vec<u8>,
    total_len: u64,
}

fn parse_header(bytes: &[u8], at: usize) -> Result<RpmHeader> {
    if at + 16 > bytes.len() || bytes[at..at + 8] != HEADER_MAGIC {
        return Err(Error::invalid_header("rpm: bad header magic"));
    }
    let be32 = |o: usize| u32::from_be_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    let nindex = be32(at + 8) as usize;
    let hsize = be32(at + 12) as usize;
    let index_at = at + 16;
    let store_at = index_at + nindex * 16;
    if store_at + hsize > bytes.len() {
        return Err(Error::invalid_header("rpm: truncated header"));
    }
    let mut tags = Vec::with_capacity(nindex);
    for i in 0..nindex {
        let o = index_at + i * 16;
        tags.push((be32(o), be32(o + 4), be32(o + 8) as i32, be32(o + 12)));
    }
    Ok(RpmHeader {
        tags,
        store: bytes[store_at..store_at + hsize].to_vec(),
        total_len: (16 + nindex * 16 + hsize) as u64,
    })
}

const TYPE_STRING: u32 = 6;
const TYPE_I18NSTRING: u32 = 9;

impl RpmHeader {
    fn string_tag(&self, want: u32) -> Option<String> {
        for &(tag, ty, off, _count) in &self.tags {
            if tag == want && (ty == TYPE_STRING || ty == TYPE_I18NSTRING) && off >= 0 {
                let start = off as usize;
                if start >= self.store.len() {
                    continue;
                }
                let end = self.store[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| start + p)
                    .unwrap_or(self.store.len());
                return Some(String::from_utf8_lossy(&self.store[start..end]).into_owned());
            }
        }
        None
    }
}

/// RPM package reader.  The cpio payload is unpacked eagerly into memory.
pub struct RpmReader<R: Read + Seek> {
    _phantom: std::marker::PhantomData<R>,
    meta: ArchiveMetadata,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    idx: usize,
    pos: usize,
}

fn decompress_payload(payload: &[u8]) -> Result<Vec<u8>> {
    let cur = Cursor::new(payload);
    let mut out = Vec::new();
    #[cfg(feature = "deflate")]
    if payload.starts_with(b"\x1f\x8b") {
        crate::codec::gzip::GzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(out);
    }
    if payload.starts_with(b"FD7zXZ\x00") {
        crate::codec::xz::XzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(out);
    }
    #[cfg(feature = "bzip2")]
    if payload.starts_with(b"BZh") {
        crate::codec::bzip2::BzDecoder::new(cur).read_to_end(&mut out)?;
        return Ok(out);
    }
    #[cfg(feature = "zstd")]
    if payload.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
crate::codec::zstd::ZstdDecoder::new(cur)
            .read_to_end(&mut out)?;
        return Ok(out);
    }
    if payload.starts_with(b"07070") {
        out.extend_from_slice(payload);
        return Ok(out);
    }
    #[cfg(feature = "lzma")]
    if let Ok(decoded) = crate::codec::lzma::decode_alone(payload) {
        return Ok(decoded);
    }
    Err(Error::unsupported_format(
        "rpm: unknown payload compression",
    ))
}

impl<R: Read + Seek> RpmReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        #[cfg(not(feature = "fmt-cpio"))]
        {
            return Err(Error::unsupported_format("rpm: cpio support disabled"));
        }
        #[cfg(feature = "fmt-cpio")]
        {
            let mut bytes = Vec::new();
            inner.read_to_end(&mut bytes)?;
            if bytes.len() < 96 || bytes[0..4] != RPM_MAGIC {
                return Err(Error::invalid_header("rpm: bad lead magic"));
            }
            // Signature header, padded to an 8-byte boundary.
            let sig = parse_header(&bytes, 96)?;
            let mut main_at = 96 + sig.total_len as usize;
            main_at += (8 - (main_at % 8)) % 8;
            let main = parse_header(&bytes, main_at)?;
            let payload_at = main_at + main.total_len as usize;
            let cpio_bytes = decompress_payload(&bytes[payload_at..])?;
            let mut reader = crate::format::cpio::CpioReader::new(Cursor::new(cpio_bytes));
            let mut entries: Vec<(EntryMetadata, Vec<u8>)> = Vec::new();
            while let Some(meta) = reader.next_entry()? {
                let data = reader.read_to_end()?;
                entries.push((meta, data));
            }
            let mut meta = ArchiveMetadata {
                format: Format::Rpm,
                ..Default::default()
            };
            meta.entry_count = entries.len() as u64;
            meta.total_size = entries.iter().map(|(m, _)| m.size).sum();
            meta.compressed_size = bytes.len() as u64;
            // "name-version-release" comment from header tags 1000/1001/1002.
            let mut nvr = String::new();
            for tag in [1000u32, 1001, 1002] {
                if let Some(v) = main.string_tag(tag) {
                    if !v.is_empty() {
                        if !nvr.is_empty() {
                            nvr.push('-');
                        }
                        nvr.push_str(&v);
                    }
                }
            }
            if !nvr.is_empty() {
                meta.comment = Some(nvr);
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

impl<R: Read + Seek> FormatReader for RpmReader<R> {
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

// 문자열 태그들로 RPM 헤더 블록을 만든다.
fn build_rpm_header(tags: &[(u32, &str)]) -> Vec<u8> {
    let mut store: Vec<u8> = Vec::new();
    let mut index: Vec<u8> = Vec::new();
    for (tag, value) in tags {
        let offset = store.len() as u32;
        store.extend_from_slice(value.as_bytes());
        store.push(0);
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&TYPE_STRING.to_be_bytes());
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&1u32.to_be_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&HEADER_MAGIC);
    out.extend_from_slice(&(tags.len() as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    out.extend_from_slice(&index);
    out.extend_from_slice(&store);
    out
}

#[cfg(feature = "fmt-cpio")]
/// RPM writer.  The payload is a gzip-compressed cpio archive.
pub struct RpmWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

#[cfg(feature = "fmt-cpio")]
impl<W: Write> RpmWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }
}

#[cfg(feature = "fmt-cpio")]
impl<W: Write> crate::format::FormatWriter for RpmWriter<W> {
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
            .ok_or_else(|| Error::invalid_state("rpm writer: no current entry"))?;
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
        // cpio 페이로드를 만든다.
        let mut cpio_bytes: Vec<u8> = Vec::new();
        {
            let mut cw = crate::format::cpio::CpioWriter::new(&mut cpio_bytes);
            for (meta, data) in &self.entries {
                cw.start_entry(meta)?;
                if meta.kind != crate::entry::EntryKind::Directory {
                    cw.write(data)?;
                }
                cw.finish_entry()?;
            }
            cw.finish()?;
        }
        let mut gz = crate::codec::gzip::GzEncoder::new(Vec::<u8>::new(), 6);
        gz.write_all(&cpio_bytes)?;
        let payload = gz.finish()?;
        let w = self.inner.as_mut().unwrap();
        // 리드 96바이트이다.
        let mut lead = [0u8; 96];
        lead[0..4].copy_from_slice(&RPM_MAGIC);
        lead[4] = 3;
        lead[5] = 0;
        lead[6..8].copy_from_slice(&0u16.to_be_bytes());
        lead[8..10].copy_from_slice(&0u16.to_be_bytes());
        let pkg_name = b"ziplib";
        lead[10..10 + pkg_name.len()].copy_from_slice(pkg_name);
        lead[76..78].copy_from_slice(&1u16.to_be_bytes());
        lead[78..80].copy_from_slice(&5u16.to_be_bytes());
        w.write_all(&lead)?;
        // 서명 헤더는 비어 있게 하고 8바이트 경계에 맞춘다.
        let sig = build_rpm_header(&[]);
        w.write_all(&sig)?;
        let so_far = 96 + sig.len();
        let pad = (8 - (so_far % 8)) % 8;
        if pad > 0 {
            w.write_all(&vec![0u8; pad])?;
        }
        w.write_all(&build_rpm_header(&[
            (1000, "ziplib"),
            (1001, "1.0"),
            (1002, "1"),
            (1022, "noarch"),
            (1124, "ziplib"),
        ]))?;
        w.write_all(&payload)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(all(test, feature = "fmt-cpio"))]
mod tests {
    use super::*;
    use crate::format::{cpio::CpioWriter, FormatWriter};
    use std::io::Write as _;

    fn header_block(tags: &[(u32, u32, String)]) -> Vec<u8> {
        // tags: (tag, type, string value); store = concatenated NUL-terminated strings.
        let mut store: Vec<u8> = Vec::new();
        let mut offsets = Vec::new();
        for (_, _, v) in tags {
            offsets.push(store.len() as i32);
            store.extend_from_slice(v.as_bytes());
            store.push(0);
        }
        let mut out = HEADER_MAGIC.to_vec();
        out.extend_from_slice(&(tags.len() as u32).to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for (i, (tag, ty, _)) in tags.iter().enumerate() {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&offsets[i].to_be_bytes());
            out.extend_from_slice(&1u32.to_be_bytes());
        }
        out.extend_from_slice(&store);
        out
    }

    fn make_cpio(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut w = CpioWriter::new(&mut out);
        for (name, data) in entries {
            let mut m = EntryMetadata::file(*name);
            m.size = data.len() as u64;
            w.start_entry(&m).unwrap();
            w.write(data).unwrap();
            w.finish_entry().unwrap();
        }
        w.finish().unwrap();
        out
    }

    fn make_rpm(payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        // Lead (96 bytes).
        let mut lead = [0u8; 96];
        lead[0..4].copy_from_slice(&RPM_MAGIC);
        lead[4] = 3; // major
        lead[5] = 0; // minor
        lead[6..8].copy_from_slice(&0u16.to_be_bytes()); // type: binary
        lead[10..12].copy_from_slice(&1u16.to_be_bytes()); // os
        lead[78..80].copy_from_slice(&5u16.to_be_bytes()); // signature type
        out.extend_from_slice(&lead);
        // Signature header: empty (nindex=0,hsize=0 -> 16 bytes; 96+16 already 8-aligned).
        out.extend_from_slice(&header_block(&[]));
        // Main header with NAME/VERSION/RELEASE.
        out.extend_from_slice(&header_block(&[
            (1000, TYPE_STRING, "demo".to_string()),
            (1001, TYPE_STRING, "1.2".to_string()),
            (1002, TYPE_STRING, "3".to_string()),
        ]));
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn reads_gzip_cpio_payload() {
        let cpio = make_cpio(&[("./usr/bin/x", b"abc"), ("./etc/y.conf", b"12345")]);
        let mut enc = crate::codec::gzip::GzEncoder::new(Vec::new(), 1);
        enc.write_all(&cpio).unwrap();
        let gz = enc.finish().unwrap();
        let rpm = make_rpm(&gz);
        let mut r = RpmReader::new(Cursor::new(rpm)).unwrap();
        let m1 = r.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "./usr/bin/x");
        assert_eq!(r.read_to_end().unwrap(), b"abc");
        let m2 = r.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "./etc/y.conf");
        assert_eq!(r.read_to_end().unwrap(), b"12345");
        assert!(r.next_entry().unwrap().is_none());
        assert_eq!(r.archive_metadata().comment.as_deref(), Some("demo-1.2-3"));
    }

    #[test]
    fn reads_plain_cpio_payload() {
        let cpio = make_cpio(&[("./a", b"payload!")]);
        let rpm = make_rpm(&cpio);
        let mut r = RpmReader::new(Cursor::new(rpm)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "./a");
        assert_eq!(r.read_to_end().unwrap(), b"payload!");
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(RpmReader::new(Cursor::new(b"nope".to_vec())).is_err());
    }

    #[test]
    #[cfg(feature = "lzma")]
    fn reads_lzma_cpio_payload() {
        // cpio를 LZMA 단독 형식으로 압축해서 페이로드에 넣습니다.
        let cpio = make_cpio(&[("./lzma.bin", b"lzma rpm")]);
        let payload =
            crate::codec::lzma::encode_alone(&cpio, &crate::codec::lzma::LzmaParams::default())
                .unwrap();
        let rpm = make_rpm(&payload);
        let mut r = RpmReader::new(Cursor::new(rpm)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "./lzma.bin");
        assert_eq!(r.read_to_end().unwrap(), b"lzma rpm");
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 RPM을 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Rpm)).unwrap();
        writer.add_data("./usr/bin/hello", b"hello rpm\n").unwrap();
        writer.add_data("./etc/demo.conf", b"key=val\n").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = RpmReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "./usr/bin/hello");
        assert_eq!(reader.read_to_end().unwrap(), b"hello rpm\n");
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "./etc/demo.conf");
        assert_eq!(reader.read_to_end().unwrap(), b"key=val\n");
        assert!(reader.next_entry().unwrap().is_none());
        assert_eq!(reader.archive_metadata().comment.as_deref(), Some("ziplib-1.0-1"));
    }

}
