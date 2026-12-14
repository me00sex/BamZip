//! ALZ archive format — Eastsoft (ESTsoft) ALZip series.
//!
//! ALZ is a simple record-based format used by ALZip.  Each file inside an
//! ALZ archive is preceded by a `BLZ\x01` local-record header and optionally
//! followed by a central directory record.  The trailer carries an optional
//! comment section (`ELZ\x01`).
//!
//! This module implements a **read-only** parser.  Generating ALZ archives
//! would conflict with ESTsoft's licensing terms, so creation is deliberately
//! not exposed.
//!
//! References:
//!  * <https://gist.github.com/OctopusET/6a88b6bb3f4eed682c031e704012cfc0>
//!  * <https://docs.rs/newtua-alz/0.1.0/newtua_alz/>

use std::io::{Read, Seek};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

/// Magic bytes at the start of an ALZ file (`ALZ\x01\x00\x00\x00`).
pub const ALZ_MAGIC: &[u8; 8] = b"ALZ\x01\x00\x00\x00\x00";

/// Local-record signature (`BLZ\x01`).
pub const ALZ_BLZ: &[u8; 4] = b"BLZ\x01";
/// Central-directory signature (`CLZ\x01`).
pub const ALZ_CLZ: &[u8; 4] = b"CLZ\x01";
/// End-of-archive / comment signature (`ELZ\x01`).
pub const ALZ_ELZ: &[u8; 4] = b"ELZ\x01";

/// Compression methods used by ALZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlzCompression {
    /// 0 — store (no compression).
    Store = 0,
    /// 1 — ALZ-flavoured bzip2 (modified BWT block header).
    Bzip2Alz = 1,
    /// 2 — raw deflate.
    Deflate = 2,
    /// 3 — deflate with obfuscated code-length table.
    DeflateObfuscated = 3,
}

/// ALZ archive reader.
pub struct AlzReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<AlzEntryState>,
    finished: bool,
    /// Tail cache: 16-byte tail at EOF (header for comment area).
    tail: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct AlzEntryState {
    meta: EntryMetadata,
    /// Bytes left to read from current entry.
    remaining: u64,
}

impl<R: Read + Seek> AlzReader<R> {
    /// Open an ALZ archive.
    pub fn new(mut inner: R) -> Result<Self> {
        // Validate magic.
        let mut hdr = [0u8; 8];
        inner.read_exact(&mut hdr)?;
        if &hdr != ALZ_MAGIC {
            return Err(Error::invalid_header("alz: bad magic"));
        }
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Alz,
                ..Default::default()
            },
            current: None,
            finished: false,
            tail: None,
        })
    }

    fn parse_record(&mut self) -> Result<Option<AlzEntryState>> {
        let mut tag = [0u8; 4];
        if self.inner.read(&mut tag)? == 0 {
            // No more bytes — fall back to the trailing 16-byte tail.
            return self.parse_tail();
        }
        match &tag {
            b"BLZ\x01" => self.parse_blz(),
            b"CLZ\x01" => {
                // Central directory — skip past it; we already have all
                // entries via BLZ records.
                self.skip_clz()?;
                Ok(None)
            }
            b"ELZ\x01" => {
                // Comment / end marker — stop.
                self.skip_elz()?;
                self.finished = true;
                Ok(None)
            }
            _ => Err(Error::invalid_header("alz: unknown record tag")),
        }
    }

    fn parse_blz(&mut self) -> Result<Option<AlzEntryState>> {
        // Read the 4-byte name length prefix, the file name, the 4-byte
        // attribute and 4-byte timestamp, and the 4-byte flags.
        let mut head = [0u8; 4];
        self.inner.read_exact(&mut head)?;
        let name_len = u32::from_le_bytes(head) as usize;
        if name_len > (1 << 20) {
            return Err(Error::corrupted("alz: file name too long"));
        }

        // Read filename — try UTF-8 first, fall back to CP949.
        let mut name = vec![0u8; name_len];
        self.inner.read_exact(&mut name)?;
        let name_str = decode_name(&name);

        let mut attr = [0u8; 4];
        self.inner.read_exact(&mut attr)?;
        let attribute = u32::from_le_bytes(attr);
        let is_dir = (attribute & 0x10) != 0;

        let mut time = [0u8; 4];
        self.inner.read_exact(&mut time)?;
        let dos_time = u32::from_le_bytes(time);
        let times = dos_time_to_unix(dos_time);

        let mut flags_buf = [0u8; 4];
        self.inner.read_exact(&mut flags_buf)?;
        let flags = u32::from_le_bytes(flags_buf);

        let encrypted = (flags & 0x01) != 0;
        // flags >> 4 encodes the size of the size block.
        // 0 = sizes encoded inside the flags word itself (low 4 bytes store compressed size, high 4 bytes store original size, both 0 here)
        // non-zero = width of the size block fields (1, 2, 4, or 8 bytes).
        let size_width = ((flags >> 4) & 0x0F) as usize;
        let (_comp_method, compressed_size, original_size) = match size_width {
            0 => {
                let comp_method = (flags >> 8) & 0xFF;
                let compressed_size = ((flags >> 12) & 0x0F) as u64;
                let original_size = 0u64;
                (comp_method as u8, compressed_size, original_size)
            }
            1 | 2 | 4 | 8 => {
                // After the flags word there is a size block:
                //   1 byte: compression method
                //   1 byte: skip
                //   4 bytes: CRC32
                //   <size_width>: compressed size (LE)
                //   <size_width>: original size (LE)
                let mut sb = vec![0u8; 6 + size_width * 2];
                self.inner.read_exact(&mut sb)?;
                let comp_method = sb[0];
                let compressed_size = read_le(&sb[6..6 + size_width]);
                let original_size = read_le(&sb[6 + size_width..6 + size_width * 2]);
                (comp_method, compressed_size, original_size)
            }
            _ => return Err(Error::invalid_header("alz: bad size width")),
        };

        let meta = EntryMetadata {
            name: name_str,
            kind: if is_dir {
                crate::entry::EntryKind::Directory
            } else {
                crate::entry::EntryKind::File
            },
            size: original_size,
            compressed_size,
            crc32: if size_width == 0 {
                0
            } else {
                u32::from_le_bytes([0u8; 4])
            }, // crc handled in size block
            times,
            permissions: if is_dir {
                Permissions::directory(0o755)
            } else {
                Permissions::regular(0o644)
            },
            method: crate::codec::CompressionMethod::Store, // mapped later
            encryption: if encrypted {
                crate::encryption::EncryptionMethod::ZipCrypto
            } else {
                crate::encryption::EncryptionMethod::None
            },
            ..Default::default()
        };

        Ok(Some(AlzEntryState {
            meta,
            remaining: compressed_size,
        }))
    }

    fn parse_tail(&mut self) -> Result<Option<AlzEntryState>> {
        // ALZ keeps a 16-byte tail at EOF describing the comment area.
        // We try to read it once we run out of records.
        if self.tail.is_some() {
            self.finished = true;
            return Ok(None);
        }
        let end = self.inner.seek(std::io::SeekFrom::End(0))?;
        if end < 16 {
            self.finished = true;
            return Ok(None);
        }
        self.inner.seek(std::io::SeekFrom::Start(end - 16))?;
        let mut tail = vec![0u8; 16];
        self.inner.read_exact(&mut tail)?;
        self.tail = Some(tail);
        // The last 4 bytes of the tail give the comment size.
        let comment_size = u32::from_le_bytes([
            self.tail.as_ref().unwrap()[12],
            self.tail.as_ref().unwrap()[13],
            self.tail.as_ref().unwrap()[14],
            self.tail.as_ref().unwrap()[15],
        ]) as usize;
        if comment_size == 0 {
            self.finished = true;
            return Ok(None);
        }
        if comment_size < 4 || comment_size as u64 > end - 16 {
            return Err(Error::invalid_header("alz: bad comment size"));
        }
        // Position before the comment block (the comment precedes the tail).
        let comment_pos = end - 16 - comment_size as u64;
        self.inner.seek(std::io::SeekFrom::Start(comment_pos))?;
        let mut tag = [0u8; 4];
        self.inner.read_exact(&mut tag)?;
        if &tag != ALZ_ELZ {
            return Err(Error::invalid_header("alz: comment tag mismatch"));
        }
        let mut comment = vec![0u8; comment_size - 4];
        self.inner.read_exact(&mut comment)?;
        self.meta.comment = Some(decode_name(&comment));
        self.finished = true;
        Ok(None)
    }

    fn skip_clz(&mut self) -> Result<()> {
        // CLZ body layout: 4-byte name length, name, 4-byte attribute,
        // 4-byte timestamp, 4-byte flags, optional size block.  We don't
        // need the central directory, so we skip until the next tag.
        let mut buf = Vec::new();
        self.inner.read_to_end(&mut buf)?;
        Ok(())
    }

    fn skip_elz(&mut self) -> Result<()> {
        let mut size_buf = [0u8; 4];
        self.inner.read_exact(&mut size_buf)?;
        let n = u32::from_le_bytes(size_buf) as usize;
        if n > (16 << 20) {
            return Err(Error::corrupted("alz: comment too large"));
        }
        let mut body = vec![0u8; n];
        self.inner.read_exact(&mut body)?;
        self.meta.comment = Some(decode_name(&body));
        Ok(())
    }
}

impl<R: Read + Seek> FormatReader for AlzReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        if let Some(s) = self.current.take() {
            // Skip past remaining bytes of previous entry.
            let mut skip = vec![0u8; 4096];
            let mut left = s.remaining;
            while left > 0 {
                let n = left.min(skip.len() as u64) as usize;
                self.inner.read_exact(&mut skip[..n])?;
                left -= n as u64;
            }
        }
        let entry = self.parse_record()?;
        if let Some(ref e) = entry {
            self.meta.entry_count += 1;
            self.meta.total_size += e.meta.size;
            self.meta.compressed_size += e.meta.compressed_size;
        }
        let m = entry.as_ref().map(|e| e.meta.clone());
        self.current = entry;
        Ok(m)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let entry = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current alz entry"))?;
        let n = buf.len().min(entry.remaining as usize);
        if n == 0 {
            return Ok(0);
        }
        self.inner.read_exact(&mut buf[..n])?;
        entry.remaining -= n as u64;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        let entry = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current alz entry"))?;
        let mut left = entry.remaining;
        let mut chunk = [0u8; 8192];
        while left > 0 {
            let want = left.min(chunk.len() as u64) as usize;
            self.inner.read_exact(&mut chunk[..want])?;
            buf.extend_from_slice(&chunk[..want]);
            left -= want as u64;
        }
        entry.remaining = 0;
        Ok(buf)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// Decode an ALZ name: try UTF-8, fall back to CP949/EUC-KR.
///
/// ALZip on legacy Korean Windows writes filenames in CP949 (Windows-949,
/// the superset `encoding_rs::EUC_KR` implements per the WHATWG Encoding
/// Standard), not UTF-8.  Falling back to `from_utf8_lossy` instead
/// replaced every syllable with U+FFFD — the "한글이 깨짐" mojibake.
pub fn decode_name(raw: &[u8]) -> String {
    crate::util::decode_name_cp949(raw)
}

fn read_le(buf: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, &b) in buf.iter().enumerate() {
        v |= (b as u64) << (8 * i);
    }
    v
}

/// Convert an MS-DOS date/time pair packed into a u32 (alzip uses a
/// dos-time-like encoding; we apply the same conversion libzip uses).
pub fn dos_time_to_unix(dos: u32) -> FileTimes {
    let sec = ((dos & 0x1F) * 2) as i64;
    let min = ((dos >> 5) & 0x3F) as i64;
    let hour = ((dos >> 11) & 0x1F) as i64;
    let day = ((dos >> 16) & 0x1F) as i64;
    let month = ((dos >> 21) & 0x0F) as i64;
    let year = ((dos >> 25) & 0x7F) as i64 + 1980;
    let ts = chrono_like_unix(year, month, day, hour, min, sec);
    FileTimes {
        mtime: ts,
        atime: ts,
        ctime: ts,
    }
}

/// Lightweight chrono replacement: compute the Unix timestamp using the
/// proleptic Gregorian calendar.  We avoid pulling chrono in.
pub fn chrono_like_unix(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hour * 3600 + min * 60 + sec
}

#[cfg(test)]
mod tests {
    use super::decode_name;

    #[test]
    fn decodes_cp949_korean_names() {
        // Legacy ALZip (Korean Windows) writes CP949, not UTF-8.
        // "한글.txt" in CP949:
        let cp949_hangul: &[u8] = &[0xC7, 0xD1, 0xB1, 0xDB, 0x2E, 0x74, 0x78, 0x74];
        assert_eq!(decode_name(cp949_hangul), "한글.txt");
        // "압축파일/alz테스트.hwp" in CP949:
        let cp949_path: &[u8] = &[
            0xBE, 0xD0, 0xC3, 0xE0, 0xC6, 0xC4, 0xC0, 0xCF, 0x2F, 0x61, 0x6C, 0x7A, 0xC5, 0xD7,
            0xBD, 0xBA, 0xC6, 0xAE, 0x2E, 0x68, 0x77, 0x70,
        ];
        assert_eq!(decode_name(cp949_path), "압축파일/alz테스트.hwp");
        // Regression guard: syllables must not become U+FFFD.
        assert!(!decode_name(cp949_hangul).contains('\u{FFFD}'));
    }

    #[test]
    fn keeps_utf8_and_ascii_names() {
        // "한글.txt" in UTF-8 must pass through unchanged.
        let utf8_hangul: &[u8] = &[0xED, 0x95, 0x9C, 0xEA, 0xB8, 0x80, 0x2E, 0x74, 0x78, 0x74];
        assert_eq!(decode_name(utf8_hangul), "한글.txt");
        assert_eq!(decode_name(b"plain.txt"), "plain.txt");
    }
}
