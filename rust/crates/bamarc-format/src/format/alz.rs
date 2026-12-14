//! ALZ 아카이브를 읽고 쓰는 모듈 (ESTsoft ALZip 형식).
//!
//! 레이아웃은 실제 ALZip 파일과 EggDotNet 참조 구현으로 확인했다.
//! 파일마다 BLZ 레코드가 있고 마지막에 CLZ 종료 블록이 온다.
//! 압축 방식 0은 저장, 1은 ALZ 변형 bzip2, 2는 raw deflate, 3은 난독화 deflate이다.
//! 읽기는 저장과 deflate를 지원하고 쓰기는 저장과 deflate를 낸다.

use std::io::{Read, Seek, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

/// ALZ 헤더 매직이다.
pub const ALZ_MAGIC: &[u8; 8] = b"ALZ\x01\x00\x00\x00\x00";

/// 로컬 레코드 서명이다.
pub const ALZ_BLZ: &[u8; 4] = b"BLZ\x01";
/// 중앙 디렉터리 서명이다.
pub const ALZ_CLZ: &[u8; 4] = b"CLZ\x01";
/// 아카이브 종료 서명이다.
pub const ALZ_ELZ: &[u8; 4] = b"ELZ\x01";

/// ALZ 시각 기준점과의 초 차이이다. EggDotNet의 ALZ_MODDATE_EPOCH_TICKS에서 유도했다.
const ALZ_EPOCH_OFFSET_SECS: i64 = 233_921_557;

/// 압축 방식이다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlzCompression {
    /// 0 저장이다.
    Store = 0,
    /// 1 ALZ 변형 bzip2이다.
    Bzip2Alz = 1,
    /// 2 raw deflate이다.
    Deflate = 2,
    /// 3 난독화 deflate이다.
    DeflateObfuscated = 3,
}

/// ALZ 시각을 유닉스 시각으로 바꾼다.
fn alz_time_to_unix(value: u32) -> FileTimes {
    let ts = value as i64 + ALZ_EPOCH_OFFSET_SECS;
    FileTimes { mtime: ts, atime: ts, ctime: ts }
}

/// 유닉스 시각을 ALZ 시각으로 바꾼다.
fn unix_to_alz_time(unix: i64) -> u32 {
    (unix - ALZ_EPOCH_OFFSET_SECS).max(0) as u32
}


/// MSB 우선 비트 기록기이다.
#[derive(Default)]
struct BitVec {
    bits: Vec<bool>,
}

impl BitVec {
    fn push_bit(&mut self, bit: bool) {
        self.bits.push(bit);
    }

    fn push_bits(&mut self, value: u64, count: usize) {
        for i in (0..count).rev() {
            self.bits.push((value >> i) & 1 == 1);
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; (self.bits.len() + 7) / 8];
        for (i, &bit) in self.bits.iter().enumerate() {
            if bit {
                out[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        out
    }
}

/// 바이트열에서 MSB 우선 비트 하나를 읽는다.
fn bit_at(data: &[u8], pos: usize) -> bool {
    (data[pos / 8] >> (7 - (pos % 8))) & 1 == 1
}

/// 연속 비트가 주어진 값과 같은지 본다.
fn bits_eq(data: &[u8], start: usize, value: u64, count: usize) -> bool {
    for i in 0..count {
        if bit_at(data, start + i) != (((value >> (count - 1 - i)) & 1) == 1) {
            return false;
        }
    }
    true
}

/// ALZ 변형 bzip2 흐름을 표준 bzip2 흐름으로 되돌려 푼다.
/// 양쪽 끝의 ALZ 표식을 표준 헤더와 종료 매직으로 바꾸고 CRC는 건너뛰는 디코더를 쓴다.
fn decode_alz_bzip2(raw: &[u8], original_size: u64) -> std::result::Result<Vec<u8>, String> {
    if raw.len() < 8 || &raw[0..4] != b"DLZ\x01" {
        return Err("alz: bzip2 시작 표식이 없다".to_string());
    }
    let total_bits = raw.len() * 8;
    let mut last_err = "alz: bzip2 종료 표식이 없다".to_string();
    for pad in 0..8usize {
        if total_bits < 64 + pad {
            continue;
        }
        let marker = total_bits - pad - 32;
        if marker <= 32 {
            continue;
        }
        if !bits_eq(raw, marker, 0x444C_5A02, 32) {
            continue;
        }
        if (0..pad).any(|i| bit_at(raw, marker + 32 + i)) {
            continue;
        }
        let mut writer = BitVec::default();
        for &b in b"BZh9" {
            writer.push_bits(b as u64, 8);
        }
        writer.push_bits(0x3141_5926_5359, 48);
        writer.push_bits(0, 33);
        for pos in 32..marker {
            writer.push_bit(bit_at(raw, pos));
        }
        writer.push_bits(0x1772_4538_5090, 48);
        writer.push_bits(0, 32);
        let standard = writer.to_bytes();
        let mut decoder = crate::codec::bzip2::BzDecoder::new_tolerant(std::io::Cursor::new(&standard));
        let mut out = Vec::new();
        match decoder.read_to_end(&mut out) {
            Ok(_) if out.len() as u64 == original_size => return Ok(out),
            Ok(_) => last_err = "alz: bzip2 해제 크기가 다르다".to_string(),
            Err(e) => last_err = format!("alz: bzip2 해제 실패: {e}"),
        }
    }
    Err(last_err)
}
/// ALZ 리더이다.
pub struct AlzReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<AlzEntryState>,
    finished: bool,
}

#[derive(Debug, Clone)]
struct AlzEntryState {
    meta: EntryMetadata,
    data: Vec<u8>,
    pos: usize,
    failure: Option<String>,
}

impl<R: Read + Seek> AlzReader<R> {
    /// ALZ 아카이브를 연다.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut hdr = [0u8; 8];
        inner.read_exact(&mut hdr)?;
        if &hdr[0..4] != b"ALZ\x01" {
            return Err(Error::invalid_header("alz: bad magic"));
        }
        let version = u16::from_le_bytes([hdr[4], hdr[5]]);
        if version != 10 && version != 0 {
            return Err(Error::invalid_header("alz: unsupported version"));
        }
        Ok(Self {
            inner,
            meta: ArchiveMetadata { format: Format::Alz, ..Default::default() },
            current: None,
            finished: false,
        })
    }

    fn parse_blz(&mut self) -> Result<AlzEntryState> {
        // 이름 길이와 속성과 시각과 플래그를 읽는다.
        let mut head = [0u8; 9];
        self.inner.read_exact(&mut head)?;
        let name_len = u16::from_le_bytes([head[0], head[1]]) as usize;
        if name_len > 4096 {
            return Err(Error::corrupted("alz: file name too long"));
        }
        let attribute = head[2];
        let is_dir = attribute & 0x10 != 0;
        let times = alz_time_to_unix(u32::from_le_bytes([head[3], head[4], head[5], head[6]]));
        let flags = u16::from_le_bytes([head[7], head[8]]);
        let encrypted = flags & 0x01 != 0;
        let (method_id, crc32, compressed_size, original_size) = if flags == 0 {
            (0u16, 0u32, 0u64, 0u64)
        } else {
            let width = ((flags >> 4) & 0x0F) as usize;
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(Error::invalid_header("alz: bad size width"));
            }
            let mut info = vec![0u8; 6 + width * 2];
            self.inner.read_exact(&mut info)?;
            let method = u16::from_le_bytes([info[0], info[1]]);
            let crc = u32::from_le_bytes([info[2], info[3], info[4], info[5]]);
            let comp = read_le(&info[6..6 + width]);
            let orig = read_le(&info[6 + width..6 + width * 2]);
            (method, crc, comp, orig)
        };
        let mut name_bytes = vec![0u8; name_len];
        self.inner.read_exact(&mut name_bytes)?;
        let name_str = decode_name(&name_bytes);

        // 암호 항목은 이름 뒤에 12바이트 검증부가 있다.
        if encrypted {
            let mut verify = [0u8; 12];
            self.inner.read_exact(&mut verify)?;
        }
        // 압축 데이터를 통째로 읽어 방식에 따라 푼다.
        let mut raw = vec![0u8; compressed_size as usize];
        if compressed_size > 0 {
            self.inner.read_exact(&mut raw)?;
        }
        let (data, failure, method) = if encrypted {
            (Vec::new(), Some("alz: 암호화된 항목은 지원하지 않는다".to_string()), crate::codec::CompressionMethod::Store)
        } else { match method_id {
            0 => (raw, None, crate::codec::CompressionMethod::Store),
            2 => {
                let mut decoder = crate::codec::deflate::DeflateDecoder::new(std::io::Cursor::new(&raw));
                let mut decoded = Vec::new();
                match decoder.read_to_end(&mut decoded) {
                    Ok(_) if decoded.len() as u64 == original_size => {
                        (decoded, None, crate::codec::CompressionMethod::Deflate)
                    }
                    Ok(_) => (Vec::new(), Some("alz: deflate 해제 크기가 다르다".to_string()), crate::codec::CompressionMethod::Deflate),
                    Err(e) => (Vec::new(), Some(format!("alz: deflate 해제 실패: {e}")), crate::codec::CompressionMethod::Deflate),
                }
            }
            1 => match decode_alz_bzip2(&raw, original_size) {
                Ok(decoded) => (decoded, None, crate::codec::CompressionMethod::BZip2),
                Err(message) => (Vec::new(), Some(message), crate::codec::CompressionMethod::BZip2),
            },
            3 => (Vec::new(), Some("alz: 난독화 deflate 방식은 지원하지 않는다".to_string()), crate::codec::CompressionMethod::Store),
            other => (Vec::new(), Some(format!("alz: 알 수 없는 압축 방식 {other}")), crate::codec::CompressionMethod::Store),
        }};

        let meta = EntryMetadata {
            name: name_str,
            kind: if is_dir {
                crate::entry::EntryKind::Directory
            } else {
                crate::entry::EntryKind::File
            },
            size: original_size,
            compressed_size,
            crc32,
            times,
            permissions: if is_dir {
                Permissions::directory(0o755)
            } else {
                Permissions::regular(0o644)
            },
            method,
            encryption: if encrypted {
                crate::encryption::EncryptionMethod::ZipCrypto
            } else {
                crate::encryption::EncryptionMethod::None
            },
            ..Default::default()
        };
        Ok(AlzEntryState { meta, data, pos: 0, failure })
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
        self.current = None;
        loop {
            let mut tag = [0u8; 4];
            let read = self.inner.read(&mut tag)?;
            if read == 0 {
                self.finished = true;
                return Ok(None);
            }
            if read < 4 {
                return Err(Error::corrupted("alz: truncated record tag"));
            }
            match &tag {
                b"BLZ\x01" => {
                    let entry = self.parse_blz()?;
                    self.meta.entry_count += 1;
                    self.meta.total_size += entry.meta.size;
                    self.meta.compressed_size += entry.meta.compressed_size;
                    let meta = entry.meta.clone();
                    self.current = Some(entry);
                    return Ok(Some(meta));
                }
                b"CLZ\x01" => {
                    // 중앙 섹션은 읽지 않고 끝낸다. 항목은 BLZ에서 모두 얻었다.
                    self.inner.seek(std::io::SeekFrom::End(0))?;
                    self.finished = true;
                    return Ok(None);
                }
                b"CLZ\x02" => {
                    self.finished = true;
                    return Ok(None);
                }
                b"ELZ\x01" => {
                    self.skip_elz()?;
                }
                _ => return Err(Error::invalid_header("alz: unknown record tag")),
            }
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let entry = self.current.as_mut()
            .ok_or_else(|| Error::invalid_state("no current alz entry"))?;
        if let Some(message) = entry.failure.take() {
            return Err(Error::UnsupportedCompression(message));
        }
        let left = &entry.data[entry.pos..];
        let n = left.len().min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        entry.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let entry = self.current.as_mut()
            .ok_or_else(|| Error::invalid_state("no current alz entry"))?;
        if let Some(message) = entry.failure.take() {
            return Err(Error::UnsupportedCompression(message));
        }
        let out = entry.data[entry.pos..].to_vec();
        entry.pos = entry.data.len();
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// ALZ 라이터이다. 항목을 버퍼에 모아 기록한다.
pub struct AlzWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> AlzWriter<W> {
    /// 새 라이터를 만든다.
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    fn write_archive(&mut self) -> Result<()> {
        let inner = self.inner.as_mut().expect("alz writer finished");
        inner.write_all(b"ALZ\x01")?;
        inner.write_all(&10u16.to_le_bytes())?;
        inner.write_all(&0u16.to_le_bytes())?;
        for (meta, data) in &self.entries {
            let is_dir = meta.kind == crate::entry::EntryKind::Directory;
            let name = meta.name.trim_end_matches('/');
            let name_bytes = name.as_bytes();
            if name_bytes.len() > u16::MAX as usize {
                return Err(Error::unsupported_format("alz: 이름이 너무 길다"));
            }
            // deflate가 이득일 때만 deflate 방식을 쓴다.
            let (method_id, stored): (u16, Vec<u8>) = if !is_dir
                && meta.method == crate::codec::CompressionMethod::Deflate
                && !data.is_empty()
            {
                let mut encoder = crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
                encoder.write_all(data)?;
                let encoded = encoder.finish()?;
                if encoded.len() < data.len() {
                    (2, encoded)
                } else {
                    (0, data.clone())
                }
            } else {
                (0, data.clone())
            };
            let width: usize = {
                let need = stored.len().max(data.len());
                if need < 256 { 1 } else if need < 65536 { 2 } else if (need as u64) < (1 << 32) { 4 } else { 8 }
            };
            let flags = (width as u16) << 4;
            let attribute: u8 = if is_dir { 0x10 } else { 0x20 };
            let crc = crate::codec::crc32::crc32(data);
            let mut record = Vec::new();
            record.extend_from_slice(ALZ_BLZ);
            record.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            record.push(attribute);
            record.extend_from_slice(&unix_to_alz_time(meta.times.mtime).to_le_bytes());
            record.extend_from_slice(&flags.to_le_bytes());
            record.extend_from_slice(&method_id.to_le_bytes());
            record.extend_from_slice(&crc.to_le_bytes());
            record.extend_from_slice(&write_le(stored.len() as u64, width));
            record.extend_from_slice(&write_le(data.len() as u64, width));
            record.extend_from_slice(name_bytes);
            record.extend_from_slice(&stored);
            inner.write_all(&record)?;
        }
        // 중앙 종료 블록을 쓴다.
        inner.write_all(ALZ_CLZ)?;
        inner.write_all(&[0u8; 8])?;
        inner.write_all(b"CLZ\x02")?;
        inner.flush()?;
        Ok(())
    }
}

impl<W: Write> FormatWriter for AlzWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        if self.finished {
            return Err(Error::invalid_state("alz writer already finished"));
        }
        self.meta = Some(meta.clone());
        self.buf.clear();
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        let meta = self.meta.take()
            .ok_or_else(|| Error::invalid_state("alz writer: no current entry"))?;
        self.entries.push((meta, std::mem::take(&mut self.buf)));
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.write_archive()
    }
}

/// ALZ 이름을 푼다. UTF-8을 먼저 보고 실패하면 CP949로 읽는다.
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

fn write_le(value: u64, width: usize) -> Vec<u8> {
    value.to_le_bytes()[..width].to_vec()
}

/// Convert an MS-DOS date/time pair packed into a u32.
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
/// proleptic Gregorian calendar.
pub fn chrono_like_unix(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hour * 3600 + min * 60 + sec
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::CompressionMethod;
    use crate::entry::EntryKind;
    use crate::format::FormatWriter as _;
    use std::io::Cursor;

    #[test]
    fn decodes_cp949_korean_names() {
        // Legacy ALZip (Korean Windows) writes CP949, not UTF-8.
        let cp949_hangul: &[u8] = &[0xC7, 0xD1, 0xB1, 0xDB, 0x2E, 0x74, 0x78, 0x74];
        assert_eq!(decode_name(cp949_hangul), "한글.txt");
        let cp949_path: &[u8] = &[
            0xBE, 0xD0, 0xC3, 0xE0, 0xC6, 0xC4, 0xC0, 0xCF, 0x2F, 0x61, 0x6C, 0x7A, 0xC5, 0xD7,
            0xBD, 0xBA, 0xC6, 0xAE, 0x2E, 0x68, 0x77, 0x70,
        ];
        assert_eq!(decode_name(cp949_path), "압축파일/alz테스트.hwp");
        assert!(!decode_name(cp949_hangul).contains('\u{FFFD}'));
    }

    #[test]
    fn keeps_utf8_and_ascii_names() {
        let utf8_hangul: &[u8] = &[0xED, 0x95, 0x9C, 0xEA, 0xB8, 0x80, 0x2E, 0x74, 0x78, 0x74];
        assert_eq!(decode_name(utf8_hangul), "한글.txt");
        assert_eq!(decode_name(b"plain.txt"), "plain.txt");
    }

    #[test]
    fn write_then_read_round_trip() {
        for method in [CompressionMethod::Store, CompressionMethod::Deflate] {
            let mut writer = AlzWriter::new(Vec::new());
            let meta = EntryMetadata {
                name: "hello.txt".to_string(),
                kind: EntryKind::File,
                size: 18,
                method,
                times: FileTimes { mtime: 1_700_000_000, atime: 0, ctime: 0 },
                ..Default::default()
            };
            writer.start_entry(&meta).unwrap();
            writer.write(b"hello alz world!!!").unwrap();
            writer.finish_entry().unwrap();
            writer.finish().unwrap();
            let bytes = writer.inner.take().unwrap();
            assert_eq!(&bytes[0..4], b"ALZ\x01");
            assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 10);
            let mut reader = AlzReader::new(Cursor::new(bytes)).unwrap();
            let entry = reader.next_entry().unwrap().expect("entry");
            assert_eq!(entry.name, "hello.txt");
            assert_eq!(entry.size, 18);
            assert_eq!(reader.read_to_end().unwrap(), b"hello alz world!!!");
            assert!(reader.next_entry().unwrap().is_none());
        }
    }
}