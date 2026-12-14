//! ZIP archive reader and writer.
//!
//! Implements PKWARE AppNote 6.3.x with ZIP64, WinZip AES, ZipCrypto,
//! Deflate, Deflate64, BZip2, LZMA and PPMd support.
//!
//! ## Design notes
//!
//! * Entry data is compressed/encrypted in memory by the writer before the
//!   local file header is emitted.  This lets us write exact sizes and CRCs
//!   without data descriptors, which every ZIP implementation understands.
//! * The reader locates the central directory, then reads each entry's local
//!   header to find the start of its data.  Sizes always come from the central
//!   directory (they are authoritative when bit 3 is set).

use std::io::{Cursor, Read, Seek, SeekFrom, Write};


use crate::codec::{CompressionLevel, CompressionMethod, DynCodec};
use crate::encryption::EncryptionMethod;
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

// 작은 크기 정수 리틀엔디언 쓰기 도우미이다.
trait LeWrite {
    fn write_u16le(&mut self, v: u16) -> std::io::Result<()>;
    fn write_u32le(&mut self, v: u32) -> std::io::Result<()>;
    fn write_u64le(&mut self, v: u64) -> std::io::Result<()>;
}

impl<W: std::io::Write + ?Sized> LeWrite for W {
    fn write_u16le(&mut self, v: u16) -> std::io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn write_u32le(&mut self, v: u32) -> std::io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
    fn write_u64le(&mut self, v: u64) -> std::io::Result<()> {
        self.write_all(&v.to_le_bytes())
    }
}


/// Local file header signature.
pub const LFH_SIG: u32 = 0x04034b50;
/// Central directory file header signature.
pub const CDH_SIG: u32 = 0x02014b50;
/// End-of-central-directory record signature.
pub const EOCD_SIG: u32 = 0x06054b50;
/// ZIP64 end-of-central-directory record.
pub const EOCD64_SIG: u32 = 0x06064b50;
/// ZIP64 end-of-central-directory locator.
pub const EOCD64_LOC_SIG: u32 = 0x07064b50;
/// Data descriptor signature.
pub const DD_SIG: u32 = 0x08074b50;

/// Extra-field ID for ZIP64 extension.
pub const EF_ZIP64: u16 = 0x0001;
/// Extra-field ID for NTFS timestamps.
pub const EF_NTFS: u16 = 0x000a;
/// Extra-field ID for Unix timestamps.
pub const EF_UNIX: u16 = 0x5455;
/// Extra-field ID for AES (WinZip).
pub const EF_AES: u16 = 0x9901;

/// AES extra-data version 1 size.
pub const EF_AES_SIZE: u16 = 7;
/// Vendor string for WinZip AES.
pub const AES_VENDOR: &[u8; 2] = b"AE";

/// A single central directory entry.
#[derive(Debug, Clone)]
pub struct CentralEntry {
    pub meta: EntryMetadata,
    pub local_header_offset: u64,
    pub is_dir: bool,
    pub disk_number_start: u32,
    /// General purpose flags from the central directory.
    pub flags: u16,
    /// Raw file-name bytes exactly as stored in the central directory.
    pub name_raw: Vec<u8>,
    /// Whether general-purpose flag bit 11 (UTF-8 name) is set.
    pub utf8: bool,
    /// Compression method number as stored (AES uses the real method here).
    pub method_raw: u16,
    /// False when `method_raw` is not a method this library knows.
    pub method_known: bool,
}

/// ZIP archive reader.
pub struct ZipReader<R: Read + Seek> {
    inner: R,
    entries: Vec<CentralEntry>,
    cursor: usize,
    current: Option<ZipEntryState>,
    meta: ArchiveMetadata,
    password: Option<Vec<u8>>,
}

struct ZipEntryState {
    meta: EntryMetadata,
    data: Cursor<Vec<u8>>,
}

impl std::fmt::Debug for ZipReader<std::fs::File> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipReader")
            .field("entries", &self.entries.len())
            .finish()
    }
}

/// Streaming reader returned by [`ZipReader::entry_reader`].
///
/// It verifies the declared size and CRC32 once the decoder reaches EOF.
pub struct ZipEntryReader<'a> {
    inner: Box<dyn Read + 'a>,
    crc: crate::codec::crc32::Hasher,
    expected_crc: u32,
    expected_size: u64,
    read: u64,
    name: String,
    done: bool,
}

impl Read for ZipEntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            self.done = true;
            if self.expected_size > 0 && self.read != self.expected_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "zip: {} 크기가 맞지 않습니다 ({} != {})",
                        self.name, self.read, self.expected_size
                    ),
                ));
            }
            let actual = self.crc.clone().finalize();
            if self.expected_crc != 0 && actual != self.expected_crc {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "zip: {} CRC 가 맞지 않습니다 (실제 {actual:08X})",
                        self.name
                    ),
                ));
            }
            return Ok(0);
        }
        self.read += n as u64;
        if self.expected_size > 0 && self.read > self.expected_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("zip: {} 크기가 선언값을 넘었습니다", self.name),
            ));
        }
        self.crc.update(&buf[..n]);
        Ok(n)
    }
}

/// Encrypted entries are opened into memory by [`ZipReader::open_entry`];
/// this adapter lets callers use the same `Read` interface.
struct CurrentEntryReader<'a, R: Read + Seek> {
    archive: &'a mut ZipReader<R>,
}

impl<R: Read + Seek> Read for CurrentEntryReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match FormatReader::read(self.archive, buf) {
            Ok(n) => Ok(n),
            Err(crate::error::Error::Io(e)) => Err(e),
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )),
        }
    }
}

impl<R: Read + Seek> ZipReader<R> {
    /// Open a ZIP archive and read its central directory.
    pub fn new(mut inner: R) -> Result<Self> {
        let end = inner.seek(SeekFrom::End(0))?;
        if end < 22 {
            return Err(Error::invalid_header("zip: too short"));
        }
        // Locate EOCD.  Walk backwards over the last 64 KiB + 22 bytes.
        let search_start = end.saturating_sub(22 + 65535);
        let mut eocd_pos = None;
        let mut buf = vec![0u8; (end - search_start) as usize];
        inner.seek(SeekFrom::Start(search_start))?;
        inner.read_exact(&mut buf)?;
        let mut i = buf.len().saturating_sub(22);
        loop {
            if u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) == EOCD_SIG {
                let comment_len = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as usize;
                if i + 22 + comment_len <= buf.len() {
                    eocd_pos = Some(search_start + i as u64);
                    break;
                }
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        let eocd_pos = eocd_pos.ok_or_else(|| Error::invalid_header("zip: missing EOCD"))?;
        inner.seek(SeekFrom::Start(eocd_pos))?;
        let mut eocd = [0u8; 22];
        inner.read_exact(&mut eocd)?;
        let entry_count = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
        let cd_size = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as u64;
        let cd_offset = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
        let mut comment = None;
        if comment_len > 0 {
            let mut c = vec![0u8; comment_len];
            inner.read_exact(&mut c)?;
            comment = Some(String::from_utf8_lossy(&c).into_owned());
        }

        let mut entry_count_use = entry_count;
        let mut cd_offset_use = cd_offset;
        let mut cd_size_use = cd_size;
        // Central directory end boundary (ZIP64 record sits between CD and EOCD).
        let mut cd_end_use = eocd_pos;
        // ZIP64 locator immediately precedes the EOCD when present.
        if eocd_pos >= 20 {
            inner.seek(SeekFrom::Start(eocd_pos - 20))?;
            let mut loc = [0u8; 20];
            inner.read_exact(&mut loc)?;
            if u32::from_le_bytes(loc[0..4].try_into().unwrap()) == EOCD64_LOC_SIG {
                let eocd64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
                inner.seek(SeekFrom::Start(eocd64_off))?;
                let mut eocd64 = [0u8; 56];
                inner.read_exact(&mut eocd64)?;
                if u32::from_le_bytes(eocd64[0..4].try_into().unwrap()) != EOCD64_SIG {
                    return Err(Error::invalid_header("zip: bad ZIP64 EOCD"));
                }
                entry_count_use = u64::from_le_bytes(eocd64[32..40].try_into().unwrap());
                cd_size_use = u64::from_le_bytes(eocd64[40..48].try_into().unwrap());
                cd_offset_use = u64::from_le_bytes(eocd64[48..56].try_into().unwrap());
                cd_end_use = eocd64_off;
            }
        }

        // Self-extracting archives prepend a stub, so the recorded offsets are
        // relative to the ZIP payload instead of the file start.  When the CD
        // signature is not at the recorded offset, fall back to the position
        // implied by the EOCD and derive the shift for every local header.
        let mut offset_shift: i64 = 0;
        let expected_cd = cd_end_use.saturating_sub(cd_size_use);
        if cd_size_use > 0 && cd_offset_use != expected_cd {
            let sig_at = |r: &mut R, pos: u64| -> Result<u32> {
                r.seek(SeekFrom::Start(pos))?;
                let mut sig = [0u8; 4];
                r.read_exact(&mut sig)?;
                Ok(u32::from_le_bytes(sig))
            };
            let recorded_ok = sig_at(&mut inner, cd_offset_use).map(|s| s == CDH_SIG).unwrap_or(false);
            if !recorded_ok && expected_cd < end {
                let expected_ok = sig_at(&mut inner, expected_cd).map(|s| s == CDH_SIG).unwrap_or(false);
                if expected_ok {
                    offset_shift = expected_cd as i64 - cd_offset_use as i64;
                    cd_offset_use = expected_cd;
                }
            }
        }

        inner.seek(SeekFrom::Start(cd_offset_use))?;
        let mut cd = Vec::new();
        inner.by_ref().take(cd_size_use).read_to_end(&mut cd)?;
        // ZIP64 항목 수는 파일이 선언한 값이라서 그대로 예약하면 거대한 수가 패닉을 냅니다.
        // 항목은 아래 루프에서 디렉터리 길이만큼만 읽히므로 예약 없이 쌓습니다.
        let mut entries = Vec::new();
        let mut pos = 0usize;
        let limit = (cd_size_use as usize).min(cd.len());
        for _ in 0..entry_count_use {
            if pos + 46 > limit {
                break;
            }
            if u32::from_le_bytes(cd[pos..pos + 4].try_into().unwrap()) != CDH_SIG {
                return Err(Error::invalid_header(
                    "zip: bad central directory signature",
                ));
            }
            let h = &cd[pos..];
            let flags = u16::from_le_bytes([h[8], h[9]]);
            let method_raw = u16::from_le_bytes([h[10], h[11]]);
            let dos_time = u16::from_le_bytes([h[12], h[13]]);
            let dos_date = u16::from_le_bytes([h[14], h[15]]);
            let crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
            let comp_size = u32::from_le_bytes(h[20..24].try_into().unwrap()) as u64;
            let orig_size = u32::from_le_bytes(h[24..28].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes([h[28], h[29]]) as usize;
            let extra_len = u16::from_le_bytes([h[30], h[31]]) as usize;
            let entry_comment_len = u16::from_le_bytes([h[32], h[33]]) as usize;
            let disk_number_start = u16::from_le_bytes([h[34], h[35]]) as u32;
            let ext_attr = u32::from_le_bytes(h[38..42].try_into().unwrap());
            let lfh_offset = u32::from_le_bytes(h[42..46].try_into().unwrap()) as u64;
            let total = 46 + name_len + extra_len + entry_comment_len;
            if pos + total > limit {
                return Err(Error::invalid_header("zip: truncated central directory"));
            }
            let name_raw = &cd[pos + 46..pos + 46 + name_len];
            let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
            let comment_raw = &cd[pos + 46 + name_len + extra_len..pos + total];
            pos += total;

            let mut comp_use = comp_size;
            let mut orig_use = orig_size;
            let mut lfh_use = lfh_offset;
            let mut aes_info = None;
            let mut unix_times: Option<FileTimes> = None;
            let mut ef = extra;
            while ef.len() >= 4 {
                let id = u16::from_le_bytes([ef[0], ef[1]]);
                let sz = u16::from_le_bytes([ef[2], ef[3]]) as usize;
                if ef.len() < 4 + sz {
                    break;
                }
                let body = &ef[4..4 + sz];
                match id {
                    EF_ZIP64 => {
                        let mut q = 0usize;
                        if orig_use == 0xFFFF_FFFF && q + 8 <= body.len() {
                            orig_use = u64::from_le_bytes(body[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if comp_use == 0xFFFF_FFFF && q + 8 <= body.len() {
                            comp_use = u64::from_le_bytes(body[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if lfh_use == 0xFFFF_FFFF && q + 8 <= body.len() {
                            lfh_use = u64::from_le_bytes(body[q..q + 8].try_into().unwrap());
                        }
                    }
                    EF_AES if body.len() >= 7 => {
                        let vendor_ok = &body[2..4] == AES_VENDOR;
                        let strength = body[4];
                        let actual = u16::from_le_bytes([body[5], body[6]]);
                        if vendor_ok {
                            aes_info = Some((strength, actual));
                        }
                    }
                    EF_UNIX if body.len() >= 5 => {
                        let flags = body[0];
                        let mut q = 1usize;
                        let mut t = FileTimes::default();
                        if flags & 1 != 0 && q + 4 <= body.len() {
                            t.mtime = u32::from_le_bytes(body[q..q + 4].try_into().unwrap()) as i64;
                            q += 4;
                        }
                        if flags & 2 != 0 && q + 4 <= body.len() {
                            t.atime = u32::from_le_bytes(body[q..q + 4].try_into().unwrap()) as i64;
                            q += 4;
                        }
                        if flags & 4 != 0 && q + 4 <= body.len() {
                            t.ctime = u32::from_le_bytes(body[q..q + 4].try_into().unwrap()) as i64;
                        }
                        unix_times = Some(t);
                    }
                    EF_NTFS if body.len() >= 4 => {
                        // 4 reserved bytes, then one or more 16-byte tags.
                        let mut q = 4usize;
                        while q + 4 <= body.len() {
                            let tag = u16::from_le_bytes([body[q], body[q + 1]]);
                            let tsize = u16::from_le_bytes([body[q + 2], body[q + 3]]) as usize;
                            if q + 4 + tsize > body.len() {
                                break;
                            }
                            if tag == 1 && tsize >= 24 {
                                let ft = |o: usize| -> i64 {
                                    let v = i64::from_le_bytes(
                                        body[q + 4 + o..q + 4 + o + 8].try_into().unwrap(),
                                    );
                                    v / 10_000_000 - 11_644_473_600
                                };
                                let t = FileTimes {
                                    mtime: ft(0),
                                    atime: ft(8),
                                    ctime: ft(16),
                                };
                                unix_times = Some(t);
                            }
                            q += 4 + tsize;
                        }
                    }
                    _ => {}
                }
                ef = &ef[4 + sz..];
            }

            let utf8 = flags & 0x0800 != 0;
            let name = if utf8 {
                String::from_utf8_lossy(name_raw).into_owned()
            } else {
                decode_name(name_raw)
            };
            let is_dir = name.ends_with('/');
            let (encryption, actual_method) = match aes_info {
                Some((1, m)) => (EncryptionMethod::Aes128, m),
                Some((2, m)) => (EncryptionMethod::Aes192, m),
                Some((3, m)) => (EncryptionMethod::Aes256, m),
                Some(_) => (EncryptionMethod::None, method_raw),
                None => {
                    let enc = if flags & 1 != 0 {
                        EncryptionMethod::ZipCrypto
                    } else {
                        EncryptionMethod::None
                    };
                    (enc, method_raw)
                }
            };
            let method = CompressionMethod::from_u16(actual_method);
            let method_known = method.is_some();
            let method = method.unwrap_or(CompressionMethod::Store);

            let mut times = dos_to_unix(dos_time, dos_date);
            if let Some(t) = unix_times {
                if t.mtime != 0 {
                    times.mtime = t.mtime;
                }
                if t.atime != 0 {
                    times.atime = t.atime;
                }
                if t.ctime != 0 {
                    times.ctime = t.ctime;
                }
            }
            let unix_mode = (ext_attr >> 16) & 0xFFFF;
            let permissions = if unix_mode != 0 {
                Permissions::new(unix_mode)
            } else if is_dir {
                Permissions::directory(0o755)
            } else {
                Permissions::regular(0o644)
            };
            let meta = EntryMetadata {
                name,
                kind: if is_dir {
                    crate::entry::EntryKind::Directory
                } else if permissions.is_symlink() {
                    crate::entry::EntryKind::Symlink
                } else {
                    crate::entry::EntryKind::File
                },
                size: orig_use,
                compressed_size: comp_use,
                crc32: crc,
                times,
                permissions,
                method,
                encryption,
                uid: (unix_mode >> 8),
                gid: (unix_mode & 0xFF),
                comment: if entry_comment_len > 0 {
                    Some(String::from_utf8_lossy(comment_raw).into_owned())
                } else {
                    None
                },
                ..Default::default()
            };
            entries.push(CentralEntry {
                meta,
                local_header_offset: (lfh_use as i64 + offset_shift).max(0) as u64,
                is_dir,
                disk_number_start,
                flags,
                name_raw: name_raw.to_vec(),
                utf8,
                method_raw: actual_method,
                method_known,
            });
        }
        let mut meta = ArchiveMetadata {
            format: Format::Zip,
            entry_count: entries.len() as u64,
            comment,
            ..Default::default()
        };
        for e in &entries {
            meta.total_size = meta.total_size.saturating_add(e.meta.size);
            meta.compressed_size = meta.compressed_size.saturating_add(e.meta.compressed_size);
        }
        Ok(Self {
            inner,
            entries,
            cursor: 0,
            current: None,
            meta,
            password: None,
        })
    }

    /// Set the password for decryption.
    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Return the parsed central directory entries.
    pub fn entries(&self) -> &[CentralEntry] {
        &self.entries
    }

    /// Read the raw compressed (and, if encrypted, encrypted and
    /// authentication-tagged) bytes of an entry.
    fn read_raw_data(&mut self, entry: &CentralEntry) -> Result<Vec<u8>> {
        self.inner
            .seek(SeekFrom::Start(entry.local_header_offset))?;
        let mut lfh = [0u8; 30];
        self.inner.read_exact(&mut lfh)?;
        if u32::from_le_bytes(lfh[0..4].try_into().unwrap()) != LFH_SIG {
            return Err(Error::invalid_header("zip: bad local file header"));
        }
        let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as usize;
        let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as usize;
        let mut skip = vec![0u8; name_len + extra_len];
        self.inner.read_exact(&mut skip)?;
        // The compressed size from the central directory covers the actual
        // payload (including encryption overhead). Validate it against the
        // remaining stream before allocating, then fill in chunks.
        let total = entry.meta.compressed_size;
        let cur = self.inner.stream_position()?;
        let end = self.inner.seek(SeekFrom::End(0))?;
        self.inner.seek(SeekFrom::Start(cur))?;
        if total > end.saturating_sub(cur) {
            return Err(Error::corrupted("zip: entry extends past end of file"));
        }
        let mut data = Vec::with_capacity(total.min(1 << 20) as usize);
        let mut chunk = [0u8; 8192];
        let mut left = total;
        while left > 0 {
            let want = left.min(chunk.len() as u64) as usize;
            self.inner.read_exact(&mut chunk[..want])?;
            data.extend_from_slice(&chunk[..want]);
            left -= want as u64;
        }
        Ok(data)
    }

    pub fn open_entry(&mut self, idx: usize) -> Result<()> {
        let entry = self.entries[idx].clone();
        if !entry.method_known {
            return Err(Error::UnsupportedCompression(format!(
                "zip: method {}",
                entry.method_raw
            )));
        }
        let data = self.read_raw_data(&entry)?;
        let password = self.password.clone();

        let encrypted_data: Vec<u8> = match entry.meta.encryption {
            EncryptionMethod::None => data,
            EncryptionMethod::ZipCrypto => {
                let password = password.ok_or(Error::PasswordRequired)?;
                if data.len() < 12 {
                    return Err(Error::corrupted("zip: short ZipCrypto header"));
                }
                let mut keys = crate::encryption::zipcrypto::keys_from_password(&password);
                let mut header = [0u8; 12];
                header.copy_from_slice(&data[..12]);
                crate::encryption::zipcrypto::crypt_header(&mut keys, &mut header);
                // Validation byte: high byte of CRC, or (data-descriptor
                // flag bit 3) the high byte of the 16-bit DOS time.
                if entry.flags & 8 == 0 {
                    if header[11] != (entry.meta.crc32 >> 24) as u8 {
                        return Err(Error::ZipCryptoValidation);
                    }
                } else if entry.meta.times.mtime > 0 {
                    let (_, _, _, hh, mm, ss) = crate::util::unix_to_civil(entry.meta.times.mtime);
                    let dos_time = ((hh << 11) | (mm << 5) | (ss / 2)) as u32;
                    if header[11] != (dos_time >> 8) as u8 {
                        return Err(Error::ZipCryptoValidation);
                    }
                }
                let mut out = Vec::with_capacity(data.len());
                let mut body = data[12..].to_vec();
                crate::encryption::zipcrypto::decrypt(&mut keys, &mut body);
                out.extend_from_slice(&body);
                out
            }
            EncryptionMethod::Aes128 | EncryptionMethod::Aes192 | EncryptionMethod::Aes256 => {
                let password = password.ok_or(Error::PasswordRequired)?;
                let salt_len = entry.meta.encryption.salt_length();
                if data.len() < salt_len + 2 + 10 {
                    return Err(Error::corrupted("zip: short AES payload"));
                }
                let salt = &data[..salt_len];
                let pv = &data[salt_len..salt_len + 2];
                let payload = &data[salt_len + 2..];
                #[cfg(not(feature = "encryption"))]
                {
                    let _ = (salt, pv, payload);
                    return Err(Error::UnsupportedEncryption(entry.meta.encryption.name()));
                }
                #[cfg(feature = "encryption")]
                {
                    let material =
                        crate::encryption::aes::derive(entry.meta.encryption, &password, salt);
                    if material.verification != [pv[0], pv[1]] {
                        return Err(Error::PasswordIncorrect);
                    }
                    crate::encryption::aes::AesReader::decrypt_tagged(
                        entry.meta.encryption,
                        &password,
                        salt,
                        payload,
                    )?
                }
            }
            other => return Err(Error::UnsupportedEncryption(other.name())),
        };

        let codec: Box<dyn DynCodec> = crate::codec::codec_for(entry.meta.method)
            .ok_or_else(|| Error::UnsupportedCompression(entry.meta.method.name().to_string()))?;
        let mut reader = codec.decompress(Box::new(&encrypted_data[..]))?;
        let mut plain = Vec::with_capacity(entry.meta.size.min(64 * 1024 * 1024) as usize);
        if entry.meta.size > 0 {
            reader
                .by_ref()
                .take(entry.meta.size + 1)
                .read_to_end(&mut plain)?;
            if plain.len() as u64 > entry.meta.size {
                return Err(Error::corrupted(
                    "zip: decompressed size exceeds declared size",
                ));
            }
        } else {
            reader.read_to_end(&mut plain)?;
        }

        let crc = crate::codec::crc32::crc32(&plain);
        if entry.meta.crc32 != 0 && crc != entry.meta.crc32 {
            return Err(Error::Crc32Mismatch {
                entry: entry.meta.name.clone(),
                expected: entry.meta.crc32,
                actual: crc,
            });
        }
        let mut meta = entry.meta.clone();
        meta.size = plain.len() as u64;
        self.current = Some(ZipEntryState {
            meta,
            data: Cursor::new(plain),
        });
        Ok(())
    }

    /// Open entry `idx` as a streaming reader.
    ///
    /// Non-encrypted entries are decoded on the fly, so memory use is bounded
    /// by the codec's window size instead of the entry size.  Encrypted
    /// entries fall back to [`ZipReader::open_entry`] (the authentication
    /// check needs the whole ciphertext) and are then served from memory.
    pub fn entry_reader(&mut self, idx: usize) -> Result<ZipEntryReader<'_>> {
        let entry = self.entries[idx].clone();
        if !entry.method_known {
            return Err(Error::UnsupportedCompression(format!(
                "zip: method {}",
                entry.method_raw
            )));
        }

        // 암호가 걸린 항목은 인증 태그 검증 때문에 전체 암호문이 필요하다.
        if entry.meta.encryption != EncryptionMethod::None {
            self.open_entry(idx)?;
            return Ok(ZipEntryReader {
                inner: Box::new(CurrentEntryReader { archive: self }),
                crc: crate::codec::crc32::Hasher::new(),
                expected_crc: 0,
                expected_size: 0,
                read: 0,
                name: entry.meta.name,
                done: false,
            });
        }

        // 암호화되지 않은 항목은 로컬 헤더만 건너뛰고 압축 데이터를 흘려 읽는다.
        self.inner
            .seek(SeekFrom::Start(entry.local_header_offset))?;
        let mut lfh = [0u8; 30];
        self.inner.read_exact(&mut lfh)?;
        if u32::from_le_bytes(lfh[0..4].try_into().unwrap()) != LFH_SIG {
            return Err(Error::invalid_header("zip: bad local file header"));
        }
        let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as usize;
        let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as usize;
        let mut skip = vec![0u8; name_len + extra_len];
        self.inner.read_exact(&mut skip)?;

        let codec: Box<dyn DynCodec> = crate::codec::codec_for(entry.meta.method)
            .ok_or_else(|| Error::UnsupportedCompression(entry.meta.method.name().to_string()))?;
        let limited = (&mut self.inner).take(entry.meta.compressed_size);
        let reader = codec.decompress(Box::new(limited))?;
        Ok(ZipEntryReader {
            inner: reader,
            crc: crate::codec::crc32::Hasher::new(),
            expected_crc: entry.meta.crc32,
            expected_size: entry.meta.size,
            read: 0,
            name: entry.meta.name,
            done: false,
        })
    }
}

impl<R: Read + Seek> FormatReader for ZipReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.cursor >= self.entries.len() {
            return Ok(None);
        }
        self.open_entry(self.cursor)?;
        let m = self.current.as_ref().unwrap().meta.clone();
        self.cursor += 1;
        Ok(Some(m))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let state = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current zip entry"))?;
        Ok(state.data.read(buf)?)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let state = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current zip entry"))?;
        let mut out = Vec::new();
        state.data.read_to_end(&mut out)?;
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// ZIP archive writer.
pub struct ZipWriter<W: Write + Seek> {
    inner: W,
    entries: Vec<ZipWriteEntry>,
    method: CompressionMethod,
    level: CompressionLevel,
    encryption: EncryptionMethod,
    password: Option<Vec<u8>>,
    comment: Option<String>,
    pending: Option<PendingEntry>,
}

struct PendingEntry {
    meta: EntryMetadata,
    data: Vec<u8>,
}

/// [`ZipWriter::write_stream`] 이 압축 출력 바이트 수를 세기 위해 끼우는 싱크.
struct CountingSink<'a, W: Write> {
    inner: &'a mut W,
    count: &'a mut u64,
}

impl<W: Write> Write for CountingSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        *self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct ZipWriteEntry {
    name: String,
    crc: u32,
    size: u64,
    compressed_size: u64,
    method: CompressionMethod,
    encryption: EncryptionMethod,
    lfh_offset: u64,
    aes_extra: Vec<u8>,
    is_dir: bool,
    times: FileTimes,
    permissions: u32,
    external_attrs: bool,
    version_made_by: u16,
    /// True when the entry was written with a trailing data descriptor
    /// (general-purpose flag bit 3) instead of exact sizes in the local header.
    data_descriptor: bool,
}

impl<W: Write + Seek> ZipWriter<W> {
    /// Create a new ZIP writer.
    pub fn new(inner: W) -> Result<Self> {
        Ok(Self {
            inner,
            entries: Vec::new(),
            method: CompressionMethod::Deflate,
            level: CompressionLevel::Normal,
            encryption: EncryptionMethod::None,
            password: None,
            comment: None,
            pending: None,
        })
    }

    pub fn method(mut self, m: CompressionMethod) -> Self {
        self.method = m;
        self
    }
    pub fn level(mut self, l: CompressionLevel) -> Self {
        self.level = l;
        self
    }
    pub fn encryption(mut self, e: EncryptionMethod) -> Self {
        self.encryption = e;
        self
    }
    pub fn password(mut self, p: impl Into<Vec<u8>>) -> Self {
        self.password = Some(p.into());
        self
    }
    pub fn comment(mut self, c: impl Into<String>) -> Self {
        self.comment = Some(c.into());
        self
    }

    /// Finish the archive and return the underlying output stream.
    pub fn into_inner(mut self) -> Result<W> {
        self.finish()?;
        Ok(self.inner)
    }

    fn aes_extra(&self, method: CompressionMethod) -> Vec<u8> {
        let strength = match self.encryption {
            EncryptionMethod::Aes128 => 1u8,
            EncryptionMethod::Aes192 => 2u8,
            EncryptionMethod::Aes256 => 3u8,
            _ => return Vec::new(),
        };
        let mut e = Vec::with_capacity(11);
        e.extend_from_slice(&EF_AES.to_le_bytes());
        e.extend_from_slice(&EF_AES_SIZE.to_le_bytes());
        e.extend_from_slice(&1u16.to_le_bytes());
        e.extend_from_slice(AES_VENDOR);
        e.push(strength);
        e.extend_from_slice(&method.as_u16().to_le_bytes());
        e
    }

    fn compress_and_encrypt(
        &self,
        meta: &EntryMetadata,
        raw: &[u8],
    ) -> Result<(Vec<u8>, CompressionMethod)> {
        let method = if meta.kind == crate::entry::EntryKind::Directory {
            CompressionMethod::Store
        } else if meta.method != CompressionMethod::Store {
            // 호출자가 항목별로 방식을 지정했으면 그것을 존중한다.
            meta.method
        } else {
            // 기본값(Store)이면 작성기 기본 방식을 쓴다.
            self.method
        };
        let codec = crate::codec::codec_for(method)
            .ok_or_else(|| Error::UnsupportedCompression(method.name().to_string()))?;
        let mut compressed = Vec::new();
        {
            let mut w = codec.compress(Box::new(&mut compressed), self.level)?;
            w.write_all(raw)?;
            w.flush()?;
        }
        if self.encryption == EncryptionMethod::None {
            return Ok((compressed, method));
        }
        let password = self.password.as_deref().ok_or(Error::PasswordRequired)?;
        let mut out = Vec::new();
        match self.encryption {
            EncryptionMethod::ZipCrypto => {
                let mut header = [0u8; 12];
                crate::util::fill_random(&mut header[..11])?;
                header[11] = (meta.crc32 >> 24) as u8;
                let keys = crate::encryption::zipcrypto::keys_from_password(password);
                // The stream encrypts the plaintext header and the compressed
                // data with one continuous key state.
                let mut stream =
                    crate::encryption::zipcrypto::ZipCryptoStream::with_keys(keys, &mut out);
                stream.write_all(&header)?;
                stream.write_all(&compressed)?;
                Ok((out, method))
            }
            EncryptionMethod::Aes128 | EncryptionMethod::Aes192 | EncryptionMethod::Aes256 => {
                let salt_len = self.encryption.salt_length();
                let mut salt = vec![0u8; salt_len];
                crate::util::fill_random(&mut salt)?;
                out.extend_from_slice(&salt);
                // WinZip framing: salt, then the 2-byte password verifier.
                #[cfg(feature = "encryption")]
                out.extend_from_slice(
                    &crate::encryption::aes::derive(self.encryption, password, &salt).verification,
                );
                {
                    let provider = crate::encryption::provider(self.encryption)
                        .ok_or(Error::UnsupportedEncryption("zip: aes"))?;
                    let mut enc = provider.make_encryptor(password, &salt, Box::new(&mut out))?;
                    enc.write_all(&compressed)?;
                    enc.finalize()?;
                }
                Ok((out, method))
            }
            other => Err(Error::UnsupportedEncryption(other.name())),
        }
    }

    fn write_pending(&mut self) -> Result<()> {
        let pending = match self.pending.take() {
            Some(p) => p,
            None => return Ok(()),
        };
        let meta = pending.meta;
        let raw = pending.data;
        let crc = crate::codec::crc32::crc32(&raw);
        let (payload, method) = self.compress_and_encrypt(
            &EntryMetadata {
                crc32: crc,
                ..meta.clone()
            },
            &raw,
        )?;
        let encrypted = self.encryption != EncryptionMethod::None;
        let aes_extra = if encrypted {
            self.aes_extra(method)
        } else {
            Vec::new()
        };
        let stored_method = if encrypted && self.encryption.is_aes() {
            CompressionMethod::Aes
        } else {
            method
        };

        let lfh_offset = self.inner.stream_position()?;
        // Build ZIP64 extra (only fields that overflow are included).
        let size_overflow = payload.len() as u64 > 0xFFFF_FFFE || raw.len() as u64 > 0xFFFF_FFFE;
        let mut extra = aes_extra.clone();
        if size_overflow {
            let mut body = Vec::new();
            if raw.len() as u64 > 0xFFFF_FFFE {
                body.extend_from_slice(&(raw.len() as u64).to_le_bytes());
            }
            if payload.len() as u64 > 0xFFFF_FFFE {
                body.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            }
            extra.extend_from_slice(&EF_ZIP64.to_le_bytes());
            extra.extend_from_slice(&(body.len() as u16).to_le_bytes());
            extra.extend_from_slice(&body);
        }

        self.inner.write_u32le(LFH_SIG)?;
        self.inner
            .write_u16le(if encrypted { 51 } else { 20 })?;
        self.inner
            .write_u16le(if encrypted { 0x0001 } else { 0 })?;
        self.inner
            .write_u16le(stored_method.as_u16())?;
        let (dos_time, dos_date) = unix_to_dos(meta.times.mtime);
        self.inner.write_u16le(dos_time)?;
        self.inner.write_u16le(dos_date)?;
        self.inner.write_u32le(crc)?;
        if payload.len() as u64 > 0xFFFF_FFFE {
            self.inner.write_u32le(0xFFFF_FFFF)?;
        } else {
            self.inner.write_u32le(payload.len() as u32)?;
        }
        if raw.len() as u64 > 0xFFFF_FFFE {
            self.inner.write_u32le(0xFFFF_FFFF)?;
        } else {
            self.inner.write_u32le(raw.len() as u32)?;
        }
        let name_bytes = meta.name.as_bytes();
        self.inner
            .write_u16le(name_bytes.len() as u16)?;
        self.inner.write_u16le(extra.len() as u16)?;
        self.inner.write_all(name_bytes)?;
        self.inner.write_all(&extra)?;
        self.inner.write_all(&payload)?;

        self.entries.push(ZipWriteEntry {
            name: meta.name.clone(),
            crc,
            size: raw.len() as u64,
            compressed_size: payload.len() as u64,
            method,
            encryption: self.encryption,
            lfh_offset,
            aes_extra,
            is_dir: meta.kind == crate::entry::EntryKind::Directory,
            times: meta.times,
            permissions: meta.permissions.0,
            external_attrs: true,
            version_made_by: 0x033F, // Unix, spec 6.3
            data_descriptor: false,
        });
        Ok(())
    }

    /// Stream one entry from `input` without buffering the whole payload.
    ///
    /// The local file header is emitted with general-purpose flag bit 3 and
    /// zeroed sizes/CRC; the real values follow the data as a data descriptor
    /// and are also recorded in the central directory, so readers that scan
    /// the central directory (the common case) see exact sizes.
    ///
    /// Encrypted entries work because the descriptor path uses the DOS-time
    /// byte for ZipCrypto validation instead of the CRC.  PPMd still buffers
    /// internally (its encoder design needs a two-pass model update), but every
    /// other codec streams.
    pub fn write_stream<R: Read + ?Sized>(
        &mut self,
        meta: &EntryMetadata,
        input: &mut R,
    ) -> Result<()>
    where
        W: Send,
    {
        self.write_pending()?;

        // 버퍼 경로와 같은 방식으로 압축 방식을 고른다.
        let method = if meta.kind == crate::entry::EntryKind::Directory {
            CompressionMethod::Store
        } else if meta.method != CompressionMethod::Store {
            meta.method
        } else {
            self.method
        };
        let codec: Box<dyn DynCodec> = crate::codec::codec_for(method)
            .ok_or_else(|| Error::UnsupportedCompression(method.name().to_string()))?;

        let encrypted = self.encryption != EncryptionMethod::None;
        let aes = self.encryption.is_aes();
        let stored_method = if aes {
            CompressionMethod::Aes
        } else {
            method
        };
        let aes_extra = if aes { self.aes_extra(method) } else { Vec::new() };
        let lfh_offset = self.inner.stream_position()?;
        let name_bytes = meta.name.as_bytes();
        let (dos_time, dos_date) = unix_to_dos(meta.times.mtime);

        // 데이터 기술자를 쓰므로 CRC/크기는 0 으로 두고 비트 3 을 세운다.
        self.inner.write_u32le(LFH_SIG)?;
        self.inner.write_u16le(if encrypted { 51 } else { 20 })?;
        self.inner
            .write_u16le((if encrypted { 0x0001 } else { 0 }) | 0x0008)?;
        self.inner.write_u16le(stored_method.as_u16())?;
        self.inner.write_u16le(dos_time)?;
        self.inner.write_u16le(dos_date)?;
        self.inner.write_u32le(0)?;
        self.inner.write_u32le(0)?;
        self.inner.write_u32le(0)?;
        self.inner.write_u16le(name_bytes.len() as u16)?;
        self.inner.write_u16le(aes_extra.len() as u16)?;
        self.inner.write_all(name_bytes)?;
        self.inner.write_all(&aes_extra)?;

        // AES 의 salt 와 검증값은 암호화되지 않은 채 데이터 앞에 놓인다.
        let mut prefix = 0u64;
        let mut salt = Vec::new();
        if aes {
            let password = self.password.as_deref().ok_or(Error::PasswordRequired)?;
            let salt_len = self.encryption.salt_length();
            salt = vec![0u8; salt_len];
            crate::util::fill_random(&mut salt)?;
            self.inner.write_all(&salt)?;
            #[cfg(feature = "encryption")]
            self.inner.write_all(
                &crate::encryption::aes::derive(self.encryption, password, &salt).verification,
            )?;
            prefix = (salt_len + 2) as u64;
        }

        let mut compressed = 0u64;
        let (crc, size) = {
            let sink = CountingSink {
                inner: &mut self.inner,
                count: &mut compressed,
            };
            let writer: Box<dyn Write + '_> = match self.encryption {
                EncryptionMethod::None => Box::new(sink),
                EncryptionMethod::ZipCrypto => {
                    let password = self.password.as_deref().ok_or(Error::PasswordRequired)?;
                    let keys = crate::encryption::zipcrypto::keys_from_password(password);
                    let mut stream =
                        crate::encryption::zipcrypto::ZipCryptoStream::with_keys(keys, sink);
                    // 비트 3 이 서 있으면 검증 바이트는 CRC 대신 DOS 시각의
                    // 상위 바이트를 쓴다.
                    let mut header = [0u8; 12];
                    crate::util::fill_random(&mut header[..11])?;
                    header[11] = (dos_time >> 8) as u8;
                    stream.write_all(&header)?;
                    Box::new(stream)
                }
                EncryptionMethod::Aes128 | EncryptionMethod::Aes192 | EncryptionMethod::Aes256 => {
                    let password = self.password.as_deref().ok_or(Error::PasswordRequired)?;
                    let aes_writer = crate::encryption::aes::AesWriter::new(
                        self.encryption,
                        password,
                        &salt,
                        Box::new(sink),
                    )?;
                    Box::new(aes_writer)
                }
                other => return Err(Error::UnsupportedEncryption(other.name())),
            };

            let mut encoder = codec.compress(writer, self.level)?;
            let mut crc = crate::codec::crc32::Hasher::new();
            let mut size = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                crc.update(&buf[..n]);
                size += n as u64;
                encoder.write_all(&buf[..n])?;
            }
            encoder.flush()?;
            // 인코더 꼬리말과 AES 인증 태그를 여기서 확실히 기록한다.
            drop(encoder);
            (crc.finalize(), size)
        };

        let compressed_size = prefix + compressed;
        // 데이터 기술자: 서명 + CRC + 크기. ZIP64 폭은 실제 값으로 정한다.
        self.inner.write_u32le(DD_SIG)?;
        self.inner.write_u32le(crc)?;
        if compressed_size > 0xFFFF_FFFE || size > 0xFFFF_FFFE {
            self.inner.write_u64le(compressed_size)?;
            self.inner.write_u64le(size)?;
        } else {
            self.inner.write_u32le(compressed_size as u32)?;
            self.inner.write_u32le(size as u32)?;
        }

        self.entries.push(ZipWriteEntry {
            name: meta.name.clone(),
            crc,
            size,
            compressed_size,
            method,
            encryption: self.encryption,
            lfh_offset,
            aes_extra,
            is_dir: meta.kind == crate::entry::EntryKind::Directory,
            times: meta.times,
            permissions: meta.permissions.0,
            external_attrs: true,
            version_made_by: 0x033F, // Unix, spec 6.3
            data_descriptor: true,
        });
        Ok(())
    }
}

impl<W: Write + Seek> FormatWriter for ZipWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        if self.pending.is_some() {
            self.write_pending()?;
        }
        self.pending = Some(PendingEntry {
            meta: meta.clone(),
            data: Vec::new(),
        });
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let p = self
            .pending
            .as_mut()
            .ok_or_else(|| Error::invalid_state("zip: no open entry"))?;
        p.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        self.write_pending()
    }

    fn finish(&mut self) -> Result<()> {
        self.write_pending()?;
        let cd_offset = self.inner.stream_position()?;
        for e in &self.entries {
            self.inner.write_u32le(CDH_SIG)?;
            self.inner.write_u16le(e.version_made_by)?;
            self.inner
                .write_u16le(if e.encryption != EncryptionMethod::None {
                    51
                } else {
                    20
                })?;
            let flags: u16 = (if e.encryption != EncryptionMethod::None {
                0x0001
            } else {
                0
            }) | (if e.data_descriptor { 0x0008 } else { 0 });
            self.inner.write_u16le(flags)?;
            let method_code = if e.encryption.is_aes() {
                99u16
            } else {
                e.method.as_u16()
            };
            self.inner.write_u16le(method_code)?;
            let (dos_time, dos_date) = unix_to_dos(e.times.mtime);
            self.inner.write_u16le(dos_time)?;
            self.inner.write_u16le(dos_date)?;
            self.inner.write_u32le(e.crc)?;

            // ZIP64 extra body, in spec order (uncompressed, compressed,
            // offset), containing only the overflowing fields.
            let size_over_orig = e.size > 0xFFFF_FFFE;
            let size_over_comp = e.compressed_size > 0xFFFF_FFFE;
            let size_over_off = e.lfh_offset > 0xFFFF_FFFE;
            let mut extra = e.aes_extra.clone();
            if size_over_orig || size_over_comp || size_over_off {
                let mut body = Vec::new();
                if size_over_orig {
                    body.extend_from_slice(&e.size.to_le_bytes());
                }
                if size_over_comp {
                    body.extend_from_slice(&e.compressed_size.to_le_bytes());
                }
                if size_over_off {
                    body.extend_from_slice(&e.lfh_offset.to_le_bytes());
                }
                extra.extend_from_slice(&EF_ZIP64.to_le_bytes());
                extra.extend_from_slice(&(body.len() as u16).to_le_bytes());
                extra.extend_from_slice(&body);
            }
            let write_comp = if size_over_comp {
                0xFFFF_FFFF
            } else {
                e.compressed_size as u32
            };
            let write_orig = if size_over_orig {
                0xFFFF_FFFF
            } else {
                e.size as u32
            };
            let write_off = if size_over_off {
                0xFFFF_FFFF
            } else {
                e.lfh_offset as u32
            };
            self.inner.write_u32le(write_comp)?;
            self.inner.write_u32le(write_orig)?;
            let name_bytes = e.name.as_bytes();
            self.inner
                .write_u16le(name_bytes.len() as u16)?;
            self.inner.write_u16le(extra.len() as u16)?;
            self.inner.write_u16le(0)?; // comment length
            self.inner.write_u16le(0)?; // disk number start
            self.inner.write_u16le(0)?; // internal attrs
            let ext = if e.external_attrs {
                let mode = if e.is_dir {
                    Permissions::directory(e.permissions & 0o7777).0
                } else {
                    e.permissions
                };
                mode << 16
            } else {
                0
            };
            self.inner.write_u32le(ext)?;
            self.inner.write_u32le(write_off)?;
            self.inner.write_all(name_bytes)?;
            self.inner.write_all(&extra)?;
        }
        let cd_size = self.inner.stream_position()? - cd_offset;
        let count = self.entries.len();
        let comment_bytes = self.comment.as_deref().unwrap_or("").as_bytes();

        // ZIP64 EOCD + locator when any value overflows.
        if count > 0xFFFF || cd_size > 0xFFFF_FFFE || cd_offset > 0xFFFF_FFFE {
            let eocd64_pos = self.inner.stream_position()?;
            self.inner.write_u32le(EOCD64_SIG)?;
            self.inner.write_u64le(44)?;
            self.inner.write_u16le(45)?; // made by
            self.inner.write_u16le(45)?; // version needed
            self.inner.write_u32le(0)?;
            self.inner.write_u32le(0)?;
            self.inner.write_u64le(count as u64)?;
            self.inner.write_u64le(count as u64)?;
            self.inner.write_u64le(cd_size)?;
            self.inner.write_u64le(cd_offset)?;
            self.inner.write_u32le(EOCD64_LOC_SIG)?;
            self.inner.write_u32le(0)?;
            self.inner.write_u64le(eocd64_pos)?;
            self.inner.write_u32le(1)?;
        }

        self.inner.write_u32le(EOCD_SIG)?;
        self.inner.write_u16le(0)?;
        self.inner.write_u16le(0)?;
        let c16 = if count > 0xFFFF { 0xFFFF } else { count as u16 };
        self.inner.write_u16le(c16)?;
        self.inner.write_u16le(c16)?;
        self.inner
            .write_u32le(if cd_size > 0xFFFF_FFFE {
                0xFFFF_FFFF
            } else {
                cd_size as u32
            })?;
        self.inner
            .write_u32le(if cd_offset > 0xFFFF_FFFE {
                0xFFFF_FFFF
            } else {
                cd_offset as u32
            })?;
        self.inner
            .write_u16le(comment_bytes.len() as u16)?;
        self.inner.write_all(comment_bytes)?;
        self.inner.flush()?;
        Ok(())
    }
}

/// Decode a non-UTF-8 ZIP name.  ZIP's legacy encoding on Korean Windows is
/// CP949.
fn decode_name(raw: &[u8]) -> String {
    crate::util::decode_name_cp949(raw)
}

/// Convert Unix timestamp (seconds) to DOS time+date.
pub fn unix_to_dos(t: i64) -> (u16, u16) {
    let t = t.max(0);
    let secs = t;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = (rem / 3600) as u32;
    let min = ((rem / 60) % 60) as u32;
    let sec = ((rem % 60) / 2) as u32;
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let year = year.clamp(1980, 2107) as u32;
    let dos_time = (hour << 11) | (min << 5) | sec;
    let dos_date = ((year - 1980) << 9) | (m as u32) << 5 | d as u32;
    (dos_time as u16, dos_date as u16)
}

/// Convert DOS time+date to file times.
pub fn dos_to_unix(time: u16, date: u16) -> FileTimes {
    let sec = ((time & 0x1F) * 2) as i64;
    let min = ((time >> 5) & 0x3F) as i64;
    let hour = ((time >> 11) & 0x1F) as i64;
    let day = (date & 0x1F) as i64;
    let month = ((date >> 5) & 0x0F) as i64;
    let year = (((date >> 9) & 0x7F) + 1980) as i64;
    let ts = crate::util::civil_to_unix(year, month, day, hour, min, sec);
    FileTimes {
        mtime: ts,
        atime: ts,
        ctime: ts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(method: CompressionMethod, encryption: EncryptionMethod) {
        let mut wz = ZipWriter::new(Cursor::new(Vec::new()))
            .unwrap()
            .method(method)
            .level(CompressionLevel::Normal);
        if encryption != EncryptionMethod::None {
            wz = wz.encryption(encryption).password("hunter2");
        }
        for (name, data) in [("hello.txt", &b"hello zip world\n"[..]), ("dir/", &b""[..])] {
            let mut meta = EntryMetadata::file(name);
            meta.times = FileTimes::new(1_700_000_000);
            if name.ends_with('/') {
                meta.kind = crate::entry::EntryKind::Directory;
                meta.permissions = Permissions::directory(0o755);
            }
            wz.start_entry(&meta).unwrap();
            wz.write(data).unwrap();
            wz.finish_entry().unwrap();
        }
        wz.finish().unwrap();
        let bytes = wz.inner.into_inner();
        let mut r = ZipReader::new(Cursor::new(bytes)).unwrap();
        if encryption != EncryptionMethod::None {
            r = r.with_password("hunter2");
        }
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "hello.txt");
        assert_eq!(r.read_to_end().unwrap(), b"hello zip world\n");
        let m2 = r.next_entry().unwrap().unwrap();
        assert!(m2.name.ends_with('/'));
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn roundtrip_store() {
        roundtrip(CompressionMethod::Store, EncryptionMethod::None);
    }
    #[test]
    fn roundtrip_deflate() {
        roundtrip(CompressionMethod::Deflate, EncryptionMethod::None);
    }
    #[test]
    fn roundtrip_aes() {
        roundtrip(CompressionMethod::Deflate, EncryptionMethod::Aes256);
    }
    #[test]
    fn roundtrip_aes192() {
        roundtrip(CompressionMethod::Deflate, EncryptionMethod::Aes192);
        roundtrip(CompressionMethod::Store, EncryptionMethod::Aes128);
    }
    #[test]
    fn roundtrip_zipcrypto() {
        roundtrip(CompressionMethod::Deflate, EncryptionMethod::ZipCrypto);
    }
    #[test]
    fn roundtrip_bzip2_lzma() {
        roundtrip(CompressionMethod::BZip2, EncryptionMethod::None);
        roundtrip(CompressionMethod::Lzma, EncryptionMethod::None);
        roundtrip(CompressionMethod::Deflate64, EncryptionMethod::None);
    }

    /// `write_stream` 과 `entry_reader` 의 스트리밍 경로 왕복 검증이다.
    fn stream_roundtrip(method: CompressionMethod, encryption: EncryptionMethod) {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut wz = ZipWriter::new(Cursor::new(Vec::new()))
            .unwrap()
            .method(method)
            .level(CompressionLevel::Normal);
        if encryption != EncryptionMethod::None {
            wz = wz.encryption(encryption).password("hunter2");
        }
        let mut meta = EntryMetadata::file("streamed.bin");
        meta.times = FileTimes::new(1_700_000_000);
        wz.write_stream(&meta, &mut &data[..]).unwrap();
        wz.finish().unwrap();
        let bytes = wz.inner.into_inner();

        let mut r = ZipReader::new(Cursor::new(bytes)).unwrap();
        if encryption != EncryptionMethod::None {
            r = r.with_password("hunter2");
        }
        assert_eq!(r.entries()[0].method_raw, method.as_u16());
        assert_eq!(r.entries()[0].meta.size, data.len() as u64);
        assert_eq!(r.entries()[0].meta.crc32, crate::codec::crc32::crc32(&data));

        // 스트리밍 리더로 읽어 무결성 검증까지 통과해야 한다.
        let mut got = Vec::new();
        r.entry_reader(0).unwrap().read_to_end(&mut got).unwrap();
        assert_eq!(got, data);

        // 기존 순차 API 도 같은 데이터를 내놓아야 한다.
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "streamed.bin");
        assert_eq!(r.read_to_end().unwrap(), data);
    }

    #[test]
    fn stream_store() {
        stream_roundtrip(CompressionMethod::Store, EncryptionMethod::None);
    }

    #[test]
    fn stream_deflate() {
        stream_roundtrip(CompressionMethod::Deflate, EncryptionMethod::None);
    }

    #[test]
    fn stream_deflate_aes256() {
        stream_roundtrip(CompressionMethod::Deflate, EncryptionMethod::Aes256);
    }

    #[test]
    fn stream_deflate_zipcrypto() {
        stream_roundtrip(CompressionMethod::Deflate, EncryptionMethod::ZipCrypto);
    }

    #[test]
    fn stream_other_codecs() {
        stream_roundtrip(CompressionMethod::BZip2, EncryptionMethod::None);
        stream_roundtrip(CompressionMethod::Lzma, EncryptionMethod::None);
        stream_roundtrip(CompressionMethod::Ppmd, EncryptionMethod::None);
        stream_roundtrip(CompressionMethod::Xz, EncryptionMethod::None);
    }

    #[test]
    fn stream_bad_password_is_reported() {
        let mut wz = ZipWriter::new(Cursor::new(Vec::new()))
            .unwrap()
            .encryption(EncryptionMethod::Aes256)
            .password("right");
        let meta = EntryMetadata::file("secret.txt");
        wz.write_stream(&meta, &mut &b"payload"[..]).unwrap();
        wz.finish().unwrap();
        let bytes = wz.inner.into_inner();

        let mut r = ZipReader::new(Cursor::new(bytes)).unwrap().with_password("wrong");
        assert!(r.entry_reader(0).is_err());
    }

    #[test]
    fn unknown_method_lists_but_fails_on_read() {
        // 일반 ZIP 을 만든 뒤 지역 헤더와 중앙 디렉터리의 방식 번호를
        // 알 수 없는 값(200)으로 바꾼다. 목록은 되어야 하고, 풀 때만 실패해야
        // 한다 (핸들러가 "지원하지 않는 압축 방식"을 정확히 표시할 수 있도록).
        let mut wz = ZipWriter::new(Cursor::new(Vec::new()))
            .unwrap()
            .method(CompressionMethod::Store);
        let meta = EntryMetadata::file("plain.txt");
        wz.write_stream(&meta, &mut &b"hello"[..]).unwrap();
        wz.finish().unwrap();
        let mut bytes = wz.inner.into_inner();

        let lfh = bytes
            .windows(4)
            .position(|w| w == LFH_SIG.to_le_bytes())
            .unwrap();
        bytes[lfh + 8..lfh + 10].copy_from_slice(&200u16.to_le_bytes());
        let cdh = bytes
            .windows(4)
            .position(|w| w == CDH_SIG.to_le_bytes())
            .unwrap();
        bytes[cdh + 10..cdh + 12].copy_from_slice(&200u16.to_le_bytes());

        let mut r = ZipReader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(r.entries().len(), 1);
        assert!(!r.entries()[0].method_known);
        assert_eq!(r.entries()[0].method_raw, 200);
        assert!(r.entry_reader(0).is_err());
    }

    #[test]
    fn zip64_huge_entry_count_does_not_panic() {
        // ZIP64 EOCD 레코드 56바이트를 만들고 항목 수는 u64 최댓값으로 채웁니다.
        let mut bytes = vec![0u8; 56];
        // ZIP64 EOCD 시그니처를 첫 4바이트에 기록합니다.
        bytes[0..4].copy_from_slice(&EOCD64_SIG.to_le_bytes());
        // entry_count 위치에 u64 최댓값을 기록합니다.
        bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        // ZIP64 로케이터 시그니처와 나머지 16바이트를 이어 붙입니다.
        bytes.extend_from_slice(&EOCD64_LOC_SIG.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 16]);
        // 일반 EOCD 시그니처와 나머지 18바이트를 이어 붙입니다.
        bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 18]);
        // 거대한 항목 수를 읽어도 패닉 없이 빈 목록으로 끝나야 합니다.
        let mut reader = ZipReader::new(Cursor::new(bytes)).unwrap();
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn reads_self_extracting_prefix() {
        // SFX 스텁을 앞에 붙여도 중앙 디렉터리 위치를 보정해 읽어야 합니다.
        let mut wz = ZipWriter::new(Cursor::new(Vec::new()))
            .unwrap()
            .method(CompressionMethod::Deflate);
        let meta = EntryMetadata::file("stub/data.txt");
        wz.write_stream(&meta, &mut &b"payload before stub"[..])
            .unwrap();
        wz.finish().unwrap();
        let mut bytes = b"MZ-fake-stub-header".to_vec();
        bytes.extend_from_slice(&wz.inner.into_inner());

        let mut r = ZipReader::new(Cursor::new(bytes)).unwrap();
        assert_eq!(r.entries().len(), 1);
        assert_eq!(r.entries()[0].meta.name, "stub/data.txt");
        let mut out = Vec::new();
        r.entry_reader(0).unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, b"payload before stub");
    }
}
