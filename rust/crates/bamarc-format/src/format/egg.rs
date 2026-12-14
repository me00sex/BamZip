//! EGG archive format — Eastsoft ALZip "egg" container.
//!
//! Layout (per the official EGG specification and the `EggDotNet`
//! reference implementation):
//!
//! ```text
//! "EGGA" | u16 version | u32 header_id | u32 reserved
//! [split header] [solid header] 0x08E28222
//! repeated file entries:
//!   0x0A8590E3 | u32 file_id | u64 original_size
//!   0x0A8591AC | u8 flags | u16 name_len | [u16 locale] | [u32 parent] | name
//!   0x2C86950B | 3 bytes | i64 mtime | u8 attributes          (Windows)
//!   0x1EE922E5 | 3 bytes | u32 mode | u32 uid | u32 gid | i64 mtime  (POSIX)
//!   0x08D1470F | u8 flags | u16 len | encryption params
//!   0x04C63672 | u8 flags | u16 len | comment
//!   0x08E28222                                          (end of headers)
//!   0x02B50C13 | u16 method | u32 usize | u32 csize | u32 crc | 0x08E28222
//!   <compressed data>
//! ```
//!
//! Compression methods: 0 store, 1 deflate, 2 bzip2, 3 AZO, 4 LZMA.
//! Encryption methods: 0 ZipCrypto ("standard"), 1 AES-128, 2 AES-256,
//! 5 LEA-128, 6 LEA-256.
//!
//! AZO entries are decoded by the built-in arithmetic decoder. LEA-encrypted
//! entries return an explicit unsupported error because the bundled LEA core
//! does not match KS X 3241.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata};
use crate::util::decode_name_cp949;

/// EGG volume header magic (`EGGA`).
pub const EGG_HEADER_MAGIC: u32 = 0x4147_4745;
/// End-of-header marker.
pub const EGG_HEADER_END: u32 = 0x08E2_8222;
/// Split header magic.
pub const EGG_SPLIT_MAGIC: u32 = 0x24F5_A262;
/// Solid header magic.
pub const EGG_SOLID_MAGIC: u32 = 0x24E5_A060;
/// Encryption header magic.
pub const EGG_ENCRYPT_MAGIC: u32 = 0x08D1_470F;
/// File-entry header magic.
pub const EGG_FILE_MAGIC: u32 = 0x0A85_90E3;
/// Filename sub-header magic.
pub const EGG_FILENAME_MAGIC: u32 = 0x0A85_91AC;
/// Comment sub-header magic.
pub const EGG_COMMENT_MAGIC: u32 = 0x04C6_3672;
/// Block header magic.
pub const EGG_BLOCK_MAGIC: u32 = 0x02B5_0C13;
/// Windows file info magic.
pub const EGG_WIN_INFO_MAGIC: u32 = 0x2C86_950B;
/// POSIX file info magic.
pub const EGG_POSIX_INFO_MAGIC: u32 = 0x1EE9_22E5;
/// Dummy header magic.
pub const EGG_DUMMY_MAGIC: u32 = 0x0746_3307;

/// EGG compression methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EggCompression {
    Store = 0,
    Deflate = 1,
    Bzip2 = 2,
    Azo = 3,
    Lzma = 4,
}

impl EggCompression {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Store,
            1 => Self::Deflate,
            2 => Self::Bzip2,
            3 => Self::Azo,
            4 => Self::Lzma,
            _ => return None,
        })
    }
}

/// EGG encryption methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EggEncryption {
    /// 0 — ZipCrypto ("standard").
    Standard = 0,
    /// 1 — AES-128.
    Aes128 = 1,
    /// 2 — AES-256.
    Aes256 = 2,
    /// 5 — LEA-128.
    Lea128 = 5,
    /// 6 — LEA-256.
    Lea256 = 6,
}

impl EggEncryption {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Standard,
            1 => Self::Aes128,
            2 => Self::Aes256,
            5 => Self::Lea128,
            6 => Self::Lea256,
            _ => return None,
        })
    }

    /// (key_len, salt_len, verify_len)
    pub fn params(self) -> (usize, usize, usize) {
        match self {
            // Standard (ZipCrypto): 12-byte check header, 4 verify bytes.
            Self::Standard => (0, 12, 4),
            Self::Aes128 | Self::Lea128 => (16, 8, 2),
            Self::Aes256 | Self::Lea256 => (32, 16, 2),
        }
    }

    pub fn to_public(self) -> crate::encryption::EncryptionMethod {
        use crate::encryption::EncryptionMethod as E;
        match self {
            Self::Standard => E::ZipCrypto,
            Self::Aes128 => E::Aes128,
            Self::Aes256 => E::Aes256,
            Self::Lea128 => E::Lea128,
            Self::Lea256 => E::Lea256,
        }
    }
}

#[derive(Debug, Clone)]
struct EncryptionInfo {
    method: EggEncryption,
    /// Salt (AES/LEA) or the 12-byte ZipCrypto validation header.
    ///
    /// The reference splits the parameter buffer into `param1` (salt /
    /// header) and `param2` (verification bytes / CRC), so the two parts are
    /// kept separately instead of being one fixed size blob.
    salt: Vec<u8>,
    verify: Vec<u8>,
    /// 10-byte footer HMAC for AES/LEA (empty for Standard).
    mac: Vec<u8>,
}

#[derive(Debug, Clone)]
struct EggRecord {
    meta: EntryMetadata,
    block_start: usize,
    block_count: usize,
    /// Offset of the entry's first byte inside the decoded block group.
    raw_offset: u64,
}

#[derive(Debug, Clone)]
struct EggBlock {
    data_offset: u64,
    comp_size: u64,
    uncomp_size: u64,
    crc: u32,
    method: EggCompression,
    enc: Option<EncryptionInfo>,
}

/// EGG archive reader.
pub struct EggReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    records: Vec<EggRecord>,
    blocks: Vec<EggBlock>,
    /// Decoded contents of a group of blocks (one entry or one solid group).
    current: Option<Vec<u8>>,
    next_record: usize,
    pos: usize,
    password: Option<Vec<u8>>,
    scanned: bool,
    solid: bool,
}

impl<R: Read + Seek> EggReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let mut magic = [0u8; 14];
        inner.read_exact(&mut magic)?;
        if u32::from_le_bytes(magic[0..4].try_into().unwrap()) != EGG_HEADER_MAGIC {
            return Err(Error::invalid_header("egg: bad magic"));
        }
        let mut meta = ArchiveMetadata {
            format: Format::Egg,
            volume_count: 1,
            ..Default::default()
        };
        meta.comment = None;
        // Optional split/solid/comment headers.
        let mut solid = false;
        let mut pos = 14u64;
        loop {
            inner.seek(SeekFrom::Start(pos))?;
            let mut tag = [0u8; 4];
            if inner.read_exact(&mut tag).is_err() {
                break;
            }
            let t = u32::from_le_bytes(tag);
            pos += 4;
            match t {
                EGG_HEADER_END => break,
                EGG_SPLIT_MAGIC => {
                    let mut b = [0u8; 11];
                    inner.read_exact(&mut b)?;
                    let prev = u32::from_le_bytes(b[3..7].try_into().unwrap());
                    let next = u32::from_le_bytes(b[7..11].try_into().unwrap());
                    if prev != 0 || next != 0 {
                        meta.volume_count = meta.volume_count.max(2);
                    }
                    pos += 11;
                }
                EGG_SOLID_MAGIC => {
                    let mut b = [0u8; 3];
                    inner.read_exact(&mut b)?;
                    solid = true;
                    pos += 3;
                }
                EGG_COMMENT_MAGIC => {
                    let mut b = [0u8; 3];
                    inner.read_exact(&mut b)?;
                    let len = u16::from_le_bytes([b[1], b[2]]) as usize;
                    let mut c = vec![0u8; len];
                    inner.read_exact(&mut c)?;
                    meta.comment = Some(decode_name_cp949(&c));
                    pos += 3 + len as u64;
                }
                _ => break,
            }
        }
        let mut me = Self {
            inner,
            meta,
            records: Vec::new(),
            blocks: Vec::new(),
            current: None,
            next_record: 0,
            pos: 0,
            password: None,
            scanned: false,
            solid,
        };
        me.meta.solid = solid;
        Ok(me)
    }

    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Walk the stream once, collecting entry headers, then collect every
    /// data block in file order.  Entries reference blocks by index, which is
    /// what makes solid groups and multi-block entries representable.
    fn scan(&mut self) -> Result<()> {
        let mut pos = self.header_end_position()?;
        let len = self.inner.seek(SeekFrom::End(0))?;
        let mut pending: Vec<(EntryMetadata, Option<EncryptionInfo>)> = Vec::new();
        let mut blocks: Vec<EggBlock> = Vec::new();

        while pos + 4 <= len {
            self.inner.seek(SeekFrom::Start(pos))?;
            let mut tag = [0u8; 4];
            if self.inner.read(&mut tag)? < 4 {
                break;
            }
            pos += 4;
            match u32::from_le_bytes(tag) {
                EGG_FILE_MAGIC => {
                    // 파일 헤더는 파일 ID와 원본 크기만 읽습니다.
                    let mut fh = [0u8; 12];
                    self.inner.read_exact(&mut fh)?;
                    pos += 12;
                    let orig_size = u64::from_le_bytes(fh[4..12].try_into().unwrap());
                    let (meta, enc, next) = self.parse_entry_headers(pos, orig_size)?;
                    pending.push((meta, enc));
                    pos = next;
                }
                EGG_BLOCK_MAGIC => {
                    let mut bh = [0u8; 16];
                    self.inner.read_exact(&mut bh)?;
                    pos += 16;
                    let method = EggCompression::from_u8(bh[0])
                        .ok_or_else(|| Error::unsupported_format("egg: compression"))?;
                    let uncomp_size = u32::from_le_bytes(bh[2..6].try_into().unwrap()) as u64;
                    let comp_size = u32::from_le_bytes(bh[6..10].try_into().unwrap()) as u64;
                    let crc = u32::from_le_bytes(bh[10..14].try_into().unwrap());
                    // 블록 헤더 끝의 남은 2바이트를 건너뜁니다.
                    let data_offset = pos + 2;
                    blocks.push(EggBlock {
                        data_offset,
                        comp_size,
                        uncomp_size,
                        crc,
                        method,
                        enc: None,
                    });
                    pos = data_offset + comp_size;
                }
                EGG_HEADER_END => {}
                _ => break,
            }
        }

        let mut records = Vec::new();
        if self.solid {
            // All entries share one decoded stream; each entry has its own
            // offset inside it.
            let mut off = 0u64;
            for (i, (mut meta, enc)) in pending.into_iter().enumerate() {
                let size = meta.size;
                meta.compressed_size = blocks.iter().map(|b| b.comp_size).sum();
                if i == 0 {
                    if let Some(e) = &enc {
                        for b in blocks.iter_mut() {
                            if b.enc.is_none() {
                                b.enc = Some(e.clone());
                            }
                        }
                    }
                }
                records.push(EggRecord {
                    meta,
                    block_start: 0,
                    block_count: blocks.len(),
                    raw_offset: off,
                });
                off += size;
            }
        } else {
            let mut next_block = 0usize;
            for (mut meta, enc) in pending {
                let (start, count) = if meta.size == 0 {
                    (next_block, 0)
                } else {
                    let start = next_block;
                    next_block += 1;
                    (start, 1)
                };
                if let Some(b) = blocks.get_mut(start) {
                    if count == 1 {
                        meta.compressed_size = b.comp_size;
                        if b.enc.is_none() {
                            b.enc = enc.clone();
                        }
                    }
                }
                if meta.encryption == crate::encryption::EncryptionMethod::None {
                    if let Some(e) = &enc {
                        meta.encryption = e.method.to_public();
                    }
                }
                records.push(EggRecord {
                    meta,
                    block_start: start,
                    block_count: count,
                    raw_offset: 0,
                });
            }
        }

        self.meta.entry_count = records.len() as u64;
        self.meta.total_size = records
            .iter()
            .fold(0u64, |a, r| a.saturating_add(r.meta.size));
        self.meta.compressed_size = records.iter().map(|r| r.meta.compressed_size).sum();
        self.blocks = blocks;
        self.records = records;
        self.scanned = true;
        Ok(())
    }

    /// Parse the headers belonging to one entry, starting at `pos` (just past
    /// the file-header magic).
    fn parse_entry_headers(
        &mut self,
        mut pos: u64,
        orig_size: u64,
    ) -> Result<(EntryMetadata, Option<EncryptionInfo>, u64)> {
        let mut name = String::new();
        let mut mtime = 0i64;
        let mut mode = 0u32;
        let mut is_dir = false;
        let mut enc: Option<EncryptionInfo> = None;
        let mut comment: Option<String> = None;

        loop {
            self.inner.seek(SeekFrom::Start(pos))?;
            let mut st = [0u8; 4];
            if self.inner.read(&mut st)? < 4 {
                break;
            }
            pos += 4;
            match u32::from_le_bytes(st) {
                EGG_FILENAME_MAGIC => {
                    let mut h = [0u8; 3];
                    self.inner.read_exact(&mut h)?;
                    let flags = h[0];
                    let name_len = u16::from_le_bytes([h[1], h[2]]) as usize;
                    pos += 3;
                    if flags & 0x04 != 0 {
                        return Err(Error::unsupported_format("egg: encrypted filenames"));
                    }
                    if flags & 0x08 != 0 {
                        let mut loc = [0u8; 2];
                        self.inner.read_exact(&mut loc)?;
                        pos += 2;
                    }
                    if flags & 0x10 != 0 {
                        let mut parent = [0u8; 4];
                        self.inner.read_exact(&mut parent)?;
                        pos += 4;
                    }
                    let mut nb = vec![0u8; name_len];
                    self.inner.read_exact(&mut nb)?;
                    name = decode_name_cp949(&nb);
                    pos += name_len as u64;
                }
                EGG_WIN_INFO_MAGIC => {
                    let mut b = [0u8; 12];
                    self.inner.read_exact(&mut b)?;
                    let t = i64::from_le_bytes(b[3..11].try_into().unwrap());
                    mtime = egg_time_to_unix(t);
                    if b[11] & 0x10 != 0 {
                        is_dir = true;
                    }
                    pos += 12;
                }
                EGG_POSIX_INFO_MAGIC => {
                    let mut b = [0u8; 23];
                    self.inner.read_exact(&mut b)?;
                    mode = u32::from_le_bytes(b[3..7].try_into().unwrap());
                    mtime = i64::from_le_bytes(b[15..23].try_into().unwrap());
                    if mode & 0o170000 == 0o040000 {
                        is_dir = true;
                    }
                    pos += 23;
                }
                EGG_ENCRYPT_MAGIC => {
                    let (e, np) = self.parse_encrypt_header(pos)?;
                    enc = e;
                    pos = np;
                }
                EGG_COMMENT_MAGIC => {
                    let mut h = [0u8; 3];
                    self.inner.read_exact(&mut h)?;
                    let l = u16::from_le_bytes([h[1], h[2]]) as usize;
                    let mut c = vec![0u8; l];
                    self.inner.read_exact(&mut c)?;
                    comment = Some(decode_name_cp949(&c));
                    pos += 3 + l as u64;
                }
                EGG_DUMMY_MAGIC => {
                    let mut h = [0u8; 3];
                    self.inner.read_exact(&mut h)?;
                    let l = u16::from_le_bytes([h[1], h[2]]) as usize;
                    let mut skip = vec![0u8; l];
                    self.inner.read_exact(&mut skip)?;
                    pos += 3 + l as u64;
                }
                EGG_HEADER_END => break,
                // Anything else (in particular the block tag) ends the entry
                // headers; rewind so the outer loop sees it.
                _ => {
                    pos -= 4;
                    break;
                }
            }
        }

        if name.is_empty() {
            name = format!("entry_{}", self.records.len());
        }
        let mut meta = if is_dir {
            EntryMetadata::directory(name)
        } else {
            EntryMetadata::file(name)
        };
        meta.size = orig_size;
        meta.times.mtime = mtime;
        if mode != 0 {
            meta.permissions = if is_dir {
                crate::metadata::Permissions::directory(mode & 0o7777)
            } else {
                crate::metadata::Permissions::regular(mode & 0o7777)
            };
        }
        meta.encryption = enc
            .as_ref()
            .map(|e| e.method.to_public())
            .unwrap_or(crate::encryption::EncryptionMethod::None);
        if let Some(c) = comment {
            meta.comment = Some(c);
        }
        Ok((meta, enc, pos))
    }

    /// Parse an encryption header whose 3-byte length field starts at `pos`.
    fn parse_encrypt_header(&mut self, pos: u64) -> Result<(Option<EncryptionInfo>, u64)> {
        let mut h = [0u8; 3];
        self.inner.read_exact(&mut h)?;
        let size = u16::from_le_bytes([h[1], h[2]]) as usize;
        let mut body = vec![0u8; size];
        self.inner.read_exact(&mut body)?;
        let end = pos + 3 + size as u64;
        if body.is_empty() {
            return Ok((None, end));
        }
        let m = match EggEncryption::from_u8(body[0]) {
            Some(m) => m,
            None => return Err(Error::unsupported_format("egg: encryption")),
        };
        let (_, salt_len, verify_len) = m.params();
        let mac_len = match m {
            EggEncryption::Aes128
            | EggEncryption::Aes256
            | EggEncryption::Lea128
            | EggEncryption::Lea256 => 10,
            EggEncryption::Standard => 0,
        };
        let (salt, verify) = if body.len() >= 1 + salt_len + verify_len {
            (
                body[1..1 + salt_len].to_vec(),
                body[1 + salt_len..1 + salt_len + verify_len].to_vec(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Ok((
            Some(EncryptionInfo {
                method: m,
                salt: salt.clone(),
                verify,
                mac: if mac_len > 0 && body.len() >= 1 + salt_len + verify_len + mac_len {
                    body[1 + salt_len + verify_len..1 + salt_len + verify_len + mac_len].to_vec()
                } else {
                    Vec::new()
                },
            }),
            end,
        ))
    }

    fn header_end_position(&mut self) -> Result<u64> {
        let mut pos = 14u64;
        loop {
            self.inner.seek(SeekFrom::Start(pos))?;
            let mut tag = [0u8; 4];
            if self.inner.read_exact(&mut tag).is_err() {
                return Err(Error::invalid_header("egg: truncated header"));
            }
            let t = u32::from_le_bytes(tag);
            pos += 4;
            match t {
                EGG_HEADER_END => return Ok(pos),
                EGG_SPLIT_MAGIC => pos += 11,
                EGG_SOLID_MAGIC => pos += 3,
                EGG_COMMENT_MAGIC => {
                    let mut b = [0u8; 3];
                    self.inner.read_exact(&mut b)?;
                    pos += 3 + u16::from_le_bytes([b[1], b[2]]) as u64;
                }
                _ => return Ok(pos - 4),
            }
        }
    }

    /// Decode (and decrypt) the block group spanned by record `index`.
    fn read_record(&mut self, index: usize) -> Result<Vec<u8>> {
        let rec = self.records[index].clone();
        if rec.block_count == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let end = rec.block_start + rec.block_count;
        if end > self.blocks.len() {
            return Err(Error::corrupted("egg: block index out of range"));
        }
        for b in self.blocks[rec.block_start..end].iter() {
            let block = b.clone();
            if block.comp_size == 0 {
                continue;
            }
            self.inner.seek(SeekFrom::Start(block.data_offset))?;
            let mut data = vec![0u8; block.comp_size as usize];
            self.inner.read_exact(&mut data)?;
            if let Some(enc) = &block.enc {
                let pw = self.password.as_deref().ok_or(Error::PasswordRequired)?;
                data = decrypt_entry(enc, pw, &data)?;
            }
            let decoded = match block.method {
                EggCompression::Store => data,
                EggCompression::Deflate => crate::codec::deflate64::deflate_decode_with_history(
                    &data,
                    &[],
                    block.uncomp_size as usize,
                )?,
                EggCompression::Bzip2 => {
                    let mut o = Vec::new();
                    crate::codec::bzip2::BzDecoder::new(&data[..]).read_to_end(&mut o)?;
                    o
                }
                EggCompression::Lzma => {
                    if data.len() < 9 {
                        return Err(Error::corrupted("egg: short lzma header"));
                    }
                    let mut props = [0u8; 5];
                    props.copy_from_slice(&data[4..9]);
                    let params = crate::codec::lzma::LzmaParams::from_props(&props)?;
                    crate::codec::lzma::decode_raw(&data[9..], &params, Some(block.uncomp_size))?
                }
                EggCompression::Azo => decode_azo_stream(&data, block.uncomp_size as usize)?,
            };
            if block.crc != 0 && crate::codec::crc32::crc32(&decoded) != block.crc {
                return Err(Error::corrupted("egg: block CRC mismatch"));
            }
            out.extend_from_slice(&decoded);
        }
        Ok(out)
    }
}

impl<R: Read + Seek> FormatReader for EggReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if !self.scanned {
            self.scan()?;
        }
        if self.next_record >= self.records.len() {
            return Ok(None);
        }
        let idx = self.next_record;
        self.next_record += 1;
        let all = self.read_record(idx)?;
        let rec = self.records[idx].clone();
        let start = (rec.raw_offset as usize).min(all.len());
        let end = start
            .checked_add(rec.meta.size as usize)
            .ok_or_else(|| Error::corrupted("egg: entry size overflow"))?;
        if end > all.len() {
            return Err(Error::corrupted("egg: entry extends past record"));
        }
        self.pos = 0;
        self.current = Some(all[start..end].to_vec());
        Ok(Some(rec.meta))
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

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// EGG archive writer.
///
/// Supports stored, BZip2 and LZMA blocks as well as solid archives (all
/// entries share one block).  Deflate and AZO blocks are read-only here.
pub struct EggWriter<W: Write> {
    inner: W,
    meta: ArchiveMetadata,
    started: bool,
    /// Entry currently being buffered (needed for correct block sizes).
    pending: Option<(EntryMetadata, Vec<u8>)>,
    /// Buffered entries for solid archives, written as one block at the end.
    solid_queue: Vec<(EntryMetadata, Vec<u8>)>,
}

impl<W: Write> EggWriter<W> {
    pub fn new(inner: W) -> Result<Self> {
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Egg,
                ..Default::default()
            },
            started: false,
            pending: None,
            solid_queue: Vec::new(),
        })
    }

    pub fn set_solid(&mut self, solid: bool) {
        self.meta.solid = solid;
    }

    fn write_header(&mut self) -> Result<()> {
        self.inner.write_all(&EGG_HEADER_MAGIC.to_le_bytes())?;
        self.inner.write_all(&0x0001u16.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        if self.meta.solid {
            self.inner.write_all(&EGG_SOLID_MAGIC.to_le_bytes())?;
            self.inner.write_all(&[0u8; 3])?;
        }
        self.inner.write_all(&EGG_HEADER_END.to_le_bytes())?;
        self.started = true;
        Ok(())
    }

    fn write_entry_headers(&mut self, meta: &EntryMetadata, size: u64) -> Result<()> {
        self.inner.write_all(&EGG_FILE_MAGIC.to_le_bytes())?;
        let id = self.meta.entry_count as u32;
        self.inner.write_all(&id.to_le_bytes())?;
        self.inner.write_all(&size.to_le_bytes())?;

        let name = meta.name.as_bytes();
        self.inner.write_all(&EGG_FILENAME_MAGIC.to_le_bytes())?;
        self.inner.write_all(&[0u8])?;
        self.inner.write_all(&(name.len() as u16).to_le_bytes())?;
        self.inner.write_all(name)?;

        // POSIX file info.
        self.inner.write_all(&EGG_POSIX_INFO_MAGIC.to_le_bytes())?;
        self.inner.write_all(&[0u8; 3])?;
        self.inner.write_all(&meta.permissions.0.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        self.inner.write_all(&meta.times.mtime.to_le_bytes())?;
        self.inner.write_all(&EGG_HEADER_END.to_le_bytes())?;
        Ok(())
    }

    fn write_block(&mut self, method: u16, raw_len: u64, crc: u32, payload: &[u8]) -> Result<()> {
        self.inner.write_all(&EGG_BLOCK_MAGIC.to_le_bytes())?;
        self.inner.write_all(&method.to_le_bytes())?;
        self.inner.write_all(&(raw_len as u32).to_le_bytes())?;
        self.inner
            .write_all(&(payload.len() as u32).to_le_bytes())?;
        self.inner.write_all(&crc.to_le_bytes())?;
        self.inner.write_all(&EGG_HEADER_END.to_le_bytes())?;
        self.inner.write_all(payload)?;
        Ok(())
    }

    /// Encode `data` with `method`, returning the on-disk method id and body.
    fn encode(method: crate::codec::CompressionMethod, data: &[u8]) -> Result<(u16, Vec<u8>)> {
        match method {
            crate::codec::CompressionMethod::Store => Ok((0, data.to_vec())),
            crate::codec::CompressionMethod::Deflate => {
                let mut enc =
                    crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
                enc.write_all(data)?;
                Ok((1, enc.finish()?))
            }
            crate::codec::CompressionMethod::BZip2 => {
                let mut enc = crate::codec::bzip2::BzEncoder::new(Vec::new(), 9);
                enc.write_all(data)?;
                Ok((2, enc.finish()?))
            }
            crate::codec::CompressionMethod::Lzma => {
                let params = crate::codec::lzma::LzmaParams::default();
                let mut payload = vec![0u8; 4];
                payload.extend_from_slice(&[
                    0x5D,
                    (params.dict_size & 0xFF) as u8,
                    ((params.dict_size >> 8) & 0xFF) as u8,
                    ((params.dict_size >> 16) & 0xFF) as u8,
                    ((params.dict_size >> 24) & 0xFF) as u8,
                ]);
                payload.extend_from_slice(&crate::codec::lzma::encode_raw(data, &params)?);
                Ok((4, payload))
            }
            _ => Err(Error::unsupported_format("egg: writer method")),
        }
    }
}

impl<W: Write> FormatWriter for EggWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        if !self.started {
            self.write_header()?;
        }
        if self.pending.is_some() {
            return Err(Error::invalid_header(
                "egg: start_entry before finish_entry",
            ));
        }
        self.pending = Some((meta.clone(), Vec::new()));
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        match self.pending.as_mut() {
            Some((_, data)) => data.extend_from_slice(buf),
            None => return Err(Error::invalid_header("egg: write without entry")),
        }
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        let Some((mut meta, data)) = self.pending.take() else {
            return Ok(());
        };
        meta.size = data.len() as u64;
        if self.meta.solid {
            self.solid_queue.push((meta, data));
            return Ok(());
        }
        self.write_entry_headers(&meta, meta.size)?;
        let (method, payload) = Self::encode(meta.method, &data)?;
        self.write_block(method, meta.size, crate::codec::crc32::crc32(&data), &payload)?;
        self.meta.entry_count += 1;
        self.meta.total_size = self.meta.total_size.saturating_add(meta.size);
        self.meta.compressed_size = self
            .meta
            .compressed_size
            .saturating_add(payload.len() as u64);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if !self.started {
            self.write_header()?;
        }
        if self.meta.solid {
            let queue = std::mem::take(&mut self.solid_queue);
            if !queue.is_empty() {
                let mut stream = Vec::new();
                for (meta, data) in &queue {
                    // Solid files use one method for the whole group.
                    if !matches!(meta.method, crate::codec::CompressionMethod::BZip2) {
                        // default to LZMA below unless explicitly bzip2
                    }
                    stream.extend_from_slice(data);
                }
                let mut base_count = self.meta.entry_count;
                for (meta, data) in &queue {
                    self.meta.entry_count = base_count;
                    self.write_entry_headers(meta, data.len() as u64)?;
                    base_count += 1;
                    self.meta.total_size = self.meta.total_size.saturating_add(data.len() as u64);
                }
                let method = queue
                    .first()
                    .map(|(m, _)| m.method)
                    .unwrap_or(crate::codec::CompressionMethod::Lzma);
                let (id, payload) = Self::encode(method, &stream)?;
                self.write_block(id, stream.len() as u64, crate::codec::crc32::crc32(&stream), &payload)?;
                self.meta.entry_count = base_count;
                self.meta.compressed_size = self
                    .meta
                    .compressed_size
                    .saturating_add(payload.len() as u64);
            }
        }
        self.inner.flush()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Decryption helpers
// ---------------------------------------------------------------------------

fn decrypt_entry(enc: &EncryptionInfo, password: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    match enc.method {
        EggEncryption::Standard => {
            // ZipCrypto: `version` holds the 12 byte check header, `verify`
            // the 4 byte value whose last byte must match the decrypted
            // check byte.
            use crate::encryption::zipcrypto;
            let mut keys = zipcrypto::keys_from_password(password);
            let mut hdr = enc.salt.clone();
            if hdr.len() < 12 {
                return Err(Error::PasswordIncorrect);
            }
            zipcrypto::decrypt(&mut keys, &mut hdr);
            if !enc.verify.is_empty() && enc.verify[enc.verify.len() - 1] != hdr[11] {
                return Err(Error::PasswordIncorrect);
            }
            let mut out = data.to_vec();
            zipcrypto::decrypt(&mut keys, &mut out);
            Ok(out)
        }
        EggEncryption::Aes128 | EggEncryption::Aes256 => {
            use crate::encryption::EncryptionMethod as E;
            let method = if enc.method == EggEncryption::Aes128 {
                E::Aes128
            } else {
                E::Aes256
            };
            if enc.verify.len() < 2 || enc.mac.len() < 10 {
                return Err(Error::corrupted("egg: truncated encryption header"));
            }
            let material = crate::encryption::aes::derive(method, password, &enc.salt);
            if material.verification != [enc.verify[0], enc.verify[1]] {
                return Err(Error::PasswordIncorrect);
            }
            // Authenticate the ciphertext against the footer HMAC before
            // releasing any plaintext.
            let expected = crate::encryption::aes::compute_hmac(&material.mac_key, data);
            let mut diff = 0u8;
            for i in 0..10 {
                diff |= expected[i] ^ enc.mac[i];
            }
            if diff != 0 {
                return Err(Error::AesAuthentication);
            }
            let mut ctr = crate::encryption::aes::AesCtr::new(&material.key)?;
            let mut out = data.to_vec();
            ctr.apply(&mut out);
            Ok(out)
        }
        EggEncryption::Lea128 | EggEncryption::Lea256 => {
            // The bundled LEA core does not match KS X 3241, so real EGG LEA
            // files cannot be decrypted correctly; fail explicitly instead
            // of returning garbled plaintext as success.
            let _ = password;
            Err(Error::unsupported_format("egg: LEA decryption unsupported"))
        }
    }
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

/// EGG "egg time" is milliseconds since the Unix epoch (per EggDotNet's
/// `DateUtilities.FromEggTime`).
fn egg_time_to_unix(t: i64) -> i64 {
    if t > 100_000_000_000 {
        t / 1000
    } else {
        t
    }
}

// AZO 범위 디코더입니다. 비트는 바이트 안에서 최상위 비트부터 읽습니다.
struct AzoBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u32,
}

impl<'a> AzoBitReader<'a> {
    fn read_bit(&mut self) -> u32 {
        if self.byte_pos >= self.data.len() {
            return 0;
        }
        let bit = (self.data[self.byte_pos] >> (7 - self.bit_pos)) & 1;
        self.bit_pos += 1;
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
        bit as u32
    }
}

struct AzoRange<'a> {
    br: AzoBitReader<'a>,
    low: u64,
    high: u64,
    code: u64,
}

impl<'a> AzoRange<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut range = Self {
            br: AzoBitReader {
                data,
                byte_pos: 0,
                bit_pos: 0,
            },
            low: 0,
            high: 0xFFFF_FFFF,
            code: 0,
        };
        for _ in 0..32 {
            range.code = (range.code << 1) | range.br.read_bit() as u64;
        }
        range
    }

    fn shift(&mut self) {
        self.code = ((self.code << 1) & 0xFFFF_FFFF) | self.br.read_bit() as u64;
    }

    fn underflow(&mut self) {
        self.code = (self.code & 0x8000_0000)
            | ((self.code << 1) & 0x7FFF_FFFF)
            | self.br.read_bit() as u64;
    }

    fn update(&mut self) {
        while ((self.low ^ self.high) & 0x8000_0000) == 0 {
            self.shift();
            self.low = (self.low << 1) & 0xFFFF_FFFF;
            self.high = ((self.high << 1) & 0xFFFF_FFFF) | 1;
        }
        while (self.low & !self.high & 0x4000_0000) != 0 {
            self.underflow();
            self.low = (self.low << 1) & 0x7FFF_FFFF;
            self.high = ((self.high << 1) & 0x7FFF_FFFF) | 0x8000_0001;
        }
    }

    fn decode_direct(&mut self, bits: u32) -> u32 {
        let range = (self.high - self.low + 1) >> bits;
        let symbol = ((self.code - self.low) / range) as u32;
        self.high = self.low + range * (symbol as u64 + 1) - 1;
        self.low += range * symbol as u64;
        self.update();
        symbol
    }

    fn decode_bit(&mut self, prob: &mut u32, prob_bits: u32, move_bits: u32) -> u32 {
        let range = (self.high - self.low + 1) >> prob_bits;
        let bound = ((self.code - self.low) / range) as u32;
        if bound < *prob {
            self.high = self.low + range * (*prob as u64) - 1;
            *prob += ((1u32 << prob_bits) - *prob) >> move_bits;
            self.update();
            0
        } else {
            self.low += range * (*prob as u64);
            *prob -= *prob >> move_bits;
            self.update();
            1
        }
    }
}

// 트리 확률 배열 하나입니다.
struct AzoTree {
    probs: Vec<u32>,
}

impl AzoTree {
    fn new(bits_len: u32, prob_bits: u32) -> Self {
        Self {
            probs: vec![1u32 << (prob_bits - 1); (1usize << (bits_len + 1)) + 2],
        }
    }

    fn decode(&mut self, range: &mut AzoRange, bits_len: u32) -> u32 {
        let mut symbol = 1u32;
        for _ in 0..bits_len {
            let bit = range.decode_bit(&mut self.probs[symbol as usize], 10, 4);
            symbol = (symbol << 1) + bit;
        }
        symbol - (1u32 << bits_len)
    }

    fn update(&mut self, mut symbol: u32, bits_len: u32) {
        let msb = 1u32 << (bits_len - 1);
        let mut node = 1u32;
        for _ in 0..bits_len {
            let bit = if symbol & msb != 0 { 1 } else { 0 };
            symbol <<= 1;
            let prob = &mut self.probs[node as usize];
            if bit == 0 {
                *prob += (1024 - *prob) >> 4;
            } else {
                *prob -= *prob >> 4;
            }
            node = (node << 1) + bit;
        }
    }

    fn calc_prob(&self, other: &AzoTree, mut symbol: u32, bits_len: u32) -> (u32, u32) {
        let msb = 1u32 << (bits_len - 1);
        let mut prod1 = 1u32;
        let mut prod2 = 1u32;
        let mut prev = 1u32;
        for _ in 0..bits_len {
            let bit = if symbol & msb != 0 { 1 } else { 0 };
            symbol <<= 1;
            if (prod1 | prod2) & 0xFFC0_0000 != 0 {
                prod1 >>= 10;
                prod2 >>= 10;
            }
            let p1 = self.probs[prev as usize];
            let p2 = other.probs[prev as usize];
            prod1 = prod1.wrapping_mul(if bit == 1 { 1024 - p1 } else { p1 });
            prod2 = prod2.wrapping_mul(if bit == 1 { 1024 - p2 } else { p2 });
            prev = (prev << 1) + bit;
        }
        (prod1, prod2)
    }
}

// 두 모델을 번갈아 쓰는 예측기입니다.
struct AzoPredict {
    prob1: Vec<AzoTree>,
    prob2: Vec<AzoTree>,
    lucky: Vec<i32>,
    shift: u32,
    bits_len: u32,
}

impl AzoPredict {
    fn new(contexts: usize, bits_len: u32, shift: u32) -> Self {
        Self {
            prob1: (0..contexts).map(|_| AzoTree::new(bits_len, 10)).collect(),
            prob2: (0..(contexts >> shift))
                .map(|_| AzoTree::new(bits_len, 10))
                .collect(),
            lucky: vec![0; contexts],
            shift,
            bits_len,
        }
    }

    fn decode(&mut self, range: &mut AzoRange, ctx: usize) -> u32 {
        let coarse = ctx >> self.shift;
        let value = if self.lucky[ctx] >= 0 {
            let v = self.prob1[ctx].decode(range, self.bits_len);
            self.prob2[coarse].update(v, self.bits_len);
            v
        } else {
            let v = self.prob2[coarse].decode(range, self.bits_len);
            self.prob1[ctx].update(v, self.bits_len);
            v
        };
        let (p1, p2) = self.prob1[ctx].calc_prob(&self.prob2[coarse], value, self.bits_len);
        if p1 > p2 {
            self.lucky[ctx] += 1;
        } else if p1 < p2 {
            self.lucky[ctx] -= 1;
        }
        value
    }
}

// 컨텍스트를 쌓는 이진 상태 모델입니다.
struct AzoBoolState {
    probs: [u32; 256],
    state: u32,
}

impl AzoBoolState {
    fn new() -> Self {
        Self {
            probs: [2048; 256],
            state: 0,
        }
    }

    fn decode(&mut self, range: &mut AzoRange) -> u32 {
        let bit = range.decode_bit(&mut self.probs[self.state as usize], 12, 6);
        self.state = ((self.state << 1) & 255) + bit;
        bit
    }
}

// 최근 값을 모아 두는 목록입니다.
struct AzoHistory {
    data: Vec<u32>,
}

impl AzoHistory {
    fn new(size: usize, init: impl Fn(usize) -> u32) -> Self {
        Self {
            data: (0..size).map(init).collect(),
        }
    }

    fn add_recent(&mut self, value: u32) {
        self.data.rotate_right(1);
        self.data[0] = value;
    }

    fn get_and_update(&mut self, index: usize) -> Result<u32> {
        if index >= self.data.len() {
            return Err(Error::corrupted("egg: azo history index out of range"));
        }
        let value = self.data[index];
        for i in (1..=index).rev() {
            self.data[i] = self.data[i - 1];
        }
        self.data[0] = value;
        Ok(value)
    }
}

fn azo_len_table() -> ([u32; 128], [u32; 128]) {
    let mut base = [0u32; 128];
    let mut extra = [0u32; 128];
    for i in 0..40 {
        base[i] = i as u32 + 2;
    }
    for i in 40..128 {
        extra[i] = ((i - 40) / 8 + 1) as u32;
        base[i] = base[i - 1] + (1 << extra[i - 1]);
    }
    (base, extra)
}

fn azo_dist_table() -> ([u32; 128], [u32; 128]) {
    let mut base = [0u32; 128];
    let mut extra = [0u32; 128];
    for i in 0..20 {
        base[i] = i as u32 + 1;
    }
    for i in 20..128 {
        extra[i] = ((i - 20) / 4 + 1) as u32;
        base[i] = base[i - 1] + (1 << extra[i - 1]);
    }
    (base, extra)
}

fn azo_get_dist_index(dist: u32) -> Result<usize> {
    if dist == 0 {
        return Err(Error::corrupted("egg: azo zero distance"));
    }
    let d1 = dist - 1;
    if d1 <= 20 {
        return Ok(d1 as usize);
    }
    let mut shift = 0u32;
    let mut temp = ((dist - 1 - 16) / 4 + 1) >> 1;
    while temp != 0 {
        temp >>= 1;
        shift += 1;
    }
    let index = 16 + shift * 4 + ((dist - 1 - 16) - ((1u32 << shift) - 1) * 4) / (1 << shift);
    if index >= 128 {
        return Err(Error::corrupted("egg: azo distance index out of range"));
    }
    Ok(index as usize)
}

fn azo_copy(out: &mut Vec<u8>, len: usize, dist: u64) -> Result<()> {
    for _ in 0..len {
        let b = if dist == 0 || dist > out.len() as u64 {
            return Err(Error::corrupted("egg: azo distance beyond output"));
        } else {
            out[out.len() - dist as usize]
        };
        out.push(b);
    }
    Ok(())
}

fn azo_x86_filter(data: &mut [u8]) {
    if data.len() < 5 {
        return;
    }
    let mut i = 0usize;
    while i < data.len() - 4 {
        if data[i] == 0xE8 || data[i] == 0xE9 {
            if data[i + 4] == 0x00 || data[i + 4] == 0xFF {
                let mut addr = u32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap());
                addr = addr.wrapping_sub(i as u32);
                if (addr >> 24) & 1 != 0 {
                    addr |= 0xFF00_0000;
                } else {
                    addr &= 0x00FF_FFFF;
                }
                data[i + 1..i + 5].copy_from_slice(&addr.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn decode_azo_block(data: &[u8], block_size: usize) -> Result<Vec<u8>> {
    let mut range = AzoRange::new(data);
    let mut out: Vec<u8> = Vec::new();
    let mut literal = AzoPredict::new(256, 8, 5);
    let mut len_predict = AzoPredict::new(128, 7, 4);
    let mut prob_match = AzoBoolState::new();
    let mut prob_history = AzoBoolState::new();
    let mut prob_dist_short = AzoBoolState::new();
    let mut prob_lenpos_short = AzoBoolState::new();
    let mut dist_short_tree = AzoTree::new(1, 10);
    let mut lenpos_short_tree = AzoTree::new(1, 10);
    let mut lenpos_long_tree = AzoTree::new(7, 10);
    let mut dist_index_tree = AzoTree::new(7, 10);
    let mut short_dist = AzoHistory::new(2, |i| i as u32 + 1);
    let mut short_len = AzoHistory::new(2, |i| i as u32);
    let mut history_len = AzoHistory::new(128, |i| i as u32 + 2);
    let mut history_pos = AzoHistory::new(128, |_| 0);
    let (len_base, len_extra) = azo_len_table();
    let (dist_base, dist_extra) = azo_dist_table();

    // 첫 바이트는 컨텍스트 0으로 리터럴입니다.
    if block_size == 0 {
        return Ok(out);
    }
    let first = literal.decode(&mut range, 0) as u8;
    out.push(first);

    while out.len() < block_size {
        if prob_match.decode(&mut range) == 0 {
            let prev = *out.last().unwrap_or(&0) as usize;
            let byte = literal.decode(&mut range, prev) as u8;
            out.push(byte);
            continue;
        }
        if prob_history.decode(&mut range) == 1 {
            // 기억한 길이와 위치 쌍을 재사용합니다.
            let history_index = if prob_lenpos_short.decode(&mut range) == 1 {
                let sidx = lenpos_short_tree.decode(&mut range, 1) as usize;
                short_len.get_and_update(sidx)?
            } else {
                let idx = lenpos_long_tree.decode(&mut range, 7);
                short_len.add_recent(idx);
                idx
            } as usize;
            let len = history_len.get_and_update(history_index)? as usize;
            let pos = history_pos.get_and_update(history_index)?;
            let write_pos = out.len() as u32;
            if pos > write_pos {
                return Err(Error::corrupted("egg: azo history position beyond output"));
            }
            let dist = (write_pos - pos) as u64;
            azo_copy(&mut out, len, dist)?;
        } else {
            // 새 거리와 길이를 읽습니다.
            let dist = if prob_dist_short.decode(&mut range) == 1 {
                let sidx = dist_short_tree.decode(&mut range, 1) as usize;
                short_dist.get_and_update(sidx)? as u64
            } else {
                let code = dist_index_tree.decode(&mut range, 7) as usize;
                let mut d = dist_base[code] as u64;
                if dist_extra[code] > 0 {
                    d += range.decode_direct(dist_extra[code]) as u64;
                }
                short_dist.add_recent(d as u32);
                d
            };
            let dist_code = azo_get_dist_index(dist as u32)?;
            let len_code = len_predict.decode(&mut range, dist_code) as usize;
            let mut len = len_base[len_code] as usize;
            if len_extra[len_code] > 0 {
                len += range.decode_direct(len_extra[len_code]) as usize;
            }
            history_len.add_recent(len as u32);
            history_pos.add_recent(out.len() as u32);
            azo_copy(&mut out, len, dist)?;
        }
    }
    Ok(out)
}

fn decode_azo_stream(data: &[u8], expected: usize) -> Result<Vec<u8>> {
    if data.len() < 2 {
        return Err(Error::corrupted("egg: short azo stream"));
    }
    if data[0] != 0x31 {
        return Err(Error::corrupted("egg: bad azo version"));
    }
    let x86_filter = data[1] & 1 != 0;
    let mut pos = 2usize;
    let mut out: Vec<u8> = Vec::new();
    loop {
        if pos + 12 > data.len() {
            return Err(Error::corrupted("egg: truncated azo block header"));
        }
        let block_size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let comp_size = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let check = u32::from_be_bytes(data[pos + 8..pos + 12].try_into().unwrap());
        pos += 12;
        if block_size == 0 && comp_size == 0 {
            break;
        }
        if (block_size as u32 ^ comp_size as u32) != check {
            return Err(Error::corrupted("egg: azo block check mismatch"));
        }
        if pos + comp_size > data.len() {
            return Err(Error::corrupted("egg: truncated azo block"));
        }
        if out.len().saturating_add(block_size) > expected {
            return Err(Error::corrupted("egg: azo block larger than entry"));
        }
        let block_data = &data[pos..pos + comp_size];
        pos += comp_size;
        let mut block_out = if comp_size == block_size {
            block_data.to_vec()
        } else {
            decode_azo_block(block_data, block_size)?
        };
        if x86_filter {
            azo_x86_filter(&mut block_out);
        }
        out.extend_from_slice(&block_out);
        if out.len() >= expected {
            break;
        }
    }
    if out.len() != expected {
        return Err(Error::corrupted("egg: azo size mismatch"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn deflate_writer_roundtrip() {
        // Deflate 방식으로 항목을 써서 다시 읽습니다.
        let mut writer = EggWriter::new(Cursor::new(Vec::new())).unwrap();
        let mut meta = EntryMetadata::file("a.txt");
        meta.method = crate::codec::CompressionMethod::Deflate;
        writer.start_entry(&meta).unwrap();
        writer.write(b"hello egg").unwrap();
        writer.finish_entry().unwrap();
        writer.finish().unwrap();
        let bytes = writer.inner.into_inner();

        // 같은 파일을 리더로 열어서 내용을 확인합니다.
        let mut reader = EggReader::new(Cursor::new(bytes)).unwrap();
        let listed = reader.next_entry().unwrap().unwrap();
        assert_eq!(listed.name, "a.txt");
        assert_eq!(reader.read_to_end().unwrap(), b"hello egg");
    }

    #[test]
    fn azo_fixture_roundtrip() {
        // 실제 AZO 압축 파일을 풀어 내용을 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/azoshort_txt.egg");
        let mut reader = EggReader::new(std::io::Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "azoshorttxt.sys");
        let data = reader.read_to_end().unwrap();
        assert_eq!(
            data,
            b"This is some text.\r\n\r\nThis is some more text.\r\n\r\nHere is even more text right HERE!\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\nAnd finally, some final text."
        );
        assert!(reader.next_entry().unwrap().is_none());
    }
}
