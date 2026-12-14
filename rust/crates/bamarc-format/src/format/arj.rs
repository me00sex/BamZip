//! ARJ archive reader and writer.
//!
//! The archive starts with a main header record, followed by file header
//! records.  Every header record is: magic `0xEA60`, a u16 header size, the
//! header bytes, and a CRC32 of the header bytes.  Extended header records
//! (also size + bytes + CRC, terminated by a zero size) may follow each
//! header record.  The archive ends with the magic and a zero header size.
//!
//! Supported compression methods: stored (0) and the classic ARJ LZ77
//! coders (1 to 4).  Garbled payloads (Garble XOR and GOST40) are
//! decrypted when a password is supplied via `with_password`.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};
use crate::util::decode_name_cp949;

/// ARJ basic header signature.
pub const ARJ_MAGIC: u16 = 0xEA60;

const FLAG_GARBLED: u8 = 0x01;

const METHOD_STORED: u8 = 0;
const METHOD_COMPRESSED: u8 = 1;
const METHOD_COMPRESSED2: u8 = 2;
const METHOD_COMPRESSED3: u8 = 3;
const METHOD_COMPRESSED4: u8 = 4;

// 확장 헤더를 읽어 버린다. 크기 0에서 끝난다.
fn read_extended_headers<R: Read>(inner: &mut R) -> Result<()> {
    loop {
        let mut size_buf = [0u8; 2];
        match inner.read_exact(&mut size_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(Error::from(e)),
        }
        let size = u16::from_le_bytes(size_buf) as usize;
        if size == 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; size];
        inner.read_exact(&mut buf)?;
        let mut crc_buf = [0u8; 4];
        inner.read_exact(&mut crc_buf)?;
        if crate::util::crc32(&buf) != u32::from_le_bytes(crc_buf) {
            return Err(Error::corrupted("arj: extended header crc mismatch"));
        }
    }
}

// 마법 바이트를 찾아 헤더 레코드 하나를 읽는다. 끝에 닿으면 None이다.
fn read_header_record<R: Read>(inner: &mut R) -> Result<Option<Vec<u8>>> {
    let mut byte = [0u8; 1];
    loop {
        match inner.read_exact(&mut byte) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(Error::from(e)),
        }
        if byte[0] != 0x60 {
            continue;
        }
        match inner.read_exact(&mut byte) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(Error::from(e)),
        }
        if byte[0] == 0xEA {
            break;
        }
    }
    let mut size_buf = [0u8; 2];
    inner.read_exact(&mut size_buf)?;
    let header_size = u16::from_le_bytes(size_buf) as usize;
    if header_size == 0 {
        return Ok(None);
    }
    if header_size > 2600 {
        return Err(Error::corrupted("arj: header too large"));
    }
    let mut buf = vec![0u8; header_size];
    inner.read_exact(&mut buf)?;
    let mut crc_buf = [0u8; 4];
    inner.read_exact(&mut crc_buf)?;
    if crate::util::crc32(&buf) != u32::from_le_bytes(crc_buf) {
        return Err(Error::corrupted("arj: header crc mismatch"));
    }
    read_extended_headers(inner)?;
    Ok(Some(buf))
}

/// ARJ archive reader.
pub struct ArjReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<Vec<u8>>,
    pos: usize,
    finished: bool,
    password: Option<Vec<u8>>,
    main_read: bool,
    encryption_version: u8,
}

impl<R: Read + Seek> ArjReader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Arj,
                volume_count: 1,
                ..Default::default()
            },
            current: None,
            pos: 0,
            finished: false,
            password: None,
            main_read: false,
            encryption_version: 0,
        })
    }

    pub fn with_password(mut self, pw: impl AsRef<[u8]>) -> Self {
        self.password = Some(pw.as_ref().to_vec());
        self
    }

    // 첫 레코드인 메인 헤더를 읽어 버린다.
    fn ensure_main(&mut self) -> Result<()> {
        if self.main_read {
            return Ok(());
        }
        self.main_read = true;
        match read_header_record(&mut self.inner)? {
            Some(bytes) => {
                // 암호화 버전은 메인 헤더의 28번째 바이트에 있다.
                self.encryption_version = bytes.get(28).copied().unwrap_or(0);
                Ok(())
            }
            None => {
                self.finished = true;
                Ok(())
            }
        }
    }
}

#[derive(Debug)]
struct ArjHeader {
    comp_size: u32,
    orig_size: u32,
    crc: u32,
    method: u8,
    flags: u8,
    file_type: u8,
    file_mode: u16,
    mtime: u32,
    modifier: u8,
    name: String,
}

// 헤더 바이트에서 파일 헤더를 파싱한다. 파일 헤더가 아니면 None이다.
fn parse_file_header(b: &[u8]) -> Option<ArjHeader> {
    if b.len() < 30 {
        return None;
    }
    let first = b[0] as usize;
    if first < 30 || first > b.len() {
        return None;
    }
    let u32_at = |off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
    let name_bytes = &b[first..];
    let name_len = name_bytes.iter().position(|&c| c == 0).unwrap_or(name_bytes.len());
    Some(ArjHeader {
        comp_size: u32_at(12),
        orig_size: u32_at(16),
        crc: u32_at(20),
        method: b[5],
        flags: b[4],
        file_type: b[6],
        modifier: b[7],
        file_mode: u16::from_le_bytes([b[26], b[27]]),
        mtime: u32_at(8),
        name: decode_name_cp949(&name_bytes[..name_len]),
    })
}

impl<R: Read + Seek> FormatReader for ArjReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        self.ensure_main()?;
        if self.finished {
            return Ok(None);
        }
        let header = loop {
            let Some(record) = read_header_record(&mut self.inner)? else {
                self.finished = true;
                return Ok(None);
            };
            match parse_file_header(&record) {
                Some(h) => {
                    // 주석과 볼륨 이름과 챕터 이름 헤더는 건너뜁니다.
                    if matches!(h.file_type, 2 | 4 | 5) {
                        self.inner.seek_relative(h.comp_size as i64)?;
                        continue;
                    }
                    break h;
                }
                None => continue,
            }
        };
        let mut data = vec![0u8; header.comp_size as usize];
        self.inner.read_exact(&mut data)?;
        let garbled = header.flags & FLAG_GARBLED != 0;
        if garbled {
            let pw = self.password.as_deref().ok_or(Error::PasswordRequired)?;
            data = decrypt_garbled(&data, pw, header.modifier, self.encryption_version, header.mtime)?;
        }
        let stored_len = data.len() as u64;
        let plain = match header.method {
            METHOD_STORED => data,
            METHOD_COMPRESSED | METHOD_COMPRESSED2 | METHOD_COMPRESSED3 => {
                decode_arj_coder(&data, header.orig_size as usize, header.method)?
            }
            METHOD_COMPRESSED4 => decode_fastest(&data, header.orig_size as usize)?,
            other => {
                return Err(Error::UnsupportedCompression(format!(
                    "arj method {other}"
                )))
            }
        };
        if garbled && crate::util::crc32(&plain) != header.crc {
            return Err(Error::PasswordIncorrect);
        }
        let is_dir = header.file_type == 3
            || header.name.ends_with(['/', '\\'])
            || header.file_mode & 0x10 != 0;
        let mut meta = EntryMetadata::file(header.name.clone());
        let mode_bits = header.file_mode & 0o7777;
        if is_dir {
            meta.kind = crate::entry::EntryKind::Directory;
            meta.permissions = crate::metadata::Permissions::directory(
                if mode_bits == 0 { 0o755 } else { mode_bits as u32 },
            );
        } else {
            meta.permissions = crate::metadata::Permissions::regular(
                if mode_bits == 0 { 0o644 } else { mode_bits as u32 },
            );
        }
        meta.size = plain.len() as u64;
        meta.compressed_size = stored_len;
        meta.crc32 = header.crc;
        meta.times.mtime = dos_to_unix(header.mtime);
        meta.method = crate::codec::CompressionMethod::Store;
        self.meta.entry_count += 1;
        self.meta.total_size += meta.size;
        self.meta.compressed_size += meta.compressed_size;
        self.current = Some(plain);
        self.pos = 0;
        Ok(Some(meta))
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

fn dos_to_unix(t: u32) -> i64 {
    let date = t >> 16;
    let time = t & 0xFFFF;
    let y = 1980 + ((date >> 9) & 0x7F) as i64;
    let m = ((date >> 5) & 0x0F) as i64;
    let d = (date & 0x1F) as i64;
    let hh = ((time >> 11) & 0x1F) as i64;
    let mm = ((time >> 5) & 0x3F) as i64;
    let ss = ((time & 0x1F) * 2) as i64;
    if m == 0 || d == 0 {
        return 0;
    }
    crate::util::civil_to_unix(y, m, d, hh, mm, ss)
}

// 유닉스 시각을 DOS 날짜와 시간으로 바꾼다.
fn unix_to_dos(secs: i64) -> u32 {
    if secs <= 0 {
        return 0;
    }
    let (y, m, d, hh, mm, ss) = crate::util::unix_to_civil(secs);
    let year = y.clamp(1980, 2107);
    let date = (((year - 1980) as u32) << 9) | ((m as u32) << 5) | (d as u32);
    let time = ((hh as u32) << 11) | ((mm as u32) << 5) | ((ss as u32) / 2);
    (date << 16) | time
}

// 헤더 레코드 하나를 쓴다.
fn write_header_record<W: Write>(w: &mut W, header_bytes: &[u8]) -> Result<()> {
    w.write_all(&ARJ_MAGIC.to_le_bytes())?;
    w.write_all(&(header_bytes.len() as u16).to_le_bytes())?;
    w.write_all(header_bytes)?;
    w.write_all(&crate::util::crc32(header_bytes).to_le_bytes())?;
    // 확장 헤더 없음이다.
    w.write_all(&0u16.to_le_bytes())?;
    Ok(())
}

/// ARJ archive writer (stored entries only).
pub struct ArjWriter<W: Write> {
    inner: Option<W>,
    started: bool,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    finished: bool,
}

impl<W: Write> ArjWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), started: false, meta: None, buf: Vec::new(), finished: false }
    }

    // 메인 헤더를 쓴다.
    fn ensure_started(&mut self) -> Result<()> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        let w = self.inner.as_mut().unwrap();
        let mut header: Vec<u8> = vec![34, 11, 1, 2, 0, 0, 0, 0];
        header.extend_from_slice(&unix_to_dos(0).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        header.push(0);
        header.push(0);
        write_header_record(w, &header)?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for ArjWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.ensure_started()?;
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
            .ok_or_else(|| Error::invalid_state("arj writer: no current entry"))?;
        let is_dir = meta.kind == crate::entry::EntryKind::Directory;
        let name = meta.name.trim_end_matches('/');
        let mode_bits = meta.permissions.mode_bits();
        let access_mode: u16 = if is_dir {
            (0o040000u32 | mode_bits | 0x10) as u16
        } else {
            (0o100000u32 | mode_bits) as u16
        };
        let mut header: Vec<u8> = vec![30, 11, 1, 2, 0];
        header.push(METHOD_STORED);
        header.push(if is_dir { 3 } else { 0 });
        header.push(0);
        header.extend_from_slice(&unix_to_dos(meta.times.mtime).to_le_bytes());
        header.extend_from_slice(&(self.buf.len() as u32).to_le_bytes());
        header.extend_from_slice(&(self.buf.len() as u32).to_le_bytes());
        header.extend_from_slice(&crate::util::crc32(&self.buf).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&access_mode.to_le_bytes());
        header.extend_from_slice(&[0, 0]);
        header.extend_from_slice(name.as_bytes());
        header.push(0);
        header.push(0);
        let w = self.inner.as_mut().unwrap();
        write_header_record(w, &header)?;
        if !is_dir {
            w.write_all(&self.buf)?;
        }
        self.buf.clear();
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        let w = self.inner.as_mut().unwrap();
        w.write_all(&ARJ_MAGIC.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.flush()?;
        Ok(())
    }
}

/// ARJ "old" (method 2) RLE/shuffle undo.
fn arj_unshuffle(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut i = 0;
    while i + 1 < data.len() {
        let code = data[i];
        let n = data[i + 1] as usize;
        i += 2;
        if code == 0 {
            for _ in 0..n {
                if i < data.len() {
                    out.push(data[i]);
                    i += 1;
                }
            }
        } else {
            out.extend(std::iter::repeat_n(code, n));
        }
    }
    out
}

/// `arj -g` garbled payload decryption (versions 0-1: XOR garble,
/// version 2: GOST 28147-89 with a 40-bit key in CFB mode).
fn decrypt_garbled(data: &[u8], password: &[u8], modifier: u8, version: u8, mtime: u32) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::PasswordRequired);
    }
    let mut out = data.to_vec();
    match version {
        0 | 1 => {
            let mut idx = 0usize;
            for byte in out.iter_mut() {
                *byte ^= modifier.wrapping_add(password[idx]);
                idx += 1;
                if idx >= password.len() {
                    idx = 0;
                }
            }
        }
        2 => {
            Gost40::new(password, modifier, mtime).decrypt(&mut out);
        }
        _ => return Err(Error::UnsupportedEncryption("arj GOST-256")),
    }
    Ok(out)
}

const GOST_SBOX: [[u8; 16]; 8] = [
    [0x01, 0x0F, 0x0D, 0x00, 0x05, 0x07, 0x0A, 0x04, 0x09, 0x02, 0x03, 0x0E, 0x06, 0x0B, 0x08, 0x0C],
    [0x0D, 0x0B, 0x04, 0x01, 0x03, 0x0F, 0x05, 0x09, 0x00, 0x0A, 0x0E, 0x07, 0x06, 0x08, 0x02, 0x0C],
    [0x04, 0x0B, 0x0A, 0x00, 0x07, 0x02, 0x01, 0x0D, 0x03, 0x06, 0x08, 0x05, 0x09, 0x0C, 0x0F, 0x0E],
    [0x06, 0x0C, 0x07, 0x01, 0x05, 0x0F, 0x0D, 0x08, 0x04, 0x0A, 0x09, 0x0E, 0x00, 0x03, 0x0B, 0x02],
    [0x07, 0x0D, 0x0A, 0x01, 0x00, 0x08, 0x09, 0x0F, 0x0E, 0x04, 0x06, 0x0C, 0x0B, 0x02, 0x05, 0x03],
    [0x05, 0x08, 0x01, 0x0D, 0x0A, 0x03, 0x04, 0x02, 0x0E, 0x0F, 0x0C, 0x07, 0x06, 0x00, 0x09, 0x0B],
    [0x0E, 0x0B, 0x04, 0x0C, 0x06, 0x0D, 0x0F, 0x0A, 0x02, 0x03, 0x08, 0x01, 0x00, 0x07, 0x05, 0x09],
    [0x04, 0x0A, 0x09, 0x02, 0x0D, 0x08, 0x00, 0x0E, 0x06, 0x0B, 0x01, 0x0C, 0x07, 0x0F, 0x05, 0x03],
];

struct Gost40 {
    table: [[u8; 256]; 4],
    subkeys: [u32; 8],
    feedback: [u32; 2],
    byte_offset: usize,
}

impl Gost40 {
    fn new(password: &[u8], modifier: u8, file_time: u32) -> Self {
        let mut table = [[0u8; 256]; 4];
        for i in 0..256 {
            table[0][i] = (GOST_SBOX[0][i >> 4] << 4) | GOST_SBOX[1][i & 0x0F];
            table[1][i] = (GOST_SBOX[2][i >> 4] << 4) | GOST_SBOX[3][i & 0x0F];
            table[2][i] = (GOST_SBOX[4][i >> 4] << 4) | GOST_SBOX[5][i & 0x0F];
            table[3][i] = (GOST_SBOX[6][i >> 4] << 4) | GOST_SBOX[7][i & 0x0F];
        }
        let iv: [u32; 2] = [file_time, modifier as i8 as i32 as u32];
        let mut cipher = Self {
            table,
            subkeys: Self::build_key(password),
            feedback: [0, 0],
            byte_offset: 0,
        };
        cipher.derive_key(&iv);
        cipher.feedback = cipher.encrypt_block(&iv);
        cipher
    }

    fn build_key(password: &[u8]) -> [u32; 8] {
        let mut key_bytes = [0u8; 32];
        if !password.is_empty() {
            let mut pwd_idx = 0usize;
            for round in 0..64 {
                let byte_idx = round % 5;
                key_bytes[byte_idx] = key_bytes[byte_idx].wrapping_add(password[pwd_idx] << (round % 7));
                pwd_idx += 1;
                if pwd_idx >= password.len() {
                    pwd_idx = 0;
                }
            }
        }
        Self::bytes_to_words(&key_bytes)
    }

    fn apply(&self, data: u32) -> u32 {
        let bytes = data.to_le_bytes();
        let s0 = self.table[3][bytes[0] as usize];
        let s1 = self.table[2][bytes[1] as usize];
        let s2 = self.table[1][bytes[2] as usize];
        let s3 = self.table[0][bytes[3] as usize];
        let p1 = ((s3 as u16) << 8) | (s2 as u16);
        let p2 = ((s1 as u16) << 8) | (s0 as u16);
        let hi = (p1 << 11) | (p2 >> (16 - 11));
        let lo = (p2 << 11) | (p1 >> (16 - 11));
        ((hi as u32) << 16) | (lo as u32)
    }

    fn encrypt_block(&self, block: &[u32; 2]) -> [u32; 2] {
        let (mut left, mut right) = (block[0], block[1]);
        for _ in 0..3 {
            for i in 0..8 {
                let round_output = self.apply(left.wrapping_add(self.subkeys[i]));
                let temp = right ^ round_output;
                right = left;
                left = temp;
            }
        }
        for i in (0..8).rev() {
            let round_output = self.apply(left.wrapping_add(self.subkeys[i]));
            let temp = right ^ round_output;
            right = left;
            left = temp;
        }
        [right, left]
    }

    fn words_bytes(words: &[u32; 2]) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&words[0].to_le_bytes());
        out[4..8].copy_from_slice(&words[1].to_le_bytes());
        out
    }

    fn bytes_words(bytes: &[u8]) -> [u32; 2] {
        [
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        ]
    }

    fn derive_key(&mut self, iv: &[u32; 2]) {
        let mut work: [u8; 32] = {
            let mut b = [0u8; 32];
            for (i, word) in self.subkeys.iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            b
        };
        let saved = self.subkeys;
        self.subkeys = [3, 10, 6, 12, 5, 9, 0, 7];
        self.feedback = self.encrypt_block(iv);
        self.subkeys = saved;
        for _ in 0..2048 {
            self.cfb_encrypt(&mut work);
        }
        self.subkeys = Self::bytes_to_words(&work);
    }

    fn cfb_encrypt(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(8) {
            self.feedback = self.encrypt_block(&self.feedback);
            let mut fb_bytes = Self::words_bytes(&self.feedback);
            for (byte, fb) in chunk.iter_mut().zip(fb_bytes.iter_mut()) {
                *byte ^= *fb;
                *fb = *byte;
            }
            self.feedback = Self::bytes_words(&fb_bytes);
        }
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.byte_offset == 0 {
                self.feedback = self.encrypt_block(&self.feedback);
            }
            let mut fb_bytes = Self::words_bytes(&self.feedback);
            let ciphertext = *byte;
            *byte = ciphertext ^ fb_bytes[self.byte_offset];
            fb_bytes[self.byte_offset] = ciphertext;
            self.feedback = Self::bytes_words(&fb_bytes);
            self.byte_offset = (self.byte_offset + 1) % 8;
        }
    }

    fn bytes_to_words(bytes: &[u8; 32]) -> [u32; 8] {
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        }
        words
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    end_bits: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            bit_pos: 0,
            end_bits: data.len() * 8,
        }
    }
    fn get(&mut self, n: usize) -> Option<u32> {
        if self.bit_pos + n > self.end_bits {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self.data[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            v = (v << 1) | bit as u32;
            self.bit_pos += 1;
        }
        Some(v)
    }
    fn peek(&self, n: usize) -> Option<u32> {
        let mut r = BitReader {
            data: self.data,
            bit_pos: self.bit_pos,
            end_bits: self.end_bits,
        };
        r.get(n)
    }
    fn skip(&mut self, n: usize) {
        self.bit_pos += n;
    }
}

struct HuffmanDecoder {
    counts: [usize; 64],
    symbols: Vec<usize>,
    max_len: usize,
    single: Option<usize>,
}

impl HuffmanDecoder {
    fn new(lengths: &[u8]) -> Self {
        let mut counts = [0usize; 64];
        for &l in lengths {
            if (l as usize) < 64 {
                counts[l as usize] += 1;
            }
        }
        counts[0] = 0;
        let mut offsets = [0usize; 64];
        let mut total = 0usize;
        for i in 1..64 {
            offsets[i] = total;
            total += counts[i];
        }
        let mut symbols = vec![0usize; total];
        for (sym, &l) in lengths.iter().enumerate() {
            let l = l as usize;
            if l > 0 && l < 64 {
                symbols[offsets[l]] = sym;
                offsets[l] += 1;
            }
        }
        let max_len = (1..64).rev().find(|&i| counts[i] > 0).unwrap_or(1);
        Self {
            counts,
            symbols,
            max_len,
            single: None,
        }
    }

    fn single(code: usize) -> Self {
        Self {
            counts: [0usize; 64],
            symbols: Vec::new(),
            max_len: 1,
            single: Some(code),
        }
    }

    fn decode(&self, br: &mut BitReader) -> Option<usize> {
        if let Some(code) = self.single {
            return Some(code);
        }
        let mut code = 0i64;
        let mut first = 0i64;
        let mut index = 0i64;
        for len in 1..=self.max_len {
            code = (code << 1) | br.get(1)? as i64;
            let count = self.counts[len] as i64;
            if code - first < count {
                let i = (index + (code - first)) as usize;
                return self.symbols.get(i).copied();
            }
            index += count;
            first = (first + count) << 1;
        }
        None
    }
}

// 단계형 가변 길이 값을 읽는다.
fn arj_decode_val(br: &mut BitReader, from: u32, to: u32) -> Result<u32> {
    let mut res: u32 = 0;
    let mut add: u32 = 0;
    let mut exp: u32 = 1 << from;
    let mut bit = from;
    while bit < to {
        res = br
            .get(1)
            .ok_or_else(|| Error::corrupted("arj: truncated fastest stream"))?;
        if res == 0 {
            break;
        }
        add += exp;
        exp <<= 1;
        bit += 1;
    }
    if bit != 0 {
        res = br
            .get(bit as usize)
            .ok_or_else(|| Error::corrupted("arj: truncated fastest stream"))?;
    }
    Ok(res + add)
}

// 가장 빠른 방식의 단순 LZ 흐름을 푼다.
fn decode_fastest(data: &[u8], out_size: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    while out.len() < out_size {
        let len = arj_decode_val(&mut br, 0, 7)? as usize;
        if len == 0 {
            let b = br
                .get(8)
                .ok_or_else(|| Error::corrupted("arj: truncated fastest stream"))? as u8;
            out.push(b);
        } else {
            let rep_count = len + 2;
            let back_ptr = arj_decode_val(&mut br, 9, 13)? as usize;
            if back_ptr >= out.len() {
                return Err(Error::corrupted("arj: fastest back pointer out of range"));
            }
            if rep_count > out_size - out.len() {
                return Err(Error::corrupted("arj: fastest match exceeds output size"));
            }
            let start = out.len() - 1 - back_ptr;
            for i in 0..rep_count {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
    Ok(out)
}

const ARJ_NUM_COMMANDS: usize = 510;
const ARJ_NUM_TEMP: usize = 31;
const ARJ_HISTORY_BITS: u32 = 17;
const ARJ_OFFSET_BITS: u32 = 5;

fn arj_get(br: &mut BitReader, n: usize, what: &'static str) -> Result<u32> {
    br.get(n)
        .ok_or_else(|| Error::corrupted(what))
}

fn arj_read_code_length(br: &mut BitReader) -> Result<u8> {
    let mut len = arj_get(br, 3, "arj: truncated code length")? as u8;
    if len == 7 {
        while arj_get(br, 1, "arj: truncated code length")? != 0 {
            len = len
                .checked_add(1)
                .ok_or_else(|| Error::corrupted("arj: code length overflow"))?;
        }
    }
    Ok(len)
}

fn arj_read_code_skip(br: &mut BitReader, range: u16) -> Result<usize> {
    match range {
        0 => Ok(1),
        1 => Ok(arj_get(br, 4, "arj: truncated skip")? as usize + 3),
        _ => Ok(arj_get(br, 9, "arj: truncated skip")? as usize + 20),
    }
}

fn arj_read_temp_tree(br: &mut BitReader) -> Result<HuffmanDecoder> {
    let num_codes = (arj_get(br, 5, "arj: truncated temp tree")? & 31) as usize;
    if num_codes == 0 {
        let code = arj_get(br, 5, "arj: truncated temp tree")? as usize;
        return Ok(HuffmanDecoder::single(code));
    }
    let mut lengths = [0u8; ARJ_NUM_TEMP];
    for slot in lengths.iter_mut().take(3.min(num_codes)) {
        *slot = arj_read_code_length(br)?;
    }
    if num_codes >= 3 {
        let skip = arj_get(br, 2, "arj: truncated temp tree")? as usize;
        for slot in lengths.iter_mut().skip(3 + skip).take(num_codes.saturating_sub(3 + skip)) {
            *slot = arj_read_code_length(br)?;
        }
    }
    Ok(HuffmanDecoder::new(&lengths[..num_codes]))
}

fn arj_read_command_tree(br: &mut BitReader, temp: &HuffmanDecoder) -> Result<HuffmanDecoder> {
    let num_codes = arj_get(br, 9, "arj: truncated command tree")? as usize;
    if num_codes == 0 {
        let code = arj_get(br, 9, "arj: truncated command tree")? as usize;
        if code >= ARJ_NUM_COMMANDS {
            return Err(Error::corrupted("arj: command code out of range"));
        }
        return Ok(HuffmanDecoder::single(code));
    }
    if num_codes > ARJ_NUM_COMMANDS {
        return Err(Error::corrupted("arj: command table overflow"));
    }
    let mut lengths = [0u8; ARJ_NUM_COMMANDS];
    let mut index = 0usize;
    'outer: while index < num_codes {
        for n in 0..(num_codes - index) {
            let sym = temp
                .decode(br)
                .ok_or_else(|| Error::corrupted("arj: bad command tree symbol"))?;
            if sym <= 2 {
                let skip_count = arj_read_code_skip(br, sym as u16)?;
                index += n + skip_count;
                continue 'outer;
            }
            lengths[index + n] = (sym - 2) as u8;
        }
        break;
    }
    Ok(HuffmanDecoder::new(&lengths[..num_codes]))
}

fn arj_read_offset_tree(br: &mut BitReader) -> Result<HuffmanDecoder> {
    let num_codes = arj_get(br, ARJ_OFFSET_BITS as usize, "arj: truncated offset tree")? as usize;
    if num_codes == 0 {
        let code = arj_get(br, ARJ_OFFSET_BITS as usize, "arj: truncated offset tree")? as usize;
        if code >= ARJ_HISTORY_BITS as usize {
            return Err(Error::corrupted("arj: offset code out of range"));
        }
        return Ok(HuffmanDecoder::single(code));
    }
    if num_codes > ARJ_HISTORY_BITS as usize {
        return Err(Error::corrupted("arj: offset table overflow"));
    }
    let mut lengths = [0u8; ARJ_HISTORY_BITS as usize];
    for slot in lengths.iter_mut().take(num_codes) {
        *slot = arj_read_code_length(br)?;
    }
    Ok(HuffmanDecoder::new(&lengths[..num_codes]))
}

fn arj_read_offset(br: &mut BitReader, offset_tree: &HuffmanDecoder) -> Result<usize> {
    let bits = offset_tree
        .decode(br)
        .ok_or_else(|| Error::corrupted("arj: bad offset symbol"))?;
    if bits <= 1 {
        Ok(bits)
    } else {
        let res = arj_get(br, bits - 1, "arj: truncated offset")? as usize;
        Ok(res | (1usize << (bits - 1)))
    }
}

// ARJ 방식 1부터 3의 LHA v2 코더를 푼다.
fn decode_arj_coder(data: &[u8], out_size: usize, _method: u8) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    // 사전은 공백으로 채운 링 버퍼이다.
    let ring_size: usize = 1 << (ARJ_HISTORY_BITS - 1);
    let mut ring = vec![b' '; ring_size];
    let mut cursor: usize = 0;
    let mut remaining_commands: usize = 0;
    let mut command_tree: Option<HuffmanDecoder> = None;
    let mut offset_tree: Option<HuffmanDecoder> = None;

    while out.len() < out_size {
        if remaining_commands == 0 {
            remaining_commands = arj_get(&mut br, 16, "arj: truncated block")? as usize;
            let temp_tree = arj_read_temp_tree(&mut br)?;
            command_tree = Some(arj_read_command_tree(&mut br, &temp_tree)?);
            offset_tree = Some(arj_read_offset_tree(&mut br)?);
            if remaining_commands == 0 {
                continue;
            }
        }
        remaining_commands -= 1;
        let code = command_tree
            .as_ref()
            .unwrap()
            .decode(&mut br)
            .ok_or_else(|| Error::corrupted("arj: bad command"))?;
        if code < 256 {
            let b = code as u8;
            ring[cursor] = b;
            cursor = (cursor + 1) & (ring_size - 1);
            out.push(b);
        } else {
            let offset = arj_read_offset(&mut br, offset_tree.as_ref().unwrap())?;
            let count = code - 256 + 3;
            if count > out_size - out.len() {
                return Err(Error::corrupted("arj: match exceeds output size"));
            }
            let mut src = cursor.wrapping_sub(offset + 1) & (ring_size - 1);
            for _ in 0..count {
                let b = ring[src];
                ring[cursor] = b;
                cursor = (cursor + 1) & (ring_size - 1);
                src = (src + 1) & (ring_size - 1);
                out.push(b);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_real_stored_arj() {
        // 실제 ARJ 도구로 만든 저장 방식 파일을 읽습니다.
        let bytes = include_bytes!("../../tests/fixtures/stored.arj");
        let mut reader = ArjReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "LICENSE");
        assert_eq!(meta.size, 11357);
        let data = reader.read_to_end().unwrap();
        assert_eq!(crate::util::crc32(&data), 0x7B5D04BC);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn reads_real_method4_arj() {
        // 가장 빠른 압축 방식으로 만든 실제 ARJ 파일을 읽습니다.
        let bytes = include_bytes!("../../tests/fixtures/method4.arj");
        let mut reader = ArjReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "LICENSE");
        assert_eq!(meta.size, 11357);
        let data = reader.read_to_end().unwrap();
        assert_eq!(crate::util::crc32(&data), 0x7B5D04BC);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn reads_real_method123_arj() {
        // 방식 1부터 3으로 만든 실제 ARJ 파일의 LICENSE를 풉니다.
        let expected = include_bytes!("../../tests/fixtures/arj_expected_license.txt");
        for fixture in ["method1.arj", "method2.arj", "method3.arj"] {
            let bytes: &[u8] = match fixture {
                "method1.arj" => include_bytes!("../../tests/fixtures/method1.arj"),
                "method2.arj" => include_bytes!("../../tests/fixtures/method2.arj"),
                _ => include_bytes!("../../tests/fixtures/method3.arj"),
            };
            let mut reader = ArjReader::new(Cursor::new(bytes)).unwrap();
            let meta = reader.next_entry().unwrap().unwrap();
            assert_eq!(meta.name, "LICENSE", "{fixture}");
            assert_eq!(meta.size, expected.len() as u64, "{fixture}");
            let data = reader.read_to_end().unwrap();
            assert_eq!(data.as_slice(), expected.as_slice(), "{fixture}");
            assert_eq!(crate::util::crc32(&data), 0x7B5D04BC, "{fixture}");
        }
    }

    #[test]
    fn reads_encrypted_arj_fixtures() {
        // 실제 garble와 GOST40 방식으로 암호화한 ARJ를 풉니다. 비밀번호는 secret이다.
        let expected = include_bytes!("../../tests/fixtures/arj_expected_license.txt");
        for fixture in ["arj_garble.arj", "arj_gost40.arj"] {
            let bytes: &[u8] = match fixture {
                "arj_garble.arj" => include_bytes!("../../tests/fixtures/arj_garble.arj"),
                _ => include_bytes!("../../tests/fixtures/arj_gost40.arj"),
            };
            let mut reader =
                ArjReader::new(Cursor::new(bytes)).unwrap().with_password("secret");
            let meta = reader.next_entry().unwrap().unwrap();
            assert_eq!(meta.name, "LICENSE", "{fixture}");
            let data = reader.read_to_end().unwrap();
            assert_eq!(data.as_slice(), expected.as_slice(), "{fixture}");
            assert_eq!(crate::util::crc32(&data), 0x7B5D04BC, "{fixture}");
            // 비밀번호가 없으면 명시적 오류가 납니다.
            let mut bare = ArjReader::new(Cursor::new(bytes)).unwrap();
            assert!(
                matches!(bare.next_entry(), Err(Error::PasswordRequired)),
                "{fixture} without password"
            );
            // 틀린 비밀번호는 CRC 불일치로 드러납니다.
            let mut wrong =
                ArjReader::new(Cursor::new(bytes)).unwrap().with_password("wrong");
            assert!(
                matches!(wrong.next_entry(), Err(Error::PasswordIncorrect)),
                "{fixture} with wrong password"
            );
        }
    }

    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 ARJ를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Arj)).unwrap();
        writer.add_data("dir/hello.txt", b"hello arj world").unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = ArjReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "dir/hello.txt");
        assert_eq!(reader.read_to_end().unwrap(), b"hello arj world");
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "empty.bin");
        assert_eq!(reader.read_to_end().unwrap(), b"");
        assert!(reader.next_entry().unwrap().is_none());
    }
}
