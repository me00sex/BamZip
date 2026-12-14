//! RAR archive reader.
//!
//! This module implements a read-only parser for RAR5 archives.  Stored
//! (method 0) entries are returned verbatim and LZSS-compressed entries
//! (methods 1-5) are decompressed.  Solid compressed and encrypted
//! entries are reported with an explicit unsupported error.  RAR4
//! archives are parsed for their headers: stored entries are read
//! verbatim and compressed entries fail with an explicit error.

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use crate::codec::CompressionMethod;
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

/// RAR5 signature.
pub const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

/// RAR4 signature.
pub const RAR4_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
/// RAR 1.3 signature.
pub const RAR13_SIGNATURE: [u8; 4] = [0x52, 0x45, 0x7E, 0x5E];

/// RAR5 archive reader.
pub struct RarReader<R: Read + Seek> {
    inner: R,
    current: Option<RarEntryState>,
    meta: ArchiveMetadata,
    // 솔리드 항목에 이어서 쓰는 LZ 디코더 상태이다.
    lz_state: Option<Rar5LzDecoder>,
    // 암호화 자료를 풀 비밀번호이다.
    password: Option<Vec<u8>>,
    // 헤더 암호화 키이다.
    header_keys: Option<Rar5Keys>,
    // 헤더가 암호화돼 있는지 여부이다.
    header_encrypted: bool,
}

struct RarEntryState {
    /// Bytes left to hand out.
    remaining: u64,
    /// Decoded entry bytes.
    reader: Box<dyn Read + Send>,
    /// Deferred decode failure reported on first read.
    failure: Option<Error>,
}

impl<R: Read + Seek> RarReader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Self::new_with_password(inner, None)
    }

    pub fn new_with_password(mut inner: R, password: Option<&[u8]>) -> Result<Self> {
        let mut sig = [0u8; 8];
        inner.read_exact(&mut sig)?;
        if sig == RAR5_SIGNATURE {
            // RAR5만 파싱하므로 서명 검사는 여기서 끝냅니다.
        } else if sig[..7] == RAR4_SIGNATURE {
            // RAR4 블록 구조는 다루지 않으므로 명시적으로 거부합니다.
            return Err(Error::unsupported_format("rar: RAR4 not supported"));
        } else {
            return Err(Error::invalid_header("rar: bad signature"));
        }
        Ok(Self {
            inner,
            current: None,
            meta: ArchiveMetadata {
                format: Format::Rar,
                ..Default::default()
            },
            lz_state: None,
            password: password.map(|p| p.to_vec()),
            header_keys: None,
            header_encrypted: false,
        })
    }

    /// 슬라이스에서 vint 하나를 읽고 위치를 전진시킵니다.
    fn read_vint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = *bytes
                .get(*pos)
                .ok_or_else(|| Error::corrupted("rar: eof in vint"))?;
            *pos += 1;
            result |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(Error::invalid_header("rar: vint too long"))
    }

    /// 슬라이스에서 고정 크기 리틀엔디언 u32 하나를 읽습니다.
    fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
        let slice = bytes
            .get(*pos..*pos + 4)
            .ok_or_else(|| Error::corrupted("rar: truncated header field"))?;
        *pos += 4;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    }
}

// RAR5 키 묶음이다.
#[derive(Clone, Copy)]
struct Rar5Keys {
    // 자료 암호화 키이다.
    key: [u8; 32],
    // CRC 검증용 해시 키이다.
    hash_key: [u8; 32],
    // 비밀번호 확인 값이다.
    check: [u8; 8],
}

// HMAC-SHA256 결과를 돌려준다.
fn rar5_hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    crate::crypto::hmac_sha256(key, msg)
}

// RAR5 키를 유도한다.
fn rar5_derive_keys(password: &[u8], salt: &[u8; 16], kdf_count_log: u8) -> Result<Rar5Keys> {
    if kdf_count_log > 24 {
        return Err(Error::corrupted("rar: kdf count too large"));
    }
    // 비밀번호를 최대 128자로 제한한다.
    let password: &[u8] = match std::str::from_utf8(password) {
        Ok(text) => match text.char_indices().nth(128) {
            Some((byte_offset, _)) => &password[..byte_offset],
            None => password,
        },
        Err(_) => &password[..password.len().min(128)],
    };
    let mut initial: Vec<u8> = Vec::with_capacity(20);
    initial.extend_from_slice(salt);
    initial.extend_from_slice(&1u32.to_be_bytes());
    let mut u = rar5_hmac_sha256(password, &initial);
    let mut acc = u;
    let mut iterations: u32 = (1u32 << kdf_count_log).saturating_sub(1);
    let mut taps = [[0u8; 32]; 3];
    for (tap_idx, tap) in taps.iter_mut().enumerate() {
        for _ in 0..iterations {
            u = rar5_hmac_sha256(password, &u);
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        *tap = acc;
        iterations = 16;
        let _ = tap_idx;
    }
    let mut check = [0u8; 8];
    let words: Vec<u32> = taps[2]
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    for i in 0..8 {
        let word = words[i / 4] ^ words[i / 4 + 2] ^ words[i / 4 + 4] ^ words[i / 4 + 6];
        check[i] = word.to_be_bytes()[i % 4];
    }
    Ok(Rar5Keys { key: taps[0], hash_key: taps[1], check })
}

// 저장된 비밀번호 확인 기록과 맞는지 본다.
fn rar5_check_password(keys: &Rar5Keys, stored: &[u8; 12]) -> bool {
    if stored[..8] == [0u8; 8] {
        return true;
    }
    let digest = crate::crypto::sha256(&stored[..8]);
    digest[..4] == stored[8..12] && keys.check == stored[..8]
}

// 암호화된 CRC를 계산한다.
fn rar5_mac_crc32(hash_key: &[u8; 32], crc: u32) -> u32 {
    let digest = rar5_hmac_sha256(hash_key, &crc.to_le_bytes());
    let mut folded: u32 = 0;
    for chunk in digest.chunks_exact(4) {
        folded ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    folded
}

// AES-256-CBC로 복호화한다.
fn rar5_aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() % 16 != 0 {
        return Err(Error::corrupted("rar: encrypted data is not block aligned"));
    }
    let cipher = crate::crypto::Aes::new(key).map_err(|e| Error::codec("aes", e))?;
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = block[i] ^ prev[i];
        }
        prev.copy_from_slice(chunk);
        out.extend_from_slice(&plain);
    }
    Ok(out)
}

// 파일 암호화 기록이다.
#[derive(Clone)]
struct FileEncryption {
    kdf_count: u8,
    salt: [u8; 16],
    iv: [u8; 16],
    check: Option<[u8; 12]>,
}

impl<R: Read + Seek> RarReader<R> {
    // 헤더 레코드 하나를 평문 헤더 바이트와 데이터 시작 위치로 읽는다.
    fn read_next_header_record(&mut self) -> Result<Option<(Vec<u8>, u64)>> {
        if self.header_encrypted {
            let keys = self.header_keys.as_ref().ok_or_else(|| Error::corrupted("rar: missing header keys"))?;
            let key = keys.key;
            let mut iv = [0u8; 16];
            match self.inner.read_exact(&mut iv) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(Error::from(e)),
            }
            // 첫 블록을 풀어 크기 vint를 알아낸다.
            let mut first_cipher = [0u8; 16];
            self.inner.read_exact(&mut first_cipher)?;
            let first_plain = rar5_aes256_cbc_decrypt(&key, &iv, &first_cipher)?;
            let mut pos = 4usize;
            let mut header_size: u64 = 0;
            let mut shift = 0u32;
            let mut size_len = 0usize;
            loop {
                if pos >= first_plain.len() {
                    // vint가 블록을 넘는 경우는 드물지만 길게 읽어 처리한다.
                    let mut more_cipher = [0u8; 16];
                    self.inner.read_exact(&mut more_cipher)?;
                    let prev = first_cipher;
                    let block_plain = rar5_aes256_cbc_decrypt(&key, &prev, &more_cipher)?;
                    // 이 경로는 길어질 수 있어 전체를 다시 읽는 방식으로 못 바꾼다.
                    // 실제로는 vint가 첫 블록 안에 끝나므로 닿지 않는다.
                    let _ = block_plain;
                    return Err(Error::corrupted("rar: header size spans blocks"));
                }
                let b = first_plain[pos];
                pos += 1;
                size_len += 1;
                header_size |= ((b & 0x7F) as u64) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
                if size_len >= 10 {
                    return Err(Error::corrupted("rar: bad header size"));
                }
            }
            if header_size == 0 || header_size > 2 * 1024 * 1024 {
                return Err(Error::corrupted("rar: bad header size"));
            }
            let plain_len = 4 + size_len + header_size as usize;
            let cipher_len = (plain_len + 15) & !15;
            let already = 16usize;
            let mut cipher = first_cipher.to_vec();
            if cipher_len > already {
                let mut rest = vec![0u8; cipher_len - already];
                self.inner.read_exact(&mut rest)?;
                cipher.extend_from_slice(&rest);
            }
            let plain = rar5_aes256_cbc_decrypt(&key, &iv, &cipher)?;
            let expected_crc = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
            if crate::util::crc32(&plain[4..plain_len]) != expected_crc {
                return Err(Error::invalid_header("rar: header crc mismatch"));
            }
            let header_end = self.inner.stream_position()?;
            let header = plain[4 + size_len..plain_len].to_vec();
            return Ok(Some((header, header_end)));
        }
        // 평문 헤더이다.
        let block_start = self.inner.stream_position()?;
        let mut crc_bytes = [0u8; 4];
        if self.inner.read_exact(&mut crc_bytes).is_err() {
            return Ok(None);
        }
        let expected_crc = u32::from_le_bytes(crc_bytes);
        let mut header_size = 0u64;
        let mut shift = 0u32;
        let mut size_len = 0u64;
        let mut size_done = false;
        let mut size_bytes = Vec::new();
        for _ in 0..10 {
            let mut b = [0u8; 1];
            if self.inner.read(&mut b)? == 0 {
                return Err(Error::corrupted("rar: eof in header size"));
            }
            size_bytes.push(b[0]);
            size_len += 1;
            header_size |= ((b[0] & 0x7F) as u64) << shift;
            if b[0] & 0x80 == 0 {
                size_done = true;
                break;
            }
            shift += 7;
        }
        if !size_done || header_size == 0 || header_size > 2 * 1024 * 1024 {
            return Err(Error::corrupted("rar: bad header size"));
        }
        let mut header = vec![0u8; header_size as usize];
        self.inner.read_exact(&mut header)?;
        let mut crc_input = size_bytes;
        crc_input.extend(&header);
        if crate::util::crc32(&crc_input) != expected_crc {
            return Err(Error::invalid_header("rar: header crc mismatch"));
        }
        let header_end = block_start + 4 + size_len + header_size;
        Ok(Some((header, header_end)))
    }
}

impl<R: Read + Seek> FormatReader for RarReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        loop {
            let Some((header, header_end)) = self.read_next_header_record()? else {
                return Ok(None);
            };

            // 일반 블록 필드를 순서대로 읽습니다.
            let mut pos = 0usize;
            let block_type = Self::read_vint(&header, &mut pos)?;
            let header_flags = Self::read_vint(&header, &mut pos)?;
            if header_flags & 0x0001 != 0 {
                // 확장 영역 크기는 뒤쪽 레코드 파싱에서 위치로 계산합니다.
                let _extra_size = Self::read_vint(&header, &mut pos)?;
            }
            let data_size = if header_flags & 0x0002 != 0 {
                Self::read_vint(&header, &mut pos)?
            } else {
                0
            };

            match block_type {
                1 => {
                    // 메인 헤더는 보관 필드를 읽고 데이터 영역을 건너뜁니다.
                    let archive_flags = Self::read_vint(&header, &mut pos)?;
                    if archive_flags & 0x0002 != 0 {
                        let _volume_number = Self::read_vint(&header, &mut pos)?;
                    }
                    self.inner.seek(SeekFrom::Start(header_end + data_size))?;
                    continue;
                }
                4 => {
                    // 헤더 암호화 서비스 헤더이다. 키를 유도해 이후 헤더를 복호화한다.
                    if self.header_encrypted {
                        return Err(Error::corrupted("rar: nested encrypted header"));
                    }
                    let version = Self::read_vint(&header, &mut pos)?;
                    let enc_flags = Self::read_vint(&header, &mut pos)?;
                    if version != 0 {
                        return Err(Error::unsupported_format("rar: unknown header encryption version"));
                    }
                    let password = self
                        .password
                        .clone()
                        .ok_or(Error::PasswordRequired)?;
                    if pos + 17 > header.len() {
                        return Err(Error::corrupted("rar: short encrypted header record"));
                    }
                    let kdf_count = header[pos];
                    pos += 1;
                    let salt: [u8; 16] = header[pos..pos + 16].try_into().unwrap();
                    pos += 16;
                    let check = if enc_flags & 0x0001 != 0 {
                        if pos + 12 > header.len() {
                            return Err(Error::corrupted("rar: short password check"));
                        }
                        let c: [u8; 12] = header[pos..pos + 12].try_into().unwrap();
                        Some(c)
                    } else {
                        None
                    };
                    let keys = rar5_derive_keys(&password, &salt, kdf_count)?;
                    if let Some(c) = &check {
                        if !rar5_check_password(&keys, c) {
                            return Err(Error::PasswordIncorrect);
                        }
                    }
                    self.header_keys = Some(keys);
                    self.header_encrypted = true;
                    self.inner.seek(SeekFrom::Start(header_end + data_size))?;
                    continue;
                }
                5 => return Ok(None),
                2 | 3 => {
                    if block_type == 3 {
                        // 서비스 헤더는 건너뜁니다.
                        self.inner.seek(SeekFrom::Start(header_end + data_size))?;
                        continue;
                    }

                    // 파일 헤더의 고유 필드를 규격 순서대로 읽습니다.
                    let file_flags = Self::read_vint(&header, &mut pos)?;
                    let unpacked_size = Self::read_vint(&header, &mut pos)?;
                    let attributes = Self::read_vint(&header, &mut pos)?;
                    let mtime = if file_flags & 0x0002 != 0 {
                        Self::read_u32(&header, &mut pos)?
                    } else {
                        0
                    };
                    let data_crc = if file_flags & 0x0004 != 0 {
                        Self::read_u32(&header, &mut pos)?
                    } else {
                        0
                    };
                    let compression_info = Self::read_vint(&header, &mut pos)?;
                    let method = ((compression_info >> 7) & 0b111) as u32;
                    // 솔리드 압축은 이전 항목 사전을 이어받아야 해서 따로 표시합니다.
                    let solid = compression_info & 0x0040 != 0;
                    let host_os = Self::read_vint(&header, &mut pos)?;
                    let name_len = Self::read_vint(&header, &mut pos)? as usize;
                    let name_end = pos
                        .checked_add(name_len)
                        .ok_or_else(|| Error::corrupted("rar: name overflow"))?;
                    let name_slice = header
                        .get(pos..name_end)
                        .ok_or_else(|| Error::corrupted("rar: truncated name"))?;
                    let name = String::from_utf8_lossy(name_slice).into_owned();
                    pos += name_len;

                    // 남은 확장 레코드에서 암호화 기록을 찾습니다.
                    let mut encrypted = false;
                    let mut file_encryption: Option<FileEncryption> = None;
                    while pos < header.len() {
                        let record_size = Self::read_vint(&header, &mut pos)? as usize;
                        let type_start = pos;
                        let record_type = Self::read_vint(&header, &mut pos)?;
                        if record_type == 0x01 {
                            encrypted = true;
                            let mut ep = pos;
                            let _ver = Self::read_vint(&header, &mut ep)?;
                            let eflags = Self::read_vint(&header, &mut ep)?;
                            if ep + 33 <= type_start + record_size && ep + 33 <= header.len() {
                                let kdf_count = header[ep];
                                let salt: [u8; 16] = header[ep + 1..ep + 17].try_into().unwrap();
                                let iv: [u8; 16] = header[ep + 17..ep + 33].try_into().unwrap();
                                let mut p2 = ep + 33;
                                let check = if eflags & 0x0001 != 0 && p2 + 12 <= type_start + record_size {
                                    let c: [u8; 12] = header[p2..p2 + 12].try_into().unwrap();
                                    p2 += 12;
                                    Some(c)
                                } else {
                                    None
                                };
                                let _ = p2;
                                file_encryption = Some(FileEncryption {
                                    kdf_count,
                                    salt,
                                    iv,
                                    check,
                                });
                            }
                        }
                        let record_end = type_start
                            .checked_add(record_size)
                            .ok_or_else(|| Error::corrupted("rar: bad extra record"))?;
                        if record_end > header.len() || record_end < pos {
                            return Err(Error::corrupted("rar: bad extra record"));
                        }
                        pos = record_end;
                    }

                    let is_dir = file_flags & 0x0001 != 0;
                    let permissions = if host_os == 1 && attributes & 0o7777 != 0 {
                        // Unix 호스트에서는 속성 하위 비트를 모드로 봅니다.
                        crate::metadata::Permissions::new((attributes & 0o7777) as u32)
                    } else if is_dir {
                        crate::metadata::Permissions::directory(0o755)
                    } else {
                        crate::metadata::Permissions::regular(0o644)
                    };
                    let meta = EntryMetadata {
                        name,
                        kind: if is_dir {
                            crate::entry::EntryKind::Directory
                        } else {
                            crate::entry::EntryKind::File
                        },
                        size: unpacked_size,
                        compressed_size: data_size,
                        crc32: data_crc,
                        times: crate::metadata::FileTimes {
                            mtime: mtime as i64,
                            atime: 0,
                            ctime: 0,
                        },
                        permissions,
                        // RAR5 방식 1부터 5는 ZIP 방식과 일대일 대응이 없습니다.
                        method: if method == 0 {
                            CompressionMethod::Store
                        } else {
                            CompressionMethod::Deflate
                        },
                        encryption: if encrypted {
                            crate::encryption::EncryptionMethod::Aes256
                        } else {
                            crate::encryption::EncryptionMethod::None
                        },
                        ..Default::default()
                    };

                    // 저장 방식과 압축 방식을 실제로 읽고 나머지는 명시적 오류로 둡니다.
                    self.inner.seek(SeekFrom::Start(header_end))?;
                    let (reader, remaining, failure): (Box<dyn Read + Send>, u64, Option<Error>) =
                        if is_dir {
                            self.inner.seek(SeekFrom::Start(header_end + data_size))?;
                            (Box::new(Cursor::new(Vec::new())), 0, None)
                        } else {
                            // 패킹된 자료를 읽는다.
                            let mut packed = vec![0u8; data_size as usize];
                            self.inner.read_exact(&mut packed)?;
                            // 암호화돼 있으면 푼다.
                            let mut failure: Option<Error> = None;
                            let mut mac_key: Option<[u8; 32]> = None;
                            if let Some(enc) = &file_encryption {
                                match &self.password {
                                    None => {
                                        failure = Some(Error::PasswordRequired);
                                    }
                                    Some(password) => {
                                        match rar5_derive_keys(password, &enc.salt, enc.kdf_count) {
                                            Err(e) => failure = Some(e),
                                            Ok(keys) => {
                                                let check_ok = match &enc.check {
                                                    None => true,
                                                    Some(c) => rar5_check_password(&keys, c),
                                                };
                                                if !check_ok {
                                                    failure = Some(Error::PasswordIncorrect);
                                                } else {
                                                    mac_key = Some(keys.hash_key);
                                                    match rar5_aes256_cbc_decrypt(&keys.key, &enc.iv, &packed) {
                                                        Ok(decrypted) => packed = decrypted,
                                                        Err(e) => failure = Some(e),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(e) = failure {
                                (Box::new(Cursor::new(Vec::new())), unpacked_size, Some(e))
                            } else if method == 0 {
                                // 저장 방식 본문은 다음 솔리드 항목의 사전이 된다.
                                self.lz_state = Some(Rar5LzDecoder::from_history(&packed));
                                let remaining = if file_flags & 0x0008 != 0 {
                                    packed.len() as u64
                                } else {
                                    unpacked_size
                                };
                                (Box::new(Cursor::new(packed)), remaining, None)
                            } else {
                                let expected = if file_flags & 0x0008 != 0 {
                                    None
                                } else {
                                    Some(unpacked_size)
                                };
                                // 솔리드 항목은 이전 디코더 상태를 이어받고,
                                // 비솔리드 항목은 새로 시작하되 그 상태가 다음 솔리드에 이어진다.
                                let mut decoder = if solid {
                                    self.lz_state.take().unwrap_or_default()
                                } else {
                                    Rar5LzDecoder::new()
                                };
                                let extra_dist = compression_info & 0x3F == 1;
                                let result = decoder.decode(&packed, expected, extra_dist);
                                self.lz_state = Some(decoder);
                                match result {
                                    Ok(decoded) => {
                                        let plain_crc = crate::util::crc32(&decoded);
                                        let crc_ok = if file_flags & 0x0004 == 0 {
                                            true
                                        } else if plain_crc == data_crc {
                                            true
                                        } else if let Some(hash_key) = &mac_key {
                                            rar5_mac_crc32(hash_key, plain_crc) == data_crc
                                        } else {
                                            false
                                        };
                                        if !crc_ok {
                                            (
                                                Box::new(Cursor::new(Vec::new())),
                                                unpacked_size,
                                                Some(Error::corrupted("rar: data crc mismatch")),
                                            )
                                        } else {
                                            let remaining = decoded.len() as u64;
                                            (Box::new(Cursor::new(decoded)), remaining, None)
                                        }
                                    }
                                    Err(e) => {
                                        (Box::new(Cursor::new(Vec::new())), unpacked_size, Some(e))
                                    }
                                }
                            }
                        };
                    self.current = Some(RarEntryState {
                        remaining,
                        reader,
                        failure,
                    });
                    self.meta.entry_count += 1;
                    self.meta.total_size = self.meta.total_size.saturating_add(unpacked_size);
                    self.meta.compressed_size = self.meta.compressed_size.saturating_add(data_size);
                    return Ok(Some(meta));
                }
                _ => {
                    // 알 수 없는 블록은 헤더와 데이터를 통째로 건너뜁니다.
                    self.inner.seek(SeekFrom::Start(header_end + data_size))?;
                    continue;
                }
            }
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let s = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current rar entry"))?;
        // 디코딩 실패는 첫 읽기에서 그대로 돌려줍니다.
        if let Some(e) = s.failure.take() {
            return Err(e);
        }
        if s.remaining == 0 {
            return Ok(0);
        }
        let n = buf.len().min(s.remaining as usize);
        let got = s.reader.read(&mut buf[..n])?;
        s.remaining -= got as u64;
        Ok(got)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let s = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current rar entry"))?;
        if let Some(e) = s.failure.take() {
            return Err(e);
        }
        let mut buf = Vec::new();
        s.reader.read_to_end(&mut buf)?;
        s.remaining = 0;
        Ok(buf)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

// RAR5 압축 해제입니다. 비트 입력은 바이트 안에서 최상위 비트부터 읽습니다.
struct BitReader5<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader5<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    fn byte_pos(&self) -> usize {
        self.bit_pos / 8
    }

    // 다음 비트들을 최상위 비트부터 읽어서 미리 봅니다.
    fn peek_bits(&self, count: u32) -> Result<u32> {
        let mut value = 0u32;
        for i in 0..count {
            let p = self.bit_pos + i as usize;
            let byte = *self.data.get(p / 8).unwrap_or(&0);
            let bit = (byte >> (7 - (p % 8))) & 1;
            value = (value << 1) | bit as u32;
        }
        Ok(value)
    }

    fn consume(&mut self, count: u32) -> Result<()> {
        if self.bit_pos + count as usize > self.data.len() * 8 {
            return Err(Error::corrupted("rar: truncated compressed data"));
        }
        self.bit_pos += count as usize;
        Ok(())
    }

    fn read_bits(&mut self, count: u32) -> Result<u32> {
        let value = self.peek_bits(count)?;
        self.consume(count)?;
        Ok(value)
    }

    fn align_byte(&mut self) -> Result<()> {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            self.consume((8 - rem) as u32)?;
        }
        Ok(())
    }
}

// 정규 허프만 디코딩 테이블입니다.
struct DecodeTable {
    decode_len: [u32; 16],
    decode_pos: [usize; 16],
    decode_num: Vec<u16>,
}

fn make_decode_table(lengths: &[u8]) -> Result<DecodeTable> {
    let size = lengths.len();
    let mut length_count = [0usize; 16];
    for &l in lengths {
        length_count[(l & 0xF) as usize] += 1;
    }
    length_count[0] = 0;
    let mut decode_pos = [0usize; 16];
    let mut decode_len = [0u32; 16];
    let mut upper_limit = 0u32;
    for i in 1..16 {
        upper_limit += length_count[i] as u32;
        decode_len[i] = upper_limit << (16 - i);
        upper_limit *= 2;
        decode_pos[i] = decode_pos[i - 1] + length_count[i - 1];
    }
    let mut decode_num = vec![0u16; size];
    let mut copy_pos = decode_pos;
    for (symbol, &l) in lengths.iter().enumerate() {
        let len = (l & 0xF) as usize;
        if len != 0 {
            let p = copy_pos[len];
            if p >= size {
                return Err(Error::corrupted("rar: bad huffman lengths"));
            }
            decode_num[p] = symbol as u16;
            copy_pos[len] += 1;
        }
    }
    Ok(DecodeTable {
        decode_len,
        decode_pos,
        decode_num,
    })
}

fn decode_number(br: &mut BitReader5, table: &DecodeTable) -> Result<u32> {
    // 16비트 왼쪽 정렬 필드를 보고 실제 코드 길이를 찾습니다.
    let bit_field = br.peek_bits(16)? & 0xFFFE;
    let mut bits = 15usize;
    for i in 1..15 {
        if bit_field < table.decode_len[i] {
            bits = i;
            break;
        }
    }
    br.consume(bits as u32)?;
    let dist = ((bit_field - table.decode_len[bits - 1]) >> (16 - bits)) as usize;
    let pos = table.decode_pos[bits] + dist;
    if pos >= table.decode_num.len() {
        return Err(Error::corrupted("rar: huffman decode out of range"));
    }
    Ok(table.decode_num[pos] as u32)
}

// 블록 하나에서 쓰는 네 개의 디코딩 테이블입니다.
struct BlockTables {
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,
}

fn read_tables(br: &mut BitReader5, extra_dist: bool) -> Result<BlockTables> {
    // 코드 길이용 작은 알파벳의 길이를 먼저 읽습니다.
    const BC: usize = 20;
    let mut bit_length = [0u8; BC];
    let mut i = 0usize;
    while i < BC {
        let length = br.read_bits(4)? as u8;
        if length == 15 {
            let zero_count = br.read_bits(4)? as usize;
            if zero_count == 0 {
                bit_length[i] = 15;
                i += 1;
            } else {
                let mut remaining = zero_count + 2;
                while remaining > 0 && i < BC {
                    bit_length[i] = 0;
                    i += 1;
                    remaining -= 1;
                }
            }
        } else {
            bit_length[i] = length;
            i += 1;
        }
    }
    let bd = make_decode_table(&bit_length)?;

    // 본 테이블 길이들을 작은 테이블로 풀어서 채웁니다.
    let table_size = if extra_dist {
        306 + 80 + 44 + 16
    } else {
        306 + 64 + 44 + 16
    };
    let mut table = vec![0u8; table_size];
    let mut idx = 0usize;
    while idx < table_size {
        let number = decode_number(br, &bd)?;
        if number < 16 {
            table[idx] = number as u8;
            idx += 1;
        } else if number < 18 {
            // 앞 길이를 반복합니다.
            let mut count = if number == 16 {
                br.read_bits(3)? as usize + 3
            } else {
                br.read_bits(7)? as usize + 11
            };
            if idx == 0 {
                return Err(Error::corrupted("rar: repeat with no previous length"));
            }
            while count > 0 && idx < table_size {
                table[idx] = table[idx - 1];
                idx += 1;
                count -= 1;
            }
        } else {
            // 0 길이를 반복합니다.
            let mut count = if number == 18 {
                br.read_bits(3)? as usize + 3
            } else {
                br.read_bits(7)? as usize + 11
            };
            while count > 0 && idx < table_size {
                table[idx] = 0;
                idx += 1;
                count -= 1;
            }
        }
    }

    let dcodes = if extra_dist { 80 } else { 64 };
    Ok(BlockTables {
        ld: make_decode_table(&table[0..306])?,
        dd: make_decode_table(&table[306..306 + dcodes])?,
        ldd: make_decode_table(&table[306 + dcodes..306 + dcodes + 16])?,
        rd: make_decode_table(&table[306 + dcodes + 16..306 + dcodes + 16 + 44])?,
    })
}

// 압축 블록의 헤더입니다.
struct BlockHeader {
    end_bits: usize,
    last_block: bool,
    table_present: bool,
}

fn read_block_header(br: &mut BitReader5) -> Result<BlockHeader> {
    // 블록 헤더는 바이트 경계에서 시작합니다.
    br.align_byte()?;
    let flags = br.read_bits(8)? as u8;
    let byte_count = (((flags >> 3) & 3) + 1) as u32;
    if byte_count == 4 {
        return Err(Error::corrupted("rar: bad block size count"));
    }
    let block_bit_size = (flags & 7) as usize + 1;
    let saved_checksum = br.read_bits(8)?;
    let mut block_size = 0u32;
    for i in 0..byte_count {
        block_size |= br.read_bits(8)? << (i * 8);
    }
    let checksum =
        (0x5Au32 ^ flags as u32 ^ block_size ^ (block_size >> 8) ^ (block_size >> 16)) & 0xFF;
    if checksum != saved_checksum {
        return Err(Error::corrupted("rar: block checksum mismatch"));
    }
    let block_start_byte = br.byte_pos();
    let end_bits = block_start_byte * 8 + block_size as usize * 8 - (8 - block_bit_size);
    Ok(BlockHeader {
        end_bits,
        last_block: flags & 0x40 != 0,
        table_present: flags & 0x80 != 0,
    })
}

fn slot_to_length(br: &mut BitReader5, slot: u32) -> Result<usize> {
    let (lbits, mut length) = if slot < 8 {
        (0, 2 + slot as usize)
    } else {
        let lb = slot / 4 - 1;
        (lb, 2 + ((4 | (slot & 3)) << lb) as usize)
    };
    if lbits > 0 {
        length += br.read_bits(lbits)? as usize;
    }
    Ok(length)
}

fn copy_string(out: &mut Vec<u8>, len: usize, dist: u64) -> Result<()> {
    if dist == 0 {
        return Err(Error::corrupted("rar: zero distance"));
    }
    for _ in 0..len {
        // 사전 밖을 참조하면 0으로 채운 것처럼 봅니다.
        let b = if dist <= out.len() as u64 {
            out[out.len() - dist as usize]
        } else {
            0
        };
        out.push(b);
    }
    Ok(())
}

// 기록된 필터 하나입니다.
struct FilterRec {
    enc_start: u32,
    out_len_at: usize,
    length: u32,
    ftype: u32,
    channels: u32,
}

fn read_filter_data(br: &mut BitReader5) -> Result<u32> {
    let byte_count = (br.read_bits(2)? + 1) as usize;
    let mut data = 0u32;
    for i in 0..byte_count {
        data |= br.read_bits(8)? << (i * 8);
    }
    Ok(data)
}

fn read_filter(br: &mut BitReader5, out_len_at: usize) -> Result<FilterRec> {
    let enc_start = read_filter_data(br)?;
    let mut length = read_filter_data(br)?;
    if length > 0x400000 {
        length = 0;
    }
    let ftype = br.read_bits(3)?;
    let channels = if ftype == 0 { br.read_bits(5)? + 1 } else { 0 };
    Ok(FilterRec {
        enc_start,
        out_len_at,
        length,
        ftype,
        channels,
    })
}

fn apply_filters(out: &mut [u8], filters: &[FilterRec]) -> Result<()> {
    for filter in filters {
        let start = filter.out_len_at.saturating_sub(filter.enc_start as usize);
        let end = (start + filter.length as usize).min(out.len());
        if end <= start {
            continue;
        }
        match filter.ftype {
            0 => {
                // 채널별 델타를 원래 순서로 되돌립니다.
                let channels = filter.channels.max(1) as usize;
                let src: Vec<u8> = out[start..end].to_vec();
                let mut dst = vec![0u8; src.len()];
                let mut src_pos = 0usize;
                for channel in 0..channels {
                    let mut prev = 0u8;
                    let mut dest = channel;
                    while dest < src.len() {
                        prev = prev.wrapping_sub(src[src_pos]);
                        src_pos += 1;
                        dst[dest] = prev;
                        dest += channels;
                    }
                }
                out[start..end].copy_from_slice(&dst);
            }
            1 | 2 => {
                // x86 호출 상대 주소를 되돌립니다.
                let cmp_byte = if filter.ftype == 2 { 0xE9 } else { 0xE8 };
                let file_offset = start as u32;
                let data = &mut out[start..end];
                let data_size = data.len();
                let mut cur_pos = 0usize;
                while cur_pos + 4 < data_size {
                    let cur_byte = data[cur_pos];
                    cur_pos += 1;
                    if cur_byte == 0xE8 || cur_byte == cmp_byte {
                        let offset = (cur_pos as u32 + file_offset) % 0x1000000;
                        let addr =
                            u32::from_le_bytes(data[cur_pos..cur_pos + 4].try_into().unwrap());
                        if addr & 0x80000000 != 0 {
                            if addr.wrapping_add(offset) & 0x80000000 == 0 {
                                data[cur_pos..cur_pos + 4]
                                    .copy_from_slice(&addr.wrapping_add(0x1000000).to_le_bytes());
                            }
                        } else if addr.wrapping_sub(0x1000000) & 0x80000000 != 0 {
                            data[cur_pos..cur_pos + 4]
                                .copy_from_slice(&addr.wrapping_sub(offset).to_le_bytes());
                        }
                        cur_pos += 4;
                    }
                }
            }
            3 => {
                // ARM 분기 상대 주소를 되돌립니다.
                let file_offset = start as u32;
                let data = &mut out[start..end];
                let data_size = data.len();
                let mut cur = 0usize;
                while cur + 3 < data_size {
                    if data[cur + 3] == 0xEB {
                        let mut offset = data[cur] as u32
                            | ((data[cur + 1] as u32) << 8)
                            | ((data[cur + 2] as u32) << 16);
                        offset = offset.wrapping_sub((file_offset + cur as u32) / 4);
                        data[cur] = (offset & 0xFF) as u8;
                        data[cur + 1] = ((offset >> 8) & 0xFF) as u8;
                        data[cur + 2] = ((offset >> 16) & 0xFF) as u8;
                    }
                    cur += 4;
                }
            }
            other => {
                return Err(Error::UnsupportedCompression(format!(
                    "rar filter type {other}"
                )));
            }
        }
    }
    Ok(())
}

// 솔리드 압축 해제를 이어서 쓰는 RAR5 LZ 디코더이다.
struct Rar5LzDecoder {
    // 사전으로 쓰는 직전까지의 복원 결과 꼬리이다.
    history: Vec<u8>,
    // 직전에 쓴 허프만 테이블이다.
    tables: Option<BlockTables>,
    // 최근 거리 네 개이다.
    old_dist: [u64; 4],
    // 마지막으로 쓴 복사 길이이다.
    last_length: usize,
}

// 히스토리로 남기는 최대 바이트 수이다.
const RAR5_MAX_HISTORY: usize = 8 * 1024 * 1024;

impl Default for Rar5LzDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar5LzDecoder {
    // 빈 상태에서 시작한다.
    fn new() -> Self {
        Self {
            history: Vec::new(),
            tables: None,
            old_dist: [u64::MAX; 4],
            last_length: 0,
        }
    }

    // 저장 방식 본문을 다음 솔리드 항목의 사전으로 삼는다.
    fn from_history(data: &[u8]) -> Self {
        let mut decoder = Self::new();
        let keep = data.len().min(RAR5_MAX_HISTORY);
        decoder.history = data[data.len() - keep..].to_vec();
        decoder
    }

    // 압축 구간 하나를 풀어서 원래 데이터를 만든다.
    fn decode(&mut self, packed: &[u8], expected: Option<u64>, extra_dist: bool) -> Result<Vec<u8>> {
        let mut br = BitReader5::new(packed);
        let segment_start = self.history.len();
        let mut out: Vec<u8> = std::mem::take(&mut self.history);
        let mut filters: Vec<FilterRec> = Vec::new();

        let mut header = read_block_header(&mut br)?;
        if header.table_present {
            self.tables = Some(read_tables(&mut br, extra_dist)?);
        }
        if self.tables.is_none() {
            return Err(Error::corrupted("rar: missing huffman tables"));
        }

        loop {
            if let Some(exp) = expected {
                if (out.len() - segment_start) as u64 >= exp {
                    break;
                }
            }
            if br.bit_pos() >= header.end_bits {
                if header.last_block {
                    break;
                }
                header = read_block_header(&mut br)?;
                if header.table_present {
                    self.tables = Some(read_tables(&mut br, extra_dist)?);
                }
                continue;
            }
            if expected.is_none() && br.bit_pos() >= packed.len() * 8 {
                break;
            }

            let slot = {
                let tables = self.tables.as_ref().unwrap();
                decode_number(&mut br, &tables.ld)?
            };
            match slot {
                0..=255 => out.push(slot as u8),
                256 => {
                    let rec = read_filter(&mut br, out.len())?;
                    filters.push(rec);
                }
                257 => {
                    if self.last_length > 0 {
                        let dist = self.old_dist[0];
                        copy_string(&mut out, self.last_length, dist)?;
                    }
                }
                258..=261 => {
                    // 이전 거리 중 하나를 다시 쓰고 길이는 따로 읽습니다.
                    let dist_num = (slot - 258) as usize;
                    let distance = self.old_dist[dist_num];
                    for i in (1..=dist_num).rev() {
                        self.old_dist[i] = self.old_dist[i - 1];
                    }
                    self.old_dist[0] = distance;
                    let len_slot = {
                        let tables = self.tables.as_ref().unwrap();
                        decode_number(&mut br, &tables.rd)?
                    };
                    let len = slot_to_length(&mut br, len_slot)?;
                    self.last_length = len;
                    copy_string(&mut out, len, distance)?;
                }
                _ => {
                    // 길이 슬롯 뒤에 거리 슬롯과 추가 비트가 옵니다.
                    let mut len = slot_to_length(&mut br, slot - 262)?;
                    let dist_slot = {
                        let tables = self.tables.as_ref().unwrap();
                        decode_number(&mut br, &tables.dd)?
                    };
                    let (dbits, mut distance): (u32, u64) = if dist_slot < 4 {
                        (0, 1 + dist_slot as u64)
                    } else {
                        let db = dist_slot / 2 - 1;
                        (db, 1 + (((2 | (dist_slot & 1)) as u64) << db))
                    };
                    if dbits > 0 {
                        if dbits >= 4 {
                            if dbits > 4 {
                                distance += (br.read_bits(dbits - 4)? as u64) << 4;
                            }
                            let low = {
                                let tables = self.tables.as_ref().unwrap();
                                decode_number(&mut br, &tables.ldd)?
                            };
                            distance += low as u64;
                        } else {
                            distance += br.read_bits(dbits)? as u64;
                        }
                    }
                    if distance > 0x100 {
                        len += 1;
                        if distance > 0x2000 {
                            len += 1;
                            if distance > 0x40000 {
                                len += 1;
                            }
                        }
                    }
                    self.old_dist[3] = self.old_dist[2];
                    self.old_dist[2] = self.old_dist[1];
                    self.old_dist[1] = self.old_dist[0];
                    self.old_dist[0] = distance;
                    self.last_length = len;
                    copy_string(&mut out, len, distance)?;
                }
            }
        }

        apply_filters(&mut out, &filters)?;
        let result = out[segment_start.min(out.len())..].to_vec();
        let keep_from = out.len().saturating_sub(RAR5_MAX_HISTORY);
        self.history = out[keep_from..].to_vec();
        Ok(result)
    }
}

// RAR5 쓰기용 비트 기록기입니다. 비트는 최상위 비트부터 채웁니다.
struct BitWriter5 {
    bytes: Vec<u8>,
    // 마지막 바이트에 이미 채운 비트 수이다.
    filled: u32,
    // 지금까지 쓴 전체 비트 수이다.
    total_bits: usize,
}

impl BitWriter5 {
    fn new() -> Self {
        Self { bytes: Vec::new(), filled: 0, total_bits: 0 }
    }

    // 값의 비트들을 최상위 비트부터 쓴다.
    fn write_bits(&mut self, value: u32, count: u32) {
        for i in (0..count).rev() {
            if self.filled == 0 {
                self.bytes.push(0);
            }
            let bit = ((value >> i) & 1) as u8;
            let idx = self.bytes.len() - 1;
            self.bytes[idx] |= bit << (7 - self.filled);
            self.filled = (self.filled + 1) % 8;
            self.total_bits += 1;
        }
    }

    // 바이트 경계까지 0으로 채운다.
    fn pad_to_byte(&mut self) {
        self.filled = 0;
    }
}

// 빈도를 길이 제한 허프만 길이로 바꾼다. 쓰지 않는 기호도 길이를 받는다.
fn rar_huffman_lengths(freq: &[u32], max_len: u8) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum Node {
        Leaf(usize),
        Internal(usize, usize),
    }
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut lengths = vec![0u8; freq.len()];
    let effective: Vec<u32> = freq.iter().map(|&f| f.max(1)).collect();
    let mut nodes: Vec<Node> = (0..freq.len()).map(Node::Leaf).collect();
    let mut heap: BinaryHeap<Reverse<(u64, usize, usize)>> = BinaryHeap::new();
    for (index, &f) in effective.iter().enumerate() {
        heap.push(Reverse((f as u64, index, index)));
    }
    let mut next_id = nodes.len();
    while heap.len() > 1 {
        let Reverse((f1, _, n1)) = heap.pop().unwrap();
        let Reverse((f2, _, n2)) = heap.pop().unwrap();
        nodes.push(Node::Internal(n1, n2));
        heap.push(Reverse((f1 + f2, next_id, next_id)));
        next_id += 1;
    }
    let root = heap.pop().map(|Reverse(v)| v.2).unwrap_or(0);
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        match nodes[node] {
            Node::Leaf(symbol) => lengths[symbol] = depth as u8,
            Node::Internal(left, right) => {
                stack.push((left, depth + 1));
                stack.push((right, depth + 1));
            }
        }
    }
    if lengths.iter().all(|&len| len <= max_len) {
        return lengths;
    }
    // 길이가 넘으면 개수를 재배정해 제한 안에 넣는다.
    let limit = max_len as usize;
    let mut bl_count = [0i32; 32];
    for &len in &lengths {
        if len > 0 {
            bl_count[len as usize] += 1;
        }
    }
    let mut overflow: i32 = 0;
    for len in (limit + 1)..bl_count.len() {
        overflow += bl_count[len] * (len as i32 - limit as i32);
        bl_count[limit] += bl_count[len];
        bl_count[len] = 0;
    }
    while overflow > 0 {
        let mut len = limit - 1;
        while bl_count[len] == 0 {
            len -= 1;
        }
        bl_count[len] -= 1;
        bl_count[len + 1] += 2;
        bl_count[limit] -= 1;
        overflow -= 2;
    }
    let mut order: Vec<usize> = (0..freq.len()).collect();
    order.sort_by(|&a, &b| effective[b].cmp(&effective[a]).then(a.cmp(&b)));
    let mut cursor = 0usize;
    for len in 1..=limit {
        for _ in 0..bl_count[len] {
            if cursor < order.len() {
                lengths[order[cursor]] = len as u8;
                cursor += 1;
            }
        }
    }
    lengths
}

// 길이들로부터 표준 허프만 부호를 만든다.
fn rar_canonical_codes(lengths: &[u8]) -> Vec<u32> {
    let mut bl_count = [0u32; 16];
    for &l in lengths {
        if l > 0 {
            bl_count[l as usize] += 1;
        }
    }
    let mut next_code = [0u32; 16];
    let mut code = 0u32;
    for len in 1..16usize {
        code = (code + bl_count[len - 1]) << 1;
        next_code[len] = code;
    }
    let mut codes = vec![0u32; lengths.len()];
    for (symbol, &l) in lengths.iter().enumerate() {
        if l > 0 {
            codes[symbol] = next_code[l as usize];
            next_code[l as usize] += 1;
        }
    }
    codes
}

// 거리에서 따라붙는 길이 보너스이다.
fn rar_len_bonus(dist: u64) -> usize {
    (dist > 0x100) as usize + (dist > 0x2000) as usize + (dist > 0x40000) as usize
}

// 유효 길이를 길이 슬롯으로 바꾼다. (슬롯, 추가 비트 값, 추가 비트 수)
fn rar_len_slot(eff_len: usize) -> (usize, u32, u32) {
    if eff_len <= 9 {
        return (eff_len - 2, 0, 0);
    }
    for slot in 8..44usize {
        let lb = (slot / 4 - 1) as u32;
        let base = 2 + (((4 | (slot & 3)) as u32) << lb) as usize;
        if eff_len < base + (1usize << lb) {
            return (slot, (eff_len - base) as u32, lb);
        }
    }
    // 최대 슬롯으로 넘친 경우를 막는다. 호출자가 길이를 제한한다.
    (43, 0, 0)
}

// 거리를 거리 슬롯으로 바꾼다. (슬롯, 중간 비트 값, 중간 비트 수, 낮은 4비트 기호, 전체 추가 비트 수)
fn rar_dist_slot(dist: u64) -> (usize, u32, u32, Option<u8>, u32) {
    let d = dist - 1;
    if d < 4 {
        return (d as usize, 0, 0, None, 0);
    }
    for slot in 4..64usize {
        let db = (slot / 2 - 1) as u32;
        let base = (((2 | (slot & 1)) as u64) << db) as u64;
        let width = 1u64 << db;
        if d >= base && d < base + width {
            if db < 4 {
                return (slot, (d - base) as u32, db, None, db);
            }
            return (
                slot,
                ((d - base) >> 4) as u32,
                db - 4,
                Some(((d - base) & 15) as u8),
                db,
            );
        }
    }
    // 64KiB 거리에서는 닿지 않는다.
    (63, 0, 0, None, 0)
}

// 압축 토큰 하나이다.
#[derive(Clone, Copy)]
enum RarToken {
    // 그대로 쓴 바이트이다.
    Literal(u8),
    // 마지막 복사 길이를 마지막 거리로 반복한다.
    RepeatLast,
    // 이전 거리 중 하나를 쓴다. (인덱스, 원본 길이)
    OldDist(usize, usize),
    // 새 거리로 복사한다. (원본 길이, 거리)
    Match(usize, u64),
}

impl RarToken {
    // 복원했을 때 길이는 얼마인지 돌려준다.
    fn out_len(&self) -> usize {
        match *self {
            RarToken::Literal(_) => 1,
            RarToken::RepeatLast => 0,
            RarToken::OldDist(_, len) => len,
            RarToken::Match(len, _) => len,
        }
    }
}

// RAR5 LZ 토큰을 만든다.
fn rar5_tokenize(data: &[u8]) -> Vec<RarToken> {
    // 거리 상한이다. 사전 코드 0에 맞춰 64KiB로 둔다.
    const MAX_DIST: usize = 64 * 1024;
    // 해시 체인 탐색 횟수 상한이다.
    const MAX_CHAIN: usize = 128;
    let mut tokens: Vec<RarToken> = Vec::new();
    let mut head = vec![-1i32; 65536];
    let mut prev = vec![-1i32; data.len()];
    let hash3 = |p: usize| -> usize {
        if p + 2 >= data.len() {
            return 0;
        }
        (((data[p] as usize) * 251 + data[p + 1] as usize) * 251 + data[p + 2] as usize) & 0xFFFF
    };
    let mut insert_pos = |head: &mut Vec<i32>, prev: &mut Vec<i32>, p: usize| {
        if p + 2 >= data.len() {
            return;
        }
        let h = hash3(p);
        prev[p] = head[h];
        head[h] = p as i32;
    };
    let match_len = |cand: usize, pos: usize| -> usize {
        let mut l = 0usize;
        while pos + l < data.len() && data[cand + l] == data[pos + l] {
            l += 1;
        }
        l
    };
    let mut old_dist: [u64; 4] = [u64::MAX; 4];
    let mut last_length: usize = 0;
    let mut pos = 0usize;
    while pos < data.len() {
        // 후보를 고른다. 우선순위는 반복, 이전 거리, 새 거리 순이다.
        let mut best_kind = 0u8; // 0 없음, 1 새 거리, 2 이전 거리, 3 반복
        let mut best_len = 0usize;
        let mut best_dist: u64 = 0;
        let mut best_old_idx = 0usize;
        let consider = |kind: u8,
                        len: usize,
                        dist: u64,
                        old_idx: usize,
                        best_kind: &mut u8,
                        best_len: &mut usize,
                        best_dist: &mut u64,
                        best_old_idx: &mut usize| {
            if len > *best_len || (len == *best_len && len > 0 && kind > *best_kind) {
                *best_kind = kind;
                *best_len = len;
                *best_dist = dist;
                *best_old_idx = old_idx;
            }
        };
        // 반복 후보이다.
        if last_length >= 2 && old_dist[0] != u64::MAX {
            let d = old_dist[0] as usize;
            if d >= 1 && d <= pos {
                if match_len(pos - d, pos) == last_length {
                    consider(3, last_length, old_dist[0], 0, &mut best_kind, &mut best_len, &mut best_dist, &mut best_old_idx);
                }
            }
        }
        // 이전 거리 후보이다.
        for (idx, &d) in old_dist.iter().enumerate() {
            if idx == 0 {
                continue;
            }
            if d == u64::MAX {
                continue;
            }
            let du = d as usize;
            if du == 0 || du > pos || du > MAX_DIST {
                continue;
            }
            let _ = idx;
            let l = match_len(pos - du, pos);
            if l >= 2 {
                consider(2, l, d, idx, &mut best_kind, &mut best_len, &mut best_dist, &mut best_old_idx);
            }
        }
        // 해시 체인 후보이다.
        if pos + 2 < data.len() {
            let h = hash3(pos);
            let mut cand = head[h];
            let mut steps = 0usize;
            while cand >= 0 && steps < MAX_CHAIN {
                let c = cand as usize;
                let dist = pos - c;
                if dist == 0 || dist > MAX_DIST {
                    break;
                }
                let l = match_len(c, pos);
                if l >= 3 {
                    consider(1, l, dist as u64, 0, &mut best_kind, &mut best_len, &mut best_dist, &mut best_old_idx);
                }
                cand = prev[c];
                steps += 1;
            }
        }
        // 유효 길이가 2 이상인지 확인하고 상한을 자른다.
        let bonus = if best_kind == 3 { 0 } else { rar_len_bonus(best_dist) };
        let max_raw = 4097 + bonus;
        if best_kind != 0 && best_len >= 2 && best_len - bonus >= 2 {
            let raw_len = best_len.min(max_raw);
            // 토큰을 내고 거리 상태를 갱신한다.
            match best_kind {
                3 => {
                    tokens.push(RarToken::RepeatLast);
                    // RepeatLast는 last_length를 원본 길이로 쓴다. 길이가 잘리면 안 되므로
                    // 이 경우 raw_len은 last_length와 같아야 한다.
                    debug_assert_eq!(raw_len, last_length);
                }
                2 => {
                    tokens.push(RarToken::OldDist(best_old_idx, raw_len));
                    let dist = old_dist[best_old_idx];
                    for i in (1..=best_old_idx).rev() {
                        old_dist[i] = old_dist[i - 1];
                    }
                    old_dist[0] = dist;
                    last_length = raw_len;
                }
                _ => {
                    tokens.push(RarToken::Match(raw_len, best_dist));
                    old_dist[3] = old_dist[2];
                    old_dist[2] = old_dist[1];
                    old_dist[1] = old_dist[0];
                    old_dist[0] = best_dist;
                    last_length = raw_len;
                }
            }
            for p in pos..pos + raw_len {
                insert_pos(&mut head, &mut prev, p);
            }
            pos += raw_len;
        } else {
            tokens.push(RarToken::Literal(data[pos]));
            insert_pos(&mut head, &mut prev, pos);
            pos += 1;
        }
    }
    tokens
}

// 토큰 하나를 길이 슬롯 정보로 바꾼다. (LD 기호, RD 기호, 길이 추가 값, 길이 추가 비트 수)
fn rar_token_len_info(token: &RarToken, last_length: usize) -> (usize, Option<usize>, u32, u32) {
    match *token {
        RarToken::Literal(b) => (b as usize, None, 0, 0),
        RarToken::RepeatLast => (257, None, 0, 0),
        RarToken::OldDist(idx, len) => {
            let (slot, extra, bits) = rar_len_slot(len);
            let _ = last_length;
            (258 + idx, Some(slot), extra, bits)
        }
        RarToken::Match(len, dist) => {
            let eff = len - rar_len_bonus(dist);
            let (slot, extra, bits) = rar_len_slot(eff);
            (262 + slot, None, extra, bits)
        }
    }
}

// 블록 하나를 부호화해서 뒤에 붙인다.
fn rar5_encode_block(tokens: &[RarToken], last_block: bool, out: &mut Vec<u8>, last_length_in: usize) {
    // 빈도수를 센다.
    let mut ld_freq = [0u32; 306];
    let mut dd_freq = [0u32; 64];
    let mut ldd_freq = [0u32; 16];
    let mut rd_freq = [0u32; 44];
    let mut last_length = last_length_in;
    for token in tokens {
        match *token {
            RarToken::Literal(_) | RarToken::RepeatLast => {
                let (sym, _, _, _) = rar_token_len_info(token, last_length);
                ld_freq[sym] += 1;
            }
            RarToken::OldDist(_, len) => {
                let (sym, rd, _, _) = rar_token_len_info(token, last_length);
                ld_freq[sym] += 1;
                if let Some(slot) = rd {
                    rd_freq[slot] += 1;
                }
                last_length = len;
            }
            RarToken::Match(len, dist) => {
                let (sym, _, _, _) = rar_token_len_info(token, last_length);
                ld_freq[sym] += 1;
                let (ds, _, _, low, _) = rar_dist_slot(dist);
                dd_freq[ds] += 1;
                if let Some(low_sym) = low {
                    ldd_freq[low_sym as usize] += 1;
                }
                last_length = len;
            }
        }
    }
    let ld_len = rar_huffman_lengths(&ld_freq, 15);
    let dd_len = rar_huffman_lengths(&dd_freq, 15);
    let ldd_len = rar_huffman_lengths(&ldd_freq, 15);
    let rd_len = rar_huffman_lengths(&rd_freq, 15);
    let ld_codes = rar_canonical_codes(&ld_len);
    let dd_codes = rar_canonical_codes(&dd_len);
    let ldd_codes = rar_canonical_codes(&ldd_len);
    let rd_codes = rar_canonical_codes(&rd_len);
    // 길이들을 이어 붙이고 길이 부호의 빈도를 센다.
    let mut all_lengths: Vec<u8> = Vec::with_capacity(306 + 64 + 16 + 44);
    all_lengths.extend_from_slice(&ld_len);
    all_lengths.extend_from_slice(&dd_len);
    all_lengths.extend_from_slice(&ldd_len);
    all_lengths.extend_from_slice(&rd_len);
    let mut bc_freq = [0u32; 20];
    for &l in &all_lengths {
        bc_freq[l as usize] += 1;
    }
    let bc_lengths = rar_huffman_lengths(&bc_freq, 15);
    let bc_codes = rar_canonical_codes(&bc_lengths);
    // 본문을 먼저 쓴다.
    let mut body = BitWriter5::new();
    for &l in &bc_lengths {
        if l == 15 {
            body.write_bits(15, 4);
            body.write_bits(0, 4);
        } else {
            body.write_bits(l as u32, 4);
        }
    }
    for &l in &all_lengths {
        body.write_bits(bc_codes[l as usize], bc_lengths[l as usize] as u32);
    }
    let mut last_length = last_length_in;
    for token in tokens {
        match *token {
            RarToken::Literal(_) | RarToken::RepeatLast => {
                let (sym, _, _, _) = rar_token_len_info(token, last_length);
                body.write_bits(ld_codes[sym], ld_len[sym] as u32);
            }
            RarToken::OldDist(_, len) => {
                let (sym, rd, extra, bits) = rar_token_len_info(token, last_length);
                body.write_bits(ld_codes[sym], ld_len[sym] as u32);
                let slot = rd.unwrap();
                body.write_bits(rd_codes[slot], rd_len[slot] as u32);
                if bits > 0 {
                    body.write_bits(extra, bits);
                }
                last_length = len;
            }
            RarToken::Match(len, dist) => {
                let (sym, _, extra, bits) = rar_token_len_info(token, last_length);
                body.write_bits(ld_codes[sym], ld_len[sym] as u32);
                if bits > 0 {
                    body.write_bits(extra, bits);
                }
                let (ds, dextra, dbits, low, db) = rar_dist_slot(dist);
                body.write_bits(dd_codes[ds], dd_len[ds] as u32);
                if db >= 4 {
                    if dbits > 0 {
                        body.write_bits(dextra, dbits);
                    }
                    let low_sym = low.unwrap() as usize;
                    body.write_bits(ldd_codes[low_sym], ldd_len[low_sym] as u32);
                } else if db > 0 {
                    body.write_bits(dextra, db);
                }
                last_length = len;
            }
        }
    }
    body.pad_to_byte();
    let block_size = body.bytes.len() as u32;
    let block_bit_size = if body.total_bits % 8 == 0 {
        8u32
    } else {
        (body.total_bits % 8) as u32
    };
    let byte_count: u32 = if block_size <= 0xFF {
        1
    } else if block_size <= 0xFFFF {
        2
    } else {
        3
    };
    let mut flags: u8 = 0x80;
    if last_block {
        flags |= 0x40;
    }
    flags |= (((byte_count - 1) << 3) as u8) | ((block_bit_size - 1) as u8);
    let checksum =
        ((0x5Au32 ^ flags as u32 ^ block_size ^ (block_size >> 8) ^ (block_size >> 16)) & 0xFF) as u8;
    out.push(flags);
    out.push(checksum);
    out.extend_from_slice(&block_size.to_le_bytes()[..byte_count as usize]);
    out.extend_from_slice(&body.bytes);
}

// RAR5 LZ 흐름 전체를 만든다.
fn encode_rar5_lz(data: &[u8]) -> Vec<u8> {
    let tokens = rar5_tokenize(data);
    // 복원 길이 1MiB 단위로 블록을 나눈다.
    let mut chunks: Vec<&[RarToken]> = Vec::new();
    let mut start = 0usize;
    let mut acc = 0usize;
    for (i, token) in tokens.iter().enumerate() {
        acc += token.out_len();
        if acc >= 1024 * 1024 && i + 1 < tokens.len() {
            chunks.push(&tokens[start..=i]);
            start = i + 1;
            acc = 0;
        }
    }
    if start < tokens.len() || chunks.is_empty() {
        chunks.push(&tokens[start..]);
    }
    let mut out = Vec::new();
    let mut last_length = 0usize;
    let total = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        rar5_encode_block(chunk, idx + 1 == total, &mut out, last_length);
        // 마지막 길이를 다음 블록에 이어준다.
        for token in chunk.iter() {
            match *token {
                RarToken::OldDist(_, len) | RarToken::Match(len, _) => last_length = len,
                _ => {}
            }
        }
    }
    out
}

// vint 하나를 쓴다.
fn write_vint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

// 일반 블록 하나를 만들어서 돌려준다.
fn build_rar_block(block_type: u64, header_flags: u64, specific: &[u8], data_size: Option<u64>) -> Vec<u8> {
    let mut header = Vec::new();
    write_vint(&mut header, block_type);
    write_vint(&mut header, header_flags);
    if header_flags & 0x0002 != 0 {
        write_vint(&mut header, data_size.unwrap_or(0));
    }
    header.extend_from_slice(specific);
    let size_vint = {
        let mut v = Vec::new();
        write_vint(&mut v, header.len() as u64);
        v
    };
    let mut crc_input = size_vint.clone();
    crc_input.extend(&header);
    let mut out = Vec::new();
    out.extend(crate::util::crc32(&crc_input).to_le_bytes());
    out.extend(size_vint);
    out.extend(header);
    out
}

// RAR5 아카이브를 쓰는 기록기입니다.
pub struct RarWriter<W: Write> {
    // 출력 흐름이다.
    inner: Option<W>,
    // 서명과 메인 헤더를 썼는지 여부이다.
    started: bool,
    // 현재 항목의 메타데이터이다.
    meta: Option<crate::metadata::EntryMetadata>,
    // 현재 항목의 본문 모음이다.
    buf: Vec<u8>,
    // 끝 블록을 썼는지 여부이다.
    finished: bool,
}

impl<W: Write> RarWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), started: false, meta: None, buf: Vec::new(), finished: false }
    }

    // 서명과 메인 헤더를 쓴다.
    fn ensure_started(&mut self) -> Result<()> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        let w = self.inner.as_mut().unwrap();
        w.write_all(&RAR5_SIGNATURE)?;
        // 메인 헤더는 보관 플래그 0만 넣습니다.
        let mut specific = Vec::new();
        write_vint(&mut specific, 0);
        w.write_all(&build_rar_block(1, 0, &specific, None))?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for RarWriter<W> {
    fn start_entry(&mut self, meta: &crate::metadata::EntryMetadata) -> Result<()> {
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
        let meta = self.meta.take().ok_or_else(|| Error::invalid_state("rar writer: no current entry"))?;
        let is_dir = meta.kind == crate::entry::EntryKind::Directory;
        let name = meta.name.trim_end_matches('/');
        let mtime = meta.times.mtime;
        let has_mtime = mtime > 0;
        let mode = meta.permissions.mode_bits();
        let host_os: u64 = if mode != 0 { 1 } else { 0 };
        let attributes: u64 = if host_os == 1 {
            if meta.kind == crate::entry::EntryKind::Directory {
                0o040000u64 | mode as u64
            } else {
                0o100000u64 | mode as u64
            }
        } else {
            0
        };
        // 작은 파일은 그대로 저장하고, 압축 결과가 작을 때만 LZ를 쓴다.
        let (packed, compression_info): (Vec<u8>, u64) = if is_dir || self.buf.is_empty() {
            (Vec::new(), 0)
        } else {
            let lz = encode_rar5_lz(&self.buf);
            if lz.len() < self.buf.len() {
                // 방법 3, 사전 코드 0, 버전 0이다.
                (lz, 3 << 7)
            } else {
                (self.buf.clone(), 0)
            }
        };
        let data_crc = crate::util::crc32(&self.buf);
        let mut file_flags: u64 = 0;
        if is_dir {
            file_flags |= 0x0001;
        }
        if has_mtime {
            file_flags |= 0x0002;
        }
        if !is_dir {
            file_flags |= 0x0004;
        }
        let mut specific = Vec::new();
        write_vint(&mut specific, file_flags);
        write_vint(&mut specific, self.buf.len() as u64);
        write_vint(&mut specific, attributes);
        if has_mtime {
            specific.extend_from_slice(&(mtime as u32).to_le_bytes());
        }
        if !is_dir {
            specific.extend_from_slice(&data_crc.to_le_bytes());
        }
        write_vint(&mut specific, compression_info);
        write_vint(&mut specific, host_os);
        write_vint(&mut specific, name.len() as u64);
        specific.extend_from_slice(name.as_bytes());
        let w = self.inner.as_mut().unwrap();
        if is_dir {
            w.write_all(&build_rar_block(2, 0, &specific, None))?;
        } else {
            w.write_all(&build_rar_block(2, 0x0002, &specific, Some(packed.len() as u64)))?;
            w.write_all(&packed)?;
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
        w.write_all(&build_rar_block(5, 0, &[], None))?;
        w.flush()?;
        Ok(())
    }
}

// RAR4 파일 이름의 유니코드 인코딩을 푼다.
fn rar4_decode_unicode_name(ansi: &[u8], enc: &[u8]) -> Option<String> {
    if enc.is_empty() {
        return None;
    }
    let high_bits = (enc[0] as u32) << 8;
    let mut units: Vec<u16> = Vec::new();
    let mut pos = 1usize;
    let mut flags: u8 = 0;
    let mut flag_bits: u32 = 0;
    while pos < enc.len() && units.len() < 1024 {
        if flag_bits == 0 {
            flags = enc[pos];
            pos += 1;
            flag_bits = 8;
        }
        if pos >= enc.len() {
            break;
        }
        let mut len = enc[pos] as u32;
        pos += 1;
        flag_bits -= 2;
        let mode = (flags >> flag_bits) & 3;
        if mode != 3 {
            if mode == 1 {
                len += high_bits;
            } else if mode == 2 {
                if pos >= enc.len() {
                    break;
                }
                len += (enc[pos] as u32) << 8;
                pos += 1;
            }
            units.push(len as u16);
        } else if len & 0x80 != 0 {
            if pos >= enc.len() {
                break;
            }
            let correction = enc[pos] as u32;
            pos += 1;
            let count = (len & 0x7F) + 2;
            for i in 0..count {
                let dec_pos = units.len() as u32 + i;
                let base = ansi.get(dec_pos as usize).copied().unwrap_or(0) as u32;
                units.push((((base + correction) & 0xFF) + high_bits) as u16);
                if units.len() >= 1024 {
                    break;
                }
            }
        } else {
            let count = len + 2;
            for i in 0..count {
                let dec_pos = units.len() as u32 + i;
                let base = ansi.get(dec_pos as usize).copied().unwrap_or(0);
                units.push(base as u16);
                if units.len() >= 1024 {
                    break;
                }
            }
        }
    }
    if units.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&units))
    }
}

fn rar4_decode_name(raw: &[u8], unicode: bool) -> String {
    let ansi_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let ansi = &raw[..ansi_end];
    if unicode && ansi_end < raw.len() {
        if let Some(decoded) = rar4_decode_unicode_name(ansi, &raw[ansi_end + 1..]) {
            return decoded;
        }
    }
    crate::util::decode_name_cp949(ansi)
}

fn rar4_dos_to_unix(t: u32) -> i64 {
    let sec = ((t & 0x1F) * 2) as i64;
    let min = ((t >> 5) & 0x3F) as i64;
    let hour = ((t >> 11) & 0x1F) as i64;
    let day = ((t >> 16) & 0x1F) as i64;
    let month = ((t >> 21) & 0xF) as i64;
    let year = 1980 + ((t >> 25) & 0x7F) as i64;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return 0;
    }
    crate::util::civil_to_unix(year, month, day, hour, min, sec)
}

struct Rar4Current {
    data: Cursor<Vec<u8>>,
    failure: Option<Error>,
}

/// RAR4 archive reader. Stored and unpack-15/20/29 compressed entries
/// are decoded, including encrypted payloads and encrypted headers when
/// a password is supplied. Split volumes fail explicitly on read.
pub struct Rar4Reader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<Rar4Current>,
    finished: bool,
    decoder: Option<crate::codec::rar29_impl::Rar29Decoder>,
    decoder20: Option<crate::codec::rar20_impl::Rar20Decoder>,
    decoder15: Option<crate::codec::rar15_impl::Rar15Decoder>,
    solid_archive: bool,
    decoded_compressed: bool,
    password: Option<Vec<u8>>,
    encrypted_headers: bool,
    header_key_cache: Option<([u8; 8], [u8; 16], [u8; 16])>,
}

impl<R: Read + Seek> Rar4Reader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Self::new_with_password(inner, None)
    }

    pub fn new_with_password(mut inner: R, password: Option<&[u8]>) -> Result<Self> {
        let mut sig = [0u8; 7];
        inner.read_exact(&mut sig)?;
        if sig != RAR4_SIGNATURE {
            return Err(Error::invalid_header("rar: bad RAR4 signature"));
        }
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Rar,
                ..Default::default()
            },
            current: None,
            finished: false,
            decoder: None,
            decoder20: None,
            decoder15: None,
            solid_archive: false,
            decoded_compressed: false,
            password: password.map(|pw| pw.to_vec()),
            encrypted_headers: false,
            header_key_cache: None,
        })
    }
}

// 코멘트를 품은 블록은 고정 부분만 CRC를 검증한다.
fn rar4_crc_rest_len(block_type: u8, flags: u16, rest: &[u8]) -> usize {
    match block_type {
        0x73 if flags & 0x0002 != 0 => 6.min(rest.len()),
        0x75 => 6.min(rest.len()),
        0x74 if flags & 0x0008 != 0 && rest.len() >= 25 => {
            let name_size = u16::from_le_bytes([rest[19], rest[20]]) as usize;
            let mut end = 25usize;
            if flags & 0x0100 != 0 {
                end += 8;
            }
            end += name_size;
            if flags & 0x0400 != 0 {
                end += 8;
            }
            end.min(rest.len())
        }
        _ => rest.len(),
    }
}

// unpack 버전에 맞는 데이터 암호를 푼다.
fn decrypt_rar4_data(
    unp_ver: u8,
    password: &[u8],
    salt: Option<[u8; 8]>,
    data: &mut [u8],
) -> Result<()> {
    use crate::codec::rar_crypto::{Rar15Cipher, Rar20Cipher, Rar30Cipher};
    match unp_ver {
        15 => {
            Rar15Cipher::new(password).crypt_in_place(data);
            Ok(())
        }
        20 | 26 => Rar20Cipher::new(password).decrypt_in_place(data),
        _ => Rar30Cipher::new(password, salt)?.decrypt_in_place(data),
    }
}

impl<R: Read + Seek> Rar4Reader<R> {
    // 암호화 헤더 하나를 읽는다: 솔트 8바이트 + AES-CBC 헤더(16 정렬).
    fn read_encrypted_header(&mut self) -> Result<Option<(u8, u16, Vec<u8>)>> {
        use crate::codec::rar_crypto::Rar30Cipher;
        let Some(password) = self.password.clone() else {
            return Err(Error::PasswordRequired);
        };
        let mut salt = [0u8; 8];
        match self.inner.read_exact(&mut salt) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(Error::from(e)),
        }
        let (key, iv) = match &self.header_key_cache {
            Some((cached_salt, cached_key, cached_iv)) if *cached_salt == salt => {
                (*cached_key, *cached_iv)
            }
            _ => {
                let cipher = Rar30Cipher::new(&password, Some(salt))?;
                let derived = cipher.key_iv();
                self.header_key_cache = Some((salt, derived.0, derived.1));
                derived
            }
        };
        let mut cipher = Rar30Cipher::from_key_iv(key, iv);
        let mut first = [0u8; 16];
        self.inner
            .read_exact(&mut first)
            .map_err(|_| Error::PasswordIncorrect)?;
        cipher.decrypt_block(&mut first);
        let head_size = u16::from_le_bytes([first[5], first[6]]) as usize;
        if head_size < 7 {
            return Err(Error::PasswordIncorrect);
        }
        let encrypted_size = head_size.next_multiple_of(16);
        let mut header = first.to_vec();
        let mut remaining = encrypted_size - 16;
        while remaining > 0 {
            let take = remaining.min(8192);
            let mut buf = vec![0u8; take];
            self.inner
                .read_exact(&mut buf)
                .map_err(|_| Error::PasswordIncorrect)?;
            for block in buf.as_chunks_mut::<16>().0.iter_mut() {
                cipher.decrypt_block(block);
            }
            header.extend_from_slice(&buf);
            remaining -= take;
        }
        header.truncate(head_size);
        let block_type = header[2];
        let flags = u16::from_le_bytes([header[3], header[4]]);
        let rest = header[7..].to_vec();
        let head_crc = u16::from_le_bytes([header[0], header[1]]);
        let crc_rest_len = rar4_crc_rest_len(block_type, flags, &rest);
        let mut crc_input = Vec::with_capacity(head_size - 2);
        crc_input.extend_from_slice(&header[2..7]);
        crc_input.extend_from_slice(&rest[..crc_rest_len]);
        if !matches!(block_type, 0x72 | 0x76 | 0x79)
            && (crate::util::crc32(&crc_input) & 0xFFFF) as u16 != head_crc
        {
            return Err(Error::PasswordIncorrect);
        }
        Ok(Some((block_type, flags, rest)))
    }
}

impl<R: Read + Seek> FormatReader for Rar4Reader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        loop {
            let (block_type, flags, rest) = if self.encrypted_headers {
                match self.read_encrypted_header()? {
                    Some(h) => h,
                    None => {
                        self.finished = true;
                        return Ok(None);
                    }
                }
            } else {
                let mut base = [0u8; 7];
                match self.inner.read_exact(&mut base) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        self.finished = true;
                        return Ok(None);
                    }
                    Err(e) => return Err(Error::from(e)),
                }
                let head_crc = u16::from_le_bytes([base[0], base[1]]);
                let block_type = base[2];
                let flags = u16::from_le_bytes([base[3], base[4]]);
                let head_size = u16::from_le_bytes([base[5], base[6]]) as usize;
                if head_size < 7 {
                    return Err(Error::corrupted("rar: bad RAR4 header size"));
                }
                let mut rest = vec![0u8; head_size - 7];
                self.inner.read_exact(&mut rest)?;
                let crc_rest_len = rar4_crc_rest_len(block_type, flags, &rest);
                let mut crc_input = Vec::with_capacity(head_size - 2);
                crc_input.extend_from_slice(&base[2..]);
                crc_input.extend_from_slice(&rest[..crc_rest_len]);
                if !matches!(block_type, 0x72 | 0x76 | 0x79)
                    && (crate::util::crc32(&crc_input) & 0xFFFF) as u16 != head_crc
                {
                    return Err(Error::invalid_header("rar: RAR4 header crc mismatch"));
                }
                (block_type, flags, rest)
            };
            match block_type {
                0x73 => {
                    // 메인 헤더이다. 암호화 헤더 비트가 있으면 이후 블록은 암호화 상태로 읽는다.
                    if flags & 0x0080 != 0 {
                        self.encrypted_headers = true;
                    }
                    self.solid_archive = flags & 0x0008 != 0;
                    let add_size = if flags & 0x8000 != 0 {
                        if rest.len() < 4 {
                            return Err(Error::corrupted("rar: short RAR4 main header"));
                        }
                        u32::from_le_bytes(rest[..4].try_into().unwrap()) as u64
                    } else {
                        0
                    };
                    if add_size > 0 {
                        self.inner.seek(SeekFrom::Current(add_size as i64))?;
                    }
                    continue;
                }
                0x7B => {
                    self.finished = true;
                    return Ok(None);
                }
                0x74 => {
                    if rest.len() < 25 {
                        return Err(Error::corrupted("rar: short RAR4 file header"));
                    }
                    let pack_low = u32::from_le_bytes(rest[0..4].try_into().unwrap());
                    let unp_low = u32::from_le_bytes(rest[4..8].try_into().unwrap());
                    let host_os = rest[8];
                    let file_crc = u32::from_le_bytes(rest[9..13].try_into().unwrap());
                    let time = u32::from_le_bytes(rest[13..17].try_into().unwrap());
                    let unp_ver = rest[17];
                    let method_byte = rest[18];
                    let name_size = u16::from_le_bytes([rest[19], rest[20]]) as usize;
                    let attr = u32::from_le_bytes(rest[21..25].try_into().unwrap());
                    let mut pos = 25usize;
                    let (pack_size, unp_size) = if flags & 0x0100 != 0 {
                        if rest.len() < pos + 8 {
                            return Err(Error::corrupted("rar: short RAR4 file header"));
                        }
                        let pack_high =
                            u32::from_le_bytes(rest[pos..pos + 4].try_into().unwrap()) as u64;
                        let unp_high =
                            u32::from_le_bytes(rest[pos + 4..pos + 8].try_into().unwrap()) as u64;
                        pos += 8;
                        (
                            (pack_high << 32) | pack_low as u64,
                            (unp_high << 32) | unp_low as u64,
                        )
                    } else {
                        (pack_low as u64, unp_low as u64)
                    };
                    if pos + name_size > rest.len() {
                        return Err(Error::corrupted("rar: RAR4 name out of range"));
                    }
                    let raw_name = &rest[pos..pos + name_size];
                    let decoded = rar4_decode_name(raw_name, flags & 0x0200 != 0);
                    let name = decoded.replace('\\', "/");
                    let method = method_byte & 0x07;
                    let encrypted = flags & 0x0004 != 0;
                    let split = flags & 0x0003 != 0;
                    let file_solid = flags & 0x0010 != 0;
                    let is_dir = name.ends_with('/')
                        || (attr & 0x10 != 0)
                        || (host_os == 3 && attr & 0o170000 == 0o040000);
                    let salt = if flags & 0x0400 != 0 {
                        let start = pos + name_size;
                        if start + 8 > rest.len() {
                            return Err(Error::corrupted("rar: RAR4 salt out of range"));
                        }
                        Some(<[u8; 8]>::try_from(&rest[start..start + 8]).unwrap())
                    } else {
                        None
                    };
                    // 암호화 항목은 비밀번호가 있으면 데이터를 미리 복호한다.
                    let mut packed_plain: Option<Vec<u8>> = None;
                    let mut encrypted_failure: Option<Error> = None;
                    let mut packed_consumed = false;
                    if encrypted {
                        match &self.password {
                            None => {
                                encrypted_failure = Some(Error::PasswordRequired);
                            }
                            Some(pw) => {
                                let mut packed = vec![0u8; pack_size as usize];
                                self.inner.read_exact(&mut packed)?;
                                packed_consumed = true;
                                match decrypt_rar4_data(unp_ver, pw, salt, &mut packed) {
                                    Ok(()) => packed_plain = Some(packed),
                                    Err(e2) => encrypted_failure = Some(e2),
                                }
                            }
                        }
                    }
                    let data_crc_failure = || {
                        if encrypted {
                            Error::PasswordIncorrect
                        } else {
                            Error::corrupted("rar: RAR4 data crc mismatch")
                        }
                    };

                    let mut failure: Option<Error> = None;
                    let mut data: Vec<u8> = Vec::new();
                    if let Some(e2) = encrypted_failure {
                        failure = Some(e2);
                        if !packed_consumed {
                            self.inner.seek(SeekFrom::Current(pack_size as i64))?;
                        }
                    } else if split {
                        failure = Some(Error::unsupported_format(
                            "rar: RAR4 split volumes not supported",
                        ));
                        self.inner.seek(SeekFrom::Current(pack_size as i64))?;
                    } else if is_dir {
                        self.inner.seek(SeekFrom::Current(pack_size as i64))?;
                    } else if method != 0 && unp_ver == 15 {
                        let packed = match packed_plain.take() {
                            Some(p) => p,
                            None => {
                                let mut p = vec![0u8; pack_size as usize];
                                self.inner.read_exact(&mut p)?;
                                p
                            }
                        };
                        let solid_cont = self.solid_archive
                            && self.decoded_compressed
                            && (unp_ver < 20 || file_solid);
                        let decoder = self
                            .decoder15
                            .get_or_insert_with(crate::codec::rar15_impl::Rar15Decoder::new);
                        let decoded =
                            decoder.decode_member(&packed, unp_size as usize, solid_cont);
                        match decoded {
                            Ok(out) => {
                                self.decoded_compressed = true;
                                if out.len() as u64 != unp_size
                                    || (unp_size > 0
                                        && crate::util::crc32(&out) != file_crc)
                                {
                                    failure =
                                        Some(data_crc_failure());
                                }
                                data = out;
                            }
                            Err(e2) => {
                                failure = Some(if encrypted {
                                    Error::PasswordIncorrect
                                } else {
                                    e2
                                })
                            }
                        }
                    } else if method != 0 && (unp_ver == 20 || unp_ver == 26) {
                        let packed = match packed_plain.take() {
                            Some(p) => p,
                            None => {
                                let mut p = vec![0u8; pack_size as usize];
                                self.inner.read_exact(&mut p)?;
                                p
                            }
                        };
                        let solid_cont =
                            self.solid_archive && self.decoded_compressed && file_solid;
                        let decoder = self
                            .decoder20
                            .get_or_insert_with(crate::codec::rar20_impl::Rar20Decoder::new);
                        let decoded = if solid_cont {
                            decoder.decode_member(&packed, unp_size as usize)
                        } else {
                            decoder.decode_non_solid_member(&packed, unp_size as usize)
                        };
                        match decoded {
                            Ok(out) => {
                                self.decoded_compressed = true;
                                if out.len() as u64 != unp_size
                                    || (unp_size > 0
                                        && crate::util::crc32(&out) != file_crc)
                                {
                                    failure =
                                        Some(data_crc_failure());
                                }
                                data = out;
                            }
                            Err(e2) => {
                                failure = Some(if encrypted {
                                    Error::PasswordIncorrect
                                } else {
                                    e2
                                })
                            }
                        }
                    } else if method != 0 && unp_ver >= 29 {
                        let packed = match packed_plain.take() {
                            Some(p) => p,
                            None => {
                                let mut p = vec![0u8; pack_size as usize];
                                self.inner.read_exact(&mut p)?;
                                p
                            }
                        };
                        let solid_cont =
                            self.solid_archive && self.decoded_compressed && file_solid;
                        let decoder = self
                            .decoder
                            .get_or_insert_with(crate::codec::rar29_impl::Rar29Decoder::new);
                        let decoded = if solid_cont {
                            decoder.decode_member(&packed, unp_size as usize)
                        } else {
                            decoder.decode_non_solid_member(&packed, unp_size as usize)
                        };
                        match decoded {
                            Ok(out) => {
                                self.decoded_compressed = true;
                                if out.len() as u64 != unp_size
                                    || (unp_size > 0
                                        && crate::util::crc32(&out) != file_crc)
                                {
                                    failure =
                                        Some(data_crc_failure());
                                }
                                data = out;
                            }
                            Err(e2) => {
                                failure = Some(if encrypted {
                                    Error::PasswordIncorrect
                                } else {
                                    e2
                                })
                            }
                        }
                    } else if method != 0 {
                        failure = Some(Error::unsupported_format(
                            "rar: RAR4 unpack version not supported",
                        ));
                        self.inner.seek(SeekFrom::Current(pack_size as i64))?;
                    } else {
                        let mut buf = match packed_plain.take() {
                            Some(p) => p,
                            None => {
                                let mut p = vec![0u8; pack_size as usize];
                                self.inner.read_exact(&mut p)?;
                                p
                            }
                        };
                        // 암호화 저장은 16바이트 정렬 패딩을 가지므로 원래 크기만 취한다.
                        buf.truncate(unp_size.min(buf.len() as u64) as usize);
                        if unp_size > 0
                            && (buf.len() as u64 != unp_size
                                || crate::util::crc32(&buf) != file_crc)
                        {
                            failure = Some(data_crc_failure());
                        }
                        data = buf;
                    }

                    let mut meta = if is_dir {
                        EntryMetadata::directory(name)
                    } else {
                        EntryMetadata::file(name)
                    };
                    if !is_dir {
                        meta.size = unp_size;
                        meta.compressed_size = pack_size;
                    }
                    meta.crc32 = file_crc;
                    meta.times.mtime = rar4_dos_to_unix(time);
                    if host_os == 3 && attr != 0 {
                        let mode = attr & 0o777;
                        if mode != 0 {
                            meta.permissions = if is_dir {
                                crate::metadata::Permissions::directory(mode)
                            } else {
                                crate::metadata::Permissions::regular(mode)
                            };
                        }
                    } else if attr & 0x01 != 0 && !is_dir {
                        meta.permissions = crate::metadata::Permissions::regular(0o444);
                    }
                    meta.method = CompressionMethod::Store;
                    if method == 5 && unp_ver >= 29 {
                        meta.method = CompressionMethod::Ppmd;
                    }
                    self.meta.entry_count += 1;
                    self.meta.total_size = self.meta.total_size.saturating_add(meta.size);
                    self.meta.compressed_size =
                        self.meta.compressed_size.saturating_add(meta.compressed_size);
                    self.current = Some(Rar4Current {
                        data: Cursor::new(data),
                        failure,
                    });
                    return Ok(Some(meta));
                }
                _ => {
                    // 나머지 블록은 헤더 뒤 자료 영역을 건너뜁니다.
                    let add_size = if flags & 0x8000 != 0 {
                        if rest.len() < 4 {
                            return Err(Error::corrupted("rar: short RAR4 block header"));
                        }
                        u32::from_le_bytes(rest[..4].try_into().unwrap()) as u64
                    } else {
                        0
                    };
                    if add_size > 0 {
                        self.inner.seek(SeekFrom::Current(add_size as i64))?;
                    }
                    continue;
                }
            }
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(current) = self.current.as_mut() else {
            return Ok(0);
        };
        if let Some(e) = current.failure.take() {
            return Err(e);
        }
        current.data.read(buf).map_err(Error::from)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let Some(current) = self.current.as_mut() else {
            return Ok(Vec::new());
        };
        if let Some(e) = current.failure.take() {
            return Err(e);
        }
        let mut out = Vec::new();
        current
            .data
            .read_to_end(&mut out)
            .map_err(Error::from)?;
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// 서명을 보고 RAR4 또는 RAR5 리더를 만든다.
// RAR 1.3 파일 체크섬: 바이트마다 더하고 왼쪽으로 1비트 회전한다.
fn rar13_checksum(data: &[u8]) -> u16 {
    let mut value: u16 = 0;
    for &byte in data {
        value = value.wrapping_add(byte as u16).rotate_left(1);
    }
    value
}

struct Rar13Current {
    data: Cursor<Vec<u8>>,
    failure: Option<Error>,
}

/// RAR 1.3 archive reader. Stored and unpack-15 compressed entries are
/// decoded, including encrypted payloads when a password is supplied.
/// Split entries fail explicitly on read.
pub struct Rar13Reader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<Rar13Current>,
    finished: bool,
    main_read: bool,
    solid_archive: bool,
    entries_seen: usize,
    decoder: crate::codec::rar15_impl::Rar15Decoder,
    password: Option<Vec<u8>>,
}

impl<R: Read + Seek> Rar13Reader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Self::new_with_password(inner, None)
    }

    pub fn new_with_password(mut inner: R, password: Option<&[u8]>) -> Result<Self> {
        let mut sig = [0u8; 4];
        inner.read_exact(&mut sig)?;
        if sig != RAR13_SIGNATURE {
            return Err(Error::invalid_header("rar: bad RAR13 signature"));
        }
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Rar,
                ..Default::default()
            },
            current: None,
            finished: false,
            main_read: false,
            solid_archive: false,
            entries_seen: 0,
            decoder: crate::codec::rar15_impl::Rar15Decoder::new(),
            password: password.map(|pw| pw.to_vec()),
        })
    }
}

impl<R: Read + Seek> FormatReader for Rar13Reader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        if !self.main_read {
            self.main_read = true;
            let mut hdr = [0u8; 3];
            self.inner.read_exact(&mut hdr)?;
            let head_size = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
            if head_size < 7 {
                return Err(Error::corrupted("rar: short RAR13 main header"));
            }
            self.solid_archive = hdr[2] & 0x08 != 0;
            if head_size > 7 {
                self.inner
                    .seek(SeekFrom::Current((head_size - 7) as i64))?;
            }
        }
        let mut prefix = [0u8; 21];
        match self.inner.read_exact(&mut prefix) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.finished = true;
                return Ok(None);
            }
            Err(e) => return Err(Error::from(e)),
        }
        let pack_size = u32::from_le_bytes(prefix[0..4].try_into().unwrap()) as u64;
        let unp_size = u32::from_le_bytes(prefix[4..8].try_into().unwrap()) as u64;
        let file_crc = u16::from_le_bytes([prefix[8], prefix[9]]);
        let head_size = u16::from_le_bytes([prefix[10], prefix[11]]) as usize;
        let time = u32::from_le_bytes(prefix[12..16].try_into().unwrap());
        let attr = prefix[16];
        let flags = prefix[17];
        let name_size = prefix[19] as usize;
        let method = prefix[20];
        if head_size < 21 + name_size {
            return Err(Error::corrupted("rar: short RAR13 file header"));
        }
        let mut rest = vec![0u8; head_size - 21];
        self.inner.read_exact(&mut rest)?;
        let name = crate::util::decode_name_cp949(&rest[..name_size]).replace('\\', "/");
        let encrypted = flags & 0x04 != 0;
        let split = flags & 0x03 != 0;
        let is_dir = attr & 0x10 != 0;
        let mut packed_plain: Option<Vec<u8>> = None;
        let mut encrypted_failure: Option<Error> = None;
        let mut packed_consumed = false;
        if encrypted {
            match &self.password {
                None => {
                    encrypted_failure = Some(Error::PasswordRequired);
                }
                Some(pw) => {
                    let mut packed = vec![0u8; pack_size as usize];
                    self.inner.read_exact(&mut packed)?;
                    packed_consumed = true;
                    crate::codec::rar_crypto::Rar13Cipher::new(pw)
                        .decrypt_in_place(&mut packed);
                    packed_plain = Some(packed);
                }
            }
        }
        let data_crc_failure = || {
            if encrypted {
                Error::PasswordIncorrect
            } else {
                Error::corrupted("rar: RAR13 data crc mismatch")
            }
        };

        let mut failure: Option<Error> = None;
        let mut data: Vec<u8> = Vec::new();
        if let Some(e2) = encrypted_failure {
            failure = Some(e2);
            if !packed_consumed {
                self.inner.seek(SeekFrom::Current(pack_size as i64))?;
            }
        } else if split {
            failure = Some(Error::unsupported_format(
                "rar: RAR13 split volumes not supported",
            ));
            self.inner.seek(SeekFrom::Current(pack_size as i64))?;
        } else if is_dir {
            self.inner.seek(SeekFrom::Current(pack_size as i64))?;
            self.entries_seen += 1;
        } else if method == 0 {
            let mut buf = match packed_plain.take() {
                Some(p) => p,
                None => {
                    let mut p = vec![0u8; pack_size as usize];
                    self.inner.read_exact(&mut p)?;
                    p
                }
            };
            if buf.len() as u64 != unp_size || rar13_checksum(&buf) != file_crc {
                failure = Some(data_crc_failure());
            } else {
                self.entries_seen += 1;
            }
            data = buf;
        } else {
            let packed = match packed_plain.take() {
                Some(p) => p,
                None => {
                    let mut p = vec![0u8; pack_size as usize];
                    self.inner.read_exact(&mut p)?;
                    p
                }
            };
            let solid_cont = self.solid_archive && self.entries_seen > 0;
            match self.decoder.decode_member(&packed, unp_size as usize, solid_cont) {
                Ok(out) => {
                    if out.len() as u64 != unp_size || rar13_checksum(&out) != file_crc {
                        failure = Some(data_crc_failure());
                    } else {
                        self.entries_seen += 1;
                    }
                    data = out;
                }
                Err(e2) => {
                    failure = Some(if encrypted {
                        Error::PasswordIncorrect
                    } else {
                        e2
                    })
                }
            }
        }

        let mut meta = if is_dir {
            EntryMetadata::directory(name)
        } else {
            EntryMetadata::file(name)
        };
        if !is_dir {
            meta.size = unp_size;
            meta.compressed_size = pack_size;
        }
        meta.crc32 = u32::from(file_crc);
        meta.times.mtime = rar4_dos_to_unix(time);
        if attr & 0x01 != 0 && !is_dir {
            meta.permissions = crate::metadata::Permissions::regular(0o444);
        }
        self.meta.entry_count += 1;
        self.meta.total_size = self.meta.total_size.saturating_add(meta.size);
        self.meta.compressed_size =
            self.meta.compressed_size.saturating_add(meta.compressed_size);
        self.current = Some(Rar13Current {
            data: Cursor::new(data),
            failure,
        });
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(current) = self.current.as_mut() else {
            return Ok(0);
        };
        if let Some(e) = current.failure.take() {
            return Err(e);
        }
        current.data.read(buf).map_err(Error::from)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let Some(current) = self.current.as_mut() else {
            return Ok(Vec::new());
        };
        if let Some(e) = current.failure.take() {
            return Err(e);
        }
        let mut out = Vec::new();
        current
            .data
            .read_to_end(&mut out)
            .map_err(Error::from)?;
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

pub fn open_reader<R: Read + Seek + 'static>(
    mut inner: R,
    password: Option<&[u8]>,
) -> Result<Box<dyn FormatReader>> {
    let start = inner.stream_position()?;
    let mut sig = [0u8; 8];
    inner.read_exact(&mut sig)?;
    let is_rar5 = sig == RAR5_SIGNATURE;
    let is_rar4 = sig[..7] == RAR4_SIGNATURE;
    let is_rar13 = sig[..4] == RAR13_SIGNATURE;
    inner.seek(SeekFrom::Start(start))?;
    if is_rar5 {
        Ok(Box::new(RarReader::new_with_password(inner, password)?))
    } else if is_rar4 {
        Ok(Box::new(Rar4Reader::new_with_password(inner, password)?))
    } else if is_rar13 {
        Ok(Box::new(Rar13Reader::new_with_password(inner, password)?))
    } else {
        Err(Error::invalid_header("rar: bad signature"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 테스트용 vint 인코더입니다.
    fn vint(mut n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (n & 0x7F) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
        out
    }

    // 일반 블록을 만들어서 돌려줍니다.
    fn block(
        block_type: u64,
        header_flags: u64,
        specific: &[u8],
        extra: &[u8],
        data_size: Option<u64>,
    ) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend(vint(block_type));
        header.extend(vint(header_flags));
        if header_flags & 0x0001 != 0 {
            header.extend(vint(extra.len() as u64));
        }
        if header_flags & 0x0002 != 0 {
            header.extend(vint(data_size.unwrap_or(0)));
        }
        header.extend(specific);
        header.extend(extra);
        let mut out = Vec::new();
        // CRC 범위에는 헤더 크기 바이트도 포함됩니다.
        let size_vint = vint(header.len() as u64);
        let mut crc_input = size_vint.clone();
        crc_input.extend(&header);
        out.extend(crate::util::crc32(&crc_input).to_le_bytes());
        out.extend(size_vint);
        out.extend(header);
        out
    }

    // 작은 RAR5 아카이브를 만들어서 돌려줍니다.
    fn archive_with_file(method: u64, encrypted: bool, content: &[u8]) -> Vec<u8> {
        let mut out = RAR5_SIGNATURE.to_vec();
        // 메인 헤더는 보관 플래그 0만 넣습니다.
        out.extend(block(1, 0, &vint(0), &[], None));
        // 파일 헤더의 고유 필드를 규격 순서로 만듭니다.
        let name = b"hello.txt";
        let mut specific = Vec::new();
        specific.extend(vint(0b110));
        specific.extend(vint(content.len() as u64));
        specific.extend(vint(0));
        specific.extend(1_700_000_000u32.to_le_bytes());
        specific.extend(crate::util::crc32(content).to_le_bytes());
        specific.extend(vint(method << 7));
        specific.extend(vint(0));
        specific.extend(vint(name.len() as u64));
        specific.extend(name);
        // 암호화 기록이 있을 때만 확장 영역을 만듭니다.
        let (flags, extra) = if encrypted {
            let mut record = Vec::new();
            record.extend(vint(1));
            record.extend(vec![0u8; 45]);
            let mut sized = Vec::new();
            sized.extend(vint(record.len() as u64));
            sized.extend(record);
            (0x0003, sized)
        } else {
            (0x0002, Vec::new())
        };
        out.extend(block(
            2,
            flags,
            &specific,
            &extra,
            Some(content.len() as u64),
        ));
        out.extend(content);
        out.extend(block(5, 0, &vint(0), &[], None));
        out
    }

    #[test]
    fn stored_file_roundtrip() {
        // 저장 방식으로 만든 아카이브를 읽습니다.
        let bytes = archive_with_file(0, false, b"hello rar");
        let mut reader = RarReader::new(Cursor::new(bytes)).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.size, 9);
        assert_eq!(meta.crc32, crate::util::crc32(b"hello rar"));
        assert_eq!(reader.read_to_end().unwrap(), b"hello rar");
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn compressed_method_invalid_data_is_error() {
        // 가짜 압축 데이터는 디코딩 단계에서 오류가 납니다.
        let bytes = archive_with_file(2, false, b"hello rar");
        let mut reader = RarReader::new(Cursor::new(bytes)).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "hello.txt");
        assert!(reader.read_to_end().is_err());
    }

    #[test]
    fn encrypted_file_is_explicit_error() {
        // 암호화 기록이 있으면 본문 읽기가 명시적 오류를 냅니다.
        let bytes = archive_with_file(0, true, b"hello rar");
        let mut reader = RarReader::new(Cursor::new(bytes)).unwrap();
        let _meta = reader.next_entry().unwrap().unwrap();
        assert!(matches!(reader.read_to_end(), Err(Error::PasswordRequired)));
    }

    #[test]
    fn rar4_signature_is_unsupported() {
        // RAR4 서명은 명시적 미지원 오류를 냅니다.
        let mut bytes = RAR4_SIGNATURE.to_vec();
        bytes.extend(vec![0u8; 16]);
        assert!(matches!(
            RarReader::new(Cursor::new(bytes)),
            Err(Error::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn bad_header_crc_is_error() {
        // 메인 헤더 CRC를 깨면 다음 블록 읽기에서 오류가 납니다.
        let mut bytes = archive_with_file(0, false, b"hello rar");
        bytes[8] ^= 0xFF;
        let mut reader = RarReader::new(Cursor::new(bytes)).unwrap();
        assert!(reader.next_entry().is_err());
    }

    #[test]
    fn compressed_fixture_roundtrip() {
        // 실제 RAR5 압축 파일 하나를 풀고 헤더 CRC와 비교합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar5_compressed.rar");
        let mut reader = RarReader::new(Cursor::new(&bytes[..])).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "test.bin");
        assert_eq!(meta.size, 1200);
        let data = reader.read_to_end().unwrap();
        assert_eq!(data.len(), 1200);
        assert_eq!(crate::util::crc32(&data), meta.crc32);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn multiple_files_fixture_roundtrip() {
        // 압축 파일 네 개가 든 실제 RAR5 파일을 모두 풀어 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar5_multiple_files.rar");
        let mut reader = RarReader::new(Cursor::new(&bytes[..])).unwrap();
        let mut names = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            assert_eq!(data.len() as u64, meta.size);
            assert_eq!(crate::util::crc32(&data), meta.crc32);
            names.push(meta.name.clone());
        }
        assert_eq!(names, ["test1.bin", "test2.bin", "test3.bin", "test4.bin"]);
    }

    #[test]
    fn solid_fixture_roundtrip() {
        // 솔리드 항목 셋을 풀어서 각 파일이 예상 내용과 같은지 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar5-solid.rar");
        let body_expected = include_bytes!("../../tests/fixtures/rar5-body.expected");
        let note_expected = include_bytes!("../../tests/fixtures/rar5-note.expected");
        let second_expected = include_bytes!("../../tests/fixtures/rar5-solid-second.expected");
        let mut reader = RarReader::new(Cursor::new(&bytes[..])).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            assert_eq!(data.len() as u64, meta.size, "{}", meta.name);
            assert_eq!(crate::util::crc32(&data), meta.crc32, "{}", meta.name);
            seen.push((meta.name.clone(), data));
        }
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].0, "body.txt");
        assert_eq!(seen[0].1, body_expected);
        assert_eq!(seen[1].0, "note.txt");
        assert_eq!(seen[1].1, note_expected);
        assert_eq!(seen[2].0, "second.txt");
        assert_eq!(seen[2].1, second_expected);
    }

    #[test]
    fn reads_password_aes() {
        // 비밀번호로 암호화된 파일을 풉니다.
        let bytes = include_bytes!("../../tests/fixtures/password_aes.rar");
        let mut reader =
            RarReader::new_with_password(Cursor::new(&bytes[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.size, 30);
        let data = reader.read_to_end().unwrap();
        assert_eq!(data.len(), 30);
        // 잘못된 비밀번호는 오류가 납니다.
        let mut bad =
            RarReader::new_with_password(Cursor::new(&bytes[..]), Some(b"wrong-password")).unwrap();
        let _ = bad.next_entry().unwrap().unwrap();
        assert!(bad.read_to_end().is_err());
        // 비밀번호 없이는 오류가 납니다.
        let mut none = RarReader::new(Cursor::new(&bytes[..])).unwrap();
        let _ = none.next_entry().unwrap().unwrap();
        assert!(none.read_to_end().is_err());
    }

    #[test]
    fn reads_password_crc32() {
        // CRC 필드가 있는 암호화 파일을 풉니다.
        let bytes = include_bytes!("../../tests/fixtures/password_crc32.rar");
        let mut reader =
            RarReader::new_with_password(Cursor::new(&bytes[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "hello.txt");
        let data = reader.read_to_end().unwrap();
        assert_eq!(data.len(), 30);
    }

    #[test]
    fn reads_header_encrypted() {
        // 헤더까지 암호화된 아카이브를 풉니다.
        let bytes = include_bytes!("../../tests/fixtures/header_encrypted.rar");
        let mut reader =
            RarReader::new_with_password(Cursor::new(&bytes[..]), Some(b"password")).unwrap();
        let mut count = 0usize;
        while let Some(_meta) = reader.next_entry().unwrap() {
            let _data = reader.read_to_end().unwrap();
            count += 1;
        }
        assert!(count >= 1);
    }

    fn rar4_block(block_type: u8, flags: u16, rest: &[u8]) -> Vec<u8> {
        let head_size = 7 + rest.len();
        let mut out = vec![0u8, 0, block_type];
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(head_size as u16).to_le_bytes());
        out.extend_from_slice(rest);
        let crc = (crate::util::crc32(&out[2..]) & 0xFFFF) as u16;
        out[0..2].copy_from_slice(&crc.to_le_bytes());
        out
    }

    #[test]
    fn rar4_stored_roundtrip() {
        // 저장 방식 RAR4를 합성해 읽습니다.
        let data = b"hello rar4 stored world";
        let dos_time: u32 = ((2020 - 1980) << 25) | (1 << 21) | (2 << 16) | (3 << 11) | (4 << 5) | 3;
        let mut file_rest = Vec::new();
        file_rest.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file_rest.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file_rest.push(3);
        file_rest.extend_from_slice(&crate::util::crc32(data).to_le_bytes());
        file_rest.extend_from_slice(&dos_time.to_le_bytes());
        file_rest.push(29);
        file_rest.push(0);
        file_rest.extend_from_slice(&9u16.to_le_bytes());
        file_rest.extend_from_slice(&0o100644u32.to_le_bytes());
        file_rest.extend_from_slice(b"hello.txt");
        let mut archive = RAR4_SIGNATURE.to_vec();
        archive.extend(rar4_block(0x73, 0, &[0u8; 6]));
        archive.extend(rar4_block(0x74, 0, &file_rest));
        archive.extend_from_slice(data);
        archive.extend(rar4_block(0x7B, 0, &[]));
        let mut reader = Rar4Reader::new(Cursor::new(archive)).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.size, data.len() as u64);
        assert_eq!(meta.times.mtime, 1_577_934_246);
        assert_eq!(reader.read_to_end().unwrap(), data);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn rar4_real_fixture_lists_entries() {
        // 실제 RAR 도구로 만든 RAR4의 항목 목록을 읽습니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_set.rar");
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let mut names: Vec<String> = Vec::new();
        let mut saw_unsupported = false;
        while let Some(meta) = reader.next_entry().unwrap() {
            names.push(meta.name.clone());
            if reader.read_to_end().is_err() {
                saw_unsupported = true;
            }
        }
        assert!(names.iter().any(|n| n == "game/config/settings.ini"), "{names:?}");
        assert!(names.iter().any(|n| n == "game/many/file03.txt"), "{names:?}");
        assert!(saw_unsupported);
    }

    #[test]
    fn rar4_unpack29_extracts_settings() {
        // unpack 29 LZ 항목을 참조 디코더 출력과 바이트 단위로 대조합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_lz.rar");
        let expected = include_bytes!("../../tests/fixtures/rar4_settings.expected");
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let mut saw_settings = false;
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            assert_eq!(data.len() as u64, meta.size, "{}", meta.name);
            if meta.name == "game/config/settings.ini" {
                assert_eq!(data.as_slice(), expected);
                saw_settings = true;
            }
        }
        assert!(saw_settings);
    }

    #[test]
    fn rar4_ppmd29_extracts() {
        // 참조 라이터가 만든 unpack 29 PPMd 아카이브를 해독합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_ppmd29.rar");
        let mut seed = 0x1234_5678u32;
        let words: [&[u8]; 8] = [
            b"alpha ", b"beta ", b"gamma ", b"delta ", b"epsilon ", b"zeta ", b"eta ",
            b"theta ",
        ];
        let mut expected = Vec::new();
        while expected.len() < 150_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            expected.extend_from_slice(words[((seed >> 16) % 8) as usize]);
        }
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-ppmd.txt");
        assert_eq!(reader.read_to_end().unwrap(), expected);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn rar4_standard_filters_extract() {
        // E8와 Delta 표준 VM 필터가 적용된 unpack 29 아카이브를 해독합니다.
        let e8 = include_bytes!("../../tests/fixtures/rar4_e8.rar");
        let mut reader = open_reader(Cursor::new(&e8[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-e8.bin");
        let expected = b"\xe8\x00\x00\x00\x00facade rar29 e8 filter payload\n".repeat(12);
        assert_eq!(reader.read_to_end().unwrap(), expected);

        let delta = include_bytes!("../../tests/fixtures/rar4_delta.rar");
        let mut reader = open_reader(Cursor::new(&delta[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-delta.bin");
        let expected: Vec<u8> = (0..20000u32).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
        assert_eq!(reader.read_to_end().unwrap(), expected);

        let itanium = include_bytes!("../../tests/fixtures/rar4_itanium.rar");
        let mut reader = open_reader(Cursor::new(&itanium[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-itanium.bin");
        let mut expected = vec![0u8; 48];
        expected[16] = 22;
        expected[21] = 20;
        expected.extend_from_slice(b"facade rar29 itanium filter payload\n");
        assert_eq!(reader.read_to_end().unwrap(), expected);

        let rgb = include_bytes!("../../tests/fixtures/rar4_rgb.rar");
        let mut reader = open_reader(Cursor::new(&rgb[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-rgb.bin");
        let expected: Vec<u8> = (0..96u32).map(|i| ((i * 37 + 17) & 0xff) as u8).collect();
        assert_eq!(reader.read_to_end().unwrap(), expected);

        let audio = include_bytes!("../../tests/fixtures/rar4_audio.rar");
        let mut reader = open_reader(Cursor::new(&audio[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-audio.bin");
        let expected: Vec<u8> = (0..8192u32).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        assert_eq!(reader.read_to_end().unwrap(), expected);
    }

    #[test]
    fn rar4_solid_e8_extracts() {
        // 솔리드 unpack 29 아카이브의 두 항목을 이어서 해독합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_solid_e8.rar");
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let first = b"\xe8\x00\x00\x00\x00facade rar29 solid e8 first payload\n".repeat(12);
        let second = b"\xe8\x00\x00\x00\x00facade rar29 solid e8 second payload\n".repeat(12);
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-solid-e8-first.bin");
        assert_eq!(reader.read_to_end().unwrap(), first);
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-solid-e8-second.bin");
        assert_eq!(reader.read_to_end().unwrap(), second);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn rar13_fixtures_extract() {
        // 실제 RAR 1.3 아카이브의 저장/압축/솔리드 항목을 해독합니다.
        let big = include_bytes!("../../tests/fixtures/rar15_big.rar");
        let mut reader = open_reader(Cursor::new(&big[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "BIG80K.TXT");
        assert_eq!(meta.size, 81920);
        assert_eq!(reader.read_to_end().unwrap().len(), 81920);
        assert!(reader.next_entry().unwrap().is_none());

        let solid = include_bytes!("../../tests/fixtures/rar15_solid.rar");
        let mut reader = open_reader(Cursor::new(&solid[..]), None).unwrap();
        let mut sizes = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            assert_eq!(reader.read_to_end().unwrap().len() as u64, meta.size);
            sizes.push(meta.size);
        }
        assert_eq!(sizes, [81920, 33, 10]);

        let repeat = include_bytes!("../../tests/fixtures/rar15_repeat.rar");
        let mut reader = open_reader(Cursor::new(&repeat[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "REPEATB.BIN");
        assert_eq!(reader.read_to_end().unwrap().len(), 8192);
    }

    #[test]
    fn acid_archive_extracts() {
        // unpack 20 torture 아카이브의 전 항목이 CRC 검증과 함께 읽힙니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_acid.rar");
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let mut count = 0usize;
        while let Some(meta) = reader.next_entry().unwrap() {
            assert_eq!(reader.read_to_end().unwrap().len() as u64, meta.size, "{}", meta.name);
            count += 1;
        }
        assert_eq!(count, 28);
    }

    #[test]
    fn rar13_encrypted_extracts() {
        // RAR 1.3 암호 항목(압축/저장)을 해독하고 비밀번호 오류를 확인합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar13_password.rar");
        let expected = include_bytes!("../../tests/fixtures/rar13_readme.expected");
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "README");
        assert!(matches!(reader.read_to_end(), Err(Error::PasswordRequired)));
        let mut reader = open_reader(Cursor::new(&bytes[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "README");
        assert_eq!(reader.read_to_end().unwrap(), expected);
        let mut reader = open_reader(Cursor::new(&bytes[..]), Some(b"wrong")).unwrap();
        let _ = reader.next_entry().unwrap();
        assert!(matches!(reader.read_to_end(), Err(Error::PasswordIncorrect)));

        let stored = include_bytes!("../../tests/fixtures/rar13_store_password.rar");
        let mut reader = open_reader(Cursor::new(&stored[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "SECRET.TXT");
        assert_eq!(reader.read_to_end().unwrap(), b"Stored encrypted fixture.\r\n");
    }

    #[test]
    fn rar4_encrypted_data_and_headers_extract() {
        // 데이터 암호와 헤더 암호 아카이브를 해독합니다.
        let bytes = include_bytes!("../../tests/fixtures/rar4_enc_data.rar");
        let expected = b"\xe8\x00\x00\x00\x00facade rar29 encrypted e8 payload\n".repeat(12);
        let mut reader = open_reader(Cursor::new(&bytes[..]), None).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-encrypted-e8.bin");
        assert!(matches!(reader.read_to_end(), Err(Error::PasswordRequired)));
        let mut reader = open_reader(Cursor::new(&bytes[..]), Some(b"wrong")).unwrap();
        let _ = reader.next_entry().unwrap();
        assert!(reader.read_to_end().is_err());
        let mut reader = open_reader(Cursor::new(&bytes[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar29-encrypted-e8.bin");
        assert_eq!(reader.read_to_end().unwrap(), expected);
        assert!(reader.next_entry().unwrap().is_none());

        let hbytes = include_bytes!("../../tests/fixtures/rar4_enc_header.rar");
        let hexpected =
            b"\xe8\x00\x00\x00\x00facade rar30 header encrypted e8 payload\n".repeat(12);
        let mut reader = open_reader(Cursor::new(&hbytes[..]), None).unwrap();
        assert!(matches!(reader.next_entry(), Err(Error::PasswordRequired)));
        let mut reader = open_reader(Cursor::new(&hbytes[..]), Some(b"wrong")).unwrap();
        assert!(matches!(reader.next_entry(), Err(Error::PasswordIncorrect)));
        let mut reader = open_reader(Cursor::new(&hbytes[..]), Some(b"password")).unwrap();
        let meta = reader.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "rar30-header-encrypted-e8.bin");
        assert_eq!(reader.read_to_end().unwrap(), hexpected);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn rar_writer_roundtrip() {
        // 자체 쓰기로 만든 RAR5를 다시 읽어 내용이 같은지 확인합니다.
        assert!(Format::Rar.supports_write());
        assert!(Format::Rar.supports_read());
        let text = b"hello rar world, hello rar world. ".repeat(100);
        let randomish: Vec<u8> = (0..5000u32).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Rar)).unwrap();
        writer.add_data("dir/text.txt", &text).unwrap();
        writer.add_data("empty.txt", b"").unwrap();
        writer.add_data("data.bin", &randomish).unwrap();
        writer.add_data("one.txt", b"x").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = RarReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "dir/text.txt");
        assert_eq!(reader.read_to_end().unwrap(), text);
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "empty.txt");
        assert_eq!(reader.read_to_end().unwrap(), b"");
        let m3 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m3.name, "data.bin");
        assert_eq!(reader.read_to_end().unwrap(), randomish);
        let m4 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m4.name, "one.txt");
        assert_eq!(reader.read_to_end().unwrap(), b"x");
        assert!(reader.next_entry().unwrap().is_none());
    }
}
