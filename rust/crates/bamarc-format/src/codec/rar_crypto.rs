//! RAR 1.3-4.x 암호 계열 (스트림/블록 암호와 KDF).
//!
//! unpack 버전에 따라 암호가 갈린다: 1.3은 3바이트 키 스트림,
//! 15는 CRC 기반 XOR 스트림, 20/26은 자체 블록 암호,
//! 29 이상은 솔트를 쓰는 AES-128-CBC(SHA-1 KDF)이다.

use crate::crypto::{Aes, Sha1};
use crate::error::{Error, Result};

/// 참조 도구가 유지하는 비밀번호 상한(문자 127개)이다.
pub const MAX_PASSWORD_CHARS: usize = 127;

/// 비밀번호를 참조 규칙대로 자른다. UTF-8이 아니면 바이트 단위로 센다.
pub fn clamp_rar_password(password: &[u8]) -> &[u8] {
    match std::str::from_utf8(password) {
        Ok(text) => match text.char_indices().nth(MAX_PASSWORD_CHARS) {
            Some((byte_offset, _)) => &password[..byte_offset],
            None => password,
        },
        Err(_) => &password[..password.len().min(MAX_PASSWORD_CHARS)],
    }
}

fn crc32_table_entry(byte: u8) -> u32 {
    // 표준 CRC-32(반사, 다항식 0xEDB88320) 테이블 항목.
    let mut crc = u32::from(byte);
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            (crc >> 1) ^ 0xEDB8_8320
        } else {
            crc >> 1
        };
    }
    crc
}

/// RAR 1.3 스트림 암호. decrypt는 키를 진전시키며 뺀다.
#[derive(Clone)]
pub struct Rar13Cipher {
    key: [u8; 3],
}

impl Rar13Cipher {
    pub fn new(password: &[u8]) -> Self {
        let password = clamp_rar_password(password);
        let mut key = [0u8; 3];
        for &byte in password {
            key[0] = key[0].wrapping_add(byte);
            key[1] ^= byte;
            key[2] = key[2].wrapping_add(byte).rotate_left(1);
        }
        Self { key }
    }
    pub fn decrypt_in_place(&mut self, data: &mut [u8]) {
        for byte in data {
            *byte = self.decrypt_byte(*byte);
        }
    }
    fn decrypt_byte(&mut self, byte: u8) -> u8 {
        self.advance();
        byte.wrapping_sub(self.key[0])
    }
    fn advance(&mut self) {
        self.key[1] = self.key[1].wrapping_add(self.key[2]);
        self.key[0] = self.key[0].wrapping_add(self.key[1]);
    }
}

/// RAR 1.5 XOR 스트림 암호. 암호화와 복호화가 같은 연산이다.
#[derive(Clone)]
pub struct Rar15Cipher {
    key: [u16; 4],
}

impl Rar15Cipher {
    pub fn new(password: &[u8]) -> Self {
        let password = clamp_rar_password(password);
        let password = password.split(|&byte| byte == 0).next().unwrap_or(password);
        // 참조 구현의 crc32_raw는 최종 XOR을 하지 않은 내부 상태이다.
        let password_crc = crate::util::crc32(password) ^ 0xffff_ffff;
        let mut key = [
            (password_crc & 0xffff) as u16,
            (password_crc >> 16) as u16,
            0,
            0,
        ];
        for &byte in password {
            let crc = crc32_table_entry(byte);
            key[2] ^= u16::from(byte) ^ crc as u16;
            key[3] = key[3].wrapping_add(u16::from(byte).wrapping_add((crc >> 16) as u16));
        }
        Self { key }
    }
    pub fn crypt_in_place(&mut self, data: &mut [u8]) {
        for byte in data {
            *byte ^= self.next_mask();
        }
    }
    fn next_mask(&mut self) -> u8 {
        self.key[0] = self.key[0].wrapping_add(0x1234);
        let crc = crc32_table_entry(((self.key[0] & 0x01fe) >> 1) as u8);
        self.key[1] ^= crc as u16;
        self.key[2] = self.key[2].wrapping_sub((crc >> 16) as u16);
        self.key[0] ^= self.key[2];
        self.key[3] = self.key[3].rotate_right(1) ^ self.key[1];
        self.key[3] = self.key[3].rotate_right(1);
        self.key[0] ^= self.key[3];
        (self.key[0] >> 8) as u8
    }
}

const RAR20_INIT_SUBST: [u8; 256] = [
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42, 232, 1, 177, 233, 14,
    88, 219, 25, 223, 195, 244, 90, 87, 239, 153, 137, 255, 199, 147, 70, 92, 66, 246, 13, 216, 40,
    62, 29, 217, 230, 86, 6, 71, 24, 171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44,
    235, 107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32, 193, 143, 36, 158, 124, 247,
    187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251, 97, 110, 54, 229, 115, 57, 152,
    94, 105, 243, 212, 55, 209, 245, 63, 11, 164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188,
    127, 17, 248, 51, 207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7, 122,
    38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80, 131, 3, 85, 206, 145, 79,
    154, 142, 159, 220, 201, 133, 74, 64, 20, 129, 224, 185, 138, 103, 173, 182, 43, 34, 254, 82,
    198, 151, 231, 180, 58, 10, 118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148,
    108, 161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225, 0, 46, 169, 186,
    68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52, 116, 184, 160, 96, 109, 37, 30, 106, 140,
    104, 150, 5, 204, 117, 112, 84,
];
const RAR20_INIT_KEY: [u32; 4] = [0xd3a3_b879, 0x3f6d_12f7, 0x7515_a235, 0xa4e7_f123];

/// RAR 2.0 블록 암호. 16바이트 블록을 암호문 피드백으로 연속 복호한다.
pub struct Rar20Cipher {
    key: [u32; 4],
    subst: [u8; 256],
}

impl Rar20Cipher {
    pub fn new(password: &[u8]) -> Self {
        let mut cipher = Self {
            key: RAR20_INIT_KEY,
            subst: RAR20_INIT_SUBST,
        };
        cipher.set_key(password);
        cipher
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::corrupted("rar20 cipher: input is not block aligned"));
        }
        for block in data.as_chunks_mut::<16>().0.iter_mut() {
            self.decrypt_block(block);
        }
        Ok(())
    }

    fn set_key(&mut self, password: &[u8]) {
        let password = clamp_rar_password(password);
        for j in 0..=255u32 {
            for i in (0..password.len()).step_by(2) {
                let n1_index = password[i].wrapping_sub(j as u8);
                let next = password.get(i + 1).copied().unwrap_or(0);
                let n2_index = next.wrapping_add(j as u8);
                let mut n1 = crc32_table_entry(n1_index) as u8;
                let n2 = crc32_table_entry(n2_index) as u8;
                let mut k = 1usize;
                while n1 != n2 {
                    self.subst.swap(n1 as usize, (n1 as usize + i + k) & 0xff);
                    n1 = n1.wrapping_add(1);
                    k += 1;
                }
            }
        }
        let padded_len = password.len().div_ceil(16) * 16;
        let mut padded = vec![0u8; padded_len];
        padded[..password.len()].copy_from_slice(password);
        for block in padded.as_chunks_mut::<16>().0.iter_mut() {
            self.encrypt_block(block);
        }
    }

    fn encrypt_block(&mut self, block: &mut [u8]) {
        let (mut a, mut b, mut c, mut d) = self.load_block(block);
        for i in 0..32 {
            (a, b, c, d) = self.round(i, a, b, c, d);
        }
        write_rar20_block(block, c ^ self.key[0], d ^ self.key[1], a ^ self.key[2], b ^ self.key[3]);
        self.update_keys(block);
    }

    pub fn decrypt_block(&mut self, block: &mut [u8; 16]) {
        let saved = *block;
        let (mut a, mut b, mut c, mut d) = self.load_block(block);
        for i in (0..32).rev() {
            (a, b, c, d) = self.round(i, a, b, c, d);
        }
        write_rar20_block(block, c ^ self.key[0], d ^ self.key[1], a ^ self.key[2], b ^ self.key[3]);
        self.update_keys(&saved);
    }

    fn load_block(&self, block: &[u8]) -> (u32, u32, u32, u32) {
        (
            u32::from_le_bytes(block[0..4].try_into().unwrap()) ^ self.key[0],
            u32::from_le_bytes(block[4..8].try_into().unwrap()) ^ self.key[1],
            u32::from_le_bytes(block[8..12].try_into().unwrap()) ^ self.key[2],
            u32::from_le_bytes(block[12..16].try_into().unwrap()) ^ self.key[3],
        )
    }

    fn round(&self, i: usize, a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
        let t = c.wrapping_add(d.rotate_left(11)) ^ self.key[i & 3];
        let ta = a ^ self.subst_long(t);
        let t = (d ^ c.rotate_left(17)).wrapping_add(self.key[i & 3]);
        let tb = b ^ self.subst_long(t);
        (c, d, ta, tb)
    }

    fn subst_long(&self, value: u32) -> u32 {
        u32::from(self.subst[(value & 0xff) as usize])
            | (u32::from(self.subst[((value >> 8) & 0xff) as usize]) << 8)
            | (u32::from(self.subst[((value >> 16) & 0xff) as usize]) << 16)
            | (u32::from(self.subst[((value >> 24) & 0xff) as usize]) << 24)
    }

    fn update_keys(&mut self, block: &[u8]) {
        for chunk in block.as_chunks::<4>().0.iter() {
            self.key[0] ^= crc32_table_entry(chunk[0]);
            self.key[1] ^= crc32_table_entry(chunk[1]);
            self.key[2] ^= crc32_table_entry(chunk[2]);
            self.key[3] ^= crc32_table_entry(chunk[3]);
        }
    }
}

fn write_rar20_block(block: &mut [u8], a: u32, b: u32, c: u32, d: u32) {
    block[0..4].copy_from_slice(&a.to_le_bytes());
    block[4..8].copy_from_slice(&b.to_le_bytes());
    block[8..12].copy_from_slice(&c.to_le_bytes());
    block[12..16].copy_from_slice(&d.to_le_bytes());
}

const RAR30_HASH_ROUNDS: u32 = 0x40000;

/// RAR 3.x AES-128-CBC 암호. 키는 SHA-1 KDF로 유도한다.
#[derive(Clone)]
pub struct Rar30Cipher {
    key: [u8; 16],
    iv: [u8; 16],
}

impl Rar30Cipher {
    pub fn new(password: &[u8], salt: Option<[u8; 8]>) -> Result<Self> {
        let (key, iv) = derive_rar30_key_iv(password, salt)?;
        Ok(Self { key, iv })
    }

    /// 캐시된 키를 재사용해 헤더 암호를 만든다.
    pub fn from_key_iv(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    pub fn key_iv(&self) -> ([u8; 16], [u8; 16]) {
        (self.key, self.iv)
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::corrupted("rar30 cipher: input is not block aligned"));
        }
        for block in data.as_chunks_mut::<16>().0.iter_mut() {
            self.decrypt_block(block);
        }
        Ok(())
    }

    pub fn decrypt_block(&mut self, block: &mut [u8; 16]) {
        let ciphertext = *block;
        let mut aes = Aes::new(&self.key).expect("AES-128 key length");
        aes.decrypt_block(block);
        for (byte, iv_byte) in block.iter_mut().zip(self.iv) {
            *byte ^= iv_byte;
        }
        self.iv = ciphertext;
    }
}

fn derive_rar30_key_iv(password: &[u8], salt: Option<[u8; 8]>) -> Result<([u8; 16], [u8; 16])> {
    let password = clamp_rar_password(password);
    let text = std::str::from_utf8(password)
        .map_err(|_| Error::corrupted("rar30 cipher: password is not utf-8"))?;
    let mut raw = Vec::new();
    for code_unit in text.encode_utf16() {
        raw.extend_from_slice(&code_unit.to_le_bytes());
    }
    if let Some(salt) = salt {
        raw.extend_from_slice(&salt);
    }
    if raw.len() < 64 {
        Ok(derive_rar30_fast(&raw))
    } else {
        Ok(derive_rar30_slow(&mut raw))
    }
}

fn derive_rar30_fast(raw: &[u8]) -> ([u8; 16], [u8; 16]) {
    let mut sha1 = Sha1::new();
    let mut iv = [0u8; 16];
    for i in 0..RAR30_HASH_ROUNDS {
        sha1.update(raw);
        sha1.update(&[
            (i & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            ((i >> 16) & 0xff) as u8,
        ]);
        if i.is_multiple_of(RAR30_HASH_ROUNDS / 16) {
            let digest = sha1.clone().finalize();
            iv[(i / (RAR30_HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let digest = sha1.finalize();
    let mut key = [0u8; 16];
    for (word_index, chunk) in digest[..16].as_chunks::<4>().0.iter().enumerate() {
        key[word_index * 4..word_index * 4 + 4]
            .copy_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    (key, iv)
}

fn derive_rar30_slow(raw_in: &mut Vec<u8>) -> ([u8; 16], [u8; 16]) {
    let raw_size = raw_in.len();
    raw_in.resize(raw_size + 64, 0);
    let raw = raw_in;
    let mut sha1 = Sha1::new();
    let mut iv = [0u8; 16];
    let mut pos = 0u32;
    for i in 0..RAR30_HASH_ROUNDS {
        sha1.update(&raw[..raw_size]);
        let end_pos = (pos + raw_size as u32) & !(64 - 1);
        if end_pos > pos + 64 {
            let mut cur_pos = (pos & !(64 - 1)) + 64;
            while cur_pos != end_pos {
                let offset = (cur_pos - pos) as usize;
                update_rar30_password_data(&mut raw[offset..offset + 64]);
                cur_pos += 64;
            }
        }
        pos = pos.wrapping_add(raw_size as u32);
        sha1.update(&[
            (i & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            ((i >> 16) & 0xff) as u8,
        ]);
        pos = pos.wrapping_add(3);
        if i.is_multiple_of(RAR30_HASH_ROUNDS / 16) {
            let digest = sha1.clone().finalize();
            iv[(i / (RAR30_HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let digest = sha1.finalize();
    let mut key = [0u8; 16];
    for (word_index, chunk) in digest[..16].as_chunks::<4>().0.iter().enumerate() {
        key[word_index * 4..word_index * 4 + 4]
            .copy_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    (key, iv)
}

fn update_rar30_password_data(data: &mut [u8]) {
    let mut w = [0u32; 80];
    for (i, chunk) in data.as_chunks::<4>().0.iter().take(16).enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    for (i, word) in w[64..80].iter().enumerate() {
        data[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rar13_cipher_matches_vector() {
        // encrypt 방향 벡터의 복호화 대조: 암호문을 넣으면 평문이 된다.
        let mut encrypted = [
            0x37, 0xcd, 0xaa, 0xbd, 0x10, 0x4e, 0x6f, 0x6e, 0xb5, 0x30, 0xe6,
        ];
        Rar13Cipher::new(b"password").decrypt_in_place(&mut encrypted);
        assert_eq!(&encrypted, b"hello world");
    }

    #[test]
    fn rar15_cipher_matches_vector() {
        let mut data = [
            0x2b, 0xb9, 0xf3, 0x9c, 0x41, 0xa6, 0xaa, 0xe7, 0x1a, 0x7a, 0x7b,
        ];
        Rar15Cipher::new(b"password").crypt_in_place(&mut data);
        assert_eq!(&data, b"hello world");
    }

    #[test]
    fn rar20_cipher_matches_vector() {
        let mut data = [
            0xb7, 0x14, 0x54, 0x5a, 0x55, 0x8b, 0xca, 0xf7, 0xbc, 0x18, 0x38, 0x17, 0x1d, 0x9e,
            0x31, 0xab, 0x81, 0x40, 0x72, 0xfe, 0x02, 0x76, 0x76, 0x65, 0x4a, 0xa5, 0x3f, 0x4b,
            0xb3, 0x0c, 0xad, 0x07,
        ];
        Rar20Cipher::new(b"password").decrypt_in_place(&mut data).unwrap();
        assert_eq!(&data, b"0123456789abcdefRAR2.0 block pad");
    }

    #[test]
    fn rar30_cipher_matches_vector() {
        let salt = Some([1, 2, 3, 4, 5, 6, 7, 8]);
        let mut data = [
            0x5e, 0x59, 0xce, 0xa1, 0x16, 0xca, 0xa2, 0x1d, 0x4d, 0xc5, 0x05, 0xeb, 0xa9, 0x3f,
            0x7b, 0xcd, 0x0d, 0x04, 0xff, 0xea, 0x60, 0x67, 0x3d, 0xaf, 0x6a, 0x8f, 0x02, 0xb2,
            0x03, 0xc8, 0x7d, 0xde,
        ];
        Rar30Cipher::new(b"password", salt)
            .unwrap()
            .decrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(&data, b"0123456789abcdefRAR AES CBC data");
    }

    #[test]
    fn rar30_cipher_matches_slow_vector() {
        let password = b"this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16";
        let salt = Some(*b"longsalt");
        let mut data = [
            0xb9, 0xa7, 0xac, 0x4b, 0x81, 0x0a, 0x5c, 0xf1, 0x6e, 0xd4, 0x5a, 0x4c, 0xbc, 0x1e,
            0x2e, 0xef, 0x53, 0x7b, 0x89, 0x63, 0x7a, 0xc5, 0x7a, 0x1e, 0xfc, 0x43, 0x3c, 0x18,
            0xea, 0xfd, 0x54, 0xed,
        ];
        Rar30Cipher::new(password, salt)
            .unwrap()
            .decrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(&data, b"0123456789abcdefRAR AES CBC data");
    }
}
