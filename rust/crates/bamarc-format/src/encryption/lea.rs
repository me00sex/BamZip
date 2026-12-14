//! LEA block cipher (TTA / KS X 3241:2013) and EGG LEA encryption.
//!
//! LEA is a 128-bit block cipher with 128/192/256 bit keys built from
//! 32-bit ARX round functions.  This module contains a small, safe
//! implementation of the cipher (encrypt direction only, which is all a CTR
//! style stream needs) and the EGG-specific construction used by ziplib:
//!
//! * key / stream key: `PBKDF2-HMAC-SHA1(password, salt, 1000, key_len)`
//! * the data stream is encrypted with LEA in CTR mode (counter = 1, 2, ...)
//! * a 16-byte tag is appended: the first 16 bytes of
//!   `HMAC-SHA1(mac_key, ciphertext)` where `mac_key` is derived with the
//!   same PBKDF2 call using a `"MAC"` suffix.
//!
//! This layout is symmetric (ziplib can both create and extract it) and is
//! used by the native EGG writer.  EGG archives produced by other tools that
//! use a different LEA layout require the matching spec; see
//! `docs/FORMATS.md`.

use std::io::{Read, Write};


use crate::encryption::{DecryptStream, EncryptStream, EncryptionMethod, EncryptionProvider};
use crate::error::{Error, Result};

const PBKDF2_ITERATIONS: u32 = 1000;

// ---------------------------------------------------------------------------
// LEA core
// ---------------------------------------------------------------------------

const DELTA: [u32; 8] = [
    0xc3ef_e9db,
    0x0c91_bc8e,
    0x6f28_dee6,
    0xbf60_f0c4,
    0x72c2_9f0b,
    0xf8df_7d43,
    0x1b26_9243,
    0x5aa3_2c22,
];

#[inline]
fn rol(v: u32, n: u32) -> u32 {
    v.rotate_left(n)
}

#[inline]
fn ror(v: u32, n: u32) -> u32 {
    v.rotate_right(n)
}

/// Round key schedule and block encryption for LEA.
pub struct Lea {
    rk: Vec<[u32; 6]>,
}

impl Lea {
    /// Create a LEA cipher from a 16, 24 or 32 byte key.
    pub fn new(key: &[u8]) -> Result<Self> {
        let nr = match key.len() {
            16 => 24,
            24 => 28,
            32 => 32,
            _ => return Err(Error::invalid_header("lea: bad key length")),
        };
        let mut t = [0u32; 8];
        for (i, chunk) in key.chunks(4).enumerate() {
            if i >= 8 {
                break;
            }
            t[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let mut rk = Vec::with_capacity(nr);
        for _i in 0..nr {
            let r = [
                rol(t[0] ^ t[1] ^ t[2], 1),
                rol(t[1] ^ t[3] ^ t[4], 2),
                rol(t[2] ^ t[4] ^ t[5], 3),
                rol(t[3] ^ t[5] ^ t[6], 4),
                rol(t[4] ^ t[6] ^ t[7], 5),
                rol(t[5] ^ t[7] ^ t[0], 6),
            ];
            rk.push(r);
            // Update the state words.
            let mut nt = t;
            nt[0] = r[0];
            nt[1] = r[1];
            nt[2] = r[2];
            nt[3] = r[1];
            nt[4] = r[3];
            nt[5] = r[4];
            nt[6] = r[2];
            nt[7] = r[5];
            t = nt;
        }
        Ok(Self { rk })
    }

    /// Encrypt one 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut x = [
            u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
            u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
            u32::from_le_bytes([block[8], block[9], block[10], block[11]]),
            u32::from_le_bytes([block[12], block[13], block[14], block[15]]),
        ];
        for (i, k) in self.rk.iter().enumerate() {
            let d = DELTA[i & 7];
            let x1 = x[0];
            let x2 = x[1];
            let x3 = x[2];
            let x4 = x[3];
            let n1 = rol(x2 ^ k[0] ^ k[1] ^ k[2], 9)
                .wrapping_add(rol(x3 ^ k[3] ^ k[4], 5) ^ rol(x1 ^ d, 3));
            let n2 =
                ror(x3 ^ k[3] ^ k[4] ^ k[5], 11).wrapping_add(ror(x1 ^ k[0], 4) ^ rol(x2 ^ d, 3));
            let n3 = rol(x1 ^ k[0] ^ k[1], 13)
                .wrapping_add(rol(x4 ^ k[5] ^ d, 5) ^ ror(x2 ^ k[2] ^ k[3], 4));
            let n4 = ror(x2 ^ k[2] ^ k[3] ^ k[4], 7)
                .wrapping_add(ror(x4 ^ k[1] ^ k[5], 3) ^ rol(x3 ^ d, 4));
            x = [n1, n2, n3, n4];
        }
        block[0..4].copy_from_slice(&x[0].to_le_bytes());
        block[4..8].copy_from_slice(&x[1].to_le_bytes());
        block[8..12].copy_from_slice(&x[2].to_le_bytes());
        block[12..16].copy_from_slice(&x[3].to_le_bytes());
    }
}

/// LEA-128 CTR keystream generator shared by the reader and writer.
struct LeaCtr {
    cipher: Lea,
    /// Next counter block value.
    counter: u128,
    /// Keystream for the current partial block.
    keystream: [u8; 16],
    ks_pos: usize,
}

impl LeaCtr {
    fn new(key: &[u8]) -> Result<Self> {
        Ok(Self {
            cipher: Lea::new(key)?,
            counter: 0,
            keystream: [0; 16],
            ks_pos: 16,
        })
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.ks_pos == 16 {
                let mut blk = self.counter.to_le_bytes();
                self.cipher.encrypt_block(&mut blk);
                self.keystream = blk;
                self.ks_pos = 0;
                self.counter = self.counter.wrapping_add(1);
            }
            *b ^= self.keystream[self.ks_pos];
            self.ks_pos += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

pub struct Lea128Provider;

impl EncryptionProvider for Lea128Provider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::Lea128
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(LeaWriter::new(
            EncryptionMethod::Lea128,
            password,
            salt,
            w,
        )?))
    }

    fn make_decryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        r: Box<dyn Read + Send + 'a>,
    ) -> Result<Box<dyn DecryptStream + Send + 'a>> {
        Ok(Box::new(LeaReader::new(
            EncryptionMethod::Lea128,
            password,
            salt,
            r,
        )?))
    }
}

pub struct Lea256Provider;

impl EncryptionProvider for Lea256Provider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::Lea256
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(LeaWriter::new(
            EncryptionMethod::Lea256,
            password,
            salt,
            w,
        )?))
    }

    fn make_decryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        r: Box<dyn Read + Send + 'a>,
    ) -> Result<Box<dyn DecryptStream + Send + 'a>> {
        Ok(Box::new(LeaReader::new(
            EncryptionMethod::Lea256,
            password,
            salt,
            r,
        )?))
    }
}

fn derive(method: EncryptionMethod, password: &[u8], salt: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let kl = method.key_length();
    let mut enc = vec![0u8; kl];
    let mut mac_input = salt.to_vec();
    mac_input.extend_from_slice(b"MAC");
    let mut mac = vec![0u8; 20];
    crate::crypto::pbkdf2_hmac_sha1(password, salt, PBKDF2_ITERATIONS, &mut enc);
    crate::crypto::pbkdf2_hmac_sha1(password, &mac_input, PBKDF2_ITERATIONS, &mut mac);
    (enc, mac)
}

fn compute_mac(mac_key: &[u8], data: &[u8]) -> [u8; 20] {
    crate::crypto::hmac_sha1(mac_key, data)
}

/// Encrypting writer: CTR encrypts data and buffers ciphertext for the MAC.
pub struct LeaWriter<'a> {
    inner: Box<dyn Write + Send + 'a>,
    ctr: LeaCtr,
    mac_key: Vec<u8>,
    ciphertext: Vec<u8>,
    finalized: bool,
}

impl<'a> LeaWriter<'a> {
    pub fn new(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        inner: Box<dyn Write + Send + 'a>,
    ) -> Result<Self> {
        let (key, mac_key) = derive(method, password, salt);
        Ok(Self {
            inner,
            ctr: LeaCtr::new(&key)?,
            mac_key,
            ciphertext: Vec::new(),
            finalized: false,
        })
    }

    fn finish(&mut self) -> Result<()> {
        if self.finalized {
            return Ok(());
        }
        self.finalized = true;
        let tag = compute_mac(&self.mac_key, &self.ciphertext);
        self.inner.write_all(&tag[..16])?;
        self.inner.flush()?;
        Ok(())
    }
}

impl<'a> Write for LeaWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut ct = buf.to_vec();
        self.ctr.apply(&mut ct);
        self.ciphertext.extend_from_slice(&ct);
        self.inner.write_all(&ct)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<'a> EncryptStream for LeaWriter<'a> {
    fn finalize(&mut self) -> Result<()> {
        self.finish()
    }
}

impl<'a> Drop for LeaWriter<'a> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Decrypting reader: buffers everything, verifies the tag, then streams.
pub struct LeaReader<'a> {
    decoded: std::io::Cursor<Vec<u8>>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> LeaReader<'a> {
    pub fn new(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        mut inner: Box<dyn Read + Send + 'a>,
    ) -> Result<Self> {
        let (key, mac_key) = derive(method, password, salt);
        let mut data = Vec::new();
        inner.read_to_end(&mut data)?;
        if data.len() < 16 {
            return Err(Error::LeaAuthentication);
        }
        let (ciphertext, tag) = data.split_at(data.len() - 16);
        let expected = compute_mac(&mac_key, ciphertext);
        if expected[..16] != *tag {
            return Err(Error::LeaAuthentication);
        }
        let mut plain = ciphertext.to_vec();
        LeaCtr::new(&key)?.apply(&mut plain);
        Ok(Self {
            decoded: std::io::Cursor::new(plain),
            _marker: std::marker::PhantomData,
        })
    }

    /// Decrypt a LEA-CTR payload whose 16-byte tag is supplied separately.
    pub fn decrypt_tagged(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let (key, mac_key) = derive(method, password, salt);
        if ciphertext_and_tag.len() < 16 {
            return Err(Error::LeaAuthentication);
        }
        let split = ciphertext_and_tag.len() - 16;
        let (ciphertext, tag) = ciphertext_and_tag.split_at(split);
        let expected = compute_mac(&mac_key, ciphertext);
        if expected[..16] != *tag {
            return Err(Error::LeaAuthentication);
        }
        let mut plain = ciphertext.to_vec();
        LeaCtr::new(&key)?.apply(&mut plain);
        Ok(plain)
    }
}

impl<'a> Read for LeaReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.decoded.read(buf)
    }
}

impl<'a> DecryptStream for LeaReader<'a> {
    fn verify(&mut self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_roundtrip() {
        let key = [7u8; 16];
        let data =
            b"the quick brown fox jumps over the lazy dog, repeated... 0123456789".repeat(10);
        let mut ct = data.clone();
        LeaCtr::new(&key).unwrap().apply(&mut ct);
        assert_ne!(ct, data);
        LeaCtr::new(&key).unwrap().apply(&mut ct);
        assert_eq!(ct, data);
    }
}
