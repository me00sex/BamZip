//! WinZip AES encryption (AES-128 / AES-256 in CTR mode + HMAC-SHA1).
//!
//! Reference: <https://www.winzip.com/win/en/aes_info.html>
//!
//! Per WinZip AES:
//!   * Password is expanded via PBKDF2-HMAC-SHA1 with `salt_length()` salt
//!     and 1000 iterations.
//!   * Derived material (key_len + 2 * mac_len bytes) is split into:
//!     - encryption key (16 or 32 bytes)
//!     - MAC key (2 * 10 = 20 bytes)
//!     - 2-byte password verification value (written before the ciphertext)
//!   * CTR mode uses a little-endian 128-bit counter starting at 1.
//!   * The 10-byte authentication tag is the first 10 bytes of
//!     `HMAC-SHA1(mac_key, ciphertext)`, written *after* the ciphertext.
//!
//! This module is pure AES-CTR: the salt, the verification value and the
//! authentication tag are handled by the ZIP format layer so that the
//! on-disk layout matches the WinZip specification exactly.

use std::io::{Read, Write};


use crate::encryption::{DecryptStream, EncryptStream, EncryptionMethod, EncryptionProvider};
use crate::error::{Error, Result};

const PBKDF2_ITERATIONS: u32 = 1000;

pub struct Aes128Provider;

impl EncryptionProvider for Aes128Provider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::Aes128
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(AesWriter::new(
            EncryptionMethod::Aes128,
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
        Ok(Box::new(AesReader::new(
            EncryptionMethod::Aes128,
            password,
            salt,
            r,
        )?))
    }
}

pub struct Aes192Provider;

impl EncryptionProvider for Aes192Provider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::Aes192
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(AesWriter::new(
            EncryptionMethod::Aes192,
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
        Ok(Box::new(AesReader::new(
            EncryptionMethod::Aes192,
            password,
            salt,
            r,
        )?))
    }
}

pub struct Aes256Provider;

impl EncryptionProvider for Aes256Provider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::Aes256
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(AesWriter::new(
            EncryptionMethod::Aes256,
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
        Ok(Box::new(AesReader::new(
            EncryptionMethod::Aes256,
            password,
            salt,
            r,
        )?))
    }
}

/// Derived key material for WinZip AES.
#[derive(Clone)]
pub struct AesKeyMaterial {
    /// AES key (16 or 32 bytes).
    pub key: Vec<u8>,
    /// HMAC-SHA1 key (20 bytes).
    pub mac_key: Vec<u8>,
    /// 2-byte password verification value.
    pub verification: [u8; 2],
}

/// Derive the WinZip AES key material.
pub fn derive(method: EncryptionMethod, password: &[u8], salt: &[u8]) -> AesKeyMaterial {
    let kl = method.key_length();
    let mut dk = vec![0u8; kl + 2 + 20];
    crate::crypto::pbkdf2_hmac_sha1(password, salt, PBKDF2_ITERATIONS, &mut dk);
    let key = dk[..kl].to_vec();
    // WinZip order: encryption key, then 20-byte MAC key, then 2-byte PV.
    let mac_key = dk[kl..kl + 20].to_vec();
    let verification = [dk[kl + 20], dk[kl + 21]];
    AesKeyMaterial {
        key,
        mac_key,
        verification,
    }
}

/// Compute the 10-byte WinZip AES authentication code.
pub fn compute_hmac(mac_key: &[u8], data: &[u8]) -> [u8; 10] {
    let r = crate::crypto::hmac_sha1(mac_key, data);
    let mut out = [0u8; 10];
    out.copy_from_slice(&r[..10]);
    out
}

/// 한 블록을 암호화하는 함수의 타입 별칭입니다.
type EncryptBlockFn = Box<dyn FnMut(&mut [u8; 16]) + Send>;

/// AES-128/256 CTR mode (little-endian counter starting at 1).
pub struct AesCtr {
    encrypt_block: EncryptBlockFn,
    counter: u128,
    keystream: [u8; 16],
    ks_pos: usize,
}

impl AesCtr {
    pub fn new(key: &[u8]) -> Result<Self> {
        let cipher = crate::crypto::Aes::new(key).map_err(|e| Error::codec("aes", e))?;
        let f: EncryptBlockFn = Box::new(move |b: &mut [u8; 16]| cipher.encrypt_block(b));
        Ok(Self {
            encrypt_block: f,
            counter: 1,
            keystream: [0; 16],
            ks_pos: 16,
        })
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.ks_pos == 16 {
                let mut blk = self.counter.to_le_bytes();
                (self.encrypt_block)(&mut blk);
                self.keystream = blk;
                self.ks_pos = 0;
                self.counter = self.counter.wrapping_add(1);
            }
            *b ^= self.keystream[self.ks_pos];
            self.ks_pos += 1;
        }
    }
}

pub struct AesWriter<'a> {
    inner: Box<dyn Write + Send + 'a>,
    ctr: AesCtr,
    mac: crate::crypto::HmacSha1,
    finalized: bool,
}

impl<'a> AesWriter<'a> {
    pub fn new(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        inner: Box<dyn Write + Send + 'a>,
    ) -> Result<Self> {
        let km = derive(method, password, salt);
        Ok(Self {
            inner,
            ctr: AesCtr::new(&km.key)?,
            mac: crate::crypto::HmacSha1::new(&km.mac_key),
            finalized: false,
        })
    }

    fn finish(&mut self) -> Result<()> {
        if self.finalized {
            return Ok(());
        }
        self.finalized = true;
        let mac = std::mem::replace(&mut self.mac, crate::crypto::HmacSha1::new(&[]));
        let digest = mac.finalize();
        self.inner.write_all(&digest[..10])?;
        self.inner.flush()?;
        Ok(())
    }
}

impl<'a> Write for AesWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut ct = buf.to_vec();
        self.ctr.apply(&mut ct);
        self.mac.update(&ct);
        self.inner.write_all(&ct)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<'a> EncryptStream for AesWriter<'a> {
    fn finalize(&mut self) -> Result<()> {
        self.finish()
    }
}

impl<'a> Drop for AesWriter<'a> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

pub struct AesReader<'a> {
    decoded: std::io::Cursor<Vec<u8>>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> AesReader<'a> {
    pub fn new(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        mut inner: Box<dyn Read + Send + 'a>,
    ) -> Result<Self> {
        let km = derive(method, password, salt);
        let mut data = Vec::new();
        inner.read_to_end(&mut data)?;
        if data.len() < 10 {
            return Err(Error::AesAuthentication);
        }
        let (ciphertext, tag) = data.split_at(data.len() - 10);
        let expected = compute_hmac(&km.mac_key, ciphertext);
        if expected != tag {
            return Err(Error::AesAuthentication);
        }
        let mut plain = ciphertext.to_vec();
        AesCtr::new(&km.key)?.apply(&mut plain);
        Ok(Self {
            decoded: std::io::Cursor::new(plain),
            _marker: std::marker::PhantomData,
        })
    }

    /// Decrypt raw WinZip AES ciphertext whose 10-byte HMAC-SHA1 tag is
    /// supplied separately (the ZIP reader receives the tag as part of the
    /// compressed size, not inside the payload it passes here).
    pub fn decrypt_tagged(
        method: EncryptionMethod,
        password: &[u8],
        salt: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let km = derive(method, password, salt);
        if ciphertext_and_tag.len() < 10 {
            return Err(Error::AesAuthentication);
        }
        let split = ciphertext_and_tag.len() - 10;
        let (ciphertext, tag) = ciphertext_and_tag.split_at(split);
        let expected = compute_hmac(&km.mac_key, ciphertext);
        if expected != tag {
            return Err(Error::AesAuthentication);
        }
        let mut plain = ciphertext.to_vec();
        AesCtr::new(&km.key)?.apply(&mut plain);
        Ok(plain)
    }
}

impl<'a> Read for AesReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.decoded.read(buf)
    }
}

impl<'a> DecryptStream for AesReader<'a> {
    fn verify(&mut self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_known_vector() {
        // NIST SP 800-38A F.5.1 CTR-AES128 (counter block incremented the
        // same way, big-endian in the vector, so build the counter manually).
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let mut c = AesCtr::new(&key).unwrap();
        c.counter = u128::from_be_bytes([
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ]);
        // Reverse byte order trick: AesCtr serialises the counter LE.
        c.counter = c.counter.swap_bytes();
        let mut data = pt;
        c.apply(&mut data);
        assert_eq!(data, hex("874d6191b620e3261bef6864990db6ce"));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
