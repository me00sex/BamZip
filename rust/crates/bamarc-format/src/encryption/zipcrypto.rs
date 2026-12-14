//! Traditional PKZIP encryption ("ZipCrypto").
//!
//! ZipCrypto is a stream cipher using three 32-bit keys initialised from the
//! password.  Every entry is prefixed by a 12-byte encryption header whose
//! last byte is the high byte of the CRC32 (or, when bit 3 of the general
//! purpose flags is set and the CRC is unknown at encryption time, the high
//! byte of the DOS time).
//!
//! This cipher is *cryptographically broken* (see Biham & Kocher 1994) and
//! is provided for compatibility only.  New archives should use AES-256 or
//! LEA-256.
//!
//! The key stream is advanced with the *plaintext* byte in both directions,
//! exactly as the PKWARE APPNOTE defines it; consequently encryption and
//! decryption are symmetric as long as both start from the same key state.

use std::io::{Read, Write};

use crate::encryption::{DecryptStream, EncryptStream, EncryptionMethod, EncryptionProvider};
use crate::error::Result;

pub struct ZipCryptoProvider;

impl EncryptionProvider for ZipCryptoProvider {
    fn method(&self) -> EncryptionMethod {
        EncryptionMethod::ZipCrypto
    }

    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        _salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>> {
        Ok(Box::new(ZipCryptoStream::new(password, w)))
    }

    fn make_decryptor<'a>(
        &self,
        password: &[u8],
        _salt: &[u8],
        r: Box<dyn Read + Send + 'a>,
    ) -> Result<Box<dyn DecryptStream + Send + 'a>> {
        Ok(Box::new(ZipCryptoStream::new(password, r)))
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[inline]
fn crc32_byte(crc: u32, b: u8) -> u32 {
    (crc >> 8) ^ CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize]
}

fn update_keys(keys: &mut [u32; 3], b: u8) {
    keys[0] = crc32_byte(keys[0], b);
    keys[1] = keys[1]
        .wrapping_add(keys[0] & 0xFF)
        .wrapping_mul(134_775_813)
        .wrapping_add(1);
    keys[2] = crc32_byte(keys[2], ((keys[1] >> 24) & 0xFF) as u8);
}

#[inline]
fn decrypt_byte(keys: &[u32; 3]) -> u8 {
    // The multiplication must stay 32-bit: `>> 8` keeps bits 8..=15, and the
    // upper product bits carry into them, so a `u16` truncation is wrong.
    let temp = keys[2] | 2;
    ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
}

/// Initialise the three ZipCrypto keys from the password.
pub fn keys_from_password(password: &[u8]) -> [u32; 3] {
    let mut keys = [0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32];
    for &b in password {
        update_keys(&mut keys, b);
    }
    keys
}

/// Encrypt `data` in place (buffer holds plaintext).
pub fn encrypt(keys: &mut [u32; 3], data: &mut [u8]) {
    for b in data.iter_mut() {
        let plain = *b;
        *b = plain ^ decrypt_byte(keys);
        update_keys(keys, plain);
    }
}

/// Decrypt `data` in place (buffer holds ciphertext).
pub fn decrypt(keys: &mut [u32; 3], data: &mut [u8]) {
    for b in data.iter_mut() {
        let plain = *b ^ decrypt_byte(keys);
        update_keys(keys, plain);
        *b = plain;
    }
}

/// Backwards-compatible alias used by the ZIP reader: decrypts in place.
pub fn crypt(keys: &mut [u32; 3], data: &mut [u8]) {
    decrypt(keys, data);
}

/// Process (encrypt/decrypt) the 12-byte ZipCrypto encryption header.
pub fn crypt_header(keys: &mut [u32; 3], header: &mut [u8; 12]) {
    decrypt(keys, header);
}

/// A duplex ZipCrypto stream.  `Write` encrypts plaintext; `Read` decrypts
/// ciphertext.
pub struct ZipCryptoStream<S> {
    inner: S,
    keys: [u32; 3],
}

impl<S> ZipCryptoStream<S> {
    pub fn new(password: &[u8], inner: S) -> Self {
        Self {
            inner,
            keys: keys_from_password(password),
        }
    }

    /// Build a stream from an already-initialised key state.
    pub fn with_keys(keys: [u32; 3], inner: S) -> Self {
        Self { inner, keys }
    }

    /// Process (decrypt) a 12-byte encryption header, returning the
    /// decrypted header bytes.
    pub fn process_header(&mut self, header: &mut [u8; 12]) -> [u8; 12] {
        crypt_header(&mut self.keys, header);
        *header
    }
}

impl<S: Write + Send> Write for ZipCryptoStream<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut ct = buf.to_vec();
        encrypt(&mut self.keys, &mut ct);
        self.inner.write_all(&ct)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<S: Write + Send> EncryptStream for ZipCryptoStream<S> {
    fn finalize(&mut self) -> Result<()> {
        self.inner.flush()?;
        Ok(())
    }
}

impl<S: Read + Send> Read for ZipCryptoStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        decrypt(&mut self.keys, &mut buf[..n]);
        Ok(n)
    }
}

impl<S: Read + Send> DecryptStream for ZipCryptoStream<S> {
    fn verify(&mut self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let plaintext = b"hello zipcrypto world";
        // Encryption path: header first, then the payload, one key state.
        let mut keys = keys_from_password(b"secret");
        let mut hdr = [0u8; 12];
        hdr[11] = 0xA5;
        encrypt(&mut keys, &mut hdr);
        let mut ct = plaintext.to_vec();
        encrypt(&mut keys, &mut ct);
        let mut encrypted = hdr.to_vec();
        encrypted.extend_from_slice(&ct);

        // Decryption path: fresh keys, header first, then the payload.
        let mut keys = keys_from_password(b"secret");
        let mut h = [0u8; 12];
        h.copy_from_slice(&encrypted[..12]);
        decrypt(&mut keys, &mut h);
        assert_eq!(h[11], 0xA5);
        let mut out = encrypted[12..].to_vec();
        decrypt(&mut keys, &mut out);
        assert_eq!(out, plaintext);
        assert_ne!(ct.as_slice(), &plaintext[..]);

        // The stream wrapper must produce the same bytes.
        let mut s = ZipCryptoStream::new(b"secret", Vec::new());
        let mut h2 = [0u8; 12];
        h2[11] = 0xA5;
        // The stream's header helper decrypts; encrypt manually to match.
        encrypt(&mut s.keys, &mut h2);
        s.write_all(plaintext).unwrap();
        assert_eq!(s.inner, ct);
    }

    #[test]
    fn reference_vector() {
        // Pinned with the Python reference implementation: password "pw",
        // payload "The quick brown fox" -> b727398497b1a318d27e93c8f3704ff535b74e.
        let mut keys = keys_from_password(b"pw");
        let mut data = *b"The quick brown fox";
        encrypt(&mut keys, &mut data);
        let hex: String = data.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "b727398497b1a318d27e93c8f3704ff535b74e");
        let mut keys2 = keys_from_password(b"pw");
        decrypt(&mut keys2, &mut data);
        assert_eq!(&data, b"The quick brown fox");
    }
}
