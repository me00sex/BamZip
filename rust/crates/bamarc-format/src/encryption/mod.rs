//! Encryption support for ZIP and EGG archives.
//!
//! Five encryption methods are supported:
//!
//! * [`EncryptionMethod::ZipCrypto`] — traditional PKZIP encryption.
//! * [`EncryptionMethod::Aes128`] — WinZip AES-128 with PBKDF2-HMAC-SHA1.
//! * [`EncryptionMethod::Aes256`] — WinZip AES-256 with PBKDF2-HMAC-SHA1.
//! * [`EncryptionMethod::Aes192`] — WinZip AES-192 with PBKDF2-HMAC-SHA1.
//! * [`EncryptionMethod::Lea128`] — EGG LEA-128 (CTR mode + custom MAC).
//! * [`EncryptionMethod::Lea256`] — EGG LEA-256 (CTR mode + custom MAC).
//!
//! The [`EncryptStream`] and [`DecryptStream`] types wrap any `Read`/`Write`
//! to encrypt or decrypt the byte stream.  Encryption requires the user to
//! supply a password; key derivation is performed with PBKDF2-HMAC-SHA1 (for
//! AES and LEA) or with the legacy ZipCrypto key schedule.

use std::io::{Read, Write};

use crate::error::Result;

#[cfg(feature = "encryption")]
pub mod aes;
#[cfg(feature = "encryption")]
pub mod lea;
pub mod zipcrypto;

/// Encryption method identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EncryptionMethod {
    /// No encryption.
    None = 0,
    /// Traditional PKZIP ZipCrypto.
    ZipCrypto = 1,
    /// WinZip AES-128.
    Aes128 = 2,
    /// WinZip AES-256.
    Aes256 = 3,
    /// EGG LEA-128 (CTR).
    Lea128 = 4,
    /// EGG LEA-256 (CTR).
    Lea256 = 5,
    /// WinZip AES-192.
    Aes192 = 6,
}

impl EncryptionMethod {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => EncryptionMethod::None,
            1 => EncryptionMethod::ZipCrypto,
            2 => EncryptionMethod::Aes128,
            3 => EncryptionMethod::Aes256,
            4 => EncryptionMethod::Lea128,
            5 => EncryptionMethod::Lea256,
            6 => EncryptionMethod::Aes192,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            EncryptionMethod::None => "none",
            EncryptionMethod::ZipCrypto => "zipcrypto",
            EncryptionMethod::Aes128 => "aes128",
            EncryptionMethod::Aes256 => "aes256",
            EncryptionMethod::Lea128 => "lea128",
            EncryptionMethod::Lea256 => "lea256",
            EncryptionMethod::Aes192 => "aes192",
        }
    }

    /// Salt length used in PBKDF2 (0 for ZipCrypto).
    pub fn salt_length(self) -> usize {
        match self {
            EncryptionMethod::Aes128 => 8,
            EncryptionMethod::Aes256 => 16,
            EncryptionMethod::Aes192 => 12,
            EncryptionMethod::Lea128 => 16,
            EncryptionMethod::Lea256 => 16,
            _ => 0,
        }
    }

    /// Key length in bytes.
    pub fn key_length(self) -> usize {
        match self {
            EncryptionMethod::Aes128 => 16,
            EncryptionMethod::Aes256 => 32,
            EncryptionMethod::Aes192 => 24,
            EncryptionMethod::Lea128 => 16,
            EncryptionMethod::Lea256 => 32,
            _ => 0,
        }
    }

    /// True for the WinZip AES variants.
    pub fn is_aes(self) -> bool {
        matches!(self, EncryptionMethod::Aes128 | EncryptionMethod::Aes192 | EncryptionMethod::Aes256)
    }

    /// MAC length in bytes.
    pub fn mac_length(self) -> usize {
        match self {
            EncryptionMethod::Aes128 => 10,
            EncryptionMethod::Aes256 => 10,
            EncryptionMethod::Aes192 => 10,
            EncryptionMethod::Lea128 => 16,
            EncryptionMethod::Lea256 => 16,
            _ => 0,
        }
    }
}

/// Trait for an encryption stream.
pub trait EncryptStream: Write + Send {
    /// Finish encryption and write any authentication tag.
    fn finalize(&mut self) -> Result<()>;
}

/// Trait for a decryption stream.
pub trait DecryptStream: Read + Send {
    /// Verify the authentication tag.
    fn verify(&mut self) -> Result<()>;
}

/// Look up the encryption provider for a given method.
pub fn provider(method: EncryptionMethod) -> Option<Box<dyn EncryptionProvider>> {
    match method {
        EncryptionMethod::ZipCrypto => Some(Box::new(zipcrypto::ZipCryptoProvider)),
        #[cfg(feature = "encryption")]
        EncryptionMethod::Aes128 => Some(Box::new(aes::Aes128Provider)),
        #[cfg(feature = "encryption")]
        EncryptionMethod::Aes256 => Some(Box::new(aes::Aes256Provider)),
        #[cfg(feature = "encryption")]
        EncryptionMethod::Aes192 => Some(Box::new(aes::Aes192Provider)),
        #[cfg(feature = "encryption")]
        EncryptionMethod::Lea128 => Some(Box::new(lea::Lea128Provider)),
        #[cfg(feature = "encryption")]
        EncryptionMethod::Lea256 => Some(Box::new(lea::Lea256Provider)),
        _ => None,
    }
}

/// Trait implemented by each encryption provider.
pub trait EncryptionProvider: Send + Sync {
    fn method(&self) -> EncryptionMethod;
    /// Make a streaming encryptor wrapping `w`.
    fn make_encryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        w: Box<dyn Write + Send + 'a>,
    ) -> Result<Box<dyn EncryptStream + Send + 'a>>;
    /// Make a streaming decryptor wrapping `r`.
    fn make_decryptor<'a>(
        &self,
        password: &[u8],
        salt: &[u8],
        r: Box<dyn Read + Send + 'a>,
    ) -> Result<Box<dyn DecryptStream + Send + 'a>>;
}
