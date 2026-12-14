//! Shared public types for BamArc.
//!
//! This crate has no format dependencies. It defines the vocabulary used by
//! the router, the format backends and the facade crate.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    UnsupportedFormat(String),
    UnsupportedMethod(String),
    Cancelled,
    LimitExceeded(String),
    Password,
    InvalidArchive(String),
    Backend(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::UnsupportedFormat(s) => write!(f, "unsupported format: {s}"),
            Error::UnsupportedMethod(s) => write!(f, "unsupported compression method: {s}"),
            Error::Cancelled => write!(f, "operation cancelled"),
            Error::LimitExceeded(s) => write!(f, "resource limit exceeded: {s}"),
            Error::Password => write!(f, "wrong or missing password"),
            Error::InvalidArchive(s) => write!(f, "invalid archive: {s}"),
            Error::Backend(s) => write!(f, "backend error: {s}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// ZIP compression methods required by FR-Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipMethod {
    Deflate,
    Deflate64,
    Lzma,
    Bzip2,
    Ppmd,
    Zstd,
}

impl ZipMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deflate => "Deflate",
            Self::Deflate64 => "Deflate64",
            Self::Lzma => "LZMA",
            Self::Bzip2 => "BZip2",
            Self::Ppmd => "PPMd",
            Self::Zstd => "Zstd",
        }
    }
}

impl std::fmt::Display for ZipMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// EGG encryption algorithms required by FR-E.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    ZipCrypto,
    Aes128,
    Aes192,
    Aes256,
    Lea128,
    Lea256,
}

impl Cipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZipCrypto => "ZipCrypto",
            Self::Aes128 => "AES-128",
            Self::Aes192 => "AES-192",
            Self::Aes256 => "AES-256",
            Self::Lea128 => "LEA-128",
            Self::Lea256 => "LEA-256",
        }
    }
}

impl std::fmt::Display for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone)]
pub struct Password {
    secret: Vec<u8>,
}

impl Password {
    pub fn new(value: impl AsRef<[u8]>) -> Self {
        Self { secret: value.as_ref().to_vec() }
    }
    pub fn aes128(value: impl AsRef<[u8]>) -> Self { Self::new(value) }
    pub fn aes256(value: impl AsRef<[u8]>) -> Self { Self::new(value) }
    pub fn lea128(value: impl AsRef<[u8]>) -> Self { Self::new(value) }
    pub fn lea256(value: impl AsRef<[u8]>) -> Self { Self::new(value) }
    pub fn as_bytes(&self) -> &[u8] { &self.secret }
    pub fn as_str(&self) -> std::borrow::Cow<'_, str> { String::from_utf8_lossy(&self.secret) }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    pub bytes: u64,
}

impl Volume {
    pub fn kb(value: u64) -> Self { Self { bytes: value * 1024 } }
    pub fn mb(value: u64) -> Self { Self { bytes: value * 1024 * 1024 } }
    pub fn gb(value: u64) -> Self { Self { bytes: value * 1024 * 1024 * 1024 } }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum total uncompressed bytes across an extraction.
    pub max_uncompressed: u64,
    /// Maximum uncompressed/compressed ratio (zip-bomb defence).
    pub max_ratio: f64,
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_uncompressed: 16 * 1024 * 1024 * 1024, max_ratio: 200.0, max_entries: 1_000_000 }
    }
}

#[derive(Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self { Self::default() }
    pub fn cancel(&self) { self.flag.store(true, Ordering::SeqCst); }
    pub fn is_cancelled(&self) -> bool { self.flag.load(Ordering::SeqCst) }
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() { Err(Error::Cancelled) } else { Ok(()) }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub current: u64,
    pub total: u64,
    pub entry: usize,
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control { Continue, Cancel }

pub type ProgressCallback = Arc<dyn Fn(Progress) -> Control + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
    pub crc32: Option<u32>,
    pub encrypted: bool,
}

impl Entry {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            size: 0,
            compressed_size: 0,
            is_dir: false,
            crc32: None,
            encrypted: false,
        }
    }
}

/// Options shared by creation and extraction.
#[derive(Clone)]
pub struct Options {
    pub method: ZipMethod,
    /// Compression level 0..=9 where the backend supports it (ZIP, 7Z).
    /// `None` keeps the backend default.
    pub level: Option<u32>,
    pub cipher: Option<Cipher>,
    pub password: Option<Password>,
    pub threads: usize,
    pub solid: bool,
    pub volume: Option<Volume>,
    pub limits: Limits,
    pub progress: Option<ProgressCallback>,
    pub cancel: CancelToken,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            method: ZipMethod::Deflate,
            level: None,
            cipher: None,
            password: None,
            threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            solid: false,
            volume: None,
            limits: Limits::default(),
            progress: None,
            cancel: CancelToken::new(),
        }
    }
}

impl Options {
    pub fn report(&self, progress: Progress) -> bool {
        match &self.progress {
            None => !self.cancel.is_cancelled(),
            Some(cb) => cb(progress) == Control::Continue && !self.cancel.is_cancelled(),
        }
    }
    pub fn check_cancel(&self) -> Result<()> { self.cancel.check() }
}

/// Implemented by every format backend in `bamarc-backend`.
pub trait ArchiveBackend: Send + Sync {
    fn id(&self) -> &'static str;
    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()>;
    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>>;
    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_is_redacted() {
        let p = Password::aes256("secret");
        assert!(!format!("{p:?}").contains("secret"));
    }

    #[test]
    fn volume_units() {
        assert_eq!(Volume::mb(2).bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn cancel_token() {
        let t = CancelToken::new();
        assert!(t.check().is_ok());
        t.cancel();
        assert!(matches!(t.check(), Err(Error::Cancelled)));
    }
}
