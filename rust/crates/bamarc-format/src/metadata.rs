//! Archive metadata structures.
//!
//! These are used to describe archive entries and overall archives in a
//! format-agnostic way.

use core::fmt;

use crate::entry::EntryKind;

/// File times (modification, access, creation) as seconds since the Unix epoch
/// (1970-01-01 00:00:00 UTC).  A value of `0` means "unknown / not set".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileTimes {
    /// Modification time.
    pub mtime: i64,
    /// Access time.
    pub atime: i64,
    /// Creation time (birth time).  Not available on every filesystem.
    pub ctime: i64,
}

impl FileTimes {
    pub const fn new(mtime: i64) -> Self {
        Self {
            mtime,
            atime: 0,
            ctime: 0,
        }
    }

    pub fn with_access(mut self, atime: i64) -> Self {
        self.atime = atime;
        self
    }

    pub fn with_creation(mut self, ctime: i64) -> Self {
        self.ctime = ctime;
        self
    }

    pub fn now() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            mtime: now,
            atime: now,
            ctime: now,
        }
    }
}

/// Unix-style permission bits (st_mode & 0o7777).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Permissions(pub u32);

impl Permissions {
    pub const fn new(mode: u32) -> Self {
        Self(mode)
    }

    pub const fn regular(mode: u32) -> Self {
        Self(0o100000 | (mode & 0o7777))
    }

    pub const fn directory(mode: u32) -> Self {
        Self(0o040000 | (mode & 0o7777))
    }

    pub const fn symlink(mode: u32) -> Self {
        Self(0o120000 | (mode & 0o7777))
    }

    pub fn is_dir(&self) -> bool {
        (self.0 & 0o170000) == 0o040000
    }

    pub fn is_symlink(&self) -> bool {
        (self.0 & 0o170000) == 0o120000
    }

    pub fn is_regular(&self) -> bool {
        (self.0 & 0o170000) == 0o100000
    }

    pub fn mode_bits(&self) -> u32 {
        self.0 & 0o7777
    }
}

impl fmt::Display for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_dir() {
            write!(f, "d{:04o}", self.mode_bits())
        } else if self.is_symlink() {
            write!(f, "l{:04o}", self.mode_bits())
        } else {
            write!(f, "-{:04o}", self.mode_bits())
        }
    }
}

/// Metadata describing a single entry inside an archive.
#[derive(Debug, Clone)]
pub struct EntryMetadata {
    /// Entry name (usually a path-like string; `/` is the path separator).
    pub name: String,
    /// Entry kind (file, directory, symlink, ...).
    pub kind: EntryKind,
    /// Uncompressed size.
    pub size: u64,
    /// Compressed size (if known).
    pub compressed_size: u64,
    /// CRC32 (if applicable).
    pub crc32: u32,
    /// File times.
    pub times: FileTimes,
    /// Permissions.
    pub permissions: Permissions,
    /// Compression method (codec).
    pub method: crate::codec::CompressionMethod,
    /// Encryption method.
    pub encryption: crate::encryption::EncryptionMethod,
    /// User id (POSIX).
    pub uid: u32,
    /// Group id (POSIX).
    pub gid: u32,
    /// Symlink target (for symlinks).
    pub link_target: Option<String>,
    /// Comment.
    pub comment: Option<String>,
    /// Extra field bytes (raw, format-specific).
    pub extra: Vec<u8>,
}

impl Default for EntryMetadata {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: EntryKind::File,
            size: 0,
            compressed_size: 0,
            crc32: 0,
            times: FileTimes::default(),
            permissions: Permissions::regular(0o644),
            method: crate::codec::CompressionMethod::Store,
            encryption: crate::encryption::EncryptionMethod::None,
            uid: 0,
            gid: 0,
            link_target: None,
            comment: None,
            extra: Vec::new(),
        }
    }
}

impl EntryMetadata {
    pub fn file(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Default::default()
        }
    }

    pub fn directory(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: EntryKind::Directory,
            permissions: Permissions::directory(0o755),
            ..Default::default()
        }
    }

    pub fn symlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: EntryKind::Symlink,
            permissions: Permissions::symlink(0o777),
            link_target: Some(target.into()),
            ..Default::default()
        }
    }
}

/// Metadata describing an entire archive.
#[derive(Debug, Clone, Default)]
pub struct ArchiveMetadata {
    /// Archive format.
    pub format: crate::format::Format,
    /// Total uncompressed size of all entries.
    pub total_size: u64,
    /// Total compressed size of all entries.
    pub compressed_size: u64,
    /// Number of entries.
    pub entry_count: u64,
    /// Comment.
    pub comment: Option<String>,
    /// Number of volumes (1 if not split).
    pub volume_count: u32,
    /// Is this a solid archive?
    pub solid: bool,
    /// Is this an encrypted archive (header encryption)?
    pub encrypted: bool,
}
