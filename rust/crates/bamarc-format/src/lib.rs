//! # ziplib
//!
//! `ziplib` is a comprehensive compression and archival library for Rust.
//!
//! ## Features
//!
//! - **Archive creation** for ZIP, 7Z, TAR, TAR.BZ2, TAR.XZ, TAR.ZSTD, GZ, BZ2,
//!   XZ, ZSTD and SFX (self-extracting EXE, via [`SfxBuilder`])
//! - **Archive extraction** for ZIP, 7Z, RAR, TAR, GZ, BZ2, XZ, ZSTD, LZ4, LZ5,
//!   Brotli, ALZ, EGG, CAB, ISO, WIM, ARJ, LZH, LZMA, CPIO, RPM, DEB, MSI,
//!   NSIS, ASAR, UDF, IMG, Lizard, Deflate64 and PPMd
//! - **ZIP compression methods**: Deflate, Deflate64, LZMA, BZip2, PPMd (all selectable)
//! - **EGG encryption**: all 5 modes — ZipCrypto, AES-128, AES-256, LEA-128, LEA-256
//! - **Split volumes** for ZIP, RAR, 7Z and EGG/ALZ
//! - **Multi-core compression**, **solid compression**, **multi-volume split compression**
//!
//! ## Quick start
//!
//! ```no_run
//! use ziplib::{ArchiveWriter, Format, CompressionMethod, WriteOptions};
//!
//! let mut opts = WriteOptions::new(Format::Zip);
//! opts = opts.method(CompressionMethod::Deflate64);
//!
//! let mut archive = ArchiveWriter::create("out.zip", opts).unwrap();
//! archive.add_path("README.md", "README.md").unwrap();
//! archive.finish().unwrap();
//! ```
//!
//! ```no_run
//! use ziplib::Archive;
//!
//! let mut archive = Archive::open("in.zip").unwrap();
//! archive.extract("./out").unwrap();
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(clippy::needless_range_loop)]

pub mod archive;
pub mod codec;
mod cp949;
pub(crate) mod crypto;
pub mod detect;
pub mod encryption;
pub mod entry;
pub mod error;
pub mod format;
pub mod metadata;
pub mod solid;
pub mod volume;
// `parallel` 기능을 켰을 때만 병렬 모듈을 컴파일합니다.
#[cfg(feature = "parallel")]
pub mod parallel;
#[cfg(feature = "sfx")]
pub mod sfx;
pub mod util;

pub use archive::{Archive, ArchiveReader, ArchiveWriter, VolumeMode, WriteOptions};
pub use codec::{Codec, CompressionLevel, CompressionMethod};
pub use encryption::{DecryptStream, EncryptStream, EncryptionMethod};
pub use entry::{Entry, EntryKind};
pub use error::{Error, Result};
pub use format::Format;
pub use metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};
#[cfg(feature = "sfx")]
pub use sfx::{SfxBuilder, SfxConfig};
pub use solid::{SolidReader, SolidWriter};
pub use util::{crc32, sanitize_entry_path};
pub use volume::{SplitReader, SplitWriter, VolumeInfo};

/// Library version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Library name.
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// Initialize global state (logging, thread pools, etc.).
///
/// Safe to call multiple times.
pub fn init() {
    static INIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INIT.get_or_init(|| {
        // Place for global initialization (currently a no-op).  The library
        // never installs a global logger so that applications stay in control.
    });
}
