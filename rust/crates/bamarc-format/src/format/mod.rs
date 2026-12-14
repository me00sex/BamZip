//! Archive format implementations.
//!
//! Each format module implements the [`Format`] trait, exposing streaming
//! readers and writers.  Formats share the same high-level entry
//! representation ([`EntryMetadata`]).

use crate::error::Result;
use crate::metadata::{ArchiveMetadata, EntryMetadata};

#[cfg(feature = "fmt-alz")]
pub mod alz;
#[cfg(feature = "fmt-arj")]
pub mod arj;
pub mod asar;
#[cfg(feature = "bzip2")]
pub mod bz2;
#[cfg(feature = "fmt-cab")]
pub mod cab;
#[cfg(feature = "fmt-cpio")]
pub mod cpio;
pub mod deb;
#[cfg(feature = "fmt-egg")]
pub mod egg;
#[cfg(feature = "deflate")]
pub mod gz;
pub mod img;
#[cfg(feature = "fmt-iso")]
pub mod iso;
#[cfg(feature = "fmt-lzh")]
pub mod lzh;
pub mod msi;
pub mod nsis;
#[cfg(feature = "fmt-rar")]
pub mod rar;
pub mod rpm;
#[cfg(feature = "fmt-7z")]
pub mod sevenz;
#[cfg(feature = "fmt-tar")]
pub mod tar;
pub mod udf;
#[cfg(feature = "fmt-wim")]
pub mod wim;
pub mod xz;
#[cfg(feature = "fmt-zip")]
pub mod zip;
#[cfg(feature = "zstd")]
pub mod zstd;

/// Archive format identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u32)]
pub enum Format {
    /// ZIP (PKZIP) archive.
    #[default]
    Zip = 0,
    /// 7Z archive.
    SevenZ = 1,
    /// TAR archive.
    Tar = 2,
    /// GZIP single-file compression.
    Gzip = 3,
    /// BZIP2 single-file compression.
    Bzip2 = 4,
    /// XZ single-file compression.
    Xz = 5,
    /// ZSTD single-file compression.
    Zstd = 6,
    /// RAR archive (read only).
    Rar = 7,
    /// EGG archive (read + write).
    Egg = 8,
    /// CAB archive.
    Cab = 9,
    /// ISO 9660 image.
    Iso = 10,
    /// CPIO archive.
    Cpio = 11,
    /// WIM archive.
    Wim = 12,
    /// MSI installer (CAB-based).
    Msi = 13,
    /// NSIS installer.
    Nsis = 14,
    /// ASAR (Electron) archive.
    Asar = 15,
    /// UDF image.
    Udf = 16,
    /// ARJ archive.
    Arj = 17,
    /// LZH/LHA archive.
    Lzh = 18,
    /// ALZ archive.
    Alz = 19,
    /// RPM package.
    Rpm = 20,
    /// DEB package.
    Deb = 21,
    /// Generic disk image.
    Img = 22,
    /// LZ4 single-file compression.
    Lz4 = 24,
    /// LZ5 single-file compression.
    Lz5 = 25,
    /// Brotli single-file compression.
    Brotli = 26,
    /// LZMA single-file compression.
    Lzma = 27,
    /// Deflate64 single-file compression.
    Deflate64 = 28,
    /// PPMd single-file compression.
    Ppmd = 29,
    /// SFX (self-extracting) Windows EXE wrapping a ZIP/7Z archive.
    Sfx = 30,
    /// Lizard single-file compression.
    Lizard = 31,
    /// TAR.GZ combined format.
    TarGzip = 36,
    /// TAR.BZ2 combined format.
    TarBz2 = 33,
    /// TAR.XZ combined format.
    TarXz = 34,
    /// TAR.ZSTD combined format.
    TarZstd = 35,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::SevenZ => "7z",
            Format::Tar => "tar",
            Format::Gzip => "gz",
            Format::Bzip2 => "bz2",
            Format::Xz => "xz",
            Format::Zstd => "zst",
            Format::Rar => "rar",
            Format::Egg => "egg",
            Format::Cab => "cab",
            Format::Iso => "iso",
            Format::Cpio => "cpio",
            Format::Wim => "wim",
            Format::Msi => "msi",
            Format::Nsis => "nsis",
            Format::Asar => "asar",
            Format::Udf => "udf",
            Format::Arj => "arj",
            Format::Lzh => "lzh",
            Format::Alz => "alz",
            Format::Rpm => "rpm",
            Format::Deb => "deb",
            Format::Img => "img",
            Format::Lz4 => "lz4",
            Format::Lz5 => "lz5",
            Format::Brotli => "br",
            Format::Lzma => "lzma",
            Format::Deflate64 => "deflate64",
            Format::Ppmd => "ppmd",
            Format::Sfx => "sfx",
            Format::Lizard => "lizard",
            Format::TarGzip => "tar.gz",
            Format::TarBz2 => "tar.bz2",
            Format::TarXz => "tar.xz",
            Format::TarZstd => "tar.zst",
        }
    }

    pub fn from_name(s: &str) -> Option<Format> {
        let s = s.to_ascii_lowercase();
        Some(match s.as_str() {
            "zip" => Format::Zip,
            "7z" | "7zip" => Format::SevenZ,
            "tar" => Format::Tar,
            "gz" | "gzip" => Format::Gzip,
            "bz2" | "bzip2" => Format::Bzip2,
            "xz" => Format::Xz,
            "zst" | "zstd" => Format::Zstd,
            "rar" => Format::Rar,
            "egg" => Format::Egg,
            "cab" => Format::Cab,
            "iso" | "iso9660" => Format::Iso,
            "cpio" => Format::Cpio,
            "wim" => Format::Wim,
            "msi" => Format::Msi,
            "nsis" => Format::Nsis,
            "asar" => Format::Asar,
            "udf" => Format::Udf,
            "arj" => Format::Arj,
            "lzh" | "lha" => Format::Lzh,
            "alz" => Format::Alz,
            "rpm" => Format::Rpm,
            "deb" => Format::Deb,
            "img" => Format::Img,
            "lz4" => Format::Lz4,
            "lz5" => Format::Lz5,
            "br" | "brotli" => Format::Brotli,
            "lzma" => Format::Lzma,
            "deflate64" => Format::Deflate64,
            "ppmd" => Format::Ppmd,
            "sfx" | "exe" => Format::Sfx,
            "lizard" => Format::Lizard,
            "tar.gz" | "tgz" => Format::TarGzip,
            "tar.bz2" | "tbz2" | "tbz" => Format::TarBz2,
            "tar.xz" | "txz" => Format::TarXz,
            "tar.zst" | "tar.zstd" | "tzst" => Format::TarZstd,
            _ => return None,
        })
    }

    pub fn supports_write(self) -> bool {
        matches!(
            self,
            Format::Zip
                | Format::SevenZ
                | Format::Tar
                | Format::Gzip
                | Format::Bzip2
                | Format::Xz
                | Format::Zstd
                | Format::Egg
                | Format::Alz
                | Format::Cpio
                | Format::Asar
                | Format::Lz4
                | Format::Lz5
                | Format::Brotli
                | Format::Lzma
                | Format::Deflate64
                | Format::Ppmd
                | Format::Lizard
                | Format::TarGzip
                | Format::TarBz2
                | Format::TarXz
                | Format::TarZstd
                | Format::Rar
                | Format::Arj
                | Format::Cab
                | Format::Lzh
                | Format::Deb
                | Format::Rpm
                | Format::Iso
                | Format::Img
                | Format::Wim
                | Format::Msi
                | Format::Udf
                | Format::Nsis
        )
    }

    pub fn supports_read(self) -> bool {
        // 실제로 리더가 연결된 형식만 참을 돌려줍니다.
        matches!(
            self,
            Format::Zip
                | Format::SevenZ
                | Format::Tar
                | Format::Gzip
                | Format::Bzip2
                | Format::Xz
                | Format::Zstd
                | Format::Rar
                | Format::Egg
                | Format::Cab
                | Format::Iso
                | Format::Cpio
                | Format::Wim
                | Format::Msi
                | Format::Nsis
                | Format::Asar
                | Format::Udf
                | Format::Arj
                | Format::Lzh
                | Format::Alz
                | Format::Rpm
                | Format::Deb
                | Format::Img
                | Format::Lz4
                | Format::Lz5
                | Format::Brotli
                | Format::Lzma
                | Format::Deflate64
                | Format::Ppmd
                | Format::Sfx
                | Format::Lizard
                | Format::TarGzip
                | Format::TarBz2
                | Format::TarXz
                | Format::TarZstd
        )
    }
}

/// Reader interface implemented by every format.
pub trait FormatReader {
    /// Read the next entry header.  Returns `Ok(None)` at end of archive.
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>>;
    /// Read bytes from the current entry's data stream into `buf`.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
    /// Read all remaining bytes from the current entry.
    fn read_to_end(&mut self) -> Result<Vec<u8>>;
    /// Get metadata for the entire archive.
    fn archive_metadata(&self) -> &ArchiveMetadata;
}

/// Blanket adapter that exposes any [`FormatReader`] as an
/// `Iterator<Item = EntryMetadata>` over the entry headers.  (Entry bodies
/// are read through the `FormatReader` methods, so the iterator only walks
/// headers.)
pub struct EntryHeaders<'a, R: FormatReader + ?Sized> {
    inner: &'a mut R,
}

impl<'a, R: FormatReader + ?Sized> EntryHeaders<'a, R> {
    pub fn new(inner: &'a mut R) -> Self {
        Self { inner }
    }
}

impl<'a, R: FormatReader + ?Sized> Iterator for EntryHeaders<'a, R> {
    type Item = Result<EntryMetadata>;
    fn next(&mut self) -> Option<Self::Item> {
        match self.inner.next_entry() {
            Ok(Some(m)) => Some(Ok(m)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

/// Writer interface implemented by every format that supports writing.
pub trait FormatWriter {
    /// Begin a new entry.
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()>;
    /// Write bytes to the current entry's data stream.
    fn write(&mut self, buf: &[u8]) -> Result<usize>;
    /// Finish the current entry (flushes pending data).
    fn finish_entry(&mut self) -> Result<()>;
    /// Finalize the archive (writes central directory, etc.).
    fn finish(&mut self) -> Result<()>;
}
