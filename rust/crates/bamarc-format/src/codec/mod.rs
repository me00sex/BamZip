//! Compression codec abstraction and implementations.
//!
//! A [`Codec`] is a pair of functions (compress, decompress) for a specific
//! algorithm.  Codecs are exposed both via the [`Codec`] trait and via the
//! [`CompressionMethod`] enum which maps method codes used by various archive
//! formats (ZIP, 7Z, RAR, EGG) onto codec implementations.

use std::io::{Read, Write};

use crate::error::Result;

// 자체 구현 코덱은 외부 의존이 없어 기능 게이트 없이 항상 컴파일한다.
// (기능 이름들은 호환을 위해 남겨두며 codec_for 디스패치만 게이트를 따른다.)
pub mod alz_deflate;
pub mod brotli;
pub mod brotli_context_lut;
pub mod brotli_transforms;
pub mod bzip2;
pub mod copy;
pub mod crc32;
pub mod deflate;
#[cfg(feature = "deflate64")]
pub mod deflate64;
pub mod gzip;
pub mod lizard;
pub mod lz4;
pub mod lz4_frame;
pub mod lz5;
pub mod lzx_impl;
#[cfg(feature = "lzma")]
pub mod lzma;
pub mod lzma_impl;
#[cfg(feature = "ppmd")]
pub mod ppmd;
pub mod ppmd7_impl;
pub mod rar15_impl;
pub mod rar_crypto;
pub mod rar20_impl;
pub mod rar_ppmd;
pub mod rar29_impl;
pub mod rarvm_impl;
pub mod ppmd_impl;
pub mod store;
pub mod xz;
pub mod zlib;
pub mod zstd;

/// Compression level.
///
/// Higher levels generally produce smaller output at the cost of more CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[derive(Default)]
pub enum CompressionLevel {
    Store = 0,
    Fast = 1,
    #[default]
    Normal = 5,
    Maximum = 9,
}

impl CompressionLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => CompressionLevel::Store,
            1..=3 => CompressionLevel::Fast,
            4..=6 => CompressionLevel::Normal,
            _ => CompressionLevel::Maximum,
        }
    }
}

/// Compression method identifier.
///
/// The numeric values are the canonical codes used by the ZIP format
/// (PKWARE AppNote).  Other formats reuse the same codes wherever possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CompressionMethod {
    /// No compression.
    Store = 0,
    /// Shrink (legacy).
    Shrink = 1,
    /// Reduce (legacy, factor 1).
    Reduce1 = 2,
    /// Reduce (legacy, factor 2).
    Reduce2 = 3,
    /// Reduce (legacy, factor 3).
    Reduce3 = 4,
    /// Reduce (legacy, factor 4).
    Reduce4 = 5,
    /// Implode (legacy).
    Implode = 6,
    /// Tokenizing (alg. 7) - rare.
    Tokenize = 7,
    /// Deflate.
    Deflate = 8,
    /// Deflate64 (enhanced deflate).
    Deflate64 = 9,
    /// PKWARE DCL Implode.
    DclImplode = 10,
    /// BZIP2.
    BZip2 = 12,
    /// LZMA.
    Lzma = 14,
    /// IBM TERSE (Terse).
    Terse = 18,
    /// LZ77 + Huffman variant.
    Lz77Huff = 19,
    /// PPMd (Dmitry Shkarin).
    Ppmd = 98,
    /// XZ container (ZIP method 95).
    Xz = 95,
    /// Zstandard.
    Zstd = 93,
    /// Brotli (used by Chromium / Brotli).
    Brotli = 101,
    /// LZ4.
    Lz4 = 120,
    /// LZ5 / Lizard.
    Lizard = 130,
    /// WinZip AES (handled by encryption, not codec).
    Aes = 99,
}

impl CompressionMethod {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0 => CompressionMethod::Store,
            1 => CompressionMethod::Shrink,
            2 => CompressionMethod::Reduce1,
            3 => CompressionMethod::Reduce2,
            4 => CompressionMethod::Reduce3,
            5 => CompressionMethod::Reduce4,
            6 => CompressionMethod::Implode,
            7 => CompressionMethod::Tokenize,
            8 => CompressionMethod::Deflate,
            9 => CompressionMethod::Deflate64,
            10 => CompressionMethod::DclImplode,
            12 => CompressionMethod::BZip2,
            14 => CompressionMethod::Lzma,
            18 => CompressionMethod::Terse,
            19 => CompressionMethod::Lz77Huff,
            93 => CompressionMethod::Zstd,
            95 => CompressionMethod::Xz,
            98 => CompressionMethod::Ppmd,
            99 => CompressionMethod::Aes,
            101 => CompressionMethod::Brotli,
            120 => CompressionMethod::Lz4,
            130 => CompressionMethod::Lizard,
            _ => return None,
        })
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parse a method name as accepted by the CLI and config files.
    pub fn from_name(s: &str) -> Option<Self> {
        Some(
            match s.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
                "store" | "stored" | "none" | "copy" => CompressionMethod::Store,
                "deflate" | "zip" | "zlib" => CompressionMethod::Deflate,
                "deflate64" | "zip64" => CompressionMethod::Deflate64,
                "bzip2" | "bz2" => CompressionMethod::BZip2,
                "lzma" => CompressionMethod::Lzma,
                "zstd" | "zst" => CompressionMethod::Zstd,
                "xz" => CompressionMethod::Xz,
                "ppmd" => CompressionMethod::Ppmd,
                "brotli" | "br" => CompressionMethod::Brotli,
                "lz4" => CompressionMethod::Lz4,
                "lizard" => CompressionMethod::Lizard,
                "aes" => CompressionMethod::Aes,
                _ => return None,
            },
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            CompressionMethod::Store => "store",
            CompressionMethod::Shrink => "shrink",
            CompressionMethod::Reduce1 => "reduce1",
            CompressionMethod::Reduce2 => "reduce2",
            CompressionMethod::Reduce3 => "reduce3",
            CompressionMethod::Reduce4 => "reduce4",
            CompressionMethod::Implode => "implode",
            CompressionMethod::Tokenize => "tokenize",
            CompressionMethod::Deflate => "deflate",
            CompressionMethod::Deflate64 => "deflate64",
            CompressionMethod::DclImplode => "dcl-implode",
            CompressionMethod::BZip2 => "bzip2",
            CompressionMethod::Lzma => "lzma",
            CompressionMethod::Terse => "terse",
            CompressionMethod::Lz77Huff => "lz77-huff",
            CompressionMethod::Ppmd => "ppmd",
            CompressionMethod::Xz => "xz",
            CompressionMethod::Zstd => "zstd",
            CompressionMethod::Brotli => "brotli",
            CompressionMethod::Lz4 => "lz4",
            CompressionMethod::Lizard => "lizard",
            CompressionMethod::Aes => "aes",
        }
    }
}

/// Codec trait for symmetric compress / decompress.
///
/// Implementors are stateless objects that can build streaming
/// `Read`/`Write` adapters.
///
/// The trait is intentionally not object safe through `dyn Codec`; use
/// [`codec_for`] to obtain a boxed, type-erased codec object.
pub trait Codec: Send + Sync {
    /// Stable name of the codec.
    fn name(&self) -> &'static str;
    /// Compression method code (ZIP-style).
    fn method(&self) -> CompressionMethod;
    /// Wrap a writer to produce compressed output.
    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>>;
    /// Wrap a reader to produce decompressed output.
    fn decompress<'a, R: Read + 'a>(&self, r: R) -> Result<Box<dyn Read + 'a>>;
}

/// Type-erased codec object returned by [`codec_for`].
pub trait DynCodec: Send + Sync {
    /// Stable name of the codec.
    fn name(&self) -> &'static str;
    /// Compression method code (ZIP-style).
    fn method(&self) -> CompressionMethod;
    /// Wrap a writer to produce compressed output.
    fn compress<'a>(
        &self,
        w: Box<dyn Write + 'a>,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>>;
    /// Wrap a reader to produce decompressed output.
    fn decompress<'a>(&self, r: Box<dyn Read + 'a>) -> Result<Box<dyn Read + 'a>>;
}

impl<T: Codec> DynCodec for T {
    fn name(&self) -> &'static str {
        Codec::name(self)
    }
    fn method(&self) -> CompressionMethod {
        Codec::method(self)
    }
    fn compress<'a>(
        &self,
        w: Box<dyn Write + 'a>,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Codec::compress(self, w, level)
    }
    fn decompress<'a>(&self, r: Box<dyn Read + 'a>) -> Result<Box<dyn Read + 'a>> {
        Codec::decompress(self, r)
    }
}

/// Look up the codec implementation for a given method.
pub fn codec_for(method: CompressionMethod) -> Option<Box<dyn DynCodec>> {
    match method {
        CompressionMethod::Store => Some(Box::new(copy::CopyCodec)),
        #[cfg(feature = "deflate")]
        CompressionMethod::Deflate => Some(Box::new(deflate::DeflateCodec)),
        #[cfg(feature = "deflate64")]
        CompressionMethod::Deflate64 => Some(Box::new(deflate64::Deflate64Codec)),
        #[cfg(feature = "bzip2")]
        CompressionMethod::BZip2 => Some(Box::new(bzip2::BZip2Codec)),
        #[cfg(feature = "lzma")]
        CompressionMethod::Lzma => Some(Box::new(lzma::LzmaCodec)),
        #[cfg(feature = "ppmd")]
        CompressionMethod::Ppmd => Some(Box::new(ppmd::PpmdCodec)),
        #[cfg(feature = "zstd")]
        CompressionMethod::Zstd => Some(Box::new(zstd::ZstdCodec)),
        CompressionMethod::Xz => Some(Box::new(xz::XzCodec)),
        #[cfg(feature = "brotli")]
        CompressionMethod::Brotli => Some(Box::new(brotli::BrotliCodec)),
        #[cfg(feature = "lz4")]
        CompressionMethod::Lz4 => Some(Box::new(lz4::Lz4Codec)),
        #[cfg(feature = "lz4")]
        CompressionMethod::Lizard => Some(Box::new(lizard::LizardCodec)),
        _ => None,
    }
}

/// Convenience function to compress a buffer with the given method.
pub fn compress(
    method: CompressionMethod,
    input: &[u8],
    level: CompressionLevel,
) -> Result<Vec<u8>> {
    let codec =
        codec_for(method).ok_or_else(|| crate::error::Error::unsupported_format(method.name()))?;
    let mut sink: Vec<u8> = Vec::new();
    {
        let mut enc = codec.compress(Box::new(&mut sink), level)?;
        enc.write_all(input)?;
        enc.flush()?;
    }
    // The boxed writer borrows `sink`; it is dropped at the end of the block.
    Ok(sink)
}

/// Convenience function to decompress a buffer with the given method.
pub fn decompress(method: CompressionMethod, input: &[u8]) -> Result<Vec<u8>> {
    let codec =
        codec_for(method).ok_or_else(|| crate::error::Error::unsupported_format(method.name()))?;
    let mut sink: Vec<u8> = Vec::new();
    {
        let mut dec = codec.decompress(Box::new(input))?;
        dec.read_to_end(&mut sink)?;
    }
    Ok(sink)
}

/// Generic buffering writer used by codecs whose underlying encoders are
/// one-shot.  Data is accumulated and encoded on `flush()`/drop.
pub(crate) struct BufferedCodecWriter<W: Write, F: Fn(&[u8]) -> Result<Vec<u8>>> {
    inner: Option<W>,
    buf: Vec<u8>,
    encode: F,
    finished: bool,
}

impl<W: Write, F: Fn(&[u8]) -> Result<Vec<u8>>> BufferedCodecWriter<W, F> {
    pub(crate) fn new(inner: W, encode: F) -> Self {
        Self {
            inner: Some(inner),
            buf: Vec::new(),
            encode,
            finished: false,
        }
    }
}

impl<W: Write, F: Fn(&[u8]) -> Result<Vec<u8>>> Write for BufferedCodecWriter<W, F> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.finished {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "write after flush on one-shot codec writer",
            ));
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.finished {
            return Ok(());
        }
        let encoded = (self.encode)(&self.buf).map_err(|e| std::io::Error::other(e.to_string()))?;
        if let Some(w) = self.inner.as_mut() {
            w.write_all(&encoded)?;
            w.flush()?;
        }
        self.finished = true;
        Ok(())
    }
}

impl<W: Write, F: Fn(&[u8]) -> Result<Vec<u8>>> Drop for BufferedCodecWriter<W, F> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}
