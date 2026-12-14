//! ZSTD single-file compression.

use std::io::{Read, Write};

use crate::codec::zstd::{ZstdDecoder as Decoder, ZstdEncoder as Encoder};
use crate::codec::CompressionLevel;
use crate::error::Result;
use crate::format::Format;

/// Decompress a ZSTD buffer.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    Decoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// Compress a buffer using ZSTD.
pub fn compress(input: &[u8], level: CompressionLevel) -> Result<Vec<u8>> {
    let cl = match level {
        CompressionLevel::Store => 1,
        CompressionLevel::Fast => 3,
        CompressionLevel::Normal => 6,
        CompressionLevel::Maximum => 22,
    };
    let mut out = Vec::new();
    let mut enc = Encoder::new(&mut out, cl);
    enc.write_all(input)?;
    enc.finish()?;
    Ok(out)
}

/// Format constant.
pub fn format() -> Format {
    Format::Zstd
}
