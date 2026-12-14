//! BZIP2 single-file compression.

use std::io::{Read, Write};

use crate::codec::bzip2::{BzDecoder, BzEncoder};
use crate::codec::CompressionLevel;
use crate::error::Result;
use crate::format::Format;

/// Decompress a BZIP2-compressed buffer.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    BzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// Compress a buffer using BZIP2.
pub fn compress(input: &[u8], level: CompressionLevel) -> Result<Vec<u8>> {
    let cl = match level {
        CompressionLevel::Store => 1,
        CompressionLevel::Fast => 3,
        CompressionLevel::Normal => 6,
        CompressionLevel::Maximum => 9,
    };
    let mut out = Vec::new();
    {
        let mut enc = BzEncoder::new(&mut out, cl);
        enc.write_all(input)?;
        enc.finish()?;
    }
    Ok(out)
}

/// Format constant.
pub fn format() -> Format {
    Format::Bzip2
}
