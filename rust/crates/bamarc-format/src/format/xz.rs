//! XZ / LZMA single-file compression.
//!
//! XZ wraps LZMA2 with framing headers and footers.  Both directions use
//! the in-tree XZ implementation in [`crate::codec::xz`].

use std::io::{Read, Write};

use crate::codec::xz::{XzDecoder, XzEncoder};
use crate::codec::CompressionLevel;
use crate::error::Result;
use crate::format::Format;

/// Decompress an XZ buffer.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    XzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// Compress a buffer using XZ.
pub fn compress(input: &[u8], level: CompressionLevel) -> Result<Vec<u8>> {
    let preset = match level {
        CompressionLevel::Store => 0,
        CompressionLevel::Fast => 2,
        CompressionLevel::Normal => 6,
        CompressionLevel::Maximum => 9,
    };
    let mut out = Vec::new();
    {
        let mut enc = XzEncoder::new(&mut out, preset);
        enc.write_all(input)?;
        enc.finish()?;
    }
    Ok(out)
}

/// Format constant.
pub fn format() -> Format {
    Format::Xz
}
