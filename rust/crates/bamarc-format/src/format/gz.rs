//! GZIP single-file compression.

use std::io::{Read, Write};

use crate::codec::gzip::{GzDecoder, GzEncoder};
use crate::error::Result;
use crate::format::Format;

/// Decompress a GZIP-compressed buffer.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// Compress a buffer using GZIP.
pub fn compress(input: &[u8], level: crate::codec::CompressionLevel) -> Result<Vec<u8>> {
    let cl = match level {
        crate::codec::CompressionLevel::Store => 0,
        crate::codec::CompressionLevel::Fast => 1,
        crate::codec::CompressionLevel::Normal => 6,
        crate::codec::CompressionLevel::Maximum => 9,
    };
    let mut out = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut out, cl);
        enc.write_all(input)?;
        enc.finish()?;
    }
    Ok(out)
}

/// Detect the original filename inside a GZIP header, if any.
pub fn detect_gz_member<R: Read>(reader: &mut R) -> Result<Option<String>> {
    let mut hdr = [0u8; 10];
    if reader.read(&mut hdr)? < 10 {
        return Ok(None);
    }
    if hdr[0] != 0x1F || hdr[1] != 0x8B {
        return Ok(None);
    }
    let flg = hdr[3];
    if flg & 0x04 != 0 {
        let mut xlen = [0u8; 2];
        reader.read_exact(&mut xlen)?;
        let n = u16::from_le_bytes(xlen) as usize;
        let mut skip = vec![0u8; n];
        reader.read_exact(&mut skip)?;
    }
    if flg & 0x08 != 0 {
        let mut name = Vec::new();
        loop {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b)?;
            if b[0] == 0 {
                break;
            }
            name.push(b[0]);
        }
        return Ok(Some(String::from_utf8_lossy(&name).into_owned()));
    }
    Ok(None)
}

/// Format constant.
pub fn format() -> Format {
    Format::Gzip
}
