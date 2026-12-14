//! Streaming codec adapters shared by the backends.

use std::io::{Read, Write};
use bamarc_api::{Error, Result};

pub use bamarc_api::ZipMethod;

pub mod brotli;
pub mod brotli_context_lut;
pub mod brotli_transforms;
pub mod bzip2;
pub mod deflate;
pub mod gzip;
pub mod lz4_frame;
pub mod lzma;
pub mod ppmd;
pub mod xz;
pub mod zlib;
pub mod zstd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCodec {
    Deflate,
    Bzip2,
    Xz,
    Zstd,
    Lz4,
    Brotli,
    Ppmd,
}

impl StreamCodec {
    pub fn compress<R: Read, W: Write>(self, input: R, output: W, level: u32) -> Result<()> {
        let mut output = output;
        match self {
            Self::Deflate => {
                let mut encoder = crate::deflate::DeflateEncoder::new(output, level);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish()?;
            }
            Self::Bzip2 => {
                let mut encoder = crate::bzip2::BzEncoder::new(output, level);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish()?;
            }
            Self::Xz => {
                let mut encoder = crate::xz::XzEncoder::new(output, level);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish()?;
            }
            Self::Zstd => {
                let mut encoder = crate::zstd::ZstdEncoder::new(output, level);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish()?;
            }
            Self::Lz4 => {
                let mut encoder = crate::lz4_frame::FrameEncoder::new(output);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish().map_err(|e| Error::Backend(e.to_string()))?;
            }
            Self::Brotli => {
                let mut encoder = crate::brotli::BrotliEncoder::new(output, level);
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish()?;
            }
            Self::Ppmd => {
                let mut encoder = crate::ppmd::Ppmd8Encoder::new(
                    output,
                    6,
                    8 * 1024 * 1024,
                    crate::ppmd::RestoreMethod::Restart,
                )?;
                std::io::copy(&mut { input }, &mut encoder)?;
                encoder.finish(true)?;
            }
        }
        Ok(())
    }

    pub fn decompress<R: Read, W: Write>(self, input: R, output: W) -> Result<()> {
        let mut output = output;
        match self {
            Self::Deflate => {
                let mut decoder = crate::deflate::DeflateDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Bzip2 => {
                let mut decoder = crate::bzip2::BzDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Xz => {
                let mut decoder = crate::xz::XzDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Zstd => {
                let mut decoder = crate::zstd::ZstdDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Lz4 => {
                let mut decoder = crate::lz4_frame::FrameDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Brotli => {
                let mut decoder = crate::brotli::BrotliDecoder::new(input);
                std::io::copy(&mut decoder, &mut output)?;
            }
            Self::Ppmd => {
                let mut decoder = crate::ppmd::Ppmd8Decoder::new(
                    input,
                    6,
                    8 * 1024 * 1024,
                    crate::ppmd::RestoreMethod::Restart,
                )?;
                std::io::copy(&mut decoder, &mut output)?;
            }
        }
        Ok(())
    }
}

pub fn codec_for_method(method: ZipMethod) -> StreamCodec {
    match method {
        ZipMethod::Deflate | ZipMethod::Deflate64 => StreamCodec::Deflate,
        ZipMethod::Bzip2 => StreamCodec::Bzip2,
        ZipMethod::Lzma => StreamCodec::Xz,
        ZipMethod::Ppmd => StreamCodec::Ppmd,
        ZipMethod::Zstd => StreamCodec::Zstd,
    }
}

pub fn extract_tar_stream<R: Read, W: Write>(_tar: R, _output: W) -> Result<()> {
    Err(Error::UnsupportedFormat("use the tar backend".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deflate_round_trip() {
        let data = b"the quick brown fox jumps over the lazy dog, repeatedly";
        let mut encoded = Vec::new();
        StreamCodec::Deflate.compress(&data[..], &mut encoded, 6).unwrap();
        let mut decoded = Vec::new();
        StreamCodec::Deflate.decompress(&encoded[..], &mut decoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn all_stream_round_trips() {
        let data = b"x".repeat(4096);
        for codec in [StreamCodec::Deflate, StreamCodec::Bzip2, StreamCodec::Xz,
                      StreamCodec::Zstd, StreamCodec::Lz4, StreamCodec::Brotli] {
            let mut encoded = Vec::new();
            codec.compress(&data[..], &mut encoded, 5).unwrap();
            let mut decoded = Vec::new();
            codec.decompress(&encoded[..], &mut decoded).unwrap();
            assert_eq!(decoded, data, "{codec:?}");
        }
    }
}
