//! LZ5 / Lizard frame backend via the vendored ziplib codec.
//!
//! LZ5 and Lizard are the same frame format (magic `0x184D2206` LE);
//! Lizard is the modern name for LZ5. The ziplib decoder handles
//! reference-CLI frames at compression levels 10-49 (LZ4-codeword and
//! LIZv1 sequences, raw or Huffman-coded sub-streams); its encoder
//! emits valid store-only frames.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};
use bamarc_router::Format;

use crate::common::{ensure_parent, safe_join};

pub struct Lz5Backend {
    format: Format,
}

impl Lz5Backend {
    pub fn new(format: Format) -> Self { Self { format } }
}

/// Decode one LZ5/Lizard frame stream, enforcing the output limit.
pub fn decode_stream<R: Read, W: Write>(reader: R, writer: &mut W, max_out: u64) -> Result<u64> {
    use std::io::ErrorKind;

    let mut dec =
        ziplib::codec::lizard::LizardReader::with_max_block(reader, 64 * 1024 * 1024);
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                total += n as u64;
                if total > max_out {
                    return Err(Error::LimitExceeded(
                        "decoded stream exceeds size limit".into(),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                return Err(Error::InvalidArchive(
                    "truncated LZ5/Lizard frame".into(),
                ));
            }
            Err(e) => {
                return Err(Error::Backend(format!("lz5/lizard decode: {e}")));
            }
        }
    }
    Ok(total)
}

/// Encode one LZ5/Lizard frame stream (store-only blocks, valid frames).
pub fn encode_stream<R: Read, W: Write>(reader: R, writer: &mut W) -> Result<u64> {
    use ziplib::Codec as _;

    let codec = ziplib::codec::lizard::LizardCodec;
    let mut enc = codec
        .compress(writer, ziplib::CompressionLevel::Normal)
        .map_err(|e| Error::Backend(format!("lz5/lizard encode: {e}")))?;
    let mut reader = reader;
    let total_in = std::io::copy(&mut reader, &mut enc)
        .map_err(|e| Error::Backend(format!("lz5/lizard encode: {e}")))?;
    enc.flush()
        .map_err(|e| Error::Backend(format!("lz5/lizard encode finish: {e}")))?;
    Ok(total_in)
}

fn output_name(archive: &Path) -> String {
    let name = archive.file_name().and_then(|n| n.to_str()).unwrap_or("decoded.bin");
    let lower = name.to_ascii_lowercase();
    for suffix in [".lizard", ".lz5", ".liz"] {
        if lower.ends_with(suffix) {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}.out")
}

impl ArchiveBackend for Lz5Backend {
    fn id(&self) -> &'static str {
        match self.format {
            Format::Lizard => "lizard",
            _ => "lz5",
        }
    }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        if inputs.len() != 1 {
            return Err(Error::InvalidArchive("single-stream formats accept exactly one input".into()));
        }
        ensure_parent(output)?;
        let input = File::open(&inputs[0])?;
        let mut out = File::create(output)?;
        encode_stream(input, &mut out)?;
        Ok(())
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let name = output_name(archive);
        let target = if destination.is_dir() || destination.as_os_str().is_empty() {
            safe_join(destination, Path::new(&name))?
        } else {
            destination.to_path_buf()
        };
        ensure_parent(&target)?;
        let input = File::open(archive)?;
        let mut out = File::create(&target)?;
        let size = decode_stream(input, &mut out, options.limits.max_uncompressed)?;
        Ok(vec![Entry {
            path: PathBuf::from(&name), size,
            compressed_size: std::fs::metadata(archive)?.len(),
            is_dir: false, crc32: None, encrypted: false,
        }])
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        let size = std::fs::metadata(archive)?.len();
        Ok(vec![Entry {
            path: PathBuf::from(output_name(archive)), size, compressed_size: size,
            is_dir: false, crc32: None, encrypted: false,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures emitted by the reference Lizard CLI 2.1.0
    // (`lizard -10 --no-frame-crc`).
    const REFERENCE_HELLO_WORLD: &[u8] = &[
        0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x0b, 0x00, 0x00, 0x80, 0x68, 0x65, 0x6c, 0x6c,
        0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x00, 0x00, 0x00, 0x00,
    ];
    const REFERENCE_REPEATING: &[u8] = &[
        0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x57, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x1f, 0xf0, 0x44, 0x00, 0x00,
        0x1d, 0x74, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63, 0x6b, 0x20, 0x62, 0x72, 0x6f, 0x77,
        0x6e, 0x20, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x73, 0x20, 0x6f, 0x76, 0x65,
        0x72, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64, 0x6f, 0x67, 0x2e,
        0x0e, 0x00, 0x2d, 0x00, 0xfe, 0x90, 0x57, 0x72, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6c, 0x61,
        0x7a, 0x79, 0x20, 0x64, 0x6f, 0x67, 0x2e, 0x20, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn decodes_reference_hello_world() {
        let mut out = Vec::new();
        let n = decode_stream(std::io::Cursor::new(REFERENCE_HELLO_WORLD), &mut out, u64::MAX).unwrap();
        assert_eq!(n, 11);
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn decodes_reference_compressed_repeating_text() {
        let mut expected = Vec::new();
        for _ in 0..500 {
            expected.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        let mut out = Vec::new();
        decode_stream(std::io::Cursor::new(REFERENCE_REPEATING), &mut out, u64::MAX).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn encode_then_decode_round_trip() {
        let plain: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut encoded = Vec::new();
        encode_stream(std::io::Cursor::new(&plain), &mut encoded).unwrap();
        assert_eq!(&encoded[..4], &[0x06, 0x22, 0x4D, 0x18]);
        let mut out = Vec::new();
        decode_stream(std::io::Cursor::new(&encoded), &mut out, u64::MAX).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn truncated_frame_rejected() {
        let truncated = &REFERENCE_HELLO_WORLD[..10];
        let mut out = Vec::new();
        assert!(decode_stream(std::io::Cursor::new(truncated), &mut out, u64::MAX).is_err());
    }
}
