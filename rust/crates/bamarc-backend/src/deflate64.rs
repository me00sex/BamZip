//! Deflate64 raw-stream backend (ZIP method 9 uses the ziplib engine too).

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{ensure_parent, safe_join};

pub struct Deflate64Backend;

/// Decode one raw Deflate64 stream from `reader` into `writer`.
pub fn decompress_stream<R: Read, W: Write>(mut reader: R, writer: &mut W) -> Result<u64> {
    let mut compressed = Vec::new();
    reader.read_to_end(&mut compressed)?;
    let plain = ziplib::codec::deflate64::deflate64_decode(&compressed)
        .map_err(crate::common::ziplib_error)?;
    writer.write_all(&plain)?;
    Ok(plain.len() as u64)
}

fn output_name(archive: &Path) -> String {
    let name = archive.file_name().and_then(|n| n.to_str()).unwrap_or("decoded.bin");
    let lower = name.to_ascii_lowercase();
    for suffix in [".deflate64", ".zz"] {
        if lower.ends_with(suffix) {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}.out")
}

impl ArchiveBackend for Deflate64Backend {
    fn id(&self) -> &'static str { "deflate64" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        // 엔진의 Deflate64 인코더는 표준 Deflate 코드만 내므로 디코더와 호환된다.
        crate::common::ziplib_create(ziplib::Format::Deflate64, output, inputs, options)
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
        let size = decompress_stream(input, &mut out)?;
        if size > options.limits.max_uncompressed {
            return Err(Error::LimitExceeded("decoded stream exceeds size limit".into()));
        }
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
