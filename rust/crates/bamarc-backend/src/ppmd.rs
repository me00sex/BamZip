//! PPMd backend. ZIP PPMd (method 98) is handled by the `zip` crate and
//! 7z PPMd by `sevenz-rust2`; this backend handles a standalone PPMd8 stream
//! prefixed with the two-byte ZIP property word.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{ensure_parent, safe_join};

pub struct PpmdBackend;

/// Decode a PPMd8 (ZIP variant) stream with explicit parameters.
pub fn decompress_stream<R: Read, W: Write>(
    reader: R,
    writer: &mut W,
    order: u32,
    mem_size: u32,
    restore: bamarc_codec::ppmd::RestoreMethod,
    expected_size: Option<u64>,
) -> Result<u64> {
    let mut decoder = bamarc_codec::ppmd::Ppmd8Decoder::new(reader, order, mem_size, restore)
        .map_err(|e| Error::Backend(format!("ppmd8 init: {e:?}")))?;
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = decoder.read(&mut buf).map_err(|e| Error::Backend(format!("ppmd8: {e:?}")))?;
        if n == 0 { break; }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        if let Some(expected) = expected_size {
            if total >= expected { break; }
        }
    }
    Ok(total)
}

fn output_name(archive: &Path) -> String {
    let name = archive.file_name().and_then(|n| n.to_str()).unwrap_or("decoded.bin");
    if let Some(stem) = name.strip_suffix(".ppmd") {
        if !stem.is_empty() { return stem.to_string(); }
    }
    format!("{name}.out")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppmd8_stream_round_trip() {
        let dir = std::env::temp_dir().join("bamarc-ppmd-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.ppmd");
        let plain = b"ppmd hello world, ppmd hello world";
        // ZIP props: order 6, mem 8 MiB, restore Restart(0).
        let v: u16 = (6 - 1) | ((8 - 1) << 4);
        let mut bytes = v.to_le_bytes().to_vec();
        let mut encoder = bamarc_codec::ppmd::Ppmd8Encoder::new(
            std::io::Cursor::new(Vec::<u8>::new()), 6, 8 * 1024 * 1024,
            bamarc_codec::ppmd::RestoreMethod::Restart,
        ).unwrap();
        use std::io::Write as _;
        encoder.write_all(plain).unwrap();
        let cursor = encoder.finish(true).unwrap();
        bytes.extend_from_slice(&cursor.into_inner());
        std::fs::write(&path, &bytes).unwrap();

        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let entries = PpmdBackend.extract(&path, &out, &Options::default()).unwrap();
        assert_eq!(entries[0].size, plain.len() as u64);
        assert_eq!(std::fs::read(out.join("a")).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

impl ArchiveBackend for PpmdBackend {
    fn id(&self) -> &'static str { "ppmd" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        if inputs.len() != 1 {
            return Err(Error::InvalidArchive("single-stream formats accept exactly one input".into()));
        }
        ensure_parent(output)?;
        let mut out = File::create(output)?;
        // 해제 쪽이 읽는 ZIP 방식 2바이트 속성어(order 6, mem 8MiB, Restart)를 쓴다.
        let v: u16 = (6 - 1) | ((8 - 1) << 4);
        out.write_all(&v.to_le_bytes())?;
        let mut encoder = bamarc_codec::ppmd::Ppmd8Encoder::new(
            &mut out, 6, 8 * 1024 * 1024,
            bamarc_codec::ppmd::RestoreMethod::Restart,
        ).map_err(|e| Error::Backend(format!("ppmd8 init: {e:?}")))?;
        let mut input = File::open(&inputs[0])?;
        std::io::copy(&mut input, &mut encoder).map_err(|e| Error::Backend(format!("ppmd8: {e}")))?;
        encoder.finish(true).map_err(|e| Error::Backend(format!("ppmd8 finish: {e:?}")))?;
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
        let bytes = std::fs::read(archive)?;
        if bytes.len() < 2 {
            return Err(Error::InvalidArchive("PPMd stream too short".into()));
        }
        // ZIP property layout: order = (v & 0xF) + 1, memMiB = ((v >> 4) & 0xFF) + 1,
        // restore = v >> 12.
        let v = u16::from_le_bytes([bytes[0], bytes[1]]) as u32;
        let order = (v & 0xF) + 1;
        let mem_size = (((v >> 4) & 0xFF) + 1) * 1024 * 1024;
        let restore = bamarc_codec::ppmd::RestoreMethod::from(v >> 12);
        if order < 2 || matches!(restore, bamarc_codec::ppmd::RestoreMethod::Unsupported) {
            return Err(Error::UnsupportedMethod(format!(
                "PPMd parameters order={order} restore={restore:?} are not supported"
            )));
        }
        let mut out = File::create(&target)?;
        let size = decompress_stream(std::io::Cursor::new(&bytes[2..]), &mut out, order, mem_size, restore, None)?;
        if size > options.limits.max_uncompressed {
            return Err(Error::LimitExceeded("decoded stream exceeds size limit".into()));
        }
        Ok(vec![Entry {
            path: PathBuf::from(&name), size, compressed_size: bytes.len() as u64,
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
