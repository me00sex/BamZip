//! Single-stream codec backends (GZ, BZ2, XZ, ZSTD, LZ4, Brotli, LZMA).

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};
use bamarc_router::Format;

use crate::common::{ensure_parent, safe_join};

pub struct StreamBackend {
    format: Format,
}

impl StreamBackend {
    pub fn new(format: Format) -> Self { Self { format } }

    fn output_name(&self, archive: &Path) -> String {
        let name = archive.file_name().and_then(|n| n.to_str()).unwrap_or("decoded.bin");
        for suffix in [".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
                       ".tar.zst", ".tzst", ".gz", ".bz2", ".xz", ".zst", ".lz4", ".br", ".lzma"] {
            if let Some(stem) = name.strip_suffix(suffix) {
                if !stem.is_empty() { return stem.to_string(); }
            }
        }
        name.to_string()
    }

    fn compress_stream(&self, mut input: impl Read, mut output: impl Write) -> Result<()> {
        match self.format {
            Format::Gzip => {
                let mut e = bamarc_codec::gzip::GzEncoder::new(output, 6);
                std::io::copy(&mut input, &mut e)?;
                e.finish()?;
            }
            Format::Bzip2 => {
                let mut e = bamarc_codec::bzip2::BzEncoder::new(output, 6);
                std::io::copy(&mut input, &mut e)?;
                e.finish()?;
            }
            Format::Xz => {
                let mut e = bamarc_codec::xz::XzEncoder::new(output, 6);
                std::io::copy(&mut input, &mut e)?;
                e.finish()?;
            }
            Format::Zstd => {
                let mut e = bamarc_codec::zstd::ZstdEncoder::new(output, 3);
                std::io::copy(&mut input, &mut e)?;
                e.finish()?;
            }
            Format::Lz4 => {
                let mut e = bamarc_codec::lz4_frame::FrameEncoder::new(output);
                std::io::copy(&mut input, &mut e)?;
                e.finish().map_err(|e| Error::Backend(e.to_string()))?;
            }
            Format::Brotli => {
                let mut encoder = bamarc_codec::brotli::BrotliEncoder::new(output, 5);
                std::io::copy(&mut input, &mut encoder)?;
                encoder.finish()?;
            }
            Format::Lzma => {
                let mut encoder = bamarc_codec::lzma::LzmaEncoder::new(output);
                std::io::copy(&mut input, &mut encoder)?;
                encoder.finish()?;
            }
            _ => return Err(Error::UnsupportedFormat(self.format.as_str().into())),
        }
        Ok(())
    }

    fn decompress_stream(&self, input: impl Read, output: impl Write) -> Result<()> {
        match self.format {
            Format::Gzip => {
                let mut d = bamarc_codec::gzip::GzDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Bzip2 => {
                let mut d = bamarc_codec::bzip2::BzDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Xz => {
                let mut d = bamarc_codec::xz::XzDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Zstd => {
                let mut d = bamarc_codec::zstd::ZstdDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Lz4 => {
                let mut d = bamarc_codec::lz4_frame::FrameDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Brotli => {
                let mut d = bamarc_codec::brotli::BrotliDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            Format::Lzma => {
                let mut d = bamarc_codec::lzma::LzmaDecoder::new(input);
                let mut out = output;
                std::io::copy(&mut d, &mut out)?;
            }
            _ => return Err(Error::UnsupportedFormat(self.format.as_str().into())),
        }
        Ok(())
    }
}

impl ArchiveBackend for StreamBackend {
    fn id(&self) -> &'static str { "stream" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        if inputs.len() != 1 {
            return Err(Error::InvalidArchive("single-stream formats accept exactly one input".into()));
        }
        ensure_parent(output)?;
        let input = std::io::BufReader::with_capacity(256 * 1024, File::open(&inputs[0])?);
        let out = std::io::BufWriter::with_capacity(256 * 1024, File::create(output)?);
        self.compress_stream(input, out)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let name = self.output_name(archive);
        let target = if destination.is_dir() || destination.as_os_str().is_empty() {
            safe_join(destination, Path::new(&name))?
        } else {
            destination.to_path_buf()
        };
        ensure_parent(&target)?;
        let input = std::io::BufReader::with_capacity(256 * 1024, File::open(archive)?);
        let mut out = std::io::BufWriter::with_capacity(256 * 1024, File::create(&target)?);
        let count = {
            let mut counting = CountingWriter { inner: &mut out, count: 0 };
            self.decompress_stream(input, &mut counting)?;
            counting.count
        };
        out.flush()?;
        if count > options.limits.max_uncompressed {
            return Err(Error::LimitExceeded("decoded stream exceeds size limit".into()));
        }
        Ok(vec![Entry {
            path: PathBuf::from(&name), size: count, compressed_size: 0,
            is_dir: false, crc32: None, encrypted: false,
        }])
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        Ok(vec![Entry {
            path: PathBuf::from(self.output_name(archive)),
            size: std::fs::metadata(archive)?.len(),
            compressed_size: std::fs::metadata(archive)?.len(),
            is_dir: false, crc32: None, encrypted: false,
        }])
    }
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    count: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
}
