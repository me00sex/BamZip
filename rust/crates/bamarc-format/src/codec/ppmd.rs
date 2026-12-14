//! PPMd codec — Dmitry Shkarin's PPMd variant I (rev.1, "PPMd8"), used by ZIP
//! and EGG.
//!
//! ZIP and EGG use the PPMd variant I (PPMd8) range coder.  Both directions
//! use the in-tree implementation in [`super::ppmd_impl`].
//!
//! Parameters stored in the ZIP header (per PKZIP PPMd extension):
//!   * byte 0: version (currently 1)
//!   * byte 1: model order
//!   * byte 2: memory size in MiB
//!   * byte 3: restoration method (0 = restart, 1 = cut-off)
//!   * byte 4: reserved

use std::io::{Read, Write};

use crate::codec::ppmd_impl::{Ppmd8Decoder, Ppmd8Encoder, RestoreMethod};

use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};

pub struct PpmdCodec;

fn params(level: CompressionLevel) -> (u32, u32) {
    match level {
        CompressionLevel::Store => (2, 1),
        CompressionLevel::Fast => (4, 4),
        CompressionLevel::Normal => (6, 16),
        CompressionLevel::Maximum => (16, 128),
    }
}

impl Codec for PpmdCodec {
    fn name(&self) -> &'static str {
        "ppmd"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Ppmd
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        let (order, mem_mib) = params(level);
        Ok(Box::new(PpmdWriter {
            inner: Some(w),
            header: [1u8, order as u8, mem_mib as u8, 0u8, 0u8],
            order,
            mem: mem_mib * 1024 * 1024,
            buf: Vec::new(),
            finished: false,
        }))
    }

    fn decompress<'a, R: Read + 'a>(&self, mut r: R) -> Result<Box<dyn Read + 'a>> {
        // Read 5-byte parameters first (the ZIP PPMd extension).
        let mut params = [0u8; 5];
        r.read_exact(&mut params)?;
        let order = (params[1] as u32).clamp(2, 16);
        let mem = params[2].max(1) as u32 * 1024 * 1024;
        let decoder = Ppmd8Decoder::new(r, order, mem, RestoreMethod::Restart)
            .map_err(|e| Error::codec("ppmd", e))?;
        Ok(Box::new(decoder))
    }
}

/// Buffering writer: PPMd needs the whole stream to emit the end marker, so
/// data is collected and encoded in one go on `flush()`/drop.
struct PpmdWriter<W: Write> {
    inner: Option<W>,
    header: [u8; 5],
    order: u32,
    mem: u32,
    buf: Vec<u8>,
    finished: bool,
}

impl<W: Write> PpmdWriter<W> {
    fn finish(&mut self) -> std::io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let mut inner = self.inner.take().expect("ppmd writer already finished");
        inner.write_all(&self.header)?;
        {
            let mut enc =
                Ppmd8Encoder::new(&mut inner, self.order, self.mem, RestoreMethod::Restart)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            enc.write_all(&self.buf)?;
            enc.finish(true)?;
        }
        inner.flush()?;
        self.buf = Vec::new();
        Ok(())
    }
}

impl<W: Write> Write for PpmdWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.finish()
    }
}

impl<W: Write> Drop for PpmdWriter<W> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
