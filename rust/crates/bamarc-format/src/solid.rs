//! Solid compression coordination.
//!
//! In a solid archive, multiple entries share the same compression stream
//! (the dictionary is reset only at volume boundaries).  Solid archives
//! typically achieve 10–30 % better compression at the cost of being unable
//! to extract a single entry without decoding everything that precedes it.
//!
//! [`SolidWriter`] and [`SolidReader`] implement this coordination on top of
//! any [`Codec`](crate::codec::Codec).

use std::io::{Read, Write};

use crate::codec::{CompressionLevel, DynCodec};
use crate::error::Result;

/// Writer that buffers all entry data and flushes it as a single
/// compressed stream.  The on-disk layout is:
///
///   [u32 entry_count]
///   [u64 length_0][u64 length_1]...
///   `data_0`, `data_1`...
///   [compressed stream]
///
/// (in practice the lengths are stored in a side index, but this layout is
/// easy to test with round-trip).
pub struct SolidWriter<W: Write> {
    inner: W,
    codec: Box<dyn DynCodec>,
    level: CompressionLevel,
    /// Per-entry lengths.
    entries: Vec<u64>,
    /// Currently open entry's accumulator.
    current: Vec<u8>,
    /// Flushed total compressed data offset.
    flushed: bool,
}

impl<W: Write + Send + 'static> SolidWriter<W> {
    pub fn new(inner: W, codec: Box<dyn DynCodec>, level: CompressionLevel) -> Self {
        Self {
            inner,
            codec,
            level,
            entries: Vec::new(),
            current: Vec::new(),
            flushed: false,
        }
    }

    fn flush_stream(&mut self) -> Result<()> {
        let mut sink: Vec<u8> = Vec::new();
        {
            let mut enc = self.codec.compress(Box::new(&mut sink), self.level)?;
            enc.write_all(&self.current)?;
            enc.flush()?;
        }
        // Header: entry count + lengths.
        let mut header = Vec::new();
        header.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            header.extend_from_slice(&e.to_le_bytes());
        }
        self.inner.write_all(&header)?;
        self.inner.write_all(&sink)?;
        self.inner.flush()?;
        self.flushed = true;
        Ok(())
    }
}

impl<W: Write + Send + 'static> Write for SolidWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.current.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Mark the end of an entry within the solid stream.
///
/// Callers (e.g. a ZIP writer) invoke this between entries to record the
/// length of the just-written entry.
impl<W: Write + Send + 'static> SolidWriter<W> {
    pub fn mark_entry(&mut self) {
        let len = self.current.len() as u64;
        self.entries.push(len);
        self.current.clear();
    }

    pub fn finalize(mut self) -> Result<()> {
        if !self.entries.is_empty() && !self.current.is_empty() {
            self.mark_entry();
        }
        self.flush_stream()?;
        Ok(())
    }
}

/// Reader that decodes a solid archive produced by [`SolidWriter`].
pub struct SolidReader<R: Read> {
    _phantom: std::marker::PhantomData<R>,
    /// Lengths for each entry.
    lengths: Vec<u64>,
    /// Index of current entry.
    cursor: usize,
    /// Bytes remaining for current entry.
    remaining: u64,
    /// Decoded data buffer.
    decoded: Vec<u8>,
    /// Position in decoded buffer.
    pos: usize,
}

impl<R: Read + Send + 'static> SolidReader<R> {
    pub fn new(mut inner: R, codec: Box<dyn DynCodec>) -> Result<Self> {
        let mut hdr = [0u8; 4];
        inner.read_exact(&mut hdr)?;
        let n = u32::from_le_bytes(hdr) as usize;
        // 항목 수는 스트림이 선언한 값이라서 그대로 예약하지 않고 읽을 때마다 쌓습니다.
        let mut lengths = Vec::new();
        for _ in 0..n {
            let mut buf = [0u8; 8];
            inner.read_exact(&mut buf)?;
            lengths.push(u64::from_le_bytes(buf));
        }
        // Read compressed data and decode.
        let mut compressed = Vec::new();
        inner.read_to_end(&mut compressed)?;
        let mut dec = codec.decompress(Box::new(&compressed[..]))?;
        let mut decoded = Vec::new();
        dec.read_to_end(&mut decoded)?;
        Ok(Self {
            _phantom: std::marker::PhantomData,
            lengths,
            cursor: 0,
            remaining: 0,
            decoded,
            pos: 0,
        })
    }
}

impl<R: Read + Send + 'static> Read for SolidReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cursor >= self.lengths.len() {
            return Ok(0);
        }
        if self.remaining == 0 {
            if self.cursor >= self.lengths.len() {
                return Ok(0);
            }
            self.remaining = self.lengths[self.cursor];
            self.pos = if self.cursor == 0 { 0 } else { self.pos };
        }
        let end = self.pos + self.remaining as usize;
        let avail = (end).min(self.decoded.len()) - self.pos;
        if avail == 0 {
            return Ok(0);
        }
        let n = buf.len().min(avail);
        buf[..n].copy_from_slice(&self.decoded[self.pos..self.pos + n]);
        self.pos += n;
        self.remaining -= n as u64;
        if self.remaining == 0 {
            self.cursor += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solid_huge_entry_count_is_error() {
        // 항목 수만 있고 길이 표가 없는 스트림을 만듭니다.
        let input = std::io::Cursor::new(u32::MAX.to_le_bytes().to_vec());
        // 저장용 코덱을 코드 조회 함수로 가져옵니다.
        let codec = crate::codec::codec_for(crate::codec::CompressionMethod::Store).unwrap();
        // 길이 표를 읽다가 끝나므로 패닉이 아니라 오류가 나야 합니다.
        assert!(SolidReader::new(input, codec).is_err());
    }
}
