//! CPIO archive format reader and writer.
//!
//! Supports the most common variants: ASCII ("070701"), CRC ("070702") and
//! the newc ("070701") extension.  Each entry consists of a fixed-size
//! header followed by file data padded to a 4-byte boundary.

use std::io::{Read, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

/// CPIO archive reader.
pub struct CpioReader<R: Read> {
    inner: R,
    meta: ArchiveMetadata,
    current: Option<CpioEntryState>,
    finished: bool,
}

struct CpioEntryState {
    remaining: u64,
    /// Padding bytes after the file data (newc aligns data to 4 bytes).
    data_pad: u64,
}

impl<R: Read> CpioReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Cpio,
                ..Default::default()
            },
            current: None,
            finished: false,
        }
    }

    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>> {
        // Never pre-allocate the claimed size: grow with bytes actually read.
        let mut buf = Vec::with_capacity(n.min(1 << 20));
        let mut chunk = [0u8; 8192];
        let mut left = n;
        while left > 0 {
            let want = left.min(chunk.len());
            self.inner.read_exact(&mut chunk[..want])?;
            buf.extend_from_slice(&chunk[..want]);
            left -= want;
        }
        Ok(buf)
    }

    fn skip_exact(&mut self, mut n: u64) -> Result<()> {
        let mut buf = [0u8; 8192];
        while n > 0 {
            let take = n.min(buf.len() as u64) as usize;
            self.inner.read_exact(&mut buf[..take])?;
            n -= take as u64;
        }
        Ok(())
    }
}

impl<R: Read> FormatReader for CpioReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        // Skip any unread data (and its 4-byte alignment padding) of the
        // previous entry.
        if let Some(prev) = self.current.take() {
            let left = prev.remaining;
            self.skip_exact(left + prev.data_pad)?;
        }
        let magic = match self.read_exact(6) {
            Ok(m) => m,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.finished = true;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if magic != b"070701" && magic != b"070702" {
            return Err(Error::invalid_header("cpio: bad magic"));
        }
        let _ino = self.read_exact(8)?;
        let mode = self.read_exact(8)?;
        let _uid = self.read_exact(8)?;
        let _gid = self.read_exact(8)?;
        let _nlink = self.read_exact(8)?;
        let mtime = self.read_exact(8)?;
        let filesize = self.read_exact(8)?;
        let _devmajor = self.read_exact(8)?;
        let _devminor = self.read_exact(8)?;
        let _rdevmajor = self.read_exact(8)?;
        let _rdevminor = self.read_exact(8)?;

        let namesize = self.read_exact(8)?;
        let _check = self.read_exact(8)?;
        let size: u64 =
            u64::from_str_radix(std::str::from_utf8(&filesize)?.trim(), 16).unwrap_or(0);
        let namesize_val: usize =
            u32::from_str_radix(std::str::from_utf8(&namesize)?.trim(), 16).unwrap_or(0) as usize;
        let mode_val: u32 =
            u32::from_str_radix(std::str::from_utf8(&mode)?.trim(), 16).unwrap_or(0);
        let mtime_val: u64 =
            u64::from_str_radix(std::str::from_utf8(&mtime)?.trim(), 16).unwrap_or(0);
        let mut name_buf = self.read_exact(namesize_val)?;
        // The name is NUL-terminated; trim trailing zero.
        while name_buf.last() == Some(&0) {
            name_buf.pop();
        }
        let name = String::from_utf8_lossy(&name_buf).into_owned();
        // Pad to 4-byte boundary.
        let header_total = 110 + namesize_val;
        let pad = (4 - (header_total % 4)) % 4;
        self.read_exact(pad)?;
        if name == "TRAILER!!!" {
            self.finished = true;
            return Ok(None);
        }

        let kind = if (mode_val & 0o170000) == 0o040000 {
            crate::entry::EntryKind::Directory
        } else if (mode_val & 0o170000) == 0o120000 {
            crate::entry::EntryKind::Symlink
        } else {
            crate::entry::EntryKind::File
        };
        let meta = EntryMetadata {
            name,
            kind,
            size,
            compressed_size: size,
            times: FileTimes {
                mtime: mtime_val as i64,
                atime: mtime_val as i64,
                ctime: mtime_val as i64,
            },
            permissions: Permissions::new(mode_val),
            method: crate::codec::CompressionMethod::Store,
            ..Default::default()
        };
        self.meta.entry_count += 1;
        self.meta.total_size += size;
        let data_pad = (4 - (size % 4)) % 4;
        self.current = Some(CpioEntryState {
            remaining: size,
            data_pad,
        });
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let s = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current cpio entry"))?;
        let n = buf.len().min(s.remaining as usize);
        if n == 0 {
            return Ok(0);
        }
        self.inner.read_exact(&mut buf[..n])?;
        s.remaining -= n as u64;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let s = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current cpio entry"))?;
        let n = s.remaining;
        let mut buf = Vec::with_capacity((n.min(1 << 20)) as usize);
        let mut chunk = [0u8; 8192];
        let mut left = n;
        while left > 0 {
            let want = left.min(chunk.len() as u64) as usize;
            self.inner.read_exact(&mut chunk[..want])?;
            buf.extend_from_slice(&chunk[..want]);
            left -= want as u64;
        }
        s.remaining = 0;
        Ok(buf)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// CPIO archive writer (newc format).
pub struct CpioWriter<W: Write> {
    inner: W,
    pending: u64,
    /// Bytes written for the current entry (for 4-byte data alignment).
    entry_written: u64,
    in_entry: bool,
}

impl<W: Write> CpioWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: 0,
            entry_written: 0,
            in_entry: false,
        }
    }

    fn pad_current_entry(&mut self) -> Result<()> {
        if self.in_entry {
            let pad = (4 - (self.entry_written % 4)) % 4;
            self.inner.write_all(&vec![0u8; pad as usize])?;
            self.entry_written = 0;
            self.in_entry = false;
        }
        Ok(())
    }

    fn write_hex(&mut self, value: u64, width: usize) -> Result<()> {
        let s = format!("{:0width$x}", value, width = width);
        self.inner.write_all(s.as_bytes())?;
        Ok(())
    }
}

impl<W: Write> FormatWriter for CpioWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.pad_current_entry()?;
        self.pending = 0;
        self.inner.write_all(b"070701")?;
        self.write_hex(0, 8)?; // ino
        self.write_hex(meta.permissions.0 as u64, 8)?;
        self.write_hex(meta.uid as u64, 8)?;
        self.write_hex(meta.gid as u64, 8)?;
        self.write_hex(1, 8)?; // nlink
        self.write_hex(meta.times.mtime as u64, 8)?;
        self.write_hex(meta.size, 8)?;
        self.write_hex(0, 8)?; // devmajor
        self.write_hex(0, 8)?; // devminor
        self.write_hex(0, 8)?; // rdevmajor
        self.write_hex(0, 8)?; // rdevminor
        self.write_hex(meta.name.len() as u64 + 1, 8)?; // namesize
        self.write_hex(0, 8)?; // check
        self.inner.write_all(meta.name.as_bytes())?;
        self.inner.write_all(&[0u8])?;
        let header_total = 110 + meta.name.len() + 1;
        let pad = (4 - (header_total % 4)) % 4;
        let z = vec![0u8; pad];
        self.inner.write_all(&z)?;
        self.pending = meta.size;
        self.entry_written = 0;
        self.in_entry = true;
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.inner.write_all(buf)?;
        self.pending -= buf.len() as u64;
        self.entry_written += buf.len() as u64;
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        self.pad_current_entry()
    }

    fn finish(&mut self) -> Result<()> {
        self.pad_current_entry()?;
        // TRAILER!!! entry (all hex fields ASCII '0').
        let mut hdr = [b'0'; 110];
        hdr[..6].copy_from_slice(b"070701");
        let name = b"TRAILER!!!\0";
        let name_len = name.len();
        let pad = (4 - ((110 + name_len) % 4)) % 4;
        let mut name_padded = vec![0u8; name_len + pad];
        name_padded[..name_len].copy_from_slice(name);
        // namesize in hex (offset 94 = 6 + 8*11; name starts at 110)
        let n_str = format!("{:08x}", name_len);
        hdr[94..102].copy_from_slice(n_str.as_bytes());
        self.inner.write_all(&hdr)?;
        self.inner.write_all(&name_padded)?;
        self.inner.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_odd_sizes_and_trailer() {
        let mut out: Vec<u8> = Vec::new();
        {
            let mut w = CpioWriter::new(&mut out);
            for (name, data) in [
                ("a.txt", &b"abc"[..]),
                ("dir/b.bin", &b"12345"[..]),
                ("empty", &b""[..]),
            ] {
                let mut m = EntryMetadata::file(name);
                m.size = data.len() as u64;
                w.start_entry(&m).unwrap();
                w.write(data).unwrap();
                w.finish_entry().unwrap();
            }
            w.finish().unwrap();
        }
        let mut r = CpioReader::new(Cursor::new(out));
        let mut got = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            got.push((m.name.clone(), r.read_to_end().unwrap()));
        }
        assert_eq!(
            got,
            vec![
                ("a.txt".to_string(), b"abc".to_vec()),
                ("dir/b.bin".to_string(), b"12345".to_vec()),
                ("empty".to_string(), Vec::new()),
            ]
        );
    }
}
