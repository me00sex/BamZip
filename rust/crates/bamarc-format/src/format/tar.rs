//! TAR (ustar / POSIX pax / GNU) archive reader and writer.
//!
//! This implementation supports the original "ustar" (POSIX.1-1988) header
//! plus the GNU long-name/long-link extension and the subset of pax extended
//! headers that matter for extraction (`path`, `linkpath`, `size`, `mtime`).
//! It can be combined with a compressor to produce `tar.gz`, `tar.bz2`,
//! `tar.xz`, `tar.zst`, etc. — see the `tar_*` helpers below.

use std::io::{Read, Write};

use crate::codec::{CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

const BLOCK_SIZE: usize = 512;
const NAME_LEN: usize = 100;
const PREFIX_LEN: usize = 155;
const LINK_LEN: usize = 100;

const TMAGIC: &[u8; 6] = b"ustar\0";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";

/// TAR file type bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarEntryType {
    RegularFile,
    HardLink,
    SymbolicLink,
    CharacterDevice,
    BlockDevice,
    Directory,
    Fifo,
    ContiguousFile,
    GlobalHeader,
    /// GNU long-name extension entry.
    LongName,
    /// GNU long-link extension entry.
    LongLink,
    PaxExtended,
    Other,
}

/// TAR archive reader.
pub struct TarReader<R: Read> {
    inner: R,
    /// Long name accumulated from a previous GNU `L` entry.
    long_name: Option<Vec<u8>>,
    /// Long link target accumulated from a previous GNU `K` entry.
    long_link: Option<Vec<u8>>,
    /// pax `path` override from a previous `x` entry.
    pax_path: Option<Vec<u8>>,
    /// pax `linkpath` override.
    pax_linkpath: Option<Vec<u8>>,
    /// pax `size` override.
    pax_size: Option<u64>,
    /// pax `mtime` override.
    pax_mtime: Option<i64>,
    meta: ArchiveMetadata,
    current: Option<TarEntryState>,
    finished: bool,
    ext_depth: usize,
}

#[derive(Debug)]
struct TarEntryState {
    meta: EntryMetadata,
    /// Declared data size of this entry.
    total: u64,
    /// Unread data bytes.
    remaining: u64,
    /// Raw name bytes exactly as stored (after long-name/pax resolution).
    name_raw: Vec<u8>,
    /// Raw link-target bytes exactly as stored.
    link_raw: Vec<u8>,
}

impl<R: Read> TarReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            long_name: None,
            long_link: None,
            pax_path: None,
            pax_linkpath: None,
            pax_size: None,
            pax_mtime: None,
            meta: ArchiveMetadata {
                format: Format::Tar,
                ..Default::default()
            },
            current: None,
            finished: false,
            ext_depth: 0,
        }
    }

    /// Raw name bytes of the most recently returned entry.
    ///
    /// Callers that need to re-detect the file-name encoding use these bytes
    /// instead of the lossily decoded [`EntryMetadata::name`].
    pub fn last_name_raw(&self) -> Option<&[u8]> {
        self.current.as_ref().map(|s| s.name_raw.as_slice())
    }

    /// Raw link-target bytes of the most recently returned entry.
    pub fn last_link_raw(&self) -> Option<&[u8]> {
        self.current.as_ref().map(|s| s.link_raw.as_slice())
    }

    /// Recover the underlying reader, e.g. to drain the compressed stream and
    /// let its checksum verification run to completion.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Read one 512-byte header block.
    ///
    /// Returns `None` on a clean end of stream (a tar without the two
    /// trailing zero blocks).  A short final read is zero-padded so that a
    /// truncated but zero-filled tail still terminates the archive instead of
    /// hanging or inventing an entry.
    fn read_block(&mut self) -> Result<Option<[u8; BLOCK_SIZE]>> {
        let mut buf = [0u8; BLOCK_SIZE];
        let mut filled = 0usize;
        while filled < BLOCK_SIZE {
            match self.inner.read(&mut buf[filled..])? {
                0 => {
                    if filled == 0 {
                        return Ok(None);
                    }
                    return Ok(Some(buf));
                }
                n => filled += n,
            }
        }
        Ok(Some(buf))
    }

    /// Read `size` bytes of an extension header and skip its padding.
    fn read_extension_body(&mut self, size: u64, what: &str) -> Result<Vec<u8>> {
        if size > (16 << 20) {
            return Err(Error::Other(format!("tar: {what} too large")));
        }
        let mut data = vec![0u8; size as usize];
        self.inner.read_exact(&mut data)?;
        self.skip_padding(size)?;
        Ok(data)
    }

    /// Parse a pax extended header body and remember the fields we support.
    fn apply_pax(&mut self, data: &[u8]) {
        let mut pos = 0usize;
        while pos < data.len() {
            // 레코드 사이의 개행은 건너뛴다.
            if data[pos] == b'\n' {
                pos += 1;
                continue;
            }
            let Some(space_rel) = data[pos..].iter().position(|&b| b == b' ') else {
                break;
            };
            let space = pos + space_rel;
            let Ok(len_txt) = std::str::from_utf8(&data[pos..space]) else {
                break;
            };
            let Ok(len) = len_txt.trim().parse::<usize>() else {
                break;
            };
            if len == 0 || pos + len > data.len() {
                break;
            }
            let record = &data[space + 1..pos + len];
            let record = record.strip_suffix(b"\n").unwrap_or(record);
            if let Some(eq) = record.iter().position(|&b| b == b'=') {
                let key = &record[..eq];
                let value = &record[eq + 1..];
                match key {
                    b"path" => self.pax_path = Some(value.to_vec()),
                    b"linkpath" => self.pax_linkpath = Some(value.to_vec()),
                    b"size" => {
                        if let Ok(text) = std::str::from_utf8(value) {
                            if let Ok(v) = text.trim().parse::<u64>() {
                                self.pax_size = Some(v);
                            }
                        }
                    }
                    b"mtime" => {
                        if let Ok(text) = std::str::from_utf8(value) {
                            if let Ok(v) = text.trim().parse::<f64>() {
                                self.pax_mtime = Some(v as i64);
                            }
                        }
                    }
                    _ => {}
                }
            }
            pos += len;
        }
    }

    fn parse_header(&mut self, block: &[u8; BLOCK_SIZE]) -> Result<Option<TarEntryState>> {
        if block.iter().all(|&b| b == 0) {
            // End-of-archive marker: two consecutive zero blocks.
            self.finished = true;
            return Ok(None);
        }
        // 손상되었거나 tar 가 아닌 스트림을 걸러 낸다. 일부 고전 tar 는
        // 부호 있는 합계를 쓰므로 둘 다 받아 준다.
        let stored_sum = parse_numeric(&block[148..156]).unwrap_or(0);
        let (mut sum_unsigned, mut sum_signed) = (0u64, 0i64);
        for (i, &b) in block.iter().enumerate() {
            let v = if (148..156).contains(&i) { 32u64 } else { b as u64 };
            sum_unsigned += v;
            sum_signed += if (148..156).contains(&i) { 32 } else { b as i8 as i64 };
        }
        if stored_sum != sum_unsigned && stored_sum != sum_signed.max(0) as u64 {
            return Err(Error::invalid_header("tar: bad header checksum"));
        }
        let name_field = trim_nul(&block[0..NAME_LEN]);
        let prefix_field = trim_nul(&block[345..345 + PREFIX_LEN]);
        let link_field = trim_nul(&block[157..157 + LINK_LEN]);
        let typeflag = block[156];
        let magic = &block[257..263];

        let mode = parse_numeric(&block[100..108]).unwrap_or(0o644);
        let uid = parse_numeric(&block[108..116]).unwrap_or(0) as u32;
        let gid = parse_numeric(&block[116..124]).unwrap_or(0) as u32;
        let size = parse_numeric(&block[124..136]).unwrap_or(0);
        let mtime = parse_numeric(&block[136..148]).unwrap_or(0);

        let entry_type = match typeflag {
            b'0' | b'\0' => TarEntryType::RegularFile,
            b'1' => TarEntryType::HardLink,
            b'2' => TarEntryType::SymbolicLink,
            b'3' => TarEntryType::CharacterDevice,
            b'4' => TarEntryType::BlockDevice,
            b'5' => TarEntryType::Directory,
            b'6' => TarEntryType::Fifo,
            b'7' => TarEntryType::ContiguousFile,
            b'g' => TarEntryType::GlobalHeader,
            b'L' => TarEntryType::LongName,
            b'K' => TarEntryType::LongLink,
            b'x' => TarEntryType::PaxExtended,
            _ => TarEntryType::Other,
        };

        // GNU long name: the body is the name for the following header.
        if entry_type == TarEntryType::LongName {
            let data = self.read_extension_body(size, "long name")?;
            self.long_name = Some(trim_nul(&data).to_vec());
            return self.continue_after_extension();
        }
        // GNU long link: same layout, target for the following header.
        if entry_type == TarEntryType::LongLink {
            let data = self.read_extension_body(size, "long link")?;
            self.long_link = Some(trim_nul(&data).to_vec());
            return self.continue_after_extension();
        }
        // pax extended header: apply path/linkpath/size/mtime.
        if entry_type == TarEntryType::PaxExtended {
            let data = self.read_extension_body(size, "pax header")?;
            self.apply_pax(&data);
            return self.continue_after_extension();
        }
        // Global pax headers do not apply per-entry fields we use; skip.
        if entry_type == TarEntryType::GlobalHeader {
            self.read_extension_body(size, "global header")?;
            return self.continue_after_extension();
        }

        let is_ustar = magic == TMAGIC || magic == GNU_MAGIC;
        let mut name_bytes = if is_ustar && !prefix_field.is_empty() {
            let mut v = Vec::with_capacity(prefix_field.len() + 1 + name_field.len());
            v.extend_from_slice(prefix_field);
            v.push(b'/');
            v.extend_from_slice(name_field);
            v
        } else {
            name_field.to_vec()
        };
        let mut link_bytes = link_field.to_vec();
        if let Some(p) = self.pax_path.take() {
            name_bytes = p;
        } else if let Some(n) = self.long_name.take() {
            name_bytes = n;
        }
        if let Some(p) = self.pax_linkpath.take() {
            link_bytes = p;
        } else if let Some(l) = self.long_link.take() {
            link_bytes = l;
        }
        let size = self.pax_size.take().unwrap_or(size);
        let mtime = self.pax_mtime.take().unwrap_or(mtime as i64);

        let effective_name = decode_tar_name(&name_bytes);
        // 확장자 없는 디렉터리 표기를 보정한다.
        let kind = match entry_type {
            TarEntryType::RegularFile
                if effective_name.ends_with('/') || effective_name.ends_with('\\') =>
            {
                crate::entry::EntryKind::Directory
            }
            TarEntryType::RegularFile | TarEntryType::ContiguousFile => {
                crate::entry::EntryKind::File
            }
            TarEntryType::HardLink => crate::entry::EntryKind::HardLink,
            TarEntryType::SymbolicLink => crate::entry::EntryKind::Symlink,
            TarEntryType::BlockDevice => crate::entry::EntryKind::BlockDevice,
            TarEntryType::CharacterDevice => crate::entry::EntryKind::CharDevice,
            TarEntryType::Directory => crate::entry::EntryKind::Directory,
            TarEntryType::Fifo => crate::entry::EntryKind::Fifo,
            _ => crate::entry::EntryKind::Other,
        };
        let is_link = matches!(
            kind,
            crate::entry::EntryKind::Symlink | crate::entry::EntryKind::HardLink
        );
        let size = if kind == crate::entry::EntryKind::Directory {
            0
        } else {
            size
        };
        let link_target = if is_link && !link_bytes.is_empty() {
            Some(decode_tar_name(&link_bytes))
        } else {
            None
        };
        let meta = EntryMetadata {
            name: effective_name,
            kind,
            size,
            compressed_size: size,
            crc32: 0,
            times: FileTimes {
                mtime,
                atime: mtime,
                ctime: mtime,
            },
            permissions: Permissions::new(mode as u32),
            method: CompressionMethod::Store,
            encryption: crate::encryption::EncryptionMethod::None,
            uid,
            gid,
            link_target,
            ..Default::default()
        };
        Ok(Some(TarEntryState {
            meta,
            total: size,
            remaining: size,
            name_raw: name_bytes,
            link_raw: link_bytes,
        }))
    }

    /// 확장 헤더를 처리한 뒤 다음 실제 헤더를 읽는다.
    fn continue_after_extension(&mut self) -> Result<Option<TarEntryState>> {
        self.ext_depth += 1;
        if self.ext_depth > 32 {
            return Err(Error::corrupted("tar: too many extension headers"));
        }
        let result = match self.read_block()? {
            Some(block) => self.parse_header(&block),
            None => {
                self.finished = true;
                Ok(None)
            }
        };
        self.ext_depth -= 1;
        result
    }

    fn skip_padding(&mut self, total: u64) -> Result<()> {
        let pad = ((BLOCK_SIZE as u64 - (total % BLOCK_SIZE as u64)) % BLOCK_SIZE as u64) as usize;
        if pad > 0 {
            let mut skip = vec![0u8; pad];
            self.inner.read_exact(&mut skip)?;
        }
        Ok(())
    }

    /// 현재 항목에서 아직 읽지 않은 데이터를 버린다.
    fn discard_remaining(&mut self, state: &mut TarEntryState) -> Result<()> {
        let mut buf = [0u8; 8192];
        while state.remaining > 0 {
            let want = (state.remaining as usize).min(buf.len());
            self.inner.read_exact(&mut buf[..want])?;
            state.remaining -= want as u64;
        }
        Ok(())
    }
}

impl<R: Read> FormatReader for TarReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        if let Some(mut s) = self.current.take() {
            if s.remaining > 0 {
                self.discard_remaining(&mut s)?;
            }
            self.skip_padding(s.total)?;
        }
        let block = match self.read_block()? {
            Some(b) => b,
            None => {
                self.finished = true;
                return Ok(None);
            }
        };
        let entry = self.parse_header(&block)?;
        if let Some(ref s) = entry {
            self.meta.entry_count += 1;
            self.meta.total_size += s.meta.size;
        }
        let m = entry.as_ref().map(|x| x.meta.clone());
        self.current = entry;
        Ok(m)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let s = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current tar entry"))?;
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
            .ok_or_else(|| Error::invalid_state("no current tar entry"))?;
        let n = s.remaining as usize;
        let mut buf = vec![0u8; n];
        self.inner.read_exact(&mut buf)?;
        s.remaining = 0;
        Ok(buf)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// TAR archive writer.
pub struct TarWriter<W: Write> {
    inner: W,
    /// 이 항목에서 아직 받지 않은 바이트 수.
    pending: u64,
    /// 이 항목에 지금까지 기록한 바이트 수(패딩 계산용).
    written: u64,
    /// 현재 기록 중인 항목이 있는지 여부.
    open: bool,
    finished: bool,
    entry_count: u64,
}

impl<W: Write> TarWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: 0,
            written: 0,
            open: false,
            finished: false,
            entry_count: 0,
        }
    }

    /// Finish the archive and return the underlying output stream.
    pub fn into_inner(mut self) -> Result<W> {
        self.finish()?;
        Ok(self.inner)
    }

    fn write_padded_body(&mut self, data: &[u8]) -> Result<()> {
        self.inner.write_all(data)?;
        let pad = (BLOCK_SIZE - (data.len() % BLOCK_SIZE)) % BLOCK_SIZE;
        if pad > 0 {
            self.inner.write_all(&vec![0u8; pad])?;
        }
        Ok(())
    }

    /// GNU `L`(이름) / `K`(링크) 확장 항목을 기록한다.
    fn write_long_entry(&mut self, typeflag: u8, data: &[u8], mtime: i64) -> Result<()> {
        let mut block = [0u8; BLOCK_SIZE];
        let name = b"././@LongLink";
        block[..name.len()].copy_from_slice(name);
        write_numeric(&mut block[100..108], 0o644);
        write_numeric(&mut block[108..116], 0);
        write_numeric(&mut block[116..124], 0);
        // 본문은 NUL 종료를 포함한 길이로 기록한다.
        write_numeric(&mut block[124..136], data.len() as u64 + 1);
        write_numeric(&mut block[136..148], mtime.max(0) as u64);
        block[156] = typeflag;
        block[257..263].copy_from_slice(TMAGIC);
        block[263..265].copy_from_slice(b"00");
        finish_checksum(&mut block);
        self.inner.write_all(&block)?;
        let mut body = Vec::with_capacity(data.len() + 1);
        body.extend_from_slice(data);
        body.push(0);
        self.write_padded_body(&body)
    }

    fn write_header(&mut self, meta: &EntryMetadata) -> Result<()> {
        // 디렉터리는 관례상 이름 끝에 '/' 를 붙인다.
        let mut name = meta.name.clone();
        if meta.kind == crate::entry::EntryKind::Directory && !name.ends_with('/') {
            name.push('/');
        }
        let name_bytes = name.as_bytes();
        let link_bytes: &[u8] = match meta.kind {
            crate::entry::EntryKind::Symlink | crate::entry::EntryKind::HardLink => {
                meta.link_target.as_deref().unwrap_or("").as_bytes()
            }
            _ => b"",
        };
        let is_dir = meta.kind == crate::entry::EntryKind::Directory;
        let size = if is_dir { 0 } else { meta.size };

        let split = split_name(name_bytes);
        if split.is_none() {
            self.write_long_entry(b'L', name_bytes, meta.times.mtime)?;
        }
        if link_bytes.len() > LINK_LEN {
            self.write_long_entry(b'K', link_bytes, meta.times.mtime)?;
        }
        let (short_name, prefix): (&[u8], &[u8]) = match split {
            Some((short, prefix)) => (short, prefix),
            None => (&name_bytes[..name_bytes.len().min(NAME_LEN)], &[]),
        };
        let short_link: &[u8] = if link_bytes.len() <= LINK_LEN {
            link_bytes
        } else {
            &[]
        };

        let mut block = [0u8; BLOCK_SIZE];
        block[..short_name.len()].copy_from_slice(short_name);
        write_numeric(
            &mut block[100..108],
            (meta.permissions.mode_bits() & 0o7777) as u64,
        );
        write_numeric(&mut block[108..116], meta.uid as u64);
        write_numeric(&mut block[116..124], meta.gid as u64);
        write_numeric(&mut block[124..136], size);
        write_numeric(&mut block[136..148], meta.times.mtime.max(0) as u64);
        let typeflag = match meta.kind {
            crate::entry::EntryKind::File => b'0',
            crate::entry::EntryKind::Directory => b'5',
            crate::entry::EntryKind::Symlink => b'2',
            crate::entry::EntryKind::HardLink => b'1',
            crate::entry::EntryKind::Fifo => b'6',
            crate::entry::EntryKind::BlockDevice => b'4',
            crate::entry::EntryKind::CharDevice => b'3',
            _ => b'0',
        };
        block[156] = typeflag;
        if !short_link.is_empty() {
            block[157..157 + short_link.len()].copy_from_slice(short_link);
        }
        block[257..263].copy_from_slice(TMAGIC);
        block[263..265].copy_from_slice(b"00");
        if !prefix.is_empty() {
            block[345..345 + prefix.len()].copy_from_slice(prefix);
        }
        finish_checksum(&mut block);
        self.inner.write_all(&block)?;
        Ok(())
    }
}

impl<W: Write> FormatWriter for TarWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        if self.open {
            self.finish_entry()?;
        }
        self.write_header(meta)?;
        self.pending = if meta.kind == crate::entry::EntryKind::Directory {
            0
        } else {
            meta.size
        };
        self.written = 0;
        self.open = true;
        self.entry_count += 1;
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if self.pending < buf.len() as u64 {
            return Err(Error::invalid_argument("tar: write exceeds entry size"));
        }
        self.inner.write_all(buf)?;
        self.pending -= buf.len() as u64;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        // 실제로 기록한 바이트 수를 기준으로 블록 경계까지 0 패딩한다.
        let pad = ((BLOCK_SIZE as u64 - (self.written % BLOCK_SIZE as u64))
            % BLOCK_SIZE as u64) as usize;
        if pad > 0 {
            self.inner.write_all(&vec![0u8; pad])?;
        }
        self.pending = 0;
        self.written = 0;
        self.open = false;
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.open {
            self.finish_entry()?;
        }
        // Two zero blocks mark end of archive.
        self.inner.write_all(&[0u8; BLOCK_SIZE * 2])?;
        self.inner.flush()?;
        self.finished = true;
        Ok(())
    }
}

/// Split a name into (name, prefix) so both fit ustar fields.
///
/// Returns `None` when the name needs the GNU long-name extension.
fn split_name(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= NAME_LEN {
        return Some((name, &[]));
    }
    if name.len() > NAME_LEN + PREFIX_LEN + 1 {
        return None;
    }
    // 이름 부분이 100 이하가 되는 가장 큰 분리점부터 찾는다.
    let min_cut = name.len().saturating_sub(NAME_LEN + 1);
    let max_cut = PREFIX_LEN.min(name.len() - 1);
    for cut in (min_cut..=max_cut).rev() {
        if name[cut] == b'/' {
            let prefix = &name[..cut];
            let short = &name[cut + 1..];
            if !prefix.is_empty() && !short.is_empty() && short.len() <= NAME_LEN {
                return Some((short, prefix));
            }
        }
    }
    None
}

/// 필드 끝의 NUL 을 제거한다.
fn trim_nul(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(end) => &bytes[..end],
        None => bytes,
    }
}

/// TAR 이름/링크는 레거시 인코딩일 수 있으므로 UTF-8 실패 시 CP949 로 푼다.
fn decode_tar_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => crate::util::decode_name_cp949(raw),
    }
}

/// 8진수 또는 GNU base-256 숫자 필드를 해석한다.
fn parse_numeric(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut value = (field[0] & 0x7F) as u64;
        for &b in &field[1..] {
            value = value.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(value);
    }
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        Some(0)
    } else {
        u64::from_str_radix(text, 8).ok()
    }
}

/// 숫자를 8진수로 기록하고, 자릿수를 넘으면 GNU base-256 으로 기록한다.
fn write_numeric(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let max_octal = if digits >= 22 {
        u64::MAX
    } else {
        (1u64 << (3 * digits)) - 1
    };
    if value <= max_octal {
        let text = format!("{:0width$o}", value, width = digits);
        field[..digits].copy_from_slice(text.as_bytes());
        field[digits] = 0;
    } else {
        field[0] = 0x80;
        for i in 0..digits {
            field[field.len() - 1 - i] = (value >> (8 * i)) as u8;
        }
    }
}

/// 체크섬 필드를 공백으로 채운 뒤 합계를 기록한다.
fn finish_checksum(block: &mut [u8; BLOCK_SIZE]) {
    for b in &mut block[148..156] {
        *b = b' ';
    }
    let checksum: u32 = block.iter().map(|&b| b as u32).sum();
    let ck = format!("{:06o}\0 ", checksum);
    block[148..156].copy_from_slice(ck.as_bytes());
}

// =============================================================
// Combined TAR+compressor readers/writers.
// =============================================================

/// Read a TAR.GZ archive.
pub fn tar_gz_reader<R: Read + 'static>(inner: R) -> Result<TarReader<Box<dyn Read>>> {
    let dec = crate::codec::gzip::GzDecoder::new(inner);
    Ok(TarReader::new(Box::new(dec) as Box<dyn Read>))
}

/// Read a TAR.BZ2 archive.
pub fn tar_bz2_reader<R: Read + 'static>(inner: R) -> Result<TarReader<Box<dyn Read>>> {
    let dec = crate::codec::bzip2::BzDecoder::new(inner);
    Ok(TarReader::new(Box::new(dec) as Box<dyn Read>))
}

/// Read a TAR.XZ archive.
pub fn tar_xz_reader<R: Read + 'static>(inner: R) -> Result<TarReader<Box<dyn Read>>> {
    let dec = crate::codec::xz::XzDecoder::new(inner);
    Ok(TarReader::new(Box::new(dec) as Box<dyn Read>))
}

/// Read a TAR.ZST archive.
pub fn tar_zst_reader<R: Read + 'static>(inner: R) -> Result<TarReader<Box<dyn Read>>> {
    let dec = crate::codec::zstd::ZstdDecoder::new(inner);
    Ok(TarReader::new(Box::new(dec) as Box<dyn Read>))
}

/// Write a TAR.GZ archive.
pub fn tar_gz_writer<W: Write + 'static>(
    inner: W,
    _level: CompressionLevel,
) -> Result<TarWriter<Box<dyn Write>>> {
    let enc = crate::codec::gzip::GzEncoder::new(inner, 6);
    Ok(TarWriter::new(Box::new(enc) as Box<dyn Write>))
}

/// Write a TAR.BZ2 archive.
pub fn tar_bz2_writer<W: Write + 'static>(
    inner: W,
    _level: CompressionLevel,
) -> Result<TarWriter<Box<dyn Write>>> {
    let enc = crate::codec::bzip2::BzEncoder::new(inner, 6);
    Ok(TarWriter::new(Box::new(enc) as Box<dyn Write>))
}

/// Write a TAR.XZ archive.
pub fn tar_xz_writer<W: Write + 'static>(
    inner: W,
    _level: CompressionLevel,
) -> Result<TarWriter<Box<dyn Write>>> {
    let enc = crate::codec::xz::XzEncoder::new(inner, 6);
    Ok(TarWriter::new(Box::new(enc) as Box<dyn Write>))
}

/// Write a TAR.ZSTD archive.
pub fn tar_zst_writer<W: Write + 'static>(
    inner: W,
    _level: CompressionLevel,
) -> Result<TarWriter<Box<dyn Write>>> {
    let enc = crate::codec::zstd::ZstdEncoder::new(inner, 6);
    Ok(TarWriter::new(Box::new(enc) as Box<dyn Write>))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn raw_header(name: &[u8], typeflag: u8, size: u64, link: &[u8], mtime: u64) -> [u8; BLOCK_SIZE] {
        let mut block = [0u8; BLOCK_SIZE];
        block[..name.len()].copy_from_slice(name);
        write_numeric(&mut block[100..108], 0o644);
        write_numeric(&mut block[108..116], 0);
        write_numeric(&mut block[116..124], 0);
        write_numeric(&mut block[124..136], size);
        write_numeric(&mut block[136..148], mtime);
        block[156] = typeflag;
        if !link.is_empty() {
            block[157..157 + link.len()].copy_from_slice(link);
        }
        block[257..263].copy_from_slice(TMAGIC);
        block[263..265].copy_from_slice(b"00");
        finish_checksum(&mut block);
        block
    }

    fn pax_record(key: &str, value: &str) -> Vec<u8> {
        let body = format!(" {key}={value}\n");
        let mut len = body.len() + 1;
        loop {
            let digits = format!("{len}");
            let total = digits.len() + body.len();
            if total == len {
                return format!("{digits}{body}").into_bytes();
            }
            len = total;
        }
    }

    fn read_one(bytes: Vec<u8>) -> (EntryMetadata, Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut r = TarReader::new(Cursor::new(bytes));
        let meta = r.next_entry().unwrap().unwrap();
        let raw = r.last_name_raw().unwrap().to_vec();
        let link = r.last_link_raw().unwrap().to_vec();
        let data = r.read_to_end().unwrap();
        assert!(r.next_entry().unwrap().is_none());
        (meta, data, raw, link)
    }

    #[test]
    fn long_name_roundtrip() {
        let name = format!("{}/{}", "a".repeat(120), "b".repeat(140));
        let payload = b"long name payload";
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        let mut meta = EntryMetadata::file(&name);
        meta.size = payload.len() as u64;
        meta.times = FileTimes::new(1_700_000_000);
        w.start_entry(&meta).unwrap();
        w.write(payload).unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let (got, data, raw, _) = read_one(w.inner.into_inner());
        assert_eq!(got.name, name);
        assert_eq!(raw, name.as_bytes());
        assert_eq!(data, payload);
    }

    #[test]
    fn long_link_roundtrip() {
        let target = format!("../{}", "t".repeat(180));
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        let meta = EntryMetadata::symlink("link", &target);
        w.start_entry(&meta).unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let (got, data, _, link) = read_one(w.inner.into_inner());
        assert_eq!(got.kind, crate::entry::EntryKind::Symlink);
        assert_eq!(got.link_target.as_deref(), Some(target.as_str()));
        assert_eq!(link, target.as_bytes());
        assert!(data.is_empty());
    }

    #[test]
    fn ustar_prefix_roundtrip() {
        let name = format!("{}/file.txt", "p".repeat(120));
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        let mut meta = EntryMetadata::file(&name);
        meta.size = 3;
        w.start_entry(&meta).unwrap();
        w.write(b"abc").unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let (got, data, raw, _) = read_one(w.inner.into_inner());
        assert_eq!(got.name, name);
        assert_eq!(raw, name.as_bytes());
        assert_eq!(data, b"abc");
    }

    #[test]
    fn hardlink_target_roundtrip() {
        let mut meta = EntryMetadata::file("copy.txt");
        meta.kind = crate::entry::EntryKind::HardLink;
        meta.link_target = Some("original.txt".into());
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        w.start_entry(&meta).unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let (got, _, _, link) = read_one(w.inner.into_inner());
        assert_eq!(got.kind, crate::entry::EntryKind::HardLink);
        assert_eq!(got.link_target.as_deref(), Some("original.txt"));
        assert_eq!(link, b"original.txt");
    }

    #[test]
    fn pax_path_link_mtime_size() {
        // pax 확장 헤더가 경로/링크/크기/시각을 덮어쓰는지 확인한다.
        let mut pax = Vec::new();
        pax.extend_from_slice(&pax_record("path", "pax/한글.txt"));
        pax.extend_from_slice(&pax_record("linkpath", "pax/target.txt"));
        pax.extend_from_slice(&pax_record("size", "5"));
        pax.extend_from_slice(&pax_record("mtime", "1700000123.5"));
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&raw_header(b"PaxHeader", b'x', pax.len() as u64, b"", 0));
        bytes.extend_from_slice(&pax);
        let pad = (BLOCK_SIZE - pax.len() % BLOCK_SIZE) % BLOCK_SIZE;
        bytes.extend(std::iter::repeat(0u8).take(pad));
        bytes.extend_from_slice(&raw_header(b"short.txt", b'2', 0, b"short-target", 7));
        bytes.extend_from_slice(&[0u8; BLOCK_SIZE * 2]);

        let (got, data, raw, link) = read_one(bytes);
        assert_eq!(got.name, "pax/한글.txt");
        assert_eq!(got.link_target.as_deref(), Some("pax/target.txt"));
        assert_eq!(got.size, 5);
        assert_eq!(got.times.mtime, 1_700_000_123);
        assert_eq!(raw, "pax/한글.txt".as_bytes());
        assert_eq!(link, b"pax/target.txt");
        assert_eq!(data.len(), 5);
    }

    #[test]
    fn clean_eof_without_zero_blocks() {
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        let mut meta = EntryMetadata::file("only.txt");
        meta.size = 2;
        w.start_entry(&meta).unwrap();
        w.write(b"hi").unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let mut bytes = w.inner.into_inner();
        // 종료용 0 블록 두 개를 잘라 낸다.
        bytes.truncate(bytes.len() - BLOCK_SIZE * 2);
        let mut r = TarReader::new(Cursor::new(bytes));
        assert_eq!(r.next_entry().unwrap().unwrap().name, "only.txt");
        assert_eq!(r.read_to_end().unwrap(), b"hi");
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn cp949_raw_name_is_kept() {
        // CP949 "한글.txt" 바이트를 그대로 넣는다.
        let raw_name = b"\xc7\xd1\xb1\xdb.txt";
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&raw_header(raw_name, b'0', 0, b"", 0));
        bytes.extend_from_slice(&[0u8; BLOCK_SIZE * 2]);
        let mut r = TarReader::new(Cursor::new(bytes));
        let meta = r.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, "한글.txt");
        assert_eq!(r.last_name_raw().unwrap(), raw_name);
    }

    #[test]
    fn gnu_long_name_read() {
        let long = "g/".to_string() + &"x".repeat(200);
        let mut name_body = long.as_bytes().to_vec();
        name_body.push(0);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&raw_header(
            b"././@LongLink",
            b'L',
            name_body.len() as u64,
            b"",
            0,
        ));
        bytes.extend_from_slice(&name_body);
        let pad = (BLOCK_SIZE - name_body.len() % BLOCK_SIZE) % BLOCK_SIZE;
        bytes.extend(std::iter::repeat(0u8).take(pad));
        bytes.extend_from_slice(&raw_header(b"truncated", b'0', 0, b"", 0));
        bytes.extend_from_slice(&[0u8; BLOCK_SIZE * 2]);
        let mut r = TarReader::new(Cursor::new(bytes));
        let meta = r.next_entry().unwrap().unwrap();
        assert_eq!(meta.name, long);
    }
}

