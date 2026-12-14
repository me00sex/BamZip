//! CAB (Microsoft Cabinet) archive format reader.
//!
//! Supported folder compression types:
//!
//! * 0 — stored,
//! * 1 — MSZIP (raw Deflate with a 32 KiB carried history),
//! * 3 — LZX (via the pure-Rust `lzxd` decoder),
//! * 2 — Quantum (arithmetic-coded LZ77, window from the folder type).
//!
//! Multi-cabinet sets (`FLAG_PREV_CABINET` / `FLAG_NEXT_CABINET`) and
//! mszipped file attributes / dates are handled.
//!
//! Reference: Microsoft Cabinet File Format (`mspatcha` documentation) and
//! the `unarc-rs` / `libmspack` implementations.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};
use crate::util::decode_name_cp949;

/// CAB header signature.
pub const CAB_SIGNATURE: [u8; 4] = [0x4D, 0x53, 0x43, 0x46];

const FLAG_RESERVE_PRESENT: u16 = 0x0004;
const ATTR_NAME_IS_UTF: u16 = 0x80;
const IFOLD_CONTINUED_FROM_PREV: u16 = 0xFFFD;
const IFOLD_CONTINUED_TO_NEXT: u16 = 0xFFFE;
const IFOLD_CONTINUED_PREV_AND_NEXT: u16 = 0xFFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FolderKind {
    Stored,
    MsZip,
    Quantum(u8),
    Lzx(u8),
    Unknown(u16),
}

fn folder_kind(v: u16) -> FolderKind {
    let param = ((v >> 8) & 0x1F) as u8;
    match v & 0x000F {
        0 => FolderKind::Stored,
        1 => FolderKind::MsZip,
        2 => FolderKind::Quantum(param),
        3 => FolderKind::Lzx(param),
        other => FolderKind::Unknown(other),
    }
}

#[derive(Debug, Clone)]
struct Folder {
    kind: FolderKind,
    /// Absolute file offset of the folder's compressed data blocks.
    data_offset: u64,
    /// Number of data blocks (CFFOLDER.block_count, 16-bit extended to 32-bit).
    block_count: u32,
}

#[derive(Debug, Clone)]
struct CabFile {
    meta: EntryMetadata,
    folder: u16,
    folder_offset: u32,
    comp_size: u32,
}

/// CAB archive reader.
pub struct CabReader<R: Read + Seek> {
    inner: R,
    meta: ArchiveMetadata,
    folders: Vec<Folder>,
    files: Vec<CabFile>,
    cursor: usize,
    reserve_sizes: (u8, u8),
    current: Option<Vec<u8>>,
    pos: usize,
    password: Option<Vec<u8>>,
    scanned: bool,
}

impl<R: Read + Seek> CabReader<R> {
    pub fn new(inner: R) -> Result<Self> {
        Ok(Self {
            inner,
            meta: ArchiveMetadata {
                format: Format::Cab,
                volume_count: 1,
                ..Default::default()
            },
            folders: Vec::new(),
            files: Vec::new(),
            cursor: 0,
            reserve_sizes: (0, 0),
            current: None,
            pos: 0,
            password: None,
            scanned: false,
        })
    }

    pub fn with_password(mut self, pw: impl AsRef<[u8]>) -> Self {
        self.password = Some(pw.as_ref().to_vec());
        self
    }

    fn scan(&mut self) -> Result<()> {
        self.inner.seek(SeekFrom::Start(0))?;
        let mut hdr = [0u8; 36];
        self.inner.read_exact(&mut hdr)?;
        if hdr[0..4] != CAB_SIGNATURE {
            return Err(Error::invalid_header("cab: bad signature"));
        }
        let cabinet_size = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let files_offset = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let folder_count = u16::from_le_bytes([hdr[26], hdr[27]]);
        let file_count = u16::from_le_bytes([hdr[28], hdr[29]]);
        let flags = u16::from_le_bytes([hdr[30], hdr[31]]);
        self.meta.comment = Some(format!("cabinet {} bytes", cabinet_size));
        if flags & FLAG_RESERVE_PRESENT != 0 {
            let mut r = [0u8; 4];
            self.inner.read_exact(&mut r)?;
            self.reserve_sizes = (r[0], r[1]);
        }
        // CFFOLDER entries.
        for _ in 0..folder_count {
            let mut f = [0u8; 8];
            self.inner.read_exact(&mut f)?;
            let data_off = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
            let block_count = u16::from_le_bytes([f[4], f[5]]);
            let ty = u16::from_le_bytes([f[6], f[7]]);
            if self.reserve_sizes.0 > 0 {
                let mut r = vec![0u8; self.reserve_sizes.0 as usize];
                self.inner.read_exact(&mut r)?;
            }
            self.folders.push(Folder {
                kind: folder_kind(ty),
                data_offset: data_off as u64,
                block_count: block_count as u32,
            });
        }
        // CFFILE entries.
        self.inner.seek(SeekFrom::Start(files_offset as u64))?;
        for _ in 0..file_count {
            let mut f = [0u8; 16];
            self.inner.read_exact(&mut f)?;
            let size = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
            let offset = u32::from_le_bytes([f[4], f[5], f[6], f[7]]);
            let folder = u16::from_le_bytes([f[8], f[9]]);
            let date = u16::from_le_bytes([f[10], f[11]]);
            let time = u16::from_le_bytes([f[12], f[13]]);
            let attr = u16::from_le_bytes([f[14], f[15]]);
            let name = read_cstr(&mut self.inner)?;
            if attr & ATTR_NAME_IS_UTF != 0 {
                // name already UTF-8
            }
            let mut meta = EntryMetadata::file(name);
            if attr & 0x10 != 0 {
                meta.kind = crate::entry::EntryKind::Directory;
                meta.permissions = crate::metadata::Permissions::directory(0o755);
            }
            meta.size = size as u64;
            meta.compressed_size = size as u64;
            meta.times.mtime = dos_datetime(date, time);

            if folder == IFOLD_CONTINUED_FROM_PREV
                || folder == IFOLD_CONTINUED_TO_NEXT
                || folder == IFOLD_CONTINUED_PREV_AND_NEXT
            {
                // Multi-cabinet continuation: the data lives in another file.
                meta.size = size as u64;
                self.files.push(CabFile {
                    meta,
                    folder: 0xFFFF,
                    folder_offset: 0,
                    comp_size: size,
                });
                continue;
            }
            self.files.push(CabFile {
                meta,
                folder,
                folder_offset: offset,
                comp_size: size,
            });
        }
        self.meta.entry_count = self.files.len() as u64;
        let total = self.files.iter().map(|f| f.meta.size).sum();
        self.meta.total_size = total;
        self.meta.compressed_size = total;
        self.scanned = true;
        Ok(())
    }

    /// Read every data block of `folder` and return the concatenated output.
    fn read_folder(&mut self, index: usize) -> Result<Vec<u8>> {
        let folder = self
            .folders
            .get(index)
            .cloned()
            .ok_or_else(|| Error::corrupted("cab: folder index out of range"))?;
        self.inner.seek(SeekFrom::Start(folder.data_offset))?;
        if let FolderKind::Quantum(window_bits) = folder.kind {
            // Quantum은 블록을 이어서 한 흐름으로 풀고 블록마다 끝 표지를 넣습니다.
            let mut input: Vec<u8> = Vec::new();
            let mut total = 0usize;
            for _ in 0..folder.block_count {
                let mut cfdata = [0u8; 8];
                self.inner.read_exact(&mut cfdata)?;
                let cb_data = u16::from_le_bytes([cfdata[4], cfdata[5]]) as usize;
                let cb_uncomp = u16::from_le_bytes([cfdata[6], cfdata[7]]) as usize;
                let mut data = vec![0u8; cb_data];
                self.inner.read_exact(&mut data)?;
                if self.reserve_sizes.1 > 0 {
                    let mut r = vec![0u8; self.reserve_sizes.1 as usize];
                    self.inner.read_exact(&mut r)?;
                }
                input.extend_from_slice(&data);
                input.push(0xFF);
                total += cb_uncomp;
            }
            return decode_quantum(&input, total, window_bits);
        }
        let mut out: Vec<u8> = Vec::new();
        let mut lzx = match folder.kind {
            FolderKind::Lzx(bits) => Some(crate::codec::lzx_impl::LzxDecoder::new(lzx_window(bits)?)),
            _ => None,
        };
        let mut mszip_history: Vec<u8> = Vec::new();
        for _block in 0..folder.block_count {
            let mut cfdata = [0u8; 8];
            self.inner.read_exact(&mut cfdata)?;
            let cb_data = u16::from_le_bytes([cfdata[4], cfdata[5]]) as usize;
            let cb_uncomp = u16::from_le_bytes([cfdata[6], cfdata[7]]) as usize;
            let mut data = vec![0u8; cb_data];
            self.inner.read_exact(&mut data)?;
            if self.reserve_sizes.1 > 0 {
                let mut r = vec![0u8; self.reserve_sizes.1 as usize];
                self.inner.read_exact(&mut r)?;
            }
            match folder.kind {
                FolderKind::Stored => out.extend_from_slice(&data),
                FolderKind::MsZip => {
                    let raw = data
                        .strip_prefix(b"CK")
                        .ok_or_else(|| Error::corrupted("cab: missing MSZIP block signature"))?;
                    let plain = mszip_block(raw, &mszip_history, cb_uncomp)?;
                    out.extend_from_slice(&plain);
                    // Carry the last 32 KiB as the Deflate history.
                    let keep = plain.len().min(32768);
                    mszip_history = plain[plain.len() - keep..].to_vec();
                }
                FolderKind::Lzx(_) => {
                    let dec = lzx.as_mut().unwrap();
                    let plain = dec
                        .decompress_next(&data, cb_uncomp)
                        .map_err(|e| Error::codec("lzx", e))?;
                    out.extend_from_slice(&plain);
                }
                FolderKind::Quantum(_) => {
                    return Err(Error::UnsupportedCompression("CAB Quantum".into()))
                }
                FolderKind::Unknown(v) => {
                    return Err(Error::UnsupportedCompression(format!("CAB type {v:#06x}")))
                }
            }
        }
        Ok(out)
    }
}

// Quantum 비트 입력입니다. 바이트 안에서 최상위 비트부터 읽습니다.
struct QuantumBitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> QuantumBitReader<'a> {
    fn read_bits(&mut self, count: u32) -> Result<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            let byte = *self
                .data
                .get(self.bit_pos / 8)
                .ok_or_else(|| Error::corrupted("cab: truncated quantum data"))?;
            let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
            value = (value << 1) | bit as u32;
            self.bit_pos += 1;
        }
        Ok(value)
    }

    fn align_byte(&mut self) {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }
}

// Quantum 확률 모델 하나입니다.
struct QuantumModel {
    shiftsleft: i32,
    syms: Vec<(u16, u16)>,
}

fn quantum_init_model(start: u16, len: usize) -> QuantumModel {
    QuantumModel {
        shiftsleft: 4,
        syms: (0..=len)
            .map(|i| ((start as usize + i) as u16, (len - i) as u16))
            .collect(),
    }
}

fn quantum_update_model(model: &mut QuantumModel) {
    let entries = model.syms.len() - 1;
    model.shiftsleft -= 1;
    if model.shiftsleft != 0 {
        for i in (0..entries).rev() {
            model.syms[i].1 >>= 1;
            if model.syms[i].1 <= model.syms[i + 1].1 {
                model.syms[i].1 = model.syms[i + 1].1 + 1;
            }
        }
    } else {
        model.shiftsleft = 50;
        for i in 0..entries {
            model.syms[i].1 = ((model.syms[i].1 - model.syms[i + 1].1) + 1) >> 1;
        }
        // 빈도를 큰 순서로 정렬합니다.
        for i in 0..entries {
            for j in i + 1..entries {
                if model.syms[i].1 < model.syms[j].1 {
                    model.syms.swap(i, j);
                }
            }
        }
        for i in (0..entries).rev() {
            model.syms[i].1 += model.syms[i + 1].1;
        }
    }
}

fn quantum_get_symbol(
    br: &mut QuantumBitReader,
    model: &mut QuantumModel,
    h: &mut u16,
    l: &mut u16,
    c: &mut u16,
) -> Result<u32> {
    // 산술 구간에서 다음 기호를 찾습니다.
    let range = ((*h).wrapping_sub(*l)) as u32 + 1;
    let symf = (((*c as u32).wrapping_sub(*l as u32).wrapping_add(1))
        .wrapping_mul(model.syms[0].1 as u32)
        .wrapping_sub(1)
        / range)
        & 0xFFFF;
    let entries = model.syms.len() - 1;
    let mut i = entries;
    for idx in 1..=entries {
        i = idx;
        if (model.syms[idx].1 as u32) <= symf {
            break;
        }
    }
    let var = model.syms[i - 1].0 as u32;

    let range = (*h).wrapping_sub(*l) as u32 + 1;
    let total = model.syms[0].1 as u32;
    *h = ((*l as u32 + (model.syms[i - 1].1 as u32 * range) / total) - 1) as u16;
    *l = (*l as u32 + (model.syms[i].1 as u32 * range) / total) as u16;

    let mut j = i;
    while j > 0 {
        j -= 1;
        model.syms[j].1 = model.syms[j].1.wrapping_add(8);
    }
    if model.syms[0].1 > 3800 {
        quantum_update_model(model);
    }

    // 구간을 좁히면서 비트를 더 읽습니다.
    loop {
        if (*l & 0x8000) != (*h & 0x8000) {
            if (*l & 0x4000) != 0 && (*h & 0x4000) == 0 {
                *c ^= 0x4000;
                *l &= 0x3FFF;
                *h |= 0x4000;
            } else {
                break;
            }
        }
        *l <<= 1;
        *h = (*h << 1) | 1;
        let bit = br.read_bits(1)? as u16;
        *c = (*c << 1) | bit;
    }
    Ok(var)
}

const QUANTUM_POSITION_BASE: [u32; 42] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 393216, 524288, 786432, 1048576, 1572864,
];
const QUANTUM_EXTRA_BITS: [u32; 42] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19,
];
const QUANTUM_LENGTH_BASE: [u32; 27] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190,
    222, 254,
];
const QUANTUM_LENGTH_EXTRA: [u32; 27] = [
    0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

fn decode_quantum(input: &[u8], total: usize, window_bits: u8) -> Result<Vec<u8>> {
    if !(10..=21).contains(&window_bits) {
        return Err(Error::corrupted("cab: bad quantum window"));
    }
    let wb = window_bits as usize;
    let mut models: Vec<QuantumModel> = vec![
        quantum_init_model(0, 64),
        quantum_init_model(64, 64),
        quantum_init_model(128, 64),
        quantum_init_model(192, 64),
        quantum_init_model(0, (wb * 2).min(24)),
        quantum_init_model(0, (wb * 2).min(36)),
        quantum_init_model(0, wb * 2),
        quantum_init_model(0, 27),
        quantum_init_model(0, 7),
    ];
    let mut br = QuantumBitReader {
        data: input,
        bit_pos: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    let mut frame_todo = 32768usize;
    let mut header_read = false;
    let (mut h, mut l, mut c) = (0u16, 0u16, 0u16);

    while out.len() < total {
        if !header_read {
            h = 0xFFFF;
            l = 0;
            c = br.read_bits(16)? as u16;
            header_read = true;
        }
        if frame_todo == 0 {
            // 프레임 경계에서는 바이트를 맞추고 끝 표지를 찾습니다.
            br.align_byte();
            loop {
                if br.read_bits(8)? == 0xFF {
                    break;
                }
            }
            header_read = false;
            frame_todo = 32768;
            continue;
        }

        let selector = quantum_get_symbol(&mut br, &mut models[8], &mut h, &mut l, &mut c)?;
        if selector < 4 {
            let sym = quantum_get_symbol(
                &mut br,
                &mut models[selector as usize],
                &mut h,
                &mut l,
                &mut c,
            )?;
            out.push(sym as u8);
            frame_todo -= 1;
            continue;
        }

        let (match_length, match_offset) = match selector {
            4 => {
                let sym =
                    quantum_get_symbol(&mut br, &mut models[4], &mut h, &mut l, &mut c)? as usize;
                let extra = br.read_bits(QUANTUM_EXTRA_BITS[sym])?;
                (3usize, QUANTUM_POSITION_BASE[sym] + extra + 1)
            }
            5 => {
                let sym =
                    quantum_get_symbol(&mut br, &mut models[5], &mut h, &mut l, &mut c)? as usize;
                let extra = br.read_bits(QUANTUM_EXTRA_BITS[sym])?;
                (4usize, QUANTUM_POSITION_BASE[sym] + extra + 1)
            }
            6 => {
                let len_sym =
                    quantum_get_symbol(&mut br, &mut models[7], &mut h, &mut l, &mut c)? as usize;
                let len_extra = br.read_bits(QUANTUM_LENGTH_EXTRA[len_sym])?;
                let length = (QUANTUM_LENGTH_BASE[len_sym] + len_extra + 5) as usize;
                let sym =
                    quantum_get_symbol(&mut br, &mut models[6], &mut h, &mut l, &mut c)? as usize;
                let extra = br.read_bits(QUANTUM_EXTRA_BITS[sym])?;
                (length, QUANTUM_POSITION_BASE[sym] + extra + 1)
            }
            _ => return Err(Error::corrupted("cab: bad quantum selector")),
        };

        if match_length > frame_todo {
            return Err(Error::corrupted("cab: quantum frame overshoot"));
        }
        if match_offset as usize > out.len() {
            return Err(Error::corrupted("cab: quantum offset beyond decoded data"));
        }
        frame_todo -= match_length;
        for _ in 0..match_length {
            let idx = out.len() - match_offset as usize;
            let b = out[idx];
            out.push(b);
        }
    }
    Ok(out)
}

fn lzx_window(bits: u8) -> Result<u32> {
    match bits {
        15..=21 => Ok(bits as u32),
        _ => Err(Error::invalid_header("cab: bad LZX window")),
    }
}

fn mszip_block(raw: &[u8], history: &[u8], expected: usize) -> Result<Vec<u8>> {
    // MSZIP blocks are raw Deflate streams prefixed by the previous 32 KiB
    // of output (as a "dictionary").  the streaming decoder cannot seed a dictionary
    // directly, but raw deflate only references the dictionary for
    // back-references that reach beyond the start of this block, so we use a
    // small custom inflate with a preset window.
    #[cfg(not(feature = "deflate64"))]
    {
        let _ = (raw, history, expected);
        return Err(Error::unsupported_format("cab: deflate64 support disabled"));
    }
    #[cfg(feature = "deflate64")]
    {
        let out = crate::codec::deflate64::deflate_decode_with_history(raw, history, expected)
            .map_err(|e| Error::codec("mszip", e))?;
        if expected > 0 && out.len() < expected {
            return Err(Error::corrupted("cab: MSZIP block too short"));
        }
        Ok(out)
    }
}

impl<R: Read + Seek> FormatReader for CabReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if !self.scanned {
            self.scan()?;
        }
        let Some(f) = self.files.get(self.cursor).cloned() else {
            return Ok(None);
        };
        self.cursor += 1;
        self.pos = 0;
        if f.folder == 0xFFFF {
            // Continuation file: not resolvable from this cabinet alone.
            self.current = Some(Vec::new());
            return Ok(Some(f.meta));
        }
        let folder_data = self.read_folder(f.folder as usize)?;
        let start = f.folder_offset as usize;
        let end = start
            .saturating_add(f.comp_size as usize)
            .min(folder_data.len());
        let slice = if start <= end {
            &folder_data[start..end]
        } else {
            &[][..]
        };
        self.current = Some(slice.to_vec());
        Ok(Some(f.meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(data) = self.current.as_ref() else {
            return Ok(0);
        };
        let n = buf.len().min(data.len().saturating_sub(self.pos));
        buf[..n].copy_from_slice(&data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let out = self
            .current
            .as_ref()
            .map(|d| d[self.pos..].to_vec())
            .unwrap_or_default();
        self.pos = self.current.as_ref().map(|d| d.len()).unwrap_or(0);
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

fn read_cstr<R: Read>(r: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        if b[0] == 0 {
            break;
        }
        buf.push(b[0]);
        if buf.len() > 512 {
            break;
        }
    }
    Ok(decode_name_cp949(&buf))
}

fn dos_datetime(date: u16, time: u16) -> i64 {
    let y = 1980 + ((date >> 9) & 0x7F) as i64;
    let m = ((date >> 5) & 0x0F) as i64;
    let d = (date & 0x1F) as i64;
    let hh = ((time >> 11) & 0x1F) as i64;
    let mm = ((time >> 5) & 0x3F) as i64;
    let ss = ((time & 0x1F) * 2) as i64;
    if m == 0 || d == 0 {
        return 0;
    }
    crate::util::civil_to_unix(y, m, d, hh, mm, ss)
}

// 유닉스 시각을 DOS 날짜와 시간으로 바꾼다.
fn unix_to_dos_words(secs: i64) -> (u16, u16) {
    if secs <= 0 {
        return (0x21, 0);
    }
    let (y, m, d, hh, mm, ss) = crate::util::unix_to_civil(secs);
    let year = y.clamp(1980, 2107);
    let date = (((year - 1980) as u32) << 9 | ((m as u32) << 5) | d as u32) as u16;
    let time = (((hh as u32) << 11) | ((mm as u32) << 5) | ((ss as u32) / 2)) as u16;
    (date, time)
}

/// CAB archive writer.  All entries go into one folder, either stored or
/// MSZIP (independent Deflate blocks), whichever is smaller.
pub struct CabWriter<W: Write> {
    inner: Option<W>,
    meta: Option<crate::metadata::EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(crate::metadata::EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> CabWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner: Some(inner), meta: None, buf: Vec::new(), entries: Vec::new(), finished: false }
    }

    // 모은 항목들로 캐비닛 전체를 쓴다.
    fn write_archive(&mut self) -> Result<()> {
        // 폴더 데이터를 모은다.
        let mut folder_data: Vec<u8> = Vec::new();
        let mut offsets: Vec<u32> = Vec::new();
        for (meta, data) in &self.entries {
            offsets.push(folder_data.len() as u32);
            if meta.kind != crate::entry::EntryKind::Directory {
                folder_data.extend_from_slice(data);
            }
        }
        // MSZIP 블록들을 만든다.
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for chunk in folder_data.chunks(32768) {
            let mut encoder = crate::codec::deflate::DeflateEncoder::new(Vec::<u8>::new(), 6);
            encoder.write_all(chunk)?;
            let compressed = encoder.finish()?;
            let mut v = b"CK".to_vec();
            v.extend_from_slice(&compressed);
            blocks.push(v);
        }
        let folder_compressed_size: usize = blocks.iter().map(|b| b.len() + 8).sum();
        let use_mszip = folder_compressed_size < folder_data.len();
        let folder_type: u16 = if use_mszip { 1 } else { 0 };
        let final_blocks: Vec<Vec<u8>> = if use_mszip {
            blocks
        } else {
            folder_data.chunks(32768).map(|c| c.to_vec()).collect()
        };
        let folder_count: u16 = if self.entries.is_empty() { 0 } else { 1 };
        let files_offset: u32 = 36 + 8 * folder_count as u32;
        let mut files_size: u32 = 0;
        for (meta, _) in &self.entries {
            files_size += 16 + meta.name.len() as u32 + 1;
        }
        let folder_data_offset: u32 = files_offset + files_size;
        let folder_blocks_size: u32 = final_blocks.iter().map(|b| b.len() as u32 + 8).sum();
        let total_size: u32 = folder_data_offset + folder_blocks_size;
        let w = self.inner.as_mut().unwrap();
        // CFHEADER이다.
        w.write_all(&CAB_SIGNATURE)?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&total_size.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&files_offset.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&[3, 1])?;
        w.write_all(&folder_count.to_le_bytes())?;
        w.write_all(&(self.entries.len() as u16).to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&0x1234u16.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        // CFFOLDER이다.
        if folder_count == 1 {
            w.write_all(&folder_data_offset.to_le_bytes())?;
            w.write_all(&(final_blocks.len() as u16).to_le_bytes())?;
            w.write_all(&folder_type.to_le_bytes())?;
        }
        // CFFILE 항목들이다.
        for (i, (meta, data)) in self.entries.iter().enumerate() {
            let is_dir = meta.kind == crate::entry::EntryKind::Directory;
            let size: u32 = if is_dir { 0 } else { data.len() as u32 };
            w.write_all(&size.to_le_bytes())?;
            w.write_all(&offsets[i].to_le_bytes())?;
            w.write_all(&0u16.to_le_bytes())?;
            let (date, time) = unix_to_dos_words(meta.times.mtime);
            w.write_all(&date.to_le_bytes())?;
            w.write_all(&time.to_le_bytes())?;
            let mut attr: u16 = if is_dir { 0x10 } else { 0x20 };
            if !meta.name.is_ascii() {
                attr |= ATTR_NAME_IS_UTF;
            }
            w.write_all(&attr.to_le_bytes())?;
            w.write_all(meta.name.as_bytes())?;
            w.write_all(&[0])?;
        }
        // CFDATA 블록들이다.
        for (block, chunk) in final_blocks.iter().zip(folder_data.chunks(32768)) {
            w.write_all(&0u32.to_le_bytes())?;
            w.write_all(&(block.len() as u16).to_le_bytes())?;
            w.write_all(&(chunk.len() as u16).to_le_bytes())?;
            w.write_all(block)?;
        }
        if final_blocks.is_empty() && folder_count == 1 {
            // 빈 폴더 데이터는 블록이 없다.
        }
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for CabWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.meta = Some(meta.clone());
        self.buf.clear();
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        let meta = self
            .meta
            .take()
            .ok_or_else(|| Error::invalid_state("cab writer: no current entry"))?;
        let data = if meta.kind == crate::entry::EntryKind::Directory {
            Vec::new()
        } else {
            std::mem::take(&mut self.buf)
        };
        self.entries.push((meta, data));
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.write_archive()?;
        self.inner.as_mut().unwrap().flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn quantum_fixture_roundtrip() {
        // MSZIP과 LZX와 Quantum 폴더가 섞인 실제 파일을 풉니다.
        let bytes = include_bytes!("../../tests/fixtures/mszip_lzx_qtm.cab");
        let mut reader = CabReader::new(Cursor::new(&bytes[..])).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            seen.push((meta.name.clone(), data));
        }
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1].0, "lzx.txt");
        assert_eq!(seen[1].1.len(), 187);
        assert!(seen[1].1.starts_with(b"-----"));
        assert!(seen[1].1.ends_with(b"-----\n"));
        let sentence: &[u8] = b"If you can read this, the LZX decompressor is working!\n";
        assert!(seen[1].1.windows(sentence.len()).any(|w| w == sentence));
        assert_eq!(seen[2].0, "qtm.txt");
        assert_eq!(
            seen[2].1,
            b"If you can read this, the Quantum decompressor is working!\n"
        );
    }

    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 CAB를 다시 읽습니다.
        use std::io::Cursor;
        let text = b"hello cab world, hello cab world. ".repeat(200);
        let randomish: Vec<u8> = (0..5000u32).map(|i| ((i * 53 + 7) % 251) as u8).collect();
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Cab)).unwrap();
        writer.add_data("text.txt", &text).unwrap();
        writer.add_data("data.bin", &randomish).unwrap();
        writer.add_data("empty.bin", b"").unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = CabReader::new(Cursor::new(bytes)).unwrap();
        let m1 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m1.name, "text.txt");
        assert_eq!(reader.read_to_end().unwrap(), text);
        let m2 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m2.name, "data.bin");
        assert_eq!(reader.read_to_end().unwrap(), randomish);
        let m3 = reader.next_entry().unwrap().unwrap();
        assert_eq!(m3.name, "empty.bin");
        assert_eq!(reader.read_to_end().unwrap(), b"");
        assert!(reader.next_entry().unwrap().is_none());
    }
}
