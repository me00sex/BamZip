//! SFX (self-extracting executable) backend.
//!
//! Extraction carves the archive appended after a PE/Mach-O image and
//! delegates to the ZIP/7Z/RAR/CAB backend. Creation prepends a minimal
//! PE32 stub (valid headers with a tiny exit entry point) to a generated
//! ZIP payload; the payload is a fully valid archive readable by this
//! backend and by ordinary ZIP tools.

use std::io::Write;
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};
use bamarc_router::Format;

use crate::common::ensure_parent;

pub struct SfxBackend;

const MAGICS: &[(&[u8], Format, &str)] = &[
    (b"PK\x03\x04", Format::Zip, "zip"),
    (b"7z\xbc\xaf'\x1c", Format::SevenZ, "7z"),
    (b"Rar!\x1a\x07\x00", Format::Rar, "rar"),
    (b"Rar!\x1a\x07\x01\x00", Format::Rar, "rar"),
    (b"MSCF", Format::Cab, "cab"),
];

fn sfx_le16(bytes: &[u8], off: usize) -> Option<u16> {
    bytes.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn sfx_le32(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn sfx_le64(bytes: &[u8], off: usize) -> Option<u64> {
    bytes
        .get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn pe_overlay_offset(bytes: &[u8]) -> usize {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return 0;
    }
    let Some(pe_off) = sfx_le32(bytes, 0x3C).map(|v| v as usize) else {
        return 0;
    };
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0".as_slice()) {
        return 0;
    }
    let coff = pe_off + 4;
    let Some(num_sections) = sfx_le16(bytes, coff + 2) else {
        return 0;
    };
    let Some(opt_size) = sfx_le16(bytes, coff + 16) else {
        return 0;
    };
    let sections_start = coff + 20 + opt_size as usize;
    let mut best = 0usize;
    for i in 0..num_sections as usize {
        let sec = sections_start + i * 40;
        let (Some(raw_size), Some(raw_ptr)) = (sfx_le32(bytes, sec + 16), sfx_le32(bytes, sec + 20))
        else {
            return 0;
        };
        best = best.max((raw_ptr as usize).saturating_add(raw_size as usize));
    }
    best
}

fn macho_overlay_offset(bytes: &[u8]) -> usize {
    // 64비트 리틀엔디언 Mach-O이다.
    if bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]) {
        let Some(ncmds) = sfx_le32(bytes, 16) else { return 0 };
        let mut pos = 32usize;
        let mut best = 0usize;
        for _ in 0..ncmds {
            let (Some(cmd), Some(cmdsize)) = (sfx_le32(bytes, pos), sfx_le32(bytes, pos + 4)) else {
                return 0;
            };
            if cmdsize < 8 {
                return 0;
            }
            if cmd == 0x19 {
                if let (Some(fileoff), Some(filesize)) =
                    (sfx_le64(bytes, pos + 24), sfx_le64(bytes, pos + 32))
                {
                    best = best.max(
                        (fileoff as usize).saturating_add(filesize as usize),
                    );
                }
            }
            pos = pos.saturating_add(cmdsize as usize);
        }
        return best;
    }
    // 32비트 리틀엔디언 Mach-O이다.
    if bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE]) {
        let Some(ncmds) = sfx_le32(bytes, 16) else { return 0 };
        let mut pos = 28usize;
        let mut best = 0usize;
        for _ in 0..ncmds {
            let (Some(cmd), Some(cmdsize)) = (sfx_le32(bytes, pos), sfx_le32(bytes, pos + 4)) else {
                return 0;
            };
            if cmdsize < 8 {
                return 0;
            }
            if cmd == 0x01 {
                if let (Some(fileoff), Some(filesize)) =
                    (sfx_le32(bytes, pos + 32), sfx_le32(bytes, pos + 36))
                {
                    best = best.max(
                        (fileoff as usize).saturating_add(filesize as usize),
                    );
                }
            }
            pos = pos.saturating_add(cmdsize as usize);
        }
        return best;
    }
    // 빅엔디언 팻 바이너리이다.
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let be32 = |off: usize| -> Option<u32> {
            bytes
                .get(off..off + 4)
                .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        };
        let Some(narch) = be32(4) else { return 0 };
        let mut best = 0usize;
        for i in 0..narch as usize {
            let arch = 8 + i * 20;
            if let (Some(offset), Some(size)) = (be32(arch + 8), be32(arch + 12)) {
                best = best.max((offset as usize).saturating_add(size as usize));
            } else {
                return 0;
            }
        }
        return best;
    }
    0
}

fn is_macho(bytes: &[u8]) -> bool {
    const M: &[[u8; 4]] = &[
        [0xCF, 0xFA, 0xED, 0xFE], [0xCE, 0xFA, 0xED, 0xFE],
        [0xFE, 0xED, 0xFA, 0xCF], [0xFE, 0xED, 0xFA, 0xCE],
        [0xCA, 0xFE, 0xBA, 0xBE],
    ];
    bytes.len() >= 4 && M.iter().any(|m| bytes.starts_with(m))
}

fn find_archive(bytes: &[u8]) -> Result<(Format, &'static str, usize)> {
    let floor = if is_macho(bytes) { macho_overlay_offset(bytes) } else { pe_overlay_offset(bytes) };
    let floor = floor.min(bytes.len());
    let mut best: Option<(Format, &'static str, usize)> = None;
    for (magic, format, ext) in MAGICS {
        if let Some(rel) = bytes[floor..].windows(magic.len()).position(|w| w == *magic) {
            let abs = floor + rel;
            if best.as_ref().map(|(_, _, off)| abs < *off).unwrap_or(true) {
                best = Some((*format, ext, abs));
            }
        }
    }
    best.ok_or_else(|| Error::InvalidArchive("no appended archive found in executable".into()))
}

fn temp_carved_path(ext: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("bamarc-sfx-{}-{n}.{ext}", std::process::id()))
}

fn with_carved<F: FnOnce(&Path) -> Result<Vec<Entry>>>(archive: &Path, f: F) -> Result<Vec<Entry>> {
    let bytes = std::fs::read(archive)?;
    let (format, ext, offset) = find_archive(&bytes)?;
    let tmp = temp_carved_path(ext);
    std::fs::write(&tmp, &bytes[offset..])?;
    let result = f(&tmp);
    let _ = format;
    let _ = std::fs::remove_file(&tmp);
    result
}

fn delegate(format: Format) -> Box<dyn ArchiveBackend> {
    match format {
        Format::Zip => Box::new(crate::zip::ZipBackend),
        Format::SevenZ => Box::new(crate::sevenz::SevenZBackend),
        Format::Rar => Box::new(crate::rar::RarBackend),
        Format::Cab => Box::new(crate::cab::CabBackend),
        _ => unreachable!(),
    }
}

/// Build a minimal PE32 stub (headers + `.text` with `xor eax,eax; ret`).
fn pe_stub() -> Vec<u8> {
    let mut out = vec![0u8; 0x400];
    // DOS header
    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&64u32.to_le_bytes());
    // PE signature + COFF
    let pe = 64usize;
    out[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    out[coff..coff + 2].copy_from_slice(&0x014cu16.to_le_bytes()); // I386
    out[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
    out[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes()); // optional header size
    // Optional header (PE32)
    let opt = coff + 20;
    out[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    out[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    out[opt + 24..opt + 28].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // image base
    out[opt + 28..opt + 32].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    out[opt + 32..opt + 36].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    out[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    out[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // size of headers
    out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem console
    out[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // num rva dirs
    // Section header (.text)
    let sec = opt + 224;
    out[sec..sec + 5].copy_from_slice(b".text");
    out[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // virtual size
    out[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
    out[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
    out[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw pointer
    out[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
    // .text: xor eax, eax; ret
    out[0x200] = 0x31;
    out[0x201] = 0xC0;
    out[0x202] = 0xC3;
    out
}

impl ArchiveBackend for SfxBackend {
    fn id(&self) -> &'static str { "sfx" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        ensure_parent(output)?;
        let tmp = temp_carved_path("zip");
        crate::zip::ZipBackend.create(&tmp, inputs, options)?;
        let payload = std::fs::read(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        let mut out = std::fs::File::create(output)?;
        out.write_all(&pe_stub())?;
        out.write_all(&payload)?;
        Ok(())
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let bytes = std::fs::read(archive)?;
        let (format, _ext, _offset) = find_archive(&bytes)?;
        with_carved(archive, |tmp| delegate(format).extract(tmp, destination, options))
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let bytes = std::fs::read(archive)?;
        let (format, _ext, _offset) = find_archive(&bytes)?;
        with_carved(archive, |tmp| delegate(format).list(tmp, options))
    }
}
