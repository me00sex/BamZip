//! Format detection: signature first, extension as a hint.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use bamarc_api::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    // Creation-capable (FR-C)
    Zip,
    SevenZ,
    Tar,
    TarBzip2,
    TarXz,
    TarZstd,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Wim,
    Sfx,
    // 생성 경로가 있는 형식과 읽기 전용 형식이 섞여 있다.
    Rar,
    Lz4,
    Lz5,
    Brotli,
    Alz,
    Egg,
    Cab,
    Iso,
    Arj,
    Lzh,
    Lzma,
    Z,
    Cpio,
    Rpm,
    Deb,
    Msi,
    Nsis,
    Asar,
    Udf,
    Img,
    Lizard,
    Deflate64,
    Ppmd,
    Xar,
    Squashfs,
    Dmg,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "ZIP", Self::SevenZ => "7Z", Self::Tar => "TAR",
            Self::TarBzip2 => "TAR.BZ2", Self::TarXz => "TAR.XZ", Self::TarZstd => "TAR.ZSTD",
            Self::Gzip => "GZ", Self::Bzip2 => "BZ2", Self::Xz => "XZ", Self::Zstd => "ZSTD",
            Self::Wim => "WIM", Self::Sfx => "SFX", Self::Rar => "RAR", Self::Lz4 => "LZ4",
            Self::Lz5 => "LZ5", Self::Brotli => "Brotli", Self::Alz => "ALZ", Self::Egg => "EGG",
            Self::Cab => "CAB", Self::Iso => "ISO", Self::Arj => "ARJ", Self::Lzh => "LZH",
            Self::Lzma => "LZMA", Self::Z => "Z", Self::Cpio => "CPIO", Self::Rpm => "RPM",
            Self::Deb => "DEB", Self::Msi => "MSI", Self::Nsis => "NSIS", Self::Asar => "ASAR",
            Self::Udf => "UDF", Self::Img => "IMG", Self::Lizard => "Lizard",
            Self::Deflate64 => "Deflate64", Self::Ppmd => "PPMd",
            Self::Xar => "XAR", Self::Squashfs => "SquashFS", Self::Dmg => "DMG",
        }
    }

    pub fn creatable(self) -> bool {
        // 모든 등록 포맷에 생성 경로가 있다.
        true
    }

    pub fn all() -> &'static [Format] {
        &[
            Self::Zip, Self::SevenZ, Self::Tar, Self::TarBzip2, Self::TarXz, Self::TarZstd,
            Self::Gzip, Self::Bzip2, Self::Xz, Self::Zstd, Self::Wim, Self::Sfx, Self::Rar,
            Self::Lz4, Self::Lz5, Self::Brotli, Self::Alz, Self::Egg, Self::Cab, Self::Iso,
            Self::Arj, Self::Lzh, Self::Lzma, Self::Z, Self::Cpio, Self::Rpm, Self::Deb,
            Self::Msi, Self::Nsis, Self::Asar, Self::Udf, Self::Img, Self::Lizard,
            Self::Deflate64, Self::Ppmd, Self::Xar, Self::Squashfs, Self::Dmg,
        ]
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// First bytes of a file, used for signature matching.
pub const MAX_SIGNATURE: usize = 512;

pub fn detect_bytes(head: &[u8]) -> Option<Format> {
    let starts = |p: &[u8]| head.starts_with(p);
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") { return Some(Format::Zip); }
    if starts(b"7z\xBC\xAF'\x1C") { return Some(Format::SevenZ); }
    if starts(b"Rar!\x1A\x07\x00") || starts(b"Rar!\x1A\x07\x01\x00") { return Some(Format::Rar); }
    if starts(b"\x1F\x8B") { return Some(Format::Gzip); }
    if starts(b"BZh") { return Some(Format::Bzip2); }
    if starts(b"\xFD7zXZ\x00") { return Some(Format::Xz); }
    if starts(b"\x28\xB5\x2F\xFD") { return Some(Format::Zstd); }
    if starts(b"\x04\x22\x4D\x18") { return Some(Format::Lz4); }
    if starts(b"\x5D\x00\x00") { return Some(Format::Lzma); }
    if starts(b"\x1F\x9D") || starts(b"\x1F\xA0") { return Some(Format::Z); }
    if starts(b"MSCF") { return Some(Format::Cab); }
    if starts(b"MSWIM\x00\x00\x00") { return Some(Format::Wim); }
    if starts(b"\x00\x00\x01\x00") { return Some(Format::Iso); }
    if starts(b"start\x00") || starts(b"070701") || starts(b"070702") { return Some(Format::Cpio); }
    if starts(b"!<arch>\n") { return Some(Format::Deb); }
    if starts(b"\xED\xAB\xEE\xDB") { return Some(Format::Rpm); }
    if starts(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") { return Some(Format::Msi); }
    if starts(b"NullsoftInst") { return Some(Format::Nsis); }
    if starts(b"ALZ\x01") { return Some(Format::Alz); }
    if starts(b"xar!") { return Some(Format::Xar); }
    if starts(b"hsqs") { return Some(Format::Squashfs); }
    if starts(b"EGGA") || starts(b"EGG\x01") { return Some(Format::Egg); }
    // LZ5/Lizard frame magic (0x184D2206 LE); both names share one codec.
    if starts(&[0x06, 0x22, 0x4D, 0x18]) { return Some(Format::Lizard); }
    if starts(b"LIZARD") { return Some(Format::Lizard); }
    // TAR has a magic at offset 257; handled in detect_reader.
    None
}

pub fn detect_reader<R: Read>(reader: &mut R) -> Result<Format> {
    let mut head = [0u8; MAX_SIGNATURE];
    let n = reader.read(&mut head)?;
    if let Some(f) = detect_bytes(&head[..n]) { return Ok(f); }
    if n > 262 && &head[257..262] == b"ustar" { return Ok(Format::Tar); }
    Err(Error::UnsupportedFormat("unknown signature".into()))
}

pub fn from_path(path: &Path) -> Option<Format> {
    let mut ext = path.extension()?.to_string_lossy().to_ascii_lowercase();
    // Multi-part extensions such as tar.bz2.
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let stem = stem.to_ascii_lowercase();
        if stem.ends_with(".tar") {
            match ext.as_str() {
                "bz2" => return Some(Format::TarBzip2),
                "xz" => return Some(Format::TarXz),
                "zst" => return Some(Format::TarZstd),
                _ => {}
            }
        }
    }
    if ext == "tgz" { return Some(Format::Gzip); }
    if ext == "tbz2" { return Some(Format::TarBzip2); }
    if ext == "txz" { return Some(Format::TarXz); }
    if ext == "tzst" { return Some(Format::TarZstd); }
    if ext == "exe" { return Some(Format::Sfx); }
    if ext == "7z" { return Some(Format::SevenZ); }
    if ext == "zst" { ext = "zstd".into(); }
    match ext.as_str() {
        "zip" => Some(Format::Zip), "tar" => Some(Format::Tar),
        "gz" | "gzip" => Some(Format::Gzip), "bz2" => Some(Format::Bzip2),
        "xz" => Some(Format::Xz), "zstd" => Some(Format::Zstd),
        "rar" => Some(Format::Rar), "wim" => Some(Format::Wim),
        "lz4" => Some(Format::Lz4), "lz5" => Some(Format::Lz5),
        "br" | "brotli" => Some(Format::Brotli), "alz" => Some(Format::Alz),
        "egg" => Some(Format::Egg), "cab" => Some(Format::Cab),
        "iso" => Some(Format::Iso), "arj" => Some(Format::Arj),
        "lzh" | "lha" => Some(Format::Lzh), "lzma" => Some(Format::Lzma),
        "z" => Some(Format::Z), "cpio" => Some(Format::Cpio),
        "rpm" => Some(Format::Rpm), "deb" => Some(Format::Deb),
        "msi" => Some(Format::Msi), "nsis" => Some(Format::Nsis),
        "asar" => Some(Format::Asar), "udf" => Some(Format::Udf),
        "img" => Some(Format::Img),
        "lizard" => Some(Format::Lizard), "ppmd" => Some(Format::Ppmd),
        "deflate64" => Some(Format::Deflate64),
        "xar" => Some(Format::Xar),
        "squashfs" | "sqfs" | "sqsh" | "snap" => Some(Format::Squashfs),
        "dmg" => Some(Format::Dmg),
        _ => None,
    }
}

pub fn detect(path: &Path) -> Result<Format> {
    let mut file = std::fs::File::open(path)?;
    // DMG는 파일 끝의 koly 트레일러로 판별한다.
    if file.seek(SeekFrom::End(0)).unwrap_or(0) >= 512 {
        let mut tail = [0u8; 4];
        if file.seek(SeekFrom::Current(-512)).is_ok() && file.read_exact(&mut tail).is_ok() && &tail == b"koly" {
            return Ok(Format::Dmg);
        }
    }
    if file.seek(SeekFrom::Start(0)).is_ok() {
        if let Ok(f) = detect_reader(&mut file) { return Ok(f); }
    }
    from_path(path).ok_or_else(|| Error::UnsupportedFormat(path.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn signatures() {
        assert_eq!(detect_bytes(b"PK\x03\x04rest"), Some(Format::Zip));
        assert_eq!(detect_bytes(b"7z\xBC\xAF'\x1Cl"), Some(Format::SevenZ));
        assert_eq!(detect_bytes(b"\x1F\x8B\x08rest"), Some(Format::Gzip));
        assert_eq!(detect_bytes(b"BZh9rest"), Some(Format::Bzip2));
    }

    #[test]
    fn extensions() {
        assert_eq!(from_path(Path::new("a.tar.bz2")), Some(Format::TarBzip2));
        assert_eq!(from_path(Path::new("a.tzst")), Some(Format::TarZstd));
        assert_eq!(from_path(Path::new("setup.exe")), Some(Format::Sfx));
    }

    #[test]
    fn all_formats() {
        assert_eq!(Format::all().len(), 38);
        assert_eq!(Format::all().iter().filter(|f| f.creatable()).count(), 38);
    }
}
