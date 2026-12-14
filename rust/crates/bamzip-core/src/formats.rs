//! 포맷 판별과 핸들러 선택.
//!
//! 확장자는 거짓말을 할 수 있으므로(.zip 으로 이름만 바꾼 rar 등) 파일 앞부분의
//! 매직 바이트를 먼저 본다.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::archive::{ArchiveReader, ArchiveWriter};
use crate::error::{Error, Result};
use crate::path_safety::stem_of;
use crate::sevenzip_reader::SevenZipReader;
use crate::tar_handler::{SingleFileReader, TarReader, TarWriter};
use crate::bamarc_reader::{BamArcReader, BamArcWriter};
use crate::zip_handler::{ZipReader, ZipWriter};

/// (오프셋, 매직바이트, 포맷이름)
const MAGIC: &[(usize, &[u8], &str)] = &[
    (0, b"Rar!\x1a\x07\x00", "rar"),     // RAR 4.x
    (0, b"Rar!\x1a\x07\x01\x00", "rar"), // RAR 5.x
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"PK\x03\x04", "zip"),
    (0, b"PK\x05\x06", "zip"), // 빈 아카이브
    (0, b"PK\x07\x08", "zip"), // 분할 아카이브
    (0, b"\x1f\x8b", "tar.gz"),
    (0, b"BZh", "tar.bz2"),
    (0, b"\xfd7zXZ\x00", "tar.xz"),
    (257, b"ustar", "tar"), // POSIX tar 헤더
    (0, b"MSCF", "cab"),
    (0, b"\x60\xea", "arj"),
    // BamArc 엔진이 담당하는 나머지 포맷들.
    (0, b"ALZ\x01", "alz"),
    (0, b"EGGA", "egg"),
    (0, b"EGG\x01", "egg"),
    (0, b"MSWIM\x00\x00\x00", "wim"),
    (0, b"\x1f\x9d", "z"),
    (0, b"\x04\x22\x4d\x18", "lz4"),
    (0, b"\x06\x22\x4d\x18", "lizard"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "msi"),
    (0, b"Nullsoft", "nsis"),
    (0, b"!<arch>\n", "deb"),
    (0, b"\xed\xab\xee\xdb", "rpm"),
    (0, b"070701", "cpio"),
    (0, b"070702", "cpio"),
    (32769, b"CD001", "iso"),
];

/// 확장자로만 알 수 있는 포맷.
const EXTENSION_FORMATS: &[(&str, &str)] = &[
    (".rar", "rar"),
    (".cbr", "rar"),
    (".7z", "7z"),
    (".cb7", "7z"),
    (".iso", "iso"),
    (".cab", "cab"),
    (".arj", "arj"),
    (".lzh", "lzh"),
    (".alz", "alz"),
    (".egg", "egg"),
    (".wim", "wim"),
    (".msi", "msi"),
    (".nsis", "nsis"),
    (".asar", "asar"),
    (".udf", "udf"),
    (".img", "img"),
    (".cpio", "cpio"),
    (".deb", "deb"),
    (".rpm", "rpm"),
    (".z", "z"),
    (".lz4", "lz4"),
    (".lz5", "lz5"),
    (".lizard", "lizard"),
    (".liz", "lizard"),
    (".br", "brotli"),
    (".brotli", "brotli"),
    (".zst", "zstd"),
    (".zstd", "zstd"),
    (".lzma", "lzma"),
    (".ppmd", "ppmd"),
    (".sfx", "sfx"),
];

/// ZIP 암호화 방식. 기본값은 ZIP 2.0(구식 ZipCrypto)이다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encryption {
    /// 전통 PKZIP 암호 (ZIP 2.0). 호환성은 최고, 강도는 가장 약함.
    #[default]
    Zip2,
    /// WinZip AES-256.
    Aes256,
    /// WinZip AES-192.
    Aes192,
    /// WinZip AES-128.
    Aes128,
}

impl Encryption {
    pub const ALL: [Encryption; 4] = [
        Encryption::Zip2,
        Encryption::Aes256,
        Encryption::Aes192,
        Encryption::Aes128,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Encryption::Zip2 => "ZIP 2.0 (ZipCrypto)",
            Encryption::Aes256 => "AES-256",
            Encryption::Aes192 => "AES-192",
            Encryption::Aes128 => "AES-128",
        }
    }
}

/// 압축(생성) 가능한 포맷: (포맷 이름, 표시 이름).
pub const WRITABLE_FORMATS: &[(&str, &str)] = &[
    ("zip", "ZIP (.zip)"),
    ("7z", "7Z (.7z)"),
    ("rar", "RAR (.rar)"),
    ("tar.gz", "TAR + GZIP (.tar.gz)"),
    ("tgz", "TAR + GZIP (.tgz)"),
    ("tar", "TAR (.tar)"),
    ("tar.bz2", "TAR + BZIP2 (.tar.bz2)"),
    ("tar.xz", "TAR + XZ (.tar.xz)"),
    ("tar.zst", "TAR + ZSTD (.tar.zst)"),
    ("tzst", "TAR + ZSTD (.tzst)"),
    ("gz", "GZIP 단일 파일 (.gz)"),
    ("bz2", "BZIP2 단일 파일 (.bz2)"),
    ("xz", "XZ 단일 파일 (.xz)"),
    ("zstd", "ZSTD 단일 파일 (.zst)"),
    ("lz4", "LZ4 단일 파일 (.lz4)"),
    ("lz5", "LZ5 단일 파일 (.lz5)"),
    ("lizard", "Lizard 단일 파일 (.lizard)"),
    ("br", "Brotli 단일 파일 (.br)"),
    ("lzma", "LZMA 단일 파일 (.lzma)"),
    ("wim", "WIM (.wim)"),
    ("sfx", "SFX 실행 파일 (.exe)"),
    ("egg", "EGG (.egg)"),
    ("arj", "ARJ (.arj)"),
    ("lzh", "LZH (.lzh)"),
    ("cab", "CAB (.cab)"),
    ("iso", "ISO (.iso)"),
    ("deb", "DEB (.deb)"),
    ("rpm", "RPM (.rpm)"),
    ("msi", "MSI (.msi)"),
    ("nsis", "NSIS (.nsis)"),
    ("udf", "UDF (.udf)"),
    ("img", "IMG (.img)"),
    ("asar", "ASAR (.asar)"),
    ("cpio", "CPIO (.cpio)"),
    ("alz", "ALZ (.alz)"),
    ("xar", "XAR (.xar)"),
    ("squashfs", "SquashFS (.squashfs)"),
    ("dmg", "DMG (.dmg)"),
    ("z", "Compress (.z)"),
    ("ppmd", "PPMd 단일 파일 (.ppmd)"),
    ("deflate64", "Deflate64 단일 파일 (.deflate64)"),
];

/// 해제할 수 있는 모든 포맷의 표시 이름 (정보 화면 표시용).
pub const READABLE_FORMATS: &[&str] = &[
    "ZIP", "7Z", "TAR", "TAR.GZ", "TAR.BZ2", "TAR.XZ", "TAR.ZSTD", "GZ", "BZ2", "XZ", "ZSTD",
    "LZ4", "Brotli", "ALZ", "EGG", "CAB", "ISO", "WIM", "ARJ", "LZH", "LZMA", "Z", "CPIO", "RPM",
    "DEB", "MSI", "NSIS", "ASAR", "UDF", "IMG", "LZ5", "Lizard", "Deflate64", "PPMd", "SFX",
    "RAR", "XAR", "SquashFS", "DMG",
];

/// 확장자 연결 대상. 탐색기에서 더블클릭하면 BamZip 이 열 파일들.
pub const ASSOCIABLE: &[&str] = &[
    ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tbz2",
    ".txz", ".rar", ".7z", ".cab", ".arj", ".lzh", ".iso", ".alz", ".egg", ".wim", ".msi",
    ".nsis", ".asar", ".udf", ".img", ".cpio", ".deb", ".rpm", ".z", ".lz4", ".lz5", ".lizard",
    ".br", ".zst", ".lzma", ".ppmd", ".tar.zst", ".tzst", ".sfx", ".xar", ".dmg",
    ".squashfs", ".sqfs", ".deflate64",
];

/// 읽기만 되고 만들 수는 없는 포맷 (사용자에게 이유를 알려 주기 위함).
pub const READ_ONLY_NOTES: &[(&str, &str)] = &[];

const TAR_SUFFIXES: &[&str] = &[".tar.gz", ".tar.bz2", ".tar.xz"];

fn lower_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn extension_of(lower_name: &str) -> &str {
    match lower_name.rfind('.') {
        Some(i) if i > 0 => &lower_name[i..],
        _ => "",
    }
}

/// 파일 앞부분을 읽어 포맷 이름을 알아낸다. 모르면 None.
pub fn sniff(path: &Path) -> Option<&'static str> {
    let mut head = Vec::with_capacity(512);
    File::open(path)
        .ok()?
        .take(512)
        .read_to_end(&mut head)
        .ok()?;
    // gzip/bzip2/xz 는 tar 를 감싼 것일 수도, 단일 파일일 수도 있다.
    // 여는 쪽(open_archive)에서 구분한다.
    MAGIC
        .iter()
        .find(|(offset, magic, _)| head.get(*offset..offset + magic.len()) == Some(*magic))
        .map(|(_, _, name)| *name)
}

/// 매직 바이트 우선, 실패하면 확장자로 포맷을 판단한다.
pub fn format_of(path: &Path) -> Option<&'static str> {
    if let Some(found) = sniff(path) {
        return Some(found);
    }
    let name = lower_name(path);
    for suffix in TAR_SUFFIXES {
        if name.ends_with(suffix) {
            return Some(&suffix[1..]);
        }
    }
    let ext = extension_of(&name);
    if ZipReader::EXTENSIONS.contains(&ext) {
        return Some("zip");
    }
    if TarReader::EXTENSIONS.contains(&ext) {
        return Some("tar");
    }
    EXTENSION_FORMATS
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, f)| *f)
}

/// BamZip 이 열 수 있는 파일인지.
pub fn is_archive(path: &Path) -> bool {
    format_of(path).is_some()
}

/// 경로에 맞는 리더를 골라 연다.
pub fn open_archive(path: &Path, password: Option<&str>) -> Result<Box<dyn ArchiveReader>> {
    if !path.is_file() {
        return Err(Error::Unsupported(format!(
            "파일을 찾을 수 없습니다: {}",
            path.display()
        )));
    }
    let unsupported = || {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        Error::Unsupported(format!(
            "지원하지 않는 형식입니다: {name}\nZIP, TAR, RAR, 7Z, ALZ, EGG 등 지원 포맷으로 열 수 있습니다."
        ))
    };

    let fmt = format_of(path).ok_or_else(unsupported)?;
    // 분할 볼륨 집합은 엔진 리더가 이어 붙여서 연다. 네이티브 ZIP 리더는
    // 단일 볼륨만 보므로 첫·마지막 볼륨으로는 열 수 없다.
    let hint = if fmt == "zip" {
        Some(ziplib::Format::Zip)
    } else {
        None
    };
    if ziplib::volume::SplitReader::open_if_split(path, hint)
        .ok()
        .flatten()
        .is_some()
    {
        return Ok(Box::new(BamArcReader::open(
            path,
            password,
            &fmt.to_uppercase(),
        )?));
    }
    Ok(match fmt {
        "zip" => Box::new(ZipReader::open(path, password)?),
        "tar" => Box::new(TarReader::open(path)?),
        // .gz/.bz2/.xz 는 tar 를 감싼 것일 수도, 파일 하나만 압축한 것일 수도
        // 있다. tar 로 열지 못하면 단일 파일로 다시 시도한다.
        "tar.gz" | "tar.bz2" | "tar.xz" => match TarReader::open(path) {
            Ok(reader) => Box::new(reader),
            Err(_) => Box::new(SingleFileReader::open(path)?),
        },
        // 나머지 포맷은 BamArc 엔진이 맡는다. BamArc 가 못 열면
        // 7-Zip 엔진이 지원하는 포맷(RAR/7Z/CAB/ARJ/LZH/ISO)에 한해 폴백한다.
        fmt => match BamArcReader::open(path, password, &fmt.to_uppercase()) {
            Ok(reader) => Box::new(reader),
            Err(err) => {
                if matches!(fmt, "rar" | "7z" | "cab" | "arj" | "lzh" | "iso") {
                    match SevenZipReader::open(path, password, &fmt.to_uppercase()) {
                        Ok(reader) => Box::new(reader),
                        Err(_) => return Err(err),
                    }
                } else {
                    return Err(err);
                }
            }
        },
    })
}

/// 저장할 파일 이름에서 알맞은 라이터를 고른다.
///
/// level: 0(저장만) ~ 9(최대). 암호는 ZIP 에서만 쓰인다.
/// 기존 호출부를 위해 암호 방식은 AES-256 으로 둔다.
pub fn writer_for(
    path: &Path,
    level: i32,
    password: Option<&str>,
) -> Result<Box<dyn ArchiveWriter>> {
    writer_for_with_cipher(
        path,
        level,
        password,
        Encryption::Aes256,
        crate::zip_handler::ZipCompression::Deflate,
    )
}

/// 암호 방식을 지정할 수 있는 라이터 선택. 기본값은 ZIP 2.0(ZipCrypto)이다.
pub fn writer_for_with_cipher(
    path: &Path,
    level: i32,
    password: Option<&str>,
    cipher: Encryption,
    method: crate::zip_handler::ZipCompression,
) -> Result<Box<dyn ArchiveWriter>> {
    writer_for_with_cipher_and_volume(path, level, password, cipher, method, None)
}

/// 분할 크기(바이트)를 지정할 수 있는 라이터 선택.
pub fn writer_for_with_cipher_and_volume(
    path: &Path,
    level: i32,
    password: Option<&str>,
    cipher: Encryption,
    method: crate::zip_handler::ZipCompression,
    volume_size: Option<u64>,
) -> Result<Box<dyn ArchiveWriter>> {
    let name = lower_name(path);
    if TAR_SUFFIXES.iter().any(|s| name.ends_with(s)) {
        return Ok(Box::new(TarWriter::new(path, level).volume_size(volume_size)));
    }
    let ext = extension_of(&name);
    match ext {
        ".tgz" | ".taz" | ".tbz" | ".tbz2" | ".tb2" | ".txz" | ".tar" => {
            Ok(Box::new(TarWriter::new(path, level).volume_size(volume_size)))
        }
        ".zip" => Ok(Box::new(
            ZipWriter::new_with_cipher(path, level, password, cipher, method)
                .volume_size(volume_size),
        )),
        // BamArc 엔진이 만드는 포맷: 7Z, TAR.ZSTD, 단일 스트림, WIM, SFX와 기타 엔진 포맷.
        ".7z" | ".tzst" | ".zst" | ".zstd" | ".gz" | ".bz2" | ".xz" | ".wim" | ".exe"
        | ".sfx" | ".rar" | ".egg" | ".arj" | ".lzh" | ".lha" | ".cab" | ".iso"
        | ".deb" | ".rpm" | ".msi" | ".nsis" | ".udf" | ".img" | ".asar" | ".cpio"
        | ".lz4" | ".lz5" | ".lizard" | ".br" | ".lzma" | ".alz" | ".xar"
        | ".squashfs" | ".sqfs" | ".dmg" | ".z" | ".ppmd" | ".deflate64" => Ok(Box::new(
            BamArcWriter::new_with_volume(path, level, password, volume_size)?,
        )),
        _ => Err(Error::Unsupported(format!(
            "만들 수 없는 형식입니다: {}",
            if ext.is_empty() { name.as_str() } else { ext }
        ))),
    }
}

/// 포맷 이름에 대응하는 기본 확장자.
pub fn default_extension(fmt: &str) -> &'static str {
    match fmt {
        "tar" => ".tar",
        "tgz" => ".tgz",
        "tar.gz" => ".tar.gz",
        "tar.bz2" => ".tar.bz2",
        "tar.xz" => ".tar.xz",
        "tar.zst" => ".tar.zst",
        "tzst" => ".tzst",
        "7z" => ".7z",
        "gz" => ".gz",
        "bz2" => ".bz2",
        "xz" => ".xz",
        "zstd" => ".zst",
        "wim" => ".wim",
        "sfx" => ".exe",
        "rar" => ".rar",
        "egg" => ".egg",
        "arj" => ".arj",
        "lzh" => ".lzh",
        "cab" => ".cab",
        "iso" => ".iso",
        "deb" => ".deb",
        "rpm" => ".rpm",
        "msi" => ".msi",
        "nsis" => ".nsis",
        "udf" => ".udf",
        "img" => ".img",
        "asar" => ".asar",
        "cpio" => ".cpio",
        "lz4" => ".lz4",
        "lz5" => ".lz5",
        "lizard" => ".lizard",
        "br" => ".br",
        "lzma" => ".lzma",
        "alz" => ".alz",
        "xar" => ".xar",
        "squashfs" => ".squashfs",
        "dmg" => ".dmg",
        "z" => ".z",
        "ppmd" => ".ppmd",
        "deflate64" => ".deflate64",
        _ => ".zip",
    }
}

/// 아카이브 파일 이름에서 확장자를 떼어 기본 폴더 이름을 만든다.
pub fn strip_archive_suffix(name: &str) -> String {
    let lower = name.to_lowercase();
    const STRIP_SUFFIXES: &[&str] = &[".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"];
    for suffix in STRIP_SUFFIXES {
        if lower.ends_with(suffix) && name.len() >= suffix.len() {
            return name[..name.len() - suffix.len()].to_owned();
        }
    }
    let stem = stem_of(name);
    if stem.is_empty() {
        name.to_owned()
    } else {
        stem.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names() {
        assert_eq!(strip_archive_suffix("자료.zip"), "자료");
        assert_eq!(strip_archive_suffix("backup.TAR.GZ"), "backup");
        assert_eq!(strip_archive_suffix("noext"), "noext");
    }

    #[test]
    fn writers() {
        assert_eq!(
            writer_for(Path::new("a.tar.xz"), 6, None)
                .unwrap()
                .format_name(),
            "TAR.XZ"
        );
        assert_eq!(
            writer_for(Path::new("a.tgz"), 6, None)
                .unwrap()
                .format_name(),
            "TAR.GZ"
        );
        assert_eq!(
            writer_for(Path::new("a.zip"), 6, None)
                .unwrap()
                .format_name(),
            "ZIP"
        );
        assert_eq!(
            writer_for(Path::new("a.rar"), 6, None)
                .unwrap()
                .format_name(),
            "RAR"
        );
        assert_eq!(
            writer_for(Path::new("a.egg"), 6, None)
                .unwrap()
                .format_name(),
            "EGG"
        );
    }
}
