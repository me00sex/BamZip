//! Magic-byte based format detection.
//!
//! Given the first few bytes of a file, return the most likely
//! [`Format`].

use crate::format::Format;

/// Magic-byte signatures for the formats supported by ziplib.
///
/// Signatures are partial — we only need enough bytes to disambiguate
/// between formats.  Each entry is `(format, signature, signature_length)`.
const SIGNATURES: &[(Format, &[u8], usize)] = &[
    // ZIP local file header: 'P','K',0x03,0x04
    (Format::Zip, b"PK\x03\x04", 4),
    // Empty/ZIP64 zip: 'P','K',0x05,0x06 (end of central dir) or PK\x06\x06
    (Format::Zip, b"PK\x05\x06", 4),
    // Spanned zip: 'P','K',0x07,0x08 (spanning signature)
    (Format::Zip, b"PK\x07\x08", 4),
    // 7Z
    (Format::SevenZ, b"\x37\x7A\xBC\xAF\x27\x1C", 6),
    // RAR5: 'R','a','r','!',0x1A,0x07,0x01,0x00
    (Format::Rar, b"Rar!\x1A\x07\x01\x00", 8),
    // RAR4: 'R','a','r','!',0x1A,0x07,0x00
    (Format::Rar, b"Rar!\x1A\x07\x00", 7),
    // EGG: 'E','G','G',0x01
    (Format::Egg, b"EGG\x01", 4),
    // CAB: 'M','S','C','F'
    (Format::Cab, b"MSCF", 4),
    // ISO 9660: 0x01,'C','D','0','0','1'
    (Format::Iso, b"\x01CD001", 5),
    // CPIO ASCII: '0','7','0','7','0','1'
    (Format::Cpio, b"070701", 6),
    (Format::Cpio, b"070702", 6),
    // GZIP
    (Format::Gzip, b"\x1F\x8B", 2),
    // BZIP2
    (Format::Bzip2, b"BZh", 3),
    // XZ
    (Format::Xz, b"\xFD7zXZ\x00", 6),
    // Zstandard
    (Format::Zstd, &[0x28, 0xB5, 0x2F, 0xFD], 4),
    // LZ4 frame
    (Format::Lz4, &[0x04, 0x22, 0x4D, 0x18], 4),
    // LZMA alone
    (Format::Lzma, &[0x5D, 0x00, 0x00], 3),
    // LHA / LZH
    (Format::Lzh, b"-lh", 3),
    (Format::Lzh, b"-lz", 3),
    // ARJ
    (Format::Arj, &[0x60, 0xEA], 2),
    // ALZ
    (Format::Alz, b"ALZ\x01", 4),
    // RPM
    (Format::Rpm, &[0xED, 0xAB, 0xEE, 0xDB], 4),
    // DEB (ar archive containing debian-binary)
    (Format::Deb, b"!<arch>\n", 8),
    // WIM
    (Format::Wim, b"MSS\x00\x00\x00\x00", 4),
    // MSI (OLE Compound File)
    (
        Format::Msi,
        &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        8,
    ),
];

/// Detect the format of the supplied buffer (typically the first 32 bytes of
/// a file).  Returns `None` if no signature matched.
pub fn detect_format(buf: &[u8]) -> Option<Format> {
    // ASAR has no fixed magic: it starts with four u32 length fields
    // (4, pickle size, payload size, JSON length) and the JSON header
    // begins with '{' at offset 16 (or 12 in older files).
    if buf.len() >= 17 && buf[0..4] == [4, 0, 0, 0] && (buf[16] == b'{' || buf[12] == b'{') {
        return Some(Format::Asar);
    }
    // TAR은 ustar 문자열이 257 위치에 있어서 앞부분 접두사로 알 수 없습니다.
    if buf.len() >= 262 && &buf[257..262] == b"ustar" {
        return Some(Format::Tar);
    }
    for (fmt, sig, n) in SIGNATURES {
        if buf.len() >= *n && &buf[..*n] == *sig {
            return Some(*fmt);
        }
    }
    None
}

/// Detect format from a file path extension.
pub fn detect_from_ext(path: &str) -> Option<Format> {
    let path = path.to_ascii_lowercase();
    let dot = path.rfind('.')?;
    let ext = &path[dot + 1..];
    Format::from_name(ext)
}

/// Detect format using both file path and (optionally) the first few bytes.
pub fn detect(path: Option<&str>, head: &[u8]) -> Option<Format> {
    if let Some(p) = path {
        if let Some(fmt) = detect_from_ext(p) {
            return Some(fmt);
        }
    }
    detect_format(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_signature() {
        assert_eq!(detect_format(b"PK\x03\x04hello"), Some(Format::Zip));
    }

    #[test]
    fn sevenz_signature() {
        assert_eq!(
            detect_format(b"\x37\x7A\xBC\xAF\x27\x1Crest"),
            Some(Format::SevenZ)
        );
    }

    #[test]
    fn rar5_signature() {
        assert_eq!(
            detect_format(b"Rar!\x1A\x07\x01\x00\x00"),
            Some(Format::Rar)
        );
    }

    #[test]
    fn egg_signature() {
        assert_eq!(detect_format(b"EGG\x01header"), Some(Format::Egg));
    }

    #[test]
    fn ext_detection() {
        assert_eq!(detect_from_ext("archive.zip"), Some(Format::Zip));
        assert_eq!(detect_from_ext("archive.tar.bz2"), Some(Format::Bzip2));
        assert_eq!(detect_from_ext("archive.txz"), Some(Format::TarXz));
    }

    #[test]
    fn no_match() {
        assert_eq!(detect_format(b"hello world"), None);
    }

    #[test]
    fn tar_ustar_signature() {
        // 257 위치에 ustar가 있는 512바이트 헤더를 만듭니다.
        let mut buf = vec![0u8; 512];
        buf[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect_format(&buf), Some(Format::Tar));
    }
}
