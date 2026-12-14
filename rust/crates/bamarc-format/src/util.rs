//! Utility helpers shared by the format implementations.

/// Compute the CRC32 (IEEE 802.3, reflected, polynomial 0xEDB88320) of a
/// buffer.  This is the variant used by ZIP, gzip, EGG and several Korean
/// archive formats.
pub fn crc32(data: &[u8]) -> u32 {
    crate::codec::crc32::crc32(data)
}

/// Incremental CRC32 helper.
#[derive(Debug, Clone, Copy, Default)]
pub struct Crc32 {
    state: u32,
}

impl Crc32 {
    pub fn new() -> Self {
        Self { state: 0 }
    }
    pub fn update(&mut self, data: &[u8]) {
        let mut h = crate::codec::crc32::Hasher::new_with_initial(self.state);
        h.update(data);
        self.state = h.finalize();
    }
    pub fn finalize(&self) -> u32 {
        self.state
    }
}

/// Convert a civil date/time in UTC to seconds since the Unix epoch.
///
/// Out-of-range components are clamped to a valid date rather than
/// producing a bogus timestamp.
pub fn civil_to_unix(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * m + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146097 + doe - 719468;
    days * 86400 + hour * 3600 + min * 60 + sec
}

/// Convert seconds since the Unix epoch to `(year, month, day, hour, min, sec)` UTC.
pub fn unix_to_civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Format a Unix timestamp as `YYYY-MM-DD HH:MM:SS` (UTC).
pub fn format_time(t: i64) -> String {
    let (y, m, d, hh, mm, ss) = unix_to_civil(t);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

/// Sanitise an archive entry name so that it can safely be joined to a
/// destination directory.
///
/// This defends against "Zip Slip" style path traversal:
///
/// * backslashes are normalised to forward slashes,
/// * Windows drive prefixes (`C:`), UNC and device paths are removed,
/// * leading `/` and `\` are removed (absolute paths become relative),
/// * `.` components are dropped and `..` components are rejected by
///   returning `None`,
/// * embedded NUL bytes are rejected.
///
/// Returns the cleaned relative path, or `None` if the entry must not be
/// extracted.
pub fn sanitize_entry_path(name: &str) -> Option<String> {
    if name.contains('\0') {
        return None;
    }
    let s = name.replace('\\', "/");
    // UNC / device prefixes are never accepted.
    if s.starts_with("//") {
        return None;
    }

    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    let mut parts: Vec<String> = Vec::new();
    let mut first = true;
    for raw in s.split('/') {
        // Windows strips trailing spaces/dots from components, so compare
        // after the same normalisation (".. ", "..." and friends).
        if raw.trim_end_matches(' ') == ".." {
            return None;
        }
        let comp = raw.trim_end_matches(['.', ' ']);
        if comp.is_empty() {
            continue;
        }
        let comp_str: &str = comp;
        let owned: String = if comp_str.contains(':') {
            // A drive prefix is only tolerated (and stripped) as the first
            // real component, after leading separators/dots were skipped.
            // Any other colon (ADS, mid-path drive) is rejected.
            let b = comp_str.as_bytes();
            if first && b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
                let rest = &comp_str[2..];
                if rest.contains(':') {
                    return None;
                }
                if rest.is_empty() {
                    first = false;
                    continue;
                }
                rest.to_string()
            } else {
                return None;
            }
        } else {
            comp_str.to_string()
        };
        first = false;
        // Windows reserved device names in any component are prefixed.
        let stem = owned.split('.').next().unwrap_or("");
        let stem = stem.trim_end_matches(['.', ' ']).to_ascii_uppercase();
        if RESERVED.contains(&stem.as_str()) {
            parts.push(format!("_{owned}"));
        } else {
            parts.push(owned);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// 운영체제 난수 원천으로 버퍼를 채운다.
#[allow(unreachable_code)]
pub fn fill_random(buf: &mut [u8]) -> crate::error::Result<()> {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                length: u32,
                flags: u32,
            ) -> i32;
        }
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG이다.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                0x0000_0002,
            )
        };
        if status < 0 {
            return Err(crate::error::Error::codec(
                "rng",
                format!("BCryptGenRandom failed: {status:#x}"),
            ));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        let mut file = std::fs::File::open("/dev/urandom")?;
        file.read_exact(buf)?;
        return Ok(());
    }
    Err(crate::error::Error::codec(
        "rng",
        "no OS random source on this platform",
    ))
}

/// Decode a legacy code page (CP949/EUC-KR) or UTF-8 name.
pub fn decode_name_cp949(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => crate::cp949::decode(raw),
    }
}

/// 윈도우즈-1252 바이트열을 문자열로 변환한다.
pub fn decode_windows1252(raw: &[u8]) -> String {
    // 0x80부터 0x9F까지의 WHATWG 윈도우즈-1252 대응표이다.
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    raw.iter()
        .map(|&b| {
            if (0x80..0xA0).contains(&b) {
                HIGH[(b - 0x80) as usize]
            } else {
                b as char
            }
        })
        .collect()
}

/// Construct a size hint for reading a whole stream, capped so that a
/// malicious header cannot make us allocate gigabytes up-front.
pub fn read_hint(size: u64) -> usize {
    size.min(1 << 20) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil_to_unix(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(civil_to_unix(2000, 3, 1, 12, 0, 0), 951_912_000);
        assert_eq!(unix_to_civil(951_912_000), (2000, 3, 1, 12, 0, 0));
        for t in [0i64, 1_700_000_000, 951_782_400, 4102444800] {
            let (y, m, d, hh, mm, ss) = unix_to_civil(t);
            assert_eq!(civil_to_unix(y, m, d, hh, mm, ss), t);
        }
    }

    #[test]
    fn crc_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_entry_path("a/b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(sanitize_entry_path("a\\b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(
            sanitize_entry_path("/etc/passwd").as_deref(),
            Some("etc/passwd")
        );
        assert_eq!(sanitize_entry_path("../../etc/passwd"), None);
        assert_eq!(sanitize_entry_path("a/../../b"), None);
        assert_eq!(
            sanitize_entry_path("C:\\Windows\\x").as_deref(),
            Some("Windows/x")
        );
        assert_eq!(sanitize_entry_path("./a/./b").as_deref(), Some("a/b"));
        assert_eq!(sanitize_entry_path("..\\..\\x"), None);
        assert_eq!(sanitize_entry_path("a\0b"), None);
        assert_eq!(sanitize_entry_path("con.txt").as_deref(), Some("_con.txt"));
        // Leading separators/dots must not resurrect a drive prefix.
        assert_eq!(sanitize_entry_path("/C:/a/b").as_deref(), Some("a/b"));
        assert_eq!(sanitize_entry_path("./C:/a").as_deref(), Some("a"));
        assert_eq!(sanitize_entry_path("\\C:\\a").as_deref(), Some("a"));
        // Trailing dot/space normalisation must not smuggle "..".
        assert_eq!(sanitize_entry_path("a/.. /b"), None);
        assert_eq!(sanitize_entry_path("a/../b"), None);
        // Colons (ADS / mid-path drives) are rejected.
        assert_eq!(sanitize_entry_path("a/file.txt:hidden"), None);
        // Reserved names are neutralised in every component.
        assert_eq!(
            sanitize_entry_path("safe/CON").as_deref(),
            Some("safe/_CON")
        );
    }
}
