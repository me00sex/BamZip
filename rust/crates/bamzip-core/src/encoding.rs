//! 아카이브 내부 파일명 인코딩 자동 판별.
//!
//! ZIP 은 UTF-8 플래그(bit 11)가 없으면 파일명 바이트의 인코딩이 명시되지
//! 않는다. 한국에서 만들어진 대부분의 ZIP 은 CP949(EUC-KR 확장), 일본은
//! CP932, 중국은 GBK 로 기록되어 있어서 그냥 읽으면 이름이 깨진다.
//! 여기서는 원본 바이트를 후보 인코딩으로 디코딩해 보고 점수를 매겨
//! 가장 그럴듯한 것을 고른다.
//!
//! 인코딩 이름은 Python 판과 같은 문자열("utf-8", "cp949" ...)을 쓴다.
//! 설정 파일과 UI 가 이 이름을 그대로 주고받는다.

use crate::encoding_tables::{BIG5_MULTI, BIG5_PAIRS, BIG5_SINGLES, CP932_PAIRS, CP932_SINGLES, CP949_PAIRS, CP949_SINGLES, GB18030_RANGES, GBK_PAIRS, GBK_SINGLES, WINDOWS1252};

/// 우선순위 순서. 한국어 환경이므로 CP949 를 앞에 둔다.
pub const CANDIDATES: &[&str] = &["utf-8", "cp949", "cp932", "gbk", "big5", "cp1252"];

/// UI 의 인코딩 선택 목록에 보이는 이름.
pub const DISPLAY_NAMES: &[(&str, &str)] = &[
    ("utf-8", "UTF-8"),
    ("cp949", "한국어 (CP949)"),
    ("cp932", "일본어 (CP932)"),
    ("gbk", "중국어 간체 (GBK)"),
    ("big5", "중국어 번체 (Big5)"),
    ("cp1252", "서유럽 (CP1252)"),
    ("cp437", "DOS (CP437)"),
];

pub fn display_name(encoding: &str) -> &str {
    DISPLAY_NAMES
        .iter()
        .find(|(id, _)| *id == encoding)
        .map(|(_, name)| *name)
        .unwrap_or(encoding)
}

/// 다중 바이트 인코딩의 바이트 범위와 변환표 묶음.
struct MbSpec {
    pairs: &'static [u64],
    singles: &'static [(u8, u32)],
    multi: &'static [(u32, &'static [u32])],
    leads: &'static [(u8, u8)],
    trails: &'static [(u8, u8)],
    gb18030: bool,
}

const CP949_SPEC: MbSpec = MbSpec {
    pairs: CP949_PAIRS,
    singles: CP949_SINGLES,
    multi: &[],
    leads: &[(0x81, 0xFE)],
    trails: &[(0x41, 0x7E), (0x80, 0xFE)],
    gb18030: false,
};

const CP932_SPEC: MbSpec = MbSpec {
    pairs: CP932_PAIRS,
    singles: CP932_SINGLES,
    multi: &[],
    leads: &[(0x81, 0x9F), (0xE0, 0xFC)],
    trails: &[(0x40, 0x7E), (0x80, 0xFC)],
    gb18030: false,
};

const GBK_SPEC: MbSpec = MbSpec {
    pairs: GBK_PAIRS,
    singles: GBK_SINGLES,
    multi: &[],
    leads: &[(0x81, 0xFE)],
    trails: &[(0x40, 0x7E), (0x80, 0xFE)],
    gb18030: true,
};

const BIG5_SPEC: MbSpec = MbSpec {
    pairs: BIG5_PAIRS,
    singles: BIG5_SINGLES,
    multi: BIG5_MULTI,
    leads: &[(0x81, 0xFE)],
    trails: &[(0x40, 0x7E), (0xA1, 0xFE)],
    gb18030: false,
};

fn in_ranges(byte: u8, ranges: &[(u8, u8)]) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&byte))
}

/// packed(u64) 표에서 (lead<<8|trail) 키의 코드 포인트를 찾는다.
fn lookup_pair(pairs: &[u64], key: u32) -> Option<u32> {
    pairs
        .binary_search_by_key(&((key as u64) << 21), |&packed| packed & !0x1F_FFFFu64)
        .ok()
        .map(|index| (pairs[index] & 0x1F_FFFF) as u32)
}

/// GB18030 네 바이트 선형 인덱스를 코드 포인트로 바꾼다.
fn gb18030_lookup(index: u32) -> Option<u32> {
    let slot = match GB18030_RANGES.binary_search_by_key(&index, |range| range.0) {
        Ok(found) => found,
        Err(0) => return None,
        Err(insert_at) => insert_at - 1,
    };
    let (start, first, len) = GB18030_RANGES[slot];
    if index < start + len {
        Some(first + (index - start))
    } else {
        None
    }
}

fn decode_multibyte(raw: &[u8], spec: &MbSpec) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let byte = raw[i];
        if byte < 0x80 {
            out.push(byte as char);
            i += 1;
            continue;
        }
        if let Ok(slot) = spec.singles.binary_search_by_key(&byte, |&(b, _)| b) {
            out.push(char::from_u32(spec.singles[slot].1)?);
            i += 1;
            continue;
        }
        if !in_ranges(byte, spec.leads) {
            return None;
        }
        if spec.gb18030 && i + 1 < raw.len() && (0x30..=0x39).contains(&raw[i + 1]) {
            if i + 3 >= raw.len()
                || !(0x81..=0xFE).contains(&raw[i + 2])
                || !(0x30..=0x39).contains(&raw[i + 3])
            {
                return None;
            }
            let index = (((byte as u32 - 0x81) * 10 + (raw[i + 1] as u32 - 0x30)) * 126
                + (raw[i + 2] as u32 - 0x81))
                * 10
                + (raw[i + 3] as u32 - 0x30);
            out.push(char::from_u32(gb18030_lookup(index)?)?);
            i += 4;
            continue;
        }
        let trail = *raw.get(i + 1)?;
        if !in_ranges(trail, spec.trails) {
            return None;
        }
        let key = ((byte as u32) << 8) | trail as u32;
        if let Ok(slot) = spec.multi.binary_search_by_key(&key, |&(k, _)| k) {
            for &cp in spec.multi[slot].1 {
                out.push(char::from_u32(cp)?);
            }
        } else {
            out.push(char::from_u32(lookup_pair(spec.pairs, key)?)?);
        }
        i += 2;
    }
    Some(out)
}

/// 엄격 디코딩. 해당 인코딩으로 풀리지 않는 바이트가 있으면 None.
pub fn decode_strict(raw: &[u8], encoding: &str) -> Option<String> {
    match encoding {
        "utf-8" | "utf8" => std::str::from_utf8(raw).ok().map(str::to_owned),
        "cp437" => Some(decode_cp437(raw)),
        "ascii" => raw
            .is_ascii()
            .then(|| String::from_utf8_lossy(raw).into_owned()),
        // WHATWG 의 EUC-KR 은 실제로는 CP949(UHC) 이고, Shift_JIS 는 CP932 를 포함한다.
        "cp949" | "euc-kr" | "uhc" => decode_multibyte(raw, &CP949_SPEC),
        "cp932" | "shift_jis" | "sjis" => decode_multibyte(raw, &CP932_SPEC),
        "gbk" | "gb2312" | "cp936" => decode_multibyte(raw, &GBK_SPEC),
        "big5" | "cp950" => decode_multibyte(raw, &BIG5_SPEC),
        "cp1252" | "latin-1" => Some(
            raw.iter()
                .map(|&b| char::from_u32(WINDOWS1252[b as usize]).unwrap_or('\u{FFFD}'))
                .collect(),
        ),
        _ => None,
    }
}

/// CP437 은 0x00~0xFF 전체가 문자에 1:1 대응하므로 실패하지 않는다.
pub fn decode_cp437(raw: &[u8]) -> String {
    raw.iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[(b - 0x80) as usize]
            }
        })
        .collect()
}

#[rustfmt::skip]
const CP437_HIGH: [char; 128] = [
    'Ç','ü','é','â','ä','à','å','ç','ê','ë','è','ï','î','ì','Ä','Å',
    'É','æ','Æ','ô','ö','ò','û','ù','ÿ','Ö','Ü','¢','£','¥','₧','ƒ',
    'á','í','ó','ú','ñ','Ñ','ª','º','¿','⌐','¬','½','¼','¡','«','»',
    '░','▒','▓','│','┤','╡','╢','╖','╕','╣','║','╗','╝','╜','╛','┐',
    '└','┴','┬','├','─','┼','╞','╟','╚','╔','╩','╦','╠','═','╬','╧',
    '╨','╤','╥','╙','╘','╒','╓','╫','╪','┘','┌','█','▄','▌','▐','▀',
    'α','ß','Γ','π','Σ','σ','µ','τ','Φ','Θ','Ω','δ','∞','φ','ε','∩',
    '≡','±','≥','≤','⌠','⌡','÷','≈','°','∙','·','√','ⁿ','²','■','\u{a0}',
];

/// 한글 / 한자 / 가나 영역.
const CJK_RANGES: &[(u32, u32)] = &[
    (0xAC00, 0xD7A3), // 한글 음절
    (0x1100, 0x11FF), // 한글 자모
    (0x3130, 0x318F), // 호환 자모
    (0x4E00, 0x9FFF), // 한중일 통합 한자
    (0x3040, 0x309F), // 히라가나
    (0x30A0, 0x30FF), // 가타카나
    (0xFF01, 0xFF60), // 전각
];

/// 잘못된 인코딩으로 풀었을 때 흔히 나오는 쓰레기 문자들.
const MOJIBAKE: &str =
    "ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ¿½¾¼±¶§¨©ª«¬®¯";

const FILENAME_PUNCT: &str = " ._-()[]{}#&+,'!~@$%^=;`";

fn is_cjk(ch: char) -> bool {
    let cp = ch as u32;
    CJK_RANGES.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// 사용자 영역(Private Use) 문자인지.
fn is_private_use(ch: char) -> bool {
    matches!(ch as u32, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD)
}

/// 유니코드 비문자로 취급되는 코드 포인트인지.
fn is_noncharacter(ch: char) -> bool {
    let cp = ch as u32;
    (0xFDD0..=0xFDEF).contains(&cp) || (cp & 0xFFFE) == 0xFFFE
}

/// 제어 문자(Cc)나 형식 문자(Cf)인지. 점수 계산용 근사 판정이다.
fn is_control_or_format(ch: char) -> bool {
    let cp = ch as u32;
    cp <= 0x1F
        || (0x7F..=0x9F).contains(&cp)
        || matches!(
            cp,
            0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF0..=0xFFFB
        )
}

/// 파일명에 나올 리 없는 제어문자. 탭과 줄바꿈은 아래에서 따로 감점된다.
fn is_bad_control(ch: char) -> bool {
    matches!(ch, '\x00'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f')
}

/// 디코딩 결과가 '진짜 파일명'처럼 보이는 정도를 점수로 환산한다.
pub fn score_decoded(text: &str) -> f64 {
    let mut count = 0usize;
    let mut score = 0.0;
    for ch in text.chars() {
        count += 1;
        score += if is_bad_control(ch) {
            -50.0
        } else if MOJIBAKE.contains(ch) {
            // 깨진 문자열의 전형적인 흔적
            -4.0
        } else if is_cjk(ch) {
            3.0
        } else if ch.is_alphanumeric() || FILENAME_PUNCT.contains(ch) {
            1.0
        } else if matches!(ch, '\\' | '/' | ':') {
            0.5
        } else if is_private_use(ch) || is_noncharacter(ch) {
            -20.0
        } else if is_control_or_format(ch) {
            -10.0
        } else {
            0.2
        };
    }
    if count == 0 {
        0.0
    } else {
        score / count as f64
    }
}

/// 원본 바이트를 가장 그럴듯한 인코딩으로 디코딩한다.
///
/// (디코딩된 문자열, 사용한 인코딩 이름) 을 돌려준다.
pub fn decode_best(raw: &[u8]) -> (String, &'static str) {
    if raw.is_empty() {
        return (String::new(), "utf-8");
    }
    // ASCII 뿐이면 어떤 인코딩이든 결과가 같다.
    if raw.is_ascii() {
        return (String::from_utf8_lossy(raw).into_owned(), "utf-8");
    }

    let mut best: Option<(String, &'static str, f64)> = None;
    for &enc in CANDIDATES {
        let Some(text) = decode_strict(raw, enc) else {
            continue;
        };
        let mut s = score_decoded(&text);
        // UTF-8 로 성공적으로 풀렸다면 우연일 확률이 매우 낮으므로 가산점
        if enc == "utf-8" {
            s += 1.5;
        }
        if best.as_ref().is_none_or(|(_, _, b)| s > *b) {
            best = Some((text, enc, s));
        }
    }
    match best {
        Some((text, enc, _)) => (text, enc),
        None => (decode_cp437(raw), "cp437"),
    }
}

/// 지정한 인코딩으로 풀고, 안 되면 가장 그럴듯한 것으로 푼다.
pub fn decode_with(raw: &[u8], encoding: &str) -> String {
    decode_strict(raw, encoding).unwrap_or_else(|| decode_best(raw).0)
}

/// 아카이브 전체 파일명을 한꺼번에 보고 인코딩 하나를 결정한다.
///
/// 파일별로 따로 판별하면 같은 아카이브 안에서 인코딩이 뒤섞일 수 있으므로
/// 전체 합산 점수로 하나를 고른다.
pub fn detect_archive_encoding<'a, I>(raw_names: I) -> &'static str
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let non_ascii: Vec<&[u8]> = raw_names.into_iter().filter(|r| !r.is_ascii()).collect();
    if non_ascii.is_empty() {
        return "utf-8";
    }

    let mut best: Option<(&'static str, f64)> = None;
    'candidates: for &enc in CANDIDATES {
        let mut total = 0.0;
        for raw in &non_ascii {
            match decode_strict(raw, enc) {
                Some(text) => total += score_decoded(&text),
                None => continue 'candidates,
            }
        }
        if enc == "utf-8" {
            total += 1.5 * non_ascii.len() as f64;
        }
        // 점수가 같으면 앞선(우선순위 높은) 후보를 남긴다.
        if best.is_none_or(|(_, b)| total > b) {
            best = Some((enc, total));
        }
    }
    best.map_or("cp437", |(enc, _)| enc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp949_names_are_detected() {
        // CP949 바이트를 그대로 적은 이름들이다.
        let names: Vec<Vec<u8>> = vec![
            vec![199, 209, 177, 219, 198, 196, 192, 207, 46, 116, 120, 116],
            vec![185, 174, 188, 173, 47, 186, 184, 176, 237, 188, 173, 46, 104, 119, 112],
        ];
        let enc = detect_archive_encoding(names.iter().map(Vec::as_slice));
        assert_eq!(enc, "cp949");
        assert_eq!(decode_with(&names[0], enc), "한글파일.txt");
    }

    #[test]
    fn utf8_wins_when_valid() {
        let raw = "보고서 2026.txt".as_bytes();
        assert_eq!(decode_best(raw), ("보고서 2026.txt".to_string(), "utf-8"));
    }

    #[test]
    fn ascii_is_utf8() {
        assert_eq!(detect_archive_encoding([b"readme.txt".as_slice()]), "utf-8");
    }

    #[test]
    fn cp437_roundtrip_high_bytes() {
        assert_eq!(decode_cp437(&[0x80, 0xE1, 0xFF]), "Çß\u{a0}");
    }
}
