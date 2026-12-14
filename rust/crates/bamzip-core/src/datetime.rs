//! 순수한 벽시계 날짜·시각(NaiveDateTime) 자체 구현.
//!
//! 아카이브 항목의 수정 시각을 담는 공용 타입이다. 에포크 이후의 초와
//! 나노초로 저장하고, 현지 시간 변환은 운영체제 C 라이브러리의
//! localtime/mktime으로 맡긴다.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// 벽시계 기준 날짜와 시각. 1970-01-01 00:00:00을 0초로 센다.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NaiveDateTime {
    secs: i64,
    nanos: u32,
}

/// 날짜·시각 파싱 실패.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError;

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("날짜·시각을 해석할 수 없습니다")
    }
}

impl std::error::Error for ParseError {}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

impl NaiveDateTime {
    /// 연·월·일·시·분·초·나노초로 만든다. 범위를 벗어나면 None이다.
    pub fn from_civil(
        year: i64,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) -> Option<Self> {
        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
            || nanos >= 1_000_000_000
        {
            return None;
        }
        let days = days_from_civil(year, month as i64, day as i64);
        Some(Self {
            secs: days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64,
            nanos,
        })
    }

    /// 에포크 기준 초와 나노초로 만든다(벽시계로 해석).
    pub fn from_naive_timestamp(secs: i64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// 벽시계 기준 에포크 초값이다.
    pub fn naive_timestamp(&self) -> i64 {
        self.secs
    }

    /// chrono 호환 이름이다. 벽시계 초값을 돌려준다.
    pub fn timestamp(&self) -> i64 {
        self.secs
    }

    /// 나노초 부분이다.
    pub fn timestamp_subsec_nanos(&self) -> u32 {
        self.nanos
    }

    fn parts(&self) -> (i64, u32, u32, u32, u32, u32) {
        let days = self.secs.div_euclid(86_400);
        let tod = self.secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        (
            year,
            month,
            day,
            (tod / 3600) as u32,
            ((tod % 3600) / 60) as u32,
            (tod % 60) as u32,
        )
    }

    pub fn year(&self) -> i32 {
        self.parts().0 as i32
    }
    pub fn month(&self) -> u32 {
        self.parts().1
    }
    pub fn day(&self) -> u32 {
        self.parts().2
    }
    pub fn hour(&self) -> u32 {
        self.parts().3
    }
    pub fn minute(&self) -> u32 {
        self.parts().4
    }
    pub fn second(&self) -> u32 {
        self.parts().5
    }

    /// 요일(일요일=0). 1970-01-01은 목요일이다.
    pub fn weekday_sun0(&self) -> usize {
        (self.secs.div_euclid(86_400) + 4).rem_euclid(7) as usize
    }

    /// 현재 현지 시각이다.
    pub fn now_local() -> Self {
        Self::from_system_time_local(SystemTime::now())
    }

    /// 시스템 시각을 현지 벽시계로 바꾼다.
    pub fn from_system_time_local(time: SystemTime) -> Self {
        let (secs, nanos) = split_epoch(time);
        Self::from_unix_local(secs, nanos).unwrap_or_else(|| Self { secs, nanos })
    }

    /// 에포크 초값을 현지 벽시계로 바꾼다. 변환할 수 없으면 None이다.
    pub fn from_unix_local(secs: i64, nanos: u32) -> Option<Self> {
        let fields = local_fields(secs)?;
        Self::from_civil(
            fields.year,
            fields.month,
            fields.day,
            fields.hour,
            fields.minute,
            fields.second,
            nanos,
        )
    }

    /// 벽시계를 에포크 초값으로 바꾼다(현지 시간 기준).
    /// 변환할 수 없으면 벽시계 초값을 그대로 돌려준다.
    pub fn to_unix_local(&self) -> i64 {
        let (year, month, day, hour, minute, second) = self.parts();
        mktime_local(year, month, day, hour, minute, second).unwrap_or(self.secs)
    }

    /// 포맷 문자열로 해석한다. `%Y %m %d %H %M %S`와 리터럴을 지원한다.
    pub fn parse_from_str(text: &str, fmt: &str) -> Result<Self, ParseError> {
        let bytes = text.as_bytes();
        let mut pos = 0usize;
        let mut year: Option<i64> = None;
        let mut month: Option<u32> = None;
        let mut day: Option<u32> = None;
        let mut hour = 0u32;
        let mut minute = 0u32;
        let mut second = 0u32;

        fn take_digits(bytes: &[u8], pos: &mut usize, max: usize) -> Result<u32, ParseError> {
            let start = *pos;
            let mut value: u32 = 0;
            while *pos < bytes.len() && bytes[*pos].is_ascii_digit() && *pos - start < max {
                value = value * 10 + (bytes[*pos] - b'0') as u32;
                *pos += 1;
            }
            if *pos == start {
                return Err(ParseError);
            }
            Ok(value)
        }

        let fmt_chars: Vec<char> = fmt.chars().collect();
        let mut fi = 0usize;
        while fi < fmt_chars.len() {
            let fc = fmt_chars[fi];
            fi += 1;
            if fc != '%' {
                if pos >= bytes.len() || bytes[pos] as char != fc {
                    return Err(ParseError);
                }
                pos += 1;
                continue;
            }
            let Some(&directive) = fmt_chars.get(fi) else {
                return Err(ParseError);
            };
            fi += 1;
            match directive {
                'Y' => year = Some(take_digits(bytes, &mut pos, 4)? as i64),
                'm' => month = Some(take_digits(bytes, &mut pos, 2)?),
                'd' => day = Some(take_digits(bytes, &mut pos, 2)?),
                'H' => hour = take_digits(bytes, &mut pos, 2)?,
                'M' => minute = take_digits(bytes, &mut pos, 2)?,
                'S' => second = take_digits(bytes, &mut pos, 2)?,
                _ => return Err(ParseError),
            }
        }
        if pos != bytes.len() {
            return Err(ParseError);
        }
        Self::from_civil(
            year.ok_or(ParseError)?,
            month.ok_or(ParseError)?,
            day.ok_or(ParseError)?,
            hour,
            minute,
            second,
            0,
        )
        .ok_or(ParseError)
    }

    /// chrono식 포맷 부분집합으로 출력한다.
    pub fn format(&self, fmt: &str) -> String {
        const MONTHS_SHORT: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        const MONTHS_LONG: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        const DAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const DAYS_LONG: [&str; 7] = [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ];
        let (year, month, day, hour, minute, second) = self.parts();
        let mut out = String::new();
        let mut chars = fmt.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch != '%' {
                out.push(ch);
                continue;
            }
            let Some(&directive) = chars.peek() else {
                out.push('%');
                break;
            };
            chars.next();
            match directive {
                'Y' => out.push_str(&format!("{year:04}")),
                'C' => out.push_str(&format!("{:02}", year.div_euclid(100))),
                'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
                'm' => out.push_str(&format!("{month:02}")),
                'd' => out.push_str(&format!("{day:02}")),
                'e' => out.push_str(&format!("{day:2}")),
                'H' => out.push_str(&format!("{hour:02}")),
                'I' => {
                    let h12 = match hour % 12 {
                        0 => 12,
                        other => other,
                    };
                    out.push_str(&format!("{h12:02}"));
                }
                'M' => out.push_str(&format!("{minute:02}")),
                'S' => out.push_str(&format!("{second:02}")),
                'p' => out.push_str(if hour < 12 { "AM" } else { "PM" }),
                'P' => out.push_str(if hour < 12 { "am" } else { "pm" }),
                'b' | 'h' => out.push_str(MONTHS_SHORT[(month - 1) as usize]),
                'B' => out.push_str(MONTHS_LONG[(month - 1) as usize]),
                'a' => out.push_str(DAYS_SHORT[self.weekday_sun0()]),
                'A' => out.push_str(DAYS_LONG[self.weekday_sun0()]),
                'F' => out.push_str(&format!("{year:04}-{month:02}-{day:02}")),
                'T' => out.push_str(&format!("{hour:02}:{minute:02}:{second:02}")),
                'R' => out.push_str(&format!("{hour:02}:{minute:02}")),
                '%' => out.push('%'),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        }
        out
    }

    fn write_common(&self, f: &mut fmt::Formatter<'_>, separator: char) -> fmt::Result {
        let (year, month, day, hour, minute, second) = self.parts();
        write!(
            f,
            "{year:04}-{month:02}-{day:02}{separator}{hour:02}:{minute:02}:{second:02}"
        )?;
        if self.nanos != 0 {
            if self.nanos % 1_000_000 == 0 {
                write!(f, ".{:03}", self.nanos / 1_000_000)?;
            } else if self.nanos % 1_000 == 0 {
                write!(f, ".{:06}", self.nanos / 1_000)?;
            } else {
                write!(f, ".{:09}", self.nanos)?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_common(f, ' ')
    }
}

impl fmt::Debug for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_common(f, 'T')
    }
}

fn split_epoch(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs() as i64;
            if d.subsec_nanos() == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

struct CivilFields {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

#[cfg(windows)]
fn local_fields(secs: i64) -> Option<CivilFields> {
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    unsafe extern "system" {
        fn FileTimeToLocalFileTime(input: *const FileTime, output: *mut FileTime) -> i32;
        fn FileTimeToSystemTime(input: *const FileTime, output: *mut SystemTime) -> i32;
    }

    let ticks = ((secs as i128 + 11_644_473_600) * 10_000_000).clamp(0, u64::MAX as i128) as u64;
    let utc = FileTime {
        low: ticks as u32,
        high: (ticks >> 32) as u32,
    };
    let mut local = FileTime { low: 0, high: 0 };
    let mut system = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    let ok = unsafe {
        FileTimeToLocalFileTime(&utc, &mut local) != 0
            && FileTimeToSystemTime(&local, &mut system) != 0
    };
    ok.then_some(CivilFields {
        year: system.year as i64,
        month: system.month as u32,
        day: system.day as u32,
        hour: system.hour as u32,
        minute: system.minute as u32,
        second: system.second as u32,
    })
}

#[cfg(all(unix, not(windows)))]
fn local_fields(secs: i64) -> Option<CivilFields> {
    unsafe extern "C" {
        fn localtime_r(time: *const i64, result: *mut u8) -> *mut u8;
    }
    let mut buf = [0u8; 64];
    let ok = unsafe { !localtime_r(&secs, buf.as_mut_ptr()).is_null() };
    if !ok {
        return None;
    }
    Some(read_fields(&buf))
}

#[cfg(not(any(windows, unix)))]
fn local_fields(_secs: i64) -> Option<CivilFields> {
    None
}

fn read_fields(buf: &[u8]) -> CivilFields {
    let field = |index: usize| -> i32 {
        let at = index * 4;
        i32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
    };
    CivilFields {
        year: field(5) as i64 + 1900,
        month: (field(4) + 1) as u32,
        day: field(3) as u32,
        hour: field(2) as u32,
        minute: field(1) as u32,
        second: field(0) as u32,
    }
}

#[cfg(windows)]
fn mktime_local(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<i64> {
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    unsafe extern "system" {
        fn SystemTimeToFileTime(input: *const SystemTime, output: *mut FileTime) -> i32;
        fn LocalFileTimeToFileTime(input: *const FileTime, output: *mut FileTime) -> i32;
    }

    let system = SystemTime {
        year: year as u16,
        month: month as u16,
        day_of_week: 0,
        day: day as u16,
        hour: hour as u16,
        minute: minute as u16,
        second: second as u16,
        milliseconds: 0,
    };
    let mut local = FileTime { low: 0, high: 0 };
    let mut utc = FileTime { low: 0, high: 0 };
    let ok = unsafe {
        SystemTimeToFileTime(&system, &mut local) != 0
            && LocalFileTimeToFileTime(&local, &mut utc) != 0
    };
    if !ok {
        return None;
    }
    let ticks = (utc.high as u64) << 32 | utc.low as u64;
    Some((ticks / 10_000_000) as i64 - 11_644_473_600)
}

#[cfg(all(unix, not(windows)))]
fn mktime_local(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<i64> {
    unsafe extern "C" {
        fn mktime(tm: *mut u8) -> i64;
    }
    let mut buf = [0u8; 64];
    write_fields(
        &mut buf, year, month, day, hour, minute, second,
    );
    let value = unsafe { mktime(buf.as_mut_ptr()) };
    (value != -1).then_some(value)
}

#[cfg(not(any(windows, unix)))]
fn mktime_local(
    _year: i64,
    _month: u32,
    _day: u32,
    _hour: u32,
    _minute: u32,
    _second: u32,
) -> Option<i64> {
    None
}

fn write_fields(
    buf: &mut [u8],
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) {
    let fields: [i32; 9] = [
        second as i32,
        minute as i32,
        hour as i32,
        day as i32,
        month as i32 - 1,
        (year - 1900) as i32,
        0,
        0,
        -1,
    ];
    for (index, value) in fields.iter().enumerate() {
        let at = index * 4;
        buf[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        let dt = NaiveDateTime::from_civil(2026, 3, 1, 12, 34, 56, 0).unwrap();
        assert_eq!(dt.to_string(), "2026-03-01 12:34:56");
        assert_eq!(dt.format("%Y-%m-%d %H:%M"), "2026-03-01 12:34");
        assert_eq!(dt.year(), 2026);
        assert_eq!(dt.month(), 3);
        assert_eq!(dt.day(), 1);
        let parsed = NaiveDateTime::parse_from_str("2026-03-01 12:34:56", "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(parsed, dt);
        let parsed_short = NaiveDateTime::parse_from_str("2026-03-01 12:34", "%Y-%m-%d %H:%M").unwrap();
        assert_eq!(parsed_short.second(), 0);
    }

    #[test]
    fn invalid_dates_rejected() {
        assert!(NaiveDateTime::from_civil(2026, 2, 30, 0, 0, 0, 0).is_none());
        assert!(NaiveDateTime::from_civil(2024, 2, 29, 0, 0, 0, 0).is_some());
        assert!(NaiveDateTime::from_civil(2023, 2, 29, 0, 0, 0, 0).is_none());
        assert!(NaiveDateTime::parse_from_str("2026-13-01 00:00:00", "%Y-%m-%d %H:%M:%S").is_err());
    }

    #[test]
    fn epoch_parts() {
        let epoch = NaiveDateTime::from_naive_timestamp(0, 0);
        assert_eq!(epoch.to_string(), "1970-01-01 00:00:00");
        assert_eq!(epoch.weekday_sun0(), 4); // 목요일
    }
}
