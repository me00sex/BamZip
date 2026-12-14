// UDIF(DMG) 디스크 이미지의 해독과 생성을 담당하는 백엔드

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{collect_inputs, ensure_parent, safe_join};

const SECTOR: u64 = 512;
const RUN_ZERO: u32 = 0x0000_0000;
const RUN_RAW: u32 = 0x0000_0001;
const RUN_IGNORE: u32 = 0x0000_0002;
const RUN_ADC: u32 = 0x8000_0004;
const RUN_ZLIB: u32 = 0x8000_0005;
const RUN_BZIP2: u32 = 0x8000_0006;
const RUN_LZFSE: u32 = 0x8000_0007;
const RUN_LZMA: u32 = 0x8000_0008;
const RUN_COMMENT: u32 = 0x7FFF_FFFE;
const RUN_TERMINATOR: u32 = 0xFFFF_FFFF;

/// 큰 숫자 경계에서 베어 읽는 헬퍼이다.
fn be32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be64(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    let hi = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
    let lo = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as u64;
    Some((hi << 32) | lo)
}

/// 표준 알파벳 base64를 푼다. 공백은 무시한다.
fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4 + 4);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for &byte in text {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            break;
        }
        let v = value(byte)?;
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

/// 표준 알파벳 base64로 인코딩한다.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

/// XML 엔터티를 문자 그대로 되돌린다.
fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            break;
        };
        let entity = &tail[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let parsed = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                match parsed.and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => out.push_str(&tail[..=end]),
                }
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// plist XML에서 blkx 항목의 데이터와 이름을 뽑는다.
fn extract_blkx_tables(xml: &str) -> Vec<(String, Vec<u8>)> {
    let mut result = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find("<key>blkx</key>") {
        let after_key = search_from + rel + "<key>blkx</key>".len();
        let Some(array_rel) = xml[after_key..].find("<array>") else { break };
        let array_start = after_key + array_rel + "<array>".len();
        let Some(array_end_rel) = xml[array_start..].find("</array>") else { break };
        let section = &xml[array_start..array_start + array_end_rel];
        let mut dict_from = 0usize;
        while let Some(drel) = section[dict_from..].find("<dict>") {
            let dict_start = dict_from + drel + "<dict>".len();
            let Some(dend_rel) = section[dict_start..].find("</dict>") else { break };
            let dict = &section[dict_start..dict_start + dend_rel];
            dict_from = dict_start + dend_rel + "</dict>".len();
            let mut name = String::new();
            let mut data: Option<Vec<u8>> = None;
            for key in ["Data", "CFName", "Name"] {
                let needle = format!("<key>{key}</key>");
                let Some(kpos) = dict.find(&needle) else { continue };
                let after = &dict[kpos + needle.len()..];
                if key == "Data" {
                    if let Some(s) = after.find("<data>") {
                        if let Some(e) = after[s..].find("</data>") {
                            let encoded = &after[s + 6..s + e];
                            data = base64_decode(encoded.as_bytes());
                        }
                    }
                } else if let Some(s) = after.find("<string>") {
                    if let Some(e) = after[s..].find("</string>") {
                        name = xml_unescape(&after[s + 8..s + e]);
                    }
                }
            }
            if let Some(blob) = data {
                if blob.len() >= 204 {
                    result.push((name, blob));
                }
            }
        }
        search_from = array_start + array_end_rel + "</array>".len();
    }
    result
}

/// mish 블록 표 안의 압축 구간 하나이다.
#[derive(Debug, Clone)]
struct Run {
    ty: u32,
    sector_start: u64,
    sector_count: u64,
    comp_offset: u64,
    comp_len: u64,
}

/// mish 블록 표 하나가 가리키는 파티션이다.
#[derive(Debug, Clone)]
struct Partition {
    first_sector: u64,
    sector_count: u64,
    data_start: u64,
    runs: Vec<Run>,
}

/// koly 트레일러와 plist를 읽어 모든 파티션을 돌려준다.
fn parse_partitions(data: &[u8]) -> Result<Vec<Partition>> {
    if data.len() < 512 {
        return Err(Error::InvalidArchive("dmg: koly 트레일러가 없다".into()));
    }
    let koly = &data[data.len() - 512..];
    if &koly[0..4] != b"koly" {
        return Err(Error::InvalidArchive("dmg: koly 서명이 없다".into()));
    }
    let version = be32(koly, 4).unwrap_or(0);
    if !(1..=4).contains(&version) {
        return Err(Error::InvalidArchive(format!("dmg: 지원하지 않는 koly 버전 {version}")));
    }
    let header_size = be32(koly, 8).unwrap_or(0);
    if header_size != 512 {
        return Err(Error::InvalidArchive("dmg: koly 헤더 크기가 512가 아니다".into()));
    }
    let segment_count = be32(koly, 60).unwrap_or(0);
    if segment_count > 1 {
        return Err(Error::InvalidArchive("dmg: 분절된 이미지는 지원하지 않는다".into()));
    }
    let xml_offset = be64(koly, 216).unwrap_or(0) as usize;
    let xml_len = be64(koly, 224).unwrap_or(0) as usize;
    if xml_len == 0 || xml_offset.checked_add(xml_len).is_none_or(|e| e > data.len()) {
        return Err(Error::InvalidArchive("dmg: XML plist 범위가 잘못됐다".into()));
    }
    let xml = String::from_utf8_lossy(&data[xml_offset..xml_offset + xml_len]).into_owned();
    let tables = extract_blkx_tables(&xml);
    if tables.is_empty() {
        return Err(Error::InvalidArchive("dmg: blkx 블록 표가 없다".into()));
    }
    let mut partitions = Vec::new();
    for (_name, blob) in tables {
        partitions.push(parse_mish(&blob)?);
    }
    Ok(partitions)
}

/// mish 이진 표를 파티션으로 바꾼다.
fn parse_mish(blob: &[u8]) -> Result<Partition> {
    if blob.len() < 204 || &blob[0..4] != b"mish" {
        return Err(Error::InvalidArchive("dmg: mish 서명이 없다".into()));
    }
    let first_sector = be64(blob, 8).unwrap_or(0);
    let sector_count = be64(blob, 16).unwrap_or(0);
    let data_start = be64(blob, 24).unwrap_or(0);
    let run_count = be32(blob, 200).unwrap_or(0) as usize;
    if run_count > 1_000_000 || 204 + run_count * 40 > blob.len() {
        return Err(Error::InvalidArchive("dmg: mish 구간 수가 잘못됐다".into()));
    }
    let mut runs = Vec::new();
    for i in 0..run_count {
        let off = 204 + i * 40;
        let run = Run {
            ty: be32(blob, off).unwrap_or(RUN_TERMINATOR),
            sector_start: be64(blob, off + 8).unwrap_or(0),
            sector_count: be64(blob, off + 16).unwrap_or(0),
            comp_offset: be64(blob, off + 24).unwrap_or(0),
            comp_len: be64(blob, off + 32).unwrap_or(0),
        };
        if run.ty == RUN_TERMINATOR {
            break;
        }
        if run.ty == RUN_COMMENT {
            continue;
        }
        runs.push(run);
    }
    Ok(Partition { first_sector, sector_count, data_start, runs })
}

/// 전체 가상 디스크의 섹터 수를 구한다.
fn total_sectors(partitions: &[Partition]) -> u64 {
    partitions.iter().map(|p| p.first_sector + p.sector_count).max().unwrap_or(0)
}

/// 구간 하나를 해제한다. ADC와 LZFSE와 LZMA 구간은 명시 오류를 낸다.
fn decode_run(data: &[u8], partition: &Partition, run: &Run) -> Result<Vec<u8>> {
    let want = (run.sector_count * SECTOR) as usize;
    match run.ty {
        RUN_ZERO | RUN_IGNORE => Ok(vec![0u8; want]),
        RUN_RAW => {
            let pos = (partition.data_start + run.comp_offset) as usize;
            let end = pos + run.comp_len as usize;
            if end > data.len() {
                return Err(Error::InvalidArchive("dmg: 원본 구간 범위가 잘못됐다".into()));
            }
            let mut out = data[pos..end].to_vec();
            out.resize(want, 0);
            out.truncate(want);
            Ok(out)
        }
        RUN_ZLIB => {
            let slice = run_slice(data, partition, run)?;
            let mut decoder = bamarc_codec::zlib::ZlibDecoder::new(std::io::Cursor::new(slice));
            let mut out = Vec::new();
            decoder.by_ref().take((want as u64).saturating_add(1)).read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("dmg zlib 해제 실패: {e}")))?;
            out.truncate(want);
            Ok(out)
        }
        RUN_BZIP2 => {
            let slice = run_slice(data, partition, run)?;
            let mut decoder = bamarc_codec::bzip2::BzDecoder::new(std::io::Cursor::new(slice));
            let mut out = Vec::new();
            decoder.by_ref().take((want as u64).saturating_add(1)).read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("dmg bzip2 해제 실패: {e}")))?;
            out.truncate(want);
            Ok(out)
        }
        RUN_ADC => adc_decompress(run_slice(data, partition, run)?, want),
        RUN_LZFSE => {
            let slice = run_slice(data, partition, run)?;
            let mut out = lzfse_decompress(slice, want)?;
            out.resize(want, 0);
            out.truncate(want);
            Ok(out)
        }
        RUN_LZMA => {
            // ULMO 구간은 XZ 스트림이다.
            let slice = run_slice(data, partition, run)?;
            let mut decoder = bamarc_codec::xz::XzDecoder::new(std::io::Cursor::new(slice));
            let mut out = Vec::new();
            decoder.by_ref().take((want as u64).saturating_add(1)).read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("dmg xz 해제 실패: {e}")))?;
            out.truncate(want);
            Ok(out)
        }
        other => Err(Error::UnsupportedMethod(format!("dmg: 알 수 없는 구간 형식 0x{other:08X}"))),
    }
}

/// ADC 구간을 해제한다. 거리값은 1을 더해 실제 거리로 쓴다.
fn adc_decompress(input: &[u8], want: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut ip = 0usize;
    let invalid = || Error::InvalidArchive("dmg: ADC 스트림이 깨졌다".to_string());
    while out.len() < want {
        let control = *input.get(ip).ok_or_else(invalid)?;
        ip += 1;
        if control & 0x80 != 0 {
            let len = (control - 0x80 + 1) as usize;
            if ip + len > input.len() || out.len() + len > want {
                return Err(invalid());
            }
            out.extend_from_slice(&input[ip..ip + len]);
            ip += len;
            continue;
        }
        let b1 = *input.get(ip).ok_or_else(invalid)? as usize;
        ip += 1;
        let (len, dist) = if control & 0x40 != 0 {
            let b2 = *input.get(ip).ok_or_else(invalid)? as usize;
            ip += 1;
            ((control - 0x40 + 4) as usize, (b1 << 8) + b2 + 1)
        } else {
            (((control >> 2) as usize) + 3, (((control & 3) as usize) << 8) + b1 + 1)
        };
        if dist == 0 || dist > out.len() || out.len() + len > want {
            return Err(invalid());
        }
        let start = out.len() - dist;
        for i in 0..len {
            let byte = out[start + i];
            out.push(byte);
        }
    }
    Ok(out)
}

/// LZFSE 역방향 FSE 비트 리더이다. 앞쪽에 0 패딩 4바이트를 둔 슬라이스에서 뒤로 읽는다.
struct FseRev {
    data: Vec<u8>,
    pos: usize,
    accum: u32,
    num_bits: u32,
}

impl FseRev {
    fn new(payload: &[u8], unused_bits: i32) -> Option<Self> {
        let mut data = vec![0u8; 4];
        data.extend_from_slice(payload);
        let mut pos = data.len() - 4;
        let mut accum = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let num_bits: u32;
        if unused_bits != 0 {
            num_bits = (unused_bits + 32) as u32;
            if num_bits > 32 || (accum >> num_bits) != 0 {
                return None;
            }
        } else {
            pos += 1;
            accum >>= 8;
            num_bits = 24;
        }
        Some(Self { data, pos, accum, num_bits })
    }

    fn flush(&mut self) -> Option<()> {
        let nbits = (31u32.wrapping_sub(self.num_bits)) & !7u32;
        if nbits > 0 {
            let bytes = (nbits / 8) as usize;
            if self.pos < bytes {
                return None;
            }
            self.pos -= bytes;
            let v = u32::from_le_bytes([self.data[self.pos], self.data[self.pos + 1], self.data[self.pos + 2], self.data[self.pos + 3]]);
            let mask = if nbits >= 32 { u32::MAX } else { (1u32 << nbits) - 1 };
            self.accum = (self.accum << nbits) | (v & mask);
            self.num_bits += nbits;
        }
        Some(())
    }

    fn pull(&mut self, count: u32) -> u32 {
        self.num_bits -= count;
        let v = self.accum >> self.num_bits;
        let mask = if self.num_bits >= 32 { u32::MAX } else if self.num_bits == 0 { 0 } else { (1u32 << self.num_bits) - 1 };
        self.accum &= mask;
        v
    }
}

/// FSE 표를 만들 때 쓰는 비트 수 계산이다.
fn count_zero_bits(mut val: u32, mut mask: u32) -> u32 {
    let mut i = 0u32;
    loop {
        if val & mask != 0 {
            return i;
        }
        i += 1;
        mask >>= 1;
    }
}

/// 리터럴 FSE 표를 만든다. 항목은 상위 16비트 델타, 가운데 기호, 아래쪽 가져올 비트 수이다.
fn init_lit_table(freqs: &[u16]) -> Vec<u32> {
    let mut table = vec![0u32; 1024];
    let mut idx = 0usize;
    for (symbol, &freq) in freqs.iter().enumerate() {
        let f = freq as u32;
        if f == 0 {
            continue;
        }
        let k = count_zero_bits(f, 1024);
        let j0 = ((1024 * 2) >> k) - f;
        let mut e = ((symbol as u32) << 8) + k;
        let kk = k + 16;
        let mut d = e.wrapping_add(f << kk).wrapping_sub(1024 << 16);
        let mut step = 1u32 << kk;
        let mut j = 0u32;
        loop {
            table[idx] = d;
            idx += 1;
            d = d.wrapping_add(step);
            j += 1;
            if j >= j0 {
                break;
            }
        }
        e = e.wrapping_sub(1);
        step >>= 1;
        for _ in j0..f {
            table[idx] = e;
            idx += 1;
            e = e.wrapping_add(step);
        }
    }
    table
}

/// L/M/D 값 디코더 항목이다.
#[derive(Clone, Copy)]
struct ExtraEntry {
    total_bits: u8,
    extra_bits: u8,
    delta: u16,
    vbase: u32,
}

/// L/M/D FSE 표를 만든다.
fn init_extra_table(num_states: usize, freqs: &[u16], vbits: &[u8]) -> Vec<ExtraEntry> {
    let mut table = Vec::with_capacity(num_states);
    let mut vbase: u32 = 0;
    for (i, &freq) in freqs.iter().enumerate() {
        let mut f = freq as u32;
        let extra_bits = vbits[i] as u32;
        if f != 0 {
            let k = count_zero_bits(f, num_states as u32);
            let j0 = ((2 * num_states as u32) >> k) - f;
            let mut j = 0u32;
            loop {
                table.push(ExtraEntry {
                    total_bits: (k + extra_bits) as u8,
                    extra_bits: extra_bits as u8,
                    delta: (((f + j) << k) - num_states as u32) as u16,
                    vbase,
                });
                j += 1;
                if j >= j0 {
                    break;
                }
            }
            f -= j0;
            let k = k - 1;
            for j in 0..f {
                table.push(ExtraEntry {
                    total_bits: (k + extra_bits) as u8,
                    extra_bits: extra_bits as u8,
                    delta: ((j << k) as u32) as u16,
                    vbase,
                });
            }
        }
        vbase += 1u32 << extra_bits;
    }
    table
}

const LZFSE_L_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const LZFSE_M_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const LZFSE_D_EXTRA: [u8; 64] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
    4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
    12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];

/// FSE 값 하나를 풀고 다음 상태를 정한다.
fn fse_decode_extra(state: &mut u32, table: &[ExtraEntry], stream: &mut FseRev) -> u32 {
    let entry = table[*state as usize];
    let v = stream.pull(entry.total_bits as u32);
    *state = entry.delta as u32 + (v >> entry.extra_bits);
    entry.vbase + (v & ((1u32 << entry.extra_bits) - 1))
}

/// LZFSE v2 압축 블록 하나를 푼다. 반환값은 소비한 바이트 수이다.
fn decode_lzfse_block(input: &[u8], out: &mut Vec<u8>, unpack_want: usize) -> Result<usize> {
    let invalid = || Error::InvalidArchive("lzfse: 블록이 깨졌다".to_string());
    if input.len() < 24 {
        return Err(invalid());
    }
    let v0 = u64::from_le_bytes(input[0..8].try_into().unwrap());
    let num_literals = ((v0 >> 0) & 0xF_FFFF) as usize;
    let lit_payload_size = ((v0 >> 20) & 0xF_FFFF) as usize;
    let num_matches = ((v0 >> 40) & 0xF_FFFF) as usize;
    let literal_bits = (((v0 >> 60) & 0xF) as i32) - 7;
    let v1 = u64::from_le_bytes(input[8..16].try_into().unwrap());
    let mut lit_states = [0u32; 4];
    for i in 0..4 {
        lit_states[i] = ((v1 >> (10 * i)) & 0x3FF) as u32;
    }
    let lmd_payload_size = ((v1 >> 40) & 0xF_FFFF) as usize;
    let lmd_bits = (((v1 >> 60) & 0xF) as i32) - 7;
    let v2 = u32::from_le_bytes(input[20..24].try_into().unwrap());
    let mut l_state = (v2 & 0x3FF) as u32;
    let mut m_state = ((v2 >> 10) & 0x3FF) as u32;
    let mut d_state = ((v2 >> 20) & 0xFFF) as u32;
    let header_size = u32::from_le_bytes(input[16..20].try_into().unwrap()) as usize;
    if header_size <= 32 || literal_bits > 0 || lmd_bits > 0 {
        return Err(invalid());
    }
    let mut freq_bytes = header_size - 32;
    let mut ip = 24usize;
    // 빈도 표를 비트 단위로 읽는다.
    let mut freqs = [0u16; 360];
    {
        const NUM_BITS_TABLE: [u8; 32] = [
            2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
            2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
        ];
        const VALUE_TABLE: [u8; 32] = [
            0, 2, 1, 4, 0, 3, 1, 8, 0, 2, 1, 5, 0, 3, 1, 24,
            0, 2, 1, 6, 0, 3, 1, 8, 0, 2, 1, 7, 0, 3, 1, 24,
        ];
        let mut accum: u32 = 0;
        let mut num_bits: u32 = 0;
        for slot in freqs.iter_mut() {
            while num_bits <= 14 && freq_bytes > 0 {
                let byte = *input.get(ip).ok_or_else(invalid)?;
                ip += 1;
                accum |= (byte as u32) << num_bits;
                num_bits += 8;
                freq_bytes -= 1;
            }
            let b = (accum & 31) as usize;
            let n = NUM_BITS_TABLE[b] as u32;
            if num_bits < n {
                return Err(invalid());
            }
            num_bits -= n;
            let mut f = VALUE_TABLE[b] as u32;
            if n >= 8 {
                f += (accum >> 4) & (0x3FF >> (14 - n));
            }
            accum >>= n;
            *slot = f as u16;
        }
        if num_bits >= 8 || freq_bytes != 0 {
            return Err(invalid());
        }
    }
    if num_literals > 40_000 || num_literals & 3 != 0 || num_matches > 10_000
        || lit_states.iter().any(|s| *s >= 1024)
        || l_state >= 64 || m_state >= 64 || d_state >= 256 {
        return Err(invalid());
    }
    let sum = |freqs: &[u16]| freqs.iter().map(|f| *f as u32).sum::<u32>();
    if sum(&freqs[0..20]) != 64 || sum(&freqs[20..40]) != 64
        || sum(&freqs[40..104]) != 256 || sum(&freqs[104..360]) != 1024 {
        return Err(invalid());
    }
    // 리터럴을 푼다.
    let lit_payload = input.get(ip..ip + lit_payload_size).ok_or_else(invalid)?;
    ip += lit_payload_size;
    let lit_table = init_lit_table(&freqs[104..360]);
    let mut literals = vec![0u8; num_literals];
    {
        let mut stream = FseRev::new(lit_payload, literal_bits).ok_or_else(invalid)?;
        let mut states = lit_states;
        let mut idx = 0usize;
        while idx < num_literals {
            stream.flush().ok_or_else(invalid)?;
            for slot in 0..2 {
                let e = lit_table[states[slot] as usize];
                states[slot] = (e >> 16) + stream.pull(e & 0xFF);
                literals[idx + slot] = (e >> 8) as u8;
            }
            stream.flush().ok_or_else(invalid)?;
            for slot in 2..4 {
                let e = lit_table[states[slot] as usize];
                states[slot] = (e >> 16) + stream.pull(e & 0xFF);
                literals[idx + slot] = (e >> 8) as u8;
            }
            idx += 4;
        }
    }
    // LMD를 풀어 복사한다.
    let lmd_payload = input.get(ip..ip + lmd_payload_size).ok_or_else(invalid)?;
    ip += lmd_payload_size;
    let l_table = init_extra_table(64, &freqs[0..20], &LZFSE_L_EXTRA);
    let m_table = init_extra_table(64, &freqs[20..40], &LZFSE_M_EXTRA);
    let d_table = init_extra_table(256, &freqs[40..104], &LZFSE_D_EXTRA);
    let mut stream = FseRev::new(lmd_payload, lmd_bits).ok_or_else(invalid)?;
    let mut lit_pos = 0usize;
    let mut distance: u32 = 0;
    let produced_start = out.len();
    for _ in 0..num_matches {
        stream.flush().ok_or_else(invalid)?;
        let lit_len = fse_decode_extra(&mut l_state, &l_table, &mut stream) as usize;
        stream.flush().ok_or_else(invalid)?;
        let match_len = fse_decode_extra(&mut m_state, &m_table, &mut stream) as usize;
        stream.flush().ok_or_else(invalid)?;
        let new_distance = fse_decode_extra(&mut d_state, &d_table, &mut stream);
        if new_distance != 0 {
            distance = new_distance;
        }
        if lit_len > 0 {
            if lit_len > literals.len() - lit_pos {
                return Err(invalid());
            }
            out.extend_from_slice(&literals[lit_pos..lit_pos + lit_len]);
            lit_pos += lit_len;
        }
        if match_len > 0 {
            if distance == 0 || distance as usize > out.len() {
                return Err(invalid());
            }
            let start = out.len() - distance as usize;
            for i in 0..match_len {
                let byte = out[start + i];
                out.push(byte);
            }
        }
    }
    // 남은 리터럴은 출력에 포함되지 않는다.
    let _ = lit_pos;
    if out.len() - produced_start != unpack_want {
        return Err(invalid());
    }
    Ok(ip)
}

/// LZVN 블록 하나를 푼다.
fn decode_lzvn(input: &[u8], out: &mut Vec<u8>, unpack_want: usize) -> Result<()> {
    let invalid = || Error::InvalidArchive("lzvn: 블록이 깨졌다".to_string());
    let mut ip = 0usize;
    let mut distance: u32 = 0;
    let produced_start = out.len();
    'outer: loop {
        let b = *input.get(ip).ok_or_else(invalid)?;
        ip += 1;
        let (mut lit_len, mut match_len);
        if b >= 0xE0 {
            match_len = (b & 0xF) as u32;
            if match_len == 0 {
                let b1 = *input.get(ip).ok_or_else(invalid)?;
                ip += 1;
                match_len = b1 as u32 + 16;
            }
            lit_len = 0;
            if b & 0x10 == 0 {
                lit_len = match_len;
                match_len = 0;
            }
        } else if b & 0xF0 == 0x70 || b & 0xF0 == 0xD0 {
            return Err(invalid());
        } else {
            if b & 0xE0 == 0xA0 {
                let b1 = *input.get(ip).ok_or_else(invalid)?;
                let b2 = *input.get(ip + 1).ok_or_else(invalid)?;
                ip += 2;
                lit_len = ((b >> 3) & 3) as u32;
                match_len = (((b & 7) as u32) << 2) + (b1 & 3) as u32;
                distance = ((b1 >> 2) as u32) + ((b2 as u32) << 6);
            } else {
                lit_len = (b >> 6) as u32;
                match_len = ((b >> 3) & 7) as u32;
                if b & 0x7 == 6 {
                    if lit_len == 0 {
                        if match_len == 0 {
                            break 'outer;
                        }
                        if match_len <= 2 {
                            continue 'outer;
                        }
                        return Err(invalid());
                    }
                } else {
                    let b1 = *input.get(ip).ok_or_else(invalid)?;
                    ip += 1;
                    let mut d = (b & 7) as u32;
                    if d == 7 {
                        let b2 = *input.get(ip).ok_or_else(invalid)?;
                        ip += 1;
                        d = b2 as u32;
                    }
                    distance = (d << 8) + b1 as u32;
                }
            }
            match_len += 3;
        }
        for _ in 0..lit_len {
            let byte = *input.get(ip).ok_or_else(invalid)?;
            ip += 1;
            out.push(byte);
        }
        if match_len != 0 {
            if distance == 0 || distance as usize > out.len() {
                return Err(invalid());
            }
            let start = out.len() - distance as usize;
            for i in 0..match_len as usize {
                let byte = out[start + i];
                out.push(byte);
            }
        }
    }
    if out.len() - produced_start != unpack_want {
            return Err(invalid());
    }
    // LZVN 인코더가 남기는 0 바이트 일곱 개를 확인한다.
    if ip + 7 > input.len() || input[ip..ip + 7].iter().any(|b| *b != 0) {
        return Err(invalid());
    }
    Ok(())
}

/// LZFSE 흐름 전체를 푼다.
fn lzfse_decompress(input: &[u8], want: usize) -> Result<Vec<u8>> {
    let invalid = || Error::InvalidArchive("lzfse: 스트림이 깨졌다".to_string());
    let mut out: Vec<u8> = Vec::new();
    let mut ip = 0usize;
    loop {
        if ip + 4 > input.len() {
            return Err(invalid());
        }
        let magic = u32::from_le_bytes(input[ip..ip + 4].try_into().unwrap());
        ip += 4;
        if magic & 0xFF_FFFF != 0x7876_62 {
            return Err(invalid());
        }
        let kind = (magic >> 24) as u8;
        if kind == b'$' {
            break;
        }
        if ip + 4 > input.len() {
            return Err(invalid());
        }
        let unpack_size = u32::from_le_bytes(input[ip..ip + 4].try_into().unwrap()) as usize;
        ip += 4;
        match kind {
            b'2' => {
                let consumed = decode_lzfse_block(&input[ip..], &mut out, unpack_size)?;
                ip += consumed;
            }
            b'1' => return Err(Error::UnsupportedMethod("lzfse: 버전 1 블록은 지원하지 않는다".into())),
            b'n' => {
                if ip + 4 > input.len() {
                    return Err(invalid());
                }
                let pack_size = u32::from_le_bytes(input[ip..ip + 4].try_into().unwrap()) as usize;
                ip += 4;
                let sub = input.get(ip..ip + pack_size).ok_or_else(invalid)?;
                decode_lzvn(sub, &mut out, unpack_size)?;
                ip += pack_size;
            }
            b'-' => {
                let sub = input.get(ip..ip + unpack_size).ok_or_else(invalid)?;
                out.extend_from_slice(sub);
                ip += unpack_size;
            }
            other => {
                return Err(Error::UnsupportedMethod(format!("lzfse: 알 수 없는 블록 형식 {}", other as char)));
            }
        }
        if out.len() >= want {
            break;
        }
    }
    Ok(out)
}
/// 구간 데이터 슬라이스를 꺼낸다.
fn run_slice<'a>(data: &'a [u8], partition: &Partition, run: &Run) -> Result<&'a [u8]> {
    let pos = (partition.data_start + run.comp_offset) as usize;
    let end = pos.checked_add(run.comp_len as usize)
        .filter(|e| *e <= data.len())
        .ok_or_else(|| Error::InvalidArchive("dmg: 압축 구간 범위가 잘못됐다".to_string()))?;
    Ok(&data[pos..end])
}

/// 출력 이미지 파일 이름을 만든다.
fn image_name(archive: &Path) -> String {
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let cleaned: String = stem.chars().map(|c| {
        if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c }
    }).collect();
    let base = if cleaned.is_empty() { "disk".to_string() } else { cleaned };
    format!("{base}.img")
}

/// DMG 백엔드이다.
pub struct DmgBackend;

impl ArchiveBackend for DmgBackend {
    fn id(&self) -> &'static str {
        "dmg"
    }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        // 입력 파일 내용을 섹터 단위 이미지로 이어 붙인다.
        let mut image = Vec::new();
        for (source, _name) in collect_inputs(inputs)? {
            options.check_cancel()?;
            let mut file = File::open(&source)?;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 { break; }
                image.extend_from_slice(&buf[..n]);
                if image.len() as u64 > options.limits.max_uncompressed {
                    return Err(Error::LimitExceeded("dmg: 원본 이미지가 너무 크다".into()));
                }
            }
        }
        let total_sectors = (image.len() as u64).div_ceil(SECTOR);
        image.resize((total_sectors * SECTOR) as usize, 0);

        // 섹터 묶음을 zlib로 압축하고 이득이 없으면 원본으로 둔다.
        let chunk_sectors = 512u64;
        let mut fork: Vec<u8> = Vec::new();
        let mut runs: Vec<Run> = Vec::new();
        let mut sector = 0u64;
        while sector < total_sectors {
            options.check_cancel()?;
            let count = chunk_sectors.min(total_sectors - sector);
            let start = (sector * SECTOR) as usize;
            let chunk = &image[start..start + (count * SECTOR) as usize];
            if chunk.iter().all(|b| *b == 0) {
                runs.push(Run { ty: RUN_ZERO, sector_start: sector, sector_count: count, comp_offset: fork.len() as u64, comp_len: 0 });
            } else {
                let mut encoder = bamarc_codec::zlib::ZlibEncoder::new(Vec::new(), 6);
                encoder.write_all(chunk).map_err(|e| Error::Backend(format!("dmg zlib 압축 실패: {e}")))?;
                let encoded = encoder.finish().map_err(|e| Error::Backend(format!("dmg zlib 압축 실패: {e}")))?;
                if (encoded.len() as u64) < (count * SECTOR) {
                    runs.push(Run { ty: RUN_ZLIB, sector_start: sector, sector_count: count, comp_offset: fork.len() as u64, comp_len: encoded.len() as u64 });
                    fork.extend_from_slice(&encoded);
                } else {
                    runs.push(Run { ty: RUN_RAW, sector_start: sector, sector_count: count, comp_offset: fork.len() as u64, comp_len: chunk.len() as u64 });
                    fork.extend_from_slice(chunk);
                }
            }
            sector += count;
        }
        runs.push(Run { ty: RUN_TERMINATOR, sector_start: total_sectors, sector_count: 0, comp_offset: fork.len() as u64, comp_len: 0 });

        // mish 표를 만든다.
        let mut mish = vec![0u8; 204 + runs.len() * 40];
        mish[0..4].copy_from_slice(b"mish");
        mish[4..8].copy_from_slice(&1u32.to_be_bytes());
        mish[8..16].copy_from_slice(&0u64.to_be_bytes());
        mish[16..24].copy_from_slice(&total_sectors.to_be_bytes());
        mish[24..32].copy_from_slice(&0u64.to_be_bytes());
        mish[200..204].copy_from_slice(&(runs.len() as u32).to_be_bytes());
        for (i, run) in runs.iter().enumerate() {
            let off = 204 + i * 40;
            mish[off..off + 4].copy_from_slice(&run.ty.to_be_bytes());
            mish[off + 8..off + 16].copy_from_slice(&run.sector_start.to_be_bytes());
            mish[off + 16..off + 24].copy_from_slice(&run.sector_count.to_be_bytes());
            mish[off + 24..off + 32].copy_from_slice(&run.comp_offset.to_be_bytes());
            mish[off + 32..off + 40].copy_from_slice(&run.comp_len.to_be_bytes());
        }

        // plist XML을 만든다.
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n<key>resource-fork</key>\n<dict>\n<key>blkx</key>\n<array>\n<dict>\n<key>Attributes</key>\n<string>0x0050</string>\n<key>CFName</key>\n<string>disk image</string>\n<key>Data</key>\n<data>{}</data>\n<key>ID</key>\n<string>0</string>\n<key>Name</key>\n<string>disk image</string>\n</dict>\n</array>\n</dict>\n</dict>\n</plist>\n",
            base64_encode(&mish)
        );

        // koly 트레일러를 만든다.
        let mut koly = vec![0u8; 512];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        koly[24..32].copy_from_slice(&0u64.to_be_bytes());
        koly[32..40].copy_from_slice(&(fork.len() as u64).to_be_bytes());
        koly[40..48].copy_from_slice(&(fork.len() as u64).to_be_bytes());
        koly[48..56].copy_from_slice(&0u64.to_be_bytes());
        koly[56..60].copy_from_slice(&1u32.to_be_bytes());
        koly[60..64].copy_from_slice(&1u32.to_be_bytes());
        koly[216..224].copy_from_slice(&(fork.len() as u64).to_be_bytes());
        koly[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());

        ensure_parent(output)?;
        let mut file = File::create(output)?;
        file.write_all(&fork)?;
        file.write_all(plist.as_bytes())?;
        file.write_all(&koly)?;
        Ok(())
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let data = std::fs::read(archive)?;
        let partitions = parse_partitions(&data)?;
        let total_bytes = total_sectors(&partitions) * SECTOR;
        if total_bytes > options.limits.max_uncompressed {
            return Err(Error::LimitExceeded("dmg: 해제 크기가 너무 크다".into()));
        }
        let mut image = vec![0u8; total_bytes as usize];
        for partition in &partitions {
            for run in &partition.runs {
                options.check_cancel()?;
                let decoded = decode_run(&data, partition, run)?;
                let dest = ((partition.first_sector + run.sector_start) * SECTOR) as usize;
                if dest > image.len() {
                    return Err(Error::InvalidArchive("dmg: 구간 위치가 범위를 벗어났다".into()));
                }
                let take = decoded.len().min(image.len() - dest);
                image[dest..dest + take].copy_from_slice(&decoded[..take]);
            }
        }
        let name = image_name(archive);
        let target = safe_join(destination, Path::new(&name))?;
        ensure_parent(&target)?;
        std::fs::create_dir_all(destination)?;
        File::create(&target)?.write_all(&image)?;
        Ok(vec![Entry {
            path: PathBuf::from(&name),
            size: total_bytes,
            compressed_size: data.len() as u64,
            is_dir: false,
            crc32: None,
            encrypted: false,
        }])
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        let data = std::fs::read(archive)?;
        let partitions = parse_partitions(&data)?;
        let total_bytes = total_sectors(&partitions) * SECTOR;
        Ok(vec![Entry {
            path: PathBuf::from(image_name(archive)),
            size: total_bytes,
            compressed_size: data.len() as u64,
            is_dir: false,
            crc32: None,
            encrypted: false,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"hello world"] {
            assert_eq!(base64_decode(base64_encode(sample).as_bytes()).unwrap(), sample);
        }
    }

    #[test]
    fn create_then_extract_round_trip() {
        let base = std::env::temp_dir().join(format!("bamarclib-dmg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let input = base.join("hello.txt");
        let payload = b"hello dmg world ".repeat(100);
        std::fs::write(&input, &payload).unwrap();
        let archive = base.join("hello.dmg");
        DmgBackend.create(&archive, &[input], &Options::default()).unwrap();
        let out_dir = base.join("out");
        let entries = DmgBackend.extract(&archive, &out_dir, &Options::default()).unwrap();
        assert_eq!(entries.len(), 1);
        let restored = std::fs::read(out_dir.join("hello.img")).unwrap();
        assert_eq!(&restored[..payload.len()], &payload[..]);
        assert!(restored[payload.len()..].iter().all(|b| *b == 0));
        let _ = std::fs::remove_dir_all(&base);
    }
}