// Zstd 프레임 디코더와 원본 블록 인코더를 자체 구현한 모듈

use std::io::{self, BufRead, BufReader, Read, Write};

// 리터럴 길이 기본값과 추가 비트 수이다.
const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const LL_DEFAULT_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

// 매치 길이 기본값과 추가 비트 수이다.
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u32; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_DEFAULT_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

// 오프셋 기본값과 추가 비트 수이다.
const OF_BASE: [u32; 32] = [
    0, 1, 1, 5, 13, 29, 61, 125, 253, 509, 1021, 2045, 4093, 8189, 16381, 32765, 65533, 131069,
    262141, 524285, 1048573, 2097149, 4194301, 8388605, 16777213, 33554429, 67108861, 134217725,
    268435453, 536870909, 1073741821, 2147483645,
];
const OF_BITS: [u32; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const OF_DEFAULT_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 Zstd 스트림입니다")
}

// 앞으로 읽는 비트 리더이다.
struct FwdBits<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> FwdBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: u32) -> io::Result<u32> {
        if self.bit_pos + count as usize > self.data.len() * 8 {
            return Err(unexpected_eof());
        }
        let mut value = 0u32;
        for i in 0..count as usize {
            let p = self.bit_pos + i;
            let bit = (self.data[p / 8] >> (p % 8)) & 1;
            value |= (bit as u32) << i;
        }
        self.bit_pos += count as usize;
        Ok(value)
    }

    fn peek_bits(&self, count: u32) -> io::Result<u32> {
        if self.bit_pos + count as usize > self.data.len() * 8 {
            return Err(unexpected_eof());
        }
        let mut value = 0u32;
        for i in 0..count as usize {
            let p = self.bit_pos + i;
            let bit = (self.data[p / 8] >> (p % 8)) & 1;
            value |= (bit as u32) << i;
        }
        Ok(value)
    }

    fn drop_bits(&mut self, count: u32) {
        self.bit_pos += count as usize;
    }
}

// 뒤에서 앞으로 읽는 비트 리더이다.
struct RevBits<'a> {
    data: &'a [u8],
    total_bits: usize,
    consumed: usize,
    first_byte_valid_bits: usize,
}

impl<'a> RevBits<'a> {
    fn new(data: &'a [u8]) -> io::Result<Self> {
        if data.is_empty() {
            return Ok(Self {
                data,
                total_bits: 0,
                consumed: 0,
                first_byte_valid_bits: 0,
            });
        }
        let last = data[data.len() - 1];
        if last == 0 {
            return Err(invalid("Zstd 비트 흐름에 끝 표시가 없습니다"));
        }
        // 가장 높은 설정 비트 아래쪽이 유효 비트이다.
        let first_byte_valid_bits = 31 - (last as u32).leading_zeros() as usize;
        let highest = first_byte_valid_bits;
        let total_bits = (data.len() - 1) * 8 + highest;
        Ok(Self {
            data,
            total_bits,
            consumed: 0,
            first_byte_valid_bits,
        })
    }

    fn remaining(&self) -> usize {
        self.total_bits.saturating_sub(self.consumed)
    }

    fn next_bit(&mut self) -> io::Result<u32> {
        if self.consumed >= self.total_bits {
            return Err(unexpected_eof());
        }
        let k = self.consumed;
        self.consumed += 1;
        let (byte_index_from_end, bit) = if k < self.first_byte_valid_bits {
            (0usize, self.first_byte_valid_bits - 1 - k)
        } else {
            let rest = k - self.first_byte_valid_bits;
            (1 + rest / 8, 7 - (rest % 8))
        };
        let byte = self.data[self.data.len() - 1 - byte_index_from_end];
        Ok(((byte >> bit) & 1) as u32)
    }

    fn read_bits(&mut self, count: u32) -> io::Result<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.next_bit()?;
        }
        Ok(value)
    }

    fn read_bits_tolerant(&mut self, count: u32) -> u32 {
        let take = (count as usize).min(self.remaining());
        let mut value = 0u32;
        for _ in 0..take {
            match self.next_bit() {
                Ok(bit) => value = (value << 1) | bit,
                Err(_) => break,
            }
        }
        value << (count as usize - take)
    }
}

// FSE 정규 카운트를 읽는다.
fn read_ncount(data: &[u8], max_symbol_limit: usize) -> io::Result<(Vec<i16>, usize, u32, usize)> {
    let mut reader = FwdBits::new(data);
    let table_log = reader.read_bits(4)? + 5;
    if table_log > 15 {
        return Err(invalid("FSE 표 로그가 너무 큽니다"));
    }
    let mut remaining: i32 = (1 << table_log) + 1;
    let mut threshold: i32 = 1 << table_log;
    let mut nb_bits: u32 = table_log + 1;
    let mut counts: Vec<i16> = Vec::new();
    let mut previous0 = false;
    loop {
        if previous0 {
            loop {
                let repeat = reader.read_bits(2)?;
                if repeat < 3 {
                    for _ in 0..repeat {
                        counts.push(0);
                    }
                    break;
                }
                for _ in 0..3 {
                    counts.push(0);
                }
                if counts.len() > max_symbol_limit + 1 {
                    return Err(invalid("FSE 기호 수가 너무 많습니다"));
                }
            }
            if counts.len() > max_symbol_limit + 1 {
                return Err(invalid("FSE 기호 수가 너무 많습니다"));
            }
            if counts.len() >= max_symbol_limit + 1 {
                break;
            }
        }
        let max_value = (2 * threshold - 1) - remaining;
        let low_mask = (threshold - 1) as u32;
        let peeked = reader.peek_bits(nb_bits)?;
        let (mut count, used_bits) = if (peeked & low_mask) < max_value as u32 {
            (peeked & low_mask, nb_bits - 1)
        } else {
            let mut value = peeked & ((2 * threshold - 1) as u32);
            if value >= threshold as u32 {
                value -= max_value as u32;
            }
            (value, nb_bits)
        };
        reader.drop_bits(used_bits);
        let count_signed = count as i32 - 1;
        if count_signed >= 0 {
            remaining -= count_signed;
        } else {
            remaining += count_signed;
        }
        counts.push(count_signed as i16);
        previous0 = count_signed == 0;
        if remaining < threshold {
            if remaining <= 1 {
                break;
            }
            nb_bits = (31 - remaining.leading_zeros()) + 1;
            threshold = 1 << (nb_bits - 1);
        }
        if counts.len() > max_symbol_limit + 1 {
            return Err(invalid("FSE 기호 수가 너무 많습니다"));
        }
    }
    if remaining != 1 {
        return Err(invalid("FSE 정규 카운트 합이 맞지 않습니다"));
    }
    let max_symbol = counts.len() - 1;
    let bytes_consumed = (reader.bit_pos + 7) / 8;
    Ok((counts, max_symbol, table_log, bytes_consumed))
}

// FSE 표 항목이다.
#[derive(Clone, Copy)]
struct FseEntry {
    symbol: u32,
    next_state: u32,
    nb_bits: u32,
    base_value: u32,
    nb_add_bits: u32,
}

struct FseTable {
    table_log: u32,
    entries: Vec<FseEntry>,
}

fn build_fse_table(
    counts: &[i16],
    table_log: u32,
    base_values: &[u32],
    nb_add_bits: &[u32],
) -> FseTable {
    let table_size = 1usize << table_log;
    let mask = table_size - 1;
    let mut symbol_next: Vec<u32> = vec![0; counts.len()];
    let mut spread_symbol = vec![0u32; table_size];
    let mut high_threshold: i32 = table_size as i32 - 1;
    for (symbol, &count) in counts.iter().enumerate() {
        if count == -1 {
            spread_symbol[high_threshold as usize] = symbol as u32;
            high_threshold -= 1;
            symbol_next[symbol] = 1;
        } else {
            symbol_next[symbol] = count as u32;
        }
    }
    let step = ((table_size >> 1) + (table_size >> 3) + 3) & mask;
    let mut position: usize = 0;
    for (symbol, &count) in counts.iter().enumerate() {
        if count <= 0 {
            continue;
        }
        for _ in 0..count {
            spread_symbol[position] = symbol as u32;
            position = (position + step) & mask;
            while (position as i32) > high_threshold {
                position = (position + step) & mask;
            }
        }
    }
    let mut entries = Vec::with_capacity(table_size);
    for &symbol in &spread_symbol {
        let next = symbol_next[symbol as usize];
        symbol_next[symbol as usize] += 1;
        let nb_bits = table_log - (31 - next.leading_zeros());
        let next_state = ((next << nb_bits) - table_size as u32) as u32;
        entries.push(FseEntry {
            symbol,
            next_state,
            nb_bits,
            base_value: base_values[symbol as usize],
            nb_add_bits: nb_add_bits[symbol as usize],
        });
    }
    FseTable { table_log, entries }
}

fn build_rle_table(symbol: u32, base_values: &[u32], nb_add_bits: &[u32]) -> FseTable {
    FseTable {
        table_log: 0,
        entries: vec![FseEntry {
            symbol,
            next_state: 0,
            nb_bits: 0,
            base_value: base_values[symbol as usize],
            nb_add_bits: nb_add_bits[symbol as usize],
        }],
    }
}

// 허프만 표이다.
// Huff0와 zstd의 허프만 코드는 가장 긴 코드부터 차례로 배정한다.
// `starts[len]`은 2^max_len 크기의 표에서 길이 len 코드들의 시작 위치이다.
struct HuffmanCode {
    counts: [u16; 16],
    offsets: [usize; 16],
    starts: [u32; 16],
    symbols: Vec<u16>,
    max_len: usize,
    single: Option<u16>,
}

impl HuffmanCode {
    fn single(symbol: u16) -> Self {
        Self {
            counts: [0; 16],
            offsets: [0; 16],
            starts: [0; 16],
            symbols: Vec::new(),
            max_len: 0,
            single: Some(symbol),
        }
    }

    fn build(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(invalid("허프만 부호 길이가 너무 깁니다"));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0usize; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len] as usize;
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l > 0).count()];
        let mut fill = offsets;
        for (symbol, &len) in lengths.iter().enumerate() {
            if len > 0 {
                symbols[fill[len as usize]] = symbol as u16;
                fill[len as usize] += 1;
            }
        }
        let max_len = (1..=15).rev().find(|&len| counts[len] > 0).unwrap_or(0);
        // 가장 긴 코드부터 표를 채운다. 길이 len인 코드들의 구간은
        // 2^(max_len-len) 간격으로 나뉜다.
        let mut starts = [0u32; 16];
        let mut pos = 0u32;
        for len in (1..=max_len).rev() {
            starts[len] = pos;
            pos += counts[len] as u32 * (1u32 << (max_len - len));
        }
        Ok(Self {
            counts,
            offsets,
            starts,
            symbols,
            max_len,
            single: None,
        })
    }

    fn decode(&self, reader: &mut RevBits) -> io::Result<u16> {
        if let Some(symbol) = self.single {
            return Ok(symbol);
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | reader.next_bit()?;
            let count = self.counts[len] as u32;
            if count > 0 {
                let run = 1u32 << (self.max_len - len);
                let base = code << (self.max_len - len);
                let start = self.starts[len];
                if base >= start && base < start + count * run {
                    let index = ((base - start) / run) as usize;
                    return Ok(self.symbols[self.offsets[len] + index]);
                }
            }
        }
        Err(invalid("잘못된 허프만 부호입니다"))
    }
}

// FSE로 압축된 가중치를 푼다.
fn fse_decompress_weights(data: &[u8]) -> io::Result<Vec<u8>> {
    let (counts, _max_symbol, table_log, header_bytes) = read_ncount(data, 255)?;
    if table_log > 6 {
        return Err(invalid("가중치 FSE 표 로그가 너무 큽니다"));
    }
    if header_bytes > data.len() {
        return Err(unexpected_eof());
    }
    let table_size = 1usize << table_log;
    let mask = table_size - 1;
    let mut symbol_next: Vec<u32> = vec![0; counts.len()];
    let mut spread = vec![0u32; table_size];
    let mut high: i32 = table_size as i32 - 1;
    for (symbol, &count) in counts.iter().enumerate() {
        if count == -1 {
            spread[high as usize] = symbol as u32;
            high -= 1;
            symbol_next[symbol] = 1;
        } else {
            symbol_next[symbol] = count as u32;
        }
    }
    let step = ((table_size >> 1) + (table_size >> 3) + 3) & mask;
    let mut position = 0usize;
    for (symbol, &count) in counts.iter().enumerate() {
        if count <= 0 {
            continue;
        }
        for _ in 0..count {
            spread[position] = symbol as u32;
            position = (position + step) & mask;
            while (position as i32) > high {
                position = (position + step) & mask;
            }
        }
    }
    // 상태 전이만 있는 표를 만든다.
    let mut entries: Vec<(u32, u32, u32)> = Vec::with_capacity(table_size);
    let mut nexts = symbol_next.clone();
    for &symbol in &spread {
        let next = nexts[symbol as usize];
        nexts[symbol as usize] += 1;
        let nb_bits = table_log - (31 - next.leading_zeros());
        let next_state = ((next << nb_bits) - table_size as u32) as u32;
        entries.push((symbol, next_state, nb_bits));
    }
    let mut rev = RevBits::new(&data[header_bytes..])?;
    let mut states = [
        rev.read_bits(table_log)? as usize,
        rev.read_bits(table_log)? as usize,
    ];
    let mut out: Vec<u8> = Vec::new();
    let mut k = 0usize;
    loop {
        let Some(&(sym, ns, nb)) = entries.get(states[k]) else {
            return Err(invalid("가중치 상태가 표를 벗어났습니다"));
        };
        out.push(sym as u8);
        // 다음 상태로 넘어갈 비트가 부족하면 다른 상태의 기호가 마지막이다.
        if rev.remaining() < nb as usize {
            let Some(&(last, _, _)) = entries.get(states[k ^ 1]) else {
                return Err(invalid("가중치 상태가 표를 벗어났습니다"));
            };
            out.push(last as u8);
            break;
        }
        states[k] = (ns + rev.read_bits(nb)?) as usize;
        k ^= 1;
        if out.len() > 256 {
            return Err(invalid("가중치 수가 너무 많습니다"));
        }
    }
    Ok(out)
}

// 허프만 가중치에서 코드 길이를 만든다.
fn huffman_from_weights(weights_in: &[u8]) -> io::Result<HuffmanCode> {
    let mut weights: Vec<u8> = weights_in.to_vec();
    let mut rank_stats = [0u32; 16];
    let mut weight_total: u32 = 0;
    for &w in &weights {
        if w > 12 {
            return Err(invalid("허프만 가중치가 너무 큽니다"));
        }
        rank_stats[w as usize] += 1;
        if w > 0 {
            weight_total += (1u32 << w) >> 1;
        }
    }
    if weight_total == 0 {
        return Err(invalid("허프만 가중치 합이 맞지 않습니다"));
    }
    let table_log = (31 - weight_total.leading_zeros()) + 1;
    if table_log > 11 {
        return Err(invalid("허프만 표 로그가 너무 큽니다"));
    }
    let total = 1u32 << table_log;
    let rest = total - weight_total;
    if rest == 0 || (rest & (rest - 1)) != 0 {
        return Err(invalid("허프만 마지막 가중치가 맞지 않습니다"));
    }
    let last_weight = (31 - rest.leading_zeros()) + 1;
    weights.push(last_weight as u8);
    rank_stats[last_weight as usize] += 1;
    if rank_stats[1] < 2 || rank_stats[1] % 2 != 0 {
        return Err(invalid("허프만 표 구성이 맞지 않습니다"));
    }
    let lengths: Vec<u8> = weights
        .iter()
        .map(|&w| {
            if w == 0 {
                0
            } else {
                (table_log + 1 - w as u32) as u8
            }
        })
        .collect();
    HuffmanCode::build(&lengths)
}

/// 허프 트리 설명을 읽는다. 첫 바이트가 128 이상이면 직접 가중치, 아니면 FSE 가중치이다.
fn read_huff0_tree(data: &[u8]) -> io::Result<(HuffmanCode, usize)> {
    if data.is_empty() {
        return Err(unexpected_eof());
    }
    let header = data[0] as usize;
    if header >= 128 {
        let o_size = header - 127;
        let used = 1 + (o_size + 1) / 2;
        if used > data.len() {
            return Err(unexpected_eof());
        }
        let mut weights = vec![0u8; o_size];
        for n in 0..o_size {
            weights[n] = if n % 2 == 0 {
                data[1 + n / 2] >> 4
            } else {
                data[1 + n / 2] & 15
            };
        }
        Ok((huffman_from_weights(&weights)?, used))
    } else {
        let i_size = header;
        if 1 + i_size > data.len() {
            return Err(unexpected_eof());
        }
        let weights = fse_decompress_weights(&data[1..1 + i_size])?;
        Ok((huffman_from_weights(&weights)?, 1 + i_size))
    }
}

/// Huff0 블록(트리 설명 + 점프 표 + 네 비트스트림)을 디코딩한다.
///
/// Lizard의 Huffman 부분 스트림이 이 형식이다. 처음 세 스트림은
/// `ceil(regen / 4)` 기호씩, 마지막 스트림은 나머지를 푼다.
pub(crate) fn decode_huff0_block(src: &[u8], regen: usize) -> io::Result<Vec<u8>> {
    let (table, used) = read_huff0_tree(src)?;
    let body = &src[used..];
    if body.len() < 6 {
        return Err(invalid("허프0 본문이 너무 작습니다"));
    }
    let l1 = u16::from_le_bytes([body[0], body[1]]) as usize;
    let l2 = u16::from_le_bytes([body[2], body[3]]) as usize;
    let l3 = u16::from_le_bytes([body[4], body[5]]) as usize;
    let streams = &body[6..];
    let l123 = l1 + l2 + l3;
    if l123 > streams.len() {
        return Err(invalid("허프0 스트림 크기가 맞지 않습니다"));
    }
    let per = regen.div_ceil(4);
    let last = regen
        .checked_sub(3 * per)
        .ok_or_else(|| invalid("허프0 재생 크기가 맞지 않습니다"))?;
    let mut out = Vec::with_capacity(regen);
    for (idx, (data, count)) in [
        (&streams[..l1], per),
        (&streams[l1..l1 + l2], per),
        (&streams[l1 + l2..l123], per),
        (&streams[l123..], last),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rev = RevBits::new(data)?;
        for _ in 0..count {
            out.push(table.decode(&mut rev)? as u8);
        }
        // FSE 비트스트림은 시작 바이트에 패딩 비트가 남을 수 있어
        // 참조 디코더처럼 8비트 미만의 나머지를 허용한다.
        if rev.remaining() >= 8 {
            return Err(invalid(&format!(
                "허프0 스트림에 남은 비트가 있습니다 (regen {regen}, stream {idx}, remaining {})",
                rev.remaining()
            )));
        }
    }
    Ok(out)
}

// 디코더 진행 상태이다.
#[derive(Clone, Copy, PartialEq)]
enum DecodeState {
    FrameHeader,
    BlockHeader,
    BlockFill,
    Done,
}

// 블록 하나를 임시로 담는 종류이다.
enum BlockKind {
    Raw,
    Rle(u8),
    Compressed(Vec<u8>),
}

// Zstd를 푸는 디코더이다.
pub struct ZstdDecoder<R: Read> {
    reader: BufReader<R>,
    state: DecodeState,
    window_size: u64,
    ring: Vec<u8>,
    ring_mask: usize,
    frame_pos: u64,
    frame_total: u64,
    content_size: Option<u64>,
    content_checksum: bool,
    reps: [u32; 3],
    prev_ll: Option<std::sync::Arc<FseTable>>,
    prev_of: Option<std::sync::Arc<FseTable>>,
    prev_ml: Option<std::sync::Arc<FseTable>>,
    prev_huf: Option<std::sync::Arc<HuffmanCode>>,
    pending_block: Option<(BlockKind, usize, bool)>,
    out_buf: Vec<u8>,
    out_pos: usize,
    finished: bool,
    started_any: bool,
}

impl<R: Read> ZstdDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            state: DecodeState::FrameHeader,
            window_size: 0,
            ring: Vec::new(),
            ring_mask: 0,
            frame_pos: 0,
            frame_total: 0,
            content_size: None,
            content_checksum: false,
            reps: [1, 4, 8],
            prev_ll: None,
            prev_of: None,
            prev_ml: None,
            prev_huf: None,
            pending_block: None,
            out_buf: Vec::new(),
            out_pos: 0,
            finished: false,
            started_any: false,
        }
    }

    fn peek_byte(&mut self) -> io::Result<Option<u8>> {
        let buf = self.reader.fill_buf()?;
        Ok(buf.first().copied())
    }

    fn read_exact_vec(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut data = vec![0u8; size];
        self.reader.read_exact(&mut data)?;
        Ok(data)
    }

    fn push_byte(&mut self, byte: u8) {
        if !self.ring.is_empty() {
            self.ring[(self.frame_pos as usize) & self.ring_mask] = byte;
        }
        self.frame_pos += 1;
        self.frame_total += 1;
        self.out_buf.push(byte);
    }

    fn byte_at(&self, distance: u32) -> u8 {
        self.ring[((self.frame_pos - distance as u64) as usize) & self.ring_mask]
    }

    fn read_frame_header(&mut self) -> io::Result<bool> {
        loop {
            let first = match self.peek_byte()? {
                None => return Ok(false),
                Some(byte) => byte,
            };
            if first == 0 {
                // 프레임 사이 패딩일 수 있으니 한 바이트 버리고 다시 본다.
                let mut b = [0u8; 1];
                self.reader.read_exact(&mut b)?;
                if self.started_any {
                    continue;
                }
                return Err(invalid("잘못된 Zstd 시작입니다"));
            }
            break;
        }
        let mut magic_bytes = [0u8; 4];
        self.reader.read_exact(&mut magic_bytes)?;
        let magic = u32::from_le_bytes(magic_bytes);
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            let mut size_bytes = [0u8; 4];
            self.reader.read_exact(&mut size_bytes)?;
            let size = u32::from_le_bytes(size_bytes) as usize;
            let mut left = size;
            let mut sink = [0u8; 4096];
            while left > 0 {
                let step = left.min(sink.len());
                self.reader.read_exact(&mut sink[..step])?;
                left -= step;
            }
            return self.read_frame_header();
        }
        if magic != 0xFD2F_B528 {
            return Err(invalid("잘못된 Zstd 매직입니다"));
        }
        let mut desc = [0u8; 1];
        self.reader.read_exact(&mut desc)?;
        let descriptor = desc[0];
        if descriptor & 0x08 != 0 {
            return Err(invalid("Zstd 예약 비트가 켜져 있습니다"));
        }
        let fcs_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;
        self.content_checksum = descriptor & 0x04 != 0;
        let dictid_flag = descriptor & 0x03;
        let mut window_size: u64 = 0;
        if !single_segment {
            let mut wd = [0u8; 1];
            self.reader.read_exact(&mut wd)?;
            let exponent = (wd[0] >> 3) as u32;
            let mantissa = (wd[0] & 7) as u64;
            let window_log = 10 + exponent;
            window_size = (1u64 << window_log) + ((1u64 << (window_log - 3)) * mantissa);
        }
        let dictid_size = [0usize, 1, 2, 4][dictid_flag as usize];
        if dictid_size > 0 {
            let dictid_bytes = self.read_exact_vec(dictid_size)?;
            let mut dict_id: u64 = 0;
            for (i, &b) in dictid_bytes.iter().enumerate() {
                dict_id |= (b as u64) << (8 * i);
            }
            if dict_id != 0 {
                return Err(invalid("Zstd 사전은 지원하지 않습니다"));
            }
        }
        let fcs_size = match (fcs_flag, single_segment) {
            (0, true) => 1,
            (0, false) => 0,
            (1, _) => 2,
            (2, _) => 4,
            _ => 8,
        };
        let mut content_size: Option<u64> = None;
        if fcs_size > 0 {
            let bytes = self.read_exact_vec(fcs_size)?;
            let mut value: u64 = 0;
            for (i, &b) in bytes.iter().enumerate() {
                value |= (b as u64) << (8 * i);
            }
            if fcs_flag == 1 {
                value += 256;
            }
            content_size = Some(value);
            if single_segment {
                window_size = value;
            }
        }
        self.window_size = window_size.max(1);
        let cap = (self.window_size as usize)
            .next_power_of_two()
            .max(1024)
            .min(1 << 26);
        self.ring = vec![0u8; cap];
        self.ring_mask = cap - 1;
        self.frame_pos = 0;
        self.frame_total = 0;
        self.content_size = content_size;
        self.reps = [1, 4, 8];
        self.prev_ll = None;
        self.prev_of = None;
        self.prev_ml = None;
        self.prev_huf = None;
        self.started_any = true;
        self.state = DecodeState::BlockHeader;
        Ok(true)
    }

    fn decode_literals(&mut self, payload: &[u8]) -> io::Result<(Vec<u8>, usize)> {
        if payload.is_empty() {
            return Err(unexpected_eof());
        }
        let block_max = self.window_size.min(128 * 1024) as usize;
        let enc_type = payload[0] & 3;
        let lhl_code = (payload[0] >> 2) & 3;
        match enc_type {
            0 => {
                let (lh_size, lit_size) = match lhl_code {
                    1 => {
                        if payload.len() < 2 {
                            return Err(unexpected_eof());
                        }
                        (
                            2,
                            u16::from_le_bytes([payload[0], payload[1]]) as usize >> 4,
                        )
                    }
                    3 => {
                        if payload.len() < 3 {
                            return Err(unexpected_eof());
                        }
                        let v = payload[0] as usize
                            | ((payload[1] as usize) << 8)
                            | ((payload[2] as usize) << 16);
                        (3, v >> 4)
                    }
                    _ => (1, payload[0] as usize >> 3),
                };
                if lit_size > block_max || lh_size + lit_size > payload.len() {
                    return Err(invalid("리터럴 크기가 맞지 않습니다"));
                }
                Ok((
                    payload[lh_size..lh_size + lit_size].to_vec(),
                    lh_size + lit_size,
                ))
            }
            1 => {
                let (lh_size, lit_size) = match lhl_code {
                    1 => {
                        if payload.len() < 3 {
                            return Err(unexpected_eof());
                        }
                        (
                            2,
                            u16::from_le_bytes([payload[0], payload[1]]) as usize >> 4,
                        )
                    }
                    3 => {
                        if payload.len() < 4 {
                            return Err(unexpected_eof());
                        }
                        let v = payload[0] as usize
                            | ((payload[1] as usize) << 8)
                            | ((payload[2] as usize) << 16);
                        (3, v >> 4)
                    }
                    _ => (1, payload[0] as usize >> 3),
                };
                if lit_size > block_max || lh_size >= payload.len() {
                    return Err(invalid("리터럴 크기가 맞지 않습니다"));
                }
                let byte = payload[lh_size];
                Ok((vec![byte; lit_size], lh_size + 1))
            }
            2 | 3 => {
                if payload.len() < 5 {
                    return Err(unexpected_eof());
                }
                let lhc = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let (lh_size, lit_size, lit_csize, _single) = match lhl_code {
                    0 => (
                        3,
                        ((lhc >> 4) & 0x3FF) as usize,
                        ((lhc >> 14) & 0x3FF) as usize,
                        true,
                    ),
                    1 => (
                        3,
                        ((lhc >> 4) & 0x3FF) as usize,
                        ((lhc >> 14) & 0x3FF) as usize,
                        false,
                    ),
                    2 => (
                        4,
                        ((lhc >> 4) & 0x3FFF) as usize,
                        (lhc >> 18) as usize,
                        false,
                    ),
                    _ => (
                        5,
                        ((lhc >> 4) & 0x3FFFF) as usize,
                        ((lhc >> 22) as usize) + ((payload[4] as usize) << 10),
                        false,
                    ),
                };
                let single = lhl_code == 0;
                if lit_size > block_max {
                    return Err(invalid("리터럴 크기가 맞지 않습니다"));
                }
                if !single && lit_size < 6 {
                    return Err(invalid("네 흐름 리터럴이 너무 작습니다"));
                }
                if lh_size + lit_csize > payload.len() {
                    return Err(invalid("리터럴 압축 크기가 맞지 않습니다"));
                }
                let mut offset = lh_size;
                // 압축 크기에는 허프만 표 설명 크기가 포함된다.
                let mut tree_size = 0usize;
                let huf_table: std::sync::Arc<HuffmanCode>;
                if enc_type == 2 {
                    let (table, used) = self.read_huffman_table(&payload[lh_size..])?;
                    if used > lit_csize {
                        return Err(invalid("허프만 표 크기가 맞지 않습니다"));
                    }
                    tree_size = used;
                    offset += used;
                    huf_table = std::sync::Arc::new(table);
                    self.prev_huf = Some(huf_table.clone());
                } else {
                    huf_table = self
                        .prev_huf
                        .clone()
                        .ok_or_else(|| invalid("이전 허프만 표가 없습니다"))?;
                }
                let stream_size = lit_csize - tree_size;
                let lit_data = &payload[offset..offset + stream_size];
                let literals = if single {
                    self.decode_huffman_segment(lit_data, lit_size, &huf_table)?
                } else {
                    if lit_data.len() < 6 {
                        return Err(invalid("네 흐름 리터럴이 너무 작습니다"));
                    }
                    let s0 = u16::from_le_bytes([lit_data[0], lit_data[1]]) as usize;
                    let s1 = u16::from_le_bytes([lit_data[2], lit_data[3]]) as usize;
                    let s2 = u16::from_le_bytes([lit_data[4], lit_data[5]]) as usize;
                    let s3 = stream_size
                        .checked_sub(6 + s0 + s1 + s2)
                        .ok_or_else(|| invalid("네 흐름 크기가 맞지 않습니다"))?;
                    let quarter = lit_size / 4;
                    let seg_sizes = [s0, s1, s2, s3];
                    let seg_counts = [quarter, quarter, quarter, lit_size - 3 * quarter];
                    let mut out: Vec<u8> = Vec::with_capacity(lit_size);
                    let mut cursor = 6usize;
                    for i in 0..4 {
                        let seg = &lit_data[cursor..cursor + seg_sizes[i]];
                        cursor += seg_sizes[i];
                        let part = self.decode_huffman_segment(seg, seg_counts[i], &huf_table)?;
                        out.extend_from_slice(&part);
                    }
                    out
                };
                Ok((literals, lh_size + lit_csize))
            }
            _ => Err(invalid("리터럴 종류가 맞지 않습니다")),
        }
    }

    fn read_huffman_table(&self, data: &[u8]) -> io::Result<(HuffmanCode, usize)> {
        read_huff0_tree(data)
    }

    fn decode_huffman_segment(
        &self,
        data: &[u8],
        count: usize,
        table: &HuffmanCode,
    ) -> io::Result<Vec<u8>> {
        let mut rev = RevBits::new(data)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(table.decode(&mut rev)? as u8);
        }
        Ok(out)
    }

    fn build_seq_table(
        &self,
        mode: u8,
        kind: usize,
        src: &[u8],
        prev: &Option<std::sync::Arc<FseTable>>,
    ) -> io::Result<(std::sync::Arc<FseTable>, usize)> {
        let (base, bits, default_norm, default_log, max_log): (&[u32], &[u32], &[i16], u32, u32) =
            match kind {
                0 => (&LL_BASE, &LL_BITS, &LL_DEFAULT_NORM, 6, 9),
                1 => (&OF_BASE, &OF_BITS, &OF_DEFAULT_NORM, 5, 8),
                _ => (&ML_BASE, &ML_BITS, &ML_DEFAULT_NORM, 6, 9),
            };
        match mode {
            0 => Ok((
                std::sync::Arc::new(build_fse_table(default_norm, default_log, base, bits)),
                0,
            )),
            1 => {
                if src.is_empty() {
                    return Err(unexpected_eof());
                }
                let symbol = src[0] as usize;
                if symbol >= base.len() {
                    return Err(invalid("RLE 기호가 맞지 않습니다"));
                }
                Ok((
                    std::sync::Arc::new(build_rle_table(symbol as u32, base, bits)),
                    1,
                ))
            }
            2 => {
                let max_limit = base.len() - 1;
                let (counts, _max_symbol, table_log, used) = read_ncount(src, max_limit)?;
                if table_log > max_log {
                    return Err(invalid("FSE 표 로그가 너무 큽니다"));
                }
                Ok((
                    std::sync::Arc::new(build_fse_table(&counts, table_log, base, bits)),
                    used,
                ))
            }
            _ => {
                let table = prev
                    .clone()
                    .ok_or_else(|| invalid("이전 FSE 표가 없습니다"))?;
                Ok((table, 0))
            }
        }
    }

    fn decode_compressed_block(&mut self, payload: &[u8]) -> io::Result<()> {
        let block_max = self.window_size.min(128 * 1024);
        let block_start_total = self.frame_total;
        let (literals, consumed) = self.decode_literals(payload)?;
        let seq_src = &payload[consumed..];
        if seq_src.is_empty() {
            return Err(unexpected_eof());
        }
        let first = seq_src[0];
        let (nb_seq, mut seq_pos) = if first == 0 {
            if seq_src.len() != 1 {
                return Err(invalid("시퀀스 없는 블록에 남은 자료가 있습니다"));
            }
            for &byte in &literals {
                self.push_byte(byte);
            }
            return Ok(());
        } else if first < 0x80 {
            (first as usize, 1usize)
        } else if first < 0xFF {
            if seq_src.len() < 2 {
                return Err(unexpected_eof());
            }
            (
                (((first - 0x80) as usize) << 8) + seq_src[1] as usize,
                2usize,
            )
        } else {
            if seq_src.len() < 3 {
                return Err(unexpected_eof());
            }
            (
                u16::from_le_bytes([seq_src[1], seq_src[2]]) as usize + 0x7F00,
                3usize,
            )
        };
        if seq_pos >= seq_src.len() {
            return Err(unexpected_eof());
        }
        let modes = seq_src[seq_pos];
        seq_pos += 1;
        if modes & 0x03 != 0 {
            return Err(invalid("시퀀스 예약 비트가 켜져 있습니다"));
        }
        let ll_mode = modes >> 6;
        let of_mode = (modes >> 4) & 3;
        let ml_mode = (modes >> 2) & 3;
        let (ll_table, used) =
            self.build_seq_table(ll_mode, 0, &seq_src[seq_pos..], &self.prev_ll)?;
        seq_pos += used;
        self.prev_ll = Some(ll_table.clone());
        let (of_table, used) =
            self.build_seq_table(of_mode, 1, &seq_src[seq_pos..], &self.prev_of)?;
        seq_pos += used;
        self.prev_of = Some(of_table.clone());
        let (ml_table, used) =
            self.build_seq_table(ml_mode, 2, &seq_src[seq_pos..], &self.prev_ml)?;
        seq_pos += used;
        self.prev_ml = Some(ml_table.clone());

        let mut rev = RevBits::new(&seq_src[seq_pos..])?;
        let mut state_ll = rev.read_bits(ll_table.table_log)? as usize;
        let mut state_of = rev.read_bits(of_table.table_log)? as usize;
        let mut state_ml = rev.read_bits(ml_table.table_log)? as usize;
        let mut lit_cursor = 0usize;

        for seq_index in 0..nb_seq {
            let ll_entry = ll_table.entries[state_ll];
            let ml_entry = ml_table.entries[state_ml];
            let of_entry = of_table.entries[state_of];
            let is_last_seq = seq_index + 1 == nb_seq;

            // 오프셋을 먼저 읽는다.
            let offset: u32;
            if of_entry.nb_add_bits > 1 {
                let extra = rev.read_bits(of_entry.nb_add_bits)?;
                offset = of_entry.base_value + extra;
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                self.reps[0] = offset;
            } else if of_entry.nb_add_bits == 0 {
                let ll0 = usize::from(ll_entry.base_value == 0);
                offset = self.reps[ll0];
                self.reps[1] = self.reps[1 - ll0];
                self.reps[0] = offset;
            } else {
                let ll0 = u32::from(ll_entry.base_value == 0);
                let code = of_entry.base_value + ll0 + rev.read_bits(1)?;
                let mut temp = if code == 3 {
                    self.reps[0].wrapping_sub(1)
                } else {
                    self.reps[code as usize]
                };
                temp = temp.wrapping_sub(u32::from(temp == 0));
                if code != 1 {
                    self.reps[2] = self.reps[1];
                }
                self.reps[1] = self.reps[0];
                self.reps[0] = temp;
                offset = temp;
            }
            let match_length = ml_entry.base_value
                + if ml_entry.nb_add_bits > 0 {
                    rev.read_bits(ml_entry.nb_add_bits)?
                } else {
                    0
                };
            let lit_length = ll_entry.base_value
                + if ll_entry.nb_add_bits > 0 {
                    rev.read_bits(ll_entry.nb_add_bits)?
                } else {
                    0
                };

            if !is_last_seq {
                state_ll = (ll_entry.next_state + rev.read_bits(ll_entry.nb_bits)?) as usize;
                state_ml = (ml_entry.next_state + rev.read_bits(ml_entry.nb_bits)?) as usize;
                state_of = (of_entry.next_state + rev.read_bits(of_entry.nb_bits)?) as usize;
            }

            if lit_cursor + lit_length as usize > literals.len() {
                return Err(invalid("리터럴 길이가 맞지 않습니다"));
            }
            for &byte in &literals[lit_cursor..lit_cursor + lit_length as usize] {
                self.push_byte(byte);
            }
            lit_cursor += lit_length as usize;

            if offset == 0 || offset as u64 > self.window_size || offset as u64 > self.frame_pos {
                return Err(invalid("매치 거리가 맞지 않습니다"));
            }
            for _ in 0..match_length {
                let byte = self.byte_at(offset);
                self.push_byte(byte);
            }
            if self.frame_total - block_start_total > block_max {
                return Err(invalid("블록 크기가 너무 큽니다"));
            }
        }
        for &byte in &literals[lit_cursor..] {
            self.push_byte(byte);
        }
        if self.frame_total - block_start_total > block_max {
            return Err(invalid("블록 크기가 너무 큽니다"));
        }
        Ok(())
    }

    fn refill(&mut self) -> io::Result<bool> {
        loop {
            if self.finished {
                return Ok(false);
            }
            match self.state {
                DecodeState::FrameHeader => match self.peek_byte()? {
                    None => {
                        self.finished = true;
                        return Ok(false);
                    }
                    Some(_) => {
                        if !self.read_frame_header()? {
                            self.finished = true;
                            return Ok(false);
                        }
                    }
                },
                DecodeState::BlockHeader => {
                    let mut head = [0u8; 3];
                    self.reader.read_exact(&mut head)?;
                    let value = head[0] as u32 | ((head[1] as u32) << 8) | ((head[2] as u32) << 16);
                    let is_last = value & 1 == 1;
                    let block_type = (value >> 1) & 3;
                    let block_size = (value >> 3) as usize;
                    let block_max = self.window_size.min(128 * 1024) as usize;
                    if block_size > block_max {
                        return Err(invalid("블록 크기가 너무 큽니다"));
                    }
                    self.pending_block = Some((
                        match block_type {
                            0 => BlockKind::Raw,
                            1 => BlockKind::Rle(0),
                            2 => BlockKind::Compressed(Vec::new()),
                            _ => return Err(invalid("예약된 블록 종류입니다")),
                        },
                        block_size,
                        is_last,
                    ));
                    self.state = DecodeState::BlockFill;
                }
                DecodeState::BlockFill => {
                    let (kind, size, is_last) = self.pending_block.take().unwrap();
                    let before = self.out_buf.len();
                    match kind {
                        BlockKind::Raw => {
                            let mut left = size;
                            while left > 0 {
                                let step = left.min(65536);
                                let mut chunk = vec![0u8; step];
                                self.reader.read_exact(&mut chunk)?;
                                for &byte in &chunk {
                                    self.push_byte(byte);
                                }
                                left -= step;
                            }
                        }
                        BlockKind::Rle(_) => {
                            let mut byte = [0u8; 1];
                            self.reader.read_exact(&mut byte)?;
                            for _ in 0..size {
                                self.push_byte(byte[0]);
                            }
                        }
                        BlockKind::Compressed(_) => {
                            let payload = self.read_exact_vec(size)?;
                            self.decode_compressed_block(&payload)?;
                        }
                    }
                    if is_last {
                        if self.content_checksum {
                            let mut sum = [0u8; 4];
                            self.reader.read_exact(&mut sum)?;
                        }
                        if let Some(expected) = self.content_size {
                            if self.frame_total != expected {
                                return Err(invalid("프레임 크기 검증에 실패했습니다"));
                            }
                        }
                        self.state = DecodeState::FrameHeader;
                        self.content_size = None;
                        self.content_checksum = false;
                    } else {
                        self.state = DecodeState::BlockHeader;
                    }
                    if self.out_buf.len() > before {
                        return Ok(true);
                    }
                }
                DecodeState::Done => return Ok(false),
            }
        }
    }
}

impl<R: Read> Read for ZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.out_pos >= self.out_buf.len() {
            if self.finished {
                return Ok(0);
            }
            self.out_buf.clear();
            self.out_pos = 0;
            if !self.refill()? {
                return Ok(0);
            }
        }
        let available = &self.out_buf[self.out_pos..];
        let count = available.len().min(buf.len());
        buf[..count].copy_from_slice(&available[..count]);
        self.out_pos += count;
        Ok(count)
    }
}

// 원본 블록만 쓰는 인코더이다.
pub struct ZstdEncoder<W: Write> {
    writer: Option<W>,
    pending: Vec<u8>,
    started: bool,
    finished: bool,
}

impl<W: Write> ZstdEncoder<W> {
    pub fn new(writer: W, _level: u32) -> Self {
        Self {
            writer: Some(writer),
            pending: Vec::new(),
            started: false,
            finished: false,
        }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if self.started {
            return Ok(());
        }
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&[0x28, 0xB5, 0x2F, 0xFD])?;
        // 내용 크기 없음과 창 설명자 88을 쓴다.
        writer.write_all(&[0x00, 88])?;
        self.started = true;
        Ok(())
    }

    fn emit_raw_block(&mut self, data: &[u8], is_last: bool) -> io::Result<()> {
        let value: u32 = ((data.len() as u32) << 3) | if is_last { 1 } else { 0 };
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&value.to_le_bytes()[0..3])?;
        writer.write_all(data)
    }

    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        if !self.pending.is_empty() {
            let take = std::mem::take(&mut self.pending);
            self.emit_raw_block(&take, true)?;
        } else {
            self.emit_raw_block(&[], true)?;
        }
        self.writer.as_mut().unwrap().flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for ZstdEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for ZstdEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= 128 * 1024 {
            let chunk: Vec<u8> = self.pending.drain(..128 * 1024).collect();
            self.emit_raw_block(&chunk, false)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }
}

// 공개 코덱 래퍼이다.
use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::Result;

pub struct ZstdCodec;

impl ZstdCodec {
    fn level_int(level: CompressionLevel) -> u32 {
        match level {
            CompressionLevel::Store => 1,
            CompressionLevel::Fast => 3,
            CompressionLevel::Normal => 6,
            CompressionLevel::Maximum => 22,
        }
    }
}

impl Codec for ZstdCodec {
    fn name(&self) -> &'static str {
        "zstd"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Zstd
    }
    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(ZstdEncoder::new(w, Self::level_int(level))))
    }
    fn decompress<'a, R: Read + 'a>(&self, r: R) -> Result<Box<dyn Read + 'a>> {
        Ok(Box::new(ZstdDecoder::new(r)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn decodes_reference_huffman_frame() {
        // 참조 압축기(level 19)가 만든 자료로 허프만 리터럴 경로를 검증한다.
        let compressed = include_bytes!("../../tests/fixtures/huffman.zst");
        let expected = include_bytes!("../../tests/fixtures/huffman.expected");
        let mut dec = ZstdDecoder::new(&compressed[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out, expected);
    }
}
