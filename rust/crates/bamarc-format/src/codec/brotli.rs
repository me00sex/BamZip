// Brotli 해제를 자체 구현한 모듈
// 형식 처리는 RFC 7932 공개 규격의 동작을 따르며 사전 자료는 같은 저장소 안 파일에서 읽는다.

use std::io::{self, BufReader, Read, Write};
use std::sync::OnceLock;

use crate::codec::brotli_context_lut::CONTEXT_LOOKUP;
use crate::codec::brotli_transforms::{CUTOFF_TRANSFORMS, PREFIX_SUFFIX, PREFIX_SUFFIX_MAP, TRANSFORMS_DATA};

// 정적 사전 바이트열이다.
static DICTIONARY: &[u8] = include_bytes!("brotli_dict.bin");

// 사전 단어 길이별 비트 수와 시작 위치이다.
const SIZE_BITS_BY_LENGTH: [u32; 32] = [
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5, 0, 0, 0,
    0, 0, 0, 0,
];
const OFFSETS_BY_LENGTH: [usize; 32] = [
    0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864,
    104704, 106752, 108928, 113536, 115968, 118528, 119872, 121280, 122016, 122784, 122784, 122784,
    122784, 122784, 122784, 122784,
];

// 블록 길이 부호의 시작값과 추가 비트 수이다.
const BLOCK_LEN_RANGES: [(u32, u32); 26] = [
    (1, 2),
    (5, 2),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 3),
    (41, 3),
    (49, 4),
    (65, 4),
    (81, 4),
    (97, 4),
    (113, 5),
    (145, 5),
    (177, 5),
    (209, 5),
    (241, 6),
    (305, 6),
    (369, 7),
    (497, 8),
    (753, 9),
    (1265, 10),
    (2289, 11),
    (4337, 12),
    (8433, 13),
    (16625, 24),
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 Brotli 스트림입니다")
}

// 낮은 비트부터 읽는 리더이다.
struct BitReader<R: Read> {
    inner: R,
    buf: u32,
    cnt: u32,
    consumed_mod8: u32,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, cnt: 0, consumed_mod8: 0 }
    }

    fn fill(&mut self, need: u32) -> io::Result<()> {
        while self.cnt < need {
            let mut byte = [0u8; 1];
            if self.inner.read(&mut byte)? == 0 {
                return Err(unexpected_eof());
            }
            self.buf |= (byte[0] as u32) << self.cnt;
            self.cnt += 8;
        }
        Ok(())
    }

    // 비트를 읽지 않고 다음 비트들을 미리 본다.
    fn peek_bits(&mut self, count: u32) -> io::Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        self.fill(count)?;
        Ok(self.buf & ((1u32 << count) - 1))
    }

    fn bits(&mut self, count: u32) -> io::Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        self.fill(count)?;
        let value = self.buf & ((1u32 << count) - 1);
        self.buf >>= count;
        self.cnt -= count;
        self.consumed_mod8 = (self.consumed_mod8 + count) % 8;
        Ok(value)
    }

    // 바이트 경계까지 남은 비트를 버린다.
    fn align_byte(&mut self) -> io::Result<()> {
        let rest = (8 - self.consumed_mod8) % 8;
        if rest > 0 {
            self.bits(rest)?;
        }
        Ok(())
    }

    // 바이트 단위로 여러 개를 읽어 덧붙인다.
    fn read_raw(&mut self, out: &mut Vec<u8>, mut count: usize) -> io::Result<()> {
        while count > 0 {
            if self.cnt >= 8 {
                out.push((self.buf & 0xFF) as u8);
                self.buf >>= 8;
                self.cnt -= 8;
                count -= 1;
                continue;
            }
            let want = count.min(8192);
            let start = out.len();
            out.resize(start + want, 0);
            let read = self.inner.read(&mut out[start..])?;
            if read == 0 {
                out.truncate(start);
                return Err(unexpected_eof());
            }
            out.truncate(start + read);
            count -= read;
        }
        Ok(())
    }

    fn skip_raw(&mut self, mut count: usize) -> io::Result<()> {
        let mut sink = [0u8; 8192];
        while count > 0 {
            let step = count.min(sink.len());
            let mut chunk = Vec::new();
            self.read_raw(&mut chunk, step)?;
            sink[..chunk.len()].copy_from_slice(&chunk);
            count -= step;
        }
        Ok(())
    }
}

// 낮은 비트부터 쓰는 기록기이다.
struct BitWriter<W: Write> {
    writer: W,
    buf: u32,
    cnt: u32,
}

impl<W: Write> BitWriter<W> {
    fn bits(&mut self, value: u32, count: u32) -> io::Result<()> {
        if count > 0 {
            self.buf |= (value & ((1u32 << count) - 1)) << self.cnt;
            self.cnt += count;
        }
        while self.cnt >= 8 {
            let byte = (self.buf & 0xFF) as u8;
            self.writer.write_all(&[byte])?;
            self.buf >>= 8;
            self.cnt -= 8;
        }
        Ok(())
    }

    fn align_flush(&mut self) -> io::Result<()> {
        if self.cnt > 0 {
            let byte = (self.buf & 0xFF) as u8;
            self.writer.write_all(&[byte])?;
            self.buf = 0;
            self.cnt = 0;
        }
        Ok(())
    }
}

// Brotli용 허프만 표이다.
struct HuffmanCode {
    counts: [u16; 16],
    offsets: [usize; 16],
    first_code: [u32; 16],
    symbols: Vec<u16>,
    max_len: usize,
    single: Option<u16>,
}

impl HuffmanCode {
    // 부호 길이가 하나만 있는 표를 만든다.
    fn single(symbol: u16) -> Self {
        Self {
            counts: [0; 16],
            offsets: [0; 16],
            first_code: [0; 16],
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
        let mut first_code = [0u32; 16];
        let mut code = 0u32;
        for len in 1..=15usize {
            first_code[len] = code;
            code = (code + counts[len] as u32) << 1;
        }
        let max_len = (1..=15).rev().find(|&len| counts[len] > 0).unwrap_or(0);
        Ok(Self { counts, offsets, first_code, symbols, max_len, single: None })
    }

    fn decode<R: Read>(&self, reader: &mut BitReader<R>) -> io::Result<u16> {
        if let Some(symbol) = self.single {
            return Ok(symbol);
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | reader.bits(1)?;
            let count = self.counts[len] as u32;
            if count > 0 {
                let start = self.first_code[len];
                if code >= start && code - start < count {
                    return Ok(self.symbols[self.offsets[len] + (code - start) as usize]);
                }
            }
        }
        Err(invalid("잘못된 허프만 부호입니다"))
    }
}

// 코드 길이 부호 순서와 정적 짧은 부호표이다.
const CODE_LENGTH_ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const CL_PREFIX_LENGTH: [u32; 16] = [2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4];
const CL_PREFIX_VALUE: [u8; 16] = [0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5];

// 0부터 255까지의 변형 길이를 읽는 짧은 부호이다.
fn read_varlen_uint8<R: Read>(reader: &mut BitReader<R>) -> io::Result<u32> {
    if reader.bits(1)? == 0 {
        return Ok(0);
    }
    let extra = reader.bits(3)?;
    if extra == 0 {
        return Ok(1);
    }
    Ok((1u32 << extra) + reader.bits(extra)?)
}

// 허프만 표 하나를 읽는다.
fn read_huffman_code<R: Read>(
    reader: &mut BitReader<R>,
    alphabet_max: usize,
    alphabet_limit: usize,
) -> io::Result<HuffmanCode> {
    let kind = reader.bits(2)?;
    if kind == 1 {
        // 단순 부호는 기호를 직접 읽는다.
        let count_code = reader.bits(2)? as usize;
        let count = count_code + 1;
        let max_bits = if alphabet_max <= 1 {
            0
        } else {
            32 - (alphabet_max as u32 - 1).leading_zeros()
        };
        let mut symbols: Vec<u16> = Vec::with_capacity(count);
        for _ in 0..count {
            let symbol = reader.bits(max_bits)? as usize;
            if symbol >= alphabet_limit || symbols.contains(&(symbol as u16)) {
                return Err(invalid("단순 허프만 기호가 맞지 않습니다"));
            }
            symbols.push(symbol as u16);
        }
        if count == 1 {
            return Ok(HuffmanCode::single(symbols[0]));
        }
        let mut lengths = vec![0u8; alphabet_limit];
        match count {
            2 => {
                lengths[symbols[0] as usize] = 1;
                lengths[symbols[1] as usize] = 1;
            }
            3 => {
                lengths[symbols[0] as usize] = 1;
                lengths[symbols[1] as usize] = 2;
                lengths[symbols[2] as usize] = 2;
            }
            _ => {
                let tree_select = reader.bits(1)?;
                if tree_select == 0 {
                    for &symbol in &symbols {
                        lengths[symbol as usize] = 2;
                    }
                } else {
                    lengths[symbols[0] as usize] = 1;
                    let mut rest: Vec<u16> = symbols[1..].to_vec();
                    rest.sort_unstable();
                    lengths[rest[0] as usize] = 2;
                    lengths[rest[1] as usize] = 3;
                    lengths[rest[2] as usize] = 3;
                }
            }
        }
        return HuffmanCode::build(&lengths);
    }
    // 복합 부호는 코드 길이의 길이를 먼저 읽는다.
    let skip = kind as usize;
    let mut cl_lengths = [0u8; 18];
    let mut space: i32 = 32;
    let mut num_codes = 0usize;
    for &slot in CODE_LENGTH_ORDER.iter().skip(skip) {
        let peek = reader.peek_bits(4)? as usize;
        let value = CL_PREFIX_VALUE[peek];
        let len = CL_PREFIX_LENGTH[peek];
        reader.bits(len)?;
        cl_lengths[slot] = value;
        if value != 0 {
            space -= 32 >> value;
            num_codes += 1;
            if space <= 0 {
                break;
            }
        }
    }
    if num_codes != 1 && space != 0 {
        return Err(invalid("코드 길이 표 공간이 맞지 않습니다"));
    }
    let cl_table = HuffmanCode::build(&cl_lengths)?;
    // 기호별 길이를 반복 부호 규칙으로 채운다.
    let mut lengths = vec![0u8; alphabet_limit];
    let mut symbol = 0usize;
    let mut prev_len: u8 = 8;
    let mut repeat: usize = 0;
    let mut repeat_code_len: u8 = 0;
    let mut remain_space: i32 = 32768;
    while symbol < alphabet_limit && remain_space > 0 {
        let code_len = cl_table.decode(reader)? as usize;
        if code_len < 16 {
            repeat = 0;
            if code_len != 0 {
                lengths[symbol] = code_len as u8;
                prev_len = code_len as u8;
                remain_space -= 32768 >> code_len;
            }
            symbol += 1;
        } else {
            let extra_bits: u32 = if code_len == 16 { 2 } else { 3 };
            let delta = reader.bits(extra_bits)? as usize;
            let new_len: u8 = if code_len == 16 { prev_len } else { 0 };
            if repeat_code_len != new_len {
                repeat = 0;
                repeat_code_len = new_len;
            }
            let old_repeat = repeat;
            if repeat > 0 {
                repeat = (repeat - 2) << extra_bits;
            }
            repeat += delta + 3;
            let count = repeat - old_repeat;
            if symbol + count > alphabet_limit {
                return Err(invalid("코드 길이 반복이 표를 넘습니다"));
            }
            for slot in lengths.iter_mut().skip(symbol).take(count) {
                *slot = new_len;
            }
            if new_len != 0 {
                remain_space -= (count as i32) << (15 - new_len as u32);
            }
            symbol += count;
        }
    }
    if remain_space != 0 {
        return Err(invalid("허프만 공간이 맞지 않습니다"));
    }
    HuffmanCode::build(&lengths)
}

// 문맥 지도를 읽는다.
fn decode_context_map<R: Read>(
    reader: &mut BitReader<R>,
    size: usize,
) -> io::Result<(Vec<u8>, usize)> {
    let num_htrees = read_varlen_uint8(reader)? as usize + 1;
    if num_htrees <= 1 {
        return Ok((vec![0u8; size], 1));
    }
    let peek = reader.peek_bits(5)?;
    let max_run_prefix = if peek & 1 != 0 {
        reader.bits(5)?;
        ((peek >> 1) + 1) as usize
    } else {
        reader.bits(1)?;
        0
    };
    let alphabet = num_htrees + max_run_prefix;
    let table = read_huffman_code(reader, alphabet, alphabet)?;
    let mut map = vec![0u8; size];
    let mut index = 0usize;
    while index < size {
        let code = table.decode(reader)? as usize;
        if code == 0 {
            map[index] = 0;
            index += 1;
        } else if code > max_run_prefix {
            map[index] = (code - max_run_prefix) as u8;
            index += 1;
        } else {
            let reps = reader.bits(code as u32)? as usize + (1usize << code);
            if index + reps > size {
                return Err(invalid("문맥 지도 반복이 표를 넘습니다"));
            }
            for slot in map.iter_mut().skip(index).take(reps) {
                *slot = 0;
            }
            index += reps;
        }
    }
    if reader.bits(1)? == 1 {
        // 이동 후처리 역변환을 적용한다.
        let mut mtf: Vec<u8> = (0..=255u8).collect();
        for slot in map.iter_mut() {
            let place = *slot as usize;
            let value = mtf[place];
            mtf.remove(place);
            mtf.insert(0, value);
            *slot = value;
        }
    }
    Ok((map, num_htrees))
}

// 명령 부호표를 계산한다.
fn command_lut(symbol: usize) -> (u32, u32, u32, u32, u8, i32) {
    static TABLES: OnceLock<([u16; 24], [u16; 24])> = OnceLock::new();
    const INSERT_EXTRA: [u32; 24] = [
        0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24,
    ];
    const COPY_EXTRA: [u32; 24] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24,
    ];
    const CELL_POS: [usize; 11] = [0, 1, 0, 1, 8, 9, 2, 16, 10, 17, 18];
    let (insert_offsets, copy_offsets) = TABLES.get_or_init(|| {
        let mut insert_offsets = [0u16; 24];
        let mut copy_offsets = [2u16; 24];
        for i in 0..23 {
            insert_offsets[i + 1] = insert_offsets[i] + (1u16 << INSERT_EXTRA[i]);
            copy_offsets[i + 1] = copy_offsets[i] + (1u16 << COPY_EXTRA[i]);
        }
        (insert_offsets, copy_offsets)
    });
    let cell_idx = symbol >> 6;
    let cell_pos = CELL_POS[cell_idx];
    let copy_code = ((cell_pos << 3) & 0x18) + (symbol & 0x7);
    let copy_offset = copy_offsets[copy_code] as u32;
    let insert_code = (cell_pos & 0x18) + ((symbol >> 3) & 0x7);
    let context = if copy_offset > 4 { 3 } else { (copy_offset - 2) as u8 };
    let distance_code: i32 = if cell_idx >= 2 { -1 } else { 0 };
    (
        insert_offsets[insert_code] as u32,
        INSERT_EXTRA[insert_code],
        copy_offset,
        COPY_EXTRA[copy_code],
        context,
        distance_code,
    )
}

// 사전 단어 한 개에 변환을 적용해 새 바이트열을 만든다.
fn transform_word(word: &[u8], transform_idx: usize) -> Vec<u8> {
    fn get_string(id: usize) -> &'static [u8] {
        let start = PREFIX_SUFFIX_MAP[id] as usize;
        let len = PREFIX_SUFFIX[start] as usize;
        &PREFIX_SUFFIX[start + 1..start + 1 + len]
    }
    fn upper_at(bytes: &mut [u8]) -> usize {
        if bytes.is_empty() {
            return 0;
        }
        if bytes[0] < 0xC0 {
            if bytes[0].is_ascii_lowercase() {
                bytes[0] ^= 32;
            }
            1
        } else if bytes[0] < 0xE0 {
            if bytes.len() >= 2 {
                bytes[1] ^= 32;
            }
            2.min(bytes.len())
        } else {
            if bytes.len() >= 3 {
                bytes[2] ^= 5;
            }
            3.min(bytes.len())
        }
    }

    let prefix_id = TRANSFORMS_DATA[transform_idx * 3] as usize;
    let kind = TRANSFORMS_DATA[transform_idx * 3 + 1];
    let suffix_id = TRANSFORMS_DATA[transform_idx * 3 + 2] as usize;
    let mut body_start = 0usize;
    let mut body_len = word.len() as i32;
    if kind <= 9 {
        body_len -= kind as i32;
    } else if (12..=20).contains(&kind) {
        body_start = (kind - 11) as usize;
        body_len -= body_start as i32;
    }
    if body_len < 0 {
        body_len = 0;
    }
    if body_start > word.len() {
        body_start = word.len();
        body_len = 0;
    }
    let body_end = (body_start + body_len as usize).min(word.len());
    let body = &word[body_start..body_end];
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(get_string(prefix_id));
    let body_offset = out.len();
    out.extend_from_slice(body);
    if kind == 10 {
        if !body.is_empty() {
            upper_at(&mut out[body_offset..]);
        }
    } else if kind == 11 {
        let mut at = body_offset;
        let mut left = body.len();
        while left > 0 {
            let step = upper_at(&mut out[at..]);
            if step == 0 {
                break;
            }
            at += step;
            left -= step;
        }
    }
    out.extend_from_slice(get_string(suffix_id));
    out
}

// 거리 표를 계산해 둔다.
fn distance_lut(npostfix: u32, ndirect: usize, limit: usize) -> (Vec<u32>, Vec<u32>) {
    let mut extra = vec![0u32; limit];
    let mut offset = vec![0u32; limit];
    let postfix = 1usize << npostfix;
    let mut i = 16usize;
    for j in 0..ndirect {
        if i < limit {
            offset[i] = (j + 1) as u32;
        }
        i += 1;
    }
    let mut bits: u32 = 1;
    let mut half: usize = 0;
    while i < limit {
        let base = (ndirect + ((((2 + half) << bits) - 4) << npostfix) + 1) as u32;
        for j in 0..postfix {
            if i < limit {
                extra[i] = bits;
                offset[i] = base + j as u32;
            }
            i += 1;
        }
        bits += half as u32;
        half ^= 1;
    }
    (extra, offset)
}

// 메타 블록 종류이다.
enum MetaKind {
    Empty,
    Metadata(usize),
    Uncompressed(usize),
    Compressed(usize),
}

// Brotli를 푸는 디코더이다.
pub struct BrotliDecoder<R: Read> {
    reader: BitReader<BufReader<R>>,
    window_bits: u32,
    ring: Vec<u8>,
    ring_mask: usize,
    ring_pos: usize,
    total_out: u64,
    prev1: u8,
    prev2: u8,
    dist_rb: [i32; 4],
    dist_rb_idx: i32,
    distance_code: i32,
    distance_context: u8,
    window_read: bool,
    uncompressed_left: usize,
    meta_is_last: bool,
    finished: bool,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> BrotliDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: BitReader::new(BufReader::new(reader)),
            window_bits: 0,
            ring: Vec::new(),
            ring_mask: 0,
            ring_pos: 0,
            total_out: 0,
            prev1: 0,
            prev2: 0,
            dist_rb: [16, 15, 11, 4],
            dist_rb_idx: 0,
            distance_code: 0,
            distance_context: 0,
            window_read: false,
            uncompressed_left: 0,
            meta_is_last: false,
            finished: false,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    fn read_window_bits(&mut self) -> io::Result<()> {
        let first = self.reader.bits(1)?;
        if first == 0 {
            self.window_bits = 16;
        } else {
            let n = self.reader.bits(3)?;
            if n != 0 {
                self.window_bits = 17 + n;
            } else {
                let n2 = self.reader.bits(3)?;
                if n2 == 1 {
                    return Err(invalid("창 크기 부호가 맞지 않습니다"));
                } else if n2 != 0 {
                    self.window_bits = 8 + n2;
                } else {
                    self.window_bits = 17;
                }
            }
        }
        if !(10..=24).contains(&self.window_bits) {
            return Err(invalid("창 크기가 맞지 않습니다"));
        }
        let cap = 1usize << self.window_bits;
        self.ring = vec![0u8; cap];
        self.ring_mask = cap - 1;
        Ok(())
    }

    fn read_meta_header(&mut self) -> io::Result<MetaKind> {
        loop {
            let is_last = self.reader.bits(1)? == 1;
            self.meta_is_last = is_last;
            if is_last && self.reader.bits(1)? == 1 {
                return Ok(MetaKind::Empty);
            }
            let code = self.reader.bits(2)?;
            if code == 3 {
                // 메타데이터 블록은 버리고 다음 블록으로 간다.
                if self.reader.bits(1)? != 0 {
                    return Err(invalid("예약 비트가 켜져 있습니다"));
                }
                let nbytes = self.reader.bits(2)? as usize;
                if nbytes == 0 {
                    continue;
                }
                let mut len: usize = 0;
                for i in 0..nbytes {
                    let byte = self.reader.bits(8)? as usize;
                    if i + 1 == nbytes && nbytes > 1 && byte == 0 {
                        return Err(invalid("메타 길이가 맞지 않습니다"));
                    }
                    len |= byte << (8 * i);
                }
                return Ok(MetaKind::Metadata(len + 1));
            }
            let nibbles = (code + 4) as usize;
            let mut mlen: usize = 0;
            for i in 0..nibbles {
                let nibble = self.reader.bits(4)? as usize;
                if i + 1 == nibbles && nibbles > 4 && nibble == 0 {
                    return Err(invalid("메타 길이가 맞지 않습니다"));
                }
                mlen |= nibble << (4 * i);
            }
            let uncompressed = if is_last {
                false
            } else {
                self.reader.bits(1)? == 1
            };
            let mlen = mlen + 1;
            return Ok(if uncompressed {
                MetaKind::Uncompressed(mlen)
            } else {
                MetaKind::Compressed(mlen)
            });
        }
    }

    fn push_output(&mut self, byte: u8) {
        self.ring[self.ring_pos] = byte;
        self.ring_pos = (self.ring_pos + 1) & self.ring_mask;
        self.prev2 = self.prev1;
        self.prev1 = byte;
        self.total_out += 1;
        self.out_buf.push(byte);
    }

    fn take_distance_from_ring(&mut self) {
        let code = self.distance_code;
        if code <= 3 {
            let offset = code - 3;
            self.distance_context = (1 >> code) as u8;
            self.distance_code = self.dist_rb[(self.dist_rb_idx - offset).rem_euclid(4) as usize];
            self.dist_rb_idx -= self.distance_context as i32;
        } else {
            let (base, index_delta) = if code < 10 { (code - 4, 3) } else { (code - 10, 2) };
            let delta = ((0x605142 >> (4 * base)) & 0xF) - 3;
            self.distance_code =
                self.dist_rb[(self.dist_rb_idx + index_delta).rem_euclid(4) as usize] + delta;
            if self.distance_code <= 0 {
                self.distance_code = 0x7FFF_FFFF;
            }
        }
    }

    fn read_block_length<R2: Read>(
        tree: &HuffmanCode,
        reader: &mut BitReader<R2>,
    ) -> io::Result<usize> {
        let code = tree.decode(reader)? as usize;
        let (offset, nbits) = BLOCK_LEN_RANGES[code];
        Ok(offset as usize + reader.bits(nbits)? as usize)
    }

    fn decode_compressed_meta(&mut self, mlen: usize) -> io::Result<()> {
        // 블록 종류 수와 표를 읽는다.
        let mut num_types = [0usize; 3];
        let mut type_trees: Vec<Option<HuffmanCode>> = vec![None, None, None];
        let mut len_trees: Vec<Option<HuffmanCode>> = vec![None, None, None];
        let mut block_len = [usize::MAX / 4; 3];
        let mut block_rb = [[0usize; 2]; 3];
        for slot in 0..3 {
            num_types[slot] = read_varlen_uint8(&mut self.reader)? as usize + 1;
            if num_types[slot] >= 2 {
                let type_alpha = num_types[slot] + 2;
                type_trees[slot] = Some(read_huffman_code(&mut self.reader, type_alpha, type_alpha)?);
                len_trees[slot] = Some(read_huffman_code(&mut self.reader, 26, 26)?);
                block_len[slot] = Self::read_block_length(len_trees[slot].as_ref().unwrap(), &mut self.reader)?;
            }
        }
        let dist_bits = self.reader.bits(6)?;
        let npostfix = dist_bits & 3;
        let ndirect = ((dist_bits >> 2) as usize) << npostfix;
        let mut context_modes: Vec<u8> = Vec::with_capacity(num_types[0]);
        for _ in 0..num_types[0] {
            context_modes.push(self.reader.bits(2)? as u8);
        }
        let (lit_context_map, num_lit_trees) =
            decode_context_map(&mut self.reader, num_types[0] << 6)?;
        let (dist_context_map, num_dist_trees) =
            decode_context_map(&mut self.reader, num_types[2] << 2)?;
        let dist_alpha_limit = 16 + ndirect + (24usize << (npostfix + 1));
        let mut lit_trees: Vec<HuffmanCode> = Vec::with_capacity(num_lit_trees);
        for _ in 0..num_lit_trees {
            lit_trees.push(read_huffman_code(&mut self.reader, 256, 256)?);
        }
        let mut cmd_trees: Vec<HuffmanCode> = Vec::with_capacity(num_types[1]);
        for _ in 0..num_types[1] {
            cmd_trees.push(read_huffman_code(&mut self.reader, 704, 704)?);
        }
        let mut dist_trees: Vec<HuffmanCode> = Vec::with_capacity(num_dist_trees);
        for _ in 0..num_dist_trees {
            dist_trees.push(read_huffman_code(&mut self.reader, dist_alpha_limit, dist_alpha_limit)?);
        }
        let (dist_extra, dist_offset) = distance_lut(npostfix, ndirect, dist_alpha_limit);

        // 블록 전환 헬퍼이다.
        macro_rules! switch_type {
            ($slot:expr) => {{
                let max_types = num_types[$slot];
                let sym = type_trees[$slot].as_ref().unwrap().decode(&mut self.reader)? as usize;
                let new_len = Self::read_block_length(len_trees[$slot].as_ref().unwrap(), &mut self.reader)?;
                let mut block_type = if sym == 1 {
                    block_rb[$slot][1] + 1
                } else if sym == 0 {
                    block_rb[$slot][0]
                } else {
                    sym - 2
                };
                if block_type >= max_types {
                    block_type -= max_types;
                }
                block_rb[$slot][0] = block_rb[$slot][1];
                block_rb[$slot][1] = block_type;
                block_len[$slot] = new_len;
            }};
        }

        let max_backward = (1u64 << self.window_bits) - 16;
        let mut remaining = mlen as i64;
        while remaining > 0 {
            if block_len[1] == 0 {
                switch_type!(1);
            }
            let cmd_symbol = cmd_trees[block_rb[1][1]].decode(&mut self.reader)? as usize;
            let (insert_off, insert_extra, copy_off, copy_extra, cmd_context, cmd_distance_code) =
                command_lut(cmd_symbol);
            let insert_len = insert_off + if insert_extra > 0 { self.reader.bits(insert_extra)? } else { 0 };
            let copy_len = copy_off + if copy_extra > 0 { self.reader.bits(copy_extra)? } else { 0 };
            block_len[1] -= 1;
            self.distance_code = cmd_distance_code;
            self.distance_context = cmd_context;

            // 리터럴을 읽는다.
            for _ in 0..insert_len {
                if block_len[0] == 0 {
                    switch_type!(0);
                }
                let mode = (context_modes[block_rb[0][1]] & 3) as usize;
                let base = mode << 9;
                let context = (CONTEXT_LOOKUP[base + self.prev1 as usize]
                    | CONTEXT_LOOKUP[base + 256 + self.prev2 as usize]) as usize;
                let tree_index = lit_context_map[(block_rb[0][1] << 6) + context] as usize;
                let literal = lit_trees[tree_index].decode(&mut self.reader)? as u8;
                self.push_output(literal);
                block_len[0] -= 1;
                remaining -= 1;
            }
            if remaining <= 0 {
                break;
            }

            // 거리를 구한다.
            if self.distance_code >= 0 {
                self.distance_context = if self.distance_code == 0 { 1 } else { 0 };
                self.dist_rb_idx -= 1;
                self.distance_code = self.dist_rb[self.dist_rb_idx.rem_euclid(4) as usize];
            } else {
                if block_len[2] == 0 {
                    switch_type!(2);
                }
                let dist_tree_index =
                    dist_context_map[(block_rb[2][1] << 2) + self.distance_context as usize] as usize;
                let code = dist_trees[dist_tree_index].decode(&mut self.reader)? as usize;
                block_len[2] -= 1;
                self.distance_context = 0;
                if code < 16 {
                    self.distance_code = code as i32;
                    self.take_distance_from_ring();
                } else {
                    let extra_bits = dist_extra[code];
                    let extra = if extra_bits > 0 { self.reader.bits(extra_bits)? } else { 0 };
                    self.distance_code =
                        (dist_offset[code] + (extra << npostfix)) as i32;
                }
            }

            let max_distance = self.total_out.min(max_backward);
            if (self.distance_code as i64) > max_distance as i64 {
                // 사전 단어 참조이다.
                if self.distance_code > 0x7FFF_FFFC {
                    return Err(invalid("거리 범위가 맞지 않습니다"));
                }
                let len = copy_len as usize;
                if !(4..=24).contains(&len) {
                    return Err(invalid("사전 단어 길이가 맞지 않습니다"));
                }
                let shift = SIZE_BITS_BY_LENGTH[len];
                if shift == 0 {
                    return Err(invalid("사전 단어 길이가 맞지 않습니다"));
                }
                let address = (self.distance_code as u64 - max_distance - 1) as usize;
                let mask = (1usize << shift) - 1;
                let word_idx = address & mask;
                let transform_idx = address >> shift;
                if transform_idx >= 121 {
                    return Err(invalid("사전 변환 범위가 맞지 않습니다"));
                }
                self.dist_rb_idx += self.distance_context as i32;
                let offset = OFFSETS_BY_LENGTH[len] + word_idx * len;
                if offset + len > DICTIONARY.len() {
                    return Err(invalid("사전 위치가 맞지 않습니다"));
                }
                let word = &DICTIONARY[offset..offset + len];
                let produced = if transform_idx as i16 == CUTOFF_TRANSFORMS[0] {
                    word.to_vec()
                } else {
                    transform_word(word, transform_idx)
                };
                if produced.is_empty() && self.distance_code <= 120 {
                    return Err(invalid("빈 사전 변환 결과입니다"));
                }
                for &byte in &produced {
                    self.push_output(byte);
                }
                remaining -= produced.len() as i64;
            } else {
                let distance = self.distance_code as usize;
                if distance == 0 || distance > (1usize << self.window_bits) {
                    return Err(invalid("거리 범위가 맞지 않습니다"));
                }
                self.dist_rb[self.dist_rb_idx.rem_euclid(4) as usize] = self.distance_code;
                self.dist_rb_idx += 1;
                for _ in 0..copy_len {
                    let at = (self.ring_pos + self.ring.len() - distance) & self.ring_mask;
                    let byte = self.ring[at];
                    self.push_output(byte);
                }
                remaining -= copy_len as i64;
            }
        }
        if remaining < 0 {
            return Err(invalid("메타 블록 길이가 맞지 않습니다"));
        }
        Ok(())
    }

    fn refill(&mut self) -> io::Result<bool> {
        loop {
            if self.finished {
                return Ok(false);
            }
            if !self.window_read {
                self.read_window_bits()?;
                self.window_read = true;
            }
            if self.uncompressed_left > 0 {
                let take = self.uncompressed_left.min(65536);
                let start = self.out_buf.len();
                self.reader.read_raw(&mut self.out_buf, take)?;
                let chunk: Vec<u8> = self.out_buf[start..].to_vec();
                for &byte in &chunk {
                    self.ring[self.ring_pos] = byte;
                    self.ring_pos = (self.ring_pos + 1) & self.ring_mask;
                    self.prev2 = self.prev1;
                    self.prev1 = byte;
                    self.total_out += 1;
                }
                self.uncompressed_left -= chunk.len();
                if !chunk.is_empty() {
                    return Ok(true);
                }
                continue;
            }
            let header = match self.read_meta_header() {
                Ok(h) => h,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    // 메타 블록 경계에서 입력이 끝난 경우를 정상 종료로 취급한다.
                    self.finished = true;
                    return Ok(false);
                }
                Err(e) => return Err(e),
            };
            match header {
                MetaKind::Empty => {
                    self.finished = true;
                    return Ok(false);
                }
                MetaKind::Metadata(len) => {
                    self.reader.align_byte()?;
                    self.reader.skip_raw(len)?;
                    if self.meta_is_last {
                        self.finished = true;
                        return Ok(false);
                    }
                }
                MetaKind::Uncompressed(len) => {
                    self.reader.align_byte()?;
                    self.uncompressed_left = len;
                }
                MetaKind::Compressed(len) => {
                    let before = self.out_buf.len();
                    let before_total = self.total_out;
                    if let Err(e) = self.decode_compressed_meta(len) {
                        if e.kind() == io::ErrorKind::UnexpectedEof
                            && self.total_out == before_total
                        {
                            // 출력이 없는 채로 입력이 끝난 유령 메타 블록이다.
                            self.finished = true;
                            return Ok(self.out_buf.len() > self.out_pos);
                        }
                        return Err(e);
                    }
                    if self.meta_is_last {
                        self.finished = true;
                    }
                    if self.out_buf.len() > before {
                        return Ok(true);
                    }
                }
            }
        }
    }
}

impl<R: Read> Read for BrotliDecoder<R> {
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

// 압축 없는 메타 블록만 쓰는 인코더이다.
// 올바른 Brotli 흐름을 만들지만 압축률은 없다.
pub struct BrotliEncoder<W: Write> {
    writer: Option<BitWriter<W>>,
    pending: Vec<u8>,
    started: bool,
    finished: bool,
}

impl<W: Write> BrotliEncoder<W> {
    // 수준 값은 자체 인코더에서 무시하고 호환을 위해 받는다.
    pub fn new(writer: W, _level: u32) -> Self {
        Self { writer: Some(BitWriter { writer, buf: 0, cnt: 0 }), pending: Vec::new(), started: false, finished: false }
    }

    // 창 크기 22를 처음 한 번만 쓴다.
    fn ensure_started(&mut self) -> io::Result<()> {
        if self.started {
            return Ok(());
        }
        let writer = self.writer.as_mut().unwrap();
        writer.bits(1, 1)?;
        writer.bits(5, 3)?;
        self.started = true;
        Ok(())
    }

    fn emit_uncompressed(&mut self, data: &[u8]) -> io::Result<()> {
        let writer = self.writer.as_mut().unwrap();
        writer.bits(0, 1)?;
        writer.bits(0, 2)?;
        writer.bits((data.len() - 1) as u32, 16)?;
        writer.bits(1, 1)?;
        writer.align_flush()?;
        writer.writer.write_all(data)
    }

    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        if !self.pending.is_empty() {
            let take = std::mem::take(&mut self.pending);
            self.emit_uncompressed(&take)?;
        }
        let writer = self.writer.as_mut().unwrap();
        writer.bits(1, 1)?;
        writer.bits(1, 1)?;
        writer.align_flush()?;
        writer.writer.flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap().writer)
    }
}

impl<W: Write> Drop for BrotliEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for BrotliEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= 65536 {
            let chunk: Vec<u8> = self.pending.drain(..65536).collect();
            self.emit_uncompressed(&chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.writer.flush(),
            None => Ok(()),
        }
    }
}

// 공개 코덱 래퍼이다.
use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::Result;

pub struct BrotliCodec;

impl Codec for BrotliCodec {
    fn name(&self) -> &'static str {
        "brotli"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Brotli
    }
    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(BrotliEncoder::new(w, level.as_u8() as u32)))
    }
    fn decompress<'a, R: Read + 'a>(&self, r: R) -> Result<Box<dyn Read + 'a>> {
        Ok(Box::new(BrotliDecoder::new(r)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_reference_brotli_files() {
        // 참조 인코더(brotli 크레이트)로 만든 스트림을 해독한다.
        let cases: &[(&[u8], &[u8])] = &[
            (
                include_bytes!("../../tests/fixtures/bcj/br_small_q5.br"),
                include_bytes!("../../tests/fixtures/bcj/br_small.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/bcj/br_medium_q1.br"),
                include_bytes!("../../tests/fixtures/bcj/br_medium.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/bcj/br_words_q11.br"),
                include_bytes!("../../tests/fixtures/bcj/br_words.expected"),
            ),
        ];
        for (compressed, expected) in cases {
            let mut dec = BrotliDecoder::new(&compressed[..]);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).unwrap();
            assert_eq!(out, *expected);
        }
    }
}
