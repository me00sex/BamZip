// Deflate 압축과 해제를 자체 구현한 모듈

use std::io::{self, Read, Write};

// 길이 부호 257부터 285까지의 기본 길이이다.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
// 길이 부호별 추가 비트 수이다.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
// 거리 부호 0부터 29까지의 기본 거리이다.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
// 거리 부호별 추가 비트 수이다.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 Deflate 스트림입니다")
}

// 비트를 아래쪽부터 꺼내는 리더이다.
// 허프만 부호는 비트 순서를 뒤집어 읽는 규약이므로 읽을 때 방향을 맞춘다.
struct BitReader<R: Read> {
    inner: R,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, bit_buf: 0, bit_cnt: 0 }
    }

    // 필요한 비트 수만큼 읽어 정수로 돌려준다.
    fn bits(&mut self, count: u32) -> io::Result<u32> {
        while self.bit_cnt < count {
            let mut byte = [0u8; 1];
            if self.inner.read(&mut byte)? == 0 {
                return Err(unexpected_eof());
            }
            self.bit_buf |= (byte[0] as u64) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let value = if count == 0 {
            0
        } else {
            (self.bit_buf & ((1u64 << count) - 1)) as u32
        };
        self.bit_buf >>= count;
        self.bit_cnt -= count;
        Ok(value)
    }

    // 바이트 경계까지 남은 비트를 버린다.
    fn align_byte(&mut self) {
        let rest = self.bit_cnt % 8;
        self.bit_buf >>= rest;
        self.bit_cnt -= rest;
    }

    // 바이트 단위로 직접 읽어 덧붙인다.
    // 비트 완충에 남은 완성 바이트가 있으면 그것부터 쓴다.
    fn read_raw(&mut self, out: &mut Vec<u8>, mut count: usize) -> io::Result<()> {
        while count > 0 {
            if self.bit_cnt >= 8 {
                out.push((self.bit_buf & 0xFF) as u8);
                self.bit_buf >>= 8;
                self.bit_cnt -= 8;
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

    // 흐름을 되돌려 줄 때 비트 완충에 남은 완성 바이트를 꺼낸다.
    fn take_leftover_bytes(&mut self) -> Vec<u8> {
        self.align_byte();
        let mut bytes = Vec::new();
        while self.bit_cnt >= 8 {
            bytes.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
        bytes
    }
}

// 정규 허프만 부호표이다.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    // 부호 길이 목록으로 표를 만든다.
    fn build(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(invalid("허프만 부호 길이가 너무 깁니다"));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // 과잉 할당된 표인지 검사한다.
        let mut left: i32 = 1;
        for len in 1..=15usize {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(invalid("허프만 부호가 과잉 할당됐습니다"));
            }
        }
        // 길이 순으로 정렬한 심볼 나열을 만든다.
        let mut offsets = [0usize; 16];
        for len in 1..15usize {
            offsets[len + 1] = offsets[len] + counts[len] as usize;
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l > 0).count()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len > 0 {
                symbols[offsets[len as usize]] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    // 비트를 하나씩 읽으며 부호에 맞는 심볼을 찾는다.
    fn decode<R: Read>(&self, reader: &mut BitReader<R>) -> io::Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15usize {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(invalid("잘못된 허프만 부호입니다"))
    }
}

// 고정 허프만 표의 리터럴 길이 목록을 만든다.
fn fixed_literal_lengths() -> Vec<u8> {
    let mut lengths = vec![8u8; 288];
    for slot in lengths.iter_mut().take(280).skip(256) {
        *slot = 7;
    }
    for slot in lengths.iter_mut().take(256).skip(144) {
        *slot = 9;
    }
    lengths
}

// 고정 허프만 표의 거리 길이 목록을 만든다.
fn fixed_distance_lengths() -> Vec<u8> {
    vec![5u8; 32]
}

// 인코딩용 정규 코드를 길이 목록에서 계산한다.
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut bl_count = [0u32; 16];
    for &len in lengths {
        if len > 0 {
            bl_count[len as usize] += 1;
        }
    }
    let mut next_code = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..=15usize {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    let mut result = vec![(0u32, 0u8); lengths.len()];
    for (symbol, &len) in lengths.iter().enumerate() {
        if len > 0 {
            result[symbol] = (next_code[len as usize], len);
            next_code[len as usize] += 1;
        }
    }
    result
}

// 코드 비트를 뒤집어 비트열에 넣을 수 있게 만든다.
// 허프만 부호는 높은 비트부터 읽히므로 낮은 비트부터 넣는 흐름에 맞춰 뒤집는다.
fn reversed(code: u32, len: u8) -> u32 {
    let mut value = code;
    let mut flipped = 0u32;
    for _ in 0..len {
        flipped = (flipped << 1) | (value & 1);
        value >>= 1;
    }
    flipped
}

// 비트를 낮은 비트부터 쌓는 기록기이다.
struct BitWriter {
    buf: u64,
    cnt: u32,
}

impl BitWriter {
    fn bits(&mut self, value: u32, count: u32, out: &mut Vec<u8>) {
        self.buf |= (value as u64) << self.cnt;
        self.cnt += count;
        while self.cnt >= 8 {
            out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.cnt -= 8;
        }
    }
}

// 원본 Deflate 스트림을 푸는 디코더이다.
pub struct DeflateDecoder<R: Read> {
    reader: BitReader<R>,
    need_header: bool,
    final_block: bool,
    in_stored: bool,
    stored_left: usize,
    literal_table: Option<Huffman>,
    distance_table: Option<Huffman>,
    window: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    finished: bool,
}

impl<R: Read> DeflateDecoder<R> {
    // 아직 아무 블록도 읽지 않은 디코더를 만든다.
    pub fn new(reader: R) -> Self {
        Self {
            reader: BitReader::new(reader),
            need_header: true,
            final_block: false,
            in_stored: false,
            stored_left: 0,
            literal_table: None,
            distance_table: None,
            window: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            finished: false,
        }
    }

    // 스트림을 끝낸 뒤 남은 내부 바이트와 함께 원래 리더를 돌려준다.
    // GZip 꼬리말처럼 흐름 뒤에 붙은 자료를 읽을 때 쓴다.
    pub fn into_inner(mut self) -> (R, Vec<u8>) {
        let leftover = self.reader.take_leftover_bytes();
        (self.reader.inner, leftover)
    }

    fn push_byte(&mut self, byte: u8) {
        self.window.push(byte);
        self.out_buf.push(byte);
        if self.window.len() > 65536 {
            let drop = self.window.len() - 32768;
            self.window.drain(..drop);
        }
    }

    // 동적 블록의 표를 읽어 준비한다.
    fn read_dynamic_tables(&mut self) -> io::Result<()> {
        let hlit = self.reader.bits(5)? as usize + 257;
        let hdist = self.reader.bits(5)? as usize + 1;
        let hclen = self.reader.bits(4)? as usize + 4;
        const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
        let mut cl_lengths = [0u8; 19];
        for &slot in ORDER.iter().take(hclen) {
            cl_lengths[slot] = self.reader.bits(3)? as u8;
        }
        let cl_table = Huffman::build(&cl_lengths)?;
        let total = hlit + hdist;
        let mut lengths = vec![0u8; total];
        let mut index = 0usize;
        while index < total {
            let symbol = cl_table.decode(&mut self.reader)?;
            match symbol {
                0..=15 => {
                    lengths[index] = symbol as u8;
                    index += 1;
                }
                16 => {
                    if index == 0 {
                        return Err(invalid("복사할 이전 길이가 없습니다"));
                    }
                    let previous = lengths[index - 1];
                    let repeat = self.reader.bits(2)? as usize + 3;
                    if index + repeat > total {
                        return Err(invalid("길이 반복이 표를 넘습니다"));
                    }
                    for _ in 0..repeat {
                        lengths[index] = previous;
                        index += 1;
                    }
                }
                17 => {
                    let repeat = self.reader.bits(3)? as usize + 3;
                    if index + repeat > total {
                        return Err(invalid("길이 반복이 표를 넘습니다"));
                    }
                    index += repeat;
                }
                18 => {
                    let repeat = self.reader.bits(7)? as usize + 11;
                    if index + repeat > total {
                        return Err(invalid("길이 반복이 표를 넘습니다"));
                    }
                    index += repeat;
                }
                _ => return Err(invalid("잘못된 길이 부호입니다")),
            }
        }
        self.literal_table = Some(Huffman::build(&lengths[..hlit])?);
        self.distance_table = Some(Huffman::build(&lengths[hlit..])?);
        Ok(())
    }

    // 내부 완충이 찰 때까지 블록을 진행한다.
    fn refill(&mut self) -> io::Result<()> {
        while self.out_buf.len() < 65536 && !self.finished {
            if self.need_header {
                self.final_block = self.reader.bits(1)? == 1;
                match self.reader.bits(2)? {
                    0 => {
                        self.reader.align_byte();
                        let mut head = Vec::new();
                        self.reader.read_raw(&mut head, 4)?;
                        let len = u16::from_le_bytes(head[0..2].try_into().unwrap()) as usize;
                        let nlen = u16::from_le_bytes(head[2..4].try_into().unwrap());
                        if (len as u16) != !nlen {
                            return Err(invalid("저장 블록 길이 보완값이 맞지 않습니다"));
                        }
                        self.stored_left = len;
                        self.in_stored = true;
                    }
                    1 => {
                        self.literal_table = Some(Huffman::build(&fixed_literal_lengths())?);
                        self.distance_table = Some(Huffman::build(&fixed_distance_lengths())?);
                    }
                    2 => {
                        self.read_dynamic_tables()?;
                    }
                    _ => return Err(invalid("예약된 블록 형식입니다")),
                }
                self.need_header = false;
                continue;
            }
            if self.in_stored {
                if self.stored_left == 0 {
                    self.in_stored = false;
                    if self.final_block {
                        self.finished = true;
                    } else {
                        self.need_header = true;
                    }
                    continue;
                }
                let take = self.stored_left.min(65536 - self.out_buf.len());
                let start = self.out_buf.len();
                self.reader.read_raw(&mut self.out_buf, take)?;
                let chunk: Vec<u8> = self.out_buf[start..].to_vec();
                self.window.extend_from_slice(&chunk);
                if self.window.len() > 65536 {
                    let drop = self.window.len() - 32768;
                    self.window.drain(..drop);
                }
                self.stored_left -= chunk.len();
                continue;
            }
            let literal_table = self.literal_table.take().unwrap();
            let symbol = literal_table.decode(&mut self.reader)?;
            match symbol {
                0..=255 => {
                    self.literal_table = Some(literal_table);
                    let byte = symbol as u8;
                    self.push_byte(byte);
                }
                256 => {
                    self.literal_table = Some(literal_table);
                    if self.final_block {
                        self.finished = true;
                    } else {
                        self.need_header = true;
                    }
                }
                257..=285 => {
                    let slot = (symbol - 257) as usize;
                    let length = LEN_BASE[slot] as usize + self.reader.bits(LEN_EXTRA[slot] as u32)? as usize;
                    let distance_table = self.distance_table.take().unwrap();
                    let dist_symbol = distance_table.decode(&mut self.reader)?;
                    self.literal_table = Some(literal_table);
                    self.distance_table = Some(distance_table);
                    if dist_symbol > 29 {
                        return Err(invalid("거리 부호가 너무 큽니다"));
                    }
                    let dist_slot = dist_symbol as usize;
                    let distance = DIST_BASE[dist_slot] as usize
                        + self.reader.bits(DIST_EXTRA[dist_slot] as u32)? as usize;
                    if distance == 0 || distance > self.window.len() {
                        return Err(invalid("매치 거리가 시작을 넘습니다"));
                    }
                    for _ in 0..length {
                        let at = self.window.len() - distance;
                        let byte = self.window[at];
                        self.push_byte(byte);
                    }
                }
                _ => return Err(invalid("잘못된 리터럴 길이 부호입니다")),
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for DeflateDecoder<R> {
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
            self.refill()?;
            if self.out_buf.is_empty() && self.finished {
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

// 원본 Deflate 스트림을 쓰는 인코더이다.
// 고정 허프만 블록으로 쓰고 압축이 커지는 구간은 저장 블록으로 낸다.
pub struct DeflateEncoder<W: Write> {
    writer: Option<W>,
    bit_buf: u64,
    bit_cnt: u32,
    pending: Vec<u8>,
    finished: bool,
}

impl<W: Write> DeflateEncoder<W> {
    // 수준 값은 자체 인코더에서 무시하고 호환을 위해 받는다.
    pub fn new(writer: W, _level: u32) -> Self {
        Self { writer: Some(writer), bit_buf: 0, bit_cnt: 0, pending: Vec::new(), finished: false }
    }

    fn write_bits(&mut self, value: u32, count: u32, out: &mut Vec<u8>) {
        let mut writer = BitWriter { buf: self.bit_buf, cnt: self.bit_cnt };
        writer.bits(value, count, out);
        self.bit_buf = writer.buf;
        self.bit_cnt = writer.cnt;
    }

    fn flush_bits_to_byte(&mut self, out: &mut Vec<u8>) {
        if self.bit_cnt > 0 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_cnt = 0;
        }
    }

    // 고정 허프만으로 청크 하나를 인코딩해 임시 바이트와 남은 비트 상태를 돌려준다.
    fn encode_fixed_chunk(data: &[u8], is_final: bool, init_buf: u64, init_cnt: u32) -> (Vec<u8>, u64, u32) {
        let lit_lengths = fixed_literal_lengths();
        let lit_codes = canonical_codes(&lit_lengths);
        let dist_codes = canonical_codes(&fixed_distance_lengths());
        let mut writer = BitWriter { buf: init_buf, cnt: init_cnt };
        let mut out: Vec<u8> = Vec::new();
        // 블록 머리와 종료 부호를 적는다.
        writer.bits(if is_final { 1 } else { 0 }, 1, &mut out);
        writer.bits(1, 2, &mut out);
        let mut emit_literal = |byte: u8, writer: &mut BitWriter, out: &mut Vec<u8>| {
            let (code, len) = lit_codes[byte as usize];
            writer.bits(reversed(code, len), len as u32, out);
        };
        let mut table = [-1i32; 8192];
        let mut anchor = 0usize;
        let mut i = 0usize;
        while i + 3 <= data.len() {
            let seq = data[i] as u32 | ((data[i + 1] as u32) << 8) | ((data[i + 2] as u32) << 16);
            let slot = ((seq.wrapping_mul(0x9E37_79B1) >> 19) & 0x1FFF) as usize;
            let candidate = table[slot];
            table[slot] = i as i32;
            if candidate >= 0 {
                let cand = candidate as usize;
                let offset = i - cand;
                if offset >= 1 && offset <= 32767 && i >= cand + 3 && data[cand..cand + 3] == data[i..i + 3] {
                    let mut match_len = 3usize;
                    while i + match_len < data.len() && match_len < 258 && data[cand + match_len] == data[i + match_len] {
                        match_len += 1;
                    }
                    for &byte in &data[anchor..i] {
                        emit_literal(byte, &mut writer, &mut out);
                    }
                    // 길이를 부호 구간으로 바꾼다.
                    let (len_symbol, len_extra_bits, len_extra_value) = encode_length(match_len);
                    let (code, len) = lit_codes[257 + len_symbol];
                    writer.bits(reversed(code, len), len as u32, &mut out);
                    if len_extra_bits > 0 {
                        writer.bits(len_extra_value, len_extra_bits, &mut out);
                    }
                    let (dist_symbol, dist_extra_bits, dist_extra_value) = encode_distance(offset);
                    let (dcode, dlen) = dist_codes[dist_symbol];
                    writer.bits(reversed(dcode, dlen), dlen as u32, &mut out);
                    if dist_extra_bits > 0 {
                        writer.bits(dist_extra_value, dist_extra_bits, &mut out);
                    }
                    i += match_len;
                    anchor = i;
                    continue;
                }
            }
            i += 1;
        }
        for &byte in &data[anchor..] {
            emit_literal(byte, &mut writer, &mut out);
        }
        let (code, len) = lit_codes[256];
        writer.bits(reversed(code, len), len as u32, &mut out);
        (out, writer.buf, writer.cnt)
    }

    fn emit_chunk(&mut self, data: &[u8], is_final: bool) -> io::Result<()> {
        let (encoded, end_buf, end_cnt) = Self::encode_fixed_chunk(data, is_final, self.bit_buf, self.bit_cnt);
        let encoded_cost = encoded.len() + usize::from(end_cnt > 0);
        if !data.is_empty() && data.len() <= 65535 && encoded_cost >= data.len() + 5 {
            // 저장 블록의 크기(길이·보수 필드 4바이트와 정렬 바이트 포함)보다
            // 인코딩 결과가 클 때만 저장 블록으로 바꾼다.
            let mut head = Vec::new();
            self.write_bits(if is_final { 1 } else { 0 }, 1, &mut head);
            self.write_bits(0, 2, &mut head);
            self.flush_bits_to_byte(&mut head);
            let writer = self.writer.as_mut().unwrap();
            writer.write_all(&head)?;
            writer.write_all(&(data.len() as u16).to_le_bytes())?;
            writer.write_all(&(!data.len() as u16).to_le_bytes())?;
            writer.write_all(data)?;
        } else {
            self.writer.as_mut().unwrap().write_all(&encoded)?;
            self.bit_buf = end_buf;
            self.bit_cnt = end_cnt;
        }
        Ok(())
    }

    // 남은 자료를 마지막 블록으로 내보내고 원래 쓰기 대상을 돌려준다.
    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let take = std::mem::take(&mut self.pending);
        self.emit_chunk(&take, true)?;
        if self.bit_cnt > 0 {
            let byte = (self.bit_buf & 0xFF) as u8;
            self.writer.as_mut().unwrap().write_all(&[byte])?;
            self.bit_buf = 0;
            self.bit_cnt = 0;
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for DeflateEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for DeflateEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= 65535 {
            let chunk: Vec<u8> = self.pending.drain(..65535).collect();
            self.emit_chunk(&chunk, false)?;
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

// 매치 길이를 길이 부호와 추가 비트로 바꾼다.
fn encode_length(length: usize) -> (usize, u32, u32) {
    if length == 258 {
        return (28, 0, 0);
    }
    let mut slot = 0usize;
    while slot + 1 < LEN_BASE.len() && (LEN_BASE[slot + 1] as usize) <= length {
        slot += 1;
    }
    (slot, LEN_EXTRA[slot] as u32, (length - LEN_BASE[slot] as usize) as u32)
}

// 매치 거리를 거리 부호와 추가 비트로 바꾼다.
fn encode_distance(distance: usize) -> (usize, u32, u32) {
    let mut slot = 0usize;
    while slot + 1 < DIST_BASE.len() && (DIST_BASE[slot + 1] as usize) <= distance {
        slot += 1;
    }
    (slot, DIST_EXTRA[slot] as u32, (distance - DIST_BASE[slot] as usize) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // 헥스 문자열을 바이트열로 바꾸는 시험 도우미이다.
    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // 참조 파일에서 이름으로 헥스를 꺼낸다.
    fn reference(name: &str) -> Vec<u8> {
        let text = include_str!("../tests/fixtures/deflate_refs.txt");
        for line in text.lines() {
            if let Some(hex) = line.strip_prefix("deflate_") {
                if let Some((key, value)) = hex.split_once('=') {
                    if key == name {
                        return from_hex(value);
                    }
                }
            }
        }
        panic!("참조 자료가 없습니다: {name}");
    }

    // 다른 인코더가 만든 자료를 푼다.
    #[test]
    fn decodes_reference_streams() {
        let mut small = Vec::new();
        DeflateDecoder::new(&reference("small")[..]).read_to_end(&mut small).unwrap();
        assert_eq!(small, b"hello deflate stream");
        let expected: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut big = Vec::new();
        DeflateDecoder::new(&reference("big")[..]).read_to_end(&mut big).unwrap();
        assert_eq!(big, expected);
    }

    // 수제로 만든 저장 블록을 푼다.
    #[test]
    fn decodes_stored_block() {
        let mut stream = Vec::new();
        stream.push(0b0000_0001);
        stream.extend_from_slice(&5u16.to_le_bytes());
        stream.extend_from_slice(&(!5u16).to_le_bytes());
        stream.extend_from_slice(b"abcde");
        let mut decoded = Vec::new();
        DeflateDecoder::new(&stream[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"abcde");
    }

    // 자체 인코더와 디코더의 왕복을 본다.
    #[test]
    fn round_trips() {
        let mut pseudo: Vec<u8> = Vec::new();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..80_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pseudo.push((state >> 40) as u8);
        }
        let text = "반복되는 문장입니다. The quick brown fox. ".repeat(3000).into_bytes();
        let cases: Vec<Vec<u8>> = vec![Vec::new(), b"x".to_vec(), pseudo, text];
        for data in cases {
            let mut encoded = Vec::new();
            {
                let mut encoder = DeflateEncoder::new(Cursor::new(&mut encoded), 6);
                encoder.write_all(&data).unwrap();
                encoder.finish().unwrap();
            }
            let mut decoded = Vec::new();
            DeflateDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }
}
