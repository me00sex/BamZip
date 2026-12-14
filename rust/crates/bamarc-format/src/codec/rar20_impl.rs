//! RAR 2.0 압축 해제기 (unpack 버전 20/26).
//!
//! LZ 블록과 오디오 델타 블록을 해독한다. 솔리드 항목에서는
//! 인스턴스를 재사용해 사전과 테이블, 오디오 상태를 이어 쓴다.

use crate::error::{Error, Result};

const MAIN_COUNT: usize = 298;
const OFFSET_COUNT: usize = 48;
const LENGTH_COUNT: usize = 28;
const LEVEL_COUNT: usize = 19;
const TABLE_COUNT: usize = MAIN_COUNT + OFFSET_COUNT + LENGTH_COUNT;
const AUDIO_COUNT: usize = 257;
const MAX_CHANNELS: usize = 4;
const OLD_LEVEL_COUNT: usize = AUDIO_COUNT * MAX_CHANNELS;
const MAX_HISTORY: usize = 1024 * 1024;

const LENGTH_BASES: [usize; LENGTH_COUNT] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTH_BITS: [u8; LENGTH_COUNT] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const OFFSET_BASES: [usize; OFFSET_COUNT] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const OFFSET_BITS: [u8; OFFSET_COUNT] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
const SHORT_BASES: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_BITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

struct BitReader<'a> {
    input: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, bit_pos: 0 }
    }
    fn read_bit(&mut self) -> Result<u16> {
        let byte = *self
            .input
            .get(self.bit_pos / 8)
            .ok_or_else(|| Error::corrupted("rar20: bitstream is truncated"))?;
        let bit = (byte >> (7 - self.bit_pos % 8)) & 1;
        self.bit_pos += 1;
        Ok(u16::from(bit))
    }
    fn read_bits(&mut self, count: u8) -> Result<u32> {
        let value = self.peek_bits(count)?;
        self.bit_pos += count as usize;
        Ok(value)
    }
    fn peek_bits(&self, count: u8) -> Result<u32> {
        if count > 24 {
            return Err(Error::corrupted("rar20: bit read is too wide"));
        }
        if count == 0 {
            return Ok(0);
        }
        let byte_pos = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        let needed = (bit_offset + usize::from(count)).div_ceil(8);
        let bytes = self
            .input
            .get(byte_pos..byte_pos + needed)
            .ok_or_else(|| Error::corrupted("rar20: bitstream is truncated"))?;
        let word = bytes.iter().fold(0u32, |w, &b| (w << 8) | u32::from(b));
        let shift = needed * 8 - bit_offset - usize::from(count);
        Ok((word >> shift) & ((1u32 << count) - 1))
    }
    fn peek15(&self) -> (u32, usize) {
        let byte_pos = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        let rest = self.input.get(byte_pos..).unwrap_or_default();
        let (word, available) = match rest {
            [a, b, c, ..] => (u32::from_be_bytes([0, *a, *b, *c]), 15),
            [a, b] => (
                u32::from_be_bytes([0, *a, *b, 0]),
                (16 - bit_offset).min(15),
            ),
            [a] => (u32::from_be_bytes([0, *a, 0, 0]), 8 - bit_offset),
            [] => (0, 0),
        };
        let peek = (word >> (24 - bit_offset - 15)) & 0x7fff;
        (peek, available)
    }
    fn remaining_bytes_from_current(&self) -> usize {
        self.input.len().saturating_sub(self.bit_pos / 8)
    }
}

#[derive(Debug, Default)]
struct Huffman {
    first_code: [u32; 16],
    offsets: [u32; 16],
    counts: [u16; 16],
    symbols: Vec<u16>,
    empty: bool,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(Error::corrupted("rar20: huffman code length exceeds 15"));
            }
            if len != 0 {
                counts[len as usize] += 1;
            }
        }
        if counts.iter().all(|&value| value == 0) {
            return Ok(Self {
                empty: true,
                ..Default::default()
            });
        }
        let mut first_code = [0u32; 16];
        for len in 2..=15 {
            first_code[len] = (first_code[len - 1] + u32::from(counts[len - 1])) << 1;
        }
        for len in 1..=15usize {
            if first_code[len] + u32::from(counts[len]) > (1u32 << len) {
                return Err(Error::corrupted("rar20: oversubscribed huffman table"));
            }
        }
        let mut offsets = [0u32; 16];
        let mut symbols = Vec::with_capacity(lengths.len());
        for len in 1..=15usize {
            offsets[len] = symbols.len() as u32;
            for (symbol, &code_len) in lengths.iter().enumerate() {
                if code_len as usize == len {
                    symbols.push(symbol as u16);
                }
            }
        }
        Ok(Self {
            first_code,
            offsets,
            counts,
            symbols,
            empty: false,
        })
    }
    fn decode(&self, bits: &mut BitReader) -> Result<usize> {
        if self.empty {
            return Err(Error::corrupted("rar20: empty huffman table"));
        }
        let (peek, available) = bits.peek15();
        for len in 1..=15usize {
            if len > available {
                break;
            }
            let count = self.counts[len];
            if count == 0 {
                continue;
            }
            let code = peek >> (15 - len);
            let relative = code.wrapping_sub(self.first_code[len]);
            if relative < u32::from(count) {
                bits.bit_pos += len;
                return Ok(usize::from(
                    self.symbols[(self.offsets[len] + relative) as usize],
                ));
            }
        }
        Err(Error::corrupted("rar20: invalid huffman code"))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AudioState {
    k: [i32; 5],
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    last_char: i32,
    byte_count: u32,
    dif: [u32; 11],
}

/// RAR 2.0 디코더. 솔리드 항목에서는 인스턴스를 재사용한다.
pub struct Rar20Decoder {
    levels: [u8; OLD_LEVEL_COUNT],
    main: Huffman,
    offsets: Huffman,
    lengths: Huffman,
    audio_tables: [Huffman; MAX_CHANNELS],
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    audio: [AudioState; MAX_CHANNELS],
    channel_delta: i32,
    old_offsets: [usize; 4],
    last_offset: usize,
    last_length: usize,
    in_block: bool,
    history: Vec<u8>,
    base_offset: usize,
}

impl Default for Rar20Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar20Decoder {
    pub fn new() -> Self {
        Self {
            levels: [0; OLD_LEVEL_COUNT],
            main: Huffman::default(),
            offsets: Huffman::default(),
            lengths: Huffman::default(),
            audio_tables: std::array::from_fn(|_| Huffman::default()),
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            audio: [AudioState::default(); MAX_CHANNELS],
            channel_delta: 0,
            old_offsets: [0; 4],
            last_offset: 0,
            last_length: 0,
            in_block: false,
            history: Vec::new(),
            base_offset: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// 솔리드 상태를 유지한 채 항목 하나를 해독한다.
    pub fn decode_member(&mut self, input: &[u8], output_size: usize) -> Result<Vec<u8>> {
        if input.is_empty() {
            if output_size == 0 {
                return Ok(Vec::new());
            }
            return Err(Error::corrupted("rar20: bitstream is truncated"));
        }
        self.trim_history();
        let start = self.current_pos();
        let target = start
            .checked_add(output_size)
            .ok_or_else(|| Error::corrupted("rar20: output size overflows"))?;
        let mut bits = BitReader::new(input);
        self.decode_until(&mut bits, target)?;
        self.read_last_tables(&mut bits)?;
        let out = self.history[self.rel(start)..self.rel(target)].to_vec();
        self.trim_history();
        Ok(out)
    }

    /// 상태를 초기화하고 항목 하나를 해독한다.
    pub fn decode_non_solid_member(
        &mut self,
        input: &[u8],
        output_size: usize,
    ) -> Result<Vec<u8>> {
        self.reset();
        self.decode_member(input, output_size)
    }

    fn trim_history(&mut self) {
        // 최근 1MiB만 남긴다. 절대 위치는 base_offset으로 맞춘다.
        if self.history.len() > MAX_HISTORY {
            let drain = self.history.len() - MAX_HISTORY;
            self.history.drain(..drain);
            self.base_offset += drain;
        }
    }

    fn current_pos(&self) -> usize {
        self.base_offset + self.history.len()
    }

    fn rel(&self, pos: usize) -> usize {
        pos - self.base_offset
    }

    fn decode_until(&mut self, bits: &mut BitReader, target: usize) -> Result<()> {
        while self.current_pos() < target {
            if !self.in_block {
                self.read_tables(bits)?;
                self.in_block = true;
            }
            self.decode_lz(bits, target)?;
        }
        Ok(())
    }

    fn read_tables(&mut self, bits: &mut BitReader) -> Result<()> {
        let bit_field = bits.peek_bits(16)?;
        self.audio_block = bit_field & 0x8000 != 0;
        let keep_tables = bit_field & 0x4000 != 0;
        bits.read_bits(2)?;
        if !keep_tables {
            self.levels = [0; OLD_LEVEL_COUNT];
        }
        let table_size = if self.audio_block {
            self.channels = ((bit_field >> 12) as usize & 3) + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            bits.read_bits(2)?;
            AUDIO_COUNT * self.channels
        } else {
            TABLE_COUNT
        };
        let level_lengths = Self::read_level_lengths(bits)?;
        let level_decoder = Huffman::from_lengths(&level_lengths)?;
        let mut new_levels = [0u8; OLD_LEVEL_COUNT];
        let mut pos = 0usize;
        while pos < table_size {
            let symbol = level_decoder.decode(bits)?;
            match symbol {
                0..=15 => {
                    new_levels[pos] = (self.levels[pos].wrapping_add(symbol as u8)) & 0x0f;
                    pos += 1;
                }
                16 => {
                    if pos == 0 {
                        return Err(Error::corrupted("rar20: table repeat at start"));
                    }
                    let count = 3 + bits.read_bits(2)? as usize;
                    let value = new_levels[pos - 1];
                    fill_levels(&mut new_levels, &mut pos, count, value)?;
                }
                17 => {
                    let count = 3 + bits.read_bits(3)? as usize;
                    fill_levels(&mut new_levels, &mut pos, count, 0)?;
                }
                _ => {
                    let count = 11 + bits.read_bits(7)? as usize;
                    fill_levels(&mut new_levels, &mut pos, count, 0)?;
                }
            }
        }
        self.levels = new_levels;
        if self.audio_block {
            for channel in 0..self.channels {
                let start = channel * AUDIO_COUNT;
                self.audio_tables[channel] =
                    Huffman::from_lengths(&self.levels[start..start + AUDIO_COUNT])?;
            }
        } else {
            self.main = Huffman::from_lengths(&self.levels[..MAIN_COUNT])?;
            self.offsets =
                Huffman::from_lengths(&self.levels[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT])?;
            self.lengths = Huffman::from_lengths(&self.levels[MAIN_COUNT + OFFSET_COUNT..TABLE_COUNT])?;
        }
        Ok(())
    }

    fn read_level_lengths(bits: &mut BitReader) -> Result<[u8; LEVEL_COUNT]> {
        let mut lengths = [0u8; LEVEL_COUNT];
        for length in &mut lengths {
            *length = bits.read_bits(4)? as u8;
        }
        Ok(lengths)
    }

    fn decode_lz(&mut self, bits: &mut BitReader, target: usize) -> Result<()> {
        while self.current_pos() < target {
            if self.audio_block {
                self.decode_audio_byte(bits)?;
                if !self.in_block {
                    return Ok(());
                }
                continue;
            }
            let symbol = self.main.decode(bits)?;
            match symbol {
                0..=255 => self.history.push(symbol as u8),
                256 => {
                    if self.last_length != 0 {
                        let length = self.last_length;
                        let offset = self.last_offset;
                        self.push_old_offset(offset);
                        self.copy_match(length, offset, target)?;
                    }
                }
                257..=260 => {
                    let index = symbol - 257;
                    let offset = self.old_offsets[index];
                    let length_slot = self.lengths.decode(bits)?;
                    let mut length = LENGTH_BASES[length_slot] + 2;
                    if LENGTH_BITS[length_slot] != 0 {
                        length += bits.read_bits(LENGTH_BITS[length_slot])? as usize;
                    }
                    if offset >= 0x101 {
                        length += 1;
                    }
                    if offset >= 0x2000 {
                        length += 1;
                    }
                    if offset >= 0x40000 {
                        length += 1;
                    }
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = length;
                    self.copy_match(length, offset, target)?;
                }
                261..=268 => {
                    let index = symbol - 261;
                    let mut offset = SHORT_BASES[index] + 1;
                    offset += bits.read_bits(SHORT_BITS[index])? as usize;
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = 2;
                    self.copy_match(2, offset, target)?;
                }
                269 => {
                    self.in_block = false;
                    return Ok(());
                }
                _ => {
                    let length_slot = symbol - 270;
                    let mut length = LENGTH_BASES[length_slot] + 3;
                    if LENGTH_BITS[length_slot] != 0 {
                        length += bits.read_bits(LENGTH_BITS[length_slot])? as usize;
                    }
                    let offset = self.read_offset(bits)?;
                    if offset >= 0x2000 {
                        length += 1;
                    }
                    if offset >= 0x40000 {
                        length += 1;
                    }
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = length;
                    self.copy_match(length, offset, target)?;
                }
            }
        }
        Ok(())
    }

    fn decode_audio_byte(&mut self, bits: &mut BitReader) -> Result<()> {
        let symbol = self.audio_tables[self.cur_channel].decode(bits)?;
        if symbol == 256 {
            self.in_block = false;
            return Ok(());
        }
        let byte = self.decode_audio(symbol as u8);
        self.history.push(byte);
        self.cur_channel += 1;
        if self.cur_channel == self.channels {
            self.cur_channel = 0;
        }
        Ok(())
    }

    fn decode_audio(&mut self, delta: u8) -> u8 {
        let channel = self.cur_channel;
        let state = &mut self.audio[channel];
        state.byte_count = state.byte_count.wrapping_add(1);
        state.d4 = state.d3;
        state.d3 = state.d2;
        state.d2 = state.last_delta - state.d1;
        state.d1 = state.last_delta;
        let channel_delta = self.channel_delta;
        let predicted = 8 * state.last_char
            + state.k[0] * state.d1
            + state.k[1] * state.d2
            + state.k[2] * state.d3
            + state.k[3] * state.d4
            + state.k[4] * channel_delta;
        let predicted = (predicted >> 3) & 0xff;
        let byte = predicted.wrapping_sub(delta as i32) as u8;
        let d = (delta as i8 as i32) << 3;
        state.dif[0] = state.dif[0].wrapping_add(d.unsigned_abs());
        state.dif[1] = state.dif[1].wrapping_add((d - state.d1).unsigned_abs());
        state.dif[2] = state.dif[2].wrapping_add((d + state.d1).unsigned_abs());
        state.dif[3] = state.dif[3].wrapping_add((d - state.d2).unsigned_abs());
        state.dif[4] = state.dif[4].wrapping_add((d + state.d2).unsigned_abs());
        state.dif[5] = state.dif[5].wrapping_add((d - state.d3).unsigned_abs());
        state.dif[6] = state.dif[6].wrapping_add((d + state.d3).unsigned_abs());
        state.dif[7] = state.dif[7].wrapping_add((d - state.d4).unsigned_abs());
        state.dif[8] = state.dif[8].wrapping_add((d + state.d4).unsigned_abs());
        state.dif[9] = state.dif[9].wrapping_add((d - self.channel_delta).unsigned_abs());
        state.dif[10] = state.dif[10].wrapping_add((d + self.channel_delta).unsigned_abs());
        self.channel_delta = (byte.wrapping_sub(state.last_char as u8)) as i8 as i32;
        state.last_delta = self.channel_delta;
        state.last_char = byte as i32;
        if state.byte_count & 0x1f == 0 {
            let mut min_dif = state.dif[0];
            let mut num_min_dif = 0usize;
            state.dif[0] = 0;
            for index in 1..state.dif.len() {
                if state.dif[index] < min_dif {
                    min_dif = state.dif[index];
                    num_min_dif = index;
                }
                state.dif[index] = 0;
            }
            match num_min_dif {
                1 if state.k[0] >= -16 => state.k[0] -= 1,
                2 if state.k[0] < 16 => state.k[0] += 1,
                3 if state.k[1] >= -16 => state.k[1] -= 1,
                4 if state.k[1] < 16 => state.k[1] += 1,
                5 if state.k[2] >= -16 => state.k[2] -= 1,
                6 if state.k[2] < 16 => state.k[2] += 1,
                7 if state.k[3] >= -16 => state.k[3] -= 1,
                8 if state.k[3] < 16 => state.k[3] += 1,
                9 if state.k[4] >= -16 => state.k[4] -= 1,
                10 if state.k[4] < 16 => state.k[4] += 1,
                _ => {}
            }
        }
        byte
    }

    fn read_offset(&mut self, bits: &mut BitReader) -> Result<usize> {
        let slot = self.offsets.decode(bits)?;
        let mut offset = OFFSET_BASES[slot] + 1;
        if OFFSET_BITS[slot] != 0 {
            offset += bits.read_bits(OFFSET_BITS[slot])? as usize;
        }
        Ok(offset)
    }

    fn copy_match(&mut self, length: usize, offset: usize, target: usize) -> Result<()> {
        let offset = if offset == 0 { 1 } else { offset };
        let current = self.current_pos();
        if length > target - current {
            return Err(Error::corrupted(
                "rar20: member produces more output than its declared size",
            ));
        }
        // 사전 시작보다 앞을 가리키는 매치는 0으로 채운다.
        if offset > current {
            let at = self.history.len();
            self.history.resize(at + length, 0);
            return Ok(());
        }
        for _ in 0..length {
            let src = self.current_pos() - offset;
            let byte = self.history.get(self.rel(src)).copied().unwrap_or(0);
            self.history.push(byte);
        }
        Ok(())
    }

    fn read_last_tables(&mut self, bits: &mut BitReader) -> Result<()> {
        if bits.remaining_bytes_from_current() < 5 {
            return Ok(());
        }
        if self.audio_block {
            if self.audio_tables[self.cur_channel].empty {
                return Ok(());
            }
            if self.audio_tables[self.cur_channel].decode(bits)? == 256 {
                self.read_tables(bits)?;
                self.in_block = true;
            }
        } else {
            if self.main.empty {
                return Ok(());
            }
            if self.main.decode(bits)? == 269 {
                self.read_tables(bits)?;
                self.in_block = true;
            }
        }
        Ok(())
    }

    fn push_old_offset(&mut self, offset: usize) {
        self.old_offsets[3] = self.old_offsets[2];
        self.old_offsets[2] = self.old_offsets[1];
        self.old_offsets[1] = self.old_offsets[0];
        self.old_offsets[0] = offset;
    }
}

fn fill_levels(levels: &mut [u8], pos: &mut usize, count: usize, value: u8) -> Result<()> {
    let end = pos
        .checked_add(count)
        .ok_or_else(|| Error::corrupted("rar20: table run overflows"))?
        .min(levels.len());
    for item in &mut levels[*pos..end] {
        *item = value;
    }
    *pos = end;
    Ok(())
}
