//! RAR 2.9 압축 해제기 (LZ 블록, PPMd 블록, VM 필터 레코드).
//!
//! unpack 버전 29 이상의 RAR 1.5-4.x 파일 항목을 해독한다. 스트림은
//! 블록 단위로 LZ 또는 PPMd이며, VM 필터 레코드가 출력 구간에 대한
//! 후처리 필터를 선언한다. 솔리드 아카이브에서는 디코더 상태를 항목
//! 사이에 유지해 사전 복사본을 이어 쓴다.

use crate::codec::rar_ppmd::{PpmdByteReader, RarPpmdState};
use crate::codec::rarvm_impl::{
    apply_standard_filter, identify_standard_filter, StandardFilter, VmInvocation, VmProgram,
};
use crate::error::{Error, Result};

const MAIN_COUNT: usize = 299;
const OFFSET_COUNT: usize = 60;
const LOW_OFFSET_COUNT: usize = 17;
const LENGTH_COUNT: usize = 28;
const LEVEL_COUNT: usize = 20;
const TABLE_COUNT: usize = MAIN_COUNT + OFFSET_COUNT + LOW_OFFSET_COUNT + LENGTH_COUNT;
const MAX_HISTORY: usize = 4 * 1024 * 1024;
const INVALID_MATCH_OFFSET: usize = usize::MAX;
const MAX_VM_USER_GLOBAL_DATA: usize = 0x2000 - 64;
const MAX_VM_CODE_SIZE: usize = 64 * 1024;
const MAX_VM_PROGRAMS: usize = 8192;
const MAX_VM_FILTERS: usize = 8192;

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
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];
const OFFSET_BITS: [u8; OFFSET_COUNT] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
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
    fn align_byte(&mut self) {
        self.bit_pos = (self.bit_pos + 7) & !7;
    }
    fn peek_bit(&self) -> Result<u8> {
        self.peek_bits(1).map(|value| value as u8)
    }
    fn read_bit(&mut self) -> Result<u8> {
        self.read_bits(1).map(|value| value as u8)
    }
    fn read_bits(&mut self, count: u8) -> Result<u32> {
        let value = self.peek_bits(count)?;
        self.bit_pos += count as usize;
        Ok(value)
    }
    fn peek_bits(&self, count: u8) -> Result<u32> {
        if count > 24 {
            return Err(Error::corrupted("rar29: bit read is too wide"));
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
            .ok_or_else(|| Error::corrupted("rar29: bitstream is truncated"))?;
        let word = bytes.iter().fold(0u32, |w, &b| (w << 8) | u32::from(b));
        let shift = needed * 8 - bit_offset - usize::from(count);
        Ok((word >> shift) & ((1u32 << count) - 1))
    }
    // 다음 15비트(MSB 우선, 입력 끝은 0으로 채움)와 실제 남은 비트 수.
    fn peek15(&self) -> (u32, usize) {
        let byte_pos = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        let rest = self.input.get(byte_pos..).unwrap_or_default();
        let word = match rest {
            [a, b, c, ..] => u32::from_be_bytes([0, *a, *b, *c]),
            [a, b] => u32::from_be_bytes([0, *a, *b, 0]),
            [a] => u32::from_be_bytes([0, *a, 0, 0]),
            [] => 0,
        };
        let peek = (word >> (24 - bit_offset - 15)) & 0x7fff;
        let available = rest
            .len()
            .saturating_mul(8)
            .saturating_sub(bit_offset)
            .min(15);
        (peek, available)
    }
    fn read_encoded_u32(&mut self) -> Result<u32> {
        match self.read_bits(2)? {
            0 => self.read_bits(4),
            1 => {
                let high = self.read_bits(8)?;
                if high >= 16 {
                    Ok(high)
                } else {
                    Ok(0xffff_ff00 | (high << 4) | self.read_bits(4)?)
                }
            }
            2 => self.read_bits(16),
            _ => Ok((self.read_bits(16)? << 16) | self.read_bits(16)?),
        }
    }
}

impl PpmdByteReader for BitReader<'_> {
    fn read_ppmd_byte(&mut self) -> Result<u8> {
        self.read_bits(8).map(|value| value as u8)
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
            if len != 0 {
                if len > 15 {
                    return Err(Error::corrupted("rar29: huffman code length exceeds 15"));
                }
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
            first_code[len] =
                (first_code[len - 1] + u32::from(counts[len - 1])) << 1;
        }
        for len in 1..=15usize {
            if first_code[len] + u32::from(counts[len]) > (1u32 << len) {
                return Err(Error::corrupted("rar29: oversubscribed huffman table"));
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
            return Err(Error::corrupted("rar29: empty huffman table"));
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
        Err(Error::corrupted("rar29: invalid huffman code"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    Lz,
    Ppmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockEnd {
    SameFileNewTable,
    NewFileKeepTables,
    NewFileNewTables,
}

enum RarVmKind {
    Standard(StandardFilter),
    Generic(VmProgram),
}

struct RarVmProgram {
    kind: RarVmKind,
    block_size: usize,
    exec_count: u32,
    globals: Vec<u8>,
}

struct RarVmFilter {
    program: usize,
    start: usize,
    size: usize,
    regs: [u32; 7],
    global_data: Vec<u8>,
}

/// RAR 2.9 디코더. 솔리드 항목에서는 인스턴스를 재사용해 사전과
/// 테이블, PPMd, VM 상태를 이어 쓴다.
pub struct Rar29Decoder {
    levels: [u8; TABLE_COUNT],
    main: Huffman,
    offsets: Huffman,
    low_offsets: Huffman,
    lengths: Huffman,
    old_offsets: [usize; 4],
    last_offset: usize,
    last_length: usize,
    last_low_offset: usize,
    low_offset_repeats: usize,
    in_lz_block: bool,
    block_mode: BlockMode,
    ppmd: RarPpmdState,
    ppmd_esc: u8,
    filters: Vec<RarVmFilter>,
    programs: Vec<RarVmProgram>,
    last_filter: usize,
    history: Vec<u8>,
    base_offset: usize,
    last_block_end: Option<BlockEnd>,
}

impl Default for Rar29Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar29Decoder {
    pub fn new() -> Self {
        Self {
            levels: [0; TABLE_COUNT],
            main: Huffman::default(),
            offsets: Huffman::default(),
            low_offsets: Huffman::default(),
            lengths: Huffman::default(),
            old_offsets: [INVALID_MATCH_OFFSET; 4],
            last_offset: INVALID_MATCH_OFFSET,
            last_length: 0,
            last_low_offset: 0,
            low_offset_repeats: 0,
            in_lz_block: false,
            block_mode: BlockMode::Lz,
            ppmd: RarPpmdState::new(),
            ppmd_esc: 2,
            filters: Vec::new(),
            programs: Vec::new(),
            last_filter: 0,
            history: Vec::new(),
            base_offset: 0,
            last_block_end: None,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// 솔리드 상태를 유지한 채 항목 하나를 해독한다.
    pub fn decode_member(&mut self, input: &[u8], output_size: usize) -> Result<Vec<u8>> {
        let mut bits = BitReader::new(input);
        self.last_block_end = None;
        let start = self.current_pos();
        let final_target = start
            .checked_add(output_size)
            .ok_or_else(|| Error::corrupted("rar29: output size overflows"))?;
        // 빈 항목도 블록 초기화 바이트를 지니므로 테이블을 미리 읽는다.
        if output_size == 0 && !self.in_lz_block && !input.is_empty() {
            self.read_tables(&mut bits)?;
            self.in_lz_block = true;
        }
        self.decode_until(&mut bits, final_target)?;
        if self.current_pos() < final_target {
            return Err(Error::corrupted(
                "rar29: member ended before its declared size",
            ));
        }
        self.finish_member(&mut bits)?;
        let result = self.apply_filters(start, final_target)?;
        self.filters.clear();
        Ok(result)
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

    fn current_pos(&self) -> usize {
        self.base_offset + self.history.len()
    }

    fn rel(&self, pos: usize) -> usize {
        pos - self.base_offset
    }

    fn decode_until(&mut self, bits: &mut BitReader, target: usize) -> Result<()> {
        while self.current_pos() < target {
            if !self.in_lz_block {
                if matches!(
                    self.last_block_end,
                    Some(BlockEnd::NewFileKeepTables | BlockEnd::NewFileNewTables)
                ) {
                    return Err(Error::corrupted(
                        "rar29: member ended before its declared size",
                    ));
                }
                self.read_tables(bits)?;
                self.in_lz_block = true;
            }
            match self.block_mode {
                BlockMode::Lz => self.decode_lz(bits, target)?,
                BlockMode::Ppmd => self.decode_ppmd(bits, target)?,
            }
        }
        Ok(())
    }

    fn read_tables(&mut self, bits: &mut BitReader) -> Result<()> {
        bits.align_byte();
        if bits.peek_bit()? != 0 {
            let first_byte = bits.read_bits(8)? as u8;
            self.ppmd.decode_init(first_byte, bits, &mut self.ppmd_esc)?;
            self.block_mode = BlockMode::Ppmd;
            return Ok(());
        }
        bits.read_bit()?;
        self.block_mode = BlockMode::Lz;
        let keep_tables = bits.read_bit()? != 0;
        self.last_low_offset = 0;
        self.low_offset_repeats = 0;
        if !keep_tables {
            self.levels = [0; TABLE_COUNT];
        }
        let level_lengths = Self::read_level_lengths(bits)?;
        let level_decoder = Huffman::from_lengths(&level_lengths)?;
        let mut new_levels = [0u8; TABLE_COUNT];
        let mut pos = 0usize;
        while pos < TABLE_COUNT {
            let symbol = level_decoder.decode(bits)?;
            match symbol {
                0..=15 => {
                    new_levels[pos] = (self.levels[pos].wrapping_add(symbol as u8)) & 0x0f;
                    pos += 1;
                }
                16 => {
                    if pos == 0 {
                        return Err(Error::corrupted("rar29: table repeat at start"));
                    }
                    let count = 3 + bits.read_bits(3)? as usize;
                    let value = new_levels[pos - 1];
                    fill_levels(&mut new_levels, &mut pos, count, value)?;
                }
                17 => {
                    if pos == 0 {
                        return Err(Error::corrupted("rar29: long table repeat at start"));
                    }
                    let count = 11 + bits.read_bits(7)? as usize;
                    let value = new_levels[pos - 1];
                    fill_levels(&mut new_levels, &mut pos, count, value)?;
                }
                18 => {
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
        self.main = Huffman::from_lengths(&self.levels[..MAIN_COUNT])?;
        self.offsets = Huffman::from_lengths(&self.levels[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT])?;
        self.low_offsets = Huffman::from_lengths(
            &self.levels[MAIN_COUNT + OFFSET_COUNT..MAIN_COUNT + OFFSET_COUNT + LOW_OFFSET_COUNT],
        )?;
        self.lengths =
            Huffman::from_lengths(&self.levels[MAIN_COUNT + OFFSET_COUNT + LOW_OFFSET_COUNT..])?;
        Ok(())
    }

    fn read_level_lengths(bits: &mut BitReader) -> Result<[u8; LEVEL_COUNT]> {
        let mut lengths = [0u8; LEVEL_COUNT];
        let mut pos = 0usize;
        while pos < LEVEL_COUNT {
            let value = bits.read_bits(4)? as u8;
            if value == 15 {
                let zero_count = bits.read_bits(4)? as usize;
                if zero_count == 0 {
                    lengths[pos] = 15;
                    pos += 1;
                } else {
                    pos = pos.saturating_add(zero_count + 2).min(LEVEL_COUNT);
                }
            } else {
                lengths[pos] = value;
                pos += 1;
            }
        }
        Ok(lengths)
    }

    fn decode_lz(&mut self, bits: &mut BitReader, target: usize) -> Result<()> {
        while self.current_pos() < target {
            let symbol = self.main.decode(bits)?;
            match symbol {
                0..=255 => self.history.push(symbol as u8),
                256 => {
                    self.read_end_of_block(bits)?;
                    return Ok(());
                }
                257 => self.read_vm_code(bits)?,
                258 => {
                    if self.last_length != 0 {
                        self.copy_match(self.last_length, self.last_offset, target)?;
                    }
                }
                259..=262 => {
                    let index = symbol - 259;
                    let offset = self.old_offsets[index];
                    let length_slot = self.lengths.decode(bits)?;
                    let mut length = LENGTH_BASES[length_slot] + 2;
                    if LENGTH_BITS[length_slot] != 0 {
                        length += bits.read_bits(LENGTH_BITS[length_slot])? as usize;
                    }
                    self.rotate_old_offset(index);
                    self.last_offset = offset;
                    self.last_length = length;
                    self.copy_match(length, offset, target)?;
                }
                263..=270 => {
                    let index = symbol - 263;
                    let mut offset = SHORT_BASES[index] + 1;
                    offset += bits.read_bits(SHORT_BITS[index])? as usize;
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = 2;
                    self.copy_match(2, offset, target)?;
                }
                _ => {
                    let length_slot = symbol - 271;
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

    fn decode_ppmd(&mut self, bits: &mut BitReader, target: usize) -> Result<()> {
        while self.current_pos() < target {
            let symbol = self.ppmd_required_symbol(bits)?;
            if symbol != self.ppmd_esc {
                self.history.push(symbol);
                continue;
            }
            let next = self.ppmd_required_symbol(bits)?;
            match next {
                0 => {
                    self.in_lz_block = false;
                    return Ok(());
                }
                1 => self.history.push(self.ppmd_esc),
                2 => {
                    return Err(Error::corrupted(
                        "rar29: member ended before its declared size",
                    ));
                }
                3 => self.read_vm_code_ppmd(bits)?,
                4 => {
                    let mut offset = 0usize;
                    for _ in 0..3 {
                        offset = (offset << 8) | self.ppmd_required_byte(bits)? as usize;
                    }
                    offset += 2;
                    let length = self.ppmd_required_byte(bits)? as usize + 32;
                    self.copy_match(length, offset, target)?;
                }
                5 => {
                    let length = self.ppmd_required_byte(bits)? as usize + 4;
                    self.copy_match(length, 1, target)?;
                }
                _ => return Err(Error::corrupted("rar29: PPMd command is invalid")),
            }
        }
        Ok(())
    }

    fn ppmd_required_symbol(&mut self, bits: &mut BitReader) -> Result<u8> {
        self.ppmd
            .decode_symbol(bits)?
            .ok_or_else(|| Error::corrupted("rar29: PPMd model is corrupt"))
    }

    fn ppmd_required_byte(&mut self, bits: &mut BitReader) -> Result<u8> {
        self.ppmd_required_symbol(bits)
    }

    fn finish_member(&mut self, bits: &mut BitReader) -> Result<()> {
        loop {
            let finished = match self.block_mode {
                BlockMode::Lz => self.finish_lz_member(bits)?,
                BlockMode::Ppmd => self.finish_ppmd_member(bits)?,
            };
            if finished {
                return Ok(());
            }
        }
    }

    fn finish_lz_member(&mut self, bits: &mut BitReader) -> Result<bool> {
        if !self.in_lz_block {
            return Ok(true);
        }
        let symbol = self.main.decode(bits)?;
        if symbol != 256 {
            return Err(Error::corrupted("rar29: LZ member has trailing data"));
        }
        match self.read_end_of_block(bits)? {
            BlockEnd::SameFileNewTable => {
                self.read_tables(bits)?;
                self.in_lz_block = true;
                Ok(false)
            }
            BlockEnd::NewFileKeepTables | BlockEnd::NewFileNewTables => Ok(true),
        }
    }

    fn finish_ppmd_member(&mut self, bits: &mut BitReader) -> Result<bool> {
        let symbol = self.ppmd_required_symbol(bits)?;
        if symbol != self.ppmd_esc {
            return Err(Error::corrupted("rar29: PPMd member has trailing data"));
        }
        let next = self.ppmd_required_symbol(bits)?;
        match next {
            2 => {
                self.in_lz_block = false;
                Ok(true)
            }
            0 => {
                self.in_lz_block = false;
                self.read_tables(bits)?;
                self.in_lz_block = true;
                Ok(false)
            }
            _ => Err(Error::corrupted("rar29: PPMd member has trailing data")),
        }
    }

    fn read_end_of_block(&mut self, bits: &mut BitReader) -> Result<BlockEnd> {
        let end = if bits.read_bit()? != 0 {
            self.in_lz_block = false;
            BlockEnd::SameFileNewTable
        } else if bits.read_bit()? != 0 {
            self.in_lz_block = false;
            BlockEnd::NewFileNewTables
        } else {
            self.in_lz_block = true;
            BlockEnd::NewFileKeepTables
        };
        self.last_block_end = Some(end);
        Ok(end)
    }

    fn read_offset(&mut self, bits: &mut BitReader) -> Result<usize> {
        let slot = self.offsets.decode(bits)?;
        let mut offset = OFFSET_BASES[slot] + 1;
        let extra_bits = OFFSET_BITS[slot];
        if extra_bits != 0 {
            if slot > 9 {
                if extra_bits > 4 {
                    offset += (bits.read_bits(extra_bits - 4)? as usize) << 4;
                }
                if self.low_offset_repeats > 0 {
                    self.low_offset_repeats -= 1;
                    offset += self.last_low_offset;
                } else {
                    let low = self.low_offsets.decode(bits)?;
                    if low == 16 {
                        self.low_offset_repeats = 15;
                        offset += self.last_low_offset;
                    } else {
                        self.last_low_offset = low;
                        offset += low;
                    }
                }
            } else {
                offset += bits.read_bits(extra_bits)? as usize;
            }
        }
        Ok(offset)
    }

    fn read_vm_code(&mut self, bits: &mut BitReader) -> Result<()> {
        let first_byte = bits.read_bits(8)?;
        let mut len = (first_byte & 7) + 1;
        if len == 7 {
            len = bits.read_bits(8)? + 7;
        } else if len == 8 {
            len = bits.read_bits(16)?;
        }
        let mut data = Vec::with_capacity(len as usize);
        for _ in 0..len {
            data.push(bits.read_bits(8)? as u8);
        }
        self.parse_vm_code(first_byte, &data)
    }

    fn read_vm_code_ppmd(&mut self, bits: &mut BitReader) -> Result<()> {
        let first_byte = u32::from(self.ppmd_required_byte(bits)?);
        let mut len = (first_byte & 7) + 1;
        if len == 7 {
            len = u32::from(self.ppmd_required_byte(bits)?) + 7;
        } else if len == 8 {
            len = (u32::from(self.ppmd_required_byte(bits)?) << 8)
                | u32::from(self.ppmd_required_byte(bits)?);
        }
        let mut data = Vec::with_capacity(len as usize);
        for _ in 0..len {
            data.push(self.ppmd_required_byte(bits)?);
        }
        self.parse_vm_code(first_byte, &data)
    }

    fn parse_vm_code(&mut self, first_byte: u32, data: &[u8]) -> Result<()> {
        let mut vm = BitReader::new(data);
        let program_index = if first_byte & 0x80 != 0 {
            let value = vm.read_encoded_u32()?;
            if value == 0 {
                self.filters.clear();
                self.programs.clear();
                0
            } else {
                usize::try_from(value - 1)
                    .map_err(|_| Error::corrupted("rar29: VM program index overflows"))?
            }
        } else {
            self.last_filter
        };
        if program_index > self.programs.len() {
            return Err(Error::corrupted("rar29: VM program index is invalid"));
        }
        self.last_filter = program_index;
        let new_program = program_index == self.programs.len();
        let mut block_start = vm.read_encoded_u32()? as usize;
        if first_byte & 0x40 != 0 {
            block_start += 258;
        }
        block_start = self
            .current_pos()
            .checked_add(block_start)
            .ok_or_else(|| Error::corrupted("rar29: VM block start overflows"))?;
        let mut block_size = self
            .programs
            .get(program_index)
            .map(|program| program.block_size)
            .unwrap_or(0);
        if first_byte & 0x20 != 0 {
            block_size = vm.read_encoded_u32()? as usize;
        }
        let mut regs = [0u32; 7];
        regs[3] = 0x3c000;
        regs[4] = block_size as u32;
        if let Some(program) = self.programs.get(program_index) {
            regs[5] = program.exec_count;
        }
        if first_byte & 0x10 != 0 {
            let mask = vm.read_bits(7)?;
            for (index, reg) in regs.iter_mut().enumerate() {
                if mask & (1 << index) != 0 {
                    *reg = vm.read_encoded_u32()?;
                }
            }
        }
        if new_program {
            if self.programs.len() >= MAX_VM_PROGRAMS {
                return Err(Error::corrupted("rar29: VM program limit exceeded"));
            }
            let code_size = vm.read_encoded_u32()? as usize;
            if code_size == 0 {
                return Err(Error::corrupted("rar29: VM code is empty"));
            }
            if code_size >= MAX_VM_CODE_SIZE {
                return Err(Error::corrupted("rar29: VM code is too large"));
            }
            let mut code = Vec::with_capacity(code_size);
            for _ in 0..code_size {
                code.push(vm.read_bits(8)? as u8);
            }
            let kind = match identify_standard_filter(&code) {
                Some(standard) => RarVmKind::Standard(standard),
                None => RarVmKind::Generic(
                    VmProgram::parse(&code)
                        .map_err(|_| Error::corrupted("rar29: VM program is invalid"))?,
                ),
            };
            self.programs.push(RarVmProgram {
                kind,
                block_size,
                exec_count: 0,
                globals: Vec::new(),
            });
        } else {
            let program = &mut self.programs[program_index];
            program.exec_count = program.exec_count.wrapping_add(1);
            program.block_size = block_size;
        }
        let mut global_data = Vec::new();
        if first_byte & 0x08 != 0 {
            let data_size = vm.read_encoded_u32()? as usize;
            if data_size > MAX_VM_USER_GLOBAL_DATA {
                return Err(Error::corrupted("rar29: VM global data is too large"));
            }
            global_data.resize(64, 0);
            for _ in 0..data_size {
                global_data.push(vm.read_bits(8)? as u8);
            }
        }
        if self.filters.len() >= MAX_VM_FILTERS {
            return Err(Error::corrupted("rar29: VM filter limit exceeded"));
        }
        self.filters.push(RarVmFilter {
            program: program_index,
            start: block_start,
            size: block_size,
            regs,
            global_data,
        });
        Ok(())
    }

    fn apply_filters(&mut self, start: usize, end: usize) -> Result<Vec<u8>> {
        for filter in &self.filters {
            let filter_end = filter
                .start
                .checked_add(filter.size)
                .ok_or_else(|| Error::corrupted("rar29: VM filter size overflows"))?;
            if filter_end > end {
                return Err(Error::corrupted("rar29: VM filter extends beyond output"));
            }
            if filter.start < start {
                return Err(Error::corrupted("rar29: VM filter starts before file"));
            }
        }
        let mut out = Vec::with_capacity(end - start);
        let mut pos = start;
        let mut index = 0usize;
        while index < self.filters.len() {
            let filter_start = self.filters[index].start;
            let filter_size = self.filters[index].size;
            if filter_start < pos {
                return Err(Error::corrupted("rar29: VM filters partially overlap"));
            }
            out.extend_from_slice(&self.history[self.rel(pos)..self.rel(filter_start)]);
            let mut block =
                self.history[self.rel(filter_start)..self.rel(filter_start + filter_size)].to_vec();
            let file_offset = (filter_start - start) as u32;
            loop {
                let program_index = self.filters[index].program;
                let regs = self.filters[index].regs;
                let filter_globals = self.filters[index].global_data.clone();
                let program = self
                    .programs
                    .get_mut(program_index)
                    .ok_or_else(|| Error::corrupted("rar29: VM program is missing"))?;
                match &mut program.kind {
                    RarVmKind::Standard(standard) => {
                        apply_standard_filter(*standard, &mut block, file_offset, &regs)?;
                    }
                    RarVmKind::Generic(generic) => {
                        let globals = if filter_globals.is_empty() {
                            program.globals.clone()
                        } else {
                            filter_globals.clone()
                        };
                        let result = generic.execute(&VmInvocation {
                            input: &block,
                            regs,
                            global_data: &globals,
                            file_offset: u64::from(file_offset),
                            exec_count: program.exec_count,
                        })?;
                        program.globals = result.globals;
                        block = result.output;
                    }
                }
                index += 1;
                match self.filters.get(index) {
                    Some(next) if next.start == filter_start && next.size == block.len() => {}
                    _ => break,
                }
            }
            out.extend_from_slice(&block);
            pos = filter_start + filter_size;
        }
        out.extend_from_slice(&self.history[self.rel(pos)..self.rel(end)]);
        Ok(out)
    }

    fn copy_match(&mut self, length: usize, offset: usize, target: usize) -> Result<()> {
        let current = self.current_pos();
        if length > target - current {
            return Err(Error::corrupted(
                "rar29: member produces more output than its declared size",
            ));
        }
        // 사전 시작보다 앞을 가리키는 매치는 0으로 채운다 (UnRAR와 동일).
        if offset > current {
            let at = self.history.len();
            self.history.resize(at + length, 0);
            return Ok(());
        }
        if offset == 0 || offset > MAX_HISTORY {
            return Err(Error::corrupted("rar29: match distance is out of range"));
        }
        let start_abs = current
            .checked_sub(offset)
            .ok_or_else(|| Error::corrupted("rar29: match distance is out of range"))?;
        if start_abs < self.base_offset {
            return Err(Error::corrupted("rar29: match distance is out of range"));
        }
        let start = start_abs - self.base_offset;
        for i in 0..length {
            let byte = self.history[start + i];
            self.history.push(byte);
        }
        Ok(())
    }

    fn push_old_offset(&mut self, offset: usize) {
        self.old_offsets[3] = self.old_offsets[2];
        self.old_offsets[2] = self.old_offsets[1];
        self.old_offsets[1] = self.old_offsets[0];
        self.old_offsets[0] = offset;
    }

    fn rotate_old_offset(&mut self, index: usize) {
        let value = self.old_offsets[index];
        for i in (1..=index).rev() {
            self.old_offsets[i] = self.old_offsets[i - 1];
        }
        self.old_offsets[0] = value;
    }
}

fn fill_levels(levels: &mut [u8], pos: &mut usize, count: usize, value: u8) -> Result<()> {
    let end = pos
        .checked_add(count)
        .ok_or_else(|| Error::corrupted("rar29: table run overflows"))?
        .min(levels.len());
    for item in &mut levels[*pos..end] {
        *item = value;
    }
    *pos = end;
    Ok(())
}
