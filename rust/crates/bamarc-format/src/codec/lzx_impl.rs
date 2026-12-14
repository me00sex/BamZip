// LZX 압축을 푸는 자체 디코더 모듈

use std::collections::VecDeque;

const NUM_LEN_SLOTS: usize = 8;
const NUM_LEN_SYMBOLS: usize = 249;
const MAIN_TABLE_SIZE: usize = 656;
const NUM_POS_SLOTS_MAX: usize = 50;
const LINEAR_BITS: u32 = 17;

#[derive(Debug)]
enum LzxErr {
    Insufficient,
    Msg(String),
}

type LzxResult<T> = Result<T, LzxErr>;

fn msg(s: &str) -> LzxErr {
    LzxErr::Msg(s.to_string())
}

// 16비트 리틀엔디언 단어를 최상위 비트부터 읽는 비트 입력이다.
#[derive(Default)]
struct BitIo {
    backlog: VecDeque<u8>,
    cur_word: u32,
    cur_left: u32,
}

impl BitIo {
    fn feed(&mut self, data: &[u8]) {
        self.backlog.extend(data.iter().copied());
    }

    fn read_bits(&mut self, n: u32) -> LzxResult<u32> {
        let mut val: u32 = 0;
        let mut need = n;
        while need > 0 {
            if self.cur_left == 0 {
                let lo = self.backlog.pop_front().ok_or(LzxErr::Insufficient)?;
                let hi = match self.backlog.pop_front() {
                    Some(v) => v,
                    None => {
                        self.backlog.push_front(lo);
                        return Err(LzxErr::Insufficient);
                    }
                };
                self.cur_word = (lo as u32) | ((hi as u32) << 8);
                self.cur_left = 16;
            }
            let take = need.min(self.cur_left);
            let shift = self.cur_left - take;
            val = (val << take) | ((self.cur_word >> shift) & ((1u32 << take) - 1));
            self.cur_left -= take;
            self.cur_word &= if self.cur_left >= 32 {
                !0
            } else {
                (1u32 << self.cur_left) - 1
            };
            need -= take;
        }
        Ok(val)
    }

    fn read_byte(&mut self) -> LzxResult<u8> {
        self.backlog.pop_front().ok_or(LzxErr::Insufficient)
    }

    fn align_to_word(&mut self) {
        self.cur_left = 0;
        self.cur_word = 0;
    }
}

// 캐논니컬 허프만 트리이다.
struct Huff {
    counts: [u16; 17],
    first_code: [u32; 17],
    offsets: [u32; 17],
    symbols: Vec<u16>,
    max_len: u32,
    empty: bool,
}

impl Huff {
    fn build(lengths: &[u8], allow_empty: bool) -> LzxResult<Self> {
        let mut counts = [0u16; 17];
        for &len in lengths {
            if len > 16 {
                return Err(msg("lzx: code length too large"));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        if total == 0 {
            if allow_empty {
                return Ok(Self {
                    counts,
                    first_code: [0; 17],
                    offsets: [0; 17],
                    symbols: Vec::new(),
                    max_len: 0,
                    empty: true,
                });
            }
            return Err(msg("lzx: empty huffman tree"));
        }
        let max_len = (1..=16usize).rev().find(|&l| counts[l] > 0).unwrap() as u32;
        // 완전한 트리인지 검사한다.
        let mut kraft: u32 = 0;
        for len in 1..=16u32 {
            if counts[len as usize] > 0 {
                kraft += (counts[len as usize] as u32) << (max_len - len);
            }
        }
        if kraft != (1u32 << max_len) {
            return Err(msg("lzx: incomplete huffman tree"));
        }
        let mut first_code = [0u32; 17];
        let mut code: u32 = 0;
        for len in 1..=16usize {
            first_code[len] = code;
            code = (code + counts[len] as u32) << 1;
        }
        let mut offsets = [0u32; 17];
        let mut running: u32 = 0;
        for len in 1..=16usize {
            offsets[len] = running;
            running += counts[len] as u32;
        }
        let mut symbols = Vec::with_capacity(total);
        for len in 1..=16u8 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l == len {
                    symbols.push(sym as u16);
                }
            }
        }
        Ok(Self {
            counts,
            first_code,
            offsets,
            symbols,
            max_len,
            empty: false,
        })
    }

    fn decode(&self, bits: &mut BitIo) -> LzxResult<u16> {
        if self.empty {
            return Err(msg("lzx: decode from empty huffman tree"));
        }
        let mut code: u32 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | bits.read_bits(1)?;
            let count = self.counts[len as usize] as u32;
            if count > 0 && code >= self.first_code[len as usize] {
                let idx = self.first_code[len as usize];
                let pos = code - idx;
                if pos < count {
                    let off = self.offsets[len as usize] as usize;
                    return Ok(self.symbols[off + pos as usize]);
                }
            }
        }
        Err(msg("lzx: bad huffman code"))
    }
}

// 길이 표를 읽어 채운다.
fn read_table(bits: &mut BitIo, levels: &mut [u8]) -> LzxResult<()> {
    let mut lens = [0u8; 20];
    for len in lens.iter_mut() {
        *len = bits.read_bits(4)? as u8;
    }
    let huff = Huff::build(&lens, false)?;
    let mut i = 0usize;
    while i < levels.len() {
        let sym = huff.decode(bits)?;
        if sym <= 16 {
            let delta = levels[i] as i32 - sym as i32;
            levels[i] = (if delta < 0 { delta + 17 } else { delta }) as u8;
            i += 1;
            continue;
        }
        let (num, value): (usize, u8) = if sym < 19 {
            // 17은 0을, 18은 0을 더 많이 반복한다.
            let nbits = (4 + (sym - 17)) as u32;
            let read = bits.read_bits(nbits)? as usize;
            let num = read + ((sym as usize) << 4) - (17usize << 4) + 4;
            (num, 0)
        } else {
            // 19는 이전 길이와 같은 값을 반복한다.
            let read = bits.read_bits(1)? as usize;
            let num = read + 4;
            let sym2 = huff.decode(bits)?;
            if sym2 > 16 {
                return Err(msg("lzx: bad repeated length"));
            }
            let delta = levels[i] as i32 - sym2 as i32;
            let value = (if delta < 0 { delta + 17 } else { delta }) as u8;
            (num, value)
        };
        if num > levels.len() - i {
            return Err(msg("lzx: length run overflow"));
        }
        for slot in levels.iter_mut().take(i + num).skip(i) {
            *slot = value;
        }
        i += num;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    None,
    Compressed { remaining: usize },
    Uncompressed { remaining: usize },
}

/// LZX 디코더이다. CAB 데이터 블록 단위로 나눠 넣을 수 있다.
pub struct LzxDecoder {
    window_bits: u32,
    window_size: usize,
    window: Vec<u8>,
    abs_pos: usize,
    returned_pos: usize,
    bits: BitIo,
    started: bool,
    intel_size: u32,
    pending_skip: bool,
    mode: BlockMode,
    uncomp_total: usize,
    main_levels: [u8; MAIN_TABLE_SIZE],
    len_levels: [u8; NUM_LEN_SYMBOLS],
    main_huff: Option<Huff>,
    len_huff: Option<Huff>,
    align_huff: Option<Huff>,
    aligned_active: bool,
    extra_base: [u8; NUM_POS_SLOTS_MAX],
    reps_base: [u32; NUM_POS_SLOTS_MAX],
    extra: [u8; NUM_POS_SLOTS_MAX],
    reps: [u32; 3],
}

impl LzxDecoder {
    pub fn new(window_bits: u32) -> Self {
        let window_size = 1usize << window_bits.min(21);
        let mut extra_base = [0u8; NUM_POS_SLOTS_MAX];
        let mut reps_base = [0u32; NUM_POS_SLOTS_MAX];
        let mut a: u32 = 0;
        let mut delta: u32 = 1;
        for i in 0..17u32 {
            extra_base[(2 * i + 2) as usize] = i as u8;
            extra_base[(2 * i + 3) as usize] = i as u8;
            reps_base[(2 * i + 2) as usize] = a;
            a += delta;
            reps_base[(2 * i + 3) as usize] = a;
            a += delta;
            delta *= 2;
        }
        for slot in 36..NUM_POS_SLOTS_MAX {
            extra_base[slot] = LINEAR_BITS as u8;
            reps_base[slot] = a;
            a += 1u32 << LINEAR_BITS;
        }
        Self {
            window_bits,
            window_size,
            window: vec![0u8; window_size],
            abs_pos: 0,
            returned_pos: 0,
            bits: BitIo::default(),
            started: false,
            intel_size: 0,
            pending_skip: false,
            mode: BlockMode::None,
            uncomp_total: 0,
            main_levels: [0u8; MAIN_TABLE_SIZE],
            len_levels: [0u8; NUM_LEN_SYMBOLS],
            main_huff: None,
            len_huff: None,
            align_huff: None,
            aligned_active: false,
            extra_base,
            reps_base,
            extra: extra_base,
            reps: [1, 1, 1],
        }
    }

    fn num_pos_len_slots(&self) -> usize {
        let n = if self.window_bits < 20 {
            self.window_bits as usize
        } else {
            17 + (1usize << (self.window_bits - 18))
        };
        n * 16
    }

    fn num_pos_slots(&self) -> usize {
        self.num_pos_len_slots() / NUM_LEN_SLOTS
    }

    fn push_byte(&mut self, b: u8) {
        let idx = self.abs_pos % self.window_size;
        self.window[idx] = b;
        self.abs_pos += 1;
    }

    fn start_stream(&mut self) -> LzxResult<()> {
        if self.started {
            return Ok(());
        }
        if !(15..=21).contains(&self.window_bits) {
            return Err(msg("lzx: bad window size"));
        }
        self.reps = [1, 1, 1];
        if self.bits.read_bits(1)? != 0 {
            let hi = self.bits.read_bits(16)?;
            let lo = self.bits.read_bits(16)?;
            self.intel_size = (hi << 16) | lo;
        }
        self.started = true;
        Ok(())
    }

    fn read_block_header(&mut self) -> LzxResult<()> {
        if self.pending_skip {
            self.bits.read_byte()?;
            self.pending_skip = false;
        }
        let block_type = self.bits.read_bits(3)?;
        let block_size = ((self.bits.read_bits(16)? << 8) | self.bits.read_bits(8)?) as usize;
        match block_type {
            1 | 2 => {
                self.aligned_active = false;
                self.align_huff = None;
                self.extra = self.extra_base;
                if block_type == 2 {
                    let mut levels = [0u8; 8];
                    for len in levels.iter_mut() {
                        *len = self.bits.read_bits(3)? as u8;
                    }
                    if levels.iter().any(|&l| l != 3) {
                        self.aligned_active = true;
                        self.align_huff = Some(Huff::build(&levels, false)?);
                        for i in 3..17usize {
                            self.extra[2 * i + 2] = (i - 3) as u8;
                            self.extra[2 * i + 3] = (i - 3) as u8;
                        }
                        for slot in 38..NUM_POS_SLOTS_MAX {
                            self.extra[slot] = (LINEAR_BITS - 3) as u8;
                        }
                    }
                }
                let npl = self.num_pos_len_slots();
                read_table(&mut self.bits, &mut self.main_levels[..256])?;
                read_table(&mut self.bits, &mut self.main_levels[256..256 + npl])?;
                for slot in self.main_levels.iter_mut().skip(256 + npl) {
                    *slot = 0;
                }
                self.main_huff = Some(Huff::build(&self.main_levels, false)?);
                read_table(&mut self.bits, &mut self.len_levels)?;
                self.len_huff = Some(Huff::build(&self.len_levels, true)?);
                self.mode = BlockMode::Compressed {
                    remaining: block_size,
                };
                Ok(())
            }
            3 => {
                self.bits.align_to_word();
                let mut reps = [0u32; 3];
                for rep in reps.iter_mut() {
                    let mut bytes = [0u8; 4];
                    for b in bytes.iter_mut() {
                        *b = self.bits.read_byte()?;
                    }
                    *rep = u32::from_le_bytes(bytes);
                    if *rep == 0 || *rep as usize > self.window_size.saturating_sub(3) {
                        return Err(msg("lzx: bad repeated offset in raw block"));
                    }
                }
                self.reps = reps;
                self.uncomp_total = block_size;
                self.mode = BlockMode::Uncompressed {
                    remaining: block_size,
                };
                Ok(())
            }
            _ => Err(msg("lzx: bad block type")),
        }
    }

    fn decode_symbol(&mut self) -> LzxResult<usize> {
        let sym = match self.main_huff.as_ref() {
            Some(h) => h.decode(&mut self.bits)?,
            None => return Err(msg("lzx: no main tree")),
        } as usize;
        if sym < 256 {
            self.push_byte(sym as u8);
            return Ok(1);
        }
        let v = sym - 256;
        let pos_slot = v / NUM_LEN_SLOTS;
        let len_slot = v % NUM_LEN_SLOTS;
        if pos_slot >= self.num_pos_slots() {
            return Err(msg("lzx: position slot out of range"));
        }
        let mut len = len_slot + 2;
        if len_slot == NUM_LEN_SLOTS - 1 {
            let ls = match self.len_huff.as_ref() {
                Some(h) => h.decode(&mut self.bits)?,
                None => return Err(msg("lzx: no length tree")),
            } as usize;
            len = ls + NUM_LEN_SLOTS - 1 + 2;
        }
        let dist: usize = if pos_slot < 3 {
            let d = self.reps[pos_slot] as usize;
            self.reps[pos_slot] = self.reps[0];
            d
        } else {
            let mut d = self.reps_base[pos_slot] as usize;
            self.reps[2] = self.reps[1];
            self.reps[1] = self.reps[0];
            let nbits = self.extra[pos_slot] as u32;
            if self.aligned_active && d >= 14 {
                let extra_val = self.bits.read_bits(nbits)? as usize;
                d += extra_val << 3;
                let align_val = match self.align_huff.as_ref() {
                    Some(h) => h.decode(&mut self.bits)? as usize,
                    None => return Err(msg("lzx: no align tree")),
                };
                d += align_val;
            } else {
                d += self.bits.read_bits(nbits)? as usize;
            }
            d
        };
        self.reps[0] = dist as u32;
        if dist == 0 || dist > self.window_size {
            return Err(msg("lzx: match distance out of range"));
        }
        if self.abs_pos < dist && self.abs_pos < self.window_size {
            return Err(msg("lzx: match before window start"));
        }
        let ws = self.window_size;
        let mut src = (self.abs_pos % ws + ws - (dist % ws)) % ws;
        for _ in 0..len {
            let b = self.window[src];
            self.push_byte(b);
            src = (src + 1) % ws;
        }
        Ok(len)
    }

    fn convert_segment(&mut self, start: usize, end: usize) {
        if self.intel_size == 0 || end <= start {
            return;
        }
        let ws = self.window_size;
        let mut seg: Vec<u8> = (start..end).map(|p| self.window[p % ws]).collect();
        e8_convert(&mut seg, start as u32, self.intel_size);
        for (i, b) in seg.iter().enumerate() {
            self.window[(start + i) % ws] = *b;
        }
    }

    /// 압축 자료 한 덩어리를 풀어 기대 길이만큼의 출력을 만든다.
    pub fn decompress_next(&mut self, input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
        self.bits.feed(input);
        let seg_start = self.returned_pos;
        let seg_end = seg_start + expected;
        let result = self.decompress_inner(seg_end);
        match result {
            Ok(()) => {
                self.convert_segment(seg_start, seg_end);
                self.returned_pos = seg_end;
                let ws = self.window_size;
                Ok((seg_start..seg_end).map(|p| self.window[p % ws]).collect())
            }
            Err(LzxErr::Insufficient) => Err("lzx: insufficient input".to_string()),
            Err(LzxErr::Msg(m)) => Err(m),
        }
    }

    fn decompress_inner(&mut self, target: usize) -> LzxResult<()> {
        self.start_stream()?;
        loop {
            match self.mode {
                BlockMode::Compressed { remaining: 0 } => self.mode = BlockMode::None,
                BlockMode::Uncompressed { remaining: 0 } => {
                    if self.uncomp_total % 2 == 1 {
                        self.pending_skip = true;
                    }
                    self.mode = BlockMode::None;
                }
                _ => {}
            }
            if self.abs_pos >= target {
                return Ok(());
            }
            match self.mode {
                BlockMode::None => {
                    self.read_block_header()?;
                }
                BlockMode::Compressed { remaining } => {
                    let made = self.decode_symbol()?;
                    if made > remaining {
                        return Err(msg("lzx: match exceeds block size"));
                    }
                    self.mode = BlockMode::Compressed {
                        remaining: remaining - made,
                    };
                }
                BlockMode::Uncompressed { remaining } => {
                    let need = target - self.abs_pos;
                    let take = remaining.min(need).min(self.bits.backlog.len());
                    if take == 0 {
                        return Err(LzxErr::Insufficient);
                    }
                    for _ in 0..take {
                        let b = self.bits.read_byte()?;
                        self.push_byte(b);
                    }
                    self.mode = BlockMode::Uncompressed {
                        remaining: remaining - take,
                    };
                }
            }
        }
    }

}

// E8 호출 상대 주소를 절대 주소로 되돌린다.
fn e8_convert(data: &mut [u8], processed: u32, translation_size: u32) {
    let size = data.len();
    if size <= 10 || translation_size == 0 {
        return;
    }
    let mut i = 0usize;
    while i + 5 <= size - 6 {
        if data[i] == 0xE8 {
            let mut v = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
            let pos = 0u32.wrapping_sub(processed).wrapping_sub((i + 5) as u32);
            if v < translation_size {
                v = v.wrapping_add(pos.wrapping_add(1));
            } else if v > pos {
                v = v.wrapping_add(translation_size);
            }
            data[i + 1..i + 5].copy_from_slice(&v.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}
