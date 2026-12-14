//! RAR PPMd 변형 디코더 (PPMd-H 계열 모델).
//!
//! RAR 2.9 PPMd 블록용 모델이다. 참조 구현의 서브앨로케이터 시뮬레이션을
//! 그대로 따라 모델 재시작 시점을 일치시킨다. 상태 배열의 실저장은
//! 별도 아레나를 쓰며 재활용 정책은 논리 상태에 영향을 주지 않는다.

use std::collections::HashMap;

use crate::error::{Error, Result};

const MAX_FREQ: u32 = 124;
const MIN_MODEL_CONTEXTS: usize = 1;
const ALLOC_UNIT_BYTES: usize = 12;
const N_BUCKETS: usize = 38;
const MAX_BUCKET_UNITS: usize = 128;
const GLUE_RESET: u32 = 255;
const NULL_OFFSET: u32 = u32::MAX;
const BIN_SCALE: u32 = 1 << 14;
const INT_BITS: u32 = 7;
const PERIOD_BITS: u8 = 7;
const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;
const INIT_BIN_ESC: [u16; 8] = [
    0x3cdd, 0x1f3f, 0x59bf, 0x48f3, 0x64a1, 0x5abc, 0x6632, 0x6051,
];
const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

pub trait PpmdByteReader {
    fn read_ppmd_byte(&mut self) -> Result<u8>;
}

fn corrupt(message: &'static str) -> Error {
    Error::corrupted(message)
}

// 버킷 표: i in 0..38, step = i>=12 ? 4 : i/4+1; index_to_units[i]는 누적값.
fn build_alloc_tables() -> ([u8; MAX_BUCKET_UNITS], [u8; N_BUCKETS]) {
    let mut units_to_index = [0u8; MAX_BUCKET_UNITS];
    let mut index_to_units = [0u8; N_BUCKETS];
    let mut k: usize = 0;
    for i in 0..N_BUCKETS {
        let step = if i >= 12 { 4 } else { i / 4 + 1 };
        for _ in 0..step {
            units_to_index[k] = i as u8;
            k += 1;
        }
        index_to_units[i] = if k > u8::MAX as usize {
            u8::MAX
        } else {
            k as u8
        };
    }
    (units_to_index, index_to_units)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllocSide {
    Lo,
    Hi,
}

// 참조 서브앨로케이터의 시뮬레이션. 문맥 헤더는 Hi쪽, 상태 배열은 Lo쪽에서
// 자란다. 풀 크기와 텍스트 경계가 모델 재시작 시점을 결정한다.
#[derive(Debug)]
struct Suballocator {
    size_bytes: usize,
    pool_units: u32,
    rem: u32,
    text_capacity_bytes: usize,
    units_start: u32,
    lo_bump: u32,
    hi_bump: u32,
    free_lists: Vec<Vec<u32>>,
    glue_count: u32,
    unbounded: bool,
}

impl Suballocator {
    fn new() -> Self {
        Self {
            size_bytes: 0,
            pool_units: 0,
            rem: 0,
            text_capacity_bytes: 0,
            units_start: 0,
            lo_bump: 0,
            hi_bump: 0,
            free_lists: vec![Vec::new(); N_BUCKETS],
            glue_count: 0,
            unbounded: true,
        }
    }

    fn reset(&mut self, pool_bytes: usize) {
        let pool_units = (pool_bytes / ALLOC_UNIT_BYTES).min(u32::MAX as usize - 1) as u32;
        let text_units = (pool_bytes / 8 / ALLOC_UNIT_BYTES) as u32;
        let units_region = text_units.saturating_mul(7).min(pool_units);
        self.size_bytes = pool_bytes;
        self.pool_units = pool_units;
        self.rem = (pool_bytes % ALLOC_UNIT_BYTES) as u32;
        self.units_start = pool_units - units_region;
        self.lo_bump = self.units_start;
        self.hi_bump = pool_units;
        self.text_capacity_bytes =
            self.units_start as usize * ALLOC_UNIT_BYTES + self.rem as usize;
        for list in &mut self.free_lists {
            list.clear();
        }
        self.glue_count = 0;
        self.unbounded = pool_bytes == 0;
    }

    fn bucket_for(units: usize) -> Option<usize> {
        if units == 0 || units > MAX_BUCKET_UNITS {
            return None;
        }
        Some(build_alloc_tables().0[units - 1] as usize)
    }

    fn bucket_units(bucket: usize) -> usize {
        build_alloc_tables().1[bucket] as usize
    }

    fn try_alloc(&mut self, units: usize, side: AllocSide, text_len_bytes: usize) -> Option<u32> {
        self.try_alloc_reserving_release(units, side, text_len_bytes, None)
    }

    fn try_alloc_reserving_release(
        &mut self,
        units: usize,
        side: AllocSide,
        text_len_bytes: usize,
        release: Option<usize>,
    ) -> Option<u32> {
        let _ = release;
        let bucket = Self::bucket_for(units)?;
        // 쪽에 따라 순서가 다르다: Hi는 범프 우선, Lo는 자유 목록 우선.
        match side {
            AllocSide::Hi => {
                if let Some(offset) = self.try_bump(bucket, side) {
                    return Some(offset);
                }
                if let Some(offset) = self.free_lists[bucket].pop() {
                    return Some(offset);
                }
            }
            AllocSide::Lo => {
                if let Some(offset) = self.free_lists[bucket].pop() {
                    return Some(offset);
                }
                if let Some(offset) = self.try_bump(bucket, side) {
                    return Some(offset);
                }
            }
        }
        if self.glue_count == 0 {
            self.glue_inner();
            self.glue_count = GLUE_RESET;
            if let Some(offset) = self.free_lists[bucket].pop() {
                return Some(offset);
            }
        }
        for i in (bucket + 1)..N_BUCKETS {
            if let Some(&offset) = self.free_lists[i].last() {
                let large_size = Self::bucket_units(i) as u32;
                let need = Self::bucket_units(bucket) as u32;
                let leftover = large_size - need;
                self.free_lists[i].pop();
                self.emit_run_admitted(offset + need, leftover);
                return Some(offset);
            }
        }
        self.glue_count = self.glue_count.saturating_sub(1);
        self.fallback_bump(bucket, text_len_bytes)
    }

    fn fallback_bump(&mut self, bucket: usize, text_len_bytes: usize) -> Option<u32> {
        let need_units = Self::bucket_units(bucket) as u32;
        let need_bytes = need_units as u64 * ALLOC_UNIT_BYTES as u64;
        let units_start_bytes =
            self.units_start as u64 * ALLOC_UNIT_BYTES as u64 + self.rem as u64;
        if units_start_bytes <= text_len_bytes as u64 + need_bytes {
            return None;
        }
        let new_units_start = self.units_start - need_units;
        self.units_start = new_units_start;
        self.text_capacity_bytes =
            new_units_start as usize * ALLOC_UNIT_BYTES + self.rem as usize;
        Some(new_units_start)
    }

    fn try_bump(&mut self, bucket: usize, side: AllocSide) -> Option<u32> {
        let block = Self::bucket_units(bucket) as u32;
        if self.unbounded {
            let off = self.lo_bump;
            self.lo_bump = self.lo_bump.saturating_add(block);
            return Some(off);
        }
        if self.hi_bump.saturating_sub(self.lo_bump) < block {
            return None;
        }
        match side {
            AllocSide::Lo => {
                let off = self.lo_bump;
                self.lo_bump += block;
                Some(off)
            }
            AllocSide::Hi => {
                self.hi_bump -= block;
                Some(self.hi_bump)
            }
        }
    }

    fn try_free(&mut self, offset: u32, units: usize) {
        if offset == NULL_OFFSET {
            return;
        }
        if let Some(bucket) = Self::bucket_for(units) {
            self.free_lists[bucket].push(offset);
        }
    }

    fn try_split_in_place(&mut self, base_offset: u32, old_units: u32, new_units: u32) {
        self.emit_run_admitted(base_offset + new_units, old_units - new_units);
    }

    fn glue_inner(&mut self) {
        // 참조 순서: 버킷 역순, 각 버킷은 오래된 것부터 나열한다.
        let mut list: Vec<(u32, u32)> = Vec::new();
        for bucket in (0..N_BUCKETS).rev() {
            let nu = Self::bucket_units(bucket) as u32;
            for &off in &self.free_lists[bucket] {
                list.push((off, nu));
            }
        }
        if list.is_empty() {
            return;
        }
        let mut nu_at: HashMap<u32, u32> = list.iter().copied().collect();
        for &(off, _) in &list {
            let mut cur = match nu_at.get(&off) {
                Some(&n) if n != 0 => n,
                _ => continue,
            };
            loop {
                let next_off = off + cur;
                match nu_at.get(&next_off) {
                    Some(&n2) => {
                        let new = cur + n2;
                        if new >= 0x10000 {
                            break;
                        }
                        cur = new;
                        nu_at.insert(next_off, 0);
                    }
                    None => break,
                }
            }
            nu_at.insert(off, cur);
        }
        for free in &mut self.free_lists {
            free.clear();
        }
        for &(off, _) in &list {
            if let Some(&nu) = nu_at.get(&off).filter(|&&nu| nu != 0) {
                self.emit_run_admitted(off, nu);
            }
        }
    }

    fn visit_run(mut offset: u32, mut remaining: u32, mut visit: impl FnMut(usize, u32)) {
        const LAST_BUCKET: usize = N_BUCKETS - 1;
        while remaining > MAX_BUCKET_UNITS as u32 {
            visit(LAST_BUCKET, offset);
            offset += MAX_BUCKET_UNITS as u32;
            remaining -= MAX_BUCKET_UNITS as u32;
        }
        let mut i = Self::bucket_for(remaining as usize).expect("run remainder fits a bucket");
        if Self::bucket_units(i) as u32 != remaining {
            let k = Self::bucket_units(i - 1) as u32;
            visit((remaining - k - 1) as usize, offset + k);
            i -= 1;
        }
        visit(i, offset);
    }

    fn emit_run_admitted(&mut self, offset: u32, units: u32) {
        Self::visit_run(offset, units, |bucket, offset| {
            self.free_lists[bucket].push(offset);
        });
    }

    fn text_has_room(&self, text_len: usize) -> bool {
        self.text_capacity_bytes == 0 || text_len < self.text_capacity_bytes
    }
}

#[derive(Debug, Clone, Copy)]
struct State {
    symbol: u8,
    freq: u8,
    successor: Successor,
}

impl State {
    const EMPTY: Self = Self {
        symbol: 0,
        freq: 0,
        successor: Successor::None,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Successor {
    None,
    Raw(u32),
    Context(u32),
}

impl Successor {
    fn raw(position: usize) -> Result<Self> {
        u32::try_from(position)
            .map(Self::Raw)
            .map_err(|_| corrupt("rar ppmd: text position overflows"))
    }
    fn context(index: usize) -> Result<Self> {
        u32::try_from(index)
            .map(Self::Context)
            .map_err(|_| corrupt("rar ppmd: context index overflows"))
    }
}

#[derive(Debug, Clone, Copy)]
struct StateRef {
    context: usize,
    index: usize,
}

#[derive(Debug, Clone, Copy)]
struct See {
    summ: u16,
    shift: u8,
    count: u8,
}

#[derive(Debug, Clone, Copy)]
enum SeeRef {
    Dummy,
    Table(usize, usize),
}

#[derive(Debug, Clone, Copy)]
enum Stats {
    One(State),
    Many(u32),
}

#[derive(Debug, Clone, Copy)]
struct Context {
    stats: Stats,
    num_stats: u16,
    summ_freq: u16,
    suffix: Option<u32>,
    _header_offset: u32,
    array_offset: u32,
}

impl Context {
    fn suffix(&self) -> Option<usize> {
        self.suffix.map(|suffix| suffix as usize)
    }
}

#[derive(Debug, Clone)]
struct RangeDecoder {
    range: u32,
    code: u32,
    low: u32,
}

impl RangeDecoder {
    fn new() -> Self {
        Self {
            range: 0xffff_ffff,
            code: 0,
            low: 0,
        }
    }
    fn init(&mut self, input: &mut impl PpmdByteReader) -> Result<()> {
        self.code = 0;
        self.range = 0xffff_ffff;
        self.low = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | input.read_ppmd_byte()? as u32;
        }
        if self.code == 0xffff_ffff {
            return Err(corrupt("rar ppmd: range code is invalid"));
        }
        Ok(())
    }
    fn get_threshold(&mut self, total: u32) -> Result<u32> {
        if total == 0 {
            return Err(corrupt("rar ppmd: frequency sum is zero"));
        }
        self.range /= total;
        Ok(self.code.wrapping_sub(self.low) / self.range)
    }
    fn decode(&mut self, start: u32, size: u32) {
        let start = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(start);
        self.range = self.range.wrapping_mul(size);
    }
    fn decode_bit0(&mut self, size0: u32) {
        self.range = size0;
    }
    fn decode_bit1(&mut self, size0: u32) {
        self.low = self.low.wrapping_add(size0);
        self.range = (self.range & !(BIN_SCALE - 1)).wrapping_sub(size0);
    }
    fn normalize(&mut self, input: &mut impl PpmdByteReader) -> Result<()> {
        while normalize_range(self.low, &mut self.range) {
            self.code = (self.code << 8) | input.read_ppmd_byte()? as u32;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }
}

fn normalize_range(low: u32, range: &mut u32) -> bool {
    if (low ^ low.wrapping_add(*range)) < TOP {
        return true;
    }
    if *range >= BOT {
        return false;
    }
    *range = low.wrapping_neg() & (BOT - 1);
    true
}

fn update_prob_1(prob: u32) -> u32 {
    prob - ((prob + (1 << 5)) >> INT_BITS)
}

fn hi_bits_flag(symbol: u8, bits: u32) -> u32 {
    ((symbol as u32 + 0xc0) >> (8 - bits)) & (1 << bits)
}

fn model_context_limit(dictionary_mb: usize) -> usize {
    dictionary_mb
        .saturating_mul(1024 * 1024)
        .checked_div(ALLOC_UNIT_BYTES)
        .unwrap_or(usize::MAX)
        .max(MIN_MODEL_CONTEXTS)
}

// 상태 블록 클래스: 2, 4, ..., 256 슬롯.
fn arena_class(states: usize) -> usize {
    states.max(2).next_power_of_two().trailing_zeros() as usize - 1
}
fn arena_block_len(class: usize) -> usize {
    2 << class
}

/// RAR PPMd 모델 상태.
pub struct RarPpmdState {
    min_context: usize,
    max_context: usize,
    found_state: StateRef,
    order_fall: usize,
    init_esc: u32,
    prev_success: u32,
    max_order: usize,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,
    ns2bs_indx: [u8; 256],
    ns2indx: [u8; 256],
    bin_summ: [[u16; 64]; 128],
    see: [[See; 16]; 25],
    dummy_see: See,
    contexts: Vec<Context>,
    arena_states: Vec<State>,
    text: Vec<u8>,
    range: RangeDecoder,
    allocated: bool,
    max_contexts: usize,
    suballoc: Suballocator,
    successor_scratch: Vec<StateRef>,
}

impl Default for RarPpmdState {
    fn default() -> Self {
        Self::new()
    }
}

impl RarPpmdState {
    pub fn new() -> Self {
        let mut ns2bs_indx = [0u8; 256];
        ns2bs_indx[0] = 0;
        ns2bs_indx[1] = 2;
        ns2bs_indx[2..11].fill(4);
        ns2bs_indx[11..].fill(6);
        let mut ns2indx = [0u8; 256];
        ns2indx[0] = 0;
        ns2indx[1] = 1;
        ns2indx[2] = 2;
        let mut m = 3u8;
        let mut k = 1u8;
        for item in ns2indx.iter_mut().skip(3) {
            *item = m;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }
        Self {
            min_context: 0,
            max_context: 0,
            found_state: StateRef {
                context: 0,
                index: 0,
            },
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            ns2bs_indx,
            ns2indx,
            bin_summ: [[0; 64]; 128],
            see: [[See {
                summ: 0,
                shift: 0,
                count: 0,
            }; 16]; 25],
            dummy_see: See {
                summ: 0,
                shift: PERIOD_BITS,
                count: 64,
            },
            contexts: Vec::new(),
            arena_states: Vec::new(),
            text: Vec::new(),
            range: RangeDecoder::new(),
            allocated: false,
            max_contexts: MIN_MODEL_CONTEXTS,
            suballoc: Suballocator::new(),
            successor_scratch: Vec::new(),
        }
    }

    fn state_array_units(n: usize) -> usize {
        if n < 2 {
            0
        } else {
            n.div_ceil(2)
        }
    }

    fn arena_alloc(&mut self, class: usize) -> u32 {
        let at = self.arena_states.len();
        self.arena_states.resize(at + arena_block_len(class), State::EMPTY);
        at as u32
    }

    fn arena_reset(&mut self) {
        self.arena_states.clear();
    }

    pub fn decode_init(
        &mut self,
        first_byte: u8,
        input: &mut impl PpmdByteReader,
        esc_char: &mut u8,
    ) -> Result<()> {
        let reset = first_byte & 0x20 != 0;
        let max_mb = if reset {
            Some(input.read_ppmd_byte()?)
        } else {
            None
        };
        if first_byte & 0x40 != 0 {
            *esc_char = input.read_ppmd_byte()?;
        }
        self.range.init(input)?;
        if reset {
            let mut max_order = ((first_byte & 0x1f) as usize) + 1;
            if max_order > 16 {
                max_order = 16 + (max_order - 16) * 3;
            }
            if max_order == 1 {
                return Err(corrupt("rar ppmd: order is invalid"));
            }
            let dictionary_mb = max_mb.unwrap_or(0) as usize + 1;
            self.max_contexts = model_context_limit(dictionary_mb);
            self.suballoc
                .reset(dictionary_mb.saturating_mul(1024 * 1024));
            self.init_model(max_order)?;
            self.allocated = true;
        } else if !self.allocated {
            return Err(corrupt("rar ppmd: block reuses missing model"));
        }
        Ok(())
    }

    pub fn decode_symbol(&mut self, input: &mut impl PpmdByteReader) -> Result<Option<u8>> {
        self.decode_symbol_inner(input)
    }

    fn decode_symbol_inner(&mut self, input: &mut impl PpmdByteReader) -> Result<Option<u8>> {
        let min = self.min_context;
        if self.contexts[min].num_stats != 1 {
            let summ_freq = self.contexts[min].summ_freq as u32;
            if summ_freq > self.range.range {
                return Err(corrupt("rar ppmd: range is invalid"));
            }
            let mut count = self.range.get_threshold(summ_freq)?;
            let mut hi_cnt = 0u32;
            let mut found = None;
            for (index, state) in self.states(min).iter().enumerate() {
                if count < state.freq as u32 {
                    found = Some((index, hi_cnt, state.freq as u32, state.symbol));
                    break;
                }
                count -= state.freq as u32;
                hi_cnt += state.freq as u32;
            }
            if let Some((index, start, size, symbol)) = found {
                self.range.decode(start, size);
                self.found_state = StateRef {
                    context: min,
                    index,
                };
                if index == 0 {
                    self.update1_0()?;
                } else {
                    self.prev_success = 0;
                    self.update1()?;
                }
                self.range.normalize(input)?;
                return Ok(Some(symbol));
            }
            if hi_cnt >= summ_freq {
                return Err(corrupt("rar ppmd: frequency sum is invalid"));
            }
            self.prev_success = 0;
            self.range.decode(hi_cnt, summ_freq - hi_cnt);
            self.hi_bits_flag = hi_bits_flag(self.state(self.found_state)?.symbol, 3);
        } else {
            let state = self.states(min)[0];
            let idx = self.bin_summ_index(state)?;
            let prob = self.bin_summ[idx.0][idx.1] as u32;
            let size0 = (self.range.range >> 14).wrapping_mul(prob);
            let next_prob = update_prob_1(prob);
            if self.range.code.wrapping_sub(self.range.low) < size0 {
                self.bin_summ[idx.0][idx.1] = (next_prob + (1 << INT_BITS)) as u16;
                self.range.decode_bit0(size0);
                self.found_state = StateRef {
                    context: min,
                    index: 0,
                };
                self.update_bin()?;
                self.range.normalize(input)?;
                return Ok(Some(state.symbol));
            }
            self.bin_summ[idx.0][idx.1] = next_prob as u16;
            self.init_esc = EXP_ESCAPE[(next_prob >> 10) as usize] as u32;
            self.range.decode_bit1(size0);
            self.prev_success = 0;
        }
        let mut mask = [true; 256];
        for state in self.states(min) {
            mask[state.symbol as usize] = false;
        }
        loop {
            self.range.normalize(input)?;
            let mut mc = self.min_context;
            let num_masked = self.contexts[mc].num_stats as usize;
            loop {
                self.order_fall += 1;
                let Some(suffix) = self.contexts[mc].suffix() else {
                    return Ok(None);
                };
                mc = suffix;
                if usize::from(self.contexts[mc].num_stats) != num_masked {
                    break;
                }
            }
            self.min_context = mc;
            let hi_cnt = self
                .states(mc)
                .iter()
                .filter(|state| mask[state.symbol as usize])
                .map(|state| state.freq as u32)
                .sum::<u32>();
            let (see_ref, esc_freq) = self.make_esc_freq(num_masked)?;
            let freq_sum = hi_cnt + esc_freq;
            if freq_sum > self.range.range {
                return Err(corrupt("rar ppmd: escape range is invalid"));
            }
            let mut count = self.range.get_threshold(freq_sum)?;
            if count < hi_cnt {
                let mut start = 0u32;
                let mut selected = None;
                for (index, state) in self.states(mc).iter().enumerate() {
                    if !mask[state.symbol as usize] {
                        continue;
                    }
                    let freq = state.freq as u32;
                    if count < freq {
                        selected = Some((index, start, freq, state.symbol));
                        break;
                    }
                    count -= freq;
                    start += freq;
                }
                let (index, start, freq, symbol) =
                    selected.ok_or_else(|| corrupt("rar ppmd: escape symbol is invalid"))?;
                self.range.decode(start, freq);
                self.update_see(see_ref);
                self.found_state = StateRef { context: mc, index };
                self.update2()?;
                self.range.normalize(input)?;
                return Ok(Some(symbol));
            }
            if count >= freq_sum {
                return Err(corrupt("rar ppmd: escape symbol is invalid"));
            }
            self.range.decode(hi_cnt, freq_sum - hi_cnt);
            self.add_see_summ(see_ref, freq_sum);
            for state in self.states(mc) {
                mask[state.symbol as usize] = false;
            }
        }
    }

    fn init_model(&mut self, max_order: usize) -> Result<()> {
        self.contexts.clear();
        self.arena_reset();
        self.text.clear();
        let unbounded_before = self.suballoc.unbounded;
        let reset_arg = if unbounded_before {
            0
        } else {
            self.suballoc.size_bytes
        };
        self.suballoc.reset(reset_arg);
        let header_offset = self
            .suballoc
            .try_alloc(1, AllocSide::Hi, 0)
            .unwrap_or(NULL_OFFSET);
        let array_offset = self
            .suballoc
            .try_alloc(128, AllocSide::Lo, 0)
            .unwrap_or(NULL_OFFSET);
        self.max_order = max_order;
        self.order_fall = max_order;
        self.init_rl = -(max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        let at = self.arena_alloc(arena_class(256));
        for (symbol, state) in (0..=255u8).zip(&mut self.arena_states[at as usize..][..256]) {
            *state = State {
                symbol,
                freq: 1,
                successor: Successor::None,
            };
        }
        self.contexts.push(Context {
            stats: Stats::Many(at),
            num_stats: 256,
            summ_freq: 257,
            suffix: None,
            _header_offset: header_offset,
            array_offset,
        });
        self.min_context = 0;
        self.max_context = 0;
        self.found_state = StateRef {
            context: 0,
            index: 0,
        };
        for i in 0..128 {
            for (k, &init_bin_esc) in INIT_BIN_ESC.iter().enumerate() {
                let value = BIN_SCALE - u32::from(init_bin_esc) / (i as u32 + 2);
                for m in (0..64).step_by(8) {
                    self.bin_summ[i][k + m] = value as u16;
                }
            }
        }
        for i in 0..25 {
            let summ = ((5 * i + 10) << (PERIOD_BITS - 4)) as u16;
            for k in 0..16 {
                self.see[i][k] = See {
                    summ,
                    shift: PERIOD_BITS - 4,
                    count: 4,
                };
            }
        }
        self.dummy_see = See {
            summ: 0,
            shift: PERIOD_BITS,
            count: 64,
        };
        Ok(())
    }

    fn bin_summ_index(&mut self, state: State) -> Result<(usize, usize)> {
        let suffix = self.contexts[self.min_context]
            .suffix()
            .ok_or_else(|| corrupt("rar ppmd: binary context has no suffix"))?;
        let suffix_stats = self.contexts[suffix].num_stats as usize;
        self.hi_bits_flag = hi_bits_flag(self.state(self.found_state)?.symbol, 3);
        let row = state.freq as usize - 1;
        let col = self.prev_success as usize
            + ((self.run_length >> 26) as usize & 0x20)
            + self.ns2bs_indx[suffix_stats - 1] as usize
            + hi_bits_flag(state.symbol, 4) as usize
            + self.hi_bits_flag as usize;
        Ok((row, col))
    }

    fn make_esc_freq(&mut self, num_masked: usize) -> Result<(SeeRef, u32)> {
        let mc = self.min_context;
        let num_stats = self.contexts[mc].num_stats as usize;
        if num_stats == 256 {
            return Ok((SeeRef::Dummy, 1));
        }
        if num_masked >= num_stats {
            return Err(corrupt("rar ppmd: masked-state count is invalid"));
        }
        let non_masked = num_stats - num_masked;
        let suffix = self.contexts[mc].suffix().unwrap_or(mc);
        let suffix_stats = self.contexts[suffix].num_stats as usize;
        let suffix_delta = suffix_stats.wrapping_sub(num_stats);
        let col = (non_masked < suffix_delta) as usize
            + 2 * ((self.contexts[mc].summ_freq as usize) < 11 * num_stats) as usize
            + 4 * (num_masked > non_masked) as usize
            + self.hi_bits_flag as usize;
        let row = self.ns2indx[non_masked - 1] as usize;
        let see = &mut self.see[row][col];
        let summ = see.summ;
        let r = (summ >> see.shift) as u32;
        see.summ = summ.wrapping_sub(r as u16);
        Ok((SeeRef::Table(row, col), r + u32::from(r == 0)))
    }

    fn update_see(&mut self, see_ref: SeeRef) {
        let see = match see_ref {
            SeeRef::Dummy => &mut self.dummy_see,
            SeeRef::Table(row, col) => &mut self.see[row][col],
        };
        if see.shift < PERIOD_BITS {
            see.count = see.count.wrapping_sub(1);
            if see.count == 0 {
                see.summ = see.summ.wrapping_shl(1);
                see.count = 3 << see.shift;
                see.shift += 1;
            }
        }
    }

    fn add_see_summ(&mut self, see_ref: SeeRef, value: u32) {
        let see = match see_ref {
            SeeRef::Dummy => &mut self.dummy_see,
            SeeRef::Table(row, col) => &mut self.see[row][col],
        };
        see.summ = see.summ.wrapping_add(value as u16);
    }

    fn update1_0(&mut self) -> Result<()> {
        let fs = self.found_state;
        let freq = self.state(fs)?.freq as u32;
        let summ_freq = self.contexts[fs.context].summ_freq as u32;
        self.prev_success = u32::from(2 * freq > summ_freq);
        self.run_length += self.prev_success as i32;
        self.contexts[fs.context].summ_freq =
            self.contexts[fs.context].summ_freq.wrapping_add(4);
        self.state_mut(fs)?.freq = (freq + 4) as u8;
        if freq + 4 > MAX_FREQ {
            self.rescale()?;
        }
        self.next_context()
    }

    fn update1(&mut self) -> Result<()> {
        let fs = self.found_state;
        let freq = self.state(fs)?.freq as u32 + 4;
        self.contexts[fs.context].summ_freq =
            self.contexts[fs.context].summ_freq.wrapping_add(4);
        self.state_mut(fs)?.freq = freq as u8;
        if self.states(fs.context)[fs.index].freq > self.states(fs.context)[fs.index - 1].freq {
            self.states_mut(fs.context).swap(fs.index, fs.index - 1);
            self.found_state.index -= 1;
            if freq > MAX_FREQ {
                self.rescale()?;
            }
        }
        self.next_context()
    }

    fn update2(&mut self) -> Result<()> {
        let fs = self.found_state;
        let freq = self.state(fs)?.freq as u32 + 4;
        self.run_length = self.init_rl;
        self.contexts[fs.context].summ_freq =
            self.contexts[fs.context].summ_freq.wrapping_add(4);
        self.state_mut(fs)?.freq = freq as u8;
        if freq > MAX_FREQ {
            self.rescale()?;
        }
        self.update_model()
    }

    fn update_bin(&mut self) -> Result<()> {
        let fs = self.found_state;
        let freq = self.state(fs)?.freq;
        self.state_mut(fs)?.freq = freq.wrapping_add(u8::from(freq < 128));
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context()
    }

    fn next_context(&mut self) -> Result<()> {
        let successor = self.state(self.found_state)?.successor;
        if let Successor::Context(context) = successor {
            if self.order_fall == 0 {
                self.max_context = context as usize;
                self.min_context = context as usize;
                return Ok(());
            }
        }
        self.update_model()
    }

    fn update_model(&mut self) -> Result<()> {
        let fs = self.state(self.found_state)?;
        let found_symbol = fs.symbol;
        if fs.freq < (MAX_FREQ / 4) as u8 && self.contexts[self.min_context].suffix().is_some() {
            let suffix = self.contexts[self.min_context].suffix().unwrap();
            if self.contexts[suffix].num_stats == 1 {
                let freq = self.states(suffix)[0].freq;
                if freq < 32 {
                    self.states_mut(suffix)[0].freq += 1;
                }
            } else if let Some(mut index) = self
                .states(suffix)
                .iter()
                .position(|state| state.symbol == found_symbol)
            {
                if index > 0
                    && self.states(suffix)[index].freq >= self.states(suffix)[index - 1].freq
                {
                    self.states_mut(suffix).swap(index, index - 1);
                    index -= 1;
                }
                if self.states(suffix)[index].freq < (MAX_FREQ - 9) as u8 {
                    self.states_mut(suffix)[index].freq += 2;
                    self.contexts[suffix].summ_freq =
                        self.contexts[suffix].summ_freq.wrapping_add(2);
                }
            }
        }
        if self.order_fall == 0 {
            let Some(context) = self.create_successors()? else {
                self.init_model(self.max_order)?;
                return Ok(());
            };
            self.max_context = context;
            self.min_context = context;
            self.state_mut(self.found_state)?.successor = Successor::context(context)?;
            return Ok(());
        }
        self.text.push(found_symbol);
        let max_successor = Successor::raw(self.text.len())?;
        if !self.suballoc.text_has_room(self.text.len()) {
            self.init_model(self.max_order)?;
            return Ok(());
        }
        let (min_context, had_successor) = match fs.successor {
            Successor::None => {
                self.state_mut(self.found_state)?.successor = max_successor;
                (self.min_context, false)
            }
            Successor::Context(context) => (context as usize, true),
            Successor::Raw(_) => {
                let Some(context) = self.create_successors()? else {
                    self.init_model(self.max_order)?;
                    return Ok(());
                };
                (context, true)
            }
        };
        if had_successor {
            self.order_fall -= 1;
            if self.order_fall == 0 && self.max_context != self.min_context {
                self.text.pop();
            }
        }
        let min_successor = Successor::context(min_context)?;
        let mc = self.min_context;
        let mut c = self.max_context;
        self.min_context = min_context;
        self.max_context = min_context;
        if c == mc {
            return Ok(());
        }
        let ns = u32::from(self.contexts[mc].num_stats);
        let s0 = self.contexts[mc]
            .summ_freq
            .checked_sub(ns as u16)
            .map(u32::from)
            .and_then(|value| value.checked_sub(fs.freq as u32 - 1))
            .ok_or_else(|| corrupt("rar ppmd: model frequency is invalid"))?;
        while c != mc {
            let ns1 = u32::from(self.contexts[c].num_stats);
            let mut sum;
            if ns1 != 1 {
                sum = self.contexts[c].summ_freq as u32;
                sum += u32::from(2 * ns1 < ns)
                    + 2 * u32::from(4 * ns1 <= ns && sum <= 8 * ns1);
            } else {
                let old = self.states(c)[0];
                let freq = if old.freq < (MAX_FREQ / 4 - 1) as u8 {
                    old.freq * 2
                } else {
                    (MAX_FREQ - 4) as u8
                };
                self.states_mut(c)[0].freq = freq;
                sum = freq as u32 + self.init_esc + u32::from(ns > 3);
            }
            let mut cf = (sum + 6) * 2 * fs.freq as u32;
            let sf = s0 + sum;
            if sf == 0 {
                return Err(corrupt("rar ppmd: model frequency is invalid"));
            }
            if cf < 6 * sf {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf);
                sum += 3;
            } else {
                cf = 4
                    + u32::from(cf >= 9 * sf)
                    + u32::from(cf >= 12 * sf)
                    + u32::from(cf >= 15 * sf);
                sum += cf;
            }
            let old_n = self.contexts[c].num_stats as usize;
            if !self.grow_state_array(c, old_n + 1)? {
                self.init_model(self.max_order)?;
                return Ok(());
            }
            self.push_state(
                c,
                State {
                    symbol: found_symbol,
                    freq: cf as u8,
                    successor: if self.order_fall == 0 {
                        min_successor
                    } else {
                        max_successor
                    },
                },
            )?;
            self.contexts[c].summ_freq =
                u16::try_from(sum).map_err(|_| corrupt("rar ppmd: model frequency overflows"))?;
            c = self.contexts[c].suffix().unwrap_or(mc);
        }
        Ok(())
    }

    fn create_successors(&mut self) -> Result<Option<usize>> {
        let mut ps = std::mem::take(&mut self.successor_scratch);
        ps.clear();
        let created = self.create_successors_with(&mut ps);
        ps.clear();
        self.successor_scratch = ps;
        created
    }

    fn create_successors_with(&mut self, ps: &mut Vec<StateRef>) -> Result<Option<usize>> {
        let up_branch = match self.state(self.found_state).ok().map(|s| s.successor) {
            Some(Successor::Raw(pos)) => pos,
            Some(Successor::Context(context)) if self.order_fall == 0 => {
                return Ok(Some(context as usize));
            }
            _ => return Ok(None),
        };
        let mut c = self.min_context;
        if self.order_fall != 0 {
            ps.push(self.found_state);
        }
        let Some(found_symbol) = self.state(self.found_state).ok().map(|s| s.symbol) else {
            return Ok(None);
        };
        while let Some(suffix) = self.contexts[c].suffix() {
            c = suffix;
            let Some(index) = self
                .states(c)
                .iter()
                .position(|state| state.symbol == found_symbol)
            else {
                return Ok(None);
            };
            let successor = self.states(c)[index].successor;
            if successor != Successor::Raw(up_branch) {
                if let Successor::Context(context) = successor {
                    c = context as usize;
                    if ps.is_empty() {
                        return Ok(Some(c));
                    }
                    break;
                }
                return Ok(None);
            }
            ps.push(StateRef { context: c, index });
        }
        if ps.is_empty() {
            return Ok(Some(c));
        }
        let Some(&new_sym) = self.text.get(up_branch as usize) else {
            return Ok(None);
        };
        let up_successor = Successor::Raw(up_branch + 1);
        let new_freq = if self.contexts[c].num_stats == 1 {
            self.states(c)[0].freq
        } else {
            let Some(state) = self.states(c).iter().find(|state| state.symbol == new_sym) else {
                return Ok(None);
            };
            let cf = state.freq as u32 - 1;
            let s0 = self.contexts[c].summ_freq as u32
                - u32::from(self.contexts[c].num_stats)
                - cf;
            (1 + if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else {
                (2 * cf + 3 * s0 - 1) / (2 * s0)
            }) as u8
        };
        while let Some(state_ref) = ps.pop() {
            let Some(context) = self.push_context(
                State {
                    symbol: new_sym,
                    freq: new_freq,
                    successor: up_successor,
                },
                Some(c as u32),
            )? else {
                return Ok(None);
            };
            match self.state_mut(state_ref) {
                Ok(state) => state.successor = Successor::context(context)?,
                Err(_) => return Ok(None),
            }
            c = context;
        }
        Ok(Some(c))
    }

    fn push_context(&mut self, state: State, suffix: Option<u32>) -> Result<Option<usize>> {
        if self.contexts.len() >= self.max_contexts {
            return Ok(None);
        }
        let Some(header_offset) = self.suballoc.try_alloc(1, AllocSide::Hi, self.text.len())
        else {
            return Ok(None);
        };
        let index = self.contexts.len();
        self.contexts.push(Context {
            stats: Stats::One(state),
            num_stats: 1,
            summ_freq: 0,
            suffix,
            _header_offset: header_offset,
            array_offset: NULL_OFFSET,
        });
        Ok(Some(index))
    }

    fn grow_state_array(&mut self, ctx_idx: usize, new_n: usize) -> Result<bool> {
        let old_n = self.contexts[ctx_idx].num_stats as usize;
        let old_units = Self::state_array_units(old_n);
        let new_units = Self::state_array_units(new_n);
        if old_units > 0 {
            let old_b = Suballocator::bucket_for(old_units);
            let new_b = Suballocator::bucket_for(new_units);
            if old_b == new_b {
                return Ok(true);
            }
        }
        let text_len = self.text.len();
        let Some(new_offset) = self.suballoc.try_alloc_reserving_release(
            new_units,
            AllocSide::Lo,
            text_len,
            Suballocator::bucket_for(old_units),
        ) else {
            return Ok(false);
        };
        if old_units > 0 {
            let old_offset = self.contexts[ctx_idx].array_offset;
            let bucket =
                Suballocator::bucket_for(old_units).expect("old array fits a bucket");
            self.suballoc.free_lists[bucket].push(old_offset);
        }
        self.contexts[ctx_idx].array_offset = new_offset;
        Ok(true)
    }

    fn shrink_state_array(&mut self, ctx_idx: usize, old_n: usize, new_n: usize) -> Result<()> {
        let old_units = Self::state_array_units(old_n);
        let new_units = Self::state_array_units(new_n);
        if new_units >= old_units {
            return Ok(());
        }
        if new_units == 0 {
            let old_offset = self.contexts[ctx_idx].array_offset;
            self.suballoc.try_free(old_offset, old_units);
            self.contexts[ctx_idx].array_offset = NULL_OFFSET;
            return Ok(());
        }
        let i0 = Suballocator::bucket_for(old_units).expect("old array fits a bucket");
        let i1 = Suballocator::bucket_for(new_units).expect("new array fits a bucket");
        if i0 == i1 {
            return Ok(());
        }
        let old_offset = self.contexts[ctx_idx].array_offset;
        if let Some(&swap_offset) = self.suballoc.free_lists[i1].last() {
            self.suballoc.free_lists[i1].pop();
            self.suballoc.free_lists[i0].push(old_offset);
            self.contexts[ctx_idx].array_offset = swap_offset;
        } else {
            let i0_units = Suballocator::bucket_units(i0) as u32;
            let i1_units = Suballocator::bucket_units(i1) as u32;
            self.suballoc
                .try_split_in_place(old_offset, i0_units, i1_units);
        }
        Ok(())
    }

    fn rescale(&mut self) -> Result<()> {
        let ctx = self.min_context;
        let original_state_count = self.contexts[ctx].num_stats as usize;
        let summ_freq = self.contexts[ctx].summ_freq as u32;
        let adder = u32::from(self.order_fall != 0);
        let found = self.found_state.index;
        self.found_state.index = 0;
        let states = self.states_mut(ctx);
        states[..=found].rotate_right(1);
        let mut sum_freq = states[0].freq as u32;
        let mut esc_freq = summ_freq - sum_freq;
        sum_freq = (sum_freq + 4 + adder) >> 1;
        states[0].freq = sum_freq as u8;
        for index in 1..states.len() {
            let freq = states[index].freq as u32;
            esc_freq -= freq;
            let freq = (freq + adder) >> 1;
            sum_freq += freq;
            states[index].freq = freq as u8;
            let mut j = index;
            while j > 0 && states[j].freq > states[j - 1].freq {
                states.swap(j, j - 1);
                j -= 1;
            }
        }
        let mut len = states.len();
        while len > 0 && states[len - 1].freq == 0 {
            len -= 1;
            esc_freq += 1;
        }
        if len == 1 {
            let state = &mut self.states_mut(ctx)[0];
            let mut freq = state.freq as u32;
            while esc_freq > 1 {
                esc_freq >>= 1;
                freq = (freq + 1) >> 1;
            }
            state.freq = freq as u8;
            self.shrink_state_array(ctx, original_state_count, 1)?;
            return self.truncate_states(ctx, 1);
        }
        self.contexts[ctx].summ_freq = (sum_freq + esc_freq - (esc_freq >> 1)) as u16;
        self.shrink_state_array(ctx, original_state_count, len)?;
        self.truncate_states(ctx, len)
    }

    fn state(&self, state: StateRef) -> Result<State> {
        if state.context >= self.contexts.len() {
            return Err(corrupt("rar ppmd: state reference is invalid"));
        }
        self.states(state.context)
            .get(state.index)
            .copied()
            .ok_or_else(|| corrupt("rar ppmd: state reference is invalid"))
    }

    fn state_mut(&mut self, state: StateRef) -> Result<&mut State> {
        if state.context >= self.contexts.len() {
            return Err(corrupt("rar ppmd: state reference is invalid"));
        }
        self.states_mut(state.context)
            .get_mut(state.index)
            .ok_or_else(|| corrupt("rar ppmd: state reference is invalid"))
    }

    fn states(&self, context: usize) -> &[State] {
        let context = &self.contexts[context];
        match &context.stats {
            Stats::One(state) => std::slice::from_ref(state),
            Stats::Many(at) => {
                &self.arena_states[*at as usize..][..context.num_stats as usize]
            }
        }
    }

    fn states_mut(&mut self, context: usize) -> &mut [State] {
        let context_ref = &self.contexts[context];
        match context_ref.stats {
            Stats::One(_) => {
                let context = &mut self.contexts[context];
                match &mut context.stats {
                    Stats::One(state) => std::slice::from_mut(state),
                    Stats::Many(_) => unreachable!(),
                }
            }
            Stats::Many(at) => {
                let n = context_ref.num_stats as usize;
                &mut self.arena_states[at as usize..][..n]
            }
        }
    }

    fn push_state(&mut self, context: usize, state: State) -> Result<()> {
        let Context {
            stats, num_stats, ..
        } = self.contexts[context];
        let n = num_stats as usize;
        if n >= 256 {
            return Err(corrupt("rar ppmd: context has too many states"));
        }
        let at = match stats {
            Stats::One(first) => {
                let at = self.arena_alloc(arena_class(2));
                self.arena_states[at as usize] = first;
                at
            }
            Stats::Many(at) => {
                let (old, new) = (arena_class(n), arena_class(n + 1));
                if old == new {
                    at
                } else {
                    let moved = self.arena_alloc(new);
                    let from = at as usize;
                    self.arena_states.copy_within(from..from + n, moved as usize);
                    moved
                }
            }
        };
        self.arena_states[at as usize + n] = state;
        let context = &mut self.contexts[context];
        context.stats = Stats::Many(at);
        context.num_stats += 1;
        Ok(())
    }

    fn truncate_states(&mut self, context: usize, len: usize) -> Result<()> {
        let Context {
            stats, num_stats, ..
        } = self.contexts[context];
        let Stats::Many(at) = stats else {
            return Ok(());
        };
        if len == 1 {
            let first = self.arena_states[at as usize];
            self.contexts[context].stats = Stats::One(first);
        }
        self.contexts[context].num_stats = len as u16;
        Ok(())
    }
}
