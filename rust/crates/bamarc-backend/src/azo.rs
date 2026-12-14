//! AZO decompression (EGG compression method 3), ported faithfully from
//! the EggDotNet reference decoder (`Compression/AZO`), itself a port of
//! the original ESTSoft AZO codec. Arithmetic/range coding with adaptive
//! bit probabilities, dictionary-distance history and length prediction.

const AZO_PRIVATE_VERSION: u8 = 0x31;
const COMPRESSION_REDUCE_MIN_SIZE: usize = 8;
const ALPHA_SIZE: usize = 256;
const MATCH_MIN_LENGTH: u32 = 2;
const MATCH_MIN_DIST: u32 = 1;
const MATCH_LENGTH_CODE_SIZE: usize = 128;
const MATCH_DIST_CODE_SIZE: usize = 128;
const MATCH_DIST_SGAP: u32 = 16;
const MATCH_DIST_GAP: u32 = 4;
const DISTANCE_HISTORY_SIZE: usize = 2;
const DICTIONARY_SIZE: usize = 128;
const DICTIONARY_HISTORY_SIZE: usize = 2;
const ALPHACODE_PREDICT_SHIFT: u32 = 5;
const LENGTHCODE_PREDICT_SHIFT: u32 = 4;
const N: usize = 8;

type AzoResult<T> = Result<T, String>;

// ---------- tables ----------

const MATCH_LENGTH_CODE_TABLE: [u32; 128] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 44, 46, 48, 50, 52, 54, 56, 58, 62, 66, 70, 74, 78,
    82, 86, 90, 98, 106, 114, 122, 130, 138, 146, 154, 170, 186, 202, 218, 234, 250, 266, 282, 314, 346, 378,
    410, 442, 474, 506, 538, 602, 666, 730, 794, 858, 922, 986, 1050, 1178, 1306, 1434, 1562, 1690, 1818, 1946,
    2074, 2330, 2586, 2842, 3098, 3354, 3610, 3866, 4122, 4634, 5146, 5658, 6170, 6682, 7194, 7706, 8218, 9242,
    10266, 11290, 12314, 13338, 14362, 15386, 16410, 18458, 20506, 22554, 24602, 26650, 28698, 30746,
];

const MATCH_DIST_CODE_TABLE: [u32; 128] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 25, 27, 29, 33, 37, 41, 45,
    53, 61, 69, 77, 93, 109, 125, 141, 173, 205, 237, 269, 333, 397, 461, 525, 653, 781, 909, 1037, 1293, 1549,
    1805, 2061, 2573, 3085, 3597, 4109, 5133, 6157, 7181, 8205, 10253, 12301, 14349, 16397, 20493, 24589, 28685,
    32781, 40973, 49165, 57357, 65549, 81933, 98317, 114701, 131085, 163853, 196621, 229389, 262157, 327693,
    393229, 458765, 524301, 655373, 786445, 917517, 1048589, 1310733, 1572877, 1835021, 2097165, 2621453,
    3145741, 3670029, 4194317, 5242893, 6291469, 7340045, 8388621, 10485773, 12582925, 14680077, 16777229,
    20971533, 25165837, 29360141, 33554445, 41943053, 50331661, 58720269, 67108877, 83886093, 100663309,
    117440525, 134217741, 167772173, 201326605, 234881037, 268435469, 335544333, 402653197, 469762061,
    536870925, 671088653, 805306381, 939524109,
];

const MATCH_LENGTH_EXTRABIT_TABLE: &[u32] = &[
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 8, 8, 8, 8, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9,
    10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 11, 11,
];

const MATCH_DIST_EXTRABIT_TABLE: &[u32] = &[
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
    4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
    12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
    16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19,
    20, 20, 20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 23, 23, 23, 23,
    24, 24, 24, 24, 25, 25, 25, 25, 26, 26, 26, 26, 27, 27, 27, 27,
];

fn log2_trunc(x: u32) -> i32 {
    ((x as f64).log2()) as i32
}

fn get_match_dist_code(mut value: u32) -> u32 {
    value -= MATCH_MIN_DIST;
    if value < MATCH_DIST_SGAP {
        return value;
    }
    value -= MATCH_DIST_SGAP;
    let extra_bit = log2_trunc(value / MATCH_DIST_GAP + 1);
    let one: u32 = 1;
    (MATCH_DIST_SGAP
        + (extra_bit as u32) * MATCH_DIST_GAP
        + (value - (((one << extra_bit) - 1) * MATCH_DIST_GAP)) / (one << extra_bit))
}

// ---------- BitCode ----------

struct BitCode<'a> {
    buf: &'a [u8],
    buf_bits: usize,
    idx: usize,
    remain: u32,
    read: u32,
}

impl<'a> BitCode<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, buf_bits: buf.len() * 8, idx: 0, remain: 8, read: 0 }
    }

    fn code_byte(&mut self, mut bitsize: u32) -> Option<u8> {
        if self.buf_bits < (self.read as usize) + bitsize as usize {
            return None;
        }
        self.read += bitsize;
        let mut value: u8 = 0;
        if self.remain <= bitsize {
            bitsize -= self.remain;
            let byte = *self.buf.get(self.idx)?;
            self.idx += 1;
            value = (byte & (((1u32 << self.remain) - 1) as u8)) << (bitsize as u8);
            self.remain = 8;
            while bitsize >= 8 {
                bitsize -= 8;
                let byte = *self.buf.get(self.idx)?;
                self.idx += 1;
                value |= (byte & 0xFF) << (bitsize as u8);
            }
        }
        if bitsize != 0 {
            self.remain -= bitsize;
            let byte = *self.buf.get(self.idx)?;
            value |= (byte >> (self.remain as u8)) & (((1u32 << bitsize) - 1) as u8);
        }
        Some(value)
    }

    fn code_bool(&mut self) -> bool {
        if self.buf_bits == self.read as usize {
            return false;
        }
        self.read += 1;
        self.remain -= 1;
        let Some(&byte) = self.buf.get(self.idx) else { return false };
        let v = byte & (1u8 << (self.remain as u8)) != 0;
        if self.remain == 0 {
            self.idx += 1;
            self.remain = 8;
        }
        v
    }

    fn read_size(&self) -> u32 { self.read }
}

// ---------- EntropyCode ----------

struct EntropyCode<'a> {
    low: u32,
    up: u32,
    tag: u32,
    msb: u32,
    smsb: u32,
    bit: BitCode<'a>,
}

impl<'a> EntropyCode<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { low: 0, up: u32::MAX, tag: 0, msb: 1 << 31, smsb: 1 << 30, bit: BitCode::new(buf) }
    }

    fn initialize(&mut self) {
        for i in 0..4u32 {
            let bb = self.bit.code_byte(8).unwrap_or(0);
            self.tag |= (bb as u32) << (((3 - i) * 8) as u8);
        }
    }

    fn rescale(&mut self) {
        while self.low & self.msb == self.up & self.msb {
            let b = self.bit.code_bool();
            self.tag <<= 1;
            self.tag |= if b { 1 } else { 0 };
            self.low <<= 1;
            self.up <<= 1;
            self.up |= 1;
        }
        while self.low & self.smsb != 0 && self.up & self.smsb == 0 {
            let b = self.bit.code_bool();
            self.tag <<= 1;
            self.tag |= if b { 1 } else { 0 };
            self.tag ^= self.msb;
            self.low <<= 1;
            self.low &= self.msb - 1;
            self.up <<= 1;
            self.up |= 1;
            self.up |= self.msb;
        }
    }

    fn scale(&self, total_bit: u32) -> u32 {
        if self.low == 0 && self.up == u32::MAX {
            1u32 << (32 - total_bit)
        } else {
            self.up.wrapping_sub(self.low).wrapping_add(1) >> total_bit
        }
    }

    fn code_total(&mut self, total_bit: u32) -> u32 {
        let t = self.scale(total_bit);
        if t == 0 { return 0; }
        let v = self.tag.wrapping_sub(self.low) / t;
        self.up = self.low.wrapping_add(t.wrapping_mul(v.wrapping_add(1))).wrapping_sub(1);
        self.low = self.low.wrapping_add(t.wrapping_mul(v));
        self.rescale();
        v
    }

    fn code_cum(&mut self, cum_count: u32, total_bit: u32) -> bool {
        let t = self.scale(total_bit);
        if t == 0 { return false; }
        let v = self.tag.wrapping_sub(self.low) / t;
        if v >= cum_count {
            self.low = self.low.wrapping_add(t.wrapping_mul(cum_count));
        } else {
            self.up = self.low.wrapping_add(t.wrapping_mul(cum_count)).wrapping_sub(1);
        }
        self.rescale();
        v >= cum_count
    }

    fn get_size(&self) -> u32 {
        (self.bit.read_size() + 7) / 8
    }
}

// ---------- EntropyBitProb ----------

struct EntropyBitProb {
    bit_n: i32,
    prob: Vec<u32>,
}

impl EntropyBitProb {
    fn new(n: usize) -> Self {
        let bit_n = log2_trunc((n - 1) as u32) + 1;
        let array_n = 1usize << (bit_n as usize);
        Self { bit_n, prob: vec![512; array_n] }
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> u32 {
        let mut value: u32 = 0;
        let mut pre: usize = 1;
        let mut i = self.bit_n - 1;
        while i >= 0 {
            let v = entropy.code_cum(self.prob[pre], 10);
            if v { value |= 1 << (i as u32); }
            pre = (pre << 1) | (v as usize);
            i -= 1;
        }
        self.update(value);
        value
    }

    fn update(&mut self, value: u32) {
        let mut pre: usize = 1;
        let mut i = self.bit_n - 1;
        while i >= 0 {
            let v = (value >> (i as u32)) & 1;
            self.incre_prob(pre, v > 0);
            pre = (pre << 1) | (v as usize);
            i -= 1;
        }
    }

    fn incre_prob(&mut self, pre: usize, value: bool) {
        let p = &mut self.prob[pre];
        if !value {
            *p += (1024 - *p) >> 4;
        } else {
            *p -= *p >> 4;
        }
    }

    fn compare(&self, other: &EntropyBitProb, value: u32) -> i32 {
        let mut prob1: u32 = 1;
        let mut prob2: u32 = 1;
        let mut pre: usize = 1;
        let mask: u32 = ((1u32 << 10) - 1) << (32 - 10);
        let mut i = self.bit_n - 1;
        while i >= 0 {
            let p1 = self.prob[pre];
            let p2 = other.prob[pre];
            let v = ((value >> (i as u32)) & 1) > 0;
            if (prob1 | prob2) & mask != 0 {
                prob1 >>= 10;
                prob2 >>= 10;
            }
            prob1 = prob1.wrapping_mul(if v { 1024 - p1 } else { p1 });
            prob2 = prob2.wrapping_mul(if v { 1024 - p2 } else { p2 });
            pre = (pre << 1) | (v as usize);
            i -= 1;
        }
        if prob1 > prob2 { 1 } else if prob1 < prob2 { -1 } else { 0 }
    }
}

// ---------- BoolState ----------

struct BoolState {
    array_n: u32,
    prob: Vec<u32>,
    state: u32,
}

impl BoolState {
    fn new() -> Self {
        Self {
            array_n: 1 << N,
            prob: vec![2048; 1 << N],
            state: 0,
        }
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> bool {
        let b = entropy.code_cum(self.prob[self.state as usize], 12);
        self.update(b);
        b
    }

    fn update(&mut self, b: bool) {
        let p = &mut self.prob[self.state as usize];
        if !b {
            *p += (4096 - *p) >> 6;
        } else {
            *p -= *p >> 6;
        }
        let a = if b { 1 } else { 0 };
        self.state = ((self.state << 1) & (self.array_n - 1)) | a;
    }
}

// ---------- PredictProb ----------

struct PredictProb {
    shift: u32,
    prob1: Vec<EntropyBitProb>,
    prob2: Vec<EntropyBitProb>,
    lucky: Vec<i32>,
}

impl PredictProb {
    fn new(key: usize, n: usize, shift: u32) -> Self {
        Self {
            shift,
            prob1: (0..key).map(|_| EntropyBitProb::new(n)).collect(),
            prob2: (0..(key >> (shift as usize))).map(|_| EntropyBitProb::new(n)).collect(),
            lucky: vec![0; key],
        }
    }

    fn code(&mut self, entropy: &mut EntropyCode, pre: usize) -> u32 {
        let v = if self.lucky[pre] >= 0 {
            let v = self.prob1[pre].code(entropy);
            self.prob2[pre >> (self.shift as usize)].update(v);
            v
        } else {
            let v = self.prob2[pre >> (self.shift as usize)].code(entropy);
            self.prob1[pre].update(v);
            v
        };
        let r = self.prob1[pre].compare(&self.prob2[pre >> (self.shift as usize)], v);
        if r > 0 {
            self.lucky[pre] += 1;
        } else if r < 0 {
            self.lucky[pre] -= 1;
        }
        v
    }
}

// ---------- HistoryList ----------

struct HistoryList {
    n: usize,
    rep: Vec<u32>,
    state: BoolState,
    prob: EntropyBitProb,
}

impl HistoryList {
    fn new(init: u32, n: usize) -> Self {
        Self {
            n,
            rep: (0..n as u32).map(|i| init + i).collect(),
            state: BoolState::new(),
            prob: EntropyBitProb::new(n),
        }
    }

    fn add(&mut self, value: u32) {
        if self.n > 1 {
            self.rep.copy_within(0..self.n - 1, 1);
        }
        self.rep[0] = value;
    }

    fn add_at(&mut self, value: u32, del_idx: usize) {
        if del_idx > 0 {
            self.rep.copy_within(0..del_idx, 1);
        }
        self.rep[0] = value;
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> Option<u32> {
        if self.state.code(entropy) {
            let idx = self.prob.code(entropy) as usize;
            let value = *self.rep.get(idx)?;
            self.add_at(value, idx);
            Some(value)
        } else {
            None
        }
    }
}

// ---------- SymbolCode ----------

struct SymbolCode {
    history: HistoryList,
    prob: EntropyBitProb,
}

impl SymbolCode {
    fn new(n: usize, history_n: usize) -> Self {
        Self { history: HistoryList::new(0, history_n), prob: EntropyBitProb::new(n) }
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> u32 {
        match self.history.code(entropy) {
            Some(ret) => ret,
            None => {
                let ret = self.prob.code(entropy);
                self.history.add(ret);
                ret
            }
        }
    }
}

// ---------- DictionaryTable ----------

struct DictionaryTable {
    data: Vec<(u32, u32)>, // (position, length)
    find_state: BoolState,
    prob: SymbolCode,
}

impl DictionaryTable {
    fn new() -> Self {
        Self {
            data: (0..DICTIONARY_SIZE as u32).map(|i| (0, MATCH_MIN_LENGTH + i)).collect(),
            find_state: BoolState::new(),
            prob: SymbolCode::new(DICTIONARY_SIZE, DICTIONARY_HISTORY_SIZE),
        }
    }

    fn update(&mut self, pos: u32, len: u32) {
        self.data.copy_within(0..DICTIONARY_SIZE - 1, 1);
        self.data[0] = (pos, len);
    }

    fn update_at(&mut self, pos: u32, len: u32, del_idx: usize) {
        if del_idx > 0 {
            self.data.copy_within(0..del_idx, 1);
        }
        self.data[0] = (pos, len);
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> Option<(u32, u32)> {
        if self.find_state.code(entropy) {
            let n = self.prob.code(entropy) as usize;
            if n >= DICTIONARY_SIZE {
                return None;
            }
            let (pos, len) = self.data[n];
            self.update_at(pos, len, n);
            Some((pos, len))
        } else {
            None
        }
    }

    fn add(&mut self, pos: u32, length: u32) {
        self.update(pos, length);
    }
}

// ---------- DistanceCode / LengthCode / MatchCode ----------

struct DistanceCode {
    history: HistoryList,
    prob: EntropyBitProb,
}

impl DistanceCode {
    fn new() -> Self {
        Self {
            history: HistoryList::new(MATCH_MIN_DIST, DISTANCE_HISTORY_SIZE),
            prob: EntropyBitProb::new(MATCH_DIST_CODE_SIZE),
        }
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> u32 {
        if let Some(dist) = self.history.code(entropy) {
            return dist;
        }
        let idx = self.prob.code(entropy) as usize;
        let mut dist = MATCH_DIST_CODE_TABLE[idx];
        if idx < MATCH_DIST_EXTRABIT_TABLE.len() {
            dist += entropy.code_total(MATCH_DIST_EXTRABIT_TABLE[idx]);
        }
        self.history.add(dist);
        dist
    }
}

struct LengthCode {
    prob: PredictProb,
}

impl LengthCode {
    fn new() -> Self {
        Self { prob: PredictProb::new(MATCH_DIST_CODE_SIZE, MATCH_LENGTH_CODE_SIZE, LENGTHCODE_PREDICT_SHIFT) }
    }

    fn code(&mut self, entropy: &mut EntropyCode, dist_code: u32) -> u32 {
        let len_code = self.prob.code(entropy, dist_code as usize) as usize;
        let mut len = MATCH_LENGTH_CODE_TABLE[len_code];
        if len_code < MATCH_LENGTH_EXTRABIT_TABLE.len() {
            len += entropy.code_total(MATCH_LENGTH_EXTRABIT_TABLE[len_code]);
        }
        len
    }
}

struct MatchCode {
    dict: DictionaryTable,
    dist_prob: DistanceCode,
    len_prob: LengthCode,
}

impl MatchCode {
    fn new() -> Self {
        Self { dict: DictionaryTable::new(), dist_prob: DistanceCode::new(), len_prob: LengthCode::new() }
    }

    fn code(&mut self, entropy: &mut EntropyCode, pos: u32) -> (u32, u32) {
        match self.dict.code(entropy) {
            Some((dict_pos, len)) => (pos.wrapping_sub(dict_pos), len),
            None => {
                let dist = self.dist_prob.code(entropy);
                let length = self.len_prob.code(entropy, get_match_dist_code(dist));
                self.dict.add(pos, length);
                (dist, length)
            }
        }
    }
}

// ---------- BlockCode ----------

struct BlockCode {
    buf: Vec<u8>,
    bufsize: usize,
    match_state: BoolState,
    match_code: MatchCode,
    alpha: PredictProb,
}

impl BlockCode {
    fn new(size: usize) -> Self {
        Self {
            buf: vec![0u8; size],
            bufsize: size,
            match_state: BoolState::new(),
            match_code: MatchCode::new(),
            alpha: PredictProb::new(ALPHA_SIZE, ALPHA_SIZE, ALPHACODE_PREDICT_SHIFT),
        }
    }

    fn copy_block(&mut self, pos: usize, dist: usize, len: usize) -> bool {
        if dist == 0 || pos < dist || pos + len > self.bufsize {
            return false;
        }
        for i in 0..len {
            let b = self.buf[pos - dist + i];
            self.buf[pos + i] = b;
        }
        true
    }

    fn get_code(&mut self, entropy: &mut EntropyCode, pos: usize) -> usize {
        if !self.match_state.code(entropy) {
            let pre = if pos == 0 { 0 } else { self.buf[pos - 1] as usize };
            let b = self.alpha.code(entropy, pre) as u8;
            self.buf[pos] = b;
            1
        } else {
            let (dist, length) = self.match_code.code(entropy, pos as u32);
            if self.copy_block(pos, dist as usize, length as usize) {
                length as usize
            } else {
                0
            }
        }
    }

    fn code(&mut self, entropy: &mut EntropyCode) -> AzoResult<()> {
        entropy.initialize();
        if self.bufsize == 0 {
            return Ok(());
        }
        self.buf[0] = self.alpha.code(entropy, 0) as u8;
        let mut i = 1usize;
        while i < self.bufsize {
            let ret_len = self.get_code(entropy, i);
            if ret_len == 0 {
                return Err("AZO data error".into());
            }
            i += ret_len;
        }
        Ok(())
    }
}

fn read_block(in_buf: &[u8], out_buf: &mut [u8]) -> AzoResult<()> {
    let insize = in_buf.len();
    let outsize = out_buf.len();
    if insize + COMPRESSION_REDUCE_MIN_SIZE > outsize {
        if insize == outsize {
            out_buf.copy_from_slice(in_buf);
            return Ok(());
        }
        return Err("AZO data error".into());
    }
    let mut entropy = EntropyCode::new(in_buf);
    let mut block = BlockCode::new(outsize);
    block.code(&mut entropy)?;
    if entropy.get_size() as usize != insize {
        return Err("AZO data error".into());
    }
    out_buf.copy_from_slice(&block.buf);
    Ok(())
}

/// Decompress a full AZO stream (2-byte header, then blocks of
/// BE u32 block size / compressed size / XOR check + payload).
pub fn decompress(data: &[u8], out_size: usize) -> AzoResult<Vec<u8>> {
    if data.len() < 2 || data[0] != AZO_PRIVATE_VERSION {
        return Err("Invalid AZO header".into());
    }
    let mut pos = 2usize;
    let mut out: Vec<u8> = Vec::with_capacity(out_size);
    while out.len() < out_size {
        if pos + 12 > data.len() {
            return Err("AZO truncated block header".into());
        }
        let be32 = |off: usize| u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
        let block_size = be32(pos) as usize;
        let compress_size = be32(pos + 4) as usize;
        let check_size = be32(pos + 8);
        pos += 12;
        if block_size < compress_size || ((block_size as u32) ^ (compress_size as u32)) != check_size {
            return Err("AZO block size checksum failure".into());
        }
        if block_size == 0 || compress_size == 0 {
            break;
        }
        if block_size > out_size {
            return Err("AZO block larger than declared output".into());
        }
        if pos + compress_size > data.len() {
            return Err("AZO truncated block data".into());
        }
        let mut block_out = vec![0u8; block_size];
        read_block(&data[pos..pos + compress_size], &mut block_out)?;
        pos += compress_size;
        out.extend_from_slice(&block_out);
    }
    if out.len() != out_size {
        return Err(format!("AZO output size mismatch: {} != {}", out.len(), out_size));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_sane() {
        assert_eq!(MATCH_LENGTH_CODE_TABLE.len(), 128);
        assert_eq!(MATCH_DIST_CODE_TABLE.len(), 128);
        assert_eq!(get_match_dist_code(1), 0);
        assert_eq!(get_match_dist_code(16), 15);
    }
}
