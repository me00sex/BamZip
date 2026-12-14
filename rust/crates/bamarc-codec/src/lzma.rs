// LZMA1 코어와 단독 형식 인코더·디코더를 자체 구현한 모듈
// 확률 계산과 비트 흐름은 LZMA 규격의 공개 동작을 따른다.

use std::io::{self, BufReader, Read, Write};

// 확률 배열의 구간 시작점이다.
const SPEC_POS: usize = 0;
const IS_REP0_LONG: usize = 128;
const REP_LEN_CODER: usize = 384;
const LEN_CODER: usize = 896;
const IS_MATCH: usize = 1408;
const ALIGN: usize = 1664;
const IS_REP: usize = 1680;
const IS_REP_G0: usize = 1692;
const IS_REP_G1: usize = 1704;
const IS_REP_G2: usize = 1716;
const POS_SLOT: usize = 1728;
const LITERAL: usize = 1984;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 LZMA 스트림입니다")
}

// 범위 디코더이다.
pub struct RangeDecoder<R: Read> {
    inner: R,
    range: u32,
    code: u32,
    eof_zero: bool,
}

impl<R: Read> RangeDecoder<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, range: 0xFFFF_FFFF, code: 0, eof_zero: false }
    }

    pub fn with_eof_zero(inner: R) -> Self {
        Self { inner, range: 0xFFFF_FFFF, code: 0, eof_zero: true }
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        let mut byte = [0u8; 1];
        if self.inner.read(&mut byte)? == 0 {
            if self.eof_zero {
                return Ok(0);
            }
            return Err(unexpected_eof());
        }
        Ok(byte[0])
    }

    // 처음 다섯 바이트를 읽어 코드 상태를 만든다.
    pub fn init(&mut self) -> io::Result<()> {
        let mut code: u32 = 0;
        for _ in 0..5 {
            code = (code << 8) | self.read_byte()? as u32;
        }
        self.code = code;
        self.range = 0xFFFF_FFFF;
        Ok(())
    }

    fn normalize(&mut self) -> io::Result<()> {
        if self.range < (1 << 24) {
            self.range <<= 8;
            self.code = (self.code << 8) | self.read_byte()? as u32;
        }
        Ok(())
    }

    pub fn bit(&mut self, prob: &mut u16) -> io::Result<u32> {
        self.normalize()?;
        let bound = (self.range >> 11) * *prob as u32;
        if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            Ok(0)
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> 5;
            Ok(1)
        }
    }

    pub fn direct_bit(&mut self) -> io::Result<u32> {
        self.normalize()?;
        self.range >>= 1;
        if self.code >= self.range {
            self.code -= self.range;
            Ok(1)
        } else {
            Ok(0)
        }
    }
}

// LZMA 상태를 유지하고 구간을 해독하는 코어이다.
pub struct LzmaCore {
    probs: Vec<u16>,
    state: u32,
    reps: [u32; 4],
    prev_byte: u8,
    total_pos: u64,
    lc: u32,
    lp: u32,
    pb: u32,
    ring: Vec<u8>,
    ring_mask: usize,
}

impl LzmaCore {
    pub fn new(lc: u32, lp: u32, pb: u32, dict_size: u32) -> Self {
        let mut core = Self {
            probs: Vec::new(),
            state: 0,
            reps: [1; 4],
            prev_byte: 0,
            total_pos: 0,
            lc,
            lp,
            pb,
            ring: Vec::new(),
            ring_mask: 0,
        };
        core.set_props(lc, lp, pb);
        core.set_ring_capacity(dict_size);
        core.reset_state();
        core
    }

    pub fn set_ring_capacity(&mut self, dict_size: u32) {
        let want = (dict_size.max(4096) as usize).next_power_of_two().min(1 << 26);
        if self.ring.len() != want {
            self.ring = vec![0u8; want];
            self.ring_mask = want - 1;
        }
    }

    pub fn set_props(&mut self, lc: u32, lp: u32, pb: u32) {
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        let lit_states = 1usize << (lc + lp);
        self.probs = vec![1024u16; LITERAL + 0x300 * lit_states];
    }

    pub fn reset_state(&mut self) {
        for prob in self.probs.iter_mut() {
            *prob = 1024;
        }
        self.state = 0;
        self.reps = [1; 4];
        self.prev_byte = 0;
    }

    pub fn reset_dict(&mut self) {
        for byte in self.ring.iter_mut() {
            *byte = 0;
        }
        self.total_pos = 0;
        self.reset_state();
    }

    pub fn total_pos(&self) -> u64 {
        self.total_pos
    }

    fn bit<R: Read>(&mut self, index: usize, rd: &mut RangeDecoder<R>) -> io::Result<u32> {
        let prob = &mut self.probs[index];
        rd.bit(prob)
    }

    fn tree_decode<R: Read>(
        &mut self,
        base: usize,
        bits: u32,
        rd: &mut RangeDecoder<R>,
    ) -> io::Result<u32> {
        let mut symbol: u32 = 1;
        for _ in 0..bits {
            let bit = self.bit(base + symbol as usize, rd)?;
            symbol = (symbol << 1) | bit;
        }
        Ok(symbol - (1 << bits))
    }

    fn len_decode<R: Read>(
        &mut self,
        coder_base: usize,
        pos_state: usize,
        rd: &mut RangeDecoder<R>,
    ) -> io::Result<u32> {
        if self.bit(coder_base, rd)? == 0 {
            self.tree_decode(coder_base + pos_state * 16, 3, rd)
        } else if self.bit(coder_base + 8, rd)? == 0 {
            Ok(self.tree_decode(coder_base + pos_state * 16 + 8, 3, rd)? + 8)
        } else {
            Ok(self.tree_decode(coder_base + 256, 8, rd)? + 16)
        }
    }

    pub fn push_byte(&mut self, out: &mut Vec<u8>, byte: u8) {
        if !self.ring.is_empty() {
            self.ring[(self.total_pos as usize) & self.ring_mask] = byte;
        }
        self.prev_byte = byte;
        self.total_pos += 1;
        out.push(byte);
    }

    fn byte_at(&self, distance: u32) -> u8 {
        let at = (self.total_pos - distance as u64) as usize & self.ring_mask;
        self.ring[at]
    }

    // 구간 하나를 해독한다.
    // 목표 위치에 닿거나 종료 표시를 만나면 참을 돌려준다.
    pub fn decode_segment<R: Read>(
        &mut self,
        rd: &mut RangeDecoder<R>,
        out: &mut Vec<u8>,
        target_total: u64,
        out_limit: usize,
    ) -> io::Result<bool> {
        let pb_mask: u64 = (1u64 << self.pb) - 1;
        let lp_mask: u64 = if self.lp == 0 { 0 } else { (1u64 << self.lp) - 1 };
        while self.total_pos < target_total && out.len() < out_limit {
            let pos_state = (self.total_pos & pb_mask) as usize;
            let is_match_idx = IS_MATCH + (pos_state << 4) + self.state as usize;
            let match_bit = self.bit(is_match_idx, rd)?;
            if match_bit == 0 {
                // 리터럴이다.
                let lit_state = (((self.total_pos & lp_mask) as usize) << self.lc)
                    + ((self.prev_byte as usize) >> (8 - self.lc));
                let base = LITERAL + lit_state * 0x300;
                let byte_value: u8;
                if self.state >= 7 {
                    let distance = self.reps[0];
                    if distance == 0 || distance as u64 > self.total_pos {
                        return Err(invalid("매치 거리가 맞지 않습니다"));
                    }
                    let mut match_byte = self.byte_at(distance) as u32;
                    let mut offs: u32 = 0x100;
                    let mut symbol: u32 = 1;
                    while symbol < 0x100 {
                        match_byte += match_byte;
                        let selected = offs;
                        offs &= match_byte;
                        let prob_idx = base + (offs + selected + symbol) as usize;
                        let bit = self.bit(prob_idx, rd)?;
                        symbol = (symbol << 1) | bit;
                        if bit == 0 {
                            offs ^= selected;
                        }
                    }
                    byte_value = (symbol - 0x100) as u8;
                } else {
                    let mut symbol: u32 = 1;
                    while symbol < 0x100 {
                        let bit = self.bit(base + symbol as usize, rd)?;
                        symbol = (symbol << 1) | bit;
                    }
                    byte_value = (symbol - 0x100) as u8;
                }
                self.state = if self.state < 4 {
                    0
                } else if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
                self.push_byte(out, byte_value);
                continue;
            }

            // 매치이다.
            let mut match_distance: u32;
            let mut match_length: u32;
            if self.bit(IS_REP + self.state as usize, rd)? == 1 {
                // 반복 매치이다.
                let state_now = self.state;
                if self.bit(IS_REP_G0 + state_now as usize, rd)? == 0 {
                    if self.bit(IS_REP0_LONG + (pos_state << 4) + state_now as usize, rd)? == 0 {
                        self.state = if state_now < 7 { 9 } else { 11 };
                        let distance = self.reps[0];
                        if distance == 0 || distance as u64 > self.total_pos {
                            return Err(invalid("매치 거리가 맞지 않습니다"));
                        }
                        self.push_byte(out, self.byte_at(distance));
                        continue;
                    }
                    match_distance = self.reps[0];
                } else {
                    let distance_next: u32;
                    if self.bit(IS_REP_G1 + state_now as usize, rd)? == 0 {
                        distance_next = self.reps[1];
                    } else {
                        if self.bit(IS_REP_G2 + state_now as usize, rd)? == 0 {
                            distance_next = self.reps[2];
                        } else {
                            distance_next = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = distance_next;
                    match_distance = distance_next;
                }
                self.state = if state_now < 7 { 8 } else { 11 };
                match_length = self.len_decode(REP_LEN_CODER, pos_state, rd)? + 2;
            } else {
                // 새 거리 매치이다.
                let state_now = self.state;
                let len_value = self.len_decode(LEN_CODER, pos_state, rd)?;
                match_length = len_value + 2;
                let slot_state = (len_value.min(3) as usize) << 6;
                let slot = self.tree_decode(POS_SLOT + slot_state, 6, rd)?;
                if slot < 4 {
                    match_distance = slot + 1;
                } else {
                    let num_direct = (slot >> 1) - 1;
                    let mut distance: u32 = (2 | (slot & 1)) << num_direct;
                    if slot < 14 {
                        let mut m: u32 = 1;
                        distance += 1;
                        for _ in 0..num_direct {
                            let bit = self.bit(SPEC_POS + distance as usize, rd)?;
                            if bit == 0 {
                                distance += m;
                            } else {
                                distance += 2 * m;
                            }
                            m <<= 1;
                        }
                        distance -= m;
                        match_distance = distance + 1;
                    } else {
                        let direct_count = num_direct - 4;
                        let mut mid: u32 = 2 | (slot & 1);
                        for _ in 0..direct_count {
                            mid = (mid << 1) | rd.direct_bit()?;
                        }
                        mid <<= 4;
                        let mut align_sym: u32 = 1;
                        for &step in &[1u32, 2, 4] {
                            let bit = self.bit(ALIGN + align_sym as usize, rd)?;
                            if bit == 0 {
                                align_sym += step;
                            } else {
                                align_sym += 2 * step;
                            }
                        }
                        let last_bit = self.bit(ALIGN + align_sym as usize, rd)?;
                        if last_bit == 0 {
                            align_sym -= 8;
                        }
                        mid |= align_sym;
                        if mid == 0xFFFF_FFFF {
                            return Ok(true);
                        }
                        match_distance = mid + 1;
                    }
                }
                if match_distance == 0 || match_distance as u64 > self.total_pos {
                    return Err(invalid("매치 거리가 맞지 않습니다"));
                }
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                self.reps[0] = match_distance;
                self.state = if state_now < 7 { 7 } else { 10 };
            }
            if match_distance == 0 || match_distance as u64 > self.total_pos {
                return Err(invalid("매치 거리가 맞지 않습니다"));
            }
            for _ in 0..match_length {
                if self.total_pos >= target_total {
                    break;
                }
                let byte = self.byte_at(match_distance);
                self.push_byte(out, byte);
            }
        }
        Ok(self.total_pos >= target_total)
    }
}

// 단독 형식 디코더이다.
pub struct LzmaDecoder<R: Read> {
    source: Option<BufReader<R>>,
    range_decoder: Option<RangeDecoder<BufReader<R>>>,
    core: Option<LzmaCore>,
    target: u64,
    header_read: bool,
    finished: bool,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> LzmaDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            source: Some(BufReader::new(reader)),
            range_decoder: None,
            core: None,
            target: u64::MAX,
            header_read: false,
            finished: false,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    fn ensure_header(&mut self) -> io::Result<()> {
        if self.header_read {
            return Ok(());
        }
        let source = self.source.as_mut().unwrap();
        let mut head = [0u8; 13];
        source.read_exact(&mut head)?;
        let props = head[0] as u32;
        if props > 224 {
            return Err(invalid("LZMA 속성 바이트가 맞지 않습니다"));
        }
        let lc = props % 9;
        let rest = props / 9;
        let lp = rest % 5;
        let pb = rest / 5;
        if lc + lp > 4 {
            return Err(invalid("LZMA 속성 조합이 맞지 않습니다"));
        }
        let dict_size = u32::from_le_bytes(head[1..5].try_into().unwrap());
        let size = u64::from_le_bytes(head[5..13].try_into().unwrap());
        self.target = size;
        let mut core = LzmaCore::new(lc, lp, pb, dict_size);
        core.set_ring_capacity(dict_size);
        self.core = Some(core);
        let source = self.source.take().unwrap();
        let mut rd = RangeDecoder::new(source);
        rd.init()?;
        self.range_decoder = Some(rd);
        self.header_read = true;
        Ok(())
    }

    fn refill(&mut self) -> io::Result<bool> {
        if self.finished {
            return Ok(false);
        }
        self.ensure_header()?;
        let core = self.core.as_mut().unwrap();
        let rd = self.range_decoder.as_mut().unwrap();
        let before = self.out_buf.len();
        let limit = before + 65536;
        let done = core.decode_segment(rd, &mut self.out_buf, self.target, limit)?;
        if done || (self.target != u64::MAX && core.total_pos() >= self.target) {
            self.finished = true;
        }
        Ok(self.out_buf.len() > before)
    }
}

impl<R: Read> Read for LzmaDecoder<R> {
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

// 범위 인코더이다.
struct RangeEncoder<W: Write> {
    writer: W,
    low: u64,
    cache: u8,
    cache_size: u64,
    range: u32,
}

impl<W: Write> RangeEncoder<W> {
    fn new(writer: W) -> Self {
        Self { writer, low: 0, cache: 0, cache_size: 0, range: 0xFFFF_FFFF }
    }

    fn shift_low(&mut self) -> io::Result<()> {
        let low32 = (self.low & 0xFFFF_FFFF) as u32;
        let mut high = (self.low >> 32) as u32;
        self.low = (low32 << 8) as u64;
        if low32 < 0xFF00_0000 || high != 0 {
            let out = self.cache.wrapping_add(high as u8);
            self.writer.write_all(&[out])?;
            self.cache = (low32 >> 24) as u8;
            if self.cache_size == 0 {
                return Ok(());
            }
            high += 0xFF;
            loop {
                self.writer.write_all(&[(high & 0xFF) as u8])?;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    return Ok(());
                }
            }
        }
        self.cache_size += 1;
        Ok(())
    }

    fn normalize(&mut self) -> io::Result<()> {
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.shift_low()?;
        }
        Ok(())
    }

    fn bit(&mut self, prob: &mut u16, bit: u32) -> io::Result<()> {
        let bound = (self.range >> 11) * *prob as u32;
        if bit == 0 {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *prob -= *prob >> 5;
        }
        self.normalize()
    }

    fn direct_bit(&mut self, bit: u32) -> io::Result<()> {
        self.range >>= 1;
        if bit == 1 {
            self.low += self.range as u64;
        }
        self.normalize()
    }

    fn flush(&mut self) -> io::Result<()> {
        for _ in 0..5 {
            self.shift_low()?;
        }
        Ok(())
    }
}

// 리터럴만 쓰는 단독 형식 인코더이다.
// 크기는 모름으로 적고 종료 표시로 끝낸다.
pub struct LzmaEncoder<W: Write> {
    raw: Option<W>,
    encoder: Option<RangeEncoder<W>>,
    probs: Vec<u16>,
    prev_byte: u8,
    total_pos: u64,
    lc: u32,
    lp: u32,
    pb: u32,
    dict_size: u32,
    finished: bool,
}

impl<W: Write> LzmaEncoder<W> {
    pub fn new(writer: W) -> Self {
        Self::with_params(writer, 3, 0, 2, 1 << 20)
    }

    pub fn with_params(writer: W, lc: u32, lp: u32, pb: u32, dict_size: u32) -> Self {
        Self {
            raw: Some(writer),
            encoder: None,
            probs: Vec::new(),
            prev_byte: 0,
            total_pos: 0,
            lc,
            lp,
            pb,
            dict_size,
            finished: false,
        }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if self.encoder.is_some() {
            return Ok(());
        }
        let mut writer = self.raw.take().unwrap();
        // 속성 바이트와 사전 크기와 모름 크기를 먼저 쓴다.
        let props = ((self.pb * 5 + self.lp) * 9 + self.lc) as u8;
        writer.write_all(&[props])?;
        writer.write_all(&self.dict_size.to_le_bytes())?;
        writer.write_all(&u64::MAX.to_le_bytes())?;
        self.probs = vec![1024u16; LITERAL + 0x300 * (1usize << (self.lc + self.lp))];
        self.encoder = Some(RangeEncoder::new(writer));
        Ok(())
    }

    fn encode_literal(&mut self, byte: u8) -> io::Result<()> {
        let pos_state = (self.total_pos & (((1u64) << self.pb) - 1)) as usize;
        let encoder = self.encoder.as_mut().unwrap();
        let is_match_idx = IS_MATCH + (pos_state << 4);
        let prob = &mut self.probs[is_match_idx];
        encoder.bit(prob, 0)?;
        let lp_mask: u64 = if self.lp == 0 { 0 } else { (1u64 << self.lp) - 1 };
        let lit_state = (((self.total_pos & lp_mask) as usize) << self.lc)
            + ((self.prev_byte as usize) >> (8 - self.lc));
        let base = LITERAL + lit_state * 0x300;
        let mut symbol: u32 = 1;
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u32;
            let idx = base + symbol as usize;
            let prob = &mut self.probs[idx];
            encoder.bit(prob, bit)?;
            symbol = (symbol << 1) | bit;
        }
        self.prev_byte = byte;
        self.total_pos += 1;
        Ok(())
    }

    fn encode_end_marker(&mut self) -> io::Result<()> {
        let pos_state = (self.total_pos & (((1u64) << self.pb) - 1)) as usize;
        let encoder = self.encoder.as_mut().unwrap();
        let idx = IS_MATCH + (pos_state << 4);
        let prob = &mut self.probs[idx];
        encoder.bit(prob, 1)?;
        let prob = &mut self.probs[IS_REP];
        encoder.bit(prob, 0)?;
        // 길이 0을 낮은 구간으로 쓴다.
        let prob = &mut self.probs[LEN_CODER];
        encoder.bit(prob, 0)?;
        let mut symbol: u32 = 1;
        for _ in 0..3 {
            let idx = LEN_CODER + pos_state * 16 + symbol as usize;
            let prob = &mut self.probs[idx];
            encoder.bit(prob, 0)?;
            symbol <<= 1;
        }
        // 거리 슬롯 63을 쓴다.
        let mut symbol: u32 = 1;
        for shift in (0..6).rev() {
            let bit = ((63u32 >> shift) & 1) as u32;
            let idx = POS_SLOT + symbol as usize;
            let prob = &mut self.probs[idx];
            encoder.bit(prob, bit)?;
            symbol = (symbol << 1) | bit;
        }
        // 직접 비트 26개를 모두 1로 쓴다.
        for _ in 0..26 {
            encoder.direct_bit(1)?;
        }
        // 정렬 비트 네 개를 모두 1로 쓴다.
        let mut align_sym: u32 = 1;
        for &step in &[1u32, 2, 4] {
            let idx = ALIGN + align_sym as usize;
            let prob = &mut self.probs[idx];
            encoder.bit(prob, 1)?;
            align_sym += 2 * step;
        }
        let idx = ALIGN + align_sym as usize;
        let prob = &mut self.probs[idx];
        encoder.bit(prob, 1)?;
        Ok(())
    }

    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        self.encode_end_marker()?;
        self.encoder.as_mut().unwrap().flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.encoder.take().unwrap().writer)
    }
}

impl<W: Write> Drop for LzmaEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for LzmaEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        for &byte in buf {
            self.encode_literal(byte)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.encoder.as_mut() {
            Some(encoder) => encoder.writer.flush(),
            None => match self.raw.as_mut() {
                Some(writer) => writer.flush(),
                None => Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 헥스 문자열을 바이트열로 바꾸는 시험 도우미이다.
    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // 참조 파일에서 이름으로 헥스를 꺼낸다.
    fn reference(name: &str) -> Vec<u8> {
        let text = include_str!("../tests/fixtures/lzma_refs.txt");
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key == name {
                    return from_hex(value);
                }
            }
        }
        panic!("참조 자료가 없습니다: {name}");
    }

    // 다른 인코더가 만든 단독 흐름을 푼다.
    #[test]
    fn decodes_reference_streams() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("small", b"hello xz stream".to_vec()),
            ("runs", vec![b'a'; 100_000]),
            ("pattern", (0..100_000u32).map(|i| (i % 251) as u8).collect()),
            ("text", b"The quick brown fox jumps over the lazy dog. ".repeat(200)),
            (
                "random",
                {
                    let mut state = 0x243F_6A88u32;
                    let mut out = Vec::new();
                    for _ in 0..20_000 {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        out.push((state >> 24) as u8);
                    }
                    out
                },
            ),
            ("empty", Vec::new()),
        ];
        for (name, expected) in cases {
            let mut decoded = Vec::new();
            LzmaDecoder::new(&reference(name)[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, expected, "{name}");
        }
    }

    // 자체 인코더와 디코더의 왕복을 본다.
    #[test]
    fn round_trips() {
        for data in [
            Vec::new(),
            b"x".to_vec(),
            b"hello xz stream".to_vec(),
            vec![b'a'; 5000],
            (0..50_000u32).map(|i| (i % 251) as u8).collect(),
        ] {
            let mut encoded = Vec::new();
            {
                let mut encoder = LzmaEncoder::new(&mut encoded);
                encoder.write_all(&data).unwrap();
                encoder.finish().unwrap();
            }
            let mut decoded = Vec::new();
            LzmaDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }
}
