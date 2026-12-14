//! LZMA codec.
//!
//! Provides:
//!
//! * ZIP method 14 streams (LZMA SDK "raw" layout: 2 byte version +
//!   2 byte properties-size + 5 byte properties + range coded data),
//! * LZMA-alone (`.lzma` / EGG) streams (13 byte header + range coded data),
//! * raw LZMA1 streams together with parsed [`LzmaParams`].
//!
//! Decompression is a port of the public domain LZMA SDK `LzmaDec` decoder
//! (structural reference, written for `ziplib`).  Encoding uses the
//! literal-only encoder in [`super::lzma_impl`] for raw LZMA1 streams and
//! wraps it in the container variants above.

use super::BufferedCodecWriter;
use std::io::{Read, Write};

use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// LZMA stream parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaParams {
    /// Number of literal context bits (0..=8).
    pub lc: u32,
    /// Number of literal position bits (0..=4).
    pub lp: u32,
    /// Number of position bits (0..=4).
    pub pb: u32,
    /// Dictionary size in bytes.
    pub dict_size: u32,
}

impl Default for LzmaParams {
    fn default() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            dict_size: 1 << 23,
        }
    }
}

impl LzmaParams {
    /// Parse the 5-byte LZMA properties block.
    pub fn from_props(props: &[u8]) -> Result<Self> {
        if props.len() < 5 {
            return Err(Error::invalid_header("lzma: short properties"));
        }
        let d = props[0] as u32;
        if d >= 9 * 5 * 5 {
            return Err(Error::invalid_header("lzma: bad properties"));
        }
        let lc = d % 9;
        let rem = d / 9;
        let lp = rem % 5;
        let pb = rem / 5;
        let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
        Ok(Self {
            lc,
            lp,
            pb,
            dict_size,
        })
    }

    /// Parse the first 13 bytes of an LZMA-alone stream.
    pub fn from_alone_header(h: &[u8]) -> Result<Self> {
        if h.len() < 13 {
            return Err(Error::invalid_header("lzma: short header"));
        }
        Self::from_props(&h[..5])
    }

    /// Serialise the 5-byte properties block.
    pub fn to_props(&self) -> [u8; 5] {
        let d = ((self.pb * 5) + self.lp) * 9 + self.lc;
        let dsz = self.dict_size.to_le_bytes();
        [d as u8, dsz[0], dsz[1], dsz[2], dsz[3]]
    }
}

// ---------------------------------------------------------------------------
// Range decoder
// ---------------------------------------------------------------------------

const K_TOP_VALUE: u32 = 1 << 24;
const PROB_INIT: u16 = 1 << 10;
const MOVE_BITS: u32 = 5;
const NUM_STATES: usize = 12;
const NUM_LIT_STATES: usize = 7;
const NUM_POS_BITS_MAX: u32 = 4;
const NUM_POS_STATES_MAX: usize = 1 << NUM_POS_BITS_MAX;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: u32 = 6;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX >> 1);
const NUM_ALIGN_BITS: u32 = 4;
const NUM_ALIGN_MODELS: usize = 1 << NUM_ALIGN_BITS;
const MATCH_MIN_LEN: u32 = 2;
/// Largest `posSlot` value that encodes a real distance.  A slot equal to
/// this value (57) selects distance 0xFFFFFFFF, the end-of-payload marker.
const NUM_POS_MODEL_MAX: u32 = 1 << (NUM_POS_SLOT_BITS - 1);

struct RangeDecoder<'a> {
    code: u32,
    range: u32,
    buf: &'a [u8],
    pos: usize,
    padded: bool,
}

impl<'a> RangeDecoder<'a> {
    fn new(buf: &'a [u8]) -> Result<Self> {
        if buf.len() < 5 || buf[0] != 0 {
            return Err(Error::corrupted("lzma: bad range coder start"));
        }
        let code = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        Ok(Self {
            code,
            range: u32::MAX,
            padded: false,
            buf,
            pos: 5,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < K_TOP_VALUE {
            self.range <<= 8;
            let b = match self.buf.get(self.pos).copied() {
                Some(b) => b,
                None => {
                    self.padded = true;
                    0
                }
            };
            self.pos += 1;
            self.code = (self.code << 8) | b as u32;
        }
    }

    #[inline]
    fn bit(&mut self, prob: &mut u16) -> Result<u32> {
        let bound = (self.range >> 11) * (*prob as u32);

        let bit = if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> MOVE_BITS;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> MOVE_BITS;
            1
        };
        self.normalize();
        Ok(bit)
    }

    #[inline]
    fn direct_bits(&mut self, count: u32) -> Result<u32> {
        let mut result = 0u32;
        for _ in 0..count {
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            result = (result << 1) | bit;
            self.normalize();
        }
        Ok(result)
    }

    /// Decode a bit tree of `num_bits` bits (MSB first).
    fn tree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let bit = self.bit(&mut probs[m])? as usize;
            m = (m << 1) | bit;
        }
        Ok((m as u32) - (1 << num_bits))
    }

    /// Decode a reverse bit tree (LSB first).
    fn reverse_tree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32> {
        self.reverse_tree_at(probs, 0, num_bits)
    }

    /// Decode a reverse bit tree whose root node starts at `probs[offset + 1]`.
    fn reverse_tree_at(&mut self, probs: &mut [u16], offset: usize, num_bits: u32) -> Result<u32> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.bit(&mut probs[offset + m])?;
            m = (m << 1) | bit as usize;
            symbol |= bit << i;
        }
        Ok(symbol)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES_MAX],
    mid: [[u16; 8]; NUM_POS_STATES_MAX],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder, pos_state: usize) -> Result<u32> {
        if rc.bit(&mut self.choice)? == 0 {
            return rc.tree(&mut self.low[pos_state], 3);
        }
        if rc.bit(&mut self.choice2)? == 0 {
            return Ok(8 + rc.tree(&mut self.mid[pos_state], 3)?);
        }
        Ok(16 + rc.tree(&mut self.high, 8)?)
    }
}

/// Decode a raw LZMA1 stream.
///
/// `out_size` is the expected uncompressed size when known.  When it is
/// `None` the stream must carry the LZMA end-of-payload marker.
pub fn decode_raw(input: &[u8], params: &LzmaParams, out_size: Option<u64>) -> Result<Vec<u8>> {
    let lc = params.lc as usize;
    let lp = params.lp as usize;
    let pb = params.pb as usize;
    if lc > 8 || lp > 4 || pb > 4 {
        return Err(Error::invalid_header("lzma: bad parameters"));
    }
    let pb_mask = (1usize << pb) - 1;
    let lp_mask = (1usize << lp) - 1;
    let lit_ctxs = 1usize << (lc + lp);

    let mut rc = RangeDecoder::new(input)?;
    let mut is_match = vec![PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX];
    let mut is_rep = [PROB_INIT; NUM_STATES];
    let mut is_rep_g0 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g1 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g2 = [PROB_INIT; NUM_STATES];
    let mut is_rep0_long = vec![PROB_INIT; NUM_STATES * NUM_POS_STATES_MAX];
    let mut literal = vec![PROB_INIT; 0x300 * lit_ctxs];
    let mut pos_slot = vec![vec![PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
    let mut spec_pos = vec![PROB_INIT; NUM_FULL_DISTANCES];
    let mut align = [PROB_INIT; NUM_ALIGN_MODELS];
    let mut len_dec = LenDecoder::new();
    let mut rep_len_dec = LenDecoder::new();

    let mut state = 0usize;
    let mut reps = [0u32; 4];
    let capacity = out_size.map(|s| s.min(1 << 30) as usize).unwrap_or(4096);
    let mut out: Vec<u8> = Vec::with_capacity(capacity);
    let expected = out_size.unwrap_or(u64::MAX);

    loop {
        if out.len() as u64 >= expected {
            break;
        }
        if out.len() > (1usize << 31) {
            return Err(Error::corrupted("lzma: output limit exceeded"));
        }
        let pos = out.len();
        let pos_state = pos & pb_mask;
        let mi = (state << NUM_POS_BITS_MAX) + pos_state;

        if rc.bit(&mut is_match[mi])? == 0 {
            // ---- literal ----
            let prev = if pos > 0 { out[pos - 1] as usize } else { 0 };
            let ctx = ((pos & lp_mask) << lc) + (prev >> (8 - lc));
            let base = ctx * 0x300;
            let mut symbol: usize = 1;
            if state >= NUM_LIT_STATES {
                let dist = reps[0] as usize + 1;
                if dist > pos {
                    return Err(Error::corrupted("lzma: literal distance out of range"));
                }
                let mut match_byte = out[pos - dist] as usize;
                while symbol < 0x100 {
                    let match_bit = (match_byte >> 7) & 1;
                    match_byte <<= 1;
                    let bit =
                        rc.bit(&mut literal[base + ((1 + match_bit) << 8) + symbol])? as usize;
                    symbol = (symbol << 1) | bit;
                    if match_bit != bit {
                        break;
                    }
                }
            }
            while symbol < 0x100 {
                let bit = rc.bit(&mut literal[base + symbol])? as usize;
                symbol = (symbol << 1) | bit;
            }
            out.push((symbol & 0xFF) as u8);
            state = if state < 4 {
                0
            } else if state < 10 {
                state - 3
            } else {
                state - 6
            };
            continue;
        }

        // ---- match / rep ----
        let len;
        if rc.bit(&mut is_rep[state])? == 0 {
            // Simple match: rotate the LRU and decode a new distance.
            reps[3] = reps[2];
            reps[2] = reps[1];
            reps[1] = reps[0];
            len = len_dec.decode(&mut rc, pos_state)?;
            state = if state < NUM_LIT_STATES { 7 } else { 10 };
            let len_to_pos_state = (len as usize).min(NUM_LEN_TO_POS_STATES - 1);
            let slot = rc.tree(&mut pos_slot[len_to_pos_state], NUM_POS_SLOT_BITS)?;
            let dist = if slot < 4 {
                slot
            } else if slot >= NUM_POS_MODEL_MAX {
                u32::MAX
            } else {
                let direct = (slot >> 1) - 1;
                let mut dist = (2 | (slot & 1)) << direct;
                if slot < END_POS_MODEL_INDEX {
                    let base_idx = (dist - slot) as usize;
                    dist =
                        dist.wrapping_add(rc.reverse_tree_at(&mut spec_pos, base_idx, direct)?);
                } else {
                    dist = dist
                        .wrapping_add(rc.direct_bits(direct - NUM_ALIGN_BITS)? << NUM_ALIGN_BITS);
                    dist = dist.wrapping_add(rc.reverse_tree(&mut align, NUM_ALIGN_BITS)?);
                }
                dist
            };
            reps[0] = dist;
            if dist == u32::MAX {
                // End-of-payload marker.
                break;
            }
        } else {
            // Repeated match.
            if rc.bit(&mut is_rep_g0[state])? == 0 {
                if rc.bit(&mut is_rep0_long[mi])? == 0 {
                    // Short rep: copy one byte from rep0.
                    state = if state < NUM_LIT_STATES { 9 } else { 11 };
                    let dist = reps[0] as usize + 1;
                    if dist > pos {
                        return Err(Error::corrupted("lzma: short rep distance out of range"));
                    }
                    let b = out[pos - dist];
                    out.push(b);
                    continue;
                }
            } else {
                let idx = if rc.bit(&mut is_rep_g1[state])? == 0 {
                    1
                } else if rc.bit(&mut is_rep_g2[state])? == 0 {
                    2
                } else {
                    3
                };
                let dist = reps[idx];
                reps[..=idx].rotate_right(1);
                reps[0] = dist;
            }
            len = rep_len_dec.decode(&mut rc, pos_state)?;
            state = if state < NUM_LIT_STATES { 8 } else { 11 };
        }

        let len = len as usize + MATCH_MIN_LEN as usize;
        let dist = reps[0] as usize + 1;
        if dist > out.len() {
            return Err(Error::corrupted("lzma: distance out of range"));
        }
        if out_size.is_some() && out.len() as u64 + len as u64 > expected {
            return Err(Error::corrupted("lzma: data past expected end"));
        }
        let start = out.len() - dist;
        for i in 0..len {
            let b = out[start + i];
            out.push(b);
        }
    }
    if out_size.is_some() && rc.padded {
        return Err(Error::corrupted("lzma: truncated stream"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Container helpers
// ---------------------------------------------------------------------------

/// Decode a ZIP method 14 stream (as produced by PKWARE / 7-Zip).
pub fn decode_zip_lzma(input: &[u8], out_size: Option<u64>) -> Result<Vec<u8>> {
    if input.len() < 4 {
        return Err(Error::corrupted("lzma: short zip stream"));
    }
    let props_size = u16::from_le_bytes([input[2], input[3]]) as usize;
    if props_size < 5 || input.len() < 4 + props_size {
        return Err(Error::corrupted("lzma: bad zip properties size"));
    }
    let params = LzmaParams::from_props(&input[4..4 + props_size])?;
    decode_raw(&input[4 + props_size..], &params, out_size)
}

/// Decode an LZMA-alone (`.lzma` / EGG) stream.
pub fn decode_alone(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 13 {
        return Err(Error::corrupted("lzma: short header"));
    }
    let params = LzmaParams::from_alone_header(input)?;
    let size = u64::from_le_bytes(input[5..13].try_into().unwrap());
    let out_size = if size == u64::MAX { None } else { Some(size) };
    decode_raw(&input[13..], &params, out_size)
}

/// Encode a raw LZMA1 stream with the literal-only encoder in
/// [`super::lzma_impl`].
///
/// The stream is written with an explicit end-of-payload marker so that it is
/// self-terminating.  The 13-byte alone header produced by the encoder is
/// stripped so callers can wrap the raw stream in their own container.
pub fn encode_raw(input: &[u8], params: &LzmaParams) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = super::lzma_impl::LzmaEncoder::with_params(
            &mut out,
            params.lc,
            params.lp,
            params.pb,
            params.dict_size,
        );
        encoder.write_all(input)?;
        encoder.finish()?;
    }
    if out.len() < 13 {
        return Err(Error::corrupted("lzma: encoder produced short header"));
    }
    Ok(out[13..].to_vec())
}

/// 종료 표시 없이 범위 인코더만 정리해 원시 LZMA 흐름을 만든다. LZMA2 청크용이다.
pub fn encode_raw_no_end_marker(input: &[u8], params: &LzmaParams) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = super::lzma_impl::LzmaEncoder::with_params(
            &mut out,
            params.lc,
            params.lp,
            params.pb,
            params.dict_size,
        );
        encoder.write_all(input)?;
        encoder.finish_without_end_marker()?;
    }
    if out.len() < 13 {
        return Err(Error::corrupted("lzma: encoder produced short header"));
    }
    Ok(out[13..].to_vec())
}

/// Encode an LZMA-alone (`.lzma` / EGG) stream.
pub fn encode_alone(input: &[u8], params: &LzmaParams) -> Result<Vec<u8>> {
    let raw = encode_raw(input, params)?;
    let mut out = Vec::with_capacity(raw.len() + 13);
    out.extend_from_slice(&params.to_props());
    out.extend_from_slice(&(input.len() as u64).to_le_bytes());
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Encode a ZIP method 14 stream.
pub fn encode_zip_lzma(input: &[u8], params: &LzmaParams) -> Result<Vec<u8>> {
    let raw = encode_raw(input, params)?;
    let mut out = Vec::with_capacity(raw.len() + 9);
    out.extend_from_slice(&[9, 20]);
    out.extend_from_slice(&5u16.to_le_bytes());
    out.extend_from_slice(&params.to_props());
    out.extend_from_slice(&raw);
    Ok(out)
}

pub struct LzmaCodec;

impl Codec for LzmaCodec {
    fn name(&self) -> &'static str {
        "lzma"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Lzma
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        _level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(BufferedCodecWriter::new(w, |input| {
            encode_alone(input, &LzmaParams::default())
        })))
    }

    fn decompress<'a, R: Read + 'a>(&self, mut r: R) -> Result<Box<dyn Read + 'a>> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        Ok(Box::new(std::io::Cursor::new(decode_alone(&buf)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma_own_roundtrip() {
        let data = b"the quick brown fox jumps over the lazy dog\n".repeat(200);
        let params = LzmaParams::default();
        let raw = encode_raw(&data, &params).unwrap();
        let out = decode_raw(&raw, &params, None).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn lzma_known_size() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let alone = encode_alone(&data, &LzmaParams::default()).unwrap();
        assert_eq!(decode_alone(&alone).unwrap(), data);
    }

    #[test]
    fn zip_lzma_container() {
        let data = b"zip lzma".repeat(100);
        let z = encode_zip_lzma(&data, &LzmaParams::default()).unwrap();
        assert_eq!(decode_zip_lzma(&z, Some(data.len() as u64)).unwrap(), data);
    }
}
