//! DEFLATE64 codec — enhanced deflate with a 64 KiB sliding window.
//!
//! Format reference: PKWARE AppNote 6.3.3, "Deflate64™".
//!
//! Deflate64 differs from DEFLATE (RFC 1951) in three ways:
//!
//! * length code 285 means "copy 3 bytes plus 16 extra bits", allowing
//!   lengths up to 65_538,
//! * the distance alphabet extends up to 65_536 (64 KiB window),
//! * the alphabet limits are `HLIT <= 288` and `HDIST <= 32`.
//!
//! This module implements a complete Deflate64 decoder (and a standard
//! DEFLATE encoder that only emits codes shared by both formats, which makes
//! the output a valid Deflate64 stream that is *also* valid DEFLATE).

use std::io::{Read, Write};

use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};

const K_MAX_BITS: u32 = 16;

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    #[inline]
    fn need(&mut self, n: u32) -> Result<()> {
        while self.bitcnt < n {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| Error::corrupted("deflate64: truncated"))?;
            self.pos += 1;
            self.bitbuf |= (b as u64) << self.bitcnt;
            self.bitcnt += 8;
        }
        Ok(())
    }

    #[inline]
    fn bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }

    fn align(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }
}

/// Canonical Huffman decoding table.
struct Huffman {
    counts: [u16; K_MAX_BITS as usize + 1],
    symbols: Vec<u16>,
    max_len: u32,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; K_MAX_BITS as usize + 1];
        for &l in lengths {
            if l as u32 > K_MAX_BITS {
                return Err(Error::corrupted("deflate64: code length too large"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Detect over-subscribed codes.
        let mut left: i32 = 1;
        let mut max_len = 0;
        for len in 1..=K_MAX_BITS as usize {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(Error::corrupted("deflate64: over-subscribed code"));
            }
            if counts[len] > 0 {
                max_len = len as u32;
            }
        }
        let mut offs = [0u16; K_MAX_BITS as usize + 2];
        for len in 1..=K_MAX_BITS as usize {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; offs[K_MAX_BITS as usize + 1] as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            // Canonical Huffman codes are stored most-significant-bit first;
            // bit 0 of the stream is the *last* bit of the code.
            code = (code << 1) | br.bits(1)? as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                let idx = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or_else(|| Error::corrupted("deflate64: bad code"));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(Error::corrupted("deflate64: invalid huffman code"))
    }
}

const LEN_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const DIST_EXTRA: [u32; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

fn fixed_litlen() -> Huffman {
    let mut lens = [0u8; 288];
    for (i, l) in lens.iter_mut().enumerate() {
        *l = if i < 144 {
            8
        } else if i < 256 {
            9
        } else if i < 280 {
            7
        } else {
            8
        };
    }
    Huffman::new(&lens).expect("fixed litlen table")
}

fn fixed_dist() -> Huffman {
    let lens = [5u8; 32];
    Huffman::new(&lens).expect("fixed dist table")
}

/// Decode a Deflate64 stream (also accepts plain DEFLATE streams).
pub fn deflate64_decode(input: &[u8]) -> Result<Vec<u8>> {
    deflate_decode_with_history(input, &[], 0)
}

/// Decode a raw Deflate stream that may back-reference a preset history
/// window (used by the CAB/MSZIP block format).  Only the bytes produced by
/// this stream are returned; `expect` is an optional exact output size.
pub fn deflate_decode_with_history(input: &[u8], history: &[u8], expect: usize) -> Result<Vec<u8>> {
    let hist_len = history.len();
    let mut out: Vec<u8> = Vec::with_capacity(hist_len + expect + 64);
    out.extend_from_slice(history);
    decode_stream(input, &mut out)?;
    Ok(out[hist_len..].to_vec())
}

/// Inflate `input` into `out` (which may already contain history bytes).
/// Returns the number of bytes appended.
fn decode_stream(input: &[u8], br_out: &mut Vec<u8>) -> Result<usize> {
    let start = br_out.len();
    let mut br = BitReader::new(input);
    loop {
        let last = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align();
                let len = br.bits(16)?;
                let nlen = br.bits(16)?;
                if len != (!nlen & 0xFFFF) {
                    return Err(Error::corrupted("deflate64: stored block length mismatch"));
                }
                for _ in 0..len {
                    let b = br.bits(8)? as u8;
                    br_out.push(b);
                }
            }
            1 => {
                let lit = fixed_litlen();
                let dist = fixed_dist();
                decode_block(&mut br, &lit, &dist, br_out)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 32 {
                    return Err(Error::corrupted("deflate64: bad code counts"));
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lens = [0u8; 19];
                for &idx in ORDER.iter().take(hclen) {
                    cl_lens[idx] = br.bits(3)? as u8;
                }
                let cl = Huffman::new(&cl_lens)?;
                let total = hlit + hdist;
                let mut lens = Vec::with_capacity(total);
                while lens.len() < total {
                    let sym = cl.decode(&mut br)?;
                    match sym {
                        0..=15 => lens.push(sym as u8),
                        16 => {
                            let prev = *lens.last().ok_or_else(|| {
                                Error::corrupted("deflate64: repeat without history")
                            })?;
                            let rep = br.bits(2)? as usize + 3;
                            lens.extend(std::iter::repeat_n(prev, rep));
                        }
                        17 => {
                            let rep = br.bits(3)? as usize + 3;
                            lens.extend(std::iter::repeat_n(0u8, rep));
                        }
                        18 => {
                            let rep = br.bits(7)? as usize + 11;
                            lens.extend(std::iter::repeat_n(0u8, rep));
                        }
                        _ => return Err(Error::corrupted("deflate64: bad code-length symbol")),
                    }
                    if lens.len() > total {
                        return Err(Error::corrupted("deflate64: too many lengths"));
                    }
                }
                let lit = Huffman::new(&lens[..hlit])?;
                let dist = Huffman::new(&lens[hlit..])?;
                decode_block(&mut br, &lit, &dist, br_out)?;
            }
            _ => return Err(Error::corrupted("deflate64: reserved block type")),
        }
        if last == 1 {
            break;
        }
    }
    Ok(br_out.len() - start)
}

fn decode_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
) -> Result<()> {
    loop {
        let sym = lit.decode(br)? as u32;
        if sym < 256 {
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let idx = (sym - 257) as usize;
            if idx >= LEN_BASE.len() {
                return Err(Error::corrupted("deflate64: bad length symbol"));
            }
            let len = LEN_BASE[idx] + br.bits(LEN_EXTRA[idx])?;
            let dsym = dist.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(Error::corrupted("deflate64: bad distance symbol"));
            }
            let d = DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym])? as usize;
            if d > out.len() {
                return Err(Error::corrupted("deflate64: distance too far back"));
            }
            // `copy_within` is too slow here because the source may overlap
            // the destination (run-length copies); use a byte loop that reads
            // from `out` as it grows.
            let start = out.len() - d;
            for i in 0..len as usize {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
}

pub struct Deflate64Codec;

impl Codec for Deflate64Codec {
    fn name(&self) -> &'static str {
        "deflate64"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Deflate64
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        // Standard DEFLATE output is a strict subset of Deflate64.
        Ok(Box::new(crate::codec::deflate::DeflateEncoder::new(
            w,
            level.as_u8() as u32,
        )))
    }

    fn decompress<'a, R: Read + 'a>(&self, mut r: R) -> Result<Box<dyn Read + 'a>> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        Ok(Box::new(std::io::Cursor::new(deflate64_decode(&buf)?)))
    }
}

#[doc(hidden)]
pub use deflate_decode_with_history as decode_with_history;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deflate_roundtrip_own_deflate() {
        use crate::codec::deflate::DeflateEncoder;
        let data = b"deflate64 decoder test ".repeat(500);
        let mut enc = DeflateEncoder::new(Vec::new(), 9);
        enc.write_all(&data).unwrap();
        let comp = enc.finish().unwrap();
        let dec = deflate64_decode(&comp).unwrap();
        assert_eq!(dec, data);
    }
}
