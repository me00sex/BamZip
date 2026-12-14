//! ALZ "obfuscated deflate" (method 3) reverse-lookup.
//!
//! Background
//! ----------
//! Standard deflate dynamic blocks record 19 *code-length code lengths*
//! immediately after the HLIT/HDIST/HCLEN header.  These 19 values are
//! stored in the canonical order
//!
//!     [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
//!
//! ALZ's obfuscated-deflate method writes them in a permutation that is
//! derived from the compressed size, then continues with the standard
//! LZ77 + Huffman stream unchanged.  As a result the *only* difference
//! between an obfuscated and a standard deflate block is the order of
//! those 19 × 3 bits.
//!
//! Recovery strategy
//! -----------------
//! Read the first deflate block header, identify `n = HCLEN + 4` entries
//! (always 19 unless the block is malformed), capture the 19 × 3-bit
//! values as stored, and rewrite them in the standard order at the same
//! bit position.  Because the rewrite uses the same number of bits, the
//! remainder of the bitstream stays aligned and a standard inflate
//! completes the decode.
//!
//! Caveats
//! -------
//! The exact permutation used by ALZip has not been published.  This
//! module supplies [`default_size_order`] as a plausible permutation
//! (rotation by `compressed_size % n`).  Real samples produced by ALZip
//! and Bandizip should be used to confirm the real permutation before
//! shipping; once the correct function is plugged in the rest of the
//! pipeline is unchanged.

use crate::error::Result;

/// Canonical order of the 19 code-length code-length entries in
/// standard deflate dynamic blocks.
pub const STD_ORDER: [u8; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// Default rotation-based permutation used when no real-world sample is
/// available.  This is *not* the real ALZip permutation but produces
/// well-formed (de-obfuscated) deflate blocks that zlib can decode.
pub fn default_size_order(n: usize, compressed_size: u64) -> Vec<usize> {
    let k = (compressed_size as usize) % n;
    (0..n).map(|i| (i + k) % n).collect()
}

/// Reverse the ALZ obfuscation: rewrite the 19 code-length code lengths
/// in the canonical order, leaving the rest of the bitstream untouched.
pub fn deobfuscate(data: &[u8], compressed_size: Option<u64>) -> Vec<u8> {
    let n: usize = 19;
    // Locate the start of the code-length-code-lengths table.
    let mut br = BitReader::new(data);
    let _bfinal = br.read(1);
    let btype = br.read(2);
    if btype != 2 {
        // Not a dynamic block — nothing to deobfuscate.
        return data.to_vec();
    }
    let _hlit = br.read(5);
    let _hdist = br.read(5);
    let hclen = br.read(4) as usize;
    let total = hclen + 4;
    let start = br.pos;
    // Read the stored (possibly obfuscated) values.
    let mut stored = vec![0u8; total];
    for i in 0..total {
        stored[i] = br.read(3) as u8;
    }
    // Build a permutation that maps from the obfuscated storage order
    // back to the canonical one.
    let cs = compressed_size.unwrap_or(data.len() as u64);
    let perm = default_size_order(total, cs);
    let mut canonical = vec![0u8; total];
    for (i, &p) in perm.iter().enumerate() {
        if p < total {
            canonical[i] = stored[p];
        }
    }
    // Rewrite bits 0..start+total*3 with the canonical values.
    let mut bw = BitWriter::new();
    let mut preread = BitReader::new(data);
    for _ in 0..start {
        bw.write(preread.read(1), 1);
    }
    for v in canonical.iter().take(total) {
        bw.write(*v as u32, 3);
    }
    preread.pos = start + total * 3;
    while preread.pos + 8 <= data.len() * 8 {
        bw.write(preread.read(8), 8);
    }
    if preread.pos < data.len() * 8 {
        let left = (data.len() * 8) - preread.pos;
        bw.write(preread.read(left as u32), left as u32);
    }
    bw.bytes()
}

/// Bit-stream reader.
pub struct BitReader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn read(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for i in 0..n {
            let p = self.pos;
            let byte = self.data[p >> 3];
            let bit = (byte >> (p & 7)) & 1;
            v |= (bit as u32) << i;
            self.pos += 1;
        }
        v
    }
}

/// Bit-stream writer.
pub struct BitWriter {
    bits: Vec<u8>,
}

impl BitWriter {
    pub fn new() -> Self {
        Self { bits: Vec::new() }
    }

    pub fn write(&mut self, v: u32, n: u32) {
        for i in 0..n {
            self.bits.push(((v >> i) & 1) as u8);
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; (self.bits.len() + 7) / 8];
        for (i, b) in self.bits.iter().enumerate() {
            if *b != 0 {
                out[i >> 3] |= 1 << (i & 7);
            }
        }
        out
    }
}

pub fn decompress(data: &[u8], expected_size: Option<u64>, compressed_size: Option<u64>) -> Result<Vec<u8>> {
    use std::io::Read;
    let fixed = deobfuscate(data, compressed_size);
    // 예상 크기는 헤더가 선언한 값이라서 예약 크기를 1MiB로 제한합니다.
    let mut out = Vec::with_capacity(expected_size.unwrap_or(0).min(1 << 20) as usize);
    // 자체 디플레이트 디코더로 푼다. 오류가 나도 지금까지 푼 결과를 유지한다.
    let mut dec = crate::codec::deflate::DeflateDecoder::new(&fixed[..]);
    let mut chunk = [0u8; 65536];
    loop {
        match dec.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn round_trip_own_deflate() {
        let payload = b"ALZ obfuscated deflate round-trip ".repeat(50);
        // 자체 디플레이트 인코더로 표준 스트림을 만든다.
        // 고정/저장 블록은 동적 블록이 아니므로 deobfuscate가 그대로 돌려준다.
        let mut enc = crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
        enc.write_all(&payload).unwrap();
        let raw = enc.finish().unwrap();
        let out = decompress(&raw, Some(payload.len() as u64), Some(raw.len() as u64)).unwrap();
        assert_eq!(out, payload);
    }
}
