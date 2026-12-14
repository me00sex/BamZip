//! LZ5/Lizard 프레임 코덱.
//!
//! 프레임 형식은 LZ4 프레임과 같은 골격이다. 매직 `0x184D2206`, FLG와 BD,
//! 헤더 검사 바이트, 블록 크기 단어들, 종료 표시, 선택적인 내용 검사값으로
//! 이뤄진다. 압축 블록 안에는 압축 단계(10~49) 바이트가 있고 128KiB짜리
//! 부분 블록들이 이어진다. 부분 블록은 다섯 개의 부분 스트림(길이, 오프셋16,
//! 오프셋24, 토큰, 리터럴)을 원본으로 두거나 Huff0으로 감쌀 수 있고,
//! 단계에 따라 LZ4 코드워드나 LIZv1 코드워드로 푼다.
//!
//! 인코더는 프레임 무압축 블록만 쓰는 최소 형태다. 참조 CLI와 서로 읽을 수
//! 있지만 압축 효과는 없다. 디코더는 참조 CLI가 쓰는 모든 단계와 부분
//! 스트림 형태를 처리한다. 블록별 검사값(FLG 비트 4)은 지원하지 않는다.

use std::io::{self, Read, Write};

use crate::codec::BufferedCodecWriter;
use crate::codec::lz4_frame::xxhash32;
use crate::codec::zstd::decode_huff0_block;
use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};

const MAGIC: u32 = 0x184D_2206;
const DEFAULT_BLOCK_SIZE: usize = 128 * 1024;
const MAX_BLOCK_SIZE: usize = 256 * 1024 * 1024;
const HISTORY_SIZE: usize = 1 << 24;
const SUB_BLOCK_SIZE: usize = 128 * 1024;
const MAX_HUFFMAN_STREAM: usize = 512 * 1024;

const FLG_VERSION_MASK: u8 = 0b1100_0000;
const FLG_VERSION_01: u8 = 0b0100_0000;
const FLG_BLOCK_INDEPENDENCE: u8 = 0b0010_0000;
const FLG_BLOCK_CHECKSUM: u8 = 0b0001_0000;
const FLG_CONTENT_SIZE: u8 = 0b0000_1000;
const FLG_CONTENT_CHECKSUM: u8 = 0b0000_0100;
const FLG_RESERVED_MASK: u8 = 0b0000_0011;
const BD_RESERVED_MASK: u8 = 0b1000_1111;
const BLOCK_UNCOMPRESSED_FLAG: u32 = 0x8000_0000;
const BLOCK_SIZE_MASK: u32 = 0x7FFF_FFFF;

fn block_size_for_bd_code(code: u8) -> Option<usize> {
    Some(match code {
        1 => 128 * 1024,
        2 => 256 * 1024,
        3 => 1024 * 1024,
        4 => 4 * 1024 * 1024,
        5 => 16 * 1024 * 1024,
        6 => 64 * 1024 * 1024,
        7 => 256 * 1024 * 1024,
        _ => return None,
    })
}

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("lizard: {msg}"))
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "lizard: truncated frame")
}

/// xxHash32의 증분 계산기. 내용 검사값을 스트리밍으로 갱신한다.
struct Xxh32 {
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    buf: [u8; 16],
    buf_len: usize,
    total_len: u64,
}

const P1: u32 = 0x9E37_79B1;
const P2: u32 = 0x85EB_CA77;
const P3: u32 = 0xC2B2_AE3D;
const P4: u32 = 0x27D4_EB2F;
const P5: u32 = 0x1656_67B1;

impl Xxh32 {
    fn new() -> Self {
        Self {
            v1: P1.wrapping_add(P2),
            v2: P2,
            v3: 0,
            v4: 0u32.wrapping_sub(P1),
            buf: [0; 16],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn round(acc: u32, input: u32) -> u32 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(13)
            .wrapping_mul(P1)
    }

    fn stripe(&mut self, chunk: &[u8]) {
        self.v1 = Self::round(self.v1, u32::from_le_bytes(chunk[0..4].try_into().unwrap()));
        self.v2 = Self::round(self.v2, u32::from_le_bytes(chunk[4..8].try_into().unwrap()));
        self.v3 = Self::round(
            self.v3,
            u32::from_le_bytes(chunk[8..12].try_into().unwrap()),
        );
        self.v4 = Self::round(
            self.v4,
            u32::from_le_bytes(chunk[12..16].try_into().unwrap()),
        );
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len + input.len() < 16 {
            self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
            self.buf_len += input.len();
            return;
        }
        if self.buf_len > 0 {
            let fill = 16 - self.buf_len;
            self.buf[self.buf_len..16].copy_from_slice(&input[..fill]);
            let buf = self.buf;
            self.stripe(&buf);
            input = &input[fill..];
            self.buf_len = 0;
        }
        while input.len() >= 16 {
            self.stripe(&input[..16]);
            input = &input[16..];
        }
        self.buf[..input.len()].copy_from_slice(input);
        self.buf_len = input.len();
    }

    fn digest(&self) -> u32 {
        let mut hash = if self.total_len >= 16 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            P5
        };
        hash = hash.wrapping_add(self.total_len as u32);
        let mut pos = 0usize;
        while pos + 4 <= self.buf_len {
            hash = hash
                .wrapping_add(
                    u32::from_le_bytes(self.buf[pos..pos + 4].try_into().unwrap()).wrapping_mul(P3),
                )
                .rotate_left(17)
                .wrapping_mul(P4);
            pos += 4;
        }
        while pos < self.buf_len {
            hash = hash.wrapping_add((self.buf[pos] as u32).wrapping_mul(P5));
            hash = hash.rotate_left(11).wrapping_mul(P1);
            pos += 1;
        }
        hash ^= hash >> 15;
        hash = hash.wrapping_mul(P2);
        hash ^= hash >> 13;
        hash = hash.wrapping_mul(P3);
        hash ^= hash >> 16;
        hash
    }
}

pub struct LizardCodec;

impl Codec for LizardCodec {
    fn name(&self) -> &'static str {
        "lizard"
    }

    fn method(&self) -> CompressionMethod {
        CompressionMethod::Lizard
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        _level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(BufferedCodecWriter::new(w, |input| {
            Ok(encode_store_frame(input))
        })))
    }

    fn decompress<'a, R: Read + 'a>(&self, r: R) -> Result<Box<dyn Read + 'a>> {
        Ok(Box::new(LizardReader::new(r)))
    }
}

/// 프레임 무압축 블록만으로 이뤄진 유효한 Lizard 프레임을 만든다.
fn encode_store_frame(input: &[u8]) -> Vec<u8> {
    let flg = FLG_VERSION_01 | FLG_BLOCK_INDEPENDENCE;
    let bd = 1u8 << 4;
    let mut out = Vec::with_capacity(input.len() + 24);
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(flg);
    out.push(bd);
    out.push((xxhash32(&[flg, bd], 0) >> 8) as u8);
    for chunk in input.chunks(DEFAULT_BLOCK_SIZE) {
        let size = chunk.len() as u32 | BLOCK_UNCOMPRESSED_FLAG;
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Header,
    BlockSize,
    RawBlock { remaining: usize },
    CompressedBlock { total: usize, gathered: usize },
    ContentChecksum { filled: usize },
    Done,
}

/// Lizard 프레임 스트리밍 리더. 이어 붙인 프레임도 순서대로 읽는다.
pub struct LizardReader<R: Read> {
    inner: R,
    stage: Stage,
    /// 디코딩한 전체 출력. 블록 독립 프레임에서는 블록마다 비운다.
    window: Vec<u8>,
    /// 이미 넘겨준 과거 부분의 길이(블록 독립 프레임에서는 0).
    hist_len: usize,
    /// window에서 다음에 넘겨줄 위치.
    out_pos: usize,
    block_buf: Vec<u8>,
    max_block_raw: usize,
    max_block_cap: usize,
    dependent: bool,
    expect_content_checksum: bool,
    content_hash: Xxh32,
    frames_done: u64,
    done: bool,
}

impl<R: Read> LizardReader<R> {
    pub fn new(inner: R) -> Self {
        Self::with_max_block(inner, MAX_BLOCK_SIZE)
    }

    /// BD가 선언하는 블록 크기 상한을 제한한다. 호출자는 미신뢰 입력에서
    /// 거대한 블록 선언을 막을 때 이 값을 쓴다.
    pub fn with_max_block(inner: R, max_block_cap: usize) -> Self {
        Self {
            inner,
            stage: Stage::Header,
            window: Vec::new(),
            hist_len: 0,
            out_pos: 0,
            block_buf: Vec::new(),
            max_block_raw: DEFAULT_BLOCK_SIZE,
            max_block_cap,
            dependent: false,
            expect_content_checksum: false,
            content_hash: Xxh32::new(),
            frames_done: 0,
            done: false,
        }
    }

    /// buf를 다 채우거나 입력이 끝나면 읽은 바이트 수를 돌려준다.
    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(filled)
    }

    fn read_header(&mut self) -> io::Result<()> {
        // 매직과 FLG를 먼저 읽어 헤더 길이를 정한다.
        let mut head = [0u8; 5];
        let first = self.read_full(&mut head)?;
        if first == 0 {
            if self.frames_done > 0 {
                self.done = true;
                self.stage = Stage::Done;
                return Ok(());
            }
            return Err(unexpected_eof());
        }
        if first < head.len() {
            return Err(unexpected_eof());
        }
        let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
        if magic != MAGIC {
            return Err(corrupt("bad magic"));
        }
        let flg = head[4];
        if flg & FLG_VERSION_MASK != FLG_VERSION_01 || flg & FLG_RESERVED_MASK != 0 {
            return Err(corrupt("bad FLG"));
        }
        self.dependent = flg & FLG_BLOCK_INDEPENDENCE == 0;
        if flg & FLG_BLOCK_CHECKSUM != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lizard: block checksum unsupported",
            ));
        }
        let has_content_size = flg & FLG_CONTENT_SIZE != 0;
        let rest_len = if has_content_size { 10 } else { 2 };
        let mut rest = vec![0u8; rest_len];
        if self.read_full(&mut rest)? < rest_len {
            return Err(unexpected_eof());
        }
        let bd = rest[0];
        if bd & BD_RESERVED_MASK != 0 {
            return Err(corrupt("bad BD"));
        }
        let code = (bd >> 4) & 0b0111;
        let max_block = block_size_for_bd_code(code).ok_or_else(|| corrupt("bad BD code"))?;
        if max_block > self.max_block_cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lizard: block size exceeds limit",
            ));
        }
        let mut descriptor = vec![flg];
        descriptor.extend_from_slice(&rest[..rest_len - 1]);
        let expected_hc = (xxhash32(&descriptor, 0) >> 8) as u8;
        if rest[rest_len - 1] != expected_hc {
            return Err(corrupt("header checksum mismatch"));
        }
        self.max_block_raw = max_block;
        self.expect_content_checksum = flg & FLG_CONTENT_CHECKSUM != 0;
        self.content_hash = Xxh32::new();
        self.window.clear();
        self.hist_len = 0;
        self.out_pos = 0;
        self.stage = Stage::BlockSize;
        Ok(())
    }

    fn stage_block(&mut self) {
        if self.expect_content_checksum {
            let fresh = self.window[self.hist_len..].to_vec();
            self.content_hash.update(&fresh);
        }
        self.out_pos = self.hist_len;
        self.stage = Stage::BlockSize;
    }

    fn retire_block(&mut self) {
        if self.dependent {
            if self.window.len() >= 2 * HISTORY_SIZE {
                let drop = self.window.len() - HISTORY_SIZE;
                self.window.drain(..drop);
            }
            self.hist_len = self.window.len();
        } else {
            self.window.clear();
            self.hist_len = 0;
        }
        self.out_pos = self.hist_len;
    }

    /// 다음 블록을 디코딩해 넘겨줄 자료를 준비한다. 더 읽을 것이 없으면
    /// `done`을 세운다.
    fn fill(&mut self) -> io::Result<()> {
        loop {
            match self.stage {
                Stage::Done => {
                    self.done = true;
                    return Ok(());
                }
                Stage::Header => self.read_header()?,
                Stage::BlockSize => {
                    let mut buf = [0u8; 4];
                    let n = self.read_full(&mut buf)?;
                    if n < 4 {
                        return Err(unexpected_eof());
                    }
                    let bs = u32::from_le_bytes(buf);
                    if bs == 0 {
                        if self.expect_content_checksum {
                            self.stage = Stage::ContentChecksum { filled: 0 };
                            continue;
                        }
                        self.frames_done += 1;
                        self.stage = Stage::Header;
                        continue;
                    }
                    let payload_len = (bs & BLOCK_SIZE_MASK) as usize;
                    let uncompressed = bs & BLOCK_UNCOMPRESSED_FLAG != 0;
                    if payload_len > MAX_BLOCK_SIZE {
                        return Err(corrupt("block too large"));
                    }
                    if uncompressed {
                        if payload_len > self.max_block_raw {
                            return Err(corrupt("raw block larger than frame block"));
                        }
                        self.stage = Stage::RawBlock {
                            remaining: payload_len,
                        };
                    } else {
                        if payload_len > self.max_block_raw.saturating_mul(2) + 32 {
                            return Err(corrupt("compressed block too large"));
                        }
                        self.block_buf.clear();
                        self.stage = Stage::CompressedBlock {
                            total: payload_len,
                            gathered: 0,
                        };
                    }
                }
                Stage::RawBlock { mut remaining } => {
                    if remaining == 0 {
                        self.stage_block();
                        return Ok(());
                    }
                    let mut tmp = vec![0u8; remaining.min(64 * 1024)];
                    let n = self.read_full(&mut tmp)?;
                    if n == 0 {
                        return Err(unexpected_eof());
                    }
                    tmp.truncate(n);
                    self.window.extend_from_slice(&tmp);
                    remaining -= n;
                    if remaining == 0 {
                        self.stage_block();
                        return Ok(());
                    }
                    self.stage = Stage::RawBlock { remaining };
                    return Ok(());
                }
                Stage::CompressedBlock {
                    total,
                    mut gathered,
                } => {
                    let need = total - gathered;
                    let mut tmp = vec![0u8; need.min(64 * 1024)];
                    let n = self.read_full(&mut tmp)?;
                    if n == 0 {
                        return Err(unexpected_eof());
                    }
                    tmp.truncate(n);
                    self.block_buf.extend_from_slice(&tmp);
                    gathered += n;
                    self.stage = Stage::CompressedBlock { total, gathered };
                    if gathered < total {
                        return Ok(());
                    }
                    let cap = self.hist_len.saturating_add(self.max_block_raw);
                    decode_compressed_block(&self.block_buf, &mut self.window, cap)
                        .map_err(corrupt_err)?;
                    if self.window.len() - self.hist_len > self.max_block_raw {
                        return Err(corrupt("block larger than frame block"));
                    }
                    self.stage_block();
                    return Ok(());
                }
                Stage::ContentChecksum { .. } => {
                    let mut buf = [0u8; 4];
                    let n = self.read_full(&mut buf)?;
                    if n < 4 {
                        return Err(unexpected_eof());
                    }
                    if u32::from_le_bytes(buf) != self.content_hash.digest() {
                        return Err(corrupt("content checksum mismatch"));
                    }
                    self.frames_done += 1;
                    self.stage = Stage::Header;
                }
            }
            if self.out_pos < self.window.len() {
                return Ok(());
            }
            if self.done {
                return Ok(());
            }
        }
    }
}

impl<R: Read> Read for LizardReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.out_pos < self.window.len() {
                let avail = self.window.len() - self.out_pos;
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.window[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                if self.out_pos == self.window.len() {
                    self.retire_block();
                }
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            self.fill()?;
            if self.done && self.out_pos >= self.window.len() {
                return Ok(0);
            }
        }
    }
}

fn corrupt_err(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn read_u24(s: &[u8]) -> usize {
    s[0] as usize | ((s[1] as usize) << 8) | ((s[2] as usize) << 16)
}

/// 압축 블록 하나를 디코딩해 `out`에 붙인다. `out` 앞부분은 과거 자료이고
/// `cap`은 과거를 포함한 전체 길이 상한이다.
fn decode_compressed_block(
    input: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
) -> std::result::Result<(), String> {
    if input.is_empty() {
        return Err("lizard: empty block".into());
    }
    let clevel = input[0];
    if !(10..=49).contains(&clevel) {
        return Err("lizard: bad compression level".into());
    }
    let lizv1 = matches!(clevel, 20..=29 | 40..=49);
    let mut ip = 1usize;
    if ip >= input.len() {
        return Err("lizard: truncated block".into());
    }
    let mut last_offset = 0usize;
    while ip < input.len() {
        ip = decode_sub_block(input, ip, out, cap, lizv1, &mut last_offset)?;
    }
    Ok(())
}

const FLAG_LITERALS: u8 = 0x01;
const FLAG_FLAGS: u8 = 0x02;
const FLAG_OFFSET16: u8 = 0x04;
const FLAG_OFFSET24: u8 = 0x08;
const FLAG_LEN: u8 = 0x10;
const FLAG_UNCOMPRESSED: u8 = 0x80;

enum StreamData<'a> {
    Raw(&'a [u8]),
    Decoded(Vec<u8>),
}

impl std::ops::Deref for StreamData<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            StreamData::Raw(s) => s,
            StreamData::Decoded(v) => v,
        }
    }
}

fn read_stream<'a>(
    input: &'a [u8],
    ip: &mut usize,
    huffman: bool,
) -> std::result::Result<StreamData<'a>, String> {
    if !huffman {
        if *ip + 3 > input.len() {
            return Err("lizard: truncated stream".into());
        }
        let len = read_u24(&input[*ip..]);
        *ip += 3;
        if *ip + len > input.len() {
            return Err("lizard: truncated stream".into());
        }
        let slice = &input[*ip..*ip + len];
        *ip += len;
        return Ok(StreamData::Raw(slice));
    }
    if input.len() - *ip < 6 {
        return Err("lizard: truncated huffman stream".into());
    }
    let regen = read_u24(&input[*ip..]);
    let comp = read_u24(&input[*ip + 3..]);
    *ip += 6;
    if comp > input.len() - *ip {
        return Err("lizard: truncated huffman stream".into());
    }
    let payload = &input[*ip..*ip + comp];
    *ip += comp;
    if regen > MAX_HUFFMAN_STREAM {
        return Err("lizard: huffman stream too large".into());
    }
    let decoded =
        decode_huff0_block(payload, regen).map_err(|e| format!("lizard: huffman decode: {e}"))?;
    Ok(StreamData::Decoded(decoded))
}

fn decode_sub_block(
    input: &[u8],
    mut ip: usize,
    out: &mut Vec<u8>,
    cap: usize,
    lizv1: bool,
    last_offset: &mut usize,
) -> std::result::Result<usize, String> {
    let res = input[ip];
    ip += 1;
    if res & FLAG_UNCOMPRESSED != 0 {
        if res != FLAG_UNCOMPRESSED {
            return Err("lizard: bad sub-block flag".into());
        }
        if ip + 3 > input.len() {
            return Err("lizard: truncated stored sub-block".into());
        }
        let length = read_u24(&input[ip..]);
        ip += 3;
        if length > input.len() - ip {
            return Err("lizard: truncated stored sub-block".into());
        }
        if length > cap - out.len() {
            return Err("lizard: block exceeds size limit".into());
        }
        out.extend_from_slice(&input[ip..ip + length]);
        return Ok(ip + length);
    }
    if res & !(FLAG_LITERALS | FLAG_FLAGS | FLAG_OFFSET16 | FLAG_OFFSET24 | FLAG_LEN) != 0 {
        return Err("lizard: bad sub-block flag".into());
    }
    let lengths = read_stream(input, &mut ip, res & FLAG_LEN != 0)?;
    let offset16 = read_stream(input, &mut ip, res & FLAG_OFFSET16 != 0)?;
    let offset24 = read_stream(input, &mut ip, res & FLAG_OFFSET24 != 0)?;
    let tokens = read_stream(input, &mut ip, res & FLAG_FLAGS != 0)?;
    let literals = read_stream(input, &mut ip, res & FLAG_LITERALS != 0)?;
    if lizv1 {
        decode_lizv1_sequences(
            &lengths,
            &offset16,
            &offset24,
            &tokens,
            &literals,
            out,
            cap,
            last_offset,
        )?;
    } else {
        if !lengths.is_empty() || !offset16.is_empty() || !offset24.is_empty() {
            return Err("lizard: unused streams in LZ4 mode".into());
        }
        decode_lz4_sequences(&tokens, &literals, out, cap)?;
    }
    Ok(ip)
}

fn read_length_ext(data: &[u8], pos: &mut usize) -> std::result::Result<usize, String> {
    if *pos >= data.len() {
        return Err("lizard: truncated length".into());
    }
    let first = data[*pos];
    if first < 254 {
        *pos += 1;
        return Ok(first as usize);
    }
    if first == 254 {
        if *pos + 3 > data.len() {
            return Err("lizard: truncated length".into());
        }
        let v = data[*pos + 1] as usize | ((data[*pos + 2] as usize) << 8);
        *pos += 3;
        return Ok(v);
    }
    if *pos + 4 > data.len() {
        return Err("lizard: truncated length".into());
    }
    let v = data[*pos + 1] as usize
        | ((data[*pos + 2] as usize) << 8)
        | ((data[*pos + 3] as usize) << 16);
    *pos += 4;
    Ok(v)
}

fn copy_match(
    out: &mut Vec<u8>,
    offset: usize,
    match_len: usize,
    cap: usize,
) -> std::result::Result<(), String> {
    if offset == 0 || offset > out.len() {
        return Err("lizard: bad match offset".into());
    }
    if out.len() + match_len > cap {
        return Err("lizard: block exceeds size limit".into());
    }
    let start = out.len() - offset;
    if offset >= match_len {
        out.extend_from_within(start..start + match_len);
    } else if offset == 1 {
        let b = out[start];
        out.resize(out.len() + match_len, b);
    } else {
        let mut remaining = match_len;
        while remaining > 0 {
            let chunk = remaining.min(offset);
            let s = out.len() - offset;
            out.extend_from_within(s..s + chunk);
            remaining -= chunk;
        }
    }
    Ok(())
}

fn decode_lizv1_sequences(
    lengths: &[u8],
    offset16: &[u8],
    offset24: &[u8],
    tokens: &[u8],
    literals: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
    last_offset: &mut usize,
) -> std::result::Result<(), String> {
    let (mut lenp, mut o16p, mut o24p, mut litp) = (0usize, 0usize, 0usize, 0usize);
    let inline_lengths = lengths.is_empty();
    for &token in tokens {
        let match_len = if token < 32 {
            if offset24.len() - o24p < 3 {
                return Err("lizard: truncated offset24".into());
            }
            *last_offset = read_u24(&offset24[o24p..]);
            o24p += 3;
            let mut len = token as usize + 16;
            if token == 31 {
                let ext = if inline_lengths {
                    read_length_ext(literals, &mut litp)?
                } else {
                    read_length_ext(lengths, &mut lenp)?
                };
                len = len.checked_add(ext).ok_or("lizard: length overflow")?;
            }
            len
        } else {
            let mut lit_len = (token & 7) as usize;
            if lit_len == 7 {
                let ext = if inline_lengths {
                    read_length_ext(literals, &mut litp)?
                } else {
                    read_length_ext(lengths, &mut lenp)?
                };
                lit_len = lit_len.checked_add(ext).ok_or("lizard: length overflow")?;
            }
            if lit_len > literals.len() - litp {
                return Err("lizard: truncated literals".into());
            }
            if lit_len > cap - out.len() {
                return Err("lizard: block exceeds size limit".into());
            }
            out.extend_from_slice(&literals[litp..litp + lit_len]);
            litp += lit_len;
            if token & 0x80 == 0 {
                if offset16.len() - o16p < 2 {
                    return Err("lizard: truncated offset16".into());
                }
                *last_offset = u16::from_le_bytes([offset16[o16p], offset16[o16p + 1]]) as usize;
                o16p += 2;
            }
            let mut len = ((token >> 3) & 15) as usize;
            if len == 15 {
                let ext = if inline_lengths {
                    read_length_ext(literals, &mut litp)?
                } else {
                    read_length_ext(lengths, &mut lenp)?
                };
                len = len.checked_add(ext).ok_or("lizard: length overflow")?;
            }
            len
        };
        if match_len > 0 {
            copy_match(out, *last_offset, match_len, cap)?;
        }
    }
    if lenp != lengths.len() || o16p != offset16.len() || o24p != offset24.len() {
        return Err("lizard: unused stream bytes".into());
    }
    let tail = &literals[litp..];
    if tail.len() > cap - out.len() {
        return Err("lizard: block exceeds size limit".into());
    }
    out.extend_from_slice(tail);
    Ok(())
}

fn decode_lz4_sequences(
    flags: &[u8],
    literals: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
) -> std::result::Result<(), String> {
    let mut lp = 0usize;
    for &token in flags {
        let mut lit_len = (token & 15) as usize;
        if lit_len == 15 {
            lit_len = read_length_ext(literals, &mut lp)?
                .checked_add(15)
                .ok_or("lizard: length overflow")?;
        }
        if lit_len > 0 {
            if lp + lit_len > literals.len() {
                return Err("lizard: truncated literals".into());
            }
            if out.len() + lit_len > cap {
                return Err("lizard: block exceeds size limit".into());
            }
            out.extend_from_slice(&literals[lp..lp + lit_len]);
            lp += lit_len;
        }
        if lp + 2 > literals.len() {
            return Err("lizard: truncated offset".into());
        }
        let offset = literals[lp] as usize | ((literals[lp + 1] as usize) << 8);
        lp += 2;
        let mut match_excess = ((token >> 4) & 15) as usize;
        if match_excess == 15 {
            match_excess = read_length_ext(literals, &mut lp)?
                .checked_add(15)
                .ok_or("lizard: length overflow")?;
        }
        let match_len = match_excess
            .checked_add(4)
            .ok_or("lizard: length overflow")?;
        copy_match(out, offset, match_len, cap)?;
    }
    if lp < literals.len() {
        let tail = literals.len() - lp;
        if out.len() + tail > cap {
            return Err("lizard: block exceeds size limit".into());
        }
        out.extend_from_slice(&literals[lp..]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(encoded: &[u8]) -> Vec<u8> {
        let mut reader = LizardReader::new(encoded);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    fn records_input() -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0u64;
        while out.len() < 300_000 {
            out.extend_from_slice(
                format!(
                    "record {}: the quick brown fox jumps over the lazy dog, batch {}\n",
                    i % 37,
                    (i * i) % 11
                )
                .as_bytes(),
            );
            i += 1;
        }
        out.truncate(300_000);
        out
    }

    fn words_input() -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut vocab: Vec<Vec<u8>> = Vec::new();
        for _ in 0..64 {
            let n = 2 + next() % 7;
            vocab.push((0..n).map(|_| b'a' + (next() % 26) as u8).collect());
        }
        let mut out = Vec::new();
        let mut fill = |out: &mut Vec<u8>, target: usize| {
            while out.len() < target {
                let (a, b) = (next() % 64, next() % 64);
                out.extend_from_slice(&vocab[a.min(b) as usize]);
                out.push(b' ');
            }
            out.truncate(target);
        };
        fill(&mut out, 100_000);
        out.extend_from_within(..20_000);
        fill(&mut out, 150_000);
        out
    }

    #[test]
    fn xxh32_incremental_matches_oneshot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let want = xxhash32(&data, 0);
        for split in [1usize, 3, 16, 17, 100, 4096] {
            let mut h = Xxh32::new();
            for chunk in data.chunks(split) {
                h.update(chunk);
            }
            assert_eq!(h.digest(), want, "split {split}");
        }
        assert_eq!(Xxh32::new().digest(), 0x02CC_5D05);
    }

    #[test]
    fn reference_empty_and_hello() {
        let empty: &[u8] = &[
            0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(decode_all(empty).is_empty());
        let hello: &[u8] = &[
            0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x0b, 0x00, 0x00, 0x80, 0x68, 0x65, 0x6c,
            0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(decode_all(hello), b"hello world");
    }

    #[test]
    fn reference_repeating_text() {
        let encoded: &[u8] = &[
            0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x57, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x1f, 0xf0, 0x44,
            0x00, 0x00, 0x1d, 0x74, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63, 0x6b, 0x20, 0x62,
            0x72, 0x6f, 0x77, 0x6e, 0x20, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x73,
            0x20, 0x6f, 0x76, 0x65, 0x72, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79,
            0x20, 0x64, 0x6f, 0x67, 0x2e, 0x0e, 0x00, 0x2d, 0x00, 0xfe, 0x90, 0x57, 0x72, 0x20,
            0x74, 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64, 0x6f, 0x67, 0x2e, 0x20,
            0x00, 0x00, 0x00, 0x00,
        ];
        let mut expected = Vec::new();
        for _ in 0..500 {
            expected.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        assert_eq!(decode_all(encoded), expected);
    }

    #[test]
    fn reference_multi_subblock_and_dependent() {
        let multi = include_bytes!("../../tests/fixtures/lz5/records_l10_multi_subblock.liz");
        assert_eq!(decode_all(multi), records_input());
        let dep = include_bytes!("../../tests/fixtures/lz5/records_l15_b1_dependent.liz");
        assert_eq!(decode_all(dep), records_input());
    }

    #[test]
    fn reference_lizv1_and_huffman() {
        let want = words_input();
        let l24 = include_bytes!("../../tests/fixtures/lz5/words_l24_lizv1.liz");
        assert_eq!(decode_all(l24), want, "LIZv1 raw streams");
    }

    #[test]
    fn reference_lz4_huffman() {
        let want = words_input();
        let l39 = include_bytes!("../../tests/fixtures/lz5/words_l39_lz4_huffman.liz");
        assert_eq!(decode_all(l39), want, "LZ4 codewords with Huffman");
    }

    #[test]
    fn reference_lizv1_huffman_dependent() {
        let want = words_input();
        let l45 = include_bytes!("../../tests/fixtures/lz5/words_l45_b1_dependent.liz");
        assert_eq!(decode_all(l45), want, "LIZv1 Huffman dependent");
    }

    #[test]
    fn content_checksum_mismatch_rejected() {
        let mut bad =
            include_bytes!("../../tests/fixtures/lz5/records_l10_multi_subblock.liz").to_vec();
        *bad.last_mut().unwrap() ^= 0x01;
        let mut reader = LizardReader::new(&bad[..]);
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
    }

    #[test]
    fn store_round_trip() {
        let plain: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let encoded = encode_store_frame(&plain);
        assert_eq!(&encoded[..4], &MAGIC.to_le_bytes());
        assert_eq!(decode_all(&encoded), plain);
        assert!(decode_all(&encode_store_frame(&[])).is_empty());
    }

    #[test]
    fn truncated_and_garbage_rejected() {
        let hello: &[u8] = &[
            0x06, 0x22, 0x4d, 0x18, 0x60, 0x10, 0x8e, 0x0b, 0x00, 0x00, 0x80, 0x68, 0x65, 0x6c,
        ];
        let mut reader = LizardReader::new(hello);
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
        let mut reader = LizardReader::new(&b"not a lizard frame"[..]);
        assert!(reader.read_to_end(&mut out).is_err());
    }
}
