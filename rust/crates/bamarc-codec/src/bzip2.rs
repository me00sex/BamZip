// BZip2 압축과 해제를 자체 구현한 모듈

use std::collections::BinaryHeap;
use std::cmp::Reverse;
use std::io::{self, BufReader, Read, Write};

// BZip2 CRC는 다항수를 거꾸로 쓰지 않는 변종이다.
// ZIP CRC와 같은 표를 쓰되 비트를 높은 쪽부터 처리해 만든다.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut value = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            if value & 0x8000_0000 != 0 {
                value = (value << 1) ^ 0x04C1_1DB7;
            } else {
                value <<= 1;
            }
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
};

fn crc_bzip2(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        let index = (((crc >> 24) ^ byte as u32) & 0xFF) as usize;
        crc = (crc << 8) ^ CRC_TABLE[index];
    }
    crc ^ 0xFFFF_FFFF
}

// 변환 전에 긴 반복을 길이 바이트로 바꾸는 1차 압축이다.
// 같은 바이트가 네 번 나오면 뒤에 남은 반복 수를 한 바이트로 적는다.
fn rle1_encode(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let byte = data[i];
        let mut run = 1usize;
        while i + run < data.len() && data[i + run] == byte {
            run += 1;
        }
        let mut rest = run;
        while rest >= 4 {
            out.extend_from_slice(&[byte, byte, byte, byte]);
            let take = (rest - 4).min(255);
            out.push(take as u8);
            rest -= 4 + take;
        }
        for _ in 0..rest {
            out.push(byte);
        }
        i += run;
    }
    out
}

// 1차 압축을 풀어 원래 흐름으로 되돌린다.
fn rle1_decode(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let byte = data[i];
        let mut run = 0usize;
        // 같은 바이트가 네 번 나오면 다음 바이트는 추가 반복 수가 된다.
        // 추가 반복 수가 같은 바이트 값과 같아도(예: 0으로 네 번 반복) 하나로 합치지 않는다.
        while i < data.len() && data[i] == byte && run < 4 {
            out.push(byte);
            i += 1;
            run += 1;
        }
        if run == 4 && i < data.len() {
            let extra = data[i] as usize;
            i += 1;
            for _ in 0..extra {
                out.push(byte);
            }
        }
    }
    out
}

// 블록 마직 번호이다.
const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
// 종료 마직 번호이다.
const EOS_MAGIC: u64 = 0x1772_4538_5090;
// 블록 하나에 담는 원본 최대 크기이다.
// 헤더 숫자는 100KB 단위이므로 1을 쓴다.
const BLOCK_SIZE: usize = 100_000;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 BZip2 스트림입니다")
}

// 큰 비트부터 읽는 리더이다.
struct BitReader<R: Read> {
    inner: R,
    buf: u64,
    cnt: u32,
    consumed_mod8: u32,
    bytes_pulled: usize,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, cnt: 0, consumed_mod8: 0, bytes_pulled: 0 }
    }

    // 필요한 비트 수만큼 읽어 높은 비트부터 쌓은 값으로 돌려준다.
    fn bits(&mut self, count: u32) -> io::Result<u64> {
        while self.cnt < count {
            let mut byte = [0u8; 1];
            if self.inner.read(&mut byte)? == 0 {
                return Err(unexpected_eof());
            }
            self.bytes_pulled += 1;
            self.buf = (self.buf << 8) | byte[0] as u64;
            self.cnt += 8;
        }
        let shift = self.cnt - count;
        let value = if shift >= 64 { self.buf } else { (self.buf >> shift) & ((1u64 << count) - 1) };
        if shift > 0 && shift < 64 {
            self.buf &= (1u64 << shift) - 1;
        } else if shift == 0 {
            self.buf = 0;
        }
        self.cnt -= count;
        self.consumed_mod8 = (self.consumed_mod8 + count) % 8;
        Ok(value)
    }

    // 바이트 경계까지 남은 비트를 버린다.
    fn align_byte(&mut self) -> io::Result<()> {
        let rest = (8 - self.consumed_mod8) % 8;
        if rest > 0 {
            self.bits(rest)?;
        }
        Ok(())
    }

    // 바이트 하나를 읽는다.
    // 경계에서 끝나면 없음으로 알린다.
    fn byte_eof(&mut self) -> io::Result<Option<u8>> {
        if self.cnt >= 8 {
            let shift = self.cnt - 8;
            let byte = ((self.buf >> shift) & 0xFF) as u8;
            if shift > 0 {
                self.buf &= (1u64 << shift) - 1;
            } else {
                self.buf = 0;
            }
            self.cnt -= 8;
            return Ok(Some(byte));
        }
        if self.cnt > 0 {
            return Err(invalid("바이트 경계가 맞지 않습니다"));
        }
        let mut byte = [0u8; 1];
        if self.inner.read(&mut byte)? == 0 {
            Ok(None)
        } else {
            self.bytes_pulled += 1;
            Ok(Some(byte[0]))
        }
    }

    // 바이트 여러 개를 정확히 읽는다.
    fn bytes_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < out.len() {
            match self.byte_eof()? {
                Some(byte) => {
                    out[filled] = byte;
                    filled += 1;
                }
                None => return Err(unexpected_eof()),
            }
        }
        Ok(())
    }
}

// 큰 비트부터 쓰는 기록기이다.
struct BitWriter<W: Write> {
    writer: W,
    buf: u64,
    cnt: u32,
}

impl<W: Write> BitWriter<W> {
    fn bits(&mut self, value: u64, count: u32) -> io::Result<()> {
        self.buf = (self.buf << count) | (value & ((1u64 << count) - 1));
        self.cnt += count;
        while self.cnt >= 8 {
            let shift = self.cnt - 8;
            let byte = ((self.buf >> shift) & 0xFF) as u8;
            self.writer.write_all(&[byte])?;
            if shift > 0 {
                self.buf &= (1u64 << shift) - 1;
            } else {
                self.buf = 0;
            }
            self.cnt -= 8;
        }
        Ok(())
    }

    fn pad_to_byte(&mut self) -> io::Result<()> {
        if self.cnt > 0 {
            self.bits(0, 8 - self.cnt)
        } else {
            Ok(())
        }
    }
}

// BZip2용 허프만 표이다.
struct BzHuffman {
    first_code: [u32; 21],
    counts: [u16; 21],
    offsets: [usize; 21],
    symbols: Vec<u16>,
    max_len: usize,
}

impl BzHuffman {
    fn build(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 21];
        for &len in lengths {
            if len == 0 || len > 20 {
                return Err(invalid("허프만 부호 길이가 맞지 않습니다"));
            }
            counts[len as usize] += 1;
        }
        let mut offsets = [0usize; 21];
        for len in 1..20 {
            offsets[len + 1] = offsets[len] + counts[len] as usize;
        }
        let mut symbols = vec![0u16; lengths.len()];
        let mut fill = offsets;
        for (symbol, &len) in lengths.iter().enumerate() {
            if len > 0 {
                symbols[fill[len as usize]] = symbol as u16;
                fill[len as usize] += 1;
            }
        }
        // 길이별 첫 부호를 계산한다.
        let mut first_code = [0u32; 21];
        let mut code = 0u32;
        for len in 1..=20usize {
            first_code[len] = code;
            code = (code + counts[len] as u32) << 1;
        }
        if !(1..=20).any(|len| counts[len] > 0) {
            return Err(invalid("빈 허프만 표입니다"));
        }
        let max_len = (1..=20).rev().find(|&len| counts[len] > 0).unwrap();
        Ok(Self { first_code, counts, offsets, symbols, max_len })
    }

    fn decode<R: Read>(&self, reader: &mut BitReader<R>) -> io::Result<u16> {
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | reader.bits(1)? as u32;
            let start = self.first_code[len];
            let count = self.counts[len] as u32;
            if count > 0 && code >= start && code - start < count {
                return Ok(self.symbols[self.offsets[len] + (code - start) as usize]);
            }
        }
        Err(invalid("잘못된 허프만 부호입니다"))
    }
}

// 인코딩용 정규 코드를 길이 목록에서 계산한다.
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut bl_count = [0u32; 21];
    for &len in lengths {
        if len > 0 {
            bl_count[len as usize] += 1;
        }
    }
    let mut next_code = [0u32; 21];
    let mut code = 0u32;
    for bits in 1..=20usize {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    let mut result = vec![(0u32, 0u8); lengths.len()];
    for (symbol, &len) in lengths.iter().enumerate() {
        if len > 0 {
            result[symbol] = (next_code[len as usize], len);
            next_code[len as usize] += 1;
        }
    }
    result
}

// 빈도 표에서 최대 길이 제한을 지키는 허프만 길이를 만든다.
fn huffman_lengths(freq: &[u32], max_len: u8) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum Node {
        Leaf(usize),
        Internal(usize, usize),
    }

    let mut lengths = vec![0u8; freq.len()];
    // 안 쓴 기호도 부호 길이를 받도록 빈도를 1로 올려 계산한다.
    let effective: Vec<u32> = freq.iter().map(|&f| f.max(1)).collect();
    let present: Vec<usize> = (0..freq.len()).collect();
    // 가장 작은 빈도 둘을 반복해서 합치는 나무를 만든다.
    let mut nodes: Vec<Node> = present.iter().map(|&s| Node::Leaf(s)).collect();
    let mut heap: BinaryHeap<Reverse<(u64, usize, usize)>> = BinaryHeap::new();
    for (index, &symbol) in present.iter().enumerate() {
        heap.push(Reverse((effective[symbol] as u64, index, index)));
    }
    let mut next_id = nodes.len();
    while heap.len() > 1 {
        let Reverse((f1, _, n1)) = heap.pop().unwrap();
        let Reverse((f2, _, n2)) = heap.pop().unwrap();
        nodes.push(Node::Internal(n1, n2));
        heap.push(Reverse((f1 + f2, next_id, next_id)));
        next_id += 1;
    }
    let root = heap.pop().unwrap().0 .2;
    // 각 잎의 깊이를 길이라고 기록한다.
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        match nodes[node] {
            Node::Leaf(symbol) => lengths[symbol] = depth as u8,
            Node::Internal(left, right) => {
                stack.push((left, depth + 1));
                stack.push((right, depth + 1));
            }
        }
    }
    if lengths.iter().all(|&len| len <= max_len) {
        return lengths;
    }
    // 길이가 넘으면 개수를 재배정해 제한 안에 넣는다.
    let limit = max_len as usize;
    let mut bl_count = [0i32; 32];
    for &len in &lengths {
        if len > 0 {
            bl_count[len as usize] += 1;
        }
    }
    let mut overflow: i32 = 0;
    for len in (limit + 1)..bl_count.len() {
        overflow += bl_count[len] * (len as i32 - limit as i32);
        bl_count[limit] += bl_count[len];
        bl_count[len] = 0;
    }
    while overflow > 0 {
        let mut len = limit - 1;
        while bl_count[len] == 0 {
            len -= 1;
        }
        bl_count[len] -= 1;
        bl_count[len + 1] += 2;
        bl_count[limit] -= 1;
        overflow -= 2;
    }
    let mut order: Vec<usize> = present.clone();
    order.sort_by(|&a, &b| effective[b].cmp(&effective[a]).then(a.cmp(&b)));
    let mut cursor = 0usize;
    for len in 1..=limit {
        for _ in 0..bl_count[len] {
            if cursor < order.len() {
                lengths[order[cursor]] = len as u8;
                cursor += 1;
            }
        }
    }
    lengths
}

// 블록을 순환 이동 정렬로 변환한다.
// 정렬된 이동 중 원본과 같은 위치를 함께 돌려준다.
fn bwt(data: &[u8]) -> (Vec<u8>, usize) {
    let n = data.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    if n == 1 {
        return (data.to_vec(), 0);
    }
    // 첫 글자 순으로 정렬해 시작한다.
    let mut sa: Vec<usize> = (0..n).collect();
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let mut offsets = [0usize; 256];
    for i in 1..256 {
        offsets[i] = offsets[i - 1] + counts[i - 1];
    }
    for i in 0..n {
        let slot = &mut offsets[data[i] as usize];
        sa[*slot] = i;
        *slot += 1;
    }
    let mut rank: Vec<usize> = data.iter().map(|&b| b as usize).collect();
    let mut tmp = vec![0usize; n];
    let mut shift = 1usize;
    loop {
        // 두 번째 키와 첫 키 순으로 기수 정렬한다.
        for half in 0..2 {
            let max_rank = rank.iter().copied().max().unwrap_or(0) + 1;
            let mut count = vec![0usize; max_rank];
            for &idx in &sa {
                let key = if half == 0 { rank[(idx + shift) % n] } else { rank[idx] };
                count[key] += 1;
            }
            let mut next_pos = vec![0usize; max_rank];
            let mut running = 0usize;
            for i in 0..max_rank {
                next_pos[i] = running;
                running += count[i];
            }
            let mut placed = vec![0usize; n];
            for &idx in &sa {
                let key = if half == 0 { rank[(idx + shift) % n] } else { rank[idx] };
                placed[next_pos[key]] = idx;
                next_pos[key] += 1;
            }
            sa = placed;
        }
        tmp[sa[0]] = 0;
        let mut classes = 0usize;
        for i in 1..n {
            let prev = sa[i - 1];
            let curr = sa[i];
            if rank[prev] != rank[curr] || rank[(prev + shift) % n] != rank[(curr + shift) % n] {
                classes += 1;
            }
            tmp[curr] = classes;
        }
        rank.copy_from_slice(&tmp);
        if classes == n - 1 || shift >= n {
            break;
        }
        shift <<= 1;
    }
    let orig = sa.iter().position(|&x| x == 0).unwrap();
    let transformed: Vec<u8> = sa.iter().map(|&idx| data[(idx + n - 1) % n]).collect();
    (transformed, orig)
}

// 변환된 블록을 원래 순서로 복원한다.
fn inverse_bwt(transformed: &[u8], orig: usize) -> Vec<u8> {
    let n = transformed.len();
    if n == 0 {
        return Vec::new();
    }
    let mut counts = [0usize; 256];
    for &byte in transformed {
        counts[byte as usize] += 1;
    }
    let mut next = vec![0usize; n];
    let mut offsets = [0usize; 256];
    for i in 1..256 {
        offsets[i] = offsets[i - 1] + counts[i - 1];
    }
    for (index, &byte) in transformed.iter().enumerate() {
        next[offsets[byte as usize]] = index;
        offsets[byte as usize] += 1;
    }
    let mut out = Vec::with_capacity(n);
    let mut at = orig % n;
    for _ in 0..n {
        at = next[at];
        out.push(transformed[at]);
    }
    out
}

// BZip2를 쓰는 인코더이다.
pub struct BzEncoder<W: Write> {
    raw: Option<W>,
    writer: Option<BitWriter<W>>,
    pending: Vec<u8>,
    combined_crc: u32,
    finished: bool,
}

impl<W: Write> BzEncoder<W> {
    // 수준 값은 자체 인코더에서 무시하고 호환을 위해 받는다.
    pub fn new(writer: W, _level: u32) -> Self {
        Self { raw: Some(writer), writer: None, pending: Vec::new(), combined_crc: 0, finished: false }
    }

    // 첫 쓰기나 종료 때 흐름 헤더를 내보낸다.
    fn ensure_started(&mut self) -> io::Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        let mut raw = self.raw.take().unwrap();
        raw.write_all(b"BZh1")?;
        self.writer = Some(BitWriter { writer: raw, buf: 0, cnt: 0 });
        Ok(())
    }

    fn emit_block(&mut self, data: &[u8]) -> io::Result<()> {
        let block_crc = crc_bzip2(data);
        self.combined_crc = self.combined_crc.rotate_left(1) ^ block_crc;
        let rle = rle1_encode(data);
        let (transformed, orig) = bwt(&rle);
        // 사용 중인 바이트 목록을 만든다.
        let mut in_use = [false; 256];
        for &byte in &rle {
            in_use[byte as usize] = true;
        }
        let use_list: Vec<u8> = (0..256).filter(|&b| in_use[b]).map(|b| b as u8).collect();
        // 이동 후처리와 반복 길이 부호화를 함께 진행한다.
        let mut mtf: Vec<u8> = use_list.clone();
        let mut symbols: Vec<u16> = Vec::new();
        let mut i = 0usize;
        while i < transformed.len() {
            let byte = transformed[i];
            let mut run = 1usize;
            while i + run < transformed.len() && transformed[i + run] == byte {
                run += 1;
            }
            let place = mtf.iter().position(|&b| b == byte).unwrap();
            // 맨 앞에 있는 바이트는 리터럴 없이 반복 길이만으로 나타낸다.
            // 그 외의 바이트는 자리수에 1을 더한 기호를 내고 맨 앞으로 옮긴다.
            let mut rest = if place == 0 {
                run
            } else {
                symbols.push((place + 1) as u16);
                mtf.remove(place);
                mtf.insert(0, byte);
                run - 1
            };
            while rest > 0 {
                if rest % 2 == 1 {
                    symbols.push(0);
                    rest = (rest - 1) / 2;
                } else {
                    symbols.push(1);
                    rest = (rest - 2) / 2;
                }
            }
            i += run;
        }
        let alpha_size = use_list.len() + 2;
        symbols.push((alpha_size - 1) as u16);
        let mut freq = vec![0u32; alpha_size];
        for &symbol in &symbols {
            freq[symbol as usize] += 1;
        }
        let lengths = huffman_lengths(&freq, 20);
        let codes = canonical_codes(&lengths);
        let selector_count = (symbols.len() + 49) / 50;
        let writer = self.writer.as_mut().unwrap();
        writer.bits(BLOCK_MAGIC, 48)?;
        writer.bits(block_crc as u64, 32)?;
        writer.bits(0, 1)?;
        writer.bits(orig as u64, 24)?;
        for group in 0..16 {
            let any = (0..16).any(|j| in_use[group * 16 + j]);
            writer.bits(if any { 1 } else { 0 }, 1)?;
        }
        for group in 0..16 {
            if (0..16).any(|j| in_use[group * 16 + j]) {
                for j in 0..16 {
                    writer.bits(if in_use[group * 16 + j] { 1 } else { 0 }, 1)?;
                }
            }
        }
        writer.bits(2, 3)?;
        writer.bits(selector_count as u64, 15)?;
        for _ in 0..selector_count {
            writer.bits(0, 1)?;
        }
        for _ in 0..2 {
            let mut curr = lengths[0] as u32;
            writer.bits(curr as u64, 5)?;
            for &len in &lengths {
                let target = len as u32;
                while curr != target {
                    writer.bits(1, 1)?;
                    if target < curr {
                        writer.bits(1, 1)?;
                        curr -= 1;
                    } else {
                        writer.bits(0, 1)?;
                        curr += 1;
                    }
                }
                writer.bits(0, 1)?;
            }
        }
        for &symbol in &symbols {
            let (code, len) = codes[symbol as usize];
            writer.bits(code as u64, len as u32)?;
        }
        Ok(())
    }

    // 남은 자료와 종료 표시를 내보내고 원래 쓰기 대상을 돌려준다.
    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        if !self.pending.is_empty() {
            let take = std::mem::take(&mut self.pending);
            self.emit_block(&take)?;
        }
        let writer = self.writer.as_mut().unwrap();
        writer.bits(EOS_MAGIC, 48)?;
        writer.bits(self.combined_crc as u64, 32)?;
        writer.pad_to_byte()?;
        writer.writer.flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap().writer)
    }
}

impl<W: Write> Drop for BzEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for BzEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= BLOCK_SIZE {
            let chunk: Vec<u8> = self.pending.drain(..BLOCK_SIZE).collect();
            self.emit_block(&chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.writer.flush(),
            None => match self.raw.as_mut() {
                Some(raw) => raw.flush(),
                None => Ok(()),
            },
        }
    }
}

// BZip2를 푸는 디코더이다.
pub struct BzDecoder<R: Read> {
    reader: BitReader<BufReader<R>>,
    state: u8,
    out_buf: Vec<u8>,
    out_pos: usize,
    finished: bool,
    skip_crc: bool,
}

// 여러 멤버를 이어 읽는 이름으로도 쓸 수 있게 같은 타입을 제공한다.
pub type MultiBzDecoder<R> = BzDecoder<R>;

impl<R: Read> BzDecoder<R> {
    // 아직 아무 멤버도 읽지 않은 디코더를 만든다.
    pub fn new(reader: R) -> Self {
        Self {
            reader: BitReader::new(BufReader::new(reader)),
            state: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            finished: false,
            skip_crc: false,
        }
    }

    // 블록 CRC 검증을 건너뛰는 디코더를 만든다.
    pub fn new_tolerant(reader: R) -> Self {
        let mut decoder = Self::new(reader);
        decoder.skip_crc = true;
        decoder
    }

    // 지금까지 읽은 입력 바이트 수이다.
    pub fn total_in(&self) -> usize {
        self.reader.bytes_pulled
    }

    // 흐름 헤더를 읽는다.
    // 경계에서 깨끗이 끝나면 거짓을 돌려준다.
    fn read_stream_header(&mut self) -> io::Result<bool> {
        // 블록 뒤에 남은 비트를 바이트 경계에 맞춘 뒤 첫 바이트를 본다.
        self.reader.align_byte()?;
        let first = match self.reader.byte_eof()? {
            Some(byte) => byte,
            None => return Ok(false),
        };
        if first != b'B' {
            return Err(invalid("잘못된 BZip2 헤더입니다"));
        }
        let mut rest = [0u8; 3];
        self.reader.bytes_exact(&mut rest)?;
        if rest[0] != b'Z' || rest[1] != b'h' || !(b'1'..=b'9').contains(&rest[2]) {
            return Err(invalid("잘못된 BZip2 헤더입니다"));
        }
        self.state = 1;
        Ok(true)
    }

    // 블록 하나를 읽어 풀어 내부 완충에 넣는다.
    // 종료 표시를 만나면 다음 멤버를 시도한다.
    fn refill(&mut self) -> io::Result<bool> {
        loop {
            if self.finished {
                return Ok(false);
            }
            if self.state == 0 {
                if !self.read_stream_header()? {
                    self.finished = true;
                    return Ok(false);
                }
                continue;
            }
            let magic = self.reader.bits(48)?;
            if magic == EOS_MAGIC {
                let _combined = self.reader.bits(32)?;
                self.reader.align_byte()?;
                self.state = 0;
                continue;
            }
            if magic != BLOCK_MAGIC {
                return Err(invalid("잘못된 BZip2 블록 마직입니다"));
            }
            let block_crc_expected = self.reader.bits(32)? as u32;
            let randomized = self.reader.bits(1)?;
            if randomized != 0 {
                return Err(invalid("난수 블록은 지원하지 않습니다"));
            }
            let orig = self.reader.bits(24)? as usize;
            let mut in_use = [false; 256];
            let mut group_used = [false; 16];
            for group in 0..16 {
                group_used[group] = self.reader.bits(1)? == 1;
            }
            for group in 0..16 {
                if group_used[group] {
                    for j in 0..16 {
                        in_use[group * 16 + j] = self.reader.bits(1)? == 1;
                    }
                }
            }
            let use_list: Vec<u8> = (0..256).filter(|&b| in_use[b]).map(|b| b as u8).collect();
            let group_count = self.reader.bits(3)? as usize;
            if !(2..=6).contains(&group_count) {
                return Err(invalid("허프만 그룹 수가 맞지 않습니다"));
            }
            let selector_count = self.reader.bits(15)? as usize;
            if selector_count == 0 {
                return Err(invalid("선택자 수가 맞지 않습니다"));
            }
            let mut selector_mtf: Vec<usize> = (0..group_count).collect();
            let mut selectors: Vec<usize> = Vec::with_capacity(selector_count);
            for _ in 0..selector_count {
                let mut place = 0usize;
                while self.reader.bits(1)? == 1 {
                    place += 1;
                    if place >= group_count {
                        return Err(invalid("선택자 범위가 맞지 않습니다"));
                    }
                }
                let chosen = selector_mtf.remove(place);
                selector_mtf.insert(0, chosen);
                selectors.push(chosen);
            }
            let alpha_size = use_list.len() + 2;
            let mut tables: Vec<BzHuffman> = Vec::with_capacity(group_count);
            for _ in 0..group_count {
                let mut curr = self.reader.bits(5)? as i32;
                let mut lengths = vec![0u8; alpha_size];
                for slot in lengths.iter_mut() {
                    loop {
                        if self.reader.bits(1)? == 0 {
                            break;
                        }
                        if self.reader.bits(1)? == 1 {
                            curr -= 1;
                        } else {
                            curr += 1;
                        }
                        if !(1..=20).contains(&curr) {
                            return Err(invalid("허프만 길이가 맞지 않습니다"));
                        }
                    }
                    *slot = curr as u8;
                }
                tables.push(BzHuffman::build(&lengths)?);
            }
            // 이동 후처리로 변환 블록을 복원한다.
            let eob = alpha_size - 1;
            let mut mtf: Vec<u8> = use_list.clone();
            let mut transformed: Vec<u8> = Vec::new();
            let mut run_total: usize = 0;
            let mut run_power: usize = 1;
            let mut have_run = false;
            let mut decoded_symbols = 0usize;
            loop {
                let group = (decoded_symbols / 50).min(selector_count - 1);
                let table = &tables[selectors[group]];
                let symbol = table.decode(&mut self.reader)? as usize;
                decoded_symbols += 1;
                if symbol == 0 || symbol == 1 {
                    have_run = true;
                    run_total += (symbol + 1) * run_power;
                    run_power *= 2;
                    continue;
                }
                if have_run {
                    if transformed.len() + run_total > 900_000 {
                        return Err(invalid("블록 크기가 너무 큽니다"));
                    }
                    let front = mtf[0];
                    for _ in 0..run_total {
                        transformed.push(front);
                    }
                    run_total = 0;
                    run_power = 1;
                    have_run = false;
                }
                if symbol == eob {
                    break;
                }
                let place = symbol - 1;
                if place >= mtf.len() {
                    return Err(invalid("이동 후처리 범위가 맞지 않습니다"));
                }
                let byte = mtf.remove(place);
                mtf.insert(0, byte);
                transformed.push(byte);
                if transformed.len() > 900_000 {
                    return Err(invalid("블록 크기가 너무 큽니다"));
                }
            }
            let decoded = rle1_decode(&inverse_bwt(&transformed, orig));
            if !self.skip_crc && crc_bzip2(&decoded) != block_crc_expected {
                return Err(invalid("BZip2 블록 검증에 실패했습니다"));
            }
            self.out_buf = decoded;
            self.out_pos = 0;
            if !self.out_buf.is_empty() {
                return Ok(true);
            }
        }
    }
}

impl<R: Read> Read for BzDecoder<R> {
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
        let text = include_str!("../tests/fixtures/bzip2_refs.txt");
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key == name {
                    return from_hex(value);
                }
            }
        }
        panic!("참조 자료가 없습니다: {name}");
    }

    // 다른 인코더가 만든 자료를 푼다.
    #[test]
    fn decodes_reference_streams() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("small", b"hello bzip2 stream".to_vec()),
            ("runs", vec![b'a'; 100_000]),
            ("pattern", (0..200_000u32).map(|i| (i % 251) as u8).collect()),
            ("empty", Vec::new()),
            ("one", b"x".to_vec()),
        ];
        for (name, expected) in cases {
            let mut decoded = Vec::new();
            BzDecoder::new(&reference(name)[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, expected, "{name}");
        }
    }

    // 자체 인코더와 디코더의 왕복을 본다.
    #[test]
    fn round_trips() {
        let mut pseudo: Vec<u8> = Vec::new();
        let mut state = 0x243F_6A88_85A3_08D3u64;
        for _ in 0..50_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pseudo.push((state >> 40) as u8);
        }
        let text = "반복되는 문장입니다. The quick brown fox. ".repeat(3000).into_bytes();
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"x".to_vec(),
            vec![b'a'; 5000],
            pseudo,
            text,
            (0..255u16).map(|i| i as u8).collect::<Vec<u8>>().repeat(40),
        ];
        for data in cases {
            let mut encoded = Vec::new();
            let mut encoder = BzEncoder::new(&mut encoded, 6);
            encoder.write_all(&data).unwrap();
            encoder.finish().unwrap();
            let mut decoded = Vec::new();
            BzDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }

    // 추가 반복 수가 반복 바이트 자체와 같은 경우를 본다.
    // 0을 네 번 반복하면 추가 반복 수는 0이 되고, 5를 아홉 번 반복하면 추가 반복 수는 5가 된다.
    #[test]
    fn round_trips_count_byte_collisions() {
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for byte in [0u8, 1, 4, 5, 9, b'a'] {
            for run in [1usize, 2, 3, 4, 5, 8, 9, 259, 260] {
                let mut data = vec![byte; run];
                data.extend_from_slice(b"tail");
                cases.push(data);
                let mut ending = b"head".to_vec();
                ending.extend_from_slice(&vec![byte; run]);
                cases.push(ending);
            }
        }
        // 앞부분이 0 넷으로 시작하는 이진 자료이다.
        let mut header_like = vec![0u8, 0, 0, 0, 0x2c, 0x01];
        header_like.extend_from_slice(&[0u8; 6]);
        header_like.extend_from_slice(b"payload");
        cases.push(header_like);
        for data in cases {
            let mut encoded = Vec::new();
            let mut encoder = BzEncoder::new(&mut encoded, 6);
            encoder.write_all(&data).unwrap();
            encoder.finish().unwrap();
            let mut decoded = Vec::new();
            BzDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }
}
