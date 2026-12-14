// LZ4 프레임 인코더와 디코더를 자체 구현한 모듈

use std::io::{self, Read, Write};

// LZ4 프레임 매직 번호이다.
const MAGIC: u32 = 0x184D_2204;
// 건너뛰기 프레임 매직의 시작값이다.
const SKIPPABLE_START: u32 = 0x184D_2A50;
// 건너뛰기 프레임 매직의 끝값이다.
const SKIPPABLE_END: u32 = 0x184D_2A5F;
// 인코더가 한 번에 묶는 블록의 원본 크기이다.
const BLOCK_SIZE: usize = 64 * 1024;
// 디코더가 블록 간 참조를 위해 유지하는 최대 과거 길이이다.
const HISTORY_SIZE: usize = 64 * 1024;

// xxHash32를 한 번에 계산한다.
// 프레임 헤더 검사 바이트와 선택 체크섬 확인에 쓴다.
fn xxhash32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    fn round(acc: u32, input: u32) -> u32 {
        // 입력에 두 번째 소수를 곱해 누적기에 더한 뒤 회전하고 첫 소수를 곱한다.
        acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1)
    }

    let len = data.len();
    let mut pos = 0usize;
    let mut hash: u32;
    if len >= 16 {
        // 긴 입력은 네 갈래 누적기를 16바이트씩 돌려 합친다.
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while pos + 16 <= len {
            v1 = round(v1, u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
            v2 = round(v2, u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()));
            v3 = round(v3, u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()));
            v4 = round(v4, u32::from_le_bytes(data[pos + 12..pos + 16].try_into().unwrap()));
            pos += 16;
        }
        hash = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
    } else {
        hash = seed.wrapping_add(P5);
    }
    hash = hash.wrapping_add(len as u32);
    // 남은 4바이트 묶음을 처리한다.
    while pos + 4 <= len {
        hash = hash.wrapping_add(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()).wrapping_mul(P3));
        hash = hash.rotate_left(17).wrapping_mul(P4);
        pos += 4;
    }
    // 남은 낱바이트를 처리한다.
    while pos < len {
        hash = hash.wrapping_add((data[pos] as u32).wrapping_mul(P5));
        hash = hash.rotate_left(11).wrapping_mul(P1);
        pos += 1;
    }
    // 마지막에 강하게 섞어 해시를 확정한다.
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 16;
    hash
}

// LZ4 블록 하나를 압축해 토큰과 리터럴과 매치의 나열로 만든다.
// 같은 4바이트가 짧은 거리 안에 다시 나오면 매치로 묶어 크기를 줄인다.
pub(crate) fn compress_block(input: &[u8]) -> Vec<u8> {
    // 해시 표는 각 자리에 마지막으로 본 시작 위치를 저장한다.
    let mut table = [-1i32; 4096];
    let mut out: Vec<u8> = Vec::new();
    let mut anchor = 0usize;
    let mut i = 0usize;

    // 길이 확장 바이트를 쓰는 내부 규칙이다.
    // 15를 넘은 나머지는 255 단위로 쪼개고 마지막 조각을 마침으로 넣는다.
    fn push_len_ext(out: &mut Vec<u8>, mut remainder: usize) {
        loop {
            if remainder >= 255 {
                out.push(255);
                remainder -= 255;
            } else {
                out.push(remainder as u8);
                break;
            }
        }
    }

    while i + 4 <= input.len() {
        let seq = u32::from_le_bytes(input[i..i + 4].try_into().unwrap());
        let slot = ((seq.wrapping_mul(0x9E37_79B1) >> 20) & 0xFFF) as usize;
        let candidate = table[slot];
        table[slot] = i as i32;
        if candidate < 0 {
            i += 1;
            continue;
        }
        let cand = candidate as usize;
        let offset = i - cand;
        // 거리가 너무 멀거나 처음 네 바이트가 다르면 리터럴로 남긴다.
        if offset == 0 || offset > 0xFFFF || input[cand..cand + 4] != input[i..i + 4] {
            i += 1;
            continue;
        }
        let mut match_len = 4usize;
        while i + match_len < input.len() && input[cand + match_len] == input[i + match_len] {
            match_len += 1;
        }
        let literals = &input[anchor..i];
        let lit_field = literals.len().min(15);
        let match_field = (match_len - 4).min(15);
        out.push(((lit_field as u8) << 4) | match_field as u8);
        if literals.len() >= 15 {
            push_len_ext(&mut out, literals.len() - 15);
        }
        out.extend_from_slice(literals);
        out.extend_from_slice(&(offset as u16).to_le_bytes());
        if match_len - 4 >= 15 {
            push_len_ext(&mut out, match_len - 4 - 15);
        }
        i += match_len;
        anchor = i;
    }
    // 마지막은 매치 없이 리터럴만 남긴다.
    let literals = &input[anchor..];
    out.push(((literals.len().min(15)) as u8) << 4);
    if literals.len() >= 15 {
        push_len_ext(&mut out, literals.len() - 15);
    }
    out.extend_from_slice(literals);
    out
}

// 압축 블록을 풀어 출력에 덧붙인다.
// history는 이 블록 앞부분에서 참조할 수 있는 직전 내용이다.
pub(crate) fn decompress_block(input: &[u8], history: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
    fn invalid(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.to_string())
    }

    let mut pos = 0usize;
    while pos < input.len() {
        let token = input[pos];
        pos += 1;
        let mut literal_len = (token >> 4) as usize;
        if literal_len == 15 {
            loop {
                let byte = *input.get(pos).ok_or_else(|| invalid("잘린 리터럴 길이입니다"))?;
                pos += 1;
                literal_len += byte as usize;
                if byte != 255 {
                    break;
                }
            }
        }
        let end = pos.checked_add(literal_len).ok_or_else(|| invalid("리터럴 길이가 너무 큽니다"))?;
        if end > input.len() {
            return Err(invalid("리터럴이 입력을 넘습니다"));
        }
        output.extend_from_slice(&input[pos..end]);
        pos = end;
        if pos >= input.len() {
            break;
        }
        if pos + 2 > input.len() {
            return Err(invalid("잘린 매치 거리입니다"));
        }
        let offset = u16::from_le_bytes(input[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if offset == 0 {
            return Err(invalid("매치 거리가 0입니다"));
        }
        let mut match_len = (token & 0x0F) as usize;
        if match_len == 15 {
            loop {
                let byte = *input.get(pos).ok_or_else(|| invalid("잘린 매치 길이입니다"))?;
                pos += 1;
                match_len += byte as usize;
                if byte != 255 {
                    break;
                }
            }
        }
        match_len += 4;
        let total = history.len() + output.len();
        if offset > total {
            return Err(invalid("매치 거리가 시작을 넘습니다"));
        }
        let mut source = total - offset;
        for _ in 0..match_len {
            // 참조 위치가 과거 구간이면 history에서, 현재 블록이면 출력에서 읽는다.
            let byte = if source < history.len() {
                history[source]
            } else {
                output[source - history.len()]
            };
            output.push(byte);
            source += 1;
        }
    }
    Ok(())
}

// LZ4 프레임을 쓰는 인코더이다.
// 쓰기 호출을 모아 64KB 블록 단위로 압축해 내보낸다.
pub struct FrameEncoder<W: Write> {
    writer: Option<W>,
    header_written: bool,
    pending: Vec<u8>,
    finished: bool,
}

impl<W: Write> FrameEncoder<W> {
    // 헤더만 준비한 채로 인코더를 만든다.
    // 실제 헤더 바이트는 첫 쓰기나 종료 때 나간다.
    pub fn new(writer: W) -> Self {
        Self { writer: Some(writer), header_written: false, pending: Vec::new(), finished: false }
    }

    fn ensure_header(&mut self) -> io::Result<()> {
        if self.header_written {
            return Ok(());
        }
        // 독립 블록 방식과 64KB 최대 블록을 선언하고 검사 바이트를 붙인다.
        let header = [0x60u8, 0x40u8];
        let check = ((xxhash32(&header, 0) >> 8) & 0xFF) as u8;
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&MAGIC.to_le_bytes())?;
        writer.write_all(&header)?;
        writer.write_all(&[check])?;
        self.header_written = true;
        Ok(())
    }

    fn emit_block(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let compressed = compress_block(data);
        let writer = self.writer.as_mut().unwrap();
        if compressed.len() >= data.len() {
            // 압축이 오히려 커졌으면 원본 그대로 저장 블록으로 낸다.
            writer.write_all(&((data.len() as u32) | 0x8000_0000).to_le_bytes())?;
            writer.write_all(data)?;
        } else {
            writer.write_all(&(compressed.len() as u32).to_le_bytes())?;
            writer.write_all(&compressed)?;
        }
        Ok(())
    }

    // 남은 블록과 종료 표시를 내보내고 원래 쓰기 대상을 돌려준다.
    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_header()?;
        let take = std::mem::take(&mut self.pending);
        self.emit_block(&take)?;
        self.writer.as_mut().unwrap().write_all(&0u32.to_le_bytes())?;
        self.writer.as_mut().unwrap().flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for FrameEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for FrameEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_header()?;
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= BLOCK_SIZE {
            let block: Vec<u8> = self.pending.drain(..BLOCK_SIZE).collect();
            self.emit_block(&block)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }
}

// LZ4 프레임을 읽는 디코더이다.
// 블록 단위로 풀어 내부 완충에 넣어두고 읽는다.
pub struct FrameDecoder<R: Read> {
    reader: R,
    state: u8,
    independent: bool,
    block_checksum: bool,
    content_checksum: bool,
    history: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    finished: bool,
}

impl<R: Read> FrameDecoder<R> {
    // 아직 아무 프레임도 읽지 않은 디코더를 만든다.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            state: 0,
            independent: true,
            block_checksum: false,
            content_checksum: false,
            history: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            finished: false,
        }
    }

    fn invalid(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.to_string())
    }

    // 매직을 읽어 새 프레임을 시작한다.
    // 프레임 경계에서 깨끗이 끝나면 거짓을 돌려준다.
    fn read_magic(&mut self) -> io::Result<bool> {
        let mut first = [0u8; 1];
        if self.reader.read(&mut first)? == 0 {
            return Ok(false);
        }
        let mut magic = [0u8; 4];
        magic[0] = first[0];
        self.reader.read_exact(&mut magic[1..])?;
        let value = u32::from_le_bytes(magic);
        if (SKIPPABLE_START..=SKIPPABLE_END).contains(&value) {
            // 건너뛰기 프레임은 크기만큼 버리고 다음 매직을 찾는다.
            let mut size = [0u8; 4];
            self.reader.read_exact(&mut size)?;
            let mut remaining = u32::from_le_bytes(size) as usize;
            let mut sink = [0u8; 8192];
            while remaining > 0 {
                let step = remaining.min(sink.len());
                self.reader.read_exact(&mut sink[..step])?;
                remaining -= step;
            }
            return self.read_magic();
        }
        if value != MAGIC {
            return Err(Self::invalid("잘못된 LZ4 매직입니다"));
        }
        Ok(true)
    }

    // 프레임 헤더를 읽어 블록 선언을 확정한다.
    fn read_header(&mut self) -> io::Result<()> {
        let mut flag = [0u8; 1];
        self.reader.read_exact(&mut flag)?;
        let mut bound = [0u8; 1];
        self.reader.read_exact(&mut bound)?;
        let flg = flag[0];
        let bd = bound[0];
        if flg & 0b0000_0010 != 0 || flg >> 6 != 1 {
            return Err(Self::invalid("잘못된 LZ4 프레임 플래그입니다"));
        }
        let block_code = (bd >> 4) & 0x0F;
        if bd & 0x0F != 0 || !(4..=7).contains(&block_code) {
            return Err(Self::invalid("잘못된 LZ4 블록 크기 선언입니다"));
        }
        let mut header = vec![flg, bd];
        // 내용 크기가 있으면 여덟 바이트를 건너뛴다.
        if flg & 0b0000_1000 != 0 {
            let mut size = [0u8; 8];
            self.reader.read_exact(&mut size)?;
            header.extend_from_slice(&size);
        }
        // 사전 식별자가 있으면 네 바이트를 건너뛴다.
        if flg & 0b0000_0001 != 0 {
            let mut dict = [0u8; 4];
            self.reader.read_exact(&mut dict)?;
            header.extend_from_slice(&dict);
        }
        let mut check = [0u8; 1];
        self.reader.read_exact(&mut check)?;
        if ((xxhash32(&header, 0) >> 8) & 0xFF) as u8 != check[0] {
            return Err(Self::invalid("LZ4 프레임 헤더 검사에 실패했습니다"));
        }
        self.independent = flg & 0b0010_0000 != 0;
        self.block_checksum = flg & 0b0001_0000 != 0;
        self.content_checksum = flg & 0b0000_0100 != 0;
        self.history.clear();
        Ok(())
    }

    // 다음 블록을 풀어 내부 완충을 채운다.
    // 더 읽을 내용이 없으면 거짓을 돌려준다.
    fn refill(&mut self) -> io::Result<bool> {
        loop {
            if self.finished {
                return Ok(false);
            }
            if self.state == 0 {
                if !self.read_magic()? {
                    self.finished = true;
                    return Ok(false);
                }
                self.read_header()?;
                self.state = 1;
                continue;
            }
            let mut size_bytes = [0u8; 4];
            self.reader.read_exact(&mut size_bytes)?;
            let size = u32::from_le_bytes(size_bytes);
            if size == 0 {
                // 종료 표시 뒤에 내용 체크섬이 있으면 버린다.
                if self.content_checksum {
                    let mut tail = [0u8; 4];
                    self.reader.read_exact(&mut tail)?;
                }
                self.state = 0;
                continue;
            }
            let compressed = size & 0x8000_0000 == 0;
            let raw_len = (size & 0x7FFF_FFFF) as usize;
            let mut raw = vec![0u8; raw_len];
            self.reader.read_exact(&mut raw)?;
            if self.block_checksum {
                let mut tail = [0u8; 4];
                self.reader.read_exact(&mut tail)?;
            }
            self.out_buf.clear();
            self.out_pos = 0;
            if self.independent {
                self.history.clear();
            }
            if compressed {
                decompress_block(&raw, &self.history, &mut self.out_buf)?;
            } else {
                self.out_buf.extend_from_slice(&raw);
            }
            self.history.extend_from_slice(&self.out_buf);
            if self.history.len() > HISTORY_SIZE {
                let drop = self.history.len() - HISTORY_SIZE;
                self.history.drain(..drop);
            }
            if !self.out_buf.is_empty() {
                return Ok(true);
            }
        }
    }
}

impl<R: Read> Read for FrameDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.out_pos >= self.out_buf.len() && !self.refill()? {
            return Ok(0);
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

    // xxHash32의 빈 입력과 헤더 검사 바이트를 검증한다.
    #[test]
    fn xxhash_vectors() {
        assert_eq!(xxhash32(b"", 0), 0x02CC_5D05);
        assert_eq!((xxhash32(&[0x60, 0x40], 0) >> 8) & 0xFF, 0x82);
        assert_eq!((xxhash32(&[0x60, 0x50], 0) >> 8) & 0xFF, 0xFB);
    }

    // 인코더로 만든 프레임을 다시 풀어 원래 내용과 같은지 본다.
    #[test]
    fn round_trips() {
        let mut pseudo: Vec<u8> = Vec::new();
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..100_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pseudo.push((state >> 32) as u8);
        }
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello lz4 frame".to_vec(),
            vec![b'x'; 4096],
            pseudo,
            (0..300_000u32).map(|i| (i % 251) as u8).collect(),
        ];
        for data in cases {
            let mut encoded = Vec::new();
            {
                let mut encoder = FrameEncoder::new(&mut encoded);
                encoder.write_all(&data).unwrap();
                encoder.finish().unwrap();
            }
            let mut decoded = Vec::new();
            FrameDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }

    // 다른 인코더가 만든 작은 프레임과 큰 프레임을 읽는다.
    #[test]
    fn decodes_reference_frames() {
        let small = from_hex("04224d186040820f00008068656c6c6f206c7a34206672616d6500000000");
        let mut decoded = Vec::new();
        FrameDecoder::new(&small[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"hello lz4 frame");

        let big_hex = concat!(
            "04224d186050fb16040000ffec000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122",
            "232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152",
            "535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182",
            "838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2",
            "b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2",
            "e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb00ffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3b60c6c7c8c9ca",
            "cb00000000"
        );
        let expected: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut decoded = Vec::new();
        FrameDecoder::new(&from_hex(big_hex)[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, expected);
    }

    // 블록 사이 참조를 허용한 연결 블록 프레임을 읽는다.
    #[test]
    fn decodes_linked_blocks() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&MAGIC.to_le_bytes());
        let header = [0x40u8, 0x40u8];
        frame.extend_from_slice(&header);
        frame.push(((xxhash32(&header, 0) >> 8) & 0xFF) as u8);
        let block1 = [0x40u8, b'a', b'b', b'c', b'd'];
        frame.extend_from_slice(&(block1.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block1);
        let block2 = [0x00u8, 0x04, 0x00];
        frame.extend_from_slice(&(block2.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block2);
        frame.extend_from_slice(&0u32.to_le_bytes());
        let mut decoded = Vec::new();
        FrameDecoder::new(&frame[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"abcdabcd");
    }

    // 건너뛰기 프레임이 앞에 있어도 본 프레임을 읽는다.
    #[test]
    fn skips_skippable_frame() {
        let small = from_hex("04224d186040820f00008068656c6c6f206c7a34206672616d6500000000");
        let mut frame = Vec::new();
        frame.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        frame.extend_from_slice(&3u32.to_le_bytes());
        frame.extend_from_slice(b"xyz");
        frame.extend_from_slice(&small);
        let mut decoded = Vec::new();
        FrameDecoder::new(&frame[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"hello lz4 frame");
    }

    // 잘못된 매직과 잘린 입력은 오류로 끝나야 한다.
    #[test]
    fn rejects_garbage() {
        let mut decoded = Vec::new();
        assert!(FrameDecoder::new(&b"garbage data"[..]).read_to_end(&mut decoded).is_err());
        let small = from_hex("04224d186040820f00008068656c6c6f206c7a34206672616d6500000000");
        let mut decoded = Vec::new();
        assert!(FrameDecoder::new(&small[..10]).read_to_end(&mut decoded).is_err());
    }
}
