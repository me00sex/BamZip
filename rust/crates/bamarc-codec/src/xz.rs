// XZ 컨테이너 인코더와 디코더를 자체 구현한 모듈

use std::io::{self, BufRead, BufReader, Cursor, Read, Write};

use bamarc_crypto::crc32::Hasher;

use crate::lzma::{LzmaCore, RangeDecoder};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "잘린 XZ 스트림입니다")
}

// XZ 헤더 끝의 검사 표를 만드는 CRC64 상수이다.
const CRC64_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut value = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if value & 1 != 0 {
                value = (value >> 1) ^ 0xC96C_5795_D787_0F42;
            } else {
                value >>= 1;
            }
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
};

fn crc64_xz_update(mut crc: u64, data: &[u8]) -> u64 {
    for &byte in data {
        let index = ((crc ^ byte as u64) & 0xFF) as usize;
        crc = CRC64_TABLE[index] ^ (crc >> 8);
    }
    crc
}

fn read_varint<R: Read>(reader: &mut R) -> io::Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let mut byte = [0u8; 1];
        if reader.read(&mut byte)? == 0 {
            return Err(unexpected_eof());
        }
        value |= ((byte[0] & 0x7F) as u64) << shift;
        shift += 7;
        if byte[0] & 0x80 == 0 {
            return Ok(value);
        }
        if shift >= 64 {
            return Err(invalid("XZ 변수 길이가 너무 깁니다"));
        }
    }
}

fn parse_varint(data: &[u8], pos: &mut usize) -> io::Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos).ok_or_else(unexpected_eof)?;
        *pos += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        if shift >= 64 {
            return Err(invalid("XZ 변수 길이가 너무 깁니다"));
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

// XZ 디코더 진행 상태이다.
#[derive(Clone, Copy, PartialEq)]
enum XzState {
    StreamHeader,
    BlockHeader,
    BlockData,
    BlockCheck,
    Index,
    Done,
}

// XZ 흐름을 푸는 디코더이다.
pub struct XzDecoder<R: Read> {
    reader: BufReader<R>,
    state: XzState,
    check_type: u8,
    core: Option<LzmaCore>,
    dict_ready: bool,
    block_crc32: Hasher,
    block_crc64: u64,
    block_data_bytes: u64,
    block_header_size: u64,
    blocks_done: usize,
    members_done: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    finished: bool,
}

impl<R: Read> XzDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            state: XzState::StreamHeader,
            check_type: 0,
            core: None,
            dict_ready: false,
            block_crc32: Hasher::new(),
            block_crc64: 0xFFFF_FFFF_FFFF_FFFF,
            block_data_bytes: 0,
            block_header_size: 0,
            blocks_done: 0,
            members_done: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            finished: false,
        }
    }

    fn peek_byte(&mut self) -> io::Result<Option<u8>> {
        let buf = self.reader.fill_buf()?;
        Ok(buf.first().copied())
    }

    fn read_exact_vec(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut data = vec![0u8; size];
        self.reader.read_exact(&mut data)?;
        Ok(data)
    }

    fn read_stream_header(&mut self) -> io::Result<()> {
        // 멤버 사이 패딩 0을 건너뛴다.
        loop {
            match self.peek_byte()? {
                None => {
                    if self.members_done > 0 {
                        self.finished = true;
                        return Ok(());
                    }
                    return Err(unexpected_eof());
                }
                Some(0xFD) => break,
                Some(0) => {
                    let mut byte = [0u8; 1];
                    self.reader.read_exact(&mut byte)?;
                }
                Some(_) => return Err(invalid("잘못된 XZ 스트림 시작입니다")),
            }
        }
        let mut head = [0u8; 12];
        self.reader.read_exact(&mut head)?;
        if head[0..6] != [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
            return Err(invalid("잘못된 XZ 매직입니다"));
        }
        if head[6] != 0 || head[7] & 0xF0 != 0 {
            return Err(invalid("XZ 스트림 플래그가 맞지 않습니다"));
        }
        let stored = u32::from_le_bytes(head[8..12].try_into().unwrap());
        if bamarc_crypto::crc32::crc32(&head[6..8]) != stored {
            return Err(invalid("XZ 스트림 헤더 검증에 실패했습니다"));
        }
        self.check_type = head[7] & 0x0F;
        self.blocks_done = 0;
        self.state = XzState::BlockHeader;
        Ok(())
    }

    fn read_block_header(&mut self) -> io::Result<()> {
        let first = match self.peek_byte()? {
            None => {
                if self.blocks_done == 0 {
                    return Err(unexpected_eof());
                }
                self.finished = true;
                self.state = XzState::Done;
                return Ok(());
            }
            Some(byte) => byte,
        };
        if first == 0 {
            self.state = XzState::Index;
            return Ok(());
        }
        let header_size = (first as usize + 1) * 4;
        let header = self.read_exact_vec(header_size)?;
        let stored_crc = u32::from_le_bytes(header[header_size - 4..].try_into().unwrap());
        if bamarc_crypto::crc32::crc32(&header[..header_size - 4]) != stored_crc {
            return Err(invalid("XZ 블록 헤더 검증에 실패했습니다"));
        }
        let flags = header[1];
        if flags & 0x3C != 0 {
            return Err(invalid("XZ 블록 예약 비트가 켜져 있습니다"));
        }
        let num_filters = (flags & 0x03) as usize + 1;
        let has_comp_size = flags & 0x40 != 0;
        let has_uncomp_size = flags & 0x80 != 0;
        let mut pos = 2usize;
        // 압축 크기와 해제 크기는 필터보다 먼저 온다.
        if has_comp_size {
            parse_varint(&header, &mut pos)?;
        }
        if has_uncomp_size {
            parse_varint(&header, &mut pos)?;
        }
        let mut dict_prop: u8 = 0;
        for filter_index in 0..num_filters {
            let id = parse_varint(&header, &mut pos)?;
            let props_size = parse_varint(&header, &mut pos)? as usize;
            if pos + props_size > header_size - 4 {
                return Err(invalid("XZ 필터 크기가 맞지 않습니다"));
            }
            if filter_index == 0 {
                if id != 0x21 {
                    return Err(invalid("지원하지 않는 XZ 필터입니다"));
                }
                if props_size != 1 {
                    return Err(invalid("LZMA2 속성 크기가 맞지 않습니다"));
                }
                dict_prop = header[pos];
            }
            pos += props_size;
        }
        if num_filters != 1 {
            return Err(invalid("지원하지 않는 XZ 필터 수입니다"));
        }
        if dict_prop > 40 {
            return Err(invalid("LZMA2 사전 크기가 맞지 않습니다"));
        }
        let dict_size: u64 = if dict_prop == 40 {
            u64::MAX
        } else {
            ((2 + (dict_prop & 1) as u64) << ((dict_prop / 2) as u32 + 11))
        };
        self.core = Some(LzmaCore::new(3, 0, 2, dict_size.min(u32::MAX as u64) as u32));
        self.dict_ready = false;
        self.block_crc32 = Hasher::new();
        self.block_crc64 = 0xFFFF_FFFF_FFFF_FFFF;
        self.block_header_size = header_size as u64;
        self.block_data_bytes = 0;
        self.state = XzState::BlockData;
        Ok(())
    }

    fn read_index_and_footer(&mut self) -> io::Result<()> {
        // 지표를 바이트째 읽어 검증한다.
        let mut index_bytes: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        self.reader.read_exact(&mut byte)?;
        index_bytes.push(byte[0]);
        let records = read_varint_tracked(&mut self.reader, &mut index_bytes)?;
        for _ in 0..records {
            read_varint_tracked(&mut self.reader, &mut index_bytes)?;
            read_varint_tracked(&mut self.reader, &mut index_bytes)?;
        }
        while index_bytes.len() % 4 != 0 {
            let mut pad = [0u8; 1];
            self.reader.read_exact(&mut pad)?;
            index_bytes.push(pad[0]);
        }
        let mut crc_bytes = [0u8; 4];
        self.reader.read_exact(&mut crc_bytes)?;
        let stored = u32::from_le_bytes(crc_bytes);
        if bamarc_crypto::crc32::crc32(&index_bytes) != stored {
            return Err(invalid("XZ 지표 검증에 실패했습니다"));
        }
        let mut footer = [0u8; 12];
        self.reader.read_exact(&mut footer)?;
        if footer[10..12] != *b"YZ" {
            return Err(invalid("XZ 푸터 매직이 맞지 않습니다"));
        }
        let stored_footer_crc = u32::from_le_bytes(footer[0..4].try_into().unwrap());
        if bamarc_crypto::crc32::crc32(&footer[4..10]) != stored_footer_crc {
            return Err(invalid("XZ 푸터 검증에 실패했습니다"));
        }
        self.members_done += 1;
        self.state = XzState::StreamHeader;
        Ok(())
    }

    fn decode_next_chunk(&mut self) -> io::Result<bool> {
        let core = self.core.as_mut().unwrap();
        let mut control = [0u8; 1];
        if self.reader.read(&mut control)? == 0 {
            return Err(unexpected_eof());
        }
        let control = control[0];
        self.block_data_bytes += 1;
        if control == 0 {
            self.state = XzState::BlockCheck;
            return Ok(false);
        }
        if control == 1 || control == 2 {
            if control == 1 {
                core.reset_dict();
                self.dict_ready = true;
            } else if !self.dict_ready {
                return Err(invalid("LZMA2 첫 청크에 사전 리셋이 없습니다"));
            }
            let mut size_bytes = [0u8; 2];
            self.reader.read_exact(&mut size_bytes)?;
            self.block_data_bytes += 2;
            let size = u16::from_be_bytes(size_bytes) as usize + 1;
            let mut chunk = vec![0u8; size];
            self.reader.read_exact(&mut chunk)?;
            for &byte in &chunk {
                core.push_byte(&mut self.out_buf, byte);
            }
            self.block_crc32.update(&chunk);
            self.block_crc64 = crc64_xz_update(self.block_crc64, &chunk);
            self.block_data_bytes += size as u64;
            return Ok(true);
        }
        if control < 0x80 {
            return Err(invalid("잘못된 LZMA2 제어 바이트입니다"));
        }
        let unpacked = (((control & 0x1F) as usize) << 16) + {
            let mut b = [0u8; 2];
            self.reader.read_exact(&mut b)?;
            u16::from_be_bytes(b) as usize
        } + 1;
        let mut packed_bytes = [0u8; 2];
        self.reader.read_exact(&mut packed_bytes)?;
        let packed = u16::from_be_bytes(packed_bytes) as usize + 1;
        self.block_data_bytes += 4;
        let mut props_byte: Option<u8> = None;
        if control & 0x40 != 0 {
            let mut b = [0u8; 1];
            self.reader.read_exact(&mut b)?;
            props_byte = Some(b[0]);
            self.block_data_bytes += 1;
        }
        let reset_mode = (control >> 5) & 0x03;
        if reset_mode == 3 {
            core.reset_dict();
            self.dict_ready = true;
        } else if !self.dict_ready {
            return Err(invalid("LZMA2 첫 청크에 사전 리셋이 없습니다"));
        }
        if let Some(props) = props_byte {
            let value = props as u32;
            if value > 224 {
                return Err(invalid("LZMA 속성 바이트가 맞지 않습니다"));
            }
            let lc = value % 9;
            let rest = value / 9;
            let lp = rest % 5;
            let pb = rest / 5;
            if lc + lp > 4 {
                return Err(invalid("LZMA 속성 조합이 맞지 않습니다"));
            }
            core.set_props(lc, lp, pb);
        }
        if reset_mode >= 1 || props_byte.is_some() {
            core.reset_state();
        }
        let mut packed_data = vec![0u8; packed];
        self.reader.read_exact(&mut packed_data)?;
        self.block_data_bytes += packed as u64;
        packed_data.extend_from_slice(&[0u8; 5]);
        let start = self.out_buf.len();
        let target = core.total_pos() + unpacked as u64;
        let mut rd = RangeDecoder::with_eof_zero(Cursor::new(packed_data));
        rd.init()?;
        core.decode_segment(&mut rd, &mut self.out_buf, target, usize::MAX)?;
        let produced = &self.out_buf[start..];
        self.block_crc32.update(produced);
        self.block_crc64 = crc64_xz_update(self.block_crc64, produced);
        Ok(self.out_buf.len() > start)
    }

    fn read_block_check(&mut self) -> io::Result<()> {
        let total = self.block_header_size + self.block_data_bytes;
        let pad = ((4 - (total % 4)) % 4) as usize;
        if pad > 0 {
            let mut zeros = vec![0u8; pad];
            self.reader.read_exact(&mut zeros)?;
        }
        let check_size = match self.check_type {
            0 => 0,
            1 => 4,
            4 => 8,
            10 => 32,
            _ => return Err(invalid("지원하지 않는 XZ 검사 종류입니다")),
        };
        if check_size > 0 {
            let check = self.read_exact_vec(check_size)?;
            match self.check_type {
                1 => {
                    let stored = u32::from_le_bytes(check[0..4].try_into().unwrap());
                    if self.block_crc32.clone().finalize() != stored {
                        return Err(invalid("XZ 블록 검증에 실패했습니다"));
                    }
                }
                4 => {
                    let stored = u64::from_le_bytes(check[0..8].try_into().unwrap());
                    if (self.block_crc64 ^ 0xFFFF_FFFF_FFFF_FFFF) != stored {
                        return Err(invalid("XZ 블록 검증에 실패했습니다"));
                    }
                }
                _ => {}
            }
        }
        self.blocks_done += 1;
        self.state = XzState::BlockHeader;
        Ok(())
    }

    fn refill(&mut self) -> io::Result<bool> {
        loop {
            if self.finished {
                return Ok(false);
            }
            match self.state {
                XzState::StreamHeader => {
                    // 깨끗한 종료는 멤버를 하나라도 읽은 뒤에만 허용한다.
                    match self.peek_byte()? {
                        None => {
                            if self.members_done > 0 {
                                self.finished = true;
                                return Ok(false);
                            }
                            return Err(unexpected_eof());
                        }
                        Some(_) => self.read_stream_header()?,
                    }
                }
                XzState::BlockHeader => self.read_block_header()?,
                XzState::BlockData => {
                    if self.decode_next_chunk()? {
                        return Ok(true);
                    }
                }
                XzState::BlockCheck => self.read_block_check()?,
                XzState::Index => {
                    self.read_index_and_footer()?;
                }
                XzState::Done => return Ok(false),
            }
            if self.finished {
                return Ok(false);
            }
        }
    }
}

fn read_varint_tracked<R: Read>(reader: &mut R, track: &mut Vec<u8>) -> io::Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let mut byte = [0u8; 1];
        if reader.read(&mut byte)? == 0 {
            return Err(unexpected_eof());
        }
        track.push(byte[0]);
        value |= ((byte[0] & 0x7F) as u64) << shift;
        shift += 7;
        if byte[0] & 0x80 == 0 {
            return Ok(value);
        }
        if shift >= 64 {
            return Err(invalid("XZ 변수 길이가 너무 깁니다"));
        }
    }
}

impl<R: Read> Read for XzDecoder<R> {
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

// 다중 멤버 이름으로도 쓸 수 있게 같은 타입을 제공한다.
pub type MultiXzDecoder<R> = XzDecoder<R>;

// XZ 흐름을 쓰는 인코더이다.
// LZMA2 압축 없는 청크만으로 블록을 만든다.
pub struct XzEncoder<W: Write> {
    writer: Option<W>,
    pending: Vec<u8>,
    crc: Hasher,
    total_uncompressed: u64,
    block_data_bytes: u64,
    first_chunk: bool,
    started: bool,
    finished: bool,
}

impl<W: Write> XzEncoder<W> {
    pub fn new(writer: W, _level: u32) -> Self {
        Self {
            writer: Some(writer),
            pending: Vec::new(),
            crc: Hasher::new(),
            total_uncompressed: 0,
            block_data_bytes: 0,
            first_chunk: true,
            started: false,
            finished: false,
        }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if self.started {
            return Ok(());
        }
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])?;
        writer.write_all(&[0x00, 0x01])?;
        writer.write_all(&bamarc_crypto::crc32::crc32(&[0x00, 0x01]).to_le_bytes())?;
        // 블록 헤더 열두 바이트이다.
        let mut header = vec![2u8, 0x00, 0x21, 0x01, 18, 0, 0, 0];
        let crc = bamarc_crypto::crc32::crc32(&header);
        header.extend_from_slice(&crc.to_le_bytes());
        writer.write_all(&header)?;
        self.block_data_bytes = 12;
        self.started = true;
        Ok(())
    }

    fn emit_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let control: u8 = if self.first_chunk { 0x01 } else { 0x02 };
        self.first_chunk = false;
        let size_field = (data.len() - 1) as u16;
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&[control])?;
        writer.write_all(&size_field.to_be_bytes())?;
        writer.write_all(data)?;
        self.crc.update(data);
        self.total_uncompressed += data.len() as u64;
        self.block_data_bytes += 3 + data.len() as u64;
        Ok(())
    }

    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        if !self.pending.is_empty() {
            let take = std::mem::take(&mut self.pending);
            self.emit_chunk(&take)?;
        }
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&[0x00])?;
        self.block_data_bytes += 1;
        let pad = ((4 - (self.block_data_bytes % 4)) % 4) as usize;
        if pad > 0 {
            writer.write_all(&vec![0u8; pad])?;
        }
        writer.write_all(&self.crc.clone().finalize().to_le_bytes())?;
        let unpadded = self.block_data_bytes + 4;
        // 지표이다.
        let mut index: Vec<u8> = vec![0x00];
        write_varint(&mut index, 1);
        write_varint(&mut index, unpadded);
        write_varint(&mut index, self.total_uncompressed);
        while index.len() % 4 != 0 {
            index.push(0);
        }
        let index_crc = bamarc_crypto::crc32::crc32(&index);
        writer.write_all(&index)?;
        writer.write_all(&index_crc.to_le_bytes())?;
        let index_total = (index.len() + 4) as u32;
        let backward = index_total / 4 - 1;
        let mut footer_prefix: Vec<u8> = Vec::new();
        footer_prefix.extend_from_slice(&backward.to_le_bytes());
        footer_prefix.extend_from_slice(&[0x00, 0x01]);
        let footer_crc = bamarc_crypto::crc32::crc32(&footer_prefix);
        writer.write_all(&footer_crc.to_le_bytes())?;
        writer.write_all(&footer_prefix)?;
        writer.write_all(b"YZ")?;
        writer.flush()
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for XzEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for XzEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.pending.extend_from_slice(buf);
        while self.pending.len() >= 65536 {
            let chunk: Vec<u8> = self.pending.drain(..65536).collect();
            self.emit_chunk(&chunk)?;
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
        let text = include_str!("../tests/fixtures/xz_refs.txt");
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
            ("crc32check", b"hello xz stream".to_vec()),
            ("sha256check", b"hello xz stream".to_vec()),
            ("nocheck", b"hello xz stream".to_vec()),
        ];
        for (name, expected) in cases {
            let mut decoded = Vec::new();
            XzDecoder::new(&reference(name)[..]).read_to_end(&mut decoded).unwrap();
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
            (0..200_000u32).map(|i| (i % 251) as u8).collect(),
        ] {
            let mut encoded = Vec::new();
            {
                let mut encoder = XzEncoder::new(&mut encoded, 6);
                encoder.write_all(&data).unwrap();
                encoder.finish().unwrap();
            }
            let mut decoded = Vec::new();
            XzDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, data);
        }
    }
}
