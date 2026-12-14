// GZip 래퍼 인코더와 다중 멤버 디코더를 자체 구현한 모듈

use std::io::{self, BufReader, Read, Write};

use bamarc_crypto::crc32::{crc32 as crc32_of, Hasher};

use crate::deflate::{DeflateDecoder, DeflateEncoder};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

// GZip 헤더 열 바이트이다.
// 압축 메서드 8과 플래그 없음과 수정 시각 0과 운영체제 미상을 선언한다.
const HEADER: [u8; 10] = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];

// GZip 스트림을 쓰는 인코더이다.
// 원본 Deflate 흐름 앞뒤에 GZip 헤더와 꼬리말을 붙인다.
pub struct GzEncoder<W: Write> {
    writer: Option<W>,
    deflater: Option<DeflateEncoder<W>>,
    crc: Hasher,
    total: u32,
    level: u32,
    finished: bool,
}

impl<W: Write> GzEncoder<W> {
    // 수준 값은 자체 Deflate 인코더에서 무시하고 호환을 위해 받는다.
    pub fn new(writer: W, level: u32) -> Self {
        Self { writer: Some(writer), deflater: None, crc: Hasher::new(), total: 0, level, finished: false }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if self.deflater.is_some() {
            return Ok(());
        }
        let mut writer = self.writer.take().unwrap();
        writer.write_all(&HEADER)?;
        self.deflater = Some(DeflateEncoder::new(writer, self.level));
        Ok(())
    }

    // Deflate를 끝내고 꼬리말의 CRC32와 크기을 이어 쓴 뒤 원래 쓰기 대상을 돌려준다.
    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        let deflater = self.deflater.take().unwrap();
        let mut writer = deflater.finish()?;
        writer.write_all(&self.crc.clone().finalize().to_le_bytes())?;
        writer.write_all(&self.total.to_le_bytes())?;
        writer.flush()?;
        self.writer = Some(writer);
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for GzEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for GzEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.crc.update(buf);
        self.total = self.total.wrapping_add(buf.len() as u32);
        self.deflater.as_mut().unwrap().write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.deflater.as_mut() {
            Some(deflater) => deflater.flush(),
            None => Ok(()),
        }
    }
}

// 디코더 진행 상태이다.
enum GzState {
    // 다음 멤버 헤더를 읽을 차례이다.
    Header,
    // 멤버 하나를 Deflate로 풀고 있다.
    Inflating,
    // 더 읽을 멤버가 없다.
    Done,
}

// 이어 붙은 여러 GZip 멤버를 순서대로 푸는 디코더이다.
pub struct GzDecoder<R: Read> {
    state: GzState,
    source: Option<BufReader<R>>,
    inflate: Option<DeflateDecoder<BufReader<R>>>,
    // Deflate 비트 흐름 뒤에 남은 꼬리말 바이트이다.
    pending: Vec<u8>,
    crc: Hasher,
    total: u32,
}

// 단일 멤버만 읽는 이름으로도 쓸 수 있게 같은 타입을 제공한다.
pub type MultiGzDecoder<R> = GzDecoder<R>;

impl<R: Read> GzDecoder<R> {
    // 아직 아무 멤버도 읽지 않은 디코더를 만든다.
    pub fn new(reader: R) -> Self {
        Self {
            state: GzState::Header,
            source: Some(BufReader::new(reader)),
            inflate: None,
            pending: Vec::new(),
            crc: Hasher::new(),
            total: 0,
        }
    }

    // 남은 바이트와 원래 리더에서 정확히 개수만큼 읽는다.
    fn read_exact_pending(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0usize;
        if !self.pending.is_empty() {
            let take = self.pending.len().min(out.len());
            out[..take].copy_from_slice(&self.pending[..take]);
            self.pending.drain(..take);
            filled = take;
        }
        if filled < out.len() {
            self.source.as_mut().unwrap().read_exact(&mut out[filled..])?;
        }
        Ok(())
    }

    fn skip_bytes(&mut self, mut count: usize) -> io::Result<()> {
        let mut sink = [0u8; 4096];
        while count > 0 {
            let step = count.min(sink.len());
            self.read_exact_pending(&mut sink[..step])?;
            count -= step;
        }
        Ok(())
    }

    fn skip_zero_terminated(&mut self) -> io::Result<()> {
        let mut byte = [0u8; 1];
        loop {
            self.read_exact_pending(&mut byte)?;
            if byte[0] == 0 {
                return Ok(());
            }
        }
    }

    // 멤버 헤더를 읽고 Deflate 디코더를 준비한다.
    // 경계에서 깨끗이 끝나면 거짓을 돌려준다.
    fn read_header(&mut self) -> io::Result<bool> {
        let source = self.source.as_mut().unwrap();
        let mut first = [0u8; 1];
        let got = if self.pending.is_empty() {
            source.read(&mut first)?
        } else {
            first[0] = self.pending.remove(0);
            1
        };
        if got == 0 {
            return Ok(false);
        }
        let mut header = [0u8; 10];
        header[0] = first[0];
        self.read_exact_pending(&mut header[1..])?;
        if header[0] != 0x1F || header[1] != 0x8B || header[2] != 8 {
            return Err(invalid("잘못된 GZip 헤더입니다"));
        }
        let flags = header[3];
        if flags & 0xE0 != 0 {
            return Err(invalid("GZip 예약 플래그가 켜져 있습니다"));
        }
        if flags & 0x04 != 0 {
            let mut size = [0u8; 2];
            self.read_exact_pending(&mut size)?;
            let extra_len = u16::from_le_bytes(size) as usize;
            self.skip_bytes(extra_len)?;
        }
        if flags & 0x08 != 0 {
            self.skip_zero_terminated()?;
        }
        if flags & 0x10 != 0 {
            self.skip_zero_terminated()?;
        }
        if flags & 0x02 != 0 {
            let mut crc_head = [0u8; 2];
            self.read_exact_pending(&mut crc_head)?;
        }
        self.crc = Hasher::new();
        self.total = 0;
        let source = self.source.take().unwrap();
        self.inflate = Some(DeflateDecoder::new(source));
        Ok(true)
    }
}

impl<R: Read> Read for GzDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                GzState::Done => return Ok(0),
                GzState::Header => {
                    if !self.read_header()? {
                        self.state = GzState::Done;
                        return Ok(0);
                    }
                    self.state = GzState::Inflating;
                }
                GzState::Inflating => {
                    let count = self.inflate.as_mut().unwrap().read(buf)?;
                    if count > 0 {
                        self.crc.update(&buf[..count]);
                        self.total = self.total.wrapping_add(count as u32);
                        return Ok(count);
                    }
                    let inflate = self.inflate.take().unwrap();
                    let (source, leftover) = inflate.into_inner();
                    self.source = Some(source);
                    self.pending = leftover;
                    let mut trailer = [0u8; 8];
                    self.read_exact_pending(&mut trailer)?;
                    let expected_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
                    let expected_size = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
                    let actual_crc = std::mem::replace(&mut self.crc, Hasher::new()).finalize();
                    let actual_size = std::mem::take(&mut self.total);
                    if actual_crc != expected_crc || actual_size != expected_size {
                        return Err(invalid("GZip 꼬리말 검증에 실패했습니다"));
                    }
                    self.state = GzState::Header;
                }
            }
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
        let text = include_str!("../tests/fixtures/deflate_refs.txt");
        for line in text.lines() {
            if let Some(hex) = line.strip_prefix("gzip_") {
                if let Some((key, value)) = hex.split_once('=') {
                    if key == name {
                        return from_hex(value);
                    }
                }
            }
        }
        panic!("참조 자료가 없습니다: {name}");
    }

    // 다른 인코더가 만든 단일 멤버와 다중 멤버를 푼다.
    #[test]
    fn decodes_reference_members() {
        let mut decoded = Vec::new();
        GzDecoder::new(&reference("small")[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"hello deflate stream");
        let mut decoded = Vec::new();
        MultiGzDecoder::new(&reference("multi")[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"first part second part");
    }

    // 자체 인코더와 디코더의 왕복과 꼬리말 값을 본다.
    #[test]
    fn round_trip_and_trailer() {
        let data = b"hello deflate stream";
        let mut encoded = Vec::new();
        {
            let mut encoder = GzEncoder::new(&mut encoded, 6);
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap();
        }
        assert_eq!(&encoded[0..3], &[0x1F, 0x8B, 8]);
        let crc = crc32_of(data);
        assert_eq!(&encoded[encoded.len() - 8..encoded.len() - 4], &crc.to_le_bytes()[..]);
        assert_eq!(&encoded[encoded.len() - 4..], &(data.len() as u32).to_le_bytes()[..]);
        let mut decoded = Vec::new();
        GzDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, data);
    }

    // 꼬리말 CRC가 틀리면 오류가 나야 한다.
    #[test]
    fn rejects_bad_trailer() {
        let mut encoded = reference("small");
        let last = encoded.len() - 5;
        encoded[last] ^= 0xFF;
        let mut decoded = Vec::new();
        assert!(GzDecoder::new(&encoded[..]).read_to_end(&mut decoded).is_err());
    }
}
