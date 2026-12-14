// zlib 래퍼 인코더와 디코더를 자체 구현한 모듈

use std::io::{self, BufReader, Read, Write};

use crate::deflate::{DeflateDecoder, DeflateEncoder};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

// 누적하며 계산하는 Adler32이다.
#[derive(Clone)]
struct Adler32 {
    first: u32,
    second: u32,
}

impl Adler32 {
    fn new() -> Self {
        Self { first: 1, second: 0 }
    }

    fn update(&mut self, data: &[u8]) {
        const MOD: u32 = 65521;
        // 오버플로를 막기 위해 짧은 구간으로 나눠 나머지를 취한다.
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                self.first += byte as u32;
                self.second += self.first;
            }
            self.first %= MOD;
            self.second %= MOD;
        }
    }

    fn finalize(&self) -> u32 {
        (self.second << 16) | self.first
    }
}

// zlib 흐름을 쓰는 인코더이다.
pub struct ZlibEncoder<W: Write> {
    writer: Option<W>,
    deflater: Option<DeflateEncoder<W>>,
    adler: Adler32,
    level: u32,
    finished: bool,
}

impl<W: Write> ZlibEncoder<W> {
    // 수준 값은 자체 Deflate 인코더에서 무시하고 호환을 위해 받는다.
    pub fn new(writer: W, level: u32) -> Self {
        Self { writer: Some(writer), deflater: None, adler: Adler32::new(), level, finished: false }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if self.deflater.is_some() {
            return Ok(());
        }
        let mut writer = self.writer.take().unwrap();
        // 압축 메서드 8과 기본 창을 선언하는 두 바이트이다.
        writer.write_all(&[0x78, 0x9C])?;
        self.deflater = Some(DeflateEncoder::new(writer, self.level));
        Ok(())
    }

    // Deflate를 끝내고 Adler32 꼬리말을 큰 순서로 이어 쓴다.
    fn try_finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.ensure_started()?;
        let deflater = self.deflater.take().unwrap();
        let mut writer = deflater.finish()?;
        writer.write_all(&self.adler.finalize().to_be_bytes())?;
        writer.flush()?;
        self.writer = Some(writer);
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.try_finish()?;
        Ok(self.writer.take().unwrap())
    }
}

impl<W: Write> Drop for ZlibEncoder<W> {
    fn drop(&mut self) {
        let _ = self.try_finish();
    }
}

impl<W: Write> Write for ZlibEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_started()?;
        self.adler.update(buf);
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
enum ZlibState {
    // 두 바이트 헤더를 읽을 차례이다.
    Header,
    // 본문을 Deflate로 풀고 있다.
    Inflating,
    // 꼬리말까지 끝났다.
    Done,
}

// zlib 흐름을 푸는 디코더이다.
pub struct ZlibDecoder<R: Read> {
    state: ZlibState,
    source: Option<BufReader<R>>,
    inflate: Option<DeflateDecoder<BufReader<R>>>,
    pending: Vec<u8>,
    adler: Adler32,
}

impl<R: Read> ZlibDecoder<R> {
    // 아직 헤더를 읽지 않은 디코더를 만든다.
    pub fn new(reader: R) -> Self {
        Self {
            state: ZlibState::Header,
            source: Some(BufReader::new(reader)),
            inflate: None,
            pending: Vec::new(),
            adler: Adler32::new(),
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
}

impl<R: Read> Read for ZlibDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                ZlibState::Done => return Ok(0),
                ZlibState::Header => {
                    let mut header = [0u8; 2];
                    self.read_exact_pending(&mut header)?;
                    let combined = ((header[0] as u32) << 8) | header[1] as u32;
                    if header[0] & 0x0F != 8 || combined % 31 != 0 {
                        return Err(invalid("잘못된 zlib 헤더입니다"));
                    }
                    if header[1] & 0x20 != 0 {
                        return Err(invalid("zlib 사전은 지원하지 않습니다"));
                    }
                    let source = self.source.take().unwrap();
                    self.inflate = Some(DeflateDecoder::new(source));
                    self.state = ZlibState::Inflating;
                }
                ZlibState::Inflating => {
                    let count = self.inflate.as_mut().unwrap().read(buf)?;
                    if count > 0 {
                        let data = buf[..count].to_vec();
                        self.adler.update(&data);
                        return Ok(count);
                    }
                    let inflate = self.inflate.take().unwrap();
                    let (source, leftover) = inflate.into_inner();
                    self.source = Some(source);
                    self.pending = leftover;
                    let mut trailer = [0u8; 4];
                    self.read_exact_pending(&mut trailer)?;
                    let expected = u32::from_be_bytes(trailer);
                    if self.adler.finalize() != expected {
                        return Err(invalid("zlib 꼬리말 검증에 실패했습니다"));
                    }
                    self.state = ZlibState::Done;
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

    // 다른 인코더가 만든 자료를 풀고 자체 왕복을 본다.
    #[test]
    fn reference_and_round_trip() {
        let text = include_str!("../tests/fixtures/deflate_refs.txt");
        let line = text.lines().find(|l| l.starts_with("zlib_small=")).unwrap();
        let reference = from_hex(&line["zlib_small=".len()..]);
        let mut decoded = Vec::new();
        ZlibDecoder::new(&reference[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"hello deflate stream");

        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let mut encoded = Vec::new();
        {
            let mut encoder = ZlibEncoder::new(&mut encoded, 6);
            encoder.write_all(&data).unwrap();
            encoder.finish().unwrap();
        }
        let mut decoded = Vec::new();
        ZlibDecoder::new(&encoded[..]).read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, data);
    }
}
