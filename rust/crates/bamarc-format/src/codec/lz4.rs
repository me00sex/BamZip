// LZ4 블록과 프레임 코덱 래퍼

use std::io::{Cursor, Read, Write};

use crate::codec::lz4_frame::{compress_prepend_size, decompress_size_prepended, FrameDecoder};
use crate::codec::BufferedCodecWriter;
use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::Result;

pub struct Lz4Codec;

impl Codec for Lz4Codec {
    fn name(&self) -> &'static str {
        "lz4"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Lz4
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        _level: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(BufferedCodecWriter::new(w, |input| {
            Ok(compress_prepend_size(input))
        })))
    }

    fn decompress<'a, R: Read + 'a>(&self, mut r: R) -> Result<Box<dyn Read + 'a>> {
        let mut all = Vec::new();
        r.read_to_end(&mut all)?;
        // 프레임 매직이면 프레임으로 풀고 아니면 크기 접두사 블록으로 푼다.
        let dec = if all.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
            let mut out = Vec::new();
            FrameDecoder::new(Cursor::new(&all[..])).read_to_end(&mut out)?;
            out
        } else {
            decompress_size_prepended(&all)
                .map_err(|e| crate::error::Error::codec("lz4", e))?
        };
        Ok(Box::new(std::io::Cursor::new(dec)))
    }
}
