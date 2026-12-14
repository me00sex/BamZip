//! `store` codec — no compression, just byte copy.

use std::io::{Read, Write};

use crate::codec::{Codec, CompressionLevel, CompressionMethod};
use crate::error::Result;

pub struct CopyCodec;

impl Codec for CopyCodec {
    fn name(&self) -> &'static str {
        "store"
    }
    fn method(&self) -> CompressionMethod {
        CompressionMethod::Store
    }

    fn compress<'a, W: Write + 'a>(
        &self,
        w: W,
        _: CompressionLevel,
    ) -> Result<Box<dyn Write + 'a>> {
        Ok(Box::new(w))
    }

    fn decompress<'a, R: Read + 'a>(&self, r: R) -> Result<Box<dyn Read + 'a>> {
        Ok(Box::new(r))
    }
}
