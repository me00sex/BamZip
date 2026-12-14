//! Archive entry abstraction.

use std::io::{Read, Seek};

use crate::error::{Error, Result};
use crate::metadata::EntryMetadata;

/// Entry kind inside an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    HardLink,
    BlockDevice,
    CharDevice,
    Fifo,
    Other,
}

/// A single entry inside an archive.
pub struct Entry<'a> {
    meta: EntryMetadata,
    /// Reader for the entry data (if reading).
    reader: Option<Box<dyn Read + Send + 'a>>,
    /// Underlying reader used by `Seek` (only for formats that allow it).
    seeker: Option<Box<dyn Seek + Send + 'a>>,
    /// Has this entry been read completely?
    consumed: bool,
}

impl<'a> std::fmt::Debug for Entry<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("meta", &self.meta)
            .field("has_reader", &self.reader.is_some())
            .field("has_seeker", &self.seeker.is_some())
            .field("consumed", &self.consumed)
            .finish()
    }
}

impl<'a> Entry<'a> {
    pub fn new(meta: EntryMetadata) -> Self {
        Self {
            meta,
            reader: None,
            seeker: None,
            consumed: false,
        }
    }

    pub fn with_reader(mut self, reader: Box<dyn Read + Send + 'a>) -> Self {
        self.reader = Some(reader);
        self
    }

    pub fn with_seeker(mut self, seeker: Box<dyn Seek + Send + 'a>) -> Self {
        self.seeker = Some(seeker);
        self
    }

    pub fn metadata(&self) -> &EntryMetadata {
        &self.meta
    }

    pub fn into_metadata(self) -> EntryMetadata {
        self.meta
    }

    pub fn reader(&mut self) -> &mut dyn Read {
        self.reader.as_mut().expect("entry has no reader attached")
    }

    pub fn into_reader(self) -> Box<dyn Read + Send + 'a> {
        self.reader.expect("entry has no reader attached")
    }

    pub fn name(&self) -> &str {
        &self.meta.name
    }

    pub fn size(&self) -> u64 {
        self.meta.size
    }

    /// Read the entire entry into a byte vector.
    pub fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.meta.size.min(64 * 1024) as usize);
        let r = self
            .reader
            .as_mut()
            .ok_or(Error::InvalidState("entry has no reader attached"))?;
        if self.meta.size > 0 {
            r.by_ref().take(self.meta.size + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > self.meta.size {
                return Err(Error::corrupted("entry exceeds declared size"));
            }
        } else {
            r.read_to_end(&mut buf)?;
        }
        self.consumed = true;
        Ok(buf)
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed
    }
}
