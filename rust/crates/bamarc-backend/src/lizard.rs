//! Lizard backend. Lizard is the modern name for the LZ5 frame format
//! (same magic `0x184D2206`); decoding/encoding is shared with the LZ5
//! backend (`crate::lz5`) via the vendored ziplib codec.

use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Options, Result};
use bamarc_router::Format;

pub struct LizardBackend;

impl ArchiveBackend for LizardBackend {
    fn id(&self) -> &'static str { "lizard" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        crate::lz5::Lz5Backend::new(Format::Lizard).create(output, inputs, options)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        crate::lz5::Lz5Backend::new(Format::Lizard).extract(archive, destination, options)
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        crate::lz5::Lz5Backend::new(Format::Lizard).list(archive, options)
    }
}
