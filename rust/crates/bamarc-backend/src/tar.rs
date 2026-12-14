//! TAR 백엔드이다. 자체 포맷 엔진 어댑터로 만든다.

use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Options, Result};
use bamarc_router::Format;

pub struct TarBackend {
    format: Format,
}

impl TarBackend {
    pub fn new(format: Format) -> Self { Self { format } }

    // ziplib 형식으로 바꾼다.
    fn ziplib_format(&self) -> ziplib::Format {
        match self.format {
            Format::TarBzip2 => ziplib::Format::TarBz2,
            Format::TarXz => ziplib::Format::TarXz,
            Format::TarZstd => ziplib::Format::TarZstd,
            _ => ziplib::Format::Tar,
        }
    }
}

impl ArchiveBackend for TarBackend {
    fn id(&self) -> &'static str { "tar" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        crate::common::ziplib_create(self.ziplib_format(), output, inputs, options)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        crate::common::ziplib_extract(archive, destination, options)
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        crate::common::ziplib_list(archive, options)
    }
}
