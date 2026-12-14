// Img 형식 백엔드 (자체 포맷 엔진 어댑터)

use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Options, Result};

use crate::common;

/// ImgBackend이다.
pub struct ImgBackend;

impl ArchiveBackend for ImgBackend {
    fn id(&self) -> &'static str {
        "img"
    }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        common::ziplib_create(ziplib::Format::Img, output, inputs, options)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        common::ziplib_extract(archive, destination, options)
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        common::ziplib_list(archive, options)
    }
}
