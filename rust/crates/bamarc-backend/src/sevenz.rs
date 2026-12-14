//! 7z backend.  Reading and writing use the vendored ziplib engine; the
//! `sevenz-rust2` crate remains only as a read fallback for coders ziplib
//! does not support yet.

use std::fs::File;
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::entry_path;

pub struct SevenZBackend;

fn map_err(e: sevenz_rust2::Error) -> Error {
    let msg = e.to_string().to_lowercase();
    if msg.contains("password") {
        Error::Password
    } else {
        Error::Backend(format!("7z: {e}"))
    }
}

impl SevenZBackend {
    fn extract_crate(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        std::fs::create_dir_all(destination)?;
        let result = if let Some(password) = &options.password {
            sevenz_rust2::decompress_file_with_password(
                archive, destination, sevenz_rust2::Password::from(password.as_str().as_ref()),
            )
        } else {
            sevenz_rust2::decompress_file(archive, destination)
        };
        result.map_err(map_err)?;
        self.list_crate(archive, options)
    }

    fn list_crate(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        let file = File::open(archive)?;
        let password = options.password.as_ref()
            .map(|p| sevenz_rust2::Password::from(p.as_str().as_ref()))
            .unwrap_or_else(sevenz_rust2::Password::empty);
        let reader = sevenz_rust2::ArchiveReader::new(file, password).map_err(map_err)?;
        let mut result = Vec::new();
        for entry in &reader.archive().files {
            result.push(Entry {
                path: entry_path(&entry.name)?,
                size: entry.size(),
                compressed_size: 0,
                is_dir: entry.is_directory,
                crc32: None,
                encrypted: reader.archive().is_file_encrypted(result.len()),
            });
        }
        Ok(result)
    }
}

impl ArchiveBackend for SevenZBackend {
    fn id(&self) -> &'static str { "sevenz" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        crate::common::ziplib_create(ziplib::Format::SevenZ, output, inputs, options)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        match crate::common::ziplib_extract(archive, destination, options) {
            Ok(v) => Ok(v),
            Err(e1) => match self.extract_crate(archive, destination, options) {
                Ok(v) => Ok(v),
                Err(_) => Err(e1),
            },
        }
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        match crate::common::ziplib_list(archive, options) {
            Ok(v) => Ok(v),
            Err(e1) => match self.list_crate(archive, options) {
                Ok(v) => Ok(v),
                Err(_) => Err(e1),
            },
        }
    }
}
