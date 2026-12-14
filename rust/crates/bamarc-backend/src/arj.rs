//! ARJ backend.  Reading and writing use the vendored ziplib engine;
//! compressed methods that it cannot decode fall back to `unarc-rs`.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{enforce_limits, ensure_parent, entry_path, safe_join};

pub struct ArjBackend;

fn open(archive: &Path, options: &Options) -> Result<unarc_rs::arj::arj_archive::ArjArchive<File>> {
    let mut arj = unarc_rs::arj::arj_archive::ArjArchive::new(File::open(archive)?)
        .map_err(|e| Error::InvalidArchive(format!("arj: {e}")))?;
    if let Some(pw) = &options.password {
        arj.set_password(&pw.as_str());
    }
    Ok(arj)
}

impl ArchiveBackend for ArjBackend {
    fn id(&self) -> &'static str { "arj" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        crate::common::ziplib_create(ziplib::Format::Arj, output, inputs, options)
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        match crate::common::ziplib_extract(archive, destination, options) {
            Ok(v) => Ok(v),
            Err(e1) => match extract_unarc(archive, destination, options) {
                Ok(v) => Ok(v),
                Err(_) => Err(e1),
            },
        }
    }

    fn list(&self, archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        match crate::common::ziplib_list(archive, options) {
            Ok(v) => Ok(v),
            Err(e1) => match list_unarc(archive, options) {
                Ok(v) => Ok(v),
                Err(_) => Err(e1),
            },
        }
    }
}

fn extract_unarc(archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        std::fs::create_dir_all(destination)?;
        let mut arj = open(archive, options)?;
        let mut total = 0u64;
        let mut result = Vec::new();
        while let Some(header) = arj.get_next_entry().map_err(|e| Error::Backend(format!("arj: {e}")))? {
            options.check_cancel()?;
            let relative = entry_path(&header.name)?;
            let is_dir = header.original_size == 0 && header.name.ends_with(['/', '\\']);
            let entry = Entry {
                path: relative.clone(), size: header.original_size as u64,
                compressed_size: header.compressed_size as u64, is_dir,
                crc32: Some(header.original_crc32), encrypted: header.is_garbled(),
            };
            enforce_limits(&entry, &mut total, options)?;
            if options.limits.max_entries > 0 && result.len() >= options.limits.max_entries {
                return Err(Error::LimitExceeded("too many entries".into()));
            }
            result.push(entry);
            if is_dir {
                let target = safe_join(destination, &relative)?;
                std::fs::create_dir_all(&target)?;
                let _ = arj.skip(&header);
                continue;
            }
            let data = arj.read(&header).map_err(|e| Error::Backend(format!("arj: {e}")))?;
            if data.len() as u64 > options.limits.max_uncompressed {
                return Err(Error::LimitExceeded("entry exceeds size limit".into()));
            }
            let target = safe_join(destination, &relative)?;
            ensure_parent(&target)?;
            std::fs::File::create(&target)?.write_all(&data)?;
        }
        Ok(result)
    }

fn list_unarc(archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let mut arj = open(archive, options)?;
        let mut result = Vec::new();
        while let Some(header) = arj.get_next_entry().map_err(|e| Error::Backend(format!("arj: {e}")))? {
            options.check_cancel()?;
            result.push(Entry {
                path: entry_path(&header.name)?, size: header.original_size as u64,
                compressed_size: header.compressed_size as u64,
                is_dir: header.original_size == 0 && header.name.ends_with(['/', '\\']),
                crc32: Some(header.original_crc32), encrypted: header.is_garbled(),
            });
            let _ = arj.skip(&header);
        }
        Ok(result)
    }
