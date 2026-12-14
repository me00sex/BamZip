//! RAR backend.  RAR5 reading and writing use the vendored ziplib engine;
//! RAR4 and encrypted archives fall back to `unarc-rs`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{enforce_limits, ensure_parent, entry_path, safe_join};

pub struct RarBackend;

fn map_rar_err(e: unarc_rs::error::ArchiveError) -> Error {
    use unarc_rs::error::ArchiveError as E;
    match e {
        E::PasswordRequired { .. } | E::EncryptionRequired { .. } | E::InvalidPassword { .. } => Error::Password,
        other => Error::Backend(format!("rar: {other}")),
    }
}

/// Opens sibling split volumes (`name.part1.rar`, `name.001`, `name.r00`, ...)
/// next to the first volume for multi-volume RAR sets.
struct SiblingVolumes {
    first: PathBuf,
}

impl SiblingVolumes {
    fn base_stem(&self) -> String {
        let name = self.first.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let stem = self.first.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
        for marker in [".part", ".vol"] {
            if let Some(pos) = stem.to_lowercase().find(marker) {
                let rest = &stem[pos + marker.len()..];
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    return stem[..pos].to_string();
                }
            }
        }
        stem.to_string()
    }

    fn candidate(&self, volume: u32) -> Option<PathBuf> {
        if volume == 0 {
            return Some(self.first.clone());
        }
        let parent = self.first.parent().unwrap_or_else(|| Path::new("."));
        let base = self.base_stem();
        let ext = self.first.extension().and_then(|s| s.to_str()).unwrap_or("rar");
        let ext_lower = ext.to_ascii_lowercase();
        let numeric_ext = ext_lower.len() >= 2
            && ext_lower.chars().all(|c| c.is_ascii_digit());
        let names = [
            format!("{base}.part{}.{}", volume + 1, ext),
            format!("{base}.part{:02}.{}", volume + 1, ext),
            format!("{base}.part{:03}.{}", volume + 1, ext),
            format!("{base}.vol{}.{}", volume + 1, ext),
            format!("{base}.vol{:02}.{}", volume + 1, ext),
            format!("{base}.{:03}", volume + 1),
            format!("{base}.{:02}", volume + 1),
            format!("{base}.r{:02}", volume - 1),
        ];
        let _ = numeric_ext;
        for name in names {
            let path = parent.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
        None
    }
}

impl unarc_rs::unified::VolumeProvider for SiblingVolumes {
    fn open_volume(&self, volume_number: u32) -> Option<Box<dyn Read + Send>> {
        let path = self.candidate(volume_number)?;
        std::fs::File::open(path).ok().map(|f| Box::new(f) as Box<dyn Read + Send>)
    }
}

fn open(archive: &Path, options: &Options) -> Result<unarc_rs::rar::rar_archive::RarArchive<std::fs::File>> {
    let mut rar = unarc_rs::rar::rar_archive::RarArchive::from_path(archive)
        .map_err(map_rar_err)?;
    rar.set_volume_provider(Arc::new(SiblingVolumes { first: archive.to_path_buf() }));
    if let Some(pw) = &options.password {
        rar.set_password(pw.as_str().into_owned());
    }
    Ok(rar)
}

impl ArchiveBackend for RarBackend {
    fn id(&self) -> &'static str { "rar" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        crate::common::ziplib_create(ziplib::Format::Rar, output, inputs, options)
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
        let mut rar = open(archive, options)?;
        let mut total = 0u64;
        let mut result = Vec::new();
        while let Some(header) = rar.get_next_entry().map_err(map_rar_err)? {
            options.check_cancel()?;
            let relative = entry_path(&header.name)?;
            let entry = Entry {
                path: relative.clone(), size: header.original_size,
                compressed_size: header.compressed_size, is_dir: header.is_directory,
                crc32: Some(header.crc32), encrypted: header.is_encrypted,
            };
            enforce_limits(&entry, &mut total, options)?;
            if options.limits.max_entries > 0 && result.len() >= options.limits.max_entries {
                return Err(Error::LimitExceeded("too many entries".into()));
            }
            result.push(entry);
            let target = safe_join(destination, &relative)?;
            if header.is_directory {
                std::fs::create_dir_all(&target)?;
                continue;
            }
            let data = rar.read(&header).map_err(map_rar_err)?;
            if data.len() as u64 > options.limits.max_uncompressed {
                return Err(Error::LimitExceeded("entry exceeds size limit".into()));
            }
            ensure_parent(&target)?;
            std::fs::File::create(&target)?.write_all(&data)?;
        }
        Ok(result)
    }

fn list_unarc(archive: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let mut rar = open(archive, options)?;
        let mut result = Vec::new();
        while let Some(header) = rar.get_next_entry().map_err(map_rar_err)? {
            options.check_cancel()?;
            result.push(Entry {
                path: entry_path(&header.name)?, size: header.original_size,
                compressed_size: header.compressed_size, is_dir: header.is_directory,
                crc32: Some(header.crc32), encrypted: header.is_encrypted,
            });
        }
        Ok(result)
    }
