//! BamArc facade: one API over all registered format backends.

pub use bamarc_api::{
    CancelToken, Cipher, Control, Entry, Error, Limits, Options, Password, Progress, Result,
    Volume, ZipMethod,
};
pub use bamarc_router::Format;

use std::path::{Path, PathBuf};

pub struct BamArc {
    output: PathBuf,
    format: Format,
    options: Options,
    inputs: Vec<PathBuf>,
}

impl BamArc {
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let output = path.as_ref().to_path_buf();
        let format = bamarc_router::from_path(&output)
            .ok_or_else(|| Error::UnsupportedFormat(output.display().to_string()))?;
        if !format.creatable() {
            return Err(Error::UnsupportedFormat(format!("{format} cannot be created")));
        }
        Ok(Self { output, format, options: Options::default(), inputs: Vec::new() })
    }

    /// Format implied by a path's extension (creation-capable or not).
    pub fn format_from_path(path: impl AsRef<Path>) -> Option<Format> {
        bamarc_router::from_path(path.as_ref())
    }

    /// Whether `format` can be created through this library.
    pub fn creatable(format: Format) -> bool {
        format.creatable()
    }

    pub fn zip_method(mut self, method: ZipMethod) -> Self { self.options.method = method; self }
    pub fn cipher(mut self, cipher: Cipher) -> Self { self.options.cipher = Some(cipher); self }
    pub fn password(mut self, password: Password) -> Self { self.options.password = Some(password); self }
    pub fn threads(mut self, threads: usize) -> Self { self.options.threads = threads; self }
    pub fn solid(mut self, solid: bool) -> Self { self.options.solid = solid; self }
    pub fn volume(mut self, volume: Volume) -> Self { self.options.volume = Some(volume); self }
    pub fn options(mut self, options: Options) -> Self { self.options = options; self }

    pub fn add_path(mut self, path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound, path.display().to_string(),
            )));
        }
        self.inputs.push(path.to_path_buf());
        Ok(self)
    }

    pub fn finish(self) -> Result<()> {
        if self.inputs.is_empty() {
            return Err(Error::InvalidArchive("no inputs were added".into()));
        }
        bamarc_backend::create(&self.output, &self.inputs, self.format, &self.options)
    }

    pub fn extract(archive: impl AsRef<Path>, destination: impl AsRef<Path>) -> Result<Vec<Entry>> {
        Self::extract_with(archive, destination, &Options::default())
    }

    pub fn extract_with(
        archive: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        options: &Options,
    ) -> Result<Vec<Entry>> {
        let archive = archive.as_ref();
        // 분할 조각이면 먼저 합친 뒤 판별한다.
        if let Some(tmp) = bamarc_backend::reassemble_split_volumes(archive) {
            let format = bamarc_router::detect(&tmp)
                .unwrap_or_else(|_| bamarc_router::from_path(&tmp).unwrap_or(bamarc_router::Format::Zip));
            let result = bamarc_backend::extract(&tmp, format, destination.as_ref(), options);
            bamarc_backend::cleanup_reassembled(&tmp);
            return result;
        }
        let format = bamarc_router::detect(archive)?;
        bamarc_backend::extract(archive, format, destination.as_ref(), options)
    }

    pub fn list(archive: impl AsRef<Path>) -> Result<Vec<Entry>> {
        Self::list_with(archive, &Options::default())
    }

    pub fn list_with(archive: impl AsRef<Path>, options: &Options) -> Result<Vec<Entry>> {
        let archive = archive.as_ref();
        if let Some(tmp) = bamarc_backend::reassemble_split_volumes(archive) {
            let format = bamarc_router::detect(&tmp)
                .unwrap_or_else(|_| bamarc_router::from_path(&tmp).unwrap_or(bamarc_router::Format::Zip));
            let result = bamarc_backend::list(&tmp, format, options);
            bamarc_backend::cleanup_reassembled(&tmp);
            return result;
        }
        let format = bamarc_router::detect(archive)?;
        bamarc_backend::list(archive, format, options)
    }

    /// Split an existing archive into numbered volumes of `volume.bytes`.
    pub fn split(archive: impl AsRef<Path>, volume: Volume) -> Result<Vec<PathBuf>> {
        let archive = archive.as_ref();
        if volume.bytes == 0 { return Err(Error::InvalidArchive("volume size must be positive".into())); }
        let data = std::fs::read(archive)?;
        let parent = archive.parent().unwrap_or_else(|| Path::new("."));
        let stem = archive.file_stem().and_then(|s| s.to_str())
            .ok_or_else(|| Error::InvalidArchive("non-UTF-8 archive name".into()))?;
        let mut paths = Vec::new();
        for (index, chunk) in data.chunks(volume.bytes as usize).enumerate() {
            let part = parent.join(format!("{stem}.{:03}", index + 1));
            std::fs::write(&part, chunk)?;
            paths.push(part);
        }
        Ok(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_accepts_all_formats() {
        for format in Format::all() {
            assert!(BamArc::creatable(*format), "{format}");
        }
        assert!(BamArc::create("file.alz").is_ok());
        assert!(BamArc::create("file.z").is_ok());
        assert!(BamArc::create("file.xar").is_ok());
        assert!(BamArc::create("file.squashfs").is_ok());
        assert!(BamArc::create("file.dmg").is_ok());
    }
}
