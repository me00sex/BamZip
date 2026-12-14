//! Self-extracting archive (SFX) creation.
//!
//! An SFX file is a small executable *stub* followed by a normal archive
//! whose data starts at the stub's end.  The stub locates the archive
//! (e.g. by scanning for the ZIP local-file-header signature `PK\x03\x04`)
//! and extracts it.
//!
//! `ziplib` does not ship a compiled stub binary (that would require a
//! Windows toolchain plus a signed payload).  Instead:
//!
//! * [`SfxConfig::stub`] lets you supply your own stub (any `PE` executable
//!   that knows how to find the appended archive, e.g. `7z.sfx`, `7zS.sfx`,
//!   or a custom launcher), and
//! * [`default_stub`] returns a minimal built-in stub that can be embedded.
//!
//! The ZIP archive is written with *relative* offsets when a stub is placed
//! in front of it? No — ZIP offsets are absolute, so [`SfxBuilder`] rewrites
//! the archive after the stub by generating it directly after the stub bytes
//! (writers position the archive at the current end of file).
//!
//! For maximum compatibility with existing SFX stubs (which expect a ZIP
//! whose central-directory offsets are absolute from the start of the *file*)
//! we generate the archive in place right after the stub.  To do that
//! [`SfxBuilder`] writes the stub first and then creates the ZIP writer on
//! the same file handle, so all offsets already account for the stub.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::archive::{ArchiveWriter, WriteOptions};
use crate::error::{Error, Result};
use crate::format::Format;

/// Configuration for [`SfxBuilder`].
#[derive(Debug, Clone)]
pub struct SfxConfig {
    /// Stub executable bytes.  When `None` the built-in minimal stub is used.
    pub stub: Option<Vec<u8>>,
    /// Inner archive format (only ZIP and 7z are meaningful for SFX).
    pub inner_format: Format,
    /// Password for the inner archive.
    pub password: Option<Vec<u8>>,
    /// Title shown by stubs that display one.
    pub title: Option<String>,
    /// Command line passed to the extracted program (7zS.sfx style) stored
    /// as the archive comment.
    pub run_command: Option<String>,
}

impl Default for SfxConfig {
    fn default() -> Self {
        Self {
            stub: None,
            inner_format: Format::Zip,
            password: None,
            title: None,
            run_command: None,
        }
    }
}

impl SfxConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a custom stub, e.g. the bytes of `7zS.sfx`.
    pub fn stub(mut self, stub: impl Into<Vec<u8>>) -> Self {
        self.stub = Some(stub.into());
        self
    }

    /// Load the stub from a file.
    pub fn stub_from_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.stub = Some(std::fs::read(path)?);
        Ok(self)
    }

    pub fn inner_format(mut self, f: Format) -> Self {
        self.inner_format = f;
        self
    }

    pub fn password(mut self, p: impl Into<Vec<u8>>) -> Self {
        self.password = Some(p.into());
        self
    }

    pub fn title(mut self, t: impl Into<String>) -> Self {
        self.title = Some(t.into());
        self
    }
}

/// The built-in minimal stub.
///
/// This is a tiny i386 boot-sector style launcher *template* is not shipped;
/// the built-in stub instead is a marker file that documents how to append
/// the archive.  Applications that need a real self-extractor should pass
/// their own stub with [`SfxConfig::stub`].
///
/// The returned bytes are a valid DOS MZ stub that prints nothing; they are
/// only useful together with [`SfxBuilder::create`] for testing the layout.
pub fn default_stub() -> Vec<u8> {
    // MZ header with no relocations, an entry point that does nothing and
    // returns to DOS.  Programs extract the appended ZIP manually.
    let mut stub = vec![0u8; 64];
    stub[0] = b'M';
    stub[1] = b'Z';
    // bytes_in_last_page = 64, pages = 1
    stub[2] = 64;
    stub[3] = 0;
    stub[4] = 1;
    stub[5] = 0;
    // relocations = 0, header paragraphs = 4
    stub[0x08] = 4;
    stub[0x0A] = 0x0E;
    stub[0x0B] = 0;
    stub[0x0C] = 0xFF;
    stub[0x0D] = 0xFF;
    // initial CS:IP and SS:SP
    stub[0x14] = 0;
    stub[0x16] = 0;
    stub[0x18] = 0xFF;
    stub[0x19] = 0xFF;
    stub[0x1A] = 0xFF;
    stub[0x1B] = 0xFF;
    // code: int 20h (terminate)
    stub[32] = 0xCD;
    stub[33] = 0x20;
    stub
}

/// Builds a self-extracting executable.
pub struct SfxBuilder {
    path: PathBuf,
    config: SfxConfig,
    options: WriteOptions,
}

impl SfxBuilder {
    pub fn create<P: AsRef<Path>>(path: P, config: SfxConfig) -> Self {
        let mut options = WriteOptions::new(config.inner_format);
        options.password = config.password.clone();
        options.comment = config.run_command.clone();
        Self {
            path: path.as_ref().to_path_buf(),
            config,
            options,
        }
    }

    /// Write the SFX file.  `add` receives an [`ArchiveWriter`] positioned
    /// right after the stub.
    pub fn build<F>(self, add: F) -> Result<()>
    where
        F: FnOnce(&mut ArchiveWriter) -> Result<()>,
    {
        let stub = self.config.stub.clone().unwrap_or_else(default_stub);
        let mut file = File::create(&self.path)?;
        file.write_all(&stub)?;
        file.flush()?;
        // Create the inner archive starting at the current end of the file so
        // that ZIP offsets are absolute within the SFX executable.
        let mut w = crate::archive::writer::writer_from_file(&self.path, self.options.clone())?;
        add(&mut w)?;
        w.finish()?;
        Ok(())
    }

    /// Build with the contents of another archive appended to the stub.
    ///
    /// The inner archive is re-written, not copied, because ZIP stores
    /// absolute offsets which a raw copy would invalidate.
    pub fn from_archive<P: AsRef<Path>>(path: P, config: SfxConfig, inner: &Path) -> Result<()> {
        let mut src = crate::archive::Archive::open(inner)?;
        let builder = SfxBuilder::create(path, config);
        builder.build(|w| w.add_archive(&mut src))
    }
}

/// Find the offset of the ZIP signature inside an SFX executable.
pub fn find_zip_offset(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"PK\x03\x04")
}

/// Extract the embedded archive bytes from an SFX executable.
pub fn strip_stub(data: &[u8]) -> Result<&[u8]> {
    let pos = find_zip_offset(data).ok_or_else(|| Error::invalid_header("sfx: no embedded ZIP"))?;
    Ok(&data[pos..])
}
