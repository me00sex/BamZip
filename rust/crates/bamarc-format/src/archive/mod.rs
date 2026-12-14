//! High-level archive API.
//!
//! [`Archive`] opens an existing archive (detecting the format from its
//! signature and, when ambiguous, its extension) and exposes listing and
//! extraction.  [`ArchiveWriter`] creates archives in any writable format.
//!
//! ```no_run
//! use ziplib::{ArchiveWriter, Format, WriteOptions};
//! let mut opts = WriteOptions::new(Format::Zip);
//! let mut w = ArchiveWriter::create("out.zip", opts).unwrap();
//! w.add_path("README.md", "README.md").unwrap();
//! w.finish().unwrap();
//! ```

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::codec::{CompressionLevel, CompressionMethod};
use crate::encryption::EncryptionMethod;
use crate::entry::EntryKind;
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

pub mod writer;

// MD5-less checklist for this module:
//  * `Archive`  — read side (open / list / extract)
//  * `ArchiveWriter` — write side (in `writer.rs`)
//  * `WriteOptions` — creation options

/// How split volumes should be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VolumeMode {
    /// No splitting.
    #[default]
    Off,
    /// Spill to disk, creating `name.z01`, `name.z02`, ... each of the given
    /// size in bytes.
    On { size: u64 },
    /// Build the archive in memory and split it into volumes of the given
    /// size when finished.
    Memory { size: u64 },
}

/// Options for creating an archive.
#[derive(Clone)]
pub struct WriteOptions {
    /// Target format.
    pub format: Format,
    /// Compression method (formats that support several methods).
    pub method: CompressionMethod,
    /// Compression level.
    pub level: CompressionLevel,
    /// Solid compression (7z, EGG, ALZ).
    pub solid: bool,
    /// Volume splitting mode.
    pub volume: VolumeMode,
    /// Password for encryption.
    pub password: Option<Vec<u8>>,
    /// Encryption method (ZIP/EGG).
    pub encryption: EncryptionMethod,
    /// Number of worker threads (0 = auto).  Only used by codecs that
    /// support parallel compression.
    pub threads: usize,
    /// Archive comment.
    pub comment: Option<String>,
    /// Follow symbolic links when adding paths.
    pub follow_symlinks: bool,
    /// Store Unix permissions.
    pub preserve_permissions: bool,
    /// Overwrite existing files during extraction.
    pub overwrite: bool,
}

impl std::fmt::Debug for WriteOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never leak the password through Debug output (logs, panics).
        f.debug_struct("WriteOptions")
            .field("format", &self.format)
            .field("method", &self.method)
            .field("level", &self.level)
            .field("solid", &self.solid)
            .field("volume", &self.volume)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("encryption", &self.encryption)
            .field("threads", &self.threads)
            .field("comment", &self.comment)
            .field("follow_symlinks", &self.follow_symlinks)
            .field("preserve_permissions", &self.preserve_permissions)
            .field("overwrite", &self.overwrite)
            .finish()
    }
}

impl WriteOptions {
    pub fn new(format: Format) -> Self {
        Self {
            format,
            method: default_method(format),
            level: CompressionLevel::Normal,
            solid: matches!(format, Format::SevenZ | Format::Egg | Format::Alz),
            volume: VolumeMode::Off,
            password: None,
            encryption: EncryptionMethod::None,
            threads: 0,
            comment: None,
            follow_symlinks: false,
            preserve_permissions: true,
            overwrite: false,
        }
    }

    pub fn method(mut self, m: CompressionMethod) -> Self {
        self.method = m;
        self
    }
    pub fn level(mut self, l: CompressionLevel) -> Self {
        self.level = l;
        self
    }
    pub fn solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }
    pub fn volume(mut self, v: VolumeMode) -> Self {
        self.volume = v;
        self
    }
    pub fn password(mut self, p: impl Into<Vec<u8>>) -> Self {
        self.password = Some(p.into());
        self
    }
    pub fn encryption(mut self, e: EncryptionMethod) -> Self {
        self.encryption = e;
        self
    }
    pub fn threads(mut self, n: usize) -> Self {
        self.threads = n;
        self
    }
    pub fn comment(mut self, c: impl Into<String>) -> Self {
        self.comment = Some(c.into());
        self
    }
}

fn default_method(format: Format) -> CompressionMethod {
    match format {
        Format::Zip | Format::TarGzip | Format::Gzip | Format::Sfx => CompressionMethod::Deflate,
        Format::SevenZ | Format::Xz | Format::TarXz | Format::Lzma => CompressionMethod::Lzma,
        Format::Bzip2 | Format::TarBz2 => CompressionMethod::BZip2,
        Format::Zstd | Format::TarZstd => CompressionMethod::Zstd,
        Format::Lz4 => CompressionMethod::Lz4,
        Format::Brotli => CompressionMethod::Brotli,
        Format::Ppmd => CompressionMethod::Ppmd,
        Format::Deflate64 => CompressionMethod::Deflate64,
        Format::Lizard => CompressionMethod::Lizard,
        _ => CompressionMethod::Store,
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// An opened archive.
pub struct Archive {
    reader: Box<dyn FormatReader>,
    format: Format,
    path: Option<PathBuf>,
    meta: ArchiveMetadata,
}

impl std::fmt::Debug for Archive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("format", &self.format)
            .field("path", &self.path)
            .finish()
    }
}

impl Archive {
    /// Open an archive, detecting its format.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_inner(path.as_ref(), None)
    }

    /// Open an encrypted archive with a password.
    pub fn open_with_password<P: AsRef<Path>>(path: P, password: impl AsRef<[u8]>) -> Result<Self> {
        Self::open_inner(path.as_ref(), Some(password.as_ref()))
    }

    fn open_inner(path: &Path, password: Option<&[u8]>) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut head = [0u8; 512];
        let n = file.read(&mut head)?;
        file.seek(std::io::SeekFrom::Start(0))?;
        let ext_fmt = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(detect_ext);
        let magic = crate::detect::detect_format(&head[..n]);
        let format =
            resolve_format(magic, ext_fmt, &head[..n], path).ok_or(Error::FormatDetection)?;
        // 분할 집합이면 볼륨들을 이어 붙인 스트림으로 연다.
        let split = crate::volume::SplitReader::open_if_split(path, Some(format))?;
        let reader = match split {
            Some(split_reader) => open_format_reader(format, split_reader, path, password)?,
            None => open_format_reader(format, file, path, password)?,
        };
        let meta = reader.archive_metadata().clone();
        Ok(Self {
            reader,
            format,
            path: Some(path.to_path_buf()),
            meta,
        })
    }

    /// Open an archive from a seekable reader.
    pub fn from_reader<R: Read + Seek + 'static>(reader: R, format: Format) -> Result<Self> {
        Self::from_reader_with_password_opt(reader, format, None)
    }

    /// Open an in-memory/streamed archive with a password.
    pub fn from_reader_with_password<R: Read + Seek + 'static>(
        reader: R,
        format: Format,
        password: impl AsRef<[u8]>,
    ) -> Result<Self> {
        Self::from_reader_with_password_opt(reader, format, Some(password.as_ref().to_vec()))
    }

    fn from_reader_with_password_opt<R: Read + Seek + 'static>(
        reader: R,
        format: Format,
        password: Option<Vec<u8>>,
    ) -> Result<Self> {
        if !format.supports_read() {
            return Err(Error::UnsupportedFormat(format.name()));
        }
        let reader = open_format_reader(format, reader, Path::new("archive"), password.as_deref())?;
        let meta = reader.archive_metadata().clone();
        Ok(Self {
            reader,
            format,
            path: None,
            meta,
        })
    }

    pub fn format(&self) -> Format {
        self.format
    }

    pub fn metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Read the next entry header.  The returned entry's data can be read
    /// with [`read_entry`](Self::read_entry) or `read_to_end`.
    pub fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        self.reader.next_entry()
    }

    /// Read all remaining bytes of the current entry.
    pub fn read_to_end(&mut self) -> Result<Vec<u8>> {
        self.reader.read_to_end()
    }

    /// Read up to `buf.len()` bytes of the current entry.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.reader.read(buf)
    }

    /// List all entries (metadata only).  This reopens the archive so that
    /// the archive can still be iterated afterwards.
    pub fn list(&self) -> Result<Vec<EntryMetadata>> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| Error::invalid_state("archive has no path"))?;
        let mut a = Archive::open(&path)?;
        let mut out = Vec::new();
        while let Some(m) = a.next_entry()? {
            out.push(m);
        }
        Ok(out)
    }

    /// Iterate over entry headers.  Entry bodies are skipped by the
    /// underlying reader (calling `next_entry` discards the previous body).
    pub fn entries(&mut self) -> crate::format::EntryHeaders<'_, dyn FormatReader> {
        crate::format::EntryHeaders::new(&mut *self.reader)
    }

    /// Extract every entry below `dest`.
    ///
    /// Entry names are sanitised ([`sanitize_entry_path`](crate::util::sanitize_entry_path))
    /// to prevent path traversal ("Zip Slip") and absolute paths.
    pub fn extract<P: AsRef<Path>>(&mut self, dest: P) -> Result<()> {
        self.extract_with(dest, false, true)
    }

    /// Extract every entry, optionally overwriting existing files.
    pub fn extract_with<P: AsRef<Path>>(
        &mut self,
        dest: P,
        overwrite: bool,
        preserve_permissions: bool,
    ) -> Result<()> {
        let dest = dest.as_ref();
        fs::create_dir_all(dest)?;
        while let Some(meta) = self.next_entry()? {
            self.extract_current(dest, &meta, overwrite, preserve_permissions)?;
        }
        Ok(())
    }

    fn extract_current(
        &mut self,
        dest: &Path,
        meta: &EntryMetadata,
        overwrite: bool,
        preserve_permissions: bool,
    ) -> Result<()> {
        let safe = match crate::util::sanitize_entry_path(&meta.name) {
            Some(s) => s,
            None => return Ok(()), // silently skip unsafe entries
        };
        fs::create_dir_all(dest)?;
        let target = dest.join(&safe);
        // Defence in depth: resolve the nearest existing ancestor (which
        // resolves any symlinks in the existing prefix) and require it to
        // stay below dest. Checking only the immediate parent would be
        // bypassed whenever an intermediate directory does not exist yet.
        let canon_dest = dest.canonicalize()?;
        let mut ancestor = target.parent().map(|p| p.to_path_buf());
        while let Some(a) = ancestor {
            if let Ok(canon) = a.canonicalize() {
                if !canon.starts_with(&canon_dest) {
                    return Err(Error::invalid_argument(format!(
                        "entry escapes destination: {}",
                        meta.name
                    )));
                }
                break;
            }
            ancestor = a.parent().map(|p| p.to_path_buf());
        }

        match meta.kind {
            EntryKind::Directory => {
                if let Ok(md) = target.symlink_metadata() {
                    if md.file_type().is_symlink() {
                        return Err(Error::invalid_argument(format!(
                            "refusing to write through symlinked directory: {}",
                            meta.name
                        )));
                    }
                }
                fs::create_dir_all(&target)?;
            }
            EntryKind::Symlink => {
                if let Some(link) = &meta.link_target {
                    let lb = link.as_bytes();
                    let drive_absolute =
                        lb.len() >= 2 && lb[1] == b':' && lb[0].is_ascii_alphabetic();
                    if link.starts_with('/')
                        || link.starts_with('\\')
                        || link.contains("..")
                        || drive_absolute
                    {
                        return Ok(());
                    }
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if let Ok(md) = target.symlink_metadata() {
                        if !overwrite {
                            return Err(Error::invalid_argument(format!(
                                "refusing to overwrite {}",
                                target.display()
                            )));
                        }
                        if md.is_dir() {
                            return Err(Error::invalid_argument(format!(
                                "refusing to replace directory with symlink: {}",
                                meta.name
                            )));
                        }
                    }
                    #[cfg(unix)]
                    {
                        if target.symlink_metadata().is_ok() {
                            fs::remove_file(&target)?;
                        }
                        std::os::unix::fs::symlink(link, &target)?;
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::{symlink_dir, symlink_file};
                        let link_is_dir = target
                            .parent()
                            .map(|p| p.join(link).is_dir())
                            .unwrap_or(false);
                        if target.symlink_metadata().is_ok() && fs::remove_file(&target).is_err() {
                            fs::remove_dir(&target)?;
                        }
                        if link_is_dir {
                            symlink_dir(link, &target)?;
                        } else {
                            symlink_file(link, &target)?;
                        }
                    }
                    #[cfg(not(any(unix, windows)))]
                    {
                        let _ = link;
                    }
                }
            }
            _ => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Ok(md) = target.symlink_metadata() {
                    if md.file_type().is_symlink() {
                        return Err(Error::invalid_argument(format!(
                            "refusing to write through symlink: {}",
                            meta.name
                        )));
                    }
                    if !overwrite {
                        return Err(Error::invalid_argument(format!(
                            "refusing to overwrite {}",
                            target.display()
                        )));
                    }
                }
                let mut f = File::create(&target)?;
                copy_entry(self, &mut f, meta.size)?;
                if preserve_permissions {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        // Never plant setuid/setgid/sticky bits from an archive.
                        let mode = meta.permissions.mode_bits() & 0o777;
                        if mode != 0 {
                            let _ = f.set_permissions(fs::Permissions::from_mode(mode));
                        }
                    }
                }
                drop(f);
                if meta.times.mtime > 0 {
                    set_mtime(&target, meta.times.mtime);
                }
            }
        }
        Ok(())
    }

    /// Read a single entry by name into memory.
    pub fn read_entry(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        while let Some(meta) = self.next_entry()? {
            if meta.name == name {
                return Ok(Some(self.read_to_end()?));
            }
        }
        Ok(None)
    }

    /// Extract one entry (by name) to a destination directory.
    pub fn extract_entry<P: AsRef<Path>>(&mut self, name: &str, dest: P) -> Result<bool> {
        let dest = dest.as_ref();
        while let Some(meta) = self.next_entry()? {
            if meta.name == name {
                self.extract_current(dest, &meta, true, true)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn copy_entry<R: FormatReader>(r: &mut R, w: &mut dyn Write, expected: u64) -> Result<u64> {
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n])?;
        total += n as u64;
        if expected > 0 && total > expected {
            return Err(Error::corrupted("extracted entry exceeds declared size"));
        }
    }
    Ok(total)
}

fn set_mtime(path: &Path, mtime: i64) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        if let Ok(c) = CString::new(path.as_os_str().to_string_lossy().as_bytes()) {
            let times = [
                libc::timespec {
                    tv_sec: mtime as libc::time_t,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: mtime as libc::time_t,
                    tv_nsec: 0,
                },
            ];
            unsafe {
                libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Unix가 아닌 환경에서는 File::set_modified로 수정 시간을 설정합니다.
        if mtime >= 0 {
            use std::fs::OpenOptions;
            use std::time::{Duration, UNIX_EPOCH};
            if let Ok(file) = OpenOptions::new().write(true).open(path) {
                let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime as u64));
            }
        }
    }
}

fn detect_ext(name: &str) -> Option<Format> {
    let lower = name.to_ascii_lowercase();
    for (suffix, fmt) in [
        (".tar.gz", Format::TarGzip),
        (".tar.bz2", Format::TarBz2),
        (".tar.xz", Format::TarXz),
        (".tar.zst", Format::TarZstd),
        (".tar.zstd", Format::TarZstd),
        (".tgz", Format::TarGzip),
        (".tbz2", Format::TarBz2),
        (".txz", Format::TarXz),
        (".tzst", Format::TarZstd),
        (".7z.001", Format::SevenZ),
        (".zip", Format::Zip),
        (".7z", Format::SevenZ),
        (".tar", Format::Tar),
        (".rar", Format::Rar),
        (".egg", Format::Egg),
        (".alz", Format::Alz),
        (".cab", Format::Cab),
        (".iso", Format::Iso),
        (".cpio", Format::Cpio),
        (".wim", Format::Wim),
        (".arj", Format::Arj),
        (".lzh", Format::Lzh),
        (".lha", Format::Lzh),
        (".rpm", Format::Rpm),
        (".deb", Format::Deb),
        (".msi", Format::Msi),
        (".nsis", Format::Nsis),
        (".nsi", Format::Nsis),
        (".udf", Format::Udf),
        (".img", Format::Img),
        (".asar", Format::Asar),
        (".gz", Format::Gzip),
        (".bz2", Format::Bzip2),
        (".xz", Format::Xz),
        (".zst", Format::Zstd),
        (".lz4", Format::Lz4),
        (".br", Format::Brotli),
        (".lzma", Format::Lzma),
        (".exe", Format::Sfx),
    ] {
        if lower.ends_with(suffix) {
            return Some(fmt);
        }
    }
    None
}

/// Resolve a format from magic bytes, extension and content heuristics.
fn resolve_format(
    magic: Option<Format>,
    ext: Option<Format>,
    head: &[u8],
    _path: &Path,
) -> Option<Format> {
    if let Some(m) = magic {
        // Compressed single-stream formats may actually be a compressed TAR.
        let tar = head.len() >= 262 && &head[257..262] == b"ustar";
        match m {
            Format::Gzip if matches!(ext, Some(Format::TarGzip | Format::Tar)) || tar => {
                return Some(Format::TarGzip)
            }
            Format::Bzip2 if matches!(ext, Some(Format::TarBz2)) => return Some(Format::TarBz2),
            Format::Xz if matches!(ext, Some(Format::TarXz)) => return Some(Format::TarXz),
            Format::Zstd if matches!(ext, Some(Format::TarZstd)) => return Some(Format::TarZstd),
            _ => return Some(m),
        }
    }
    if let Some(e) = ext {
        return Some(e);
    }
    // 7z and RAR have strong magic; others rely on extension.
    None
}

fn open_format_reader<R: Read + Seek + 'static>(
    format: Format,
    r: R,
    path: &Path,
    password: Option<&[u8]>,
) -> Result<Box<dyn FormatReader>> {
    use crate::format::*;
    let boxed: Box<dyn FormatReader> = match format {
        #[cfg(feature = "fmt-zip")]
        Format::Zip | Format::Sfx => Box::new(zip::ZipReader::new(open_zip_stream(r, format)?)?),
        #[cfg(feature = "fmt-7z")]
        Format::SevenZ => {
            let rd = sevenz::SevenZReader::new_with_password(r, password)?;
            Box::new(rd)
        }
        #[cfg(feature = "fmt-tar")]
        Format::Tar => Box::new(tar::TarReader::new(r)),
        #[cfg(all(feature = "fmt-tar", feature = "deflate"))]
        Format::TarGzip => {
            let dec = crate::codec::gzip::GzDecoder::new(r);
            Box::new(tar::TarReader::new(std::io::BufReader::new(dec)))
        }
        #[cfg(all(feature = "fmt-tar", feature = "bzip2"))]
        Format::TarBz2 => {
            let dec = crate::codec::bzip2::BzDecoder::new(r);
            Box::new(tar::TarReader::new(std::io::BufReader::new(dec)))
        }
        #[cfg(feature = "fmt-tar")]
        Format::TarXz => {
            let dec = crate::codec::xz::XzDecoder::new(r);
            Box::new(tar::TarReader::new(std::io::BufReader::new(dec)))
        }
        #[cfg(all(feature = "fmt-tar", feature = "zstd"))]
        Format::TarZstd => {
            let dec = crate::codec::zstd::ZstdDecoder::new(r);
            Box::new(tar::TarReader::new(std::io::BufReader::new(dec)))
        }
        #[cfg(feature = "fmt-cpio")]
        Format::Cpio => Box::new(cpio::CpioReader::new(r)),
        #[cfg(feature = "fmt-rar")]
        Format::Rar => rar::open_reader(r, password)?,
        #[cfg(feature = "fmt-egg")]
        Format::Egg => {
            let mut rd = egg::EggReader::new(r)?;
            if let Some(pw) = password {
                rd = rd.with_password(pw);
            }
            Box::new(rd)
        }
        #[cfg(feature = "fmt-alz")]
        Format::Alz => Box::new(alz::AlzReader::new(r)?),
        #[cfg(feature = "fmt-cab")]
        Format::Cab => {
            let mut rd = cab::CabReader::new(r)?;
            if let Some(pw) = password {
                rd = rd.with_password(pw);
            }
            Box::new(rd)
        }
        #[cfg(feature = "fmt-iso")]
        Format::Iso => Box::new(iso::IsoReader::new(r)?),
        #[cfg(feature = "fmt-arj")]
        Format::Arj => {
            let mut rd = arj::ArjReader::new(r)?;
            if let Some(pw) = password {
                rd = rd.with_password(pw);
            }
            Box::new(rd)
        }
        #[cfg(feature = "fmt-lzh")]
        Format::Lzh => Box::new(lzh::LzhReader::new(r)?),
        #[cfg(feature = "fmt-wim")]
        Format::Wim => Box::new(wim::WimReader::new(r)?),
        Format::Asar => Box::new(asar::AsarReader::new(r)?),
        Format::Rpm => Box::new(rpm::RpmReader::new(r)?),
        Format::Deb => Box::new(deb::DebReader::new(r)?),
        Format::Msi => Box::new(msi::MsiReader::new(r)?),
        Format::Nsis => Box::new(nsis::NsisReader::new(r)?),
        Format::Udf => Box::new(udf::UdfReader::new(r)?),
        Format::Img => Box::new(img::ImgReader::new(r)?),
        #[cfg(feature = "deflate")]
        Format::Gzip => {
            let dec = crate::codec::gzip::GzDecoder::new(r);
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("data")
                .to_string();
            Box::new(SingleStreamReader::new(Box::new(dec), Format::Gzip, name))
        }
        _ => {
            let fmt = format;
            let codec =
                single_stream_codec(fmt).ok_or_else(|| Error::UnsupportedFormat(fmt.name()))?;
            let c = crate::codec::codec_for(codec)
                .ok_or_else(|| Error::UnsupportedFormat(codec.name()))?;
            let reader = c.decompress(Box::new(r))?;
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("data")
                .to_string();
            Box::new(SingleStreamReader::new(reader, fmt, name))
        }
    };
    Ok(boxed)
}

fn open_zip_stream<R: Read + Seek + 'static>(r: R, format: Format) -> Result<Box<dyn ReadSeek>> {
    if format == Format::Sfx {
        // SFX files are a stub executable followed by a ZIP archive. Find
        // the first local file header by streaming, then expose the rest
        // through an offset reader (no whole-file buffering).
        let mut r = r;
        let pos = find_zip_offset(&mut r)?;
        r.seek(SeekFrom::Start(pos))?;
        Ok(Box::new(OffsetReader {
            inner: r,
            offset: pos,
        }))
    } else {
        Ok(Box::new(r))
    }
}

fn find_zip_offset<R: Read + Seek>(r: &mut R) -> Result<u64> {
    r.seek(SeekFrom::Start(0))?;
    let mut pos: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let base = pos - carry.len() as u64;
        let mut data = std::mem::take(&mut carry);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"PK\x03\x04") {
            return Ok(base + i as u64);
        }
        let keep = data.len().min(3);
        carry = data[data.len() - keep..].to_vec();
        pos += n as u64;
    }
    Err(Error::invalid_header("sfx: no embedded ZIP"))
}

/// Reader that presents the stream starting at the given offset as its own start.
struct OffsetReader<R> {
    inner: R,
    offset: u64,
}

impl<R: Read + Seek> Read for OffsetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Read + Seek> Seek for OffsetReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target_rel: i64 = match pos {
            SeekFrom::Start(n) => n as i64,
            SeekFrom::End(n) => {
                let end = self.inner.seek(SeekFrom::End(0))?;
                end.saturating_sub(self.offset) as i64 + n
            }
            SeekFrom::Current(n) => {
                let cur = self.inner.stream_position()?;
                cur.saturating_sub(self.offset) as i64 + n
            }
        };
        if target_rel < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start of embedded zip",
            ));
        }
        self.inner
            .seek(SeekFrom::Start(self.offset + target_rel as u64))?;
        Ok(target_rel as u64)
    }
}

/// Object-safe alias combining `Read` and `Seek`.
trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

fn single_stream_codec(format: Format) -> Option<CompressionMethod> {
    Some(match format {
        Format::Gzip => CompressionMethod::Deflate,
        Format::Bzip2 => CompressionMethod::BZip2,
        Format::Xz => CompressionMethod::Lzma,
        Format::Zstd => CompressionMethod::Zstd,
        Format::Lz4 => CompressionMethod::Lz4,
        Format::Brotli => CompressionMethod::Brotli,
        Format::Lzma => CompressionMethod::Lzma,
        Format::Ppmd => CompressionMethod::Ppmd,
        Format::Deflate64 => CompressionMethod::Deflate64,
        Format::Lizard => CompressionMethod::Lizard,
        // LZ5는 Lizard 코덱 별칭과 같은 자체 스트림 규격을 사용합니다.
        Format::Lz5 => CompressionMethod::Lizard,

        _ => return None,
    })
}

/// Reader for a single-stream compressed file (gzip, bzip2, ...).
struct SingleStreamReader {
    reader: Box<dyn Read>,
    meta: ArchiveMetadata,
    finished: bool,
    name: String,
    size: u64,
    emitted: bool,
}

impl SingleStreamReader {
    fn new(reader: Box<dyn Read>, format: Format, name: String) -> Self {
        Self {
            reader,
            meta: ArchiveMetadata {
                format,
                entry_count: 1,
                ..Default::default()
            },
            finished: false,
            name,
            size: 0,
            emitted: false,
        }
    }
}

impl FormatReader for SingleStreamReader {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        if self.emitted {
            // Drain the previous entry so the size can be reported.
            let mut sink = Vec::new();
            self.reader.read_to_end(&mut sink)?;
            self.size = sink.len() as u64;
            self.finished = true;
            return Ok(None);
        }
        self.emitted = true;
        let name = if self.name.is_empty() {
            "data".to_string()
        } else {
            self.name.clone()
        };
        let mut meta = EntryMetadata::file(name);
        meta.method = single_stream_codec(self.meta.format).unwrap_or(CompressionMethod::Store);
        Ok(Some(meta))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.reader.read(buf)?)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.reader.read_to_end(&mut out)?;
        self.size = out.len() as u64;
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

impl FormatReader for Archive {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        self.reader.next_entry()
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.reader.read(buf)
    }
    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        self.reader.read_to_end()
    }
    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// Convenience handle that keeps opening options around.
pub struct ArchiveReader {
    inner: Archive,
}

impl ArchiveReader {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Ok(Self {
            inner: Archive::open(path)?,
        })
    }

    pub fn with_password<P: AsRef<Path>>(path: P, password: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self {
            inner: Archive::open_with_password(path, password)?,
        })
    }

    pub fn archive(&self) -> &Archive {
        &self.inner
    }

    pub fn archive_mut(&mut self) -> &mut Archive {
        &mut self.inner
    }

    pub fn format(&self) -> Format {
        self.inner.format()
    }

    pub fn list(&self) -> Result<Vec<EntryMetadata>> {
        self.inner.list()
    }

    pub fn extract<P: AsRef<Path>>(&mut self, dest: P) -> Result<()> {
        self.inner.extract(dest)
    }

    pub fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        self.inner.next_entry()
    }

    pub fn read_to_end(&mut self) -> Result<Vec<u8>> {
        self.inner.read_to_end()
    }
}

pub use self::writer::ArchiveWriter;

#[cfg(test)]
mod tests {
    use super::*;

    /// 시험용 임시 디렉터리이다.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tempdir() -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ziplib-test-{}-{n}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return TempDir(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("임시 디렉터리를 만들 수 없다: {e}"),
            }
        }
    }

    #[test]
    fn set_mtime_updates_file_time() {
        // 임시 폴더에 파일을 만들고 과거 시간으로 설정합니다.
        let dir = tempdir();
        let path = dir.path().join("old.txt");
        std::fs::write(&path, b"data").unwrap();
        set_mtime(&path, 1_600_000_000);

        // 메타데이터의 수정 시간이 설정값과 같은지 확인합니다.
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let expected = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        assert_eq!(modified, expected);
    }

    #[test]
    fn lz5_single_stream_roundtrip() {
        // LZ5 형식으로 메모리 아카이브를 만듭니다.
        let mut writer = ArchiveWriter::create_in_memory(WriteOptions::new(Format::Lz5)).unwrap();
        writer.add_data("a.txt", b"hello lz5").unwrap();
        let bytes = writer.finish_to_vec().unwrap();

        // 같은 형식으로 다시 열어서 내용을 확인합니다.
        let mut archive = Archive::from_reader(std::io::Cursor::new(bytes), Format::Lz5).unwrap();
        assert!(archive.next_entry().unwrap().is_some());
        assert_eq!(archive.read_to_end().unwrap(), b"hello lz5");
    }
}
