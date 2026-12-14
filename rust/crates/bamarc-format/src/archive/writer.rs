//! Archive writer: creates archives in any writable format.

use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

use crate::codec::{CompressionLevel, CompressionMethod};
use crate::entry::EntryKind;
use crate::error::{Error, Result};
use crate::format::{Format, FormatWriter};
use crate::metadata::{EntryMetadata, FileTimes, Permissions};

use super::{VolumeMode, WriteOptions};

fn normalize_name(name: &str) -> String {
    name.replace('\\', "/").trim_start_matches('/').to_string()
}

fn with_trailing_slash(name: &str) -> String {
    if name.ends_with('/') {
        name.to_string()
    } else {
        format!("{name}/")
    }
}

fn times_from(meta: &fs::Metadata) -> FileTimes {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let atime = meta
        .accessed()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(mtime);
    FileTimes {
        mtime,
        atime,
        ctime: mtime,
    }
}

fn perms_from(meta: &fs::Metadata) -> Permissions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        if meta.is_dir() {
            Permissions::directory(mode)
        } else {
            Permissions::regular(mode)
        }
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() {
            Permissions::directory(0o755)
        } else {
            Permissions::regular(0o644)
        }
    }
}

/// Creates an archive one entry at a time.
pub struct ArchiveWriter {
    inner: Option<Box<dyn FormatWriter>>,
    format: Format,
    path: PathBuf,
    options: WriteOptions,
    entries: u64,
    bytes: u64,
    memory: Option<SharedSink>,
}

/// A `Write + Seek` sink shared with the caller, used for in-memory output.
#[derive(Clone)]
struct SharedSink(std::rc::Rc<std::cell::RefCell<Cursor<Vec<u8>>>>);

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for SharedSink {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.borrow_mut().seek(pos)
    }
}

impl ArchiveWriter {
    /// Create a new archive at `path`.
    pub fn create<P: AsRef<Path>>(path: P, options: WriteOptions) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::create(&path)?;
        let writer = open_format_writer(options.format, file, &options)?;
        Ok(Self {
            inner: Some(writer),
            format: options.format,
            path,
            options,
            entries: 0,
            bytes: 0,
            memory: None,
        })
    }

    /// Create an archive in memory; use [`ArchiveWriter::finish_to_vec`] to obtain the bytes.
    pub fn create_in_memory(options: WriteOptions) -> Result<Self> {
        let sink = SharedSink(std::rc::Rc::new(std::cell::RefCell::new(Cursor::new(
            Vec::new(),
        ))));
        let writer = open_format_writer(options.format, sink.clone(), &options)?;
        Ok(Self {
            inner: Some(writer),
            format: options.format,
            path: PathBuf::new(),
            options,
            entries: 0,
            bytes: 0,
            memory: Some(sink),
        })
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Number of entries added so far.
    pub fn entry_count(&self) -> u64 {
        self.entries
    }

    /// Uncompressed bytes added so far.
    pub fn bytes_in(&self) -> u64 {
        self.bytes
    }

    fn sink(&mut self) -> &mut dyn FormatWriter {
        self.inner
            .as_mut()
            .map(|w| w.as_mut())
            .expect("writer finished")
    }

    /// Add a file, directory or symlink from the filesystem.  Directories are
    /// walked recursively.
    pub fn add_path<P: AsRef<Path>, N: AsRef<str>>(&mut self, source: P, name: N) -> Result<()> {
        let source = source.as_ref();
        let meta = if self.options.follow_symlinks {
            fs::metadata(source)?
        } else {
            fs::symlink_metadata(source)?
        };
        let name = normalize_name(name.as_ref());
        if meta.is_dir() {
            let em = EntryMetadata {
                name: with_trailing_slash(&name),
                kind: EntryKind::Directory,
                times: times_from(&meta),
                permissions: perms_from(&meta),
                ..Default::default()
            };
            self.sink().start_entry(&em)?;
            self.sink().finish_entry()?;
            self.entries += 1;
            let mut children: Vec<_> = fs::read_dir(source)?.filter_map(|e| e.ok()).collect();
            children.sort_by_key(|e| e.file_name());
            for child in children {
                let cname = child.file_name().to_string_lossy().into_owned();
                let child_name = format!("{}/{}", name.trim_end_matches('/'), cname);
                self.add_path(child.path(), child_name)?;
            }
            return Ok(());
        }
        if meta.file_type().is_symlink() && !self.options.follow_symlinks {
            let target = fs::read_link(source)?;
            let em = EntryMetadata {
                name,
                kind: EntryKind::Symlink,
                link_target: Some(target.to_string_lossy().into_owned()),
                times: times_from(&meta),
                permissions: Permissions::symlink(0o777),
                ..Default::default()
            };
            self.sink().start_entry(&em)?;
            self.sink().finish_entry()?;
            self.entries += 1;
            return Ok(());
        }
        let mut f = File::open(source)?;
        let em = EntryMetadata {
            name,
            size: meta.len(),
            times: times_from(&meta),
            permissions: perms_from(&meta),
            method: self.options.method,
            ..Default::default()
        };
        self.sink().start_entry(&em)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.sink().write(&buf[..n])?;
            self.bytes += n as u64;
        }
        self.sink().finish_entry()?;
        self.entries += 1;
        Ok(())
    }

    /// Add a file from memory.
    pub fn add_data<N: AsRef<str>>(&mut self, name: N, data: &[u8]) -> Result<()> {
        let name = normalize_name(name.as_ref());
        let mut em = if name.ends_with('/') {
            EntryMetadata {
                name,
                kind: EntryKind::Directory,
                ..Default::default()
            }
        } else {
            EntryMetadata::file(name)
        };
        em.size = data.len() as u64;
        em.times = FileTimes::now();
        em.method = self.options.method;
        self.sink().start_entry(&em)?;
        if em.kind != EntryKind::Directory {
            self.sink().write(data)?;
        }
        self.sink().finish_entry()?;
        self.entries += 1;
        self.bytes += data.len() as u64;
        Ok(())
    }

    /// Copy every entry of another archive into this one.
    pub fn add_archive(&mut self, archive: &mut super::Archive) -> Result<()> {
        while let Some(meta) = archive.next_entry()? {
            let mut em = meta.clone();
            em.method = self.options.method;
            self.sink().start_entry(&em)?;
            if meta.kind != EntryKind::Directory && meta.kind != EntryKind::Symlink {
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = archive.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    self.sink().write(&buf[..n])?;
                    self.bytes += n as u64;
                }
            }
            self.sink().finish_entry()?;
            self.entries += 1;
        }
        Ok(())
    }

    /// Finish the archive and flush it to disk.
    pub fn finish(mut self) -> Result<()> {
        let mut w = self
            .inner
            .take()
            .ok_or_else(|| Error::invalid_state("writer finished"))?;
        w.finish()?;
        drop(w);
        let volume_size = match self.options.volume {
            VolumeMode::Off => None,
            VolumeMode::On { size } | VolumeMode::Memory { size } => Some(size),
        };
        if let Some(size) = volume_size {
            crate::volume::split_file_named(&self.path, size, self.format)?;
        }
        Ok(())
    }

    /// Finish an in-memory writer and return the archive bytes.
    pub fn finish_to_vec(mut self) -> Result<Vec<u8>> {
        let mut w = self
            .inner
            .take()
            .ok_or_else(|| Error::invalid_state("writer finished"))?;
        w.finish()?;
        drop(w);
        let sink = self.memory.take().ok_or_else(|| {
            Error::invalid_state("finish_to_vec is only valid for create_in_memory writers")
        })?;
        let out = sink.0.borrow().get_ref().clone();
        Ok(out)
    }
}

/// Open an existing file at its current end and create an archive writer
/// there.  Used by the SFX builder so that ZIP offsets include the stub.
pub(crate) fn writer_from_file(path: &Path, options: WriteOptions) -> Result<ArchiveWriter> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(std::io::SeekFrom::End(0))?;
    let writer = open_format_writer(options.format, file, &options)?;
    Ok(ArchiveWriter {
        inner: Some(writer),
        format: options.format,
        path: path.to_path_buf(),
        options,
        entries: 0,
        bytes: 0,
        memory: None,
    })
}

/// Writer for a single-stream compressed file.
struct SingleStreamWriter {
    codec: Option<Box<dyn crate::codec::DynCodec>>,
    level: CompressionLevel,
    out: Option<Box<dyn Write>>,
    format: Format,
}

impl SingleStreamWriter {
    fn new(method: CompressionMethod, level: CompressionLevel, format: Format) -> Result<Self> {
        let codec = crate::codec::codec_for(method)
            .ok_or_else(|| Error::UnsupportedFormat(method.name()))?;
        Ok(Self {
            codec: Some(codec),
            level,
            out: None,
            format,
        })
    }

    fn start<W: Write + 'static>(&mut self, w: W) -> Result<()> {
        #[cfg(feature = "deflate")]
        if self.format == Format::Gzip {
            self.out = Some(Box::new(crate::codec::gzip::GzEncoder::new(w, 6)));
            return Ok(());
        }
        let codec = self
            .codec
            .as_ref()
            .ok_or_else(|| Error::invalid_state("stream writer closed"))?;
        self.out = Some(codec.compress(Box::new(w), self.level)?);
        Ok(())
    }
}

impl FormatWriter for SingleStreamWriter {
    fn start_entry(&mut self, _meta: &EntryMetadata) -> Result<()> {
        Ok(())
    }
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let w = self
            .out
            .as_mut()
            .ok_or_else(|| Error::invalid_state("stream writer closed"))?;
        w.write_all(buf)?;
        Ok(buf.len())
    }
    fn finish_entry(&mut self) -> Result<()> {
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        if let Some(mut w) = self.out.take() {
            w.flush()?;
        }
        Ok(())
    }
}

fn open_format_writer<W: Write + Seek + 'static>(
    format: Format,
    w: W,
    options: &WriteOptions,
) -> Result<Box<dyn FormatWriter>> {
    use crate::format::*;
    let boxed: Box<dyn FormatWriter> = match format {
        #[cfg(feature = "fmt-zip")]
        Format::Zip => {
            let mut zw = zip::ZipWriter::new(w)?
                .method(options.method)
                .level(options.level)
                .encryption(options.encryption);
            if let Some(p) = &options.password {
                zw = zw.password(p.clone());
            }
            if let Some(c) = &options.comment {
                zw = zw.comment(c.clone());
            }
            Box::new(zw)
        }
        #[cfg(feature = "fmt-7z")]
        Format::SevenZ => {
            let mut zw = sevenz::SevenZWriter::new(w)
                .level(options.level)
                .solid(options.solid);
            if let Some(p) = &options.password {
                zw = zw.password(p.clone());
            }
            Box::new(zw)
        }
        #[cfg(feature = "fmt-tar")]
        Format::Tar => Box::new(tar::TarWriter::new(w)),
        #[cfg(all(feature = "fmt-tar", feature = "deflate"))]
        Format::TarGzip => Box::new(tar::TarWriter::new(crate::codec::gzip::GzEncoder::new(
            w, 6,
        ))),
        #[cfg(all(feature = "fmt-tar", feature = "bzip2"))]
        Format::TarBz2 => Box::new(tar::TarWriter::new(crate::codec::bzip2::BzEncoder::new(
            w, 6,
        ))),
        #[cfg(feature = "fmt-tar")]
        Format::TarXz => Box::new(tar::TarWriter::new(crate::codec::xz::XzEncoder::new(w, 6))),
        #[cfg(all(feature = "fmt-tar", feature = "zstd"))]
        Format::TarZstd => Box::new(tar::TarWriter::new(crate::codec::zstd::ZstdEncoder::new(
            w, 6,
        ))),
        #[cfg(feature = "fmt-cpio")]
        Format::Cpio => Box::new(cpio::CpioWriter::new(w)),
        Format::Asar => Box::new(asar::AsarWriter::new(w)),
        #[cfg(feature = "fmt-egg")]
        Format::Egg
            if options.password.is_some()
                || options.encryption != crate::encryption::EncryptionMethod::None =>
        {
            return Err(Error::unsupported_format(
                "egg: encryption on write unsupported",
            ))
        }
        #[cfg(feature = "fmt-egg")]
        Format::Egg => {
            let mut ew = egg::EggWriter::new(w)?;
            ew.set_solid(options.solid);
            Box::new(ew)
        }
        #[cfg(feature = "fmt-rar")]
        Format::Rar => Box::new(rar::RarWriter::new(w)),
        #[cfg(feature = "fmt-arj")]
        Format::Arj => Box::new(arj::ArjWriter::new(w)),
        #[cfg(feature = "fmt-cab")]
        Format::Cab => Box::new(cab::CabWriter::new(w)),
        #[cfg(feature = "fmt-lzh")]
        Format::Lzh => Box::new(lzh::LzhWriter::new(w)),
        #[cfg(feature = "fmt-tar")]
        Format::Deb => Box::new(deb::DebWriter::new(w)),
        #[cfg(feature = "fmt-cpio")]
        Format::Rpm => Box::new(rpm::RpmWriter::new(w)),
        #[cfg(feature = "fmt-iso")]
        Format::Iso => Box::new(iso::IsoWriter::new(w)),
        Format::Img => Box::new(img::ImgWriter::new(w)),
        #[cfg(feature = "fmt-wim")]
        Format::Wim => Box::new(wim::WimWriter::new(w)),
        Format::Msi => Box::new(msi::MsiWriter::new(w)),
        Format::Udf => Box::new(udf::UdfWriter::new(w)),
        Format::Nsis => Box::new(nsis::NsisWriter::new(w)),
        _ => {
            let method = super::single_stream_codec(format)
                .ok_or_else(|| Error::UnsupportedFormat(format.name()))?;
            let mut sw = SingleStreamWriter::new(method, options.level, format)?;
            sw.start(w)?;
            Box::new(sw)
        }
    };
    Ok(boxed)
}
