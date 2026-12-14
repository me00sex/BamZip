//! BamArc 라이브러리 어댑터: ZIP/TAR 를 제외한 나머지 포맷의 읽기·쓰기를 담당한다.
//!
//! BamArc 는 아카이브 전체를 한 번에 풀거나 만드는 API를 제공하므로,
//! 읽기 쪽은 7-Zip 리더처럼 임시 폴더에 한 번 풀어 놓고 항목을 옮기거나 복사한다.
//! 진행률과 취소는 스레드를 나눠 BamArc 콜백 스냅샷을 BamZip 의 `Progress` 로 옮긴다.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::archive::{ArchiveReader, ArchiveWriter, ExtractJob, ExtractOptions};
use crate::entry::{Entry, Progress};
use crate::error::{Error, Result, cancelled};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_name(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

fn staged(staging: &Path, member: &str) -> PathBuf {
    let mut path = staging.to_path_buf();
    for part in member.split('/').filter(|p| !p.is_empty()) {
        path.push(part);
    }
    path
}

fn move_file(src: &Path, dst: &Path) -> Result<()> {
    if fs::rename(src, dst).is_err() {
        fs::copy(src, dst)?;
        let _ = fs::remove_file(src);
    }
    Ok(())
}

#[derive(Default)]
struct Snapshot {
    done_bytes: u64,
    done_files: u64,
    total_files: u64,
    total_bytes: u64,
}

fn map_error(e: bamarc::Error) -> Error {
    // Some engines only mention the password inside a backend message;
    // surface those as PasswordRequired so the UI can prompt for it.
    let looks_like_password = |msg: &str| {
        let m = msg.to_lowercase();
        m.contains("password") || m.contains("암호")
    };
    match e {
        bamarc::Error::Cancelled => cancelled(),
        bamarc::Error::Password => Error::PasswordRequired("암호가 필요하거나 틀렸습니다.".into()),
        bamarc::Error::UnsupportedFormat(m) => Error::Unsupported(m),
        bamarc::Error::UnsupportedMethod(m) => Error::Unsupported(m),
        bamarc::Error::Io(io) => Error::Io(io),
        bamarc::Error::LimitExceeded(m) => Error::Archive(format!("크기 제한을 초과했습니다: {m}")),
        bamarc::Error::InvalidArchive(m) if looks_like_password(&m) => {
            Error::PasswordRequired("암호가 필요하거나 틀렸습니다.".into())
        }
        bamarc::Error::InvalidArchive(m) => Error::Archive(m),
        bamarc::Error::Backend(m) if looks_like_password(&m) => {
            Error::PasswordRequired("암호가 필요하거나 틀렸습니다.".into())
        }
        bamarc::Error::Backend(m) => Error::Archive(m),
    }
}

/// BamArc 작업을 별도 스레드에서 실행하며 진행률 스냅샷을 `progress` 로 옮긴다.
fn run_with_progress<F>(progress: &mut Progress, password: Option<String>, f: F) -> Result<()>
where
    F: FnOnce(bamarc::Options) -> std::result::Result<(), bamarc::Error> + Send,
{
    let snapshot = Arc::new(Mutex::new(Snapshot::default()));
    let uni_token = bamarc::CancelToken::new();
    let my_token = progress.token();

    let result = std::thread::scope(|scope| {
        let snap = Arc::clone(&snapshot);
        let token = uni_token.clone();
        let handle = scope.spawn(move || {
            let mut options = bamarc::Options::default();
            if let Some(pw) = &password {
                options.password = Some(bamarc::Password::new(pw.as_bytes()));
            }
            options.cancel = token;
            options.progress = Some(Arc::new(move |p: bamarc::Progress| {
                if my_token.is_cancelled() {
                    return bamarc::Control::Cancel;
                }
                let mut g = snap.lock().unwrap();
                g.done_bytes = p.current;
                if p.total > 0 {
                    g.total_bytes = p.total;
                }
                g.done_files = p.entry as u64;
                if p.entries > 0 {
                    g.total_files = p.entries as u64;
                }
                bamarc::Control::Continue
            }));
            f(options)
        });
        loop {
            {
                let g = snapshot.lock().unwrap();
                progress.done_bytes = g.done_bytes;
                progress.done_files = g.done_files;
                if g.total_files > 0 {
                    progress.total_files = g.total_files;
                }
                if g.total_bytes > 0 {
                    progress.total_bytes = g.total_bytes;
                }
            }
            progress.notify();
            if progress.is_cancelled() {
                uni_token.cancel();
            }
            if handle.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        match handle.join() {
            Ok(r) => r,
            Err(_) => Err(bamarc::Error::Backend("작업 스레드가 실패했습니다.".into())),
        }
    });

    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            if progress.is_cancelled() {
                Err(cancelled())
            } else {
                Err(map_error(e))
            }
        }
    }
}

pub struct BamArcReader {
    path: PathBuf,
    password: Option<String>,
    format_name: String,
    entries: Vec<Entry>,
    staged_cache: Option<TempDir>,
}

impl BamArcReader {
    pub fn open(path: &Path, password: Option<&str>, format_name: &str) -> Result<Self> {
        let password = password.filter(|p| !p.is_empty()).map(str::to_owned);
        let mut options = bamarc::Options::default();
        if let Some(pw) = &password {
            options.password = Some(bamarc::Password::new(pw.as_bytes()));
        }
        let listed = bamarc::BamArc::list_with(path, &options).map_err(map_error)?;
        let entries = listed
            .into_iter()
            .filter(|e| !e.path.as_os_str().is_empty())
            .enumerate()
            .map(|(index, e)| {
                let path = e.path.to_string_lossy().replace('\\', "/");
                Entry {
                    raw_name: path.as_bytes().to_vec(),
                    is_dir: e.is_dir,
                    path,
                    size: e.size,
                    compressed_size: e.compressed_size,
                    mtime: None,
                    crc: e.crc32,
                    encrypted: e.encrypted,
                    method: if e.is_dir {
                        "폴더".into()
                    } else {
                        format_name.to_owned()
                    },
                    index,
                }
            })
            .collect();
        Ok(Self {
            path: path.to_path_buf(),
            password,
            format_name: format_name.to_owned(),
            entries,
            staged_cache: None,
        })
    }

    fn ensure_staged(&mut self, progress: &mut Progress) -> Result<&Path> {
        if self.staged_cache.is_none() {
            let dir = std::env::temp_dir().join(temp_name("bamzip-bamarc"));
            fs::create_dir_all(&dir)?;
            let path = self.path.clone();
            let password = self.password.clone();
            let result = run_with_progress(progress, password, |options| {
                bamarc::BamArc::extract_with(&path, &dir, &options).map(|_| ())
            });
            match result {
                Ok(()) => self.staged_cache = Some(TempDir(dir)),
                Err(e) => {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(e);
                }
            }
        }
        Ok(&self.staged_cache.as_ref().unwrap().0)
    }
}

impl ArchiveReader for BamArcReader {
    fn path(&self) -> &Path {
        &self.path
    }

    fn format_name(&self) -> &str {
        &self.format_name
    }

    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn encoding(&self) -> &str {
        "utf-8"
    }

    fn set_encoding(&mut self, _encoding: &str) -> Result<()> {
        Ok(())
    }

    fn can_change_encoding(&self) -> bool {
        false
    }

    fn extract(
        &mut self,
        dest_dir: &Path,
        options: ExtractOptions<'_>,
        progress: &mut Progress,
    ) -> Result<Vec<PathBuf>> {
        let targets = options
            .members
            .map_or_else(|| self.entries.clone(), <[Entry]>::to_vec);
        let mut job = ExtractJob::new(
            dest_dir,
            &self.entries,
            &targets,
            options.strip_root,
            options.on_conflict,
            progress,
        )?;

        let staging = TempDir(dest_dir.join(format!(".{}", temp_name("bamzip-bamarc-tmp"))));
        fs::create_dir_all(&staging.0)?;
        let archive = self.path.clone();
        let password = self.password.clone();
        run_with_progress(job.progress, password, |opts| {
            bamarc::BamArc::extract_with(&archive, &staging.0, &opts).map(|_| ())
        })?;

        job.progress.done_files = 0;
        for entry in &targets {
            let source = staged(&staging.0, &entry.path);
            if source.symlink_metadata().is_err() {
                job.progress.advance(0, 1)?;
                continue;
            }
            job.process(entry, |dest, _| move_file(&source, dest))?;
        }
        Ok(job.finish())
    }

    fn extract_one(&mut self, entry: &Entry, dest: &Path, progress: &mut Progress) -> Result<()> {
        let staging = self.ensure_staged(progress)?.to_path_buf();
        let source = staged(&staging, &entry.path);
        if source.is_file() {
            fs::copy(&source, dest)?;
        }
        Ok(())
    }

    fn read_bytes(&mut self, entry: &Entry) -> Result<Vec<u8>> {
        let mut progress = Progress::new();
        let staging = self.ensure_staged(&mut progress)?.to_path_buf();
        let source = staged(&staging, &entry.path);
        fs::read(&source)
            .map_err(|_| Error::Archive(format!("항목을 읽지 못했습니다: {}", entry.path)))
    }

    fn test(&mut self, progress: &mut Progress) -> Result<Vec<String>> {
        match self.ensure_staged(progress) {
            Ok(_) => Ok(Vec::new()),
            Err(e) if e.is_password() || e.is_cancelled() => Err(e),
            Err(e) => Ok(vec![e.to_string()]),
        }
    }
}

/// BamArc 로 만드는 쓰기 전용 아카이브 (7Z, TAR.ZSTD, 단일 스트림, WIM, SFX 등).
pub struct BamArcWriter {
    output: PathBuf,
    password: Option<String>,
    level: i32,
    format: bamarc::Format,
    volume_size: Option<u64>,
}

impl BamArcWriter {
    pub fn new(output: &Path, level: i32, password: Option<&str>) -> Result<Self> {
        Self::new_with_volume(output, level, password, None)
    }

    pub fn new_with_volume(
        output: &Path,
        level: i32,
        password: Option<&str>,
        volume_size: Option<u64>,
    ) -> Result<Self> {
        let mut format = bamarc::BamArc::format_from_path(output);
        // `.sfx` is a BamZip-side alias for the SFX executable format.
        let lower = output.to_string_lossy().to_lowercase();
        if format.is_none() && lower.ends_with(".sfx") {
            format = Some(bamarc::Format::Sfx);
        }
        let format = format
            .filter(|f| bamarc::BamArc::creatable(*f))
            .ok_or_else(|| Error::Unsupported(format!("만들 수 없는 형식입니다: {}", output.display())))?;
        Ok(Self {
            output: output.to_path_buf(),
            password: password.filter(|p| !p.is_empty()).map(str::to_owned),
            level,
            format,
            volume_size: volume_size.filter(|s| *s > 0),
        })
    }
}

impl ArchiveWriter for BamArcWriter {
    fn format_name(&self) -> &str {
        match self.format {
            bamarc::Format::Zip => "ZIP",
            bamarc::Format::SevenZ => "7Z",
            bamarc::Format::Tar => "TAR",
            bamarc::Format::TarBzip2 => "TAR.BZ2",
            bamarc::Format::TarXz => "TAR.XZ",
            bamarc::Format::TarZstd => "TAR.ZST",
            bamarc::Format::Gzip => "GZ",
            bamarc::Format::Bzip2 => "BZ2",
            bamarc::Format::Xz => "XZ",
            bamarc::Format::Zstd => "ZSTD",
            bamarc::Format::Wim => "WIM",
            bamarc::Format::Sfx => "SFX",
            bamarc::Format::Rar => "RAR",
            bamarc::Format::Egg => "EGG",
            bamarc::Format::Arj => "ARJ",
            bamarc::Format::Lzh => "LZH",
            bamarc::Format::Cab => "CAB",
            bamarc::Format::Iso => "ISO",
            bamarc::Format::Deb => "DEB",
            bamarc::Format::Rpm => "RPM",
            bamarc::Format::Msi => "MSI",
            bamarc::Format::Nsis => "NSIS",
            bamarc::Format::Udf => "UDF",
            bamarc::Format::Img => "IMG",
            bamarc::Format::Asar => "ASAR",
            bamarc::Format::Cpio => "CPIO",
            bamarc::Format::Lz4 => "LZ4",
            bamarc::Format::Lz5 => "LZ5",
            bamarc::Format::Lizard => "Lizard",
            bamarc::Format::Brotli => "Brotli",
            bamarc::Format::Lzma => "LZMA",
            _ => "기타",
        }
    }

    fn supports_password(&self) -> bool {
        matches!(self.format, bamarc::Format::SevenZ | bamarc::Format::Zip)
    }

    fn write(&mut self, items: &[(PathBuf, String)], progress: &mut Progress) -> Result<()> {
        // Stage inputs under their archive names so BamArc sees the same tree.
        // Stage on the output volume and hard-link files (copy only as a
        // fallback), so staging costs no data copying in the common case.
        if let Some(parent) = self.output.parent() {
            fs::create_dir_all(parent)?;
        }
        let stage_root = self
            .output
            .parent()
            .map(|p| p.join(format!(".{}", temp_name("bamzip-stage"))))
            .unwrap_or_else(|| std::env::temp_dir().join(temp_name("bamzip-stage")));
        let stage = TempDir(stage_root);
        fs::create_dir_all(&stage.0)?;
        progress.total_files = items.len() as u64;
        progress.total_bytes = items
            .iter()
            .filter(|(src, _)| src.is_file())
            .filter_map(|(src, _)| fs::metadata(src).ok())
            .map(|m| m.len())
            .sum();
        for (src, arcname) in items {
            progress.check_cancel()?;
            let mut dest = stage.0.clone();
            for part in arcname.split('/').filter(|p| !p.is_empty()) {
                dest.push(part);
            }
            if src.is_dir() {
                fs::create_dir_all(&dest)?;
            } else {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::hard_link(src, &dest).is_err() {
                    fs::copy(src, &dest)?;
                }
            }
            progress.advance(0, 1)?;
        }

        let tmp_root = TempDir(std::env::temp_dir().join(temp_name("bamzip-out")));
        fs::create_dir_all(&tmp_root.0)?;
        let mut tmp_output = tmp_root
            .0
            .join(self.output.file_name().unwrap_or_default());
        if matches!(self.format, bamarc::Format::Sfx) {
            tmp_output.set_extension("exe");
        }
        let stage_path = stage.0.clone();
        // Single-stream formats (GZ/BZ2/XZ/ZSTD) take exactly one file input.
        let single_stream = matches!(
            self.format,
            bamarc::Format::Gzip
                | bamarc::Format::Bzip2
                | bamarc::Format::Xz
                | bamarc::Format::Zstd
                | bamarc::Format::Lz4
                | bamarc::Format::Lz5
                | bamarc::Format::Lizard
                | bamarc::Format::Brotli
                | bamarc::Format::Lzma
                | bamarc::Format::Ppmd
                | bamarc::Format::Deflate64
                | bamarc::Format::Z
        );
        let input_path: PathBuf = if single_stream {
            let files: Vec<&(PathBuf, String)> = items.iter().filter(|(src, _)| src.is_file()).collect();
            if files.len() != 1 {
                return Err(Error::Archive(
                    "단일 파일 압축 형식은 파일 하나만 받을 수 있습니다.".into(),
                ));
            }
            let mut p = stage.0.clone();
            for part in files[0].1.split('/').filter(|s| !s.is_empty()) {
                p.push(part);
            }
            p
        } else {
            stage_path.clone()
        };
        let password = self.password.clone();
        run_with_progress(progress, password.clone(), |options| {
            let mut opts = options;
            if self.level >= 0 {
                opts.level = Some(self.level.min(9) as u32);
            }
            if matches!(self.format, bamarc::Format::Zip) && password.is_some() {
                opts.cipher = Some(bamarc::Cipher::Aes256);
            }
            if let Some(bytes) = self.volume_size {
                if !matches!(self.format, bamarc::Format::Sfx) {
                    opts.volume = Some(bamarc::Volume { bytes });
                }
            }
            bamarc::BamArc::create(&tmp_output)?
                .options(opts)
                .add_path(&input_path)?
                .finish()
        })?;

        if let Some(parent) = self.output.parent() {
            fs::create_dir_all(parent)?;
        }
        // 본편과 분할 볼륨을 모두 출력 폴더로 옮긴다.
        let out_dir = self
            .output
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut moved: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&tmp_root.0)? {
            let entry = entry?;
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let dest = out_dir.join(entry.file_name());
            fs::rename(&src, &dest).or_else(|_| fs::copy(&src, &dest).map(|_| ()))?;
            moved.push(dest);
        }
        if !moved.iter().any(|p| p == &self.output) {
            return Err(Error::Archive(
                "만든 아카이브를 찾을 수 없습니다.".into(),
            ));
        }
        Ok(())
    }
}
