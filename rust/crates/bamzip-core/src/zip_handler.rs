//! ZIP 읽기/쓰기. 암호 방식은 선택할 수 있으며(ZIP 2.0 기본),
//! AES-128/AES-256 도 쓸 수 있다.
//!
//! 실제 ZIP 처리와 암호화는 벤더링한 ziplib 엔진(bamarc-format)에 맡기고,
//! 이 파일은 인코딩 재해석과 진행률/취소 같은 BamZip 쪽 정책을 얹는다.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::datetime::NaiveDateTime;
use ziplib::encryption::EncryptionMethod as EngineEncryption;
use ziplib::format::zip::{ZipReader as EngineZipReader, ZipWriter as EngineZipWriter};
use ziplib::{
    CompressionLevel, CompressionMethod as EngineMethod, EntryKind, EntryMetadata, FileTimes,
};

use crate::archive::{ArchiveReader, ArchiveWriter, write_atomically};
use crate::encoding::{decode_with, detect_archive_encoding};
use crate::entry::{Entry, Progress, ProgressReader, copy_mapped};
use crate::error::{Error, Result};
use crate::formats::Encryption;

fn method_name(code: u16) -> String {
    match code {
        0 => "저장".into(),
        8 => "Deflate".into(),
        9 => "Deflate64".into(),
        12 => "BZip2".into(),
        14 => "LZMA".into(),
        93 => "Zstandard".into(),
        95 => "XZ".into(),
        98 => "PPMd".into(),
        other => format!("방식 {other}"),
    }
}

/// 엔진 오류를 BamZip 오류로 바꾼다. 암호 관련 오류는 항목 경로를 붙인다.
fn engine_error(err: ziplib::Error, path: &str, encrypted: bool) -> Error {
    match err {
        ziplib::Error::Io(e) => Error::from(e),
        ziplib::Error::PasswordRequired => {
            Error::PasswordRequired(format!("암호가 필요합니다: {path}"))
        }
        ziplib::Error::PasswordIncorrect
        | ziplib::Error::ZipCryptoValidation
        | ziplib::Error::AesAuthentication => {
            let _ = encrypted;
            Error::PasswordRequired(format!("암호가 틀렸습니다: {path}"))
        }
        other => Error::Archive(format!("ZIP 처리 오류: {other}")),
    }
}

/// 쓰기 중 엔진 오류를 BamZip 오류로 바꾼다.
fn write_engine_error(err: ziplib::Error) -> Error {
    match err {
        ziplib::Error::Io(e) => Error::from(e),
        ziplib::Error::PasswordRequired => Error::PasswordRequired("암호가 필요합니다.".into()),
        ziplib::Error::PasswordIncorrect
        | ziplib::Error::ZipCryptoValidation
        | ziplib::Error::AesAuthentication => Error::PasswordRequired("암호가 틀렸습니다.".into()),
        other => Error::Archive(format!("ZIP 처리 오류: {other}")),
    }
}

/// 중앙 디렉터리에서 읽은 항목 정보. 인코딩을 바꿀 때 다시 쓴다.
struct RawInfo {
    name: Vec<u8>,
    utf8: bool,
    size: u64,
    compressed: u64,
    mtime: Option<NaiveDateTime>,
    dir_flag: bool,
    crc: u32,
    encrypted: bool,
    method: u16,
}

pub struct ZipReader {
    path: PathBuf,
    archive: EngineZipReader<BufReader<File>>,
    password: Option<String>,
    encoding: String,
    raws: Vec<RawInfo>,
    entries: Vec<Entry>,
}

impl ZipReader {
    pub const EXTENSIONS: &'static [&'static str] = &[
        ".zip", ".zipx", ".jar", ".apk", ".epub", ".docx", ".xlsx", ".pptx",
    ];

    pub fn open(path: &Path, password: Option<&str>) -> Result<Self> {
        let password = password.filter(|p| !p.is_empty()).map(str::to_owned);
        let file = File::open(path)?;
        let mut archive = EngineZipReader::new(BufReader::new(file))
            .map_err(|e| Error::Archive(format!("ZIP 파일을 열 수 없습니다: {e}")))?;
        if let Some(pw) = &password {
            archive = archive.with_password(pw.as_bytes().to_vec());
        }

        let mut raws = Vec::with_capacity(archive.entries().len());
        for ce in archive.entries() {
            raws.push(RawInfo {
                name: ce.name_raw.clone(),
                utf8: ce.utf8,
                size: ce.meta.size,
                compressed: ce.meta.compressed_size,
                mtime: epoch_to_naive(ce.meta.times.mtime),
                dir_flag: ce.is_dir || ce.meta.kind == EntryKind::Directory,
                crc: ce.meta.crc32,
                encrypted: ce.meta.encryption != EngineEncryption::None,
                // 규격상의 방식 번호(APPNOTE 4.4.5). AES 항목도 실제 방식을 돌려준다.
                method: ce.method_raw,
            });
        }

        // 인코딩은 아카이브 전체를 보고 한 번에 정한다.
        let legacy = raws.iter().filter(|r| !r.utf8).map(|r| r.name.as_slice());
        let encoding = detect_archive_encoding(legacy).to_owned();

        let mut reader = Self {
            path: path.to_path_buf(),
            archive,
            password,
            encoding,
            raws,
            entries: Vec::new(),
        };
        reader.rebuild_entries();
        Ok(reader)
    }

    fn rebuild_entries(&mut self) {
        self.entries = self
            .raws
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                let name = if raw.utf8 {
                    String::from_utf8_lossy(&raw.name).into_owned()
                } else {
                    decode_with(&raw.name, &self.encoding)
                };
                let name = name.replace('\\', "/");
                let is_dir = raw.dir_flag || name.ends_with('/');
                Entry {
                    path: if is_dir {
                        name.trim_end_matches('/').to_owned()
                    } else {
                        name
                    },
                    size: raw.size,
                    compressed_size: raw.compressed,
                    mtime: raw.mtime,
                    is_dir,
                    crc: (!is_dir).then_some(raw.crc),
                    encrypted: raw.encrypted,
                    method: method_name(raw.method),
                    raw_name: raw.name.clone(),
                    index,
                }
            })
            .collect();
    }

    /// 항목을 열어 읽기 함수에 넘긴다. 암호 처리를 한곳에 모았다.
    fn with_member<T>(
        &mut self,
        entry: &Entry,
        read: impl FnOnce(&mut dyn Read, &dyn Fn(io::Error) -> Error) -> Result<T>,
    ) -> Result<T> {
        let path = entry.path.clone();
        let encrypted = entry.encrypted;
        if encrypted && self.password.is_none() {
            return Err(Error::PasswordRequired(format!(
                "암호가 필요합니다: {path}"
            )));
        }
        let mut member = self
            .archive
            .entry_reader(entry.index)
            .map_err(|e| engine_error(e, &path, encrypted))?;

        // 암호가 틀려도 검증 바이트를 우연히 통과할 수 있다(ZipCrypto 는 1/256).
        // 그러면 읽는 도중 CRC/HMAC 오류가 난다.
        let on_read_error = move |e: io::Error| {
            if encrypted {
                Error::PasswordRequired(format!("암호가 틀렸습니다: {path}"))
            } else {
                Error::Archive(format!("{path}: {e}"))
            }
        };
        read(&mut member, &on_read_error)
    }
}

impl ArchiveReader for ZipReader {
    fn path(&self) -> &Path {
        &self.path
    }

    fn format_name(&self) -> &str {
        "ZIP"
    }

    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn encoding(&self) -> &str {
        &self.encoding
    }

    fn set_encoding(&mut self, encoding: &str) -> Result<()> {
        if encoding != self.encoding {
            encoding.clone_into(&mut self.encoding);
            self.rebuild_entries();
        }
        Ok(())
    }

    fn extract_one(&mut self, entry: &Entry, dest: &Path, progress: &mut Progress) -> Result<()> {
        self.with_member(entry, |src, on_err| {
            let mut out = BufWriter::new(File::create(dest)?);
            copy_mapped(src, &mut out, progress, on_err)?;
            out.flush()?;
            Ok(())
        })
    }

    fn read_bytes(&mut self, entry: &Entry) -> Result<Vec<u8>> {
        self.with_member(entry, |src, on_err| {
            let mut buf = Vec::with_capacity(entry.size.min(64 << 20) as usize);
            copy_mapped(src, &mut buf, &mut Progress::new(), on_err)?;
            Ok(buf)
        })
    }

    fn test(&mut self, progress: &mut Progress) -> Result<Vec<String>> {
        let files: Vec<Entry> = self.entries.iter().filter(|e| !e.is_dir).cloned().collect();
        progress.total_files = files.len() as u64;
        progress.total_bytes = files.iter().map(|e| e.size).sum();

        let mut bad = Vec::new();
        for entry in &files {
            progress.set_current(&entry.path);
            let result = self.with_member(entry, |src, on_err| {
                copy_mapped(src, &mut io::sink(), progress, on_err).map(drop)
            });
            match result {
                Ok(()) => {}
                Err(e) if e.is_cancelled() => return Err(e),
                Err(_) => bad.push(entry.path.clone()),
            }
            progress.advance(0, 1)?;
        }
        Ok(bad)
    }
}

/// ZIP 압축 방식 (생성용 선택지).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZipCompression {
    /// 압축 안 함.
    Store,
    /// Deflate (기본).
    #[default]
    Deflate,
    /// BZip2.
    Bzip2,
    /// Zstandard (ZIP 확장 방식 93).
    Zstd,
    /// XZ (ZIP 확장 방식 95).
    Xz,
    /// PPMd.
    Ppmd,
}

impl ZipCompression {
    // Deflate64/LZMA 는 선택지에서 제외한다.
    pub const ALL: [ZipCompression; 6] = [
        ZipCompression::Store,
        ZipCompression::Deflate,
        ZipCompression::Bzip2,
        ZipCompression::Zstd,
        ZipCompression::Xz,
        ZipCompression::Ppmd,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ZipCompression::Store => "저장 (압축 안 함)",
            ZipCompression::Deflate => "Deflate",
            ZipCompression::Bzip2 => "BZip2",
            ZipCompression::Zstd => "Zstandard",
            ZipCompression::Xz => "XZ",
            ZipCompression::Ppmd => "PPMd",
        }
    }

    fn compression_method(self) -> EngineMethod {
        match self {
            ZipCompression::Store => EngineMethod::Store,
            ZipCompression::Deflate => EngineMethod::Deflate,
            ZipCompression::Bzip2 => EngineMethod::BZip2,
            ZipCompression::Zstd => EngineMethod::Zstd,
            ZipCompression::Xz => EngineMethod::Xz,
            ZipCompression::Ppmd => EngineMethod::Ppmd,
        }
    }
}

pub struct ZipWriter {
    path: PathBuf,
    level: i32,
    password: Option<String>,
    cipher: Encryption,
    method: ZipCompression,
    volume_size: Option<u64>,
}

impl ZipWriter {
    /// level: 0 이면 저장만, 1~9 는 Deflate 강도.
    /// 암호를 주면 AES-256 으로 암호화한다 (기존 동작 유지).
    pub fn new(path: &Path, level: i32, password: Option<&str>) -> Self {
        Self::new_with_cipher(
            path,
            level,
            password,
            Encryption::Aes256,
            ZipCompression::Deflate,
        )
    }

    /// 암호 방식과 압축 방식을 지정해 만든다.
    pub fn new_with_cipher(
        path: &Path,
        level: i32,
        password: Option<&str>,
        cipher: Encryption,
        method: ZipCompression,
    ) -> Self {
        Self {
            path: path.to_path_buf(),
            level,
            password: password.filter(|p| !p.is_empty()).map(str::to_owned),
            cipher,
            method,
            volume_size: None,
        }
    }

    /// 분할 크기(바이트). 지정하면 완성 파일을 볼륨으로 나눈다.
    pub fn volume_size(mut self, size: Option<u64>) -> Self {
        self.volume_size = size.filter(|s| *s > 0);
        self
    }
}

impl ArchiveWriter for ZipWriter {
    fn format_name(&self) -> &str {
        "ZIP"
    }

    fn supports_password(&self) -> bool {
        true
    }

    fn write(&mut self, items: &[(PathBuf, String)], progress: &mut Progress) -> Result<()> {
        progress.total_files = items.len() as u64;
        progress.total_bytes = items
            .iter()
            .filter(|(s, _)| s.is_file())
            .map(|(s, _)| file_size(s))
            .sum();

        let method = if self.level <= 0 || self.method == ZipCompression::Store {
            EngineMethod::Store
        } else {
            self.method.compression_method()
        };
        let level = CompressionLevel::from_u8(self.level.clamp(1, 9) as u8);
        let password = self.password.clone();
        let encryption = if password.is_some() {
            match self.cipher {
                Encryption::Zip2 => EngineEncryption::ZipCrypto,
                Encryption::Aes128 => EngineEncryption::Aes128,
                Encryption::Aes192 => EngineEncryption::Aes192,
                Encryption::Aes256 => EngineEncryption::Aes256,
            }
        } else {
            EngineEncryption::None
        };

        write_atomically(&self.path, |file| {
            let mut zip = EngineZipWriter::new(BufWriter::new(file))
                .map_err(write_engine_error)?
                .method(method)
                .level(level)
                .encryption(encryption);
            if let Some(pw) = &password {
                zip = zip.password(pw.as_bytes().to_vec());
            }

            for (src, arc) in items {
                progress.check_cancel()?;
                progress.set_current(arc);

                let meta = fs::metadata(src).map_err(|e| {
                    Error::Archive(format!("읽을 수 없는 파일입니다: {} ({e})", src.display()))
                })?;

                if meta.is_dir() {
                    // 엔진은 디렉터리 이름을 그대로 쓰므로 끝에 슬래시를 붙인다.
                    let dir_name = format!("{}/", arc.trim_end_matches('/'));
                    let mut entry_meta = EntryMetadata::directory(dir_name);
                    entry_meta.times = FileTimes::new(zip_epoch(&meta));
                    zip.write_stream(&entry_meta, &mut io::empty())
                        .map_err(write_engine_error)?;
                    progress.advance(0, 1)?;
                    continue;
                }

                let mut entry_meta = EntryMetadata::file(arc.as_str());
                entry_meta.times = FileTimes::new(zip_epoch(&meta));
                // 항목별 방식은 비워 둔다(Store). 엔진 작성기의 기본 방식을 쓴다.
                let input = File::open(src).map_err(|e| {
                    Error::Archive(format!("읽을 수 없는 파일입니다: {} ({e})", src.display()))
                })?;
                let mut reader = ProgressReader {
                    inner: input,
                    progress: &mut *progress,
                };
                zip.write_stream(&entry_meta, &mut reader)
                    .map_err(write_engine_error)?;
                progress.advance(0, 1)?;
            }
            let mut out = zip.into_inner().map_err(write_engine_error)?;
            out.flush()?;
            Ok(())
        })?;
        if let Some(size) = self.volume_size {
            ziplib::volume::split_file_named(&self.path, size, ziplib::Format::Zip)
                .map_err(write_engine_error)?;
        }
        Ok(())
    }
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// 엔진의 에포크 초값을 현지 벽시계 기준으로 되돌린다.
///
/// ZIP 의 DOS 시각은 벽시계인데 엔진은 UTC 로 변환하므로, 읽을 때는
/// UTC 로 해석된 값을 그대로 벽시계로 보고, 쓸 때도 그 짝을 맞춘다.
fn epoch_to_naive(secs: i64) -> Option<NaiveDateTime> {
    if secs == 0 {
        return None;
    }
    Some(NaiveDateTime::from_naive_timestamp(secs, 0))
}

/// 파일의 수정 시각을 ZIP 시각으로. ZIP 은 1980년 이전을 표현하지 못한다.
fn zip_epoch(meta: &fs::Metadata) -> i64 {
    let local: NaiveDateTime = meta
        .modified()
        .map(NaiveDateTime::from_system_time_local)
        .unwrap_or_else(|_| NaiveDateTime::now_local());
    local.naive_timestamp()
}
