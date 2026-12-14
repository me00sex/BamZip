//! Safety helpers shared by every backend.

use std::path::{Component, Path, PathBuf};
use bamarc_api::{Entry, Error, Options, Result};

/// Reject absolute paths, parent traversal, drive prefixes and UNC names.
pub fn safe_join(root: &Path, relative: &Path) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_string_lossy();
                if text.contains('\\') || text == ".." || text == "." {
                    return Err(Error::InvalidArchive(format!("unsafe path component: {text}")));
                }
                out.push(part);
            }
            Component::CurDir => {}
            _ => return Err(Error::InvalidArchive(format!("unsafe path: {}", relative.display()))),
        }
    }
    Ok(out)
}

pub fn entry_path(name: &str) -> Result<PathBuf> {
    let normalized = name.replace('\\', "/");
    let path = Path::new(&normalized);
    if path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::Prefix(_))) {
        return Err(Error::InvalidArchive(format!("unsafe entry name: {name}")));
    }
    Ok(path.to_path_buf())
}

pub fn enforce_limits(entry: &Entry, total_uncompressed: &mut u64, options: &Options) -> Result<()> {
    options.check_cancel()?;
    *total_uncompressed = total_uncompressed.saturating_add(entry.size);
    if *total_uncompressed > options.limits.max_uncompressed {
        return Err(Error::LimitExceeded(format!(
            "uncompressed total exceeds {} bytes", options.limits.max_uncompressed
        )));
    }
    if entry.compressed_size > 0 {
        let ratio = entry.size as f64 / entry.compressed_size as f64;
        if ratio > options.limits.max_ratio {
            return Err(Error::LimitExceeded(format!("compression ratio {ratio:.1} exceeds limit")));
        }
    }
    Ok(())
}

/// Expand a file or directory into a stable, relative file list.
pub fn collect_inputs(paths: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut result = Vec::new();
    for path in paths {
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str())
                .ok_or_else(|| Error::Backend("non-UTF-8 file name".into()))?;
            result.push((path.clone(), name.to_string()));
        } else if path.is_dir() {
            let mut files = Vec::new();
            walk(path, path, &mut files)?;
            files.sort_by(|a, b| a.1.cmp(&b.1));
            result.extend(files);
        } else {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound, path.display().to_string(),
            )));
        }
    }
    Ok(result)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    for item in std::fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        if path.is_dir() {
            walk(root, &path, out)?;
        } else if path.is_file() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let name = relative.to_string_lossy().replace('\\', "/");
            out.push((path, name));
        }
    }
    Ok(())
}

/// 윈도우에서 금지된 파일명 문자를 밑줄로 바꾼 경로를 만든다.
pub fn sanitize_rel_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        let text = component.as_os_str().to_string_lossy();
        let cleaned: String = text.chars().map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() { '_' } else { c }
        }).collect();
        out.push(cleaned);
    }
    out
}


static SPLIT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 완성된 아카이브를 바이트 단위로 나눈다. 첫 조각은 원래 이름을 유지하고 나머지는 .z01부터 붙인다.
pub fn split_output_file(path: &Path, size: u64) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let total = std::fs::metadata(path)?.len();
    if total <= size {
        return Ok(());
    }
    let mut input = std::fs::File::open(path)?;
    let mut written = 0u64;
    let mut index = 0u32;
    let mut first_temp: Option<PathBuf> = None;
    while written < total {
        let take = size.min(total - written);
        let part_path = if index == 0 {
            let temp = path.with_extension(format!(".split-tmp-{}", std::process::id()));
            first_temp = Some(temp.clone());
            temp
        } else {
            path.with_extension(format!("z{:02}", index))
        };
        let mut out = std::fs::File::create(&part_path)?;
        std::io::copy(&mut input.by_ref().take(take), &mut out)?;
        written += take;
        index += 1;
    }
    if let Some(temp) = first_temp {
        std::fs::rename(&temp, path)?;
    }
    Ok(())
}

/// 완성된 파일을 .001 연속 볼륨으로 나눈다. ZIP과 7Z의 네이티브 분할 형식이다.
pub fn split_output_numeric(path: &Path, size: u64) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let total = std::fs::metadata(path)?.len();
    if total <= size {
        return Ok(());
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let base_name = path.file_name().map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| Error::InvalidArchive("split: bad path".to_string()))?;
    let mut input = std::fs::File::open(path)?;
    let mut written = 0u64;
    let mut index = 1u32;
    while written < total {
        let take = size.min(total - written);
        let part_path = dir.join(format!("{base_name}.{index:03}"));
        let mut out = std::fs::File::create(&part_path)?;
        std::io::copy(&mut input.by_ref().take(take), &mut out)?;
        written += take;
        index += 1;
    }
    drop(input);
    std::fs::remove_file(path)?;
    Ok(())
}

/// 분할 조각 목록과 메인 파일명을 구한다.
fn split_parts(archive: &Path) -> Option<(Vec<PathBuf>, String)> {
    let file_name = archive.file_name()?.to_string_lossy().into_owned();
    let ext = archive.extension()?.to_string_lossy().to_ascii_lowercase();
    // .001 같은 숫자 확장자 관례이다.
    if ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
        let stem = file_name.strip_suffix(&format!(".{ext}"))?.to_string();
        let dir = archive.parent().unwrap_or_else(|| Path::new("."));
        let mut parts = Vec::new();
        let mut n = 1u32;
        loop {
            let p = dir.join(format!("{stem}.{n:03}"));
            if p.exists() {
                parts.push(p);
                n += 1;
            } else {
                break;
            }
        }
        if parts.is_empty() {
            return None;
        }
        return Some((parts, stem));
    }
    let is_zpart = ext.len() == 3
        && ext.starts_with('z')
        && ext[1..].bytes().all(|b| b.is_ascii_digit());
    if is_zpart {
        // 메인 파일을 같은 디렉터리에서 찾는다.
        let dir = archive.parent().unwrap_or_else(|| Path::new("."));
        let mut main: Option<PathBuf> = None;
        for entry in std::fs::read_dir(dir).ok()? {
            let p = entry.ok()?.path();
            let e = p.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if e.len() == 3 && e.starts_with('z') && e[1..].bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if p.with_extension("z01") == archive {
                main = Some(p);
                break;
            }
        }
        let main = main?;
        // ZIP 스패닝은 .z01이 먼저고 .zip이 마지막이다. 나머지는 메인 파일이 먼저다.
        let main_is_zip = main.extension().map(|e| e.to_string_lossy().to_ascii_lowercase() == "zip").unwrap_or(false);
        let mut zparts: Vec<PathBuf> = Vec::new();
        let mut n = 1u32;
        loop {
            let p = main.with_extension(format!("z{:02}", n));
            if p.exists() {
                zparts.push(p);
                n += 1;
            } else {
                break;
            }
        }
        let mut parts = if main_is_zip {
            let mut ordered = zparts;
            ordered.push(main.clone());
            ordered
        } else {
            let mut ordered = vec![main.clone()];
            ordered.extend(zparts);
            ordered
        };
        if parts.len() < 2 {
            return None;
        }
        let main_name = main.file_name()?.to_string_lossy().into_owned();
        return Some((parts, main_name));
    }
    // 메인 이름으로 .001 조각을 찾는 경우이다.
    let dir = archive.parent().unwrap_or_else(|| Path::new("."));
    if dir.join(format!("{file_name}.001")).exists() {
        let mut parts = Vec::new();
        let mut n = 1u32;
        loop {
            let p = dir.join(format!("{file_name}.{n:03}"));
            if p.exists() {
                parts.push(p);
                n += 1;
            } else {
                break;
            }
        }
        if parts.len() >= 2 {
            return Some((parts, file_name));
        }
    }
    // 메인 파일을 직접 받은 경우이다.
    if archive.with_extension("z01").exists() {
        let mut zparts: Vec<PathBuf> = Vec::new();
        let mut n = 1u32;
        loop {
            let p = archive.with_extension(format!("z{:02}", n));
            if p.exists() {
                zparts.push(p);
                n += 1;
            } else {
                break;
            }
        }
        let parts = if ext == "zip" {
            let mut ordered = zparts;
            ordered.push(archive.to_path_buf());
            ordered
        } else {
            let mut ordered = vec![archive.to_path_buf()];
            ordered.extend(zparts);
            ordered
        };
        return Some((parts, file_name));
    }
    None
}

/// 분할 아카이브이면 조각을 하나로 합쳐 임시 파일을 돌려준다.
/// 반환한 경로는 cleanup_reassembled로 정리해야 한다.
pub fn reassemble_if_split(archive: &Path) -> Option<PathBuf> {
    let (parts, main_name) = split_parts(archive)?;
    let numeric_single = parts.len() == 1
        && archive.extension()
            .map(|e| e.to_string_lossy().len() == 3 && e.to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
    if parts.len() < 2 && !numeric_single {
        return None;
    }
    let id = SPLIT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("bamarclib-split-{}-{}", std::process::id(), id));
    std::fs::create_dir_all(&root).ok()?;
    let target = root.join(&main_name);
    let mut out = std::fs::File::create(&target).ok()?;
    for part in &parts {
        let mut file = std::fs::File::open(part).ok()?;
        std::io::copy(&mut file, &mut out).ok()?;
    }
    Some(target)
}

/// 재조립 임시 디렉터리를 지운다.
pub fn cleanup_reassembled(temp: &Path) {
    if let Some(parent) = temp.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}
pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

pub fn write_limited<R: Read>(reader: &mut R, writer: &mut dyn std::io::Write, limit: u64) -> Result<u64> {
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        total += n as u64;
        if total > limit {
            return Err(Error::LimitExceeded("stream exceeds size limit".into()));
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(total)
}

use std::io::Read;

// ziplib 오류를 백엔드 오류로 바꾼다.
pub fn ziplib_error(e: ziplib::Error) -> Error {
    use ziplib::Error as ZE;
    match e {
        ZE::Io(io) => Error::Io(io),
        ZE::PasswordRequired
        | ZE::PasswordIncorrect
        | ZE::ZipCryptoValidation
        | ZE::AesAuthentication
        | ZE::LeaAuthentication => Error::Password,
        ZE::UnsupportedEncryption(_) => Error::Password,
        ZE::UnsupportedFormat(msg) => Error::UnsupportedFormat(msg.to_string()),
        ZE::UnsupportedCompression(msg) => Error::UnsupportedMethod(msg),
        ZE::Codec { codec, message } => Error::Backend(format!("{codec}: {message}")),
        other => Error::InvalidArchive(other.to_string()),
    }
}

// 비밀번호가 있으면 비밀번호와 함께 연다.
pub fn ziplib_open(archive: &Path, options: &Options) -> Result<ziplib::ArchiveReader> {
    match &options.password {
        Some(pw) => ziplib::ArchiveReader::with_password(archive, pw.as_str().as_bytes())
            .map_err(ziplib_error),
        None => ziplib::ArchiveReader::open(archive).map_err(ziplib_error),
    }
}

// ziplib 메타데이터를 백엔드 항목으로 바꾼다.
pub fn ziplib_entry(meta: &ziplib::EntryMetadata) -> Result<Entry> {
    Ok(Entry {
        path: entry_path(&meta.name)?,
        size: meta.size,
        compressed_size: meta.compressed_size,
        is_dir: meta.kind == ziplib::EntryKind::Directory,
        crc32: if meta.crc32 != 0 { Some(meta.crc32) } else { None },
        encrypted: meta.encryption != ziplib::EncryptionMethod::None,
    })
}

// ziplib으로 아카이브를 푼다.
pub fn ziplib_extract(archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
    options.check_cancel()?;
    std::fs::create_dir_all(destination)?;
    let mut reader = ziplib_open(archive, options)?;
    let mut total = 0u64;
    let mut result = Vec::new();
    while let Some(meta) = reader.next_entry().map_err(ziplib_error)? {
        options.check_cancel()?;
        let entry = ziplib_entry(&meta)?;
        enforce_limits(&entry, &mut total, options)?;
        if options.limits.max_entries > 0 && result.len() >= options.limits.max_entries {
            return Err(Error::LimitExceeded("too many entries".into()));
        }
        result.push(entry.clone());
        let data = reader.read_to_end().map_err(ziplib_error)?;
        let target = safe_join(destination, &entry.path)?;
        if entry.is_dir {
            std::fs::create_dir_all(&target)?;
        } else {
            ensure_parent(&target)?;
            let mut out = std::fs::File::create(&target)?;
            let mut cursor = std::io::Cursor::new(&data);
            let copied = write_limited(&mut cursor, &mut out, options.limits.max_uncompressed)?;
            options.report(bamarc_api::Progress {
                current: copied,
                total,
                entry: result.len(),
                entries: result.len().max(1),
            });
        }
    }
    Ok(result)
}

// ziplib으로 아카이브 목록을 읽는다.
pub fn ziplib_list(archive: &Path, options: &Options) -> Result<Vec<Entry>> {
    options.check_cancel()?;
    let mut reader = ziplib_open(archive, options)?;
    let mut result = Vec::new();
    while let Some(meta) = reader.next_entry().map_err(ziplib_error)? {
        options.check_cancel()?;
        result.push(ziplib_entry(&meta)?);
    }
    Ok(result)
}

// ziplib으로 아카이브를 만든다.
pub fn ziplib_create(
    format: ziplib::Format,
    output: &Path,
    inputs: &[PathBuf],
    options: &Options,
) -> Result<()> {
    options.check_cancel()?;
    ensure_parent(output)?;
    use bamarc_api::{Cipher, ZipMethod};
    let mut opts = ziplib::WriteOptions::new(format)
        .method(match options.method {
            ZipMethod::Deflate => ziplib::CompressionMethod::Deflate,
            ZipMethod::Deflate64 => ziplib::CompressionMethod::Deflate64,
            ZipMethod::Lzma => ziplib::CompressionMethod::Lzma,
            ZipMethod::Bzip2 => ziplib::CompressionMethod::BZip2,
            ZipMethod::Ppmd => ziplib::CompressionMethod::Ppmd,
            ZipMethod::Zstd => ziplib::CompressionMethod::Zstd,
        })
        .level(match options.level {
            None => ziplib::CompressionLevel::Normal,
            Some(0) => ziplib::CompressionLevel::Store,
            Some(1) | Some(2) => ziplib::CompressionLevel::Fast,
            Some(3..=6) => ziplib::CompressionLevel::Normal,
            Some(_) => ziplib::CompressionLevel::Maximum,
        })
        .solid(options.solid);
    opts.threads = options.threads;
    if let Some(pw) = &options.password {
        opts.password = Some(pw.as_str().as_bytes().to_vec());
    }
    if let Some(cipher) = options.cipher {
        opts.encryption = match cipher {
            Cipher::ZipCrypto => ziplib::EncryptionMethod::ZipCrypto,
            Cipher::Aes128 => ziplib::EncryptionMethod::Aes128,
            Cipher::Aes256 => ziplib::EncryptionMethod::Aes256,
            Cipher::Lea128 => ziplib::EncryptionMethod::Lea128,
            Cipher::Lea256 => ziplib::EncryptionMethod::Lea256,
            Cipher::Aes192 => ziplib::EncryptionMethod::Aes192,
        };
    }
    let mut writer = ziplib::ArchiveWriter::create(output, opts).map_err(ziplib_error)?;
    for (source, name) in collect_inputs(inputs)? {
        options.check_cancel()?;
        writer.add_path(&source, name).map_err(ziplib_error)?;
    }
    writer.finish().map_err(ziplib_error)
}
