//! 통합 테스트 공용 도구.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use bamzip_core::{ExtractOptions, Progress, open_archive, walk_inputs, writer_for};

/// 시험용 임시 디렉터리이다. 확인이 끝나면 지운다.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 비어 있는 임시 디렉터리를 만든다.
pub fn tempdir() -> TempDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bamzip-test-{}-{n}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return TempDir(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("임시 디렉터리를 만들 수 없다: {e}"),
        }
    }
}

/// 한글 이름과 폴더 구조를 포함한 원본 트리를 만든다.
pub fn make_source(work: &Path) -> PathBuf {
    let src = work.join("원본자료");
    fs::create_dir_all(src.join("문서").join("하위폴더")).unwrap();
    fs::write(src.join("readme.txt"), "hello world\n").unwrap();
    fs::write(
        src.join("문서").join("보고서 2026.txt"),
        "한글 내용입니다.\n".repeat(100),
    )
    .unwrap();
    let pattern: Vec<u8> = (0..=255u8).collect();
    fs::write(
        src.join("문서").join("하위폴더").join("深い.dat"),
        pattern.repeat(500),
    )
    .unwrap();
    fs::write(src.join("big.bin"), vec![b'A'; 3 * 1024 * 1024]).unwrap();
    src
}

/// 폴더 아래 모든 경로를 재귀해 모은다.
fn walk_all(root: &Path) -> Vec<PathBuf> {
    fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(reader) = fs::read_dir(dir) else {
            return;
        };
        for entry in reader.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            out.push(path.clone());
            if is_dir {
                collect(&path, out);
            }
        }
    }
    let mut out = Vec::new();
    collect(root, &mut out);
    out
}

/// 상대경로 -> 크기 (폴더는 -1).
pub fn tree_snapshot(root: &Path) -> BTreeMap<String, i64> {
    walk_all(root)
        .into_iter()
        .map(|path| {
            let rel = path.strip_prefix(root).unwrap();
            let key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let md = fs::symlink_metadata(&path).unwrap();
            let size = if md.is_dir() { -1 } else { md.len() as i64 };
            (key, size)
        })
        .collect()
}

/// 원본 트리를 압축한다.
pub fn compress(src: &Path, archive: &Path, password: Option<&str>) {
    let items = walk_inputs(&[src]);
    let mut writer = writer_for(archive, 6, password).unwrap();
    writer.write(&items, &mut Progress::new()).unwrap();
}

/// 아카이브를 통째로 푼다.
pub fn extract_all(archive: &Path, dest: &Path, password: Option<&str>) -> Vec<String> {
    let mut reader = open_archive(archive, password).unwrap();
    let names = reader.entries().iter().map(|e| e.path.clone()).collect();
    reader
        .extract(dest, ExtractOptions::default(), &mut Progress::new())
        .unwrap();
    names
}

/// 폴더 안에 작업용 임시 파일(.bamzip-part 등)이 남지 않았는지.
pub fn leftovers(root: &Path) -> Vec<String> {
    walk_all(root)
        .into_iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|name| name.contains(".bamzip-"))
        .collect()
}
