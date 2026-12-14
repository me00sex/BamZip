// 공개 facade로 새로 열린 생성 포맷들의 왕복을 검증하는 테스트

use std::path::{Path, PathBuf};

fn workspace(ext: &str) -> (PathBuf, PathBuf) {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("bamarclib-facade-{ext}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let input_dir = base.join("in");
    std::fs::create_dir_all(&input_dir).unwrap();
    let input = input_dir.join("hello.txt");
    std::fs::write(&input, b"hello bamarclib world").unwrap();
    (base, input)
}

fn find_file(dir: &Path, name: &str) -> PathBuf {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let found = find_file(&path, name);
            if found.exists() { return found; }
        } else if path.file_name().is_some_and(|n| n == name) {
            return path;
        }
    }
    dir.join(name)
}

fn roundtrip_archive(ext: &str) {
    let (base, input) = workspace(ext);
    let archive = base.join(format!("test.{ext}"));
    bamarc::BamArc::create(&archive)
        .unwrap()
        .add_path(&input)
        .unwrap()
        .finish()
        .unwrap();
    let listed = bamarc::BamArc::list(&archive).unwrap();
    assert!(listed.iter().any(|e| e.path.to_string_lossy().ends_with("hello.txt")), "{ext}: {listed:?}");
    let out_dir = base.join("out");
    bamarc::BamArc::extract(&archive, &out_dir).unwrap();
    let restored = find_file(&out_dir, "hello.txt");
    assert_eq!(std::fs::read(&restored).unwrap(), b"hello bamarclib world", "{ext}");
    let _ = std::fs::remove_dir_all(&base);
}

fn roundtrip_single(ext: &str) {
    let (base, input) = workspace(ext);
    let archive = base.join(format!("hello.txt.{ext}"));
    bamarc::BamArc::create(&archive)
        .unwrap()
        .add_path(&input)
        .unwrap()
        .finish()
        .unwrap();
    let out_dir = base.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    bamarc::BamArc::extract(&archive, &out_dir).unwrap();
    let restored = find_file(&out_dir, "hello.txt");
    assert_eq!(std::fs::read(&restored).unwrap(), b"hello bamarclib world", "{ext}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_creates_newly_opened_archive_formats() {
    for ext in ["cab", "arj", "lzh", "egg", "cpio", "asar", "rar"] {
        roundtrip_archive(ext);
    }
}


#[test]
fn facade_creates_xar_and_squashfs() {
    roundtrip_archive("xar");
    roundtrip_archive("squashfs");
}

#[test]
fn facade_creates_dmg() {
    let (base, input) = workspace("dmg");
    let archive = base.join("test.dmg");
    bamarc::BamArc::create(&archive).unwrap().add_path(&input).unwrap().finish().unwrap();
    let out_dir = base.join("out");
    bamarc::BamArc::extract(&archive, &out_dir).unwrap();
    let image = std::fs::read(out_dir.join("test.img")).unwrap();
    assert!(image.starts_with(b"hello bamarclib world"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_split_zip_roundtrip() {
    let (base, input) = workspace("zip");
    let payload: Vec<u8> = (0..6000u32).map(|i| ((i.wrapping_mul(2654435761)) >> 24) as u8).collect();
    std::fs::write(&input, &payload).unwrap();
    let archive = base.join("test.zip");
    bamarc::BamArc::create(&archive).unwrap()
        .volume(bamarc::Volume { bytes: 256 })
        .add_path(&input).unwrap().finish().unwrap();
    assert!(base.join("test.zip.001").exists());
    assert!(base.join("test.zip.002").exists());
    // 메인 조각으로 풀기
    let out_dir = base.join("out");
    bamarc::BamArc::extract(&archive, &out_dir).unwrap();
    assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), payload);
    // 두 번째 조각 경로로도 풀기
    let out_dir2 = base.join("out2");
    bamarc::BamArc::extract(base.join("test.zip.002"), &out_dir2).unwrap();
    assert_eq!(std::fs::read(out_dir2.join("hello.txt")).unwrap(), payload);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_split_dmg_roundtrip() {
    let (base, input) = workspace("dmg");
    let archive = base.join("test.dmg");
    bamarc::BamArc::create(&archive).unwrap()
        .volume(bamarc::Volume { bytes: 512 })
        .add_path(&input).unwrap().finish().unwrap();
    assert!(base.join("test.z01").exists());
    let out_dir = base.join("out");
    bamarc::BamArc::extract(&archive, &out_dir).unwrap();
    let image = std::fs::read(out_dir.join("test.img")).unwrap();
    assert!(image.starts_with(b"hello bamarclib world"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_split_7z_roundtrip() {
    let (base, input) = workspace("7z");
    let payload: Vec<u8> = (0..6000u32).map(|i| ((i.wrapping_mul(2654435761)) >> 24) as u8).collect();
    std::fs::write(&input, &payload).unwrap();
    let archive = base.join("test.7z");
    bamarc::BamArc::create(&archive).unwrap()
        .volume(bamarc::Volume { bytes: 512 })
        .add_path(&input).unwrap().finish().unwrap();
    assert!(base.join("test.7z.001").exists());
    assert!(base.join("test.7z.002").exists());
    let out_dir = base.join("out");
    bamarc::BamArc::extract(base.join("test.7z.001"), &out_dir).unwrap();
    assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), payload);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_creates_single_stream_formats() {
    roundtrip_single("lz4");
    roundtrip_single("br");
    roundtrip_single("ppmd");
    roundtrip_single("deflate64");
    roundtrip_single("lzma");
}
