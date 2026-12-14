// 새로 연결한 어댑터 백엔드들의 만들기·목록·풀기 왕복 시험이다.

use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Options};
use bamarc_backend::Registry;
use bamarc_router::Format;

fn backend(format: Format) -> std::sync::Arc<dyn ArchiveBackend> {
    Registry::default().get(format).unwrap()
}

fn setup_inputs(dir: &Path) -> Vec<PathBuf> {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("hello.txt"), b"hello adapter world").unwrap();
    std::fs::write(dir.join("sub/data.bin"), b"adapter data payload").unwrap();
    vec![dir.join("hello.txt"), dir.join("sub")]
}

fn roundtrip(format: Format, ext: &str) {
    let base = std::env::temp_dir().join(format!("bamarc-adapter-test-{ext}-{}", std::process::id()));
    let inputs_dir = base.join("in");
    let archive = base.join(format!("test.{ext}"));
    let out_dir = base.join("out");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&inputs_dir).unwrap();
    let inputs = setup_inputs(&inputs_dir);
    let options = Options::default();
    let be = backend(format);
    be.create(&archive, &inputs, &options).unwrap();
    let listed = be.list(&archive, &options).unwrap();
    let names: Vec<String> = listed.iter().map(|e| e.path.to_string_lossy().replace('\\', "/")).collect();
    assert!(names.iter().any(|n| n.ends_with("hello.txt")), "{format:?}: {names:?}");
    assert!(names.iter().any(|n| n.ends_with("data.bin")), "{format:?}: {names:?}");
    let extracted = be.extract(&archive, &out_dir, &options).unwrap();
    assert!(!extracted.is_empty());
    let hello = std::fs::read(out_dir.join("hello.txt")).unwrap();
    assert_eq!(hello, b"hello adapter world", "{format:?}");
    // sub/data.bin 또는 data.bin 위치를 찾는다.
    let mut found = None;
    fn find(dir: &Path, name: &str) -> Option<PathBuf> {
        for item in std::fs::read_dir(dir).ok()? {
            let item = item.ok()?;
            let path = item.path();
            if path.is_dir() {
                if let Some(f) = find(&path, name) {
                    return Some(f);
                }
            } else if item.file_name() == name {
                return Some(path);
            }
        }
        None
    }
    found = find(&out_dir, "data.bin");
    let data_path = found.unwrap_or_else(|| panic!("{format:?}: data.bin not extracted"));
    assert_eq!(std::fs::read(data_path).unwrap(), b"adapter data payload", "{format:?}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn rar_create_then_unarc_reads() {
    // 자체 RAR 쓰기로 만든 파일을 참조 디코더로 읽습니다.
    roundtrip(Format::Rar, "rar");
    // (roundtrip은 어댑터 추출까지 확인했다. 아래에서 참조 디코더로 다시 확인한다)
    let base = std::env::temp_dir().join(format!("bamarc-rar-xcheck-{}", std::process::id()));
    let in_dir = base.join("in");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&in_dir).unwrap();
    let inputs = setup_inputs(&in_dir);
    let archive = base.join("x.rar");
    backend(Format::Rar).create(&archive, &inputs, &Options::default()).unwrap();
    let mut rar: unarc_rs::rar::rar_archive::RarArchive<std::fs::File> =
        unarc_rs::rar::rar_archive::RarArchive::from_path(&archive).unwrap();
    let mut contents: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(header) = rar.get_next_entry().unwrap() {
        if !header.is_directory {
            let data = rar.read(&header).unwrap();
            contents.push((header.name.clone(), data));
        }
    }
    assert!(contents.iter().any(|(n, d)| n.ends_with("hello.txt") && d == b"hello adapter world"), "{contents:?}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn arj_create_then_unarc_reads() {
    // 자체 ARJ 쓰기로 만든 파일을 참조 디코더로 읽습니다.
    let base = std::env::temp_dir().join(format!("bamarc-arj-xcheck-{}", std::process::id()));
    let in_dir = base.join("in");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&in_dir).unwrap();
    let inputs = setup_inputs(&in_dir);
    let archive = base.join("x.arj");
    backend(Format::Arj).create(&archive, &inputs, &Options::default()).unwrap();
    let mut arj = unarc_rs::arj::arj_archive::ArjArchive::new(std::fs::File::open(&archive).unwrap()).unwrap();
    let mut contents: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(header) = arj.get_next_entry().unwrap() {
        let data = arj.read(&header).unwrap();
        contents.push((header.name.clone(), data));
    }
    assert!(contents.iter().any(|(n, d)| n.ends_with("hello.txt") && d == b"hello adapter world"), "{contents:?}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn sevenz_create_then_crate_reads() {
    // 자체 7z 쓰기로 만든 파일을 참조 디코더로 읽습니다.
    let base = std::env::temp_dir().join(format!("bamarc-7z-xcheck-{}", std::process::id()));
    let in_dir = base.join("in");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&in_dir).unwrap();
    let inputs = setup_inputs(&in_dir);
    let archive = base.join("x.7z");
    backend(Format::SevenZ).create(&archive, &inputs, &Options::default()).unwrap();
    let out_dir = base.join("out");
    sevenz_rust2::decompress_file(&archive, &out_dir).unwrap();
    assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"hello adapter world");
    // 비밀번호로 만든 아카이브도 참조 디코더로 읽습니다.
    let archive_pw = base.join("xp.7z");
    let mut pw_opts = Options::default();
    pw_opts.password = Some(bamarc_api::Password::new("hunter2"));
    backend(Format::SevenZ).create(&archive_pw, &inputs, &pw_opts).unwrap();
    let out_pw = base.join("outpw");
    sevenz_rust2::decompress_file_with_password(
        &archive_pw,
        &out_pw,
        sevenz_rust2::Password::from("hunter2".as_ref()),
    )
    .unwrap();
    assert_eq!(std::fs::read(out_pw.join("hello.txt")).unwrap(), b"hello adapter world");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn wim_create_then_extract() {
    // 자체 WIM 쓰기로 만든 파일을 자체 엔진으로 읽습니다.
    let base = std::env::temp_dir().join(format!("bamarc-wim-xcheck-{}", std::process::id()));
    let in_dir = base.join("in");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&in_dir).unwrap();
    let inputs = setup_inputs(&in_dir);
    let archive = base.join("x.wim");
    backend(Format::Wim).create(&archive, &inputs, &Options::default()).unwrap();
    let out_dir = base.join("out");
    backend(Format::Wim).extract(&archive, &out_dir, &Options::default()).unwrap();
    assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"hello adapter world");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn adapter_roundtrips() {
    roundtrip(Format::Arj, "arj");
    roundtrip(Format::Cab, "cab");
    roundtrip(Format::Lzh, "lzh");
    roundtrip(Format::Deb, "deb");
    roundtrip(Format::Rpm, "rpm");
    roundtrip(Format::Iso, "iso");
    roundtrip(Format::Egg, "egg");
    roundtrip(Format::Cpio, "cpio");
    roundtrip(Format::Asar, "asar");
    roundtrip(Format::Msi, "msi");
    roundtrip(Format::Udf, "udf");
    roundtrip(Format::Nsis, "nsis");
    roundtrip(Format::Sfx, "exe");
}
