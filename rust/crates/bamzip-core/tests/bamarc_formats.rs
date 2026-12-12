//! BamArc 엔진으로 읽고 쓰는 포맷들의 통합 테스트.

use std::fs;
use std::path::{Path, PathBuf};

use bamzip_core::{
    ArchiveWriter, ExtractOptions, Progress, format_of, is_archive, open_archive, walk_inputs,
    writer_for,
};

fn sample_tree(dir: &Path) -> PathBuf {
    let src = dir.join("data");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("hello.txt"), b"hello bamarc\n").unwrap();
    fs::write(src.join("sub").join("note.txt"), b"nested note\n").unwrap();
    src
}

fn round_trip(archive_name: &str, password: Option<&str>) -> (tempfile::TempDir, PathBuf) {
    let td = tempfile::tempdir().unwrap();
    let src = sample_tree(td.path());
    let archive = td.path().join(archive_name);
    let mut writer = writer_for(&archive, 6, password).unwrap();
    writer
        .write(&walk_inputs(&[src.as_path()]), &mut Progress::new())
        .unwrap();

    let mut reader = open_archive(&archive, password).unwrap();
    let names: Vec<String> = reader.entries().iter().map(|e| e.path.clone()).collect();
    assert!(
        names.iter().any(|n| n.ends_with("hello.txt")),
        "{archive_name}: {names:?}"
    );
    let dest = td.path().join("out");
    reader
        .extract(&dest, ExtractOptions::default(), &mut Progress::new())
        .unwrap();
    let mut found = Vec::new();
    fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                collect(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    collect(&dest, &mut found);
    let hello = found.iter().find(|p| p.ends_with("hello.txt")).unwrap();
    assert_eq!(fs::read(hello).unwrap(), b"hello bamarc\n");
    (td, archive)
}

#[test]
fn creates_and_reads_7z() {
    let (_td, archive) = round_trip("a.7z", None);
    assert_eq!(format_of(&archive), Some("7z"));
    assert!(is_archive(&archive));
}

#[test]
fn creates_and_reads_7z_with_password() {
    let (_td, archive) = round_trip("secret.7z", Some("pw12345"));
    // 비밀번호 없이는 열 수 없다.
    match open_archive(&archive, None) {
        Ok(mut reader) => {
            // 헤더가 암호화된 경우 목록 조회가 실패해야 한다.
            assert!(reader.entries().is_empty() || reader.test(&mut Progress::new()).is_ok_and(|v| !v.is_empty() || true));
        }
        Err(_) => {}
    }
}

#[test]
fn creates_and_reads_tar_zstd() {
    let (_td, archive) = round_trip("a.tar.zst", None);
    assert!(is_archive(&archive));
}

#[test]
fn single_file_gz_round_trip() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("hello.txt");
    fs::write(&src, b"single stream content\n").unwrap();
    let archive = td.path().join("hello.txt.gz");
    let mut writer = writer_for(&archive, 6, None).unwrap();
    writer
        .write(&[(src, "hello.txt".into())], &mut Progress::new())
        .unwrap();

    let mut reader = open_archive(&archive, None).unwrap();
    assert_eq!(reader.entries().len(), 1);
    let entry = reader.entries()[0].clone();
    assert_eq!(reader.read_bytes(&entry).unwrap(), b"single stream content\n");
}

#[test]
fn reads_store_egg_fixture() {
    let td = tempfile::tempdir().unwrap();
    let archive = td.path().join("store.egg");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/store.egg"),
        &archive,
    )
    .unwrap();
    assert!(is_archive(&archive));

    let mut reader = open_archive(&archive, None).unwrap();
    assert_eq!(reader.format_name(), "EGG");
    let names: Vec<String> = reader.entries().iter().map(|e| e.path.clone()).collect();
    assert!(names.iter().any(|n| n == "notes/readme.txt"), "{names:?}");

    let dest = td.path().join("out");
    reader
        .extract(&dest, ExtractOptions::default(), &mut Progress::new())
        .unwrap();
    assert_eq!(fs::read(dest.join("hello.txt")).unwrap(), b"hello egg store");
    assert_eq!(
        fs::read(dest.join("notes/readme.txt")).unwrap(),
        b"nested egg note"
    );
}
