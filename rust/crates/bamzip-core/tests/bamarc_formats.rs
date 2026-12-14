//! BamArc 엔진으로 읽고 쓰는 포맷들의 통합 테스트.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{TempDir, tempdir};

use bamzip_core::{
    ArchiveWriter, Encryption, ExtractOptions, Progress, ZipCompression, format_of, is_archive,
    open_archive, walk_inputs, writer_for, writer_for_with_cipher,
};

fn sample_tree(dir: &Path) -> PathBuf {
    let src = dir.join("data");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("hello.txt"), b"hello bamarc\n").unwrap();
    fs::write(src.join("sub").join("note.txt"), b"nested note\n").unwrap();
    src
}

fn round_trip(archive_name: &str, password: Option<&str>) -> (TempDir, PathBuf) {
    let td = tempdir();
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
    // 비밀번호 없이는 내용을 읽을 수 없다. 헤더 암호화면 열기 자체가 실패할 수 있다.
    match open_archive(&archive, None) {
        Ok(mut reader) => {
            if !reader.entries().is_empty() {
                assert!(reader.test(&mut Progress::new()).is_err());
            }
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
    let td = tempdir();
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
fn zip_cipher_selection_round_trip() {
    for cipher in Encryption::ALL {
        let td = tempdir();
        let src = td.path().join("hello.txt");
        fs::write(&src, b"cipher test\n").unwrap();
        let archive = td.path().join("cipher.zip");
        let mut writer =
            writer_for_with_cipher(&archive, 6, Some("pw123"), cipher, ZipCompression::Deflate)
                .unwrap();
        writer
            .write(&[(src, "hello.txt".into())], &mut Progress::new())
            .unwrap();

        // 틀린 암호 / 암호 없음은 거부되어야 한다.
        let mut bad = open_archive(&archive, Some("wrong")).unwrap();
        let bad_entry = bad.entries()[0].clone();
        assert!(bad.read_bytes(&bad_entry).unwrap_err().is_password(), "{cipher:?}");
        let mut no_pw = open_archive(&archive, None).unwrap();
        let no_pw_entry = no_pw.entries()[0].clone();
        assert!(no_pw.read_bytes(&no_pw_entry).unwrap_err().is_password(), "{cipher:?}");

        // 맞는 암호로 읽힌다.
        let mut reader = open_archive(&archive, Some("pw123")).unwrap();
        let entry = reader.entries()[0].clone();
        assert!(entry.encrypted, "{cipher:?}");
        assert_eq!(reader.read_bytes(&entry).unwrap(), b"cipher test\n", "{cipher:?}");
    }
}

#[test]
fn zip_method_selection_round_trip() {
    let expected_method = [
        (ZipCompression::Store, "저장"),
        (ZipCompression::Deflate, "Deflate"),
        (ZipCompression::Bzip2, "BZip2"),
        (ZipCompression::Zstd, "Zstandard"),
        (ZipCompression::Xz, "XZ"),
        (ZipCompression::Ppmd, "PPMd"),
    ];
    for (method, label) in expected_method {
        let td = tempdir();
        let src = td.path().join("hello.txt");
        fs::write(&src, b"method test content, repeated repeated repeated\n").unwrap();
        let archive = td.path().join("method.zip");
        let mut writer = writer_for_with_cipher(
            &archive,
            6,
            None,
            Encryption::Zip2,
            method,
        )
        .unwrap();
        writer
            .write(&[(src, "hello.txt".into())], &mut Progress::new())
            .unwrap();

        let mut reader = open_archive(&archive, None).unwrap();
        let entry = reader.entries()[0].clone();
        assert_eq!(entry.method, label, "{method:?}");
        assert_eq!(
            reader.read_bytes(&entry).unwrap(),
            b"method test content, repeated repeated repeated\n",
            "{method:?}"
        );
    }
}

#[test]
fn reads_store_egg_fixture() {
    let td = tempdir();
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
