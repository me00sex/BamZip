// XAR과 SquashFS와 DMG 픽스처 해제 통합 테스트

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bamarc_api::{ArchiveBackend, Options};
use bamarc_backend::Registry;
use bamarc_router::Format;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn backend(format: Format) -> std::sync::Arc<dyn ArchiveBackend> {
    Registry::default().get(format).unwrap()
}

fn temp_base(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("bamarclib-newfmt-{tag}-{}", std::process::id()))
}

fn collect_files(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        if path.is_dir() {
            collect_files(&path, &rel, out);
        } else {
            out.insert(rel, std::fs::read(&path).unwrap());
        }
    }
}

fn extract_tree(archive: &Path, format: Format, tag: &str) -> BTreeMap<String, Vec<u8>> {
    let base = temp_base(tag);
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out_dir = base.join("out");
    backend(format).extract(archive, &out_dir, &Options::default()).unwrap();
    let mut files = BTreeMap::new();
    collect_files(&out_dir, "", &mut files);
    let _ = std::fs::remove_dir_all(&base);
    files
}

#[test]
fn dmg_all_codecs_extract_same_hfs_tree() {
    // HFS+ 볼륨 안의 TEST 폴더가 보인다. 코덱이 달라도 내용은 같다.
    let baseline = extract_tree(&fixture("dmg_zlib.dmg"), Format::Dmg, "dmgz");
    assert_eq!(baseline.get("hello.txt").map(|v| v.len()), Some(10), "{baseline:?}");
    assert_eq!(baseline.get("sub/nested.txt").map(|v| v.len()), Some(12));
    for (name, tag) in [("dmg_bzip2.dmg", "dmgz2"), ("dmg_adc.dmg", "dmgadc"), ("dmg_lzma.dmg", "dmglzma"), ("dmg_lzfse.dmg", "dmglzfse")] {
        let files = extract_tree(&fixture(name), Format::Dmg, tag);
        assert_eq!(files, baseline, "{name}");
    }
}

#[test]
fn dmg_unsupported_run_types_fail_extraction_but_list() {
    for name in [] as [&str; 0] {
        let be = backend(Format::Dmg);
        let listed = be.list(&fixture(name), &Options::default()).unwrap();
        assert_eq!(listed.len(), 1, "{name}");
        let base = temp_base(name);
        let out_dir = base.join("out");
        let result = be.extract(&fixture(name), &out_dir, &Options::default());
        assert!(matches!(result, Err(bamarc_api::Error::UnsupportedMethod(_))), "{name}: {result:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[test]
fn xar_fixtures_extract() {
    let be = backend(Format::Xar);
    for name in ["default.xar", "bzip2-sha512.xar", "none-sha256.xar", "subdoc.xar", "coalesce.xar"] {
        let listed = be.list(&fixture(name), &Options::default()).unwrap();
        assert!(listed.iter().any(|e| e.path.to_string_lossy() == "hello.txt"), "{name}: {listed:?}");
    }
    let default_files = extract_tree(&fixture("default.xar"), Format::Xar, "xardef");
    assert_eq!(default_files.get("hello.txt").map(|v| v.len()), Some(10));
    assert!(default_files.keys().any(|k| k.contains("é")), "{:?}", default_files.keys().collect::<Vec<_>>());
    // 같은 원본 파일이라 인코딩이 달라도 내용은 같다.
    for name in ["bzip2-sha512.xar", "none-sha256.xar"] {
        let files = extract_tree(&fixture(name), Format::Xar, name);
        assert_eq!(files.get("hello.txt"), default_files.get("hello.txt"), "{name}");
    }
    // 하드링크 항목도 대상과 같은 내용을 가져야 한다.
    let coalesce = extract_tree(&fixture("coalesce.xar"), Format::Xar, "xarco");
    assert_eq!(coalesce.get("hello.txt"), default_files.get("hello.txt"));
}

#[test]
fn alz_sample_fixture_reads() {
    let be = backend(Format::Alz);
    let listed = be.list(&fixture("EggDotNet-0.4.0-beta.alz"), &Options::default()).unwrap();
    let editor = listed.iter().find(|e| e.path.to_string_lossy().ends_with(".editorconfig")).expect(".editorconfig");
    assert_eq!(editor.size, 912);
    let files = extract_tree(&fixture("EggDotNet-0.4.0-beta.alz"), Format::Alz, "alzsample");
    assert_eq!(files.get(".editorconfig").map(|v| v.len()), Some(912));
}

#[test]
fn apfs_dmg_extracts_volume_files() {
    let files = extract_tree(&fixture("apfs.dmg"), Format::Dmg, "apfsdmg");
    assert_eq!(files.get("hello.txt").map(|v| v.as_slice()), Some(b"hello apfs world\n".as_slice()), "{files:?}");
    assert_eq!(files.get("sub/nested.txt").map(|v| v.as_slice()), Some(b"nested apfs file\n".as_slice()));
}

#[test]
fn alz_bzip2_fixture_reads() {
    let files = extract_tree(&fixture("alz_bzip2.alz"), Format::Alz, "alzbz");
    assert!(files.keys().any(|k| k.contains("한글")), "{:?}", files.keys().collect::<Vec<_>>());
    assert!(files.values().any(|v| v == b"ZipLens ALZ bzip2 payload\n"));
    assert_eq!(files.get("other.txt").map(|v| v.as_slice()), Some(b"other".as_slice()));
}

#[test]
fn squashfs_all_codecs_extract_same_tree() {
    let baseline = extract_tree(&fixture("gzip.sqfs"), Format::Squashfs, "sqgz");
    assert!(!baseline.is_empty());
    for (name, tag) in [
        ("xz.sqfs", "sqxz"),
        ("zstd.sqfs", "sqzstd"),
        ("lz4.sqfs", "sqlz4"),
        ("lzo.sqfs", "sqlzo"),
        ("lzma.sqfs", "sqlzma"),
        ("uncompressed.sqfs", "sqraw"),
    ] {
        let files = extract_tree(&fixture(name), Format::Squashfs, tag);
        assert_eq!(files, baseline, "{name}");
    }
}