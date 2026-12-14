//! Format backends and the registry used by the facade crate.

pub mod azo;
pub mod common;
pub mod zip;
pub mod sevenz;
pub mod tar;
pub mod stream;
pub mod rar;
pub mod alz;
pub mod egg;
pub mod arj;
pub mod lzh;
pub mod z;
pub mod cpio;
pub mod deb;
pub mod rpm;
pub mod cab;
pub mod iso;
pub mod wim;
pub mod msi;
pub mod nsis;
pub mod asar;
pub mod udf;
pub mod img;
pub mod sfx;
pub mod deflate64;
pub mod dmg;
pub mod xar;
pub mod squashfs;
pub mod ppmd;
pub mod lz5;
pub mod lizard;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use bamarc_api::{ArchiveBackend, Error, Options, Result};
use bamarc_router::Format;

pub struct Registry {
    backends: HashMap<Format, Arc<dyn ArchiveBackend>>,
}

impl Default for Registry {
    fn default() -> Self {
        let mut backends: HashMap<Format, Arc<dyn ArchiveBackend>> = HashMap::new();
        let zip_backend: Arc<dyn ArchiveBackend> = Arc::new(zip::ZipBackend);
        for format in [Format::Zip] {
            backends.insert(format, zip_backend.clone());
        }
        let sevenz: Arc<dyn ArchiveBackend> = Arc::new(sevenz::SevenZBackend);
        backends.insert(Format::SevenZ, sevenz);
        for format in [Format::Tar, Format::TarBzip2, Format::TarXz, Format::TarZstd] {
            backends.insert(format, Arc::new(tar::TarBackend::new(format)));
        }
        for format in [Format::Gzip, Format::Bzip2, Format::Xz, Format::Zstd,
                       Format::Lz4, Format::Brotli, Format::Lzma] {
            backends.insert(format, Arc::new(stream::StreamBackend::new(format)));
        }
        let single: Vec<(Format, Arc<dyn ArchiveBackend>)> = vec![
            (Format::Rar, Arc::new(rar::RarBackend)),
            (Format::Alz, Arc::new(alz::AlzBackend)),
            (Format::Egg, Arc::new(egg::EggBackend)),
            (Format::Arj, Arc::new(arj::ArjBackend)),
            (Format::Lzh, Arc::new(lzh::LzhBackend)),
            (Format::Z, Arc::new(z::ZBackend)),
            (Format::Cpio, Arc::new(cpio::CpioBackend)),
            (Format::Deb, Arc::new(deb::DebBackend)),
            (Format::Rpm, Arc::new(rpm::RpmBackend)),
            (Format::Cab, Arc::new(cab::CabBackend)),
            (Format::Iso, Arc::new(iso::IsoBackend)),
            (Format::Wim, Arc::new(wim::WimBackend)),
            (Format::Msi, Arc::new(msi::MsiBackend)),
            (Format::Nsis, Arc::new(nsis::NsisBackend)),
            (Format::Asar, Arc::new(asar::AsarBackend)),
            (Format::Udf, Arc::new(udf::UdfBackend)),
            (Format::Img, Arc::new(img::ImgBackend)),
            (Format::Sfx, Arc::new(sfx::SfxBackend)),
            (Format::Deflate64, Arc::new(deflate64::Deflate64Backend)),
            (Format::Ppmd, Arc::new(ppmd::PpmdBackend)),
            (Format::Lz5, Arc::new(lz5::Lz5Backend::new(Format::Lz5))),
            (Format::Lizard, Arc::new(lizard::LizardBackend)),
            (Format::Dmg, Arc::new(dmg::DmgBackend)),
            (Format::Xar, Arc::new(xar::XarBackend)),
            (Format::Squashfs, Arc::new(squashfs::SquashfsBackend)),
        ];
        for (format, backend) in single {
            backends.insert(format, backend);
        }
        Self { backends }
    }
}

impl Registry {
    pub fn get(&self, format: Format) -> Result<Arc<dyn ArchiveBackend>> {
        self.backends.get(&format).cloned()
            .ok_or_else(|| Error::UnsupportedFormat(format!("{format} backend is not registered")))
    }

    pub fn supports(&self, format: Format) -> bool { self.backends.contains_key(&format) }
}

pub fn create(output: &Path, inputs: &[std::path::PathBuf], format: Format, options: &Options) -> Result<()> {
    if !format.creatable() {
        return Err(Error::UnsupportedFormat(format!("{format} cannot be created")));
    }
    Registry::default().get(format)?.create(output, inputs, options)?;
    // 볼륨 크기가 지정되면 완성본을 조각으로 나눈다. ZIP과 7Z는 .001 연속 볼륨을 쓴다.
    if let Some(volume) = options.volume {
        if volume.bytes > 0 {
            if matches!(format, Format::Zip | Format::SevenZ) {
                common::split_output_numeric(output, volume.bytes)?;
            } else {
                common::split_output_file(output, volume.bytes)?;
            }
        }
    }
    Ok(())
}

/// A compressed TAR starts with the same magic as its single-stream codec
/// (e.g. `BZh` for both `.bz2` and `.tar.bz2`); sniff the decompressed head
/// for the `ustar` marker at offset 257 to tell them apart.
fn resolve_format(archive: &Path, format: Format) -> Format {
    let tar_format = match format {
        Format::Gzip => Some(Format::Tar),
        Format::Bzip2 => Some(Format::TarBzip2),
        Format::Xz => Some(Format::TarXz),
        Format::Zstd => Some(Format::TarZstd),
        _ => None,
    };
    let Some(tar_format) = tar_format else { return format };
    let file = match std::fs::File::open(archive) { Ok(f) => f, Err(_) => return format };
    use std::io::Read;
    let mut head = Vec::new();
    let sniffed = (|| -> bool {
        match format {
            Format::Gzip => {
                bamarc_codec::gzip::GzDecoder::new(file).take(1024).read_to_end(&mut head).is_ok()
            }
            Format::Bzip2 => {
                bamarc_codec::bzip2::BzDecoder::new(file).take(1024).read_to_end(&mut head).is_ok()
            }
            Format::Xz => {
                bamarc_codec::xz::XzDecoder::new(file).take(1024).read_to_end(&mut head).is_ok()
            }
            Format::Zstd => bamarc_codec::zstd::ZstdDecoder::new(file)
                .take(1024)
                .read_to_end(&mut head)
                .is_ok(),
            _ => false,
        }
    })();
    if sniffed && head.len() > 262 && &head[257..262] == b"ustar" {
        tar_format
    } else {
        format
    }
}

pub fn extract(archive: &Path, format: Format, destination: &Path, options: &Options) -> Result<Vec<bamarc_api::Entry>> {
    if let Some(tmp) = common::reassemble_if_split(archive) {
        let detected = bamarc_router::detect(&tmp).unwrap_or(format);
        let resolved = resolve_format(&tmp, detected);
        let result = Registry::default().get(resolved).and_then(|be| be.extract(&tmp, destination, options));
        common::cleanup_reassembled(&tmp);
        return result;
    }
    let format = resolve_format(archive, format);
    Registry::default().get(format)?.extract(archive, destination, options)
}

pub fn list(archive: &Path, format: Format, options: &Options) -> Result<Vec<bamarc_api::Entry>> {
    if let Some(tmp) = common::reassemble_if_split(archive) {
        let detected = bamarc_router::detect(&tmp).unwrap_or(format);
        let resolved = resolve_format(&tmp, detected);
        let result = Registry::default().get(resolved).and_then(|be| be.list(&tmp, options));
        common::cleanup_reassembled(&tmp);
        return result;
    }
    let format = resolve_format(archive, format);
    Registry::default().get(format)?.list(archive, options)
}

/// 분할 조각을 임시 파일로 합친다. 필요 없으면 None을 돌려준다.
pub fn reassemble_split_volumes(archive: &Path) -> Option<std::path::PathBuf> {
    common::reassemble_if_split(archive)
}

/// 재조립 임시 파일을 정리한다.
pub fn cleanup_reassembled(temp: &Path) {
    common::cleanup_reassembled(temp)
}
