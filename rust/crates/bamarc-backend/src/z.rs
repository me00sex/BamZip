//! Unix compress (.Z) backend with a self-contained LZW encoder and decoder.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{enforce_limits, ensure_parent, safe_join};

pub struct ZBackend;

const Z_MAGIC: [u8; 2] = [0x1F, 0x9D];
const Z_CLEAR: u32 = 256;

fn z_read_code(data: &[u8], bitpos: u64, n_bits: u32) -> Option<u32> {
    if bitpos + n_bits as u64 > (data.len() as u64) * 8 {
        return None;
    }
    let mut code = 0u32;
    for i in 0..n_bits {
        let p = bitpos + i as u64;
        let bit = (data[(p >> 3) as usize] >> (p & 7)) & 1;
        code |= (bit as u32) << i;
    }
    Some(code)
}

// 코드 너비가 바뀔 때 그룹 경계로 맞춘다. 그룹 크기는 너비의 8배 비트이다.
fn z_align_to_group(bitpos: u64, n_bits: u32, boff: u64) -> u64 {
    let group = (n_bits as u64) * 8;
    let p = bitpos - 1;
    let rel = p - boff;
    let pad = group - (rel + group) % group;
    p + pad
}

/// `.Z` 바이트 흐름 전체를 푼다.
fn z_decode(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input.len() < 3 {
        return Err(Error::InvalidArchive(".Z: truncated header".into()));
    }
    if input[0] != Z_MAGIC[0] || input[1] != Z_MAGIC[1] {
        return Err(Error::InvalidArchive(".Z: bad magic".into()));
    }
    let flags = input[2];
    let block_mode = flags & 0x80 != 0;
    let maxbits = (flags & 0x1F) as u32;
    if !(9..=16).contains(&maxbits) {
        return Err(Error::InvalidArchive(".Z: bad max bits".into()));
    }
    let data = &input[3..];
    let maxmaxcode = 1u32 << maxbits;
    let mut prefix = vec![0u32; maxmaxcode as usize];
    let mut suffix = vec![0u8; maxmaxcode as usize];
    for (i, s) in suffix.iter_mut().enumerate().take(256) {
        *s = i as u8;
    }
    let mut free_ent = if block_mode { Z_CLEAR + 1 } else { 256 };
    let mut n_bits = 9u32;
    let mut maxcode = (1u32 << n_bits) - 1;
    let mut bitpos: u64 = 0;
    let mut boff: u64 = 0;
    let mut out: Vec<u8> = Vec::new();
    let mut stack: Vec<u8> = Vec::new();

    let Some(first) = z_read_code(data, bitpos, n_bits) else {
        return Ok(out);
    };
    bitpos += n_bits as u64;
    if first >= 256 {
        return Err(Error::InvalidArchive(".Z: first code is not a literal".into()));
    }
    let mut oldcode = first;
    let mut finchar = first as u8;
    out.push(finchar);

    while let Some(raw) = z_read_code(data, bitpos, n_bits) {
        bitpos += n_bits as u64;
        let mut code = raw;
        if block_mode && code == Z_CLEAR {
            let aligned = z_align_to_group(bitpos, n_bits, boff);
            boff = aligned;
            bitpos = aligned;
            free_ent = Z_CLEAR + 1;
            n_bits = 9;
            maxcode = (1u32 << n_bits) - 1;
            let Some(lit) = z_read_code(data, bitpos, n_bits) else {
                break;
            };
            bitpos += n_bits as u64;
            if lit >= 256 {
                return Err(Error::InvalidArchive(".Z: code after clear is not a literal".into()));
            }
            oldcode = lit;
            finchar = lit as u8;
            out.push(finchar);
            continue;
        }
        let incode = code;
        if code > free_ent {
            return Err(Error::InvalidArchive(".Z: code out of range".into()));
        }
        if code == free_ent {
            stack.push(finchar);
            code = oldcode;
        }
        while code >= 256 {
            stack.push(suffix[code as usize]);
            code = prefix[code as usize];
        }
        finchar = code as u8;
        stack.push(finchar);
        while let Some(b) = stack.pop() {
            out.push(b);
        }
        if free_ent < maxmaxcode {
            prefix[free_ent as usize] = oldcode;
            suffix[free_ent as usize] = finchar;
            free_ent += 1;
            if free_ent > maxcode && n_bits < maxbits {
                let aligned = z_align_to_group(bitpos, n_bits, boff);
                boff = aligned;
                bitpos = aligned;
                n_bits += 1;
                maxcode = if n_bits == maxbits {
                    maxmaxcode
                } else {
                    (1u32 << n_bits) - 1
                };
            }
        }
        oldcode = incode;
    }
    Ok(out)
}

/// .Z 비트 기록기. 코드는 LSB 우선으로 쌓는다.
struct ZBitWriter {
    bytes: Vec<u8>,
    bitpos: u64,
}

impl ZBitWriter {
    /// 코드 하나를 주어진 너비로 쓴다.
    fn write_code(&mut self, code: u32, n_bits: u32) {
        for i in 0..n_bits {
            let byte_idx = (self.bitpos / 8) as usize;
            if byte_idx >= self.bytes.len() {
                self.bytes.push(0);
            }
            if (code >> i) & 1 == 1 {
                self.bytes[byte_idx] |= 1 << ((self.bitpos % 8) as u32);
            }
            self.bitpos += 1;
        }
    }

    /// 디코더의 그룹 정렬과 같은 경계까지 0 비트로 채운다.
    fn align_to_group(&mut self, group: u64, boff: u64) {
        let rel = self.bitpos - boff;
        let rem = rel % group;
        if rem != 0 {
            self.bitpos += group - rem;
        }
    }

    /// 바이트 경계까지 채워 완성한다.
    fn finish(mut self) -> Vec<u8> {
        let needed = ((self.bitpos + 7) / 8) as usize;
        self.bytes.resize(needed, 0);
        self.bytes
    }
}

/// .Z 바이트 흐름 전체를 만든다. 너비는 9비트로 고정하고 사전이 차면 CLEAR로 초기화한다.
fn z_encode(input: &[u8]) -> Vec<u8> {
    let mut out = vec![Z_MAGIC[0], Z_MAGIC[1], 0x80 | 16];
    if input.is_empty() {
        return out;
    }
    let mut writer = ZBitWriter { bytes: Vec::new(), bitpos: 0 };
    let mut boff: u64 = 0;
    let mut table: std::collections::HashMap<(u32, u8), u32> = std::collections::HashMap::new();
    let mut next_code: u32 = Z_CLEAR + 1;
    let mut w_code: u32 = input[0] as u32;
    // 블록의 첫 코드는 디코더가 리터럴로 읽으므로 미리 출력한다.
    writer.write_code(w_code, 9);
    let mut emitted_in_block: u32 = 1;
    let mut w_emitted = true;
    let mut idx = 1usize;
    while idx < input.len() {
        let k = input[idx];
        if let Some(&code) = table.get(&(w_code, k)) {
            w_code = code;
            idx += 1;
            continue;
        }
        if !w_emitted {
            writer.write_code(w_code, 9);
            emitted_in_block += 1;
        }
        w_emitted = false;
        table.insert((w_code, k), next_code);
        next_code += 1;
        w_code = k as u32;
        idx += 1;
        if emitted_in_block >= 255 && idx < input.len() {
            // CLEAR를 같은 너비로 쓰고 그룹 경계에 맞춘 뒤 새 블록을 시작한다.
            writer.write_code(Z_CLEAR, 9);
            writer.align_to_group(9 * 8, boff);
            boff = writer.bitpos;
            writer.write_code(w_code, 9);
            emitted_in_block = 1;
            w_emitted = true;
            table.clear();
            next_code = Z_CLEAR + 1;
        }
    }
    if !w_emitted {
        writer.write_code(w_code, 9);
    }
    out.extend_from_slice(&writer.finish());
    out
}
fn output_name(archive: &Path) -> String {
    let name = archive.file_name().and_then(|n| n.to_str()).unwrap_or("decoded.bin");
    let lower = name.to_ascii_lowercase();
    for suffix in [".tar.z", ".z"] {
        if let Some(stem) = lower.strip_suffix(suffix) {
            let original_stem = &name[..name.len() - suffix.len()];
            if !stem.is_empty() { return original_stem.to_string(); }
        }
    }
    format!("{name}.out")
}

impl ArchiveBackend for ZBackend {
    fn id(&self) -> &'static str { "z" }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        if inputs.len() != 1 {
            return Err(Error::InvalidArchive("single-stream formats accept exactly one input".into()));
        }
        ensure_parent(output)?;
        let mut plain = Vec::new();
        File::open(&inputs[0])?.read_to_end(&mut plain)?;
        std::fs::write(output, z_encode(&plain))?;
        Ok(())
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let name = output_name(archive);
        let target = if destination.is_dir() || destination.as_os_str().is_empty() {
            safe_join(destination, Path::new(&name))?
        } else {
            destination.to_path_buf()
        };
        ensure_parent(&target)?;
        let mut compressed = Vec::new();
        File::open(archive)?.read_to_end(&mut compressed)?;
        let plain = z_decode(&compressed)?;
        if plain.len() as u64 > options.limits.max_uncompressed {
            return Err(Error::LimitExceeded("decoded stream exceeds size limit".into()));
        }
        let mut out = File::create(&target)?;
        out.write_all(&plain)?;
        let entry = Entry {
            path: PathBuf::from(&name), size: plain.len() as u64,
            compressed_size: compressed.len() as u64,
            is_dir: false, crc32: None, encrypted: false,
        };
        let mut checked = 0u64;
        enforce_limits(&entry, &mut checked, options)?;
        Ok(vec![entry])
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        let size = std::fs::metadata(archive)?.len();
        Ok(vec![Entry {
            path: PathBuf::from(output_name(archive)), size, compressed_size: size,
            is_dir: false, crc32: None, encrypted: false,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::{z_decode, z_encode};

    #[test]
    fn decodes_real_z_fixture() {
        // 실제 compress 도구로 만든 .Z 파일을 LICENSE 원본과 비교합니다.
        let compressed = include_bytes!("../tests/fixtures/z_license.Z");
        let expected = include_bytes!("../tests/fixtures/z_expected_license.txt");
        assert_eq!(z_decode(compressed).unwrap().as_slice(), expected.as_slice());
    }

    #[test]
    fn encode_then_decode_round_trip() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello hello hello world".to_vec(),
            (0..100_000u32).map(|i| (i % 251) as u8).collect(),
        ];
        for input in cases {
            assert_eq!(z_decode(&z_encode(&input)).unwrap(), input);
        }
        let expected = include_bytes!("../tests/fixtures/z_expected_license.txt");
        assert_eq!(z_decode(&z_encode(expected)).unwrap().as_slice(), expected.as_slice());
    }

    #[test]
    fn rejects_bad_streams() {
        assert!(z_decode(&[]).unwrap().is_empty());
        assert!(z_decode(&[0x1F]).is_err());
        assert!(z_decode(&[0x00, 0x01, 0x90]).is_err());
        assert!(z_decode(&[0x1F, 0x9D, 0x08]).is_err());
    }
}
