//! 7Z (7-Zip) archive reader and writer.
//!
//! This is a self-contained implementation of the 7z container: signature
//! header, optional encoded header, streams info (pack info, folders with
//! coder chains, substreams), files info, and the common coders (Copy,
//! LZMA1, LZMA2, Delta, BCJ and BCJ2 filters, BZip2, Deflate, Deflate64,
//! Zstd, Brotli, LZ4, Lizard, PPMd7 and AES-256).
//!
//! Entries are decoded eagerly (the whole archive is decoded once and each
//! entry is handed out from memory).

use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

/// 7Z signature header.
pub const SEVENZ_SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_C_TIME: u8 = 0x12;
const K_A_TIME: u8 = 0x13;
const K_M_TIME: u8 = 0x14;
const K_WIN_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;
const K_START_POS: u8 = 0x18;

// 바이트 슬라이스에서 순차로 읽는 리더이다.
struct SzReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SzReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(|| Error::corrupted("7z: truncated header"))?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos + n;
        if end > self.data.len() {
            return Err(Error::corrupted("7z: truncated header"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u32le(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64le(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    // 7z 가변 길이 정수를 읽는다.
    fn varint(&mut self) -> Result<u64> {
        let first = self.u8()? as u64;
        let mut mask: u64 = 0x80;
        let mut value: u64 = 0;
        for i in 0..8 {
            if first & mask == 0 {
                return Ok(value | ((first & (mask - 1)) << (8 * i)));
            }
            let b = self.u8()? as u64;
            value |= b << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }

    fn usize_varint(&mut self) -> Result<usize> {
        let v = self.varint()?;
        usize::try_from(v).map_err(|_| Error::corrupted("7z: value too large"))
    }

    // 비트셋을 읽는다. 비트는 바이트 안에서 최상위 비트부터 센다.
    fn bitset(&mut self, count: usize) -> Result<Vec<bool>> {
        let nbytes = (count + 7) / 8;
        let bytes = self.bytes(nbytes)?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push((bytes[i / 8] >> (7 - (i % 8))) & 1 != 0);
        }
        Ok(out)
    }

    // 전부 정의됨 표시와 비트셋을 읽는다.
    fn all_or_bits(&mut self, count: usize) -> Result<Vec<bool>> {
        let first = self.u8()?;
        if first != 0 {
            return Ok(vec![true; count]);
        }
        // 표시 바이트가 0이면 뒤에 비트셋이 이어진다.
        self.bitset(count)
    }

    fn skip_to_end(&mut self, end: usize) {
        self.pos = end;
    }
}

// 가변 길이 정수를 쓴다.
fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    for i in 1..=8usize {
        let high_bits = 7 - (i as u32);
        let limit_ok = if i == 8 {
            true
        } else {
            (v >> (8 * i)) < (1u64 << high_bits)
        };
        if limit_ok {
            if i == 8 {
                out.push(0xFF);
                out.extend_from_slice(&v.to_le_bytes());
                return;
            }
            let first_byte = (((v >> (8 * i)) as u8) | (0xFFu8 << (8 - i))) as u8;
            out.push(first_byte);
            for k in 0..i {
                out.push(((v >> (8 * k)) & 0xFF) as u8);
            }
            return;
        }
    }
    out.push(0xFF);
    out.extend_from_slice(&v.to_le_bytes());
}

// 코더 하나이다.
#[derive(Clone, Debug)]
struct SzCoder {
    id: Vec<u8>,
    num_in: usize,
    num_out: usize,
    props: Vec<u8>,
}

// 폴더 하나이다.
#[derive(Clone, Debug)]
struct SzFolder {
    coders: Vec<SzCoder>,
    bind_pairs: Vec<(usize, usize)>,
    packed_streams: Vec<usize>,
    unpack_sizes: Vec<u64>,
    crc: Option<u32>,
    num_substreams: usize,
    total_in: usize,
    total_out: usize,
}

impl SzFolder {
    // 폴더의 최종 출력 크기를 구한다.
    fn unpack_size(&self) -> u64 {
        let bound_outs: HashSet<usize> = self.bind_pairs.iter().map(|p| p.1).collect();
        for idx in 0..self.total_out {
            if !bound_outs.contains(&idx) {
                return self.unpack_sizes.get(idx).copied().unwrap_or(0);
            }
        }
        0
    }

    // 최종 출력 스트림 번호를 구한다.
    fn final_out(&self) -> usize {
        let bound_outs: HashSet<usize> = self.bind_pairs.iter().map(|p| p.1).collect();
        (0..self.total_out).find(|i| !bound_outs.contains(i)).unwrap_or(0)
    }
}

// 스트림 정보 묶음이다.
#[derive(Default)]
struct SzStreams {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<SzFolder>,
    substream_sizes: Vec<Vec<u64>>,
    substream_crcs: Vec<Vec<Option<u32>>>,
}

// 파일 하나이다.
#[derive(Default)]
struct SzFile {
    name: String,
    has_stream: bool,
    is_dir: bool,
    anti: bool,
    crc: Option<u32>,
    mtime: Option<u64>,
    atime: Option<u64>,
    ctime: Option<u64>,
}

// 헤더 바이트를 읽는 도우미 묶음이다.
fn read_pack_info(r: &mut SzReader) -> Result<(u64, Vec<u64>)> {
    let pack_pos = r.varint()?;
    let num_pack = r.usize_varint()?;
    let mut pack_sizes = Vec::new();
    loop {
        match r.u8()? {
            0x00 => break,
            K_SIZE => {
                for _ in 0..num_pack {
                    pack_sizes.push(r.varint()?);
                }
            }
            K_CRC => {
                let defined = r.all_or_bits(num_pack)?;
                for &d in &defined {
                    if d {
                        let _ = r.u32le()?;
                    }
                }
            }
            _other => return Err(Error::corrupted("7z: bad pack info id")),
        }
    }
    Ok((pack_pos, pack_sizes))
}

fn read_folder(r: &mut SzReader) -> Result<SzFolder> {
    let num_coders = r.usize_varint()?;
    let mut coders: Vec<SzCoder> = Vec::new();
    let mut total_in = 0usize;
    let mut total_out = 0usize;
    for _ in 0..num_coders {
        let bits = r.u8()?;
        let id_size = (bits & 0x0F) as usize;
        let is_simple = bits & 0x10 == 0;
        let has_attributes = bits & 0x20 != 0;
        if bits & 0x80 != 0 {
            return Err(Error::unsupported_format("7z: alternative methods"));
        }
        let id = r.bytes(id_size)?.to_vec();
        let (num_in, num_out) = if is_simple {
            (1usize, 1usize)
        } else {
            (r.usize_varint()?, r.usize_varint()?)
        };
        total_in += num_in;
        total_out += num_out;
        let mut props = Vec::new();
        if has_attributes {
            let props_size = r.usize_varint()?;
            props = r.bytes(props_size)?.to_vec();
        }
        coders.push(SzCoder { id, num_in, num_out, props });
    }
    if total_out == 0 {
        return Err(Error::corrupted("7z: folder with no output streams"));
    }
    let num_bind_pairs = total_out - 1;
    let mut bind_pairs = Vec::new();
    for _ in 0..num_bind_pairs {
        let in_idx = r.usize_varint()?;
        let out_idx = r.usize_varint()?;
        bind_pairs.push((in_idx, out_idx));
    }
    let num_packed = total_in.saturating_sub(num_bind_pairs);
    let mut packed_streams: Vec<usize> = Vec::new();
    if num_packed == 1 {
        let bound_ins: HashSet<usize> = bind_pairs.iter().map(|p| p.0).collect();
        let idx = (0..total_in).find(|i| !bound_ins.contains(i))
            .ok_or_else(|| Error::corrupted("7z: no unbound input stream"))?;
        packed_streams.push(idx);
    } else {
        for _ in 0..num_packed {
            packed_streams.push(r.usize_varint()?);
        }
    }
    Ok(SzFolder {
        coders,
        bind_pairs,
        packed_streams,
        unpack_sizes: Vec::new(),
        crc: None,
        num_substreams: 1,
        total_in,
        total_out,
    })
}

fn read_unpack_info(r: &mut SzReader, folders: &mut Vec<SzFolder>) -> Result<()> {
    let nid = r.u8()?;
    if nid != K_FOLDER {
        return Err(Error::corrupted("7z: expected folder marker"));
    }
    let num_folders = r.usize_varint()?;
    let external = r.u8()?;
    if external != 0 {
        return Err(Error::unsupported_format("7z: external folders"));
    }
    for _ in 0..num_folders {
        folders.push(read_folder(r)?);
    }
    let nid = r.u8()?;
    if nid != K_CODERS_UNPACK_SIZE {
        return Err(Error::corrupted("7z: expected coders unpack size"));
    }
    for folder in folders.iter_mut() {
        let mut sizes = Vec::new();
        for _ in 0..folder.total_out {
            sizes.push(r.varint()?);
        }
        folder.unpack_sizes = sizes;
    }
    let mut nid = r.u8()?;
    if nid == K_CRC {
        let defined = r.all_or_bits(folders.len())?;
        for (i, &d) in defined.iter().enumerate() {
            if d {
                folders[i].crc = Some(r.u32le()?);
            }
        }
        nid = r.u8()?;
    }
    if nid != K_END {
        return Err(Error::corrupted("7z: bad unpack info terminator"));
    }
    Ok(())
}

fn read_substreams_info(
    r: &mut SzReader,
    folders: &mut Vec<SzFolder>,
) -> Result<(Vec<Vec<u64>>, Vec<Vec<Option<u32>>>)> {
    let mut total_streams: usize = folders.len();
    let mut nid = r.u8()?;
    if nid == K_NUM_UNPACK_STREAM {
        total_streams = 0;
        for folder in folders.iter_mut() {
            let n = r.usize_varint()?;
            if n == 0 {
                return Err(Error::corrupted("7z: zero substreams"));
            }
            folder.num_substreams = n;
            total_streams += n;
        }
        nid = r.u8()?;
    }
    let mut sizes: Vec<Vec<u64>> = folders.iter().map(|f| vec![f.unpack_size()]).collect();
    if nid == K_SIZE {
        sizes = Vec::new();
        for folder in folders.iter() {
            let mut list: Vec<u64> = Vec::new();
            let mut sum: u64 = 0;
            for _ in 1..folder.num_substreams {
                let s = r.varint()?;
                sum += s;
                list.push(s);
            }
            let total = folder.unpack_size();
            if sum > total {
                return Err(Error::corrupted("7z: substream sizes exceed folder size"));
            }
            list.push(total - sum);
            sizes.push(list);
        }
        nid = r.u8()?;
    }
    let mut crcs: Vec<Vec<Option<u32>>> = folders
        .iter()
        .map(|f| {
            if f.num_substreams == 1 {
                vec![f.crc]
            } else {
                vec![None; f.num_substreams]
            }
        })
        .collect();
    if nid == K_CRC {
        let mut num_digests = 0usize;
        for folder in folders.iter() {
            if folder.num_substreams != 1 || folder.crc.is_none() {
                num_digests += folder.num_substreams;
            }
        }
        let defined = r.all_or_bits(num_digests)?;
        let mut digest_values: Vec<Option<u32>> = Vec::new();
        for &d in &defined {
            if d {
                digest_values.push(Some(r.u32le()?));
            } else {
                digest_values.push(None);
            }
        }
        let mut digest_idx = 0usize;
        for (fi, folder) in folders.iter().enumerate() {
            if folder.num_substreams != 1 || folder.crc.is_none() {
                for si in 0..folder.num_substreams {
                    if digest_idx < digest_values.len() {
                        crcs[fi][si] = digest_values[digest_idx];
                    }
                    digest_idx += 1;
                }
            }
        }
        nid = r.u8()?;
    }
    if nid != K_END {
        return Err(Error::corrupted("7z: bad substreams info terminator"));
    }
    let _ = total_streams;
    Ok((sizes, crcs))
}

// PackInfo와 UnpackInfo와 SubStreamsInfo를 순서 없이 읽는다.
fn read_streams_info(r: &mut SzReader) -> Result<SzStreams> {
    let mut streams = SzStreams::default();
    loop {
        match r.u8()? {
            K_END => break,
            K_PACK_INFO => {
                let (pack_pos, pack_sizes) = read_pack_info(r)?;
                streams.pack_pos = pack_pos;
                streams.pack_sizes = pack_sizes;
            }
            K_UNPACK_INFO => {
                read_unpack_info(r, &mut streams.folders)?;
            }
            K_SUB_STREAMS_INFO => {
                let (sizes, crcs) = read_substreams_info(r, &mut streams.folders)?;
                streams.substream_sizes = sizes;
                streams.substream_crcs = crcs;
            }
            other => {
                return Err(Error::corrupted("7z: bad streams info id"));
            }
        }
    }
    if streams.substream_sizes.is_empty() && !streams.folders.is_empty() {
        streams.substream_sizes = streams.folders.iter().map(|f| vec![f.unpack_size()]).collect();
    }
    if streams.substream_crcs.is_empty() && !streams.folders.is_empty() {
        streams.substream_crcs = streams
            .folders
            .iter()
            .map(|f| vec![f.crc; f.num_substreams])
            .collect();
    }
    Ok(streams)
}

// 속성 벡터를 읽는 도우미이다. (전체 정의 표시 + 비트셋 + 값들)
fn read_defined_values(r: &mut SzReader, count: usize, value_size: usize) -> Result<Vec<Option<Vec<u8>>>> {
    read_defined_values_ex(r, count, value_size, false)
}

// 외부 데이터 표시 바이트가 있는 속성 벡터를 읽는다.
fn read_defined_values_ex(
    r: &mut SzReader,
    count: usize,
    value_size: usize,
    has_external: bool,
) -> Result<Vec<Option<Vec<u8>>>> {
    let defined = r.all_or_bits(count)?;
    if has_external {
        let external = r.u8()?;
        if external != 0 {
            return Err(Error::unsupported_format("7z: external property data"));
        }
    }
    let mut out: Vec<Option<Vec<u8>>> = Vec::new();
    for &d in &defined {
        if d {
            out.push(match value_size {
                4 => Some(r.bytes(4)?.to_vec()),
                8 => Some(r.bytes(8)?.to_vec()),
                _ => Some(r.bytes(value_size)?.to_vec()),
            });
        } else {
            out.push(None);
        }
    }
    Ok(out)
}

fn read_files_info(r: &mut SzReader) -> Result<Vec<SzFile>> {
    let num_files = r.usize_varint()?;
    let mut files: Vec<SzFile> = (0..num_files).map(|_| SzFile::default()).collect();
    let mut empty_stream: Option<Vec<bool>> = None;
    let mut empty_file: Option<Vec<bool>> = None;
    let mut anti: Option<Vec<bool>> = None;
    loop {
        let nid_pos = r.pos;
        let nid = r.u8()?;
        if nid == K_END {
            break;
        }
        let size = r.usize_varint()?;
        let data_start = r.pos;
        let data_end = data_start + size;
        if data_end > r.data.len() {
            return Err(Error::corrupted("7z: truncated file property"));
        }
        match nid {
            K_NAME => {
                let external = r.u8()?;
                if external != 0 {
                    return Err(Error::unsupported_format("7z: external names"));
                }
                for file in files.iter_mut() {
                    // UTF-16LE 널 종단 이름 하나를 읽는다.
                    let mut units: Vec<u16> = Vec::new();
                    loop {
                        let b = r.bytes(2)?;
                        let u = u16::from_le_bytes([b[0], b[1]]);
                        if u == 0 {
                            break;
                        }
                        units.push(u);
                    }
                    file.name = String::from_utf16_lossy(&units);
                }
            }
            K_EMPTY_STREAM => {
                empty_stream = Some(r.bitset(num_files)?);
            }
            K_EMPTY_FILE => {
                empty_file = Some(r.bitset(num_files)?);
            }
            K_ANTI => {
                anti = Some(r.bitset(num_files)?);
            }
            K_CRC => {
                let values = read_defined_values(r, num_files, 4)?;
                for (file, v) in files.iter_mut().zip(values) {
                    if let Some(bytes) = v {
                        file.crc = Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                    }
                }
            }
            K_M_TIME => {
                let values = read_defined_values_ex(r, num_files, 8, true)?;
                for (file, v) in files.iter_mut().zip(values) {
                    if let Some(bytes) = v {
                        file.mtime = Some(u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]));
                    }
                }
            }
            K_A_TIME => {
                let values = read_defined_values_ex(r, num_files, 8, true)?;
                for (file, v) in files.iter_mut().zip(values) {
                    if let Some(bytes) = v {
                        file.atime = Some(u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]));
                    }
                }
            }
            K_C_TIME => {
                let values = read_defined_values_ex(r, num_files, 8, true)?;
                for (file, v) in files.iter_mut().zip(values) {
                    if let Some(bytes) = v {
                        file.ctime = Some(u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]));
                    }
                }
            }
            K_START_POS => {
                // 시작 위치는 읽고 버린다. 단일 볼륨에서는 순서대로 읽는다.
                for _ in 0..num_files {
                    let _ = r.varint()?;
                }
            }
            _ => {
                // 모르는 속성은 건너뛴다.
            }
        }
        r.skip_to_end(data_end);
        let _ = nid_pos;
    }
    for (i, file) in files.iter_mut().enumerate() {
        let no_stream = empty_stream.as_ref().map(|v| v.get(i).copied().unwrap_or(false)).unwrap_or(false);
        let is_empty = empty_file.as_ref().map(|v| v.get(i).copied().unwrap_or(false)).unwrap_or(false);
        let is_anti = anti.as_ref().map(|v| v.get(i).copied().unwrap_or(false)).unwrap_or(false);
        file.anti = is_anti;
        file.has_stream = !no_stream;
        file.is_dir = !no_stream == false && !is_empty && !is_anti || file.name.ends_with('/');
        if is_anti {
            file.has_stream = false;
            file.is_dir = false;
        }
    }
    Ok(files)
}

// FILETIME을 유닉스 초로 바꾼다.
fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    (ft / 10_000_000) as i64 - 11_644_473_600
}

// 유닉스 초를 FILETIME으로 바꾼다.
fn unix_to_filetime(secs: i64) -> u64 {
    if secs < -11_644_473_600 {
        return 0;
    }
    ((secs + 11_644_473_600) as u64).saturating_mul(10_000_000)
}

// 일반 헤더를 파싱한다.
fn parse_header(data: &[u8]) -> Result<(SzStreams, Vec<SzFile>)> {
    let mut r = SzReader::new(data);
    if r.u8()? != K_HEADER {
        return Err(Error::corrupted("7z: expected header"));
    }
    let mut streams = SzStreams::default();
    let mut files: Vec<SzFile> = Vec::new();
    loop {
        match r.u8()? {
            K_END => break,
            K_ARCHIVE_PROPERTIES => loop {
                let id = r.u8()?;
                if id == K_END {
                    break;
                }
                let size = r.usize_varint()?;
                r.bytes(size)?;
            },
            K_ADDITIONAL_STREAMS_INFO => {
                return Err(Error::unsupported_format("7z: additional streams info"));
            }
            K_MAIN_STREAMS_INFO => {
                streams = read_streams_info(&mut r)?;
            }
            K_FILES_INFO => {
                files = read_files_info(&mut r)?;
            }
            other => {
                return Err(Error::corrupted("7z: bad header id"));
            }
        }
    }
    Ok((streams, files))
}

// 폴더들의 압축을 풀어 폴더별 출력을 만든다.
fn decode_folders(
    bytes: &[u8],
    streams: &SzStreams,
    password: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>> {
    let mut outputs = Vec::new();
    let mut pack_cursor: usize = 32 + streams.pack_pos as usize;
    let mut pack_index = 0usize;
    for folder in &streams.folders {
        let mut slices: Vec<Vec<u8>> = Vec::new();
        for _ in 0..folder.packed_streams.len() {
            let size = streams.pack_sizes.get(pack_index).copied().unwrap_or(0) as usize;
            pack_index += 1;
            let end = pack_cursor + size;
            if end > bytes.len() {
                return Err(Error::corrupted("7z: truncated packed stream"));
            }
            slices.push(bytes[pack_cursor..end].to_vec());
            pack_cursor = end;
        }
        outputs.push(decode_folder(folder, &slices, password)?);
    }
    Ok(outputs)
}

struct Entry {
    meta: EntryMetadata,
    data: Vec<u8>,
}

/// 7Z archive reader.
pub struct SevenZReader<R: Read + Seek> {
    _phantom: std::marker::PhantomData<R>,
    entries: Vec<Entry>,
    cursor: usize,
    current: Option<Cursor<Vec<u8>>>,
    meta: ArchiveMetadata,
}

impl<R: Read + Seek> SevenZReader<R> {
    /// Open a 7z archive, parsing headers and decoding all entry data.
    pub fn new(inner: R) -> Result<Self> {
        Self::new_with_password(inner, None)
    }

    /// Open a 7z archive with a password (AES-256).
    pub fn new_with_password(mut inner: R, password: Option<&[u8]>) -> Result<Self> {
        inner.rewind()?;
        let mut bytes = Vec::new();
        inner.read_to_end(&mut bytes)?;
        if bytes.len() < 32 || bytes[0..6] != SEVENZ_SIGNATURE {
            return Err(Error::invalid_header("7z: bad signature"));
        }
        let stored_header_crc = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if crate::util::crc32(&bytes[12..32]) != stored_header_crc {
            return Err(Error::invalid_header("7z: signature header crc mismatch"));
        }
        let next_offset = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
        let next_size = u64::from_le_bytes(bytes[20..28].try_into().unwrap()) as usize;
        let next_crc = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        let header_start = 32usize.checked_add(next_offset).ok_or_else(|| Error::corrupted("7z: header offset overflow"))?;
        let header_end = header_start.checked_add(next_size).ok_or_else(|| Error::corrupted("7z: header size overflow"))?;
        if header_end > bytes.len() {
            return Err(Error::corrupted("7z: truncated header"));
        }
        let next_header = &bytes[header_start..header_end];
        if crate::util::crc32(next_header) != next_crc {
            return Err(Error::invalid_header("7z: header crc mismatch"));
        }
        let (streams, files) = if next_header[0] == K_ENCODED_HEADER {
            let mut r = SzReader::new(next_header);
            let _ = r.u8()?;
            let enc_streams = read_streams_info(&mut r)?;
            let decoded_folders = decode_folders(&bytes, &enc_streams, password)?;
            let plain = decoded_folders.into_iter().next().ok_or_else(|| Error::corrupted("7z: missing encoded header folder"))?;
            parse_header(&plain)?
        } else if next_header[0] == K_HEADER {
            parse_header(next_header)?
        } else {
            return Err(Error::corrupted("7z: bad next header id"));
        };
        let folder_outputs = decode_folders(&bytes, &streams, password)?;
        // 파일들을 조립한다.
        let mut entries: Vec<Entry> = Vec::new();
        let mut meta = ArchiveMetadata {
            format: Format::SevenZ,
            ..Default::default()
        };
        let mut folder_idx = 0usize;
        let mut sub_offset: u64 = 0;
        let mut sub_idx = 0usize;
        for file in &files {
            let (data, sub_crc): (Vec<u8>, Option<u32>) = if file.has_stream && !file.anti {
                if folder_idx >= streams.folders.len() {
                    return Err(Error::corrupted("7z: file without folder"));
                }
                let folder = &streams.folders[folder_idx];
                let sizes = &streams.substream_sizes[folder_idx];
                let this_size = sizes.get(sub_idx).copied().unwrap_or(0);
                let start = sub_offset as usize;
                let end = start + this_size as usize;
                let folder_data = &folder_outputs[folder_idx];
                if end > folder_data.len() {
                    return Err(Error::corrupted("7z: substream exceeds folder output"));
                }
                let slice = folder_data[start..end].to_vec();
                let crc = streams
                    .substream_crcs
                    .get(folder_idx)
                    .and_then(|v| v.get(sub_idx).copied())
                    .flatten()
                    .or(if folder.num_substreams == 1 { folder.crc } else { None });
                sub_offset += this_size;
                sub_idx += 1;
                if sub_idx >= folder.num_substreams {
                    folder_idx += 1;
                    sub_idx = 0;
                    sub_offset = 0;
                }
                (slice, crc)
            } else {
                (Vec::new(), None)
            };
            let kind = if file.is_dir {
                crate::entry::EntryKind::Directory
            } else {
                crate::entry::EntryKind::File
            };
            let mtime = file.mtime.map(filetime_to_unix).unwrap_or(0);
            let atime = file.atime.map(filetime_to_unix).unwrap_or(mtime);
            let ctime = file.ctime.map(filetime_to_unix).unwrap_or(mtime);
            let mut em = EntryMetadata {
                name: file.name.clone(),
                kind,
                size: data.len() as u64,
                compressed_size: data.len() as u64,
                crc32: file.crc.or(sub_crc).unwrap_or(0),
                times: FileTimes { mtime, atime, ctime },
                permissions: if file.is_dir {
                    Permissions::directory(0o755)
                } else {
                    Permissions::regular(0o644)
                },
                ..Default::default()
            };
            if em.name.ends_with('/') && kind == crate::entry::EntryKind::File {
                em.kind = crate::entry::EntryKind::Directory;
            }
            meta.total_size += em.size;
            meta.compressed_size += em.compressed_size;
            entries.push(Entry { meta: em, data });
        }
        meta.entry_count = entries.len() as u64;
        Ok(Self {
            _phantom: std::marker::PhantomData,
            entries,
            cursor: 0,
            current: None,
            meta,
        })
    }

    /// Names of all entries in the archive.
    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.meta.name.clone()).collect()
    }

    fn open(&mut self, idx: usize) -> Result<()> {
        let e = &self.entries[idx];
        self.current = Some(Cursor::new(e.data.clone()));
        Ok(())
    }
}

impl<R: Read + Seek> FormatReader for SevenZReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.cursor >= self.entries.len() {
            return Ok(None);
        }
        self.open(self.cursor)?;
        let m = self.entries[self.cursor].meta.clone();
        self.cursor += 1;
        Ok(Some(m))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let c = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current 7z entry"))?;
        Ok(c.read(buf)?)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let c = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("no current 7z entry"))?;
        let mut out = Vec::new();
        c.read_to_end(&mut out)?;
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// 7Z archive writer.  Entries are buffered and written as one folder with a
/// single LZMA2 (or Copy) coder when [`finish`](FormatWriter::finish) runs.
pub struct SevenZWriter<W: Write> {
    inner: Option<W>,
    pending: Vec<(EntryMetadata, Vec<u8>)>,
    current: Option<(EntryMetadata, Vec<u8>)>,
    level: crate::codec::CompressionLevel,
    solid: bool,
    password: Option<Vec<u8>>,
    encrypt_header: bool,
    finished: bool,
}

impl<W: Write> SevenZWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner: Some(inner),
            pending: Vec::new(),
            current: None,
            level: crate::codec::CompressionLevel::Normal,
            solid: true,
            password: None,
            encrypt_header: false,
            finished: false,
        }
    }

    pub fn level(mut self, level: crate::codec::CompressionLevel) -> Self {
        self.level = level;
        self
    }

    pub fn solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }

    pub fn password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Encrypt the archive header too.  Requires a password and is currently
    /// reported as unsupported when a password is set.
    pub fn encrypt_header(mut self, enabled: bool) -> Self {
        self.encrypt_header = enabled;
        self
    }

    // LZMA2 청크들로 압축한다. 청크마다 사전 초기화를 넣는다.
    fn encode_lzma2(data: &[u8]) -> Result<Vec<u8>> {
        let params = crate::codec::lzma::LzmaParams::default();
        let mut out: Vec<u8> = Vec::new();
        for chunk in data.chunks(32768) {
            let raw = crate::codec::lzma::encode_raw_no_end_marker(chunk, &params)?;
            if raw.len() > 65536 {
                return Err(Error::codec("7z", "lzma chunk too large"));
            }
            out.push(0xE0 | (((chunk.len() - 1) >> 16) as u8));
            out.extend_from_slice(&(((chunk.len() - 1) & 0xFFFF) as u16).to_be_bytes());
            out.extend_from_slice(&((raw.len() - 1) as u16).to_be_bytes());
            out.push(0x5D);
            out.extend_from_slice(&raw);
        }
        out.push(0x00);
        Ok(out)
    }

    fn write_all(&mut self) -> Result<()> {
        if self.password.is_some() && self.encrypt_header {
            return Err(Error::unsupported_format(
                "7z: encrypted header writing is not supported",
            ));
        }
        let _ = self.solid;
        let entries = std::mem::take(&mut self.pending);
        // 폴더에 들어갈 파일들을 순서대로 모은다.
        #[derive(Clone)]
        struct FileOut {
            name: String,
            is_dir: bool,
            data: Vec<u8>,
            mtime: i64,
        }
        let mut files_out: Vec<FileOut> = Vec::new();
        let mut folder_data: Vec<u8> = Vec::new();
        for (meta, data) in &entries {
            let is_dir = meta.kind == crate::entry::EntryKind::Directory;
            let name = meta.name.trim_end_matches('/').to_string();
            if !is_dir {
                folder_data.extend_from_slice(data);
            }
            files_out.push(FileOut {
                name,
                is_dir,
                data: if is_dir { Vec::new() } else { data.clone() },
                mtime: meta.times.mtime,
            });
        }
        // 코더를 정한다.
        let use_store = self.level == crate::codec::CompressionLevel::Store;
        let mut inner_packed_len: u64 = 0;
        let (packed, coder_id, coder_props): (Vec<u8>, Vec<u8>, Vec<u8>) = if use_store {
            (folder_data.clone(), vec![0x00], Vec::new())
        } else {
            let lz = Self::encode_lzma2(&folder_data)?;
            if lz.len() < folder_data.len() {
                (lz, vec![0x21], vec![22])
            } else {
                (folder_data.clone(), vec![0x00], Vec::new())
            }
        };
        // 비밀번호가 있으면 AES 코더를 앞에 얹는다.
        let (packed, coders): (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) =
            match &self.password {
                Some(password) => {
                    let inner_len = packed.len() as u64;
                    inner_packed_len = inner_len;
                    let mut salt = [0u8; 16];
                    let mut iv = [0u8; 16];
                    crate::util::fill_random(&mut salt)?;
                    crate::util::fill_random(&mut iv)?;
                    let cycles_power: u32 = 19;
                    let password_text =
                        String::from_utf8_lossy(password).into_owned();
                    let mut pw16: Vec<u8> = Vec::new();
                    for unit in password_text.encode_utf16() {
                        pw16.extend_from_slice(&unit.to_le_bytes());
                    }
                    let mut sha = crate::crypto::Sha256::new();
                    for i in 0..(1u64 << cycles_power) {
                        sha.update(&salt);
                        sha.update(&pw16);
                        sha.update(&i.to_le_bytes());
                    }
                    let key = sha.finalize();
                    let cipher = crate::crypto::Aes::new(&key)
                        .map_err(|e| Error::codec("7z", e))?;
                    let mut padded = packed.clone();
                    while padded.len() % 16 != 0 {
                        padded.push(0);
                    }
                    let mut encrypted = Vec::with_capacity(padded.len());
                    let mut prev = iv;
                    for chunk in padded.chunks_exact(16) {
                        let mut block = [0u8; 16];
                        for j in 0..16 {
                            block[j] = chunk[j] ^ prev[j];
                        }
                        cipher.encrypt_block(&mut block);
                        prev = block;
                        encrypted.extend_from_slice(&block);
                    }
                    let mut props = Vec::with_capacity(34);
                    props.push((cycles_power as u8 & 0x3F) | 0xC0);
                    props.push(0xFF);
                    props.extend_from_slice(&salt);
                    props.extend_from_slice(&iv);
                    let _ = inner_len;
                    (
                        encrypted,
                        vec![
                            (vec![0x06, 0xF1, 0x07, 0x01], props),
                            (coder_id, coder_props),
                        ],
                    )
                }
                None => (packed, vec![(coder_id, coder_props)]),
            };
        let folder_crc = crate::util::crc32(&folder_data);
        let pack_crc = crate::util::crc32(&packed);
        // 헤더를 만든다.
        let mut header: Vec<u8> = Vec::new();
        header.push(K_HEADER);
        header.push(K_MAIN_STREAMS_INFO);
        // PackInfo이다.
        header.push(K_PACK_INFO);
        write_varint(&mut header, 0);
        write_varint(&mut header, 1);
        header.push(K_SIZE);
        write_varint(&mut header, packed.len() as u64);
        header.push(K_CRC);
        header.push(1);
        header.extend_from_slice(&pack_crc.to_le_bytes());
        header.push(K_END);
        // UnpackInfo이다.
        header.push(K_UNPACK_INFO);
        header.push(K_FOLDER);
        write_varint(&mut header, 1);
        header.push(0);
        write_varint(&mut header, coders.len() as u64);
        for (cid, cprops) in &coders {
            let main_byte: u8 =
                (cid.len() as u8) | if cprops.is_empty() { 0 } else { 0x20 };
            header.push(main_byte);
            header.extend_from_slice(cid);
            if !cprops.is_empty() {
                write_varint(&mut header, cprops.len() as u64);
                header.extend_from_slice(cprops);
            }
        }
        if coders.len() > 1 {
            // 바인드 쌍이다. 두 번째 코더의 입력(1)은 첫 코더의 출력(0)에 연결된다.
            write_varint(&mut header, 1);
            write_varint(&mut header, 0);
        }
        header.push(K_CODERS_UNPACK_SIZE);
        if coders.len() > 1 {
            write_varint(&mut header, inner_packed_len);
        }
        write_varint(&mut header, folder_data.len() as u64);
        header.push(K_CRC);
        header.push(1);
        header.extend_from_slice(&folder_crc.to_le_bytes());
        header.push(K_END);
        // SubStreamsInfo이다.
        let substreams: Vec<&FileOut> = files_out.iter().filter(|f| !f.is_dir).collect();
        header.push(K_SUB_STREAMS_INFO);
        header.push(K_NUM_UNPACK_STREAM);
        write_varint(&mut header, substreams.len() as u64);
        if substreams.len() > 1 {
            header.push(K_SIZE);
            for f in &substreams[..substreams.len() - 1] {
                write_varint(&mut header, f.data.len() as u64);
            }
            header.push(K_CRC);
            header.push(1);
            for f in &substreams {
                header.extend_from_slice(&crate::util::crc32(&f.data).to_le_bytes());
            }
        } else {
            header.push(K_SIZE);
            header.push(K_CRC);
            header.push(1);
        }
        header.push(K_END);
        header.push(K_END);
        // FilesInfo이다.
        header.push(K_FILES_INFO);
        write_varint(&mut header, files_out.len() as u64);
        if files_out.iter().any(|f| f.is_dir) {
            header.push(K_EMPTY_STREAM);
            let nbytes = (files_out.len() + 7) / 8;
            write_varint(&mut header, nbytes as u64);
            let mut bits = vec![0u8; nbytes];
            for (i, f) in files_out.iter().enumerate() {
                if f.is_dir {
                    bits[i / 8] |= 1 << (7 - (i % 8));
                }
            }
            header.extend_from_slice(&bits);
        }
        // 이름들이다.
        {
            let mut data: Vec<u8> = Vec::new();
            data.push(0);
            for f in &files_out {
                for unit in f.name.encode_utf16() {
                    data.extend_from_slice(&unit.to_le_bytes());
                }
                data.extend_from_slice(&0u16.to_le_bytes());
            }
            header.push(K_NAME);
            write_varint(&mut header, data.len() as u64);
            header.extend_from_slice(&data);
        }
        if files_out.iter().any(|f| f.mtime > 0) {
            let mut data: Vec<u8> = Vec::new();
            data.push(0);
            let nbytes = (files_out.len() + 7) / 8;
            let mut bits = vec![0u8; nbytes];
            for (i, f) in files_out.iter().enumerate() {
                if f.mtime > 0 {
                    bits[i / 8] |= 1 << (7 - (i % 8));
                }
            }
            data.extend_from_slice(&bits);
            data.push(0);
            for f in &files_out {
                if f.mtime > 0 {
                    data.extend_from_slice(&unix_to_filetime(f.mtime).to_le_bytes());
                }
            }
            header.push(K_M_TIME);
            write_varint(&mut header, data.len() as u64);
            header.extend_from_slice(&data);
        }
        header.push(K_END);
        header.push(K_END);
        // 서명 헤더와 함께 쓴다.
        let w = self.inner.as_mut().unwrap();
        let mut sig = [0u8; 32];
        sig[0..6].copy_from_slice(&SEVENZ_SIGNATURE);
        sig[6] = 0;
        sig[7] = 4;
        sig[12..20].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        sig[20..28].copy_from_slice(&(header.len() as u64).to_le_bytes());
        sig[28..32].copy_from_slice(&crate::util::crc32(&header).to_le_bytes());
        let header_crc = crate::util::crc32(&sig[12..32]);
        sig[8..12].copy_from_slice(&header_crc.to_le_bytes());
        w.write_all(&sig)?;
        w.write_all(&packed)?;
        w.write_all(&header)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> SevenZWriter<W> {
    /// Consume the writer and return the underlying output.
    pub fn into_inner(mut self) -> Result<W> {
        self.finish()?;
        self.inner
            .take()
            .ok_or_else(|| Error::invalid_state("7z writer finished"))
    }
}

impl<W: Write> FormatWriter for SevenZWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.finish_entry()?;
        self.current = Some((meta.clone(), Vec::new()));
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let c = self
            .current
            .as_mut()
            .ok_or_else(|| Error::invalid_state("7z: no open entry"))?;
        c.1.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        if let Some(c) = self.current.take() {
            self.pending.push(c);
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finish_entry()?;
        self.finished = true;
        self.write_all()
    }
}

// LZMA2 흐름을 푼다.
fn decode_lzma2(input: &[u8], props: &[u8], out_size: u64) -> Result<Vec<u8>> {
    use crate::codec::lzma_impl::{LzmaCore, RangeDecoder};
    let dict_size: u32 = if props.is_empty() {
        1 << 23
    } else if props[0] == 40 {
        u32::MAX
    } else {
        (((2 | (props[0] & 1)) as u32) << ((props[0] as u32) / 2 + 11))
    };
    let mut core = LzmaCore::new(3, 0, 2, dict_size);
    core.set_ring_capacity(dict_size.min(1 << 26));
    let mut out: Vec<u8> = Vec::new();
    let mut cur = Cursor::new(input);
    let mut dict_ready = false;
    loop {
        let mut control = [0u8; 1];
        if cur.read(&mut control)? == 0 {
            break;
        }
        let control = control[0];
        if control == 0 {
            break;
        }
        if control == 1 || control == 2 {
            if control == 1 {
                core.reset_dict();
                dict_ready = true;
            } else if !dict_ready {
                return Err(Error::corrupted("7z: lzma2 first chunk needs dictionary reset"));
            }
            let mut size_bytes = [0u8; 2];
            cur.read_exact(&mut size_bytes)?;
            let size = u16::from_be_bytes(size_bytes) as usize + 1;
            let mut chunk = vec![0u8; size];
            cur.read_exact(&mut chunk)?;
            for &byte in &chunk {
                core.push_byte(&mut out, byte);
            }
            continue;
        }
        if control < 0x80 {
            return Err(Error::corrupted("7z: bad lzma2 control byte"));
        }
        let unpacked = (((control & 0x1F) as usize) << 16) + {
            let mut b = [0u8; 2];
            cur.read_exact(&mut b)?;
            u16::from_be_bytes(b) as usize
        } + 1;
        let mut packed_bytes = [0u8; 2];
        cur.read_exact(&mut packed_bytes)?;
        let packed = u16::from_be_bytes(packed_bytes) as usize + 1;
        let mut props_byte: Option<u8> = None;
        if control & 0x40 != 0 {
            let mut b = [0u8; 1];
            cur.read_exact(&mut b)?;
            props_byte = Some(b[0]);
        }
        let reset_mode = (control >> 5) & 0x03;
        if reset_mode == 3 {
            core.reset_dict();
            dict_ready = true;
        } else if !dict_ready {
            return Err(Error::corrupted("7z: lzma2 first chunk needs dictionary reset"));
        }
        if let Some(props) = props_byte {
            let value = props as u32;
            if value > 224 {
                return Err(Error::corrupted("7z: bad lzma properties"));
            }
            let lc = value % 9;
            let rest = value / 9;
            let lp = rest % 5;
            let pb = rest / 5;
            if lc + lp > 4 {
                return Err(Error::corrupted("7z: bad lzma properties"));
            }
            core.set_props(lc, lp, pb);
        }
        if reset_mode >= 1 || props_byte.is_some() {
            core.reset_state();
        }
        let mut packed_data = vec![0u8; packed];
        cur.read_exact(&mut packed_data)?;
        packed_data.extend_from_slice(&[0u8; 5]);
        let target = core.total_pos() + unpacked as u64;
        let mut rd = RangeDecoder::with_eof_zero(Cursor::new(packed_data));
        rd.init().map_err(Error::from)?;
        core.decode_segment(&mut rd, &mut out, target, usize::MAX)
            .map_err(Error::from)?;
    }
    if out.len() as u64 > out_size {
        out.truncate(out_size as usize);
    }
    Ok(out)
}

// AES-256-CBC로 푼다. 비밀번호는 UTF-16LE로 만들어 파생한다.
fn decode_aes256(password: &[u8], props: &[u8], input: &[u8], out_size: u64) -> Result<Vec<u8>> {
    if props.len() < 2 {
        return Err(Error::corrupted("7z: short aes properties"));
    }
    let cycles_power = (props[0] & 63) as u32;
    let iv_size = ((((props[0] >> 6) & 1) + (props[1] & 15)) as usize);
    let salt_size = ((((props[0] >> 7) & 1) + (props[1] >> 4)) as usize);
    if props.len() < 2 + salt_size + iv_size {
        return Err(Error::corrupted("7z: short aes properties"));
    }
    let salt = &props[2..2 + salt_size];
    let iv_src = &props[2 + salt_size..2 + salt_size + iv_size];
    if cycles_power > 24 && cycles_power != 63 {
        return Err(Error::corrupted("7z: bad aes rounds"));
    }
    let password_text = String::from_utf8_lossy(password).into_owned();
    let mut pw16: Vec<u8> = Vec::new();
    for unit in password_text.encode_utf16() {
        pw16.extend_from_slice(&unit.to_le_bytes());
    }
    let key: [u8; 32] = if cycles_power == 63 {
        // 원시 키 방식이다. 솔트 뒤에 비밀번호를 이어 32바이트로 맞춘다.
        let mut raw = [0u8; 32];
        let salt_take = salt.len().min(32);
        raw[..salt_take].copy_from_slice(&salt[..salt_take]);
        let pw_take = pw16.len().min(32 - salt_take);
        raw[salt_take..salt_take + pw_take].copy_from_slice(&pw16[..pw_take]);
        raw
    } else {
        // 7-Zip 방식의 반복 SHA-256 키 유도이다.
        let mut sha = crate::crypto::Sha256::new();
        let rounds: u64 = 1u64 << cycles_power;
        for i in 0..rounds {
            sha.update(salt);
            sha.update(&pw16);
            sha.update(&i.to_le_bytes());
        }
        sha.finalize()
    };
    let cipher = crate::crypto::Aes::new(&key).map_err(|e| Error::codec("7z", e))?;
    let mut iv = [0u8; 16];
    iv[..iv_src.len()].copy_from_slice(iv_src);
    let mut out: Vec<u8> = Vec::new();
    let mut prev = iv;
    let mut block = [0u8; 16];
    let mut pos = 0usize;
    while pos < input.len() {
        let take = (input.len() - pos).min(16);
        if take < 16 {
            break;
        }
        block.copy_from_slice(&input[pos..pos + 16]);
        let mut dec = block;
        cipher.decrypt_block(&mut dec);
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = dec[i] ^ prev[i];
        }
        prev = block;
        out.extend_from_slice(&plain);
        pos += 16;
    }
    if out.len() as u64 > out_size {
        out.truncate(out_size as usize);
    }
    Ok(out)
}

// 코더 하나로 푼다.
fn decode_coder(coder: &SzCoder, input: &[u8], out_size: u64, password: Option<&[u8]>) -> Result<Vec<u8>> {
    let id: &[u8] = &coder.id;
    match id {
        [0x00] => {
            // Copy이다.
            let mut out = input.to_vec();
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x01, 0x01] => {
            // LZMA1이다.
            if coder.props.len() < 5 {
                return Err(Error::corrupted("7z: short lzma properties"));
            }
            let params = crate::codec::lzma::LzmaParams::from_props(&coder.props)?;
            crate::codec::lzma::decode_raw(input, &params, Some(out_size))
        }
        [0x21] => decode_lzma2(input, &coder.props, out_size),
        [0x03] => {
            // Delta 필터이다.
            let dist = if coder.props.is_empty() { 1 } else { coder.props[0] as usize + 1 };
            let mut out = input.to_vec();
            for i in dist..out.len() {
                let prev = out[i - dist];
                out[i] = out[i].wrapping_add(prev);
            }
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x01, 0x03] => {
            // x86 BCJ 필터이다.
            let start_offset: u32 = if coder.props.len() >= 4 {
                u32::from_be_bytes([coder.props[0], coder.props[1], coder.props[2], coder.props[3]])
            } else {
                0
            };
            let mut out = input.to_vec();
            let mut i = 0usize;
            while i + 4 < out.len() {
                if out[i] == 0xE8 || out[i] == 0xE9 {
                    let val = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
                    let decoded = val.wrapping_sub((i as u32 + 5 + start_offset) as i32);
                    out[i + 1..i + 5].copy_from_slice(&decoded.to_le_bytes());
                }
                i += 1;
            }
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x02, 0x05] => {
            // PowerPC BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_ppc_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x04, 0x01] => {
            // IA-64 BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_ia64_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x05, 0x01] => {
            // ARM BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_arm_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x0A] => {
            // ARM64 BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_arm64_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x07, 0x01] => {
            // ARM Thumb BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_arm_thumb_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x03, 0x08, 0x05] => {
            // SPARC BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_sparc_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x0B] => {
            // RISC-V BCJ 필터이다.
            let mut out = input.to_vec();
            bcj_riscv_decode(&mut out);
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0x02, 0x02] => {
            // BZip2 코더이다.
            let mut decoder = crate::codec::bzip2::BzDecoder::new(input);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0x01, 0x08] => {
            // Deflate 코더이다.
            let mut decoder = crate::codec::deflate::DeflateDecoder::new(input);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0x01, 0x09] => {
            // Deflate64 코더이다.
            let out = crate::codec::deflate64::deflate_decode_with_history(
                input,
                &[],
                out_size.max(0) as usize,
            )?;
            Ok(out)
        }
        [0x04, 0xF7, 0x11, 0x01] => {
            // Zstd 코더이다.
            let mut decoder = crate::codec::zstd::ZstdDecoder::new(input);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0xF7, 0x11, 0x02] => {
            // Brotli 코더이다. zstdmt식 건너뜀 프레임이 붙을 수 있다.
            let mut out = Vec::new();
            let mut rest = input;
            loop {
                if rest.len() >= 4 && rest[0..4] == [0x50, 0x2A, 0x4D, 0x18] {
                    if rest.len() < 16 {
                        return Err(Error::corrupted("7z: brotli frame header truncated"));
                    }
                    let skip_size = u32::from_le_bytes(rest[4..8].try_into().unwrap());
                    if skip_size != 8 || rest[12..14] != [0x42, 0x52] {
                        return Err(Error::corrupted("7z: brotli frame header invalid"));
                    }
                    let comp_size = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
                    if rest.len() < 16 + comp_size {
                        return Err(Error::corrupted("7z: brotli frame truncated"));
                    }
                    let mut decoder =
                        crate::codec::brotli::BrotliDecoder::new(&rest[16..16 + comp_size]);
                    decoder.read_to_end(&mut out)?;
                    rest = &rest[16 + comp_size..];
                    if rest.is_empty() {
                        break;
                    }
                } else {
                    let mut decoder = crate::codec::brotli::BrotliDecoder::new(rest);
                    decoder.read_to_end(&mut out)?;
                    break;
                }
            }
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0xF7, 0x11, 0x04] => {
            // LZ4 프레임 코더이다.
            let mut decoder = crate::codec::lz4_frame::FrameDecoder::new(input);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x04, 0xF7, 0x11, 0x06] => {
            // Lizard 코더이다.
            let mut decoder = crate::codec::lizard::LizardReader::new(input);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out.truncate(out_size as usize);
            Ok(out)
        }
        [0x03, 0x04, 0x01] => {
            // PPMd 코더이다. 속성은 순서 1바이트와 메모리 크기 4바이트(LE)이다.
            if coder.props.len() < 5 {
                return Err(Error::corrupted("7z: short ppmd properties"));
            }
            let order = coder.props[0] as u32;
            let mem_size = u32::from_le_bytes(coder.props[1..5].try_into().unwrap());
            let mut decoder =
                crate::codec::ppmd7_impl::Ppmd7Decoder::new(input, order, mem_size)?;
            let mut out = Vec::new();
            decoder.take(out_size).read_to_end(&mut out)?;
            Ok(out)
        }
        [0x06, 0xF1, 0x07, 0x01] => {
            // AES-256 코더이다.
            let pw = password.ok_or(Error::PasswordRequired)?;
            decode_aes256(pw, &coder.props, input, out_size)
        }
        _ => Err(Error::unsupported_format("7z: unsupported coder")),
    }
}

// PowerPC BCJ 필터를 되돌린다.
fn bcj_ppc_decode(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let end = buf.len() - 4;
    let mut i = 0usize;
    while i <= end {
        let b3 = buf[i + 3] as i32;
        let b0 = buf[i] as i32;
        if (b0 & 0xFC) == 0x48 && (b3 & 0x03) == 0x01 {
            let b2 = buf[i + 2] as i32;
            let b1 = buf[i + 1] as i32;
            let src = ((b0 & 0x03) << 24) | ((b1 & 0xFF) << 16) | ((b2 & 0xFF) << 8) | (b3 & 0xFC);
            let dest = src.wrapping_sub(i as i32);
            buf[i] = (0x48 | ((dest >> 24) & 0x03)) as u8;
            buf[i + 1] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 3] = ((b3 & 0x03) | dest) as u8;
        }
        i += 4;
    }
}

// SPARC BCJ 필터를 되돌린다.
fn bcj_sparc_decode(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let end = buf.len() - 4;
    let mut i = 0usize;
    while i <= end {
        let b0 = buf[i] as i32;
        let b1 = buf[i + 1] as i32;
        if (b0 == 0x40 && (b1 & 0xC0) == 0x00) || (b0 == 0x7F && (b1 & 0xC0) == 0xC0) {
            let b2 = buf[i + 2] as i32;
            let b3 = buf[i + 3] as i32;
            let src = ((b0 & 0xFF) << 24) | ((b1 & 0xFF) << 16) | ((b2 & 0xFF) << 8) | (b3 & 0xFF);
            let dest = (src << 2).wrapping_sub(i as i32) >> 2;
            let dest = (((0 - ((dest >> 22) & 1)) << 22) & 0x3FFF_FFFF)
                | (dest & 0x3F_FFFF)
                | 0x4000_0000;
            buf[i] = (dest >> 24) as u8;
            buf[i + 1] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 3] = dest as u8;
        }
        i += 4;
    }
}

// ARM BCJ 필터를 되돌린다.
fn bcj_arm_decode(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let end = buf.len() - 4;
    let mut i = 0usize;
    while i <= end {
        if buf[i + 3] == 0xEB {
            let b2 = buf[i + 2] as i32;
            let b1 = buf[i + 1] as i32;
            let b0 = buf[i] as i32;
            let src = ((b2 << 16) | (b1 << 8) | b0) << 2;
            let dest = src.wrapping_sub((i + 8) as i32) >> 2;
            buf[i + 2] = ((dest >> 16) & 0xFF) as u8;
            buf[i + 1] = ((dest >> 8) & 0xFF) as u8;
            buf[i] = (dest & 0xFF) as u8;
        }
        i += 4;
    }
}

// ARM Thumb BCJ 필터를 되돌린다.
fn bcj_arm_thumb_decode(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let end = buf.len() - 4;
    let mut i = 0usize;
    while i <= end {
        let b1 = buf[i + 1] as i32;
        let b3 = buf[i + 3] as i32;
        if (b3 & 0xF8) == 0xF8 && (b1 & 0xF8) == 0xF0 {
            let b2 = buf[i + 2] as i32;
            let b0 = buf[i] as i32;
            let src = ((b1 & 0x07) << 19) | ((b0 & 0xFF) << 11) | ((b3 & 0x07) << 8) | (b2 & 0xFF);
            let dest = (src << 1).wrapping_sub((i + 4) as i32) >> 1;
            buf[i + 1] = (0xF0 | ((dest >> 19) & 0x07)) as u8;
            buf[i] = (dest >> 11) as u8;
            buf[i + 3] = (0xF8 | ((dest >> 8) & 0x07)) as u8;
            buf[i + 2] = (dest & 0xFF) as u8;
            i += 2;
        }
        i += 2;
    }
}

// ARM64 BCJ 필터를 되돌린다.
fn bcj_arm64_decode(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let end = buf.len() - 4;
    let mut i = 0usize;
    while i <= end {
        let src = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as i32;
        let p = i as i32;
        // BL
        if ((src >> 26) & 0x3F) == 0x25 {
            let dest_adr = src.wrapping_sub(p >> 2);
            let dest = (dest_adr & 0x03FF_FFFF) | (0x94 << 24);
            buf[i..i + 4].copy_from_slice(&dest.to_le_bytes());
        }
        // ADRP
        if ((src >> 24) & 0x9F) == 0x90 {
            let addr = ((src >> 29) & 3) | ((src >> 3) & 0x001F_FFFC);
            if addr.wrapping_add(0x0002_0000) & 0x001C_0000 == 0 {
                let base = (0x90 << 24) | (src & 0x1F);
                let addr = addr.wrapping_sub(p >> 12);
                let dest = base
                    | ((addr & 3) << 29)
                    | ((addr & 0x0003_FFFC) << 3)
                    | (0i32.wrapping_sub(addr & 0x0002_0000) & 0x00E0_0000);
                buf[i..i + 4].copy_from_slice(&dest.to_le_bytes());
            }
        }
        i += 4;
    }
}

// IA-64 BCJ 필터를 되돌린다.
fn bcj_ia64_decode(buf: &mut [u8]) {
    const BRANCH_TABLE: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    if buf.len() < 16 {
        return;
    }
    let end = buf.len() - 16;
    let mut i = 0usize;
    while i <= end {
        let mask = BRANCH_TABLE[(buf[i] & 0x1F) as usize];
        for slot in 0..3 {
            if (mask >> slot) & 1 == 0 {
                continue;
            }
            let bit_pos = 5 + slot * 41;
            let byte_pos = bit_pos >> 3;
            let bit_res = bit_pos & 7;
            let mut instr: u64 = 0;
            for j in 0..6 {
                if i + byte_pos + j < buf.len() {
                    instr |= (buf[i + byte_pos + j] as u64) << (8 * j);
                }
            }
            let instr_norm = instr >> bit_res;
            if ((instr_norm >> 37) & 0x0F) != 0x05 || ((instr_norm >> 9) & 0x07) != 0x00 {
                continue;
            }
            let mut src = ((instr_norm >> 13) & 0x0F_FFFF) as i32;
            src |= (((instr_norm >> 36) & 1) as i32) << 20;
            src <<= 4;
            let dest = src.wrapping_sub(i as i32);
            let dest = (dest as u32) >> 4;
            let mut instr_norm = instr_norm;
            instr_norm &= !(0x8F_FFFFu64 << 13);
            instr_norm |= ((dest & 0x0F_FFFF) as u64) << 13;
            instr_norm |= ((dest & 0x10_0000) as u64) << (36 - 20);
            let mut instr = instr & ((1u64 << bit_res) - 1);
            instr |= instr_norm << bit_res;
            for j in 0..6 {
                if i + byte_pos + j < buf.len() {
                    buf[i + byte_pos + j] = (instr >> (8 * j)) as u8;
                }
            }
        }
        i += 16;
    }
}

// RISC-V BCJ 필터를 되돌린다.
fn bcj_riscv_decode(buf: &mut [u8]) {
    if buf.len() < 8 {
        return;
    }
    let end = buf.len() - 8;
    let mut i = 0usize;
    while i <= end {
        let inst = buf[i] as u32;
        if inst == 0xEF {
            // JAL
            let b1 = buf[i + 1] as u32;
            if b1 & 0x0D != 0 {
                i += 2;
                continue;
            }
            let b2 = buf[i + 2] as u32;
            let b3 = buf[i + 3] as u32;
            let pc = i as i32;
            let addr = (((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1)) as i32;
            let addr = addr.wrapping_sub(pc);
            buf[i + 1] = ((b1 & 0x0F) | ((addr as u32 >> 8) & 0xF0)) as u8;
            buf[i + 2] =
                (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) as u8;
            buf[i + 3] = (((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)) as u8;
            i += 4;
        } else if inst & 0x7F == 0x17 {
            // AUIPC
            let mut inst_full = inst
                | ((buf[i + 1] as u32) << 8)
                | ((buf[i + 2] as u32) << 16)
                | ((buf[i + 3] as u32) << 24);
            let inst2 = u32::from_le_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
            if inst_full & 0xE80 != 0 {
                if (((inst_full << 8) ^ inst2) & 0xF8003) != 3 {
                    i += 6;
                    continue;
                }
                let addr = ((inst_full & 0xFFFF_F000) as i32).wrapping_add((inst2 >> 20) as i32);
                inst_full = 0x17 | (2 << 7) | (inst2 << 12);
                buf[i..i + 4].copy_from_slice(&inst_full.to_le_bytes());
                buf[i + 4..i + 8].copy_from_slice(&addr.to_le_bytes());
            } else {
                let fake_rs1 = inst_full >> 27;
                if (inst_full.wrapping_sub(0x3100) & 0x3F80) >= (fake_rs1 & 0x1D) {
                    i += 4;
                    continue;
                }
                let addr = i32::from_be_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                let addr = addr.wrapping_sub(i as i32);
                let inst2_rs1 = inst_full >> 27;
                let new_inst2 = (inst_full >> 12) | ((addr as u32) << 20);
                inst_full = 0x17
                    | (inst2_rs1 << 7)
                    | ((addr.wrapping_add(0x800) as u32) & 0xFFFF_F000);
                buf[i..i + 4].copy_from_slice(&inst_full.to_le_bytes());
                buf[i + 4..i + 8].copy_from_slice(&new_inst2.to_le_bytes());
            }
            i += 8;
        } else {
            i += 2;
        }
    }
}

/// BCJ2 디코더. 메인·호출·점프·RC 네 스트림을 합쳐 원본을 만든다.
fn decode_bcj2(
    main: &[u8],
    call: &[u8],
    jump: &[u8],
    rc: &[u8],
    out_size: u64,
) -> Result<Vec<u8>> {
    let mut rc_pos = 0usize;
    let mut code: u32 = 0;
    for _ in 0..5 {
        if rc_pos >= rc.len() {
            return Err(Error::corrupted("7z: bcj2 rc truncated"));
        }
        code = (code << 8) | rc[rc_pos] as u32;
        rc_pos += 1;
    }
    if code == 0xFFFF_FFFF {
        return Err(Error::corrupted("7z: bcj2 rc init"));
    }
    let mut range: u32 = 0xFFFF_FFFF;
    let mut probs = [1024u16; 258];
    let mut out: Vec<u8> = Vec::new();
    let mut main_pos = 0usize;
    let mut call_pos = 0usize;
    let mut jump_pos = 0usize;

    macro_rules! normalize {
        () => {
            if range < (1 << 24) {
                if rc_pos >= rc.len() {
                    return Err(Error::corrupted("7z: bcj2 rc truncated"));
                }
                range <<= 8;
                code = (code << 8) | rc[rc_pos] as u32;
                rc_pos += 1;
            }
        };
    }

    while main_pos < main.len() {
        let b = main[main_pos];
        let prev = out.last().copied().unwrap_or(0);
        let is_marker = (b & 0xFE) == 0xE8 || (prev == 0x0F && (b & 0xF0) == 0x80);
        out.push(b);
        main_pos += 1;
        if !is_marker {
            continue;
        }
        normalize!();
        let prob_idx = if b == 0xE8 {
            2 + prev as usize
        } else if b == 0xE9 {
            1
        } else {
            0
        };
        let prob = probs[prob_idx];
        let bound = (range >> 11) * prob as u32;
        if code < bound {
            range = bound;
            probs[prob_idx] = prob + ((2048 - prob) >> 5);
            continue;
        }
        range -= bound;
        code -= bound;
        probs[prob_idx] = prob - (prob >> 5);
        if b != 0xE8 && b != 0xE9 {
            return Err(Error::corrupted("7z: bcj2 escaped marker converted"));
        }

        let (stream, spos) = if b == 0xE8 {
            (call, &mut call_pos)
        } else {
            (jump, &mut jump_pos)
        };
        if *spos + 4 > stream.len() {
            return Err(Error::corrupted("7z: bcj2 address truncated"));
        }
        let addr = u32::from_be_bytes(stream[*spos..*spos + 4].try_into().unwrap());
        *spos += 4;
        let ip = out.len() as u32 + 4;
        let val = addr.wrapping_sub(ip);
        out.extend_from_slice(&val.to_le_bytes());
    }

    while range < (1 << 24) && rc_pos < rc.len() {
        range <<= 8;
        code = (code << 8) | rc[rc_pos] as u32;
        rc_pos += 1;
    }
    eprintln!(
        "bcj2 end: main_pos={main_pos}/{} call_pos={call_pos}/{} jump_pos={jump_pos}/{} rc_pos={rc_pos}/{} code={code:#010x} out={}",
        main.len(),
        call.len(),
        jump.len(),
        rc.len(),
        out.len()
    );
    if code != 0 {
        return Err(Error::corrupted("7z: bcj2 rc flush"));
    }
    if call_pos != call.len() || jump_pos != jump.len() {
        return Err(Error::corrupted("7z: bcj2 address streams not consumed"));
    }
    out.truncate(out_size as usize);
    Ok(out)
}

// 폴더 하나를 푼다.
fn decode_folder(
    folder: &SzFolder,
    packed: &[Vec<u8>],
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    // packed[i]는 folder.packed_streams[i]에 대응한다.
    let mut in_data: Vec<Option<Vec<u8>>> = vec![None; folder.total_in];
    for (slot, &in_idx) in folder.packed_streams.iter().enumerate() {
        if slot >= packed.len() {
            return Err(Error::corrupted("7z: missing packed stream"));
        }
        in_data[in_idx] = Some(packed[slot].clone());
    }
    let mut out_data: Vec<Option<Vec<u8>>> = vec![None; folder.total_out];
    let mut in_offset = 0usize;
    let mut out_offset = 0usize;
    let mut done = vec![false; folder.coders.len()];
    let mut remaining = folder.coders.len();
    while remaining > 0 {
        let mut progressed = false;
        let mut cur_in = 0usize;
        let mut cur_out = 0usize;
        for (ci, coder) in folder.coders.iter().enumerate() {
            let coder_in = cur_in;
            let coder_out = cur_out;
            cur_in += coder.num_in;
            cur_out += coder.num_out;
            if done[ci] {
                continue;
            }
            if coder.id == [0x03, 0x03, 0x01, 0x1B] {
                // BCJ2는 네 입력과 네 출력을 가지며 첫 출력만 의미가 있다.
                if coder.num_in != 4 || coder.num_out != 4 {
                    return Err(Error::corrupted("7z: bcj2 stream count"));
                }
                let inputs: Vec<&Vec<u8>> = (0..4)
                    .filter_map(|k| in_data.get(coder_in + k).and_then(|v| v.as_ref()))
                    .collect();
                if inputs.len() < 4 {
                    continue;
                }
                let out_size = folder.unpack_sizes.get(coder_out).copied().unwrap_or(0);
                let decoded = decode_bcj2(
                    inputs[0],
                    inputs[1],
                    inputs[2],
                    inputs[3],
                    out_size,
                )?;
                out_data[coder_out] = Some(decoded);
                for slot in coder_out + 1..coder_out + 4 {
                    out_data[slot] = Some(Vec::new());
                }
                done[ci] = true;
                remaining -= 1;
                progressed = true;
                continue;
            }
            if coder.num_in != 1 || coder.num_out != 1 {
                return Err(Error::unsupported_format("7z: multi-stream coder"));
            }
            let Some(input) = &in_data[coder_in] else {
                continue;
            };
            let out_size = folder.unpack_sizes.get(coder_out).copied().unwrap_or(0);
            let decoded = decode_coder(coder, input, out_size, password)?;
            out_data[coder_out] = Some(decoded);
            done[ci] = true;
            remaining -= 1;
            progressed = true;
            let _ = (in_offset, out_offset);
        }
        if !progressed {
            return Err(Error::corrupted("7z: coder chain does not progress"));
        }
        // 바인드 쌍을 따라 출력을 입력으로 옮긴다.
        for &(in_idx, out_idx) in &folder.bind_pairs {
            if in_data[in_idx].is_none() {
                if let Some(v) = &out_data[out_idx] {
                    in_data[in_idx] = Some(v.clone());
                }
            }
        }
    }
    let final_idx = folder.final_out();
    let result = out_data[final_idx]
        .clone()
        .ok_or_else(|| Error::corrupted("7z: missing folder output"))?;
    if let Some(crc) = folder.crc {
        if crate::util::crc32(&result) != crc {
            return Err(Error::corrupted("7z: folder crc mismatch"));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 아카이브를 전부 읽어 (이름, 내용, 메타 CRC) 목록으로 돌려준다.
    fn read_all(bytes: &[u8]) -> Vec<(String, Vec<u8>, u32)> {
        let mut reader = SevenZReader::new(Cursor::new(bytes)).unwrap();
        let mut out = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            out.push((meta.name.clone(), data, meta.crc32));
        }
        out
    }

    #[test]
    fn roundtrip() {
        let mut w = SevenZWriter::new(Cursor::new(Vec::new()));
        for (name, data) in [
            ("a.txt", &b"hello seven zip"[..]),
            ("b.bin", &[7u8; 5000][..]),
        ] {
            w.start_entry(&EntryMetadata::file(name)).unwrap();
            w.write(data).unwrap();
            w.finish_entry().unwrap();
        }
        w.start_entry(&EntryMetadata::directory("d/")).unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let bytes = w.inner.take().unwrap().into_inner();
        let mut r = SevenZReader::new(Cursor::new(bytes)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "a.txt");
        assert_eq!(r.read_to_end().unwrap(), b"hello seven zip");
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "b.bin");
        assert_eq!(r.read_to_end().unwrap().len(), 5000);
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.kind, crate::entry::EntryKind::Directory);
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn mtime_bitset_roundtrip() {
        // 일부 파일에만 시간이 있는 아카이브를 읽습니다.
        let mut w = SevenZWriter::new(Cursor::new(Vec::new()));
        let mut timed = EntryMetadata::file("timed.txt");
        timed.times.mtime = 1_700_000_000;
        w.start_entry(&timed).unwrap();
        w.write(b"timed").unwrap();
        w.finish_entry().unwrap();
        w.start_entry(&EntryMetadata::file("plain.txt")).unwrap();
        w.write(b"plain").unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let bytes = w.inner.take().unwrap().into_inner();
        let mut r = SevenZReader::new(Cursor::new(bytes)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "timed.txt");
        assert_eq!(m.times.mtime, 1_700_000_000);
        assert_eq!(r.read_to_end().unwrap(), b"timed");
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "plain.txt");
        assert_eq!(r.read_to_end().unwrap(), b"plain");
    }

    #[test]
    fn password_roundtrip() {
        // 비밀번호로 만든 아카이브를 같은 비밀번호로 읽습니다.
        let mut w = SevenZWriter::new(Cursor::new(Vec::new())).password("hunter2");
        w.start_entry(&EntryMetadata::file("secret.txt")).unwrap();
        w.write(b"secret seven zip payload").unwrap();
        w.finish_entry().unwrap();
        w.finish().unwrap();
        let bytes = w.inner.take().unwrap().into_inner();
        let mut r = SevenZReader::new_with_password(Cursor::new(bytes), Some(b"hunter2")).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "secret.txt");
        assert_eq!(r.read_to_end().unwrap(), b"secret seven zip payload");
    }

    #[test]
    fn reads_generated_fixtures() {
        // 참조 구현으로 만든 LZMA2와 LZMA 아카이브를 읽습니다.
        let text: Vec<u8> = b"hello seven zip world, hello hello hello. ".repeat(30);
        let pattern: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        for fixture in ["sevenz_lzma2.7z", "sevenz_lzma.7z"] {
            let bytes: &[u8] = if fixture == "sevenz_lzma2.7z" {
                include_bytes!("../../tests/fixtures/sevenz_lzma2.7z")
            } else {
                include_bytes!("../../tests/fixtures/sevenz_lzma.7z")
            };
            let entries = read_all(bytes);
            assert_eq!(entries.len(), 4, "{fixture}");
            let find = |suffix: &str| {
                entries
                    .iter()
                    .find(|(n, _, _)| n.ends_with(suffix))
                    .unwrap_or_else(|| panic!("{fixture}: missing {suffix}"))
            };
            assert_eq!(find("a.txt").1, text, "{fixture}");
            assert_eq!(find("b.bin").1, pattern, "{fixture}");
            assert!(find("empty.bin").1.is_empty(), "{fixture}");
        }
    }

    #[test]
    fn reads_rgx_fixtures() {
        // 코더별 실제 7z 파일을 읽어 예상 내용과 비교합니다.
        let cases: &[(&[u8], &str, &[u8])] = &[
            (
                include_bytes!("../../tests/fixtures/copy.7z"),
                "hello.txt",
                include_bytes!("../../tests/fixtures/copy.7z.hello.txt.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/bzip2.7z"),
                "b.txt",
                include_bytes!("../../tests/fixtures/bzip2.7z.b.txt.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/deflate.7z"),
                "d.txt",
                include_bytes!("../../tests/fixtures/deflate.7z.d.txt.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/delta_lzma2.7z"),
                "s.bin",
                include_bytes!("../../tests/fixtures/delta_lzma2.7z.s.bin.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/empty_file.7z"),
                "empty.txt",
                include_bytes!("../../tests/fixtures/empty_file.7z.empty.txt.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/lzma.7z"),
                "data.bin",
                include_bytes!("../../tests/fixtures/lzma.7z.data.bin.expected"),
            ),
            (
                include_bytes!("../../tests/fixtures/lzma2.7z"),
                "data.bin",
                include_bytes!("../../tests/fixtures/lzma2.7z.data.bin.expected"),
            ),
        ];
        for (bytes, suffix, expected) in cases {
            let entries = read_all(bytes);
            let found = entries
                .iter()
                .find(|(n, _, _)| n.ends_with(suffix))
                .unwrap_or_else(|| panic!("missing {suffix}"));
            assert_eq!(found.1, *expected, "{suffix}");
            if found.2 != 0 {
                assert_eq!(crate::util::crc32(&found.1), found.2, "{suffix} crc");
            }
        }
        let entries = read_all(include_bytes!("../../tests/fixtures/multifile.7z"));
        let find = |suffix: &str| {
            entries
                .iter()
                .find(|(n, _, _)| n.ends_with(suffix))
                .unwrap_or_else(|| panic!("missing {suffix}"))
        };
        assert_eq!(find("a.txt").1, *include_bytes!("../../tests/fixtures/multifile.7z.a.txt.expected"));
        assert_eq!(find("bb.txt").1, *include_bytes!("../../tests/fixtures/multifile.7z.b_bb.txt.expected"));
        assert_eq!(find("c.txt").1, *include_bytes!("../../tests/fixtures/multifile.7z.c.txt.expected"));
    }

    #[test]
    fn bcj_filters_decode_oracle_vectors() {
        // 참조 인코더(lzma-rust2 BCJ writer)로 만든 자료를 되돌린다.
        fn check(enc: &[u8], orig: &[u8], decode: fn(&mut [u8])) {
            let mut buf = enc.to_vec();
            decode(&mut buf);
            assert_eq!(buf, orig);
        }
        check(
            include_bytes!("../../tests/fixtures/bcj/ppc.enc"),
            include_bytes!("../../tests/fixtures/bcj/ppc.orig"),
            bcj_ppc_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/sparc.enc"),
            include_bytes!("../../tests/fixtures/bcj/sparc.orig"),
            bcj_sparc_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/arm.enc"),
            include_bytes!("../../tests/fixtures/bcj/arm.orig"),
            bcj_arm_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/armthumb.enc"),
            include_bytes!("../../tests/fixtures/bcj/armthumb.orig"),
            bcj_arm_thumb_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/arm64.enc"),
            include_bytes!("../../tests/fixtures/bcj/arm64.orig"),
            bcj_arm64_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/ia64.enc"),
            include_bytes!("../../tests/fixtures/bcj/ia64.orig"),
            bcj_ia64_decode,
        );
        check(
            include_bytes!("../../tests/fixtures/bcj/riscv.enc"),
            include_bytes!("../../tests/fixtures/bcj/riscv.orig"),
            bcj_riscv_decode,
        );
    }

    #[test]
    fn bcj2_decodes_oracle_streams() {
        let orig = include_bytes!("../../tests/fixtures/bcj/bcj2.orig");
        let decoded = decode_bcj2(
            include_bytes!("../../tests/fixtures/bcj/bcj2.stream0"),
            include_bytes!("../../tests/fixtures/bcj/bcj2.stream1"),
            include_bytes!("../../tests/fixtures/bcj/bcj2.stream2"),
            include_bytes!("../../tests/fixtures/bcj/bcj2.stream3"),
            orig.len() as u64,
        )
        .unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn reads_brotli_lz4_bcj_archives() {
        // 참조 인코더(sevenz-rust2)로 만든 Brotli/LZ4/BCJ 아카이브를 읽는다.
        let expected: Vec<u8> = (0..50_000u32)
            .map(|i| {
                let v = (i.wrapping_mul(2654435761) >> 24) as u8;
                if i % 97 == 0 { b'\n' } else { v }
            })
            .collect();
        let cases: &[&[u8]] = &[
            include_bytes!("../../tests/fixtures/bcj/brotli.7z"),
            include_bytes!("../../tests/fixtures/bcj/lz4.7z"),
            include_bytes!("../../tests/fixtures/bcj/bcjarm.7z"),
            include_bytes!("../../tests/fixtures/bcj/bcjppc.7z"),
        ];
        for bytes in cases {
            let entries = read_all(bytes);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, "data.bin");
            assert_eq!(entries[0].1, expected);
        }
    }

    #[test]
    fn reads_ppmd_fixture() {
        // 참조 인코더가 만든 PPMd 자료를 해독한다.
        let bytes = include_bytes!("../../tests/fixtures/lipsum_7z_ppmd.7z");
        let entries = read_all(bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "lorem_ipsum.txt");
        assert_eq!(
            entries[0].1,
            include_bytes!("../../tests/fixtures/lipsum_7z_ppmd.expected")
        );
    }

    #[test]
    fn writer_roundtrip_levels() {
        // 수준별로 쓴 아카이브를 다시 읽습니다.
        for level in [
            crate::codec::CompressionLevel::Store,
            crate::codec::CompressionLevel::Fast,
            crate::codec::CompressionLevel::Maximum,
        ] {
            let mut w = SevenZWriter::new(Cursor::new(Vec::new())).level(level);
            let text = b"seven zip own writer round trip ".repeat(50);
            w.start_entry(&EntryMetadata::file("x.txt")).unwrap();
            w.write(&text).unwrap();
            w.finish_entry().unwrap();
            w.start_entry(&EntryMetadata::directory("d/")).unwrap();
            w.finish_entry().unwrap();
            w.finish().unwrap();
            let bytes = w.inner.take().unwrap().into_inner();
            let entries = read_all(&bytes);
            assert_eq!(entries.len(), 2, "{level:?}");
            assert_eq!(entries[0].1, text, "{level:?}");
        }
    }
}

