//! Multi-core compression helpers.
//!
//! Most archive formats compress each entry as a single stream and cannot be
//! parallelised without breaking the format.  For large single files (and
//! for formats that explicitly support chunked streams) ziplib can split the
//! input into independent blocks and compress them on a small thread pool
//! built on `std::thread::scope`.
//!
//! The container written by [`compress_parallel`] is:
//!
//! ```text
//! magic "ZPB1" | u32 block_size | u32 block_count | count * u32 compressed_len | blocks...
//! ```
//!
//! [`decompress_parallel`] reverses it.  This container is ziplib-specific;
//! use a normal codec stream when interoperability matters.

use std::io::{Read, Write};

use crate::codec::{CompressionLevel, CompressionMethod};
use crate::error::{Error, Result};

const MAGIC: &[u8; 4] = b"ZPB1";

/// Compress `input` in parallel blocks using the given codec.
pub fn compress_parallel(
    method: CompressionMethod,
    input: &[u8],
    level: CompressionLevel,
    block_size: usize,
    threads: usize,
) -> Result<Vec<u8>> {
    let codec = crate::codec::codec_for(method)
        .ok_or_else(|| Error::UnsupportedCompression(method.name().to_string()))?;
    let block_size = block_size.max(64 * 1024);
    let chunks: Vec<&[u8]> = input.chunks(block_size).collect();
    let blocks: Vec<Result<Vec<u8>>> = run_owned(chunks, threads, |chunk: &[u8]| {
        let mut out = Vec::new();
        {
            let mut enc = codec.compress(Box::new(&mut out), level)?;
            enc.write_all(chunk)?;
            enc.flush()?;
        }
        Ok(out)
    });
    let mut header = Vec::with_capacity(12 + blocks.len() * 4);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&(block_size as u32).to_le_bytes());
    header.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    let mut body = Vec::new();
    for b in &blocks {
        let b = b.as_ref().map_err(|e| Error::other(e.to_string()))?;
        header.extend_from_slice(&(b.len() as u32).to_le_bytes());
        body.extend_from_slice(b);
    }
    header.extend_from_slice(&body);
    Ok(header)
}

/// Reverse [`compress_parallel`].
pub fn decompress_parallel(method: CompressionMethod, input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 12 || &input[..4] != MAGIC {
        return Err(Error::invalid_header("parallel: bad magic"));
    }
    // 블록 크기는 헤더 확인용으로만 읽고 복호화에는 길이 표를 사용합니다.
    let _block_size = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    let mut pos = 12;
    // 블록 수는 헤더가 선언한 값이라서 그대로 예약하지 않고 읽을 때마다 쌓습니다.
    let mut lens = Vec::new();
    for _ in 0..count {
        if pos + 4 > input.len() {
            return Err(Error::invalid_header("parallel: truncated table"));
        }
        lens.push(u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize);
        pos += 4;
    }
    let codec = crate::codec::codec_for(method)
        .ok_or_else(|| Error::UnsupportedCompression(method.name().to_string()))?;
    // 출력 용량도 헤더의 곱으로 예약하지 않고 실제 복호화한 만큼만 늘립니다.
    let mut out = Vec::new();
    for len in lens {
        if pos + len > input.len() {
            return Err(Error::invalid_header("parallel: truncated block"));
        }
        let mut dec = codec.decompress(Box::new(&input[pos..pos + len]))?;
        dec.read_to_end(&mut out)?;
        pos += len;
    }
    Ok(out)
}

/// Run `f` over `items` on scoped worker threads, preserving order.
///
/// Items are split into contiguous chunks (one per worker).  Compression
/// blocks are uniform in cost, so this simple partition is enough, and it
/// needs no external thread-pool crate.  A panicking worker propagates its
/// panic to the caller, matching the previous pool behaviour.
fn run_owned<T: Send, U: Send, F>(items: Vec<T>, threads: usize, f: F) -> Vec<U>
where
    F: Fn(T) -> U + Sync + Send,
{
    let workers = worker_count(threads).min(items.len().max(1));
    if workers <= 1 || items.len() <= 1 {
        return items.into_iter().map(f).collect();
    }
    let chunk_size = items.len().div_ceil(workers);
    let mut chunks: Vec<Vec<T>> = Vec::new();
    let mut iter = items.into_iter();
    loop {
        let chunk: Vec<T> = iter.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            break;
        }
        let done = chunk.len() < chunk_size;
        chunks.push(chunk);
        if done {
            break;
        }
    }
    let f_ref = &f;
    std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .into_iter()
                        .map(|item| f_ref(item))
                        .collect::<Vec<U>>()
                })
            })
            .collect();
        let mut out = Vec::with_capacity(handles.len() * chunk_size);
        for handle in handles {
            match handle.join() {
                Ok(part) => out.extend(part),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        out
    })
}

/// Number of worker threads that will be used by default.
pub fn worker_count(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        threads.max(1)
    }
}

/// Map a byte range in parallel, preserving order.
pub fn map_parallel<T: Send, U: Send, F>(items: Vec<T>, threads: usize, f: F) -> Vec<U>
where
    F: Fn(T) -> U + Sync + Send,
{
    run_owned(items, threads, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_roundtrip() {
        let data = b"parallel compression block test. ".repeat(50_000);
        for m in [
            CompressionMethod::Deflate,
            CompressionMethod::BZip2,
            CompressionMethod::Lz4,
        ] {
            let c = compress_parallel(m, &data, CompressionLevel::Fast, 128 * 1024, 2).unwrap();
            let d = decompress_parallel(m, &c).unwrap();
            assert_eq!(d, data, "method {m:?}");
        }
    }

    #[test]
    fn parallel_huge_count_is_truncated_error() {
        // 매직 뒤에 블록 크기와 거대한 블록 수를 담은 12바이트 헤더를 만듭니다.
        let mut bytes = b"ZPB1".to_vec();
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        // 길이 표가 없으므로 패닉이 아니라 잘린 헤더 오류가 나야 합니다.
        assert!(decompress_parallel(CompressionMethod::Store, &bytes).is_err());
    }
}
