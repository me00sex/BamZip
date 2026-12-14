//! ALZ 난독화 deflate(압축 방식 3) 해제 모듈

use std::io::Read;

use crate::error::{Error, Result};

/// 난독화 메타 순서를 만든다.
///
/// 동적 deflate 블록은 코드 길이 메타 길이를 순서 배열에 나열된 심볼 순으로
/// 읽는다. 방식 3은 표준 순서 대신 해제 크기를 16으로 나눈 나머지로 유도한
/// 순서를 쓴다. 교환 규칙과 18 모듈러 축소는 XADMaster의
/// `CalculateSillyTable` 동작을 그대로 따른다.
pub fn silly_meta_order(param: usize) -> [u8; 19] {
    let mut table = [0u8; 19];
    for (i, value) in table.iter_mut().enumerate() {
        *value = i as u8;
    }
    for i in 0..19 {
        let mut swap_index = (i % 6) * 3 + param;
        if swap_index > 18 {
            swap_index %= 18;
        }
        if swap_index != i {
            table.swap(i, swap_index);
        }
    }
    table
}

/// 난독화 deflate 흐름을 푼다. 순서는 해제 크기 % 16에서 유도한다.
pub fn decompress(data: &[u8], original_size: u64) -> Result<Vec<u8>> {
    let order = silly_meta_order((original_size % 16) as usize);
    let mut decoder = crate::codec::deflate::DeflateDecoder::new_with_meta_order(
        std::io::Cursor::new(data),
        order,
    );
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|_| Error::corrupted("alz: 난독화 deflate 해제 실패"))?;
    if out.len() as u64 != original_size {
        return Err(Error::corrupted("alz: 난독화 deflate 해제 크기가 다르다"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silly_order_matches_reference_values() {
        assert_eq!(
            silly_meta_order(0),
            [18, 3, 6, 13, 12, 15, 14, 9, 0, 11, 4, 5, 16, 7, 8, 17, 2, 1, 10]
        );
        assert_eq!(
            silly_meta_order(2),
            [2, 5, 18, 11, 14, 13, 8, 17, 10, 3, 4, 15, 6, 7, 16, 1, 0, 9, 12]
        );
        assert_eq!(
            silly_meta_order(15),
            [15, 18, 3, 14, 9, 12, 11, 1, 6, 16, 0, 5, 17, 7, 8, 13, 10, 2, 4]
        );
    }

    #[test]
    fn decompresses_obfuscated_stream() {
        // 리터럴 전용 동적 블록을 silly 순서(param 2)로 쓴 흐름이다.
        let raw: &[u8] = b"\x05\xe0\x21\x00\x00\x00\x00\x80\x04\x00\x00\x40\x00\x00\x00\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x50\x55\x04\x14\x45\x15\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xa4\x21\x22\x7a\x8a\x03\x67\x90\x71\xa1\x70\xe0\xd0\xe2\xa4\x0c\x66\x50\x18\x07\x35\x0f\xd2\x30\x18\xa4\xe3\x1c\x06\xee\x03\x02\x19";
        let out = decompress(raw, 50).unwrap();
        assert_eq!(out, b"obfuscated deflate payload for method three test!\n");
        assert!(decompress(raw, 49).is_err());
    }
}