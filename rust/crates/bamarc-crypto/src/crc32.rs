// ZIP 항목 무결성 검증에 쓰는 CRC32를 자체 계산하는 모듈

// CRC32는 다항수 0xEDB88320을 거꾸로 적용한 표 기반으로 계산한다.
// 바이트를 하나 넣을 때마다 현재 값의 아래 8비트와 입력 바이트를 XOR한 결과를 인덱스로 삼아 표를 조회하고,
// 조회값과 현재 값을 오른쪽으로 8비트 민 값을 XOR해 다음 상태로 만든다.

const POLYNOMIAL: u32 = 0xEDB8_8320;

// 미리 계산해 둔 256개 표 항목을 상수 시점에 만든다.
const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if value & 1 != 0 {
                value = POLYNOMIAL ^ (value >> 1);
            } else {
                value >>= 1;
            }
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
};

// 전체 데이터를 한 번에 계산해 최종 CRC32 값을 반환한다.
// 시작값과 종료값에 각각 0xFFFFFFFF를 XOR하는 규약을 지키므로 빈 입력은 0이 된다.
pub fn crc32(data: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

// 조각으로 나눠 넣을 수 있는 CRC32 계산기이다.
#[derive(Clone, Debug, Default)]
pub struct Hasher {
    // 아직 최종 XOR을 적용하지 않은 내부 상태이다.
    state: u32,
}

impl Hasher {
    // 빈 상태에서 시작하는 계산기를 만든다.
    pub fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    // 이미 계산한 CRC32 값에서 이어서 계산하는 계산기를 만든다.
    pub fn new_with_initial(initial: u32) -> Self {
        Self { state: initial ^ 0xFFFF_FFFF }
    }

    // 새 바이트 구간을 현재 상태에 누적한다.
    pub fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            let index = ((state ^ byte as u32) & 0xFF) as usize;
            state = TABLE[index] ^ (state >> 8);
        }
        self.state = state;
    }

    // 최종 XOR을 적용해 규약상의 CRC32 값을 반환한다.
    pub fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 빈 입력은 시작값과 종료값의 XOR이 상쇄되어 0이 된다.
    #[test]
    fn empty_is_zero() {
        assert_eq!(crc32(b""), 0);
    }

    // CRC32 규약의 대표 검사 벡터인 123456789 확인값이다.
    #[test]
    fn known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    // 조각으로 나눠 넣어도 한 번에 넣은 결과와 같아야 한다.
    #[test]
    fn chunked_matches_one_shot() {
        let mut hasher = Hasher::new();
        hasher.update(b"1234");
        hasher.update(b"56789");
        assert_eq!(hasher.finalize(), crc32(b"123456789"));
    }

    // 중간 결과를 초기값으로 넘겨 이어 계산해도 같은 결과가 된다.
    #[test]
    fn with_initial_continues() {
        let first = crc32(b"1234");
        let mut hasher = Hasher::new_with_initial(first);
        hasher.update(b"56789");
        assert_eq!(hasher.finalize(), crc32(b"123456789"));
    }
}
