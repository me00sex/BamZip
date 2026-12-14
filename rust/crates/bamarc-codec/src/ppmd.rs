// PPMd8(ZIP 방식 PPMd) 코덱을 자체 구현한 모듈

// PPMd8은 Dmitry Shkarin의 PPMd variant I rev.1이며 계산 규약은
// 7-Zip LZMA SDK의 공개 도메인 구현(Ppmd8.c, Ppmd8Dec.c, Ppmd8Enc.c)을 따른다.
// 아레나 할당자와 메모리 회계까지 같은 규약으로 구현해야
// 다른 구현이 만든 자료를 정확히 풀 수 있고 복원 시점도 일치한다.

use std::io::{Read, Write};

// 단위 크기이다. 모든 문맥과 상태는 12바이트 단위로 묶어 할당한다.
const UNIT_SIZE: u32 = 12;
// 상태 빈도의 상한이다.
const MAX_FREQ: u32 = 124;
// 빈도 색인 클래스의 개수이다.
const PPMD_NUM_INDEXES: usize = 38;
// PPMd8이 지원하는 최소 차수이다.
pub const PPMD8_MIN_ORDER: u32 = 2;
// PPMd8이 지원하는 최대 차수이다.
pub const PPMD8_MAX_ORDER: u32 = 16;
// PPMd8이 지원하는 최소 메모리 크기이다. 이보다 작으면 복원이 끝나지 않는다.
pub const PPMD8_MIN_MEM_SIZE: u32 = 2064;
// 이진 확률의 정수 비트 수이다.
const PPMD_INT_BITS: u32 = 7;
// 이진 확률 평균의 이동 비트 수이다.
const PPMD_PERIOD_BITS: u32 = 7;
// 이진 확률의 전체 스케일이다.
const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);
// 범위 인코더의 정규화 상한이다.
const K_TOP: u32 = 1 << 24;
// 범위 인코더의 정규화 하한이다.
const K_BOT: u32 = 1 << 15;
// 문맥이 다시 조정됐다는 표시이다.
const FLAG_RESCALED: u8 = 1 << 2;
// 이전 기호가 큰 값이었다는 표시이다.
const FLAG_PREV_HIGH: u8 = 1 << 4;
// 빈 상태 참조 자리인 빈 노드 표시이다.
const EMPTY_NODE: u32 = 0xFFFF_FFFF;
// 기호 0x40 이상이 섞여 있을 때의 표시를 만드는 도우미 상수이다.
const EXP_ESCAPE_TABLE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
// 이진 확률의 초기 탈출 빈도 표이다.
const INIT_BIN_ESC: [u16; 8] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051];

// 메모리 복원 방식이다.
#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
pub enum RestoreMethod {
    // 모델 전체를 처음부터 다시 시작한다.
    Restart = 0,
    // 오래된 문맥을 끊어 메모리 일부를 되살린다.
    CutOff = 1,
    // 지원하지 않는 방식이다.
    Unsupported = 2,
}

impl From<u32> for RestoreMethod {
    fn from(value: u32) -> Self {
        match value {
            0 => RestoreMethod::Restart,
            1 => RestoreMethod::CutOff,
            _ => RestoreMethod::Unsupported,
        }
    }
}

impl From<u16> for RestoreMethod {
    fn from(value: u16) -> Self {
        RestoreMethod::from(value as u32)
    }
}

impl From<u8> for RestoreMethod {
    fn from(value: u8) -> Self {
        RestoreMethod::from(value as u32)
    }
}

// 탈출 빈도를 추정하는 SEE 항목이다.
#[derive(Clone, Copy)]
struct SeeCtx {
    // 빈도 합이다.
    summ: u16,
    // 빈도가 변하는 속도이다. 작을수록 빠르게 변한다.
    shift: u8,
    // 속도가 다음으로 바뀌기까지의 횟수이다.
    count: u8,
}

impl SeeCtx {
    // 탈출 빈도를 한 번 갱신한다.
    fn update(&mut self) {
        // 이동량이 주기 비트보다 작을 때만 횟수를 줄인다.
        if self.shift < PPMD_PERIOD_BITS as u8 {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = (3u16 << self.shift) as u8;
                self.shift += 1;
            }
        }
    }
}

// SEE 항목을 가리키는 참조이다.
#[derive(Clone, Copy)]
enum SeeRef {
    // See 표의 원소이다.
    Main(usize, usize),
    // 차수 0 문맥용 더미 항목이다.
    Dummy,
}

// PPMd8 모델과 범위 코더 상태이다.
struct Ppmd8 {
    // 가장 낮은 차수의 현재 문맥 오프셋이다.
    min_ctx: u32,
    // 가장 높은 차수의 현재 문맥 오프셋이다.
    max_ctx: u32,
    // 방금 찾은 상태의 오프셋이다.
    found_state: u32,
    // 차수가 떨어진 횟수이다.
    order_fall: u32,
    // 탈출 빈도의 초기값이다.
    init_esc: u32,
    // 이전 기호가 성공했는지 여부이다.
    prev_success: u32,
    // 최대 차수이다.
    max_order: u32,
    // 복원 방식 숫자이다.
    restore_method: u32,
    // 연속 성공 길이이다.
    run_length: i32,
    // 연속 성공 길이의 초기값이다.
    init_rl: i32,
    // 아레나 전체 크기이다.
    size: u32,
    // 합치기 작업이 남은 횟수이다.
    glue_count: u32,
    // 정렬을 맞추기 위해 앞에 둔 여분이다.
    align_offset: u32,
    // 빈 단위가 쌓이는 아래쪽 끝 오프셋이다.
    lo_unit: u32,
    // 빈 단위가 쌓이는 위쪽 끝 오프셋이다.
    hi_unit: u32,
    // 과거 텍스트가 써지는 자리이다.
    text: u32,
    // 단위 할당에서 자유 블록이 시작하는 자리이다.
    units_start: u32,
    // 범위 인코더의 구간 크기이다.
    range: u32,
    // 범위 디코더가 읽은 코드이다.
    code: u32,
    // 범위 인코더의 아래쪽 끝이다.
    low: u32,
    // 상태 수에서 단위 수로 바꾸는 표이다.
    indx2_units: [u8; PPMD_NUM_INDEXES + 2],
    // 단위 수에서 색인으로 바꾸는 표이다.
    units2_indx: [u8; 128],
    // 크기별 자유 단위 목록의 머리 오프셋이다.
    free_list: [u32; PPMD_NUM_INDEXES],
    // 크기별 자유 단위 개수에 대한 도장이다.
    stamps: [u32; PPMD_NUM_INDEXES],
    // 상태 수를 이진 합 색인으로 바꾸는 표이다.
    ns2_bs_indx: [u8; 256],
    // 상태 수를 SEE 색인으로 바꾸는 표이다.
    ns2_indx: [u8; 260],
    // 확률에 따른 탈출 빈도 표이다.
    exp_escape: [u8; 16],
    // 차수 0 문맥용 더미 SEE이다.
    dummy_see: SeeCtx,
    //SEE 표이다.
    see: [[SeeCtx; 32]; 24],
    // 이진 문맥의 확률 합 표이다.
    bin_summ: [[u16; 64]; 25],
    // 아레나 바이트이다.
    mem: Vec<u8>,
}

impl Ppmd8 {
    // 표를 만들고 아레나를 확보한 모델을 만든다.
    fn new(mem_size: u32, order: u32, restore_method: RestoreMethod) -> std::io::Result<Self> {
        // 정렬 여분을 구한다.
        let align_offset = 4u32.wrapping_sub(mem_size) & 3;
        // 전체 할당 크기를 구한다.
        let total = align_offset as usize + mem_size as usize;
        let mut mem: Vec<u8> = Vec::new();
        // 할당에 실패하면 오류로 돌려준다.
        mem.try_reserve_exact(total)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::OutOfMemory, "ppmd8: allocation failed"))?;
        mem.resize(total, 0);
        let mut model = Self {
            min_ctx: 0,
            max_ctx: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: order,
            restore_method: restore_method as u32,
            run_length: 0,
            init_rl: 0,
            size: mem_size,
            glue_count: 0,
            align_offset,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            range: 0xFFFF_FFFF,
            code: 0,
            low: 0,
            indx2_units: [0; PPMD_NUM_INDEXES + 2],
            units2_indx: [0; 128],
            free_list: [0; PPMD_NUM_INDEXES],
            stamps: [0; PPMD_NUM_INDEXES],
            ns2_bs_indx: [0; 256],
            ns2_indx: [0; 260],
            exp_escape: [0; 16],
            dummy_see: SeeCtx { summ: 0, shift: PPMD_PERIOD_BITS as u8, count: 64 },
            see: [[SeeCtx { summ: 0, shift: 0, count: 0 }; 32]; 24],
            bin_summ: [[0; 64]; 25],
            mem,
        };
        model.construct_tables();
        model.restart_model();
        Ok(model)
    }

    // 단위 변환 표들을 만든다.
    fn construct_tables(&mut self) {
        // 단위 수와 색인을 서로 바꾸는 표를 만든다.
        let mut k = 0usize;
        for i in 0..PPMD_NUM_INDEXES {
            let mut step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            loop {
                self.units2_indx[k] = i as u8;
                k += 1;
                step -= 1;
                if step == 0 {
                    break;
                }
            }
            self.indx2_units[i] = k as u8;
        }
        // 상태 수에 따른 이진 색인을 만든다.
        self.ns2_bs_indx[0] = 0 << 1;
        self.ns2_bs_indx[1] = 1 << 1;
        for v in self.ns2_bs_indx.iter_mut().skip(2).take(9) {
            *v = 2 << 1;
        }
        for v in self.ns2_bs_indx.iter_mut().skip(11) {
            *v = 3 << 1;
        }
        // 상태 수에 따른 SEE 색인을 만든다.
        for i in 0..5 {
            self.ns2_indx[i] = i as u8;
        }
        let mut m = 5usize;
        let mut k = 1usize;
        for i in 5..260 {
            self.ns2_indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 4;
            }
        }
        // 탈출 빈도 표를 복사한다.
        self.exp_escape.copy_from_slice(&EXP_ESCAPE_TABLE);
    }

    // 오프셋에서 u16을 읽는다.
    fn u16_at(&self, off: u32) -> u16 {
        let o = off as usize;
        u16::from_le_bytes([self.mem[o], self.mem[o + 1]])
    }

    // 오프셋에서 u32를 읽는다.
    fn u32_at(&self, off: u32) -> u32 {
        let o = off as usize;
        u32::from_le_bytes([self.mem[o], self.mem[o + 1], self.mem[o + 2], self.mem[o + 3]])
    }

    // 오프셋에 u16을 쓴다.
    fn set_u16_at(&mut self, off: u32, v: u16) {
        let o = off as usize;
        self.mem[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }

    // 오프셋에 u32를 쓴다.
    fn set_u32_at(&mut self, off: u32, v: u32) {
        let o = off as usize;
        self.mem[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    // 문맥의 상태 수를 읽는다.
    fn ctx_num_stats(&self, c: u32) -> u8 {
        self.mem[c as usize]
    }

    // 문맥의 상태 수를 쓴다.
    fn set_ctx_num_stats(&mut self, c: u32, v: u8) {
        self.mem[c as usize] = v;
    }

    // 문맥의 표시를 읽는다.
    fn ctx_flags(&self, c: u32) -> u8 {
        self.mem[c as usize + 1]
    }

    // 문맥의 표시를 쓴다.
    fn set_ctx_flags(&mut self, c: u32, v: u8) {
        self.mem[c as usize + 1] = v;
    }

    // 문맥의 빈도 합을 읽는다.
    fn ctx_summ_freq(&self, c: u32) -> u16 {
        self.u16_at(c + 2)
    }

    // 문맥의 빈도 합을 쓴다.
    fn set_ctx_summ_freq(&mut self, c: u32, v: u16) {
        self.set_u16_at(c + 2, v);
    }

    // 문맥의 접미사 참조를 읽는다.
    fn ctx_suffix(&self, c: u32) -> u32 {
        self.u32_at(c + 8)
    }

    // 문맥의 접미사 참조를 쓴다.
    fn set_ctx_suffix(&mut self, c: u32, v: u32) {
        self.set_u32_at(c + 8, v);
    }

    // 문맥의 상태 배열 참조를 읽는다.
    fn ctx_stats(&self, c: u32) -> u32 {
        self.u32_at(c + 4)
    }

    // 문맥의 상태 배열 참조를 쓴다.
    fn set_ctx_stats(&mut self, c: u32, v: u32) {
        self.set_u32_at(c + 4, v);
    }

    // 상태의 기호를 읽는다.
    fn state_sym(&self, s: u32) -> u8 {
        self.mem[s as usize]
    }

    // 상태의 빈도를 읽는다.
    fn state_freq(&self, s: u32) -> u8 {
        self.mem[s as usize + 1]
    }

    // 상태의 빈도를 쓴다.
    fn set_state_freq(&mut self, s: u32, v: u8) {
        self.mem[s as usize + 1] = v;
    }

    // 상태의 후계자 참조를 읽는다.
    fn state_succ(&self, s: u32) -> u32 {
        self.u32_at(s + 2)
    }

    // 상태의 후계자 참조를 쓴다.
    fn set_state_succ(&mut self, s: u32, v: u32) {
        self.set_u32_at(s + 2, v);
    }

    // 상태 여섯 바이트를 복사한다.
    fn copy_state(&mut self, dst: u32, src: u32) {
        let mut tmp = [0u8; 6];
        tmp.copy_from_slice(&self.mem[src as usize..src as usize + 6]);
        self.mem[dst as usize..dst as usize + 6].copy_from_slice(&tmp);
    }

    // 상태 둘을 맞바꾼다.
    fn swap_states(&mut self, a: u32, b: u32) {
        if a == b {
            return;
        }
        let mut ta = [0u8; 6];
        let mut tb = [0u8; 6];
        ta.copy_from_slice(&self.mem[a as usize..a as usize + 6]);
        tb.copy_from_slice(&self.mem[b as usize..b as usize + 6]);
        self.mem[a as usize..a as usize + 6].copy_from_slice(&tb);
        self.mem[b as usize..b as usize + 6].copy_from_slice(&ta);
    }

    // 노드의 도장을 읽는다.
    fn node_stamp(&self, n: u32) -> u32 {
        self.u32_at(n)
    }

    // 노드의 도장을 쓴다.
    fn set_node_stamp(&mut self, n: u32, v: u32) {
        self.set_u32_at(n, v);
    }

    // 노드의 다음 참조를 읽는다.
    fn node_next(&self, n: u32) -> u32 {
        self.u32_at(n + 4)
    }

    // 노드의 다음 참조를 쓴다.
    fn set_node_next(&mut self, n: u32, v: u32) {
        self.set_u32_at(n + 4, v);
    }

    // 노드의 단위 수를 읽는다.
    fn node_nu(&self, n: u32) -> u32 {
        self.u32_at(n + 8)
    }

    // 노드의 단위 수를 쓴다.
    fn set_node_nu(&mut self, n: u32, v: u32) {
        self.set_u32_at(n + 8, v);
    }

    // 단위 수를 색인으로 바꾼다.
    fn units_to_indx(&self, nu: u32) -> u32 {
        self.units2_indx[(nu - 1) as usize] as u32
    }

    // 색인을 단위 수로 바꾼다.
    fn indx_to_units(&self, indx: u32) -> u32 {
        self.indx2_units[indx as usize] as u32
    }

    // 단위 여러 개를 복사한다.
    fn copy_units(&mut self, dst: u32, src: u32, nu: u32) {
        let bytes = (nu * UNIT_SIZE) as usize;
        let mut tmp = vec![0u8; bytes];
        tmp.copy_from_slice(&self.mem[src as usize..src as usize + bytes]);
        self.mem[dst as usize..dst as usize + bytes].copy_from_slice(&tmp);
    }

    // SEE 항목의 합을 읽는다.
    fn see_summ(&self, r: SeeRef) -> u16 {
        match r {
            SeeRef::Main(row, idx) => self.see[row][idx].summ,
            SeeRef::Dummy => self.dummy_see.summ,
        }
    }

    // SEE 항목의 합을 쓴다.
    fn set_see_summ(&mut self, r: SeeRef, v: u16) {
        match r {
            SeeRef::Main(row, idx) => self.see[row][idx].summ = v,
            SeeRef::Dummy => self.dummy_see.summ = v,
        }
    }

    // SEE 항목을 갱신한다.
    fn see_update(&mut self, r: SeeRef) {
        match r {
            SeeRef::Main(row, idx) => self.see[row][idx].update(),
            SeeRef::Dummy => self.dummy_see.update(),
        }
    }

    // 자유 노드를 목록에 넣는다.
    fn insert_node(&mut self, node: u32, indx: u32) {
        self.set_node_stamp(node, EMPTY_NODE);
        let next = self.free_list[indx as usize];
        self.set_node_next(node, next);
        let nu = self.indx_to_units(indx);
        self.set_node_nu(node, nu);
        self.free_list[indx as usize] = node;
        self.stamps[indx as usize] = self.stamps[indx as usize].wrapping_add(1);
    }

    // 자유 노드 하나를 꺼낸다.
    fn remove_node(&mut self, indx: u32) -> u32 {
        let node = self.free_list[indx as usize];
        let next = self.node_next(node);
        self.free_list[indx as usize] = next;
        self.stamps[indx as usize] = self.stamps[indx as usize].wrapping_sub(1);
        node
    }

    // 큰 블록 하나를 더 작은 블록과 나머지로 나눈다.
    fn split_block(&mut self, ptr: u32, old_indx: u32, new_indx: u32) {
        let nu = self.indx_to_units(old_indx) - self.indx_to_units(new_indx);
        let base = ptr + self.indx_to_units(new_indx) * UNIT_SIZE;
        let mut i = self.units_to_indx(nu);
        if self.indx_to_units(i) != nu {
            i -= 1;
            let k = self.indx_to_units(i);
            self.insert_node(base + k * UNIT_SIZE, nu - k - 1);
        }
        self.insert_node(base, i);
    }

    // 흩어진 자유 블록을 붙여 큰 블록으로 만든다.
    fn glue_free_blocks(&mut self) {
        self.glue_count = 1 << 13;
        self.stamps = [0; PPMD_NUM_INDEXES];
        // 아래쪽 끝의 경계 노드에 도장을 찍는다.
        if self.lo_unit != self.hi_unit {
            self.set_node_stamp(self.lo_unit, 0);
        }
        // 자유 목록을 한 줄로 이어 붙이며 인접 블록을 합친다.
        let mut head: u32 = 0;
        let mut prev_node: Option<u32> = None;
        for i in 0..PPMD_NUM_INDEXES {
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                let mut nu = self.node_nu(node);
                match prev_node {
                    None => head = next,
                    Some(pn) => self.set_node_next(pn, next),
                }
                next = self.node_next(node);
                if nu != 0 {
                    prev_node = Some(node);
                    loop {
                        let node2 = node + nu * UNIT_SIZE;
                        if self.node_stamp(node2) != EMPTY_NODE {
                            break;
                        }
                        nu += self.node_nu(node2);
                        self.set_node_nu(node2, 0);
                        self.set_node_nu(node, nu);
                    }
                }
            }
        }
        // 마지막 링크를 끊는다.
        match prev_node {
            None => head = 0,
            Some(pn) => self.set_node_next(pn, 0),
        }
        // 합쳐진 블록을 크기에 맞는 목록으로 되돌린다.
        let mut n = head;
        while n != 0 {
            let node = n;
            let mut nu = self.node_nu(node);
            n = self.node_next(node);
            if nu == 0 {
                continue;
            }
            let mut at = node;
            while nu > 128 {
                self.insert_node(at, (PPMD_NUM_INDEXES - 1) as u32);
                at += 128 * UNIT_SIZE;
                nu -= 128;
            }
            let mut i = self.units_to_indx(nu);
            if self.indx_to_units(i) != nu {
                i -= 1;
                let k = self.indx_to_units(i);
                self.insert_node(at + k * UNIT_SIZE, nu - k - 1);
            }
            self.insert_node(at, i);
        }
    }

    // 자유 목록과 윗부분에서 단위를 구하지 못하면 합치기를 시도한다.
    fn alloc_units_rare(&mut self, indx: u32) -> Option<u32> {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[indx as usize] != 0 {
                return Some(self.remove_node(indx));
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i as usize == PPMD_NUM_INDEXES {
                let num_bytes = self.indx_to_units(indx) * UNIT_SIZE;
                let us = self.units_start;
                self.glue_count = self.glue_count.wrapping_sub(1);
                return if us.wrapping_sub(self.text) > num_bytes {
                    self.units_start = us - num_bytes;
                    Some(self.units_start)
                } else {
                    None
                };
            }
            if self.free_list[i as usize] != 0 {
                let block = self.remove_node(i);
                self.split_block(block, i, indx);
                return Some(block);
            }
        }
    }

    // 단위를 할당한다.
    fn alloc_units(&mut self, indx: u32) -> Option<u32> {
        if self.free_list[indx as usize] != 0 {
            return Some(self.remove_node(indx));
        }
        let num_bytes = self.indx_to_units(indx) * UNIT_SIZE;
        let lo = self.lo_unit;
        if self.hi_unit.wrapping_sub(lo) >= num_bytes {
            self.lo_unit = lo + num_bytes;
            return Some(lo);
        }
        self.alloc_units_rare(indx)
    }

    // 할당된 단위를 줄인다.
    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.units_to_indx(old_nu);
        let i1 = self.units_to_indx(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1 as usize] != 0 {
            let ptr = self.remove_node(i1);
            self.copy_units(ptr, old_ptr, new_nu);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    // 단위를 반납한다.
    fn free_units(&mut self, ptr: u32, nu: u32) {
        let indx = self.units_to_indx(nu);
        self.insert_node(ptr, indx);
    }

    // 단위 하나를 특별하게 반납한다.
    fn special_free_unit(&mut self, ptr: u32) {
        if ptr != self.units_start {
            self.insert_node(ptr, 0);
        } else {
            self.units_start += UNIT_SIZE;
        }
    }

    // 텍스트 영역을 넓힌다.
    fn expand_text_area(&mut self) {
        let mut count = [0u32; PPMD_NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.set_node_stamp(self.lo_unit, 0);
        }
        let mut node = self.units_start;
        while self.node_stamp(node) == EMPTY_NODE {
            let nu = self.node_nu(node);
            self.set_node_stamp(node, 0);
            let indx = self.units_to_indx(nu);
            count[indx as usize] += 1;
            node += nu * UNIT_SIZE;
        }
        self.units_start = node;
        for i in 0..PPMD_NUM_INDEXES {
            let mut cnt = count[i];
            if cnt == 0 {
                continue;
            }
            self.stamps[i] = self.stamps[i].wrapping_sub(cnt);
            let mut prev_node: Option<u32> = None;
            let mut n = self.free_list[i];
            loop {
                let cur = n;
                n = self.node_next(cur);
                if self.node_stamp(cur) != 0 {
                    prev_node = Some(cur);
                    continue;
                }
                match prev_node {
                    None => self.free_list[i] = n,
                    Some(pn) => self.set_node_next(pn, n),
                }
                cnt -= 1;
                if cnt == 0 {
                    break;
                }
            }
        }
    }

    // 텍스트 시작 자리를 정한다.
    fn reset_text(&mut self, offs: u32) {
        self.text = self.align_offset + offs;
    }

    // 모델을 처음 상태로 되돌린다.
    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.stamps = [0; PPMD_NUM_INDEXES];
        self.reset_text(0);
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - (self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE);
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.run_length = -(self.max_order.min(12) as i32) - 1;
        self.init_rl = self.run_length;
        self.prev_success = 0;
        self.hi_unit -= UNIT_SIZE;
        let mc = self.hi_unit;
        let s0 = self.lo_unit;
        self.lo_unit += 256 / 2 * UNIT_SIZE;
        self.max_ctx = mc;
        self.min_ctx = mc;
        self.found_state = s0;
        self.set_ctx_flags(mc, 0);
        self.set_ctx_num_stats(mc, 255);
        self.set_ctx_summ_freq(mc, 257);
        self.set_ctx_stats(mc, s0);
        self.set_ctx_suffix(mc, 0);
        for i in 0..256u32 {
            let s = s0 + i * 6;
            self.mem[s as usize] = i as u8;
            self.mem[s as usize + 1] = 1;
            self.set_state_succ(s, 0);
        }
        // 이진 확률 표를 초기화한다.
        let mut i = 0usize;
        for m in 0..25usize {
            while self.ns2_indx[i] as usize == m {
                i += 1;
            }
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - INIT_BIN_ESC[k] as u32 / (i as u32 + 1)) as u16;
                let mut r = 0usize;
                while r < 64 {
                    self.bin_summ[m][k + r] = val;
                    r += 8;
                }
            }
        }
        // SEE 표를 초기화한다.
        let mut i = 0usize;
        for m in 0..24usize {
            while self.ns2_indx[i + 3] as usize == m + 3 {
                i += 1;
            }
            let summ = ((2 * i + 5) << (PPMD_PERIOD_BITS - 4)) as u16;
            for item in self.see[m].iter_mut() {
                item.summ = summ;
                item.shift = (PPMD_PERIOD_BITS - 4) as u8;
                item.count = 7;
            }
        }
        self.dummy_see.summ = 0;
        self.dummy_see.shift = PPMD_PERIOD_BITS as u8;
        self.dummy_see.count = 64;
    }

    // 기호가 0x40 이상인지 표시로 바꾼다.
    fn hi_bits_flag3(sym: u8) -> u8 {
        // (sym + 0xC0)을 5비트 밀어 8인 자리와 AND한 값과 같다.
        if sym >= 0x40 { 8 } else { 0 }
    }

    // 기호가 0x40 이상인지 다른 표시로 바꾼다.
    fn hi_bits_flag4(sym: u8) -> u8 {
        // (sym + 0xC0)을 4비트 밀어 16인 자리와 AND한 값과 같다.
        if sym >= 0x40 { 16 } else { 0 }
    }

    // 상태가 줄어든 문맥의 빈도를 다시 맞춘다.
    fn refresh(&mut self, ctx: u32, old_nu: u32, scale_in: u32) {
        let mut scale = scale_in;
        let n = self.ctx_num_stats(ctx) as u32;
        let new_nu = (n + 2) >> 1;
        let shrunk = self.shrink_units(self.ctx_stats(ctx), old_nu, new_nu);
        self.set_ctx_stats(ctx, shrunk);
        if (self.ctx_summ_freq(ctx) as u32) >= (1 << 15) {
            scale |= 1;
        }
        let mut s = shrunk;
        let mut flags: u32 = (self.state_sym(s) as u32) + 0xC0;
        let mut esc_freq = self.ctx_summ_freq(ctx) as u32 - self.state_freq(s) as u32;
        let freq0 = ((self.state_freq(s) as u32 + scale) >> scale) as u8;
        let mut sum_freq = freq0 as u32;
        self.set_state_freq(s, freq0);
        // C의 do-while과 같게 NumStats개의 상태를 처리한다.
        let mut i = n;
        loop {
            s += 6;
            let f = self.state_freq(s) as u32;
            esc_freq -= f;
            let nf = ((f + scale) >> scale) as u8;
            sum_freq += nf as u32;
            self.set_state_freq(s, nf);
            flags |= (self.state_sym(s) as u32) + 0xC0;
            i -= 1;
            if i == 0 {
                break;
            }
        }
        self.set_ctx_summ_freq(ctx, (sum_freq + ((esc_freq + scale) >> scale)) as u16);
        let hi3 = ((flags >> (8 - 3)) & (1 << 3)) as u8;
        let keep = self.ctx_flags(ctx)
            & (FLAG_PREV_HIGH.wrapping_add(FLAG_RESCALED.wrapping_mul(scale as u8)));
        self.set_ctx_flags(ctx, keep.wrapping_add(hi3));
    }

    // 문맥을 잘라낸다. 반환값은 후계자 참조이며 0이면 사라진 것이다.
    fn cut_off(&mut self, ctx: u32, order: u32) -> u32 {
        let mut ns: i32 = self.ctx_num_stats(ctx) as i32;
        if ns == 0 {
            let s = ctx + 2;
            let mut successor = self.state_succ(s);
            if successor >= self.units_start {
                if order < self.max_order {
                    successor = self.cut_off(successor, order + 1);
                } else {
                    successor = 0;
                }
                self.set_state_succ(s, successor);
                if successor != 0 || order <= 9 {
                    return ctx;
                }
            }
            self.special_free_unit(ctx);
            return 0;
        }
        let nu = ((ns as u32) + 2) >> 1;
        let mut stats = self.ctx_stats(ctx);
        {
            let indx = self.units_to_indx(nu);
            if stats.wrapping_sub(self.units_start) <= (1 << 14)
                && self.ctx_stats(ctx) <= self.free_list[indx as usize]
            {
                let ptr = self.remove_node(indx);
                self.set_ctx_stats(ctx, ptr);
                self.copy_units(ptr, stats, nu);
                if stats != self.units_start {
                    self.insert_node(stats, indx);
                } else {
                    let add = self.indx_to_units(indx) * UNIT_SIZE;
                    self.units_start += add;
                }
                stats = ptr;
            }
        }
        let mut s = stats + (ns as u32) * 6;
        loop {
            let successor = self.state_succ(s);
            if successor < self.units_start {
                let s2 = stats + (ns as u32) * 6;
                ns -= 1;
                if order != 0 {
                    if s != s2 {
                        self.copy_state(s, s2);
                    }
                } else {
                    self.swap_states(s, s2);
                    self.set_state_succ(s2, 0);
                }
            } else if order < self.max_order {
                let next = self.cut_off(successor, order + 1);
                self.set_state_succ(s, next);
            } else {
                self.set_state_succ(s, 0);
            }
            if s == stats {
                break;
            }
            s -= 6;
        }
        if ns != self.ctx_num_stats(ctx) as i32 && order != 0 {
            if ns < 0 {
                self.free_units(stats, nu);
                self.special_free_unit(ctx);
                return 0;
            }
            self.set_ctx_num_stats(ctx, ns as u8);
            if ns == 0 {
                let sym = self.state_sym(stats);
                let flags = (self.ctx_flags(ctx) & FLAG_PREV_HIGH).wrapping_add(Self::hi_bits_flag3(sym));
                self.set_ctx_flags(ctx, flags);
                self.mem[ctx as usize + 2] = sym;
                self.mem[ctx as usize + 3] = (((self.state_freq(stats) as u32) + 11) >> 3) as u8;
                let succ0 = self.u16_at(stats + 2);
                let succ1 = self.u16_at(stats + 4);
                self.set_u16_at(ctx + 4, succ0);
                self.set_u16_at(ctx + 6, succ1);
                self.free_units(stats, nu);
            } else {
                let scale = (self.ctx_summ_freq(ctx) as u32 > 16 * (ns as u32)) as u32;
                self.refresh(ctx, nu, scale);
            }
        }
        ctx
    }

    // 사용 중인 메모리 양을 구한다.
    fn get_used_memory(&self) -> u32 {
        let mut v: u32 = 0;
        for i in 0..PPMD_NUM_INDEXES {
            v = v.wrapping_add(self.stamps[i].wrapping_mul(self.indx_to_units(i as u32)));
        }
        self.size
            .wrapping_sub(self.hi_unit.wrapping_sub(self.lo_unit))
            .wrapping_sub(self.units_start.wrapping_sub(self.text))
            .wrapping_sub(v.wrapping_mul(UNIT_SIZE))
    }

    // 모델을 복원한다.
    fn restore_model(&mut self, ctx_error: u32) {
        self.reset_text(0);
        let mut c = self.max_ctx;
        while c != ctx_error {
            let dec = self.ctx_num_stats(c).wrapping_sub(1);
            self.set_ctx_num_stats(c, dec);
            if dec == 0 {
                let s = self.ctx_stats(c);
                let flags = (self.ctx_flags(c) & FLAG_PREV_HIGH)
                    .wrapping_add(Self::hi_bits_flag3(self.state_sym(s)));
                self.set_ctx_flags(c, flags);
                let sym = self.state_sym(s);
                let freq = (((self.state_freq(s) as u32) + 11) >> 3) as u8;
                let succ0 = self.u16_at(s + 2);
                let succ1 = self.u16_at(s + 4);
                self.mem[c as usize + 2] = sym;
                self.mem[c as usize + 3] = freq;
                self.set_u16_at(c + 4, succ0);
                self.set_u16_at(c + 6, succ1);
                self.special_free_unit(s);
            } else {
                let old_nu = ((dec as u32) + 3) >> 1;
                self.refresh(c, old_nu, 0);
            }
            c = self.ctx_suffix(c);
        }
        while c != self.min_ctx {
            if self.ctx_num_stats(c) == 0 {
                let f = self.mem[c as usize + 3];
                self.mem[c as usize + 3] = (((f as u32) + 1) >> 1) as u8;
            } else {
                let sum = self.ctx_summ_freq(c).wrapping_add(4);
                self.set_ctx_summ_freq(c, sum);
                if (sum as u32) > 128 + 4 * (self.ctx_num_stats(c) as u32) {
                    let old_nu = ((self.ctx_num_stats(c) as u32) + 2) >> 1;
                    self.refresh(c, old_nu, 1);
                }
            }
            c = self.ctx_suffix(c);
        }
        if self.restore_method == 0 || self.get_used_memory() < (self.size >> 1) {
            self.restart_model();
        } else {
            while self.ctx_suffix(self.max_ctx) != 0 {
                self.max_ctx = self.ctx_suffix(self.max_ctx);
            }
            loop {
                self.cut_off(self.max_ctx, 0);
                self.expand_text_area();
                if self.get_used_memory() <= 3 * (self.size >> 2) {
                    break;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
        self.min_ctx = self.max_ctx;
    }

    // 후계자 문맥들을 만든다.
    fn create_successors(&mut self, skip: bool, mut s1: Option<u32>, mut c: u32) -> Option<u32> {
        let mut up_branch = self.state_succ(self.found_state);
        let mut ps: Vec<u32> = Vec::new();
        if !skip {
            ps.push(self.found_state);
        }
        while self.ctx_suffix(c) != 0 {
            c = self.ctx_suffix(c);
            let s: u32;
            if let Some(s1v) = s1.take() {
                s = s1v;
            } else if self.ctx_num_stats(c) != 0 {
                let sym = self.state_sym(self.found_state);
                let mut st = self.ctx_stats(c);
                while self.state_sym(st) != sym {
                    st += 6;
                }
                if (self.state_freq(st) as u32) < MAX_FREQ - 9 {
                    let nf = self.state_freq(st).wrapping_add(1);
                    self.set_state_freq(st, nf);
                    let sum = self.ctx_summ_freq(c).wrapping_add(1);
                    self.set_ctx_summ_freq(c, sum);
                }
                s = st;
            } else {
                let s_one = c + 2;
                let temp = (self.ctx_num_stats(self.ctx_suffix(c)) == 0) as u32;
                let f = self.state_freq(s_one);
                let add = temp & ((f < 24) as u32);
                self.set_state_freq(s_one, f.wrapping_add(add as u8));
                s = s_one;
            }
            let successor = self.state_succ(s);
            if successor != up_branch {
                c = successor;
                if ps.is_empty() {
                    return Some(c);
                }
                break;
            }
            ps.push(s);
        }
        let new_sym = self.mem[up_branch as usize];
        up_branch += 1;
        let flags = Self::hi_bits_flag4(self.state_sym(self.found_state))
            .wrapping_add(Self::hi_bits_flag3(new_sym));
        let new_freq: u8 = if self.ctx_num_stats(c) == 0 {
            self.mem[c as usize + 3]
        } else {
            let mut st = self.ctx_stats(c);
            while self.state_sym(st) != new_sym {
                st += 6;
            }
            let cf = self.state_freq(st) as u32 - 1;
            let s0 = self.ctx_summ_freq(c) as u32 - self.ctx_num_stats(c) as u32 - cf;
            let extra = if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                (cf + 2 * s0 - 3) / s0
            };
            (1 + extra) as u8
        };
        loop {
            let c1: u32;
            if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                c1 = self.hi_unit;
            } else if self.free_list[0] != 0 {
                c1 = self.remove_node(0);
            } else {
                match self.alloc_units_rare(0) {
                    Some(v) => c1 = v,
                    None => return None,
                }
            }
            self.set_ctx_flags(c1, flags);
            self.set_ctx_num_stats(c1, 0);
            self.mem[c1 as usize + 2] = new_sym;
            self.mem[c1 as usize + 3] = new_freq;
            self.set_state_succ(c1 + 2, up_branch);
            self.set_ctx_suffix(c1, c);
            let last = ps.pop().unwrap();
            self.set_state_succ(last, c1);
            c = c1;
            if ps.is_empty() {
                break;
            }
        }
        Some(c)
    }

    // 차수를 낮춰 후계자를 찾는다.
    fn reduce_order(&mut self, mut s1: Option<u32>, mut c: u32) -> Option<u32> {
        let c1 = c;
        let up_branch = self.text;
        self.set_state_succ(self.found_state, up_branch);
        self.order_fall = self.order_fall.wrapping_add(1);
        let mut s: u32 = 0;
        loop {
            if let Some(s1v) = s1.take() {
                c = self.ctx_suffix(c);
                s = s1v;
            } else {
                if self.ctx_suffix(c) == 0 {
                    return Some(c);
                }
                c = self.ctx_suffix(c);
                if self.ctx_num_stats(c) != 0 {
                    let sym = self.state_sym(self.found_state);
                    let mut st = self.ctx_stats(c);
                    if self.state_sym(st) != sym {
                        loop {
                            st += 6;
                            if self.state_sym(st) == sym {
                                break;
                            }
                        }
                    }
                    if (self.state_freq(st) as u32) < MAX_FREQ - 9 {
                        let nf = self.state_freq(st).wrapping_add(2);
                        self.set_state_freq(st, nf);
                        let sum = self.ctx_summ_freq(c).wrapping_add(2);
                        self.set_ctx_summ_freq(c, sum);
                    }
                    s = st;
                } else {
                    let s_one = c + 2;
                    let f = self.state_freq(s_one);
                    self.set_state_freq(s_one, f.wrapping_add((f < 32) as u8));
                    s = s_one;
                }
            }
            if self.state_succ(s) != 0 {
                break;
            }
            self.set_state_succ(s, up_branch);
            self.order_fall = self.order_fall.wrapping_add(1);
        }
        if self.state_succ(s) <= up_branch {
            let s2_saved = self.found_state;
            self.found_state = s;
            let successor = self.create_successors(false, None, c);
            match successor {
                None => self.set_state_succ(s, 0),
                Some(v) => self.set_state_succ(s, v),
            }
            self.found_state = s2_saved;
        }
        let successor = self.state_succ(s);
        if self.order_fall == 1 && c1 == self.max_ctx {
            self.set_state_succ(self.found_state, successor);
            self.text -= 1;
        }
        if successor == 0 {
            return None;
        }
        Some(successor)
    }

    // 새 기호를 모델에 반영한다.
    fn update_model(&mut self) {
        let min_successor0 = self.state_succ(self.found_state);
        let f_freq = self.state_freq(self.found_state) as u32;
        let f_symbol = self.state_sym(self.found_state);
        let mut s_found: Option<u32> = None;
        if (self.state_freq(self.found_state) as u32) < MAX_FREQ / 4
            && self.ctx_suffix(self.min_ctx) != 0
        {
            let c = self.ctx_suffix(self.min_ctx);
            if self.ctx_num_stats(c) == 0 {
                let s_one = c + 2;
                if self.state_freq(s_one) < 32 {
                    let nf = self.state_freq(s_one).wrapping_add(1);
                    self.set_state_freq(s_one, nf);
                }
                s_found = Some(s_one);
            } else {
                let sym = f_symbol;
                let mut st = self.ctx_stats(c);
                if self.state_sym(st) != sym {
                    loop {
                        st += 6;
                        if self.state_sym(st) == sym {
                            break;
                        }
                    }
                    if self.state_freq(st) >= self.state_freq(st - 6) {
                        self.swap_states(st, st - 6);
                        st -= 6;
                    }
                }
                if (self.state_freq(st) as u32) < MAX_FREQ - 9 {
                    let nf = self.state_freq(st).wrapping_add(2);
                    self.set_state_freq(st, nf);
                    let sum = self.ctx_summ_freq(c).wrapping_add(2);
                    self.set_ctx_summ_freq(c, sum);
                }
                s_found = Some(st);
            }
        }
        let c_max = self.max_ctx;
        if self.order_fall == 0 && min_successor0 != 0 {
            match self.create_successors(true, s_found, self.min_ctx) {
                None => {
                    self.set_state_succ(self.found_state, 0);
                    self.restore_model(c_max);
                }
                Some(cs) => {
                    self.set_state_succ(self.found_state, cs);
                    self.min_ctx = cs;
                    self.max_ctx = cs;
                }
            }
            return;
        }
        // 과거 텍스트에 기호를 적는다.
        let text_at = self.text;
        self.mem[text_at as usize] = f_symbol;
        self.text += 1;
        if self.text >= self.units_start {
            self.restore_model(c_max);
            return;
        }
        let mut max_successor = self.text;
        let mut min_successor = min_successor0;
        if min_successor == 0 {
            match self.reduce_order(s_found, self.min_ctx) {
                None => {
                    self.restore_model(c_max);
                    return;
                }
                Some(cs) => min_successor = cs,
            }
        } else if min_successor < self.units_start {
            match self.create_successors(false, s_found, self.min_ctx) {
                None => {
                    self.restore_model(c_max);
                    return;
                }
                Some(cs) => min_successor = cs,
            }
        }
        self.order_fall = self.order_fall.wrapping_sub(1);
        if self.order_fall == 0 {
            max_successor = min_successor;
            if self.max_ctx != self.min_ctx {
                self.text -= 1;
            }
        }
        let flag = Self::hi_bits_flag3(f_symbol);
        let ns_min = self.ctx_num_stats(self.min_ctx) as u32;
        let s0 = self.ctx_summ_freq(self.min_ctx) as u32 - ns_min - f_freq;
        let mut c = c_max;
        while c != self.min_ctx {
            let ns1 = self.ctx_num_stats(c) as u32;
            let sum: u32;
            if ns1 != 0 {
                if ns1 & 1 != 0 {
                    let old_nu = (ns1 + 1) >> 1;
                    let i = self.units_to_indx(old_nu);
                    if i != self.units_to_indx(old_nu + 1) {
                        match self.alloc_units(i + 1) {
                            None => {
                                self.restore_model(c);
                                return;
                            }
                            Some(ptr) => {
                                let old_ptr = self.ctx_stats(c);
                                self.copy_units(ptr, old_ptr, old_nu);
                                self.insert_node(old_ptr, i);
                                self.set_ctx_stats(c, ptr);
                            }
                        }
                    }
                }
                let mut sm = self.ctx_summ_freq(c) as u32;
                sm += (3 * ns1 + 1 < ns_min) as u32;
                sum = sm;
            } else {
                let s_new = match self.alloc_units(0) {
                    None => {
                        self.restore_model(c);
                        return;
                    }
                    Some(v) => v,
                };
                let freq = self.mem[c as usize + 3] as u32;
                self.mem[s_new as usize] = self.mem[c as usize + 2];
                let succ0 = self.u16_at(c + 4);
                let succ1 = self.u16_at(c + 6);
                self.set_u16_at(s_new + 2, succ0);
                self.set_u16_at(s_new + 4, succ1);
                self.set_ctx_stats(c, s_new);
                let nf = if freq < MAX_FREQ / 4 - 1 {
                    freq << 1
                } else {
                    MAX_FREQ - 4
                };
                self.set_state_freq(s_new, nf as u8);
                sum = nf + self.init_esc + (ns_min > 2) as u32;
            }
            let s = self.ctx_stats(c) + (ns1 + 1) * 6;
            let mut cf = 2 * (sum + 6) * f_freq;
            let sf = s0 + sum;
            self.mem[s as usize] = f_symbol;
            self.set_ctx_num_stats(c, (ns1 + 1) as u8);
            self.set_state_succ(s, max_successor);
            let fl = self.ctx_flags(c) | flag;
            self.set_ctx_flags(c, fl);
            let new_freq: u32;
            let mut new_sum = sum;
            if cf < 6 * sf {
                new_freq = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                new_sum += 4;
            } else {
                new_freq = 4 + (cf > 9 * sf) as u32 + (cf > 12 * sf) as u32 + (cf > 15 * sf) as u32;
                new_sum += new_freq;
            }
            self.set_ctx_summ_freq(c, new_sum as u16);
            self.set_state_freq(s, new_freq as u8);
            c = self.ctx_suffix(c);
        }
        self.max_ctx = min_successor;
        self.min_ctx = min_successor;
    }

    // 빈도를 절반으로 줄여 다시 정렬한다.
    fn rescale(&mut self) {
        let stats = self.ctx_stats(self.min_ctx);
        let mut s = self.found_state;
        if s != stats {
            // 찾은 상태를 맨 앞으로 밀어 넣는다.
            let mut tmp = [0u8; 6];
            tmp.copy_from_slice(&self.mem[s as usize..s as usize + 6]);
            loop {
                self.copy_state(s, s - 6);
                s -= 6;
                if s == stats {
                    break;
                }
            }
            self.mem[stats as usize..stats as usize + 6].copy_from_slice(&tmp);
            s = stats;
        }
        let mut sum_freq = self.state_freq(s) as u32;
        let mut esc_freq = self.ctx_summ_freq(self.min_ctx) as i32 - sum_freq as i32;
        let adder: u32 = (self.order_fall != 0) as u32;
        sum_freq = (sum_freq + 4 + adder) >> 1;
        let mut i = self.ctx_num_stats(self.min_ctx) as u32;
        self.set_state_freq(s, sum_freq as u8);
        // C의 do-while과 같게 NumStats개의 상태를 처리한다.
        loop {
            s += 6;
            let f = self.state_freq(s) as u32;
            esc_freq -= f as i32;
            let nf = (f + adder) >> 1;
            sum_freq += nf;
            self.set_state_freq(s, nf as u8);
            if nf > (self.state_freq(s - 6) as u32) {
                let mut tmp = [0u8; 6];
                tmp.copy_from_slice(&self.mem[s as usize..s as usize + 6]);
                let mut s1 = s;
                loop {
                    self.copy_state(s1, s1 - 6);
                    s1 -= 6;
                    if s1 == stats || nf <= (self.state_freq(s1 - 6) as u32) {
                        break;
                    }
                }
                self.mem[s1 as usize..s1 as usize + 6].copy_from_slice(&tmp);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }
        // 잔여 0 빈도 상태를 센다.
        if self.state_freq(s) == 0 {
            let mut cnt = 0u32;
            loop {
                cnt += 1;
                s -= 6;
                if self.state_freq(s) != 0 {
                    break;
                }
            }
            esc_freq += cnt as i32;
            let mc = self.min_ctx;
            let num_stats = self.ctx_num_stats(mc) as u32;
            let num_new = num_stats - cnt;
            self.set_ctx_num_stats(mc, num_new as u8);
            let n0 = (num_stats + 2) >> 1;
            if num_new == 0 {
                let mut freq = (2 * self.state_freq(stats) as u32 + esc_freq as u32 - 1)
                    / (esc_freq as u32);
                if freq > MAX_FREQ / 3 {
                    freq = MAX_FREQ / 3;
                }
                let flags = (self.ctx_flags(mc) & FLAG_PREV_HIGH)
                    .wrapping_add(Self::hi_bits_flag3(self.state_sym(stats)));
                self.set_ctx_flags(mc, flags);
                let one = mc + 2;
                self.copy_state(one, stats);
                self.set_state_freq(one, freq as u8);
                self.found_state = one;
                self.insert_node(stats, self.units_to_indx(n0));
                return;
            }
            let n1 = (num_new + 2) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.set_ctx_stats(mc, shrunk);
            }
        }
        let mc = self.min_ctx;
        let total = sum_freq + (esc_freq as u32) - ((esc_freq as u32) >> 1);
        self.set_ctx_summ_freq(mc, total as u16);
        let fl = self.ctx_flags(mc) | FLAG_RESCALED;
        self.set_ctx_flags(mc, fl);
        self.found_state = self.ctx_stats(mc);
    }

    // 탈출 빈도를 구한다.
    fn make_esc_freq(&mut self, num_masked: u32) -> (SeeRef, u32) {
        let mc = self.min_ctx;
        let num_stats = self.ctx_num_stats(mc) as u32;
        if num_stats != 0xFF {
            let row = self.ns2_indx[(num_stats + 2) as usize] as usize - 3;
            let idx = (self.ctx_summ_freq(mc) as u32 > 11 * (num_stats + 1)) as usize
                + 2 * (2 * num_stats
                    < self.ctx_num_stats(self.ctx_suffix(mc)) as u32 + num_masked) as usize
                + self.ctx_flags(mc) as usize;
            let see_ref = SeeRef::Main(row, idx);
            let summ = self.see_summ(see_ref) as u32;
            let r = summ >> (self.see[row][idx].shift as u32);
            self.set_see_summ(see_ref, (summ - r) as u16);
            (see_ref, r + (r == 0) as u32)
        } else {
            (SeeRef::Dummy, 1)
        }
    }

    // 상태 수와 연속 길이에 맞는 이진 확률 자리를 구한다.
    fn get_bin_summ(&self) -> (usize, usize) {
        let one_freq = self.mem[self.min_ctx as usize + 3] as usize;
        let row = self.ns2_indx[one_freq - 1] as usize;
        let suffix_num = self.ctx_num_stats(self.ctx_suffix(self.min_ctx)) as usize;
        let col = self.prev_success as usize
            + (((self.run_length >> 26) & 0x20) as u32 as usize)
            + self.ns2_bs_indx[suffix_num] as usize
            + self.ctx_flags(self.min_ctx) as usize;
        (row, col)
    }

    // 다음 문맥으로 넘어간다.
    fn next_context(&mut self) {
        let c = self.state_succ(self.found_state);
        if self.order_fall == 0 && c >= self.units_start {
            self.max_ctx = c;
            self.min_ctx = c;
        } else {
            self.update_model();
        }
    }

    // 첫 번째 상태에서 찾은 기호를 갱신한다.
    fn update1_0(&mut self) {
        let s = self.found_state;
        let mc = self.min_ctx;
        let freq = self.state_freq(s) as u32;
        let summ_freq = self.ctx_summ_freq(mc) as u32;
        self.prev_success = (2 * freq >= summ_freq) as u32;
        self.run_length += self.prev_success as i32;
        self.set_ctx_summ_freq(mc, (summ_freq + 4) as u16);
        let nf = freq + 4;
        self.set_state_freq(s, nf as u8);
        if nf > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    // 두 번째 이후 상태에서 찾은 기호를 갱신한다.
    fn update1(&mut self) {
        let mut s = self.found_state;
        let freq = self.state_freq(s) as u32 + 4;
        let mc = self.min_ctx;
        self.set_ctx_summ_freq(mc, self.ctx_summ_freq(mc).wrapping_add(4));
        self.set_state_freq(s, freq as u8);
        if freq > self.state_freq(s - 6) as u32 {
            self.swap_states(s, s - 6);
            s -= 6;
            self.found_state = s;
            if freq > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    // 낮은 차수에서 찾은 기호를 갱신한다.
    fn update2(&mut self) {
        let s = self.found_state;
        let freq = self.state_freq(s) as u32 + 4;
        self.run_length = self.init_rl;
        let mc = self.min_ctx;
        self.set_ctx_summ_freq(mc, self.ctx_summ_freq(mc).wrapping_add(4));
        self.set_state_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.update_model();
    }

    // 합이 구간을 넘으면 구간 크기에 맞춘다.
    fn correct_sum_range(&self, sum: u32) -> u32 {
        if sum > self.range {
            self.range
        } else {
            sum
        }
    }
}

// 범위 디코더 읽기 도우미이다.
fn read_byte<R: Read>(r: &mut R) -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    match r.read(&mut b) {
        Ok(0) => Ok(0),
        Ok(_) => Ok(b[0]),
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => read_byte(r),
        Err(e) => Err(e),
    }
}

impl Ppmd8 {
    // 구간을 정규화한다(디코더 쪽).
    fn rc_norm_dec<R: Read>(&mut self, r: &mut R) -> std::io::Result<()> {
        loop {
            let c1 = (self.low ^ self.low.wrapping_add(self.range)) < K_TOP;
            let mut c2 = false;
            if !c1 && self.range < K_BOT {
                self.range = (!self.low).wrapping_add(1) & (K_BOT - 1);
                c2 = true;
            }
            if !(c1 || c2) {
                break;
            }
            let byte = read_byte(r)?;
            self.code = (self.code << 8) | byte as u32;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    // 구간을 정규화한다(인코더 쪽).
    fn rc_norm_enc<W: Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        loop {
            let c1 = (self.low ^ self.low.wrapping_add(self.range)) < K_TOP;
            let mut c2 = false;
            if !c1 && self.range < K_BOT {
                self.range = (!self.low).wrapping_add(1) & (K_BOT - 1);
                c2 = true;
            }
            if !(c1 || c2) {
                break;
            }
            let byte = (self.low >> 24) as u8;
            w.write_all(&[byte])?;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    // 구간을 나눈다(디코더, 정규화 없음).
    fn dec_rc_decode(&mut self, start: u32, size: u32) {
        let s = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(s);
        self.code = self.code.wrapping_sub(s);
        self.range = self.range.wrapping_mul(size);
    }

    // 구간을 나누고 정규화한다(디코더).
    fn dec_rc_decode_final<R: Read>(&mut self, r: &mut R, start: u32, size: u32) -> std::io::Result<()> {
        self.dec_rc_decode(start, size);
        self.rc_norm_dec(r)
    }

    // 구간을 나눈다(인코더, 정규화 없음).
    fn enc_rc_encode(&mut self, start: u32, size: u32, total: u32) {
        self.range /= total;
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
    }

    // 구간을 나누고 정규화한다(인코더).
    fn enc_rc_encode_final<W: Write>(&mut self, w: &mut W, start: u32, size: u32, total: u32) -> std::io::Result<()> {
        self.enc_rc_encode(start, size, total);
        self.rc_norm_enc(w)
    }

    // 임계값을 구한다.
    fn rc_get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    // 범위 디코더를 초기화한다.
    fn range_dec_init<R: Read>(&mut self, r: &mut R) -> std::io::Result<bool> {
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        self.low = 0;
        for _ in 0..4 {
            let b = read_byte(r)?;
            self.code = (self.code << 8) | b as u32;
        }
        Ok(self.code < 0xFFFF_FFFF)
    }

    // 인코더 구간을 비운다.
    fn flush_range_enc<W: Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        for _ in 0..4 {
            let byte = (self.low >> 24) as u8;
            w.write_all(&[byte])?;
            self.low <<= 8;
        }
        Ok(())
    }

    // 기호 하나를 푼다. -1은 끝 표시, -2는 오류이다.
    fn decode_symbol<R: Read>(&mut self, r: &mut R) -> std::io::Result<i32> {
        let mut char_mask = [0xFFu8; 256];
        if self.ctx_num_stats(self.min_ctx) != 0 {
            let stats = self.ctx_stats(self.min_ctx);
            let mut summ_freq = self.correct_sum_range(self.ctx_summ_freq(self.min_ctx) as u32);
            let mut count = self.rc_get_threshold(summ_freq);
            let hi_cnt0 = count;
            let f0 = self.state_freq(stats) as u32;
            count = count.wrapping_sub(f0);
            if (count as i32) < 0 {
                self.dec_rc_decode_final(r, 0, f0)?;
                self.found_state = stats;
                let sym = self.state_sym(stats);
                self.update1_0();
                return Ok(sym as i32);
            }
            self.prev_success = 0;
            let n = self.ctx_num_stats(self.min_ctx) as u32;
            let mut s = stats;
            let mut hi_cnt = hi_cnt0;
            let mut found: Option<u32> = None;
            for _ in 0..n {
                s += 6;
                let f = self.state_freq(s) as u32;
                count = count.wrapping_sub(f);
                if (count as i32) < 0 {
                    self.dec_rc_decode_final(r, (hi_cnt0.wrapping_sub(count)).wrapping_sub(f), f)?;
                    self.found_state = s;
                    found = Some(s);
                    break;
                }
            }
            if let Some(fs) = found {
                let sym = self.state_sym(fs);
                self.update1();
                return Ok(sym as i32);
            }
            if hi_cnt0 >= summ_freq {
                return Ok(-2);
            }
            hi_cnt = hi_cnt0.wrapping_sub(count);
            self.dec_rc_decode(hi_cnt, summ_freq - hi_cnt);
            // 이미 본 기호들을 가린다.
            char_mask[self.state_sym(s) as usize] = 0;
            let mut cur = stats;
            loop {
                let s0 = self.state_sym(cur);
                let s1v = self.state_sym(cur + 6);
                cur += 12;
                char_mask[s0 as usize] = 0;
                char_mask[s1v as usize] = 0;
                if cur >= s {
                    break;
                }
            }
        } else {
            let s = self.min_ctx + 2;
            let (row, col) = self.get_bin_summ();
            let mut pr = self.bin_summ[row][col] as u32;
            let size0 = (self.range >> 14).wrapping_mul(pr);
            pr = ((pr as i32).wrapping_sub(((pr + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS) as i32)) as u32;
            if self.code < size0 {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                self.range = size0;
                self.rc_norm_dec(r)?;
                let sym = self.state_sym(s);
                let successor = self.state_succ(s);
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                let freq = self.state_freq(s);
                self.set_state_freq(s, freq.wrapping_add((freq < 196) as u8));
                if self.order_fall == 0 && successor >= self.units_start {
                    self.max_ctx = successor;
                    self.min_ctx = successor;
                } else {
                    self.update_model();
                }
                return Ok(sym as i32);
            }
            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;
            self.low = self.low.wrapping_add(size0);
            self.code = self.code.wrapping_sub(size0);
            self.range = (self.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(size0);
            char_mask[self.state_sym(s) as usize] = 0;
            self.prev_success = 0;
        }
        loop {
            self.rc_norm_dec(r)?;
            let mut mc = self.min_ctx;
            let num_masked = self.ctx_num_stats(mc) as u32;
            loop {
                self.order_fall = self.order_fall.wrapping_add(1);
                if self.ctx_suffix(mc) == 0 {
                    return Ok(-1);
                }
                mc = self.ctx_suffix(mc);
                if self.ctx_num_stats(mc) as u32 != num_masked {
                    break;
                }
            }
            let stats = self.ctx_stats(mc);
            let num_stats = self.ctx_num_stats(mc) as u32;
            self.min_ctx = mc;
            // 가려지지 않은 기호들의 빈도 합을 구한다.
            let total_states = num_stats + 1;
            let mut hi_cnt: u32 = 0;
            {
                let mut cur = stats;
                for _ in 0..total_states {
                    hi_cnt += (self.state_freq(cur) as u32)
                        & (char_mask[self.state_sym(cur) as usize] as u32);
                    cur += 6;
                }
            }
            let (see_ref, esc_freq) = self.make_esc_freq(num_masked);
            let freq_sum = esc_freq + hi_cnt;
            let freq_sum2 = self.correct_sum_range(freq_sum);
            let mut count = self.rc_get_threshold(freq_sum2);
            if count < hi_cnt {
                let hi_cnt_saved = count;
                let mut st = stats;
                let mut freq: u32 = 0;
                loop {
                    freq = (self.state_freq(st) as u32)
                        & (char_mask[self.state_sym(st) as usize] as u32);
                    count = count.wrapping_sub(freq);
                    if (count as i32) < 0 {
                        break;
                    }
                    st += 6;
                }
                self.dec_rc_decode_final(
                    r,
                    (hi_cnt_saved.wrapping_sub(count)).wrapping_sub(self.state_freq(st) as u32),
                    self.state_freq(st) as u32,
                )?;
                self.see_update(see_ref);
                self.found_state = st;
                let sym = self.state_sym(st);
                self.update2();
                return Ok(sym as i32);
            }
            if count >= freq_sum2 {
                return Ok(-2);
            }
            self.dec_rc_decode(hi_cnt, freq_sum2 - hi_cnt);
            let see_summ = self.see_summ(see_ref) as u32;
            self.set_see_summ(see_ref, see_summ.wrapping_add(freq_sum) as u16);
            // 새 문맥의 기호들을 가린다.
            let mut st = stats;
            for _ in 0..=num_stats {
                char_mask[self.state_sym(st) as usize] = 0;
                st += 6;
            }
        }
    }

    // 기호 하나를 쓴다. -1은 끝 표시이다.
    fn encode_symbol<W: Write>(&mut self, w: &mut W, symbol: i32) -> std::io::Result<()> {
        let mut char_mask = [0xFFu8; 256];
        if self.ctx_num_stats(self.min_ctx) != 0 {
            let stats = self.ctx_stats(self.min_ctx);
            let summ_freq = self.correct_sum_range(self.ctx_summ_freq(self.min_ctx) as u32);
            if self.state_sym(stats) as i32 == symbol {
                let f = self.state_freq(stats) as u32;
                self.enc_rc_encode_final(w, 0, f, summ_freq)?;
                self.found_state = stats;
                self.update1_0();
                return Ok(());
            }
            self.prev_success = 0;
            let mut sum = self.state_freq(stats) as u32;
            let n = self.ctx_num_stats(self.min_ctx) as u32;
            let mut s = stats;
            let mut found = false;
            for _ in 0..n {
                s += 6;
                if self.state_sym(s) as i32 == symbol {
                    let f = self.state_freq(s) as u32;
                    self.enc_rc_encode_final(w, sum, f, summ_freq)?;
                    self.found_state = s;
                    self.update1();
                    found = true;
                    break;
                }
                sum += self.state_freq(s) as u32;
            }
            if found {
                return Ok(());
            }
            self.enc_rc_encode(sum, summ_freq - sum, summ_freq);
            // 이미 본 기호들을 가린다.
            char_mask[self.state_sym(s) as usize] = 0;
            let mut cur = stats;
            loop {
                let s0 = self.state_sym(cur);
                let s1v = self.state_sym(cur + 6);
                cur += 12;
                char_mask[s0 as usize] = 0;
                char_mask[s1v as usize] = 0;
                if cur >= s {
                    break;
                }
            }
        } else {
            let s = self.min_ctx + 2;
            let (row, col) = self.get_bin_summ();
            let mut pr = self.bin_summ[row][col] as u32;
            let bound = (self.range >> 14).wrapping_mul(pr);
            pr = ((pr as i32).wrapping_sub(((pr + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS) as i32)) as u32;
            if self.state_sym(s) as i32 == symbol {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                self.range = bound;
                self.rc_norm_enc(w)?;
                let successor = self.state_succ(s);
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                let freq = self.state_freq(s);
                self.set_state_freq(s, freq.wrapping_add((freq < 196) as u8));
                if self.order_fall == 0 && successor >= self.units_start {
                    self.max_ctx = successor;
                    self.min_ctx = successor;
                } else {
                    self.update_model();
                }
                return Ok(());
            }
            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;
            self.low = self.low.wrapping_add(bound);
            self.range = (self.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(bound);
            char_mask[self.state_sym(s) as usize] = 0;
            self.prev_success = 0;
        }
        loop {
            self.rc_norm_enc(w)?;
            let mut mc = self.min_ctx;
            let num_masked = self.ctx_num_stats(mc) as u32;
            loop {
                self.order_fall = self.order_fall.wrapping_add(1);
                if self.ctx_suffix(mc) == 0 {
                    return Ok(());
                }
                mc = self.ctx_suffix(mc);
                if self.ctx_num_stats(mc) as u32 != num_masked {
                    break;
                }
            }
            self.min_ctx = mc;
            let (see_ref, esc_freq) = self.make_esc_freq(num_masked);
            let stats = self.ctx_stats(mc);
            let num_stats = self.ctx_num_stats(mc) as u32;
            let total_states = num_stats + 1;
            let mut sum: u32 = 0;
            let mut st = stats;
            let mut handled = false;
            for k in 0..total_states {
                let cur_sym = self.state_sym(st);
                if cur_sym as i32 == symbol {
                    let low = sum;
                    let freq = self.state_freq(st) as u32;
                    self.see_update(see_ref);
                    self.found_state = st;
                    sum += esc_freq;
                    let rem = total_states - k;
                    let odd = rem & 1;
                    sum += freq & ((0u32).wrapping_sub(odd));
                    let mut num2 = rem / 2;
                    let mut s2 = st + odd * 6;
                    while num2 > 0 {
                        let sym0 = self.state_sym(s2);
                        let sym1 = self.state_sym(s2 + 6);
                        s2 += 12;
                        sum += (self.state_freq(s2 - 12) as u32)
                            & (char_mask[sym0 as usize] as u32);
                        sum += (self.state_freq(s2 - 6) as u32)
                            & (char_mask[sym1 as usize] as u32);
                        num2 -= 1;
                    }
                    let sum_fixed = self.correct_sum_range(sum);
                    self.enc_rc_encode_final(w, low, freq, sum_fixed)?;
                    self.update2();
                    handled = true;
                    break;
                }
                sum += (self.state_freq(st) as u32)
                    & (char_mask[cur_sym as usize] as u32);
                st += 6;
            }
            if handled {
                return Ok(());
            }
            let total = self.correct_sum_range(sum + esc_freq);
            let see_total = sum + esc_freq;
            self.set_see_summ(
                see_ref,
                (self.see_summ(see_ref) as u32).wrapping_add(see_total) as u16,
            );
            self.enc_rc_encode(sum, total - sum, total);
            // 새 문맥의 기호들을 가린다.
            let last = stats + num_stats * 6;
            char_mask[self.state_sym(last) as usize] = 0;
            let mut cur = stats;
            while cur < last {
                let s0 = self.state_sym(cur);
                let s1v = self.state_sym(cur + 6);
                cur += 12;
                char_mask[s0 as usize] = 0;
                char_mask[s1v as usize] = 0;
            }
        }
    }
}

// PPMd8 디코더이다.
pub struct Ppmd8Decoder<R: Read> {
    // 모델 상태이다.
    ppmd: Ppmd8,
    // 입력 흐름이다.
    reader: R,
    // 끝 표시를 만났는지 여부이다.
    finished: bool,
}

impl<R: Read> Ppmd8Decoder<R> {
    // 새 디코더를 만든다.
    pub fn new(
        reader: R,
        order: u32,
        mem_size: u32,
        restore_method: RestoreMethod,
    ) -> std::io::Result<Self> {
        if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&order)
            || mem_size < PPMD8_MIN_MEM_SIZE
            || matches!(restore_method, RestoreMethod::Unsupported)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ppmd8: invalid parameter",
            ));
        }
        let mut ppmd = Ppmd8::new(mem_size, order, restore_method)?;
        let mut reader = reader;
        if !ppmd.range_dec_init(&mut reader)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ppmd8: range decoder initialization failed",
            ));
        }
        Ok(Self { ppmd, reader, finished: false })
    }

    // 끝까지 제대로 풀렸는지 본다.
    pub fn is_finished_ok(&self) -> bool {
        self.ppmd.code == 0
    }

    // 안쪽 읽기 흐름을 돌려준다.
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: Read> Read for Ppmd8Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.finished {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() {
            let sym = self.ppmd.decode_symbol(&mut self.reader)?;
            if sym == -1 {
                self.finished = true;
                if !self.is_finished_ok() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "ppmd8: corrupted stream",
                    ));
                }
                break;
            }
            if sym < 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "ppmd8: decoding error",
                ));
            }
            buf[written] = sym as u8;
            written += 1;
        }
        Ok(written)
    }
}

// PPMd8 인코더이다.
pub struct Ppmd8Encoder<W: Write> {
    // 모델 상태이다.
    ppmd: Ppmd8,
    // 출력 흐름이다.
    writer: W,
}

impl<W: Write> Ppmd8Encoder<W> {
    // 새 인코더를 만든다.
    pub fn new(
        writer: W,
        order: u32,
        mem_size: u32,
        restore_method: RestoreMethod,
    ) -> std::io::Result<Self> {
        if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&order)
            || mem_size < PPMD8_MIN_MEM_SIZE
            || matches!(restore_method, RestoreMethod::Unsupported)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ppmd8: invalid parameter",
            ));
        }
        Ok(Self { ppmd: Ppmd8::new(mem_size, order, restore_method)?, writer })
    }

    // 안쪽 쓰기 흐름을 돌려준다.
    pub fn into_inner(self) -> W {
        self.writer
    }

    // 끝 표시를 붙일지 정해 마무리한다.
    pub fn finish(mut self, with_end_marker: bool) -> std::io::Result<W> {
        if with_end_marker {
            self.ppmd.encode_symbol(&mut self.writer, -1)?;
        }
        self.ppmd.flush_range_enc(&mut self.writer)?;
        Ok(self.writer)
    }
}

impl<W: Write> Write for Ppmd8Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for &byte in buf {
            self.ppmd.encode_symbol(&mut self.writer, byte as i32)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 헥스 문자열을 바이트열로 바꾸는 시험 도우미이다.
    fn from_hex(text: &str) -> Vec<u8> {
        if text.is_empty() {
            return Vec::new();
        }
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // 참조 자료를 읽어 이름과 매개변수와 원본과 부호화된 자료를 돌려준다.
    fn reference_cases() -> Vec<(String, u32, u32, RestoreMethod, Vec<u8>, Vec<u8>)> {
        let text = include_str!("../tests/fixtures/ppmd_refs.txt");
        let mut cases = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('|').collect();
            assert_eq!(f.len(), 6, "fixture line: {line:?}");
            let restore = RestoreMethod::from(f[3].parse::<u32>().unwrap());
            cases.push((
                f[0].to_string(),
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                restore,
                from_hex(f[4]),
                from_hex(f[5]),
            ));
        }
        cases
    }

    // 참조 인코더가 만든 자료를 푼다.
    #[test]
    fn decodes_reference_streams() {
        for (name, order, mem, restore, plain, encoded) in reference_cases() {
            let mut decoder = Ppmd8Decoder::new(&encoded[..], order, mem, restore).unwrap();
            let mut decoded = Vec::new();
            decoder.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, plain, "{name}");
            assert!(decoder.is_finished_ok(), "{name}");
        }
    }

    // 참조 인코더와 바이트 단위로 같은 자료를 만든다.
    #[test]
    fn encodes_reference_streams() {
        for (name, order, mem, restore, plain, encoded) in reference_cases() {
            let mut encoder =
                Ppmd8Encoder::new(Vec::<u8>::new(), order, mem, restore).unwrap();
            encoder.write_all(&plain).unwrap();
            let produced = encoder.finish(true).unwrap();
            assert_eq!(produced, encoded, "{name}");
        }
    }

    // 자체 왕복을 본다.
    #[test]
    fn round_trips() {
        let mut pseudo: Vec<u8> = Vec::new();
        let mut state = 0x243F_6A88_85A3_08D3u64;
        for _ in 0..40_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pseudo.push((state >> 40) as u8);
        }
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"x".to_vec(),
            b"hello ppmd8 world".repeat(200),
            vec![0u8; 5000],
            pseudo,
        ];
        for restore in [RestoreMethod::Restart, RestoreMethod::CutOff] {
            for data in &cases {
                let mut encoder =
                    Ppmd8Encoder::new(Vec::<u8>::new(), 6, 64 * 1024, restore).unwrap();
                encoder.write_all(data).unwrap();
                let encoded = encoder.finish(true).unwrap();
                let mut decoder =
                    Ppmd8Decoder::new(&encoded[..], 6, 64 * 1024, restore).unwrap();
                let mut decoded = Vec::new();
                decoder.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, *data);
            }
        }
    }
}
