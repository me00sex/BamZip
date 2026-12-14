//! PPMd7 디코더 (7z PPMd 코더용).
//!
//! LZMA SDK의 Ppmd7 모델을 따르는 자체 구현이다. 상태와 문맥 기록은
//! 12바이트 단위 영역에 들어 있고 모든 참조는 바이트 오프셋이다.

use std::io::{self, Read};

const UNIT_SIZE: u32 = 12;
const STATE_SIZE: u32 = 6;
const MAX_FREQ: u32 = 124;
const PPMD_INT_BITS: u32 = 7;
const PPMD_PERIOD_BITS: u32 = 7;
const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);
const PPMD_NUM_INDEXES: u32 = 38;
const SYM_END: i32 = -1;
const SYM_ERROR: i32 = -2;
const K_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const K_INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

fn ppmd_get_mean(summ: u32) -> u32 {
    (summ + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS
}

fn ppmd_update_prob_1(prob: u32) -> u32 {
    prob - ppmd_get_mean(prob)
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct UnitRef(u32);
impl UnitRef {
    const NULL: Self = Self(0);
    fn at(offset: u32) -> Self { Self(offset) }
    fn offset(self) -> u32 { self.0 }
    fn is_null(self) -> bool { self.0 == 0 }
    fn add_units(self, nu: u32) -> Self { Self(self.0 + nu * UNIT_SIZE) }
    fn as_ctx(self) -> CtxRef { CtxRef(self.0) }
    fn as_states(self) -> StateRef { StateRef(self.0) }
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct CtxRef(u32);
impl CtxRef {
    const NULL: Self = Self(0);
    fn at(offset: u32) -> Self { Self(offset) }
    fn offset(self) -> u32 { self.0 }
    fn is_null(self) -> bool { self.0 == 0 }
    fn as_unit(self) -> UnitRef { UnitRef(self.0) }
    fn one_state(self) -> StateRef { StateRef(self.0 + 2) }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StateRef(u32);
impl StateRef {
    const NULL: Self = Self(0);
    fn at(offset: u32) -> Self { Self(offset) }
    fn offset(self) -> u32 { self.0 }
    fn add(self, n: u32) -> Self { Self(self.0 + n * STATE_SIZE) }
    fn next(self) -> Self { Self(self.0 + STATE_SIZE) }
    fn prev(self) -> Self { Self(self.0 - STATE_SIZE) }
    fn as_unit(self) -> UnitRef { UnitRef(self.0) }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Successor(u32);
impl Successor {
    const NULL: Self = Self(0);
    fn text(position: u32) -> Self { Self(position) }
    fn is_null(self) -> bool { self.0 == 0 }
    fn text_position(self) -> u32 { self.0 }
    fn is_real_context(self, units_start: u32) -> bool { self.0 >= units_start }
    fn context(self) -> CtxRef { CtxRef(self.0) }
}
impl From<CtxRef> for Successor {
    fn from(ctx: CtxRef) -> Self { Self(ctx.0) }
}

struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    fn new(size: usize) -> io::Result<Self> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "ppmd7: memory allocation failed")
        })?;
        bytes.resize(size, 0);
        Ok(Self { bytes })
    }
    fn unit_u16(&self, unit: u32, field: usize) -> u16 {
        let at = unit as usize + field;
        u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]])
    }
    fn set_unit_u16(&mut self, unit: u32, field: usize, value: u16) {
        let at = unit as usize + field;
        self.bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn unit_u32(&self, unit: u32, field: usize) -> u32 {
        let at = unit as usize + field;
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }
    fn set_unit_u32(&mut self, unit: u32, field: usize, value: u32) {
        let at = unit as usize + field;
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn copy_units(&mut self, src: UnitRef, dst: UnitRef, nu: u32) {
        let len = nu as usize * UNIT_SIZE as usize;
        self.bytes.copy_within(src.offset() as usize..src.offset() as usize + len, dst.offset() as usize);
    }
    fn text(&self, position: u32) -> u8 { self.bytes[position as usize] }
    fn set_text(&mut self, position: u32, value: u8) { self.bytes[position as usize] = value; }
    fn symbol(&self, state: StateRef) -> u8 { self.bytes[state.offset() as usize] }
    fn set_symbol(&mut self, state: StateRef, value: u8) { self.bytes[state.offset() as usize] = value; }
    fn freq(&self, state: StateRef) -> u8 { self.bytes[state.offset() as usize + 1] }
    fn set_freq(&mut self, state: StateRef, value: u8) { self.bytes[state.offset() as usize + 1] = value; }
    fn successor(&self, state: StateRef) -> Successor {
        let at = state.offset() as usize + 2;
        Successor(u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap()))
    }
    fn set_successor(&mut self, state: StateRef, value: Successor) {
        let at = state.offset() as usize + 2;
        self.bytes[at..at + 4].copy_from_slice(&value.0.to_le_bytes());
    }
    fn state(&self, state: StateRef) -> [u8; 6] {
        self.bytes[state.offset() as usize..state.offset() as usize + 6].try_into().unwrap()
    }
    fn set_state(&mut self, state: StateRef, value: [u8; 6]) {
        self.bytes[state.offset() as usize..state.offset() as usize + 6].copy_from_slice(&value);
    }
    fn copy_state(&mut self, src: StateRef, dst: StateRef) {
        let state = self.state(src);
        self.set_state(dst, state);
    }
    fn swap_states(&mut self, a: StateRef, b: StateRef) {
        let tmp = self.state(a);
        self.copy_state(b, a);
        self.set_state(b, tmp);
    }
    fn num_stats(&self, ctx: CtxRef) -> u32 { self.unit_u16(ctx.offset(), 0) as u32 }
    fn set_num_stats(&mut self, ctx: CtxRef, value: u32) { self.set_unit_u16(ctx.offset(), 0, value as u16); }
    fn summ_freq(&self, ctx: CtxRef) -> u32 { self.unit_u16(ctx.offset(), 2) as u32 }
    fn set_summ_freq(&mut self, ctx: CtxRef, value: u32) { self.set_unit_u16(ctx.offset(), 2, value as u16); }
    fn stats(&self, ctx: CtxRef) -> StateRef { StateRef::at(self.unit_u32(ctx.offset(), 4)) }
    fn set_stats(&mut self, ctx: CtxRef, value: StateRef) { self.set_unit_u32(ctx.offset(), 4, value.offset()); }
    fn suffix(&self, ctx: CtxRef) -> CtxRef { CtxRef::at(self.unit_u32(ctx.offset(), 8)) }
    fn set_suffix(&mut self, ctx: CtxRef, value: CtxRef) { self.set_unit_u32(ctx.offset(), 8, value.offset()); }
    fn stamp(&self, node: UnitRef) -> u16 { self.unit_u16(node.offset(), 0) }
    fn set_stamp(&mut self, node: UnitRef, value: u16) { self.set_unit_u16(node.offset(), 0, value); }
    fn nu(&self, node: UnitRef) -> u32 { self.unit_u16(node.offset(), 2) as u32 }
    fn set_nu(&mut self, node: UnitRef, value: u32) { self.set_unit_u16(node.offset(), 2, value as u16); }
    fn node_next(&self, node: UnitRef) -> UnitRef { UnitRef::at(self.unit_u32(node.offset(), 4)) }
    fn set_node_next(&mut self, node: UnitRef, value: UnitRef) { self.set_unit_u32(node.offset(), 4, value.offset()); }
    fn free_link(&self, node: UnitRef) -> UnitRef { UnitRef::at(self.unit_u32(node.offset(), 0)) }
    fn set_free_link(&mut self, node: UnitRef, value: UnitRef) { self.set_unit_u32(node.offset(), 0, value.offset()); }
}

#[derive(Copy, Clone, Default)]
struct See {
    summ: u16,
    shift: u8,
    count: u8,
}
impl See {
    fn update(&mut self) {
        if (self.shift as i32) < 7 && {
            self.count = self.count.wrapping_sub(1);
            self.count as i32 == 0
        } {
            self.summ = ((self.summ as i32) << 1) as u16;
            let fresh = self.shift;
            self.shift = self.shift.wrapping_add(1);
            self.count = (3 << fresh as i32) as u8;
        }
    }
}

#[derive(Copy, Clone)]
enum SeeSource {
    Dummy,
    Table(usize, usize),
}

struct RangeDecoder<R: Read> {
    range: u32,
    code: u32,
    reader: R,
}

impl<R: Read> RangeDecoder<R> {
    fn new(mut reader: R) -> io::Result<Self> {
        let mut read_byte = |reader: &mut R| -> io::Result<u32> {
            let mut buffer = [0u8; 1];
            reader.read_exact(&mut buffer)?;
            Ok(buffer[0] as u32)
        };
        if read_byte(&mut reader)? != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ppmd7: range decoder init"));
        }
        let mut code = 0u32;
        for _ in 0..4 {
            code = code << 8 | read_byte(&mut reader)?;
        }
        if code == 0xFFFF_FFFF {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ppmd7: range decoder init"));
        }
        Ok(Self { range: 0xFFFF_FFFF, code, reader })
    }
    fn get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }
    fn read_byte(&mut self) -> io::Result<u32> {
        let mut buffer = [0u8; 1];
        self.reader.read_exact(&mut buffer)?;
        Ok(buffer[0] as u32)
    }
    fn decode_bit_0(&mut self, size: u32) -> io::Result<()> {
        self.range = size;
        self.normalize_1()
    }
    fn decode_bit_1(&mut self, size: u32) {
        self.code -= size;
        self.range -= size;
    }
    fn decode(&mut self, start: u32, size: u32) {
        self.code -= start * self.range;
        self.range *= size;
    }
    fn decode_final(&mut self, start: u32, freq: u32) -> io::Result<()> {
        self.decode(start, freq);
        self.normalize_remote()
    }
    fn normalize_remote(&mut self) -> io::Result<()> {
        if self.range < 1 << 24 {
            self.code = self.code << 8 | self.read_byte()?;
            self.range <<= 8;
            if self.range < 1 << 24 {
                self.code = self.code << 8 | self.read_byte()?;
                self.range <<= 8;
            }
        }
        Ok(())
    }
    fn normalize_1(&mut self) -> io::Result<()> {
        if self.range < 1 << 24 {
            self.code = self.code << 8 | self.read_byte()?;
            self.range <<= 8;
        }
        Ok(())
    }
}

struct Model<R: Read> {
    min_context: CtxRef,
    max_context: CtxRef,
    found_state: StateRef,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,
    size: u32,
    glue_count: u32,
    align_offset: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    index2units: [u8; 40],
    units2index: [u8; 128],
    free_list: [UnitRef; 38],
    ns2bs_index: [u8; 256],
    ns2index: [u8; 256],
    exp_escape: [u8; 16],
    dummy_see: See,
    see: [[See; 16]; 25],
    bin_summ: [[u16; 64]; 128],
    mem: Memory,
    rc: RangeDecoder<R>,
}

impl<R: Read> Model<R> {
    fn construct(rc: RangeDecoder<R>, order: u32, mem_size: u32) -> io::Result<Self> {
        let mut units2index = [0u8; 128];
        let mut index2units = [0u8; 40];
        let mut k = 0u32;
        for i in 0..PPMD_NUM_INDEXES {
            let step: u32 = if i >= 12 { 4 } else { (i >> 2) + 1 };
            for _ in 0..step {
                units2index[k as usize] = i as u8;
                k += 1;
            }
            index2units[i as usize] = k as u8;
        }
        let mut ns2bs_index = [0u8; 256];
        ns2bs_index[0] = 0;
        ns2bs_index[1] = 2;
        ns2bs_index[2..11].fill(4);
        ns2bs_index[11..256].fill(6);
        let mut ns2index = [0u8; 256];
        for i in 0..3 {
            ns2index[i as usize] = i as u8;
        }
        let mut m = 3u32;
        let mut k = 1u32;
        for i in 3..256 {
            ns2index[i as usize] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }
        let align_offset = (4u32.wrapping_sub(mem_size)) & 3;
        let total_size = align_offset as usize + mem_size as usize;
        let mem = Memory::new(total_size)?;
        let mut model = Self {
            min_context: CtxRef::NULL,
            max_context: CtxRef::NULL,
            found_state: StateRef::NULL,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: order,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            size: mem_size,
            glue_count: 0,
            align_offset,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            units2index,
            index2units,
            free_list: [UnitRef::NULL; 38],
            ns2bs_index,
            ns2index,
            exp_escape: K_EXP_ESCAPE,
            dummy_see: See::default(),
            see: [[See::default(); 16]; 25],
            bin_summ: [[0; 64]; 128],
            mem,
            rc,
        };
        model.restart_model();
        Ok(model)
    }

    fn is_real_context(&self, successor: Successor) -> bool {
        successor.is_real_context(self.units_start)
    }

    fn insert_node(&mut self, node: UnitRef, indx: u32) {
        self.mem.set_free_link(node, self.free_list[indx as usize]);
        self.free_list[indx as usize] = node;
    }

    fn remove_node(&mut self, indx: u32) -> UnitRef {
        let node = self.free_list[indx as usize];
        self.free_list[indx as usize] = self.mem.free_link(node);
        node
    }

    fn split_block(&mut self, ptr: UnitRef, old_index: u32, new_index: u32) {
        let nu = (self.index2units[old_index as usize] as u32)
            - (self.index2units[new_index as usize] as u32);
        let ptr = ptr.add_units(self.index2units[new_index as usize] as u32);
        let mut i = self.units2index[(nu as usize) - 1] as u32;
        if self.index2units[i as usize] as u32 != nu {
            i -= 1;
            let k = self.index2units[i as usize] as u32;
            self.insert_node(ptr.add_units(k), nu - k - 1);
        }
        self.insert_node(ptr, i);
    }

    fn glue_free_blocks(&mut self) {
        let mut n = UnitRef::NULL;
        self.glue_count = 255;
        if self.lo_unit != self.hi_unit {
            self.mem.set_stamp(UnitRef::at(self.lo_unit), 1);
        }
        for i in 0..PPMD_NUM_INDEXES as usize {
            let nu = self.index2units[i] as u32;
            let mut next = self.free_list[i];
            self.free_list[i] = UnitRef::NULL;
            while !next.is_null() {
                let node = next;
                next = self.mem.free_link(node);
                self.mem.set_stamp(node, 0);
                self.mem.set_nu(node, nu);
                self.mem.set_node_next(node, n);
                n = node;
            }
        }
        let head = self.glue_blocks(n);
        self.fill_list(head);
    }

    fn glue_blocks(&mut self, mut n: UnitRef) -> UnitRef {
        let mut head = n;
        let mut prev: Option<UnitRef> = None;
        while !n.is_null() {
            let node = n;
            let mut nu = self.mem.nu(node);
            n = self.mem.node_next(node);
            if nu == 0 {
                match prev {
                    None => head = n,
                    Some(prev) => self.mem.set_node_next(prev, n),
                }
            } else {
                prev = Some(node);
                loop {
                    let node2 = node.add_units(nu);
                    nu += self.mem.nu(node2);
                    if self.mem.stamp(node2) != 0 || nu >= 0x10000 {
                        break;
                    }
                    self.mem.set_nu(node, nu);
                    self.mem.set_nu(node2, 0);
                }
            }
        }
        head
    }

    fn fill_list(&mut self, head: UnitRef) {
        let mut n = head;
        while !n.is_null() {
            let node = n;
            let mut nu = self.mem.nu(node);
            n = self.mem.node_next(node);
            if nu == 0 {
                continue;
            }
            let mut node = node;
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES - 1);
                nu -= 128;
                node = node.add_units(128);
            }
            let mut index = self.units2index[(nu as usize) - 1] as u32;
            if self.index2units[index as usize] as u32 != nu {
                index -= 1;
                let k = self.index2units[index as usize] as u32;
                self.insert_node(node.add_units(k), nu - k - 1);
            }
            self.insert_node(node, index);
        }
    }

    fn alloc_units_rare(&mut self, index: u32) -> Option<UnitRef> {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if !self.free_list[index as usize].is_null() {
                return Some(self.remove_node(index));
            }
        }
        let mut i = index;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES {
                let num_bytes = self.index2units[index as usize] as u32 * UNIT_SIZE;
                let us = self.units_start;
                self.glue_count -= 1;
                return if us - self.text > num_bytes {
                    self.units_start = us - num_bytes;
                    Some(UnitRef::at(self.units_start))
                } else {
                    None
                };
            }
            if !self.free_list[i as usize].is_null() {
                break;
            }
        }
        let block = self.remove_node(i);
        self.split_block(block, i, index);
        Some(block)
    }

    fn alloc_units(&mut self, index: u32) -> Option<UnitRef> {
        if !self.free_list[index as usize].is_null() {
            return Some(self.remove_node(index));
        }
        let num_bytes = self.index2units[index as usize] as u32 * UNIT_SIZE;
        let lo = self.lo_unit;
        if self.hi_unit - lo >= num_bytes {
            self.lo_unit = lo + num_bytes;
            return Some(UnitRef::at(lo));
        }
        self.alloc_units_rare(index)
    }

    fn restart_model(&mut self) {
        self.free_list = [UnitRef::NULL; 38];
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.init_rl = -(if self.max_order < 12 { self.max_order as i32 } else { 12 }) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        self.hi_unit -= UNIT_SIZE;
        let mc = UnitRef::at(self.hi_unit).as_ctx();
        let s = UnitRef::at(self.lo_unit).as_states();
        self.lo_unit += (256 / 2) * UNIT_SIZE;
        self.min_context = mc;
        self.max_context = mc;
        self.found_state = s;
        self.mem.set_num_stats(mc, 256);
        self.mem.set_summ_freq(mc, 256 + 1);
        self.mem.set_stats(mc, s);
        self.mem.set_suffix(mc, CtxRef::NULL);
        for i in 0..256 {
            let st = s.add(i as u32);
            self.mem.set_symbol(st, i as u8);
            self.mem.set_freq(st, 1);
            self.mem.set_successor(st, Successor::NULL);
        }
        for i in 0..128u32 {
            for k in 0..8 {
                let val = PPMD_BIN_SCALE - (K_INIT_BIN_ESC[k] as u32) / (i + 2);
                let mut m = 0usize;
                while m < 64 {
                    self.bin_summ[i as usize][k + m] = val as u16;
                    m += 8;
                }
            }
        }
        for i in 0..25u32 {
            let summ = (5 * i + 10) << (PPMD_PERIOD_BITS - 4);
            for k in 0..16 {
                let see = &mut self.see[i as usize][k];
                see.summ = summ as u16;
                see.shift = (PPMD_PERIOD_BITS - 4) as u8;
                see.count = 4;
            }
        }
        self.dummy_see.summ = 0;
        self.dummy_see.shift = PPMD_PERIOD_BITS as u8;
        self.dummy_see.count = 64;
    }

    fn find_state(mem: &Memory, ctx: CtxRef, symbol: u8) -> StateRef {
        let mut s = mem.stats(ctx);
        while mem.symbol(s) != symbol {
            s = s.next();
        }
        s
    }

    fn create_successors(&mut self) -> Option<CtxRef> {
        let mut c = self.min_context;
        let up_branch = self.mem.successor(self.found_state);
        let mut num_ps = 0usize;
        let mut ps = [StateRef::NULL; 64];
        if self.order_fall != 0 {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }
        while !self.mem.suffix(c).is_null() {
            c = self.mem.suffix(c);
            let s = if self.mem.num_stats(c) != 1 {
                Self::find_state(&self.mem, c, self.mem.symbol(self.found_state))
            } else {
                c.one_state()
            };
            let successor = self.mem.successor(s);
            if successor != up_branch {
                c = successor.context();
                if num_ps == 0 {
                    return Some(c);
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }
        let new_sym = self.mem.text(up_branch.text_position());
        let up_branch = Successor::text(up_branch.text_position() + 1);
        let new_freq = if self.mem.num_stats(c) == 1 {
            self.mem.freq(c.one_state()) as u32
        } else {
            let s = Self::find_state(&self.mem, c, new_sym);
            let cf = (self.mem.freq(s) as u32) - 1;
            let s0 = self.mem.summ_freq(c) - self.mem.num_stats(c) - cf;
            1 + (if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                ((2 * cf + s0 - 1) / (2 * s0)) + 1
            })
        };
        loop {
            let c1 = if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                UnitRef::at(self.hi_unit)
            } else if !self.free_list[0].is_null() {
                self.remove_node(0)
            } else {
                self.alloc_units_rare(0)?
            }
            .as_ctx();
            self.mem.set_num_stats(c1, 1);
            let state = c1.one_state();
            self.mem.set_symbol(state, new_sym);
            self.mem.set_freq(state, new_freq as u8);
            self.mem.set_successor(state, up_branch);
            self.mem.set_suffix(c1, c);
            num_ps -= 1;
            self.mem.set_successor(ps[num_ps], Successor::from(c1));
            c = c1;
            if num_ps == 0 {
                break;
            }
        }
        Some(c)
    }

    fn update_model(&mut self) {
        let mc = self.min_context;
        let found_freq = self.mem.freq(self.found_state) as u32;
        let found_symbol = self.mem.symbol(self.found_state);
        if found_freq < MAX_FREQ / 4 && !self.mem.suffix(mc).is_null() {
            let c = self.mem.suffix(mc);
            if self.mem.num_stats(c) == 1 {
                let s = c.one_state();
                let freq = self.mem.freq(s) as u32;
                if freq < 32 {
                    self.mem.set_freq(s, freq as u8 + 1);
                }
            } else {
                let mut s = self.mem.stats(c);
                if self.mem.symbol(s) != found_symbol {
                    s = Self::find_state(&self.mem, c, found_symbol);
                    if self.mem.freq(s) >= self.mem.freq(s.prev()) {
                        self.mem.swap_states(s, s.prev());
                        s = s.prev();
                    }
                }
                let freq = self.mem.freq(s) as u32;
                if freq < MAX_FREQ - 9 {
                    self.mem.set_freq(s, (freq + 2) as u8);
                    let sum = self.mem.summ_freq(c) + 2;
                    self.mem.set_summ_freq(c, sum);
                }
            }
        }
        if self.order_fall == 0 {
            match self.create_successors() {
                None => {
                    self.restart_model();
                    return;
                }
                Some(mc) => {
                    self.min_context = mc;
                    self.max_context = mc;
                }
            }
            self.mem.set_successor(self.found_state, Successor::from(self.min_context));
            return;
        }
        self.mem.set_text(self.text, found_symbol);
        self.text += 1;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }
        let mut max_successor = Successor::text(self.text);
        let mut min_successor = self.mem.successor(self.found_state);
        if min_successor.is_null() {
            self.mem.set_successor(self.found_state, max_successor);
            min_successor = Successor::from(self.min_context);
        } else {
            if min_successor <= max_successor {
                match self.create_successors() {
                    None => {
                        self.restart_model();
                        return;
                    }
                    Some(context) => {
                        min_successor = Successor::from(context);
                    }
                }
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                max_successor = min_successor;
                self.text -= (self.max_context != self.min_context) as u32;
            }
        }
        let mc = self.min_context;
        let mut c = self.max_context;
        self.min_context = min_successor.context();
        self.max_context = self.min_context;
        if c == mc {
            return;
        }
        let ns = self.mem.num_stats(mc);
        let found_freq_now = self.mem.freq(self.found_state) as u32;
        let s0 = self.mem.summ_freq(mc) - ns - (found_freq_now - 1);
        while c != mc {
            let ns1 = self.mem.num_stats(c);
            let sum;
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    let old_nu = ns1 >> 1;
                    let i = self.units2index[(old_nu as usize) - 1] as u32;
                    if i != self.units2index[old_nu as usize] as u32 {
                        let Some(ptr) = self.alloc_units(i + 1) else {
                            self.restart_model();
                            return;
                        };
                        let old_ptr = self.mem.stats(c).as_unit();
                        self.mem.copy_units(old_ptr, ptr, old_nu);
                        self.insert_node(old_ptr, i);
                        self.mem.set_stats(c, ptr.as_states());
                    }
                }
                sum = self.mem.summ_freq(c)
                    + ((2 * ns1 < ns) as u32)
                    + 2 * ((4 * ns1 <= ns) as u32 & (self.mem.summ_freq(c) <= 8 * ns1) as u32);
            } else {
                let Some(s_unit) = self.alloc_units(0) else {
                    self.restart_model();
                    return;
                };
                let s = s_unit.as_states();
                let one_state = c.one_state();
                let mut freq = self.mem.freq(one_state) as u32;
                let sym1 = self.mem.symbol(one_state);
                let succ1 = self.mem.successor(one_state);
                self.mem.set_symbol(s, sym1);
                self.mem.set_successor(s, succ1);
                self.mem.set_stats(c, s);
                if freq < (MAX_FREQ / 4 - 1) as u32 {
                    freq <<= 1;
                } else {
                    freq = MAX_FREQ - 4;
                }
                self.mem.set_freq(s, freq as u8);
                sum = freq + self.init_esc + ((ns > 3) as u32);
            }
            let s = self.mem.stats(c).add(ns1);
            let mut cf = 2 * (sum + 6) * found_freq_now;
            let sf = s0 + sum;
            self.mem.set_symbol(s, found_symbol);
            self.mem.set_num_stats(c, ns1 + 1);
            self.mem.set_successor(s, max_successor);
            if cf < 6 * sf {
                cf = 1 + ((cf > sf) as u32) + ((cf >= 4 * sf) as u32);
                self.mem.set_summ_freq(c, sum + 3);
            } else {
                cf = 4 + ((cf >= 9 * sf) as u32) + ((cf >= 12 * sf) as u32) + ((cf >= 15 * sf) as u32);
                self.mem.set_summ_freq(c, sum + cf);
            }
            self.mem.set_freq(s, cf as u8);
            c = self.mem.suffix(c);
        }
    }

    fn rescale(&mut self) {
        let mc = self.min_context;
        let stats = self.mem.stats(mc);
        let mut s = self.found_state;
        if s != stats {
            let tmp = self.mem.state(s);
            while s != stats {
                self.mem.copy_state(s.prev(), s);
                s = s.prev();
            }
            self.mem.set_state(s, tmp);
        }
        let mut sum_freq = self.mem.freq(s) as u32;
        let mut esc_freq = self.mem.summ_freq(mc) - sum_freq;
        let adder = (self.order_fall != 0) as u32;
        sum_freq = (sum_freq + 4 + adder) >> 1;
        let mut i = self.mem.num_stats(mc) - 1;
        self.mem.set_freq(s, sum_freq as u8);
        for _ in 0..i {
            s = s.next();
            let mut freq = self.mem.freq(s) as u32;
            esc_freq -= freq;
            freq = (freq + adder) >> 1;
            sum_freq += freq;
            self.mem.set_freq(s, freq as u8);
            if freq > self.mem.freq(s.prev()) as u32 {
                let tmp = self.mem.state(s);
                let mut s1 = s;
                loop {
                    self.mem.copy_state(s1.prev(), s1);
                    s1 = s1.prev();
                    if !(s1 != stats && freq > self.mem.freq(s1.prev()) as u32) {
                        break;
                    }
                }
                self.mem.set_state(s1, tmp);
            }
        }
        if self.mem.freq(s) == 0 {
            i = 0;
            while self.mem.freq(s) == 0 {
                i += 1;
                s = s.prev();
            }
            esc_freq += i;
            let num_stats = self.mem.num_stats(mc);
            let num_stats_new = num_stats.wrapping_sub(i);
            self.mem.set_num_stats(mc, num_stats_new);
            let n0 = (num_stats + 1) >> 1;
            if num_stats_new == 1 {
                let mut freq = self.mem.freq(stats) as u32;
                loop {
                    esc_freq >>= 1;
                    freq = (freq + 1) >> 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let s1 = mc.one_state();
                self.mem.copy_state(stats, s1);
                self.mem.set_freq(s1, freq as u8);
                self.found_state = s1;
                self.insert_node(stats.as_unit(), self.units2index[(n0 as usize) - 1] as u32);
                return;
            }
            let n1 = (num_stats_new + 1) >> 1;
            if n0 != n1 {
                let i0 = self.units2index[(n0 as usize) - 1] as u32;
                let i1 = self.units2index[(n1 as usize) - 1] as u32;
                if i0 != i1 {
                    if !self.free_list[i1 as usize].is_null() {
                        let ptr = self.remove_node(i1);
                        self.mem.set_stats(mc, ptr.as_states());
                        self.mem.copy_units(stats.as_unit(), ptr, n1);
                        self.insert_node(stats.as_unit(), i0);
                    } else {
                        self.split_block(stats.as_unit(), i0, i1);
                    }
                }
            }
        }
        let total = sum_freq + esc_freq - (esc_freq >> 1);
        self.mem.set_summ_freq(mc, total);
        self.found_state = self.mem.stats(mc);
    }

    fn make_esc_freq(&mut self, num_masked: u32, esc_freq: &mut u32) -> SeeSource {
        let num_stats = self.mem.num_stats(self.min_context);
        if num_stats != 256 {
            let (base_context_idx, see_table_hash) = self.calculate_see_table_hash(num_masked, num_stats);
            let see = &mut self.see[base_context_idx][see_table_hash];
            let summ = see.summ as u32;
            let r = summ >> see.shift as i32;
            see.summ = (summ - r) as u16;
            *esc_freq = r + (r == 0) as u32;
            SeeSource::Table(base_context_idx, see_table_hash)
        } else {
            *esc_freq = 1;
            SeeSource::Dummy
        }
    }

    fn get_see(&mut self, see_source: SeeSource) -> &mut See {
        match see_source {
            SeeSource::Dummy => &mut self.dummy_see,
            SeeSource::Table(i, k) => &mut self.see[i][k],
        }
    }

    fn calculate_see_table_hash(&self, num_masked: u32, num_stats: u32) -> (usize, usize) {
        let non_masked = num_stats - num_masked;
        let base_context_idx = self.ns2index[(non_masked as usize) - 1] as usize;
        let mc = self.min_context;
        let suffix_num_stats = self.mem.num_stats(self.mem.suffix(mc));
        let summ_freq = self.mem.summ_freq(mc);
        let context_hierarchy_hash = (non_masked < (suffix_num_stats - num_stats)) as usize;
        let freq_distribution_hash = 2 * (summ_freq < (11 * num_stats)) as usize;
        let symbol_masking_ratio_hash = 4 * (num_masked > non_masked) as usize;
        let symbol_characteristics_hash = self.hi_bits_flag as usize;
        (
            base_context_idx,
            context_hierarchy_hash + freq_distribution_hash + symbol_masking_ratio_hash + symbol_characteristics_hash,
        )
    }

    fn next_context(&mut self) {
        let successor = self.mem.successor(self.found_state);
        if self.order_fall == 0 && self.is_real_context(successor) {
            self.min_context = successor.context();
            self.max_context = successor.context();
        } else {
            self.update_model();
        }
    }

    fn update1(&mut self) {
        let mut s = self.found_state;
        let freq = self.mem.freq(s) as u32 + 4;
        let mc = self.min_context;
        let sum = self.mem.summ_freq(mc) + 4;
        self.mem.set_summ_freq(mc, sum);
        self.mem.set_freq(s, freq as u8);
        if freq > self.mem.freq(s.prev()) as u32 {
            self.mem.swap_states(s, s.prev());
            s = s.prev();
            self.found_state = s;
            if freq > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    fn update1_0(&mut self) {
        let s = self.found_state;
        let mc = self.min_context;
        let mut freq = self.mem.freq(s) as u32;
        let summ_freq = self.mem.summ_freq(mc);
        self.prev_success = ((2 * freq) > summ_freq) as u32;
        self.run_length += self.prev_success as i32;
        self.mem.set_summ_freq(mc, summ_freq + 4);
        freq += 4;
        self.mem.set_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    fn update2(&mut self) {
        let s = self.found_state;
        let mc = self.min_context;
        let freq = self.mem.freq(s) as u32 + 4;
        self.run_length = self.init_rl;
        let sum = self.mem.summ_freq(mc) + 4;
        self.mem.set_summ_freq(mc, sum);
        self.mem.set_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.update_model();
    }

    fn update_bin(&mut self, s: StateRef) {
        let freq = self.mem.freq(s);
        self.found_state = s;
        self.prev_success = 1;
        self.run_length += 1;
        self.mem.set_freq(s, freq + (freq < 128) as u8);
        self.next_context();
    }

    fn mask_symbols(&self, char_mask: &mut [u8; 256], stats: StateRef, num_stats: u32) {
        let mut s = stats;
        for _ in 0..num_stats {
            char_mask[self.mem.symbol(s) as usize] = 0;
            s = s.next();
        }
    }

    const fn hi_bits_flag3(symbol: u32) -> u32 {
        (symbol + 0xC0) >> (8 - 3) & (1 << 3)
    }

    const fn hi_bits_flag4(symbol: u32) -> u32 {
        (symbol + 0xC0) >> (8 - 4) & (1 << 4)
    }

    fn get_bin_summ(&mut self) -> &mut u16 {
        let state = self.min_context.one_state();
        let hi_bits_flag3 = Self::hi_bits_flag3(self.mem.symbol(self.found_state) as u32);
        let symbol = self.mem.symbol(state) as u32;
        let hi_bits_flag4 = Self::hi_bits_flag4(symbol);
        self.hi_bits_flag = hi_bits_flag3;
        let freq_bin_idx = self.mem.freq(state) as usize;
        let num_stats = self.mem.num_stats(self.mem.suffix(self.min_context)) as usize;
        let context_idx = (self.prev_success
            + ((self.run_length as u32 >> 26) & 0x20)
            + self.ns2bs_index[num_stats - 1] as u32
            + hi_bits_flag4
            + hi_bits_flag3) as usize;
        &mut self.bin_summ[freq_bin_idx - 1][context_idx]
    }

    fn decode_symbol(&mut self) -> io::Result<i32> {
        let mut char_mask: [u8; 256];
        let num_stats = self.mem.num_stats(self.min_context);
        if num_stats != 1 {
            let stats = self.mem.stats(self.min_context);
            let summ_freq = self.mem.summ_freq(self.min_context);
            let mut count = self.rc.get_threshold(summ_freq);
            let hi_cnt = count;
            let freq1 = self.mem.freq(stats) as u32;
            count = count.wrapping_sub(freq1);
            if (count as i32) < 0 {
                self.rc.decode_final(0, freq1)?;
                self.found_state = stats;
                let sym = self.mem.symbol(stats);
                self.update1_0();
                return Ok(sym as i32);
            }
            self.prev_success = 0;
            let mut s = stats;
            for _ in 1..num_stats {
                s = s.next();
                let freq = self.mem.freq(s) as u32;
                count = count.wrapping_sub(freq);
                if (count as i32) < 0 {
                    self.rc.decode_final(hi_cnt.wrapping_sub(count).wrapping_sub(freq), freq)?;
                    self.found_state = s;
                    let sym = self.mem.symbol(s);
                    self.update1();
                    return Ok(sym as i32);
                }
            }
            if hi_cnt >= summ_freq {
                return Ok(SYM_ERROR);
            }
            let hi_cnt = hi_cnt.wrapping_sub(count);
            self.rc.decode(hi_cnt, summ_freq.wrapping_sub(hi_cnt));
            self.hi_bits_flag = Self::hi_bits_flag3(self.mem.symbol(self.found_state) as u32);
            char_mask = [u8::MAX; 256];
            self.mask_symbols(&mut char_mask, stats, num_stats);
        } else {
            let s = self.min_context.one_state();
            let range = self.rc.range;
            let code = self.rc.code;
            let prob = self.get_bin_summ();
            let mut pr: u32 = *prob as u32;
            let size0: u32 = (range >> 14) * pr;
            pr = ppmd_update_prob_1(pr);
            if code < size0 {
                *prob = (pr + (1 << PPMD_INT_BITS)) as u16;
                self.rc.decode_bit_0(size0)?;
                let sym = self.mem.symbol(s);
                self.update_bin(s);
                return Ok(sym as i32);
            }
            *prob = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;
            self.rc.decode_bit_1(size0);
            char_mask = [u8::MAX; 256];
            char_mask[self.mem.symbol(s) as usize] = 0;
            self.prev_success = 0;
        }
        loop {
            self.rc.normalize_remote()?;
            let mut mc = self.min_context;
            let num_masked = self.mem.num_stats(mc);
            while self.mem.num_stats(mc) == num_masked {
                self.order_fall += 1;
                if self.mem.suffix(mc).is_null() {
                    return Ok(SYM_END);
                }
                mc = self.mem.suffix(mc);
            }
            let stats = self.mem.stats(mc);
            let num_stats = self.mem.num_stats(mc);
            self.min_context = mc;
            let mut hi_cnt = 0u32;
            let mut st = stats;
            for _ in 0..num_stats {
                hi_cnt += (self.mem.freq(st) & char_mask[self.mem.symbol(st) as usize]) as u32;
                st = st.next();
            }
            let mut freq_sum = 0u32;
            let see_source = self.make_esc_freq(num_masked, &mut freq_sum);
            freq_sum += hi_cnt;
            let mut count = self.rc.get_threshold(freq_sum);
            if count < hi_cnt {
                hi_cnt = count;
                let mut s = stats;
                let mut freq = 0u32;
                let mut st = stats;
                for _ in 0..num_stats {
                    freq = (self.mem.freq(st) & char_mask[self.mem.symbol(st) as usize]) as u32;
                    count = count.wrapping_sub(freq);
                    if (count as i32) < 0 {
                        break;
                    }
                    s = st.next();
                    st = st.next();
                }
                self.rc.decode_final(hi_cnt.wrapping_sub(count).wrapping_sub(freq), freq)?;
                let see = self.get_see(see_source);
                see.update();
                self.found_state = s;
                let sym = self.mem.symbol(s);
                self.update2();
                return Ok(sym as i32);
            }
            if count >= freq_sum {
                return Ok(SYM_ERROR);
            }
            self.rc.decode(hi_cnt, freq_sum - hi_cnt);
            let see = self.get_see(see_source);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            self.mask_symbols(&mut char_mask, stats, num_stats);
        }
    }
}

/// PPMd7 디코더. 7z PPMd 코더의 스트림을 푼다.
pub struct Ppmd7Decoder<R: Read> {
    model: Model<R>,
    buf: Vec<u8>,
    pos: usize,
    finished: bool,
}

impl<R: Read> Ppmd7Decoder<R> {
    pub fn new(reader: R, order: u32, mem_size: u32) -> io::Result<Self> {
        if !(2..=64).contains(&order) || !(2048..=u32::MAX - 36).contains(&mem_size) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "ppmd7: invalid parameters"));
        }
        let rc = RangeDecoder::new(reader)?;
        Ok(Self {
            model: Model::construct(rc, order, mem_size)?,
            buf: Vec::new(),
            pos: 0,
            finished: false,
        })
    }
}

impl<R: Read> Read for Ppmd7Decoder<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            if self.finished {
                return Ok(0);
            }
            self.buf.clear();
            self.pos = 0;
            match self.model.decode_symbol()? {
                SYM_END => {
                    self.finished = true;
                    return Ok(0);
                }
                SYM_ERROR => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "ppmd7: decode error"));
                }
                sym => self.buf.push(sym as u8),
            }
        }
        let count = (self.buf.len() - self.pos).min(out.len());
        out[..count].copy_from_slice(&self.buf[self.pos..self.pos + count]);
        self.pos += count;
        Ok(count)
    }
}
