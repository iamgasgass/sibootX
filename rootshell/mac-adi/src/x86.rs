//! An interpreter for the part of x86-64 that compiled integer code uses: the
//! general instructions and SSE2's integer ones (with SSSE3's `pshufb`). No
//! x87, no floating point, no system instructions: an instruction outside the
//! set stops the run with [`Fault`], it is never skipped.
//!
//! Memory is one block at a fixed guest address, so every access is a single
//! bounds check. Nothing here is generated at run time: it needs no JIT.

/// Why the guest stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// An access outside the guest's memory.
    Memory { rip: u64, address: u64 },
    /// An instruction the interpreter doesn't have (its first bytes).
    Instruction { rip: u64, bytes: [u8; 8] },
    /// A division by zero, or one whose quotient doesn't fit.
    Divide { rip: u64 },
    /// More instructions than a call is allowed.
    Budget,
    /// What the guest asked of the system can't be answered.
    Import(String),
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Memory { rip, address } => write!(f, "bad access to {address:#x} at {rip:#x}"),
            Fault::Instruction { rip, bytes } => write!(f, "unknown instruction {bytes:02x?} at {rip:#x}"),
            Fault::Divide { rip } => write!(f, "division error at {rip:#x}"),
            Fault::Budget => write!(f, "the call didn't end"),
            Fault::Import(what) => write!(f, "{what}"),
        }
    }
}

type R<T> = Result<T, Fault>;

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;

/// The guest's memory: `len` bytes from the guest address `base`.
pub struct Memory {
    base: u64,
    bytes: Vec<u8>,
}

impl Memory {
    pub fn new(base: u64, len: usize) -> Self {
        Memory { base, bytes: vec![0; len] }
    }

    #[inline(always)]
    fn at(&self, address: u64, n: usize) -> Option<usize> {
        let offset = address.wrapping_sub(self.base);
        // `len` is far below u64::MAX, so `len - n` can't wrap for the small `n` used here.
        if offset <= (self.bytes.len() as u64).wrapping_sub(n as u64) && n <= self.bytes.len() {
            Some(offset as usize)
        } else {
            None
        }
    }

    pub fn slice(&self, address: u64, n: usize) -> Option<&[u8]> {
        self.at(address, n).map(|o| &self.bytes[o..o + n])
    }

    pub fn slice_mut(&mut self, address: u64, n: usize) -> Option<&mut [u8]> {
        self.at(address, n).map(|o| &mut self.bytes[o..o + n])
    }

    /// The bytes from `address` up to (not including) the first zero.
    pub fn c_string(&self, address: u64, max: usize) -> Option<&[u8]> {
        let start = self.at(address, 1)?;
        let end = self.bytes.len().min(start + max);
        let n = self.bytes[start..end].iter().position(|&b| b == 0)?;
        Some(&self.bytes[start..start + n])
    }
}

macro_rules! int_access {
    ($read:ident, $write:ident, $t:ty) => {
        impl Memory {
            #[inline(always)]
            pub fn $read(&self, address: u64) -> Option<$t> {
                const N: usize = std::mem::size_of::<$t>();
                let o = self.at(address, N)?;
                let mut b = [0u8; N];
                b.copy_from_slice(&self.bytes[o..o + N]);
                Some(<$t>::from_le_bytes(b))
            }
            #[inline(always)]
            pub fn $write(&mut self, address: u64, value: $t) -> Option<()> {
                const N: usize = std::mem::size_of::<$t>();
                let o = self.at(address, N)?;
                self.bytes[o..o + N].copy_from_slice(&value.to_le_bytes());
                Some(())
            }
        }
    };
}
int_access!(r8, w8, u8);
int_access!(r16, w16, u16);
int_access!(r32, w32, u32);
int_access!(r64, w64, u64);
int_access!(r128, w128, u128);

/// What the flags were last set by: they are worked out when something reads
/// them, which few instructions do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flags {
    /// `bits` holds them all.
    Known,
    Logic,
    Add,
    Sub,
}

const CF: u32 = 1;
const PF: u32 = 4;
const AF: u32 = 0x10;
const ZF: u32 = 0x40;
const SF: u32 = 0x80;
const DF: u32 = 0x400;
const OF: u32 = 0x800;
const ARITH: u32 = CF | PF | AF | ZF | SF | OF;

pub struct Cpu {
    pub r: [u64; 16],
    pub x: [u128; 16],
    pub rip: u64,
    flags: Flags,
    bits: u32,
    size: u32,
    a: u64,
    b: u64,
    res: u64,
    /// Instructions run, which `rdtsc` answers with.
    pub count: u64,
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

/// A decoded ModR/M operand.
#[derive(Clone, Copy)]
enum Rm {
    Reg(usize),
    Mem(u64),
}

#[inline(always)]
fn mask(size: u32) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

#[inline(always)]
fn sext(v: u64, size: u32) -> u64 {
    match size {
        1 => v as u8 as i8 as i64 as u64,
        2 => v as u16 as i16 as i64 as u64,
        4 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

#[inline(always)]
fn top(v: u64, size: u32) -> bool {
    (v >> (size * 8 - 1)) & 1 != 0
}

/// Applies `f` to each lane of `a` and `b`.
macro_rules! lanes {
    ($a:expr, $b:expr, $t:ty, $f:expr) => {{
        const N: usize = std::mem::size_of::<$t>();
        let (a, b) = ($a.to_le_bytes(), $b.to_le_bytes());
        let mut out = [0u8; 16];
        let f = $f;
        let mut i = 0;
        while i < 16 {
            let (mut p, mut q) = ([0u8; N], [0u8; N]);
            p.copy_from_slice(&a[i..i + N]);
            q.copy_from_slice(&b[i..i + N]);
            let v: $t = f(<$t>::from_le_bytes(p), <$t>::from_le_bytes(q));
            out[i..i + N].copy_from_slice(&v.to_le_bytes());
            i += N;
        }
        u128::from_le_bytes(out)
    }};
}

struct Prefixes {
    rex: u8,
    operand: bool,
    rep: bool,
    repne: bool,
    address32: bool,
}

impl Cpu {
    pub fn new() -> Self {
        Cpu {
            r: [0; 16],
            x: [0; 16],
            rip: 0,
            flags: Flags::Known,
            bits: 0,
            size: 8,
            a: 0,
            b: 0,
            res: 0,
            count: 0,
        }
    }

    // ---- Flags

    #[inline(always)]
    fn cf(&self) -> bool {
        match self.flags {
            Flags::Known => self.bits & CF != 0,
            Flags::Logic => false,
            Flags::Add => self.res < self.a,
            Flags::Sub => self.a < self.b,
        }
    }

    #[inline(always)]
    fn zf(&self) -> bool {
        if self.flags == Flags::Known {
            self.bits & ZF != 0
        } else {
            self.res == 0
        }
    }

    #[inline(always)]
    fn sf(&self) -> bool {
        if self.flags == Flags::Known {
            self.bits & SF != 0
        } else {
            top(self.res, self.size)
        }
    }

    #[inline(always)]
    fn of(&self) -> bool {
        match self.flags {
            Flags::Known => self.bits & OF != 0,
            Flags::Logic => false,
            Flags::Add => top((self.a ^ self.res) & (self.b ^ self.res), self.size),
            Flags::Sub => top((self.a ^ self.b) & (self.a ^ self.res), self.size),
        }
    }

    fn pf(&self) -> bool {
        if self.flags == Flags::Known {
            self.bits & PF != 0
        } else {
            (self.res as u8).count_ones() & 1 == 0
        }
    }

    fn af(&self) -> bool {
        match self.flags {
            Flags::Known => self.bits & AF != 0,
            Flags::Logic => false,
            _ => (self.a ^ self.b ^ self.res) & 0x10 != 0,
        }
    }

    /// Every arithmetic flag, as RFLAGS holds them (and DF).
    pub fn rflags(&self) -> u32 {
        let on = |f: bool, bit: u32| if f { bit } else { 0 };
        on(self.cf(), CF)
            | on(self.pf(), PF)
            | on(self.af(), AF)
            | on(self.zf(), ZF)
            | on(self.sf(), SF)
            | on(self.of(), OF)
            | (self.bits & DF)
            | 0x202
    }

    pub fn set_rflags(&mut self, v: u32) {
        self.bits = v & (ARITH | DF);
        self.flags = Flags::Known;
    }

    #[inline(always)]
    fn logic(&mut self, res: u64, size: u32) {
        self.flags = Flags::Logic;
        self.res = res;
        self.size = size;
    }

    /// Flags of a result with a carry and an overflow worked out by the caller.
    fn known(&mut self, res: u64, size: u32, cf: bool, of: bool, af: bool) {
        let on = |f: bool, bit: u32| if f { bit } else { 0 };
        self.bits = (self.bits & DF)
            | on(cf, CF)
            | on((res as u8).count_ones() & 1 == 0, PF)
            | on(af, AF)
            | on(res & mask(size) == 0, ZF)
            | on(top(res, size), SF)
            | on(of, OF);
        self.flags = Flags::Known;
    }

    #[inline(always)]
    fn condition(&self, code: u8) -> bool {
        let v = match code >> 1 {
            0 => self.of(),
            1 => self.cf(),
            2 => self.zf(),
            3 => self.cf() || self.zf(),
            4 => self.sf(),
            5 => self.pf(),
            6 => self.sf() != self.of(),
            _ => self.zf() || self.sf() != self.of(),
        };
        v != (code & 1 != 0)
    }

    // ---- Arithmetic (`a` and `b` already cut to `size`)

    #[inline(always)]
    fn alu(&mut self, op: u8, a: u64, b: u64, size: u32) -> u64 {
        let m = mask(size);
        match op {
            0 | 5 | 7 => {
                let res = if op == 0 { a.wrapping_add(b) } else { a.wrapping_sub(b) } & m;
                self.flags = if op == 0 { Flags::Add } else { Flags::Sub };
                self.a = a;
                self.b = b;
                self.res = res;
                self.size = size;
                res
            }
            2 | 3 => {
                let carry = self.cf() as u64;
                if op == 2 {
                    let res = a.wrapping_add(b).wrapping_add(carry) & m;
                    let cf = a as u128 + b as u128 + carry as u128 > m as u128;
                    self.known(res, size, cf, top((a ^ res) & (b ^ res), size), (a ^ b ^ res) & 0x10 != 0);
                    res
                } else {
                    let res = a.wrapping_sub(b).wrapping_sub(carry) & m;
                    let cf = (a as u128) < b as u128 + carry as u128;
                    self.known(res, size, cf, top((a ^ b) & (a ^ res), size), (a ^ b ^ res) & 0x10 != 0);
                    res
                }
            }
            _ => {
                let res = match op {
                    1 => a | b,
                    4 => a & b,
                    _ => a ^ b,
                };
                self.logic(res, size);
                res
            }
        }
    }

    /// `inc` and `dec` leave the carry alone.
    fn step_by_one(&mut self, v: u64, size: u32, down: bool) -> u64 {
        let carry = self.cf();
        let res = if down { v.wrapping_sub(1) } else { v.wrapping_add(1) } & mask(size);
        let of = if down { v == 1 << (size * 8 - 1) } else { res == 1 << (size * 8 - 1) };
        self.known(res, size, carry, of, (v ^ 1 ^ res) & 0x10 != 0);
        res
    }

    fn shift(&mut self, op: u8, v: u64, count: u8, size: u32) -> u64 {
        let bits = size * 8;
        let n = (count & if size == 8 { 63 } else { 31 }) as u32;
        if n == 0 {
            return v;
        }
        let m = mask(size);
        match op {
            0 | 1 => {
                // rol, ror: only CF and OF change.
                let k = n % bits;
                let res = if k == 0 {
                    v
                } else if op == 0 {
                    (v << k | v >> (bits - k)) & m
                } else {
                    (v >> k | v << (bits - k)) & m
                };
                let (cf, of) = if op == 0 {
                    let c = res & 1 != 0;
                    (c, top(res, size) != c)
                } else {
                    (top(res, size), top(res, size) != ((res >> (bits - 2)) & 1 != 0))
                };
                self.only_cf_of(cf, of);
                res
            }
            2 | 3 => {
                // rcl, rcr: through the carry, a bit at a time.
                let mut v = v;
                let mut c = self.cf();
                for _ in 0..n % (bits + 1) {
                    if op == 2 {
                        let out = top(v, size);
                        v = (v << 1 | c as u64) & m;
                        c = out;
                    } else {
                        let out = v & 1 != 0;
                        v = v >> 1 | (c as u64) << (bits - 1);
                        c = out;
                    }
                }
                let of = if op == 2 { top(v, size) != c } else { top(v, size) != ((v >> (bits - 2)) & 1 != 0) };
                self.only_cf_of(c, of);
                v
            }
            4 | 6 => {
                let res = if n >= bits { 0 } else { (v << n) & m };
                let cf = n <= bits && (v >> (bits - n)) & 1 != 0;
                self.known(res, size, cf, top(res, size) != cf, false);
                res
            }
            5 => {
                let res = if n >= bits { 0 } else { v >> n };
                let cf = n <= bits && (v >> (n - 1)) & 1 != 0;
                self.known(res, size, cf, top(v, size), false);
                res
            }
            _ => {
                let s = sext(v, size) as i64;
                let res = (s >> n.min(63)) as u64 & m;
                let cf = (s >> (n - 1).min(63)) & 1 != 0;
                self.known(res, size, cf, false, false);
                res
            }
        }
    }

    fn only_cf_of(&mut self, cf: bool, of: bool) {
        let mut f = self.rflags() & !(CF | OF);
        if cf {
            f |= CF;
        }
        if of {
            f |= OF;
        }
        self.set_rflags(f);
    }

    fn imul(&mut self, a: u64, b: u64, size: u32) -> u64 {
        let wide = (sext(a, size) as i64 as i128) * (sext(b, size) as i64 as i128);
        let res = wide as u64 & mask(size);
        let over = wide != sext(res, size) as i64 as i128;
        self.known(res, size, over, over, false);
        res
    }

    // ---- Registers

    #[inline(always)]
    fn reg(&self, n: usize, size: u32, rex: u8) -> u64 {
        if size == 1 && rex == 0 && (4..8).contains(&n) {
            return (self.r[n - 4] >> 8) & 0xff;
        }
        self.r[n] & mask(size)
    }

    #[inline(always)]
    fn set_reg(&mut self, n: usize, v: u64, size: u32, rex: u8) {
        match size {
            8 => self.r[n] = v,
            4 => self.r[n] = v & 0xffff_ffff,
            2 => self.r[n] = self.r[n] & !0xffff | (v & 0xffff),
            _ => {
                if rex == 0 && (4..8).contains(&n) {
                    self.r[n - 4] = self.r[n - 4] & !0xff00 | (v & 0xff) << 8;
                } else {
                    self.r[n] = self.r[n] & !0xff | (v & 0xff);
                }
            }
        }
    }

    // ---- Memory

    #[inline(always)]
    fn bad(&self, address: u64) -> Fault {
        Fault::Memory { rip: self.rip, address }
    }

    #[inline(always)]
    fn load(&self, m: &Memory, address: u64, size: u32) -> R<u64> {
        match size {
            1 => m.r8(address).map(u64::from),
            2 => m.r16(address).map(u64::from),
            4 => m.r32(address).map(u64::from),
            _ => m.r64(address),
        }
        .ok_or_else(|| self.bad(address))
    }

    #[inline(always)]
    fn store(&self, m: &mut Memory, address: u64, v: u64, size: u32) -> R<()> {
        match size {
            1 => m.w8(address, v as u8),
            2 => m.w16(address, v as u16),
            4 => m.w32(address, v as u32),
            _ => m.w64(address, v),
        }
        .ok_or_else(|| self.bad(address))
    }

    pub fn push(&mut self, m: &mut Memory, v: u64) -> R<()> {
        let sp = self.r[RSP].wrapping_sub(8);
        self.store(m, sp, v, 8)?;
        self.r[RSP] = sp;
        Ok(())
    }

    pub fn pop(&mut self, m: &Memory) -> R<u64> {
        let v = self.load(m, self.r[RSP], 8)?;
        self.r[RSP] = self.r[RSP].wrapping_add(8);
        Ok(v)
    }

    #[inline(always)]
    fn read_rm(&self, m: &Memory, rm: Rm, size: u32, rex: u8) -> R<u64> {
        match rm {
            Rm::Reg(n) => Ok(self.reg(n, size, rex)),
            Rm::Mem(a) => self.load(m, a, size),
        }
    }

    #[inline(always)]
    fn write_rm(&mut self, m: &mut Memory, rm: Rm, v: u64, size: u32, rex: u8) -> R<()> {
        match rm {
            Rm::Reg(n) => {
                self.set_reg(n, v, size, rex);
                Ok(())
            }
            Rm::Mem(a) => self.store(m, a, v, size),
        }
    }

    fn read_x(&self, m: &Memory, rm: Rm) -> R<u128> {
        match rm {
            Rm::Reg(n) => Ok(self.x[n]),
            Rm::Mem(a) => m.r128(a).ok_or_else(|| self.bad(a)),
        }
    }

    // ---- Running

    /// Runs until `rip` leaves the guest's memory (a call to an import, or the
    /// return address a call was started with) or `budget` runs out.
    pub fn run(&mut self, m: &mut Memory, budget: u64) -> R<()> {
        let end = self.count.saturating_add(budget);
        while m.at(self.rip, 1).is_some() {
            if self.count >= end {
                return Err(Fault::Budget);
            }
            self.count += 1;
            self.step(m)?;
        }
        Ok(())
    }

    fn unknown(&self, m: &Memory) -> Fault {
        let mut bytes = [0u8; 8];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = m.r8(self.rip.wrapping_add(i as u64)).unwrap_or(0);
        }
        Fault::Instruction { rip: self.rip, bytes }
    }

    /// One instruction. A fault leaves `rip` on it.
    pub fn step(&mut self, m: &mut Memory) -> R<()> {
        let mut p = self.rip;
        macro_rules! byte {
            () => {{
                let b = m.r8(p).ok_or_else(|| self.bad(p))?;
                p = p.wrapping_add(1);
                b
            }};
        }
        let mut pre = Prefixes { rex: 0, operand: false, rep: false, repne: false, address32: false };
        let mut op = byte!();
        loop {
            match op {
                0x66 => pre.operand = true,
                0xf2 => pre.repne = true,
                0xf3 => pre.rep = true,
                0xf0 | 0x2e | 0x36 | 0x3e | 0x26 => {}
                0x67 => pre.address32 = true,
                0x40..=0x4f => {
                    pre.rex = op;
                    op = byte!();
                    break;
                }
                _ => break,
            }
            op = byte!();
        }
        let rex = pre.rex;
        let wide = rex & 8 != 0;
        let osz: u32 = if wide {
            8
        } else if pre.operand {
            2
        } else {
            4
        };
        let (rex_r, rex_b) = (((rex & 4) as usize) << 1, ((rex & 1) as usize) << 3);

        // ModR/M: (operand, reg field). `$imm`: the immediate's bytes that follow it, for rip-relative ones.
        macro_rules! modrm {
            ($imm:expr) => {{
                let b = byte!();
                let reg = ((b >> 3) & 7) as usize | rex_r;
                let mode = b >> 6;
                let low = (b & 7) as usize;
                let rm = if mode == 3 {
                    Rm::Reg(low | rex_b)
                } else {
                    let mut address;
                    if low == 4 {
                        let sib = byte!();
                        let index = ((sib >> 3) & 7) as usize | ((rex & 2) as usize) << 2;
                        let base = (sib & 7) as usize;
                        address = if base == 5 && mode == 0 {
                            let d = m.r32(p).ok_or_else(|| self.bad(p))? as i32 as i64 as u64;
                            p = p.wrapping_add(4);
                            d
                        } else {
                            self.r[base | rex_b]
                        };
                        if index != 4 {
                            address = address.wrapping_add(self.r[index] << (sib >> 6));
                        }
                    } else if low == 5 && mode == 0 {
                        let d = m.r32(p).ok_or_else(|| self.bad(p))? as i32 as i64 as u64;
                        p = p.wrapping_add(4);
                        address = p.wrapping_add($imm as u64).wrapping_add(d);
                    } else {
                        address = self.r[low | rex_b];
                    }
                    if mode == 1 {
                        address = address.wrapping_add(byte!() as i8 as i64 as u64);
                    } else if mode == 2 {
                        let d = m.r32(p).ok_or_else(|| self.bad(p))? as i32 as i64 as u64;
                        p = p.wrapping_add(4);
                        address = address.wrapping_add(d);
                    }
                    if pre.address32 {
                        address &= 0xffff_ffff;
                    }
                    Rm::Mem(address)
                };
                (rm, reg)
            }};
        }
        // An immediate of `size` bytes (4 for 8), sign-extended.
        macro_rules! imm {
            ($size:expr) => {{
                let n: u32 = $size;
                match n {
                    1 => byte!() as i8 as i64 as u64,
                    2 => {
                        let v = m.r16(p).ok_or_else(|| self.bad(p))? as i16 as i64 as u64;
                        p = p.wrapping_add(2);
                        v
                    }
                    _ => {
                        let v = m.r32(p).ok_or_else(|| self.bad(p))? as i32 as i64 as u64;
                        p = p.wrapping_add(4);
                        v
                    }
                }
            }};
        }

        match op {
            0x00..=0x3f if op & 7 < 6 => {
                let kind = op >> 3;
                let size = if op & 1 == 0 { 1 } else { osz };
                if op & 7 >= 4 {
                    let b = imm!(size) & mask(size);
                    let v = self.alu(kind, self.r[RAX] & mask(size), b, size);
                    if kind != 7 {
                        self.set_reg(RAX, v, size, 1);
                    }
                } else {
                    let (rm, reg) = modrm!(0);
                    let e = self.read_rm(m, rm, size, rex)?;
                    let g = self.reg(reg, size, rex);
                    if op & 2 == 0 {
                        let v = self.alu(kind, e, g, size);
                        if kind != 7 {
                            self.write_rm(m, rm, v, size, rex)?;
                        }
                    } else {
                        let v = self.alu(kind, g, e, size);
                        if kind != 7 {
                            self.set_reg(reg, v, size, rex);
                        }
                    }
                }
            }
            0x50..=0x57 if !pre.operand => {
                let v = self.r[(op & 7) as usize | rex_b];
                self.push(m, v)?;
            }
            0x58..=0x5f if !pre.operand => {
                let v = self.pop(m)?;
                self.r[(op & 7) as usize | rex_b] = v;
            }
            0x63 => {
                let (rm, reg) = modrm!(0);
                let v = sext(self.read_rm(m, rm, if osz == 2 { 2 } else { 4 }, rex)?, if osz == 2 { 2 } else { 4 });
                self.set_reg(reg, v, osz, rex);
            }
            0x68 | 0x6a if !pre.operand => {
                let v = imm!(if op == 0x68 { 4 } else { 1 });
                self.push(m, v)?;
            }
            0x69 | 0x6b => {
                let n = if op == 0x6b { 1 } else { osz.min(4) };
                let (rm, reg) = modrm!(n);
                let e = self.read_rm(m, rm, osz, rex)?;
                let i = imm!(n) & mask(osz);
                let v = self.imul(e, i, osz);
                self.set_reg(reg, v, osz, rex);
            }
            0x70..=0x7f => {
                let d = imm!(1);
                if self.condition(op & 15) {
                    p = p.wrapping_add(d);
                }
            }
            0x80 | 0x81 | 0x83 => {
                let size = if op == 0x80 { 1 } else { osz };
                let n = if op == 0x81 { osz.min(4) } else { 1 };
                let (rm, reg) = modrm!(n);
                let kind = (reg & 7) as u8;
                let e = self.read_rm(m, rm, size, rex)?;
                let i = imm!(n) & mask(size);
                let v = self.alu(kind, e, i, size);
                if kind != 7 {
                    self.write_rm(m, rm, v, size, rex)?;
                }
            }
            0x84 | 0x85 => {
                let size = if op == 0x84 { 1 } else { osz };
                let (rm, reg) = modrm!(0);
                let v = self.read_rm(m, rm, size, rex)? & self.reg(reg, size, rex);
                self.logic(v, size);
            }
            0x86 | 0x87 => {
                let size = if op == 0x86 { 1 } else { osz };
                let (rm, reg) = modrm!(0);
                let e = self.read_rm(m, rm, size, rex)?;
                let g = self.reg(reg, size, rex);
                self.write_rm(m, rm, g, size, rex)?;
                self.set_reg(reg, e, size, rex);
            }
            0x88 | 0x89 => {
                let size = if op == 0x88 { 1 } else { osz };
                let (rm, reg) = modrm!(0);
                let g = self.reg(reg, size, rex);
                self.write_rm(m, rm, g, size, rex)?;
            }
            0x8a | 0x8b => {
                let size = if op == 0x8a { 1 } else { osz };
                let (rm, reg) = modrm!(0);
                let e = self.read_rm(m, rm, size, rex)?;
                self.set_reg(reg, e, size, rex);
            }
            0x8d => {
                let (rm, reg) = modrm!(0);
                match rm {
                    Rm::Mem(a) => self.set_reg(reg, a, osz, rex),
                    Rm::Reg(_) => return Err(self.unknown(m)),
                }
            }
            0x8f if !pre.operand => {
                // The address is worked out after rsp has moved.
                self.r[RSP] = self.r[RSP].wrapping_add(8);
                let decoded = (|| -> R<(Rm, usize)> { Ok(modrm!(0)) })();
                let old = self.r[RSP].wrapping_sub(8);
                let (rm, _) = match decoded {
                    Ok(d) => d,
                    Err(e) => {
                        self.r[RSP] = old;
                        return Err(e);
                    }
                };
                let v = self.load(m, old, 8)?;
                self.write_rm(m, rm, v, 8, rex)?;
            }
            0x90 if rex & 1 == 0 => {}
            0x90..=0x97 => {
                let n = (op & 7) as usize | rex_b;
                let (a, b) = (self.reg(RAX, osz, 1), self.reg(n, osz, 1));
                self.set_reg(RAX, b, osz, 1);
                self.set_reg(n, a, osz, 1);
            }
            0x98 => {
                let v = sext(self.r[RAX], osz / 2);
                self.set_reg(RAX, v, osz, 1);
            }
            0x99 => {
                let v = if top(self.r[RAX] & mask(osz), osz) { u64::MAX } else { 0 };
                self.set_reg(RDX, v, osz, 1);
            }
            0x9c if !pre.operand => {
                let f = self.rflags() as u64;
                self.push(m, f)?;
            }
            0x9d if !pre.operand => {
                let f = self.pop(m)?;
                self.set_rflags(f as u32);
            }
            0x9e => {
                let ah = (self.r[RAX] >> 8) as u32 & (CF | PF | AF | ZF | SF);
                let keep = self.rflags() & (OF | DF);
                self.set_rflags(ah | keep);
            }
            0x9f => {
                let f = self.rflags() & (CF | PF | AF | ZF | SF) | 2;
                self.r[RAX] = self.r[RAX] & !0xff00 | (f as u64) << 8;
            }
            0xa0..=0xa3 => {
                let a = m.r64(p).ok_or_else(|| self.bad(p))?;
                p = p.wrapping_add(8);
                let size = if op & 1 == 0 { 1 } else { osz };
                if op < 0xa2 {
                    let v = self.load(m, a, size)?;
                    self.set_reg(RAX, v, size, 1);
                } else {
                    self.store(m, a, self.r[RAX], size)?;
                }
            }
            0xa4..=0xa7 | 0xaa..=0xaf => {
                self.string(m, op, if op & 1 == 0 { 1 } else { osz }, pre.rep, pre.repne)?;
            }
            0xa8 | 0xa9 => {
                let size = if op == 0xa8 { 1 } else { osz };
                let i = imm!(size) & mask(size);
                self.logic(self.r[RAX] & i, size);
            }
            0xb0..=0xb7 => {
                let i = byte!() as u64;
                self.set_reg((op & 7) as usize | rex_b, i, 1, rex);
            }
            0xb8..=0xbf => {
                let v = if wide {
                    let v = m.r64(p).ok_or_else(|| self.bad(p))?;
                    p = p.wrapping_add(8);
                    v
                } else {
                    imm!(osz)
                };
                self.set_reg((op & 7) as usize | rex_b, v, osz, 1);
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let by_imm = op < 0xd0;
                let (rm, reg) = modrm!(by_imm as u64);
                let e = self.read_rm(m, rm, size, rex)?;
                let n = if by_imm {
                    byte!()
                } else if op < 0xd2 {
                    1
                } else {
                    self.r[RCX] as u8
                };
                let v = self.shift((reg & 7) as u8, e, n, size);
                self.write_rm(m, rm, v, size, rex)?;
            }
            0xc2 | 0xc3 => {
                let extra = if op == 0xc2 { m.r16(p).ok_or_else(|| self.bad(p))? as u64 } else { 0 };
                p = self.pop(m)?;
                self.r[RSP] = self.r[RSP].wrapping_add(extra);
            }
            0xc6 | 0xc7 => {
                let size = if op == 0xc6 { 1 } else { osz };
                let (rm, reg) = modrm!(size.min(4));
                if reg & 7 != 0 {
                    return Err(self.unknown(m));
                }
                let i = imm!(size);
                self.write_rm(m, rm, i, size, rex)?;
            }
            0xc9 => {
                let bp = self.r[RBP];
                let v = self.load(m, bp, 8)?;
                self.r[RSP] = bp.wrapping_add(8);
                self.r[RBP] = v;
            }
            0xe0..=0xe3 => {
                let d = imm!(1);
                let take = if op == 0xe3 {
                    self.r[RCX] == 0
                } else {
                    self.r[RCX] = self.r[RCX].wrapping_sub(1);
                    self.r[RCX] != 0 && (op == 0xe2 || self.zf() == (op == 0xe1))
                };
                if take {
                    p = p.wrapping_add(d);
                }
            }
            0xe8 => {
                let d = imm!(4);
                self.push(m, p)?;
                p = p.wrapping_add(d);
            }
            0xe9 => {
                let d = imm!(4);
                p = p.wrapping_add(d);
            }
            0xeb => {
                let d = imm!(1);
                p = p.wrapping_add(d);
            }
            0xf5 | 0xf8 | 0xf9 => {
                let f = self.rflags();
                self.set_rflags(match op {
                    0xf5 => f ^ CF,
                    0xf8 => f & !CF,
                    _ => f | CF,
                });
            }
            0xfc => self.bits &= !DF,
            0xfd => self.bits |= DF,
            0xf6 | 0xf7 => {
                let size = if op == 0xf6 { 1 } else { osz };
                // Only `test` has an immediate.
                let is_test = m.r8(p).ok_or_else(|| self.bad(p))? & 0x30 == 0;
                let (rm, reg) = modrm!(if is_test { size.min(4) } else { 0 });
                let e = self.read_rm(m, rm, size, rex)?;
                match reg & 7 {
                    0 | 1 => {
                        let i = imm!(size) & mask(size);
                        self.logic(e & i, size);
                    }
                    2 => self.write_rm(m, rm, !e, size, rex)?,
                    3 => {
                        let v = self.alu(5, 0, e, size);
                        self.write_rm(m, rm, v, size, rex)?;
                    }
                    4 | 5 => self.multiply(e, size, reg & 7 == 5),
                    _ => self.divide(e, size, reg & 7 == 7)?,
                }
            }
            0xfe | 0xff => {
                let size = if op == 0xfe { 1 } else { osz };
                let (rm, reg) = modrm!(0);
                match reg & 7 {
                    0 | 1 => {
                        let e = self.read_rm(m, rm, size, rex)?;
                        let v = self.step_by_one(e, size, reg & 7 == 1);
                        self.write_rm(m, rm, v, size, rex)?;
                    }
                    2 if op == 0xff => {
                        let to = self.read_rm(m, rm, 8, rex)?;
                        self.push(m, p)?;
                        p = to;
                    }
                    4 if op == 0xff => p = self.read_rm(m, rm, 8, rex)?,
                    6 if op == 0xff && !pre.operand => {
                        let v = self.read_rm(m, rm, 8, rex)?;
                        self.push(m, v)?;
                    }
                    _ => return Err(self.unknown(m)),
                }
            }
            0x0f => {
                let op = byte!();
                match op {
                    0x18..=0x1f => {
                        let _ = modrm!(0);
                    }
                    0x31 => {
                        // Counted, not timed: the guest sees a clock that only goes forward.
                        let t = self.count.wrapping_mul(3);
                        self.r[RAX] = t & 0xffff_ffff;
                        self.r[RDX] = t >> 32;
                    }
                    0x40..=0x4f => {
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, osz, rex)?;
                        // A 32-bit cmov clears the high half even when it doesn't move.
                        let v = if self.condition(op & 15) { e } else { self.reg(reg, osz, 1) };
                        self.set_reg(reg, v, osz, 1);
                    }
                    0x80..=0x8f => {
                        let d = imm!(4);
                        if self.condition(op & 15) {
                            p = p.wrapping_add(d);
                        }
                    }
                    0x90..=0x9f => {
                        let (rm, _) = modrm!(0);
                        let v = self.condition(op & 15) as u64;
                        self.write_rm(m, rm, v, 1, rex)?;
                    }
                    0xa2 => {
                        // A processor with SSE2 and nothing newer.
                        let leaf = self.r[RAX] as u32;
                        let (a, b, c, d) = match leaf {
                            0 => (1u32, 0x756e_6547u32, 0x6c65_746eu32, 0x4965_6e69u32),
                            1 => (0x0001_06a0, 0x0001_0800, 0, 0x0780_a911),
                            _ => (0, 0, 0, 0),
                        };
                        (self.r[RAX], self.r[3], self.r[RCX], self.r[RDX]) = (a as u64, b as u64, c as u64, d as u64);
                    }
                    0xa3 | 0xab | 0xb3 | 0xbb | 0xba => {
                        let by_imm = op == 0xba;
                        let (rm, reg) = modrm!(by_imm as u64);
                        let (kind, bit) = if by_imm {
                            if reg & 4 == 0 {
                                return Err(self.unknown(m));
                            }
                            (reg & 3, byte!() as u64 & (osz as u64 * 8 - 1))
                        } else {
                            (((op >> 3) & 3) as usize, sext(self.reg(reg, osz, 1), osz))
                        };
                        // With a register, the bit reaches outside the operand in memory.
                        let rm = match rm {
                            Rm::Mem(a) => {
                                let bits = osz as i64 * 8;
                                Rm::Mem(a.wrapping_add(((bit as i64).div_euclid(bits) * osz as i64) as u64))
                            }
                            r => r,
                        };
                        let bit = bit & (osz as u64 * 8 - 1);
                        let e = self.read_rm(m, rm, osz, rex)?;
                        let mut f = self.rflags() & !CF;
                        f |= ((e >> bit) & 1) as u32;
                        self.set_rflags(f);
                        let v = match kind {
                            0 => None,
                            1 => Some(e | 1 << bit),
                            2 => Some(e & !(1 << bit)),
                            _ => Some(e ^ 1 << bit),
                        };
                        if let Some(v) = v {
                            self.write_rm(m, rm, v, osz, rex)?;
                        }
                    }
                    0xa4 | 0xa5 | 0xac | 0xad => {
                        let by_imm = op & 1 == 0;
                        let (rm, reg) = modrm!(by_imm as u64);
                        let e = self.read_rm(m, rm, osz, rex)?;
                        let g = self.reg(reg, osz, 1);
                        let n = if by_imm { byte!() } else { self.r[RCX] as u8 };
                        let n = (n & if osz == 8 { 63 } else { 31 }) as u32;
                        let bits = osz * 8;
                        if n != 0 {
                            if n >= bits {
                                return Err(self.unknown(m)); // 16-bit ones, undefined
                            }
                            let (v, cf) = if op < 0xa8 {
                                ((e << n | g >> (bits - n)) & mask(osz), (e >> (bits - n)) & 1 != 0)
                            } else {
                                ((e >> n | g << (bits - n)) & mask(osz), (e >> (n - 1)) & 1 != 0)
                            };
                            self.known(v, osz, cf, top(v ^ e, osz), false);
                            self.write_rm(m, rm, v, osz, rex)?;
                        } else {
                            self.write_rm(m, rm, e, osz, rex)?;
                        }
                    }
                    0xae => {
                        // The fences (a register form); fxsave and the rest aren't here.
                        let (rm, reg) = modrm!(0);
                        if !(matches!(rm, Rm::Reg(_)) && reg & 7 >= 5) {
                            return Err(self.unknown(m));
                        }
                    }
                    0xaf => {
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, osz, rex)?;
                        let g = self.reg(reg, osz, 1);
                        let v = self.imul(g, e, osz);
                        self.set_reg(reg, v, osz, 1);
                    }
                    0xb0 | 0xb1 => {
                        let size = if op == 0xb0 { 1 } else { osz };
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, size, rex)?;
                        let a = self.r[RAX] & mask(size);
                        self.alu(7, a, e, size);
                        if a == e {
                            let g = self.reg(reg, size, rex);
                            self.write_rm(m, rm, g, size, rex)?;
                        } else {
                            self.set_reg(RAX, e, size, 1);
                        }
                    }
                    0xb6 | 0xb7 | 0xbe | 0xbf => {
                        let from = if op & 1 == 0 { 1 } else { 2 };
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, from, rex)?;
                        self.set_reg(reg, if op < 0xb8 { e } else { sext(e, from) }, osz, 1);
                    }
                    0xbc | 0xbd => {
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, osz, rex)?;
                        // `rep` makes them tzcnt and lzcnt only where the processor has those, which cpuid denies.
                        if e != 0 {
                            let v = if op == 0xbc { e.trailing_zeros() } else { 63 - e.leading_zeros() };
                            self.set_reg(reg, v as u64, osz, 1);
                        }
                        let f = self.rflags() & !ZF | if e == 0 { ZF } else { 0 };
                        self.set_rflags(f);
                    }
                    0xc0 | 0xc1 => {
                        let size = if op == 0xc0 { 1 } else { osz };
                        let (rm, reg) = modrm!(0);
                        let e = self.read_rm(m, rm, size, rex)?;
                        let g = self.reg(reg, size, rex);
                        let v = self.alu(0, e, g, size);
                        self.set_reg(reg, e, size, rex);
                        self.write_rm(m, rm, v, size, rex)?;
                    }
                    0xc8..=0xcf => {
                        let n = (op & 7) as usize | rex_b;
                        self.r[n] = if wide { self.r[n].swap_bytes() } else { (self.r[n] as u32).swap_bytes() as u64 };
                    }
                    _ => {
                        p = self.sse(m, op, p, &pre)?;
                    }
                }
            }
            _ => return Err(self.unknown(m)),
        }
        self.rip = p;
        Ok(())
    }

    fn multiply(&mut self, e: u64, size: u32, signed: bool) {
        let a = self.r[RAX] & mask(size);
        let wide = if signed {
            ((sext(a, size) as i64 as i128) * (sext(e, size) as i64 as i128)) as u128
        } else {
            a as u128 * e as u128
        };
        let low = wide as u64 & mask(size);
        let high = (wide >> (size * 8)) as u64 & mask(size);
        let over = if signed { high != if top(low, size) { mask(size) } else { 0 } } else { high != 0 };
        if size == 1 {
            self.set_reg(RAX, low | high << 8, 2, 1);
        } else {
            self.set_reg(RAX, low, size, 1);
            self.set_reg(RDX, high, size, 1);
        }
        self.known(low, size, over, over, false);
    }

    fn divide(&mut self, e: u64, size: u32, signed: bool) -> R<()> {
        let error = Fault::Divide { rip: self.rip };
        if e == 0 {
            return Err(error);
        }
        let n = if size == 1 {
            self.r[RAX] as u128 & 0xffff
        } else {
            ((self.r[RDX] & mask(size)) as u128) << (size * 8) | (self.r[RAX] & mask(size)) as u128
        };
        let (q, rem) = if signed {
            let shift = 128 - size * 16;
            let n = if shift == 0 { n as i128 } else { (n << shift) as i128 >> shift };
            let d = sext(e, size) as i64 as i128;
            let (q, rem) = match (n.checked_div(d), n.checked_rem(d)) {
                (Some(q), Some(rem)) => (q, rem),
                _ => return Err(error),
            };
            let limit = 1i128 << (size * 8 - 1);
            if q < -limit || q >= limit {
                return Err(error);
            }
            (q as u64, rem as u64)
        } else {
            let q = n / e as u128;
            if q > mask(size) as u128 {
                return Err(error);
            }
            (q as u64, (n % e as u128) as u64)
        };
        if size == 1 {
            self.set_reg(RAX, (q & 0xff) | (rem & 0xff) << 8, 2, 1);
        } else {
            self.set_reg(RAX, q, size, 1);
            self.set_reg(RDX, rem, size, 1);
        }
        Ok(())
    }

    fn string(&mut self, m: &mut Memory, op: u8, size: u32, rep: bool, repne: bool) -> R<()> {
        let step = if self.bits & DF != 0 { (size as u64).wrapping_neg() } else { size as u64 };
        let repeated = rep || repne;
        // Whatever the count, an end within reach: each turn touches memory, which ends.
        while !repeated || self.r[RCX] != 0 {
            match op & 0xfe {
                0xa4 => {
                    let v = self.load(m, self.r[RSI], size)?;
                    self.store(m, self.r[RDI], v, size)?;
                    self.r[RSI] = self.r[RSI].wrapping_add(step);
                    self.r[RDI] = self.r[RDI].wrapping_add(step);
                }
                0xaa => {
                    self.store(m, self.r[RDI], self.r[RAX], size)?;
                    self.r[RDI] = self.r[RDI].wrapping_add(step);
                }
                0xac => {
                    let v = self.load(m, self.r[RSI], size)?;
                    self.set_reg(RAX, v, size, 1);
                    self.r[RSI] = self.r[RSI].wrapping_add(step);
                }
                0xa6 => {
                    let a = self.load(m, self.r[RSI], size)?;
                    let b = self.load(m, self.r[RDI], size)?;
                    self.alu(7, a, b, size);
                    self.r[RSI] = self.r[RSI].wrapping_add(step);
                    self.r[RDI] = self.r[RDI].wrapping_add(step);
                }
                _ => {
                    let b = self.load(m, self.r[RDI], size)?;
                    self.alu(7, self.r[RAX] & mask(size), b, size);
                    self.r[RDI] = self.r[RDI].wrapping_add(step);
                }
            }
            if !repeated {
                break;
            }
            self.r[RCX] = self.r[RCX].wrapping_sub(1);
            if matches!(op & 0xfe, 0xa6 | 0xae) && self.zf() == repne {
                break;
            }
        }
        Ok(())
    }

    /// The SSE instructions, after `0f op`. Returns where the next one starts.
    fn sse(&mut self, m: &mut Memory, op: u8, mut p: u64, pre: &Prefixes) -> R<u64> {
        let rex = pre.rex;
        let wide = rex & 8 != 0;
        // The operand decoder again, for an instruction with `imm` bytes after it.
        let decode = |cpu: &Self, m: &Memory, p: &mut u64, imm: u64| -> R<(Rm, usize)> {
            let next = |p: &mut u64| -> R<u8> {
                let b = m.r8(*p).ok_or_else(|| cpu.bad(*p))?;
                *p = p.wrapping_add(1);
                Ok(b)
            };
            let long = |p: &mut u64| -> R<u64> {
                let v = m.r32(*p).ok_or_else(|| cpu.bad(*p))? as i32 as i64 as u64;
                *p = p.wrapping_add(4);
                Ok(v)
            };
            let b = next(p)?;
            let reg = ((b >> 3) & 7) as usize | ((rex & 4) as usize) << 1;
            let base_bit = ((rex & 1) as usize) << 3;
            let (mode, low) = (b >> 6, (b & 7) as usize);
            if mode == 3 {
                return Ok((Rm::Reg(low | base_bit), reg));
            }
            let mut address = if low == 4 {
                let sib = next(p)?;
                let index = ((sib >> 3) & 7) as usize | ((rex & 2) as usize) << 2;
                let base = (sib & 7) as usize;
                let from = if base == 5 && mode == 0 { long(p)? } else { cpu.r[base | base_bit] };
                from.wrapping_add(if index != 4 { cpu.r[index] << (sib >> 6) } else { 0 })
            } else if low == 5 && mode == 0 {
                let d = long(p)?;
                p.wrapping_add(imm).wrapping_add(d)
            } else {
                cpu.r[low | base_bit]
            };
            if mode == 1 {
                address = address.wrapping_add(next(p)? as i8 as i64 as u64);
            } else if mode == 2 {
                address = address.wrapping_add(long(p)?);
            }
            if pre.address32 {
                address &= 0xffff_ffff;
            }
            Ok((Rm::Mem(address), reg))
        };
        // Which form: none, 66, f3 or f2.
        let form = if pre.rep {
            3
        } else if pre.repne {
            2
        } else if pre.operand {
            1
        } else {
            0
        };
        const LOW64: u128 = u64::MAX as u128;
        const LOW32: u128 = u32::MAX as u128;
        let low_of = |cpu: &Self, m: &Memory, rm: Rm, size: u32| -> R<u128> {
            match rm {
                Rm::Reg(n) => Ok(cpu.x[n] & if size == 4 { LOW32 } else { LOW64 }),
                Rm::Mem(a) => cpu.load(m, a, size).map(u128::from),
            }
        };
        let store_x = |cpu: &mut Self, m: &mut Memory, rm: Rm, v: u128| -> R<()> {
            match rm {
                Rm::Reg(n) => {
                    cpu.x[n] = v;
                    Ok(())
                }
                Rm::Mem(a) => m.w128(a, v).ok_or_else(|| cpu.bad(a)),
            }
        };
        match op {
            // movups, movupd; movss and movsd, whose load clears the rest and whose copy keeps it.
            0x10 | 0x11 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                if form < 2 {
                    if op == 0x10 {
                        self.x[reg] = self.read_x(m, rm)?;
                    } else {
                        let v = self.x[reg];
                        store_x(self, m, rm, v)?;
                    }
                } else {
                    let (size, keep) = if form == 3 { (4, LOW32) } else { (8, LOW64) };
                    if op == 0x10 {
                        let v = low_of(self, m, rm, size)?;
                        self.x[reg] = if matches!(rm, Rm::Mem(_)) { v } else { self.x[reg] & !keep | v };
                    } else {
                        match rm {
                            Rm::Reg(n) => self.x[n] = self.x[n] & !keep | self.x[reg] & keep,
                            Rm::Mem(a) => self.store(m, a, self.x[reg] as u64, size)?,
                        }
                    }
                }
            }
            0x12 | 0x13 | 0x16 | 0x17 if form < 2 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let high = op >= 0x16;
                match (rm, op & 1) {
                    (Rm::Mem(a), 1) => {
                        let v = if high { self.x[reg] >> 64 } else { self.x[reg] } as u64;
                        self.store(m, a, v, 8)?;
                    }
                    (Rm::Mem(a), _) => {
                        let v = self.load(m, a, 8)? as u128;
                        self.x[reg] = if high { self.x[reg] & LOW64 | v << 64 } else { self.x[reg] & !LOW64 | v };
                    }
                    // movhlps, movlhps
                    (Rm::Reg(n), 0) if form == 0 => {
                        self.x[reg] = if high {
                            self.x[reg] & LOW64 | self.x[n] << 64
                        } else {
                            self.x[reg] & !LOW64 | self.x[n] >> 64
                        };
                    }
                    _ => return Err(self.unknown(m)),
                }
            }
            0x28 | 0x6f if op == 0x28 && form < 2 || op == 0x6f && (form == 1 || form == 3) => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                self.x[reg] = self.read_x(m, rm)?;
            }
            0x29 | 0x7f | 0x2b | 0xe7
                if op < 0x40 && form < 2 || op == 0x7f && (form == 1 || form == 3) || op == 0xe7 && form == 1 =>
            {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let v = self.x[reg];
                store_x(self, m, rm, v)?;
            }
            0x6e if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                self.x[reg] = self.read_rm(m, rm, if wide { 8 } else { 4 }, 1)? as u128;
            }
            0x7e if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                self.write_rm(m, rm, self.x[reg] as u64, if wide { 8 } else { 4 }, 1)?;
            }
            0x7e if form == 3 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                self.x[reg] = low_of(self, m, rm, 8)?;
            }
            0xd6 if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                match rm {
                    Rm::Reg(n) => self.x[n] = self.x[reg] & LOW64,
                    Rm::Mem(a) => self.store(m, a, self.x[reg] as u64, 8)?,
                }
            }
            0x70 if form > 0 => {
                let (rm, reg) = decode(self, m, &mut p, 1)?;
                let v = self.read_x(m, rm)?;
                let i = m.r8(p).ok_or_else(|| self.bad(p))?;
                p = p.wrapping_add(1);
                let mut out = 0u128;
                for k in 0..4 {
                    let from = (i >> (k * 2)) & 3;
                    out |= match form {
                        1 => (v >> (from * 32) & LOW32) << (k * 32),
                        2 => (v >> (from * 16) & 0xffff) << (k * 16),
                        _ => (v >> (64 + from * 16) & 0xffff) << (64 + k * 16),
                    };
                }
                self.x[reg] = match form {
                    1 => out,
                    2 => v & !LOW64 | out,
                    _ => v & LOW64 | out,
                };
            }
            0x71..=0x73 if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 1)?;
                let i = m.r8(p).ok_or_else(|| self.bad(p))? as u64;
                p = p.wrapping_add(1);
                let Rm::Reg(n) = rm else { return Err(self.unknown(m)) };
                let v = self.x[n];
                self.x[n] = match (op, reg & 7) {
                    (0x73, 3) => v.checked_shr(i as u32 * 8).unwrap_or(0),
                    (0x73, 7) => v.checked_shl(i as u32 * 8).unwrap_or(0),
                    (0x73, 4) => return Err(self.unknown(m)),
                    (_, k @ (2 | 4 | 6)) => shift_lanes(v, i, 2 << (op - 0x71), k),
                    _ => return Err(self.unknown(m)),
                };
            }
            0xd7 if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let Rm::Reg(n) = rm else { return Err(self.unknown(m)) };
                let v = self.x[n].to_le_bytes();
                self.r[reg] = v.iter().enumerate().fold(0, |o, (i, b)| o | ((b >> 7) as u64) << i);
            }
            0xc4 if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 1)?;
                let v = match rm {
                    Rm::Reg(n) => self.r[n] & 0xffff,
                    Rm::Mem(a) => self.load(m, a, 2)?,
                } as u128;
                let i = m.r8(p).ok_or_else(|| self.bad(p))? & 7;
                p = p.wrapping_add(1);
                self.x[reg] = self.x[reg] & !(0xffff << (i * 16)) | v << (i * 16);
            }
            0xc5 if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 1)?;
                let Rm::Reg(n) = rm else { return Err(self.unknown(m)) };
                let i = m.r8(p).ok_or_else(|| self.bad(p))? & 7;
                p = p.wrapping_add(1);
                self.r[reg] = (self.x[n] >> (i * 16)) as u64 & 0xffff;
            }
            0xc6 if form < 2 => {
                let (rm, reg) = decode(self, m, &mut p, 1)?;
                let (a, b) = (self.x[reg], self.read_x(m, rm)?);
                let i = m.r8(p).ok_or_else(|| self.bad(p))?;
                p = p.wrapping_add(1);
                self.x[reg] = if form == 0 {
                    let pick = |v: u128, k: u8| v >> (((i >> (k * 2)) & 3) * 32) & LOW32;
                    pick(a, 0) | pick(a, 1) << 32 | pick(b, 2) << 64 | pick(b, 3) << 96
                } else {
                    (a >> ((i & 1) * 64) & LOW64) | (b >> (((i >> 1) & 1) * 64) & LOW64) << 64
                };
            }
            0x38 => {
                let sub = m.r8(p).ok_or_else(|| self.bad(p))?;
                p = p.wrapping_add(1);
                if sub != 0 || form != 1 {
                    return Err(self.unknown(m));
                }
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let (a, b) = (self.x[reg].to_le_bytes(), self.read_x(m, rm)?.to_le_bytes());
                let mut out = [0u8; 16];
                for (o, k) in out.iter_mut().zip(b) {
                    *o = if k & 0x80 != 0 { 0 } else { a[(k & 15) as usize] };
                }
                self.x[reg] = u128::from_le_bytes(out);
            }
            // The bitwise ones of the float sets, and the two-operand integer ones.
            0x14 | 0x15 | 0x54..=0x57 if form < 2 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let (a, b) = (self.x[reg], self.read_x(m, rm)?);
                self.x[reg] = match op {
                    0x14 | 0x15 => unpack(a, b, if form == 0 { 4 } else { 8 }, op == 0x15),
                    0x54 => a & b,
                    0x55 => !a & b,
                    0x56 => a | b,
                    _ => a ^ b,
                };
            }
            0x60..=0x6d | 0x74..=0x76 | 0xd1..=0xfe if form == 1 => {
                let (rm, reg) = decode(self, m, &mut p, 0)?;
                let (a, b) = (self.x[reg], self.read_x(m, rm)?);
                match packed(op, a, b) {
                    Some(v) => self.x[reg] = v,
                    None => return Err(self.unknown(m)),
                }
            }
            _ => return Err(self.unknown(m)),
        }
        Ok(p)
    }
}

/// `punpckl*` and `punpckh*`: the low (or high) halves, interleaved.
fn unpack(a: u128, b: u128, size: usize, high: bool) -> u128 {
    let (a, b) = (a.to_le_bytes(), b.to_le_bytes());
    let from = if high { 8 } else { 0 };
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = i / (size * 2);
        let within = i % (size * 2);
        *o = if within < size { a[from + pair * size + within] } else { b[from + pair * size + within - size] };
    }
    u128::from_le_bytes(out)
}

/// Shifts every lane of `size` bytes by `n`: 2 right, 4 right with the sign, 6 left.
fn shift_lanes(v: u128, n: u64, size: u32, kind: usize) -> u128 {
    let bits = size * 8;
    let mut out = 0u128;
    for lane in 0..16 / size {
        let x = (v >> (lane * bits)) as u64 & mask(size);
        let y = match kind {
            4 => (sext(x, size) as i64 >> n.min(63)) as u64,
            _ if n >= bits as u64 => 0,
            2 => x >> n,
            _ => x << n,
        };
        out |= ((y & mask(size)) as u128) << (lane * bits);
    }
    out
}

fn packed(op: u8, a: u128, b: u128) -> Option<u128> {
    let count = b as u64;
    Some(match op {
        0x60..=0x62 => unpack(a, b, 1 << (op - 0x60), false),
        0x68..=0x6a => unpack(a, b, 1 << (op - 0x68), true),
        0x6c => unpack(a, b, 8, false),
        0x6d => unpack(a, b, 8, true),
        0x63 | 0x67 | 0x6b => {
            // packsswb, packuswb, packssdw
            let (wide, narrow) = if op == 0x6b { (4u32, 2u32) } else { (2, 1) };
            let mut out = 0u128;
            let lanes = 16 / wide;
            for i in 0..lanes * 2 {
                let from = if i < lanes { a } else { b };
                let v = sext((from >> ((i % lanes) * wide * 8)) as u64 & mask(wide), wide) as i64;
                let v = if op == 0x67 {
                    v.clamp(0, 255)
                } else {
                    let limit = 1i64 << (narrow * 8 - 1);
                    v.clamp(-limit, limit - 1)
                };
                out |= ((v as u64 & mask(narrow)) as u128) << (i * narrow * 8);
            }
            out
        }
        0x64 => lanes!(a, b, i8, |x: i8, y: i8| -((x > y) as i8)),
        0x65 => lanes!(a, b, i16, |x: i16, y: i16| -((x > y) as i16)),
        0x66 => lanes!(a, b, i32, |x: i32, y: i32| -((x > y) as i32)),
        0x74 => lanes!(a, b, i8, |x: i8, y: i8| -((x == y) as i8)),
        0x75 => lanes!(a, b, i16, |x: i16, y: i16| -((x == y) as i16)),
        0x76 => lanes!(a, b, i32, |x: i32, y: i32| -((x == y) as i32)),
        0xd1..=0xd3 => shift_lanes(a, count, 2 << (op - 0xd1), 2),
        0xe1 | 0xe2 => shift_lanes(a, count, 2 << (op - 0xe1), 4),
        0xf1..=0xf3 => shift_lanes(a, count, 2 << (op - 0xf1), 6),
        0xd4 => lanes!(a, b, u64, u64::wrapping_add),
        0xd5 => lanes!(a, b, u16, u16::wrapping_mul),
        0xd8 => lanes!(a, b, u8, u8::saturating_sub),
        0xd9 => lanes!(a, b, u16, u16::saturating_sub),
        0xda => lanes!(a, b, u8, |x: u8, y: u8| x.min(y)),
        0xdb => a & b,
        0xdc => lanes!(a, b, u8, u8::saturating_add),
        0xdd => lanes!(a, b, u16, u16::saturating_add),
        0xde => lanes!(a, b, u8, |x: u8, y: u8| x.max(y)),
        0xdf => !a & b,
        0xe0 => lanes!(a, b, u8, |x: u8, y: u8| ((x as u16 + y as u16 + 1) >> 1) as u8),
        0xe3 => lanes!(a, b, u16, |x: u16, y: u16| ((x as u32 + y as u32 + 1) >> 1) as u16),
        0xe4 => lanes!(a, b, u16, |x: u16, y: u16| ((x as u32 * y as u32) >> 16) as u16),
        0xe5 => lanes!(a, b, i16, |x: i16, y: i16| ((x as i32 * y as i32) >> 16) as i16),
        0xe8 => lanes!(a, b, i8, i8::saturating_sub),
        0xe9 => lanes!(a, b, i16, i16::saturating_sub),
        0xea => lanes!(a, b, i16, |x: i16, y: i16| x.min(y)),
        0xeb => a | b,
        0xec => lanes!(a, b, i8, i8::saturating_add),
        0xed => lanes!(a, b, i16, i16::saturating_add),
        0xee => lanes!(a, b, i16, |x: i16, y: i16| x.max(y)),
        0xef => a ^ b,
        0xf4 => lanes!(a, b, u64, |x: u64, y: u64| (x & 0xffff_ffff) * (y & 0xffff_ffff)),
        0xf5 => lanes!(a, b, u32, |x: u32, y: u32| {
            let low = (x as u16 as i16 as i32) * (y as u16 as i16 as i32);
            let high = ((x >> 16) as u16 as i16 as i32) * ((y >> 16) as u16 as i16 as i32);
            low.wrapping_add(high) as u32
        }),
        0xf6 => lanes!(a, b, u64, |x: u64, y: u64| {
            x.to_le_bytes().iter().zip(y.to_le_bytes()).map(|(p, q)| p.abs_diff(q) as u64).sum()
        }),
        0xf8 => lanes!(a, b, u8, u8::wrapping_sub),
        0xf9 => lanes!(a, b, u16, u16::wrapping_sub),
        0xfa => lanes!(a, b, u32, u32::wrapping_sub),
        0xfb => lanes!(a, b, u64, u64::wrapping_sub),
        0xfc => lanes!(a, b, u8, u8::wrapping_add),
        0xfd => lanes!(a, b, u16, u16::wrapping_add),
        0xfe => lanes!(a, b, u32, u32::wrapping_add),
        _ => return None,
    })
}
