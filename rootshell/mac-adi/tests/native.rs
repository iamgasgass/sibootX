//! The interpreter against the processor: every instruction form it has, on
//! random operands, run by both. Only on x86-64 Linux, which can run them.
#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use mac_adi::x86::{Cpu, Memory};
use std::arch::global_asm;

#[repr(C, align(16))]
#[derive(Clone, Copy, PartialEq, Debug)]
struct State {
    x: [u128; 16],
    r: [u64; 16],
    flags: u64,
}

// native_run(state, code): loads the state, jumps to the code, which jumps to native_back, which stores it back.
// The guest never changes rsp.
global_asm!(
    ".globl native_run",
    "native_run:",
    "push rbx; push rbp; push r12; push r13; push r14; push r15; sub rsp, 8",
    "mov [rip + NATIVE_STATE], rdi",
    "mov [rip + NATIVE_CODE], rsi",
    "mov [rip + NATIVE_STACK], rsp",
    "movaps xmm0, [rdi]; movaps xmm1, [rdi+16]; movaps xmm2, [rdi+32]; movaps xmm3, [rdi+48]",
    "movaps xmm4, [rdi+64]; movaps xmm5, [rdi+80]; movaps xmm6, [rdi+96]; movaps xmm7, [rdi+112]",
    "movaps xmm8, [rdi+128]; movaps xmm9, [rdi+144]; movaps xmm10, [rdi+160]; movaps xmm11, [rdi+176]",
    "movaps xmm12, [rdi+192]; movaps xmm13, [rdi+208]; movaps xmm14, [rdi+224]; movaps xmm15, [rdi+240]",
    "push qword ptr [rdi+384]; popfq",
    "mov rax, [rdi+256]; mov rcx, [rdi+264]; mov rdx, [rdi+272]; mov rbx, [rdi+280]",
    "mov rbp, [rdi+296]; mov rsi, [rdi+304]",
    "mov r8, [rdi+320]; mov r9, [rdi+328]; mov r10, [rdi+336]; mov r11, [rdi+344]",
    "mov r12, [rdi+352]; mov r13, [rdi+360]; mov r14, [rdi+368]; mov r15, [rdi+376]",
    "mov rdi, [rdi+312]",
    "jmp [rip + NATIVE_CODE]",
    ".globl native_back",
    "native_back:",
    "mov [rip + NATIVE_RAX], rax",
    "mov rax, [rip + NATIVE_STATE]",
    "mov [rax+264], rcx; mov [rax+272], rdx; mov [rax+280], rbx; mov [rax+296], rbp",
    "mov [rax+304], rsi; mov [rax+312], rdi; mov [rax+320], r8; mov [rax+328], r9",
    "mov [rax+336], r10; mov [rax+344], r11; mov [rax+352], r12; mov [rax+360], r13",
    "mov [rax+368], r14; mov [rax+376], r15",
    "pushfq; pop [rax+384]; cld",
    "mov rcx, [rip + NATIVE_RAX]; mov [rax+256], rcx",
    "movaps [rax], xmm0; movaps [rax+16], xmm1; movaps [rax+32], xmm2; movaps [rax+48], xmm3",
    "movaps [rax+64], xmm4; movaps [rax+80], xmm5; movaps [rax+96], xmm6; movaps [rax+112], xmm7",
    "movaps [rax+128], xmm8; movaps [rax+144], xmm9; movaps [rax+160], xmm10; movaps [rax+176], xmm11",
    "movaps [rax+192], xmm12; movaps [rax+208], xmm13; movaps [rax+224], xmm14; movaps [rax+240], xmm15",
    "mov rsp, [rip + NATIVE_STACK]",
    "add rsp, 8; pop r15; pop r14; pop r13; pop r12; pop rbp; pop rbx; ret",
    ".bss; .balign 8",
    "NATIVE_STATE: .quad 0; NATIVE_CODE: .quad 0; NATIVE_STACK: .quad 0; NATIVE_RAX: .quad 0",
    ".text",
);

extern "C" {
    fn native_run(state: *mut State, code: *const u8);
    fn native_back();
    fn mmap(a: *mut u8, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }
    /// Plain random, or one of the values where carries and overflows live.
    fn value(&mut self) -> u64 {
        match self.below(6) {
            0 => [0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, i64::MAX as u64,
                1 << 63, u64::MAX][self.below(14) as usize],
            1 => self.below(300),
            2 => (self.below(300) as i64).wrapping_neg() as u64,
            _ => self.next(),
        }
    }
}

const C: u64 = 1;
const P: u64 = 4;
const A: u64 = 0x10;
const Z: u64 = 0x40;
const S: u64 = 0x80;
const O: u64 = 0x800;
const ALL: u64 = C | P | A | Z | S | O;
const NO_AF: u64 = ALL & !A;

#[derive(Clone, Copy, PartialEq)]
enum Imm {
    None,
    /// One byte.
    Byte,
    /// The operand's size, 4 at most.
    Size,
    /// A shift's count: the flags compared depend on it.
    Count,
}

#[derive(Clone, Copy)]
struct Form {
    /// A mandatory prefix (0 for none) and the opcode after any REX.
    prefix: u8,
    op: &'static [u8],
    /// The ModR/M reg field, or any register.
    digit: Option<u8>,
    imm: Imm,
    flags: u64,
    /// A byte instruction, or one whose size prefixes change it.
    byte: bool,
    sizes: bool,
    memory: bool,
    register: bool,
}

const fn f(op: &'static [u8], digit: Option<u8>, imm: Imm, flags: u64) -> Form {
    let last = op[op.len() - 1];
    Form { prefix: 0, op, digit, imm, flags, byte: last & 1 == 0, sizes: last & 1 == 1, memory: true, register: true }
}
/// One whose operand size is the prefixes' whatever its opcode's low bit.
const fn w(op: &'static [u8], digit: Option<u8>, imm: Imm, flags: u64) -> Form {
    Form { byte: false, sizes: true, ..f(op, digit, imm, flags) }
}
const fn x(prefix: u8, op: &'static [u8], imm: Imm) -> Form {
    Form { prefix, op, digit: None, imm, flags: ALL, byte: false, sizes: false, memory: true, register: true }
}

fn forms() -> Vec<Form> {
    let mut v = Vec::new();
    const ALU: [[u8; 1]; 32] = {
        let mut t = [[0u8; 1]; 32];
        let mut i = 0;
        while i < 32 {
            t[i][0] = ((i / 4) << 3 | (i % 4)) as u8;
            i += 1;
        }
        t
    };
    for (i, op) in ALU.iter().enumerate() {
        let flags = if matches!(i / 4, 1 | 4 | 6) { NO_AF } else { ALL };
        v.push(f(op, None, Imm::None, flags));
    }
    for d in 0..8u8 {
        let flags = if matches!(d, 1 | 4 | 6) { NO_AF } else { ALL };
        v.push(f(&[0x80], Some(d), Imm::Byte, flags));
        v.push(f(&[0x81], Some(d), Imm::Size, flags));
        v.push(f(&[0x83], Some(d), Imm::Byte, flags));
        for op in [&[0xc0u8], &[0xc1]] {
            v.push(f(op, Some(d), Imm::Count, NO_AF));
        }
        for op in [&[0xd0u8], &[0xd1]] {
            v.push(f(op, Some(d), Imm::None, if d < 4 { ALL } else { NO_AF }));
        }
    }
    for op in [&[0x84u8], &[0x85]] {
        v.push(f(op, None, Imm::None, NO_AF));
    }
    for op in [&[0x86u8], &[0x87], &[0x88], &[0x89], &[0x8a], &[0x8b]] {
        v.push(f(op, None, Imm::None, ALL));
    }
    v.push(w(&[0x63], None, Imm::None, ALL));
    v.push(w(&[0x69], None, Imm::Size, C | O));
    v.push(w(&[0x6b], None, Imm::Byte, C | O));
    v.push(f(&[0xc6], Some(0), Imm::Byte, ALL));
    v.push(f(&[0xc7], Some(0), Imm::Size, ALL));
    v.push(f(&[0xf6], Some(0), Imm::Byte, NO_AF));
    v.push(f(&[0xf7], Some(0), Imm::Size, NO_AF));
    for op in [&[0xf6u8], &[0xf7]] {
        v.push(f(op, Some(2), Imm::None, ALL));
        v.push(f(op, Some(3), Imm::None, ALL));
        v.push(f(op, Some(4), Imm::None, C | O));
        v.push(f(op, Some(5), Imm::None, C | O));
    }
    for op in [&[0xfeu8], &[0xff]] {
        v.push(f(op, Some(0), Imm::None, ALL));
        v.push(f(op, Some(1), Imm::None, ALL));
    }
    const TWO: [[u8; 2]; 256] = {
        let mut t = [[0x0fu8; 2]; 256];
        let mut i = 0;
        while i < 256 {
            t[i][1] = i as u8;
            i += 1;
        }
        t
    };
    for c in 0..16 {
        v.push(w(&TWO[0x40 + c], None, Imm::None, ALL));
        v.push(Form { byte: true, sizes: false, ..f(&TWO[0x90 + c], Some(0), Imm::None, ALL) });
    }
    v.push(w(&TWO[0xaf], None, Imm::None, C | O));
    for op in [0xb0, 0xb1, 0xc0, 0xc1] {
        v.push(f(&TWO[op], None, Imm::None, ALL));
    }
    for op in [0xb6, 0xb7, 0xbe, 0xbf] {
        v.push(w(&TWO[op], None, Imm::None, ALL));
    }
    for op in [0xbc, 0xbd] {
        v.push(w(&TWO[op], None, Imm::None, Z));
    }
    for op in [0xa3, 0xab, 0xb3, 0xbb] {
        v.push(Form { memory: false, ..w(&TWO[op], None, Imm::None, C) });
    }
    for d in 4..8 {
        v.push(w(&TWO[0xba], Some(d), Imm::Byte, C));
    }
    for op in [0xa4, 0xac] {
        v.push(w(&TWO[op], None, Imm::Count, NO_AF));
    }
    // SSE: none, 66, f3, f2.
    for op in [0x10, 0x11, 0x28, 0x29, 0x14, 0x15, 0x54, 0x55, 0x56, 0x57] {
        v.push(x(0, &TWO[op], Imm::None));
        v.push(x(0x66, &TWO[op], Imm::None));
    }
    for op in [0x10, 0x11] {
        v.push(x(0xf3, &TWO[op], Imm::None));
        v.push(x(0xf2, &TWO[op], Imm::None));
    }
    for op in [0x12, 0x13, 0x16, 0x17] {
        v.push(Form { register: op & 1 == 0, ..x(0, &TWO[op], Imm::None) });
        v.push(Form { register: false, ..x(0x66, &TWO[op], Imm::None) });
    }
    for op in (0x60..=0x6d).chain(0x74..=0x76).chain(0xd1..=0xfe) {
        if !matches!(op, 0xd6 | 0xd7 | 0xe6 | 0xe7 | 0xf0 | 0xf7) {
            v.push(x(0x66, &TWO[op], Imm::None));
        }
    }
    v.push(Form { memory: false, ..x(0x66, &TWO[0xd7], Imm::None) });
    v.push(x(0x66, &TWO[0xd6], Imm::None));
    v.push(Form { register: false, ..x(0x66, &TWO[0xe7], Imm::None) });
    for op in [0x6e, 0x7e, 0x6f, 0x7f] {
        v.push(x(0x66, &TWO[op], Imm::None));
    }
    for op in [0x7e, 0x6f, 0x7f] {
        v.push(x(0xf3, &TWO[op], Imm::None));
    }
    for prefix in [0x66, 0xf2, 0xf3] {
        v.push(x(prefix, &TWO[0x70], Imm::Byte));
    }
    for (op, digits) in [(0x71, &[2u8, 4, 6][..]), (0x72, &[2, 4, 6]), (0x73, &[2, 3, 6, 7])] {
        for d in digits {
            v.push(Form { digit: Some(*d), memory: false, ..x(0x66, &TWO[op], Imm::Byte) });
        }
    }
    v.push(x(0x66, &TWO[0xc4], Imm::Byte));
    v.push(Form { memory: false, ..x(0x66, &TWO[0xc5], Imm::Byte) });
    v.push(x(0, &TWO[0xc6], Imm::Byte));
    v.push(x(0x66, &TWO[0xc6], Imm::Byte));
    v.push(x(0x66, &[0x0f, 0x38, 0x00], Imm::None));
    v
}

const DATA: usize = 0x800;

/// The processor's side runs one at a time: its state is in statics.
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Bench {
    page: *mut u8,
    rng: Rng,
    _alone: std::sync::MutexGuard<'static, ()>,
}

impl Bench {
    fn new(seed: u64) -> Self {
        // Below 2 GB, so that 32-bit results can hold its addresses too.
        let alone = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let page = unsafe { mmap(std::ptr::null_mut(), 4096, 7, 0x22 | 0x40, -1, 0) };
        assert!(page as isize > 0);
        Bench { page, rng: Rng(seed), _alone: alone }
    }

    /// Runs `code` on both; `defined`: the flags to compare.
    fn compare(&mut self, code: &[u8], start: &State, data: &[u8; 128], defined: u64, what: &str) {
        let base = self.page as u64;
        let mut native = *start;
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), self.page, code.len());
            // jmp [rip+0]; native_back
            let end = self.page.add(code.len());
            std::ptr::copy_nonoverlapping([0xffu8, 0x25, 0, 0, 0, 0].as_ptr(), end, 6);
            (end.add(6) as *mut u64).write_unaligned(native_back as *const () as u64);
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.page.add(DATA), 128);
            native_run(&mut native, self.page);
        }
        let native_data = unsafe { std::slice::from_raw_parts(self.page.add(DATA), 128) }.to_vec();

        let mut m = Memory::new(base, 4096);
        m.slice_mut(base, code.len()).unwrap().copy_from_slice(code);
        m.slice_mut(base + DATA as u64, 128).unwrap().copy_from_slice(data);
        let mut cpu = Cpu::new();
        cpu.r = start.r;
        cpu.x = start.x;
        cpu.set_rflags(start.flags as u32);
        cpu.rip = base;
        let ran = cpu.step(&mut m);
        let context = || format!("{what}: {code:02x?}\nfrom {start:x?}\ndata {data:02x?}");
        assert_eq!(ran, Ok(()), "{}", context());
        assert_eq!(cpu.rip, base + code.len() as u64, "length of {}", context());
        native.r[4] = start.r[4];
        assert_eq!(cpu.r.map(|v| format!("{v:x}")), native.r.map(|v| format!("{v:x}")), "registers after {}", context());
        assert_eq!(cpu.x, native.x, "xmm after {}", context());
        assert_eq!(cpu.rflags() as u64 & defined, native.flags & defined, "flags after {}", context());
        assert_eq!(m.slice(base + DATA as u64, 128).unwrap(), native_data, "memory after {}", context());
    }

    fn state(&mut self) -> (State, [u8; 128]) {
        let mut s = State { x: [0; 16], r: [0; 16], flags: 0 };
        for r in &mut s.r {
            *r = self.rng.value();
        }
        for x in &mut s.x {
            *x = (self.rng.value() as u128) << 64 | self.rng.value() as u128;
        }
        s.flags = self.rng.next() & ALL | 0x202;
        let mut d = [0u8; 128];
        for c in d.chunks_mut(8) {
            c.copy_from_slice(&self.rng.value().to_le_bytes());
        }
        (s, d)
    }
}

#[test]
fn every_form_does_what_the_processor_does() {
    let mut b = Bench::new(0x1234_5678_9abc_def1);
    let forms = forms();
    for form in &forms {
        for round in 0..3000 {
            let (mut s, data) = b.state();
            let mut code = Vec::new();
            let size = if form.byte { 1 } else { [2u32, 4, 8][b.rng.below(3) as usize] };
            if form.prefix != 0 {
                code.push(form.prefix);
            } else if form.sizes && size == 2 {
                code.push(0x66);
            }
            let mut rex = b.rng.below(8) as u8; // R, X, B
            if form.sizes && size == 8 || !form.sizes && b.rng.below(4) == 0 {
                rex |= 8;
            }
            if rex != 0 || b.rng.below(2) == 0 {
                code.push(0x40 | rex);
            }
            code.extend_from_slice(form.op);
            let reg = form.digit.unwrap_or_else(|| b.rng.below(8) as u8);
            let memory = form.memory && (!form.register || b.rng.below(2) == 0);
            // rsp, which the guest can't have here, is encoded 4 without its REX bit; and ah..bh are fine.
            if form.digit.is_none() && reg == 4 && rex & 4 == 0 {
                continue;
            }
            let mut low = b.rng.below(8) as u8;
            let at = b.page as u64 + DATA as u64;
            if memory {
                if low == 4 && rex & 1 == 0 {
                    low = 3;
                }
                let base = (low | (rex & 1) << 3) as usize;
                let offset = b.rng.below(4) * 16;
                match b.rng.below(3) {
                    _ if low == 4 => {
                        // [r12 + index*scale + disp8]
                        let index = if rex & 2 != 0 { 8 + b.rng.below(8) as usize } else { b.rng.below(4) as usize };
                        let scale = b.rng.below(4);
                        s.r[base] = at;
                        if index != base {
                            s.r[index] = 0x10 >> scale;
                            code.extend_from_slice(&[0x44 | reg << 3, (scale as u8) << 6 | (index as u8 & 7) << 3 | 4, 16]);
                        } else {
                            code.extend_from_slice(&[0x44 | reg << 3, 0x24 & !((rex & 2) << 2), 16]);
                            if rex & 2 != 0 {
                                continue;
                            }
                        }
                    }
                    0 if low != 5 => {
                        s.r[base] = at + offset;
                        code.push(low | reg << 3);
                    }
                    1 => {
                        s.r[base] = at + offset + 32;
                        code.extend_from_slice(&[0x40 | low | reg << 3, (-32i8) as u8]);
                    }
                    _ => {
                        let far = b.rng.value() as i32;
                        s.r[base] = at.wrapping_add(offset).wrapping_sub(far as i64 as u64);
                        code.push(0x80 | low | reg << 3);
                        code.extend_from_slice(&far.to_le_bytes());
                    }
                }
            } else {
                if low == 4 && rex & 1 == 0 {
                    continue;
                }
                code.push(0xc0 | low | reg << 3);
            }
            let mut defined = form.flags;
            let bits = size * 8;
            match form.imm {
                Imm::None => {}
                Imm::Byte => code.push(b.rng.value() as u8),
                Imm::Size => code.extend_from_slice(&b.rng.value().to_le_bytes()[..size.min(4) as usize]),
                Imm::Count => {
                    let n = b.rng.next() as u8;
                    code.push(n);
                    let n = n as u32 & if size == 8 { 63 } else { 31 };
                    let double = form.op[0] == 0x0f;
                    if n == 0 {
                        defined = ALL;
                    } else {
                        if n != 1 {
                            defined &= !O;
                        }
                        if form.digit.is_some_and(|d| d < 4) {
                            defined |= A;
                        } else if n > bits || double && n >= bits {
                            if double {
                                continue;
                            }
                            defined &= !C;
                        }
                        if form.digit == Some(7) && n >= bits {
                            defined |= C;
                        }
                    }
                }
            }
            if matches!(form.op, [0x0f, 0xbc | 0xbd]) {
                // An undefined destination for 0; processors, and this, leave it.
                defined = Z;
            }
            b.compare(&code, &s, &data, defined, &format!("round {round}"));
        }
    }
    println!("{} forms", forms.len());
}

#[test]
fn divisions_do_what_the_processor_does() {
    let mut b = Bench::new(77);
    for _ in 0..200_000 {
        let (mut s, data) = b.state();
        let size = [1u32, 2, 4, 8][b.rng.below(4) as usize];
        let signed = b.rng.below(2) == 1;
        // Divided by rcx, with a quotient that fits.
        let bits = size * 8;
        let m = if size == 8 { u64::MAX } else { (1 << bits) - 1 };
        let d = b.rng.value() & m;
        if d == 0 {
            continue;
        }
        s.r[1] = s.r[1] & !m | d;
        let (low, high);
        if signed {
            let sd = ((d << (64 - bits)) as i64 >> (64 - bits)) as i128;
            let q = ((b.rng.value() << (64 - bits)) as i64 >> (64 - bits)) as i128;
            let rem = (b.rng.next() as i128 & 0xffff) % sd.abs();
            let n = q * sd + if (q < 0) != (sd < 0) { -rem } else { rem };
            // A quotient of zero can take either sign of remainder; an overflow is left out.
            if n / sd < -(1i128 << (bits - 1)) || n / sd >= 1i128 << (bits - 1) {
                continue;
            }
            low = n as u64 & m;
            high = (n >> bits) as u64 & m;
        } else {
            high = b.rng.value() % d;
            low = b.rng.value() & m;
        }
        if size == 1 {
            s.r[0] = s.r[0] & !0xffff | low | high << 8;
        } else {
            s.r[0] = s.r[0] & !m | low;
            s.r[2] = s.r[2] & !m | high;
        }
        let modrm = 0xc1 | if signed { 7 << 3 } else { 6 << 3 };
        let code: &[u8] = match size {
            1 => &[0xf6, modrm],
            2 => &[0x66, 0xf7, modrm],
            4 => &[0xf7, modrm],
            _ => &[0x48, 0xf7, modrm],
        };
        b.compare(code, &s, &data, 0, "division");
    }
}

#[test]
fn the_rest_does_what_the_processor_does() {
    let mut b = Bench::new(99);
    let at = b.page as u64 + DATA as u64;
    for _ in 0..3000 {
        for op in [&[0x98u8][..], &[0x66, 0x98], &[0x48, 0x98], &[0x99], &[0x66, 0x99], &[0x48, 0x99], &[0x9e], &[0x9f],
            &[0xf5], &[0xf8], &[0xf9], &[0x91], &[0x48, 0x93], &[0x41, 0x90], &[0x90], &[0x49, 0x95], &[0x0f, 0xc9],
            &[0x49, 0x0f, 0xca], &[0xb0, 7], &[0xb4, 9], &[0x40, 0xb5, 9], &[0x66, 0xb9, 1, 2], &[0xb9, 1, 2, 3, 0x84],
            &[0x48, 0xb9, 1, 2, 3, 4, 5, 6, 7, 0x88], &[0x0f, 0x1f, 0x44, 0, 0], &[0x04, 0x81], &[0x15, 1, 2, 3, 0x84],
            &[0x48, 0x2d, 1, 2, 3, 0x84], &[0x66, 0x3d, 1, 0x82], &[0x0f, 0xae, 0xf0], &[0x9c, 0x9d][..0]]
        {
            if op.is_empty() {
                continue;
            }
            let (s, data) = b.state();
            b.compare(op, &s, &data, ALL, "plain");
        }
        // lea, with every part.
        let (mut s, data) = b.state();
        b.compare(&[0x4b, 0x8d, 0x84, 0x88, 1, 2, 3, 0x84], &s, &data, ALL, "lea");
        b.compare(&[0x43, 0x8d, 0x84, 0xc8, 1, 2, 3, 4], &s, &data, ALL, "lea");
        b.compare(&[0x66, 0x43, 0x8d, 0x44, 0x48, 0x85], &s, &data, ALL, "lea");
        b.compare(&[0x48, 0x8d, 0x0d, 1, 2, 3, 0x84], &s, &data, ALL, "lea rip");
        // Shifts by cl, and doubles.
        s.r[1] = b.rng.value();
        for d in [0u8, 1, 2, 3, 4, 5, 7] {
            b.compare(&[0x48, 0xd3, 0xc0 | d << 3], &s, &data, 0, "by cl");
            b.compare(&[0xd3, 0xc0 | d << 3], &s, &data, 0, "by cl");
        }
        b.compare(&[0x48, 0x0f, 0xa5, 0xf0], &s, &data, 0, "shld");
        b.compare(&[0x48, 0x0f, 0xad, 0xf0], &s, &data, 0, "shrd");
        // Strings, both ways round.
        let (mut s, data) = b.state();
        s.r[6] = at + 48;
        s.r[7] = at + 64;
        s.r[1] = b.rng.below(5);
        if b.rng.below(2) == 0 {
            s.flags |= 0x400;
        }
        for op in [0xa4u8, 0xa5, 0xa6, 0xa7, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf] {
            b.compare(&[op], &s, &data, ALL, "string");
            for rep in [0xf2, 0xf3] {
                b.compare(&[rep, op], &s, &data, ALL, "rep");
                b.compare(&[rep, 0x48, op], &s, &data, ALL, "rep");
            }
        }
        // bt with a bit outside the operand.
        s.r[6] = at + 64;
        s.r[2] = (b.rng.below(1000) as i64 - 500) as u64;
        for op in [0xa3u8, 0xab, 0xb3, 0xbb] {
            b.compare(&[0x48, 0x0f, op, 0x16], &s, &data, C, "bt");
            b.compare(&[0x0f, op, 0x16], &s, &data, C, "bt");
        }
    }
}
