"""An x86-64 interpreter in Python, for the part compiled integer code uses:
the general instructions and SSE2's integer ones (with SSSE3's pshufb). An
instruction outside the set is a Fault; it is never skipped.

Each instruction is decoded once, into the Python statements that do it with
its registers and constants left as parameters (P0, P1, …). Instructions of the
same shape share one compiled factory, which is cheap for the most of the code
that runs once; a block that runs often has its statements joined and compiled
into one function. Both come from the same text."""

import re
import struct

M8 = 0xFFFFFFFFFFFFFFFF
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: M8}
HOT = 24            # runs of a block before it's compiled
LONGEST = 48        # instructions in a block


class Fault(Exception):
    """The guest did what the interpreter can't."""


# What the statements call. Run in the machine's own namespace, whose globals
# are the flags: `fk` says what set them last (0: `ft` holds them all, 1: a
# logic result, 2: an addition, 3: a subtraction, 5: a signed multiplication
# whose overflow is `fa`), and fa, fb, fr, fs that operation's operands, result
# and sign bit's place. They're worked out only when something reads them.
PRELUDE = '''
def cC():
    if fk == 3: return 1 if fa < fb else 0
    if fk == 2: return 1 if fr < fa else 0
    if fk == 0: return ft & 1
    return fa if fk == 5 else 0

def cO():
    if fk == 3: return ((fa ^ fb) & (fa ^ fr)) >> fs & 1
    if fk == 2: return ((fa ^ fr) & (fb ^ fr)) >> fs & 1
    if fk == 0: return ft >> 11 & 1
    return fa if fk == 5 else 0

def cS():
    return fr >> fs & 1 if fk else ft >> 7 & 1

def cP():
    return 1 - (fr & 255).bit_count() % 2 if fk else ft >> 2 & 1

def cL():
    return cS() != cO()

def cA():
    if fk == 3 or fk == 2: return (fa ^ fb ^ fr) >> 4 & 1
    return 0 if fk else ft >> 4 & 1

def flags():
    return (cC() | cP() << 2 | cA() << 4 | ((fr == 0) << 6 if fk else ft & 64) | cS() << 7 | df << 10
            | cO() << 11 | 0x202)

def setflags(v):
    global fk, ft, df
    fk, ft, df = 0, v & 0x8D5, v >> 10 & 1

def KF(v, s, c, o, a):
    """All the flags, from a result of `s` + 1 bits and what the caller worked out."""
    global fk, ft
    fk = 0
    ft = ((1 if c else 0) | (0 if (v & 255).bit_count() & 1 else 4) | (16 if a else 0) | (0 if v else 64)
          | (v >> s & 1) << 7 | (0x800 if o else 0))

def CO(c, o):
    setflags(flags() & ~0x801 | (1 if c else 0) | (0x800 if o else 0))

def ADC(a, b, s):
    c = cC()
    m = (2 << s) - 1
    v = a + b + c & m
    KF(v, s, a + b + c > m, ((a ^ v) & (b ^ v)) >> s & 1, (a ^ b ^ v) & 16)
    return v

def SBB(a, b, s):
    c = cC()
    v = a - b - c & (2 << s) - 1
    KF(v, s, a < b + c, ((a ^ b) & (a ^ v)) >> s & 1, (a ^ b ^ v) & 16)
    return v

def INC(a, s, down):
    m = (2 << s) - 1
    v = a - 1 & m if down else a + 1 & m
    KF(v, s, cC(), a == 1 << s if down else v == 1 << s, (a ^ 1 ^ v) & 16)
    return v

def SH(op, v, n, s):
    bits = s + 1
    n &= 63 if s == 63 else 31
    if n == 0:
        return v
    m = (2 << s) - 1
    if op < 2:
        k = n % bits
        w = v if k == 0 else (v << k | v >> bits - k) & m if op == 0 else (v >> k | v << bits - k) & m
        if op == 0:
            CO(w & 1, w >> s ^ w & 1)
        else:
            CO(w >> s, w >> s ^ w >> s - 1 & 1)
        return w
    if op < 4:
        c = cC()
        for _ in range(n % (bits + 1)):
            if op == 2:
                v, c = (v << 1 | c) & m, v >> s
            else:
                v, c = v >> 1 | c << s, v & 1
        CO(c, v >> s ^ c if op == 2 else v >> s ^ v >> s - 1 & 1)
        return v
    if op == 5:
        w = v >> n
        KF(w, s, v >> n - 1 & 1, v >> s, 0)
    elif op == 7:
        t = (v ^ 1 << s) - (1 << s)
        w = t >> n & m
        KF(w, s, t >> n - 1 & 1, 0, 0)
    else:
        w = v << n & m
        c = v << n >> bits & 1
        KF(w, s, c, w >> s ^ c, 0)
    return w

def SHD(right, a, b, n, s):
    bits = s + 1
    n &= 63 if s == 63 else 31
    if n == 0:
        return a
    if n >= bits:
        raise Fault("a double shift past its operand")
    if right:
        v, c = (a >> n | b << bits - n) & (2 << s) - 1, a >> n - 1 & 1
    else:
        v, c = (a << n | b >> bits - n) & (2 << s) - 1, a >> bits - n & 1
    KF(v, s, c, (v ^ a) >> s, 0)
    return v

def MUL(e, s, signed):
    m = (2 << s) - 1
    a = r[0] & m
    if signed:
        h = 1 << s
        w = ((a ^ h) - h) * ((e ^ h) - h)
    else:
        w = a * e
    v, u = w & m, w >> s + 1 & m
    c = u != (m if signed and v >> s else 0)
    if s == 7:
        r[0] = r[0] & 0xFFFFFFFFFFFF0000 | v | u << 8
    elif s == 15:
        r[0], r[2] = r[0] & 0xFFFFFFFFFFFF0000 | v, r[2] & 0xFFFFFFFFFFFF0000 | u
    else:
        r[0], r[2] = v, u
    KF(v, s, c, c, 0)

def DIV(e, s, signed):
    m = (2 << s) - 1
    n = r[0] & 0xFFFF if s == 7 else (r[2] & m) << s + 1 | r[0] & m
    if signed:
        h = 1 << s
        w = 1 << 2 * s + 1
        n, d = (n ^ w) - w, (e ^ h) - h
    else:
        d = e
    if d == 0:
        raise Fault("a division by zero")
    q = abs(n) // abs(d)
    if (n < 0) != (d < 0):
        q = -q
    t = n - q * d
    if not (-h <= q < h if signed else q <= m):
        raise Fault("a division that overflows")
    q, t = q & m, t & m
    if s == 7:
        r[0] = r[0] & 0xFFFFFFFFFFFF0000 | q | t << 8
    elif s == 15:
        r[0], r[2] = r[0] & 0xFFFFFFFFFFFF0000 | q, r[2] & 0xFFFFFFFFFFFF0000 | t
    else:
        r[0], r[2] = q, t

def LD(a, n):
    o = a - BASE
    if o < 0 or o + n > SIZE:
        raise Fault("a bad access to %#x" % a)
    return int.from_bytes(mem[o:o + n], "little")

def ST(a, v, n):
    o = a - BASE
    if o < 0 or o + n > SIZE:
        raise Fault("a bad access to %#x" % a)
    mem[o:o + n] = v.to_bytes(n, "little")

def STR(op, n, rep):
    """movs, cmps, stos, lods, scas; `rep`: 0, 0xf2 or 0xf3."""
    global fk, fa, fb, fr, fs
    m = (1 << 8 * n) - 1
    step = -n if df else n
    while not rep or r[1]:
        if op == 0xA4:
            ST(r[7], LD(r[6], n), n)
        elif op == 0xAA:
            ST(r[7], r[0] & m, n)
        elif op == 0xAC:
            v = LD(r[6], n)
            r[0] = v if n > 3 else r[0] & ~m | v
        else:
            fa = LD(r[6], n) if op == 0xA6 else r[0] & m
            fb = LD(r[7], n)
            fk, fr, fs = 3, fa - fb & m, 8 * n - 1
        if op in (0xA4, 0xA6, 0xAC):
            r[6] = r[6] + step & M8
        if op != 0xAC:
            r[7] = r[7] + step & M8
        if not rep:
            break
        r[1] = r[1] - 1 & M8
        if op in (0xA6, 0xAE) and (fr == 0) == (rep == 0xF2):
            break

def CPUID():
    leaf = r[0] & 0xFFFFFFFF
    r[0], r[3], r[1], r[2] = {0: (1, 0x756E6547, 0x6C65746E, 0x49656E69),
                              1: (0x6A0, 0x10800, 0, 0x0780A911)}.get(leaf, (0, 0, 0, 0))

def split(v, n):
    m = (1 << 8 * n) - 1
    return [v >> i & m for i in range(0, 128, 8 * n)]

def join(lanes, n):
    m = (1 << 8 * n) - 1
    v = 0
    for i, lane in enumerate(lanes):
        v |= (lane & m) << 8 * n * i
    return v

def signed(lanes, n):
    h = 1 << 8 * n - 1
    return [(v ^ h) - h for v in lanes]

def unpack(a, b, n, high):
    a, b = split(a, n), split(b, n)
    half = len(a) // 2
    a, b = (a[half:], b[half:]) if high else (a[:half], b[:half])
    return join([v for pair in zip(a, b) for v in pair], n)

def shift_lanes(v, count, n, kind):
    bits = 8 * n
    if kind == 4:
        return join([lane >> min(count, bits - 1) for lane in signed(split(v, n), n)], n)
    if count >= bits:
        return 0
    return join([lane >> count if kind == 2 else lane << count for lane in split(v, n)], n)

def pack(a, b, n, low, high):
    lanes = signed(split(a, n), n) + signed(split(b, n), n)
    return join([min(max(v, low), high) for v in lanes], n // 2)

def lanes(n, f, sign=False):
    def do(a, b):
        a, b = split(a, n), split(b, n)
        if sign:
            a, b = signed(a, n), signed(b, n)
        return join([f(p, q) for p, q in zip(a, b)], n)
    return do

def clamp(low, high, f):
    return lambda p, q: min(max(f(p, q), low), high)

def madd(p, q):
    (p0, p1), (q0, q1) = signed([p & 0xFFFF, p >> 16], 2), signed([q & 0xFFFF, q >> 16], 2)
    return p0 * q0 + p1 * q1

add, sub = (lambda p, q: p + q), (lambda p, q: p - q)
ALL = (1 << 128) - 1
PACKED = {
    0x60: lambda a, b: unpack(a, b, 1, 0), 0x61: lambda a, b: unpack(a, b, 2, 0),
    0x62: lambda a, b: unpack(a, b, 4, 0), 0x6C: lambda a, b: unpack(a, b, 8, 0),
    0x68: lambda a, b: unpack(a, b, 1, 1), 0x69: lambda a, b: unpack(a, b, 2, 1),
    0x6A: lambda a, b: unpack(a, b, 4, 1), 0x6D: lambda a, b: unpack(a, b, 8, 1),
    0x63: lambda a, b: pack(a, b, 2, -128, 127), 0x67: lambda a, b: pack(a, b, 2, 0, 255),
    0x6B: lambda a, b: pack(a, b, 4, -32768, 32767),
    0x64: lanes(1, lambda p, q: -(p > q), True), 0x65: lanes(2, lambda p, q: -(p > q), True),
    0x66: lanes(4, lambda p, q: -(p > q), True),
    0x74: lanes(1, lambda p, q: -(p == q)), 0x75: lanes(2, lambda p, q: -(p == q)),
    0x76: lanes(4, lambda p, q: -(p == q)),
    0xD4: lanes(8, add), 0xFC: lanes(1, add), 0xFD: lanes(2, add), 0xFE: lanes(4, add),
    0xF8: lanes(1, sub), 0xF9: lanes(2, sub), 0xFA: lanes(4, sub), 0xFB: lanes(8, sub),
    0xD5: lanes(2, lambda p, q: p * q), 0xE4: lanes(2, lambda p, q: p * q >> 16),
    0xE5: lanes(2, lambda p, q: p * q >> 16, True),
    0xF4: lanes(8, lambda p, q: (p & 0xFFFFFFFF) * (q & 0xFFFFFFFF)), 0xF5: lanes(4, madd),
    0xD8: lanes(1, clamp(0, 255, sub)), 0xD9: lanes(2, clamp(0, 65535, sub)),
    0xDC: lanes(1, clamp(0, 255, add)), 0xDD: lanes(2, clamp(0, 65535, add)),
    0xE8: lanes(1, clamp(-128, 127, sub), True), 0xE9: lanes(2, clamp(-32768, 32767, sub), True),
    0xEC: lanes(1, clamp(-128, 127, add), True), 0xED: lanes(2, clamp(-32768, 32767, add), True),
    0xDA: lanes(1, min), 0xDE: lanes(1, max), 0xEA: lanes(2, min, True), 0xEE: lanes(2, max, True),
    0xE0: lanes(1, lambda p, q: p + q + 1 >> 1), 0xE3: lanes(2, lambda p, q: p + q + 1 >> 1),
    0xF6: lanes(8, lambda p, q: sum(abs(i - j) for i, j in zip(p.to_bytes(8, "little"), q.to_bytes(8, "little")))),
    0xDB: lambda a, b: a & b, 0xDF: lambda a, b: ~a & ALL & b, 0xEB: lambda a, b: a | b,
    0xEF: lambda a, b: a ^ b,
    0x14: lambda a, b: unpack(a, b, 4, 0), 0x15: lambda a, b: unpack(a, b, 4, 1),
    0x100: lambda a, b: join([0 if k & 128 else a >> 8 * (k & 15) & 255 for k in b.to_bytes(16, "little")], 1),
}
for _i in range(3):
    PACKED[0xD1 + _i] = lambda a, b, n=2 << _i: shift_lanes(a, b & M8, n, 2)
    PACKED[0xF1 + _i] = lambda a, b, n=2 << _i: shift_lanes(a, b & M8, n, 6)
    if _i < 2:
        PACKED[0xE1 + _i] = lambda a, b, n=2 << _i: shift_lanes(a, b & M8, n, 4)

def PSHUF(v, i, kind):
    n = 4 if kind == 0x66 else 2
    w = split(v, n)
    at = 4 if kind == 0xF3 else 0
    w[at:at + 4] = [w[at + (i >> 2 * k & 3)] for k in range(4)]
    return join(w, n)

def SHUFPS(a, b, i):
    a, b = split(a, 4), split(b, 4)
    return join([a[i & 3], a[i >> 2 & 3], b[i >> 4 & 3], b[i >> 6 & 3]], 4)

def SHUFPD(a, b, i):
    return a >> 64 * (i & 1) & M8 | (b >> 64 * (i >> 1 & 1) & M8) << 64

def PMOVMSKB(v):
    return sum((b >> 7) << i for i, b in enumerate(v.to_bytes(16, "little")))
'''

ZERO = "(fr == 0 if fk else ft & 64)"
CONDITIONS = ("cO()", "cC()", ZERO, "(cC() or %s)" % ZERO, "cS()", "cP()", "cL()", "(%s or cL())" % ZERO)
READS = re.compile(r"\bc[COSPAL]\(|\bfk\b|\bft\b|\b(?:ADC|SBB|INC|SH|SHD|MUL|STR|CO|KF|flags|setflags)\(")
PARAM = re.compile(r"\bP(\d+)\b")
GLOBALS = "global fk, fa, fb, fr, fs, ft, df"

_PRELUDE = compile(PRELUDE, "<x86 prelude>", "exec")
_factories = {}     # statements -> code of the factory, for every machine


class _Decoder:
    """One instruction, as statements and what stands for their parameters."""

    def __init__(self, code, ip, base):
        self.code, self.ip, self.base, self.start = code, ip, base, ip
        self.lines, self.flag_lines, self.values = [], [], []
        self.ends = False       # its statements return where to go on

    # ---- Bytes

    def byte(self):
        o = self.ip - self.base
        if not 0 <= o < len(self.code):
            raise Fault("code outside memory at %#x" % self.ip)
        self.ip += 1
        return self.code[o]

    def number(self, n, signed=True):
        o = self.ip - self.base
        self.ip += n
        return int.from_bytes(self.code[o:o + n], "little", signed=signed)

    def unknown(self):
        o = self.start - self.base
        return Fault("an unknown instruction at %#x: %s" % (self.start, bytes(self.code[o:o + 10]).hex()))

    # ---- Statements

    def p(self, value):
        self.values.append(value)
        return "P%d" % (len(self.values) - 1)

    def do(self, line):
        self.lines.append(line)

    def reg(self, n, size):
        if size == 8:
            return "r[%s]" % self.p(n)
        if size == 1 and not self.rex and 4 <= n < 8:
            return "(r[%s] >> 8 & 255)" % self.p(n - 4)
        return "(r[%s] & %d)" % (self.p(n), MASK[size])

    def set_reg(self, n, value, size):
        """`value` is already cut to `size`."""
        if size >= 4:
            self.do("r[%s] = %s" % (self.p(n), value))
        elif size == 2:
            q = self.p(n)
            self.do("r[%s] = r[%s] & 0xFFFFFFFFFFFF0000 | %s" % (q, q, value))
        elif not self.rex and 4 <= n < 8:
            q = self.p(n - 4)
            self.do("r[%s] = r[%s] & 0xFFFFFFFFFFFF00FF | (%s) << 8" % (q, q, value))
        else:
            q = self.p(n)
            self.do("r[%s] = r[%s] & 0xFFFFFFFFFFFFFF00 | %s" % (q, q, value))

    def modrm(self, following=0):
        """Reads the operand: `self.g` is the register field, `self.e` the
        other register or None for memory, whose parts are kept. `following`:
        the bytes of immediate after it."""
        b = self.byte()
        self.g = b >> 3 & 7 | (self.rex & 4) << 1
        mode, low = b >> 6, b & 7
        high = (self.rex & 1) << 3
        if mode == 3:
            self.e = low | high
            return
        self.e, self.at, self.index, self.scale, self.far = None, None, None, 0, 0
        if low == 4:
            sib = self.byte()
            index = sib >> 3 & 7 | (self.rex & 2) << 2
            if index != 4:
                self.index, self.scale = index, sib >> 6
            if sib & 7 == 5 and mode == 0:
                self.far = self.number(4)
            else:
                self.at = sib & 7 | high
        elif low == 5 and mode == 0:
            self.far = self.number(4)
            self.far += self.ip + following
        else:
            self.at = low | high
        if mode == 1:
            self.far += self.number(1)
        elif mode == 2:
            self.far += self.number(4)

    def address(self, less=0):
        """The operand's address less `less`, an expression."""
        parts = []
        if self.at is not None:
            parts.append("r[%s]" % self.p(self.at))
        if self.index is not None:
            parts.append("(r[%s] << %s)" % (self.p(self.index), self.p(self.scale)) if self.scale
                         else "r[%s]" % self.p(self.index))
        if self.short:
            return "((%s) & 0xFFFFFFFF) - %d" % (" + ".join(parts + [self.p(self.far)]), less)
        if not parts:
            return self.p((self.far & M8) - less)
        far = self.far - less
        if far:
            parts.append(self.p(far))
        return "%s & %d" % (" + ".join(parts), M8)

    def locate(self):
        if self.e is None:
            self.do("o = " + self.address(self.base))

    def read(self, size):
        """The operand's value, after `locate`."""
        if self.e is not None:
            return self.reg(self.e, size)
        return "mem[o]" if size == 1 else "U%d(mem, o)[0]" % size

    def write(self, value, size):
        if self.e is not None:
            self.set_reg(self.e, value, size)
        elif size == 1:
            self.do("mem[o] = " + value)
        else:
            self.do("S%d(mem, o, %s)" % (size, value))

    def alu(self, kind, size):
        """v = a (kind) b, with the flags."""
        s = 8 * size - 1
        if kind in (0, 5, 7):
            self.do("v = a %s b & %d" % ("+" if kind == 0 else "-", MASK[size]))
            self.flag_lines.append("fk = %d; fa = a; fb = b; fr = v; fs = %d" % (2 if kind == 0 else 3, s))
        elif kind in (2, 3):
            self.do("v = %s(a, b, %d)" % ("ADC" if kind == 2 else "SBB", s))
        else:
            self.do("v = a %s b" % {1: "|", 4: "&", 6: "^"}[kind])
            self.logic(size)

    def logic(self, size):
        self.flag_lines.append("fk = 1; fr = v; fs = %d" % (8 * size - 1))

    def signed(self, name, size):
        h = 1 << 8 * size - 1
        return "((%s ^ %d) - %d)" % (name, h, h)

    def push(self, value):
        self.do("q = r[4] - 8")
        self.do("S8(mem, q - %d, %s)" % (self.base, value))
        self.do("r[4] = q")

    def pop(self, name):
        self.do("%s = U8(mem, r[4] - %d)[0]" % (name, self.base))
        self.do("r[4] = r[4] + 8 & %d" % M8)

    def go(self, where):
        self.do("return " + where)
        self.ends = True

    def imm(self, size):
        """An immediate of `size` (4 bytes for 8), as an unsigned `size` value."""
        return self.number(min(size, 4)) & MASK[size]

    # ---- Decoding

    def decode(self):
        rep, small, self.rex, self.short = 0, False, 0, False
        while True:
            op = self.byte()
            if op == 0x66:
                small = True
            elif op in (0xF2, 0xF3):
                rep = op
            elif op == 0x67:
                self.short = True
            elif op in (0xF0, 0x2E, 0x36, 0x3E, 0x26):
                pass
            elif 0x40 <= op <= 0x4F:
                self.rex = op
                op = self.byte()
                break
            else:
                break
        z = 8 if self.rex & 8 else 2 if small else 4
        size = z if op & 1 else 1
        high = (self.rex & 1) << 3
        if op < 0x40 and op & 7 < 6:
            kind = op >> 3
            if op & 7 >= 4:
                self.do("a = r[0] & %d" % MASK[size])
                self.do("b = " + self.p(self.imm(size)))
                self.alu(kind, size)
                if kind != 7:
                    self.rex |= 0x40
                    self.set_reg(0, "v", size)
                return
            self.modrm()
            self.locate()
            if op & 2:
                self.do("a = " + self.reg(self.g, size))
                self.do("b = " + self.read(size))
            else:
                self.do("a = " + self.read(size))
                self.do("b = " + self.reg(self.g, size))
            self.alu(kind, size)
            if kind != 7:
                self.set_reg(self.g, "v", size) if op & 2 else self.write("v", size)
        elif 0x50 <= op <= 0x57 and not small:
            self.push("r[%s]" % self.p(op & 7 | high))
        elif 0x58 <= op <= 0x5F and not small:
            self.pop("v")
            self.do("r[%s] = v" % self.p(op & 7 | high))
        elif op == 0x63:
            n = 2 if z == 2 else 4
            self.modrm()
            self.locate()
            self.do("a = " + self.read(n))
            self.set_reg(self.g, "%s & %d" % (self.signed("a", n), MASK[z]) if z == 8 else "a", z)
        elif op in (0x68, 0x6A) and not small:
            self.push(self.p(self.number(4 if op == 0x68 else 1) & M8))
        elif op in (0x69, 0x6B):
            n = 1 if op == 0x6B else min(z, 4)
            self.modrm(n)
            self.locate()
            self.do("a = " + self.read(z))
            self.imul("a", self.p(self.number(n)), z)
        elif 0x70 <= op <= 0x7F:
            self.branch(op & 15, self.number(1))
        elif op in (0x80, 0x81, 0x83):
            n = min(z, 4) if op == 0x81 else 1
            self.modrm(n)
            kind = self.g & 7
            self.locate()
            self.do("a = " + self.read(size))
            self.do("b = " + self.p(self.number(n) & MASK[size]))
            self.alu(kind, size)
            if kind != 7:
                self.write("v", size)
        elif op in (0x84, 0x85):
            self.modrm()
            self.locate()
            self.do("v = %s & %s" % (self.read(size), self.reg(self.g, size)))
            self.logic(size)
        elif op in (0x86, 0x87):
            self.modrm()
            self.locate()
            self.do("a = " + self.read(size))
            self.do("b = " + self.reg(self.g, size))
            self.write("b", size)
            self.set_reg(self.g, "a", size)
        elif op in (0x88, 0x89):
            self.modrm()
            self.locate()
            self.write(self.reg(self.g, size), size)
        elif op in (0x8A, 0x8B):
            self.modrm()
            self.locate()
            self.set_reg(self.g, self.read(size), size)
        elif op == 0x8D:
            self.modrm()
            if self.e is not None:
                raise self.unknown()
            text = self.address()
            self.set_reg(self.g, text if z == 8 else "(%s) & %d" % (text, MASK[z]), z)
        elif op == 0x8F and not small:
            self.modrm()
            self.pop("v")
            self.locate()
            self.write("v", 8)
        elif op == 0x90 and not self.rex & 1:
            pass
        elif 0x90 <= op <= 0x97:
            self.rex |= 0x40
            self.do("a = " + self.reg(0, z))
            self.do("b = " + self.reg(op & 7 | high, z))
            self.set_reg(0, "b", z)
            self.set_reg(op & 7 | high, "a", z)
        elif op == 0x98:
            self.do("a = r[0] & %d" % MASK[z // 2])
            self.set_reg(0, "%s & %d" % (self.signed("a", z // 2), MASK[z]), z)
        elif op == 0x99:
            self.set_reg(2, "(%d if r[0] & %d else 0)" % (MASK[z], 1 << 8 * z - 1), z)
        elif op == 0x9C and not small:
            self.push("flags()")
        elif op == 0x9D and not small:
            self.pop("v")
            self.do("setflags(v)")
        elif op == 0x9E:
            self.do("setflags(r[0] >> 8 & 0xD5 | flags() & 0xC00)")
        elif op == 0x9F:
            self.do("r[0] = r[0] & 0xFFFFFFFFFFFF00FF | (flags() & 0xD5 | 2) << 8")
        elif 0xA0 <= op <= 0xA3:
            self.e = None
            self.do("o = " + self.p(self.number(8, False) - self.base))
            self.rex |= 0x40
            if op < 0xA2:
                self.set_reg(0, self.read(size), size)
            else:
                self.write(self.reg(0, size), size)
        elif 0xA4 <= op <= 0xA7 or 0xAA <= op <= 0xAF:
            self.do("STR(%d, %d, %d)" % (op & 0xFE, size, rep))
        elif op in (0xA8, 0xA9):
            self.do("v = r[0] & " + self.p(self.imm(size)))
            self.logic(size)
        elif 0xB0 <= op <= 0xB7:
            self.set_reg(op & 7 | high, self.p(self.number(1, False)), 1)
        elif 0xB8 <= op <= 0xBF:
            self.set_reg(op & 7 | high, self.p(self.number(8, False) if z == 8 else self.imm(z)), z)
        elif op in (0xC0, 0xC1) or 0xD0 <= op <= 0xD3:
            self.modrm(1 if op < 0xD0 else 0)
            self.locate()
            n = self.p(self.number(1, False)) if op < 0xD0 else "1" if op < 0xD2 else "r[1]"
            self.do("v = SH(%d, %s, %s, %d)" % (4 if self.g & 7 == 6 else self.g & 7, self.read(size), n,
                                                8 * size - 1))
            self.write("v", size)
        elif op in (0xC2, 0xC3):
            extra = self.number(2, False) if op == 0xC2 else 0
            self.do("v = U8(mem, r[4] - %d)[0]" % self.base)
            self.do("r[4] = r[4] + %d & %d" % (8 + extra, M8))
            self.go("v")
        elif op in (0xC6, 0xC7):
            self.modrm(min(size, 4))
            if self.g & 7:
                raise self.unknown()
            self.locate()
            self.write(self.p(self.imm(size)), size)
        elif op == 0xC9:
            self.do("q = r[5]")
            self.do("r[5] = U8(mem, q - %d)[0]" % self.base)
            self.do("r[4] = q + 8 & %d" % M8)
        elif 0xE0 <= op <= 0xE3:
            far = self.number(1)
            if op == 0xE3:
                test = "r[1] == 0"
            else:
                self.do("r[1] = r[1] - 1 & %d" % M8)
                test = "r[1]" if op == 0xE2 else "r[1] and %s%s" % ("" if op == 0xE1 else "not ", ZERO)
            self.go("%s if %s else %s" % (self.p(self.ip + far & M8), test, self.p(self.ip)))
        elif op == 0xE8:
            far = self.number(4)
            self.push(self.p(self.ip))
            self.go(self.p(self.ip + far & M8))
        elif op in (0xE9, 0xEB):
            far = self.number(4 if op == 0xE9 else 1)
            self.go(self.p(self.ip + far & M8))
        elif op in (0xF5, 0xF8, 0xF9):
            self.do("setflags(flags() %s)" % {0xF5: "^ 1", 0xF8: "& ~1", 0xF9: "| 1"}[op])
        elif op in (0xFC, 0xFD):
            self.do("df = %d" % (op & 1))
        elif op in (0xF6, 0xF7):
            test = self.code[self.ip - self.base] & 0x30 == 0
            self.modrm(min(size, 4) if test else 0)
            self.locate()
            kind = self.g & 7
            if kind < 2:
                self.do("v = %s & %s" % (self.read(size), self.p(self.imm(size))))
                self.logic(size)
            elif kind == 2:
                self.write("%s ^ %d" % (self.read(size), MASK[size]), size)
            elif kind == 3:
                self.do("a = 0")
                self.do("b = " + self.read(size))
                self.alu(5, size)
                self.write("v", size)
            else:
                self.do("%s(%s, %d, %d)" % ("MUL" if kind < 6 else "DIV", self.read(size), 8 * size - 1, kind & 1))
        elif op in (0xFE, 0xFF):
            self.modrm()
            self.locate()
            kind = self.g & 7
            if kind < 2:
                self.do("v = INC(%s, %d, %d)" % (self.read(size), 8 * size - 1, kind))
                self.write("v", size)
            elif op == 0xFE:
                raise self.unknown()
            elif kind == 2:
                self.do("v = " + self.read(8))
                self.push(self.p(self.ip))
                self.go("v")
            elif kind == 4:
                self.go(self.read(8))
            elif kind == 6 and not small:
                self.do("v = " + self.read(8))
                self.push("v")
            else:
                raise self.unknown()
        elif op == 0x0F:
            self.two_bytes(self.byte(), z, 0xF3 if rep == 0xF3 else 0xF2 if rep else 0x66 if small else 0)
        else:
            raise self.unknown()

    def branch(self, code, far):
        test = CONDITIONS[code >> 1]
        there, here = self.p(self.ip + far & M8), self.p(self.ip)
        self.go("%s if %s else %s" % ((here, test, there) if code & 1 else (there, test, here)))

    def imul(self, a, b, size):
        """The register field = a * b, `b` signed already."""
        h, m = 1 << 8 * size - 1, MASK[size]
        self.do("u = %s * %s" % (self.signed(a, size), b))
        self.do("v = u & %d" % m)
        self.set_reg(self.g, "v", size)
        self.flag_lines.append("fk = 5; fa = 1 if (v ^ %d) - %d != u else 0; fr = v; fs = %d" % (h, h, 8 * size - 1))

    def two_bytes(self, op, z, form):
        size = z if op & 1 else 1
        if 0x18 <= op <= 0x1F:
            self.modrm()
        elif op == 0x31:
            self.do("r[0], r[2] = TICKS()")
        elif 0x40 <= op <= 0x4F:
            self.modrm()
            self.locate()
            self.do("a = " + self.read(z))
            test = CONDITIONS[op >> 1 & 7]
            keep = self.reg(self.g, z)
            self.set_reg(self.g, "(%s if %s else %s)" % ((keep, test, "a") if op & 1 else ("a", test, keep)), z)
        elif 0x80 <= op <= 0x8F:
            self.branch(op & 15, self.number(4))
        elif 0x90 <= op <= 0x9F:
            self.modrm()
            self.locate()
            test = CONDITIONS[op >> 1 & 7]
            self.write("(%s if %s else %s)" % ((0, test, 1) if op & 1 else (1, test, 0)), 1)
        elif op == 0xA2:
            self.do("CPUID()")
        elif op in (0xA3, 0xAB, 0xB3, 0xBB, 0xBA):
            self.modrm(op == 0xBA)
            if op == 0xBA:
                if not self.g & 4:
                    raise self.unknown()
                kind = self.g & 3
                self.locate()
                self.do("n = " + self.p(self.number(1, False) & 8 * z - 1))
            else:
                kind = op >> 3 & 3
                self.do("n = " + self.reg(self.g, z))
                self.locate()
                if self.e is None:
                    # With a register, the bit reaches outside the operand in memory.
                    self.do("o += (%s >> %d) * %d" % (self.signed("n", z), {2: 4, 4: 5, 8: 6}[z], z))
                self.do("n &= %d" % (8 * z - 1))
            self.do("a = " + self.read(z))
            self.do("setflags(flags() & ~1 | a >> n & 1)")
            if kind:
                self.write(("a | 1 << n", "a & ~(1 << n)", "a ^ 1 << n")[kind - 1], z)
        elif op in (0xA4, 0xA5, 0xAC, 0xAD):
            self.modrm(1 - (op & 1))
            self.locate()
            n = "r[1]" if op & 1 else self.p(self.number(1, False))
            self.do("v = SHD(%d, %s, %s, %s, %d)" % (op >= 0xA8, self.read(z), self.reg(self.g, z), n, 8 * z - 1))
            self.write("v", z)
        elif op == 0xAE:
            self.modrm()
            if self.e is None or self.g & 7 < 5:
                raise self.unknown()
        elif op == 0xAF:
            self.modrm()
            self.locate()
            self.do("a = " + self.read(z))
            self.do("b = " + self.reg(self.g, z))
            self.imul("a", self.signed("b", z), z)
        elif op in (0xB0, 0xB1):
            self.modrm()
            self.locate()
            self.do("b = " + self.read(size))
            self.do("a = r[0] & %d" % MASK[size])
            self.alu(7, size)
            # A 32-bit one that fails clears rax's high half, and one that succeeds the operand's.
            keep, self.rex = self.rex, self.rex
            swap = self.reg(self.g, size)
            body, self.lines = self.lines, []
            self.write(swap, size)
            taken, self.lines = self.lines, []
            self.rex |= 0x40
            self.set_reg(0, "b", size)
            self.rex = keep
            missed, self.lines = self.lines, body
            self.do("if a == b: " + "; ".join(taken))
            self.do("else: " + "; ".join(missed))
        elif op in (0xB6, 0xB7, 0xBE, 0xBF):
            n = 1 if not op & 1 else 2
            self.modrm()
            self.locate()
            if op < 0xB8:
                self.set_reg(self.g, self.read(n), z)
            else:
                self.do("a = " + self.read(n))
                self.set_reg(self.g, "%s & %d" % (self.signed("a", n), MASK[z]), z)
        elif op in (0xBC, 0xBD):
            self.modrm()
            self.locate()
            self.do("a = " + self.read(z))
            # With no bit set the register stays as it is, high half too.
            self.set_reg(self.g, "(a & -a).bit_length() - 1" if op == 0xBC else "a.bit_length() - 1", z)
            self.do("if a: " + self.lines.pop())
            self.do("setflags(flags() & ~64 | (0 if a else 64))")
        elif op in (0xC0, 0xC1):
            self.modrm()
            self.locate()
            self.do("a = " + self.read(size))
            self.do("b = " + self.reg(self.g, size))
            self.alu(0, size)
            self.set_reg(self.g, "a", size)
            self.write("v", size)
        elif 0xC8 <= op <= 0xCF:
            n = 8 if z == 8 else 4
            q = self.p(op & 7 | (self.rex & 1) << 3)
            self.do('r[%s] = int.from_bytes((r[%s] & %d).to_bytes(%d, "little"), "big")' % (q, q, MASK[n], n))
        else:
            self.sse(op, z, form)

    # ---- SSE

    def x(self, n):
        return "x[%s]" % self.p(n)

    def read_x(self):
        return self.x(self.e) if self.e is not None else "LD(o + %d, 16)" % self.base

    def write_x(self, value):
        self.do("%s = %s" % (self.x(self.e), value) if self.e is not None else "ST(o + %d, %s, 16)" % (self.base, value))

    def sse(self, op, z, form):
        wide = 8 if self.rex & 8 else 4
        has_imm = op in (0x70, 0x71, 0x72, 0x73, 0xC4, 0xC5, 0xC6)
        third = self.byte() if op == 0x38 else 0
        self.modrm(1 if has_imm else 0)
        self.locate()
        i = self.number(1, False) if has_imm else 0
        g = self.x(self.g) if op not in (0x71, 0x72, 0x73) else ""
        plain = form in (0, 0x66)
        if op in (0x10, 0x11) and not plain:
            n = 4 if form == 0xF3 else 8
            if op == 0x10 and self.e is None:
                self.do("%s = %s" % (g, self.read(n)))
            elif op == 0x11 and self.e is None:
                self.write("%s & %d" % (g, MASK[n]), n)
            else:
                to, of = (g, self.x(self.e)) if op == 0x10 else (self.x(self.e), g)
                self.do("%s = %s & ~%d | %s & %d" % (to, to, MASK[n], of, MASK[n]))
        elif op in (0x10, 0x28) and plain or op == 0x6F and form in (0x66, 0xF3):
            self.do("%s = %s" % (g, self.read_x()))
        elif op in (0x11, 0x29, 0x2B) and plain or op == 0x7F and form in (0x66, 0xF3) or op == 0xE7 and form == 0x66:
            self.write_x(g)
        elif op in (0x12, 0x13, 0x16, 0x17) and plain:
            top = op >= 0x16
            if self.e is None:
                if op & 1:
                    self.write("%s >> 64" % g if top else "%s & %d" % (g, M8), 8)
                else:
                    self.do("%s = %s" % (g, "%s & %d | %s << 64" % (g, M8, self.read(8)) if top
                                         else "%s >> 64 << 64 | %s" % (g, self.read(8))))
            elif op & 1 or form:
                raise self.unknown()
            else:
                e = self.x(self.e)
                self.do("%s = %s" % (g, "(%s & %d) | (%s & %d) << 64" % (g, M8, e, M8) if top
                                     else "%s >> 64 << 64 | %s >> 64" % (g, e)))
        elif op == 0x6E and form == 0x66:
            self.rex |= 0x40
            self.do("%s = %s" % (g, self.read(wide)))
        elif op == 0x7E and form == 0x66:
            self.rex |= 0x40
            self.write("%s & %d" % (g, MASK[wide]), wide)
        elif op == 0x7E and form == 0xF3:
            self.do("%s = %s" % (g, "%s & %d" % (self.x(self.e), M8) if self.e is not None else self.read(8)))
        elif op == 0xD6 and form == 0x66:
            if self.e is not None:
                self.do("%s = %s & %d" % (self.x(self.e), g, M8))
            else:
                self.write("%s & %d" % (g, M8), 8)
        elif op == 0x70 and form:
            self.do("%s = PSHUF(%s, %d, %d)" % (g, self.read_x(), i, form))
        elif op in (0x71, 0x72, 0x73) and form == 0x66 and self.e is not None:
            e, kind = self.x(self.e), self.g & 7
            if op == 0x73 and kind in (3, 7):
                self.do("%s = %s" % (e, "0" if i > 15 else "%s >> %d" % (e, 8 * i) if kind == 3
                                     else "%s << %d & ALL" % (e, 8 * i)))
            elif kind in (2, 6) or kind == 4 and op != 0x73:
                self.do("%s = shift_lanes(%s, %d, %d, %d)" % (e, e, i, 2 << op - 0x71, kind))
            else:
                raise self.unknown()
        elif op == 0xD7 and form == 0x66 and self.e is not None:
            self.do("r[%s] = PMOVMSKB(%s)" % (self.p(self.g), self.x(self.e)))
        elif op == 0xC4 and form == 0x66:
            self.do("%s = %s & ~%d | %s << %d" % (g, g, 0xFFFF << 16 * (i & 7), self.read(2), 16 * (i & 7)))
        elif op == 0xC5 and form == 0x66 and self.e is not None:
            self.do("r[%s] = %s >> %d & 0xFFFF" % (self.p(self.g), self.x(self.e), 16 * (i & 7)))
        elif op == 0xC6 and plain:
            self.do("%s = %s(%s, %s, %d)" % (g, "SHUFPD" if form else "SHUFPS", g, self.read_x(), i))
        elif op == 0x38 and third == 0 and form == 0x66:
            self.do("%s = PACKED[256](%s, %s)" % (g, g, self.read_x()))
        elif op in (0x14, 0x15, 0x54, 0x55, 0x56, 0x57) and plain:
            same = {0x54: 0xDB, 0x55: 0xDF, 0x56: 0xEB, 0x57: 0xEF}.get(op, op if form == 0 else op + 0x58)
            self.do("%s = PACKED[%d](%s, %s)" % (g, same, g, self.read_x()))
        elif form == 0x66 and (0x60 <= op <= 0x6D or 0x74 <= op <= 0x76 or 0xD1 <= op <= 0xFE) and op in KNOWN_PACKED:
            self.do("%s = PACKED[%d](%s, %s)" % (g, op, g, self.read_x()))
        else:
            raise self.unknown()


def _known_packed():
    names = {"M8": M8, "Fault": Fault}
    exec(_PRELUDE, names)
    return frozenset(names["PACKED"])


KNOWN_PACKED = _known_packed()


class Machine:
    """A processor and `size` bytes of memory from the guest address `base`.
    The code in it must not change: what is decoded is kept, so a machine
    started again (`reset`) runs faster than a new one."""

    def __init__(self, base, size):
        self.base, self.size = base, size
        self.mem, self.r, self.x = bytearray(size), [0] * 16, [0] * 16
        self.count = 0
        self.ns = {"mem": self.mem, "r": self.r, "x": self.x, "BASE": base, "SIZE": size, "M8": M8, "Fault": Fault,
                   "TICKS": self._ticks}
        for n, c in ((2, "<H"), (4, "<I"), (8, "<Q")):
            s = struct.Struct(c)
            self.ns["U%d" % n], self.ns["S%d" % n] = s.unpack_from, s.pack_into
        exec(_PRELUDE, self.ns)
        self.cold, self.hot, self.made = {}, {}, {}
        self.set_flags(2)

    def reset(self):
        """As new, but for what was decoded; the caller fills the memory again."""
        self.mem[:] = bytes(self.size)
        self.r[:] = [0] * 16
        self.x[:] = [0] * 16
        self.count = 0
        self.set_flags(2)

    def _ticks(self):
        t = self.count * 3
        return t & 0xFFFFFFFF, t >> 32 & 0xFFFFFFFF

    def flags(self):
        return self.ns["flags"]()

    def set_flags(self, v):
        for name in ("fk", "fa", "fb", "fr", "ft", "df"):
            self.ns[name] = 0
        self.ns["fs"] = 63
        self.ns["setflags"](v)

    def _block(self, ip, most=LONGEST):
        out = []
        while len(out) < most:
            d = _Decoder(self.mem, ip, self.base)
            try:
                d.decode()
            except Fault as e:
                if out:
                    break
                d.lines, d.flag_lines, d.ends = ["raise Fault(%s)" % d.p(str(e))], [], True
            ip = d.ip
            out.append(d)
            if d.ends:
                return out
        out[-1].do("return " + out[-1].p(ip))
        out[-1].ends = True
        return out

    def _step(self, d):
        """The function of one instruction, from its shape's factory."""
        text = "\n  ".join([GLOBALS] + d.lines[:-1] + d.flag_lines + d.lines[-1:] if d.ends
                           else [GLOBALS] + d.lines + d.flag_lines)
        key = (len(d.values), text)
        code = _factories.get(key)
        if code is None:
            names = ", ".join("P%d" % i for i in range(key[0]))
            code = _factories[key] = compile("def make(%s):\n def f():\n  %s\n return f" % (names, text), "<x86>", "exec")
        make = self.made.get(key)
        if make is None:
            exec(code, self.ns)
            make = self.made[key] = self.ns["make"]
        return make(*d.values)

    def _compile(self, block):
        """The whole block as one function, without the flags nothing reads."""
        out = [GLOBALS]
        for i, d in enumerate(block):
            flag_lines = d.flag_lines
            if flag_lines:
                for later in block[i + 1:]:
                    if any(READS.search(line) for line in later.lines):
                        break
                    if later.flag_lines:
                        flag_lines = []
                        break
            lines = d.lines[:-1] + flag_lines + d.lines[-1:] if d.ends else d.lines + flag_lines
            values = d.values
            out += [PARAM.sub(lambda m: repr(values[int(m.group(1))]), line) for line in lines]
        exec("def f():\n " + "\n ".join(out), self.ns)
        return self.ns["f"]

    def step(self, ip):
        """One instruction at `ip`; where the next one is."""
        d = self._block(ip, 1)[0]
        return self._step(d)()

    def run(self, ip, budget):
        """Runs from `ip` until it leaves the memory; where it went."""
        hot, cold = self.hot, self.cold
        end = self.count + budget
        try:
            while True:
                f = hot.get(ip)
                if f is not None:
                    self.count += f[1]
                    if self.count > end:
                        raise Fault("the call didn't end")
                    ip = f[0]()
                    continue
                c = cold.get(ip)
                if c is None:
                    if not 0 <= ip - self.base < self.size:
                        return ip
                    block = self._block(ip)
                    steps = [self._step(d) for d in block]
                    c = cold[ip] = [0, steps[:-1], steps[-1], len(steps)]
                c[0] += 1
                if c[0] > HOT:
                    hot[ip] = (self._compile(self._block(ip)), c[3])
                    del cold[ip]
                    continue
                self.count += c[3]
                for f in c[1]:
                    f()
                ip = c[2]()
        except (struct.error, IndexError, OverflowError, ValueError) as e:
            raise Fault("a bad access in the block at %#x (%s)" % (ip, e)) from None
