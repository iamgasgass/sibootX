'use strict';
// An x86-64 interpreter in JavaScript, for the part compiled integer code
// uses: the general instructions and SSE2's integer ones (with SSSE3's
// pshufb). An instruction outside the set is a Fault; it is never skipped.
// Port of ashell/sibootx/macadi/x86.py. Node.js Lab's Node has no JIT and no
// WebAssembly (iOS): this asks for neither.
//
// Each instruction is decoded once, into the statements that do it with its
// registers and constants left as parameters (P0, P1, …). Instructions of the
// same shape share one compiled factory, which is cheap for the most of the
// code that runs once; a block that runs often has its statements joined and
// compiled into one function. Both come from the same text.
//
// Nothing here is a Buffer: in Node.js Lab's sandbox each touch of one goes
// through a proxy.
//
// Registers are BigInts, always cut to 64 bits (128 for SSE's). Places in the
// guest's memory and code are plain numbers, counted from its base.

const M8 = 0xFFFFFFFFFFFFFFFFn;
const MASK = { 1: 0xFFn, 2: 0xFFFFn, 4: 0xFFFFFFFFn, 8: M8 };
const HOT = 24;             // runs of a block before it's compiled
const LONGEST = 48;         // instructions in a block

/** The guest did what the interpreter can't. */
class Fault extends Error {}

const hex = n => '0x' + n.toString(16);

const ZERO = '(M.fk ? M.fr === 0n : (M.ft & 64) !== 0)';
const CONDITIONS = ['cO()', 'cC()', ZERO, `(cC() || ${ZERO})`, 'cS()', 'cP()', 'cL()', `(${ZERO} || cL())`];
const READS = /\bc[COSPAL]\(|\bfk\b|\bft\b|\b(?:ADC|SBB|INC|SH|SHD|MUL|STR|CO|KF|flags|setflags)\(/;
const LOCALS = 'let a, b, v, u, q, n, o;';
const literal = v => (typeof v === 'bigint' ? v + 'n' : JSON.stringify(v));

// SSE's instructions that take two registers' worth: how each works on lanes of the scratch registers A and B into C.
const PACKED = new Set([0x60, 0x61, 0x62, 0x6C, 0x68, 0x69, 0x6A, 0x6D, 0x63, 0x67, 0x6B, 0x64, 0x65, 0x66, 0x74, 0x75, 0x76,
  0xD4, 0xFC, 0xFD, 0xFE, 0xF8, 0xF9, 0xFA, 0xFB, 0xD5, 0xE4, 0xE5, 0xF4, 0xF5, 0xD8, 0xD9, 0xDC, 0xDD, 0xE8, 0xE9, 0xEC,
  0xED, 0xDA, 0xDE, 0xEA, 0xEE, 0xE0, 0xE3, 0xF6, 0xDB, 0xDF, 0xEB, 0xEF, 0xD1, 0xD2, 0xD3, 0xE1, 0xE2, 0xF1, 0xF2, 0xF3]);

/** One instruction, as statements and what stands for their parameters. */
class Decoder {
  constructor(code, at, base) {
    this.code = code; this.at0 = at; this.ip = at; this.base = base;
    this.lines = []; this.flagLines = []; this.values = [];
    this.ends = false;      // its statements return where to go on
  }

  // ---- Bytes

  byte() {
    if (this.ip < 0 || this.ip >= this.code.length) throw new Fault('code outside memory at ' + hex(this.base + this.ip));
    return this.code[this.ip++];
  }

  /** A little-endian number, a BigInt. */
  number(n, signed = true) {
    let v = 0n;
    for (let i = n - 1; i >= 0; i--) v = v << 8n | BigInt(this.code[this.ip + i] || 0);
    this.ip += n;
    return signed ? BigInt.asIntN(8 * n, v) : v;
  }

  unknown() {
    const bytes = Array.from(this.code.subarray(this.at0, this.at0 + 10), b => b.toString(16).padStart(2, '0')).join('');
    return new Fault(`an unknown instruction at ${hex(this.base + this.at0)}: ${bytes}`);
  }

  // ---- Statements

  p(value) { this.values.push(value); return 'P' + (this.values.length - 1); }

  do(line) { this.lines.push(line); }

  reg(n, size) {
    if (size === 8) return `r[${this.p(n)}]`;
    if (size === 1 && !this.rex && n >= 4 && n < 8) return `(r[${this.p(n - 4)}] >> 8n & 255n)`;
    return `(r[${this.p(n)}] & ${MASK[size]}n)`;
  }

  /** `value` is already cut to `size`. */
  setReg(n, value, size) {
    if (size >= 4) this.do(`r[${this.p(n)}] = ${value}`);
    else if (size === 2) { const q = this.p(n); this.do(`r[${q}] = r[${q}] & 0xFFFFFFFFFFFF0000n | ${value}`); }
    else if (!this.rex && n >= 4 && n < 8) {
      const q = this.p(n - 4);
      this.do(`r[${q}] = r[${q}] & 0xFFFFFFFFFFFF00FFn | (${value}) << 8n`);
    } else { const q = this.p(n); this.do(`r[${q}] = r[${q}] & 0xFFFFFFFFFFFFFF00n | ${value}`); }
  }

  /** Reads the operand: `this.g` is the register field, `this.e` the other register or null for memory, whose parts
   *  are kept. `following`: the bytes of immediate after it. */
  modrm(following = 0) {
    const b = this.byte();
    this.g = b >> 3 & 7 | (this.rex & 4) << 1;
    const mode = b >> 6, low = b & 7, high = (this.rex & 1) << 3;
    if (mode === 3) { this.e = low | high; return; }
    this.e = this.at = this.index = null; this.scale = 0; this.far = 0n;
    if (low === 4) {
      const sib = this.byte(), index = sib >> 3 & 7 | (this.rex & 2) << 2;
      if (index !== 4) { this.index = index; this.scale = sib >> 6; }
      if ((sib & 7) === 5 && mode === 0) this.far = this.number(4);
      else this.at = sib & 7 | high;
    } else if (low === 5 && mode === 0) {
      this.far = this.number(4);
      this.far += BigInt(this.base + this.ip + following);
    } else this.at = low | high;
    if (mode === 1) this.far += this.number(1);
    else if (mode === 2) this.far += this.number(4);
  }

  /** The operand's address less `less`, an expression. */
  address(less = 0n) {
    const parts = [];
    if (this.at !== null) parts.push(`r[${this.p(this.at)}]`);
    if (this.index !== null) {
      parts.push(this.scale ? `(r[${this.p(this.index)}] << ${this.p(BigInt(this.scale))})` : `r[${this.p(this.index)}]`);
    }
    if (this.short) return `((${parts.concat(this.p(this.far)).join(' + ')}) & 0xFFFFFFFFn) - ${less}n`;
    if (!parts.length) return this.p((this.far & M8) - less);
    const far = this.far - less;
    if (far) parts.push(this.p(far));
    return `${parts.join(' + ')} & ${M8}n`;
  }

  locate() {
    if (this.e !== null) return;
    if (this.at === null && this.index === null && !this.short) this.do('o = ' + this.p(Number((this.far & M8) - BigInt(this.base))));
    else this.do(`o = Number(${this.address(BigInt(this.base))})`);
  }

  /** The operand's value, after `locate`. */
  read(size) {
    if (this.e !== null) return this.reg(this.e, size);
    return { 1: 'BigInt(d.getUint8(o))', 2: 'BigInt(d.getUint16(o, true))', 4: 'BigInt(d.getUint32(o, true))',
      8: 'd.getBigUint64(o, true)' }[size];
  }

  write(value, size) {
    if (this.e !== null) this.setReg(this.e, value, size);
    else if (size === 8) this.do(`d.setBigUint64(o, ${value}, true)`);
    else this.do(`d.setUint${8 * size}(o, Number(${value}), true)`);
  }

  /** v = a (kind) b, with the flags. */
  alu(kind, size) {
    const s = 8 * size - 1;
    if (kind === 0 || kind === 5 || kind === 7) {
      this.do(`v = a ${kind === 0 ? '+' : '-'} b & ${MASK[size]}n`);
      this.flagLines.push(`M.fk = ${kind === 0 ? 2 : 3}; M.fa = a; M.fb = b; M.fr = v; M.fs = ${s}n`);
    } else if (kind === 2 || kind === 3) this.do(`v = ${kind === 2 ? 'ADC' : 'SBB'}(a, b, ${s}n)`);
    else { this.do(`v = a ${{ 1: '|', 4: '&', 6: '^' }[kind]} b`); this.logic(size); }
  }

  logic(size) { this.flagLines.push(`M.fk = 1; M.fr = v; M.fs = ${8 * size - 1}n`); }

  signed(name, size) { return `BigInt.asIntN(${8 * size}, ${name})`; }

  /** `value`, signed in `from` bytes, cut to `to`. */
  extended(name, from, to) { return `BigInt.asUintN(${8 * to}, BigInt.asIntN(${8 * from}, ${name}))`; }

  push(value) {
    this.do('q = r[4] - 8n');
    this.do(`d.setBigUint64(Number(q) - ${this.base}, ${value}, true)`);
    this.do('r[4] = q');
  }

  pop(name) {
    this.do(`${name} = d.getBigUint64(Number(r[4]) - ${this.base}, true)`);
    this.do(`r[4] = r[4] + 8n & ${M8}n`);
  }

  /** `where`: an expression of a place. */
  go(where) { this.do('return ' + where); this.ends = true; }

  /** The BigInt address in the expression `v`, as a place. */
  place(v) { return `Number(${v}) - ${this.base}`; }

  /** An immediate of `size` (4 bytes for 8), as an unsigned `size` value. */
  imm(size) { return this.number(Math.min(size, 4)) & MASK[size]; }

  // ---- Decoding

  decode() {
    let rep = 0, small = false, op;
    this.rex = 0; this.short = false;
    for (;;) {
      op = this.byte();
      if (op === 0x66) small = true;
      else if (op === 0xF2 || op === 0xF3) rep = op;
      else if (op === 0x67) this.short = true;
      else if ([0xF0, 0x2E, 0x36, 0x3E, 0x26].includes(op)) continue;
      else if (op >= 0x40 && op <= 0x4F) { this.rex = op; op = this.byte(); break; }
      else break;
    }
    const z = this.rex & 8 ? 8 : small ? 2 : 4;
    const size = op & 1 ? z : 1;
    const high = (this.rex & 1) << 3;
    if (op < 0x40 && (op & 7) < 6) {
      const kind = op >> 3;
      if ((op & 7) >= 4) {
        this.do(`a = r[0] & ${MASK[size]}n`);
        this.do('b = ' + this.p(this.imm(size)));
        this.alu(kind, size);
        if (kind !== 7) { this.rex |= 0x40; this.setReg(0, 'v', size); }
        return;
      }
      this.modrm();
      this.locate();
      if (op & 2) {
        this.do('a = ' + this.reg(this.g, size));
        this.do('b = ' + this.read(size));
      } else {
        this.do('a = ' + this.read(size));
        this.do('b = ' + this.reg(this.g, size));
      }
      this.alu(kind, size);
      if (kind !== 7) { if (op & 2) this.setReg(this.g, 'v', size); else this.write('v', size); }
    } else if (op >= 0x50 && op <= 0x57 && !small) this.push(`r[${this.p(op & 7 | high)}]`);
    else if (op >= 0x58 && op <= 0x5F && !small) {
      this.pop('v');
      this.do(`r[${this.p(op & 7 | high)}] = v`);
    } else if (op === 0x63) {
      const n = z === 2 ? 2 : 4;
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(n));
      this.setReg(this.g, z === 8 ? this.extended('a', n, z) : 'a', z);
    } else if ((op === 0x68 || op === 0x6A) && !small) this.push(this.p(this.number(op === 0x68 ? 4 : 1) & M8));
    else if (op === 0x69 || op === 0x6B) {
      const n = op === 0x6B ? 1 : Math.min(z, 4);
      this.modrm(n);
      this.locate();
      this.do('a = ' + this.read(z));
      this.imul('a', this.p(this.number(n)), z);
    } else if (op >= 0x70 && op <= 0x7F) this.branch(op & 15, this.number(1));
    else if (op === 0x80 || op === 0x81 || op === 0x83) {
      const n = op === 0x81 ? Math.min(z, 4) : 1;
      this.modrm(n);
      const kind = this.g & 7;
      this.locate();
      this.do('a = ' + this.read(size));
      this.do('b = ' + this.p(this.number(n) & MASK[size]));
      this.alu(kind, size);
      if (kind !== 7) this.write('v', size);
    } else if (op === 0x84 || op === 0x85) {
      this.modrm();
      this.locate();
      this.do(`v = ${this.read(size)} & ${this.reg(this.g, size)}`);
      this.logic(size);
    } else if (op === 0x86 || op === 0x87) {
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(size));
      this.do('b = ' + this.reg(this.g, size));
      this.write('b', size);
      this.setReg(this.g, 'a', size);
    } else if (op === 0x88 || op === 0x89) {
      this.modrm();
      this.locate();
      this.write(this.reg(this.g, size), size);
    } else if (op === 0x8A || op === 0x8B) {
      this.modrm();
      this.locate();
      this.setReg(this.g, this.read(size), size);
    } else if (op === 0x8D) {
      this.modrm();
      if (this.e !== null) throw this.unknown();
      const text = this.address();
      this.setReg(this.g, z === 8 ? text : `(${text}) & ${MASK[z]}n`, z);
    } else if (op === 0x8F && !small) {
      this.modrm();
      this.pop('v');
      this.locate();
      this.write('v', 8);
    } else if (op === 0x90 && !(this.rex & 1)) { /* nop */ }
    else if (op >= 0x90 && op <= 0x97) {
      this.rex |= 0x40;
      this.do('a = ' + this.reg(0, z));
      this.do('b = ' + this.reg(op & 7 | high, z));
      this.setReg(0, 'b', z);
      this.setReg(op & 7 | high, 'a', z);
    } else if (op === 0x98) {
      this.do(`a = r[0] & ${MASK[z / 2]}n`);
      this.setReg(0, this.extended('a', z / 2, z), z);
    } else if (op === 0x99) this.setReg(2, `(r[0] & ${1n << BigInt(8 * z - 1)}n ? ${MASK[z]}n : 0n)`, z);
    else if (op === 0x9C && !small) this.push('BigInt(flags())');
    else if (op === 0x9D && !small) {
      this.pop('v');
      this.do('setflags(Number(v & 0xFFFFn))');
    } else if (op === 0x9E) this.do('setflags(Number(r[0] >> 8n & 0xD5n) | flags() & 0xC00)');
    else if (op === 0x9F) this.do('r[0] = r[0] & 0xFFFFFFFFFFFF00FFn | BigInt(flags() & 0xD5 | 2) << 8n');
    else if (op >= 0xA0 && op <= 0xA3) {
      this.e = null;
      this.do('o = ' + this.p(Number(this.number(8, false) - BigInt(this.base))));
      this.rex |= 0x40;
      if (op < 0xA2) this.setReg(0, this.read(size), size);
      else this.write(this.reg(0, size), size);
    } else if ((op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF)) this.do(`STR(${op & 0xFE}, ${size}, ${rep})`);
    else if (op === 0xA8 || op === 0xA9) {
      this.do('v = r[0] & ' + this.p(this.imm(size)));
      this.logic(size);
    } else if (op >= 0xB0 && op <= 0xB7) this.setReg(op & 7 | high, this.p(this.number(1, false)), 1);
    else if (op >= 0xB8 && op <= 0xBF) this.setReg(op & 7 | high, this.p(z === 8 ? this.number(8, false) : this.imm(z)), z);
    else if (op === 0xC0 || op === 0xC1 || (op >= 0xD0 && op <= 0xD3)) {
      this.modrm(op < 0xD0 ? 1 : 0);
      this.locate();
      const n = op < 0xD0 ? this.p(this.number(1, false)) : op < 0xD2 ? '1n' : 'r[1]';
      this.do(`v = SH(${(this.g & 7) === 6 ? 4 : this.g & 7}, ${this.read(size)}, ${n}, ${8 * size - 1}n)`);
      this.write('v', size);
    } else if (op === 0xC2 || op === 0xC3) {
      const extra = op === 0xC2 ? this.number(2, false) : 0n;
      this.do(`v = d.getBigUint64(${this.place('r[4]')}, true)`);
      this.do(`r[4] = r[4] + ${8n + extra}n & ${M8}n`);
      this.go(this.place('v'));
    } else if (op === 0xC6 || op === 0xC7) {
      this.modrm(Math.min(size, 4));
      if (this.g & 7) throw this.unknown();
      this.locate();
      this.write(this.p(this.imm(size)), size);
    } else if (op === 0xC9) {
      this.do('q = r[5]');
      this.do(`r[5] = d.getBigUint64(${this.place('q')}, true)`);
      this.do(`r[4] = q + 8n & ${M8}n`);
    } else if (op >= 0xE0 && op <= 0xE3) {
      const far = Number(this.number(1));
      let test = 'r[1] === 0n';
      if (op !== 0xE3) {
        this.do(`r[1] = r[1] - 1n & ${M8}n`);
        test = op === 0xE2 ? 'r[1]' : `r[1] && ${op === 0xE1 ? '' : '!'}${ZERO}`;
      }
      this.go(`${test} ? ${this.p(this.ip + far)} : ${this.p(this.ip)}`);
    } else if (op === 0xE8) {
      const far = Number(this.number(4));
      this.push(this.p(BigInt(this.base + this.ip)));
      this.go(this.p(this.ip + far));
    } else if (op === 0xE9 || op === 0xEB) {
      const far = Number(this.number(op === 0xE9 ? 4 : 1));
      this.go(this.p(this.ip + far));
    } else if (op === 0xF5 || op === 0xF8 || op === 0xF9) {
      this.do(`setflags(flags() ${{ 0xF5: '^ 1', 0xF8: '& ~1', 0xF9: '| 1' }[op]})`);
    } else if (op === 0xFC || op === 0xFD) this.do(`M.df = ${op & 1}`);
    else if (op === 0xF6 || op === 0xF7) {
      const test = (this.code[this.ip] & 0x30) === 0;
      this.modrm(test ? Math.min(size, 4) : 0);
      this.locate();
      const kind = this.g & 7;
      if (kind < 2) {
        this.do(`v = ${this.read(size)} & ${this.p(this.imm(size))}`);
        this.logic(size);
      } else if (kind === 2) this.write(`${this.read(size)} ^ ${MASK[size]}n`, size);
      else if (kind === 3) {
        this.do('a = 0n');
        this.do('b = ' + this.read(size));
        this.alu(5, size);
        this.write('v', size);
      } else this.do(`${kind < 6 ? 'MUL' : 'DIV'}(${this.read(size)}, ${size}, ${kind & 1})`);
    } else if (op === 0xFE || op === 0xFF) {
      this.modrm();
      this.locate();
      const kind = this.g & 7;
      if (kind < 2) {
        this.do(`v = INC(${this.read(size)}, ${8 * size - 1}n, ${kind})`);
        this.write('v', size);
      } else if (op === 0xFE) throw this.unknown();
      else if (kind === 2) {
        this.do('v = ' + this.read(8));
        this.push(this.p(BigInt(this.base + this.ip)));
        this.go(this.place('v'));
      } else if (kind === 4) this.go(this.place(this.read(8)));
      else if (kind === 6 && !small) {
        this.do('v = ' + this.read(8));
        this.push('v');
      } else throw this.unknown();
    } else if (op === 0x0F) this.twoBytes(this.byte(), z, rep === 0xF3 ? 0xF3 : rep ? 0xF2 : small ? 0x66 : 0);
    else throw this.unknown();
  }

  branch(code, far) {
    const there = this.p(this.ip + Number(far)), here = this.p(this.ip);
    this.go(`${CONDITIONS[code >> 1]} ? ${code & 1 ? here + ' : ' + there : there + ' : ' + here}`);
  }

  /** The register field = a * b, `b` signed already. */
  imul(a, b, size) {
    this.do(`u = ${this.signed(a, size)} * ${b}`);
    this.do(`v = BigInt.asUintN(${8 * size}, u)`);
    this.setReg(this.g, 'v', size);
    this.flagLines.push(`M.fk = 5; M.fa = BigInt.asIntN(${8 * size}, v) !== u ? 1 : 0; M.fr = v; M.fs = ${8 * size - 1}n`);
  }

  twoBytes(op, z, form) {
    const size = op & 1 ? z : 1;
    if (op >= 0x18 && op <= 0x1F) this.modrm();
    else if (op === 0x31) this.do('TICKS()');
    else if (op >= 0x40 && op <= 0x4F) {
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(z));
      const keep = this.reg(this.g, z);
      this.setReg(this.g, `(${CONDITIONS[op >> 1 & 7]} ? ${op & 1 ? keep + ' : a' : 'a : ' + keep})`, z);
    } else if (op >= 0x80 && op <= 0x8F) this.branch(op & 15, this.number(4));
    else if (op >= 0x90 && op <= 0x9F) {
      this.modrm();
      this.locate();
      this.write(`(${CONDITIONS[op >> 1 & 7]} ? ${op & 1 ? '0n : 1n' : '1n : 0n'})`, 1);
    } else if (op === 0xA2) this.do('CPUID()');
    else if ([0xA3, 0xAB, 0xB3, 0xBB, 0xBA].includes(op)) {
      this.modrm(op === 0xBA ? 1 : 0);
      let kind;
      if (op === 0xBA) {
        if (!(this.g & 4)) throw this.unknown();
        kind = this.g & 3;
        this.locate();
        this.do('n = ' + this.p(this.number(1, false) & BigInt(8 * z - 1)));
      } else {
        kind = op >> 3 & 3;
        this.do('n = ' + this.reg(this.g, z));
        this.locate();
        // With a register, the bit reaches outside the operand in memory.
        if (this.e === null) this.do(`o += Number(${this.signed('n', z)} >> ${{ 2: 4, 4: 5, 8: 6 }[z]}n) * ${z}`);
        this.do(`n &= ${8 * z - 1}n`);
      }
      this.do('a = ' + this.read(z));
      this.do('setflags(flags() & ~1 | Number(a >> n & 1n))');
      if (kind) this.write(['a | 1n << n', 'a & ~(1n << n)', 'a ^ 1n << n'][kind - 1], z);
    } else if ([0xA4, 0xA5, 0xAC, 0xAD].includes(op)) {
      this.modrm(1 - (op & 1));
      this.locate();
      const n = op & 1 ? 'r[1]' : this.p(this.number(1, false));
      this.do(`v = SHD(${op >= 0xA8}, ${this.read(z)}, ${this.reg(this.g, z)}, ${n}, ${8 * z - 1}n)`);
      this.write('v', z);
    } else if (op === 0xAE) {
      this.modrm();
      if (this.e === null || (this.g & 7) < 5) throw this.unknown();
    } else if (op === 0xAF) {
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(z));
      this.do('b = ' + this.reg(this.g, z));
      this.imul('a', this.signed('b', z), z);
    } else if (op === 0xB0 || op === 0xB1) {
      this.modrm();
      this.locate();
      this.do('b = ' + this.read(size));
      this.do(`a = r[0] & ${MASK[size]}n`);
      this.alu(7, size);
      // A 32-bit one that fails clears rax's high half, and one that succeeds the operand's.
      const keep = this.rex, swap = this.reg(this.g, size), body = this.lines;
      this.lines = [];
      this.write(swap, size);
      const taken = this.lines;
      this.lines = [];
      this.rex |= 0x40;
      this.setReg(0, 'b', size);
      this.rex = keep;
      const missed = this.lines;
      this.lines = body;
      this.do(`if (a === b) { ${taken.join('; ')} } else { ${missed.join('; ')} }`);
    } else if ([0xB6, 0xB7, 0xBE, 0xBF].includes(op)) {
      const n = op & 1 ? 2 : 1;
      this.modrm();
      this.locate();
      if (op < 0xB8) this.setReg(this.g, this.read(n), z);
      else {
        this.do('a = ' + this.read(n));
        this.setReg(this.g, this.extended('a', n, z), z);
      }
    } else if (op === 0xBC || op === 0xBD) {
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(z));
      // With no bit set the register stays as it is, high half too.
      this.setReg(this.g, op === 0xBC ? 'TOP(a & -a)' : 'TOP(a)', z);
      this.do('if (a) ' + this.lines.pop());
      this.do('setflags(flags() & ~64 | (a ? 0 : 64))');
    } else if (op === 0xC0 || op === 0xC1) {
      this.modrm();
      this.locate();
      this.do('a = ' + this.read(size));
      this.do('b = ' + this.reg(this.g, size));
      this.alu(0, size);
      this.setReg(this.g, 'a', size);
      this.write('v', size);
    } else if (op >= 0xC8 && op <= 0xCF) {
      const q = this.p(op & 7 | (this.rex & 1) << 3);
      this.do(`r[${q}] = SWAP(r[${q}], ${z === 8 ? 8 : 4})`);
    } else this.sse(op, z, form);
  }

  // ---- SSE

  x(n) { return `x[${this.p(n)}]`; }
  readX() { return this.e !== null ? this.x(this.e) : 'LD16(o)'; }
  writeX(value) { this.do(this.e !== null ? `${this.x(this.e)} = ${value}` : `ST16(o, ${value})`); }

  sse(op, z, form) {
    const wide = this.rex & 8 ? 8 : 4;
    const hasImm = [0x70, 0x71, 0x72, 0x73, 0xC4, 0xC5, 0xC6].includes(op);
    const third = op === 0x38 ? this.byte() : 0;
    this.modrm(hasImm ? 1 : 0);
    this.locate();
    const i = hasImm ? Number(this.number(1, false)) : 0;
    const g = [0x71, 0x72, 0x73].includes(op) ? '' : this.x(this.g);
    const plain = form === 0 || form === 0x66;
    if ((op === 0x10 || op === 0x11) && !plain) {
      const n = form === 0xF3 ? 4 : 8;
      if (op === 0x10 && this.e === null) this.do(`${g} = ${this.read(n)}`);
      else if (op === 0x11 && this.e === null) this.write(`${g} & ${MASK[n]}n`, n);
      else {
        const [to, of] = op === 0x10 ? [g, this.x(this.e)] : [this.x(this.e), g];
        this.do(`${to} = ${to} & ~${MASK[n]}n | ${of} & ${MASK[n]}n`);
      }
    } else if (((op === 0x10 || op === 0x28) && plain) || (op === 0x6F && (form === 0x66 || form === 0xF3))) {
      this.do(`${g} = ${this.readX()}`);
    } else if (([0x11, 0x29, 0x2B].includes(op) && plain) || (op === 0x7F && (form === 0x66 || form === 0xF3)) ||
               (op === 0xE7 && form === 0x66)) this.writeX(g);
    else if ([0x12, 0x13, 0x16, 0x17].includes(op) && plain) {
      const top = op >= 0x16;
      if (this.e === null) {
        if (op & 1) this.write(top ? `${g} >> 64n` : `${g} & ${M8}n`, 8);
        else this.do(`${g} = ${top ? `${g} & ${M8}n | ${this.read(8)} << 64n` : `${g} >> 64n << 64n | ${this.read(8)}`}`);
      } else if (op & 1 || form) throw this.unknown();
      else {
        const e = this.x(this.e);
        this.do(`${g} = ${top ? `(${g} & ${M8}n) | (${e} & ${M8}n) << 64n` : `${g} >> 64n << 64n | ${e} >> 64n`}`);
      }
    } else if (op === 0x6E && form === 0x66) {
      this.rex |= 0x40;
      this.do(`${g} = ${this.read(wide)}`);
    } else if (op === 0x7E && form === 0x66) {
      this.rex |= 0x40;
      this.write(`${g} & ${MASK[wide]}n`, wide);
    } else if (op === 0x7E && form === 0xF3) this.do(`${g} = ${this.e !== null ? `${this.x(this.e)} & ${M8}n` : this.read(8)}`);
    else if (op === 0xD6 && form === 0x66) {
      if (this.e !== null) this.do(`${this.x(this.e)} = ${g} & ${M8}n`);
      else this.write(`${g} & ${M8}n`, 8);
    } else if (op === 0x70 && form) this.do(`${g} = PSHUF(${this.readX()}, ${i}, ${form})`);
    else if ([0x71, 0x72, 0x73].includes(op) && form === 0x66 && this.e !== null) {
      const e = this.x(this.e), kind = this.g & 7;
      if (op === 0x73 && (kind === 3 || kind === 7)) {
        this.do(`${e} = ${i > 15 ? '0n' : kind === 3 ? `${e} >> ${8 * i}n` : `BigInt.asUintN(128, ${e} << ${8 * i}n)`}`);
      } else if (kind === 2 || kind === 6 || (kind === 4 && op !== 0x73)) {
        this.do(`${e} = SHIFT(${e}, ${i}, ${2 << op - 0x71}, ${kind})`);
      } else throw this.unknown();
    } else if (op === 0xD7 && form === 0x66 && this.e !== null) this.do(`r[${this.p(this.g)}] = PMOVMSKB(${this.x(this.e)})`);
    else if (op === 0xC4 && form === 0x66) {
      const at = BigInt(16 * (i & 7));
      this.do(`${g} = ${g} & ~${0xFFFFn << at}n | ${this.read(2)} << ${at}n`);
    } else if (op === 0xC5 && form === 0x66 && this.e !== null) {
      this.do(`r[${this.p(this.g)}] = ${this.x(this.e)} >> ${16 * (i & 7)}n & 0xFFFFn`);
    } else if (op === 0xC6 && plain) this.do(`${g} = ${form ? 'SHUFPD' : 'SHUFPS'}(${g}, ${this.readX()}, ${i})`);
    else if (op === 0x38 && third === 0 && form === 0x66) this.do(`${g} = PACK(256, ${g}, ${this.readX()})`);
    else if ([0x14, 0x15, 0x54, 0x55, 0x56, 0x57].includes(op) && plain) {
      const same = { 0x54: 0xDB, 0x55: 0xDF, 0x56: 0xEB, 0x57: 0xEF }[op] || (form === 0 ? op : op + 0x58);
      this.do(`${g} = PACK(${same}, ${g}, ${this.readX()})`);
    } else if (form === 0x66 && PACKED.has(op)) {
      const bitwise = { 0xDB: '&', 0xEB: '|', 0xEF: '^' }[op];
      this.do(bitwise ? `${g} = ${g} ${bitwise} ${this.readX()}` : `${g} = PACK(${op}, ${g}, ${this.readX()})`);
    } else throw this.unknown();
  }
}

const PARITY = Uint8Array.from({ length: 256 }, (_, i) => { let n = 1; for (let b = i; b; b >>= 1) n ^= b & 1; return n; });

// What compiled statements see: the flags (M), the registers, the memory and these.
const USED = ['cC', 'cO', 'cS', 'cP', 'cL', 'flags', 'setflags', 'ADC', 'SBB', 'INC', 'SH', 'SHD', 'MUL', 'DIV', 'TOP', 'SWAP', 'STR',
  'CPUID', 'TICKS', 'LD16', 'ST16', 'PACK', 'SHIFT', 'PSHUF', 'SHUFPS', 'SHUFPD', 'PMOVMSKB', 'Fault'];

/** The function whose source is `text`. In Node.js Lab's vm2 sandbox `eval` isn't the language's own: what it
 *  compiles sees the globals alone, so everything else is handed over. */
function compile(text) {
  const names = USED.filter(n => new RegExp(`\\b${n}\\b`).test(text));
  const from = names.map(n => `const ${n} = use[${USED.indexOf(n)}];`).join(' ');
  try { return (0, eval)(`'use strict'; (M, r, x, d, use) => { ${from}\nreturn ${text};\n}`); } catch (e) {
    if (e instanceof SyntaxError) throw e;
    throw new Fault(`this Node doesn't let siboot X run it (${e.message})`);
  }
}

/** The processor's state and what the statements call; `make(text)` compiles a function that sees them. The flags
 *  are lazy: `fk` says what set them last (0: `ft` holds them all, 1: a logic result, 2: an addition, 3: a
 *  subtraction, 5: a signed multiplication whose overflow is `fa`), and fa, fb, fr, fs that operation's operands,
 *  result and sign bit's place. They're worked out only when something reads them. */
function processor(size, count) {
  const mem = new Uint8Array(size), d = new DataView(mem.buffer);
  const r = new Array(16).fill(0n), x = new Array(16).fill(0n);
  const M = { fk: 0, fa: 0n, fb: 0n, fr: 0n, fs: 63n, ft: 0, df: 0 };

  const cC = () => (M.fk === 3 ? M.fa < M.fb : M.fk === 2 ? M.fr < M.fa : M.fk === 0 ? (M.ft & 1) !== 0 : M.fk === 5 ? M.fa !== 0 : false);
  const cO = () => (M.fk === 3 ? (((M.fa ^ M.fb) & (M.fa ^ M.fr)) >> M.fs & 1n) !== 0n : M.fk === 2 ? (((M.fa ^ M.fr) & (M.fb ^ M.fr)) >> M.fs & 1n) !== 0n
    : M.fk === 0 ? (M.ft >> 11 & 1) !== 0 : M.fk === 5 ? M.fa !== 0 : false);
  const cS = () => (M.fk ? M.fr >> M.fs !== 0n : (M.ft & 128) !== 0);
  const cP = () => (M.fk ? PARITY[Number(M.fr & 255n)] !== 0 : (M.ft & 4) !== 0);
  const cL = () => cS() !== cO();
  const cA = () => (M.fk === 3 || M.fk === 2 ? ((M.fa ^ M.fb ^ M.fr) & 16n) !== 0n : M.fk ? false : (M.ft & 16) !== 0);
  const flags = () => (cC() ? 1 : 0) | (cP() ? 4 : 0) | (cA() ? 16 : 0) | ((M.fk ? M.fr === 0n : M.ft & 64) ? 64 : 0) |
    (cS() ? 128 : 0) | M.df << 10 | (cO() ? 0x800 : 0) | 0x202;
  const setflags = v => { M.fk = 0; M.ft = v & 0x8D5; M.df = v >> 10 & 1; };

  /** All the flags, from a result of `s` + 1 bits and what the caller worked out. */
  const KF = (v, s, c, o, a) => {
    M.fk = 0;
    M.ft = (c ? 1 : 0) | (PARITY[Number(v & 255n)] ? 4 : 0) | (a ? 16 : 0) | (v ? 0 : 64) | (v >> s ? 128 : 0) | (o ? 0x800 : 0);
  };
  const CO = (c, o) => setflags(flags() & ~0x801 | (c ? 1 : 0) | (o ? 0x800 : 0));
  const ADC = (a, b, s) => {
    const all = a + b + (cC() ? 1n : 0n), v = all & (2n << s) - 1n;
    KF(v, s, all !== v, ((a ^ v) & (b ^ v)) >> s & 1n, (a ^ b ^ v) & 16n);
    return v;
  };
  const SBB = (a, b, s) => {
    const all = a - b - (cC() ? 1n : 0n), v = all & (2n << s) - 1n;
    KF(v, s, all < 0n, ((a ^ b) & (a ^ v)) >> s & 1n, (a ^ b ^ v) & 16n);
    return v;
  };
  const INC = (a, s, down) => {
    const v = (down ? a - 1n : a + 1n) & (2n << s) - 1n;
    KF(v, s, cC(), (down ? a : v) === 1n << s, (a ^ 1n ^ v) & 16n);
    return v;
  };
  const SH = (op, v, n, s) => {
    const bits = s + 1n;
    n &= s === 63n ? 63n : 31n;
    if (!n) return v;
    const m = (2n << s) - 1n;
    let w, c;
    if (op < 2) {
      const k = n % bits;
      w = k === 0n ? v : (op === 0 ? v << k | v >> bits - k : v >> k | v << bits - k) & m;
      if (op === 0) CO(w & 1n, (w >> s ^ w) & 1n);
      else CO(w >> s, (w >> s ^ w >> s - 1n) & 1n);
      return w;
    }
    if (op < 4) {
      c = cC() ? 1n : 0n;
      for (let i = n % (bits + 1n); i > 0n; i--) {
        if (op === 2) [v, c] = [(v << 1n | c) & m, v >> s];
        else [v, c] = [v >> 1n | c << s, v & 1n];
      }
      CO(c, op === 2 ? v >> s ^ c : (v >> s ^ v >> s - 1n) & 1n);
      return v;
    }
    if (op === 5) {
      w = v >> n;
      KF(w, s, v >> n - 1n & 1n, v >> s, false);
    } else if (op === 7) {
      const t = BigInt.asIntN(Number(bits), v);
      w = t >> n & m;
      KF(w, s, t >> n - 1n & 1n, false, false);
    } else {
      w = v << n & m;
      c = v << n >> bits & 1n;
      KF(w, s, c, w >> s ^ c, false);
    }
    return w;
  };
  const SHD = (right, a, b, n, s) => {
    const bits = s + 1n;
    n &= s === 63n ? 63n : 31n;
    if (!n) return a;
    if (n >= bits) throw new Fault('a double shift past its operand');
    const v = (right ? a >> n | b << bits - n : a << n | b >> bits - n) & (2n << s) - 1n;
    KF(v, s, right ? a >> n - 1n & 1n : a >> bits - n & 1n, (v ^ a) >> s, false);
    return v;
  };
  const halves = (z, low, high) => {
    if (z === 1) r[0] = r[0] & 0xFFFFFFFFFFFF0000n | low | high << 8n;
    else if (z === 2) { r[0] = r[0] & 0xFFFFFFFFFFFF0000n | low; r[2] = r[2] & 0xFFFFFFFFFFFF0000n | high; }
    else { r[0] = low; r[2] = high; }
  };
  const MUL = (e, z, signed) => {
    const bits = 8 * z, m = (1n << BigInt(bits)) - 1n, a = r[0] & m;
    const w = signed ? BigInt.asIntN(bits, a) * BigInt.asIntN(bits, e) : a * e;
    const v = w & m, c = signed ? BigInt.asIntN(bits, w) !== w : w !== v;
    halves(z, v, w >> BigInt(bits) & m);
    KF(v, BigInt(bits - 1), c, c, false);
  };
  const DIV = (e, z, signed) => {
    const bits = 8 * z, m = (1n << BigInt(bits)) - 1n;
    let n = z === 1 ? r[0] & 0xFFFFn : (r[2] & m) << BigInt(bits) | r[0] & m;
    if (signed) { n = BigInt.asIntN(2 * bits, n); e = BigInt.asIntN(bits, e); }
    if (!e) throw new Fault('a division by zero');
    const q = n / e;
    if (signed ? BigInt.asIntN(bits, q) !== q : q > m) throw new Fault('a division that overflows');
    halves(z, q & m, n % e & m);
  };
  const TOP = a => { let n = -1n; for (; a > 0xFFFFn; a >>= 16n) n += 16n; for (; a; a >>= 1n) n++; return n; };
  const SWAP = (v, n) => {
    sb.setBigUint64(0, v, true);
    return n === 8 ? sb.getBigUint64(0) : BigInt(sb.getUint32(0));
  };
  /** movs, cmps, stos, lods, scas; `rep`: 0, 0xf2 or 0xf3. */
  const LD = (a, n) => {
    const o = Number(a) - count.base;
    return n === 8 ? d.getBigUint64(o, true) : BigInt(n === 4 ? d.getUint32(o, true) : n === 2 ? d.getUint16(o, true) : d.getUint8(o));
  };
  const ST = (a, v, n) => {
    const o = Number(a) - count.base;
    if (n === 8) d.setBigUint64(o, v, true);
    else if (n === 4) d.setUint32(o, Number(v), true);
    else if (n === 2) d.setUint16(o, Number(v), true);
    else d.setUint8(o, Number(v));
  };
  const STR = (op, n, rep) => {
    const m = MASK[n], step = BigInt(M.df ? -n : n);
    while (!rep || r[1]) {
      if (op === 0xA4) ST(r[7], LD(r[6], n), n);
      else if (op === 0xAA) ST(r[7], r[0] & m, n);
      else if (op === 0xAC) { const v = LD(r[6], n); r[0] = n > 3 ? v : r[0] & ~m | v; }
      else {
        const a = op === 0xA6 ? LD(r[6], n) : r[0] & m, b = LD(r[7], n);
        M.fa = a; M.fb = b; M.fk = 3; M.fr = a - b & m; M.fs = BigInt(8 * n - 1);
      }
      if (op === 0xA4 || op === 0xA6 || op === 0xAC) r[6] = r[6] + step & M8;
      if (op !== 0xAC) r[7] = r[7] + step & M8;
      if (!rep) break;
      r[1] = r[1] - 1n & M8;
      if ((op === 0xA6 || op === 0xAE) && (M.fr === 0n) === (rep === 0xF2)) break;
    }
  };
  const CPUID = () => {
    const leaf = Number(r[0] & 0xFFFFFFFFn);
    [r[0], r[3], r[1], r[2]] = leaf === 0 ? [1n, 0x756E6547n, 0x6C65746En, 0x49656E69n]
      : leaf === 1 ? [0x6A0n, 0x10800n, 0n, 0x0780A911n] : [0n, 0n, 0n, 0n];
  };
  const TICKS = () => { const t = BigInt(count.n * 3); r[0] = t & 0xFFFFFFFFn; r[2] = t >> 32n & 0xFFFFFFFFn; };

  // ---- SSE: a register is laid out in scratch memory, and seen there as the lanes an instruction works on.

  const scratch = () => { const b = new ArrayBuffer(16); return { d: new DataView(b), 1: new Uint8Array(b), 2: new Uint16Array(b),
    4: new Uint32Array(b), 8: new BigUint64Array(b), s1: new Int8Array(b), s2: new Int16Array(b), s4: new Int32Array(b) }; };
  const A = scratch(), B = scratch(), C = scratch(), sb = new DataView(new ArrayBuffer(16));
  const lay = (to, v) => { to[8][0] = v & M8; to[8][1] = v >> 64n; };
  const taken = () => C[8][1] << 64n | C[8][0];
  const LD16 = o => { const low = d.getBigUint64(o, true); return d.getBigUint64(o + 8, true) << 64n | low; };
  const ST16 = (o, v) => { d.setBigUint64(o + 8, v >> 64n, true); d.setBigUint64(o, v & M8, true); };
  const each = (n, f, signed) => {
    const a = signed ? A['s' + n] : A[n], b = signed ? B['s' + n] : B[n], c = C[n];
    for (let i = 0; i < c.length; i++) c[i] = f(a[i], b[i]);
  };
  const unpack = (n, high) => {
    const a = A[n], b = B[n], c = C[n], half = c.length / 2, from = high ? half : 0;
    for (let i = 0; i < half; i++) { c[2 * i] = a[from + i]; c[2 * i + 1] = b[from + i]; }
  };
  const clamp = (low, high, f) => (p, q) => Math.min(Math.max(f(p, q), low), high);
  const narrow = (n, low, high) => {
    const a = A['s' + n], b = B['s' + n], c = C[n / 2], half = a.length;
    for (let i = 0; i < half; i++) {
      c[i] = Math.min(Math.max(a[i], low), high);
      c[half + i] = Math.min(Math.max(b[i], low), high);
    }
  };
  const add = (p, q) => p + q, sub = (p, q) => p - q;
  const above = (p, q) => (p > q ? -1 : 0), same = (p, q) => (p === q ? -1 : 0);
  const mean = (p, q) => p + q + 1 >> 1;
  const madd = () => { for (let i = 0; i < 4; i++) C[4][i] = A.s2[2 * i] * B.s2[2 * i] + A.s2[2 * i + 1] * B.s2[2 * i + 1]; };
  const sad = () => {
    C[8][0] = C[8][1] = 0n;
    for (let i = 0; i < 16; i++) C[2][i >> 3 << 2] += Math.abs(A[1][i] - B[1][i]);
  };
  const LANES = {
    0x60: () => unpack(1, 0), 0x61: () => unpack(2, 0), 0x62: () => unpack(4, 0), 0x6C: () => unpack(8, 0),
    0x68: () => unpack(1, 1), 0x69: () => unpack(2, 1), 0x6A: () => unpack(4, 1), 0x6D: () => unpack(8, 1),
    0x63: () => narrow(2, -128, 127), 0x67: () => narrow(2, 0, 255), 0x6B: () => narrow(4, -32768, 32767),
    0x64: () => each(1, above, true), 0x65: () => each(2, above, true), 0x66: () => each(4, above, true),
    0x74: () => each(1, same), 0x75: () => each(2, same), 0x76: () => each(4, same),
    0xD4: () => each(8, add), 0xFC: () => each(1, add), 0xFD: () => each(2, add), 0xFE: () => each(4, add),
    0xF8: () => each(1, sub), 0xF9: () => each(2, sub), 0xFA: () => each(4, sub), 0xFB: () => each(8, sub),
    0xD5: () => each(2, (p, q) => p * q), 0xE4: () => each(2, (p, q) => p * q / 65536),
    0xE5: () => each(2, (p, q) => p * q >> 16, true),
    0xF4: () => each(8, (p, q) => (p & 0xFFFFFFFFn) * (q & 0xFFFFFFFFn)), 0xF5: madd,
    0xD8: () => each(1, clamp(0, 255, sub)), 0xD9: () => each(2, clamp(0, 65535, sub)),
    0xDC: () => each(1, clamp(0, 255, add)), 0xDD: () => each(2, clamp(0, 65535, add)),
    0xE8: () => each(1, clamp(-128, 127, sub), true), 0xE9: () => each(2, clamp(-32768, 32767, sub), true),
    0xEC: () => each(1, clamp(-128, 127, add), true), 0xED: () => each(2, clamp(-32768, 32767, add), true),
    0xDA: () => each(1, Math.min), 0xDE: () => each(1, Math.max), 0xEA: () => each(2, Math.min, true),
    0xEE: () => each(2, Math.max, true), 0xE0: () => each(1, mean), 0xE3: () => each(2, mean), 0xF6: sad,
    0x14: () => unpack(4, 0), 0x15: () => unpack(4, 1),
    0x100: () => { for (let i = 0; i < 16; i++) C[1][i] = B[1][i] & 128 ? 0 : A[1][B[1][i] & 15]; },
  };
  const PACK = (op, a, b) => {
    if (op === 0xDB) return a & b;
    if (op === 0xEB) return a | b;
    if (op === 0xEF) return a ^ b;
    if (op === 0xDF) return ~a & b;
    const shift = { 0xD0: 2, 0xE0: 4, 0xF0: 6 }[op & 0xF0];
    if (shift && (op & 15) >= 1 && (op & 15) <= (shift === 4 ? 2 : 3)) {
      const n = b & M8;
      return SHIFT(a, n > 128n ? 128 : Number(n), 1 << (op & 15), shift);
    }
    lay(A, a);
    lay(B, b);
    LANES[op]();
    return taken();
  };
  const SHIFT = (v, n, size, kind) => {
    const bits = 8 * size;
    if (kind !== 4 && n >= bits) return 0n;
    lay(A, v);
    if (size === 8) for (let i = 0; i < 2; i++) C[8][i] = kind === 2 ? A[8][i] >> BigInt(n) : A[8][i] << BigInt(n);
    else if (kind === 4) for (let i = 0, a = A['s' + size]; i < a.length; i++) C[size][i] = a[i] >> Math.min(n, bits - 1);
    else for (let i = 0, a = A[size]; i < a.length; i++) C[size][i] = kind === 2 ? a[i] >>> n : a[i] << n;
    return taken();
  };
  const PSHUF = (v, i, kind) => {
    const n = kind === 0x66 ? 4 : 2, at = kind === 0xF3 ? 4 : 0;
    lay(A, v);
    lay(C, v);
    for (let k = 0; k < 4; k++) C[n][at + k] = A[n][at + (i >> 2 * k & 3)];
    return taken();
  };
  const SHUFPS = (a, b, i) => {
    lay(A, a);
    lay(B, b);
    C[4][0] = A[4][i & 3]; C[4][1] = A[4][i >> 2 & 3]; C[4][2] = B[4][i >> 4 & 3]; C[4][3] = B[4][i >> 6 & 3];
    return taken();
  };
  const SHUFPD = (a, b, i) => a >> (i & 1 ? 64n : 0n) & M8 | (b >> (i & 2 ? 64n : 0n) & M8) << 64n;
  const PMOVMSKB = v => { lay(A, v); let m = 0; for (let i = 0; i < 16; i++) m |= A[1][i] >> 7 << i; return BigInt(m); };

  const use = [cC, cO, cS, cP, cL, flags, setflags, ADC, SBB, INC, SH, SHD, MUL, DIV, TOP, SWAP, STR, CPUID, TICKS, LD16, ST16, PACK,
    SHIFT, PSHUF, SHUFPS, SHUFPD, PMOVMSKB, Fault];
  return { mem, d, r, x, flags,
    setFlags(v) { M.fa = M.fb = M.fr = 0n; M.fs = 63n; setflags(v); },
    make: text => compile(text)(M, r, x, d, use) };
}

/** A processor and `size` bytes of memory from the guest address `base`. The code in it must not change: what is
 *  decoded is kept, so a machine started again (`reset`) runs faster than a new one. */
class Machine {
  constructor(base, size) {
    this.base = base; this.size = size;
    this.counter = { n: 0, base };
    Object.assign(this, processor(size, this.counter));
    this.cold = new Map(); this.hot = new Map(); this.made = new Map();
    this.setFlags(2);
  }

  get count() { return this.counter.n; }

  /** As new, but for what was decoded; the caller fills the memory again. */
  reset() {
    this.mem.fill(0);
    this.r.fill(0n);
    this.x.fill(0n);
    this.counter.n = 0;
    this.setFlags(2);
  }

  /** The instructions from the place `at` to where they branch. */
  block(at, most = LONGEST) {
    const out = [];
    while (out.length < most) {
      const i = new Decoder(this.mem, at, this.base);
      try { i.decode(); } catch (e) {
        if (!(e instanceof Fault)) throw e;
        if (out.length) break;
        i.values = [];
        i.lines = [`throw new Fault(${JSON.stringify(e.message)})`]; i.flagLines = []; i.ends = true;
      }
      at = i.ip;
      out.push(i);
      if (i.ends) return out;
    }
    const last = out[out.length - 1];
    last.do('return ' + last.p(at));
    last.ends = true;
    return out;
  }

  static text(i, flagLines) { return i.ends ? [...i.lines.slice(0, -1), ...flagLines, i.lines[i.lines.length - 1]] : [...i.lines, ...flagLines]; }

  /** The function of one instruction, from its shape's factory. */
  one(i) {
    const text = Machine.text(i, i.flagLines).join(';\n  ');
    let make = this.made.get(text);
    if (!make) {
      const locals = ['a', 'b', 'v', 'u', 'q', 'n', 'o'].filter(l => new RegExp(`\\b${l}\\b`).test(text));
      const names = i.values.map((_, k) => 'P' + k).join(', ');
      make = this.make(`(${names}) => () => {\n  ${locals.length ? 'let ' + locals.join(', ') + ';' : ''}\n  ${text};\n}`);
      this.made.set(text, make);
    }
    return make(...i.values);
  }

  /** The whole block as one function, without the flags nothing reads. */
  whole(block) {
    const out = [];
    block.forEach((i, k) => {
      let flagLines = i.flagLines;
      if (flagLines.length) {
        for (const later of block.slice(k + 1)) {
          if (later.lines.some(line => READS.test(line))) break;
          if (later.flagLines.length) { flagLines = []; break; }
        }
      }
      for (const line of Machine.text(i, flagLines)) out.push(line.replace(/\bP(\d+)\b/g, (_, n) => literal(i.values[+n])));
    });
    return this.make(`() => {\n  ${LOCALS}\n  ${out.join(';\n  ')};\n}`);
  }

  /** One instruction at the address `ip`; where the next one is. */
  step(ip) { return this.one(this.block(ip - this.base, 1)[0])() + this.base; }

  /** Runs from the address `ip` until it leaves the memory; where it went. */
  run(ip, budget) {
    const { hot, cold, counter } = this, end = counter.n + budget;
    let at = ip - this.base;
    try {
      for (;;) {
        const f = hot.get(at);
        if (f !== undefined) {
          counter.n += f.n;
          if (counter.n > end) throw new Fault("the call didn't end");
          at = f.f();
          continue;
        }
        let c = cold.get(at);
        if (c === undefined) {
          if (!(at >= 0 && at < this.size)) return at + this.base;
          const block = this.block(at);
          c = { runs: 0, steps: block.map(i => this.one(i)), n: block.length };
          cold.set(at, c);
        }
        if (++c.runs > HOT) {
          hot.set(at, { f: this.whole(this.block(at)), n: c.n });
          cold.delete(at);
          continue;
        }
        counter.n += c.n;
        const last = c.n - 1;
        for (let i = 0; i < last; i++) c.steps[i]();
        at = c.steps[last]();
      }
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      throw new Fault(`a bad access in the block at ${hex(this.base + at)} (${e.message})`);
    }
  }
}

module.exports = { Machine, Fault, M8 };
