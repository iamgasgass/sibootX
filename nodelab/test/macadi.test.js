'use strict';
// The processor that runs Apple's ADI daemon, against what a real one did (ashell/tests/x86-vectors.bin.gz, made on
// an x86-64 machine: every form of every instruction the daemon uses). MACOS_ADI=<Apple's adid, x86-64 slice> also
// starts the daemon itself.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
require('./helpers');
const { Machine, Fault } = require('../src/macadi/x86');

const M64 = 0xFFFFFFFFFFFFFFFFn;
const EDGES = [0n, 1n, 0x7Fn, 0x80n, 0xFFn, 0x7FFFn, 0x8000n, 0xFFFFn, 0x7FFFFFFFn, 0x80000000n, 0xFFFFFFFFn, M64 >> 1n, 1n << 63n, M64];

/** The generator the vectors' starting states come from. */
class Random {
  constructor(seed) { this.s = seed; }
  next() {
    let s = this.s;
    s ^= s << 13n & M64;
    s ^= s >> 7n;
    s ^= s << 17n & M64;
    this.s = s;
    return s * 0x2545F4914F6CDD1Dn & M64;
  }
  below(n) { return (this.next() >> 20n) % n; }
  value() {
    const kind = this.below(6n);
    if (kind === 0n) return EDGES[Number(this.below(14n))];
    if (kind === 1n) return this.below(300n);
    if (kind === 2n) return -this.below(300n) & M64;
    return this.next();
  }
}

const BASE = 0x10000000;
const FILE = path.join(__dirname, '..', '..', 'ashell', 'tests', 'x86-vectors.bin.gz');

function outcomes(hot) {
  const d = zlib.gunzipSync(fs.readFileSync(FILE)), m = new Machine(BASE, 4096);
  let at = 0, count = 0;
  while (at < d.length) {
    const rng = new Random(d.readBigUInt64LE(at)), defined = d.readUInt16LE(at + 8), n = d[at + 10];
    const code = d.subarray(at + 11, at + 11 + n);
    at += 11 + n;
    const backwards = d[at], changed = d[at + 1];
    at += 2;
    for (let i = 0; i < 16; i++) m.r[i] = rng.value();
    for (let i = 0; i < 16; i++) { const high = rng.value(); m.x[i] = high << 64n | rng.value(); }
    m.setFlags(Number(rng.next() & 0x8D5n) | 0x202 | backwards << 10);
    for (let i = 0; i < 16; i++) m.d.setBigUint64(0x800 + 8 * i, rng.value(), true);
    for (let i = 0; i < changed; i++) { m.r[d[at]] = d.readBigUInt64LE(at + 1); at += 9; }
    const want = d.readBigUInt64LE(at);
    at += 8;
    m.mem.set(code);
    const what = code.toString('hex');
    assert.strictEqual(hot ? m.whole(m.block(0, 1))() + BASE : m.step(BASE), BASE + n, what);
    const out = Buffer.alloc(128 + 256 + 8 + 128);
    for (let i = 0; i < 16; i++) {
      assert.ok(m.r[i] >= 0n && m.r[i] <= M64 && m.x[i] >= 0n && m.x[i] >> 128n === 0n, what);
      out.writeBigUInt64LE(m.r[i], 8 * i);
      out.writeBigUInt64LE(m.x[i] & M64, 128 + 16 * i);
      out.writeBigUInt64LE(m.x[i] >> 64n, 136 + 16 * i);
    }
    out.writeUInt32LE(m.flags() & defined, 384);
    out.set(m.mem.subarray(0x800, 0x880), 392);
    let h = 0xCBF29CE484222325n;
    for (const b of out) h = (h ^ BigInt(b)) * 0x100000001B3n & M64;
    assert.strictEqual(h, want, what);
    count++;
  }
  assert.ok(count > 4000);
}

test('a step does what the processor does', () => outcomes(false));
test('compiled code does what the processor does', () => outcomes(true));
test('what it does not know stops it', () => {
  const m = new Machine(BASE, 4096);
  m.mem.set([0x0F, 0x05]);      // syscall
  assert.throws(() => m.run(BASE, 10), Fault);
  const loop = new Machine(BASE, 4096);
  loop.mem.set([0xEB, 0xFE]);   // a jump to itself
  assert.throws(() => loop.run(BASE, 1000), Fault);
});
