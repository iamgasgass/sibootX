'use strict';
// Reads a thin x86-64 executable: its segments, entry point and binds. Only
// what a daemon built before chained fixups has. Port of
// ashell/sibootx/macadi/macho.py.

const LIMIT = 1 << 16;

const text = b => { let s = ''; for (const c of b) s += String.fromCharCode(c); return s; };

/** `n` bytes of `d` (a Uint8Array) at `at`, and the numbers in them. */
function part(d, at, n) {
  if (!(at >= 0 && n >= 0 && at + n <= d.length)) throw new Error('truncated Mach-O');
  return d.subarray(at, at + n);
}
const view = b => new DataView(b.buffer, b.byteOffset, b.length);
const u32 = (d, at) => view(part(d, at, 4)).getUint32(0, true);
const u64 = (d, at) => Number(view(part(d, at, 8)).getBigUint64(0, true));

class Stream {
  constructor(d) { this.d = d; this.at = 0; }
  byte() {
    if (this.at >= this.d.length) throw new Error('truncated bind stream');
    return this.d[this.at++];
  }
  /** A 64-bit number, a BigInt; read as signed, so that adding one goes back too. */
  leb(signed = false) {
    let v = 0n, shift = 0n;
    for (;;) {
      const b = this.byte();
      v |= BigInt(b & 0x7F) << shift;
      shift += 7n;
      if (!(b & 0x80)) return BigInt.asIntN(64, signed && b & 0x40 ? v - (1n << shift) : v);
      if (shift > 63n) throw new Error('oversized LEB128');
    }
  }
}

/** `d`: a Uint8Array. `segments`: {name, address, size, offset, fileSize}; `binds`: {address, symbol, addend}. */
class Image {
  constructor(d) {
    this.segments = []; this.binds = [];
    const streams = [];
    let entry = null, at = 32;
    if (u32(d, 0) !== 0xFEEDFACF || u32(d, 4) !== 0x01000007 || u32(d, 12) !== 2) {
      throw new Error('not an x86-64 executable');
    }
    for (let i = u32(d, 16); i > 0; i--) {
      const kind = u32(d, at), size = u32(d, at + 4);
      if (size < 8) throw new Error('bad load command');
      if (kind === 0x19) {
        const name = text(part(d, at + 8, 16)).split('\0')[0];
        const [address, room, offset, fileSize] = [24, 32, 40, 48].map(o => u64(d, at + o));
        part(d, offset, fileSize);
        if (fileSize > room) throw new Error('bad segment');
        this.segments.push({ name, address, size: room, offset, fileSize });
      } else if (kind === 0x22 || kind === 0x80000022) {
        for (const [offset, lazy] of [[16, false], [24, false], [32, true]]) {
          streams.push([part(d, u32(d, at + offset), u32(d, at + offset + 4)), lazy]);
        }
      } else if (kind === 0x80000028) entry = u64(d, at + 8);
      else if (kind === 0x80000034) throw new Error("chained fixups aren't supported");
      at += size;
    }
    const code = this.segments.find(s => s.name === '__TEXT');
    if (!code || entry === null) throw new Error('no entry point');
    this.entry = code.address + entry;
    for (const [stream, lazy] of streams) this.bind(new Stream(stream), lazy);
  }

  bind(s, lazy) {
    let address = null, addend = 0n, symbol = '';
    while (s.at < s.d.length) {
      const b = s.byte(), op = b & 0xF0, low = b & 0x0F;
      if (op === 0x00) { if (lazy) continue; return; }
      if (op === 0x10 || op === 0x30 || op === 0x50) continue;
      if (op === 0x20) s.leb();
      else if (op === 0x40) {
        const end = s.d.indexOf(0, s.at);
        if (end < 0) throw new Error('unterminated symbol');
        symbol = text(s.d.subarray(s.at, end));
        s.at = end + 1;
      } else if (op === 0x60) addend = s.leb(true);
      else if (op === 0x70) {
        if (low >= this.segments.length) throw new Error('bad bind segment');
        address = this.segments[low].address + Number(s.leb());
      } else if (op === 0x80) {
        const by = Number(s.leb());
        address = address === null ? null : address + by;
      } else {
        let times = 1, step = 8;
        if (op === 0xA0) step = Number(s.leb()) + 8;
        else if (op === 0xB0) step = low * 8 + 8;
        else if (op === 0xC0) { times = Number(s.leb()); step = Number(s.leb()) + 8; }
        else if (op !== 0x90) throw new Error('unknown bind opcode');
        for (let i = 0; i < times; i++) {
          if (address === null) throw new Error('bind without a segment');
          if (this.binds.length >= LIMIT) throw new Error('too many binds');
          this.binds.push({ address, symbol, addend });
          address += step;
        }
      }
    }
  }
}

module.exports = { Image };
