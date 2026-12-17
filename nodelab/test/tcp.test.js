'use strict';
// The tunnel's TCP against a passive peer written for the test: it echoes
// everything back, drops some of our segments (retransmission) and sends its
// own out of order (the out-of-order queue), with a scaled window above 64 KiB.
const test = require('node:test');
const assert = require('assert');
const tcp = require('../src/device/tcp');

const OURS = Buffer.from('fd000000000000000000000000000002', 'hex');
const THEIRS = Buffer.from('fd000000000000000000000000000001', 'hex');

function seg(src, dst, sp, dp, seq, ack, flags, payload, options = Buffer.alloc(0), window = 8192) {
  const t = Buffer.alloc(20 + options.length + payload.length);
  t.writeUInt16BE(sp, 0); t.writeUInt16BE(dp, 2); t.writeUInt32BE(seq >>> 0, 4); t.writeUInt32BE(ack >>> 0, 8);
  t[12] = ((20 + options.length) / 4) << 4; t[13] = flags; t.writeUInt16BE(window, 14);
  options.copy(t, 20); payload.copy(t, 20 + options.length);
  const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(t.length, 0); pseudo.writeUInt32BE(6, 4);
  t.writeUInt16BE(tcp.checksum(src, dst, pseudo, t), 16);
  const ip = Buffer.alloc(8); ip.writeUInt32BE(0x60000000, 0); ip.writeUInt16BE(t.length, 4); ip[6] = 6; ip[7] = 64;
  return Buffer.concat([ip, src, dst, t]);
}

class EchoPeer {
  constructor(deliver, { drop = 0.05, reorder = 0.2, mss = 1400 } = {}) {
    this.deliver = deliver; this.drop = drop; this.reorder = reorder; this.mss = mss;
    this.iss = 1000; this.snd = this.iss + 1; this.rcv = 0; this.port = 0; this.local = 5000;
    this.held = null; this.checksumOk = true; this.seenSyn = 0; this.ooo = new Map();
  }
  out(p) {
    if (this.reorder && Math.random() < this.reorder && !this.held) {
      // held back until the next one goes, or 5 ms at most
      this.held = p;
      setTimeout(() => { if (this.held === p) { this.held = null; this.deliver(p); } }, 5);
      return;
    }
    setImmediate(() => this.deliver(p));
    if (this.held) { const h = this.held; this.held = null; setImmediate(() => this.deliver(h)); }
  }
  send(flags, payload = Buffer.alloc(0), options) {
    const p = seg(THEIRS, OURS, this.local, this.port, this.snd, this.rcv, flags, payload, options, 0xffff);
    if (payload.length) this.snd = (this.snd + payload.length) >>> 0;
    this.out(p);
  }
  take(p) {
    // checksum over the whole segment must come out as 0 (i.e. checksum() of it with the field set returns 0 or 0xffff fold)
    const t = p.subarray(40);
    const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(t.length, 0); pseudo.writeUInt32BE(6, 4);
    const cs = tcp.checksum(p.subarray(8, 24), p.subarray(24, 40), pseudo, t);
    if (cs !== 0 && cs !== 0xffff) this.checksumOk = false;
    if (this.drop && Math.random() < this.drop) return;
    const sp = t.readUInt16BE(0), seq = t.readUInt32BE(4), flags = t[13], off = (t[12] >> 4) * 4;
    const payload = t.subarray(off);
    if (flags & tcp.SYN) {
      this.seenSyn++;
      this.port = sp; this.rcv = (seq + 1) >>> 0;
      const opts = Buffer.from([2, 4, (this.mss >> 8) & 255, this.mss & 255, 1, 3, 3, 4]);   // wscale 4: window 1 MiB
      const p2 = seg(THEIRS, OURS, this.local, this.port, this.iss, this.rcv, tcp.SYN | tcp.ACK, Buffer.alloc(0), opts, 0xffff);
      setImmediate(() => this.deliver(p2));
      return;
    }
    // Like a real TCP, segments past a hole are kept until the hole is filled.
    if (payload.length) this.ooo.set(seq, Buffer.from(payload));
    // Byte by byte, as a real TCP: a kept segment that starts before what is
    // wanted but reaches past it gives its new part (segment boundaries move
    // when a retransmission is cut differently).
    let moved = true, any = false;
    while (moved) {
      moved = false;
      for (const [k, data] of this.ooo) {
        const behind = (this.rcv - k) >>> 0;
        if (behind < 0x80000000 && behind < data.length) {
          const fresh = data.subarray(behind);
          this.rcv = (this.rcv + fresh.length) >>> 0;
          for (let i = 0; i < fresh.length; i += this.mss) this.send(tcp.ACK | tcp.PSH, fresh.subarray(i, i + this.mss));
          this.ooo.delete(k);
          moved = any = true;
          break;
        }
        if (behind < 0x80000000) this.ooo.delete(k);
      }
    }
    moved = any;
    if (payload.length && !moved) this.send(tcp.ACK);   // a duplicate ACK
  }
}

for (const [name, opts, total] of [['clean link', { drop: 0, reorder: 0 }, 300000],
  ['drops and reordering', { drop: 0.05, reorder: 0.25 }, 400000],
  ['jumbo segments', { drop: 0.02, reorder: 0.1, mss: 8000 }, 2000000]]) {
  test('TCP echo: ' + name, async () => {
    let peer;
    const stack = new tcp.Stack(OURS, THEIRS, 16000, p => peer.take(p));
    peer = new EchoPeer(p => stack.deliver(p), opts);
    try {
      const conn = await stack.connect(5000, 10);
      const data = Buffer.alloc(total);
      for (let i = 0; i < total; i++) data[i] = (i * 7) % 251;
      const got = [];
      let n = 0;
      const reading = (async () => {
        while (n < total) { const b = await conn.readExact(Math.min(65536, total - n), 30); got.push(b); n += b.length; }
      })();
      for (let at = 0; at < total; at += 16384) await conn.writeAll(data.subarray(at, at + 16384));
      await reading;
      assert.ok(Buffer.concat(got).equals(data), 'echoed bytes differ');
      assert.ok(peer.checksumOk, 'a bad checksum went out');
      conn.close();
    } finally { stack.linkDown('test over'); }
  });
}

test('TCP: pieces', () => {
  assert.strictEqual(tcp.checksum(Buffer.from([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde])), 0x1e96);
  assert.strictEqual(tcp.checksum(Buffer.from([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])), 0x220d);
  const p1 = Buffer.concat([Buffer.from([0x60, 0, 0, 0, 0, 2, 6, 64]), Buffer.alloc(32), Buffer.from([1, 2])]);
  const r = new tcp.Reassembler();
  assert.strictEqual(r.push(Buffer.concat([p1, p1.subarray(0, 10)])).length, 1);
  assert.strictEqual(r.push(p1.subarray(10)).length, 1);
  const opts = Buffer.from([1, 2, 4, 0x1f, 0x40, 1, 3, 3, 7, 0]);
  assert.deepStrictEqual(tcp.tcpOption(opts, 2), Buffer.from([0x1f, 0x40]));
  assert.deepStrictEqual(tcp.tcpOption(opts, 3), Buffer.from([7]));
  assert.strictEqual(tcp.tcpOption(opts, 8), null);
});

test('TCP: an idle stack does not tick', async () => {
  const stack = new tcp.Stack(Buffer.alloc(16), Buffer.concat([Buffer.alloc(15), Buffer.from([1])]), 1500, () => {});
  assert.strictEqual(stack.timer, null);
  const attempt = stack.connect(5000, 0.3);
  assert.notStrictEqual(stack.timer, null);     // ticking while a connection is being made
  await assert.rejects(attempt, tcp.TcpError);
  // The attempt gave up: the ticker stops with the last connection.
  await new Promise(r => setTimeout(r, 120));
  assert.strictEqual(stack.timer, null);
  stack.linkDown('test over');
});
