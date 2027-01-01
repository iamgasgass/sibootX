'use strict';
// A small userspace TCP over IPv6, enough for outbound connections through
// the CDTunnel (a byte stream of raw IPv6 packets inside TLS). Node runs one
// thread, so where the a-Shell build takes a lock and waits on a condition,
// this one awaits a promise that the packet handler or the ticker resolves.
//
// Scope: active open, in-order delivery with an out-of-order queue, our window
// fixed at 64 KiB (window scale option with shift 0), the peer's window scaled
// as its SYN-ACK says (RFC 7323), at most 1 MiB in flight, MSS from the tunnel
// MTU (at most 8192 - 60) and the SYN-ACK.
//
// On iOS 27 a tunnel can stop for good after a megabyte sent at once: it stays
// open, and nothing comes back, whatever is sent again (December 2026). So at
// most 64 KiB are in flight, and a tunnel that says nothing for 10 s while
// something is awaited is given up: the next one sends less, in the smallest
// packets (PACES).
//
// Lost segments go again at the third duplicate acknowledgment, or when the
// timer runs out, and then each at the acknowledgment that shows it missing
// (NewReno, RFC 6582); what's in flight halves then (RFC 5681).

const crypto = require('crypto');
const { TimeoutError } = require('../util');
const { line: log } = require('../log');

const FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;
const OUR_WINDOW = 65535;
const SEND_BUFFER = 1 << 20;
// [bytes in flight at most, whatever the peer's window says; bytes a packet at most]: the first until a tunnel falls
// silent, then the next, for as long as siboot X runs.
const PACES = [[64 << 10, 8192], [32 << 10, 1280], [16 << 10, 1280]];
const FIRST_RTO = 0.2;      // seconds: the iPhone is this one, or on the same Wi-Fi
const pacing = { step: 0, silence: 10 };    // seconds
const DEFAULT_MSS = 1220;
const TICK = 50;

class TcpError extends Error {}

const lt = (a, b) => ((a - b) >>> 0) >= 0x80000000;
const le = (a, b) => a === b || lt(a, b);
const now = () => Date.now() / 1000;

/** RFC 1071 over the given buffers, as one (an odd total padded with a zero).
 *  The sum of 16-bit words with end-around carry is the number they make,
 *  modulo 0xFFFF (2^16 ≡ 1, so 32-bit words may be summed whole), a positive
 *  multiple counting as 0xFFFF. */
function checksum(...parts) {
  let sum = 0, carry = null, any = false;
  for (const data of parts) {
    let i = 0;
    const n = data.length;
    if (carry !== null && n) { sum += (carry << 8) | data[0]; carry = null; i = 1; }
    for (; i + 4 <= n; i += 4) sum += data.readUInt32BE(i);
    for (; i + 2 <= n; i += 2) sum += (data[i] << 8) | data[i + 1];
    if (i < n) carry = data[i];
    if (sum) any = true;
    if (sum > 0x10000000000000) sum %= 0xffff;
  }
  if (carry !== null) { sum += carry << 8; if (carry) any = true; }
  let s = sum % 0xffff;
  if (s === 0 && any) s = 0xffff;
  return ~s & 0xffff;
}

function tcpOption(options, kind) {
  let at = 0;
  while (at < options.length) {
    const k = options[at];
    if (k === 0) return null;
    if (k === 1) { at++; continue; }
    if (at + 1 >= options.length) return null;
    const n = options[at + 1];
    if (n < 2 || at + n > options.length) return null;
    if (k === kind) return options.subarray(at + 2, at + n);
    at += n;
  }
  return null;
}

/** Bytes written but not yet acknowledged. */
class SendBuf {
  constructor() { this.chunks = []; this.start = 0; this.len = 0; }
  get length() { return this.len; }
  push(data) { if (data.length) { this.chunks.push(data); this.len += data.length; } }
  range(a, b) {
    const out = Buffer.alloc(b - a);
    let skip = this.start + a, written = 0;
    for (const ch of this.chunks) {
      if (skip >= ch.length) { skip -= ch.length; continue; }
      const n = ch.copy(out, written, skip, Math.min(ch.length, skip + (b - a - written)));
      written += n; skip = 0;
      if (written >= b - a) break;
    }
    return out;
  }
  consume(n) {
    n = Math.min(n, this.len);
    this.len -= n;
    let at = this.start + n;
    while (this.chunks.length && at >= this.chunks[0].length) { at -= this.chunks[0].length; this.chunks.shift(); }
    this.start = this.chunks.length ? at : 0;
  }
}

class Waiters {
  constructor() { this.list = []; }
  wait(ms) {
    return new Promise(resolve => {
      const f = () => { clearTimeout(t); resolve(); };
      const t = setTimeout(() => { this.list = this.list.filter(x => x !== f); resolve(); }, ms);
      this.list.push(f);
    });
  }
  notifyAll() { const l = this.list; this.list = []; for (const f of l) f(); }
}

class Conn {
  constructor(localPort, remotePort, iss, window) {
    this.localPort = localPort; this.remotePort = remotePort;
    this.established = false; this.iss = iss;
    this.sndUna = iss; this.sndNxt = (iss + 1) >>> 0; this.rcvNxt = 0;
    this.peerWindow = 65535; this.peerShift = 0; this.mss = DEFAULT_MSS;
    this.out = new SendBuf();
    this.ooo = new Map();
    const t = now();
    this.rto = FIRST_RTO; this.retransmitAt = t + 1; this.synDeadline = t + 10;
    this.finSent = false; this.finReceived = false;
    this.closing = null;
    this.incoming = []; this.incomingLen = 0;
    this.eof = false;
    this.error = null;
    this.changed = new Waiters();
    this.dupAcks = 0;
    // In flight at most now, where its growth slows down, and what had been sent when a segment was missing.
    this.pace = window; this.enough = window; this.recover = null;
    this.resent = 0;
    // When something came last, and how often the oldest segment went again since.
    this.heard = now(); this.unanswered = 0;
  }
  /** A segment didn't arrive: half as much in flight from now on. */
  missing() {
    this.enough = Math.max(this.inFlight() >>> 1, 4 * this.mss);
    this.recover = this.sndNxt;
  }
  inFlight() { return Math.min((this.sndNxt - this.sndUna) >>> 0, this.out.length); }
}

/** One TCP connection through the tunnel. */
class TcpConn {
  constructor(stack, conn) { this.stack = stack; this.c = conn; }

  /** Queues `data`; waits while 1 MiB or more is not yet acknowledged. */
  async writeAll(data, timeout = 120) {
    const s = this.stack, c = this.c;
    if (c.error) throw new TcpError(c.error);
    if (!c.established || c.closing !== null) throw new TcpError('connection closed');
    c.out.push(Buffer.from(data));
    s.pump(c);
    const end = now() + timeout;
    while (c.out.length >= SEND_BUFFER && !c.error) {
      const left = end - now();
      if (left <= 0) throw new TcpError('the device stopped taking data');
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
    if (c.error) throw new TcpError(c.error);
  }

  async more(have, timeout) {
    const c = this.c, end = now() + timeout;
    while (c.incomingLen <= have) {
      if (c.error) throw new TcpError(c.error);
      if (c.eof) throw new TcpError('the device closed the connection');
      const left = end - now();
      if (left <= 0) {
        log(`device: port ${c.remotePort} said nothing for ${timeout} s: ${c.inFlight()} bytes on their way, ${c.out.length - c.inFlight()} `
          + `waiting; it takes ${c.peerWindow}, ${c.pace} at once, ${c.resent} segments sent again`);
        throw new TimeoutError('the device did not answer in time');
      }
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
  }

  async readExact(n, timeout = 60) {
    const c = this.c;
    while (c.incomingLen < n) await this.more(c.incomingLen, timeout);
    // Takes only the chunks it needs: a 4-byte header must not copy a whole megabyte behind it.
    const parts = [];
    let need = n;
    while (need > 0) {
      const head = c.incoming[0];
      if (head.length <= need) { parts.push(head); c.incoming.shift(); need -= head.length; }
      else { parts.push(head.subarray(0, need)); c.incoming[0] = head.subarray(need); need = 0; }
    }
    c.incomingLen -= n;
    return parts.length === 1 ? Buffer.from(parts[0]) : Buffer.concat(parts, n);
  }

  /** What has come in (waits for at least one byte); empty once the device closed it. */
  async readSome(max = 65536, timeout = 60) {
    const c = this.c;
    if (!c.incomingLen) {
      try { await this.more(0, timeout); } catch (e) {
        if (e instanceof TcpError && c.eof && !c.incomingLen) return Buffer.alloc(0);
        throw e;
      }
    }
    return this.readExact(Math.min(max, c.incomingLen), timeout);
  }

  /** How many segments had to go again. */
  get resent() { return this.c.resent; }

  close() { this.stack.close(this.c); }
}

/** The stack bound to one tunnel. `send` puts a raw IPv6 packet on the link;
 *  `deliver` takes one from it. `mtu` is the tunnel's. */
class Stack {
  constructor(local, remote, mtu, send) {
    this.local = local; this.remote = remote;
    const [window, packet] = PACES[pacing.step];
    this.window = window;
    this.maxMss = Math.min(Math.max(mtu, 1280), packet) - 60;
    this.heard = now();
    this.sending = () => '';    // what the link says of its sending side, for the log
    this.send = send;
    this.conns = new Map();
    this.down = null;
    this.stopped = false;
    this.timer = null;
  }

  /** The ticker runs while a connection is open, and stops with the last:
   *  an idle tunnel wakes nothing 20 times a second. */
  ticking() {
    if (this.timer || this.stopped) return;
    this.timer = setInterval(() => this.tick(), TICK);
    if (this.timer.unref) this.timer.unref();
  }

  segment(c, flags, seq, payload = Buffer.alloc(0), options = Buffer.alloc(0)) {
    const headerLen = 20 + options.length;
    const tcp = Buffer.alloc(headerLen + payload.length);
    tcp.writeUInt16BE(c.localPort, 0); tcp.writeUInt16BE(c.remotePort, 2);
    tcp.writeUInt32BE(seq >>> 0, 4); tcp.writeUInt32BE(flags & ACK ? c.rcvNxt : 0, 8);
    tcp[12] = (headerLen / 4) << 4; tcp[13] = flags; tcp.writeUInt16BE(OUR_WINDOW, 14);
    options.copy(tcp, 20); payload.copy(tcp, headerLen);
    const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(tcp.length, 0); pseudo.writeUInt32BE(6, 4);
    tcp.writeUInt16BE(checksum(this.local, this.remote, pseudo, tcp), 16);
    const ip = Buffer.alloc(8);
    ip.writeUInt32BE(0x60000000, 0); ip.writeUInt16BE(tcp.length, 4); ip[6] = 6; ip[7] = 64;
    this.send(Buffer.concat([ip, this.local, this.remote, tcp]));
  }

  synOptions() {
    const b = Buffer.alloc(8);
    b[0] = 2; b[1] = 4; b.writeUInt16BE(this.maxMss, 2); b[4] = 1; b[5] = 3; b[6] = 3; b[7] = 0;
    return b;
  }

  sendAck(c) { if (c.established) this.segment(c, ACK, c.sndNxt); }

  pump(c) {
    if (!c.established) return;
    let sent = c.inFlight(), seq = c.sndNxt, moved = false;
    const window = Math.min(c.peerWindow, c.pace);
    while (sent < c.out.length) {
      const room = window - sent;
      if (room <= 0) break;
      const n = Math.min(c.out.length - sent, c.mss, room);
      if (sent && n < Math.min(c.out.length - sent, c.mss)) break;   // no small segments: the rest once there's room for a whole one
      this.segment(c, ACK | PSH, seq, c.out.range(sent, sent + n));
      seq = (seq + n) >>> 0;
      sent += n;
      moved = true;
    }
    if (moved) { c.sndNxt = seq; c.retransmitAt = now() + c.rto; }
  }

  /** The oldest segment that isn't acknowledged, again. */
  resend(c) {
    this.segment(c, ACK | PSH, c.sndUna, c.out.range(0, Math.min(c.inFlight(), c.mss)));
    c.resent++;
    c.retransmitAt = now() + c.rto;
  }

  /** Paces what follows, once `acked` more bytes arrived; none, in a `plain` acknowledgment: a segment came after
   *  one that's missing. */
  acknowledged(c, acked, plain) {
    if (acked) {
      c.dupAcks = 0; c.rto = FIRST_RTO;
      c.retransmitAt = now() + c.rto;
      if (c.recover === null) {
        c.pace = Math.min(c.pace + (c.pace < c.enough ? acked : Math.max(Math.floor(c.mss * acked / c.pace), 1)), this.window);
      } else if (lt(c.sndUna, c.recover) && c.inFlight()) this.resend(c);
      else { c.recover = null; c.pace = c.enough; }
    } else if (plain && c.inFlight() && ++c.dupAcks === 3 && c.recover === null) {
      c.missing();
      c.pace = c.enough;
      this.resend(c);
    }
  }

  fail(c, why) {
    if (this.conns.get(c.localPort) === c) this.conns.delete(c.localPort);
    c.error = why;
    c.changed.notifyAll();
  }

  async connect(port, timeout = 15) {
    if (this.down) throw new TcpError(this.down);
    let local;
    do { local = 40000 + crypto.randomInt(20000); } while (this.conns.has(local));
    const c = new Conn(local, port, crypto.randomBytes(4).readUInt32BE(0), this.window);
    this.conns.set(local, c);
    this.ticking();
    this.segment(c, SYN, c.iss, Buffer.alloc(0), this.synOptions());
    const end = now() + timeout;
    while (!c.established) {
      if (c.error) throw new TcpError(c.error);
      const left = end - now();
      if (left <= 0) { this.conns.delete(local); throw new TcpError('TCP connection to port ' + port + ' timed out'); }
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
    return new TcpConn(this, c);
  }

  deliver(p) {
    if (p.length < 40 || p[0] >> 4 !== 6 || !p.subarray(24, 40).equals(this.local)) return;
    let nxt = p[6], at = 40;
    while ([0, 43, 44, 60].includes(nxt)) {
      if (p.length < at + 8) return;
      const current = nxt;
      nxt = p[at];
      at += current === 44 ? 8 : (p[at + 1] + 1) * 8;
    }
    if (nxt !== 6 || p.length < at + 20) return;
    const t = p.subarray(at);
    const src = t.readUInt16BE(0), dst = t.readUInt16BE(2), seq = t.readUInt32BE(4), ack = t.readUInt32BE(8);
    const off = (t[12] >> 4) * 4, flags = t[13], window = t.readUInt16BE(14);
    if (off < 20 || t.length < off) return;
    const payload = t.subarray(off);
    const c = this.conns.get(dst);
    if (!c || c.remotePort !== src) return;
    c.heard = this.heard = now();
    c.unanswered = 0;
    if (flags & RST) { this.fail(c, 'the device reset the connection'); return; }
    if (!c.established) {
      if (flags & SYN && flags & ACK && ack === ((c.iss + 1) >>> 0)) {
        const mss = tcpOption(t.subarray(20, off), 2);
        if (mss && mss.length === 2) c.mss = Math.min(Math.max(mss.readUInt16BE(0), 536), this.maxMss);
        const shift = tcpOption(t.subarray(20, off), 3);
        c.peerShift = shift && shift.length ? Math.min(shift[0], 14) : 0;
        c.sndUna = ack; c.rcvNxt = (seq + 1) >>> 0; c.peerWindow = window;
        c.established = true;
        this.sendAck(c);
        c.changed.notifyAll();
      }
      return;
    }
    if (flags & ACK && le(c.sndUna, ack) && le(ack, c.sndNxt)) {
      const acked = (ack - c.sndUna) >>> 0;
      c.out.consume(acked);
      c.sndUna = ack;
      // A window that grew is news of its own: the service read what it had.
      this.acknowledged(c, acked, !payload.length && !(flags & (SYN | FIN)) && window * 2 ** c.peerShift <= c.peerWindow);
      c.peerWindow = window * 2 ** c.peerShift;
      if (c.out.length < SEND_BUFFER) c.changed.notifyAll();
      if (c.closing !== null && !c.out.length) { this.close(c); return; }
    }
    // A segment below what is awaited is a keepalive probe (iOS sends one after some idle seconds, and resets the
    // connection when nothing comes back), or a repeat whose acknowledgment was lost: both are answered.
    let needAck = payload.length > 0 || lt(seq, c.rcvNxt);
    if (payload.length) {
      if (seq === c.rcvNxt) {
        c.rcvNxt = (c.rcvNxt + payload.length) >>> 0;
        c.incoming.push(Buffer.from(payload)); c.incomingLen += payload.length;
        while (c.ooo.size) {
          let s = null, best = Infinity;
          for (const k of c.ooo.keys()) { const d = (k - c.rcvNxt) >>> 0; if (d < best) { best = d; s = k; } }
          if (s === c.rcvNxt) {
            const data = c.ooo.get(s); c.ooo.delete(s);
            c.rcvNxt = (c.rcvNxt + data.length) >>> 0;
            c.incoming.push(data); c.incomingLen += data.length;
          } else if (lt(s, c.rcvNxt)) c.ooo.delete(s);
          else break;
        }
        c.changed.notifyAll();
      } else if (lt(c.rcvNxt, seq)) c.ooo.set(seq, Buffer.from(payload));
    }
    if (flags & FIN && ((seq + payload.length) >>> 0) === c.rcvNxt && !c.finReceived) {
      c.rcvNxt = (c.rcvNxt + 1) >>> 0;
      c.finReceived = c.eof = true;
      c.changed.notifyAll();
      needAck = true;
    }
    if (needAck) this.sendAck(c);
    this.pump(c);
  }

  tick() {
    if (this.stopped || !this.conns.size) { clearInterval(this.timer); this.timer = null; return; }
    const t = now();
    for (const c of Array.from(this.conns.values())) {
      if (c.closing !== null) {
        this.close(c);
        if (this.conns.get(c.localPort) !== c) continue;
      }
      if (!c.established) {
        if (t > c.synDeadline) this.fail(c, 'the device did not answer the TCP connection (service port closed?)');
        else if (t >= c.retransmitAt) {
          this.segment(c, SYN, c.iss, Buffer.alloc(0), this.synOptions());
          c.retransmitAt = t + 1;
        }
        continue;
      }
      const inFlight = c.inFlight();
      if (inFlight && t >= c.retransmitAt) {
        if (c.recover === null) c.missing();
        c.pace = 2 * c.mss; c.rto = Math.min(c.rto * 2, 4.0);
        this.resend(c);
        if (++c.unanswered >= 3 && t - c.heard >= pacing.silence) {
          this.silent(c, t);
          if (this.stopped) return;
        }
      } else if (!inFlight && c.out.length && !c.peerWindow) {
        // The iPhone takes nothing now. One byte asks again: the word that it does would be lost for good.
        if (t >= c.retransmitAt) {
          this.segment(c, ACK | PSH, c.sndNxt, c.out.range(0, 1));
          c.sndNxt = (c.sndNxt + 1) >>> 0;
          c.retransmitAt = t + c.rto;
        }
      } else if (inFlight < c.out.length) this.pump(c);
    }
  }

  /** Gives up on a connection that answers nothing, and on the tunnel when nothing else came either. */
  silent(c, t) {
    log(`device: port ${c.remotePort}: nothing for ${Math.floor(t - c.heard)} s, ${c.inFlight()} bytes on their way, `
      + `${c.out.length - c.inFlight()} waiting; packets of ${c.mss + 60}, ${this.window} at once; the tunnel's last packet `
      + `${Math.floor(t - this.heard)} s ago${this.sending()}`);
    pacing.step = Math.min(pacing.step + 1, PACES.length - 1);
    if (t - this.heard >= pacing.silence) this.linkDown('the tunnel fell silent');
    else this.fail(c, 'the device stopped answering');
  }

  /** FIN once everything written has been acknowledged (or after 15 s). */
  close(c) {
    if (this.conns.get(c.localPort) !== c) return;
    if (!c.established) { this.conns.delete(c.localPort); return; }
    if (c.closing === null) c.closing = now();
    if (!c.out.length || now() - c.closing > 15) {
      if (c.resent) {
        log(`device: port ${c.remotePort}: ${c.resent} segments sent again, ${c.out.length} bytes not taken; it takes ${c.peerWindow}, `
          + `${c.pace} at once`);
      }
      if (!c.finSent) { c.finSent = true; this.segment(c, FIN | ACK, c.sndNxt); }
      this.conns.delete(c.localPort);
      c.error = c.error || 'connection closed';
      c.changed.notifyAll();
    }
  }

  linkDown(why) {
    for (const c of Array.from(this.conns.values())) this.fail(c, why);
    this.down = why;
    this.stopped = true;
    clearInterval(this.timer);
    this.timer = null;
  }
}

/** Splits a byte stream into IPv6 packets. */
class Reassembler {
  constructor() { this.buf = Buffer.alloc(0); }
  push(data) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, data]) : Buffer.from(data);
    const out = [];
    let at = 0;
    while (this.buf.length - at >= 40) {
      const total = 40 + this.buf.readUInt16BE(at + 4);
      if (this.buf.length - at < total) break;
      out.push(this.buf.subarray(at, at + total));
      at += total;
    }
    this.buf = this.buf.subarray(at);
    return out;
  }
}

module.exports = { pacing, PACES, Stack, TcpConn, TcpError, Reassembler, checksum, tcpOption, FIN, SYN, RST, PSH, ACK };
