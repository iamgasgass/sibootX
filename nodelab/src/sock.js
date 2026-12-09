'use strict';
// Blocking-style reads over Node sockets: what the a-Shell build's threads
// do with socket.recv, here as promises. A Conn wraps a net or tls socket:
// readExact, readSome, write, close, each with a time limit.

const net = require('net');
const tls = require('tls');
const { TimeoutError } = require('./util');

class ConnError extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

const HIGH = 4 << 20;

class Conn {
  constructor(socket) {
    this.socket = socket;
    this.paused = false;
    this.chunks = [];
    this.size = 0;
    this.ended = false;
    this.error = null;
    this.waiter = null;
    // Backpressure: past HIGH bytes not yet read, the stream is paused until a read takes them.
    socket.on('data', d => {
      this.chunks.push(d); this.size += d.length;
      if (this.size > HIGH && typeof socket.pause === 'function' && !this.paused) { this.paused = true; socket.pause(); }
      this._wake();
    });
    socket.on('end', () => { this.ended = true; this._wake(); });
    socket.on('close', () => { this.ended = true; this._wake(); });
    socket.on('error', e => { this.error = e; this._wake(); });
  }
  _wake() { const w = this.waiter; this.waiter = null; if (w) w(); }
  /** The first n bytes, taking only the chunks they are in (a small read never copies a big backlog). */
  _take(n) {
    const parts = [];
    let need = n;
    while (need > 0) {
      const head = this.chunks[0];
      if (head.length <= need) { parts.push(head); this.chunks.shift(); need -= head.length; }
      else { parts.push(head.subarray(0, need)); this.chunks[0] = head.subarray(need); need = 0; }
    }
    this.size -= n;
    if (this.paused && this.size <= HIGH / 2) { this.paused = false; this.socket.resume(); }
    return parts.length === 1 ? Buffer.from(parts[0]) : Buffer.concat(parts, n);
  }
  _wait(ms) {
    return new Promise((resolve, reject) => {
      let t = null;
      this.waiter = () => { if (t) clearTimeout(t); resolve(); };
      if (ms) {
        t = setTimeout(() => { this.waiter = null; reject(new TimeoutError('timed out')); }, ms);
      }
    });
  }
  /** Exactly n bytes; throws ConnError when the peer closes first, TimeoutError after `ms`. */
  async readExact(n, ms) {
    const until = ms ? Date.now() + ms : 0;
    while (this.size < n) {
      if (this.error) throw wrap(this.error);
      if (this.ended) throw new ConnError('the connection closed', 'EOF');
      await this._wait(until ? Math.max(1, until - Date.now()) : 0);
    }
    return this._take(n);
  }
  /** Whatever is there (at most `max`), waiting for some; empty Buffer once closed. */
  async readSome(max = 65536, ms) {
    while (!this.size) {
      if (this.error) throw wrap(this.error);
      if (this.ended) return Buffer.alloc(0);
      await this._wait(ms);
    }
    return this._take(Math.min(max, this.size));
  }
  /** Reads up to and including `delim`. */
  async readUntil(delim, ms, limit = 1 << 20) {
    const until = ms ? Date.now() + ms : 0;
    for (;;) {
      if (this.size) {
        const all = this._take(this.size);
        const at = all.indexOf(delim);
        if (at >= 0) {
          const rest = all.subarray(at + delim.length);
          if (rest.length) { this.chunks = [rest]; this.size = rest.length; }
          return all.subarray(0, at + delim.length);
        }
        this.chunks = [all]; this.size = all.length;
        if (all.length > limit) throw new ConnError('too long an answer', 'LIMIT');
      }
      if (this.error) throw wrap(this.error);
      if (this.ended) throw new ConnError('the connection closed', 'EOF');
      await this._wait(until ? Math.max(1, until - Date.now()) : 0);
    }
  }
  write(data) {
    return new Promise((resolve, reject) => {
      if (this.error) { reject(wrap(this.error)); return; }
      if (this.socket.destroyed) { reject(new ConnError('the connection closed', 'EPIPE')); return; }
      this.socket.write(data, e => (e ? reject(wrap(e)) : resolve()));
    });
  }
  get localPort() { return this.socket.localPort; }
  close() { try { this.socket.destroy(); } catch (e) { /* gone */ } }
}

function wrap(e) {
  if (e instanceof ConnError || e instanceof TimeoutError) return e;
  const err = new ConnError(e.message, e.code);
  err.cause = e;
  return err;
}

/** A TCP connection (a Conn), or throws ConnError (code ECONNREFUSED, ETIMEDOUT, ...). */
function connect(host, port, ms = 10000, opts = {}) {
  return new Promise((resolve, reject) => {
    const s = net.connect(Object.assign({ host, port }, opts));
    s.setNoDelay(true);
    let done = false;
    const t = setTimeout(() => {
      if (done) return;
      done = true; s.destroy();
      reject(new ConnError('connect timed out', 'ETIMEDOUT'));
    }, ms);
    s.once('connect', () => { if (done) return; done = true; clearTimeout(t); resolve(new Conn(s)); });
    s.once('error', e => { if (done) return; done = true; clearTimeout(t); reject(wrap(e)); });
  });
}

/** TLS over a new connection or an existing socket. */
function connectTls(options, ms = 20000) {
  return new Promise((resolve, reject) => {
    const s = tls.connect(options);
    let done = false;
    const t = setTimeout(() => {
      if (done) return;
      done = true; s.destroy();
      reject(new ConnError('TLS handshake timed out', 'ETIMEDOUT'));
    }, ms);
    s.once('secureConnect', () => { if (done) return; done = true; clearTimeout(t); resolve(new Conn(s)); });
    s.once('error', e => { if (done) return; done = true; clearTimeout(t); reject(wrap(e)); });
  });
}

module.exports = { Conn, ConnError, connect, connectTls, wrap };
