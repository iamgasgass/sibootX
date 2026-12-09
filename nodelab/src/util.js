'use strict';
// Small helpers the a-Shell build gets from Python's standard library.

const TABLE = new Int32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  TABLE[n] = c;
}

/** zlib.crc32 (Node 18's zlib has none). */
function crc32(data, crc = 0) {
  crc = ~crc;
  for (let i = 0; i < data.length; i++) crc = TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  return ~crc >>> 0;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

/** A promise that rejects with `message` after `ms`, unless `p` settles first. */
function withTimeout(p, ms, message) {
  let t;
  return Promise.race([p, new Promise((_, reject) => { t = setTimeout(() => reject(new TimeoutError(message)), ms); })])
    .finally(() => clearTimeout(t));
}

class TimeoutError extends Error { constructor(m) { super(m); this.name = 'TimeoutError'; } }

/** A value that is set once; `wait(ms)` resolves to true once it is set, false on timeout. */
class Event {
  constructor() { this._set = false; this._waiters = []; }
  isSet() { return this._set; }
  set() {
    if (this._set) return;
    this._set = true;
    const w = this._waiters; this._waiters = [];
    for (const f of w) f(true);
  }
  clear() { this._set = false; }
  wait(ms) {
    if (this._set) return Promise.resolve(true);
    return new Promise(resolve => {
      let t = null;
      const f = v => { if (t) clearTimeout(t); resolve(v); };
      this._waiters.push(f);
      if (ms !== undefined && ms !== null) {
        t = setTimeout(() => { this._waiters = this._waiters.filter(x => x !== f); resolve(false); }, ms);
      }
    });
  }
}

/** An async FIFO queue (Python's queue.Queue for coroutines). */
class Queue {
  constructor() { this.items = []; this.waiters = []; }
  put(v) {
    const w = this.waiters.shift();
    if (w) w(v); else this.items.push(v);
  }
  /** Resolves to the next item, or `dflt` after `ms` (throws TimeoutError when no dflt given). */
  get(ms, dflt) {
    if (this.items.length) return Promise.resolve(this.items.shift());
    return new Promise((resolve, reject) => {
      let t = null;
      const f = v => { if (t) clearTimeout(t); resolve(v); };
      this.waiters.push(f);
      if (ms !== undefined && ms !== null) {
        t = setTimeout(() => {
          this.waiters = this.waiters.filter(x => x !== f);
          if (arguments.length >= 2) resolve(dflt); else reject(new TimeoutError('queue empty'));
        }, ms);
      }
    });
  }
  getNowait() { if (!this.items.length) throw new TimeoutError('queue empty'); return this.items.shift(); }
  get length() { return this.items.length; }
}

/** One at a time (Python's threading.Lock for coroutines). */
class Lock {
  constructor() { this.tail = Promise.resolve(); this.locked = false; }
  async run(fn) {
    const prev = this.tail;
    let release;
    this.tail = new Promise(r => { release = r; });
    await prev;
    this.locked = true;
    try { return await fn(); } finally { this.locked = false; release(); }
  }
}

function uuid4() { return require('crypto').randomUUID().toUpperCase(); }

module.exports = { crc32, sleep, withTimeout, TimeoutError, Event, Queue, Lock, uuid4 };
