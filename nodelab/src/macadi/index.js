'use strict';
// Anisette made on the device by Apple's own macOS code. `adid` is the macOS
// daemon that keeps a Mac's ADI identity. `Adi` loads it into the interpreter
// in x86.js, answers the few system calls it makes (system.js) and talks to it
// as AuthKit does. Nothing of Apple's is here: the daemon is downloaded from
// Apple's own servers (source.js) and used only when its SHA-256 is the
// expected one. Port of ashell/sibootx/macadi.

const nodeCrypto = require('crypto');
const { Image } = require('./macho');
const { Errno } = require('./files');
const system = require('./system');
const { Machine, Fault } = require('./x86');

// The guest's memory, from where executables are linked.
const BASE = 0x100000000;
const VALUES = BASE + 0x400000, HEAP = VALUES + 0x10000, STACK = HEAP + 0x400000, END = STACK + 0x100000;

const STATE = '/var/db/fpsd/adi/adi.pb';        // where the daemon keeps the identity
const PATH = Uint8Array.from('/System/Library/PrivateFrameworks/CoreADI.framework/adid\0', c => c.charCodeAt(0));
const BUDGET = 300000000;       // instructions: more than any call takes, so that one that goes wrong ends

// The identity of no account in particular, as a sign-in uses.
const NO_ACCOUNT = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE];
const IS_PROVISIONED = 0xB0EDA7AF, START = 0x716BD86C, FINISH = 0x0B2B3196, CANCEL = 0x55A637C0;
const ONE_TIME_PASSWORD = 0xCFE0B46A, SYNCHRONIZE = 0xA54951EC, ERASE = 0x7715488C;
const GET_ROUTING = 0x85FE63B0, SET_ROUTING = 0x632B8D6E;
const NOT_PROVISIONED = -45061;     // ADI's answer for a machine Apple hasn't provisioned

/** `status`: ADI's own, or 0 when the daemon or the interpreter failed. */
class AdiError extends Error { constructor(message, status = 0) { super(message); this.status = status; } }

const clock = () => { const t = Date.now(); return [Math.floor(t / 1000), t % 1000 * 1000]; };
const big32 = (...ns) => ns.flatMap(n => [n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]);
const withLength = data => [...big32(data.length), ...data];

// Bytes cross between Buffers, outside, and Uint8Arrays, inside, as text: in Node.js Lab's vm2 sandbox a Buffer is
// a proxy, slow to read byte by byte and not to be handed one of the sandbox's own arrays.
const inside = buffer => { const s = buffer.toString('latin1'), b = new Uint8Array(s.length); for (let i = 0; i < b.length; i++) b[i] = s.charCodeAt(i); return b; };
const outside = bytes => Buffer.from(Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''), 'hex');

// The machine is kept between identities: what it has decoded is most of the
// time a request takes, and is the same for the same daemon.
let kept = null, turn = Promise.resolve();

class Reply {
  constructor(data) { this.data = data; this.at = 0; }
  take(n) {
    if (this.at + n > this.data.length) throw new AdiError("the ADI daemon's answer is cut short");
    this.at += n;
    return this.data.subarray(this.at - n, this.at);
  }
  number() { return this.take(4).reduce((n, b) => n * 256 + b, 0); }
  vector() { return outside(this.take(this.number())); }
}

/** Runs `use(adi)` with the daemon in `binary` started for one identity, and resolves to what it gives. The daemon's
 *  memory is one, so another call waits for this one's end. `host`: the machine's UUID, 16 bytes, which its state is
 *  tied to; `state`: what `adi.state()` gave last time. */
function withAdi({ binary, host, state = null, random = nodeCrypto.randomBytes, now = clock }, use) {
  const mine = turn.then(async () => {
    const key = nodeCrypto.createHash('sha256').update(binary).digest('hex');
    let adi;
    try {
      if (!kept || kept.key !== key) kept = { key, binary: inside(binary), machine: new Machine(BASE, END - BASE) };
      adi = new Adi(kept.machine, n => inside(random(n)), inside(host), now);
      adi.start(kept.binary, state && inside(state));
    } catch (e) { throw new AdiError("the ADI daemon didn't start: " + e.message); }
    try { return await use(adi); } finally { adi.machine.mem.fill(0); }
  });
  turn = mine.catch(() => {});
  return mine;
}

class Adi {
  constructor(machine, random, host, now) {
    this.machine = machine;
    this.system = new system.System(machine, new system.Heap(HEAP, STACK - HEAP), [VALUES, HEAP], random, host, now);
  }

  start(binary, saved) {
    const s = this.system, image = new Image(binary);
    this.machine.reset();
    for (const g of image.segments) {
      if (g.name === '__PAGEZERO' || g.size === 0) continue;
      if (g.address < BASE || g.address + g.size > VALUES) throw new Error('the daemon is linked elsewhere');
      s.view(g.address, g.fileSize).set(binary.subarray(g.offset, g.offset + g.fileSize));
    }
    if (saved) s.files.restore(STATE, saved);
    for (const { address, symbol, addend } of image.binds) s.put(address, BigInt.asUintN(64, BigInt(s.address(symbol)) + addend));
    // argv: the daemon's path, and the end.
    const name = s.allocate(PATH.length), argv = s.allocate(32);
    s.view(name, PATH.length).set(PATH);
    s.put(argv, name);
    this.run(image.entry, 1, argv, argv + 8, argv + 8);
    if (!s.waiting || !s.listener) throw new Error('it ended before it listened');
  }

  /** Calls the guest's function at `at`, on a stack of its own. */
  run(at, ...args) {
    const r = this.machine.r, end = this.machine.count + BUDGET;
    r[4] = BigInt(END - 72);
    this.system.put(END - 72, system.RETURN);
    [r[7], r[6], r[2], r[1]] = args.map(BigInt);
    for (;;) {
      at = this.machine.run(at, end - this.machine.count);
      if (at === system.RETURN) return;
      at = this.system.call(at);
    }
  }

  /** The identity as the daemon keeps it (some 650 bytes), to be saved after every request. */
  state() {
    const held = this.system.files.files.get(STATE);
    return held && held.length ? outside(held) : null;
  }

  /** One MIG request (routine 1200): `data` in, the daemon's bytes out. */
  request(data) {
    const s = this.system, body = s.allocate(data.length, 4096), message = s.allocate(256);
    if (!body || !message) throw new AdiError('the ADI daemon is out of memory');
    s.view(body, data.length).set(data);
    // The header, with where the reply goes; memory outside the message, the receiver's to free; NDR's
    // little-endian; and the trailer, with who sent it.
    const word = (o, v) => s.put32(message + o, v);
    [0x80001112, 0x38, 0x1203, 0x1103, 0, 1200, 1].forEach((v, i) => word(4 * i, v));
    s.put(message + 0x1C, body);
    word(0x24, 0x01000101);
    word(0x28, data.length);
    word(0x30, 1);
    word(0x34, data.length);
    word(0x3C, 0x34);
    [system.UID, system.GID, ...system.AUDIT_TOKEN].forEach((v, i) => word(0x44 + 4 * i, v));
    s.reply = null;
    try { this.run(s.listener[0], 0x1103, message, 0x38, s.listener[1]); } catch (e) {
      throw new AdiError('the ADI daemon failed: ' + e.message);
    } finally { s.heap.release(message); }
    if (!s.reply) throw new AdiError("the ADI daemon didn't answer");
    return s.reply;
  }

  // ---- AuthKit's requests

  call(code, ...body) {
    const r = new Reply(this.request([...big32(1, code, 1), ...body.flat()]));
    const status = r.number() | 0;
    if (status) throw new AdiError('ADI answered ' + status, status);
    return r;
  }

  isProvisioned() {
    try { this.call(IS_PROVISIONED, NO_ACCOUNT); return true; } catch (e) {
      if (e.status === NOT_PROVISIONED) return false;
      throw e;
    }
  }

  /** From Apple's `spim`: the `cpim` to answer with, and the session to finish. */
  startProvisioning(spim) {
    const r = this.call(START, NO_ACCOUNT, withLength(inside(spim)));
    return { cpim: r.vector(), session: r.number() };
  }

  finishProvisioning(session, ptm, tk) { this.call(FINISH, big32(session), withLength(inside(ptm)), withLength(inside(tk))); }
  cancelProvisioning(session) { this.call(CANCEL, big32(session)); }

  /** `X-Apple-I-MD-M` and `X-Apple-I-MD`, before Base64. */
  passwords() {
    const r = this.call(ONE_TIME_PASSWORD, NO_ACCOUNT), machine = r.vector();
    return { machine, otp: r.vector() };
  }

  /** Applies what Apple sends as X-Apple-I-MD-DATA (hsc 434); new passwords are asked for next. */
  synchronize(sim) { this.call(SYNCHRONIZE, NO_ACCOUNT, withLength(inside(sim))); }

  /** Forgets the identity: it has to be provisioned again. */
  erase() { this.call(ERASE, NO_ACCOUNT); }

  /** `X-Apple-I-MD-RINFO`, a BigInt. */
  routing() { return this.call(GET_ROUTING, NO_ACCOUNT).take(8).reduce((n, b) => n << 8n | BigInt(b), 0n); }
  setRouting(routing) { this.call(SET_ROUTING, NO_ACCOUNT, big32(Number(BigInt(routing) >> 32n), Number(BigInt(routing) & 0xFFFFFFFFn))); }
}

module.exports = { withAdi, Adi, AdiError, NOT_PROVISIONED };
