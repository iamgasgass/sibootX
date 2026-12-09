'use strict';
// RemoteXPC: XPC objects inside a minimal HTTP/2 client (no HPACK: every
// HEADERS frame is empty). Used for RemoteServiceDiscovery, which hands out
// the port of every service inside the tunnel, and for CoreDevice's services.
// Handshake and file transfers as the a-Shell build's xpc.py (see there).
//
// Values: null, boolean, integers (a Number >= 0 or BigInt goes as uint64,
// negative or I64 as int64), F (double), Buffer, string, Uuid, arrays,
// plain objects, XDate and FileTransfer.

const PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
const DATA = 0, HEADERS = 1, RST_STREAM = 3, SETTINGS = 4, PING = 6, GOAWAY = 7, WINDOW_UPDATE = 8;
const FLAG_ACK = 1, END_HEADERS = 4, END_STREAM = 1;
const DEFAULT_WINDOW = 65535;
const ROOT = 1, REPLY = 3;
const MAX_FRAME = 16384;
const WRAPPER_MAGIC = 0x29b00b92;
const PAYLOAD_MAGIC = 0x42133742;

class XpcError extends Error {}
/** An integer sent as int64. */
class I64 { constructor(v) { this.value = BigInt(v); } }
/** A double, even when whole. */
class F { constructor(v) { this.value = Number(v); } }
class XDate { constructor(v) { this.value = BigInt(v); } }
class Uuid {
  constructor(bytes) { this.bytes = Buffer.from(bytes); }
  static parse(text) { return new Uuid(Buffer.from(String(text).replace(/-/g, ''), 'hex')); }
  toString() {
    const h = this.bytes.toString('hex');
    return [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join('-');
  }
}
/** A payload pushed on its own stream after the message (cryptexd). */
class FileTransfer { constructor(id, size) { this.id = id; this.size = size; } }

function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; }
function u64(n) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n), 0); return b; }
function i64(n) { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(n), 0); return b; }
function padTo4(parts, len) { const n = (4 - len % 4) % 4; if (n) parts.push(Buffer.alloc(n)); return len + n; }

/** Appends the encoding of `v` to `parts` and returns the length added. */
function enc(v, parts) {
  const start = parts.reduce((a, b) => a + b.length, 0);
  const push = b => parts.push(b);
  if (v === null || v === undefined) push(u32(0x1000));
  else if (typeof v === 'boolean') { push(u32(0x2000)); push(Buffer.from([v ? 1 : 0, 0, 0, 0])); }
  else if (v instanceof XDate) { push(u32(0x7000)); push(u64(v.value)); }
  else if (v instanceof I64 || ((typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint') && v < 0) {
    push(u32(0x3000)); push(i64(v instanceof I64 ? v.value : v));
  } else if ((typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint') { push(u32(0x4000)); push(u64(v)); }
  else if (typeof v === 'number' || v instanceof F) {
    const b = Buffer.alloc(8); b.writeDoubleLE(typeof v === 'number' ? v : v.value, 0);
    push(u32(0x5000)); push(b);
  } else if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    push(u32(0x8000)); push(u32(v.length)); push(Buffer.from(v));
    padTo4(parts, v.length);
  } else if (typeof v === 'string') {
    const raw = Buffer.from(v, 'utf8');
    push(u32(0x9000)); push(u32(raw.length + 1)); push(raw); push(Buffer.from([0]));
    padTo4(parts, raw.length + 1);
  } else if (v instanceof Uuid) { push(u32(0xa000)); push(v.bytes); }
  else if (v instanceof FileTransfer) { push(u32(0x1a000)); push(u64(v.id)); enc({ s: v.size }, parts); }
  else if (Array.isArray(v)) {
    const body = [u32(v.length)];
    for (const item of v) enc(item, body);
    const b = Buffer.concat(body);
    push(u32(0xe000)); push(u32(b.length)); push(b);
  } else if (typeof v === 'object') {
    const keys = Object.keys(v);
    const body = [u32(keys.length)];
    let len = 4;
    for (const k of keys) {
      const kb = Buffer.from(k + '\0', 'utf8');
      body.push(kb); len += kb.length;
      len = padTo4(body, len);
      const before = body.length;
      enc(v[k], body);
      for (let i = before; i < body.length; i++) len += body[i].length;
    }
    const b = Buffer.concat(body);
    push(u32(0xf000)); push(u32(b.length)); push(b);
  } else throw new XpcError('cannot encode ' + String(v) + ' as XPC');
  return parts.reduce((a, b) => a + b.length, 0) - start;
}

function encodePayload(v) {
  const parts = [u32(PAYLOAD_MAGIC), u32(5)];
  enc(v, parts);
  return Buffer.concat(parts);
}

class Reader {
  constructor(data, at) { this.data = data; this.at = at; }
  take(n) {
    if (this.at + n > this.data.length) throw new XpcError('truncated XPC object');
    const s = this.data.subarray(this.at, this.at + n);
    this.at += n;
    return s;
  }
  u32() { return this.take(4).readUInt32LE(0); }
  u64() { const n = this.take(8).readBigUInt64LE(0); return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n; }
  pad() { this.at = (this.at + 3) & ~3; }
  value(depth = 0) {
    if (depth > 32) throw new XpcError('XPC nested too deeply');
    const kind = this.u32();
    if (kind === 0x1000) return null;
    if (kind === 0x2000) return this.take(4)[0] !== 0;
    if (kind === 0x3000) { const n = this.take(8).readBigInt64LE(0); return Number.isSafeInteger(Number(n)) ? Number(n) : n; }
    if (kind === 0x4000) return this.u64();
    if (kind === 0x5000) return this.take(8).readDoubleLE(0);
    if (kind === 0x7000) return new XDate(this.take(8).readBigUInt64LE(0));
    if (kind === 0x8000 || kind === 0x9000) {
      const raw = this.take(this.u32());
      this.pad();
      if (kind === 0x8000) return Buffer.from(raw);
      const z = raw.indexOf(0);
      return raw.subarray(0, z < 0 ? raw.length : z).toString('utf8');
    }
    if (kind === 0xa000) return new Uuid(this.take(16));
    if (kind === 0x1a000) {
      const id = this.u64();
      const d = this.value(depth + 1);
      return new FileTransfer(id, d && typeof d === 'object' && d.s !== undefined ? d.s : 0);
    }
    if (kind === 0xe000) {
      this.u32();
      const n = this.u32(), out = [];
      for (let i = 0; i < n; i++) out.push(this.value(depth + 1));
      return out;
    }
    if (kind === 0xf000) {
      this.u32();
      const n = this.u32(), out = {};
      for (let i = 0; i < n; i++) {
        const end = this.data.indexOf(0, this.at);
        if (end < 0) throw new XpcError('unterminated XPC key');
        const key = this.data.toString('utf8', this.at, end);
        this.at = end + 1;
        this.pad();
        out[key] = this.value(depth + 1);
      }
      return out;
    }
    throw new XpcError('unknown XPC type 0x' + kind.toString(16).toUpperCase());
  }
}

function decodePayload(data) {
  if (data.length < 8 || data.readUInt32LE(0) !== PAYLOAD_MAGIC) throw new XpcError('bad XPC payload header');
  return new Reader(Buffer.from(data), 8).value();
}

/** A plist-like value (UUIDs as text, nulls as ""). */
function toPlain(v) {
  if (v === null || v === undefined) return '';
  if (v instanceof Uuid) return v.toString();
  if (v instanceof FileTransfer) return v.size;
  if (v instanceof XDate) return Number(v.value);
  if (typeof v === 'bigint') return Number(v);
  if (Array.isArray(v)) return v.map(toPlain);
  if (Buffer.isBuffer(v)) return v;
  if (typeof v === 'object') { const o = {}; for (const k of Object.keys(v)) o[k] = toPlain(v[k]); return o; }
  return v;
}

function wrapper(flags, body = null, id = 1) {
  const payload = body !== null ? encodePayload(body) : Buffer.alloc(0);
  const h = Buffer.alloc(24);
  h.writeUInt32LE(WRAPPER_MAGIC, 0); h.writeUInt32LE(flags >>> 0, 4);
  h.writeBigUInt64LE(BigInt(payload.length), 8); h.writeBigUInt64LE(BigInt(id), 16);
  return Buffer.concat([h, payload]);
}

const isEmptyObject = v => v && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v) &&
  v.constructor === Object && !Object.keys(v).length;

class RemoteXpc {
  constructor(conn) {
    this.conn = conn;          // a tcp.TcpConn
    this.root = []; this.rootLen = 0;
    this.reply = []; this.replyLen = 0;
    this.connWindow = DEFAULT_WINDOW;
    this.streamWindows = new Map();
    this.initialWindow = DEFAULT_WINDOW;
    this.nextFileStream = 5;
  }

  frame(kind, flags, stream, payload = Buffer.alloc(0)) {
    const h = Buffer.alloc(9);
    h.writeUIntBE(payload.length, 0, 3); h[3] = kind; h[4] = flags; h.writeUInt32BE(stream, 5);
    return this.conn.writeAll(Buffer.concat([h, payload]));
  }

  /** DATA frames within the peer's windows (reading frames until it grants more). */
  async data(stream, payload, end = false) {
    if (!payload.length) { await this.frame(DATA, end ? END_STREAM : 0, stream); return; }
    const count = Math.ceil(payload.length / MAX_FRAME);
    for (let i = 0; i < count; i++) {
      const chunk = payload.subarray(i * MAX_FRAME, (i + 1) * MAX_FRAME), need = chunk.length;
      if (!this.streamWindows.has(stream)) this.streamWindows.set(stream, this.initialWindow);
      while (this.connWindow < need || this.streamWindows.get(stream) < need) await this.readFrame();
      this.connWindow -= need;
      this.streamWindows.set(stream, this.streamWindows.get(stream) - need);
      await this.frame(DATA, end && i + 1 === count ? END_STREAM : 0, stream, chunk);
    }
  }

  /** Pushes one file transfer the last message announced. */
  async sendFile(transferId, data) {
    const stream = this.nextFileStream;
    this.nextFileStream += 2;
    await this.frame(HEADERS, END_HEADERS, stream);
    await this.data(stream, wrapper(0x00100001, null, transferId));
    await this.data(stream, data);
    await this.data(stream, Buffer.alloc(0), true);
  }

  static async connect(conn) {
    const x = new RemoteXpc(conn);
    await conn.writeAll(PREFACE);
    const settings = Buffer.alloc(12);
    settings.writeUInt16BE(3, 0); settings.writeUInt32BE(100, 2); settings.writeUInt16BE(4, 6); settings.writeUInt32BE(1048576, 8);
    await x.frame(SETTINGS, 0, 0, settings);
    const wu = Buffer.alloc(4); wu.writeUInt32BE(983041, 0);
    await x.frame(WINDOW_UPDATE, 0, 0, wu);
    await x.frame(HEADERS, END_HEADERS, ROOT);
    await x.data(ROOT, wrapper(0x1, {}));
    await x.frame(HEADERS, END_HEADERS, REPLY);
    await x.data(REPLY, wrapper(0x00400001));
    await x.data(ROOT, wrapper(0x201));
    return x;
  }

  send(value, wantingReply = false) { return this.data(ROOT, wrapper(0x101 | (wantingReply ? 0x10000 : 0), value)); }

  sendDeviceHandshake(hostUuid) {
    return this.send({ MessageType: 'Handshake', MessagingProtocolVersion: 7, UUID: new Uuid(hostUuid),
      Properties: { RemoteXPCVersionFlags: 0x0100000000000006n, SensitivePropertiesVisible: true }, Services: {} });
  }

  /** The next non-empty message from either channel. */
  async recv() {
    for (;;) {
      for (const which of ['root', 'reply']) {
        for (;;) {
          const lenKey = which + 'Len';
          if (this[lenKey] < 24) break;
          let buf = this[which].length === 1 ? this[which][0] : Buffer.concat(this[which]);
          this[which] = [buf];
          if (buf.readUInt32LE(0) !== WRAPPER_MAGIC) throw new XpcError('bad XPC wrapper magic');
          const size = Number(buf.readBigUInt64LE(8));
          if (buf.length < 24 + size) break;
          const body = buf.subarray(24, 24 + size);
          buf = buf.subarray(24 + size);
          this[which] = buf.length ? [buf] : [];
          this[lenKey] = buf.length;
          if (size) {
            const value = decodePayload(body);
            if (!isEmptyObject(value)) return value;
          }
        }
      }
      await this.readFrame();
    }
  }

  async readFrame() {
    const header = await this.conn.readExact(9);
    const n = header.readUIntBE(0, 3), kind = header[3], flags = header[4];
    const stream = header.readUInt32BE(5) & 0x7fffffff;
    const payload = n ? await this.conn.readExact(n) : Buffer.alloc(0);
    if (kind === SETTINGS && !(flags & FLAG_ACK)) {
      for (let at = 0; at + 6 <= payload.length; at += 6) {
        const key = payload.readUInt16BE(at), value = payload.readUInt32BE(at + 2);
        if (key === 4) {
          const delta = value - this.initialWindow;
          this.initialWindow = value;
          for (const [s, w] of this.streamWindows) this.streamWindows.set(s, w + delta);
        }
      }
      await this.frame(SETTINGS, FLAG_ACK, 0);
    } else if (kind === WINDOW_UPDATE && payload.length === 4) {
      const inc = payload.readUInt32BE(0) & 0x7fffffff;
      if (stream === 0) this.connWindow += inc;
      else this.streamWindows.set(stream, (this.streamWindows.has(stream) ? this.streamWindows.get(stream) : this.initialWindow) + inc);
    } else if (kind === PING && !(flags & FLAG_ACK)) {
      await this.frame(PING, FLAG_ACK, 0, payload);
    } else if (kind === DATA) {
      if (payload.length) {
        const inc = Buffer.alloc(4); inc.writeUInt32BE(payload.length, 0);
        await this.frame(WINDOW_UPDATE, 0, 0, inc);
        await this.frame(WINDOW_UPDATE, 0, stream, inc);
      }
      if (stream === ROOT) { this.root.push(payload); this.rootLen += payload.length; }
      else if (stream === REPLY) { this.reply.push(payload); this.replyLen += payload.length; }
    } else if (kind === RST_STREAM && stream < 5) {
      throw new XpcError('the device reset XPC stream ' + stream);
    } else if (kind === GOAWAY) {
      throw new XpcError('the device closed RemoteXPC: ' + payload.subarray(8).toString('utf8'));
    }
  }
}

/** RSD: [{service name: port}, device properties]. */
async function rsdHandshake(conn, hostUuid) {
  const x = await RemoteXpc.connect(conn);
  await x.sendDeviceHandshake(hostUuid);
  const peer = await x.recv();
  if (!peer || typeof peer !== 'object' || Array.isArray(peer)) throw new XpcError('RSD answer is not a dictionary');
  const listed = peer.Services;
  if (!listed || typeof listed !== 'object') throw new XpcError('RSD answer has no Services');
  const services = {};
  for (const [name, entry] of Object.entries(listed)) {
    const port = entry && typeof entry === 'object' ? parseInt(entry.Port, 10) : NaN;
    if (port > 0 && port < 65536) services[name] = port;
  }
  const props = peer.Properties;
  return [services, props && typeof props === 'object' ? toPlain(props) : {}];
}

module.exports = { XpcError, I64, F, XDate, Uuid, FileTransfer, encodePayload, decodePayload, toPlain, wrapper,
  RemoteXpc, rsdHandshake, WRAPPER_MAGIC, PAYLOAD_MAGIC };
