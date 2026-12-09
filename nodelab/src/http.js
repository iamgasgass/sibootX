'use strict';
// HTTP/1.1 client: what siboot X asks of one. GET, HEAD, POST, PUT and PATCH
// with headers and a body, redirects followed, gzip and deflate answers
// unpacked, a body read whole or a piece at a time, a time limit, and a
// connection kept for the next request to the same host (GrandSlam's client
// keeps none). Plus the WebSocket anisette provisioning talks over.
//
// TLS checks against Node's roots and Apple's own (GrandSlam and the
// developer services present certificates under it). Errors name their cause
// (DNS, refused, reset, TLS, time), not only "request failed".

const { URL } = require('url');   // not a global in Node.js Lab's vm2 sandbox
const http = require('http');
const https = require('https');
const tls = require('tls');
const zlib = require('zlib');
const crypto = require('crypto');
const resources = require('./resources');
const sock = require('./sock');

class HttpError extends Error {
  constructor(message, timeout = false) { super(message); this.timeout = timeout; }
}

function derToPem(der) {
  return '-----BEGIN CERTIFICATE-----\n' + der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '') +
    '\n-----END CERTIFICATE-----\n';
}

let CA = null;
function ca() {
  if (!CA) {
    CA = tls.rootCertificates.slice();
    for (const name of ['AppleRootCA.cer', 'AppleRootCAG3.cer']) CA.push(derToPem(resources.get('certs/' + name)));
    if (process.env.SIBOOTX_EXTRA_CA) {
      try { CA.push(require('fs').readFileSync(process.env.SIBOOTX_EXTRA_CA, 'utf8')); } catch (e) { /* none */ }
    }
  }
  return CA;
}

/** What went wrong, in words. */
function cause(e) {
  if (e instanceof HttpError) return e.message;
  const code = e && e.code;
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'DNS lookup failed (' + (e.hostname || code) + ')';
  if (code === 'ETIMEDOUT' || (e && e.name === 'TimeoutError')) return 'it did not answer in time';
  if (code === 'ECONNREFUSED') return 'connection refused';
  if (code === 'ECONNRESET') return 'connection reset';
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return 'no route to the server (' + code + ')';
  if (code && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY/.test(code)) return 'TLS certificate not trusted (' + code + ')';
  if (code && /^ERR_SSL|^ERR_TLS/.test(code)) return 'TLS failed (' + e.message + ')';
  if (code === 'ECONNABORTED' || code === 'EPIPE') return 'the server closed the connection';
  return (e && e.message) || String(e);
}

/** Header fields in order; names compare without case. */
class Headers {
  constructor(pairs) {
    this.pairs = [];
    if (pairs instanceof Headers) pairs = pairs.pairs;
    if (pairs) {
      const list = Array.isArray(pairs) ? pairs : Object.entries(pairs);
      for (const [k, v] of list) this.set(k, v);
    }
  }
  get(name, dflt = null) {
    const low = name.toLowerCase();
    for (const [k, v] of this.pairs) if (k.toLowerCase() === low) return v;
    return dflt;
  }
  has(name) { return this.get(name) !== null; }
  set(name, value) {
    value = String(value).replace(/[\r\n]/g, ' ');
    const low = name.toLowerCase();
    this.pairs = this.pairs.filter(([k]) => k.toLowerCase() !== low).concat([[name, value]]);
  }
  update(other) {
    const list = other instanceof Headers ? other.pairs : Array.isArray(other) ? other : Object.entries(other);
    for (const [k, v] of list) this.set(k, v);
  }
  copy() { return new Headers(this.pairs); }
}

class Response {
  constructor(res, url) {
    this.res = res;
    this.status = res.statusCode;
    this.url = url;
    const pairs = [];
    for (let i = 0; i < res.rawHeaders.length; i += 2) pairs.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
    this.headers = new Headers();
    this.headers.pairs = pairs;
    const encoding = (this.headers.get('Content-Encoding') || '').toLowerCase();
    this.inflated = ['gzip', 'x-gzip', 'deflate'].includes(encoding);
    this.stream = this.inflated ? res.pipe(zlib.createUnzip({ finishFlush: zlib.constants.Z_SYNC_FLUSH })) : res;
    this.reader = new sock.Conn(fakeSocket(this.stream));
  }
  get ok() { return this.status >= 200 && this.status < 300; }
  contentLength() {
    if (this.inflated) return null;
    const n = parseInt(this.headers.get('Content-Length'), 10);
    return isNaN(n) ? null : n;
  }
  /** The next piece of the body (an empty Buffer at its end). */
  async chunk(size = 1 << 20, ms = 60000) {
    try {
      return await this.reader.readSome(size, ms);
    } catch (e) {
      this.close();
      throw new HttpError('the answer broke off: ' + cause(e), e.name === 'TimeoutError' || e instanceof Error && /timed out/.test(e.message));
    }
  }
  async read() {
    const parts = [];
    for (;;) {
      const piece = await this.chunk();
      if (!piece.length) return Buffer.concat(parts);
      parts.push(piece);
    }
  }
  async text() { return (await this.read()).toString('utf8'); }
  async json() {
    const raw = await this.read();
    try { return JSON.parse(raw.length ? raw.toString('utf8') : 'null'); } catch (e) {
      throw new HttpError('the answer is not JSON (' + e.message + ')');
    }
  }
  close() { try { this.res.destroy(); } catch (e) { /* gone */ } }
}

/** A stream looks enough like a socket for sock.Conn. */
function fakeSocket(stream) {
  stream.destroy = stream.destroy || (() => {});
  return stream;
}

class Client {
  /** `fresh`: a new connection for every request. */
  constructor({ timeout = 30000, userAgent = null, fresh = false, rejectUnauthorized = true } = {}) {
    this.timeout = timeout;
    this.userAgent = userAgent;
    this.fresh = fresh;
    this.rejectUnauthorized = rejectUnauthorized;
    this.agents = { 'http:': new http.Agent({ keepAlive: !fresh, maxSockets: 8 }),
      'https:': new https.Agent({ keepAlive: !fresh, maxSockets: 8, ca: ca(), rejectUnauthorized }) };
  }

  /** The answer's head; read its body with read, json, text, chunk. */
  async request(method, url, { headers = null, body = null, json = undefined, timeout = null, redirects = 10,
    follow = true } = {}) {
    headers = headers instanceof Headers ? headers.copy() : new Headers(headers || {});
    if (json !== undefined) {
      body = Buffer.from(JSON.stringify(json));
      if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    }
    if (this.userAgent && !headers.has('User-Agent')) headers.set('User-Agent', this.userAgent);
    if (!headers.has('Accept-Encoding')) headers.set('Accept-Encoding', 'gzip, deflate');
    timeout = timeout === null ? this.timeout : timeout;
    if (typeof body === 'string') body = Buffer.from(body);
    for (let i = 0; i <= redirects; i++) {
      let u;
      try { u = new URL(url); } catch (e) { throw new HttpError('not a web address: ' + String(url).slice(0, 80)); }
      if (!['http:', 'https:'].includes(u.protocol) || !u.hostname) {
        throw new HttpError('not a web address: ' + String(url).slice(0, 80));
      }
      const resp = await this.send(u, method, headers, body, timeout, url);
      if (follow && [301, 302, 303, 307, 308].includes(resp.status) && resp.headers.get('Location')) {
        const location = new URL(resp.headers.get('Location'), url).toString();
        await resp.read().catch(() => {});
        if (resp.status === 303 || ([301, 302].includes(resp.status) && method === 'POST')) { method = 'GET'; body = null; }
        url = location;
        continue;
      }
      return resp;
    }
    throw new HttpError('too many redirects');
  }

  send(u, method, headers, body, timeout, url, attempt = 0) {
    return new Promise((resolve, reject) => {
      const mod = u.protocol === 'https:' ? https : http;
      const hdrs = {};
      for (const [k, v] of headers.pairs) hdrs[k] = v;
      if (body !== null || ['POST', 'PUT', 'PATCH'].includes(method)) hdrs['Content-Length'] = String(body ? body.length : 0);
      const host = u.hostname.replace(/^\[|\]$/g, '');
      const req = mod.request({ method, host, port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search, headers: hdrs, agent: this.agents[u.protocol], servername: net_isIP(host) ? undefined : host,
        timeout });
      let settled = false;
      req.on('response', res => { settled = true; resolve(new Response(res, url)); });
      req.on('timeout', () => { req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })); });
      req.on('error', e => {
        if (settled) return;
        settled = true;
        if (attempt === 0 && req.reusedSocket && ['ECONNRESET', 'EPIPE'].includes(e.code)) {
          // a kept connection the server closed: once more on a new one
          this.send(u, method, headers, body, timeout, url, 1).then(resolve, reject);
          return;
        }
        reject(new HttpError(cause(e), e.code === 'ETIMEDOUT'));
      });
      req.end(body || undefined);
    });
  }

  get(url, o) { return this.request('GET', url, o); }
  head(url, o) { return this.request('HEAD', url, o); }
  post(url, o) { return this.request('POST', url, o); }
  put(url, o) { return this.request('PUT', url, o); }
  patch(url, o) { return this.request('PATCH', url, o); }
  close() { for (const a of Object.values(this.agents)) a.destroy(); }
}

function net_isIP(h) { return require('net').isIP(h) !== 0; }

/** A WebSocket's text messages (RFC 6455, client side). */
class WebSocket {
  constructor(conn) { this.conn = conn; }
  send(opcode, payload) {
    const mask = crypto.randomBytes(4), n = payload.length;
    let head;
    if (n < 126) head = Buffer.from([0x80 | opcode, 0x80 | n]);
    else if (n < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 0x80 | 126; head.writeUInt16BE(n, 2); }
    else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 0x80 | 127; head.writeBigUInt64BE(BigInt(n), 2); }
    const masked = Buffer.alloc(n);
    for (let i = 0; i < n; i++) masked[i] = payload[i] ^ mask[i % 4];
    return this.conn.write(Buffer.concat([head, mask, masked]));
  }
  sendText(text) { return this.send(1, Buffer.from(text, 'utf8')); }
  /** The next text message (pings answered); null once it closed. */
  async nextText(ms) {
    let message = [], kind = null;
    const until = Date.now() + ms;
    const left = () => Math.max(1, until - Date.now());
    try {
      for (;;) {
        const [b0, b1] = await this.conn.readExact(2, left());
        let n = b1 & 0x7f;
        if (n === 126) n = (await this.conn.readExact(2, left())).readUInt16BE(0);
        else if (n === 127) n = Number((await this.conn.readExact(8, left())).readBigUInt64BE(0));
        const mask = b1 & 0x80 ? await this.conn.readExact(4, left()) : null;
        let payload = n ? await this.conn.readExact(n, left()) : Buffer.alloc(0);
        if (mask) payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
        const opcode = b0 & 0x0f;
        if (opcode === 8) return null;
        if (opcode === 9) { await this.send(10, payload); continue; }
        if (opcode === 10) continue;
        if (opcode === 1 || opcode === 2) kind = opcode;
        message.push(payload);
        if (b0 & 0x80) {
          if (kind === 1) return Buffer.concat(message).toString('utf8');
          message = []; kind = null;
        }
      }
    } catch (e) {
      if (e.name === 'TimeoutError') throw new HttpError('the WebSocket did not answer in time', true);
      if (e.code === 'EOF') throw new HttpError('the WebSocket closed');
      throw new HttpError(cause(e));
    }
  }
  close() {
    this.send(8, Buffer.from([0x03, 0xe8])).catch(() => {});
    setTimeout(() => this.conn.close(), 50);
  }
}

async function websocket(url, timeout = 30000) {
  const u = new URL(url);
  const secure = u.protocol === 'wss:';
  const port = Number(u.port) || (secure ? 443 : 80);
  let conn;
  try {
    conn = secure ? await sock.connectTls({ host: u.hostname, port, servername: u.hostname, ca: ca() }, timeout)
      : await sock.connect(u.hostname, port, timeout);
    const key = crypto.randomBytes(16).toString('base64');
    const host = u.port ? u.hostname + ':' + port : u.hostname;
    await conn.write('GET ' + (u.pathname || '/') + u.search + ' HTTP/1.1\r\nHost: ' + host +
      '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key +
      '\r\nSec-WebSocket-Version: 13\r\n\r\n');
    const head = await conn.readUntil(Buffer.from('\r\n\r\n'), timeout, 65536);
    const status = head.toString('latin1').split('\r\n', 1)[0];
    if (!/ 101/.test(status)) { conn.close(); throw new HttpError('no WebSocket: ' + status); }
  } catch (e) {
    if (conn && !(e instanceof HttpError)) conn.close();
    if (e instanceof HttpError) throw e;
    throw new HttpError(e.code === 'EOF' ? 'the server closed the WebSocket before answering' : cause(e),
      e.name === 'TimeoutError');
  }
  return new WebSocket(conn);
}

module.exports = { HttpError, Headers, Response, Client, WebSocket, websocket, cause, ca, derToPem };
