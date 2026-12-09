'use strict';
// What the app-level tests share (as ashell/tests/helpers.py): a scratch
// home, a thin arm64 Mach-O, an IPA built from files, a local web server.
const fs = require('fs');
const os = require('os');
const path = require('path');
const httpMod = require('http');

if (process.env.SIBOOTX_DOOR === undefined) process.env.SIBOOTX_DOOR = '0';   // no port 80 from the tests
if (!process.env.SIBOOTX_HOME) process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-home-'));

const cs = require('../src/sign/codesign');
const plist = require('../src/plist');
const { ZipWriter } = require('../src/sign/zip');

const scratch = (name = 't') => fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-' + name + '-'));

/** A thin arm64 executable: __TEXT (one section at 0x1000, a pattern) and an empty __LINKEDIT, unsigned. */
function macho(text) {
  const d = Buffer.alloc(text + 0x4000);
  [0xFEEDFACF, 0x0100000C, 0, cs.MH_EXECUTE, 2, 152 + 72, 0, 0].forEach((v, i) => d.writeUInt32LE(v >>> 0, i * 4));
  const segment = (at, size, name, fileoff, filesize, nsects) => {
    d.writeUInt32LE(cs.LC_SEGMENT_64, at); d.writeUInt32LE(size, at + 4);
    d.write(name, at + 8, 'latin1');
    [0x100000000 + fileoff, filesize, fileoff, filesize].forEach((v, i) => d.writeBigUInt64LE(BigInt(v), at + 24 + i * 8));
    d.writeUInt32LE(nsects, at + 64);
  };
  segment(32, 152, '__TEXT', 0, text, 1);
  d.write('__text', 104, 'latin1');
  d.write('__TEXT', 120, 'latin1');
  d.writeUInt32LE(0x1000, 104 + 48);
  segment(184, 72, '__LINKEDIT', text, 0x4000, 0);
  for (let i = 0x1000; i < text; i++) d[i] = Math.floor((i - 0x1000) * 13 / 7) & 0xff;
  return d;
}

function info(id, exe, extra = {}) {
  return plist.dumps({ CFBundleIdentifier: id, CFBundleExecutable: exe, CFBundleName: exe, CFBundleShortVersionString: '1.0', ...extra }, { binary: false });
}

/** files: [[name, bytes, mode]]. */
async function makeIpa(p, files) {
  const z = new ZipWriter(p);
  for (const [name, data, mode] of files) await z.add(name, Buffer.from(data), mode);
  z.finish();
  return p;
}

async function ipaBytes(id = 'com.example.app', extra = []) {
  const p = path.join(scratch('ipa'), 'a.ipa');
  await makeIpa(p, [['Payload/A.app/Info.plist', info(id, 'A'), 0o644], ['Payload/A.app/A', macho(0x8000), 0o755], ...extra]);
  return fs.readFileSync(p);
}

/** A local web server answering from `routes` {path: [status, headers, body]}; `hits` the paths asked. */
async function server(routes) {
  const hits = [];
  const s = httpMod.createServer((req, res) => {
    hits.push(req.url);
    const [status, headers, body] = routes[req.url] || [404, {}, Buffer.alloc(0)];
    res.writeHead(status, { ...headers, 'Content-Length': Buffer.byteLength(body) });
    res.end(req.method === 'HEAD' ? undefined : body);
  });
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  return { url: 'http://127.0.0.1:' + s.address().port, hits, routes, close: () => new Promise(r => { s.closeAllConnections && s.closeAllConnections(); s.close(r); }) };
}

module.exports = { scratch, macho, info, makeIpa, ipaBytes, server };

/** A self-signed identity from openssl ("Apple Development: Test", team TEAMID1234): {leaf, key}; null without openssl. */
function selfSigned() {
  const { spawnSync } = require('child_process');
  const nodeCrypto = require('crypto');
  const d = scratch('id');
  const key = path.join(d, 'k.pem'), cert = path.join(d, 'c.der');
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Apple Development: Test/OU=TEAMID1234',
    '-days', '1', '-outform', 'DER', '-keyout', key, '-out', cert]);
  if (r.status !== 0) return null;
  return { leaf: fs.readFileSync(cert), key: nodeCrypto.createPrivateKey(fs.readFileSync(key)) };
}

/** A pairing record of a test iPhone. */
function record() {
  const id = require('../src/pairing/identity');
  return new id.PairingRecord(id.HostIdentity.generate(), new id.Peer('00008140-TEST', '11111111-2222-3333-4444-555555555555',
    'Test iPhone', 'iPhone17,1', Buffer.alloc(16), Buffer.alloc(32)));
}

/** Every entry of a zip: {name: bytes}. */
function unzip(p) {
  const { ZipReader } = require('../src/sign/zip');
  const z = new ZipReader(p);
  try { const out = {}; for (const n of z.namelist()) out[n] = z.read(n); return out; } finally { z.close(); }
}

Object.assign(module.exports, { selfSigned, record, unzip });
