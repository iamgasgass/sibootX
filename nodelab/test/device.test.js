'use strict';
// The device layer against the a-Shell build's stand-in iPhone (Python,
// test/peers/mock_device.py) and OpenSSL's s_server for TLS-PSK.
const test = require('node:test');
const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const net = require('net');
const path = require('path');
const os = require('os');
const fs = require('fs');

process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-'));
const PY = process.env.SIBOOTX_PYTHON || 'python3';
const crypto = require('../src/crypto');
const identity = require('../src/pairing/identity');
const session = require('../src/device/session');
const rppairing = require('../src/device/rppairing');
const tlsPsk = require('../src/device/tls_psk');
const tcp = require('../src/device/tcp');
const sock = require('../src/sock');

function pyHas(mod) { return spawnSync(PY, ['-c', 'import ' + mod]).status === 0; }

function startMock(knownPublic) {
  const p = spawn(PY, [path.join(__dirname, 'peers', 'mock_device.py'), knownPublic.toString('hex')]);
  const lines = [];
  let buf = '';
  const waiters = [];
  p.stdout.on('data', d => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); waiters.splice(0).forEach(f => f()); }
  });
  p.stderr.on('data', d => process.stderr.write(d));
  const line = n => new Promise(resolve => {
    const check = () => (lines.length > n ? resolve(lines[n]) : waiters.push(check));
    check();
  });
  return { p, line };
}

function record() {
  return new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer('00008140-MOCK',
    '11111111-2222-3333-4444-555555555555', 'Mock device', 'iPhone17,1', Buffer.alloc(16), crypto.ed25519Public(crypto.randomBytes(32))));
}

const canPy = pyHas('cryptography') && spawnSync(PY, ['-c', 'import ssl,sys; sys.exit(0 if hasattr(ssl.SSLContext,"set_psk_server_callback") else 1)']).status === 0;

test('pair-verify, TLS-PSK, CDTunnel and the first packet (Python stand-in iPhone)', { skip: !canPy && 'needs Python 3.13 with cryptography' }, async () => {
  const r = record();
  const m = startMock(r.host.publicKey());
  const port = parseInt(await m.line(0), 10);
  process.env.SIBOOTX_DEVICE = '127.0.0.1:' + port;
  try {
    const t = await session.Tunnel.open(r, await session.endpoint());
    assert.strictEqual(t.rsdPort, 58783);
    t.stack.connect(58783, 3).catch(() => {});
    const result = JSON.parse(await m.line(1));
    t.close();
    assert.strictEqual(result.error, null);
    assert.ok(result.verified);
    const p = Buffer.from(result.first, 'hex');
    assert.strictEqual(p[0] >> 4, 6);
    assert.strictEqual(p[6], 6);
    assert.strictEqual(p.readUInt16BE(42), 58783);
    assert.strictEqual(p[53] & 0x12, 0x02);
  } finally { delete process.env.SIBOOTX_DEVICE; m.p.kill(); }
});

test('a host the device does not know is NotPaired', { skip: !canPy && 'needs Python 3.13 with cryptography' }, async () => {
  const r = record();
  const m = startMock(crypto.ed25519Public(crypto.randomBytes(32)));
  const port = parseInt(await m.line(0), 10);
  process.env.SIBOOTX_DEVICE = '127.0.0.1:' + port;
  try {
    await assert.rejects(session.Tunnel.open(r, await session.endpoint()), session.NotPaired);
    const result = JSON.parse(await m.line(1));
    assert.strictEqual(result.verified, false);
    assert.strictEqual(result.error, null);
  } finally { delete process.env.SIBOOTX_DEVICE; m.p.kill(); }
});

const haveOpenssl = spawnSync('openssl', ['version']).status === 0;
for (const cipher of ['PSK-AES256-CBC-SHA384', 'PSK-AES128-CBC-SHA']) {
  test('TLS-PSK against openssl s_server: ' + cipher, { skip: !haveOpenssl && 'no openssl' }, async () => {
    const psk = crypto.randomBytes(32);
    const port = await new Promise(r => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
    const server = spawn('openssl', ['s_server', '-accept', '127.0.0.1:' + port, '-nocert', '-psk', psk.toString('hex'),
      '-cipher', cipher, '-tls1_2', '-quiet', '-naccept', '1']);
    try {
      let conn;
      for (let i = 0; i < 50 && !conn; i++) {
        try { conn = await sock.connect('127.0.0.1', port, 2000); } catch (e) { await new Promise(r => setTimeout(r, 100)); }
      }
      const [reader, writer] = await tlsPsk.connect(conn, psk);
      let got = Buffer.alloc(0);
      server.stdout.on('data', d => { got = Buffer.concat([got, d]); });
      await writer.write(Buffer.concat([Buffer.alloc(40000, 'x'), Buffer.from('\n')]));
      for (let i = 0; i < 100 && got.length < 40001; i++) await new Promise(r => setTimeout(r, 50));
      assert.strictEqual(got.length, 40001);
      server.stdin.write('hello back\n');
      assert.strictEqual((await reader.read(5000)).toString(), 'hello back\n');
      conn.close();
    } finally { server.kill(); }
  });
}

test('knock wants the device answer; sweep finds the service among closed ports', async () => {
  const DEVICE_REPLY = { message: { plain: { _0: { response: { _1: { handshake: { _0: { peerDeviceInfo: { name: 'Mock' } } } } } } } },
    originatedBy: 'device', sequenceNumber: 0 };
  const serve = reply => new Promise(resolve => {
    const s = net.createServer(c => {
      c.on('error', () => {});
      let buf = Buffer.alloc(0);
      c.on('data', d => {
        buf = Buffer.concat([buf, d]);
        if (buf.length >= 11 && buf.length >= 11 + buf.readUInt16BE(9)) c.end(reply ? rppairing.frame(reply) : buf);
      });
    }).listen(0, '127.0.0.1', () => resolve(s));
  });
  const device = await serve(DEVICE_REPLY), echo = await serve(null);
  const LOOP = '127.0.0.1';
  assert.strictEqual(await session.knock(LOOP, device.address().port, 3), session.ANSWERED);
  assert.strictEqual(await session.knock(LOOP, echo.address().port, 3), session.CLOSED);
  const closed = [];
  for (let i = 0; i < 40; i++) {
    closed.push(await new Promise(r => { const s = net.createServer().listen(0, LOOP, () => { const p = s.address().port; s.close(() => r(p)); }); }));
  }
  assert.strictEqual(await session.knock(LOOP, closed[0], 3), session.CLOSED);
  // The sweep dials session.LOOPBACK: point it at 127.0.0.1 for the test.
  const realConnect = net.connect;
  net.connect = (o, ...rest) => realConnect(Object.assign({}, o, { host: '127.0.0.1' }), ...rest);
  const realKnock = sock.connect;
  sock.connect = (h, p, ms, o) => realKnock('127.0.0.1', p, ms, o);
  try {
    const ports = closed.slice(0, 20).concat([echo.address().port], closed.slice(20), [device.address().port]);
    assert.strictEqual(await session.sweep(ports, () => {}, 64, 250, 1.0), device.address().port);
    const shown = [];
    assert.strictEqual(await session.sweep(closed, p => shown.push(p), 8, 100, 1.0), null);
    assert.ok(shown.length && shown[shown.length - 1] === 99);
    assert.deepStrictEqual(shown, shown.slice().sort((a, b) => a - b));
  } finally { net.connect = realConnect; sock.connect = realKnock; device.close(); echo.close(); }
});
