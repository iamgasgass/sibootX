'use strict';
// A whole pairing: the announcement through the ways to a stand-in for
// mDNSResponder on 127.0.0.1:5353, the a-Shell build's stand-in device
// (Python, test/peers/pair_device.py) tapping it, the code, M1-M6, a wrong
// code first, the record saved, the goodbyes; and the flow's events.
const test = require('node:test');
const assert = require('assert');
const dgram = require('dgram');
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-'));
const mdns = require('../src/pairing/mdns');
const flow = require('../src/pairing/flow');
const identity = require('../src/pairing/identity');
const announcer = require('../src/pairing/announcer');
const { Event } = require('../src/util');

const PY = process.env.SIBOOTX_PYTHON || 'python3';
const canPy = spawnSync(PY, ['-c', 'import cryptography']).status === 0;
const LOOP = { wifi: { iface: 'lo', addr: '127.0.0.1', mask: '255.0.0.0', broadcast: '127.255.255.255', ifindex: 1 },
  vpn: null, v6: null, inets: [], inet6s: [] };

/** Gets what is sent to 127.0.0.1:<mdns port>, as mDNSResponder does. */
async function responder() {
  const s = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const heard = [];
  s.on('message', m => heard.push(m));
  await new Promise((resolve, reject) => {
    s.once('error', reject);
    s.bind({ port: mdns.PORT }, resolve);
  }).catch(async () => {
    // Port 5353 is taken (a Mac's mDNSResponder): the announcements go to another port.
    const probe = dgram.createSocket('udp4');
    await new Promise(r => probe.bind({ port: 0, address: '127.0.0.1' }, r));
    mdns.PORT = probe.address().port;
    probe.close();
    await new Promise(r => s.bind({ port: mdns.PORT }, r));
  });
  const records = () => heard.flatMap(p => mdns.parse(p)[2]);
  return {
    heard, close: () => s.close(),
    srvPort: () => {
      const srv = records().filter(r => r[2] === mdns.SRV && r[4] > 0).pop();
      return srv ? srv[5].readUInt16BE(4) : null;
    },
    goodbyes: () => records().filter(r => r[2] === mdns.PTR && r[4] === 0).length,
  };
}

function device(port) {
  const p = spawn(PY, [path.join(__dirname, 'peers', 'pair_device.py'), '127.0.0.1', String(port)]);
  let buf = '';
  const lines = [], waiters = [];
  p.stdout.on('data', d => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); waiters.splice(0).forEach(f => f()); }
  });
  p.stderr.on('data', d => process.stderr.write(d));
  const line = n => new Promise(resolve => { const c = () => (lines.length > n ? resolve(lines[n]) : waiters.push(c)); c(); });
  return { line, code: c => p.stdin.write(c + '\n') };
}

async function until(cond, what, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (cond()) return; await new Promise(r => setTimeout(r, 25)); }
  throw new Error('timed out: ' + what);
}

test('codes are six digits', () => {
  for (let i = 0; i < 200; i++) assert.match(announcer.newCode(), /^\d{6}$/);
});

test('a whole pairing: announced, a wrong code, then paired; the record saved; goodbyes', { skip: !canPy && 'needs Python with cryptography', timeout: 60000 }, async () => {
  const r = await responder();
  const events = [];
  let code = null;
  try {
    const paired = flow.run((kind, value) => {
      events.push([kind, value]);
      if (kind === 'code') code = value[0];
    }, new Event(), { netInfo: LOOP, ways: ['uni-wifi', 'bc-subnet'] });
    paired.catch(() => {});
    await until(() => r.srvPort(), 'an announcement with the port');
    const port = r.srvPort();

    // First try: a wrong code.
    let d = device(port);
    assert.strictEqual(await d.line(0), 'M1');
    await until(() => code, 'the code');
    d.code(code === '000000' ? '111111' : '000000');
    const bad = JSON.parse(await d.line(1));
    assert.deepStrictEqual(bad.error, { hex: '02' });
    await until(() => events.some(e => e[0] === 'wrong'), 'the wrong event');

    // Second try: a new code, and the right one.
    const firstCode = code;
    code = null;
    d = device(port);
    assert.strictEqual(await d.line(0), 'M1');
    await until(() => code, 'the second code');
    assert.ok(events.filter(e => e[0] === 'code').length === 2);
    d.code(code);
    const good = JSON.parse(await d.line(1));
    assert.ok(!good.exception, good.exception);
    assert.strictEqual(good.handshake.peerDeviceInfo.name, 'siboot X');
    const record = await paired;
    assert.strictEqual(record.peer.name, 'Test device');
    assert.strictEqual(record.peer.udid, '00008140-TEST');
    assert.strictEqual(good.identifier, record.host.identifier);
    assert.strictEqual(good.public_key.hex, record.host.publicKey().toString('hex'));
    const saved = flow.loadRecord();
    assert.strictEqual(saved.peer.udid, '00008140-TEST');
    assert.strictEqual(saved.host.identifier, record.host.identifier);
    assert.deepStrictEqual(events.find(e => e[0] === 'wrong'), ['wrong', 2]);
    assert.deepStrictEqual(events[events.length - 1], ['paired', 'Test device']);
    assert.ok(firstCode);
    await until(() => r.goodbyes() >= 2, 'the goodbyes');
    assert.ok(!fs.existsSync(path.join(process.env.SIBOOTX_HOME, 'live.json')));
  } finally {
    r.close();
  }
});

test('cancel ends the run and withdraws; an earlier run left announced is swept', { timeout: 30000 }, async () => {
  const r = await responder();
  try {
    const cancelled = new Event();
    const run = flow.run(() => {}, cancelled, { netInfo: LOOP, ways: ['uni-wifi'] });
    await until(() => r.srvPort(), 'an announcement');
    // What a killed run would leave behind.
    const live = path.join(process.env.SIBOOTX_HOME, 'live.json');
    assert.ok(fs.existsSync(live));
    const left = fs.readFileSync(live);
    cancelled.set();
    await assert.rejects(run, e => e instanceof flow.Failed && e.message === flow.CANCELLED);
    assert.ok(!fs.existsSync(live));
    fs.writeFileSync(live, left);
    const before = r.goodbyes();
    const a = new announcer.Announcer(process.env.SIBOOTX_HOME, { netInfo: LOOP, wayIds: ['uni-wifi'] });
    await a.sweep();
    await until(() => r.goodbyes() > before, 'goodbyes for what was left');
    assert.ok(!fs.existsSync(live));
  } finally {
    r.close();
  }
});

test('no Wi-Fi fails at once with the Wi-Fi message', async () => {
  await assert.rejects(flow.run(() => {}, null, { netInfo: { wifi: null, inet6s: [] } }),
    e => e instanceof flow.Failed && /needs Wi-Fi/.test(e.message));
  assert.ok(identity.PairingRecord);
});
