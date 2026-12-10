'use strict';
// siboot X's WireGuard server (src/device/wireguard.js), from siboot 2.3.0
// (ashell/tests/test_wireguard.py): against boringtun, Cloudflare's WireGuard
// and what SideStore's em_proxy runs on, playing the WireGuard app with
// SideStore.conf's keys (ashell/tests/peers/wgpeer): a packet for 10.7.0.1
// comes back with the addresses swapped, a run of them arrives whole, IPv6 is
// dropped, and the tunnel comes back after siboot X or the app starts again,
// or after iOS took siboot X's socket. Build it with `cargo build --release`
// in ashell/tests/peers/wgpeer and set WGPEER to the binary; without it those
// skip. Also, without it: BLAKE2s, the keys, the loopback check
// (session.tcpEcho), the port another app holds, and what route() says with
// each app.
const h = require('./helpers');
const { describe, test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const dgram = require('dgram');
const { spawn } = require('child_process');

const crypto = require('../src/crypto');
const { blake2s, hmac } = require('../src/blake2s');
const sessionMod = require('../src/device/session');
const wireguard = require('../src/device/wireguard');
const netinfo = require('../src/pairing/netinfo');
const { sleep } = require('../src/util');

const WGPEER = process.env.WGPEER;

// The tunnel each app makes, as os.networkInterfaces gives it (netinfo.interfaces' shape):
// WireGuard with SideStore.conf (or Loopback.conf), another loopback app siboot X can't name, LocalDevVPN.
const iface = (name, inet = []) => ({ name, flags: [], inet: inet.map(addr => ({ addr, peer: null, mask: '255.255.255.0', broadcast: null })), inet6: [] });
const LO = iface('lo0', ['127.0.0.1']);
const WIFI = iface('en0', ['192.168.1.127']);
const PDP_V4 = iface('pdp_ip0', ['10.98.76.54']);
const WG_TUN = iface('utun5', ['10.7.0.10']);
const OTHER_TUN = iface('utun5', ['10.7.0.2']);
const LDV_TUN = iface('utun4', ['10.7.0.0']);

function configValue(name) {
  for (const line of wireguard.CONFIG.split('\n')) {
    const at = line.indexOf('=');
    if (at > 0 && line.slice(0, at).trim() === name) return line.slice(at + 1).trim();
  }
  throw new Error(name);
}

/** Patches for one test, put back after it. */
function patcher() {
  const saved = [];
  const patch = (owner, name, value) => { saved.push([owner, name, owner[name]]); owner[name] = value; };
  patch.restore = () => { for (const [o, n, v] of saved.reverse()) o[n] = v; saved.length = 0; };
  return patch;
}

/** A free UDP port on 127.0.0.1. */
async function freePort() {
  const s = dgram.createSocket('udp4');
  await new Promise(r => s.bind(0, '127.0.0.1', r));
  const port = s.address().port;
  await new Promise(r => s.close(r));
  return port;
}

async function blocking() {
  const s = dgram.createSocket('udp4');
  await new Promise(r => s.bind(0, '127.0.0.1', r));
  return s;
}

describe('BLAKE2s', () => {
  // RFC 7693 Appendix B and the BLAKE2 reference's keyed vectors (blake2s-kat.txt).
  test('known answers', () => {
    assert.strictEqual(blake2s(Buffer.from('abc')).toString('hex'),
      '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982');
    assert.strictEqual(blake2s(Buffer.alloc(0)).toString('hex'),
      '69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9');
    const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
    assert.strictEqual(blake2s(Buffer.alloc(0), { key }).toString('hex'),
      '48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49');
    assert.strictEqual(blake2s(Buffer.from([0]), { key }).toString('hex'),
      '40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1');
    const long = Buffer.from(Array.from({ length: 255 }, (_, i) => i));
    assert.strictEqual(blake2s(long, { key }).toString('hex'),
      '3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd');
  });

  test('HMAC-BLAKE2s is HMAC with a 64-byte block', () => {
    // HMAC by its definition, here with the plain hash.
    const key = Buffer.from('a key'), data = Buffer.from('some data');
    const k = Buffer.concat([key, Buffer.alloc(64 - key.length)]);
    const x = (b) => Buffer.from(k.map(v => v ^ b));
    const want = blake2s(Buffer.concat([x(0x5c), blake2s(Buffer.concat([x(0x36), data]))]));
    assert.deepStrictEqual(hmac(key, data), want);
  });
});

describe('Keys', () => {
  test('Loopback.conf pairs with the server', () => {
    // The WireGuard app's public key is the one siboot X expects, and siboot
    // X's public key is the one the file names.
    const [, clientPublic] = crypto.x25519Private(Buffer.from(configValue('PrivateKey'), 'base64'));
    const [, serverPublic] = crypto.x25519Private(wireguard.SERVER_PRIVATE);
    assert.deepStrictEqual(clientPublic, wireguard.CLIENT_PUBLIC);
    assert.strictEqual(serverPublic.toString('base64'), configValue('PublicKey'));
    assert.strictEqual(configValue('AllowedIPs'), '10.7.0.1/32');
    assert.strictEqual(configValue('Endpoint'), `${wireguard.HOST}:${wireguard.PORT}`);
    assert.strictEqual(netinfo.VPN_KINDS[configValue('Address').split('/')[0]], sessionMod.WIREGUARD);
  });

  test('noise constants', () => {
    // The handshake's first chaining key and hash, as boringtun has them.
    assert.strictEqual(wireguard.C0.toString('hex'), '60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36');
    assert.strictEqual(wireguard.H0.toString('hex'), '2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3');
  });

  test('write config', () => {
    const folder = h.scratch('conf');
    const file = wireguard.writeConfig(folder);
    assert.strictEqual(path.basename(file), 'Loopback.conf');
    assert.strictEqual(fs.readFileSync(file, 'utf8'), wireguard.CONFIG);
  });

  test("the site's Loopback.conf is the same", () => {
    // ashell's copy is what a-Shell's siboot X writes; Node.js Lab's writes the same.
    const ashell = path.join(__dirname, '..', '..', 'ashell', 'sibootx', 'device', 'wireguard.py');
    if (!fs.existsSync(ashell)) return;
    const py = fs.readFileSync(ashell, 'utf8');
    for (const line of wireguard.CONFIG.split('\n').filter(Boolean)) assert.ok(py.includes(line), line);
  });
});

describe('Check', () => {
  // The loopback check and what route() says with each app.
  const patch = patcher();
  let env;
  beforeEach(() => { env = process.env.SIBOOTX_DEVICE; delete process.env.SIBOOTX_DEVICE; });
  afterEach(() => { patch.restore(); if (env !== undefined) process.env.SIBOOTX_DEVICE = env; });

  test('tcpEcho', async () => {
    // A connection that comes back to siboot X's own listener from the
    // address it was sent to counts; one that goes nowhere doesn't.
    assert.strictEqual(await sessionMod.tcpEcho('127.0.0.1', 1.0), true);
    const started = Date.now();
    assert.strictEqual(await sessionMod.tcpEcho('192.0.2.1', 0.3), false);   // TEST-NET-1: nothing there
    assert.ok(Date.now() - started < 2000);
  });

  test('vpnOf', () => {
    for (const [tun, kind] of [[WG_TUN, 'WireGuard'], [OTHER_TUN, null], [LDV_TUN, 'LocalDevVPN']]) {
      const vpn = netinfo.vpnOf([LO, WIFI, tun]);
      assert.deepStrictEqual([vpn.iface, vpn.kind], [tun.name, kind]);
    }
    assert.strictEqual(netinfo.vpnOf([LO, WIFI]), null);
  });

  test('route on mobile data', async () => {
    // On mobile data alone, Mobile Data Mode is offered through LocalDevVPN
    // (or another loopback app); through WireGuard, which stops in Airplane
    // Mode, it isn't.
    const now = { ifaces: [] };
    patch(netinfo, 'interfaces', () => now.ifaces);
    patch(netinfo, 'reachable', async () => true);
    patch(sessionMod, 'vpnUp', async () => true);
    for (const [tun, said] of [[OTHER_TUN, sessionMod.MOBILE_DATA], [LDV_TUN, sessionMod.MOBILE_DATA],
      [WG_TUN, sessionMod.MOBILE_DATA_WIREGUARD]]) {
      now.ifaces = [LO, PDP_V4, tun];
      assert.strictEqual(await sessionMod.route(), said, tun.inet[0].addr);
      now.ifaces = [LO, WIFI, PDP_V4, tun];
      assert.strictEqual(await sessionMod.route(), null, tun.inet[0].addr);
    }
  });

  test('route when another app holds the port', async () => {
    // WireGuard on and siboot X's server without its port (SideStore or
    // iLoader X has it): that is said, not "Loopback isn't on".
    const blocker = await blocking();
    const r = new wireguard.Reflector({ port: blocker.address().port });
    try {
      assert.strictEqual(await r.bind(), false);
      assert.ok(r.status().error.includes('is taken'), r.status().error);
      r.stop();
      patch(wireguard, 'status', () => r.status());
      const now = { ifaces: [LO, WIFI, WG_TUN] };
      patch(netinfo, 'interfaces', () => now.ifaces);
      patch(sessionMod, 'vpnUp', async () => false);
      assert.strictEqual(await sessionMod.route(), sessionMod.WIREGUARD_TAKEN);
      now.ifaces = [LO, WIFI, OTHER_TUN];
      assert.strictEqual(await sessionMod.route(), sessionMod.NO_VPN, "another loopback app doesn't need the port");
    } finally {
      r.stop();
      blocker.close();
    }
  });

  test('the port comes free', async () => {
    // Once the other app lets the port go, siboot X's server takes it.
    const blocker = await blocking();
    const r = new wireguard.Reflector({ port: blocker.address().port, bindRetry: 100 }).start();
    try {
      const deadline = Date.now() + 3000;
      while (!r.status().error && Date.now() < deadline) await sleep(20);
      assert.strictEqual(r.status().bound, false);
      await new Promise(res => blocker.close(res));
      while (!r.status().bound && Date.now() < deadline) await sleep(20);
      assert.deepStrictEqual([r.status().bound, r.status().error], [true, null]);
    } finally {
      r.stop();
      try { blocker.close(); } catch (_) { /* closed */ }
    }
  });
});

/** wgpeer, one command a line on stdin, one answer a line on stdout. */
class Peer {
  constructor(port) {
    this.p = spawn(WGPEER, [String(port)], { stdio: ['pipe', 'pipe', 'inherit'] });
    this.buf = '';
    this.waiting = [];
    this.lines = [];
    this.p.stdout.setEncoding('utf8');
    this.p.stdout.on('data', d => {
      this.buf += d;
      let at;
      while ((at = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, at);
        this.buf = this.buf.slice(at + 1);
        const w = this.waiting.shift();
        if (w) w(line); else this.lines.push(line);
      }
    });
  }

  say(line) {
    this.p.stdin.write(line + '\n');
    if (this.lines.length) return Promise.resolve(this.lines.shift().split(/\s+/).filter(Boolean));
    return new Promise(r => this.waiting.push(l => r(l.split(/\s+/).filter(Boolean))));
  }

  async quit() {
    const ended = new Promise(r => this.p.once('exit', r));
    try { this.p.stdin.end('quit\n'); } catch (_) { /* gone */ }
    const t = setTimeout(() => this.p.kill(), 5000);
    await ended;
    clearTimeout(t);
  }
}

describe('AgainstBoringtun', { skip: !WGPEER && 'WGPEER (ashell/tests/peers/wgpeer) not built' }, () => {
  let port, server, peer;

  async function waitBound(r) {
    const deadline = Date.now() + 3000;
    while (!r.status().bound) {
      assert.ok(Date.now() < deadline, JSON.stringify(r.status()));
      await sleep(10);
    }
  }

  beforeEach(async () => {
    port = await freePort();
    server = new wireguard.Reflector({ port }).start();
    await waitBound(server);
    peer = new Peer(port);
  });

  afterEach(async () => {
    await peer.quit();
    server.stop();
  });

  test('ping', async () => {
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    assert.strictEqual(server.sessions.size, 1);
    assert.notStrictEqual(server.status().seen, null);
    assert.ok(server.reflected >= 2);
  });

  test('a run of packets arrives whole', async () => {
    assert.deepStrictEqual((await peer.say('bulk 3000 1420')).slice(0, 2), ['ok', '3000']);
    assert.deepStrictEqual((await peer.say('bulk 200 60')).slice(0, 2), ['ok', '200']);
  });

  test('IPv6 is dropped', async () => {
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    assert.deepStrictEqual(await peer.say('v6'), ['dropped']);
  });

  test('siboot X starts again', async () => {
    // siboot X quit and started again while the app kept its keys: siboot X
    // shakes hands itself, so the app doesn't wait 15 seconds.
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    server.stop();
    server = new wireguard.Reflector({ port }).start();
    await waitBound(server);
    const answer = await peer.say('ping 6000');
    assert.strictEqual(answer[0], 'ok');
    assert.ok(parseInt(answer[1], 10) < 3000, answer.join(' '));
  });

  test('the app starts again', async () => {
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    assert.deepStrictEqual(await peer.say('restart'), ['ok']);
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    assert.strictEqual(server.sessions.size, 2);
  });

  test('iOS takes the socket', async () => {
    // Back from the background, the socket fails: siboot X makes it again and
    // keeps its keys.
    assert.strictEqual((await peer.say('ping 3000'))[0], 'ok');
    const s = server.sock;
    s.close();
    s.emit('error', Object.assign(new Error('the socket was taken'), { code: 'EBADF' }));
    const answer = await peer.say('ping 6000');
    assert.strictEqual(answer[0], 'ok');
    assert.strictEqual(server.sessions.size, 1, 'the same keys');
  });
});
