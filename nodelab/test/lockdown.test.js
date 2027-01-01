'use strict';
// Pairing files imported from a computer (below iOS 27, siboot 2.4.0): what a
// file holds, the pairing siboot X connects with and the order of its routes,
// the lockdown route against a stand-in lockdownd (TLS with the record's host
// certificate, the heartbeat, CoreDeviceProxy's CDTunnel), what apps are
// given, the personalized disk image's TSS request, and how an imported file
// meets siboot X's other iPhones. The a-Shell build's tests/test_import.py.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const { execFileSync, spawn, spawnSync } = require('child_process');

require('./helpers');   // a scratch SIBOOTX_HOME
const state = require('../src/state');
const devices = require('../src/devices');
const plist = require('../src/plist');
const sock = require('../src/sock');
const tlv8 = require('../src/pairing/tlv8');
const host = require('../src/host');
const appMod = require('../src/app');
const web = require('../src/web');
const flow = require('../src/pairing/flow');
const identity = require('../src/pairing/identity');
const imported = require('../src/pairing/imported');
const direct = require('../src/device/direct');
const directRemote = require('../src/device/direct_remote');
const lockdown = require('../src/device/lockdown');
const remoteRecord = require('../src/device/remote_record');
const rppairing = require('../src/device/rppairing');
const session = require('../src/device/session');
const jit = require('../src/device/jit');
const handoff = require('../src/handoff');
const catalog = require('../src/catalog');
const services = require('../src/device/services');

const UDID = '00008101-000A1B2C3D4E5F60';
const OTHER = '00008110-000A1B2C3D4E5F60';
const RSD_PORT = 58783;
const HAVE_OPENSSL = (() => { try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; } catch (e) { return false; } })();

/** A pair record's certificates as libimobiledevice makes them: a root, and
 *  the host's and the device's certificates it signed (`digest`: the host
 *  certificate's, sha1 as older tools signed it). */
function keys(digest = 'sha256') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-keys-'));
  const f = n => path.join(d, n);
  const ssl = (...a) => execFileSync('openssl', a, { stdio: ['ignore', 'pipe', 'pipe'] });
  ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f('root.key'), '-out', f('root.pem'), '-days', '3650',
    '-subj', '/CN=Root', '-sha256');
  for (const [n, dg] of [['host', digest], ['device', 'sha256']]) {
    ssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', f(n + '.key'), '-out', f(n + '.csr'), '-subj', '/CN=' + n);
    ssl('x509', '-req', '-' + dg, '-in', f(n + '.csr'), '-CA', f('root.pem'), '-CAkey', f('root.key'), '-set_serial',
      String(n === 'host' ? 2 : 3), '-days', '3650', '-out', f(n + '.pem'));
  }
  const read = n => fs.readFileSync(f(n));
  const k = { root: read('root.pem'), rootKey: read('root.key'), host: read('host.pem'), hostKey: read('host.key'),
    device: read('device.pem'), deviceKey: read('device.key'),
    hostId: require('crypto').randomUUID().toUpperCase(), buid: require('crypto').randomUUID().toUpperCase() };
  fs.rmSync(d, { recursive: true, force: true });
  k.record = (udid = UDID) => {
    const r = { HostCertificate: k.host, HostPrivateKey: k.hostKey, RootCertificate: k.root, RootPrivateKey: k.rootKey,
      DeviceCertificate: k.device, HostID: k.hostId, SystemBUID: k.buid, WiFiMACAddress: 'a4:c3:61:00:00:01',
      EscrowBag: Buffer.alloc(32) };
    if (udid) r.UDID = udid;
    return r;
  };
  return k;
}
const KEYS = HAVE_OPENSSL ? keys() : null;
const needsOpenssl = { skip: HAVE_OPENSSL ? false : 'no openssl to make the certificates' };

const asFile = d => plist.dumps(d);
const b64 = d => Buffer.from(d).toString('base64');
const remoteKeys = () => identity.HostIdentity.generate().baseDict();

function withIos(v, f) {
  const was = process.env.SIBOOTX_IOS;
  if (v === null) delete process.env.SIBOOTX_IOS; else process.env.SIBOOTX_IOS = v;
  try { return f(); } finally { if (was === undefined) delete process.env.SIBOOTX_IOS; else process.env.SIBOOTX_IOS = was; }
}
async function withIosAsync(v, f) {
  const was = process.env.SIBOOTX_IOS;
  if (v === null) delete process.env.SIBOOTX_IOS; else process.env.SIBOOTX_IOS = v;
  try { return await f(); } finally { if (was === undefined) delete process.env.SIBOOTX_IOS; else process.env.SIBOOTX_IOS = was; }
}

function clean() {
  flow.forget();
  devices.forget(OTHER);
  for (const name of [devices.TARGET, devices.REGISTRY]) { try { fs.unlinkSync(state.path(name)); } catch (e) { /* none */ } }
}

// --- iOS --------------------------------------------------------------------------

test('Darwin to iOS, and what follows from it', () => {
  withIos('26.3', () => assert.deepStrictEqual(host.iosVersion(), [26, 3]));
  withIos('18', () => assert.deepStrictEqual(host.iosVersion(), [18, 0]));
  withIos('x.y', () => assert.strictEqual(host.iosVersion(), null));
  // Off iOS (these tests' computer) iOS isn't told: pairing itself stays, lockdown isn't counted on.
  withIos(null, () => {
    if (process.platform !== 'ios') {
      assert.strictEqual(host.iosVersion(), null);
      assert.strictEqual(flow.canSelfPair(), true);
      assert.strictEqual(flow.lockdownWorks(), false);
    }
  });
  const darwin = r => { const os_ = require('os'); const was = os_.release; os_.release = () => r;
    const p = Object.getOwnPropertyDescriptor(process, 'platform'); Object.defineProperty(process, 'platform', { value: 'ios' });
    try { return withIos(null, () => host.iosVersion()); } finally { os_.release = was; Object.defineProperty(process, 'platform', p); } };
  assert.deepStrictEqual(darwin('23.6.0'), [17, 6]);
  assert.deepStrictEqual(darwin('24.5.0'), [18, 5]);
  assert.deepStrictEqual(darwin('25.4.0'), [26, 4]);
  assert.deepStrictEqual(darwin('26.0.0'), [27, 0]);
  for (const [v, self, ld] of [['18.5', false, true], ['26.3', false, true], ['26.4', false, false], ['27.0', true, false]]) {
    withIos(v, () => assert.deepStrictEqual([flow.canSelfPair(), flow.lockdownWorks()], [self, ld], v));
  }
});

// --- files ------------------------------------------------------------------------

test('what a file holds', needsOpenssl, () => {
  const remote = remoteKeys();
  assert.deepStrictEqual([imported.kindOf(asFile(remote)).remote, imported.kindOf(asFile(remote)).lockdown], [true, false]);
  const k = imported.kindOf(asFile(KEYS.record()));
  assert.deepStrictEqual([k.remote, k.lockdown, k.udid, k.records()], [false, true, UDID, 'lockdown']);
  const both = imported.kindOf(asFile(Object.assign(KEYS.record(null), remote)));
  assert.deepStrictEqual([both.remote, both.lockdown, both.udid, both.records()], [true, true, '', 'RemotePairing and lockdown']);
  // A binary plist too; a lockdown record without its session identifiers isn't one.
  assert.ok(imported.kindOf(plist.dumps(KEYS.record(), { binary: true })).lockdown);
  const noBuid = KEYS.record(); delete noBuid.SystemBUID;
  assert.strictEqual(imported.kindOf(asFile(noBuid)).usable, false);
  // Keys that don't agree, a huge file, not a plist.
  assert.strictEqual(imported.kindOf(asFile(Object.assign({}, remote, { public_key: Buffer.alloc(32, 1) }))).remote, false);
  assert.strictEqual(imported.kindOf(Buffer.alloc(imported.MOST + 1)).usable, false);
  assert.strictEqual(imported.kindOf(Buffer.from('hello')).usable, false);
  assert.throws(() => imported.save(Buffer.from('nope'), 'x.plist'), /x.plist isn't a pairing file/);
});

test('an import replaces the pairing, and pairing itself replaces the import', needsOpenssl, () => {
  clean();
  const own = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(UDID, 'ID', 'Mine', 'iPhone13,2'));
  state.writePrivate(flow.recordPath(''), own.toXml());
  const k = flow.importFile(asFile(KEYS.record()), 'jb.mobiledevicepairing');
  assert.ok(k.lockdown);
  assert.ok(!fs.existsSync(flow.recordPath('')), "siboot X's own pairing goes");
  const r = flow.loadRecord();
  assert.deepStrictEqual([r.host, r.imported, r.lockdown.HostID, r.peer.udid], [null, 'jb.mobiledevicepairing', KEYS.hostId, UDID]);
  assert.strictEqual(fs.statSync(imported.path()).mode & 0o777, 0o600);
  // A file siboot X kept keeps what it knew of its iPhone.
  flow.importFile(own.toXml(), 'rp_pairing_file.plist');
  assert.strictEqual(flow.loadRecord().peer.name, 'Mine');
  flow.forget();
  assert.strictEqual(flow.loadRecord(), null);
  assert.strictEqual(imported.name(), null);
});

test('routes', needsOpenssl, () => {
  const lockdownOnly = new identity.PairingRecord(null, new identity.Peer(), { lockdown: KEYS.record() });
  const remoteOnly = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer());
  const both = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(), { lockdown: KEYS.record() });
  withIos('18.5', () => {
    assert.deepStrictEqual(flow.routes(both), [flow.LOCKDOWN, flow.REMOTE]);
    assert.deepStrictEqual(flow.routes(lockdownOnly), [flow.LOCKDOWN]);
  });
  withIos('26.4', () => {
    assert.deepStrictEqual(flow.routes(both), [flow.REMOTE, flow.LOCKDOWN]);
    assert.deepStrictEqual(flow.routes(lockdownOnly), [flow.LOCKDOWN], 'tried, and it says what to do');
    assert.deepStrictEqual(flow.routes(remoteOnly), [flow.REMOTE]);
  });
});

test('what apps are given', needsOpenssl, () => {
  const remote = remoteKeys();
  const data = asFile(Object.assign(KEYS.record(null), remote));
  const both = new identity.PairingRecord(identity.HostIdentity.fromDict(remote), new identity.Peer(),
    { lockdown: KEYS.record(null), imported: 'both.plist', raw: data });
  const given = plist.loads(both.handedOver(UDID));
  assert.deepStrictEqual([given.UDID, given.HostID, given.identifier], [UDID, KEYS.hostId, remote.identifier]);
  assert.ok(both.handedOver('').equals(data), 'without a UDID, as it came');
  const [ld, rp] = both.split(UDID).map(x => plist.loads(x));
  assert.deepStrictEqual(Object.keys(rp).sort(), ['alt_irk', 'identifier', 'private_key', 'public_key']);
  assert.ok(!('private_key' in ld));
  assert.strictEqual(ld.UDID, UDID);
  // siboot X's own: the RemotePairing keys alone, and no lockdown file.
  const own = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(UDID));
  assert.deepStrictEqual(own.split(UDID)[0], null);
  assert.ok(own.handedOver(UDID).equals(own.remoteOnlyXml()));
});

// --- the lockdown route, against a stand-in lockdownd ----------------------------

/** lockdown's frames (u32 BE length, XML plist) read from a socket, plain or TLS. */
class Frames {
  constructor(sock) {
    this.sock = sock; this.buf = Buffer.alloc(0); this.waiters = []; this.closed = false;
    sock.on('data', d => { this.buf = Buffer.concat([this.buf, d]); this.wake(); });
    sock.on('close', () => { this.closed = true; this.wake(); });
    sock.on('error', () => { this.closed = true; this.wake(); });
  }
  wake() { for (const w of this.waiters.splice(0)) w(); }
  async exact(n) {
    while (this.buf.length < n) {
      if (this.closed) throw new Error('closed');
      await new Promise(r => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n);
    return out;
  }
  async recv() { return plist.loads(await this.exact((await this.exact(4)).readUInt32BE(0))); }
  send(d) { const body = plist.dumps(d); const n = Buffer.alloc(4); n.writeUInt32BE(body.length); this.sock.write(Buffer.concat([n, body])); }
}

/** lockdownd as far as CoreDeviceProxy's first packet: QueryType,
 *  StartSession (TLS, the host certificate checked against the record's
 *  root), StartService for the heartbeat (Marcos, Polos counted) and
 *  CoreDeviceProxy (the CDTunnel handshake), each service on a port of its
 *  own in TLS. `hangUp`: closed at the first request, as iOS 26.4 does
 *  through the loopback. */
class MockLockdownd {
  constructor(k, { hangUp = false } = {}) {
    this.k = k; this.hangUp = hangUp;
    this.clientCerts = []; this.started = []; this.polos = 0; this.packets = []; this.errors = []; this.sockets = new Set();
    this.server = net.createServer(c => this.track(c) && this.session(c).catch(e => this.fail(e)));
  }
  listen() { return new Promise(r => this.server.listen(0, '127.0.0.1', () => { this.port = this.server.address().port; r(this); })); }
  track(s) { this.sockets.add(s); s.on('close', () => this.sockets.delete(s)); s.on('error', () => {}); return true; }
  fail(e) { if (!/closed|ECONNRESET|socket hang up|EPIPE/.test(String(e && e.message))) this.errors.push(e); }
  secure(raw) {
    return new Promise((resolve, reject) => {
      const t = new tls.TLSSocket(raw, { isServer: true, cert: this.k.device, key: this.k.deviceKey, ca: [this.k.root],
        requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.2' });
      this.track(t);
      t.once('secure', () => resolve(t));
      t.once('error', reject);
    });
  }
  async session(conn) {
    let frames = new Frames(conn);
    const q = await frames.recv();
    if (this.hangUp) { conn.destroy(); return; }
    assert.strictEqual(q.Request, 'QueryType');
    frames.send({ Request: 'QueryType', Result: 'Success', Type: 'com.apple.mobile.lockdown' });
    const s = await frames.recv();
    assert.strictEqual(s.Request, 'StartSession');
    if (s.HostID !== this.k.hostId || s.SystemBUID !== this.k.buid) {
      frames.send({ Request: 'StartSession', Error: 'InvalidHostID' });
      conn.end();
      return;
    }
    frames.send({ Request: 'StartSession', SessionID: 'S', EnableSessionSSL: true });
    conn.removeAllListeners('data');
    const t = await this.secure(conn);
    this.clientCerts.push(t.getPeerCertificate().raw);
    frames = new Frames(t);
    for (;;) {
      const r = await frames.recv();
      assert.strictEqual(r.Request, 'StartService');
      this.started.push(r.Service);
      const serve = { [lockdown.HEARTBEAT]: c => this.heartbeat(c), [lockdown.CORE_DEVICE_PROXY]: c => this.proxy(c) }[r.Service];
      const listener = net.createServer(async c => {
        listener.close();
        this.track(c);
        try { await serve(await this.secure(c)); } catch (e) { this.fail(e); }
      });
      await new Promise(res => listener.listen(0, '127.0.0.1', res));
      frames.send({ Request: 'StartService', Service: r.Service, Port: listener.address().port, EnableServiceSSL: true });
    }
  }
  async heartbeat(t) {
    const frames = new Frames(t);
    for (;;) {
      frames.send({ Command: 'Marco', Interval: 10 });
      if ((await frames.recv()).Command === 'Polo') this.polos += 1;
      await new Promise(r => setTimeout(r, 200));
    }
  }
  async proxy(t) {
    const frames = new Frames(t);
    const head = await frames.exact(10);
    assert.strictEqual(head.toString('latin1', 0, 8), 'CDTunnel');
    assert.strictEqual(JSON.parse((await frames.exact(head.readUInt16BE(8))).toString()).type, 'clientHandshakeRequest');
    const reply = Buffer.from(JSON.stringify({ clientParameters: { address: 'fd00::2', mtu: 1280 }, serverAddress: 'fd00::1',
      serverRSDPort: RSD_PORT, type: 'serverHandshakeResponse' }));
    const n = Buffer.alloc(2); n.writeUInt16BE(reply.length);
    t.write(Buffer.concat([Buffer.from('CDTunnel'), n, reply]));
    const ip = await frames.exact(40);
    this.packets.push(Buffer.concat([ip, await frames.exact(ip.readUInt16BE(4))]));
  }
  stop() { this.server.close(); for (const s of this.sockets) s.destroy(); }
}

const lockdownRecord = (k = KEYS) => new identity.PairingRecord(null, new identity.Peer(UDID), { lockdown: k.record(), imported: 'p.plist' });

async function firstPacket(t, d, n = 1) {
  t.stack.connect(RSD_PORT).catch(() => {});
  for (let i = 0; i < 100 && d.packets.length < n && !d.errors.length; i++) await new Promise(r => setTimeout(r, 50));
  return d.packets[n - 1] || null;
}

test('the tunnel through lockdownd', needsOpenssl, async () => {
  const d = await new MockLockdownd(KEYS).listen();
  const t = await session.Tunnel.open(lockdownRecord(), new session.LockdownAt('127.0.0.1', d.port));
  try {
    assert.deepStrictEqual([t.route, t.rsdPort], ['lockdown', RSD_PORT]);
    const p = await firstPacket(t, d);
    assert.deepStrictEqual(d.errors, []);
    assert.ok(p, 'a packet came through CoreDeviceProxy');
    assert.strictEqual(p.readUInt16BE(42), RSD_PORT, 'the SYN goes to RSD');
    assert.ok(d.clientCerts[0].equals(new (require('crypto').X509Certificate)(KEYS.host).raw), "the record's host certificate");
    assert.deepStrictEqual(d.started, [lockdown.HEARTBEAT, lockdown.CORE_DEVICE_PROXY], 'the heartbeat first');
    assert.ok(d.polos >= 1);
  } finally {
    t.close();
    d.stop();
  }
  assert.strictEqual(lockdown.beats.size, 0, 'the heartbeat stops with its last tunnel');
});

test('two tunnels share one heartbeat', needsOpenssl, async () => {
  const d = await new MockLockdownd(KEYS).listen();
  const where = new session.LockdownAt('127.0.0.1', d.port);
  const first = await session.Tunnel.open(lockdownRecord(), where);
  const second = await session.Tunnel.open(lockdownRecord(), where);
  try {
    assert.strictEqual(d.started.filter(s => s === lockdown.HEARTBEAT).length, 1);
    assert.strictEqual(first.heartbeat, second.heartbeat);
    first.close();
    assert.ok(second.heartbeat.answering());
    assert.ok(await firstPacket(second, d));
  } finally {
    first.close();
    second.close();
    d.stop();
  }
  assert.strictEqual(lockdown.beats.size, 0);
});

test('a record lockdownd does not know; a hang-up from iOS 26.4; nothing listening', needsOpenssl, async () => {
  const stranger = await new MockLockdownd(keys()).listen();
  await assert.rejects(session.Tunnel.open(lockdownRecord(), new session.LockdownAt('127.0.0.1', stranger.port)), session.NotPaired);
  stranger.stop();
  const hanging = await new MockLockdownd(KEYS, { hangUp: true }).listen();
  await assert.rejects(session.Tunnel.open(lockdownRecord(), new session.LockdownAt('127.0.0.1', hanging.port)),
    e => e instanceof session.LockdownClosed && /Remote pairing/.test(e.message));
  hanging.stop();
  const s = net.createServer();
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  const port = s.address().port;
  await new Promise(r => s.close(r));
  await assert.rejects(session.Tunnel.open(lockdownRecord(), new session.LockdownAt('127.0.0.1', port)),
    e => e instanceof session.OpenError && /refused/.test(e.message));
});

test("older tools' SHA-1 host certificates load", needsOpenssl, () => {
  const k = keys('sha1');
  assert.match(execFileSync('openssl', ['x509', '-noout', '-text'], { input: k.host }).toString(), /sha1WithRSAEncryption/);
  assert.doesNotThrow(() => lockdown.context(k.record()));
  assert.throws(() => lockdown.context(Object.assign(k.record(), { HostPrivateKey: Buffer.from('nope') })), lockdown.LockdownError);
  assert.throws(() => lockdown.context(Object.assign(k.record(), { HostCertificate: undefined })), /incomplete/);
});

test('the app tries the likeliest route, then the other', needsOpenssl, async () => {
  clean();
  flow.importFile(asFile(Object.assign(KEYS.record(), remoteKeys())), 'both.plist');
  const siboot = new appMod.App();
  siboot.status = () => {};
  siboot.progress = () => {};
  const tried = [];
  const opened = session.Session.open, endpoint = session.endpoint;
  session.Session.open = async (rec, where) => {
    tried.push(where instanceof session.LockdownAt ? 'lockdown' : 'RemotePairing');
    throw new session.OpenError('no');
  };
  session.endpoint = async () => ['10.7.0.1', 49152];
  try {
    for (const [v, order] of [['18.5', ['lockdown', 'RemotePairing']], ['26.4', ['RemotePairing', 'lockdown']]]) {
      tried.length = 0;
      await withIosAsync(v, () => assert.rejects(siboot.openSession(flow.loadRecord()), session.OpenError));
      assert.deepStrictEqual(tried, order, v);
    }
    // Loopback itself not answering: the other route isn't tried.
    session.Session.open = async () => { tried.push('x'); throw new session.NoRoute('no route'); };
    tried.length = 0;
    await withIosAsync('18.5', () => assert.rejects(siboot.openSession(flow.loadRecord()), session.NoRoute));
    assert.deepStrictEqual(tried, ['x']);
  } finally {
    session.Session.open = opened;
    session.endpoint = endpoint;
    clean();
  }
});

// --- the app and the page -----------------------------------------------------------

function fresh() {
  clean();
  const siboot = new appMod.App();
  siboot.status = () => {};
  return siboot;
}

test('import from the page below iOS 27', needsOpenssl, async () => {
  const siboot = fresh();
  await withIosAsync('18.5', async () => {
    const s = siboot.snapshot();
    assert.deepStrictEqual([s.self_pair, s.lockdown_works, s.this_ios], [false, true, '18.5']);
    // Pair again asks for a pairing file only, with no network.
    const asked = [];
    siboot.ask = async (kind, title, o) => { asked.push({ kind, title, ...o }); return null; };
    siboot.pairingNetwork = siboot.checkRoute = async () => { throw new Error('no network check for a pairing file'); };
    await assert.rejects(siboot.pairAgain(), appMod.Cancelled);
    assert.deepStrictEqual([asked[0].title, asked[0].import, asked[0].button || ''], ['Import a pairing file', true, '']);
    assert.match(asked[0].message, /iOS 18.5 can't pair with itself/);
    assert.strictEqual(appMod.notPaired(), appMod.NEEDS_PAIRING_FILE.replace('%s', '18.5'));
    assert.throws(() => siboot.importPairing(b64('nope'), 'x.plist'), appMod.Failure);
    siboot.i.device.vpn = false;
    const [, said] = siboot.importPairing(b64(asFile(KEYS.record(null))), 'iPhone.mobiledevicepairing');
    assert.match(said, /Imported iPhone.mobiledevicepairing/);
    const d = siboot.snapshot().device;
    assert.deepStrictEqual([d.paired, d.imported, d.vpn], [true, 'iPhone.mobiledevicepairing', false]);
    siboot.i.device.udid = UDID;
    const f = siboot.exportPairing();
    assert.strictEqual(f.name, 'iPhone.plist');
    assert.strictEqual(plist.loads(Buffer.from(f.data, 'base64')).UDID, UDID);
    await siboot.forgetPairing();
    assert.strictEqual(siboot.snapshot().device.imported, '');
    assert.strictEqual(flow.loadRecord(), null);
    // The popup's file keeps its name; the page's action says what it took.
    siboot.ask = async () => ({ import: b64(asFile(KEYS.record())), name: 'jb.mobiledevicepairing' });
    assert.strictEqual((await siboot.pairNow()).imported, 'jb.mobiledevicepairing');
    const reply = await web.action(siboot, { action: 'import_pairing', name: 'two.plist', data: b64(asFile(KEYS.record())) }, null);
    assert.deepStrictEqual(reply, { ok: true, message: 'Imported two.plist. siboot X connects with it from now on. Its lockdown record opens ' +
      'Direct Connection, without a VPN.' });
  });
  await withIosAsync('26.4', async () => {
    const [, said] = siboot.importPairing(b64(asFile(KEYS.record())), 'old.plist');
    assert.match(said, /refuses through Loopback/);
  });
  await withIosAsync('27.2', async () => {
    assert.strictEqual(siboot.snapshot().self_pair, true);
    assert.strictEqual(appMod.notPaired(), appMod.NO_DEVICE);
  });
  clean();
});

// --- other iPhones --------------------------------------------------------------------

function selectOther() {
  devices.remember(OTHER, { name: 'Other', identifier: 'ID-OTHER' });
  const mine = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(OTHER, 'ID-OTHER', 'Other', 'iPhone15,2'));
  state.writePrivate(flow.recordPath(OTHER), mine.toXml());
  devices.select(OTHER);
  return mine;
}

test("this iPhone's file is not another iPhone's", needsOpenssl, async () => {
  const siboot = fresh();
  flow.importFile(asFile(KEYS.record()), 'mine.plist');
  devices.remember(OTHER, { name: 'Other', identifier: 'ID-OTHER' });
  assert.ok(flow.loadRecord(''));
  assert.strictEqual(flow.loadRecord(OTHER), null, "another iPhone never falls back to this one's file");
  const mine = selectOther();
  const got = flow.loadRecord();
  assert.deepStrictEqual([got.host.identifier, got.imported, got.lockdown], [mine.host.identifier, null, null]);
  // A lockdown-only file is refused for it; a RemotePairing one becomes its own pairing.
  assert.throws(() => siboot.importPairing(b64(asFile(KEYS.record())), 'old.mobiledevicepairing'), /works for this iPhone alone/);
  const remote = remoteKeys();
  const [record, said] = siboot.importPairing(b64(asFile(Object.assign(KEYS.record(null), remote))), 'both.plist');
  assert.match(said, /Imported both.plist/);
  assert.strictEqual(record.imported, null);
  const kept = flow.loadRecord(OTHER);
  assert.deepStrictEqual([kept.host.identifier, kept.lockdown], [remote.identifier, null]);
  assert.strictEqual(flow.loadRecord('').imported, 'mine.plist', "this iPhone's file stays");
  // No lockdown route to it, and Settings still pairs it below iOS 27.
  const tried = [];
  const opened = session.Session.open, endpoint = session.endpoint;
  session.Session.open = async (rec, where) => { tried.push(where); throw new session.OpenError('no'); };
  session.endpoint = async () => ['192.0.2.9', 49152];
  try {
    const both = flow.loadRecord();
    both.lockdown = KEYS.record();
    await withIosAsync('18.5', () => assert.rejects(siboot.openSession(both), session.OpenError));
    assert.deepStrictEqual(tried, [['192.0.2.9', 49152]]);
  } finally {
    session.Session.open = opened;
    session.endpoint = endpoint;
  }
  const asked = [];
  siboot.ask = async (kind, title, o) => { asked.push({ title, ...o }); return null; };
  siboot.pairingNetwork = async () => {};
  await withIosAsync('18.5', () => assert.rejects(siboot.pairNow(true), appMod.Cancelled));
  assert.deepStrictEqual([asked[0].title, asked[0].button], ['Pair another iPhone', 'Start pairing']);
  assert.strictEqual(appMod.notPaired(), appMod.NO_DEVICE);
  devices.select('');
  clean();
});

// --- handoff --------------------------------------------------------------------------

/** An app's container in memory, as house_arrest vends it (handoff.test.js's). */
class Afc {
  constructor(files) { this.files = files; }
  async mkdir() {}
  async remove(p) { this.files.delete(p); }
  async writeBytes(p, data) { this.files.set(p, Buffer.from(data)); }
  async readFile(p) { if (!this.files.has(p)) throw new services.ServiceError('AFC error 8'); return this.files.get(p); }
  close() {}
}

test('SideStore gets each record alone; iLoader X the file and its name', needsOpenssl, async () => {
  clean();
  const containers = new Map();
  const vend = services.appContainer;
  services.appContainer = async (s, bid, documents) => {
    const k = bid + '|' + documents;
    if (!containers.has(k)) containers.set(k, new Map());
    return new Afc(containers.get(k));
  };
  const remote = remoteKeys();
  flow.importFile(asFile(Object.assign(KEYS.record(null), remote)), 'both.plist');
  const record = flow.loadRecord();
  const device = { udid: UDID };
  try {
    const sidestore = async v => withIosAsync(v, async () => {
      const bid = 'com.SideStore.SideStore.' + v;
      await handoff.handOver(device, catalog.SIDESTORE, bid, record, new handoff.Signed({}));
      const files = containers.get(bid + '|false');
      return [files, plist.loads(files.get(`/Library/Preferences/${bid}.plist`)).activePairingProtocol];
    });
    let [files, protocol] = await sidestore('18.5');
    assert.strictEqual(protocol, 'lockdown');
    const ld = plist.loads(files.get('/Documents/PairingFile_Lockdown.plist'));
    assert.deepStrictEqual([ld.HostID, ld.UDID, 'private_key' in ld], [KEYS.hostId, UDID, false]);
    const rp = plist.loads(files.get('/Documents/PairingFile_RemoteRP.plist'));
    assert.deepStrictEqual([rp.identifier, 'HostID' in rp], [remote.identifier, false]);
    assert.strictEqual(plist.loads(files.get('/Documents/ALTPairingFile.mobiledevicepairing')).HostID, KEYS.hostId, 'lockdown first');
    [, protocol] = await sidestore('26.4');
    assert.strictEqual(protocol, 'rppairing');
    await handoff.handOver(device, catalog.ILOADERX, 'com.iamgasgass.iloaderx.T', record, new handoff.Signed({}));
    const il = containers.get('com.iamgasgass.iloaderx.T|false');
    const given = plist.loads(il.get(handoff.ILOADERX_PAIRING));
    assert.deepStrictEqual([given.HostID, given.identifier, given.UDID], [KEYS.hostId, remote.identifier, UDID]);
    assert.strictEqual(plist.loads(il.get('/Library/Preferences/com.iamgasgass.iloaderx.T.plist')).importedPairingFileName, 'both.plist');
  } finally {
    services.appContainer = vend;
    clean();
  }
});

// --- the personalized disk image (iOS 17 to 26.3) -------------------------------------

test('the disk image by iOS, and the TSS request for the personalized one', () => {
  assert.strictEqual(jit.usesCryptex({ properties: { OSVersion: '26.3' } }), false);
  assert.strictEqual(jit.usesCryptex({ properties: { OSVersion: '26.4' } }), true);
  assert.strictEqual(jit.usesCryptex({ properties: { ProductVersion: '18.5.1' } }), false);
  withIos('18.5', () => assert.strictEqual(jit.usesCryptex({ properties: {} }), false));
  withIos(null, () => assert.strictEqual(jit.usesCryptex({ properties: {} }), true, "unknown: the cryptex, as before"));
  const manifest = { BuildIdentities: [
    { ApBoardID: '0x0C', ApChipID: '0x8101', Manifest: {} },
    { ApBoardID: '0x08', ApChipID: '0x8101', Manifest: {
      LoadableTrustCache: { Info: { RestoreRequestRules: [
        { Conditions: { ApRawProductionMode: true }, Actions: { EPRO: true, ESEC: 255 } },
        { Conditions: { ApRawSecurityMode: false }, Actions: { ESEC: false } }] }, Trusted: true, Digest: Buffer.from('dd') },
      PersonalizedDMG: { Info: { Path: 'x' }, Trusted: true, Digest: Buffer.from('aa') },
      Untrusted: { Info: {}, Trusted: false, Digest: Buffer.from('bb') },
      NoDigest: { Info: {}, Trusted: true },
    } }] };
  const req = jit.personalizedRequest(manifest, { BoardId: 8, ChipID: 0x8101, 'Ap,OSLongVersion': '22F76' }, 0x1234, Buffer.alloc(32, 7));
  assert.deepStrictEqual([req.ApBoardID, req.ApChipID, req.ApECID, req['@ApImg4Ticket'], req['Ap,OSLongVersion']],
    [8, 0x8101, 0x1234, true, '22F76']);
  assert.deepStrictEqual(req.LoadableTrustCache, { Trusted: true, Digest: Buffer.from('dd'), EPRO: true });
  assert.ok(req.PersonalizedDMG.EPRO, 'the rules apply to every trusted entry');
  assert.ok(!('Untrusted' in req));
  assert.deepStrictEqual(req.NoDigest.Digest, Buffer.alloc(0));
  assert.throws(() => jit.personalizedRequest(manifest, { BoardId: 9, ChipID: 0x8101 }, 1, Buffer.alloc(0)), /no build for this device/);
  assert.throws(() => jit.personalizedRequest(manifest, { ChipID: 1 }, 1, Buffer.alloc(0)), /no board or chip/);
});

test('the personalized image, mounted through the image mounter', async () => {
  const dir = state.path(jit.PERSONALIZED_DDI[1]);
  fs.mkdirSync(dir, { recursive: true });
  const image = require('crypto').randomBytes(3 * (1 << 20) + 17);
  const manifest = { BuildIdentities: [{ ApBoardID: 12, ApChipID: 0x8101, Manifest: {
    PersonalizedDMG: { Info: { Path: 'x' }, Trusted: true, Digest: Buffer.from([2]) } } }] };
  for (const [n, data] of [['BuildManifest.plist', plist.dumps(manifest)], ['Image.dmg', image], ['Image.dmg.trustcache', Buffer.from('trust')]]) {
    fs.writeFileSync(path.join(dir, n), data);
  }
  const dev = { properties: { OSVersion: '18.5', UniqueChipID: 0x1A2B3C4D5E } };
  assert.ok(jit.ddiKept(dev));
  // The image mounter as far as MountImage: no ticket kept, identifiers and a nonce, the bytes, the mount.
  const seen = { image: [], mounted: [] };
  const open = services.ServiceConn.open;
  services.ServiceConn.open = async (session, names) => {
    assert.deepStrictEqual(names, jit.IMAGE_MOUNTER);
    const queue = [];
    const answer = c => {
      if (c.Command === 'CopyDevices') return { EntryList: seen.mounted };
      if (c.Command === 'QueryPersonalizationManifest') { assert.strictEqual(c.ImageSignature.length, 48); return { Error: 'MissingManifest' }; }
      if (c.Command === 'QueryPersonalizationIdentifiers') return { PersonalizationIdentifiers: { BoardId: 12, ChipID: 0x8101, 'Ap,Foo': 3 } };
      if (c.Command === 'QueryNonce') return { PersonalizationNonce: Buffer.alloc(20, 5) };
      if (c.Command === 'ReceiveBytes') { seen.signature = c.ImageSignature; seen.size = c.ImageSize; return { Status: 'ReceiveBytesAck' }; }
      if (c.Command === 'MountImage') { seen.mount = c; return { Status: 'Complete' }; }
      return { Error: 'unknown ' + c.Command };
    };
    return {
      conn: { writeAll: async b => { seen.image.push(Buffer.from(b)); if (Buffer.concat(seen.image).length === seen.size) queue.push({ Status: 'Complete' }); } },
      request: async c => answer(c),
      send: async c => { queue.push(answer(c)); },
      recv: async () => queue.shift(),
      close: () => {},
    };
  };
  const asked = [], said = [];
  try {
    assert.strictEqual(await jit.ddiInstalled(dev), false);
    // A stand-in for Apple's TSS: the request it gets is checked.
    const client = { post: async (url, o) => {
      asked.push(plist.loads(Buffer.from(o.body)));
      return { text: async () => 'STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=' + plist.dumpsXml({ ApImg4Ticket: Buffer.from('TICKET') }).toString() };
    } };
    assert.strictEqual(await jit.ensureDdi(dev, client, m => said.push(m)), true);
    assert.strictEqual(Number(asked[0].ApECID), 0x1A2B3C4D5E);
    assert.ok(Buffer.from(asked[0].ApNonce).equals(Buffer.alloc(20, 5)));
    assert.strictEqual(asked[0]['Ap,Foo'], 3);
    assert.ok(seen.signature.equals(Buffer.from('TICKET')));
    assert.ok(Buffer.concat(seen.image).equals(image));
    assert.deepStrictEqual([seen.mount.ImageType, seen.mount.ImageSignature.toString(), seen.mount.ImageTrustCache.toString()],
      ['Personalized', 'TICKET', 'trust']);
    assert.ok(said.includes('Sending the developer disk image 100%'));
    seen.mounted = [{ DiskImageType: 'Personalized' }];
    assert.strictEqual(await jit.ddiInstalled(dev), true);
  } finally {
    services.ServiceConn.open = open;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- Direct Connection: this iPhone's own address, without a VPN (device/direct.js) ----------

const IPV6 = Object.values(os.networkInterfaces()).some(l => l.some(a => a.family === 'IPv6' || a.family === 6));
// A machine without IPv6: the app's tests go on over IPv4; the socket's own is skipped.
if (!IPV6) direct.dial = (h, port, ms) => require('../src/sock').connect(h, port, ms);

const iface = (name, ...addrs) => ({ name, flags: [], inet: addrs.map(addr => ({ addr, peer: null, mask: null })), inet6: [] });

test('Direct Connection: Wi-Fi, then Personal Hotspot, and nothing else', () => {
  const all = [iface('lo0', '127.0.0.1'), iface('pdp_ip0', '10.44.3.2'), iface('bridge100', '172.20.10.1'),
    iface('en0', '192.168.1.161'), iface('en4', '169.254.7.7'), iface('awdl0', '192.168.77.1'), iface('utun4', '10.7.0.10')];
  assert.deepStrictEqual(direct.hostsAmong(all), ['192.168.1.161', '172.20.10.1']);
  assert.deepStrictEqual(direct.hostsAmong(all.filter(i => i.name !== 'en0')), ['172.20.10.1']);
  assert.strictEqual(direct.mapped('192.168.1.5'), '::ffff:192.168.1.5');
});

test('Direct Connection: IPv4 written in IPv6', { skip: IPV6 ? false : 'no IPv6 on this machine' }, async () => {
  let from;
  const s = net.createServer(c => { from = [c.remoteFamily, c.remoteAddress]; c.destroy(); });
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  const c = await direct.dial('127.0.0.1', s.address().port, 2000);
  assert.deepStrictEqual([c.socket.remoteFamily, c.socket.remoteAddress], ['IPv6', '::ffff:127.0.0.1']);
  await c.readSome(1, 2000);
  assert.deepStrictEqual(from, ['IPv4', '127.0.0.1'], 'it goes out as IPv4');
  c.close(); s.close();
});

/** An app on iOS 27.0 with a stand-in lockdownd at this iPhone's own address (`k`: the keys it knows, null: none),
 *  this iPhone's own pairing (`own`), and `opened`: the tunnels that went through Loopback instead. */
function directTest(name, { k = KEYS, own = true } = {}, f) {
  test('Direct Connection: ' + name, needsOpenssl, () => withIosAsync('27.0', async () => {
    const siboot = fresh();
    const d = k ? await new MockLockdownd(k).listen() : null;
    if (d) process.env.SIBOOTX_DIRECT = '127.0.0.1:' + d.port;
    const was = [session.Session.prototype.discover, services.deviceValues, services.developerMode, session.route, session.vpnUp];
    session.Session.prototype.discover = async function () { this.services = {}; this.properties = {}; };
    services.deviceValues = async () => ({});
    services.developerMode = async () => true;
    session.route = session.vpnUp = async () => { throw new Error("Loopback isn't asked for"); };
    const opened = [];
    siboot.dial = async record => { opened.push(record); return { udid: 'U', properties: {}, services: {}, direct: '', close() {} }; };
    // Nothing of this machine's own is asked for a pairing service: port 1 takes no connection.
    const known = [directRemote.ports, session.advertisedPorts];
    directRemote.ports = () => [1];
    session.advertisedPorts = async () => [1];
    let host_ = null;
    if (own) {
      const r = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(UDID, 'ID', 'Mine', 'iPhone13,2'));
      state.writePrivate(flow.recordPath(''), r.toXml());
      host_ = r.host;
    }
    try { await f({ siboot, d, opened, own: host_ }); } finally {
      await siboot.dropSession();
      [directRemote.ports, session.advertisedPorts] = known;
      [session.Session.prototype.discover, services.deviceValues, services.developerMode, session.route, session.vpnUp] = was;
      delete process.env.SIBOOTX_DIRECT;
      state.saveSettings({ direct_connection: true });
      if (d) d.stop();
      clean();
    }
  }));
}
const pick = (siboot, d = KEYS.record(), name = 'lock.plist') => siboot.importPairing(b64(asFile(d)), name);

directTest('the Lockdown file is kept next to the pairing in use', { k: null }, async ({ siboot, own }) => {
  const [record, said] = pick(siboot);
  assert.match(said, /for Direct Connection/);
  assert.strictEqual(record.host.identifier, own.identifier);
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier, 'the pairing in use stays');
  assert.deepStrictEqual([direct.record().imported, direct.record().lockdown.HostID, direct.record().host], ['lock.plist', KEYS.hostId, null]);
  assert.deepStrictEqual(siboot.snapshot().direct, { on: true, file: 'lock.plist', pairing: true, pairing_opens: false, held: false, alone: false });
  await siboot.forgetDirect();
  assert.strictEqual(direct.record(), null);
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier);
  // An imported file that holds both: its lockdown record isn't used any more.
  pick(siboot, Object.assign(KEYS.record(), remoteKeys()), 'both.plist');
  assert.strictEqual(direct.record().imported, 'both.plist');
  await siboot.forgetDirect();
  assert.deepStrictEqual([direct.record(), flow.loadRecord('').imported], [null, 'both.plist']);
});

directTest('its own import', { k: null }, async ({ siboot, own }) => {
  const act = (d, name = 'lock.plist') => web.action(siboot, { action: 'import_direct', name, data: b64(asFile(d)) }, null);
  assert.deepStrictEqual(await act(remoteKeys(), 'rp.plist'), { ok: false, message: direct.notLockdown('rp.plist') });
  assert.match((await act({ a: 1 }, 'x.plist')).message, /isn't a pairing file/);
  assert.strictEqual(direct.record(), null);
  for (const v of ['18.5', '27.0']) {
    await withIosAsync(v, async () => {
      for (const d of [KEYS.record(), Object.assign(KEYS.record(), remoteKeys())]) {
        const j = await act(d);
        assert.ok(j.ok && /for Direct Connection/.test(j.message), j.message);
        assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier, 'the pairing in use stays');
        assert.deepStrictEqual([direct.record().imported, direct.record().host], ['lock.plist', null]);
        direct.clear();
      }
    });
  }
  // Keys that can't be used: refused, with a RemotePairing record beside them too.
  assert.match((await act(Object.assign(KEYS.record(), { HostPrivateKey: Buffer.from('nope') }, remoteKeys()))).message, /can't be used/);
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier);
  const remote = session.remote;
  session.remote = () => ({ udid: OTHER, name: 'Other', ip: '192.168.1.9' });
  try { assert.strictEqual((await act(KEYS.record())).message, direct.THIS_IPHONE); } finally { session.remote = remote; }
  // Without a pairing, it's this iPhone's pairing too.
  flow.forget();
  assert.ok((await act(KEYS.record())).ok);
  assert.deepStrictEqual([flow.loadRecord('').imported, direct.record().imported], ['lock.plist', 'lock.plist']);
});

directTest('the only pairing is both, until a remote pairing file comes', { k: null, own: false }, async ({ siboot }) => {
  assert.match(pick(siboot)[1], /without a VPN/);
  assert.deepStrictEqual([flow.loadRecord('').imported, siboot.snapshot().direct.alone], ['lock.plist', true]);
  assert.match(pick(siboot, remoteKeys(), 'rp.plist')[1], /keeps its Lockdown file, lock\.plist/);
  assert.deepStrictEqual([flow.loadRecord('').imported, direct.record().imported, siboot.snapshot().direct.alone],
    ['rp.plist', 'lock.plist', false]);
  // A file imported before there was a Direct Connection is kept when it's replaced.
  flow.forget();
  assert.strictEqual(direct.record(), null);
  flow.importFile(asFile(KEYS.record()), 'old.plist');
  flow.importFile(asFile(remoteKeys()), 'rp.plist');
  assert.strictEqual(direct.record().imported, 'old.plist');
  assert.throws(() => pick(siboot, Object.assign(KEYS.record(), { HostPrivateKey: Buffer.from('nope') })), /can't be used/);
});

directTest('the tunnel, every port dialled the same', {}, async ({ siboot, d, opened, own }) => {
  pick(siboot);
  const real = direct.dial, dialled = [];
  direct.dial = (h, port, ms) => { dialled.push(port); return real(h, port, ms); };
  let s;
  try { s = await siboot.device(); } finally { direct.dial = real; }
  assert.deepStrictEqual([s.direct, s.onLockdown, opened.length], ['127.0.0.1', true, 0]);
  assert.deepStrictEqual(d.started, [lockdown.HEARTBEAT, lockdown.CORE_DEVICE_PROXY]);
  assert.strictEqual(dialled.length, 4, 'the look, lockdownd, the heartbeat and CoreDeviceProxy');
  assert.ok(await firstPacket(s.tunnel, d));
  assert.deepStrictEqual(d.errors, []);
  assert.strictEqual(siboot.snapshotDevice().direct, '127.0.0.1');
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier, 'what apps are given');
  assert.strictEqual(await siboot.device(), s, 'kept');
  assert.strictEqual(await siboot.directOpens(), true);
  assert.strictEqual(await siboot.checkDirect(), `${direct.works('lock.plist', '127.0.0.1')} ${directRemote.note(directRemote.NOT_REACHED)}`);
});

directTest('the check without a file, and for another iPhone', {}, async ({ siboot }) => {
  await assert.rejects(siboot.checkDirect(), e => e.message === `${direct.NEEDS_FILE} ${directRemote.note(directRemote.NOT_REACHED)}`);
  pick(siboot);
  const remote = session.remote;
  session.remote = () => ({ udid: OTHER, name: 'Other', ip: '192.168.1.9' });
  try {
    assert.strictEqual(await siboot.openDirect(null), null);
    assert.strictEqual(await siboot.lookDirect(), '');
    assert.strictEqual(siboot.snapshotDevice().direct, null);
    await assert.rejects(siboot.checkDirect(), appMod.Failure);
  } finally { session.remote = remote; }
});

directTest("one that doesn't open is left out for a while", {}, async ({ siboot, opened }) => {
  pick(siboot);
  const real = session.Session.open;
  let calls = 0;
  session.Session.open = async () => { calls += 1; throw new session.OpenError('lockdown: no CoreDeviceProxy'); };
  try {
    await siboot.device();
    await siboot.dropSession();
    await siboot.device();
  } finally { session.Session.open = real; }
  assert.deepStrictEqual([calls, opened.length], [1, 2], 'Loopback both times, tried once');
  assert.match(direct.held(), /no CoreDeviceProxy/);
  assert.match(siboot.snapshotDevice().direct_why, /no CoreDeviceProxy/);
  assert.strictEqual(siboot.snapshot().direct.held, true);
  // Time or another network ends it, and a check that opens it.
  assert.strictEqual(direct.held(Date.now() + direct.HOLD), '');
  const hosts = direct.hosts;
  direct.hosts = () => ['172.20.10.1'];
  try { assert.strictEqual(direct.held(), ''); } finally { direct.hosts = hosts; }
  assert.match(await siboot.checkDirect(), /works with the Lockdown file/);
  await siboot.dropSession();
  assert.strictEqual((await siboot.device()).direct, '127.0.0.1');
});

directTest("a locked iPhone isn't the file's fault", {}, async ({ siboot, opened }) => {
  pick(siboot);
  const real = session.Session.open;
  session.Session.open = async () => { throw new session.OpenError('lockdown: lockdownd refused the session: PasswordProtected'); };
  try { await siboot.device(); } finally { session.Session.open = real; }
  assert.deepStrictEqual([direct.held(), siboot.snapshotDevice().direct_why, opened.length], ['', direct.LOCKED, 1]);
});

directTest("a file this iPhone doesn't know", { k: HAVE_OPENSSL ? keys() : null }, async ({ siboot, opened }) => {
  pick(siboot);
  await siboot.device();
  assert.deepStrictEqual([opened.length, direct.record()], [1, null], 'not tried again');
  assert.match(siboot.snapshotDevice().direct_why, /doesn't know the Lockdown file lock\.plist/);
  pick(siboot);
  assert.ok(direct.record(), "unless it's picked again");
});

directTest('alone, it says why rather than ask for Loopback', { k: HAVE_OPENSSL ? keys() : null, own: false }, async ({ siboot, opened }) => {
  pick(siboot);
  const hosts = direct.hosts;
  direct.hosts = () => [];
  try { await assert.rejects(siboot.device(), e => e instanceof session.OpenError && e.message === direct.NO_ADDRESS); } finally { direct.hosts = hosts; }
  await assert.rejects(siboot.device(), session.NotPaired);
  await assert.rejects(siboot.directOpens(), session.NotPaired);
  assert.strictEqual(opened.length, 0);
});

directTest('alone, it is tried every time', { own: false }, async ({ siboot }) => {
  pick(siboot);
  const real = session.Session.open;
  session.Session.open = async () => { throw new session.OpenError('lockdown: no CoreDeviceProxy'); };
  try { await assert.rejects(siboot.device(), session.OpenError); } finally { session.Session.open = real; }
  assert.ok(direct.held());
  assert.strictEqual((await siboot.device()).direct, '127.0.0.1', 'nothing else could open: no wait');
});

directTest('turned off, or nobody answers', {}, async ({ siboot, d, opened }) => {
  pick(siboot);
  state.saveSettings({ direct_connection: false });
  await siboot.device();
  await siboot.dropSession();
  assert.strictEqual(d.started.length, 0);
  state.saveSettings({ direct_connection: true });
  d.stop();
  assert.strictEqual(await siboot.directOpens(), false);
  await siboot.device();
  assert.deepStrictEqual([opened.length, direct.held()], [2, ''], 'looked for again the next time');
});

directTest('the header check asks nothing of Loopback', {}, async ({ siboot }) => {
  pick(siboot);
  const asked = [];
  session.vpnUp = async (tries, quiet) => { asked.push([tries, quiet]); return false; };
  siboot.checkNetwork();
  for (let i = 0; i < 100 && siboot.i.device.vpn === null; i++) await new Promise(r => setTimeout(r, 20));
  assert.deepStrictEqual([siboot.i.device.direct, siboot.i.device.vpn, asked], ['127.0.0.1', false, [[1, true]]]);
});

// --- Direct Connection with the RemotePairing record (device/direct_remote.js) -----------------

const PY = process.env.SIBOOTX_PYTHON || 'python3';
const canPy = spawnSync(PY, ['-c', 'import cryptography,ssl,sys; sys.exit(0 if hasattr(ssl.SSLContext,"set_psk_server_callback") else 1)']).status === 0;

/** A stand-in of test/peers/direct_remote.py: its port, and the lines it prints. */
async function peer(...args) {
  const p = spawn(PY, [path.join(__dirname, 'peers', 'direct_remote.py'), ...args], { stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = require('readline').createInterface({ input: p.stdout })[Symbol.asyncIterator]();
  const line = async () => (await lines.next()).value;
  return { port: parseInt(await line(), 10), line, stop() { p.stdin.end(); p.kill(); } };
}

/** iOS's pairing service, for a connection from the iPhone itself: closed at the first message. */
async function hangsUp() {
  const s = net.createServer(c => { h.taken += 1; c.on('error', () => {}); c.once('data', () => c.destroy()); });
  const h = { taken: 0, stop: () => s.close() };
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  h.port = s.address().port;
  return h;
}

/** A RemotePairing service that answers the handshake and no more. */
async function answers(reply = { message: { plain: { _0: { response: { _1: { handshake: { _0: {} } } } } } } }) {
  const s = net.createServer(c => { c.on('error', () => {}); c.once('data', () => c.write(rppairing.frame(reply))); });
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  return { port: s.address().port, stop: () => s.close() };
}

async function freePort() {
  const s = net.createServer();
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  const { port } = s.address();
  await new Promise(r => s.close(r));
  return port;
}

/** `directTest`, with the RemotePairing service known at `ports` only, and advertised nowhere else. */
function remoteTest(name, opts, f) {
  directTest('Remote pairing file: ' + name, opts, async t => {
    const was = [directRemote.ports, session.advertisedPorts], ends = [];
    const nobody = await freePort();
    const at = (ports, advertised = [1]) => {
      directRemote.ports = () => ports;
      session.advertisedPorts = async () => advertised;
    };
    at([nobody]);
    if (!process.env.SIBOOTX_DIRECT) process.env.SIBOOTX_DIRECT = `127.0.0.1:${nobody}`;
    const use = async p => { const d = await p; ends.push(d); return d; };
    const service = async known => { const d = await use(peer('pairing', known.publicKey().toString('hex'))); at([d.port]); return d; };
    const hangs = async () => { const d = await use(hangsUp()); at([d.port]); return d; };
    try { await f({ ...t, at, use, service, hangs, nobody }); } finally {
      [directRemote.ports, session.advertisedPorts] = was;
      for (const d of ends) d.stop();
    }
  });
}
const hung = directRemote.note(directRemote.TURNED_AWAY);

remoteTest('used only once a check opened it', { k: null }, async ({ siboot, opened, own, service, hangs }) => {
  if (!canPy) return;
  const d = await service(own);
  const before = fs.readFileSync(flow.recordPath(''));
  assert.strictEqual(await siboot.directOpens(), false, 'as before the check');
  await siboot.device();
  assert.strictEqual(opened.length, 1, 'Loopback');
  await siboot.dropSession();
  assert.strictEqual(await siboot.checkDirect(), directRemote.works('127.0.0.1'));
  assert.ok(siboot.snapshot().direct.pairing_opens);
  const real = direct.dial, dialled = [];
  direct.dial = (h, port, ms) => { dialled.push(port === d.port); return real(h, port, ms); };
  try { assert.strictEqual(await siboot.directOpens(), true); } finally { direct.dial = real; }
  const s = await siboot.device();
  assert.deepStrictEqual([s.direct, s.onLockdown, s.tunnel.route, opened.length], ['127.0.0.1', false, 'RemotePairing', 1]);
  assert.deepStrictEqual(dialled, [true, true, false], "the look, the service, the tunnel's port");
  assert.strictEqual(siboot.snapshotDevice().direct, '127.0.0.1');
  assert.strictEqual(await siboot.lookDirect(), '127.0.0.1');
  assert.deepStrictEqual(fs.readFileSync(flow.recordPath('')), before, "the pairing file isn't touched");
  // It stops opening, with Loopback behind: tried once, then left out for a while.
  await siboot.dropSession();
  const h = await hangs();
  await siboot.device();
  await siboot.dropSession();
  await siboot.device();
  assert.deepStrictEqual([opened.length, h.taken, siboot.snapshotDevice().direct_why, siboot.snapshot().direct.held], [3, 1, hung, true]);
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier, 'Loopback goes on with it');
  // Another record is checked anew, and no pairing leaves nothing behind.
  state.writePrivate(flow.recordPath(''), new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(UDID)).toXml());
  assert.strictEqual(directRemote.opens(flow.loadRecord('')), false);
  flow.forget();
  assert.deepStrictEqual(['direct-remote', 'direct-remote-port'].map(n => fs.existsSync(state.path(n))), [false, false]);
});

remoteTest('iOS hangs up on it, and nothing changes', { k: null }, async ({ siboot, hangs }) => {
  const h = await hangs();
  await assert.rejects(siboot.checkDirect(), e => e instanceof appMod.Failure && e.message.includes(hung));
  assert.strictEqual(siboot.snapshot().direct.pairing_opens, false);
  const d = await new MockLockdownd(KEYS).listen();
  process.env.SIBOOTX_DIRECT = '127.0.0.1:' + d.port;
  try {
    pick(siboot);
    assert.strictEqual(await siboot.checkDirect(), `${direct.works('lock.plist', '127.0.0.1')} ${hung}`, 'both are said');
    assert.strictEqual(direct.held(), '');
    const { taken } = h;
    assert.strictEqual((await siboot.device()).tunnel.route, 'lockdown');
    assert.strictEqual(h.taken, taken, 'not knocked on outside a check');
  } finally { await siboot.dropSession(); d.stop(); }
});

remoteTest('with the Lockdown file', {}, async ({ siboot, own, service, hangs }) => {
  if (!canPy) return;
  await service(own);
  pick(siboot);
  assert.strictEqual(await siboot.checkDirect(), `${direct.works('lock.plist', '127.0.0.1')} ${directRemote.note(directRemote.OPENED)}`);
  assert.strictEqual((await siboot.device()).tunnel.route, 'RemotePairing', 'it goes first');
  // A Lockdown file that fails doesn't keep it out.
  await siboot.dropSession();
  const open = session.Session.open;
  session.Session.open = (r, where) => (where instanceof session.LockdownAt ? Promise.reject(new session.OpenError('lockdown: no')) : open(r, where));
  let said;
  try { said = await siboot.checkDirect(); } finally { session.Session.open = open; }
  assert.ok(said.startsWith(directRemote.works('127.0.0.1') + " The Lockdown file didn't: "), said);
  assert.deepStrictEqual([direct.held(), siboot.snapshotDevice().direct], ['', '127.0.0.1']);
  // Removing the Lockdown file keeps it; once it stops opening, the Lockdown one goes on alone.
  const h = await hangs();
  assert.strictEqual((await siboot.device()).tunnel.route, 'lockdown');
  assert.deepStrictEqual([directRemote.opens(flow.loadRecord('')), h.taken], [false, 1]);
  directRemote.remember(flow.loadRecord(''));
  await siboot.forgetDirect();
  assert.strictEqual(directRemote.opens(flow.loadRecord('')), true);
});

remoteTest("one this iPhone doesn't know stays the pairing", { k: null }, async ({ siboot, opened, own, service, at, nobody }) => {
  if (!canPy) return;
  await service(identity.HostIdentity.generate());
  await assert.rejects(siboot.checkDirect(), e => e.message.includes(directRemote.note(directRemote.NOT_ACCEPTED)));
  assert.strictEqual(flow.loadRecord('').host.identifier, own.identifier);
  // Nobody listens: looked for again the next time.
  directRemote.remember(flow.loadRecord(''));
  at([nobody]);
  await siboot.device();
  assert.deepStrictEqual([opened.length, direct.held(), directRemote.opens(flow.loadRecord(''))], [1, '', true]);
  state.saveSettings({ direct_connection: false });
  assert.strictEqual(await siboot.openDirect(flow.loadRecord('')), null);
});

remoteTest('a second listener when the first fails', { k: null }, async ({ own, service, nobody }) => {
  if (!canPy) return;
  const d = await service(own), real = rppairing.Control.prototype.createTcpListener;
  let n = 0;
  rppairing.Control.prototype.createTcpListener = function () { n += 1; return n === 1 ? Promise.resolve(nobody) : real.call(this); };
  let s;
  try { s = await session.Session.open(flow.loadRecord(''), new session.PairingAt('127.0.0.1', d.port)); } finally {
    rppairing.Control.prototype.createTcpListener = real;
  }
  assert.deepStrictEqual([n, s.direct], [2, '127.0.0.1']);
  s.close();
});

remoteTest('a cancelled check ends', {}, async ({ siboot, hangs }) => {
  await hangs();
  pick(siboot);
  siboot.status = text => { if (/Opening/.test(text)) throw new appMod.Cancelled('Cancelled.'); };
  await assert.rejects(siboot.checkDirect(), appMod.Cancelled);
});

remoteTest('where the service listens', { k: null }, async ({ at, use, nobody }) => {
  const there = await use(answers()), other = await use(hangsUp()), search = { search: () => {} };
  const found = [there.port, session.ANSWERED];
  at([nobody], [there.port]);
  directRemote.askAgain();
  assert.deepStrictEqual(await directRemote.find('127.0.0.1'), [null, session.REFUSED]);
  assert.deepStrictEqual(await directRemote.find('127.0.0.1', { follow: true }), found);
  assert.deepStrictEqual([directRemote.savedPort(), session.savedPort('')], [there.port, null], "Loopback's own stays as it was");
  assert.deepStrictEqual(await directRemote.find('127.0.0.1', { follow: true }), [null, session.REFUSED], 'asked once a minute');
  assert.deepStrictEqual(await directRemote.find('127.0.0.1', search), found);
  // Nothing says where: every port is knocked on.
  at([other.port], []);
  const sweep = session.sweep, mapped = direct.mapped;
  let swept = 0;
  session.sweep = (ports, ...rest) => { swept = ports.length; return sweep([nobody, there.port], ...rest); };
  if (!IPV6) direct.mapped = h => h;
  try {
    assert.deepStrictEqual(await directRemote.find('127.0.0.1', { ...search, knock: false }), [null, session.HUNG_UP]);
    assert.strictEqual(swept, 0);
    assert.deepStrictEqual(await directRemote.find('127.0.0.1', search), found);
    assert.ok(swept > 16000);
    // A cancelled search ends at once.
    assert.deepStrictEqual(await directRemote.find('127.0.0.1', { ...search, stop: { on: true } }), [null, session.HUNG_UP]);
  } finally { session.sweep = sweep; direct.mapped = mapped; }
});

test('What a pairing port says', async () => {
  const hangs = await hangsUp(), there = await answers(), echo = net.createServer(c => { c.on('error', () => {}); c.pipe(c); }), gone = await freePort();
  await new Promise(r => echo.listen(0, '127.0.0.1', r));
  const ports = [hangs.port, gone, there.port, echo.address().port];
  const each = f => Promise.all(ports.map(p => f('127.0.0.1', p, 2)));
  try {
    assert.deepStrictEqual(await each(session.ask), [session.HUNG_UP, session.REFUSED, session.ANSWERED, session.CLOSED]);
    assert.deepStrictEqual(await each(session.knock), [session.CLOSED, session.CLOSED, session.ANSWERED, session.CLOSED], 'as Loopback has it');
    const refused = async () => { throw Object.assign(new Error('Operation not permitted'), { code: 'EPERM' }); };
    assert.strictEqual(await session.ask('127.0.0.1', 1, 2, refused), session.SILENT);
  } finally { hangs.stop(); there.stop(); echo.close(); }
});

/** session.Session.connect answered by the tunnel service's stand-in, over a socket with a tcp.js stream's methods. */
async function tunnelService(use, ...opts) {
  const d = await use(peer('tunnel', ...opts));
  session.Session.prototype.connect = async names => {
    assert.deepStrictEqual(names, [remoteRecord.SERVICE]);
    const c = await sock.connect('127.0.0.1', d.port, 5000);
    return { writeAll: data => c.write(data), readExact: n => c.readExact(n, 10000), close: () => c.close() };
  };
  return d;
}

remoteTest('made over the Lockdown file', { own: false }, async ({ siboot, use }) => {
  if (!canPy) return;
  const real = session.Session.prototype.connect, make = remoteRecord.make;
  try {
    // Refused, or a code asked for: the file stays as it was, and apps get it so.
    for (const [opt, why] of [['refuse', /Not now/], ['code', /M3/]]) {
      pick(siboot);
      const before = flow.loadRecord('').raw;
      await tunnelService(use, opt);
      await assert.rejects(siboot.makeRemote(), e => e instanceof appMod.Failure && why.test(e.message));
      assert.deepStrictEqual(flow.loadRecord('').raw, before);
    }
    await tunnelService(use, 'refuse');
    let record = flow.loadRecord('');
    assert.strictEqual(await siboot.withRemoteRecord(await siboot.device(), record), record);
    for (const opt of [[], ['noconsent']]) {
      await siboot.dropSession();
      flow.forget();
      pick(siboot, KEYS.record(null));
      const d = await tunnelService(use, ...opt);
      assert.strictEqual(await siboot.makeRemote(), directRemote.MADE);
      const told = JSON.parse(await d.line()), r = flow.loadRecord('');
      assert.strictEqual(told.error, null);
      assert.deepStrictEqual([Buffer.from(r.host.identifier).toString('hex'), r.host.publicKey().toString('hex'), r.host.altIrk.toString('hex')],
        [told.host[tlv8.IDENTIFIER], told.host[tlv8.PUBLIC_KEY], told.irk], 'the one this iPhone was given');
      assert.deepStrictEqual(told.sequence, told.sequence.map((_, i) => i));
      assert.deepStrictEqual([r.peer.udid, r.imported, r.lockdown.HostID, r.lockdown.HostPrivateKey],
        ['00008120-TEST', 'lock.plist', KEYS.hostId, KEYS.record().HostPrivateKey]);
      const k = imported.kindOf(r.handedOver());
      assert.ok(k.remote && k.lockdown && direct.record());
      assert.strictEqual(siboot.snapshot().direct.alone, false, 'Loopback works now');
    }
    // Never where there's one already, nor where it's not needed.
    await assert.rejects(siboot.makeRemote(), e => e.message === directRemote.HAS_ONE);
    remoteRecord.make = async () => { throw new Error('not needed'); };
    record = flow.loadRecord('');
    const s = await siboot.device(), alone = new identity.PairingRecord(null, new identity.Peer(), { lockdown: {} });
    assert.strictEqual(await siboot.withRemoteRecord(s, record), record);
    assert.strictEqual(await siboot.withRemoteRecord({ onLockdown: false }, alone), alone);
    await withIosAsync('18.5', async () => assert.strictEqual(await siboot.withRemoteRecord(s, alone), alone));
    // Paired with Settings while it was made: that one stays.
    flow.forget();
    pick(siboot);
    const own = new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer(UDID));
    remoteRecord.make = async () => {
      state.writePrivate(flow.recordPath(''), own.toXml());
      return new identity.PairingRecord(identity.HostIdentity.generate(), new identity.Peer());
    };
    assert.strictEqual((await siboot.addRemoteRecord(null)).host.identifier, own.host.identifier);
    assert.strictEqual(flow.loadRecord('').host.identifier, own.host.identifier);
  } finally { session.Session.prototype.connect = real; remoteRecord.make = make; }
});

remoteTest("an iPhone without the service for it", { own: false }, async ({ siboot }) => {
  pick(siboot);
  await assert.rejects(siboot.makeRemote(), e => e instanceof appMod.Failure && /does not offer/.test(e.message));
});

test('iOS from the kernel Node.js Lab runs on', () => {
  const platform = Object.getOwnPropertyDescriptor(process, 'platform'), release = os.release, set = process.env.SIBOOTX_IOS;
  delete process.env.SIBOOTX_IOS;
  Object.defineProperty(process, 'platform', { ...platform, value: 'ios' });
  try {
    for (const [r, want] of [['23.4.0', [17, 4]], ['24.5.0', [18, 5]], ['25.4.0', [26, 4]], ['26.1.0', [27, 1]], ['27.0.0', [27, 0]], ['28.1.0', [28, 1]]]) {
      os.release = () => r;
      assert.deepStrictEqual(host.iosVersion(), want, r);
    }
  } finally {
    Object.defineProperty(process, 'platform', platform);
    os.release = release;
    if (set !== undefined) process.env.SIBOOTX_IOS = set;
  }
});
