'use strict';
// Other iPhones on the same Wi-Fi (Tools › Devices, siboot 2.10.0), as the
// a-Shell build's tests/test_devices.py: the list and each iPhone's own files,
// the RemotePairing services found on the network (a stand-in mDNSResponder),
// finding an iPhone again at its new address by the authTag its altIRK makes
// (its service's identifier is opaque), what's asked and announced at every
// address of the subnet, and where another iPhone's pairing is kept.
const test = require('node:test');
const assert = require('assert');
const dgram = require('dgram');
const net = require('net');
const fs = require('fs');
const path = require('path');

require('./helpers');   // a scratch SIBOOTX_HOME
const state = require('../src/state');
const devices = require('../src/devices');
const install = require('../src/install');
const appMod = require('../src/app');
const session = require('../src/device/session');
const rppairing = require('../src/device/rppairing');
const flow = require('../src/pairing/flow');
const identity = require('../src/pairing/identity');
const mdns = require('../src/pairing/mdns');
const netinfo = require('../src/pairing/netinfo');
const ways = require('../src/pairing/ways');
const announcer = require('../src/pairing/announcer');
const siphash = require('../src/pairing/siphash');

const UDID = '00008110-000A1B2C3D4E5F60';
const IRK = Buffer.alloc(16, 0x6b);     // every test pairing's altIRK (record)

/** The authTag an iPhone holding `irk` publishes with `identifier`. */
function tag(identifier, irk = IRK) { return siphash.authTag(irk, identifier).toString('base64'); }

function clean() {
  for (const name of [devices.TARGET, devices.REGISTRY, 'pairing.plist', 'installed.json', 'device-port']) {
    try { fs.unlinkSync(state.path(name)); } catch (e) { /* none */ }
  }
  state.removeTree(state.path(devices.DIR));
}

function record(udid = UDID, name = 'Other', identifier = '5F2C1A4E-0000-4000-8000-00000000BEEF') {
  return new identity.PairingRecord(identity.HostIdentity.generate(),
    new identity.Peer(udid, identifier, name, 'iPhone15,2', Buffer.alloc(16, 0x6b), Buffer.alloc(32, 0x70)));
}

function paired(udid, ip = '', identifier = 'ID-11111111', name = 'Other') {
  devices.remember(udid, { name, identifier });
  if (ip) devices.noteIp(udid, ip, 'typed');
  state.writePrivate(flow.recordPath(udid), record(udid, name, identifier).toXml());
}

/** Swaps obj[key] for the test; put back by the returned function. */
function swap(obj, key, value) {
  const was = obj[key];
  obj[key] = value;
  return () => { obj[key] = was; };
}

test('addresses and UDIDs', () => {
  for (const ip of ['192.168.1.42', '10.0.0.1', '172.16.5.4', '1.2.3.4', '223.255.255.255']) assert.ok(devices.validIpv4(ip), ip);
  for (const ip of ['', '192.168.1', '192.168.1.256', '192.168.01.4', '127.0.0.1', '0.1.2.3', '224.0.0.251',
    '255.255.255.255', 'a.b.c.d', ' 192.168.1.4', '192.168.1.4 ', '1..2.3', null, 5, '１.2.3.4']) {
    assert.ok(!devices.validIpv4(ip), JSON.stringify(ip));
  }
  for (const udid of ['00008110-000A1B2C3D4E5F60', 'abc', 'A'.repeat(64)]) assert.ok(devices.validUdid(udid));
  for (const udid of ['', '-a', 'a/b', '../x', 'A'.repeat(65), 'a b', null]) assert.ok(!devices.validUdid(udid), JSON.stringify(udid));
});

test('each iPhone keeps its own files', () => {
  clean();
  assert.strictEqual(devices.current(), '');
  assert.strictEqual(devices.path('installed.json'), state.path('installed.json'));
  install.save([new install.Installed({ bundle_id: 'com.this.app', name: 'This' })]);
  assert.throws(() => devices.select(UDID), RangeError);     // not paired yet
  paired(UDID, '192.168.1.50');
  devices.select(UDID);
  assert.strictEqual(devices.current(), UDID);
  assert.strictEqual(devices.path('installed.json'), path.join(state.home(), 'devices', UDID, 'installed.json'));
  assert.deepStrictEqual(install.installed(), []);
  install.save([new install.Installed({ bundle_id: 'com.other.app', name: 'Other app', expires: 123 })]);
  assert.deepStrictEqual(install.installed().map(e => e.bundle_id), ['com.other.app']);
  assert.deepStrictEqual(install.installed('').map(e => e.bundle_id), ['com.this.app']);
  assert.strictEqual(flow.loadRecord().peer.udid, UDID);
  // A changed address takes the saved port with it.
  state.writePrivate(devices.path('device-port'), '50001');
  assert.strictEqual(session.savedPort(), 50001);
  devices.noteIp(UDID, '192.168.1.50', 'network');
  assert.ok(fs.existsSync(devices.path('device-port')));
  devices.noteIp(UDID, '192.168.1.51', 'network');
  assert.ok(!fs.existsSync(devices.path('device-port')));
  const d = devices.find(UDID);
  assert.deepStrictEqual([d.ip, d.how], ['192.168.1.51', 'network']);
  assert.ok(d.ip_at > 0);
  assert.throws(() => devices.remember(UDID, { ip: '127.0.0.1' }), RangeError);
  // Forgotten: its files go, this iPhone is selected again, its own list stays.
  assert.ok(devices.forget(UDID));
  assert.strictEqual(devices.current(), '');
  assert.ok(!fs.existsSync(devices.folder(UDID)));
  assert.deepStrictEqual(install.installed().map(e => e.bundle_id), ['com.this.app']);
  assert.ok(!devices.forget(UDID));
});

test('a damaged list is read as far as it goes', () => {
  clean();
  state.writePrivate(state.path(devices.REGISTRY), JSON.stringify([
    { udid: 'good', name: 'A', ip: '192.168.1.9', ip_at: 5, how: 'typed' },
    { udid: '../evil', name: 'B' }, { udid: 'good', name: 'dup' }, 'junk',
    { udid: 'bad-ip', ip: '999.1.1.1', how: 'magic', seen: -1, name: 3 }]));
  const listed = devices.listed();
  assert.deepStrictEqual(listed.map(d => d.udid), ['good', 'bad-ip']);
  assert.deepStrictEqual([listed[1].ip, listed[1].how, listed[1].seen, listed[1].name], ['', '', 0, '']);
  // A selection whose pairing went stays (what comes next pairs it again); one not listed is this iPhone.
  state.writePrivate(state.path(devices.TARGET), 'good');
  assert.strictEqual(devices.current(), 'good');
  assert.ok(!devices.hasPairing('good'));
  state.writePrivate(state.path(devices.TARGET), 'gone');
  assert.strictEqual(devices.current(), '');
  state.writePrivate(state.path(devices.REGISTRY), '{not json');
  assert.deepStrictEqual(devices.listed(), []);
});

test('the file is the a-Shell build\'s', () => {
  clean();
  devices.remember(UDID, { name: 'Kid', ip: '192.168.1.5', ip_at: 7, how: 'typed' });
  const raw = JSON.parse(fs.readFileSync(state.path(devices.REGISTRY), 'utf8'));
  assert.deepStrictEqual(raw, [{ udid: UDID, name: 'Kid', model: '', ios: '', identifier: '', alt_irk: '', ip: '192.168.1.5', ip_at: 7,
    how: 'typed', seen: 0, paired_at: 0 }]);
});

/** A stand-in mDNSResponder: answers a PTR question for _remotepairing._tcp
 *  with PTR, SRV, TXT and A records (or only the PTR, then SRV and TXT when
 *  asked for the instance). */
async function responder(identifier, ip, port, split = false, authTag = 'AAAAAAAA', at = '127.0.0.1') {
  const s = dgram.createSocket('udp4');
  await new Promise(r => s.bind(0, at, r));
  const instance = 'a1b2c3d4e5f6._remotepairing._tcp.local', host = 'Other-iPhone.local';
  const asked = [];
  s.on('message', (packet, rinfo) => {
    const [, questions] = mdns.parse(packet);
    asked.push(questions.map(q => [q[0], q[1]]));
    const txt = Buffer.concat(['identifier=' + identifier, 'authTag=' + authTag, 'ver=26'].map(e => {
      const b = Buffer.from(e); return Buffer.concat([Buffer.from([b.length]), b]);
    }));
    const port16 = Buffer.alloc(6); port16.writeUInt16BE(port, 4);
    const srv = mdns.record(instance, mdns.SRV, Buffer.concat([port16, mdns.name(host)]), 120);
    const records = [];
    if (questions.some(q => q[1] === mdns.PTR)) {
      records.push(mdns.record('_remotepairing._tcp.local', mdns.PTR, mdns.name(instance), 120));
      if (!split) records.push(srv, mdns.record(instance, mdns.TXT, txt, 120), mdns.record(host, mdns.A, Buffer.from(ip.split('.').map(Number)), 120));
    } else {
      records.push(srv, mdns.record(instance, mdns.TXT, txt, 120));
    }
    s.send(Buffer.concat([mdns.header(records.length), ...records]), rinfo.port, rinfo.address);
  });
  return { port: s.address().port, asked, close: () => s.close() };
}

test('browse: services with their identifier, SRV and TXT asked for, nothing without Wi-Fi', async t => {
  clean();
  const undo = [swap(netinfo, 'discover', async () => ({ wifi: { addr: '127.0.0.1', broadcast: null }, inets: [['en0', '192.168.1.127']] }))];
  t.after(() => undo.forEach(u => u()));
  let r = await responder('5F2C1A4E-BEEF', '192.168.1.50', 49152);
  undo.push(swap(mdns, 'PORT', r.port));
  assert.deepStrictEqual(await session.browse(0.5, ['127.0.0.1']), [{ identifier: '5F2C1A4E-BEEF', authTag: 'AAAAAAAA',
    ip: '192.168.1.50', port: 49152, instance: 'a1b2c3d4e5f6._remotepairing._tcp.local' }]);
  r.close();
  r = await responder('ID-2', '192.168.1.60', 50111, true);
  mdns.PORT = r.port;
  const found = await session.browse(0.4, ['127.0.0.1']);
  assert.deepStrictEqual(found.map(f => [f.identifier, f.ip, f.port]), [['ID-2', '127.0.0.1', 50111]]);
  assert.deepStrictEqual(r.asked[1], [['a1b2c3d4e5f6._remotepairing._tcp.local', mdns.SRV],
    ['a1b2c3d4e5f6._remotepairing._tcp.local', mdns.TXT]]);
  // This iPhone is asked first, both questions in one packet, and who answered is kept.
  assert.deepStrictEqual(r.asked[0], [[session.SERVICE || '_remotepairing._tcp.local', mdns.PTR], [session.SERVICES, mdns.PTR]]);
  assert.strictEqual(session.LAST.own, '127.0.0.1');
  assert.ok('127.0.0.1' in session.LAST.responders);
  r.close();
  netinfo.discover = async () => ({ wifi: null, inets: [] });
  assert.deepStrictEqual(await session.browse(0.2, ['127.0.0.1']), []);
  assert.deepStrictEqual([...await session.ownAddresses()], []);
});

test('the other iPhone is found again by its authTag, or said not to answer', async t => {
  clean();
  const DEVICE_REPLY = { message: { plain: { _0: { response: { _1: { handshake: { _0: { peerDeviceInfo: { name: 'Mock' } } } } } } } },
    originatedBy: 'device', sequenceNumber: 0 };
  const device = await new Promise(resolve => {
    const s = net.createServer(c => {
      c.on('error', () => {});
      let buf = Buffer.alloc(0);
      c.on('data', d => {
        buf = Buffer.concat([buf, d]);
        if (buf.length >= 11 && buf.length >= 11 + buf.readUInt16BE(9)) c.end(rppairing.frame(DEVICE_REPLY));
      });
    }).listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = device.address().port;
  paired(UDID, '192.168.1.50', 'ID-OTHER');
  devices.select(UDID);
  const knocked = [];
  const realKnock = session.knock;
  const undo = [
    swap(session, 'knock', async (h, p, a) => { knocked.push([h, p]); return h === '192.168.1.50' ? session.SILENT : realKnock(h, p, a); }),
    // The identifier pairing gave, with someone else's authTag, is not it; an opaque one with its own is.
    swap(session, 'browse', async () => [{ identifier: 'ID-OTHER', authTag: tag('ID-OTHER', Buffer.alloc(16, 1)), ip: '127.0.0.1', port: 1, instance: 'x' },
      { identifier: 'OPAQUE-1', authTag: tag('OPAQUE-1'), ip: '127.0.0.1', port, instance: 'y' }]),
  ];
  t.after(() => { undo.forEach(u => u()); device.close(); });
  assert.deepStrictEqual(await session.endpoint(), ['127.0.0.1', port]);
  assert.deepStrictEqual(knocked, [['192.168.1.50', 49152], ['127.0.0.1', port]]);
  // Not a LAN address (a test's): kept as it was; the port is the one found.
  assert.strictEqual(devices.find(UDID).ip, '192.168.1.50');
  assert.strictEqual(fs.readFileSync(devices.path('device-port'), 'utf8'), String(port));
  assert.ok(devices.find(UDID).seen > 0);
  // Nowhere on the network either: said in words, not a sweep of a silent address.
  session.knock = async () => session.SILENT;
  session.browse = async () => [];
  await assert.rejects(session.endpoint(), e => e instanceof session.NoRoute && /Other doesn't answer on this Wi-Fi/.test(e.message));
});

test('a new LAN address is kept; the route for another iPhone is Wi-Fi alone', async t => {
  clean();
  paired(UDID, '192.168.1.50', 'ID-NEW');
  devices.select(UDID);
  const undo = [
    swap(session, 'knock', async (h, p) => (h === '192.168.1.77' && p === 49152 ? session.ANSWERED : session.SILENT)),
    swap(session, 'browse', async () => [{ identifier: 'OPAQUE-E', authTag: tag('OPAQUE-E', Buffer.alloc(16, 2)), ip: '192.168.1.66', port: 49152, instance: 'x' },
      { identifier: 'OPAQUE-N', authTag: tag('OPAQUE-N'), ip: '192.168.1.77', port: 49152, instance: 'y' }]),
    swap(session, 'vpnUp', async () => assert.fail('loopback asked for')),
  ];
  t.after(() => undo.forEach(u => u()));
  assert.deepStrictEqual(await session.endpoint(), ['192.168.1.77', 49152]);
  assert.deepStrictEqual([devices.find(UDID).ip, devices.find(UDID).how], ['192.168.1.77', 'network']);
  undo.push(swap(netinfo, 'links', async () => new netinfo.Links(true, false)));
  assert.strictEqual(await session.route(), null);
  netinfo.links = async () => new netinfo.Links(false, true);
  assert.strictEqual(await session.route(), session.REMOTE_NEEDS_WIFI.replace('%s', 'Other'));
});

test('pairing: another iPhone kept apart, announced to at its address, its address as it connected', () => {
  clean();
  const r = record();
  const own = new Set(['192.168.1.127']);
  let placed = {};
  assert.strictEqual(appMod.App.placePairing(r, '192.168.1.50', placed, own), flow.recordPath(r.peer.udid));
  assert.deepStrictEqual(placed, { udid: r.peer.udid });
  const d = devices.find(r.peer.udid);
  assert.deepStrictEqual([d.name, d.model, d.identifier, d.ip, d.how], ['Other', 'iPhone15,2', r.peer.identifier, '192.168.1.50', 'pairing']);
  assert.strictEqual(d.alt_irk, IRK.toString('hex'));
  // This iPhone pairing itself connects from its own address: kept as this iPhone's.
  placed = {};
  assert.strictEqual(appMod.App.placePairing(r, '192.168.1.127', placed, own), state.path('pairing.plist'));
  assert.deepStrictEqual(placed, { udid: '' });
  assert.strictEqual(appMod.App.placePairing(r, '127.0.0.1', {}, own), state.path('pairing.plist'));
  assert.throws(() => appMod.App.placePairing(record('', 'Other', ''), '192.168.1.51', {}, own), flow.Failed);

  const n = new ways.Net({ wifi: { addr: '192.168.1.127', broadcast: '192.168.1.255' } }, '192.168.1.50');
  assert.deepStrictEqual(new ways.Way(n, ways.TARGET).destinations(), [['192.168.1.50', mdns.PORT]]);
  assert.deepStrictEqual(new ways.Way(new ways.Net({ wifi: null }), ways.TARGET).destinations(), []);
  assert.deepStrictEqual(new announcer.Announcer(state.home(), { target: '192.168.1.50' }).wayIds, [...ways.DEFAULT, ways.TARGET]);
  assert.deepStrictEqual(new announcer.Announcer(state.home()).wayIds, [...ways.DEFAULT]);
  assert.strictEqual(announcer.peerAddress('::ffff:192.168.1.50'), '192.168.1.50');
  assert.strictEqual(announcer.peerAddress('192.168.1.50'), '192.168.1.50');
  assert.strictEqual(announcer.peerAddress('fe80::1%en0'), 'fe80::1');
  // An SRV's host is read as its target.
  const port16 = Buffer.alloc(6); port16.writeUInt16BE(49152, 4);
  const packet = Buffer.concat([mdns.header(1), mdns.record('x._remotepairing._tcp.local', mdns.SRV,
    Buffer.concat([port16, mdns.name('Other-iPhone.local')]), 120)]);
  assert.strictEqual(mdns.parse(packet)[2][0][6], 'Other-iPhone.local');
  assert.deepStrictEqual(session.txt(Buffer.from('\x0eidentifier=ABC\x03x=1\x0fIDENTIFIER=late\x04flag', 'latin1')),
    { identifier: 'ABC', x: '1', flag: '' });
});

test('Tools › Devices: selecting, the page\'s view, a typed address, looking on the Wi-Fi', async t => {
  clean();
  const app = new appMod.App();
  app.status = () => {};
  paired(UDID, '192.168.1.50', 'ID-11111111', "Kid's iPhone");
  devices.remember(UDID, { ios: '27.1' });
  install.save([new install.Installed({ bundle_id: 'com.this.app', name: 'This', expires: install.now() + 3 * 86400 + 60 })]);
  const undo = [swap(app, 'checkNetwork', () => {})];
  t.after(() => undo.forEach(u => u()));
  await assert.rejects(app.selectDevice('nope'), appMod.Failure);
  await app.selectDevice(UDID);
  install.save([new install.Installed({ bundle_id: 'com.kid.app', name: 'Kid app', expires: install.now() + 5 * 86400 + 60 })]);
  let v = app.snapshot().devices;
  assert.strictEqual(v.target, UDID);
  assert.deepStrictEqual(v.this.apps.map(a => [a.bundle_id, a.days]), [['com.this.app', 3]]);
  assert.deepStrictEqual(v.others.map(o => [o.udid, o.name, o.ios, o.ip, o.paired, o.apps.map(a => [a.bundle_id, a.days])]),
    [[UDID, "Kid's iPhone", '27.1', '192.168.1.50', true, [['com.kid.app', 5]]]]);
  const d = app.snapshot().device;
  assert.deepStrictEqual([d.udid, d.name, d.ios, d.paired], [UDID, "Kid's iPhone", '27.1', true]);
  assert.strictEqual(appMod.routeGuide('x').title, 'Reach the other iPhone');
  await assert.rejects(app.lcSources(), /another iPhone is selected/);

  // A typed address: kept, then knocked on.
  undo.push(swap(session, 'knock', async () => session.ANSWERED));
  assert.match(await app.setDeviceIp(UDID, '192.168.1.60'), /answers at 192\.168\.1\.60/);
  assert.deepStrictEqual([devices.find(UDID).ip, devices.find(UDID).how], ['192.168.1.60', 'typed']);
  await assert.rejects(app.setDeviceIp(UDID, '300.1.1.1'), appMod.Failure);
  await assert.rejects(app.setDeviceIp('nope', '192.168.1.60'), appMod.Failure);
  await assert.rejects(app.pairOther('bad'), appMod.Failure);

  // Looking on the Wi-Fi: the paired one at a new address, this one, and a stranger.
  undo.push(swap(netinfo, 'links', async () => new netinfo.Links(true, false)));
  undo.push(swap(session, 'ownAddresses', async () => new Set(['192.168.1.127'])));
  undo.push(swap(session, 'browse', async () => [
    { identifier: 'OPAQUE-K', authTag: tag('OPAQUE-K'), ip: '192.168.1.70', port: 49152, instance: 'a' },
    { identifier: 'ME', authTag: '', ip: '192.168.1.127', port: 49152, instance: 'b' },
    { identifier: 'ID-11111111', authTag: tag('ID-11111111', Buffer.alloc(16, 3)), ip: '192.168.1.90', port: 49152, instance: 'c' }]));
  assert.strictEqual(await app.findDevices(), "2 other iPhones on this Wi-Fi. New address for Kid's iPhone.");
  assert.deepStrictEqual(app.snapshot().discovered.map(x => [x.ip, x.udid, x.this]),
    [['192.168.1.70', UDID, false], ['192.168.1.127', '', true], ['192.168.1.90', '', false]]);
  assert.deepStrictEqual([devices.find(UDID).ip, devices.find(UDID).how], ['192.168.1.70', 'network']);

  // This iPhone again, then the other forgotten.
  await app.selectDevice('');
  assert.strictEqual(app.snapshot().devices.target, '');
  assert.strictEqual(appMod.routeGuide(session.NO_VPN).title, 'Turn on Loopback');
  await app.selectDevice(UDID);
  await app.forgetDevice(UDID);
  assert.strictEqual(devices.current(), '');
  assert.deepStrictEqual(app.snapshot().devices.others, []);
  await assert.rejects(app.forgetDevice(UDID), appMod.Failure);
});

test('whose a service is: its identifier is opaque, the authTag its altIRK makes says', () => {
  clean();
  // SipHash-2-4's own test vector: key 00..0f, message 00..0e.
  const k = Buffer.from([...Array(16).keys()]), i = '5A7B2C9D-1E3F-4A5B-8C7D-9E0F1A2B3C4D';
  assert.strictEqual(siphash.siphash24(k, Buffer.from([...Array(15).keys()])), 0xa129ca6149be45e5n);
  assert.strictEqual(siphash.authTag(k, i).toString('base64'), 'FOfW5DSk');
  assert.ok(siphash.authTagMatches(k, i, 'FOfW5DSk'));
  // jkcoxson/idevice's test vector (peer_device.rs): an iPhone's altIRK, identifier and authTag.
  assert.ok(siphash.authTagMatches(Buffer.from('Mgp6ZGPzXM2ku9br46vsiw==', 'base64'), '2BE6E510-0325-4365-923E-B14C6F57DB3A', 'kXjlTr2l'));
  for (const [irk, ident, t] of [[Buffer.alloc(16, 0x78), i, 'FOfW5DSk'], [k, i + '0', 'FOfW5DSk'], [k, i, 'FOfW5DSl'],
    [k, i, 'not base64!'], [k, i, ''], [k, '', 'FOfW5DSk'], [k.subarray(0, 15), i, 'FOfW5DSk'], [Buffer.alloc(0), i, 'FOfW5DSk'],
    [k, i, Buffer.from('1234567').toString('base64')], [k, i, 'FOfW5DSk\n'], [k, i, null]]) {
    assert.ok(!siphash.authTagMatches(irk, ident, t), JSON.stringify([ident, t]));
  }
  // The host's own, as it publishes it (identity.HostIdentity.txt).
  const h = identity.HostIdentity.generate();
  assert.ok(siphash.authTagMatches(h.altIrk, h.identifier, new Map(h.txt('x')).get('authTag')));

  const a = '00008110-00000000000000A1', b = '00008110-00000000000000B2';
  paired(a, '192.168.1.50', 'ID-A');
  paired(b, '192.168.1.51', 'ID-B');
  devices.remember(b, { alt_irk: Buffer.alloc(16, 0x62).toString('hex') });      // its list has its own altIRK
  const known = devices.listed();
  const svc = (identifier, authTag, ip) => ({ identifier, authTag, ip, port: 49152 });
  assert.strictEqual(devices.which(svc('Q1', tag('Q1'), '10.0.0.9'), known).udid, a);     // the pairing file's
  assert.strictEqual(devices.which(svc('Q2', tag('Q2', Buffer.alloc(16, 0x62)), '10.0.0.9'), known).udid, b);
  // The identifier pairing gave, or the address, without the authTag: nobody.
  assert.strictEqual(devices.which(svc('ID-A', tag('ID-A', Buffer.alloc(16, 0x7a)), '10.0.0.9'), known), null);
  assert.strictEqual(devices.which(svc('Q3', '', '192.168.1.50'), known), null);
  assert.throws(() => devices.remember(a, { alt_irk: 'nothex' }), RangeError);

  // Paired before the altIRK was kept: where it last answered, or by the identifier pairing gave.
  const old = '00008110-00000000000000C3';
  devices.remember(old, { name: 'Old', identifier: 'ID-OLD' });
  devices.noteIp(old, '192.168.1.60', 'pairing');
  state.writePrivate(flow.recordPath(old), new identity.PairingRecord(identity.HostIdentity.generate(),
    new identity.Peer(old, 'ID-OLD', 'Old', 'iPhone15,2', Buffer.alloc(0), Buffer.alloc(32, 0x70))).toXml());
  const d = devices.find(old);
  assert.strictEqual(devices.altIrk(d).length, 0);
  assert.strictEqual(devices.which({ identifier: 'Z', authTag: 'AAAAAAAA', ip: '192.168.1.60' }, [d]), d);
  assert.strictEqual(devices.which({ identifier: 'ID-OLD', authTag: '', ip: '10.1.1.1' }, [d]), d);
  assert.strictEqual(devices.which({ identifier: 'Z', authTag: '', ip: '192.168.1.61' }, [d]), null);
});

test("the subnet's addresses: asked one at a time, announced to, nobody's left out a while", async t => {
  const h = netinfo.subnetHosts('192.168.1.127', '255.255.255.0');
  assert.deepStrictEqual([h.length, h.slice(0, 3)], [253, ['192.168.1.126', '192.168.1.128', '192.168.1.125']]);
  assert.ok(!['192.168.1.0', '192.168.1.127', '192.168.1.255'].some(x => h.includes(x)));
  const wide = netinfo.subnetHosts('10.0.0.5', '255.255.0.0');
  assert.deepStrictEqual([wide.length, wide.slice(0, 2)], [netinfo.SUBNET_LIMIT, ['10.0.0.4', '10.0.0.6']]);
  assert.deepStrictEqual(netinfo.subnetHosts('192.168.1.2', '255.255.255.252'), ['192.168.1.1']);
  for (const [addr, mask] of [['x', '255.0.0.0'], ['1.2.3.4', '255.0.255.0'], ['1.2.3.4', '255.255.255.255'],
    ['1.2.3.4', '0.0.0.0'], [null, null], ['1.2.3.400', '255.255.255.0']]) {
    assert.deepStrictEqual(netinfo.subnetHosts(addr, mask), [], JSON.stringify([addr, mask]));
  }

  // An iPhone nobody knew the address of: only through the subnet (no broadcast, no address asked).
  const r = await responder('OPAQUE-S', '127.0.0.2', 49152, true, 'AAAAAAAA', '127.0.0.2');
  const undo = [swap(mdns, 'PORT', r.port),
    swap(netinfo, 'discover', async () => ({ wifi: { addr: '127.0.0.1', mask: '255.255.255.252', broadcast: null }, inets: [] }))];
  t.after(() => { undo.forEach(u => u()); r.close(); });
  const found = await session.browse(0.4);
  assert.deepStrictEqual(found.map(f => [f.identifier, f.ip]), [['OPAQUE-S', '127.0.0.2']]);

  // Announced to every address; one nobody has isn't an error, and is left out for DOWN_FOR.
  const n = new ways.Net({ wifi: { addr: '192.168.1.127', mask: '255.255.255.0', broadcast: '192.168.1.255' } });
  const w = new ways.Way(n, ways.OTHER);
  w.dests = w.destinations();
  assert.strictEqual(w.dests.length, 253);
  const sent = [];
  w.sock = { send(data, port, addr, cb) {
    sent.push(addr);
    if (addr === '192.168.1.50') cb(null);
    else { const e = new Error('Host is down'); e.code = 'EHOSTDOWN'; cb(e); }
  } };
  assert.strictEqual(await w.send(Buffer.from('x')), null);
  assert.deepStrictEqual([sent.length, w.sent, w.failed], [253, 1, 0]);
  sent.length = 0;
  await w.send(Buffer.from('x'));
  assert.deepStrictEqual(sent, ['192.168.1.50']);
  const realNow = Date.now;
  Date.now = () => realNow() + (ways.DOWN_FOR + 1) * 1000;
  try { sent.length = 0; await w.send(Buffer.from('x')); } finally { Date.now = realNow; }
  assert.strictEqual(sent.length, 253);

  // Every second, and to whom.
  const a = new announcer.Announcer(state.home(), { target: '192.168.1.50', other: true });
  assert.strictEqual(a.interval, 1.0);
  assert.deepStrictEqual(a.wayIds, [...ways.DEFAULT, ways.TARGET, ways.OTHER]);
  assert.deepStrictEqual(new announcer.Announcer(state.home()).wayIds, [...ways.DEFAULT]);
});

test('stability: a search keeps the port to the iPhone it looks for; the A record on this Wi-Fi', () => {
  clean();
  const udid = '00008110-000A1B2C3D4E5F70';
  paired(udid, '192.168.1.50');
  devices.select(udid);
  // This iPhone's search, done after another iPhone was selected.
  session.savePort(50123, '');
  assert.strictEqual(fs.readFileSync(state.path('device-port'), 'utf8'), '50123');
  assert.ok(!fs.existsSync(devices.path('device-port', udid)));
  assert.strictEqual(session.savedPort(udid), null);
  assert.strictEqual(session.savedPort(''), 50123);
  session.savePort(50999, udid);
  assert.strictEqual(session.savedPort(), 50999);
  session.forgetPort('');
  assert.strictEqual(session.savedPort(''), null);
  assert.strictEqual(session.savedPort(udid), 50999);
  const wifi = { addr: '192.168.1.127', mask: '255.255.255.0' };
  assert.strictEqual(session.onWifi(['172.20.10.1', '192.168.1.50'], wifi, '192.168.1.9'), '192.168.1.50');
  assert.strictEqual(session.onWifi(['172.20.10.1'], wifi, '192.168.1.9'), '192.168.1.9');
  assert.strictEqual(session.onWifi([], wifi, '192.168.1.9'), '192.168.1.9');
  assert.strictEqual(session.onWifi(['10.0.0.5'], { addr: '10.0.0.2' }, '10.0.0.9'), '10.0.0.5');
  // Where it answered from, when it's one of its addresses; never this iPhone's own address.
  assert.strictEqual(session.onWifi(['192.168.1.50', '192.168.1.60'], wifi, '192.168.1.60'), '192.168.1.60');
  assert.strictEqual(session.onWifi(['192.168.1.127', '192.168.1.60'], wifi, '192.168.1.60'), '192.168.1.60');
  assert.strictEqual(session.onWifi(['192.168.1.127'], wifi, '192.168.1.60'), '192.168.1.60');
  assert.strictEqual(session.onWifi(['192.168.1.127', '192.168.1.61'], wifi, '192.168.1.9'), '192.168.1.61');
  // A mask whose top bit is set: unsigned, not negative.
  assert.strictEqual(session.onWifi(['200.1.2.3', '200.1.9.9'], { addr: '200.1.9.1', mask: '255.255.255.0' }, 'x'), '200.1.9.9');
});

test('stability: an address the Wi-Fi gave to another device is left for where the iPhone is', async t => {
  clean();
  const udid = '00008110-000A1B2C3D4E5F71';
  paired(udid, '192.168.1.50', 'ID-MOVED');
  devices.select(udid);
  const app = new appMod.App();
  app.status = () => {};
  const opened = [];
  let found = [{ identifier: 'OPAQUE-M', authTag: tag('OPAQUE-M'), ip: '192.168.1.51', port: 49152, instance: 'm' }];
  const undo = [
    swap(session.Session, 'open', async (r, where) => {
      opened.push(where.join(':'));
      if (where[0] === '192.168.1.50') throw new session.NotPaired('not paired');
      return { opened: where };
    }),
    swap(session, 'endpoint', async () => ['192.168.1.50', 49152]),
    swap(session, 'browse', async () => found),
    swap(session, 'knock', async () => session.ANSWERED),
  ];
  t.after(() => undo.forEach(u => u()));
  const s = await app.openSession(flow.loadRecord());
  assert.deepStrictEqual(s.opened, ['192.168.1.51', 49152]);
  assert.deepStrictEqual(opened, ['192.168.1.50:49152', '192.168.1.51:49152']);
  assert.deepStrictEqual([devices.find(udid).ip, devices.find(udid).how], ['192.168.1.51', 'network']);
  // Nowhere else: what the first said is what's reported.
  opened.length = 0;
  found = [];
  devices.noteIp(udid, '192.168.1.50', 'typed');
  await assert.rejects(app.openSession(flow.loadRecord()), session.NotPaired);
  assert.deepStrictEqual(opened, ['192.168.1.50:49152']);
});

test('why no other iPhone answered', () => {
  const own = new Set(['192.168.1.161']);
  assert.match(session.whyNone({ asked: 254, notSent: 1, responders: {} }, own, 'Node.js Lab'), /not even this iPhone.*Node\.js Lab/);
  assert.match(session.whyNone({ asked: 254, notSent: 0, responders: { '192.168.1.161': ['_remotepairing._tcp'] } }, own, 'x'),
    /^Only this iPhone answered/);
  assert.match(session.whyNone({ asked: 254, notSent: 0, responders: { '192.168.1.161': [], '192.168.1.20': ['_airplay._tcp'] } }, own, 'x'),
    /^192\.168\.1\.20 answered without an iPhone’s pairing service/);
  // As in a log from a real Wi-Fi: a Chromecast and a Matter device answered, the other iPhone didn't.
  const silent = session.whyNone({ asked: 255, notSent: 0, responders: { '192.168.1.161': ['_remotepairing._tcp'],
    '192.168.1.224': ['_googlecast._tcp'], '192.168.1.95': ['_matterd._udp', '_t35._sub._matterd._udp'] } }, own, 'x');
  assert.match(silent, /^The other iPhone didn’t answer: only 192\.168\.1\.224, 192\.168\.1\.95 did, and none is an iPhone\./);
  assert.doesNotMatch(silent, /Developer Mode/);
  assert.match(silent, /Pair another iPhone/);
  assert.match(session.whyNone({ asked: 9, notSent: 0, responders: { '192.168.1.161': [], '192.168.1.7': [] } }, own, 'x'),
    /^192\.168\.1\.7 answered without/);
  assert.ok(session.looksApple(['_companion-link._tcp']));
  assert.ok(!session.looksApple(['_googlecast._tcp']));
  assert.match(session.whyNone({ asked: 254, notSent: 249, responders: {} }, own, 'x'), /about 20 seconds/);
  assert.strictEqual(session.whoAnswered({}, ''), 'nothing answered');
  assert.strictEqual(session.whoAnswered({ '192.168.1.20': ['_airplay._tcp'], '192.168.1.161': [] }, '192.168.1.161'),
    'answers from 2: 192.168.1.161 (this iPhone): no services; 192.168.1.20: _airplay._tcp');
});
