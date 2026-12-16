'use strict';
// Other iPhones on the same Wi-Fi (Tools › Devices, siboot 2.10.0), as the
// a-Shell build's tests/test_devices.py: the list and each iPhone's own files,
// the RemotePairing services found on the network (a stand-in mDNSResponder),
// finding an iPhone again at its new address by its identifier, and where
// another iPhone's pairing is kept.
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

const UDID = '00008110-000A1B2C3D4E5F60';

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
  assert.deepStrictEqual(raw, [{ udid: UDID, name: 'Kid', model: '', ios: '', identifier: '', ip: '192.168.1.5', ip_at: 7,
    how: 'typed', seen: 0, paired_at: 0 }]);
});

/** A stand-in mDNSResponder: answers a PTR question for _remotepairing._tcp
 *  with PTR, SRV, TXT and A records (or only the PTR, then SRV and TXT when
 *  asked for the instance). */
async function responder(identifier, ip, port, split = false) {
  const s = dgram.createSocket('udp4');
  await new Promise(r => s.bind(0, '127.0.0.1', r));
  const instance = 'a1b2c3d4e5f6._remotepairing._tcp.local', host = 'Other-iPhone.local';
  const asked = [];
  s.on('message', (packet, rinfo) => {
    const [, questions] = mdns.parse(packet);
    asked.push(questions.map(q => [q[0], q[1]]));
    const txt = Buffer.concat(['identifier=' + identifier, 'authTag=AAAA', 'ver=26'].map(e => {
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
  assert.deepStrictEqual(await session.browse(0.5, ['127.0.0.1']), [{ identifier: '5F2C1A4E-BEEF', ip: '192.168.1.50', port: 49152,
    instance: 'a1b2c3d4e5f6._remotepairing._tcp.local' }]);
  r.close();
  r = await responder('ID-2', '192.168.1.60', 50111, true);
  mdns.PORT = r.port;
  const found = await session.browse(0.4, ['127.0.0.1']);
  assert.deepStrictEqual(found.map(f => [f.identifier, f.ip, f.port]), [['ID-2', '127.0.0.1', 50111]]);
  assert.deepStrictEqual(r.asked[1], [['a1b2c3d4e5f6._remotepairing._tcp.local', mdns.SRV],
    ['a1b2c3d4e5f6._remotepairing._tcp.local', mdns.TXT]]);
  r.close();
  netinfo.discover = async () => ({ wifi: null, inets: [] });
  assert.deepStrictEqual(await session.browse(0.2, ['127.0.0.1']), []);
  assert.deepStrictEqual([...await session.ownAddresses()], []);
});

test('the other iPhone is found again by its identifier, or said not to answer', async t => {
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
    swap(session, 'browse', async () => [{ identifier: 'ID-ELSE', ip: '127.0.0.1', port: 1, instance: 'x' },
      { identifier: 'ID-OTHER', ip: '127.0.0.1', port, instance: 'y' }]),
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
    swap(session, 'browse', async () => [{ identifier: 'ID-ELSE', ip: '192.168.1.66', port: 49152, instance: 'x' },
      { identifier: 'ID-NEW', ip: '192.168.1.77', port: 49152, instance: 'y' }]),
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
    { identifier: 'ID-11111111', ip: '192.168.1.70', port: 49152, instance: 'a' },
    { identifier: 'ME', ip: '192.168.1.127', port: 49152, instance: 'b' },
    { identifier: 'STRANGER', ip: '192.168.1.90', port: 49152, instance: 'c' }]));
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
