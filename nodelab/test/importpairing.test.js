'use strict';
// Tools › Pairing › Import pairing file and the pairing popup's, as siboot X for iSH has them (app.rs
// import_pairing, pairing_question), and Tools › Devices' days left as the iPhone's profiles say: the a-Shell
// build's tests/test_devices.py, ImportPairing and Expiry.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');

require('./helpers');   // a scratch SIBOOTX_HOME
const state = require('../src/state');
const devices = require('../src/devices');
const install = require('../src/install');
const plist = require('../src/plist');
const appMod = require('../src/app');
const web = require('../src/web');
const flow = require('../src/pairing/flow');
const identity = require('../src/pairing/identity');

const { App, Failure, Cancelled } = appMod;

function clean() {
  for (const name of [devices.TARGET, devices.REGISTRY, 'pairing.plist', 'installed.json', 'device-port', 'imported.plist',
    'imported-name']) {
    try { fs.unlinkSync(state.path(name)); } catch (e) { /* none */ }
  }
  state.removeTree(state.path(devices.DIR));
}

function record(udid = '00008120-0011223344556677', name = "Nick's iPhone") {
  return new identity.PairingRecord(identity.HostIdentity.generate(),
    new identity.Peer(udid, '5F2C1A4E-0000-4000-8000-00000000BEEF', name, 'iPhone15,2', Buffer.alloc(16, 0x6b), Buffer.alloc(32, 0x70)));
}
const b64 = data => Buffer.from(data).toString('base64');

function fresh() {
  clean();
  const siboot = new App();
  siboot.status = () => {};
  return siboot;
}

test("a pairing file kept in place of this iPhone's", () => {
  const siboot = fresh();
  const r = record();
  Object.assign(siboot.i.device, { udid: '00008120-OLD', ios: '18.5' });
  assert.strictEqual(siboot.importPairing(b64(r.toXml()))[0].peer.name, "Nick's iPhone");
  assert.strictEqual(siboot.i.device.ios, '', "another iPhone's: read at the next connection");
  const kept = flow.loadRecord('');
  assert.deepStrictEqual([kept.host.identifier, kept.peer.udid], [r.host.identifier, '00008120-0011223344556677']);
  const d = siboot.i.device;
  assert.deepStrictEqual([d.paired, d.udid, d.name, d.model], [true, '00008120-0011223344556677', "Nick's iPhone", 'iPhone15,2']);
  // One from elsewhere (LL Pair, SideStore) has only our side: it's enough.
  assert.strictEqual(siboot.importPairing(b64(plist.dumps(r.host.baseDict())) + '\n')[0].peer.name, '');
  assert.strictEqual(flow.loadRecord('').host.identifier, r.host.identifier);
});

test("what isn't one", () => {
  const siboot = fresh();
  for (const [data, words] of [['not base64!', "couldn't be read"], [b64('hello'), "isn't a pairing file"],
    [b64('<?xml version="1.0"?><plist><dict><key>HostID</key><string>x</string></dict></plist>'), "isn't a pairing file"],
    ['A'.repeat(1500000), "couldn't be read"], [null, "couldn't be read"]]) {
    assert.throws(() => siboot.importPairing(data), e => e instanceof Failure && e.message.includes(words));
  }
  assert.strictEqual(flow.loadRecord(''), null);
});

test('from the pairing popup, with no network', async () => {
  const siboot = fresh();
  const r = record();
  const asked = [];
  siboot.ask = async (kind, title, o) => { asked.push({ kind, title, ...o }); return { import: b64(r.toXml()) }; };
  const refuse = async () => { throw new Error('no network check for a pairing file'); };
  siboot.pairingNetwork = refuse;
  siboot.checkRoute = refuse;
  assert.strictEqual(await siboot.pairAgain(), "Paired with Nick's iPhone.");
  assert.strictEqual(asked[0].import, true);
  assert.strictEqual(asked[0].button, 'Start pairing');
  assert.match(asked[0].notes[asked[0].notes.length - 1], /Import a pairing file instead/);
  assert.strictEqual(flow.loadRecord('').peer.name, "Nick's iPhone");
  // Start pairing still checks the network first, then Loopback (Tools › Pairing).
  const checked = [];
  siboot.ask = async () => true;
  siboot.pairingNetwork = async () => { checked.push('wifi'); throw new Failure('Pairing needs Wi-Fi'); };
  siboot.checkRoute = async () => { checked.push('route'); };
  await assert.rejects(siboot.pairAgain(), Failure);
  assert.deepStrictEqual(checked, ['wifi']);
  // Closed: cancelled.
  siboot.ask = async () => null;
  await assert.rejects(siboot.pairNow(), Cancelled);
});

test('the page action', async () => {
  const siboot = fresh();
  const r = record();
  assert.deepStrictEqual(await web.action(siboot, { action: 'import_pairing', data: b64(r.toXml()) }, null),
    { ok: true, message: "Imported pairing file (Nick's iPhone). siboot X connects with it from now on." });
  assert.deepStrictEqual(await web.action(siboot, { action: 'import_pairing', name: 'rp.plist',
    data: b64(plist.dumps(identity.HostIdentity.generate().baseDict())) }, null),
    { ok: true, message: 'Imported rp.plist. siboot X connects with it from now on.' });
  assert.strictEqual((await web.action(siboot, { action: 'import_pairing', data: 'x' }, null)).ok, false);
  // Not while siboot X works with the pairing it would replace.
  siboot.busy = () => true;
  assert.deepStrictEqual(await web.action(siboot, { action: 'import_pairing', data: b64(r.toXml()) }, null),
    { ok: false, message: appMod.BUSY });
});

test("Tools › Devices' days left: the iPhone's profiles win", () => {
  clean();
  const now = install.now();
  install.save([new install.Installed({ bundle_id: 'com.a.TEAM', name: 'A', expires: now - 3 * 86400 }),
    new install.Installed({ bundle_id: 'com.b.TEAM', name: 'B', expires: now + 86400 }),
    new install.Installed({ bundle_id: 'com.c.TEAM', name: 'C', expires: now - 60 })]);
  const listed = [{ bundle_id: 'com.a.TEAM', expires: now + 5 * 86400 + 60 }, { bundle_id: 'com.b.TEAM', expires: now + 86400 },
    { bundle_id: 'com.c.TEAM', expires: 0 }];
  assert.strictEqual(appMod.syncExpiry(install.installed(), listed), true);
  const got = Object.fromEntries(install.installed().map(e => [e.bundle_id, e.expires]));
  assert.deepStrictEqual(got, { 'com.a.TEAM': now + 5 * 86400 + 60, 'com.b.TEAM': now + 86400, 'com.c.TEAM': now - 60 });
  assert.strictEqual(appMod.syncExpiry(install.installed(), listed), false);
  const view = new App().devicesView().this.apps;
  assert.deepStrictEqual(Object.fromEntries(view.map(a => [a.bundle_id, a.days])), { 'com.a.TEAM': 5, 'com.b.TEAM': 1, 'com.c.TEAM': 0 });
});
