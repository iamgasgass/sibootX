'use strict';
// How each app is signed (ashell/tests/test_siboot.py, Install).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const nodeCrypto = require('crypto');
const install = require('../src/install');
const catalog = require('../src/catalog');
const portal = require('../src/apple/portal');
const plist = require('../src/plist');
const p12 = require('../src/sign/p12');
const der = require('../src/der');
const state = require('../src/state');
const png = require('../src/png');
const bundle = require('../src/sign/bundle');

const ident = h.selfSigned();
const cert = ident && new portal.DevCert(ident.leaf, ident.key, 'SERIAL123456', 'MACHINE-ID');
const realChain = install.chain;

/** The developer portal as a free team's. Increased Memory Limit is in the profile of an App ID it was turned on
 *  for (`memory`: 'had' an App ID that had it already, 'dropped' a profile that comes without it all the same). */
class FakePortal {
  constructor(refuseMemory = false, memory = '') { this.refuseMemory = refuseMemory; this.memory = memory; this.calls = []; this.granted = new Set(); }
  async addAppId(team, identifier, name) { this.calls.push(['addAppId', identifier, name]); return new portal.AppId('ID-' + identifier, identifier, name, {}, 0); }
  async addCapability(team, app, capability) {
    this.calls.push(['addCapability', app.identifier, capability]);
    if (this.refuseMemory) throw new portal.PortalError('not for you');
    this.granted.add(app.identifier);
  }
  async groupId(team, group) { this.calls.push(['groupId', group]); return 'GRP-' + group; }
  async assignGroup(team, app, groupId) { this.calls.push(['assignGroup', app.identifier, groupId]); return true; }
  async profile(team, app) {
    const p = { Entitlements: { 'application-identifier': `${team}.${app.identifier}`, 'get-task-allow': true },
      ExpirationDate: new Date(Date.UTC(2030, 0, 2, 3, 4, 5)), DeveloperCertificates: [cert.der] };
    if ((this.granted.has(app.identifier) || this.memory === 'had') && this.memory !== 'dropped') {
      p.Entitlements[install.INCREASED_MEMORY_ENTITLEMENT] = true;
    }
    return Buffer.concat([Buffer.from('cms-head'), plist.dumps(p), Buffer.from('cms-tail')]);
  }
}

async function sign(files, { build = null, refuseMemory = false, teamFree = true, appIds = [], opts = null, memory = '' } = {}) {
  const src = await h.makeIpa(require('path').join(h.scratch('in'), 'in.ipa'), files);
  const fake = new FakePortal(refuseMemory, memory);
  const team = new portal.Team('TEAM123456', 'Test', '', teamFree);
  const ctx = new install.Context(fake, team, '00008140-TEST', 'Test iPhone', async () => null, () => {}, () => {});
  const sh = new install.Shared(cert, [...appIds]);
  const record = h.record();
  const prepared = await install.sign(ctx, sh, src, build, record, opts);
  return { prepared, fake, out: h.unzip(prepared.ipa), record };
}

const APP_WITH_WIDGET = [
  ['Payload/Emu.app/Info.plist', h.info('com.example.emu', 'Emu'), 0o644],
  ['Payload/Emu.app/Emu', h.macho(0x8000), 0o755],
  ['Payload/Emu.app/PlugIns/W.appex/Info.plist', h.info('com.example.emu.Widget', 'W'), 0o644],
  ['Payload/Emu.app/PlugIns/W.appex/W', h.macho(0x8000), 0o755]];
const app = (id, name) => [[`Payload/${name}.app/Info.plist`, h.info(id, name), 0o644], [`Payload/${name}.app/${name}`, h.macho(0x8000), 0o755]];
const open = (pairing, machine) => {
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', nodeCrypto.createHash('sha256').update(machine).digest(), pairing.subarray(0, 12));
  d.setAuthTag(pairing.subarray(pairing.length - 16));
  return Buffer.concat([d.update(pairing.subarray(12, pairing.length - 16)), d.final()]);
};

const opt = { skip: !ident };
test.before(() => { install.chain = () => []; }); // a test certificate chains to no Apple CA
test.after(() => { install.chain = realChain; });

test('extensions go under the app; the pairing is sealed for AltStore; Apple’s certificates chain', () => {
  assert.strictEqual(install.newIdentifier('com.SideStore.SideStore', 'T1'), 'com.SideStore.SideStore.T1');
  assert.strictEqual(install.newIdentifier('com.a.b.T1', 'T1'), 'com.a.b.T1');
  const apps = [['A', 'com.a.b'], ['A/1', 'x.y.ui'], ['A/2', 'com.a.b.ui'], ['A/3', 'z.ui'], ['A/4', 'com.a.b.Widget'],
    ['A/5', 'org.other.Lone']].map(([dir, id]) => ({ dir, id }));
  assert.deepStrictEqual(install.identifiers(apps, apps[0], 'com.a.b.T1'), { A: 'com.a.b.T1', 'A/1': 'com.a.b.T1.ui2',
    'A/2': 'com.a.b.T1.ui', 'A/3': 'com.a.b.T1.ui3', 'A/4': 'com.a.b.T1.Widget', 'A/5': 'com.a.b.T1.Lone' });
  const sealed = install.sealPairing(Buffer.from('pairing'), 'MACHINE');
  assert.strictEqual(sealed.length, 12 + 7 + 16);
  assert.strictEqual(open(sealed, 'MACHINE').toString(), 'pairing');
  const resources = require('../src/resources');
  for (const name of install.INTERMEDIATES) {
    const i = der.certInfo(resources.get('certs/' + name));
    assert.ok(install.ROOTS.some(r => der.certInfo(resources.get('certs/' + r)).subject.equals(i.issuer)), name);
  }
  assert.strictEqual(install.date(0), '1970-01-01');
  assert.strictEqual(install.appIdName('com.a.emu', 'com.a.emu.T', 'com.a.emu.T', 'Emu', 'T'), 'Emu');
  assert.strictEqual(install.appIdName('com.a.emu', 'com.a.emu2.T', 'com.a.emu2.T', 'Emu', 'T'), 'Emu');
  assert.strictEqual(install.appIdName('com.a.emu', 'com.me.x.T', 'com.me.x.T.W', 'W', 'T'), 'XC com me x W');
});

test("install options as BariStore's", opt, async () => {
  let { prepared, fake, out } = await sign(APP_WITH_WIDGET, { opts: new install.Options(true, false, '', 'com.me.emulator') });
  assert.strictEqual(prepared.bundleId, 'com.me.emulator.TEAM123456');
  assert.ok(!Object.keys(out).some(n => n.includes('PlugIns/')));
  assert.ok(!fake.calls.some(c => c[0] === 'addCapability'));
  assert.strictEqual(plist.loads(out['Payload/Emu.app/Info.plist']).CFBundleIdentifier, 'com.me.emulator.TEAM123456');
  ({ prepared, fake, out } = await sign(APP_WITH_WIDGET));
  assert.strictEqual(prepared.bundleId, 'com.example.emu.TEAM123456');
  assert.ok(Object.keys(out).some(n => n.includes('PlugIns/W.appex/W')));
  assert.ok(fake.calls.some(c => c.join() === ['addCapability', 'com.example.emu.TEAM123456', 'INCREASED_MEMORY_LIMIT'].join()));
});

test('use main profile and its alternative', opt, async () => {
  let { prepared, fake } = await sign(APP_WITH_WIDGET);
  assert.deepStrictEqual(fake.calls.filter(c => c[0] === 'addAppId').map(c => c[1]), ['com.example.emu.TEAM123456']);
  assert.deepStrictEqual([prepared.extIds, prepared.extensions], [[], 1]);
  ({ prepared, fake } = await sign(APP_WITH_WIDGET, { opts: new install.Options(false, true, '', '', '', false) }));
  assert.deepStrictEqual(fake.calls.filter(c => c[0] === 'addAppId').map(c => c[1]), ['com.example.emu.TEAM123456', 'com.example.emu.TEAM123456.Widget']);
  assert.deepStrictEqual(prepared.extIds, ['com.example.emu.TEAM123456.Widget']);
  assert.ok(fake.calls.some(c => c.join() === ['assignGroup', 'com.example.emu.TEAM123456.Widget', 'GRP-group.com.example.emu.TEAM123456'].join()));
  const nine = Array.from({ length: 9 }, (_, n) => new portal.AppId(String(n), `com.x${n}.TEAM123456`, 'X', {}, 1900000000 + n));
  await assert.rejects(sign(APP_WITH_WIDGET, { appIds: nine, opts: new install.Options(false, true, '', '', '', false) }),
    e => e instanceof install.InstallError && /needs 2, 1 of 10/.test(e.message) && /Use main profile needs only one/.test(e.message));
});

test("an icon of the user's", opt, async () => {
  const icons = require('../src/icons');
  const name = icons.saveCustomIcon(png.encode(64, 64, Buffer.alloc(64 * 64 * 3, 90)));
  const { out } = await sign(APP_WITH_WIDGET, { opts: new install.Options(false, true, name) });
  const i = plist.loads(out['Payload/Emu.app/Info.plist']);
  assert.deepStrictEqual(i.CFBundleIcons.CFBundlePrimaryIcon.CFBundleIconFiles, ['SibootXIcon60x60']);
  for (const [f, px] of bundle.ICON_FILES) assert.deepStrictEqual(png.sizeOf(out['Payload/Emu.app/' + f]), [px, px], f);
  await assert.rejects(sign(APP_WITH_WIDGET, { opts: new install.Options(false, true, '0'.repeat(24) + '.png') }), install.InstallError);
});

test('LiveContainer2 made as LiveContainer makes it', opt, async () => {
  const lc = [['Payload/LiveContainer.app/Info.plist', h.info('com.kdt.livecontainer', 'LiveContainer', { CFBundleURLTypes: [{ CFBundleURLSchemes: ['livecontainer'] }] }), 0o644],
    ['Payload/LiveContainer.app/LiveContainer', h.macho(0x8000), 0o755],
    ['Payload/LiveContainer.app/PlugIns/X.appex/Info.plist', h.info('com.kdt.livecontainer.X', 'X'), 0o644],
    ['Payload/LiveContainer.app/PlugIns/X.appex/X', h.macho(0x8000), 0o755]];
  const { prepared, out } = await sign(lc, { opts: new install.Options(false, true, '', '', 'LiveContainer2') });
  assert.strictEqual(prepared.bundleId, 'com.kdt.LiveContainer2.TEAM123456');
  const i = plist.loads(out['Payload/LiveContainer.app/Info.plist']);
  assert.deepStrictEqual([i.CFBundleDisplayName, i.CFBundleExecutable, i.CFBundleURLTypes[0].CFBundleURLSchemes], ['LiveContainer2', 'LiveContainer2', ['livecontainer2']]);
  assert.strictEqual(i.PrimaryLiveContainerTeamId, 'TEAM123456');
  assert.ok('Payload/LiveContainer.app/LiveContainer2' in out);
  assert.ok(!Object.keys(out).some(n => n.includes('PlugIns/')));
  await assert.rejects(sign(APP_WITH_WIDGET, { opts: new install.Options(false, true, '', '', 'LiveContainer3') }), install.InstallError);
});

test('options are kept with the app', () => {
  assert.strictEqual(install.customIdentifier('com.me.app', 'TEAM123456'), 'com.me.app.TEAM123456');
  assert.strictEqual(install.customIdentifier('com.me.app.TEAM123456', 'TEAM123456'), 'com.me.app.TEAM123456');
  for (const bad of ['app', '.com.me', 'com..me', 'com.me app', 'com.mè.app']) assert.throws(() => install.customIdentifier(bad, 'TEAM123456'), install.InstallError);
  const e = new install.Installed({ bundle_id: 'a.b.T', options: { remove_extensions: true, icon: 'x.png', name: 'Mia', any_device: true, min_ios: '17.0' } });
  const back = new install.Installed(JSON.parse(JSON.stringify(e.json())));
  assert.deepStrictEqual(back.options.json(), { remove_extensions: true, increased_memory: true, icon: 'x.png', app_id: '', copy: '', main_profile: true,
    name: 'Mia', any_device: true, file_sharing: false, min_ios: '17.0' });
  const old = new install.Installed({ bundle_id: 'a.b.T' });
  assert.deepStrictEqual([old.options.removeExtensions, old.options.increasedMemory], [false, true]);
  state.saveSettings({ increased_memory: false });
  assert.strictEqual(install.Options.defaults().increasedMemory, false);
  assert.strictEqual(install.Options.of({ increased_memory: true }, state.settings()).increasedMemory, true);
  state.saveSettings({ increased_memory: true });
});

test('SideStore is set up as AltServer does', opt, async () => {
  const { prepared, fake, out } = await sign([...app('com.SideStore.SideStore', 'SideStore'),
    ['Payload/SideStore.app/PlugIns/W.appex/Info.plist', h.info('com.SideStore.SideStore.Widget', 'W'), 0o644],
    ['Payload/SideStore.app/PlugIns/W.appex/W', h.macho(0x8000), 0o755]]);
  assert.deepStrictEqual([prepared.bundleId, prepared.build], ['com.SideStore.SideStore.TEAM123456', catalog.SIDESTORE]);
  assert.strictEqual(prepared.expires, Date.UTC(2030, 0, 2, 3, 4, 5) / 1000);
  assert.deepStrictEqual(fake.calls.filter(c => c[0] === 'addAppId').map(c => c[1]), ['com.SideStore.SideStore.TEAM123456']);
  assert.ok(!fake.calls.some(c => c[0] === 'addCapability'));
  assert.ok(fake.calls.some(c => c[0] === 'groupId' && c[1] === 'group.com.SideStore.SideStore.TEAM123456'));
  const main = plist.loads(out['Payload/SideStore.app/Info.plist']), widget = plist.loads(out['Payload/SideStore.app/PlugIns/W.appex/Info.plist']);
  assert.strictEqual(main.CFBundleIdentifier, 'com.SideStore.SideStore.TEAM123456');
  assert.strictEqual(widget.CFBundleIdentifier, 'com.SideStore.SideStore.TEAM123456.Widget');
  assert.deepStrictEqual(main.ALTAppGroups, ['group.com.SideStore.SideStore.TEAM123456']);
  assert.deepStrictEqual(widget.ALTAppGroups, ['group.com.SideStore.SideStore.TEAM123456']);
  assert.strictEqual(main.ALTCertificateID, 'SERIAL123456');
  assert.ok(p12.openP12(out['Payload/SideStore.app/ALTCertificate.p12'], 'MACHINE-ID')[0].equals(cert.der));
});

test('AltStore gets its device and the sealed pairing', opt, async () => {
  const { out, record } = await sign(app('com.rileytestut.AltStore', 'AltStore'));
  assert.strictEqual(plist.loads(out['Payload/AltStore.app/Info.plist']).ALTDeviceID, '00008140-TEST');
  assert.ok(open(out['Payload/AltStore.app/ALTPairingFile.dat'], 'MACHINE-ID').equals(record.remoteOnlyXml()));
});

test('LiveContainer with SideStore inside', opt, async () => {
  const { prepared, fake, out } = await sign([...app('com.kdt.livecontainer', 'LiveContainer'),
    ['Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist', h.info('com.SideStore.SideStore', 'SideStore'), 0o644],
    ['Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore', h.macho(0x8000), 0o755]]);
  assert.strictEqual(prepared.build, catalog.LIVECONTAINER);
  assert.strictEqual(prepared.sidestoreExecutable, 'Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore');
  assert.ok(fake.calls.some(c => c[0] === 'groupId' && c[1] === 'group.com.SideStore.SideStore.TEAM123456'));
  assert.strictEqual(plist.loads(out['Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist']).ALTCertificateID, 'SERIAL123456');
  assert.ok('Payload/LiveContainer.app/Frameworks/SideStore.framework/ALTCertificate.p12' in out);
  assert.ok(!('ALTCertificateID' in plist.loads(out['Payload/LiveContainer.app/Info.plist'])));
});

test('Madeira needs Increased Memory Limit and no group', opt, async () => {
  const files = app('com.willfaust.madeora', 'Madeira');
  const { fake, prepared: madeira } = await sign(files);
  assert.ok(fake.calls.some(c => c.join() === ['addCapability', 'com.willfaust.madeora.TEAM123456', 'INCREASED_MEMORY_LIMIT'].join()));
  assert.ok(!fake.calls.some(c => c[0] === 'groupId'));
  assert.strictEqual(madeira.increasedMemory, true);
  assert.strictEqual(madeira.memoryRefused, '');
  await assert.rejects(sign(files, { refuseMemory: true }), /Apple refused Increased Memory Limit, which Madeira needs \(not for you\)/);
  // Judged by the profile: an App ID that has it already goes on, whatever Apple answered...
  assert.strictEqual((await sign(files, { refuseMemory: true, memory: 'had' })).prepared.increasedMemory, true);
  // ...and one Apple accepted it for but whose profile came without it stops.
  await assert.rejects(sign(files, { memory: 'dropped' }), /came without Increased Memory Limit/);
  // Another app goes on without it, Apple's words kept for the note.
  const { prepared } = await sign(app('com.example.a', 'A'), { refuseMemory: true });
  assert.strictEqual(prepared.bundleId, 'com.example.a.TEAM123456');
  assert.strictEqual(prepared.increasedMemory, false);
  assert.strictEqual(prepared.memoryRefused, 'not for you');
  const { memoryNote } = require('../src/app');
  assert.strictEqual(memoryNote(prepared), "Apple didn't add Increased Memory Limit to its profile (not for you).");
  assert.strictEqual(memoryNote(new install.Prepared({})), "Apple didn't add Increased Memory Limit to its profile.");
});

test('a free team out of App IDs', opt, async () => {
  const full = Array.from({ length: 10 }, (_, n) => new portal.AppId(String(n), `com.x${n}.TEAM123456`, 'X', {}, 1900000000 + n));
  await assert.rejects(sign(app('com.example.a', 'A'), { appIds: full }), /all 10 App IDs/);
  const sh = new install.Shared(cert, full.slice(0, 7));
  const team = new portal.Team('TEAM123456', 'Test', '', true);
  assert.deepStrictEqual(install.appIdCost(sh, 'com.example.a', team), [1, 3, 1900000000]);
  assert.strictEqual(install.appIdCost(sh, 'com.x1', team), null);
  assert.strictEqual(install.appIdCost(sh, 'com.example.a', new portal.Team('T', '', '', false)), null);
});
