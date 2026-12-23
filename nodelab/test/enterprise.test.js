'use strict';
// An enterprise certificate (ashell/tests/test_siboot.py, Enterprise).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const enterprise = require('../src/enterprise');
const install = require('../src/install');
const plist = require('../src/plist');
const state = require('../src/state');
const p12 = require('../src/sign/p12');

const UDID = '00008140-TEST';
const ident = h.selfSigned();
const opt = { skip: !ident };
const p12Data = ident && p12.pkcs12(ident.leaf, ident.key, 'secret', 'Test');

function profile(cert, change = {}) {
  const d = { TeamIdentifier: ['ENTTEAM123'], TeamName: 'Example Corp', ProvisionsAllDevices: true, DeveloperCertificates: [cert],
    ExpirationDate: new Date(Date.now() + 300 * 86400e3),
    Entitlements: { 'application-identifier': 'ENTTEAM123.*', 'keychain-access-groups': ['ENTTEAM123.*'], 'get-task-allow': false,
      'com.apple.developer.team-identifier': 'ENTTEAM123' }, ...change };
  return Buffer.concat([Buffer.from([0x30, 0x80]), plist.dumps(d), Buffer.from([0, 0])]);
}

const APP_WITH_WIDGET = [
  ['Payload/Emu.app/Info.plist', h.info('com.example.emu', 'Emu'), 0o644],
  ['Payload/Emu.app/Emu', h.macho(0x8000), 0o755],
  ['Payload/Emu.app/PlugIns/W.appex/Info.plist', h.info('com.example.emu.Widget', 'W'), 0o644],
  ['Payload/Emu.app/PlugIns/W.appex/W', h.macho(0x8000), 0o755]];

async function sign(ent, opts = new install.Options()) {
  const src = await h.makeIpa(path.join(h.scratch('ent'), 'in.ipa'), APP_WITH_WIDGET);
  const prepared = await enterprise.sign(ent, src, null, opts, () => {}, () => {});
  return { prepared, out: h.unzip(prepared.ipa) };
}

const realChain = install.chain;
test.before(() => { install.chain = () => []; });
test.after(() => { install.chain = realChain; });
test.afterEach(() => enterprise.forget());

test('refused: wrong password, another certificate, expired, another iPhone, no profile', opt, () => {
  const other = h.selfSigned();
  const cases = [['wrong', profile(ident.leaf), 'Wrong password'], ['secret', profile(other.leaf), "wasn't made for this certificate"],
    ['secret', profile(ident.leaf, { ExpirationDate: new Date(Date.UTC(2020, 0, 1)) }), 'expired'],
    ['secret', profile(ident.leaf, { ProvisionsAllDevices: false, ProvisionedDevices: ['other'] }), "doesn't include this iPhone"],
    ['secret', profile(ident.leaf, { ProvisionsAllDevices: false }), 'App Store profile'],
    ['secret', profile(ident.leaf, { Platform: ['OSX'] }), "isn't for iOS"],
    ['secret', Buffer.from('not a profile'), "isn't a provisioning profile"]];
  for (const [password, prof, words] of cases) {
    assert.throws(() => enterprise.save(p12Data, password, prof, UDID), e => e instanceof enterprise.EnterpriseError && e.message.includes(words), words);
  }
  assert.strictEqual(enterprise.load(), null);
  enterprise.save(p12Data, 'secret', profile(ident.leaf, { ProvisionsAllDevices: false, ProvisionedDevices: [UDID] }), UDID);
  assert.ok(enterprise.load());
});

test('every app signed with the profile', opt, async () => {
  const ent = enterprise.save(p12Data, 'secret', profile(ident.leaf), UDID);
  const again = enterprise.load();
  assert.deepStrictEqual([again.team, again.appId, again.serial, again.oneApp()], ['ENTTEAM123', '*', ent.serial, false]);
  let { prepared, out } = await sign(again);
  assert.strictEqual(prepared.bundleId, 'com.example.emu.ENTTEAM123');
  assert.strictEqual(prepared.certSerial, ent.serial);
  assert.strictEqual(prepared.expires, ent.until());
  assert.ok(out['Payload/Emu.app/embedded.mobileprovision'].equals(ent.profile));
  assert.strictEqual(plist.loads(out['Payload/Emu.app/PlugIns/W.appex/Info.plist']).CFBundleIdentifier, 'com.example.emu.ENTTEAM123.Widget');
  ({ prepared } = await sign(again, new install.Options(false, true, '', 'com.example.emu.TEAM123456')));
  assert.strictEqual(prepared.bundleId, 'com.example.emu.TEAM123456');
  assert.strictEqual(again.json().team_name, 'Example Corp');
});

test('a prefix profile and a one-app profile', opt, async () => {
  let ent = enterprise.save(p12Data, 'secret', profile(ident.leaf, { Entitlements: { 'application-identifier': 'ENTTEAM123.com.corp.*' } }), UDID);
  let { prepared, out } = await sign(ent);
  assert.strictEqual(prepared.bundleId, 'com.corp.com.example.emu.ENTTEAM123');
  ({ prepared } = await sign(ent, new install.Options(false, true, '', 'com.corp.emu')));
  assert.strictEqual(prepared.bundleId, 'com.corp.emu');
  ent = enterprise.save(p12Data, 'secret', profile(ident.leaf, { Entitlements: { 'application-identifier': 'ENTTEAM123.com.corp.one' } }), UDID);
  assert.ok(ent.oneApp());
  ({ prepared, out } = await sign(ent));
  assert.strictEqual(prepared.bundleId, 'com.example.emu.ENTTEAM123');
  assert.strictEqual(plist.loads(out['Payload/Emu.app/PlugIns/W.appex/Info.plist']).CFBundleIdentifier, 'com.example.emu.ENTTEAM123.Widget');
  for (const exe of ['Payload/Emu.app/Emu', 'Payload/Emu.app/PlugIns/W.appex/W']) assert.ok(out[exe].includes('<string>ENTTEAM123.com.corp.one</string>'), exe);
  ({ prepared } = await sign(ent, new install.Options(false, true, '', 'com.example.emu.ENTTEAM123')));
  assert.strictEqual(prepared.bundleId, 'com.example.emu.ENTTEAM123');
});

test('the Apple ID signs while the certificate is kept', opt, () => {
  const ent = enterprise.save(p12Data, 'secret', profile(ident.leaf), UDID);
  assert.strictEqual(ent.json().in_use, true);
  enterprise.use('');
  assert.strictEqual(enterprise.load(), null);
  assert.deepStrictEqual(enterprise.kept().map(e => e.json().in_use), [false]);
  enterprise.use(ent.id);
  assert.strictEqual(enterprise.load().serial, ent.serial);
  enterprise.use('');
  enterprise.save(p12Data, 'secret', profile(ident.leaf), UDID);
  assert.ok(enterprise.load(), 'one just chosen signs');
});

test('several certificates are kept, and one signs', opt, () => {
  const other = h.selfSigned();
  const first = enterprise.save(p12Data, 'secret', profile(ident.leaf), UDID);
  const second = enterprise.save(p12.pkcs12(other.leaf, other.key, '', 'T'), '',
    profile(other.leaf, { TeamIdentifier: ['OTHERTEAM1'], Entitlements: { 'application-identifier': 'OTHERTEAM1.*' } }), UDID);
  assert.deepStrictEqual(enterprise.kept().map(e => e.id).sort(), [first.id, second.id].sort());
  assert.strictEqual(enterprise.load().team, 'OTHERTEAM1', 'the one just added signs');
  enterprise.use(first.id);
  assert.strictEqual(enterprise.load().id, first.id);
  assert.strictEqual(enterprise.kept().filter(e => e.json().in_use).length, 1);
  // A renewed profile for the same App ID takes the old one's place.
  enterprise.use(second.id);
  const later = new Date(Date.UTC(2040, 0, 1));
  assert.strictEqual(enterprise.save(p12Data, 'secret', profile(ident.leaf, { ExpirationDate: later }), UDID).id, first.id);
  assert.strictEqual(enterprise.kept().length, 2);
  assert.strictEqual(enterprise.load().plist.ExpirationDate.getTime(), later.getTime());
  // One not in use goes, and the one that signs stays; nothing outside the folder is ever deleted.
  for (const id of [second.id, '../enterprise', '']) enterprise.remove(id);
  assert.deepStrictEqual([enterprise.load().id, enterprise.kept().length], [first.id, 1]);
  enterprise.remove(first.id);
  assert.deepStrictEqual([enterprise.load(), enterprise.kept()], [null, []]);
});

test('the one certificate kept before moves to a folder of its own', opt, () => {
  for (const off of [false, true]) {
    const ent = enterprise.save(p12Data, 'secret', profile(ident.leaf), UDID);
    const top = state.path('enterprise'), own = path.join(top, ent.id);
    for (const name of fs.readdirSync(own)) fs.renameSync(path.join(own, name), path.join(top, name));
    fs.rmdirSync(own);
    fs.rmSync(path.join(top, 'selected'));
    if (off) state.writePrivate(path.join(top, 'off'), Buffer.alloc(0));
    assert.deepStrictEqual(enterprise.kept().map(e => e.id), [ent.id]);
    assert.strictEqual(enterprise.load() === null, off);
    assert.deepStrictEqual(fs.readdirSync(top).sort(), [ent.id, ...(off ? [] : ['selected'])].sort());
    enterprise.forget();
  }
});

test('SideStore only with its app group', opt, async () => {
  const make = async groups => {
    const ent = enterprise.save(p12Data, 'secret', profile(ident.leaf, { Entitlements: { 'application-identifier': 'ENTTEAM123.*',
      ...(groups ? { 'com.apple.security.application-groups': groups } : {}) } }), UDID);
    const src = await h.makeIpa(path.join(h.scratch('ent'), 'ss.ipa'), [
      ['Payload/SideStore.app/Info.plist', h.info('com.SideStore.SideStore', 'SideStore'), 0o644],
      ['Payload/SideStore.app/SideStore', h.macho(0x8000), 0o755]]);
    return enterprise.sign(ent, src, null, new install.Options(), () => {}, () => {});
  };
  await assert.rejects(make(null), /has no SideStore app group/);
  await assert.rejects(make(['group.com.other']), /has no SideStore app group/);
  assert.strictEqual((await make(['group.com.SideStore.SideStore.ENTTEAM123'])).originalId, 'com.SideStore.SideStore');
});

// The page's reader, the same in the three builds.
const zlib = require('zlib');
const vm = require('vm');
const fs = require('fs');
function zipOf(files) {
  const u16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; }, u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const locals = [], central = [];
  let at = 0;
  for (const [name, data, how] of files) {
    const n = Buffer.from(name), body = how ? zlib.deflateRawSync(data) : data;
    const same = [u16(20), u16(0), u16(how), u16(0), u16(0x21), u32(0), u32(body.length), u32(data.length), u16(n.length)];
    const local = Buffer.concat([u32(0x04034b50), ...same, u16(3), n, Buffer.from('xyz'), body]);
    central.push(Buffer.concat([u32(0x02014b50), u16(0x314), ...same, u16(0), u16(0), u16(0), u16(0), u32(0), u32(at), n]));
    locals.push(local);
    at += local.length;
  }
  const dir = Buffer.concat(central);
  return Buffer.concat([...locals, dir, u32(0x06054b50), u16(0), u16(0), u16(files.length), u16(files.length), u32(dir.length), u32(at), u16(0)]);
}
for (const build of ['ashell/sibootx', 'nodelab/src', 'rootshell/src']) {
  test('a certificate zip, read by the page: ' + build, async () => {
    const page = fs.readFileSync(path.join(__dirname, '..', '..', build, 'web.html'), 'utf8');
    const code = page.slice(page.indexOf("/** The password a certificate seller's readme"), page.indexOf('/** The .p12, its password, then the .mobileprovision'));
    const { read, readme } = vm.runInNewContext(code + '; ({ read: certificateZip, readme: readmePassword })',
      { atob, btoa, TextDecoder, Blob, Response, DecompressionStream, Uint8Array, DataView });
    const big = Buffer.alloc(9000, 'profile'), p = Buffer.from([0, 255, 128, 7]);
    const zip = zipOf([['__MACOSX/A/._A.p12', Buffer.from('junk'), 0], ['A/A.mobileprovision', big, 8], ['A/A.P12', p, 0],
      ['readme.txt', Buffer.from('Hi\r\nPassword is secret 1\r\n'), 8]]);
    const got = await read(zip.toString('base64'));
    assert.ok(Buffer.from(got.p12, 'base64').equals(p));
    assert.ok(Buffer.from(got.profile, 'base64').equals(big));
    assert.strictEqual(got.password, 'secret 1');
    assert.strictEqual(await read(zipOf([['A.p12', p, 0]]).toString('base64')), null);
    assert.strictEqual(await read(zip.subarray(0, 300).toString('base64')), null);
    assert.deepStrictEqual(['P12 password: "abc 123"', 'password = x', 'Import the .p12 (its password is above)'].map(t => readme(t)), ['abc 123', 'x', '']);
  });
}
