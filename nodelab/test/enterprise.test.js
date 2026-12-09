'use strict';
// An enterprise certificate (ashell/tests/test_siboot.py, Enterprise).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const enterprise = require('../src/enterprise');
const install = require('../src/install');
const plist = require('../src/plist');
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
