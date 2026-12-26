'use strict';
// What SideInstaller 2.7.0 changed, here too (as ashell/tests/test_sideinstaller27.py).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const helpers = require('./helpers');
const src = n => require('../src/' + n);
const app = src('app'), install = src('install'), log = src('log'), state = src('state');
const anisette = src('apple/anisette'), gsa = src('apple/gsa');
const direct = src('device/direct'), sessionMod = src('device/session');
const announcer = src('pairing/announcer'), netinfo = src('pairing/netinfo'), ways = src('pairing/ways'), identity = src('pairing/identity');
const bundle = src('sign/bundle');
const { Lock } = src('util');

/** `owner[name]` replaced until the test's end. */
function patch(t, owner, name, value) {
  const old = Object.getOwnPropertyDescriptor(owner, name);
  owner[name] = value;
  t.after(() => { if (old) Object.defineProperty(owner, name, old); else delete owner[name]; });
}

/** Apple refuses the first `refused` identities with -29004. */
function mismatch(t, refused, chosen = '') {
  fs.rmSync(state.path('anisette-failing'), { force: true });
  fs.rmSync(state.path('anisette-server'), { force: true });
  state.saveSettings({ anisette: chosen });
  t.after(() => state.saveSettings({ anisette: '' }));
  const identities = [];
  patch(t, anisette, 'advertised', async () => ({ client_info: '<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>', user_agent: 'akd' }));
  patch(t, gsa, 'GrandSlam', { open: async server => ({ server, lock: new Lock(), info: { client_info: 'x' }, n: 0,
    anisette: { forget() { identities.push('forgot'); } } }) });
  patch(t, gsa, 'loginOn', async gs => {
    identities.push(gs.server);
    if (identities.filter(x => x !== 'forgot').length <= refused) gsa.check({ Status: { ec: -29004, em: 'possible environment mismatch' } });
    return 'account';
  });
  const client = { get: async () => { throw new Error('no list'); } };
  return { identities, login: () => gsa.login('a@b.c', 'pw', null, () => {}, client) };
}

test('-29004: another identity is made on the same server', async t => {
  const m = mismatch(t, 3);
  assert.strictEqual((await m.login())[1], 'account');
  assert.deepStrictEqual(m.identities.filter(x => x !== 'forgot'), Array(4).fill(anisette.SERVERS[0]));
  assert.strictEqual(m.identities.filter(x => x === 'forgot').length, 3);
});

test('-29004: twenty on each of two servers, and no more', async t => {
  const m = mismatch(t, 99);
  await assert.rejects(m.login(), e => e instanceof gsa.IdentityMismatch && /It isn't about your Apple ID/.test(e.message)
    && !/Choose Auto/.test(e.message));
  assert.deepStrictEqual(m.identities.filter(x => x !== 'forgot'),
    [...Array(20).fill(anisette.SERVERS[0]), ...Array(20).fill(anisette.SERVERS[1])]);
});

test("-29004: this iPhone's own engine goes on to a hundred", async t => {
  const m = mismatch(t, 60, anisette.ON_DEVICE);
  assert.strictEqual((await m.login())[1], 'account');
  assert.strictEqual(m.identities.filter(x => x !== 'forgot').length, 61);
  const never = mismatch(t, 999, anisette.ON_DEVICE);
  await assert.rejects(never.login(), e => /made on this iPhone/.test(e.message) && !/server/.test(e.message));
  assert.strictEqual(never.identities.filter(x => x !== 'forgot').length, gsa.MAX_ON_DEVICE);
});

test('-20970 does not blame the password', () => {
  assert.throws(() => gsa.check({ Status: { ec: -20970, em: 'Your account information was entered incorrectly.' } }),
    e => e instanceof gsa.WrongPassword && /before checking the password/.test(e.message));
  assert.match(new gsa.WrongPassword('-22406 x').message, /rejected the email or password/);
});

test('-29004 with a server picked points to Auto', async t => {
  const m = mismatch(t, 99, 'https://ani2.iloader.app');
  await assert.rejects(m.login(), /Choose Auto/);
  assert.strictEqual(m.identities.filter(x => x !== 'forgot').length, 20);
});

test('Apple out of reach says why after two servers', async t => {
  const m = mismatch(t, 0);
  let asked = 0;
  gsa.GrandSlam.open = async () => { asked++; throw new gsa.AppleUnreachable('gsa.apple.com: DNS lookup failed'); };
  await assert.rejects(m.login(), /Couldn't reach Apple to sign in \(DNS lookup failed\)/);
  assert.strictEqual(asked, 2);
});

test('a server that fails is tried later, until it answers', () => {
  const [a, b] = anisette.SERVERS;
  anisette.noteAnswer(a, false);
  assert.deepStrictEqual([...anisette.failing()], [a]);
  assert.strictEqual(anisette.failing(Date.now() / 1000 + anisette.FAILED_FOR + 5).size, 0);
  assert.deepStrictEqual(anisette.candidates(a, anisette.failing())[0], b);
  assert.strictEqual(anisette.candidates(a, anisette.failing())[4], a);
  anisette.noteAnswer(a, true);
  assert.strictEqual(anisette.failing().size, 0);
  const lillq = 'https://anisette.lillq.me';
  assert.strictEqual(anisette.candidates(lillq)[0], lillq);
  assert.strictEqual(anisette.candidates(lillq, new Set([lillq])).indexOf(lillq), 7);
  assert.deepStrictEqual(anisette.sameLibrary('https://ani.jkcoxson.com'), ['https://ani.jkcoxson.com', 'https://mac-ani.jkcoxson.com']);
  assert.strictEqual(anisette.claimInfo(anisette.ADVERTISED, { client_info: '<Mac16,8> <macOS;26.0;25A354> <x>', user_agent: 'akd' }).client_info,
    '<Mac16,8> <Mac OS X;26.0;25A354> <x>');
});

test('the log: links lose their secrets, an imported file its name', () => {
  for (const [text, shown] of [
    ['got https://u:p@h.example/a.ipa?token=x&sig=y#z done', 'got https://h.example/a.ipa done'],
    ['h.example/a b.ipa?rlkey=1 failed', 'h.example/a b.ipa failed'],
    ['open: sidestore://install?url=https://h/a.ipa?a=b', 'open: sidestore://install'],
    ['why? because a=b', 'why? because a=b'],
    ['https://h.example/a.ipa: HTTP 404', 'https://h.example/a.ipa: HTTP 404']]) assert.strictEqual(log.scrub(text), shown);
  log.hide("/x/Jane Appleseed's iPhone.plist");
  log.hide('pairing file');
  log.line("pairing: imported Jane Appleseed's iPhone.plist (12 bytes)");
  assert.ok(log.recent().pop().endsWith('pairing: imported the pairing file (12 bytes)'));
  log.hidden.clear();
});

test('links that could lead out of the app are left out, the ones frameworks carry kept', async () => {
  const at = 'Payload/A.app/';
  for (const [p, target, out] of [
    ['Frameworks/X.framework/X', 'Versions/Current/X', false], ['Frameworks/X.framework/Versions/Current', 'A', false],
    ['Frameworks/X.framework/Y', '../Z.framework/Y', false], ['embedded.mobileprovision', '../../../Library/x', true],
    ['a', '../b', true], ['d/a', '../b', false], ['d/a', '../../b', true], ['a', '/etc/hosts', true],
    ['a', 'Versions/Current/../A', true], ['a', '', true]]) {
    assert.strictEqual(bundle.leadsOut(at + p, Buffer.from(target)), out, p + ' -> ' + target);
  }
  assert.ok(bundle.leadsOut(at + 'a', Buffer.from([0xff, 0xfe])));
  const ipaPath = path.join(helpers.scratch(), 'a.ipa');
  const z = new (src('sign/zip').ZipWriter)(ipaPath);
  await z.add(at + 'Info.plist', helpers.info('a.b', 'A', { MinimumOSVersion: '28.1' }), 0o644);
  await z.add(at + 'A', helpers.macho(0x4000), 0o755);
  z.symlink(at + 'bad', '/etc/hosts');
  z.symlink(at + 'good', 'A');
  z.finish();
  const ipa = await bundle.Ipa.open(ipaPath);
  assert.deepStrictEqual(ipa.linksOut, [at + 'bad']);
  assert.ok(ipa.order.includes(at + 'good') && !ipa.order.includes(at + 'bad') && !ipa.files.has(at + 'bad'));
  assert.throws(() => install.checkIos(ipa.mainApp(), '27.0'), /needs iOS 28\.1 or later, and this iPhone has iOS 27\.0/);
  install.checkIos(ipa.mainApp(), '28.1.1');
  install.checkIos(ipa.mainApp(), '');
});

test('a source offers the newest version this iPhone runs', () => {
  for (const [need, have, runs] of [['17.0', '17', true], ['17', '16.7.1', false], ['26.4', '26.10', true], ['', '17', true],
    ['abc', '17', true], ['17.4', '', true]]) assert.strictEqual(install.runsOn(need, have), runs, need + ' on ' + have);
  const v = (version, ios) => ({ version, min_os: ios, channel: '', source_url: 's', url: 'u' });
  const listed = [{ bundle_id: 'a.b', key: 'k', name: 'A', versions: [v('3', '28.0'), v('2', '17.0'), v('1', '')] }];
  const e = new install.Installed({ bundle_id: 'a.b.T', original_id: 'a.b', name: 'A', version: '1', origin: 's' });
  assert.strictEqual(app.offer(listed, e, '27.0')[1], 1);
  assert.strictEqual(app.offer(listed, e)[1], 0);
  assert.deepStrictEqual(app.sourcesUpdates(listed, [e], '27.0').map(u => u.version), ['2']);
  assert.strictEqual(app.offer([{ ...listed[0], versions: listed[0].versions.slice(0, 1) }], e, '27.0'), null);
});

test('a Wi-Fi with IPv6 alone', async t => {
  const en0 = { name: 'en0', flags: [], inet: [], inet6: ['fe80::1c2b:3aff:fe4d:5e6f%en0', '2001:db8:1::25'] };
  assert.strictEqual(netinfo.linksOf([en0]).wifi, true);
  assert.strictEqual(netinfo.linksOf([{ ...en0, inet6: en0.inet6.slice(0, 1) }]).wifi, false, 'a link-local address alone');
  const n = new ways.Net({ wifi: null, wifi6: { iface: 'en0' }, v6: 'fe80::1c2b:3aff:fe4d:5e6f', inet6s: en0.inet6.map(a => ['en0', a]) });
  assert.deepStrictEqual([n.ip, n.v6, n.v6Alone], [null, 'fe80::1c2b:3aff:fe4d:5e6f', ['2001:db8:1::25']]);
  patch(t, ways.Way.prototype, 'open', async function open() { if (!this.destinations().length) throw new Error('none'); });
  const a = new announcer.Announcer(helpers.scratch());
  assert.deepStrictEqual((await a.openWays(n)).map(w => w.id), ['uni6', 'uni6-global']);
  a.identity = identity.HostIdentity.generate(); a.label = 'x.local';
  a.announcement(n, 50000);
  assert.deepStrictEqual([a.ann.addresses, a.ann.addresses6], [[], ['2001:db8:1::25']]);
  a.ann.packet(120);
  assert.deepStrictEqual(JSON.parse(fs.readFileSync(a.live(), 'utf8')).addresses6, ['2001:db8:1::25']);
});

test('only a hex color is kept', t => {
  t.after(() => state.saveSettings({ color: '', color2: '' }));
  state.saveSettings({ color: '2669ED', color2: 'red;}' });
  assert.deepStrictEqual([state.settings().color, state.settings().color2], ['2669ED', '']);
});

test('the pause to switch VPNs is only for the backup connection', async t => {
  const siboot = new app.App(), asked = [];
  t.after(() => state.saveSettings({ pause_vpn: false }));
  siboot.guide = async title => { asked.push(title); return true; };
  assert.strictEqual(await siboot.switchVpn({ direct: '' }, true), false);
  state.saveSettings({ pause_vpn: true });
  assert.strictEqual(await siboot.switchVpn({ direct: '' }, true), true);
  assert.strictEqual(await siboot.switchVpn({ direct: '' }, false), false, 'nothing comes from the internet');
  assert.strictEqual(await siboot.switchVpn({ direct: '192.168.1.5' }, true), false, 'Direct Connection: no VPN to switch');
  assert.deepStrictEqual(asked, ['Switch to your VPN']);
});

test('a connection lost before installing is waited for, once', async () => {
  const siboot = new app.App(), waited = [];
  const lost = () => new sessionMod.NoRoute(sessionMod.NO_VPN);
  let answers = [lost(), 'session'];
  siboot.device = async () => { const a = answers.shift(); if (a instanceof Error) throw a; return a; };
  siboot.waitForRoute = async why => { waited.push(why); };
  assert.strictEqual(await siboot.stillThere('old', false), 'session');
  assert.deepStrictEqual(waited, [sessionMod.NO_VPN]);
  answers = [lost(), lost()];
  await assert.rejects(siboot.stillThere('old', false), /was lost/);
});

test('Loopback is the backup where Direct Connection is set up: its popup closes once this iPhone answers', async t => {
  const siboot = new app.App();
  Object.assign(siboot.i.device, { direct: '', direct_why: direct.NO_ADDRESS });
  patch(t, sessionMod, 'vpnUp', async () => false);
  let shown = null;
  siboot.lookDirect = async () => { shown = { ...siboot.i.question }; return '192.168.1.5'; };
  assert.strictEqual(await siboot.waitForLoopback('Cancelled.'), true);
  assert.strictEqual(shown.title, "Couldn't connect to this iPhone");
  assert.ok(shown.message.startsWith(direct.NO_ADDRESS + ' Try the other network first'));
});
