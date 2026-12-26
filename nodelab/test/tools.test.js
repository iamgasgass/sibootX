'use strict';
// Anisette made on this iPhone as an engine beside the servers; SideStore and
// AltStore opening signed in; Tools › Developer portal; the apps' expiry
// dates (the Python build's tests/test_tools.py).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { App, Failure } = require('../src/app');
const anisette = require('../src/apple/anisette');
const bundle = require('../src/sign/bundle');
const clientconfig = require('../src/apple/clientconfig');
const gsa = require('../src/apple/gsa');
const catalog = require('../src/catalog');
const codesign = require('../src/sign/codesign');
const courier = require('../src/courier');
const expiry = require('../src/expiry');
const handoff = require('../src/handoff');
const macadi = require('../src/macadi');
const main = require('../src/main');
const plist = require('../src/plist');
const portal = require('../src/apple/portal');
const services = require('../src/device/services');
const state = require('../src/state');

const NOW = 1800000000;
let undo = [];
const patch = (owner, name, value) => { undo.push([owner, name, owner[name]]); owner[name] = value; };
test.afterEach(() => {
  for (const [owner, name, value] of undo.reverse()) owner[name] = value;
  undo = [];
  state.saveSettings({ anisette: '', anisette_before: '', store_sign_in: true, store_password: false, anisette_client: {} });
  anisette.forgetIdentities(true);
});

test('each anisette engine keeps its own sign-in, and Auto never picks this iPhone', async () => {
  assert.ok(!anisette.onDevice());
  const app = new App(), file = state.path('account.plist');
  const read = () => { try { return fs.readFileSync(file, 'utf8'); } catch (e) { return null; } };
  state.writePrivate(file, "the servers'");
  state.saveSettings({ anisette: 'https://ani.example' });
  assert.match(await app.anisetteOnDevice(true), /this iPhone/);
  assert.ok(anisette.onDevice());
  assert.ok(!anisette.candidates().includes(anisette.ON_DEVICE));
  assert.strictEqual(read(), null);
  state.writePrivate(file, "this iPhone's");
  await app.anisetteOnDevice(false);
  assert.strictEqual(state.settings().anisette, 'https://ani.example');
  assert.strictEqual(read(), "the servers'");
  await app.anisetteOnDevice(true);
  assert.strictEqual(read(), "this iPhone's");
  app.working = true;
  await assert.rejects(app.anisetteOnDevice(false), Failure);
  app.working = false;
  app.signOut();
  await app.anisetteOnDevice(false);
  assert.strictEqual(read(), null, 'signing out forgets both');
});

const MAC = '<Mac15,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>';

test('client configuration: left out, nothing changes', () => {
  assert.deepStrictEqual(clientconfig.current(), {});
  const engine = new anisette.OnDevice();
  assert.deepStrictEqual(engine.info, anisette.claimInfo(anisette.CURRENT_MAC, null));
  assert.ok(engine.statePath().endsWith('anisette-on-this-device.plist'));
  assert.deepStrictEqual(anisette.configuredHeaders({}), []);
  const own = new anisette.Headers('m', 'o', '1', 'd');
  assert.deepStrictEqual([own.cpd().loc, own.pairs().length], ['en_US', 3]);
  assert.deepStrictEqual(clientconfig.clean(clientconfig.defaults()), {});
});

test('client configuration: every value goes where Apple reads it', async () => {
  const app = new App(), device = '01234567-89AB-CDEF-0123-456789ABCDEF';
  await app.setAnisetteClient({ clientInfo: MAC.replace('Mac OS X', 'macOS'), userAgent: 'akd/9', customDeviceID: device,
    customLocalUserID: '0', customSerialNumber: 'C02X', customRoutingInfo: '42', customLocale: 'it_IT', customTimeZone: 'CET',
    customXcodeVersion: '26.0 (26A242)', other: 'x' });
  const engine = new anisette.OnDevice();
  assert.deepStrictEqual([engine.info.client_info, engine.info.user_agent, engine.info.xcode, engine.info.locale],
    [MAC, 'akd/9', '26.0 (26A242)', 'it_IT']);
  assert.deepStrictEqual([engine.deviceId(), engine.localUser()], [device, '0']);
  assert.deepStrictEqual(anisette.configuredHeaders(engine.config, 0), [['X-Apple-I-MD-LU', '0'], ['X-Apple-I-SRL-NO', 'C02X'],
    ['X-Apple-I-MD-RINFO', '42'], ['X-Apple-Locale', 'it_IT'], ['X-Apple-I-TimeZone', 'CET'], ['X-Apple-I-Client-Time', '1970-01-01T00:00:00Z']]);
  const h = gsa.GrandSlam.prototype.baseHeaders.call({ info: engine.info }, false);
  assert.deepStrictEqual([h.get('X-Mme-Client-Info'), h.get('User-Agent'), h.get('X-Xcode-Version')], [MAC, 'akd/9', '26.0 (26A242)']);
  const cpd = new anisette.Headers('m', 'o', '42', device, [['X-Apple-I-SRL-NO', 'C02X']], 'it_IT').cpd();
  assert.deepStrictEqual([cpd.loc, cpd['X-Apple-I-SRL-NO']], ['it_IT', 'C02X']);
  assert.ok(!('other' in clientconfig.current()));
  assert.ok(!('xcode' in anisette.claimInfo(anisette.CURRENT_MAC, null)), 'a server keeps what it says');
});

test('client configuration: what could not be sent is refused', async () => {
  const app = new App();
  for (const values of [{ clientInfo: 'a Mac' }, { userAgent: 'akd\r\nX: y' }, { customDeviceID: '123' }, { customRoutingInfo: 'abc' },
    { customLocale: 'it IT' }, { customSerialNumber: 'é' }, { customTimeZone: 'UTC\nX: y' }, { customXcodeVersion: 26 }]) {
    await assert.rejects(app.setAnisetteClient(values), Failure, JSON.stringify(values));
  }
  assert.deepStrictEqual(clientconfig.current(), {});
  state.saveSettings({ anisette_client: { customLocale: 'it\nIT', customTimeZone: 'UTC' } });
  assert.deepStrictEqual(clientconfig.current(), { customTimeZone: 'UTC' });
});

test('client configuration: files and servers', async () => {
  const app = new App();
  await app.setAnisetteClientJson(JSON.stringify({ clientInfo: MAC, userAgent: 'akd/9', customLocale: 'it_IT' }));
  const exported = JSON.parse(Buffer.from(app.exportAnisetteClient().data, 'base64'));
  assert.deepStrictEqual(exported, { clientInfo: MAC, userAgent: 'akd/9', customLocale: 'it_IT' });
  await app.setAnisetteClientJson(JSON.stringify({ client_info: MAC.replace('15,3', '16,1'), user_agent: 'akd/8' }), true);
  assert.deepStrictEqual(clientconfig.current(), { clientInfo: MAC.replace('15,3', '16,1'), userAgent: 'akd/8', customLocale: 'it_IT' });
  await app.setAnisetteClientJson(JSON.stringify({ client_info: anisette.CURRENT_MAC_CLIENT_INFO }), true);
  assert.ok(!('clientInfo' in clientconfig.current()));
  await app.setAnisetteClientJson('{"serialNumber": "0", "X-Apple-I-MD-LU": "7"}');
  assert.deepStrictEqual(clientconfig.current(), { customSerialNumber: '0', customLocalUserID: '7' });
  for (const text of ['nonsense', '[]', '{"some": "file"}', '{"locale": 3}']) await assert.rejects(app.setAnisetteClientJson(text), Failure, text);
  await app.setAnisetteClientJson('{}');
  assert.deepStrictEqual(clientconfig.current(), {});

  const asked = [];
  const client = { get: async url => { asked.push(url); return { ok: true, status: 200,
    read: async () => Buffer.from(url.includes('one') ? '<html>' : '{"client_info": "<a> <b;1;2> <c>", "user_agent": "akd"}') }; } };
  const [server, text] = await clientconfig.fetch(client, ['https://one', 'https://two', 'https://three']);
  assert.deepStrictEqual([server, JSON.parse(text).user_agent, asked.length], ['https://two', 'akd', 2]);
  await assert.rejects(clientconfig.fetch(client, ['https://one']));
});

test('client configuration: another Mac has an identity and a sign-in of its own', async () => {
  const app = new App();
  await app.anisetteOnDevice(true);
  const first = new anisette.OnDevice();
  first.adiPb = Buffer.from('state');
  first.save();
  gsa.saveRoute(anisette.ON_DEVICE, anisette.CURRENT_MAC, await anisette.advertised(null, anisette.ON_DEVICE));
  const account = Object.assign(new gsa.Account(), { email: 'a@b.c', adsid: '1', idmsToken: 't' });
  account.save();
  app.applePair = 'open';
  assert.match(await app.setAnisetteClient({ clientInfo: MAC }), /another Mac/);
  assert.strictEqual(app.applePair, null);
  assert.strictEqual(new anisette.OnDevice().adiPb, null);
  await assert.rejects(gsa.resume(), /another client configuration/);
  assert.ok(gsa.Account.load().idmsToken, "the sign-in of before isn't ended");
  assert.match(await app.setAnisetteClient({ clientInfo: MAC, customTimeZone: 'UTC' }), /next request/);
  await app.setAnisetteClient({ customXcodeVersion: '26.0 (26A242)' });
  assert.ok(new anisette.OnDevice().keychainId.equals(first.keychainId), "back to siboot X's Mac");
  app.working = true;
  await assert.rejects(app.setAnisetteClient({}), Failure);
  await assert.rejects(app.resetAnisetteIdentity(false), Failure);
  app.working = false;
  await app.resetAnisetteIdentity(true);
  assert.strictEqual(new anisette.OnDevice().adiPb, null);
  assert.strictEqual(gsa.Account.load(), null);
  assert.ok(Object.keys(clientconfig.current()).length);
  await app.resetAnisetteIdentity(false);
  assert.deepStrictEqual(clientconfig.current(), {});
  // Off, the servers' go and this iPhone's stay.
  account.save();
  await app.anisetteOnDevice(false);
  Object.assign(new gsa.Account(), { email: 'server@b.c', adsid: '1', idmsToken: 't' }).save();
  const [server, phone] = ['anisette-ani.example-0123abcd.plist', 'anisette-on-this-device.plist'].map(n => state.path(n));
  for (const f of [server, phone]) fs.writeFileSync(f, 'x');
  await app.resetAnisetteIdentity(false);
  assert.strictEqual(gsa.Account.load(), null);
  assert.deepStrictEqual([fs.existsSync(server), fs.existsSync(phone)], [false, true]);
  assert.strictEqual(App.anisetteClient().keep, false);
  await app.anisetteOnDevice(true);
  assert.ok(gsa.Account.load());
});

const signIn = more => Object.assign(new handoff.SignIn('a@b.c', '000123', 'ABCDE12345', 'tok', 1900000000, Buffer.from([1, 2]), 'MACHINE-ID',
  Buffer.alloc(16, 7), Buffer.alloc(40, 9), ['https://ani.example']), { teamName: 'Ann', teamType: 1, developer: ['42', 'Ann', 'Bee'] }, more);

test('the note for a store that takes the token', () => {
  const n = courier.note(catalog.SIDESTORE, true, signIn({ password: 'secret' }), 'UDID', '26.1', NOW);
  assert.deepStrictEqual(n.keychain, { appleIDEmailAddress: 'a@b.c', appleIDAdsid: '000123', appleIDXcodeToken: 'tok',
    identifier: 'BwcHBwcHBwcHBwcHBwcHBw==', adiPb: 'CQkJ'.repeat(13) + 'CQ==', deviceUDID: 'UDID',
    signingCertificate: Buffer.from([1, 2]), signingCertificatePassword: 'MACHINE-ID' });
  assert.ok(!plist.dumps(n).includes('secret'), "the password isn't needed, so it isn't there");
  assert.deepStrictEqual(n.defaults, { isDeviceRegistered: true, activeAppsLimit: 3 });
  assert.deepStrictEqual(n.account, { identifier: '42', appleID: 'a@b.c', firstName: 'Ann', lastName: 'Bee' });
  assert.deepStrictEqual(n.team, { identifier: 'ABCDE12345', name: 'Ann', type: 1 });
  assert.deepStrictEqual(n.services, ['com.SideStore.SideStore']);
  assert.strictEqual(n.until.getTime(), (NOW + 7 * 86400) * 1000);
  assert.strictEqual(courier.note(catalog.SIDESTORE, true, signIn({ anisetteAdiPb: Buffer.alloc(0) }), '', '', NOW), null);
});

test('the note for AltStore', () => {
  assert.strictEqual(courier.note(catalog.ALTSTORE, false, signIn(), 'U', '26.1', NOW), null);
  const n = courier.note(catalog.ALTSTORE, false, signIn({ password: 'secret', anisetteAdiPb: Buffer.alloc(0) }), 'U', '17.0', NOW);
  assert.strictEqual(n.keychain.appleIDPassword, 'secret');
  assert.ok(!('appleIDXcodeToken' in n.keychain));
  assert.deepStrictEqual(n.defaults, { activeAppsLimit: 3 });
});

test('the iOS that limits a free Apple ID, and what an install may do', () => {
  for (const [ios, limited] of [['17.7', false], ['18.7.1', false], ['18.7.2', true], ['26.0', false], ['26.0.1', false], ['26.0.2', true],
    ['27.0', true], ['', false]]) assert.strictEqual(courier.limitsActiveApps(ios), limited, ios);
  const takes = (on, token, password, build, has) => new courier.Choice(on, token, password).takes(build, has);
  assert.deepStrictEqual(takes(true, true, false, catalog.SIDESTORE, true), [true, true]);
  assert.deepStrictEqual(takes(true, true, false, catalog.SIDESTORE, false), [false, false]);
  assert.deepStrictEqual(takes(true, false, false, catalog.SIDESTORE, true), [false, false]);
  assert.deepStrictEqual(takes(true, true, true, catalog.ALTSTORE, true), [true, false]);
  assert.strictEqual(takes(false, true, true, catalog.SIDESTORE, true)[0], false);
});

test('the password goes nowhere unless asked', () => {
  const app = new App();
  app.typed = ['a@b.c', 'secret'];
  assert.strictEqual(app.storePassword({ email: 'a@b.c' }), '');
  state.saveSettings({ store_password: true });
  assert.strictEqual(app.storePassword({ email: 'a@b.c' }), 'secret');
  assert.strictEqual(app.storePassword({ email: 'other' }), '');
  assert.ok(!JSON.stringify(app.snapshot()).includes('secret'));
  app.signOut();
  assert.strictEqual(app.storePassword({ email: 'a@b.c' }), '');
});

test('the note reaches the store, or the user is told', async () => {
  const full = async () => { throw new services.ServiceError('full'); };
  assert.match(await courier.leave(full, 'SideStore', catalog.SIDESTORE, true, signIn(), 'U', '26.1', NOW), /full/);
  assert.match(await courier.leave(full, 'SideStore', catalog.SIDESTORE, true, null, 'U', '26.1', NOW), /incomplete/);
  const files = new Map();
  patch(services, 'appContainer', async (session, bid, documents) => {
    if (documents) throw new services.ServiceError('no');
    return { mkdir: async () => {}, remove: async p => files.delete(p), close() {}, writeBytes: async (p, d) => files.set(p, Buffer.from(d)),
      readFile: async p => { if (!files.has(p)) throw new services.ServiceError('AFC error 8'); return files.get(p); } };
  });
  const record = { imported: '', handedOver: () => Buffer.from('pairing'), split: () => [null, Buffer.from('pairing')] };
  const signed = (token, ios) => new handoff.Signed({}, null, null, true, token, ios);
  let handed = await handoff.handOver({ udid: 'UDID' }, catalog.LIVECONTAINER, 'com.lc', record, signed(true, '26.1'), signIn({ password: 'secret' }));
  const note = files.get('/Documents/SideStore/Library/Preferences/signin-courier.plist');
  assert.ok(handed.signIn && note);
  assert.strictEqual(plist.loads(note).keychain.deviceUDID, 'UDID');
  assert.ok(!note.includes('secret'));
  assert.ok(![...files.keys()].some(k => k.endsWith('Account.sideconf')));
  handed = await handoff.handOver({ udid: 'UDID' }, catalog.ALTSTORE, 'com.alt', record, signed(false, '26.1'), signIn({ password: 'secret' }));
  assert.strictEqual(plist.loads(files.get('/Library/Preferences/signin-courier.plist')).keychain.appleIDPassword, 'secret');
  assert.ok(handed.notes.some(n => n.includes('with your password')));
});

test('the library is loaded weakly and sealed', async t => {
  const own = h.selfSigned();
  if (!own) return t.skip('no openssl');
  const { key, leaf } = own;
  const exe = h.macho(0x8000);
  const tokened = Buffer.from(exe);
  const at = codeOf(tokened);
  courier.TOKEN_MARKER.copy(tokened, at + 64);
  const src = path.join(h.scratch(), 's.ipa'), out = path.join(h.scratch(), 'o.ipa');
  await h.makeIpa(src, [['Payload/S.app/Info.plist', h.info('com.x', 'S')], ['Payload/S.app/S', tokened]]);
  const ipa = await bundle.Ipa.open(src);
  assert.deepStrictEqual(await ipa.canLoad('Payload/S.app/S', courier.LOAD_PATH, courier.TOKEN_MARKER), [true, true]);
  assert.deepStrictEqual(await ipa.canLoad('Payload/S.app/S', '@executable_path/' + 'x'.repeat(900), Buffer.from('nowhere')), [true, false]);
  const plan = new bundle.Plan(new codesign.Identity(leaf, [], key, 'TEAM123456', 'siboot X'),
    { 'Payload/S.app': new bundle.Signing('com.x', Buffer.from('profile'), {}) }, {},
    [['Payload/S.app/Frameworks/' + courier.LIBRARY, courier.library()]], { 'Payload/S.app': courier.LOAD_PATH });
  await ipa.write(await bundle.sign(ipa, plan, out));
  const files = h.unzip(out);
  const signed = files['Payload/S.app/S'];
  assert.ok(commandsOf(signed).some(([kind, name]) => kind === codesign.LC_LOAD_WEAK_DYLIB && name === courier.LOAD_PATH));
  assert.ok(files['Payload/S.app/Frameworks/' + courier.LIBRARY].length > 10000);
  assert.ok(new codesign.Thin(signed, signed.length).signature);
});

const codeOf = b => new codesign.Thin(b, b.length).firstSection;
function commandsOf(b) {
  const out = [];
  let at = 32;
  for (let i = b.readUInt32LE(16); i > 0; i--) {
    const size = b.readUInt32LE(at + 4);
    out.push([b.readUInt32LE(at), b.toString('latin1', at + 24, at + size).replace(/\0+$/, '')]);
    at += size;
  }
  assert.strictEqual(at, 32 + b.readUInt32LE(20));
  return out;
}

/** Apple's developer services for one team. */
class FakePortal extends portal.Portal {
  constructor() { super(null, null); this.asked = []; this.d = []; this.ids = []; this.g = []; }
  async call(endpoint, team, args = {}) {
    this.asked.push(endpoint);
    switch (endpoint) {
      case 'listDevices': return { devices: this.d };
      case 'addDevice': this.d.push({ name: args.name, deviceNumber: args.deviceNumber, status: 'c' }); return {};
      case 'listAppIds': return { appIds: this.ids };
      case 'addAppId':
        this.ids.push({ appIdId: 'AID' + this.ids.length, identifier: args.identifier, name: args.name, features: {} });
        return { appId: this.ids[this.ids.length - 1] };
      case 'deleteAppId': this.ids = this.ids.filter(a => a.appIdId !== args.appIdId); return {};
      case 'listApplicationGroups':
        if (this.refuses) throw new portal.PortalError('Not for this team.');
        return { applicationGroupList: this.g };
      case 'addApplicationGroup': this.g.push({ applicationGroup: 'G' + this.g.length, identifier: args.identifier, name: args.name }); return {};
      case 'deleteApplicationGroup': this.g = this.g.filter(x => x.applicationGroup !== args.applicationGroup); return {};
      case 'viewDeveloper': return { developer: { personId: 42, dsFirstName: 'Ann', lastName: 'Bee' } };
      case 'downloadTeamProvisioningProfile': return { provisioningProfile: { encodedProfile: Buffer.from('PROFILE'), provisioningProfileId: 'P' } };
      default: return {};
    }
  }
}

function portalApp() {
  const p = new FakePortal();
  patch(App.prototype, 'apple', async () => [null, null]);
  patch(App.prototype, 'team', async () => new portal.Team('TEAM123456', 'Test', '', true));
  patch(App.prototype, 'portal', () => p);
  const app = new App();
  return [app, p, () => app.snapshot().portal];
}

test('the portal registers devices', async () => {
  const [app, , view] = portalApp();
  assert.strictEqual(view(), null);
  await app.portalAddDevice("  Ann's iPhone ", '0000814000fa1234 0000001c');
  assert.deepStrictEqual(view().devices, [{ name: "Ann's iPhone", udid: '00008140-00FA12340000001C', status: 'c' }]);
  await assert.rejects(app.portalAddDevice('again', '00008140-00FA12340000001C'), Failure);
  for (const bad of ['', '12', 'z'.repeat(40), '0'.repeat(41)]) await assert.rejects(app.portalAddDevice('x', bad), portal.PortalError);
  assert.strictEqual(portal.cleanUdid('AB'.repeat(20)), 'ab'.repeat(20));
  assert.strictEqual(portal.cleanDeviceName('\n'), 'iPhone');
});

test('the portal makes and deletes App IDs and groups, and gives profiles', async () => {
  const [app, p, view] = portalApp();
  await app.portalAddAppId('', 'com.example.app');
  await app.portalAddGroup('Shared', 'com.example.shared');
  assert.deepStrictEqual([view().app_ids[0].identifier, view().left], ['com.example.app', 9]);
  assert.deepStrictEqual(view().groups.map(g => g.identifier), ['group.com.example.shared']);
  const f = await app.portalProfile('AID0');
  assert.deepStrictEqual([f.name, f.data], ['com.example.app.mobileprovision', 'UFJPRklMRQ==']);
  await app.portalDelete('app_id', 'AID0');
  await app.portalDelete('group', 'G0');
  assert.deepStrictEqual([view().app_ids, view().groups], [[], []]);
  await assert.rejects(app.portalProfile('AID0'), Failure);
  const asked = p.asked.length;
  for (const bad of ['app', 'com..x', 'com.a b', 'com.x/../y', '']) {
    await assert.rejects(app.portalAddAppId('x', bad), portal.PortalError);
    await assert.rejects(app.portalAddGroup('x', bad), portal.PortalError);
  }
  assert.strictEqual(p.asked.length, asked, "Apple isn't asked for what can't be");
  await assert.rejects(app.portalDelete('app_id', '../x'), portal.PortalError);
  p.refuses = true;
  await app.loadPortal();
  assert.deepStrictEqual([view().groups, view().groups_error], [[], 'Not for this team.']);
  assert.deepStrictEqual(await p.developer('TEAM123456'), ['42', 'Ann', 'Bee']);
  const types = [];
  for (const [kind, free] of [['', true], ['Individual', false], ['Company/Organization', false]]) types.push(await p.teamType(new portal.Team('T', 'n', kind, free)));
  assert.deepStrictEqual(types, [1, 2, 3]);
});

const entry = (name, expires) => ({ name, bundle_id: 'com.x.' + name.split(' ')[0], expires });

test('expiry in words, as a calendar and from the command line', async () => {
  for (const [s, words] of [[-1, 'expired'], [60, 'under an hour left'], [3700, '1 hour left'], [86400, '1 day left'], [6.5 * 86400, '6 days left']]) {
    assert.strictEqual(expiry.left(NOW + s, NOW), words);
  }
  assert.strictEqual(expiry.left(0, NOW), 'no date');
  const entries = [entry('Late', NOW + 9), entry('Però; a, b\\c ' + 'è'.repeat(60), NOW), entry('No', 0)];
  const raw = expiry.calendar(entries, NOW);
  assert.ok(raw.toString().split('\r\n').every(l => Buffer.byteLength(l) <= 75));
  const text = raw.toString().replace(/\r\n /g, '');
  assert.strictEqual(text.split('BEGIN:VEVENT').length, 3);
  assert.ok(text.indexOf('Però') < text.indexOf('Late'));
  assert.ok(text.includes('SUMMARY:Però\\; a\\, b\\\\c ' + 'è'.repeat(60) + ' expires\r\n'));
  assert.ok(text.includes('DTSTART:20270115T080000Z'));
  assert.deepStrictEqual(JSON.parse(expiry.asJson(entries, NOW)).map(a => a.days), [0, 0]);
  const said = [];
  patch(main, 'write', t => said.push(t));
  assert.strictEqual(await main.main(['expiry', 'x']), 2);
  assert.strictEqual(await main.main(['expiry', '--json']), 0);
  assert.strictEqual(said[said.length - 1], '[]\n');
});

test('every action the page sends is answered', () => {
  const read = f => fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8');
  const page = read('web.html'), web = read('web.js');
  for (const a of ['portal', 'portal_add_device', 'portal_add_app_id', 'portal_add_group', 'portal_delete', 'portal_profile', 'expiry_calendar',
    'anisette_on_device']) {
    assert.ok(web.includes(`case '${a}'`), a);
  }
  assert.ok(page.includes('portalBody') && page.includes('onDeviceCard'));
});

test("Apple's daemon answers", { skip: !process.env.MACOS_ADI && "Apple's daemon isn't ours to keep here: MACOS_ADI names it" }, async () => {
  const binary = fs.readFileSync(process.env.MACOS_ADI);
  await macadi.withAdi({ binary, host: Buffer.from(Array.from({ length: 16 }, (_, i) => i)) }, async adi => {
    assert.ok(!adi.isProvisioned());
    assert.throws(() => adi.passwords(), e => e.status === macadi.NOT_PROVISIONED);
    assert.throws(() => adi.startProvisioning(Buffer.from("not Apple's")), macadi.AdiError);
    assert.ok(!adi.isProvisioned());
  });
});
