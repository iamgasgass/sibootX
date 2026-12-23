'use strict';
// What BariStore 1.6.0 to 1.6.4 fixed, in siboot X (as ashell/tests/test_fixes.py): a keepalive probe, an answer to
// an install that was lost, a saved sign-in whose anisette server is down or whose token Apple ended, a disk image
// that isn't the manifest's, and what an unusual IPA is signed into.
const helpers = require('./helpers');
const { test, afterEach } = require('node:test');
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const http = require('../src/http');
const plist = require('../src/plist');
const state = require('../src/state');
const install = require('../src/install');
const appMod = require('../src/app');
const anisette = require('../src/apple/anisette');
const gsa = require('../src/apple/gsa');
const portal = require('../src/apple/portal');
const jit = require('../src/device/jit');
const services = require('../src/device/services');
const tcp = require('../src/device/tcp');
const codesign = require('../src/sign/codesign');
const zip = require('../src/sign/zip');

const saved = [];
const patch = (o, k, v) => { saved.push([o, k, o[k]]); o[k] = v; };
afterEach(() => { for (const [o, k, v] of saved.reverse()) o[k] = v; saved.length = 0; });

const MAC = 'https://new.ani.sidestore.io', OTHER = 'https://mac-ani.jkcoxson.com';
const ADV = { client_info: '<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>', user_agent: 'akd' };
const HEADERS = { result: 'Headers', 'X-Apple-I-MD-M': 'm', 'X-Apple-I-MD': 'o' };

test('a keepalive probe and repeats are answered, a plain acknowledgment is not', async () => {
  const ours = Buffer.alloc(16, 2), theirs = Buffer.alloc(16, 1), sent = [];
  const stack = new tcp.Stack(ours, theirs, 16000, p => sent.push(p));
  const opening = stack.connect(5000);
  const port = sent[0].readUInt16BE(40), ack = (sent[0].readUInt32BE(44) + 1) >>> 0;
  const deliver = (flags, seq, payload = Buffer.alloc(0)) => {
    const t = Buffer.alloc(20);
    t.writeUInt16BE(5000, 0); t.writeUInt16BE(port, 2); t.writeUInt32BE(seq, 4); t.writeUInt32BE(ack, 8);
    t[12] = 5 << 4; t[13] = flags; t.writeUInt16BE(65535, 14);
    const ip = Buffer.alloc(8);
    ip.writeUInt32BE(0x60000000, 0); ip.writeUInt16BE(20 + payload.length, 4); ip[6] = 6; ip[7] = 64;
    stack.deliver(Buffer.concat([ip, theirs, ours, t, payload]));
  };
  const acks = () => sent.splice(0).map(p => p.readUInt32BE(48));
  deliver(tcp.SYN | tcp.ACK, 999);
  await opening;
  acks();
  deliver(tcp.ACK, 999);
  assert.deepStrictEqual(acks(), [1000]);
  deliver(tcp.ACK, 1000);
  assert.deepStrictEqual(acks(), [], 'two stacks would answer each other for ever');
  deliver(tcp.ACK | tcp.PSH, 1000, Buffer.from('hello'));
  assert.deepStrictEqual(acks(), [1005]);
  deliver(tcp.ACK, 1004);
  assert.deepStrictEqual(acks(), [1005]);
  deliver(tcp.SYN | tcp.ACK, 999);
  assert.deepStrictEqual(acks(), [1005]);
  for (let i = 0; i < 2; i++) { deliver(tcp.FIN | tcp.ACK, 1005); assert.deepStrictEqual(acks(), [1006]); }
  stack.linkDown('over');
});

const NOW = { CFBundleIdentifier: 'a.T', CFBundleVersion: '7', CFBundleShortVersionString: '1.2', ProfileValidated: true, Path: '/new' };
const signed = kw => new install.Prepared({ name: 'Emu', bundleId: 'a.T', info: { CFBundleVersion: '7', CFBundleShortVersionString: '1.2' }, ...kw });

test('whether an app landed', () => {
  const p = signed();
  assert.ok(install.landed(p, [], [NOW]));
  assert.ok(install.landed(p, [{ ...NOW, Path: '/old' }], [NOW]));
  assert.ok(!install.landed(p, [NOW], [NOW]), 'the copy that was there');
  assert.ok(!install.landed(p, [], [{ ...NOW, CFBundleVersion: '6' }]));
  assert.ok(!install.landed(p, [], []));
});

test('after a lost answer the app is looked for and never sent twice', async () => {
  const run = async listings => {
    const a = new appMod.App();
    const ipa = path.join(helpers.scratch(), 'a.ipa');
    fs.writeFileSync(ipa, '');
    let sent = 0;
    a.device = async () => 'new tunnel';
    patch(install, 'install', async () => { sent++; throw new install.Unconfirmed('lost'); });
    patch(services, 'installedApps', async () => (listings.length > 1 ? listings.shift() : listings[0]));
    patch(appMod.CONFIRM, 'least', 50);
    patch(appMod.CONFIRM, 'every', 10);
    const out = await a.installOrAsk('old', signed({ ipa }), 'opts', null, null).catch(e => e);
    return [out, sent];
  };
  let [out, sent] = await run([[], [], [NOW]]);
  assert.strictEqual(out[1], 'opts');
  assert.strictEqual(sent, 1);
  [out, sent] = await run([[]]);
  assert.ok(out instanceof install.Unconfirmed);
  assert.strictEqual(sent, 1);
});

const servers = (mac, other) => {
  const s = { asked: [] };
  s.post = async url => {
    const server = url.slice(0, -'/v3/get_headers'.length);
    s.asked.push(server);
    const reply = server === MAC ? mac : other;
    if (!reply) throw new http.HttpError('down');
    return { status: 200, ok: true, json: async () => reply, read: async () => Buffer.alloc(0) };
  };
  return s;
};
const identity = () => {
  const a = new anisette.Anisette(MAC, ADV);
  a.adiPb = Buffer.from('adi'); a.via = MAC;
  a.save();
  return a;
};

test('another server of the library answers for a saved sign-in', async () => {
  state.saveSettings({ anisette: '' });
  const a = identity(), s = servers(null, HEADERS);
  assert.strictEqual((await a.headers(s, null)).machineId, 'm');
  assert.strictEqual(a.via, OTHER);
  const again = new anisette.Anisette(MAC, ADV);
  assert.strictEqual(again.via, OTHER);
  assert.strictEqual(again.adiPb.toString(), 'adi');
  s.asked.length = 0;
  await again.headers(s, null);
  assert.deepStrictEqual(s.asked, [OTHER]);
});

test('only its own server can lose an identity, and a chosen server is the only one', async () => {
  state.saveSettings({ anisette: '' });
  let a = identity();
  await assert.rejects(a.headers(servers(null, { result: 'Error', message: '-45061' }), null));
  assert.strictEqual(a.adiPb.toString(), 'adi');
  state.saveSettings({ anisette: MAC });
  a = identity();
  const s = servers(null, HEADERS);
  await assert.rejects(a.headers(s, null));
  assert.deepStrictEqual([...new Set(s.asked)], [MAC]);
  state.saveSettings({ anisette: '' });
});

test('the route keeps what the server advertises, as the a-Shell build writes it', () => {
  gsa.saveRoute(MAC, anisette.CURRENT_MAC, ADV);
  assert.deepStrictEqual(gsa.savedRoute(), [MAC, anisette.CURRENT_MAC]);
  assert.deepStrictEqual(gsa.savedAdvertised(), ADV);
  state.writePrivate(state.path('anisette-server'), MAC + '\n' + anisette.CURRENT_MAC);
  assert.deepStrictEqual(gsa.savedRoute(), [MAC, anisette.CURRENT_MAC]);
  assert.strictEqual(gsa.savedAdvertised(), null);
});

function apple(...answers) {
  const tokens = [];
  const account = new gsa.Account('a@b.c', 'adsid', 'idms', Buffer.alloc(0), Buffer.alloc(0), '', '', 'old', Date.now() + 1e9);
  const gs = { baseHeaders: () => new http.Headers(), portalHeaders: async () => new anisette.Headers('m', 'o', 'r', 'd'), http: {
    post: async (url, { headers }) => {
      tokens.push(headers.get('X-Apple-GS-Token'));
      const code = answers.shift();
      return { status: code === 401 ? 401 : 200, read: async () => (code === 401 ? Buffer.from('no') : plist.dumpsXml({ resultCode: code })) };
    } } };
  return [new portal.Portal(gs, account), account, tokens];
}

test('a token Apple ended is renewed and the request sent again', async () => {
  for (const refusal of [1100, 401]) {
    const [p, , tokens] = apple(refusal, 0);
    patch(gsa, 'appToken', async (gs, account) => { account.xcodeToken = 'new'; });
    await p.call('listTeams');
    assert.deepStrictEqual(tokens, ['old', 'new']);
  }
});

test('a sign-in Apple ended asks for the password next; no network ends nothing', async () => {
  let [p, account] = apple(1100);
  patch(gsa, 'appToken', async () => { throw new gsa.TokenRefused('no'); });
  await assert.rejects(p.call('listTeams'), portal.PortalError);
  assert.ok(!account.tokenFresh());
  await assert.rejects(gsa.resume(), gsa.SessionEnded);
  [p, account] = apple(1100);
  patch(gsa, 'appToken', async () => { throw new gsa.Other('down'); });
  await assert.rejects(p.call('listTeams'), portal.PortalError);
  assert.strictEqual(account.idmsToken, 'idms');
});

test('only a disk image the manifest signs is kept', async () => {
  const image = Buffer.from('image'.repeat(50)), trust = Buffer.from('trust');
  const make = (i, t) => {
    const item = b => ({ Digest: nodeCrypto.createHash('sha384').update(b).digest(), Info: {} });
    return { 'Image.dmg': i, 'Image.dmg.trustcache': t, 'BuildManifest.plist': plist.dumpsXml(
      { BuildIdentities: [{ Manifest: { PersonalizedDMG: item(i), LoadableTrustCache: item(t) } }] }) };
  };
  const read = async (files, asked = []) => {
    const client = { get: async url => {
      const name = url.slice(url.lastIndexOf('/') + 1), body = files[name];
      asked.push(name);
      let given = false;
      return { ok: !!body, status: body ? 200 : 404, read: async () => Buffer.alloc(0),
        chunk: async () => { if (given) return Buffer.alloc(0); given = true; return body; } };
    } };
    const [, paths] = await jit.files(client, jit.PERSONALIZED_DDI, jit.personalizedWanted);
    return paths.map(p => fs.readFileSync(p, 'utf8'));
  };
  const kept = path.join(state.path(jit.PERSONALIZED_DDI[1]), 'Image.dmg'), right = [image.toString(), 'trust'];
  assert.deepStrictEqual(await read(make(image, trust)), right);
  assert.deepStrictEqual(await read({}), right, 'kept: nothing downloaded');
  fs.writeFileSync(kept, 'image');          // cut short, as an older siboot X kept it
  const asked = [];
  assert.deepStrictEqual(await read(make(image, trust), asked), right);
  assert.deepStrictEqual(asked, ['Image.dmg']);
  fs.unlinkSync(kept);                      // the mirrors moved on, and the image kept is gone
  assert.deepStrictEqual(await read(make(Buffer.from('newer'), Buffer.from('newer trust'))), ['newer', 'newer trust']);
  fs.unlinkSync(kept);
  await assert.rejects(read({ ...make(Buffer.from('right'), trust), 'Image.dmg': Buffer.from('wrong') }), jit.NotWhole);
});

test('what code is', () => {
  const thin = helpers.macho(0x4000);
  assert.ok(codesign.isMacho(thin.subarray(0, 16)));
  assert.ok(codesign.isMacho(Buffer.concat([Buffer.from('cafebabe00000001', 'hex'), Buffer.alloc(20)])));
  assert.ok(!codesign.isMacho(Buffer.concat([Buffer.from('cafebabe00000034', 'hex'), Buffer.alloc(20)])), 'a Java class');
  for (const kind of [1, 10]) {             // an object file, a dSYM
    const d = Buffer.from(thin);
    d.writeUInt32LE(kind, 12);
    assert.ok(!codesign.isMacho(d));
  }
});

test('names without the UTF-8 flag, and entries without Unix modes', async () => {
  const dir = helpers.scratch(), src = path.join(dir, 'a.ipa'), out = path.join(dir, 'o.ipa'), name = 'Payload/A.app/Şarkı.txt';
  await helpers.makeIpa(src, [[name, 'song', 0o644]]);
  const data = fs.readFileSync(src);
  const local = data.indexOf('PK\x03\x04', 0, 'latin1'), central = data.indexOf('PK\x01\x02', 0, 'latin1');
  data[local + 7] &= ~8; data[central + 9] &= ~8;
  data.fill(0, central + 38, central + 42);
  fs.writeFileSync(src, data);
  const z = new zip.ZipReader(src);
  assert.deepStrictEqual(z.namelist(), [name]);
  const w = new zip.ZipWriter(out);
  await w.copyRaw(z, z.infolist()[0]);
  w.finish();
  z.close();
  const o = new zip.ZipReader(out);
  assert.strictEqual(o.infolist()[0].externalAttr >>> 16, 0o100644);
  assert.strictEqual(o.read(name).toString(), 'song');
  o.close();
});
