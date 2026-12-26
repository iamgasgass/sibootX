'use strict';
// Apple sign-in against a scripted GrandSlam (the Python build's
// tests/test_apple.py): the SRP exchange (s2k and s2k_fo, session data keyed
// on S or H(S)), what Apple's Status asks for next, the second factor's ways;
// and the developer portal's pieces (CSR, team kinds, names).
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-'));
const crypto = require('../src/crypto');
const der = require('../src/der');
const http = require('../src/http');
const plist = require('../src/plist');
const srp = require('../src/srp');
const gsa = require('../src/apple/gsa');
const portal = require('../src/apple/portal');
const anisette = require('../src/apple/anisette');

class FakeHeaders { constructor() { this.routingInfo = '17106176'; } cpd() { return { bootstrap: true }; } pairs() { return [['X-Apple-I-MD', 'x']]; } }

const response = (status, body = Buffer.alloc(0)) => ({ status, ok: status >= 200 && status < 300, read: async () => Buffer.from(body) });
const jsonBody = v => Buffer.from(JSON.stringify(v));

/** GrandSlam's two SRP requests, and the second factor's endpoints. */
class Apple {
  constructor(password, { status = {}, protocol = 's2k', keyOnHash = false, numbers = [], noDevices = false } = {}) {
    Object.assign(this, { password, status, protocol, keyOnHash, numbers, noDevices });
    this.calls = []; this.code = '123456'; this.refuseSend = null; this.http = this;
  }
  url(key) { return 'https://gsa.example/' + key; }
  async headers() { return new FakeHeaders(); }
  baseHeaders() { return new http.Headers(); }
  async plistPost(url, body, extra = null) {
    const r = body.Request;
    // As Apple since 2026-12-25: without an app's name the account isn't looked up.
    if (!(extra || {})['X-Apple-Client-App-Name']) return { Status: { ec: -20970, em: 'Your account information was entered incorrectly.' } };
    if (r.o === 'init') {
      this.email = r.u;
      this.salt = nodeCrypto.randomBytes(16);
      const iterations = 1000;
      const digest = crypto.sha256(Buffer.from(this.password));
      const pin = this.protocol === 's2k_fo' ? Buffer.from(digest.toString('hex')) : digest;
      const x = srp.xWithoutUser(srp.GRANDSLAM, this.salt, crypto.pbkdf2('sha256', pin, this.salt, iterations, 32));
      this.server = new srp.Server(srp.GRANDSLAM, Buffer.from(this.email), this.salt, x);
      this.a = r.A2k;
      return { s: this.salt, B: this.server.public(), i: iterations, c: 'c-value', sp: this.protocol, Status: { ec: 0 } };
    }
    const session = this.server.process(this.a);
    if (!Buffer.from(r.M1).equals(session.clientProof)) return { Status: { ec: -20101, em: 'Your Apple ID or password was entered incorrectly.' } };
    const base = this.keyOnHash ? crypto.sha256(session.premaster) : session.premaster;
    const key = crypto.hmac('sha256', base, Buffer.from('extra data key:'));
    const iv = crypto.hmac('sha256', base, Buffer.from('extra data iv:')).subarray(0, 16);
    const spd = plist.dumpsXml({ adsid: '000123', GsIdmsToken: 'token', fn: 'Test' });
    return { M2: session.serverProof, spd: crypto.aesCbc(key, iv, crypto.pkcs7Pad(spd), true), Status: Object.assign({ ec: 0 }, this.status) };
  }
  async get(url, o = {}) {
    this.calls.push(['GET', url, null]);
    if (url === 'https://gsa.apple.com/auth') {
      return response(200, jsonBody({ trustedPhoneNumbers: this.numbers.map(([id, shown, calls]) => ({ id, numberWithDialCode: shown, pushMode: calls ? 'voice' : 'sms' })),
        noTrustedDevices: this.noDevices }));
    }
    if (url.endsWith('trustedDeviceSecondaryAuth')) return response(200);
    if (url.endsWith('validateCode')) {
      const ok = o.headers.get('security-code') === this.code;
      return response(200, plist.dumpsXml({ Status: { ec: ok ? 0 : -21669 } }));
    }
    throw new Error(url);
  }
  async put(url, o) {
    this.calls.push(['PUT', url, o.json]);
    const number = o.json.phoneNumber.id;
    if (this.refuseSend) return response(this.refuseSend);
    if (!this.numbers.map(n => n[0]).includes(number)) return response(412, jsonBody({ trustedPhoneNumbers: [{ id: this.numbers[0][0] }] }));
    return response(200, '{}');
  }
  async post(url, o) {
    this.calls.push(['POST', url, o.json]);
    if (o.json.securityCode.code === this.code) return response(200, '{}');
    return response(400, jsonBody({ serviceErrors: [{ code: '-21669', message: 'Incorrect code' }] }));
  }
}

const login = (apple, password = 'right') => gsa.srpLogin(apple, 'a@example.com', password);

test('signed in, and the session data (s2k, s2k_fo; keyed on S or H(S))', async () => {
  for (const protocol of ['s2k', 's2k_fo']) {
    for (const keyOnHash of [false, true]) {
      const stage = await login(new Apple('right', { protocol, keyOnHash }));
      assert.strictEqual(stage[0], 'logged_in');
      assert.strictEqual(stage[1].adsid, '000123');
    }
  }
});

test('a wrong password', async () => {
  await assert.rejects(login(new Apple('right'), 'wrong'), gsa.WrongPassword);
});

test('what comes next', async () => {
  let s = await login(new Apple('right', { status: { au: 'trustedDeviceSecondaryAuth' } }));
  assert.deepStrictEqual([s[0], s[2]], ['devices', false]);
  assert.strictEqual((await login(new Apple('right', { status: { au: 'secondaryAuth' } })))[0], 'phone');
  s = await login(new Apple('right', { status: { hsc: 409 } }));
  assert.deepStrictEqual([s[0], s[2]], ['devices', true]);
  assert.strictEqual((await login(new Apple('right', { status: { au: 'repair', hsc: 409 } })))[0], 'logged_in');
});

const NUMBERS = [[1, '+90 ••• •• 12', false], [3, '+1 ••• 77', true]];

async function runWith(apple, answers, byPhone = false, sent = false) {
  const asked = [];
  await gsa.secondFactor(apple, { adsid: '1', GsIdmsToken: 't' }, byPhone, sent, async p => { asked.push(p); return answers.length ? answers.shift() : null; });
  return asked;
}

test('second factor: the ways offered', async () => {
  const apple = new Apple('x', { numbers: NUMBERS });
  const asked = await runWith(apple, ['123456']);
  assert.deepStrictEqual(asked[0].options.map(o => o[1]), ['Text +90 ••• •• 12', 'Call +90 ••• •• 12', 'Call +1 ••• 77',
    'Send it to my Apple devices', 'Send the code again']);
  assert.ok(asked[0].message.includes('Apple devices'));
  assert.strictEqual(apple.calls[apple.calls.length - 1][0], 'GET');
});

test('second factor: another way, then the code', async () => {
  const apple = new Apple('x', { numbers: NUMBERS });
  const asked = await runWith(apple, ['call:3', '123456']);
  assert.ok(asked[1].message.includes('Apple is calling +1 ••• 77'));
  assert.deepStrictEqual(apple.calls[apple.calls.length - 2][2], { phoneNumber: { id: 3 }, mode: 'voice' });
  assert.strictEqual(apple.calls[apple.calls.length - 1][2].mode, 'voice');
});

test('second factor: a wrong code, then the right one', async () => {
  const asked = await runWith(new Apple('x', { numbers: NUMBERS }), ['text:1', '654321', '123456']);
  assert.ok(asked[2].message.startsWith('That code was wrong.'));
});

test('by phone texts the first number that takes texts', async () => {
  const apple = new Apple('x', { numbers: [[3, '+1 ••• 77', true], [5, '+44 ••• 01', false]] });
  const asked = await runWith(apple, ['123456'], true);
  assert.deepStrictEqual(apple.calls[1][2], { phoneNumber: { id: 5 }, mode: 'sms' });
  assert.ok(asked[0].message.includes('texted to +44 ••• 01'));
});

test('412 names the number Apple has', async () => {
  const apple = new Apple('x', { numbers: [[4, '+90 ••• 44', false]] });
  await runWith(apple, ['text:9', '123456']);
  assert.deepStrictEqual(apple.calls.filter(c => c[0] === 'PUT').map(c => c[2].phoneNumber.id), [9, 4]);
});

test('nowhere to send a code; refused before a choice is NoCode, after one a hint; cancel', async () => {
  await assert.rejects(runWith(new Apple('x', { noDevices: true }), []), gsa.NoCode);
  let apple = new Apple('x', { numbers: NUMBERS });
  apple.refuseSend = 403;
  await assert.rejects(runWith(apple, [], true), gsa.NoCode);
  apple = new Apple('x', { numbers: NUMBERS });
  apple.refuseSend = 403;
  const asked = await runWith(apple, ['text:1', '123456']);
  assert.ok(asked[1].message.startsWith('Apple did not send it that way (HTTP 403)'));
  await assert.rejects(runWith(new Apple('x', { numbers: NUMBERS }), []), gsa.Cancelled);
});

test('answers and bare plists', () => {
  assert.deepStrictEqual(gsa.answerOf(' 12 34 56 '), ['code', '123456']);
  assert.deepStrictEqual(gsa.answerOf('call:7'), ['way', ['phone', 7, true]]);
  assert.deepStrictEqual(gsa.answerOf('devices'), ['way', ['devices']]);
  assert.deepStrictEqual(gsa.barePlist('<dict><key>a</key><string>b</string></dict>'), { a: 'b' });
  assert.strictEqual(gsa.barePlist('nonsense'), null);
});

test('anisette: client infos, claims, device id', () => {
  assert.ok(anisette.androidAdi({ client_info: '<MacBookPro13,2> <macOS;13.1;22C65> <x>' }));
  assert.ok(!anisette.androidAdi({ client_info: anisette.CURRENT_MAC_CLIENT_INFO }));
  assert.deepStrictEqual(anisette.macVersion('<MacBookPro15,1> <Mac OS X;10.15.2;19C57>'), [10, 15]);
  assert.strictEqual(anisette.macVersion('<PC> <Windows;6.2(0,0);9200>'), null);
  assert.strictEqual(anisette.Anisette.forClaim('https://x', { client_info: '<PC> <Windows;6.2(0,0);9200>', user_agent: '' }, anisette.CURRENT_MAC), null);
  const a = anisette.Anisette.forClaim('https://x', { client_info: '<PC> <Windows;6.2(0,0);9200>', user_agent: '' }, anisette.ADVERTISED);
  assert.strictEqual(a.info.user_agent, anisette.AKD_USER_AGENT);
  assert.match(a.deviceId(), /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.ok(a.statePath().endsWith('.plist'));
});

test('portal: a CSR OpenSSL reads, signed by the key; team kinds; App ID names', () => {
  const key = crypto.rsaGenerate(2048);
  const pem = portal.buildCsr(key);
  assert.match(pem, /^-----BEGIN CERTIFICATE REQUEST-----\n/);
  const body = Buffer.from(pem.split('\n').filter(l => !l.startsWith('-----')).join(''), 'base64');
  const [csr] = der.read(body);
  const [info, alg, sig] = der.children(csr.content);
  assert.ok(nodeCrypto.verify('sha256', info.raw || Buffer.concat([Buffer.from([0x30]), der.length(info.content.length), info.content]),
    nodeCrypto.createPublicKey(key), sig.content.subarray(1)));
  assert.ok(alg);
  assert.ok(portal.isFree({ type: 'Individual', memberships: [{ name: 'Xcode Free Provisioning Program' }] }));
  assert.ok(!portal.isFree({ type: 'Individual', memberships: [{ name: 'Apple Developer Program' }] }));
  assert.ok(!portal.isFree({ type: 'Company/Organization' }));
  assert.ok(portal.isFree({ type: 'Individual' }));
  assert.strictEqual(portal.cleanName('Délta — Emulator!'), 'D lta Emulator');
  assert.strictEqual(portal.cleanName('***'), 'siboot X App');
  assert.strictEqual(portal.cleanName('x'.repeat(80)).length, 60);
});
