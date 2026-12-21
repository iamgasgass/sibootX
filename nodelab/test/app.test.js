'use strict';
// siboot X while it runs (ashell/tests/test_siboot.py: Page, Run, Tools,
// Settings, Housekeeping, Commands, Switching, AppIdLabels,
// MainProfileRefused), with the iPhone, Apple and the downloads stood in for.
const h = require('./helpers');
const { describe, test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const nodeHttp = require('http');
const nodeCrypto = require('crypto');
const { spawnSync } = require('child_process');

process.env.SIBOOTX_NO_STDIN = '1';
const appMod = require('../src/app');
const web = require('../src/web');
const main = require('../src/main');
const catalog = require('../src/catalog');
const install = require('../src/install');
const handoff = require('../src/handoff');
const state = require('../src/state');
const services = require('../src/device/services');
const sessionMod = require('../src/device/session');
const flow = require('../src/pairing/flow');
const portal = require('../src/apple/portal');
const anisette = require('../src/apple/anisette');
const plist = require('../src/plist');
const p12 = require('../src/sign/p12');
const sw = require('../src/switch');
const logMod = require('../src/log');
const { sleep } = require('../src/util');

const { App, Failure, Cancelled } = appMod;

/** Patches for one test, put back after it. */
function patcher() {
  const saved = [];
  const patch = (owner, name, value) => { saved.push([owner, name, Object.getOwnPropertyDescriptor(owner, name)]); owner[name] = value; };
  patch.restore = () => {
    for (const [owner, name, d] of saved.reverse()) {
      if (d) Object.defineProperty(owner, name, d); else delete owner[name];
    }
    saved.length = 0;
  };
  return patch;
}

async function until(siboot, cond, what, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const s = siboot.snapshot();
    if (cond(s)) return s;
    await sleep(20);
  }
  throw new Error('timed out: ' + what);
}

/** A tool task to its end: its card. */
async function task(siboot, tool, job) {
  for (let i = 0; i < 100 && !siboot.spawnTask(tool, 't', job); i++) await sleep(20);
  return (await until(siboot, s => s.task && !s.task.running, "the task's end")).task;
}

function request(port, method, p, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const r = nodeHttp.request({ host: '127.0.0.1', port, path: p, method, headers }, res => {
      const parts = [];
      res.on('data', d => parts.push(d));
      res.on('end', () => resolve([res.statusCode, res.headers, Buffer.concat(parts)]));
    });
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

const freePort = () => new Promise(resolve => {
  const s = require('net').createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
});

const fakeSession = { udid: '00008140-TEST', properties: {}, close() {} };

// ---------------------------------------------------------------- the page

describe('Page', () => {
  let siboot, server, port, key;
  const quits = [];
  const action = async r => JSON.parse((await request(port, 'POST', `/${key}/api/action`, JSON.stringify(r),
    { 'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}` }))[2]);

  beforeEach(async () => {
    process.env.SIBOOTX_DEVICE = '127.0.0.1:1';      // no iPhone, no network
    siboot = new App();
    key = nodeCrypto.randomBytes(16).toString('hex');
    port = await freePort();
    server = new web.Web(siboot, port, key, () => quits.push(1));
    await server.start();
  });
  afterEach(async () => {
    server.stop();
    await siboot.running;
    delete process.env.SIBOOTX_DEVICE;
  });

  test('the key, the host and the origin', async () => {
    const [status, headers, page] = await request(port, 'GET', `/${key}/`);
    assert.strictEqual(status, 200);
    assert.ok(page.includes('sibootx'));
    assert.ok(headers['content-security-policy'].includes("frame-ancestors 'none'"));
    assert.strictEqual((await request(port, 'GET', `/${key}`))[0], 301);
    assert.strictEqual((await request(port, 'GET', `/${'0'.repeat(32)}/`))[0], 404);
    assert.strictEqual((await request(port, 'GET', `/${key}/`, null, { Host: `evil.example:${port}` }))[0], 403);
    assert.strictEqual((await request(port, 'POST', `/${key}/api/action`, '{"action":"check"}',
      { 'Content-Type': 'application/json', Origin: 'https://evil.example' }))[0], 403);
    assert.strictEqual((await request(port, 'POST', `/${key}/api/action`, '{"action":"check"}', { 'Content-Type': 'text/plain' }))[0], 404);
    assert.deepStrictEqual((await request(port, 'GET', `/${key}/assets/SibootLogo.png`))[2].subarray(0, 4), Buffer.from('\x89PNG', 'latin1'));
    assert.strictEqual((await request(port, 'GET', `/${key}/assets/../web.js`))[0], 404);
    const ping = JSON.parse((await request(port, 'GET', `/${key}/api/ping`))[2]);
    assert.ok(ping.sibootx === true && ping.boot === appMod.bootId());
  });

  test('the address without its key leads to the page only while it waits for its first visit', async () => {
    assert.strictEqual((await request(port, 'GET', '/'))[0], 200, 'no welcome: nothing said');
    assert.ok(!(await request(port, 'GET', '/'))[2].includes(key));
    server.welcomeUntil = Date.now() + 60000;
    const [status, headers] = await request(port, 'GET', '/');
    assert.deepStrictEqual([status, headers.location], [302, `/${key}/`]);
    assert.strictEqual((await request(port, 'GET', '/', null, { Host: `evil.example:${port}` }))[0], 403);
    await request(port, 'GET', `/${key}/api/state`);
    assert.strictEqual((await request(port, 'GET', '/'))[0], 200, 'found: closed');
  });

  test('the state never carries a password', async () => {
    const s = JSON.parse((await request(port, 'GET', `/${key}/api/state`))[2]);
    for (const k of ['device', 'account', 'choice', 'builds', 'run', 'installed', 'downloads', 'anisette_servers', 'open', 'keep_awake']) {
      assert.ok(k in s, k);
    }
    assert.deepStrictEqual(s.builds.map(b => b.key), catalog.ALL);
    assert.strictEqual(s.run.steps.length, 8);
    assert.strictEqual(s.app_name, 'Node.js Lab');
  });

  test('the page sets text, never markup, and uses all its art', () => {
    const page = fs.readFileSync(path.join(__dirname, '..', 'src', 'web.html'), 'utf8');
    for (const risky of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
      assert.ok(!page.includes(risky), risky);
    }
    for (const name of web.ART) assert.ok(page.includes(name), name + ' is unused');
    assert.ok(!/a-Shell's browser|Type sibootx/.test(page), 'nothing of a-Shell left');
  });

  test('actions', async () => {
    assert.strictEqual((await action({ action: 'nope' })).ok, false);
    assert.deepStrictEqual(await action({ action: 'open_url', url: 'file:///etc/passwd' }), { ok: false, message: "siboot X doesn't open that link." });
    assert.deepStrictEqual(await action({ action: 'open_url', url: 'sidestore://x' }), { ok: true, url: 'sidestore://x' });
    assert.deepStrictEqual(await action({ action: 'choose', build: 'sidestore', channel: 'nightly' }), { ok: true });
    assert.strictEqual(siboot.snapshot().choice.channel, 'nightly');
    assert.deepStrictEqual(await action({ action: 'choose', build: 'altstore', channel: 'nightly' }), { ok: true });
    assert.deepStrictEqual(siboot.snapshot().choice, { build: 'altstore', channel: 'stable', version: null });
    // The install waits at its start, so the second finds siboot X busy.
    let go;
    const gate = new Promise(r => { go = r; });
    const first = App.prototype.installRun;
    siboot.installRun = async function (c, custom) { await gate; return first.call(this, c, custom); };
    assert.ok((await action({ action: 'install' })).ok);
    assert.deepStrictEqual(await action({ action: 'install' }), { ok: false, message: appMod.BUSY });
    await action({ action: 'cancel' });
    assert.strictEqual(siboot.snapshot().run.error, 'Install cancelled.');
    go();
    await siboot.running;
    assert.ok(!siboot.busy());
    assert.strictEqual(siboot.snapshot().run.error, 'Install cancelled.', 'the cancelled run ends without a word');
    assert.strictEqual((await action({ action: 'save_file', name: '../evil.sh', data: 'AAAA' })).ok, false);
    const saved = await action({ action: 'save_file', name: 'rp_pairing_file.plist', data: Buffer.from('<plist/>').toString('base64') });
    assert.ok(saved.ok);
    assert.strictEqual(fs.readFileSync(path.join(state.exports(), 'rp_pairing_file.plist'), 'utf8'), '<plist/>');
    const link = (await action({ action: 'sidestore_certificate' })).url;
    assert.ok(link.startsWith('sidestore://certificate?callback_template=http%3A%2F%2F127.0.0.1%3A'));
    assert.ok(link.includes('%24%28BASE64_CERT%29'));
    assert.deepStrictEqual(await action({ action: 'quit' }), { ok: true });
    await sleep(400);
    assert.strictEqual(quits.length, 1);
  });

  test('loopback actions', async () => {
    // Turn on Loopback's buttons: WireGuard's App Store page opens (no other
    // app's link does), Loopback.conf is saved in Files, and Check again
    // answers (a stand-in iPhone here: on).
    const link = siboot.snapshot().loopback.wireguard_store;
    assert.deepStrictEqual(await action({ action: 'open_url', url: link }), { ok: true, url: link });
    assert.strictEqual((await action({ action: 'open_url', url: 'sing-box://import-remote-profile?url=x' })).ok, false);
    const saved = await action({ action: 'save_wireguard' });
    assert.ok(saved.ok);
    assert.ok(saved.message.endsWith('› sibootx › Loopback.conf'), saved.message);
    assert.ok(fs.readFileSync(path.join(state.exports(), 'Loopback.conf'), 'utf8').includes('Endpoint = 127.0.0.1:51820'));
    assert.deepStrictEqual(await action({ action: 'check', now: true }), { ok: true, on: true, message: '' });
  });

  test('an IPA from Files', async () => {
    const url = `/${key}/api/upload`;
    const o = { Origin: `http://127.0.0.1:${port}`, 'Content-Type': 'application/octet-stream' };
    assert.deepStrictEqual(JSON.parse((await request(port, 'POST', url, 'not a zip at all', o))[2]), { ok: false, message: "That file isn't an IPA." });
    const r = JSON.parse((await request(port, 'POST', url, await h.ipaBytes('com.SideStore.SideStore'), o))[2]);
    assert.ok(r.ok, JSON.stringify(r));
    assert.deepStrictEqual([r.custom.bundle_id, r.custom.recognized], ['com.SideStore.SideStore', 'sidestore']);
    assert.strictEqual(siboot.snapshot().choice.build, 'custom');
  });

  test("SideStore's answer is read, and its link answers with a page", async () => {
    const data = Buffer.from(Array.from({ length: 300 }, (_, i) => i * 7 % 256));
    const b64 = data.toString('base64');
    const encoded = b64.replace(/\+/g, '%2B').replace(/\//g, '%2F').replace(/=/g, '%3D');
    assert.deepStrictEqual(web.certificateLink(`data=${encoded}&password=A1&B2`), [data, 'A1&B2']);
    assert.deepStrictEqual(web.certificateLink('data=' + b64), [data, '']);
    assert.strictEqual(web.certificateLink('password=x'), null);
    assert.strictEqual(web.certificateLink('data=%%%'), null);
    assert.deepStrictEqual(web.percentDecode('a%2Bb%zz%4'), Buffer.from('a+b%zz%4'));
    const [status, , page] = await request(port, 'GET', `/${key}/certificate?data=nothing`);
    assert.strictEqual(status, 200);
    assert.ok(page.includes('Go back to Node.js Lab'));
    const s = await until(siboot, x => x.task, 'the note');
    assert.strictEqual(s.task.error, "SideStore's answer carried no certificate siboot X can read.");
  });

  test('a switch file over its own route', async () => {
    const o = { 'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}` };
    const [status, , data] = await request(port, 'POST', `/${key}/api/switch`, JSON.stringify({ text: 'x'.repeat(2 << 20), password: 'p' }), o);
    assert.deepStrictEqual([status, JSON.parse(data).ok], [200, false]);
    assert.ok(JSON.parse(data).message.includes("isn't a switch file"), JSON.parse(data).message);
    assert.strictEqual((await request(port, 'POST', `/${key}/api/switch`, '{}', { ...o, Origin: 'http://evil.example' }))[0], 403);
  });

  test('an app siboot X opens goes through the page', async () => {
    const opened = siboot.openApp('livecontainer://x', 'Open LiveContainer');
    const s = await until(siboot, x => x.open, 'the open');
    assert.deepStrictEqual([s.open.url, s.open.title], ['livecontainer://x', 'Open LiveContainer']);
    await request(port, 'POST', `/${key}/api/hidden`, '', { Origin: `http://127.0.0.1:${port}` });
    assert.strictEqual(await opened, true, 'the page went hidden: the app opened');
    assert.strictEqual(siboot.snapshot().open, null);
    const refused = siboot.openApp('livecontainer://y');
    const t = await until(siboot, x => x.open && x.open.url === 'livecontainer://y', 'the second open');
    assert.deepStrictEqual(await action({ action: 'opened', id: t.open.id, value: false }), { ok: true });
    assert.strictEqual(await refused, false, 'closed on the page');
  });
});

// ---------------------------------------------------------------- the install run

describe('Run', () => {
  const patch = patcher();
  let rec, ipa, signed, handed;
  beforeEach(async () => {
    rec = h.record();
    ipa = path.join(h.scratch('dl'), 'SideStore.ipa');
    fs.writeFileSync(ipa, await h.ipaBytes('com.SideStore.SideStore'));
    patch(sessionMod, 'route', async () => null);
    patch(flow, 'loadRecord', () => rec);
    patch(App.prototype, 'device', async () => fakeSession);
    patch(App.prototype, 'apple', async () => [null, null]);
    patch(App.prototype, 'team', async () => new portal.Team('TEAM123456', 'Test', '', true));
    patch(App.prototype, 'signInHandoff', async () => null);
    patch(catalog, 'latest', async () => new catalog.Release('0.6.2', 'https://x', 'v0.6.2'));
    patch(catalog, 'download', async () => ipa);
    const cert = new portal.DevCert(Buffer.from('der'), null, 'SERIAL', 'MID');
    patch(install, 'shared', async () => new install.Shared(cert, []));
    signed = [];
    patch(install, 'sign', async (ctx, sh, p, build) => {
      signed.push([p, build]);
      return new install.Prepared({ ipa: p, source: p, bundleId: 'com.SideStore.SideStore.TEAM123456', originalId: 'com.SideStore.SideStore',
        name: 'SideStore', version: '0.6.2', build: catalog.SIDESTORE, expires: 1900000000, certSerial: 'SERIAL', info: {},
        executable: 'Payload/A.app/A', sidestoreExecutable: null });
    });
    patch(install, 'install', async (session, prepared, status) => status('Uploading', 50));
    handed = [];
    patch(handoff, 'handOver', async (...a) => { handed.push(a.slice(1, 3)); return new handoff.Handed(); });
    install.save([]);
  });
  afterEach(() => patch.restore());

  test('SideStore through eight steps', async () => {
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    await siboot.running;
    const run = siboot.snapshot().run;
    assert.strictEqual(run.error, '');
    assert.deepStrictEqual(run.steps.map(s => s.state), Array(8).fill('done'));
    assert.deepStrictEqual(run.done, { title: 'SideStore is installed', notes: [], trust: true, open: 'sidestore://', lc_certificate: null });
    assert.deepStrictEqual(signed, [[ipa, catalog.SIDESTORE]]);
    assert.deepStrictEqual(handed, [[catalog.SIDESTORE, 'com.SideStore.SideStore.TEAM123456']]);
    assert.deepStrictEqual(install.installed().map(e => [e.bundle_id, e.build, e.ipa, e.cert_serial]),
      [['com.SideStore.SideStore.TEAM123456', 'sidestore', ipa, 'SERIAL']]);
    assert.ok(!siboot.busy());
    assert.ok(!fs.existsSync(state.path('task-running')));
  });

  /** Loopback off until the stand-in user turns it on (`on`). */
  function loopbackOff() {
    const routes = [sessionMod.NO_VPN, null];
    patch(sessionMod, 'route', async () => routes.shift());
    const loopback = { on: false };
    patch(sessionMod, 'vpnUp', async () => loopback.on);
    return loopback;
  }

  test('where GitHub is blocked the IPA comes first', async () => {
    // Loopback off: the IPA is got first, then Turn on Loopback shows until
    // it answers, and closes by itself.
    const loopback = loopbackOff();
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    const s = await until(siboot, x => x.question && x.question.waiting, 'Turn on Loopback');
    assert.deepStrictEqual([s.question.kind, s.question.title, s.question.waiting],
      ['loopback', 'Turn on Loopback', appMod.WAITING_LOOPBACK]);
    const steps = Object.fromEntries(s.run.steps.map(x => [x.key, x.state]));
    assert.deepStrictEqual([steps.network, steps.download], ['waiting', 'done']);
    assert.strictEqual(s.loopback.wireguard_store, 'https://apps.apple.com/app/id1441195209');
    assert.ok(!('import' in s.loopback));
    assert.strictEqual(s.loopback.conf, 'Loopback.conf');
    loopback.on = true;
    await siboot.running;
    assert.strictEqual(siboot.snapshot().run.error, '');
  });

  test('Turn on Loopback cancelled', async () => {
    loopbackOff();
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    const s = await until(siboot, x => x.question, 'Turn on Loopback');
    siboot.answer(s.question.id, null);
    await siboot.running;
    assert.strictEqual(siboot.snapshot().run.error, 'Install cancelled.');
  });

  test('a download that breaks before Loopback is tried again', async () => {
    const loopback = loopbackOff();
    const tries = [];
    patch(catalog, 'download', async (build, channel, release, dest) => {
      tries.push(dest);
      if (tries.length === 1) throw new catalog.CatalogError('The download broke off: reset');
      return ipa;
    });
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    const s = await until(siboot, x => x.question, 'Turn on Loopback');
    assert.strictEqual(s.run.steps.find(x => x.key === 'download').state, 'pending');
    loopback.on = true;
    await siboot.running;
    assert.deepStrictEqual([siboot.snapshot().run.error, tries.length], ['', 2]);
  });

  test('a custom IPA asks for an App ID and is kept by its name', async () => {
    const siboot = new App();
    const d = catalog.downloadsDir();
    fs.mkdirSync(d, { recursive: true });
    const custom = path.join(d, 'Custom.ipa');
    fs.writeFileSync(custom, await h.ipaBytes('com.example.mine'));
    siboot.setCustom(custom);
    patch(install, 'sign', async (ctx, sh, p) => new install.Prepared({ ipa: p, source: p, bundleId: 'com.example.mine.TEAM123456',
      originalId: 'com.example.mine', name: 'A', version: '1.0', build: null, expires: 0, certSerial: 'SERIAL', info: {}, executable: '' }));
    siboot.startInstall();
    const q = (await until(siboot, x => x.question, 'the App ID question')).question;
    assert.deepStrictEqual([q.kind, q.title, q.button], ['confirm', 'Use an App ID?', 'Install']);
    assert.ok(q.message.includes('uses 1 of your 10 App IDs left this week'), q.message);
    siboot.answer(q.id, true);
    await siboot.running;
    const run = siboot.snapshot().run;
    assert.deepStrictEqual([run.error, run.done.title, run.done.open], ['', 'A is installed', null]);
    const kept = path.join(d, 'Custom (com.example.mine).ipa');
    assert.ok(fs.existsSync(kept) && !fs.existsSync(custom));
    assert.strictEqual(install.installed()[0].ipa, kept);
    assert.strictEqual(siboot.snapshot().custom.path, kept);
    assert.ok(siboot.snapshot().downloads.some(x => x.name === 'A'));
    assert.deepStrictEqual(handed, []);
  });

  test('cancel while a popup waits', async () => {
    patch(App.prototype, 'apple', async function () {
      await this.ask('signin', 'Sign in');
      throw new Cancelled('Sign-in cancelled.');
    });
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    await until(siboot, x => x.question, 'the sign-in popup');
    siboot.cancelInstall();
    let run = siboot.snapshot().run;
    assert.deepStrictEqual([run.running, run.error], [false, 'Install cancelled.']);
    assert.strictEqual(run.steps.find(s => s.key === 'signin').state, 'pending');
    await siboot.running;
    assert.ok(!siboot.busy());
    run = siboot.snapshot().run;
    assert.strictEqual(run.error, 'Install cancelled.');
    assert.deepStrictEqual(signed, []);
  });

  test('a failure says its step and guide', async () => {
    patch(install, 'shared', async () => { throw new install.InstallError('Your Apple ID has used all 10 App IDs'); });
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    await siboot.running;
    const run = siboot.snapshot().run;
    assert.strictEqual(run.steps.find(s => s.key === 'sign').state, 'failed');
    assert.strictEqual(run.guide.title, 'Out of App IDs');
  });

  test('steps and guides', () => {
    const steps = appMod.stepsFor(catalog.SIDESTORE);
    assert.deepStrictEqual([steps.length, steps[4].title, steps[6].title], [8, 'Download SideStore', 'Install SideStore']);
    assert.strictEqual(appMod.stepsFor(catalog.CUSTOM)[4].title, 'Use your imported IPA');
    assert.strictEqual(appMod.stepsFor(catalog.LIVECONTAINER)[4].title, 'Download SS + LiveContainer');
    assert.strictEqual(appMod.signFailure(new Error('Your Apple ID has used all 10 App IDs')).guide.title, 'Out of App IDs');
    assert.ok(appMod.signFailure(new Error('Apple refused: developer error 2160')).guide);
    assert.strictEqual(appMod.signFailure(new Error('something else')).guide, null);
    assert.strictEqual(appMod.livecontainerCertificateUrl(Buffer.from([0xfb, 0xff]), 'a b'),
      'livecontainer://certificate?cert=%2B%2F8%3D&password=a%20b');
  });

  test('an error siboot X did not expect is said and logged with its stack', () => {
    assert.strictEqual(appMod.words(new install.InstallError('refused')), 'refused');
    assert.strictEqual(appMod.words(Object.assign(new Error('ENOENT: no such file'), { code: 'ENOENT' })), 'ENOENT: no such file');
    assert.ok(appMod.words(new TypeError('x is undefined')).startsWith('siboot X failed: TypeError: x is undefined'));
  });
});

// ---------------------------------------------------------------- the tools

const ident = h.selfSigned();

describe('Tools', { skip: !ident && 'openssl is needed for a certificate' }, () => {
  const patch = patcher();
  let cert, fake, profiles, signedIpas, options, onDevice;
  beforeEach(() => {
    cert = new portal.DevCert(ident.leaf, ident.key, 'SERIAL', 'MID');
    fake = {
      appIds: async () => [new portal.AppId('A1', 'com.example.quick.TEAM123456', 'Quick', {}, 0)],
      teams: async () => [new portal.Team('TEAM123456', 'Test', '', true)],
      profile: async (team, app) => Buffer.concat([Buffer.from('cms-head'), plist.dumps({ Entitlements: {
        'application-identifier': `${team}.${app.identifier}`, 'get-task-allow': true }, ExpirationDate: new Date(Date.UTC(2030, 0, 2, 3, 4, 5)),
      DeveloperCertificates: [cert.der] }, { binary: false }), Buffer.from('cms-tail')]),
    };
    patch(App.prototype, 'device', async () => fakeSession);
    patch(App.prototype, 'apple', async () => [null, null]);
    patch(App.prototype, 'portal', () => fake);
    patch(App.prototype, 'team', async () => new portal.Team('TEAM123456', 'Test', '', true));
    patch(install, 'shared', async ctx => new install.Shared(cert, await ctx.portal.appIds('TEAM123456')));
    onDevice = ['com.example.quick.TEAM123456', 'com.example.slow.TEAM123456'];
    patch(services, 'installedApps', async () => onDevice.map(b => ({ CFBundleIdentifier: b,
      CFBundleDisplayName: b.split('.')[2][0].toUpperCase() + b.split('.')[2].slice(1), ProfileValidated: true,
      SignerIdentity: 'Apple Development: Test', Entitlements: { 'application-identifier': 'TEAM123456.' + b, 'get-task-allow': true } }))
      .concat([{ CFBundleIdentifier: 'com.apple.store', ProfileValidated: false }]));
    profiles = [];
    patch(services, 'installProfile', async (s, profile) => { profiles.push(profile); });
    patch(services, 'installProfiles', async (s, blobs) => blobs.map(b => { profiles.push(b); return ''; }));
    patch(services, 'profiles', async () => [await fake.profile('TEAM123456', new portal.AppId('A1', 'com.example.quick.TEAM123456', 'Q', {}, 0))]);
    signedIpas = []; options = [];
    patch(install, 'sign', async (ctx, sh, p, build, rec, opts) => {
      options.push(opts ? opts.json() : null);
      signedIpas.push(p);
      return new install.Prepared({ ipa: p, source: p, bundleId: 'com.example.slow.TEAM123456', originalId: 'com.example.slow', name: 'Slow',
        version: '1', build: null, expires: 1900000000, certSerial: 'SERIAL', info: {}, executable: '' });
    });
    patch(install, 'install', async () => {});
    const ipa = path.join(h.scratch('kept'), 'slow.ipa');
    fs.writeFileSync(ipa, 'PK');
    const entry = (b, serial, p = '') => new install.Installed({ bundle_id: b, original_id: b.split('.').slice(0, -1).join('.'),
      name: b.split('.')[2][0].toUpperCase() + b.split('.')[2].slice(1), ipa: p, team: 'TEAM123456', cert_serial: serial });
    install.save([entry('com.example.quick.TEAM123456', 'SERIAL'), entry('com.example.slow.TEAM123456', 'OLD', ipa),
      entry('com.example.gone.TEAM123456', 'SERIAL')]);
    try { fs.unlinkSync(state.path('running')); } catch (e) { /* none */ }
  });
  afterEach(() => patch.restore());

  test('with Quick refresh off every app is signed again', async () => {
    state.saveSettings({ quick_refresh: false });
    try {
      const siboot = new App();
      let t = await task(siboot, 'apps', a => a.refresh('com.example.slow.TEAM123456'));
      assert.strictEqual(t.error, '');
      t = await task(siboot, 'apps', a => a.refresh('com.example.quick.TEAM123456'));
      assert.deepStrictEqual(profiles, [], 'no profile alone');
      assert.match(t.error, /its IPA is gone/);
      assert.strictEqual(signedIpas.length, 1);
    } finally { state.saveSettings({ quick_refresh: true }); }
  });

  test('a quick refresh gives back an app group and Increased Memory Limit', async () => {
    const quick = 'com.example.quick.TEAM123456';
    const groups = new Map(), calls = [];
    const original = fake.profile;
    fake.profile = async (team, app) => {
      const raw = await original(team, app);
      const p = plist.loads(raw.subarray(8, raw.length - 8));
      if (groups.get(app.identifier)) p.Entitlements[install.APP_GROUPS] = [...groups.get(app.identifier)].sort();
      if (calls.some(c => c[0] === 'addCapability')) p.Entitlements[install.INCREASED_MEMORY_ENTITLEMENT] = true;
      return Buffer.concat([Buffer.from('cms-head'), plist.dumps(p, { binary: false }), Buffer.from('cms-tail')]);
    };
    fake.groupId = async (team, g) => 'GRP-' + g;
    fake.assignGroup = async (team, app, gid) => { calls.push(['assignGroup', app.identifier, gid]);
      if (!groups.has(app.identifier)) groups.set(app.identifier, new Set()); groups.get(app.identifier).add(gid.slice(4)); return true; };
    fake.addCapability = async (team, app, c) => { calls.push(['addCapability', app.identifier, c]); };
    const listed = services.installedApps;
    patch(services, 'installedApps', async s => (await listed(s)).map(a => a.CFBundleIdentifier === quick
      ? Object.assign({}, a, { Entitlements: Object.assign({}, a.Entitlements, { [install.APP_GROUPS]: ['group.' + quick],
        [install.INCREASED_MEMORY_ENTITLEMENT]: true }) }) : a));
    const t = await task(new App(), 'apps', a => a.refresh(quick));
    assert.deepStrictEqual([t.error, t.result], ['', 'Refreshed Quick. It lasts until 2030-01-02.']);
    assert.deepStrictEqual(calls, [['assignGroup', quick, 'GRP-group.' + quick], ['addCapability', quick, install.INCREASED_MEMORY]]);
    assert.strictEqual(profiles.length, 1);
    assert.deepStrictEqual(signedIpas, []);
  });

  test('a profile that stays without the app group is never installed: signed again', async () => {
    const quick = 'com.example.quick.TEAM123456';
    fake.groupId = async (team, g) => 'GRP-' + g;
    fake.assignGroup = async () => false;
    const listed = services.installedApps;
    patch(services, 'installedApps', async s => (await listed(s)).map(a => a.CFBundleIdentifier === quick
      ? Object.assign({}, a, { Entitlements: Object.assign({}, a.Entitlements, { [install.APP_GROUPS]: ['group.x'] }) }) : a));
    const kept = install.installed();
    const ipa = kept.find(e => e.ipa).ipa;
    kept.forEach(e => { if (e.bundle_id === quick) e.ipa = ipa; });
    install.save(kept);
    const t = await task(new App(), 'apps', a => a.refresh(quick));
    assert.strictEqual(t.error, '');
    assert.ok(t.result.startsWith('Refreshed Quick. Quick was signed again: its new profile could not be installed.'), t.result);
    assert.deepStrictEqual(profiles, []);
    assert.strictEqual(signedIpas.length, 1);
  });

  test('an App ID two apps share gets one profile, installed once', async () => {
    const sh = new install.Shared(cert, [new portal.AppId('A1', 'com.example.quick.TEAM123456', 'Q', {}, 0)]);
    const mk = n => new install.Installed({ bundle_id: 'com.example.quick.TEAM123456', cert_serial: 'SERIAL', name: n });
    const plans = install.quickPlans(sh, [mk('Q'), mk('Q2')], {});
    const ctx = { portal: fake, team: new portal.Team('TEAM123456', 'Test', '', true), status: () => {} };
    const fetched = await install.fetchQuick(ctx, sh, plans);
    assert.deepStrictEqual([...fetched.keys()], ['A1']);
    assert.deepStrictEqual(await install.installQuick(fakeSession, plans, fetched, () => {}), [['ok', 1893553445], ['ok', 1893553445]]);
    assert.strictEqual(profiles.length, 1);
  });

  test('refresh all', async () => {
    const siboot = new App();
    const t = await task(siboot, 'apps', a => a.refresh());
    assert.deepStrictEqual([t.error, t.result], ['', 'Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. They last until 2030-01-02.']);
    assert.strictEqual(profiles.length, 1, 'the quick refresh: a new profile, nothing signed');
    assert.strictEqual(signedIpas.length, 1, 'the other one signed again from its IPA');
    const kept = Object.fromEntries(install.installed().map(e => [e.bundle_id, e]));
    assert.ok(!('com.example.gone.TEAM123456' in kept), 'an app gone from the iPhone is forgotten');
    assert.strictEqual(kept['com.example.quick.TEAM123456'].expires, 1893553445);
    assert.strictEqual(kept['com.example.slow.TEAM123456'].cert_serial, 'SERIAL');
    const apps = Object.fromEntries(siboot.snapshot().apps.map(a => [a.bundle_id, a]));
    assert.deepStrictEqual(Object.keys(apps).sort(), ['com.example.quick.TEAM123456', 'com.example.slow.TEAM123456']);
    assert.strictEqual(apps['com.example.quick.TEAM123456'].expires, 1893553445);
    assert.ok(apps['com.example.quick.TEAM123456'].by_siboot);
  });

  const catalogWith = versions => [{ key: 'com.example.slow', bundle_id: 'com.example.slow', name: 'Slow', icon: '',
    versions: versions.map(v => ({ source: 'S', source_url: 'https://s', channel: '', date: '', size: 0, sha256: '', min_os: '',
      notes: '', warning: '', ...v })) }];

  test('updates follow the source and track and go over the app', async () => {
    const kept = install.installed();
    const slow = kept.find(e => e.bundle_id === 'com.example.slow.TEAM123456');
    Object.assign(slow, { version: '1.0', origin: 'https://s', channel: 'beta', options: new install.Options(true) });
    install.save(kept);
    const siboot = new App();
    siboot.i.catalog = catalogWith([{ version: '1.1', url: 'https://s/1.1.ipa' }, { version: '2.0b', url: 'https://s/2.0b.ipa', channel: 'beta' }]);
    assert.deepStrictEqual(siboot.snapshot().updates.map(x => [x.bundle_id, x.from, x.version, x.channel]),
      [['com.example.slow.TEAM123456', '1.0', '2.0b', 'beta']], 'its own track');
    assert.deepStrictEqual(siboot.snapshot().tracks['com.example.slow.TEAM123456'], ['', 'beta']);
    const fetched = [];
    patch(catalog, 'fetch', async (url, dest) => {
      fetched.push(url);
      await h.makeIpa(dest, [['Payload/S.app/Info.plist', h.info('com.example.slow', 'S'), 0o644]]);
      return [10, nodeCrypto.createHash('sha256').update(fs.readFileSync(dest)).digest('hex')];
    });
    let t = await task(siboot, 'apps', a => a.updateApp('com.example.slow.TEAM123456'));
    assert.deepStrictEqual([t.error, t.result], ['', 'Slow is updated to 2.0b.']);
    assert.deepStrictEqual(fetched, ['https://s/2.0b.ipa']);
    assert.strictEqual(options[options.length - 1].remove_extensions, true, 'its options');
    assert.strictEqual(options[options.length - 1].app_id, 'com.example.slow.TEAM123456', 'over itself');
    const e = install.installed().find(x => x.bundle_id === 'com.example.slow.TEAM123456');
    assert.deepStrictEqual([e.version, e.source_url], ['1', 'https://s/2.0b.ipa']);
    assert.ok(e.ipa.endsWith('Custom (com.example.slow).ipa') && fs.existsSync(e.ipa));
    // Back to stable: what the stable track offers is the update now.
    siboot.setChannel('com.example.slow.TEAM123456', '');
    assert.deepStrictEqual(siboot.snapshot().updates.map(x => x.version), ['1.1']);
    assert.throws(() => siboot.setChannel('com.example.slow.TEAM123456', 'nightly'), Failure);
    t = await task(siboot, 'apps', a => a.updateAll());
    assert.strictEqual(t.result, '1 app updated.');
    assert.strictEqual(fetched[fetched.length - 1], 'https://s/1.1.ipa');
  });

  test('an app from before sources were kept takes only a newer stable', () => {
    const kept = install.installed();
    kept.find(e => e.bundle_id === 'com.example.slow.TEAM123456').version = '3.0';
    install.save(kept);
    const siboot = new App();
    siboot.i.catalog = catalogWith([{ version: '2.0', url: 'https://s/2.ipa' }]);
    assert.deepStrictEqual(siboot.snapshot().updates, []);
    siboot.i.catalog = catalogWith([{ version: '3.1', url: 'https://s/3.1.ipa' }]);
    assert.deepStrictEqual(siboot.snapshot().updates.map(x => x.version), ['3.1']);
  });

  test("an app's options and sign again", async () => {
    const siboot = new App();
    assert.ok(siboot.setAppOptions('com.example.slow.TEAM123456', false, null));
    let t = await task(siboot, 'apps', a => a.signAgain('com.example.slow.TEAM123456'));
    assert.deepStrictEqual([t.error, t.result], ['', 'Slow is signed again.']);
    assert.strictEqual(options[options.length - 1].increased_memory, false);
    assert.strictEqual(options[options.length - 1].app_id, 'com.example.slow.TEAM123456', 'over itself');
    const kept = Object.fromEntries(install.installed().map(e => [e.bundle_id, e]));
    assert.strictEqual(kept['com.example.slow.TEAM123456'].options.increasedMemory, false);
    assert.strictEqual(kept['com.example.slow.TEAM123456'].expires, 1900000000);
    assert.ok(!siboot.setAppOptions('com.example.quick.TEAM123456', null, ''));
    t = await task(siboot, 'apps', a => a.signAgain('com.example.quick.TEAM123456'));
    assert.ok(t.error.includes("no longer has this app's IPA"));
    assert.throws(() => siboot.setAppOptions('com.example.quick.TEAM123456', null, '0'.repeat(24) + '.png'), Failure);
    assert.throws(() => siboot.setAppOptions('com.not.mine', true, null), Failure);
    await task(siboot, 'apps', a => a.refresh('com.example.slow.TEAM123456'));
    assert.strictEqual(options[options.length - 1].increased_memory, false);
  });

  async function command(...argv) {
    const lines = [];
    const write = main.write;
    main.write = t => lines.push(String(t));
    try { return [await main.main(argv), lines.join('')]; } finally { main.write = write; }
  }

  test('refresh without siboot X running', async () => {
    assert.deepStrictEqual(await command('refresh'), [0, 'Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. They last until 2030-01-02.\n']);
    assert.deepStrictEqual(await command('refresh', 'com.example.quick.TEAM123456'), [0, 'Refreshed Quick. It lasts until 2030-01-02.\n']);
    assert.strictEqual((await command('refresh', 'com.not.mine'))[0], 1);
    assert.strictEqual((await command('refresh', 'a', 'b'))[0], 2);
  });

  test('refresh stops at a question', async () => {
    patch(App.prototype, 'team', async function () {
      await this.choose('Which team signs?', '', ['One', 'Two']);
      throw new Cancelled('Cancelled.');
    });
    assert.deepStrictEqual(await command('refresh'),
      [1, "Can't refresh: Which team signs? needs an answer on siboot X's page. Open siboot X and try there.\n"]);
  });

  test('refresh asks the running siboot X', async () => {
    const siboot = new App();
    const key = nodeCrypto.randomBytes(16).toString('hex');
    const port = await freePort();
    const server = new web.Web(siboot, port, key, () => {});
    await server.start();
    try {
      new main.Running(port, key).save();
      assert.deepStrictEqual(await command('refresh', 'com.example.quick.TEAM123456'), [0, 'Refreshed Quick. It lasts until 2030-01-02.\n']);
      assert.strictEqual(siboot.snapshot().task.result, 'Refreshed Quick. It lasts until 2030-01-02.');
    } finally {
      server.stop();
      fs.unlinkSync(state.path('running'));
    }
  });

  test('one app without its IPA', async () => {
    fs.unlinkSync(install.installed()[1].ipa);
    const siboot = new App();
    let t = await task(siboot, 'apps', a => a.refresh('com.example.slow.TEAM123456'));
    assert.strictEqual(t.error, 'Refreshed 0 of 1. Slow: Slow: its IPA is gone; install it again from the Install tab');
    t = await task(siboot, 'apps', a => a.refresh('com.not.mine'));
    assert.ok(t.error.includes("siboot X didn't install this app"));
  });

  test("SideStore's certificate, with its password, the empty one or another certificate's ID", async () => {
    fake.certificateList = async () => [new portal.CertSummary('SERIALX', 'SideStore', 0, true)];
    fake.certificateWithKey = async () => new portal.CertSummary('SERIALX', 'SideStore', 0, true);
    fake.certificates = async () => [{ machineId: 'THE-MACHINE-ID', serialNumber: 'SERIALX' }];
    patch(portal, 'signsWith', () => false);
    const used = [];
    patch(portal, 'useKey', key => used.push(key));
    for (const [password, sent] of [['pw', 'pw'], ['', 'whatever'], ['THE-MACHINE-ID', 'whatever']]) {
      const data = p12.pkcs12(cert.der, cert.key, password, 'SideStore');
      const siboot = new App();
      siboot.spawnTask('certs', 'c', a => a.useCertificate(data, sent));
      const q = (await until(siboot, s => s.question, 'the question')).question;
      assert.deepStrictEqual([q.kind, q.title], ['confirm', "Use SideStore's certificate?"]);
      siboot.answer(q.id, true);
      await siboot.running;
      assert.strictEqual(siboot.snapshot().task.result, 'siboot X now signs with “SideStore”.', password);
    }
    assert.strictEqual(used.length, 3);
  });

  test("Xcode's Apple Development certificates are left out of the list, and counted", async () => {
    const listed = [
      { serialNumber: 'IOS1', machineName: 'SideStore', certificatePlatform: 'ios', certContent: cert.der },
      { serialNumber: 'IOS2', machineName: 'AltStore', certificateType: { name: 'iOS Development', platform: 'ios' } },
      { serialNumber: 'XCODE', name: 'Apple Development: Someone', certificateType: { name: 'Apple Development' } },
      { serialNumber: 'MAC', certificatePlatform: 'mac' },
      { serialNumber: 'UNSAID', machineName: 'Old tool' },
    ];
    const p = new portal.Portal(null, null);
    p.certificates = async () => listed;
    const certs = await p.certificateList('T1', cert.key);
    assert.deepStrictEqual(certs.map(c => c.serial).sort(), ['IOS1', 'IOS2', 'UNSAID']);
    assert.strictEqual(certs.appleDevelopment, 2);
    assert.deepStrictEqual(certs.filter(c => c.current).map(c => c.serial), ['IOS1']);
    // Only revoking one is refused: an imported Xcode certificate still signs.
    p.certificates = async () => [{ serialNumber: 'XCODE', certificateType: { name: 'Apple Development' }, certContent: cert.der }];
    assert.strictEqual((await p.certificateList('T1', cert.key)).length, 0);
    assert.strictEqual((await p.certificateWithKey('T1', cert.key)).serial, 'XCODE');

    fake.certificateList = async () => Object.assign([new portal.CertSummary('SERIALY', 'iPad', 0, true)], { appleDevelopment: 2 });
    const siboot = new App();
    assert.strictEqual(siboot.snapshot().certs_xcode, 0);
    await siboot.loadCerts();
    assert.deepStrictEqual(siboot.snapshot().certs.map(c => c.serial), ['SERIALY']);
    assert.strictEqual(siboot.snapshot().certs_xcode, 2);
  });

  test('A full team says how many certificates it left out', async () => {
    const asked = [];
    const ctx = {
      team: { id: 'T1' }, status() {},
      portal: {
        async certificate() { throw new portal.PortalError('no room', portal.CERTS_FULL); },
        async certificateList() { return Object.assign([new portal.CertSummary('IOS1', 'SideStore', 0, false)], { appleDevelopment: 1 }); },
      },
      async ask(title, message, options) { asked.push([message, options]); return install.KEEP_IT; },
    };
    await assert.rejects(install.certificate(ctx), install.InstallError);
    assert.ok(asked[0][0].includes('Not listed: an Apple Development certificate, the kind Xcode makes'));
    assert.strictEqual(asked[0][1].length, 2);
    assert.ok(install.leftOut(3).startsWith('Not listed: 3 Apple Development certificates,'));
  });

  test("iLoader's second anisette server is among the macOS-library ones", () => {
    const at = u => anisette.SERVERS.indexOf(u);
    assert.ok(at('https://ani3.stikstore.app') < at('https://ani2.iloader.app'));
    assert.ok(at('https://ani2.iloader.app') < at('https://ani.jkcoxson.com'));
    assert.ok(handoff.KEPT_HOSTS.includes('ani2.iloader.app'));
  });

  test("the anisette list is iLoader X's, and Auto keeps to a library", () => {
    assert.strictEqual(anisette.LIST.length, 24);
    assert.deepStrictEqual(anisette.LIST[0], ['SideStore', 'https://ani.sidestore.io']);
    assert.deepStrictEqual(anisette.LIST[23], ['iLoader 2 (Mac ADI)', 'https://ani2.iloader.app']);
    assert.strictEqual(anisette.SERVERS[0], 'https://anisette.lillq.me');
    assert.strictEqual(anisette.SERVERS[anisette.SERVERS.length - 1], 'https://win.ani.sidestore.io');
    assert.strictEqual(anisette.SERVERS.length, 9);
    for (const u of ['https://ani.sidestore.io', 'http://5.249.163.88:6969', 'https://own.example']) {
      assert.strictEqual(anisette.library(u), anisette.ANDROID);
      assert.ok(!anisette.SERVERS.includes(u));
    }
    const c = anisette.candidates('https://ani.iloader.app');
    assert.deepStrictEqual(c.slice(0, 3), ['https://ani.iloader.app', 'https://new.ani.sidestore.io', 'https://mac-ani.jkcoxson.com']);
    assert.strictEqual(c.indexOf('https://anisette.lillq.me'), 7);
    assert.deepStrictEqual([...c].sort(), [...anisette.SERVERS].sort());
    assert.deepStrictEqual(anisette.candidates(null), anisette.SERVERS);
    assert.deepStrictEqual(anisette.candidates('https://own.example').slice(0, 2), ['https://own.example', 'https://anisette.lillq.me']);
    assert.deepStrictEqual(anisette.sameLibrary('https://anisette.lillq.me'), ['https://anisette.lillq.me']);
    const mac = anisette.sameLibrary('https://ani2.stikstore.app');
    assert.strictEqual(mac.length, 7);
    assert.ok(mac.every(u => anisette.library(u) === anisette.MAC));
    assert.deepStrictEqual(anisette.sameLibrary('https://win.ani.sidestore.io'), ['https://win.ani.sidestore.io']);
  });
});

// ---------------------------------------------------------------- settings and housekeeping

describe('Settings', () => {
  beforeEach(() => { for (const n of ['settings.json', 'anisette-choice']) { try { fs.unlinkSync(state.path(n)); } catch (e) { /* none */ } } });

  test('anisette servers added, checked, chosen and removed', async () => {
    const s = nodeHttp.createServer((req, res) => {
      const body = JSON.stringify({ client_info: '<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>', user_agent: 'akd/1.0' });
      res.writeHead(200, { 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
    });
    await new Promise(r => s.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${s.address().port}`;
    try {
      const a = new App();
      assert.ok((await a.addAnisette(url + '/')).includes('answers as MacBookPro18,3'));
      assert.strictEqual(anisette.chosen(), url);
      assert.deepStrictEqual(anisette.added(), [url]);
      await assert.rejects(a.setAnisette('https://not-added.example'), Failure);
      await assert.rejects(a.addAnisette('ani.example.com'), Failure);
      await a.setAnisette('');
      assert.ok(!anisette.chosen());
      await a.setAnisette(url);
      a.removeAnisette(url);
      assert.ok(!anisette.chosen());
      assert.deepStrictEqual(anisette.added(), []);
    } finally { s.close(); }
  });

  test('install options for the next install', () => {
    const a = new App();
    a.i.account.team = 'TEAM123456';
    a.setInstallOptions({ remove_extensions: true, app_id: 'com.me.app', copy: 'nonsense', increased_memory: 'yes' });
    const o = a.snapshot().options;
    assert.deepStrictEqual([o.remove_extensions, o.app_id, o.copy, o.increased_memory], [true, 'com.me.app', '', true]);
    assert.throws(() => a.setInstallOptions({ app_id: 'not an id' }), Failure);
  });
});

describe('Housekeeping', () => {
  beforeEach(() => {
    state.removeTree(catalog.downloadsDir());
    fs.mkdirSync(catalog.downloadsDir(), { recursive: true });
    for (const n of ['installed.json', 'catalog.json', 'task-running']) { try { fs.unlinkSync(state.path(n)); } catch (e) { /* none */ } }
  });
  const put = (name, size) => {
    const p = path.join(catalog.downloadsDir(), name);
    fs.writeFileSync(p, Buffer.alloc(size, 0x78));
    return p;
  };

  test('stored IPAs and cache are counted and cleared apart', () => {
    const stored = put('SideStore.ipa', 3000000);
    put('Madeira.ipa', 2000000);
    fs.writeFileSync(state.path('catalog.json'), '[]');
    install.save([new install.Installed({ bundle_id: 'com.SideStore.SideStore.T', name: 'SideStore', ipa: stored })]);
    const a = new App();
    assert.deepStrictEqual(a.cacheSizes(), [2000002, 3000000]);
    assert.strictEqual(a.clearCache(), 'Freed 2 MB.');
    assert.ok(fs.existsSync(stored));
    assert.ok(!fs.existsSync(state.path('catalog.json')));
    assert.strictEqual(a.clearIpas(), 'Freed 3 MB.');
    assert.deepStrictEqual(a.cacheSizes(), [0, 0]);
    assert.strictEqual(install.installed().length, 1, 'the apps stay');
  });

  test('reset forgets everything but the apps', async () => {
    put('SideStore.ipa', 10);
    install.save([new install.Installed({ bundle_id: 'a.b.T', name: 'A' })]);
    state.saveSettings({ theme: 'light' });
    const a = new App();
    await a.reset();
    assert.deepStrictEqual(install.installed(), []);
    assert.strictEqual(state.settings().theme, 'system');
    assert.deepStrictEqual(fs.existsSync(catalog.downloadsDir()) ? fs.readdirSync(catalog.downloadsDir()) : [], []);
    assert.ok(!a.snapshot().device.paired);
  });

  test('a task siboot X stopped during is said at the next start', () => {
    appMod.markTask('Refreshing apps', 'apps');
    const t = new App().snapshot().task;
    assert.deepStrictEqual([t.tool, t.title, t.running], ['apps', 'Refreshing apps', false]);
    assert.ok(t.error.startsWith('siboot X stopped before this was done.'));
    assert.strictEqual(new App().snapshot().task, null, 'said once');
    appMod.markTask('SideStore', 'install', catalog.SIDESTORE);
    const r = new App().snapshot().run;
    assert.deepStrictEqual([r.build, r.name], [catalog.SIDESTORE, 'SideStore']);
    assert.ok(r.error.startsWith('siboot X stopped'));
  });

  test('the report has no secrets', async () => {
    fs.writeFileSync(state.path('sibootx.log'), '');
    logMod.line('gsa: signing in as a@b.c');
    const text = await new App().report(false);
    assert.ok(text.startsWith(`siboot X ${require('../src/index').VERSION} log`), text.slice(0, 40));
    for (const word of ['password', 'token=', 'BEGIN']) assert.ok(!text.includes(word), word);
  });

  test('openjit finds the app by either id', () => {
    install.save([new install.Installed({ bundle_id: 'com.emu.app.TEAM1', original_id: 'com.emu.app', name: 'Emu' })]);
    assert.deepStrictEqual(appMod.jitTarget('COM.EMU.APP'), ['com.emu.app.TEAM1', 'Emu']);
    assert.deepStrictEqual(appMod.jitTarget('com.emu.app.team1'), ['com.emu.app.TEAM1', 'Emu']);
    assert.deepStrictEqual(appMod.jitTarget(' com.other '), ['com.other', 'com.other']);
  });
});

describe('Switching', () => {
  afterEach(async () => { await new App().reset(); });

  test("another siboot X's file, through the app", async () => {
    const b = d => Buffer.from(d).toString('base64');
    const installed = [{ bundle_id: 'com.SideStore.SideStore.TEAM123456', original_id: 'com.SideStore.SideStore', name: 'SideStore',
      version: '0.6.2', build: 'sidestore', team: 'TEAM123456' }];
    const files = { 'pairing.plist': b(h.record().toXml()), team: b('TEAM123456\nTest\nfree\n'), 'installed.json': b(JSON.stringify(installed)) };
    const text = await sw.seal({ from: 'ashell', version: '2.6.1', made: 1764600000, files }, 'pw', 'sibootx_switch', 100000);
    const a = new App();
    await assert.rejects(a.switchIn(text, 'wrong'), Failure);
    const done = await a.switchIn(text, 'pw');
    assert.strictEqual(done.deleted, false);
    const s = a.snapshot();
    assert.ok(s.device.paired);
    assert.deepStrictEqual([s.account.team, s.account.free], ['TEAM123456', true]);
    assert.deepStrictEqual(install.installed().map(e => e.bundle_id), ['com.SideStore.SideStore.TEAM123456']);
    assert.ok(!a.busy());
  });
});

describe('My Apps › App IDs and a refused main profile', () => {
  test('labels', () => {
    const ids = [['com.a.app.T', 'App'], ['com.a.app.T.Widget', 'Widget'], ['com.old.thing.T', 'Old Thing'],
      ['com.old.thing.T.Share', 'Share'], ['com.gone.T', 'Gone'], ['com.gone.T.Ext', 'Gone Ext']].map(([i, n]) => new portal.AppId('', i, n, {}, 0));
    const apps = [['com.a.app.T', 'App'], ['com.old.thing.T', 'Delta']];
    const entries = [new install.Installed({ bundle_id: 'com.old.thing.T', original_id: 'com.delta' })];
    assert.deepStrictEqual(appMod.labelAppIds(ids, apps, entries).map(x => [x.title, x.note, x.app]), [
      ['App', '', 'App'], ['App', 'extension', 'App'], ['Old Thing', 'used by Delta', 'Delta'],
      ['Delta', 'created under the Old Thing App ID', 'Delta'], ['Gone', '', ''], ['Gone Ext', 'under Gone', '']]);
  });

  const patch = patcher();
  afterEach(() => patch.restore());
  async function runWith(pick, error = "iOS wouldn't install the app (ApplicationVerificationFailed)", ent = null) {
    const a = new App();
    const asked = [], signed = [];
    a.choose = async (title, message, opts) => { asked.push(opts); return pick ? opts.find(o => o.startsWith(pick)) || null : null; };
    const tries = [new install.InstallError(error)];
    patch(install, 'install', async () => { if (tries.length) throw tries.pop(); });
    const prepared = new install.Prepared({ name: 'Emu', extensions: 2 });
    const again = async o => { signed.push(o.json()); return new install.Prepared({ name: 'Emu', extensions: o.removeExtensions ? 0 : 2 }); };
    return [await a.installOrAsk(null, prepared, new install.Options(), ent, again), asked, signed];
  }

  test('an App ID for each extension', async () => {
    const [[, opts], asked, signed] = await runWith('An App ID');
    assert.deepStrictEqual(asked, [['An App ID for each extension (2 more)', 'Install without extensions', 'Cancel']]);
    assert.strictEqual(opts.mainProfile, false);
    assert.strictEqual(signed[0].main_profile, false);
  });

  test('without extensions', async () => {
    const [[, opts]] = await runWith('Install without');
    assert.strictEqual(opts.removeExtensions, true);
  });

  test('cancel and other refusals stand', async () => {
    await assert.rejects(runWith(null), install.InstallError);
    await assert.rejects(runWith('An App ID', 'A free Apple Account can have 3 apps at once.'), install.InstallError);
    await assert.rejects(runWith('An App ID', undefined, {}), install.InstallError);
  });
});

// ---------------------------------------------------------------- the one-file build and its bootstrap

describe('Build', () => {
  test('one file, the same from the same sources, that runs as the sources do', () => {
    const build = require('../build');
    const a = build.build(), b = build.build();
    assert.strictEqual(a.sha256, b.sha256);
    assert.ok(a.text.startsWith(`// siboot X ${require('../src/index').VERSION} for Node.js Lab\n`));
    assert.strictEqual(require('../src/update').versionIn(a.text), require('../src/index').VERSION);
    const d = h.scratch('build');
    fs.writeFileSync(path.join(d, 'sibootx.js'), a.text);
    const r = spawnSync(process.execPath, [path.join(d, 'sibootx.js'), '--version'], { encoding: 'utf8' });
    assert.strictEqual(r.stdout.trim(), 'siboot X ' + require('../src/index').VERSION);
    const built = require(path.join(d, 'sibootx.js'));
    assert.strictEqual(typeof built.main, 'function');
  });

  test('the bootstrap runs the newest build it has, and the new one after an update', () => {
    const d = h.scratch('boot');
    const home = path.join(d, '.sibootx');
    fs.mkdirSync(path.join(home, 'app'), { recursive: true });
    fs.copyFileSync(path.join(__dirname, '..', 'bin', 'app.js'), path.join(d, 'app.js'));
    const fakeBuild = (version, answer) => `// siboot X ${version} for Node.js Lab
module.exports.main = async (argv, o) => { console.log('${version}', o.restarted ? 'restarted' : 'first'); return ${JSON.stringify(answer)}; };`;
    fs.writeFileSync(path.join(d, 'sibootx.js'), fakeBuild('2.6.1-nodelab.1', 0));
    let r = spawnSync(process.execPath, [path.join(d, 'app.js')], { encoding: 'utf8', env: { ...process.env, SIBOOTX_HOME: home } });
    assert.strictEqual(r.stdout, '2.6.1-nodelab.1 first\n');
    // A newer build Check for updates kept runs in place of the one beside.
    fs.writeFileSync(path.join(home, 'app', 'sibootx-0123456789abcdef.js'), fakeBuild('2.6.1-nodelab.2', 0));
    fs.writeFileSync(path.join(home, 'app', 'current'), JSON.stringify({ name: 'sibootx-0123456789abcdef.js', version: '2.6.1-nodelab.2' }));
    fs.writeFileSync(path.join(d, 'sibootx.js'), fakeBuild('2.6.1-nodelab.1', 0));
    r = spawnSync(process.execPath, [path.join(d, 'app.js')], { encoding: 'utf8', env: { ...process.env, SIBOOTX_HOME: home } });
    assert.ok(r.stdout.startsWith('2.6.1-nodelab.2 first\n'), r.stdout);
    // After an update siboot X answers "updated": the newest build is run again, in the same process.
    fs.writeFileSync(path.join(home, 'app', 'sibootx-0123456789abcdef.js'),
      `// siboot X 2.6.1-nodelab.2 for Node.js Lab
let n = 0; module.exports.main = async (argv, o) => { console.log(o.restarted ? 'restarted' : 'first'); return o.restarted ? 0 : 'updated'; };`);
    r = spawnSync(process.execPath, [path.join(d, 'app.js')], { encoding: 'utf8', env: { ...process.env, SIBOOTX_HOME: home } });
    assert.strictEqual(r.stdout, 'first\nrestarted\n');
  });

  test("the build runs in Node.js Lab: no ICU-only regular expression, no timer's unref taken for granted", () => {
    const text = require('../build').build().text;
    assert.ok(!/\\[pP]\{/.test(text.replace(/\\\\[pP]\{/g, '')), 'a \\p{…} escape needs ICU');
    const unguarded = text.split('\n').filter(l => /\.unref\(\)/.test(l) && !/if \([\w.]+\.unref\)/.test(l) && !l.trim().startsWith('//'));
    assert.deepStrictEqual(unguarded, []);
    assert.strictEqual(require('../src/device/jit').plain(' MeloCafé ÀÇÑ '), 'melocafe acn');
  });

  test("port 80's door leads to siboot X's address, and only there", async () => {
    const free = await new Promise(r => { const s = nodeHttp.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
    const door = new web.Door(8790, free);
    assert.ok(await door.start());
    try {
      const ask = (p, host) => new Promise((resolve, reject) => {
        nodeHttp.get({ host: '127.0.0.1', port: free, path: p, headers: { Host: host } }, res => { res.resume(); resolve([res.statusCode, res.headers.location]); })
          .on('error', reject);
      });
      assert.deepStrictEqual(await ask('/', '127.0.0.1'), [302, 'http://127.0.0.1:8790/']);
      assert.deepStrictEqual(await ask('/', `localhost:${free}`), [302, 'http://127.0.0.1:8790/']);
      assert.deepStrictEqual(await ask('/', 'evil.example'), [403, undefined]);
      assert.deepStrictEqual(await ask('/x/api/state', '127.0.0.1'), [404, undefined]);
      assert.ok(!(await new web.Door(8790, free).start()), 'a port taken is let go');
      assert.ok(!(await new web.Door(8790, 0).start()), 'none');
    } finally { door.stop(); }
  });

  test("an update keeps the build siboot X runs from until the next one, and the bootstrap goes on without it", () => {
    const update = require('../src/update');
    const dir = update.appDir();
    fs.rmSync(dir, { recursive: true, force: true });
    const put = (version, hash) => {
      const f = path.join(h.scratch('build'), 'sibootx.js');
      fs.writeFileSync(f, `// siboot X ${version} for Node.js Lab\n`);
      return update.place(f, hash.repeat(64).slice(0, 64));
    };
    put('2.6.1-nodelab.1', 'a');
    put('2.6.1-nodelab.2', 'b');
    const names = () => fs.readdirSync(dir).filter(n => n.endsWith('.js')).sort();
    assert.deepStrictEqual(names(), ['sibootx-aaaaaaaaaaaaaaaa.js', 'sibootx-bbbbbbbbbbbbbbbb.js'], 'the one running stays');
    put('2.6.1-nodelab.3', 'c');
    assert.deepStrictEqual(names(), ['sibootx-bbbbbbbbbbbbbbbb.js', 'sibootx-cccccccccccccccc.js']);
    assert.strictEqual(update.current().version, '2.6.1-nodelab.3');

    // A build that's gone by the time siboot X starts again (an update before this one removed it): no error.
    const d = h.scratch('boot');
    const home = path.join(d, '.sibootx');
    fs.mkdirSync(path.join(home, 'app'), { recursive: true });
    fs.copyFileSync(path.join(__dirname, '..', 'bin', 'app.js'), path.join(d, 'app.js'));
    const app = path.join(home, 'app');
    fs.writeFileSync(path.join(app, 'sibootx-1111111111111111.js'), `// siboot X 2.6.1-nodelab.4 for Node.js Lab
const fs = require('fs'), path = require('path');
module.exports.main = async () => {
  fs.writeFileSync(path.join(__dirname, 'sibootx-2222222222222222.js'), '// siboot X 2.6.1-nodelab.5 for Node.js Lab\\nmodule.exports.main = async () => { console.log("restarted"); return 0; };');
  fs.writeFileSync(path.join(__dirname, 'current'), JSON.stringify({ name: 'sibootx-2222222222222222.js', version: '2.6.1-nodelab.5' }));
  fs.unlinkSync(__filename);
  console.log('first');
  return 'updated';
};`);
    fs.writeFileSync(path.join(app, 'current'), JSON.stringify({ name: 'sibootx-1111111111111111.js', version: '2.6.1-nodelab.4' }));
    const r = spawnSync(process.execPath, [path.join(d, 'app.js')], { encoding: 'utf8', env: { ...process.env, SIBOOTX_HOME: home } });
    assert.strictEqual(r.stdout, 'first\nrestarted\n', r.stdout + r.stderr);
  });

  test('siboot X quits without ending the process, and starts again after an update', async () => {
    process.env.SIBOOTX_DEVICE = '127.0.0.1:1';
    try {
      try { fs.unlinkSync(state.path('running')); } catch (e) { /* none */ }
      const write = main.write;
      main.write = () => true;
      let done;
      try {
        done = main.main([]);
        let running = null;
        for (let i = 0; i < 100 && !(running = main.Running.load()); i++) await sleep(20);
        assert.ok(running, 'it says where it runs');
        assert.ok(await running.answers());
        const front = () => new Promise((resolve, reject) => {
          nodeHttp.get(running.short(), res => { res.resume(); resolve(res.statusCode); }).on('error', reject);
        });
        assert.strictEqual(await front(), 302, 'the address without its key leads to the page');
        await running.ask('api/state');
        assert.strictEqual(await front(), 200, 'once the page is found, it says where the page is');
        assert.strictEqual(await main.main([]), 0, 'app.js run again: siboot X runs already');
        assert.strictEqual(await front(), 302, 'and the address leads to the page again');
        const ok = await running.ask('api/action', { action: 'quit' });
        assert.deepStrictEqual(ok, { ok: true });
        assert.strictEqual(await done, 0);
        assert.ok(!(await running.answers()), 'closed');
      } finally { main.write = write; }
    } finally { delete process.env.SIBOOTX_DEVICE; }
  });
});

describe('Profiles', () => {
  // ashell/tests/test_siboot.py: Profiles.
  const NOW = 1000000;
  const vector = () => {
    const p = (uuid, name, aid, expires, created = 0, certs = [Buffer.from('c1')]) => {
      const d = { Name: name, TeamIdentifier: ['T1'], Entitlements: { 'application-identifier': aid },
        ExpirationDate: new Date((NOW + expires) * 1000), CreationDate: new Date(created * 1000), DeveloperCertificates: certs };
      if (uuid) d.UUID = uuid;
      return d;
    };
    const plists = [p('A', 'Old app', 'T1.com.gone.app', 100), p('B', 'Live ended', 'T1.com.live.app', -1),
      p('C', 'Live old', 'T1.com.live.app', 100, 10, [Buffer.from('c1')]),
      p('D', 'Live', 'T1.com.live.app', 500, 20, [Buffer.from('c1'), Buffer.from('c2')]),
      p('E', 'Widget', 'T1.com.live.app.widget', 50), p('F', 'Wild', 'T1.*', 100),
      p('G', 'Live other', 'T1.com.live.app', 400, 30, [Buffer.from('c3')]),
      p('H', 'Ent', 'T1.com.ent.one', 100), p('', 'No id', 'T1.com.x', 100), 'junk'];
    const apps = [{ bundle_id: 'com.live.app', name: 'Live', app_id: 'T1.com.live.app' },
      { bundle_id: 'com.other.bid', name: 'Other', app_id: 'T1.com.ent.one' }];
    return { plists, apps };
  };

  test('states and order', () => {
    const { plists, apps } = vector();
    const rows = appMod.profileRows(plists, apps, NOW);
    assert.deepStrictEqual(rows.map(r => [r.uuid, r.state, r.removable]), [
      ['B', 'expired', true], ['C', 'replaced', true], ['A', 'unused', true], ['E', 'in use', false],
      ['H', 'in use', false], ['F', 'wildcard', false], ['G', 'in use', false], ['D', 'in use', false]]);
    const by = Object.fromEntries(rows.map(r => [r.uuid, r]));
    assert.deepStrictEqual(by.F.apps, ['Live', 'Other']);
    assert.deepStrictEqual(by.H.apps, ['Other']);
    assert.deepStrictEqual(by.E.apps, ['Live']);
    assert.deepStrictEqual(by.A.apps, []);
    assert.deepStrictEqual([by.D.app_id, by.D.team, by.D.expires, by.D.created], ['com.live.app', 'T1', NOW + 500, 20]);
    assert.deepStrictEqual(Object.keys(by.D).sort(), ['app_id', 'apps', 'created', 'expires', 'name', 'removable', 'state', 'team', 'uuid']);
  });

  test('removing', async () => {
    const patch = patcher();
    try {
      const { plists, apps } = vector();
      const a = new App();
      a.i.apps = [];
      const removed = [];
      patch(a, 'deviceForTool', async () => 'session');
      patch(a, 'status', () => {});
      patch(install, 'now', () => NOW);
      patch(services, 'installedApps', async () => apps.map(x => ({ CFBundleIdentifier: x.bundle_id, CFBundleName: x.name,
        Entitlements: { 'application-identifier': x.app_id } })));
      patch(services, 'profiles', async () => plists.filter(x => typeof x === 'object').map(x =>
        Buffer.concat([Buffer.from('cms'), plist.dumpsXml(x), Buffer.from('signature')])));
      patch(services, 'removeProfile', async (s, uuid) => {
        if (uuid === 'C') throw new services.ServiceError("the iPhone didn't remove the profile (status 1)");
        removed.push(uuid);
        plists.splice(0, plists.length, ...plists.filter(x => typeof x !== 'object' || x.UUID !== uuid));
      });
      assert.strictEqual(await a.loadProfiles(), '');
      assert.deepStrictEqual(a.i.profiles.filter(r => r.removable).map(r => r.uuid), ['B', 'C', 'A']);
      await assert.rejects(a.removeProfiles(null), /Removed 2 of 3 profiles/);
      assert.deepStrictEqual(removed, ['B', 'A']);
      assert.deepStrictEqual(a.i.profiles.map(r => r.uuid), ['C', 'E', 'H', 'F', 'G', 'D']);
      assert.strictEqual(a.i.apps, null);
      assert.strictEqual(await a.removeProfiles(['G']), 'Removed 1 profile.');
      assert.deepStrictEqual(a.i.profiles.map(r => [r.uuid, r.state]),
        [['C', 'replaced'], ['E', 'in use'], ['H', 'in use'], ['F', 'wildcard'], ['D', 'in use']]);
    } finally { patch.restore(); }
  });
});

describe('install IPA', () => {
  // ashell/tests/test_siboot.py: Commands (install).
  const run = async (...argv) => {
    const lines = [];
    const write = main.write;
    main.write = t => lines.push(String(t));
    try { return [await main.main(argv), lines.join('')]; } finally { main.write = write; }
  };
  const last = out => out.trim().split('\n').pop();
  beforeEach(() => { for (const n of ['running', 'pairing.plist', 'rp_pairing_file.plist']) { try { fs.unlinkSync(state.path(n)); } catch (e) { /* none */ } } });

  test('its words', async () => {
    assert.ok(main.USAGE.includes('node sibootx.js install IPA'));
    assert.deepStrictEqual(main.installArgs(['a.ipa']), ['a.ipa', false]);
    assert.deepStrictEqual(main.installArgs(['--lc', ' https://x/a.ipa ']), ['https://x/a.ipa', true]);
    assert.deepStrictEqual(main.installArgs(['a.ipa', '--lc']), ['a.ipa', true]);
    for (const bad of [[], ['--lc'], ['a.ipa', 'b.ipa'], ['a.ipa', '--lc', '--lc'], ['-x'], [' ']]) {
      assert.strictEqual(main.installArgs(bad), null, bad.join(' '));
    }
    for (const argv of [['install'], ['install', '--lc'], ['install', 'a', 'b'], ['install', 'a', '--lc', 'x']]) {
      assert.strictEqual((await run(...argv))[0], 2, argv.join(' '));
    }
    assert.deepStrictEqual(main.shellWords(`install "/a b/c.ipa" --lc`), ['install', '/a b/c.ipa', '--lc']);
    assert.deepStrictEqual(main.shellWords(`a\\ b 'c"d' ""`), ['a b', 'c"d', '']);
    assert.strictEqual(main.shellWords('a "b'), null);
  });

  test('a file without the page', async () => {
    const d = h.scratch('cli');
    let [code, out] = await run('install', path.join(d, 'none.ipa'));
    assert.strictEqual(code, 1);
    assert.ok(out.includes("Can't install: there's no file at"), out);
    fs.writeFileSync(path.join(d, 'bad.ipa'), '<html>');
    [code, out] = await run('install', path.join(d, 'bad.ipa'));
    assert.strictEqual(code, 1);
    assert.ok(last(out).startsWith("Can't install: bad.ipa isn't an IPA"), out);
    const good = path.join(d, 'My App.ipa');
    await h.makeIpa(good, [['Payload/A.app/Info.plist', h.info('com.example.cli', 'A', { CFBundleName: 'Cli' }), 0o644],
      ['Payload/A.app/A', h.macho(0x8000), 0o755]]);
    [code, out] = await run('install', '--lc', good);
    assert.strictEqual(code, 1);
    assert.ok(out.includes("LiveContainer opens from siboot X's page"), out);
    [code, out] = await run('install', good);
    assert.strictEqual(code, 1);
    assert.ok(out.startsWith('Cli is ready to install.'), out);
    assert.ok(last(out).startsWith("Can't install: "), out);
    assert.ok(fs.existsSync(good));
    assert.ok(fs.existsSync(path.join(catalog.downloadsDir(), 'Custom.ipa')));
  });

  test('custom from a path', async () => {
    const d = h.scratch('cli');
    const good = path.join(d, 'a.ipa');
    await h.makeIpa(good, [['Payload/A.app/Info.plist', h.info('com.example.cli', 'A', { CFBundleName: 'Cli' }), 0o644]]);
    const a = new App();
    a.status = () => {};
    assert.strictEqual(await a.customFromPath(good), 'Cli is ready to install.');
    assert.strictEqual(a.i.custom.bundle_id, 'com.example.cli');
    assert.strictEqual(a.i.choice.build, catalog.CUSTOM);
    assert.strictEqual(path.dirname(a.i.custom.path), catalog.downloadsDir());
    await assert.rejects(a.customFromPath(path.join(d, 'none')), Failure);
    await assert.rejects(a.lcInstallLink('file:///a.ipa'), Failure);
  });
});

test('a tunnel that opens too late is closed', async () => {
  const sessionMod = require('../src/device/session');
  let closed = false;
  const slow = () => new Promise(r => setTimeout(() => r({ close() { closed = true; } }), 300));
  await assert.rejects(appMod.bounded(slow, 0.1, 'no answer'), sessionMod.NoRoute);
  await new Promise(r => setTimeout(r, 500));
  assert.strictEqual(closed, true);
  assert.strictEqual(await appMod.bounded(() => 7, 1, 'no answer'), 7);
});
