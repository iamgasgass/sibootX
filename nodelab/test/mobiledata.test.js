'use strict';
// Mobile Data Mode (beta), from siboot 2.2.0 (ashell/tests/test_device.py's
// MobileData and test_siboot.py's MobileDataMode): Wi-Fi and mobile data as
// Node.js Lab reads them, the route check, the port search that stops at a
// refusal on mobile data, and installs and tasks through the popups with the
// network, the iPhone, Apple and the downloads stood in for.
const h = require('./helpers');
const { describe, test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

process.env.SIBOOTX_NO_STDIN = '1';
const appMod = require('../src/app');
const web = require('../src/web');
const catalog = require('../src/catalog');
const install = require('../src/install');
const handoff = require('../src/handoff');
const mobiledata = require('../src/mobiledata');
const services = require('../src/device/services');
const sessionMod = require('../src/device/session');
const jit = require('../src/device/jit');
const lockdown = require('../src/device/lockdown');
const flow = require('../src/pairing/flow');
const netinfo = require('../src/pairing/netinfo');
const portal = require('../src/apple/portal');
const sock = require('../src/sock');
const { sleep } = require('../src/util');

const { App } = appMod;

/** Patches for one test, put back after it. */
function patcher() {
  const saved = [];
  const patch = (owner, name, value) => { saved.push([owner, name, Object.getOwnPropertyDescriptor(owner, name)]); owner[name] = value; };
  patch.saved = saved;
  patch.restore = () => {
    for (const [owner, name, d] of saved.reverse()) {
      if (d) Object.defineProperty(owner, name, d); else delete owner[name];
    }
    saved.length = 0;
  };
  return patch;
}

// Interfaces as os.networkInterfaces gives them (netinfo.interfaces' shape).
const iface = (name, inet = [], inet6 = []) => ({ name, flags: [], inet: inet.map(addr => ({ addr, peer: null, mask: '255.255.255.0', broadcast: null })), inet6 });
const LO = iface('lo0', ['127.0.0.1'], ['::1']);
// The loopback's tunnel: LocalDevVPN's, another loopback app's, WireGuard's with Loopback.conf.
const VPN = iface('utun4', ['10.7.0.0']);
const OTHER = iface('utun5', ['10.7.0.2']);
const WIREGUARD = iface('utun5', ['10.7.0.10']);
const NETWORKS = {
  wifi: [LO, iface('en0', ['192.168.1.127'], ['fe80::1%en0']), VPN],
  // Wi-Fi at another en interface (BariStore 1.3.4).
  wifi_en2: [LO, iface('en2', ['192.168.1.127']), VPN],
  // pdp_ip0 up but not running: Node doesn't list it (libuv), so the internet answering tells mobile data.
  mobile: [LO, VPN],
  // ...unless it's listed.
  mobile_listed: [LO, iface('pdp_ip0', ['10.98.76.54']), VPN],
  mobile_v6: [LO, iface('pdp_ip0', [], ['2a01:4f8::1', 'fe80::2%pdp_ip0']), VPN],
  airplane: [LO, VPN],
  airplane_listed: [LO, iface('pdp_ip0', [], ['fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0']), VPN],
};
// The internet answers on Wi-Fi and on mobile data, not in Airplane Mode.
const ONLINE = now => !now.startsWith('airplane');

describe('Links', () => {
  const patch = patcher();
  afterEach(() => patch.restore());

  test('Wi-Fi and mobile data, as Node.js Lab reads them', async () => {
    const net = { now: 'wifi' };
    patch(netinfo, 'interfaces', () => NETWORKS[net.now]);
    patch(netinfo, 'reachable', async () => ONLINE(net.now));
    const seen = {};
    for (const now of Object.keys(NETWORKS)) {
      net.now = now;
      const l = await netinfo.links();
      seen[now] = [l.wifi, l.mobile, l.mobileOnly, l.offline];
    }
    assert.deepStrictEqual(seen, {
      wifi: [true, false, false, false], wifi_en2: [true, false, false, false],
      mobile: [false, true, true, false], mobile_listed: [false, true, true, false], mobile_v6: [false, true, true, false],
      airplane: [false, false, false, true], airplane_listed: [false, false, false, true],
    });
    net.now = 'mobile';
    assert.strictEqual((await netinfo.links()).summary(), 'Wi-Fi off, mobile data on (the internet answers)');
    net.now = 'mobile_listed';
    assert.strictEqual((await netinfo.links()).summary(), 'Wi-Fi off, mobile data on');
    // Nothing read: nothing said.
    patch(netinfo, 'interfaces', () => []);
    const none = await netinfo.links();
    assert.deepStrictEqual([none.known, none.mobileOnly, none.offline], [false, false, false]);
  });

  test('the route check', async () => {
    const env = process.env.SIBOOTX_DEVICE;
    delete process.env.SIBOOTX_DEVICE;
    try {
      const net = { now: 'mobile', vpn: true };
      patch(netinfo, 'interfaces', () => NETWORKS[net.now]);
      patch(netinfo, 'reachable', async () => ONLINE(net.now));
      patch(sessionMod, 'vpnUp', async () => net.vpn);
      assert.strictEqual(await sessionMod.route(), sessionMod.MOBILE_DATA);
      net.now = 'wifi';
      assert.strictEqual(await sessionMod.route(), null);
      net.now = 'airplane';
      assert.strictEqual(await sessionMod.route(), null, 'in Airplane Mode the loopback alone decides');
      net.vpn = false;
      assert.strictEqual(await sessionMod.route(), sessionMod.NO_VPN);
    } finally { if (env !== undefined) process.env.SIBOOTX_DEVICE = env; }
  });

  test('a refused dial on mobile data searches no other port', async () => {
    const env = process.env.SIBOOTX_DEVICE;
    delete process.env.SIBOOTX_DEVICE;
    patch(netinfo, 'interfaces', () => NETWORKS.mobile);
    patch(netinfo, 'reachable', async () => true);
    // Every port refuses, as iOS's on mobile data: 10.7.0.1 is pointed at 127.0.0.1:1.
    const knocked = [];
    const realConnect = sock.connect;
    patch(sock, 'connect', (hst, p, ms, o) => { knocked.push(p); return realConnect('127.0.0.1', 1, ms, o); });
    sessionMod.forgetPort();
    try {
      const started = Date.now();
      await assert.rejects(sessionMod.endpoint(), e => e instanceof sessionMod.RefusedOnMobileData &&
        e.message === sessionMod.REFUSED_ON_MOBILE_DATA.replace('%s', '10.7.0.1').replace('%d', 49152));
      assert.deepStrictEqual(knocked, [sessionMod.PAIRING_PORT]);
      assert.ok(Date.now() - started < 5000);
    } finally { if (env !== undefined) process.env.SIBOOTX_DEVICE = env; }
  });
});

describe('A full-tunnel VPN', () => {
  // A mihomo app's TUN at 198.18.0.1, every route: the VPN takes each
  // connection itself, Airplane Mode or not, so only an answer tells.
  const net = require('net');
  const serve = reply => new Promise(resolve => {
    const asked = [];
    const server = net.createServer(c => {
      c.once('data', d => {
        asked.push(d.toString());
        if (reply) c.end(reply); else c.destroy();
        server.close();
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, asked }));
  });

  test('only an answer says the internet is there', async () => {
    const ok = await serve('HTTP/1.0 200 OK\r\n\r\nSuccess');
    assert.strictEqual(await netinfo.answers('127.0.0.1', ok.port, 2000), true);
    assert.ok(ok.asked[0].startsWith('GET /hotspot-detect.html HTTP/1.0\r\n'));
    const vpn = await serve('');
    assert.strictEqual(await netinfo.answers('127.0.0.1', vpn.port, 2000), false);
    const gone = await new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
    assert.strictEqual(await netinfo.answers('127.0.0.1', gone, 2000), false);
  });

  test('is both routes through one utun, and then the answer decides', async () => {
    const saved = { routeSource: netinfo.routeSource, interfaces: netinfo.interfaces, answers: netinfo.answers,
      reachable: netinfo.reachable };
    const sources = {};
    const full = { name: 'utun4', flags: [], inet: [{ addr: '198.18.0.1', peer: null, mask: '255.255.255.255', broadcast: null }], inet6: [] };
    const vpn = { name: 'utun5', flags: [], inet: [{ addr: '10.7.0.0', peer: null, mask: '255.255.255.0', broadcast: null }], inet6: [] };
    let ifaces = [full];
    let answering = true;
    netinfo.routeSource = async host => sources[host] || null;
    netinfo.interfaces = () => ifaces;
    netinfo.answers = async (host, port) => answering && host === netinfo.ANSWERS[0] && port === netinfo.ANSWERS[1];
    netinfo.reachable = async () => true;   // what the VPN says to any connection
    try {
      Object.assign(sources, { '1.1.1.1': '198.18.0.1', '10.7.0.1': '198.18.0.1' });
      assert.strictEqual(await netinfo.fullTunnel(), true);
      assert.strictEqual(await netinfo.internetAnswers(1500), true);
      assert.strictEqual(await mobiledata.internet(), true);
      answering = false;                      // Airplane Mode
      assert.strictEqual(await netinfo.internetAnswers(1500), false);
      assert.strictEqual(await mobiledata.internet(), false);
      // No interface shows mobile data: links goes by the answer, not by the connection.
      const l = await netinfo.links();
      assert.strictEqual(l.mobile, false);
      assert.strictEqual(l.offline, true);
      // The usual loopback: 10.7.0.1 through its utun, the internet elsewhere.
      ifaces = [vpn];
      Object.assign(sources, { '1.1.1.1': '10.98.76.54', '10.7.0.1': '10.7.0.0' });
      assert.strictEqual(await netinfo.fullTunnel(), false);
      assert.strictEqual(await netinfo.internetAnswers(1500), true);
      // No VPN: both through mobile data, which isn't a utun.
      Object.assign(sources, { '1.1.1.1': '10.98.76.54', '10.7.0.1': '10.98.76.54' });
      assert.strictEqual(await netinfo.fullTunnel(), false);
    } finally {
      Object.assign(netinfo, saved);
    }
  });
});

describe('Just after Airplane Mode came on', () => {
  const patch = patcher();
  let env, net, swept;
  // `answers(port)`: what a knock finds; `sweep(stop)`: what the search does.
  const airplane = (answers, saved = 51899, sweep = async () => null) => {
    net = { now: 'airplane' };
    swept = [];
    patch(netinfo, 'interfaces', () => NETWORKS[net.now]);
    patch(netinfo, 'reachable', async () => ONLINE(net.now));
    patch(netinfo, 'fullTunnel', async () => false);
    patch(sessionMod, 'knock', async (hst, port) => answers(port));
    patch(sessionMod, 'sweep', (ports, progress, w, r, s, hst, stop) => { swept.push(ports); return sweep(stop); });
    sessionMod.forgetPort('');
    if (saved) sessionMod.savePort(saved, '');
  };
  const { ANSWERED, CLOSED, SILENT } = sessionMod;
  beforeEach(() => { env = process.env.SIBOOTX_DEVICE; delete process.env.SIBOOTX_DEVICE; });
  afterEach(() => {
    patch.restore();
    sessionMod.forgetPort('');
    if (env !== undefined) process.env.SIBOOTX_DEVICE = env;
  });

  test('the port is waited for, with no search', async () => {
    // The a-Shell build's log: refused 66 ms after Airplane Mode was seen.
    let opens = Date.now() + 700;
    airplane(port => (port === 51899 && Date.now() > opens ? ANSWERED : CLOSED));
    assert.deepStrictEqual(await sessionMod.endpoint(), ['10.7.0.1', 51899]);
    assert.deepStrictEqual(swept, []);
    // 49152, never saved, the same; and the loopback silent while it reconnects.
    opens = Date.now() + 700;
    airplane(() => (Date.now() > opens ? ANSWERED : SILENT), null);
    assert.deepStrictEqual(await sessionMod.endpoint(), ['10.7.0.1', 49152]);
    assert.deepStrictEqual(swept, []);
  });

  test('mobile data back during the wait asks again', async () => {
    airplane(() => CLOSED);
    setTimeout(() => { net.now = 'mobile'; }, 500);
    await assert.rejects(sessionMod.endpoint(), sessionMod.RefusedOnMobileData);
    assert.deepStrictEqual(swept, []);
  });

  test('then every port is searched, the known ones knocked on meanwhile', async () => {
    let searching = null;
    airplane(port => (searching && port === 51899 ? ANSWERED : CLOSED), 51899, stop => { searching = stop; return new Promise(() => {}); });
    assert.deepStrictEqual(await sessionMod.endpoint(), ['10.7.0.1', 51899]);
    assert.strictEqual(searching.on, true, 'the search is ended');
    assert.ok(!swept[0].includes(51899));
  });

  test('none at all is said as what it is', async () => {
    airplane(() => CLOSED);
    await assert.rejects(sessionMod.endpoint(), e => e.message.startsWith('In Airplane Mode the iPhone still refused') && e.message.includes('10.7.0.1:51899'));
  });

  test('lockdownd is waited for too', async () => {
    airplane(() => CLOSED);
    let tries = 0;
    patch(lockdown, 'coreDeviceProxy', async () => { throw ++tries < 3 ? new lockdown.Refused('refused') : new lockdown.HungUp('it answered'); });
    await assert.rejects(sessionMod.Tunnel.open({ lockdown: {} }, new sessionMod.LockdownAt('10.7.0.1', 62078)), sessionMod.LockdownClosed);
    assert.strictEqual(tries, 3);
  });
});

describe('lockdownd refusing the tunnel', () => {
  const patch = patcher();
  afterEach(() => patch.restore());
  const refused = links => {
    patch(lockdown, 'coreDeviceProxy', async () => { throw new lockdown.Refused('10.7.0.1:62078 refused the connection'); });
    patch(netinfo, 'links', async () => links);
    return sessionMod.Tunnel.open({ lockdown: {} }, new sessionMod.LockdownAt('10.7.0.1', 62078)).then(() => null, e => e);
  };

  test('on mobile data alone it is Airplane Mode it takes', async () => {
    const e = await refused(new netinfo.Links(false, true));
    assert.ok(e instanceof sessionMod.RefusedOnMobileData, String(e));
    assert.ok(e.message.includes('Turn on Airplane Mode'), e.message);
  });

  test('on Wi-Fi it is what lockdownd did', async () => {
    const e = await refused(new netinfo.Links(true, true));
    assert.ok(e instanceof sessionMod.OpenError && !(e instanceof sessionMod.RefusedOnMobileData), String(e));
    assert.ok(e.message.includes('10.7.0.1:62078 refused'), e.message);
  });
});

describe('MobileDataMode', () => {
  const patch = patcher();
  let net, logged, dials, installedOn, rec, ipa, env, seen;

  beforeEach(async () => {
    env = process.env.SIBOOTX_DEVICE;
    delete process.env.SIBOOTX_DEVICE;
    net = { now: 'mobile', vpn: VPN, up: true };
    patch(netinfo, 'interfaces', () => NETWORKS[net.now].map(i => (i === VPN ? net.vpn : i)));
    patch(netinfo, 'reachable', async () => ONLINE(net.now));
    patch(sessionMod, 'vpnUp', async () => net.up);
    patch(sessionMod, 'endpoint', async () => ['10.7.0.1', 49152]);
    patch(mobiledata, 'internet', async () => true);
    logged = [];
    patch(mobiledata, 'log', t => logged.push(t));
    dials = [];

    class Dialled {
      constructor() { this.udid = '00008140-TEST'; this.properties = {}; this.services = {}; this.alive = true; }
      static async open() {
        dials.push(net.now);
        if (net.now.startsWith('mobile')) throw new sessionMod.RefusedOnMobileData('refused on mobile data');
        return new Dialled();
      }
      close() { this.alive = false; }
      async discover() { this.services = { [jit.DEBUG_PROXY]: 1 }; }
    }
    patch(sessionMod, 'Session', Dialled);
    patch(services, 'developerMode', async s => { if (!s.alive) throw new Error('the tunnel closed'); return true; });
    patch(services, 'deviceValues', async () => ({}));
    rec = h.record();
    patch(flow, 'loadRecord', () => rec);
    // The install's other steps, stood in for as Run does.
    ipa = path.join(h.scratch('mobile'), 'SideStore.ipa');
    fs.writeFileSync(ipa, await h.ipaBytes('com.SideStore.SideStore'));
    patch(App.prototype, 'apple', async () => [null, null]);
    patch(App.prototype, 'team', async () => new portal.Team('TEAM123456', 'Test', '', true));
    patch(App.prototype, 'signInHandoff', async () => null);
    patch(catalog, 'latest', async () => new catalog.Release('0.6.2', 'https://x', 'v0.6.2'));
    patch(catalog, 'download', async () => ipa);
    patch(install, 'shared', async () => new install.Shared(new portal.DevCert(Buffer.from('der'), null, 'SERIAL', 'MID'), []));
    patch(install, 'sign', async (ctx, sh, p) => new install.Prepared({ ipa: p, source: p,
      bundleId: 'com.SideStore.SideStore.TEAM123456', originalId: 'com.SideStore.SideStore', name: 'SideStore', version: '0.6.2',
      build: catalog.SIDESTORE, expires: 1900000000, certSerial: 'SERIAL', info: {}, executable: 'Payload/A.app/A',
      sidestoreExecutable: null }));
    installedOn = [];
    patch(install, 'install', async () => { installedOn.push(net.now); });
    patch(handoff, 'handOver', async () => new handoff.Handed());
    install.save([]);
  });

  afterEach(async () => {
    // Back on Wi-Fi, a note's watcher ends before the stand-ins go.
    net.now = 'wifi';
    await sleep(1200);
    patch.restore();
    if (env !== undefined) process.env.SIBOOTX_DEVICE = env;
  });

  /** The user: answers the offer, and turns Airplane Mode on or off as each
   *  popup says. The popups' stages, in order. */
  async function drive(siboot, done, offer = true) {
    seen = [];
    for (let i = 0; i < 400; i++) {
      const s = siboot.snapshot();
      const q = s.question;
      if (q && q.kind === 'mobile' && (!seen.length || seen[seen.length - 1][0] !== q.id)) {
        seen.push([q.id, q.stage, q.message, q.steps]);
        if (q.stage === 'offer') siboot.answer(q.id, offer);
        else if (q.stage === 'airplane_on') net.now = 'airplane';
        else if (q.stage === 'airplane_off') net.now = 'mobile';
      }
      if (done(s)) return seen.map(x => x[1]);
      await sleep(50);
    }
    throw new Error('timed out; popups so far: ' + JSON.stringify(seen));
  }

  async function installOn(offer = true) {
    const siboot = new App();
    siboot.chooseBuild(catalog.SIDESTORE, catalog.STABLE);
    siboot.startInstall();
    const stages = await drive(siboot, s => !s.run.running && !siboot.busy(), offer);
    return [siboot, stages];
  }

  async function task(siboot, job, offer = true, quiet = false) {
    assert.ok(siboot.spawnTask('apps', 'Reading the iPhone', job, quiet));
    return drive(siboot, () => !siboot.busy(), offer);
  }

  test('an install on mobile data', async () => {
    const [siboot, stages] = await installOn();
    const snap = siboot.snapshot();
    assert.strictEqual(snap.run.error, '');
    assert.deepStrictEqual(snap.run.steps.map(x => x.state), Array(8).fill('done'));
    assert.deepStrictEqual(stages, ['offer', 'airplane_on', 'airplane_off']);
    assert.deepStrictEqual(dials, ['airplane'], 'one tunnel, opened in Airplane Mode');
    assert.deepStrictEqual(installedOn, ['mobile'], 'installed through it once mobile data was back');
    assert.deepStrictEqual(snap.mobile, { on: true, connecting: false, note: false });
    assert.strictEqual(snap.device.vpn, true);
    assert.ok(logged.includes('Mobile Data Mode: accepted for Install.'), logged);
    assert.ok(logged.includes('Mobile Data Mode: asking for Airplane Mode off, for sign-in, download and signing.'), logged);
    assert.ok(logged.some(l => l.startsWith('Mobile Data Mode: Install ended after ') &&
      l.includes('1 tunnel(s) opened in Airplane Mode, Airplane Mode asked for 2 time(s).')), logged);
  });

  test('through another loopback', async () => {
    // A loopback app siboot X can't name may keep running in Airplane Mode:
    // the popup says to keep Loopback on.
    net.vpn = OTHER;
    const [siboot, stages] = await installOn();
    assert.strictEqual(siboot.snapshot().run.error, '');
    assert.deepStrictEqual(stages, ['offer', 'airplane_on', 'airplane_off']);
    assert.ok(seen[1][3].includes('Tap Airplane Mode to turn it on. Leave Wi-Fi off and Loopback on.'), seen[1][3]);
    assert.strictEqual(siboot.snapshot().device.via, null);
  });

  test('not through WireGuard', async () => {
    // WireGuard stops in Airplane Mode: Mobile Data Mode isn't offered, and
    // the install says to join Wi-Fi.
    net.vpn = WIREGUARD;
    const [siboot, stages] = await installOn();
    const run = siboot.snapshot().run;
    assert.deepStrictEqual(stages, []);
    assert.strictEqual(run.error, sessionMod.MOBILE_DATA_WIREGUARD);
    assert.strictEqual(run.guide.title, 'Join Wi-Fi');
    assert.deepStrictEqual(dials, []);
    // A tool started by a tap: not offered either; the route check says why.
    await task(siboot, a => a.deviceForTool());
    assert.strictEqual(siboot.snapshot().task.error, sessionMod.MOBILE_DATA_WIREGUARD);
    assert.ok(logged.includes('Mobile Data Mode: not offered for Reading the iPhone: WireGuard stops in Airplane Mode.'), logged);
  });

  test('what you start asks for Loopback', async () => {
    // Loopback off: a tool started by a tap shows Turn on Loopback, and goes
    // on once it's on; a page's own load doesn't ask.
    Object.assign(net, { now: 'wifi', up: false });
    const siboot = new App();
    assert.ok(siboot.spawnTask('apps', 'Reading the iPhone', a => a.deviceForTool(), true));
    for (let i = 0; i < 200 && siboot.busy(); i++) await sleep(50);
    assert.strictEqual(siboot.snapshot().task.error, sessionMod.NO_VPN);
    assert.ok(siboot.spawnTask('apps', 'Reading the iPhone', a => a.deviceForTool()));
    let q = null;
    for (let i = 0; i < 200 && !(q = siboot.snapshot().question); i++) await sleep(50);
    assert.deepStrictEqual([q.kind, q.title], ['loopback', 'Turn on Loopback']);
    net.up = true;
    for (let i = 0; i < 200 && siboot.busy(); i++) await sleep(50);
    assert.strictEqual(siboot.snapshot().task.error, '');
    assert.deepStrictEqual(dials, ['wifi']);
  });

  test('use Wi-Fi instead', async () => {
    const [siboot, stages] = await installOn(false);
    const run = siboot.snapshot().run;
    assert.deepStrictEqual(stages, ['offer']);
    assert.strictEqual(run.error, 'Install cancelled.');
    assert.strictEqual(run.steps.find(x => x.key === 'connect').state, 'pending');
    assert.deepStrictEqual(dials, []);
    assert.strictEqual(siboot.snapshot().mobile.on, false);
  });

  test('on Wi-Fi nothing is asked', async () => {
    for (const now of ['wifi', 'wifi_en2']) {
      net.now = now;
      dials.length = 0;
      const [siboot, stages] = await installOn();
      assert.deepStrictEqual([stages, dials, siboot.snapshot().run.error], [[], [now], '']);
    }
  });

  test('a tool keeps the tunnel and says Airplane Mode can go off', async () => {
    const siboot = new App();
    assert.deepStrictEqual(await task(siboot, async a => (await a.deviceForTool()) && 'read'), ['offer', 'airplane_on']);
    assert.strictEqual(siboot.snapshot().task.result, 'read');
    assert.ok(siboot.snapshot().mobile.note, 'ended in Airplane Mode');
    // Another task, Airplane Mode still on: the kept tunnel, nothing asked.
    assert.deepStrictEqual(await task(siboot, async a => (await a.deviceForTool()) && 'again'), []);
    assert.deepStrictEqual(dials, ['airplane']);
    // Online again, the note goes by itself.
    net.now = 'mobile';
    for (let i = 0; i < 60 && siboot.snapshot().mobile.note; i++) await sleep(50);
    assert.strictEqual(siboot.snapshot().mobile.note, false);
    // The tunnel closed: the next task asks again, and says why.
    siboot.session.alive = false;
    assert.deepStrictEqual(await task(siboot, async a => (await a.deviceForTool()) && 'new'), ['offer', 'airplane_on']);
    assert.strictEqual(seen[seen.length - 1][2], 'The connection siboot X kept has closed, so it needs a new one.');
    assert.deepStrictEqual(dials, ['airplane', 'airplane']);
  });

  test('Airplane Mode off before Apple', async () => {
    const siboot = new App();
    await task(siboot, async a => (await a.deviceForTool()) && 'read');
    assert.strictEqual(net.now, 'airplane');
    // siboot X's own apple(), with a sign-in whose token is still fresh.
    const own = patch.saved.find(([o, n]) => o === App.prototype && n === 'apple')[2].value;
    patch(App.prototype, 'apple', own);
    siboot.applePair = [null, { tokenFresh: () => true }];
    assert.deepStrictEqual(await task(siboot, async a => (await a.apple()) && 'signed in'), ['airplane_off']);
    assert.deepStrictEqual([net.now, siboot.snapshot().task.result], ['mobile', 'signed in']);
    assert.ok(logged.includes('Mobile Data Mode: asking for Airplane Mode off, for sign-in.'), logged);
  });

  test("a page's own load isn't run on mobile data", async () => {
    const siboot = new App();
    assert.deepStrictEqual(await web.action(siboot, { action: 'apps', auto: true }, null), { ok: true });
    assert.deepStrictEqual(await drive(siboot, () => !siboot.busy()), []);
    assert.strictEqual(siboot.snapshot().task, null, "no error box for a load that wasn't a tap");
    assert.deepStrictEqual(dials, []);
    // A tap on Load apps is asked.
    patch(services, 'installedApps', async () => []);
    patch(services, 'profiles', async () => []);
    assert.deepStrictEqual(await web.action(siboot, { action: 'apps' }, null), { ok: true });
    assert.deepStrictEqual(await drive(siboot, () => !siboot.busy()), ['offer', 'airplane_on']);
    assert.deepStrictEqual(siboot.snapshot().apps, []);
  });

  test('sibootx refresh without the page', async () => {
    const siboot = new App();
    siboot.headless = true;
    assert.deepStrictEqual(await task(siboot, a => a.deviceForTool()), []);
    assert.strictEqual(siboot.snapshot().task.error, sessionMod.MOBILE_DATA);
  });

  test('pairing needs Wi-Fi', async () => {
    const siboot = new App();
    assert.ok(siboot.spawnTask('pairing', 'Pairing', a => a.pairAgain()));
    // As in iSH: the popup first (a pairing file needs no network), then Start pairing finds mobile data.
    const asked = [];
    assert.deepStrictEqual(await drive(siboot, s => {
      const q = s.question;
      if (q && q.kind === 'pairing' && !asked.includes(q.id)) {
        asked.push(q.id);
        assert.strictEqual(q.import, true);
        siboot.answer(q.id, true);
      }
      return !siboot.busy();
    }), []);
    assert.strictEqual(asked.length, 1);
    assert.strictEqual(siboot.snapshot().task.error, appMod.PAIRING_NEEDS_WIFI);
  });

  test('a dial refused as mobile data came back asks again', async () => {
    const siboot = new App();
    let turned = 0;
    const dial = sessionMod.Session.open;
    // The first time Airplane Mode is on, mobile data is back before the dial.
    patch(sessionMod.Session, 'open', async (...a) => {
      if (net.now === 'airplane' && ++turned === 1) net.now = 'mobile';
      return dial(...a);
    });
    assert.deepStrictEqual(await task(siboot, async a => (await a.deviceForTool()) && 'read'), ['offer', 'airplane_on', 'airplane_on']);
    assert.deepStrictEqual(dials, ['mobile', 'airplane']);
    assert.strictEqual(siboot.snapshot().task.result, 'read');
  });

  test('JIT asks RSD again through the kept tunnel', async () => {
    const siboot = new App();
    await task(siboot, async a => (await a.deviceForTool()) && 'read');
    const s = siboot.session;
    assert.strictEqual(await siboot.servicesAgain(s), s);
    assert.deepStrictEqual(dials, ['airplane'], 'no new tunnel');
    // Not in Mobile Data Mode: a new session, as before.
    siboot.mobile.on = false;
    net.now = 'wifi';
    assert.notStrictEqual(await siboot.servicesAgain(s), s);
    assert.deepStrictEqual(dials, ['airplane', 'wifi']);
  });

  test("a served app's own tunnel asks for Airplane Mode again", async () => {
    // siboot X's own: jit.enable opens a second tunnel for an app it serves;
    // in Mobile Data Mode that one is dialled through Airplane Mode too.
    const siboot = new App();
    await task(siboot, async a => (await a.deviceForTool()) && 'read');
    net.now = 'mobile';
    const own = await task(siboot, async a => (await a.dial(flow.loadRecord())) && 'own');
    assert.ok(own.includes('airplane_on'), own);
    assert.deepStrictEqual(dials, ['airplane', 'airplane']);
    assert.strictEqual(siboot.snapshot().task.result, 'own');
  });
});
