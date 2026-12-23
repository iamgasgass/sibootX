'use strict';
// JIT: the Python build's tests (ashell/tests/test_device.py Jit and Serve),
// against a scripted debugserver, plus the GDB packet parser on real bytes.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-'));
const jit = require('../src/device/jit');
const awake = require('../src/awake');

jit.timing.ATTACH_RETRY = 5;

/** debugserver as the served app sees it: scripted stops, memory with one
 * instruction per stop's pc, and every packet siboot X sent. */
class FakeGdb {
  constructor(stops, code, closed = null) {
    this.stops = [...stops]; this.code = code; this.sent = []; this.last = ''; this.closed = closed || [];
  }
  close() { this.closed.push('conn'); }
  async command(packet) {
    this.sent.push(packet);
    if (packet === 'c' || packet.startsWith('vCont') || packet.startsWith('vAttach')) {
      if (!this.stops.length) throw new Error('the tunnel went');
      this.last = this.stops.shift();
      return this.last;
    }
    if (packet.startsWith('m')) {
      const [at, n] = packet.slice(1).split(',').map(x => parseInt(x, 16));
      if (at in this.code) { const b = Buffer.alloc(4); b.writeUInt32LE(this.code[at] >>> 0); return b.toString('hex'); }
      return '00'.repeat(n);
    }
    if (packet.startsWith('_M')) return '7000000000';
    return 'OK';
  }
  async sendRaw(data) { this.sent.push(...data.toString().split('$').filter(Boolean).map(p => p.split('#')[0])); }
  async response() {
    if (jit.isOutput(this.last)) { this.last = this.stops.shift(); return this.last; }
    return 'OK';
  }
}

function stop(pc, { x0 = 0, x1 = 0, x16 = 0, sig = '05', x2 = 0 } = {}) {
  const r = (n, v) => n + ':' + jit.leHex(v) + ';';
  return 'T' + sig + 'thread:1a;' + r('00', x0) + r('01', x1) + r('02', x2) + r('10', x16) + r('20', pc);
}
const BRK = imm => (0xD4200000 | (imm << 5)) >>> 0;

test('stop reply registers', () => {
  const s = 'T05thread:1a2b;name:main;00:0100000000000000;01:0040000000000000;10:0100000000000000;20:f0debc9a78563412;';
  assert.strictEqual(jit.register(s, '00'), 1n);
  assert.strictEqual(jit.register(s, '01'), 0x4000n);
  assert.strictEqual(jit.register(s, '10'), 1n);
  assert.strictEqual(jit.register(s, '20'), 0x123456789ABCDEF0n);
  assert.strictEqual(jit.threadOf(s), '1a2b');
  assert.strictEqual(jit.leHex(0x1234), '3412000000000000');
});

test('TXM as StikDebug reads it', () => {
  const txm = (p, v) => jit.hasTxm({ ProductType: p, OSVersion: v });
  assert.ok(txm('iPhone16,2', '27.1'));
  assert.ok(txm('iPhone11,2', '27.0'));
  assert.ok(!txm('iPad8,11', '27.0'));
  assert.ok(txm('iPhone14,2', '26.0'));
  assert.ok(!txm('iPhone13,4', '26.2'));
  assert.ok(!txm('iPhone14,10', '26.0'), '14,10 reads as 14.1');
  assert.ok(txm('iPad14,5', '26.1'));
  assert.ok(!txm('iPad14,4', '26.1'));
  assert.ok(!txm('iPhone17,1', '18.6'));
  assert.ok(!txm('iPhone17,1', ''));
});

test('scripts follow StikDebug and the app', () => {
  const txm = { ProductType: 'iPhone16,2', OSVersion: '27.0' };
  const c = jit.choose;
  assert.strictEqual(c('MeloNX', 'x.melonx', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('UTM', 'x.utm', [], txm), jit.LEGACY_JS);
  assert.strictEqual(c('ARMSX2 iOS', 'x.armsx2', [], txm), jit.LEGACY_JS);
  assert.strictEqual(c('Geode', 'x.geode', [], txm), jit.GEODE_JS);
  assert.strictEqual(c('maciOS', 'x.macios', [], txm), jit.MACIOS_JS);
  assert.strictEqual(c('Delta', 'x.delta', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('LiveContainer', 'z.y', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('MeloCafé', 'x', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('henge', 'x', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('LiveContainer', 'com.kdt.livecontainer.ABCDE12345', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('LiveContainer2', 'com.kdt.LiveContainer2.ABCDE12345', [], txm), jit.UNIVERSAL_JS);
  assert.strictEqual(c('Provenance', 'x.p', ['legacy'], txm), jit.LEGACY_JS);
  assert.strictEqual(c('Other', 'x.o', ['legacy', 'universal'], txm), jit.UNIVERSAL_JS);
  const old = { ProductType: 'iPhone12,1', OSVersion: '18.5' };
  assert.strictEqual(c('MeloNX', 'x.melonx', ['universal'], old), jit.DETACH);
  assert.strictEqual(c('Delta', 'x.delta', [], txm, 'legacy'), jit.LEGACY_JS);
  assert.strictEqual(c('Delta', 'x.delta', [], old, 'universal'), jit.DETACH);
  assert.strictEqual(c('UTM', 'x.utm', [], txm, 'detach'), jit.LEGACY_JS);
  assert.strictEqual(c('MeloNX', 'x.melonx', [], null), jit.UNIVERSAL_JS);
  assert.strictEqual(c('MeloNX', 'x.melonx', [], txm, 'nonsense'), jit.UNIVERSAL_JS);
});

test('universal', async () => {
  const code = { 0x100: BRK(0xF00D), 0x200: BRK(0xF00D), 0x300: 0xD503201F, 0x400: BRK(1), 0x500: BRK(0xF00D) };
  const gdb = new FakeGdb([stop(0x100, { x1: 0x8000, x16: 1 }), stop(0x200, { x0: 0x9000000, x1: 0x4000, x16: 1 }),
    stop(0x300, { sig: '0b' }), stop(0x400), stop(0x500, { x16: 0 })], code);
  assert.strictEqual(await jit.serve(gdb, jit.UNIVERSAL_JS), 'detached');
  const sent = gdb.sent;
  for (const p of ['_M8000,rx', 'M7000000000,1:69', 'M7000004000,1:69', 'P0=' + jit.leHex(0x7000000000) + ';thread:1a;',
    'M9000000,1:69', 'vCont;S0b:1a', 'vCont;S05:1a', 'P20=' + jit.leHex(0x504) + ';thread:1a;']) assert.ok(sent.includes(p), p);
  assert.ok(!sent.includes('P20=' + jit.leHex(0x404) + ';thread:1a;'));
});

test('served in the background on its own tunnel', async () => {
  const closed = [];
  const own = { close: () => closed.push('own'), connect: async () => { throw new Error('no heartbeat here'); } };
  const gdb = new FakeGdb([stop(0x100, { x1: 0x4000, x16: 1 }), stop(0x200, { x16: 0 })],
    { 0x100: BRK(0xF00D), 0x200: BRK(0xF00D) }, closed);
  const p = jit.track(jit.serveOn(own, gdb, jit.UNIVERSAL_JS, 'App', 'a.b', 9, false));
  assert.strictEqual(jit.servingNow().length, 1);
  assert.ok(awake.held());
  await p;
  await new Promise(r => setImmediate(r));
  assert.deepStrictEqual(jit.servingNow(), []);
  assert.deepStrictEqual([gdb.sent[gdb.sent.length - 1], closed], ['D', ['conn', 'own']]);
  assert.strictEqual(awake.count(), 0, 'let go');
  const broken = new FakeGdb([], {}, closed);
  await jit.serveOn(own, broken, jit.UNIVERSAL_JS, 'App', 'a.b', 9, false);
  assert.deepStrictEqual(closed, ['conn', 'own', 'conn', 'own']);
});

test('an app served already is only brought to the front', async () => {
  const asked = [], real = jit.AppService.open;
  let pid = 9;
  const code = { 0x200: BRK(0xF00D) };
  jit.AppService.open = async () => ({ close() {}, processes: async () => [], launch: async (id, stopped, args, restart) => { asked.push([id, stopped, restart]); return pid; } });
  try {
    const gdb = new FakeGdb([stop(0x200, { x16: 0 })], code);
    jit.served.set('a.b', [9, jit.UNIVERSAL_JS]);
    const say = () => {}, own = () => assert.fail('a second tunnel');
    assert.strictEqual(await jit.enable(null, own, 'a.b', 'App', say, jit.UNIVERSAL_JS), 'App is open again, with JIT still on.');
    assert.deepStrictEqual(asked, [['a.b', false, false]]);
    pid = 10; // it had quit
    await assert.rejects(jit.enable(null, async () => { throw new Error('dialled'); }, 'a.b', 'App', say, jit.UNIVERSAL_JS), /dialled/);
    await assert.rejects(jit.enable(null, async () => { throw new Error('dialled'); }, 'a.b', 'App', say, jit.LEGACY_JS), /dialled/);
    assert.strictEqual(asked.length, 2);
    await jit.serveOn({ close() {}, connect: async () => { throw new Error('none'); } }, gdb, jit.UNIVERSAL_JS, 'App', 'a.b', 9, true);
    assert.ok(!jit.served.has('a.b'));
  } finally { jit.AppService.open = real; jit.served.clear(); }
});

test('output comes before the stop', async () => {
  const gdb = new FakeGdb(['O48656c6c6f0a', stop(0x500, { x16: 0 })], { 0x500: BRK(0xF00D) });
  assert.strictEqual(await jit.serve(gdb, jit.UNIVERSAL_JS), 'detached');
  assert.strictEqual(gdb.sent.filter(p => p === 'c').length, 1);
});

test('attach as iLoader X', async () => {
  await jit.attach(new FakeGdb(['O00', 'T11thread:1;'], {}), 0x1f3, 5);
  const gdb = new FakeGdb(['E96', 'T11thread:1;'], {});
  await jit.attach(gdb, 0x1f3, 5);
  assert.deepStrictEqual(gdb.sent, ['vAttach;1f3', 'vAttach;1f3']);
  await assert.rejects(jit.attach(new FakeGdb(['E96', 'E96'], {}), 1, 5), jit.JitError);
  await assert.rejects(jit.attach(new FakeGdb(['W00'], {}), 1, 5), jit.JitError);
});

test('LiveContainer relaunches and windows', async () => {
  assert.strictEqual(await jit.serve(new FakeGdb(['W2d'], {}), jit.UNIVERSAL_JS), 'relaunched');
  assert.strictEqual(jit.exitStatus('W2d;process:1f3'), 45);
  const lc = '/private/var/containers/Bundle/Application/X/LiveContainer.app/LiveContainer';
  const listed = jit.parseProcesses({ processTokens: [
    { processIdentifier: 512, executableURL: { relative: 'file://' + lc } },
    { processIdentifier: 600, executableURL: { relative: 'file:///private/var/containers/Bundle/Application/X/LiveContainer.app/PlugIns/LiveProcess.appex/Live%20Process' } },
    { processIdentifier: 7 }] });
  assert.deepStrictEqual(listed[0], [512, lc]);
  assert.strictEqual(jit.processName(listed[1][1]), 'Live Process');
  assert.deepStrictEqual(listed[2], [7, '']);
  const folder = jit.appFolder(lc);
  assert.strictEqual(folder, '/private/var/containers/Bundle/Application/X/LiveContainer.app/');
  assert.ok(jit.isMultitaskWindow(listed[1][1], folder));
  assert.ok(!jit.isMultitaskWindow(lc, folder));
  assert.ok(jit.isMultitaskWindow('/x/LiveProcess', null));
  assert.ok(jit.isLiveContainer('com.kdt.LiveContainer2.ABCDE'));
});

test('a relaunch is followed', async () => {
  const lc = '/b/LiveContainer.app/LiveContainer';
  let calls = 0;
  const apps = { processes: async () => (++calls < 3 ? [[1, lc]] : [[1, lc], [2, lc]]) };
  const spare = new FakeGdb(['T11thread:1;'], {});
  const [gdb, found] = await jit.followRelaunch(apps, [1, lc], spare, null, 'LiveContainer');
  assert.strictEqual(gdb, spare);
  assert.deepStrictEqual(found, [2, lc]);
  assert.deepStrictEqual(spare.sent, ['vAttach;2']);
  const old = jit.timing.RELAUNCH_WAIT;
  jit.timing.RELAUNCH_WAIT = 0.1;
  try {
    const closed = [];
    const none = new FakeGdb([], {}, closed);
    assert.strictEqual(await jit.followRelaunch({ processes: async () => [[1, lc]] }, [1, lc], none, null, 'LiveContainer'), null);
    assert.deepStrictEqual(closed, ['conn']);
  } finally { jit.timing.RELAUNCH_WAIT = old; }
});

test('the app quits', async () => {
  assert.strictEqual(await jit.serve(new FakeGdb(['W00'], {}), jit.UNIVERSAL_JS), 'ended');
  assert.strictEqual(await jit.serve(new FakeGdb([stop(0x300, { sig: '0b' }), 'X09'], { 0x300: 0xD503201F }), jit.UNIVERSAL_JS), 'ended');
});

test('legacy: one region', async () => {
  const gdb = new FakeGdb([stop(0x100, { x0: 0x5000000, x1: 0x4000 })], { 0x100: BRK(0x69) });
  assert.strictEqual(await jit.serve(gdb, jit.LEGACY_JS), 'detached');
  assert.ok(gdb.sent.includes('M5000000,1:69'));
});

test('a legacy app under universal keeps the debugger', async () => {
  const gdb = new FakeGdb([stop(0x100, { x0: 0x5000000, x1: 0x8000 }), stop(0x200, { x16: 0 })], { 0x100: BRK(0x69), 0x200: BRK(0xF00D) });
  assert.strictEqual(await jit.serve(gdb, jit.UNIVERSAL_JS), 'detached');
  assert.ok(gdb.sent.includes('M5004000,1:69'));
  assert.ok(!gdb.sent.includes('vCont;S05:1a'));
  assert.deepStrictEqual(gdb.stops, []);
});

test("LiveContainer's legacy probe is refused and kept", async () => {
  const gdb = new FakeGdb([stop(0x100, { x0: 0x108c40068 }), 'O4869', stop(0x200, { x1: 0x8000, x16: 1 }), stop(0x250, { sig: '11' }),
    stop(0x300, { x16: 0 })], { 0x100: BRK(0x69), 0x200: BRK(0xF00D), 0x250: 0xD503201F, 0x300: BRK(0xF00D) });
  assert.strictEqual(await jit.serve(gdb, jit.UNIVERSAL_JS), 'detached');
  assert.ok(gdb.sent.includes('P0=' + jit.leHex(jit.LEGACY_REFUSED) + ';thread:1a;'));
  assert.ok(!gdb.sent.some(p => p.startsWith('M108c4')));
  assert.ok(gdb.sent.includes('M7000000000,1:69'));
  assert.ok(!gdb.sent.includes('vCont;S11:1a'), "SIGSTOP is the debugger's own");
  assert.deepStrictEqual(gdb.stops, []);
});

test('a universal app under legacy', async () => {
  const gdb = new FakeGdb([stop(0x100, { x1: 0x4000, x16: 1 }), stop(0x200, { x0: 0x5000000, x1: 0x4000 })], { 0x100: BRK(0xF00D), 0x200: BRK(0x69) });
  assert.strictEqual(await jit.serve(gdb, jit.LEGACY_JS), 'detached');
  assert.ok(gdb.sent.includes('_M4000,rx'));
  assert.ok(!gdb.sent.includes('vCont;S05:1a'));
});

test('maciOS: three regions', async () => {
  const code = { 0x100: BRK(0x69), 0x200: BRK(0x69), 0x300: BRK(0x69) };
  const gdb = new FakeGdb([0x100, 0x200, 0x300].map(a => stop(a, { x0: 0x5000000 + a * 0x10000, x1: 0x4000 })), code);
  assert.strictEqual(await jit.serve(gdb, jit.MACIOS_JS), 'detached');
  assert.deepStrictEqual(gdb.stops, []);
});

test('Geode copies and lets go', async () => {
  const code = { 0x100: BRK(0x69), 0x200: BRK(0x70), 0x300: BRK(0x68), 0x400: BRK(0x71) };
  let gdb = new FakeGdb([stop(0x100, { x0: 0x5000000 }), stop(0x200, { x0: 0x7000, x1: 0x9000, x2: 8 }), stop(0x300), stop(0x400)], code);
  assert.strictEqual(await jit.serve(gdb, jit.GEODE_JS), 'detached');
  assert.ok(gdb.sent.includes('M500c000,1:69'));
  assert.ok(gdb.sent.includes('m9000,8'));
  assert.deepStrictEqual(gdb.stops, []);
  gdb = new FakeGdb([stop(0x200, { x0: 0x7000, x1: 0x9000, x2: 8 }), stop(0x100, { x0: 0x5000000, x1: 0x4000 })], code);
  assert.strictEqual(await jit.serve(gdb, jit.LEGACY_JS), 'detached');
  assert.ok(gdb.sent.includes('vCont;S05:1a'));
  assert.ok(!gdb.sent.includes('m9000,8'));
});

test('a region of 64-bit addresses beyond 2^53 stays exact', async () => {
  const gdb = new FakeGdb([], {});
  await jit.prepareRegion(gdb, 0xFFFF_FF80_0000_0000n, 0x8000n);
  assert.deepStrictEqual(gdb.sent, ['Mffffff8000000000,1:69', 'Mffffff8000004000,1:69']);
});

test('the GDB parser: run-length, escapes, split reads, acknowledgements', async () => {
  const chunks = [Buffer.from('+$OK#9a'), Buffer.from('$0*'), Buffer.from('"1}'), Buffer.from(']x#00junk$T05#b9')];
  const written = [];
  const conn = { readSome: async () => chunks.shift() || Buffer.alloc(0), writeAll: async d => written.push(d.toString()), close() {} };
  const g = new jit.Gdb(conn);
  assert.strictEqual(await g.command('QStartNoAckMode'), 'OK');
  assert.strictEqual(written[0], '$QStartNoAckMode#b0');
  assert.strictEqual(written[1], '+');
  g.ack = false;
  assert.strictEqual(await g.response(), '0000001}x', 'six zeros: "0" and 5 repeats (\x22 - 29)');
  assert.strictEqual(await g.response(), 'T05');
  await assert.rejects(g.response(), jit.JitError);
});
