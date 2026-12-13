'use strict';
// Tools › JIT › In LiveContainer and `openjit lc` (ashell/tests/test_siboot.py, InLiveContainer): LiveContainer's apps
// as it lists them, and JIT as its own JIT launch gives it (LiveContainer with `-selected` and the app's folder).
require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const appMod = require('../src/app');
const lcapps = require('../src/lcapps');
const main = require('../src/main');
const state = require('../src/state');
const web = require('../src/web');
const flow = require('../src/pairing/flow');
const jit = require('../src/device/jit');
const services = require('../src/device/services');
const plist = require('../src/plist');
const { sleep } = require('../src/util');

/** An app's container in memory, as house_arrest vends it. */
class Afc {
  constructor(files) { this.files = files; this.dirs = []; }
  async mkdir(p) { this.dirs.push(p); }
  async writeBytes(p, data) { this.files.set(p, Buffer.from(data)); }
  async readFile(p) { if (!this.files.has(p)) throw new services.ServiceError('AFC error 8'); return this.files.get(p); }
  async readDir(p) {
    const names = new Set([...this.files.keys()].filter(k => k.startsWith(p + '/')).map(k => k.slice(p.length + 1).split('/')[0]));
    if (!names.size) throw new services.ServiceError('AFC error 8');
    return [...names].sort().concat(['.', '..']);
  }
  close() {}
}

function container() {
  const files = new Map();
  const put = (folder, info, lc) => {
    files.set(`${lcapps.APPS}/${folder}/Info.plist`, plist.dumpsXml(info));
    if (lc) files.set(`${lcapps.APPS}/${folder}/LCAppInfo.plist`, plist.dumpsBinary(lc));
  };
  put('Emu.app', { CFBundleIdentifier: 'com.example.emu', CFBundleDisplayName: 'Emu', CFBundleShortVersionString: '2.1' },
    { isJITNeeded: true });
  put('Renamed.app', { CFBundleIdentifier: 'com.example.game.lc1234', CFBundleName: 'Game', CFBundleVersion: '7' },
    { doUseLCBundleId: true, LCOrignalBundleIdentifier: 'com.example.game', LCDataUUID: 'AAAA' });
  put('Hidden.app', { CFBundleIdentifier: 'com.example.hidden' }, { isHidden: true });
  put('Locked.app', { CFBundleIdentifier: 'com.example.locked' }, { isLocked: true });
  put('NoId.app', { CFBundleName: 'No id' });
  files.set(`${lcapps.APPS}/Broken.app/Info.plist`, Buffer.from('not a plist'));
  files.set(`${lcapps.APPS}/notes.txt`, Buffer.alloc(0));
  return files;
}

test('the apps as LiveContainer lists them', async () => {
  const apps = await lcapps.read(new Afc(container()));
  assert.deepStrictEqual(apps.map(a => [a.name, a.bundle_id, a.folder, a.version, a.jit]),
    [['Emu', 'com.example.emu', 'Emu.app', '2.1', true], ['Game', 'com.example.game', 'Renamed.app', '7', false]]);
  assert.deepStrictEqual(await lcapps.read(new Afc(new Map())), [], 'no Applications folder: no apps');
});

test('found by its identifier in any case, hidden and locked left out', async () => {
  const afc = new Afc(container());
  assert.strictEqual((await lcapps.find(afc, ' COM.EXAMPLE.GAME ')).folder, 'Renamed.app');
  assert.strictEqual((await lcapps.find(afc, 'com.example.emu', [{ folder: 'Old.app', bundle_id: 'com.example.emu', name: 'Emu' }])).folder,
    'Emu.app', 'a folder gone: read anew');
  for (const gone of ['com.example.hidden', 'com.example.locked', 'com.example.none']) {
    assert.strictEqual(await lcapps.find(afc, gone), null, gone);
  }
});

test('an app never run gets its data container', async () => {
  const files = container();
  const afc = new Afc(files);
  assert.strictEqual(await lcapps.giveContainer(afc, 'Emu.app', 'com.example.emu'), true);
  const lc = plist.loads(files.get(`${lcapps.APPS}/Emu.app/LCAppInfo.plist`));
  const name = lc.LCDataUUID;
  assert.match(name, /^[0-9A-F-]{36}$/);
  assert.deepStrictEqual(lc.LCContainers, [{ folderName: name, name }]);
  assert.strictEqual(lc.isJITNeeded, true, 'the rest kept');
  const info = plist.loads(files.get(`${lcapps.DATA}/${name}/LCContainerInfo.plist`));
  assert.deepStrictEqual([info.appIdentifier, info.name], ['com.example.emu', name]);
  assert.ok(Number(info.keychainGroupId) >= 0 && Number(info.keychainGroupId) < lcapps.KEYCHAIN_GROUPS);
  assert.ok(afc.dirs.includes(`${lcapps.DATA}/${name}`));
  assert.strictEqual(await lcapps.giveContainer(afc, 'Emu.app', 'com.example.emu'), false, 'once');
  assert.strictEqual(await lcapps.giveContainer(afc, 'Renamed.app', 'com.example.game'), false, 'it has one');
  files.set(`${lcapps.APPS}/Two.app/LCAppInfo.plist`, plist.dumpsXml({ LCContainers: [{ folderName: 'BBBB', name: 'Work' },
    { folderName: 'CCCC', name: 'Home' }] }));
  assert.strictEqual(await lcapps.giveContainer(afc, 'Two.app', 'com.example.two'), true);
  const two = plist.loads(files.get(`${lcapps.APPS}/Two.app/LCAppInfo.plist`));
  assert.deepStrictEqual([two.LCDataUUID, two.LCContainers.length], ['BBBB', 2], 'its first as the default');
});

test('kept between runs, and the command names the app as it was read', async () => {
  try { fs.unlinkSync(state.path(lcapps.SAVED)); } catch (e) { /* none */ }
  assert.strictEqual(lcapps.saved(), null);
  assert.strictEqual(lcapps.nameOf('com.example.emu '), 'com.example.emu');
  lcapps.save('com.kdt.livecontainer', [{ folder: 'Emu.app', bundle_id: 'com.example.emu', name: 'Emu', version: '1', jit: true },
    { folder: 3, bundle_id: 'x' }]);
  try {
    const d = lcapps.saved();
    assert.deepStrictEqual([d.lc, d.apps.map(a => a.bundle_id)], ['com.kdt.livecontainer', ['com.example.emu']]);
    assert.strictEqual(lcapps.nameOf('COM.EXAMPLE.EMU'), 'Emu');
    const lines = [];
    const write = main.write;
    main.write = t => lines.push(String(t));
    let code;
    try { code = await main.main(['openjit', 'lc', 'com.example.emu']); } finally { main.write = write; }
    assert.strictEqual(code, 1);
    assert.ok(lines.join('').trim().split('\n').pop().startsWith("Can't open Emu with JIT: "), lines.join(''));
  } finally {
    fs.unlinkSync(state.path(lcapps.SAVED));
  }
});

test('the command line', async () => {
  const run = async (...argv) => {
    const write = main.write;
    main.write = () => {};
    try { return await main.main(argv); } finally { main.write = write; }
  };
  assert.ok(main.USAGE.includes('node sibootx.js openjit lc APP'));
  for (const bad of [['openjit', 'lc'], ['openjit', 'lc', 'a.b', 'nonsense'], ['openjit', 'lc', 'a.b', 'universal', 'more']]) {
    assert.strictEqual(await run(...bad), 2, bad.join(' '));
  }
});

test('JIT starts LiveContainer with the app selected', async () => {
  const files = container();
  const calls = {};
  const saved = [];
  const patch = (o, k, v) => { saved.push([o, k, o[k]]); o[k] = v; };
  patch(appMod.App.prototype, 'jitDevice', async () => 'session');
  patch(appMod.App.prototype, 'lcId', async () => 'com.kdt.livecontainer');
  patch(services, 'appContainer', async (s, bid, documents) => { calls.vended = [bid, documents]; return new Afc(files); });
  patch(flow, 'loadRecord', () => null);
  patch(jit, 'enable', async (s, own, bid, name, progress, script, args = []) => {
    calls.enable = [s, bid, name, script, args];
    return 'started';
  });
  try {
    const a = new appMod.App();
    a.facts = null;   // no connection yet: as with TXM
    assert.strictEqual(await a.enableJitLc('COM.EXAMPLE.EMU'), 'started');
    assert.deepStrictEqual(calls.vended, ['com.kdt.livecontainer', false]);
    assert.deepStrictEqual(calls.enable, ['session', 'com.kdt.livecontainer', 'Emu', jit.UNIVERSAL_JS, ['-selected', 'Emu.app']]);
    assert.ok(plist.loads(files.get(`${lcapps.APPS}/Emu.app/LCAppInfo.plist`)).LCDataUUID);
    state.saveSettings({ jit_scripts: { 'lc:com.example.game': 'legacy' } });
    try {
      await a.enableJitLc('com.example.game');
      assert.deepStrictEqual(calls.enable.slice(2), ['Game', jit.LEGACY_JS, ['-selected', 'Renamed.app']]);
      await a.enableJitLc('com.example.game', 'geode');
      assert.strictEqual(calls.enable[3], jit.GEODE_JS, "the command's choice first");
    } finally {
      state.saveSettings({ jit_scripts: {} });
    }
    await assert.rejects(a.enableJitLc('com.example.hidden'), e => e instanceof appMod.Failure && /hides or locks/.test(e.message));
  } finally {
    for (const [o, k, v] of saved.reverse()) o[k] = v;
  }
});

test('the page asks for either', async () => {
  const asked = [];
  const P = appMod.App.prototype;
  const kept = [P.enableJitLc, P.enableJit, P.loadLcApps];
  P.enableJitLc = async function (bid, script) { asked.push(['lc', bid, script]); return 'lc started'; };
  P.enableJit = async function (bid, name, script) { asked.push(['app', bid, script]); return 'app started'; };
  P.loadLcApps = async function () { asked.push(['read']); return ''; };
  try {
    const siboot = new appMod.App();
    for (const r of [{ action: 'jit', lc: true, bundle_id: 'com.example.emu', name: 'Emu' },
      { action: 'jit', bundle_id: 'com.example.app', name: 'App', script: 'legacy' }, { action: 'lc_apps' }]) {
      assert.deepStrictEqual(await web.action(siboot, r, null), { ok: true });
      for (let i = 0; i < 250 && siboot.busy(); i++) await sleep(20);
    }
    assert.deepStrictEqual(asked, [['lc', 'com.example.emu', null], ['app', 'com.example.app', 'legacy'], ['read']]);
    assert.strictEqual(siboot.snapshot().lc_apps, null);
  } finally {
    [P.enableJitLc, P.enableJit, P.loadLcApps] = kept;
  }
});

test('the launch carries the arguments', async () => {
  const apps = Object.create(jit.AppService.prototype);
  let sent;
  apps.invoke = async (feature, body) => { sent = body; return { processToken: { processIdentifier: 7 } }; };
  assert.strictEqual(await apps.launch('com.kdt.livecontainer', true, ['-selected', 'Emu.app']), 7);
  assert.deepStrictEqual(sent.options.arguments, ['-selected', 'Emu.app']);
  await apps.launch('com.example.app', false);
  assert.deepStrictEqual(sent.options.arguments, []);
});
