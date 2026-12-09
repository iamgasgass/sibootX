'use strict';
// Tools › Sources (ashell/tests/test_siboot.py, Sources).
require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const net = require('net');
const sources = require('../src/sources');
const http = require('../src/http');

const SRC = { url: 'https://example.com/s.json', name: 'Example' };

test('parses versions and the legacy fields', () => {
  const doc = { name: 'Demo', apps: [
    { name: 'A', bundleIdentifier: 'a.b', versions: [{ version: '2', downloadURL: 'https://x/a.ipa', size: 5 }] },
    { name: 'B', bundleIdentifier: 'c.d', version: '1', downloadURL: 'https://x/b.ipa' },
    { name: 'C', bundleIdentifier: '' }] };
  const [name, apps] = sources.parseSource(doc, SRC);
  assert.strictEqual(name, 'Demo');
  assert.strictEqual(apps.length, 2);
  assert.strictEqual(apps[0].versions[0].version, '2');
  assert.strictEqual(apps[0].versions[0].size, 5);
  assert.strictEqual(apps[1].versions[0].url, 'https://x/b.ipa');
});

test('beta tracks', () => {
  const doc = { apps: [{ name: 'S', bundleIdentifier: 's', versions: [{ version: '0.6.4', downloadURL: 'https://x/s.ipa' }],
    releaseChannels: [
      { track: 'nightly', releases: [{ version: '0.7.0-2', downloadURL: 'https://x/n.ipa' }] },
      { track: 'Alpha', releases: [{ version: '0.7.0-1', downloadURL: 'https://x/a.ipa' }] },
      { track: 'stable', releases: [{ version: '0.6.4', downloadURL: 'https://x/s.ipa' }] },
      { track: 'empty', releases: [] }] },
  { name: 'T', bundleIdentifier: 't', releaseChannels: [{ track: 'stable', releases: [{ version: '1', downloadURL: 'https://x/t.ipa' }] }] }] };
  const [, apps] = sources.parseSource(doc, SRC);
  assert.deepStrictEqual(apps[0].versions.map(v => [v.channel, v.version]), [['', '0.6.4'], ['nightly', '0.7.0-2'], ['alpha', '0.7.0-1']]);
  assert.ok(!apps[0].versions[0].warning && apps[0].versions[1].warning);
  assert.strictEqual(apps[1].versions[0].channel, '');
});

test('screenshots in every format', () => {
  const doc = { apps: [
    { name: 'A', bundleIdentifier: 'a', downloadURL: 'https://x/a.ipa', screenshots: ['https://s/1.png', { imageURL: 'https://s/2.png', width: 1, height: 2 }] },
    { name: 'B', bundleIdentifier: 'b', downloadURL: 'https://x/b.ipa', screenshots: { ipad: [{ imageURL: 'https://s/pad.png' }], iphone: ['https://s/phone.png'] } },
    { name: 'C', bundleIdentifier: 'c', downloadURL: 'https://x/c.ipa', category: 'Games', screenshotURLs: ['https://s/old.png', 'file:///etc/passwd'] }] };
  const [, apps] = sources.parseSource(doc, SRC);
  assert.deepStrictEqual(apps[0].screenshots, ['https://s/1.png', 'https://s/2.png']);
  assert.deepStrictEqual(apps[1].screenshots, ['https://s/phone.png', 'https://s/pad.png']);
  assert.deepStrictEqual([apps[2].screenshots, apps[2].category], [['https://s/old.png'], 'games']);
});

test('a lost connection is tried again; a refused one is reported', async () => {
  let n = 0;
  const srv = net.createServer(sock => {
    n += 1;
    if (n === 1) { sock.destroy(); return; }
    sock.once('data', () => sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}'));
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const c = new http.Client({ timeout: 10000 });
  const started = Date.now();
  const r = await sources.get(c, `http://127.0.0.1:${srv.address().port}/apps.json`, 'application/json');
  assert.strictEqual(r.status, 200);
  await r.read();
  assert.ok(Date.now() - started >= 1000);
  const port = srv.address().port;
  await new Promise(res => srv.close(res));
  await assert.rejects(sources.get(c, `http://127.0.0.1:${port}/`, 'application/json'), e => e instanceof http.HttpError && /refused/.test(e.message));
  c.close();
});

test("iLoader X's source comes first and stays", () => {
  sources.saveSources([{ url: 'https://other', name: 'Other' }, { url: sources.BUILT_IN, name: 'x' }]);
  const listed = sources.sources();
  assert.deepStrictEqual(listed.map(s => s.url), [sources.BUILT_IN, 'https://other']);
  assert.deepStrictEqual(sources.suggested(listed).map(s => s.name), ['SideStore', 'AltStore', 'LiveContainer + SideStore']);
});

test('one source under another spelling', () => {
  const a = sources.address;
  assert.strictEqual(a('https://www.Example.com/apps.json/'), a('http://example.com/apps.json'));
  assert.strictEqual(a('https://github.com/Luqmanfadlli/NuvioMobile-Enhanced/raw/refs/heads/enhanced/store.json'),
    a('https://raw.githubusercontent.com/luqmanfadlli/nuviomobile-enhanced/enhanced/store.json'));
  assert.strictEqual(a('https://github.com/o/r/blob/main/s.json?raw=true'), a('https://raw.githubusercontent.com/o/r/main/s.json'));
  assert.notStrictEqual(a('https://example.com/a.json'), a('https://example.com/b.json'));
  const listed = [{ url: 'https://example.com/x.json', name: 'X', also: ['https://mirror.example/x.json'] }];
  assert.strictEqual(sources.listedAs(listed, 'http://www.example.com/x.json/').name, 'X');
  assert.strictEqual(sources.listedAs(listed, 'https://mirror.example/x.json').name, 'X');
  assert.strictEqual(sources.listedAs(listed, 'https://example.com/y.json'), null);
  sources.saveSources([{ url: 'http://www.apps.sidestore.io/', name: 'Mine' }]);
  assert.ok(!sources.suggested(sources.sources()).map(s => s.name).includes('SideStore'));
});

test('two addresses of one identifier are one source', async () => {
  const doc = name => ({ name, identifier: 'com.example.source', apps: [{ bundleIdentifier: 'com.example.app', name: name + ' App',
    versions: [{ version: '1', downloadURL: `https://example.com/${name}.ipa` }] }] });
  sources.saveSources([{ url: 'https://one.example/s.json', name: 'One' }, { url: 'https://two.example/s.json', name: 'Two' }]);
  const answers = { 'https://one.example/s.json': doc('One'), 'https://two.example/s.json': doc('Two') };
  const real = sources.get;
  sources.get = async (c, url) => { const d = answers[url]; return { ok: Boolean(d), status: d ? 200 : 404, json: async () => d, read: async () => Buffer.alloc(0) }; };
  let catalog, listed;
  try { [catalog, listed] = await sources.refresh(); } finally { sources.get = real; }
  assert.deepStrictEqual(listed.map(s => s.url), [sources.BUILT_IN, 'https://one.example/s.json']);
  assert.deepStrictEqual(listed[1].also, ['https://two.example/s.json']);
  assert.ok(sources.listedAs(sources.sources(), 'https://two.example/s.json'));
  assert.strictEqual(catalog.find(a => a.key === 'com.example.app').versions.length, 1);
});
