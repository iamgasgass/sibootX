'use strict';
// Switch files (the parts of ashell/tests/test_siboot.py, Switching, that need no App).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const sw = require('../src/switch');
const plist = require('../src/plist');
const catalog = require('../src/catalog');

const b = d => Buffer.from(d).toString('base64');
const files = installed => ({ 'pairing.plist': b(h.record().toXml()),
  'account.plist': b(plist.dumps({ email: 'me@example.com', adsid: 'A', GsIdmsToken: 'T' })), team: b('TEAM123456\nTest\nfree\n'),
  'installed.json': b(JSON.stringify(installed)),
  'sources.json': b(JSON.stringify([{ url: 'https://example.com/src.json', name: 'Ex' }, { url: 'javascript:x', name: 'bad' }])),
  'settings.json': b(JSON.stringify({ theme: 'dark' })), '../../evil': b('no') });

test("BariStore's file: opened, checked, its apps in siboot X's fields", async () => {
  const installed = [{ bundle_id: 'com.SideStore.SideStore.TEAM123456', original_id: 'com.SideStore.SideStore', name: 'SideStore', version: '0.6.2',
    ipa_path: '/var/mobile/BariStore/ipas/SideStore.ipa', team: 'TEAM123456', expires: 1900000000, kind: 'sidestore', cert_serial: 'AB',
    increased_memory: false, custom_icon: '', channel: 'nightly' }];
  const text = await sw.seal({ from: 'minis', version: '1.1.3', made: 1764600000, files: files(installed) }, 'pässwörd', 'baristore_switch', 100000);
  await assert.rejects(sw.openFile(text, 'nope'), { message: sw.WRONG });
  await assert.rejects(sw.openFile('{}', 'x'), { message: sw.NOT_ONE });
  await assert.rejects(sw.openFile(text, ''), /Enter the file's password/);
  const [payload, kind] = await sw.openFile(text, 'pässwörd');
  const f = sw.checked(payload, kind);
  assert.ok(!('../../evil' in f));
  const [origin, what] = sw.summary(payload, kind, f);
  assert.strictEqual(origin, 'BariStore on Open Minis');
  assert.strictEqual(what, 'paired with Test iPhone, signed in as me@example.com, 1 app');
  const e = JSON.parse(f['installed.json'])[0];
  assert.deepStrictEqual([e.bundle_id, e.build, e.channel, e.cert_serial, e.expires, e.options.increased_memory],
    ['com.SideStore.SideStore.TEAM123456', 'sidestore', 'nightly', 'AB', 1900000000, false]);
  assert.strictEqual(e.ipa, path.join(catalog.downloadsDir(), 'SideStore.ipa'));
  assert.deepStrictEqual(JSON.parse(f['sources.json']), [{ url: 'https://example.com/src.json', name: 'Ex' }]);
});

test('a file the a-Shell build sealed opens here', { skip: spawnSync('python3', ['-c', 'import cryptography']).status !== 0 }, async () => {
  const py = `import sys; sys.path.insert(0, ${JSON.stringify(path.join(__dirname, '..', '..', 'ashell'))})
from sibootx import switch; print(switch.seal({"from": "ashell", "files": {"team": "VEVBTQ=="}}, "pw", iterations=100000))`;
  const r = spawnSync('python3', ['-c', py], { encoding: 'utf8', env: { ...process.env, SIBOOTX_HOME: h.scratch('py') } });
  assert.strictEqual(r.status, 0, r.stderr);
  const [payload, kind] = await sw.openFile(r.stdout.trim(), 'pw');
  assert.deepStrictEqual([payload.from, kind, payload.files.team], ['ashell', 'sibootx_switch', 'VEVBTQ==']);
});

test('found in siboot X’s folder, only those read', async () => {
  const p = path.join(require('../src/state').exports(), 'sibootX-Switch.json');
  fs.writeFileSync(p, await sw.seal({ files: {} }, 'pw', 'sibootx_switch', 100000));
  try {
    assert.deepStrictEqual(sw.found().map(x => x.name), ['sibootX-Switch.json']);
    assert.throws(() => sw.readFound('/etc/passwd'), sw.SwitchError);
    assert.ok(sw.readFound(p).includes('sibootx_switch'));
  } finally { fs.unlinkSync(p); }
});
