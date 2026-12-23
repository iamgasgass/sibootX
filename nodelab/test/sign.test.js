'use strict';
// Signing against the a-Shell build's (test/peers/sign_peer.py): at the same
// time, with the same identity, every signed Mach-O is byte-identical and every
// entry of a signed IPA has the same bytes, mode and order.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const { spawnSync } = require('child_process');
const cs = require('../src/sign/codesign');
const bundle = require('../src/sign/bundle');
const plist = require('../src/plist');
const { ZipReader } = require('../src/sign/zip');

const PY = process.env.SIBOOTX_PYTHON || 'python3';
const canPy = spawnSync(PY, ['-c', 'import cryptography']).status === 0;
const NOW = 1763713800;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-sign-'));
let ran = null;
const peer = () => {
  if (!ran) ran = spawnSync(PY, [path.join(__dirname, 'peers', 'sign_peer.py'), dir, String(NOW)], { encoding: 'utf8' });
  assert.strictEqual(ran.status, 0, ran.stderr);
};
const r = n => fs.readFileSync(path.join(dir, n));
const identity = () => new cs.Identity(r('c.der'), [], nodeCrypto.createPrivateKey(r('k.pem')), 'TEAMID1234', 'Apple Development: Test');
const plan = () => new bundle.Plan(identity(), { 'Payload/A.app': new bundle.Signing('com.a.T', Buffer.from('profile'), { 'application-identifier': 'T.com.a.T' }) });
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

function blobAt(signed, slot) {
  const [, dataoff] = new cs.Thin(signed, signed.length).signature;
  const sb = signed.subarray(dataoff);
  for (let i = 0; i < sb.readUInt32BE(8); i++) {
    if (sb.readUInt32BE(12 + i * 8) === slot) { const at = sb.readUInt32BE(16 + i * 8); return sb.subarray(at, at + sb.readUInt32BE(at + 4)); }
  }
  return null;
}

/** Every page hash of each arm64 slice is the hash of the final bytes. */
function assertPages(signed, name) {
  const slices = [];
  if (signed.readUInt32BE(0) === 0xCAFEBABE) {
    for (let i = 0; i < signed.readUInt32BE(4); i++) { const b = 8 + i * 20; slices.push(signed.subarray(signed.readUInt32BE(b + 8), signed.readUInt32BE(b + 8) + signed.readUInt32BE(b + 12))); }
  } else slices.push(signed);
  for (const m of slices) {
    const cd = blobAt(m, 0);
    assert.ok(cd, name + ' is not signed');
    const hashes = cd.readUInt32BE(16), pages = cd.readUInt32BE(28), limit = cd.readUInt32BE(32);
    assert.strictEqual(pages, Math.ceil(limit / cs.PAGE), name);
    for (let i = 0; i < pages; i++) {
      const page = m.subarray(i * cs.PAGE, Math.min((i + 1) * cs.PAGE, limit));
      assert.ok(cd.subarray(hashes + i * 32, hashes + i * 32 + 32).equals(nodeCrypto.createHash('sha256').update(page).digest()), name + ' page ' + i);
    }
  }
}

function sameEntries(mine, theirs) {
  const a = new ZipReader(mine), b = new ZipReader(theirs);
  try {
    assert.deepStrictEqual(a.namelist(), b.namelist());
    for (const n of b.namelist()) {
      assert.ok(a.read(n).equals(b.read(n)), n);
      assert.strictEqual(a.getinfo(n).externalAttr, b.getinfo(n).externalAttr, n);
    }
  } finally { a.close(); b.close(); }
}

async function signIpa(src, out) {
  const reported = [];
  const ipa = await bundle.Ipa.open(path.join(dir, src), (done, total) => reported.push(Math.floor(done * 100 / total)));
  const steps = [];
  const packing = await bundle.sign(ipa, plan(), path.join(dir, out), (n, t) => steps.push([n, t]), NOW);
  const size = await ipa.write(packing);
  assert.strictEqual(size, fs.statSync(path.join(dir, out)).size);
  return { ipa, reported, steps };
}

test('Mach-O signatures are byte-identical: thin, fat, signed again; OpenSSL verifies the CMS', { skip: !canPy }, async () => {
  peer();
  const target = new cs.Target('com.example.test', { 'get-task-allow': true, a: ['x', 3] }, Buffer.from('info'), Buffer.from('resources'));
  const id = identity();
  const thin = await cs.signMacho(r('thin'), target, id, NOW);
  assert.ok(thin.equals(r('thin.py')));
  assert.ok((await cs.signMacho(r('fat'), target, id, NOW)).equals(r('fat.py')));
  const again = await cs.signMacho(thin, target, id, NOW);
  assert.ok(again.equals(r('resigned.py')));
  assertPages(thin, 'thin');
  assertPages(r('fat.py'), 'fat');
  const cd = blobAt(thin, 0), wrapper = blobAt(thin, 0x10000);
  fs.writeFileSync(path.join(dir, 'cd'), cd);
  fs.writeFileSync(path.join(dir, 'sig'), wrapper.subarray(8));
  const v = spawnSync('openssl', ['cms', '-verify', '-binary', '-inform', 'DER', '-noverify', '-in', path.join(dir, 'sig'),
    '-content', path.join(dir, 'cd'), '-out', '/dev/null'], { encoding: 'utf8' });
  assert.strictEqual(v.status, 0, v.stderr);
});

test('an app with a framework and loose dylibs signs as the a-Shell build does, and signs again', { skip: !canPy }, async () => {
  peer();
  const { reported, steps } = await signIpa('in.ipa', 'out.js.ipa');
  assert.strictEqual(reported[reported.length - 1], 100);
  assert.deepStrictEqual(steps[steps.length - 1], [2, 2]);
  sameEntries(path.join(dir, 'out.js.ipa'), path.join(dir, 'out.ipa'));
  const z = new ZipReader(path.join(dir, 'out.js.ipa'));
  try {
    for (const n of ['Payload/A.app/A', 'Payload/A.app/Frameworks/libx.dylib', 'Payload/A.app/Frameworks/libfat.dylib', 'Payload/A.app/Frameworks/F.framework/F']) assertPages(z.read(n), n);
    const info = plist.loads(z.read('Payload/A.app/Info.plist'));
    assert.strictEqual(info.CFBundleIdentifier, 'com.a.T');
    assert.deepStrictEqual(info.BGTaskSchedulerPermittedIdentifiers, ['com.a.T.refresh', 'com.a.refresh']);
    assert.strictEqual((z.getinfo('Payload/A.app/A').externalAttr >>> 16) & 0o777, 0o755);
  } finally { z.close(); }
  // The signed IPA signed again: its binaries carry a signature to replace.
  await signIpa('out.js.ipa', 'twice.js.ipa');
  const t = new ZipReader(path.join(dir, 'twice.js.ipa'));
  try {
    assert.strictEqual(t.namelist().length, 9 + 3);
    for (const n of ['Payload/A.app/A', 'Payload/A.app/Frameworks/libfat.dylib']) assertPages(t.read(n), n);
  } finally { t.close(); }
});

test('the Watch app and what macOS added are left out', { skip: !canPy }, async () => {
  peer();
  const { ipa } = await signIpa('watch.ipa', 'watch-out.js.ipa');
  assert.deepStrictEqual([ipa.leftovers, ipa.watchApps], [3, ['W.app']]);
  sameEntries(path.join(dir, 'watch-out.js.ipa'), path.join(dir, 'watch-out.ipa'));
});

test('the Info.plist install options change the app as the a-Shell build does', { skip: !canPy }, async () => {
  peer();
  const ipa = await bundle.Ipa.open(path.join(dir, 'infoplist.ipa'));
  const done = bundle.applyInfoOptions(ipa, 'Nuovo "nome" ✓', true, true, '17.0');
  assert.strictEqual(done[0], 'named Nuovo "nome" ✓');
  assert.ok(done.includes('named in it.lproj/InfoPlist.strings') && done.includes('named in es.lproj/InfoPlist.strings'));
  assert.strictEqual(ipa.mainApp().name, 'Nuovo "nome" ✓');
  const signing = i => new bundle.Signing(i, Buffer.from('profile'), { 'application-identifier': 'T.' + i });
  const ext = new bundle.Plan(identity(), { 'Payload/A.app': signing('com.a.T'), 'Payload/A.app/PlugIns/W.appex': signing('com.a.T.w') });
  await ipa.write(await bundle.sign(ipa, ext, path.join(dir, 'infoplist-out.js.ipa'), () => {}, NOW));
  sameEntries(path.join(dir, 'infoplist-out.js.ipa'), path.join(dir, 'infoplist-out.ipa'));
  const z = new ZipReader(path.join(dir, 'infoplist-out.js.ipa'));
  try {
    const main = plist.loads(z.read('Payload/A.app/Info.plist'));
    assert.strictEqual(main.CFBundleDisplayName, 'Nuovo "nome" ✓');
    assert.ok(!('UISupportedDevices' in main));
    assert.strictEqual(main.UIFileSharingEnabled, true);
    assert.strictEqual(main.MinimumOSVersion, '17.0');
    assert.strictEqual(plist.loads(z.read('Payload/A.app/PlugIns/W.appex/Info.plist')).MinimumOSVersion, '17.0');
    assert.match(z.read('Payload/A.app/it.lproj/InfoPlist.strings').subarray(2).toString('utf16le'),
      /"CFBundleDisplayName" = "Nuovo \\"nome\\" ✓";\n"CFBundleName" = "N";/);
  } finally { z.close(); }
});

// Text InfoPlist.strings renamed, the same in the three builds (from the a-Shell build's).
const STRINGS_VECTORS = [
    ["\"CFBundleDisplayName\" = \"Old\";", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName = Old;", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName=\"a\\\"b\";\nX = \"y\";", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";\nX = \"y\";"],
    ["/* c */ \"CFBundleDisplayName\"\t =\n \"x\" ;", "/* c */ \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["MyCFBundleDisplayName = \"x\"; CFBundleDisplayName = \"y\";", "MyCFBundleDisplayName = \"x\"; \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["\"CFBundleDisplayName\" = \"unterminated;", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName = \"a\" \"b\";", null],
    ["CFBundleDisplayName = ;", null],
    ["\"CFBundleDisplayName\" = \"é✓\"; \"CFBundleDisplayName\" = z;", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\"; \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName_x = \"a\";", null],
    ["\"CFBundleDisplayName = \"x\";", "\"\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName = \"a\\\\\";", "\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";"],
    ["CFBundleDisplayName = \"tail\\", null]];

test('a text InfoPlist.strings is renamed as the a-Shell build renames it', () => {
  for (const [given, wanted] of STRINGS_VECTORS) {
    const got = bundle.renamedStrings(Buffer.from(given), "N \"q\" \\ ✓");
    assert.strictEqual(got === null ? null : got.toString('utf8'), wanted, given);
  }
});

test('the Info.plist options are checked as the page types them', () => {
  assert.strictEqual(bundle.validName('  Mia app '), 'Mia app');
  assert.strictEqual(bundle.validName('✓'.repeat(64)), '✓'.repeat(64));
  for (const bad of ['x'.repeat(65), 'a\nb', 'a\tb']) assert.throws(() => bundle.validName(bad), bundle.BundleError);
  for (const good of ['', '15', '15.0', '16.4.1', ' 17.0 ']) bundle.validMinIos(good);
  for (const bad of ['15.', 'v15', '15.0.0.1', '1.2.3a', '150']) assert.throws(() => bundle.validMinIos(bad), bundle.BundleError);
  assert.strictEqual(bundle.validMinIos('17,0'), '17.0');      // the decimal keypad's comma
  assert.strictEqual(bundle.renamedStrings(Buffer.from('"CFBundleName" = "x";'), 'N'), null);
  assert.strictEqual(String(bundle.renamedStrings(Buffer.from('CFBundleDisplayName = Foo;'), 'N')), '"CFBundleDisplayName" = "N";');
  const install = require('../src/install');
  const o = install.Options.of({ name: 'x'.repeat(70), min_ios: '17', any_device: 'yes', file_sharing: true });
  assert.deepStrictEqual([o.name, o.minIos, o.anyDevice, o.fileSharing, o.editsInfo()], ['', '17', false, true, true]);
  assert.deepStrictEqual(install.Options.of({}).json(), { remove_extensions: false, increased_memory: true, icon: '', app_id: '',
    copy: '', main_profile: true, name: '', any_device: false, file_sharing: false, min_ios: '' });
});

test('peek, its counts and refusals; JIT requests; profiles; refusals while signing', { skip: !canPy }, async () => {
  peer();
  const p = bundle.peek(path.join(dir, 'peek.ipa'));
  assert.deepStrictEqual([p.name, p.id, p.version, p.extensions, p.removable], ['Ä', 'com.a', '2.1', 1, 1]);
  fs.writeFileSync(path.join(dir, 'junk.ipa'), nodeCrypto.randomBytes(300000));
  assert.throws(() => bundle.peek(path.join(dir, 'junk.ipa')), { name: 'Error', message: 'This file is not an IPA.' });
  assert.deepStrictEqual([...await bundle.jitRequestsOf(path.join(dir, 'in.ipa'))], []);
  assert.deepStrictEqual(bundle.profilePlist(Buffer.concat([Buffer.from('\x30\x82junk'), plist.dumps({ Name: 'x' }), Buffer.from('tail')])), { Name: 'x' });
  // No profile for the app: refused, and nothing is left behind.
  const ipa = await bundle.Ipa.open(path.join(dir, 'in.ipa'));
  const out = path.join(dir, 'refused.ipa');
  await assert.rejects(bundle.sign(ipa, new bundle.Plan(identity(), {}), out, () => {}, NOW), /no profile was prepared for A \(com\.a\)/);
  assert.strictEqual(fs.existsSync(out), false);
});

test('names sort by code point as Python sorts them', () => {
  assert.deepStrictEqual(['b', 'Z', 'a', '\u{1F600}', '￿', 'é'].sort(bundle.byCodePoint), ['Z', 'a', 'b', 'é', '￿', '\u{1F600}']);
});
