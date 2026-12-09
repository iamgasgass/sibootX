'use strict';
// The zip reader and writer against Python's zipfile, both ways: archives
// Python writes (deflated, stored, ZIP64, a symlink, UTF-8 names) read whole
// and streamed; a corrupted entry refused by its CRC; archives the writer
// makes (new entries, raw copies, a symlink, ZIP64 by entry count) tested by
// zipfile.testzip.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const nodeCrypto = require('crypto');
const zip = require('../src/sign/zip');

const PY = process.env.SIBOOTX_PYTHON || 'python3';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-zip-'));
const py = code => {
  const r = spawnSync(PY, ['-I', '-c', code], { encoding: 'utf8', maxBuffer: 64 << 20 });
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout;
};

const MAKE = `
import zipfile, os, sys, json
p = sys.argv[1] if len(sys.argv) > 1 else ${JSON.stringify(path.join(dir, 'py.zip'))}
rnd = os.urandom(3 << 20)
with zipfile.ZipFile(p, "w") as z:
    z.writestr(zipfile.ZipInfo("Payload/A.app/Info.plist"), b"<plist/>" * 100, zipfile.ZIP_DEFLATED)
    z.writestr("Payload/A.app/stored.bin", rnd[:70000], zipfile.ZIP_STORED)
    with z.open(zipfile.ZipInfo("Payload/A.app/big.bin"), "w", force_zip64=True) as f:
        f.write(rnd)
    i = zipfile.ZipInfo("Payload/A.app/link")
    i.external_attr = 0o120777 << 16
    z.writestr(i, b"Info.plist")
    z.writestr("Payload/A.app/Ünïcode.txt", "héllo".encode(), zipfile.ZIP_DEFLATED)
    z.writestr("Payload/A.app/empty", b"", zipfile.ZIP_DEFLATED)
print(json.dumps({"big": rnd.hex()[:64], "bigsha": __import__("hashlib").sha256(rnd).hexdigest()}))
`;

test('reads what Python writes, whole and streamed, ZIP64 included', async () => {
  const meta = JSON.parse(py(MAKE));
  const z = new zip.ZipReader(path.join(dir, 'py.zip'));
  try {
    assert.deepStrictEqual(z.namelist(), ['Payload/A.app/Info.plist', 'Payload/A.app/stored.bin', 'Payload/A.app/big.bin',
      'Payload/A.app/link', 'Payload/A.app/Ünïcode.txt', 'Payload/A.app/empty']);
    assert.strictEqual(z.read('Payload/A.app/Info.plist').toString(), '<plist/>'.repeat(100));
    assert.strictEqual(z.read('Payload/A.app/stored.bin').length, 70000);
    assert.strictEqual(z.read('Payload/A.app/Ünïcode.txt').toString(), 'héllo');
    assert.strictEqual(z.read('Payload/A.app/empty').length, 0);
    assert.strictEqual(z.getinfo('Payload/A.app/link').externalAttr >>> 16, 0o120777);
    const big = z.read('Payload/A.app/big.bin');
    assert.strictEqual(nodeCrypto.createHash('sha256').update(big).digest('hex'), meta.bigsha);
    for (const name of ['Payload/A.app/big.bin', 'Payload/A.app/stored.bin', 'Payload/A.app/empty']) {
      const s = z.open(name);
      const h = nodeCrypto.createHash('sha256');
      const first = await s.read(4);
      h.update(first);
      let piece;
      while ((piece = await s.read(100000)).length) h.update(piece);
      assert.strictEqual(h.digest('hex'), nodeCrypto.createHash('sha256').update(z.read(name)).digest('hex'), name);
    }
  } finally { z.close(); }
});

test('a corrupted entry is refused by its CRC, whole and streamed', async () => {
  const p = path.join(dir, 'bad.zip');
  py(`
import zipfile
with zipfile.ZipFile(${JSON.stringify(p)}, "w") as z:
    z.writestr("a.bin", bytes(range(256)) * 400, zipfile.ZIP_STORED)
    z.writestr("b.bin", bytes(range(256)) * 400, zipfile.ZIP_DEFLATED)
`);
  const raw = fs.readFileSync(p);
  // Flip a byte inside a.bin's data (stored: right after its 30-byte header and name).
  raw[30 + 5 + 1000] ^= 0xFF;
  // b.bin: its CRC in the central directory and local header made wrong instead.
  const z0 = new zip.ZipReader(p);
  const b = z0.getinfo('b.bin');
  z0.close();
  raw.writeUInt32LE((b.crc ^ 1) >>> 0, b.headerOffset + 14);
  const cd = raw.lastIndexOf(Buffer.from('b.bin'));
  raw.writeUInt32LE((b.crc ^ 1) >>> 0, cd - 46 + 16);
  fs.writeFileSync(p, raw);
  const z = new zip.ZipReader(p);
  try {
    assert.throws(() => z.read('a.bin'), /CRC/);
    assert.throws(() => z.read('b.bin'), zip.ZipError);
    for (const name of ['a.bin', 'b.bin']) {
      const s = z.open(name);
      await assert.rejects((async () => { while ((await s.read(1 << 16)).length); })(), name);
    }
  } finally { z.close(); }
});

test('what the writer makes passes zipfile.testzip: new entries, raw copies, a symlink', async () => {
  const src = new zip.ZipReader(path.join(dir, 'py.zip'));
  const out = path.join(dir, 'out.zip');
  const w = new zip.ZipWriter(out);
  const e = w.start('Payload/A.app/new.bin', 0o755);
  const blob = nodeCrypto.randomBytes(5 << 20);
  for (let i = 0; i < blob.length; i += 700001) await e.write(blob.subarray(i, i + 700001));
  await e.close();
  await w.add('Payload/A.app/small.txt', Buffer.from('x'.repeat(1000)), 0o644);
  await w.add('Payload/A.app/zero', Buffer.alloc(0), 0o644);
  w.symlink('Payload/A.app/l', 'small.txt');
  for (const name of ['Payload/A.app/big.bin', 'Payload/A.app/stored.bin', 'Payload/A.app/Ünïcode.txt']) await w.copyRaw(src, src.getinfo(name));
  const size = w.finish();
  src.close();
  assert.strictEqual(size, fs.statSync(out).size);
  const report = JSON.parse(py(`
import zipfile, json, hashlib
with zipfile.ZipFile(${JSON.stringify(out)}) as z:
    print(json.dumps({"bad": z.testzip(), "names": z.namelist(),
        "new": hashlib.sha256(z.read("Payload/A.app/new.bin")).hexdigest(),
        "mode": z.getinfo("Payload/A.app/new.bin").external_attr >> 16,
        "link": [z.getinfo("Payload/A.app/l").external_attr >> 16, z.read("Payload/A.app/l").decode()],
        "uni": z.read("Payload/A.app/Ünïcode.txt").decode()}))
`));
  assert.strictEqual(report.bad, null);
  assert.strictEqual(report.new, nodeCrypto.createHash('sha256').update(blob).digest('hex'));
  assert.strictEqual(report.mode, 0o100755);
  assert.deepStrictEqual(report.link, [0o120777, 'small.txt']);
  assert.strictEqual(report.uni, 'héllo');
  assert.strictEqual(report.names.length, 7);
});

test('ZIP64 by entry count, written and read back', { timeout: 120000 }, async () => {
  const out = path.join(dir, 'many.zip');
  const w = new zip.ZipWriter(out);
  for (let i = 0; i < 65600; i++) w.symlink('l/' + i, 't' + (i % 7));
  w.finish();
  const z = new zip.ZipReader(out);
  assert.strictEqual(z.infolist().length, 65600);
  assert.strictEqual(z.read('l/65599').toString(), 't' + (65599 % 7));
  z.close();
  assert.strictEqual(py(`
import zipfile
with zipfile.ZipFile(${JSON.stringify(out)}) as z:
    print(len(z.namelist()), z.testzip())
`).trim(), '65600 None');
});
