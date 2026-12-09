'use strict';
// The Install tab's catalog (ashell/tests/test_siboot.py, Catalog).
const h = require('./helpers');
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const catalog = require('../src/catalog');
const { ZipWriter } = require('../src/sign/zip');

const sha = b => nodeCrypto.createHash('sha256').update(b).digest('hex');
test.after(() => catalog.client().close());

test('tags and versions', () => {
  assert.strictEqual(catalog.tagOf('https://github.com/x/y/releases/download/v1.4.0/iLoaderX.ipa'), 'v1.4.0');
  assert.strictEqual(catalog.tagOf('https://github.com/x/y/releases/tag/0.7.0-alpha'), '0.7.0-alpha');
  assert.strictEqual(catalog.tagOf('https://github.com/x/y/releases/latest'), null);
  assert.strictEqual(catalog.uploadId('https://release-assets.githubusercontent.com/github-production-release-asset/1/abc-def?sp=r'), 'abc-def');
  assert.deepStrictEqual(catalog.versionNumbers('v0.2.0'), [0, 2, 0]);
  assert.deepStrictEqual(catalog.versionNumbers('2.3rc'), [2, 3]);
  assert.ok(catalog.madeiraStable('v0.2.0') && catalog.madeiraStable('0.10.1'));
  for (const tag of ['v0.1.3', 'v0.2.0-beta', 'nightly']) assert.ok(!catalog.madeiraStable(tag), tag);
  assert.ok(catalog.atLeast([27, 2], [17, 4]) && !catalog.atLeast([2, 2, 9], [2, 3]));
});

test('builds are recognized by their bundle id', () => {
  const r = catalog.recognize;
  assert.strictEqual(r('com.SideStore.SideStore', false), catalog.SIDESTORE);
  assert.strictEqual(r('com.SideStore.SideStore.ABCDE12345', false), catalog.SIDESTORE);
  assert.strictEqual(r('com.kdt.livecontainer', true), catalog.LIVECONTAINER);
  assert.strictEqual(r('com.kdt.livecontainer', false), null);
  assert.strictEqual(r('com.willfaust.madeora', false), catalog.MADEIRA);
  assert.strictEqual(r('com.rileytestut.AltStore', false), catalog.ALTSTORE);
  assert.strictEqual(r('com.rileytestut.AltStore.Beta', false), null);
  assert.strictEqual(r('com.iamgasgass.iloaderx.ABCDE12345', false), catalog.ILOADERX);
  assert.strictEqual(r('com.example.app', false), null);
  assert.deepStrictEqual(catalog.channels(catalog.MADEIRA), [catalog.NIGHTLY]);
  assert.strictEqual(path.basename(catalog.keptPath(catalog.SIDESTORE, catalog.NIGHTLY)), 'SideStore-nightly.ipa');
  assert.strictEqual(path.basename(catalog.keptPath(catalog.ALTSTORE, catalog.STABLE, '2.3.3')), 'AltStore (2.3.3).ipa');
});

test('redirects are read, not followed', async () => {
  const s = await h.server({ '/r': [302, { Location: '/x/releases/download/v1.2/A.ipa' }, ''], '/missing': [404, {}, ''] });
  try {
    assert.strictEqual(await catalog.redirectOf(s.url + '/r'), 'https://github.com/x/releases/download/v1.2/A.ipa');
    await assert.rejects(catalog.redirectOf(s.url + '/missing'), e => e instanceof catalog.CatalogError && /404/.test(e.message));
    assert.ok(!s.hits.includes('/x/releases/download/v1.2/A.ipa'));
  } finally { await s.close(); }
});

test('downloads are checked, kept and reused', async () => {
  const ipa = await h.ipaBytes('com.SideStore.SideStore');
  const zipped = path.join(h.scratch('ci'), 'build.zip');
  const z = new ZipWriter(zipped);
  await z.add('Madeira.ipa', ipa, 0o644);
  z.finish();
  const ci = fs.readFileSync(zipped);
  const s = await h.server({ '/a.ipa': [200, {}, ipa], '/page': [200, {}, '<html>no</html>'], '/ci.zip': [200, {}, ci] });
  try {
    const dest = catalog.keptPath(catalog.SIDESTORE, catalog.STABLE);
    const seen = [];
    const got = await catalog.download(catalog.SIDESTORE, catalog.STABLE, new catalog.Release('0.6.2', s.url + '/a.ipa', 'v0.6.2', sha(ipa)),
      dest, (d, t) => seen.push([d, t]));
    assert.strictEqual(got, dest);
    assert.deepStrictEqual(seen[seen.length - 1], [ipa.length, ipa.length]);
    const k = catalog.kept(dest);
    assert.deepStrictEqual([k.version, k.sha256, k.size], ['0.6.2', sha(ipa), ipa.length]);
    const hits = s.hits.length;
    await catalog.download(catalog.SIDESTORE, catalog.STABLE, new catalog.Release('0.6.2', s.url + '/a.ipa', 'v0.6.2'), dest, () => {});
    assert.strictEqual(s.hits.length, hits);
    assert.ok(catalog.allKept().some(([p, kk]) => path.basename(p) === 'SideStore.ipa' && kk.version === '0.6.2'));
    const other = catalog.keptPath(catalog.SIDESTORE, catalog.NIGHTLY);
    await assert.rejects(catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, new catalog.Release('n', s.url + '/a.ipa', 'k', '0'.repeat(64)), other, () => {}),
      catalog.CatalogError);
    await assert.rejects(catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, new catalog.Release('n', s.url + '/page', 'k2'), other, () => {}),
      /isn't an IPA/);
    assert.ok(!fs.existsSync(other) && !fs.existsSync(other.slice(0, -4) + '.part'));
    const madeira = catalog.keptPath(catalog.MADEIRA, catalog.NIGHTLY);
    await catalog.download(catalog.MADEIRA, catalog.NIGHTLY, new catalog.Release('abcdef1', s.url + '/ci.zip', sha(ci), sha(ci), true), madeira, () => {});
    assert.ok(fs.readFileSync(madeira).equals(ipa));
    assert.strictEqual(catalog.kept(madeira).sha256, sha(ipa));
    catalog.deleteKept('SideStore.ipa');
    assert.ok(!fs.existsSync(dest) && !fs.existsSync(dest.slice(0, -4) + '.json'));
    assert.throws(() => catalog.deleteKept('../x.ipa'), catalog.CatalogError);
  } finally { await s.close(); }
});
