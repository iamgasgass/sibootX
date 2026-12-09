'use strict';
// PKCS#12: OpenSSL both ways (PBES2 and the older encryption), RFC 2268's RC2
// vectors, and the SideStore archives of SideInstaller (ashell/tests/p12).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const { spawnSync } = require('child_process');
const p12 = require('../src/sign/p12');
const der = require('../src/der');

const FIXTURES = path.join(__dirname, '..', '..', 'ashell', 'tests', 'p12');
const fixture = n => fs.readFileSync(path.join(FIXTURES, n));
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
const SERIAL = '5A3C9F01D2E4B6A8';
const MACHINE_ID = '3A1F2C4B-5D6E-4F70-8192-A3B4C5D6E7F8';
const pkcs8 = k => k.export({ format: 'der', type: 'pkcs8' });

function assertTheKey(opened) {
  const [cert, key] = opened;
  assert.ok(pkcs8(key).equals(pkcs8(nodeCrypto.createPrivateKey({ key: fixture('key.pk8'), format: 'der', type: 'pkcs8' }))));
  assert.strictEqual(der.read(der.certInfo(cert).serial)[0].content.toString('hex').toUpperCase(), SERIAL);
}

test('OpenSSL opens ours (its MAC checked) and ours open OpenSSL’s, in each encryption', { skip: !hasOpenssl }, t => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-p12-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  const keyPath = path.join(d, 'k.pem'), certPath = path.join(d, 'c.pem');
  const run = args => spawnSync('openssl', args, { encoding: 'utf8' });
  assert.strictEqual(run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Test', '-days', '1', '-keyout', keyPath, '-out', certPath]).status, 0);
  const certDer = spawnSync('openssl', ['x509', '-in', certPath, '-outform', 'DER']).stdout;
  const key = nodeCrypto.createPrivateKey(fs.readFileSync(keyPath));
  const ours = path.join(d, 'ours.p12');
  fs.writeFileSync(ours, p12.pkcs12(certDer, key, 'A1B2C3D4-MACHINE', 'siboot X'));
  const r = run(['pkcs12', '-in', ours, '-passin', 'pass:A1B2C3D4-MACHINE', '-nodes']);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.stdout, /friendlyName: siboot X/);
  assert.match(r.stdout, /BEGIN PRIVATE KEY/);
  assert.notStrictEqual(run(['pkcs12', '-in', ours, '-passin', 'pass:wrong', '-nodes']).status, 0);
  const [c, back] = p12.openP12(fs.readFileSync(ours), 'A1B2C3D4-MACHINE');
  assert.ok(c.equals(certDer));
  assert.ok(pkcs8(back).equals(pkcs8(key)));
  const theirs = path.join(d, 'o.p12');
  assert.strictEqual(run(['pkcs12', '-export', '-inkey', keyPath, '-in', certPath, '-passout', 'pass:secret', '-out', theirs]).status, 0);
  const data = fs.readFileSync(theirs);
  assert.ok(p12.openP12(data, 'secret')[0].equals(certDer));
  assert.throws(() => p12.openP12(data, 'wrong'), p12.WrongPassword);
  assert.throws(() => p12.openP12(Buffer.from('not a p12'), 'x'), { message: p12.NOT_P12 });
  for (const [name, password, extra] of [
    ['rc2-40', 'secret', ['-certpbe', 'PBE-SHA1-RC2-40', '-keypbe', 'PBE-SHA1-3DES', '-macalg', 'sha1']],
    ['rc2-128', 'secret', ['-certpbe', 'PBE-SHA1-RC2-128', '-keypbe', 'PBE-SHA1-2DES']],
    ['pbes2-3des', 'secret', ['-certpbe', 'DES-EDE3-CBC', '-keypbe', 'DES-EDE3-CBC']],
    ['empty', '', ['-certpbe', 'PBE-SHA1-RC2-40', '-keypbe', 'PBE-SHA1-3DES']]]) {
    const out = path.join(d, name + '.p12');
    const w = run(['pkcs12', '-export', '-legacy', '-inkey', keyPath, '-in', certPath, '-passout', 'pass:' + password, '-out', out, ...extra]);
    if (w.status) { t.diagnostic('this OpenSSL cannot write ' + name); continue; }
    const legacy = fs.readFileSync(out);
    const [lc, lk] = p12.openP12(legacy, password);
    assert.ok(lc.equals(certDer), name);
    assert.ok(pkcs8(lk).equals(pkcs8(key)), name);
    assert.throws(() => p12.openP12(legacy, 'wrong'), { message: /Wrong password/ }, name);
  }
});

test('RC2: RFC 2268’s vectors', () => {
  for (const [key, bits, plain, sealed] of [
    ['0000000000000000', 63, '0000000000000000', 'ebb773f993278eff'],
    ['ffffffffffffffff', 64, 'ffffffffffffffff', '278b27e42e2f0d49'],
    ['3000000000000000', 64, '1000000000000001', '30649edf9be7d2c2'],
    ['88', 64, '0000000000000000', '61a8a244adacccf0'],
    ['88bca90e90875a', 64, '0000000000000000', '6ccf4308974c267f'],
    ['88bca90e90875a7f0f79c384627bafb2', 64, '0000000000000000', '1a807d272bbe5db1'],
    ['88bca90e90875a7f0f79c384627bafb2', 128, '0000000000000000', '2269552ab0f85ca6'],
    ['88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e', 129, '0000000000000000', '5b78d3a43dfff1f1']]) {
    assert.strictEqual(p12.rc2DecryptBlock(p12.rc2Key(Buffer.from(key, 'hex'), bits), Buffer.from(sealed, 'hex')).toString('hex'), plain);
  }
});

test('SideStore’s archives: OpenSSL 1, AltSign (empty password), SideSign (no encryption, no MAC)', () => {
  const openssl = fixture('openssl.p12'), altsign = fixture('altsign.p12'), sidesign = fixture('sidesign.p12');
  assertTheKey(p12.openP12(openssl, SERIAL));
  assert.throws(() => p12.openP12(openssl, 'wrong'), p12.WrongPassword);
  assert.throws(() => p12.openP12(altsign, MACHINE_ID), { name: 'Error', message: /Wrong password/ });
  let opened = p12.openP12Trying(altsign, [MACHINE_ID, '']);
  assertTheKey(opened);
  assert.strictEqual(opened[2], '');
  opened = p12.openP12Trying(openssl, ['wrong', '', SERIAL, 'unused']);
  assertTheKey(opened);
  assert.strictEqual(opened[2], SERIAL);
  assert.throws(() => p12.openP12Trying(openssl, ['wrong', 'also wrong']), p12.WrongPassword);
  assert.throws(() => p12.openP12Trying(openssl, []), p12.WrongPassword);
  assert.throws(() => p12.openP12Trying(Buffer.from('not a p12'), ['x', '']), e => e instanceof p12.P12Error && !(e instanceof p12.WrongPassword));
  for (const password of [SERIAL, '', 'not it']) assertTheKey(p12.openP12(sidesign, password));
  assert.strictEqual(p12.openP12Trying(sidesign, ['sent', ''])[2], 'sent');
});
