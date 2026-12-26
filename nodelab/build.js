'use strict';
// Builds siboot X for Node.js Lab as one file, bin/sibootx.js: every module of
// src/ and the files it carries (its page, iLoader X's art, Apple's
// certificates), with nothing from npm. Its first line names its version
// (update.versionIn reads it); bin/latest.json names that version and the
// file's SHA-256, which Check for updates and the bootstrap check.
//
//     node build.js            build bin/sibootx.js and bin/latest.json
//     node build.js --check    fail when they don't match the sources (CI, before a commit)
//
// The same sources give the same bytes: modules and files in name order, no
// time or path of the machine inside.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const SRC = path.join(ROOT, 'src');
const ASHELL = path.join(ROOT, '..', 'ashell', 'sibootx');
const BIN = path.join(ROOT, 'bin');

function walk(dir, base = '') {
  const out = [];
  for (const name of fs.readdirSync(dir).sort()) {
    const p = path.join(dir, name), rel = base ? `${base}/${name}` : name;
    if (fs.statSync(p).isDirectory()) out.push(...walk(p, rel));
    else out.push(rel);
  }
  return out;
}

/** The files the build carries: resources.get(name) answers with them. */
function resources() {
  const out = [['web.html', fs.readFileSync(path.join(SRC, 'web.html'))]];
  const { ART } = require('./src/web');
  for (const name of ART) out.push([`assets/${name}.png`, fs.readFileSync(path.join(ASHELL, 'assets', name + '.png'))]);
  const courier = 'assets/SignInCourier.bin';
  out.push([courier, fs.readFileSync(path.join(ASHELL, courier))]);
  for (const name of fs.readdirSync(path.join(ASHELL, 'certs')).sort()) {
    if (name.endsWith('.cer')) out.push([`certs/${name}`, fs.readFileSync(path.join(ASHELL, 'certs', name))]);
  }
  return out;
}

const LOADER = `
const cache = Object.create(null);
const realRequire = require;
function resolve(from, name) {
  const parts = from.split('/').slice(0, -1);
  for (const part of name.split('/')) {
    if (part === '..') parts.pop();
    else if (part !== '.' && part !== '') parts.push(part);
  }
  let id = parts.join('/');
  if (!MODULES[id]) id = MODULES[id + '.js'] ? id + '.js' : id + '/index.js';
  if (!MODULES[id]) throw new Error('siboot X lacks ' + name + ' (from ' + from + ')');
  return id;
}
function load(id) {
  if (cache[id]) return cache[id].exports;
  const m = { id, exports: {}, loaded: false };
  cache[id] = m;
  const req = name => (name.startsWith('.') ? load(resolve(id, name)) : realRequire(name));
  req.main = realRequire.main;
  MODULES[id].call(m.exports, m, m.exports, req, __filename + '/' + id, __dirname);
  m.loaded = true;
  return m.exports;
}
global.__SIBOOTX_RESOURCES__ = RESOURCES;
module.exports = load('src/main.js');
module.exports.VERSION = load('src/index.js').VERSION;
if (require.main === module) module.exports.main(process.argv.slice(2));
`;

function build() {
  const { VERSION, REPOSITORY, BRANCH } = require('./src/index');
  const lines = [
    `// siboot X ${VERSION} for Node.js Lab`,
    `// One file, built by nodelab/build.js from ${REPOSITORY} (${BRANCH}): edit the sources, not this.`,
    '// Run it in Node.js Lab (or through app.js, which keeps it up to date). MIT licensed.',
    "'use strict';",
    '(function () {',
    'const MODULES = Object.create(null);',
  ];
  for (const rel of walk(SRC).filter(f => f.endsWith('.js'))) {
    const code = fs.readFileSync(path.join(SRC, rel), 'utf8').replace(/^#!.*\n/, '');
    lines.push(`MODULES[${JSON.stringify('src/' + rel)}] = function (module, exports, require, __filename, __dirname) {`, code, '};');
  }
  lines.push('const RESOURCES = {');
  for (const [name, data] of resources()) lines.push(`  ${JSON.stringify(name)}: ${JSON.stringify(data.toString('base64'))},`);
  lines.push('};', LOADER.trim(), '})();', '');
  const text = lines.join('\n');
  const sha256 = crypto.createHash('sha256').update(text).digest('hex');
  return { text, latest: JSON.stringify({ version: VERSION, sha256 }, null, 2) + '\n', VERSION, sha256 };
}

function main(argv) {
  const out = build();
  const files = [[path.join(BIN, 'sibootx.js'), out.text], [path.join(BIN, 'latest.json'), out.latest]];
  if (argv.includes('--check')) {
    const stale = files.filter(([p, t]) => { try { return fs.readFileSync(p, 'utf8') !== t; } catch (e) { return true; } });
    if (stale.length) {
      console.error('Out of date: ' + stale.map(([p]) => path.relative(ROOT, p)).join(', ') + '. Run node build.js.');
      process.exitCode = 1;
      return;
    }
    console.log(`bin/sibootx.js is siboot X ${out.VERSION} (${out.sha256.slice(0, 16)}).`);
    return;
  }
  fs.mkdirSync(BIN, { recursive: true });
  for (const [p, t] of files) fs.writeFileSync(p, t);
  console.log(`bin/sibootx.js: siboot X ${out.VERSION}, ${Math.round(out.text.length / 1024)} KB, sha256 ${out.sha256}`);
}

module.exports = { build, resources, walk };
if (require.main === module) main(process.argv.slice(2));
