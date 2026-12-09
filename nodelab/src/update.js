'use strict';
// Settings › Check for updates: the build published on siboot X's branch
// (nodelab/bin/sibootx.js, its version and SHA-256 in nodelab/bin/latest.json),
// downloaded, checked and kept as .sibootx/app/sibootx-<SHA-256>.js; `current`
// names it. Node.js Lab's bootstrap (app.js) runs the newest of that and the
// sibootx.js beside it, and a running siboot X starts again into it in the
// same process (main.js). Port of ashell/sibootx/update.py.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const { VERSION, REPOSITORY, BRANCH } = require('./index');
const catalog = require('./catalog');
const state = require('./state');
const { line: log } = require('./log');

/** Where the build is published: raw.githubusercontent.com first, jsDelivr where it's blocked ($SIBOOTX_BASE for a test server). */
function bases() {
  if (process.env.SIBOOTX_BASE) return process.env.SIBOOTX_BASE.split(/\s+/).filter(Boolean);
  return [`https://raw.githubusercontent.com/${REPOSITORY}/${BRANCH}`]
    .concat(['cdn', 'fastly', 'gcore'].map(h => `https://${h}.jsdelivr.net/gh/${REPOSITORY}@${BRANCH}`));
}

const appDir = () => state.path('app');
const BUILD = /^sibootx-[0-9a-f]{16}\.js$/;

/** {name, version, path} of the build `current` names, or null. */
function current() {
  let c;
  try { c = JSON.parse(fs.readFileSync(path.join(appDir(), 'current'), 'utf8')); } catch (e) { return null; }
  if (!c || typeof c.name !== 'string' || !BUILD.test(c.name) || typeof c.version !== 'string') return null;
  const p = path.join(appDir(), c.name);
  return fs.existsSync(p) ? { name: c.name, version: c.version, path: p } : null;
}

/** A version compared by its numbers (2.10.0 after 2.9.1): -1, 0 or 1. */
function compare(a, b) {
  const x = (a || '').match(/\d+/g) || [], y = (b || '').match(/\d+/g) || [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (parseInt(x[i] || '0', 10)) - (parseInt(y[i] || '0', 10));
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

/** The version a build says it is: its first line, "// siboot X <version> for Node.js Lab". */
function versionIn(text) {
  const m = /^\/\/ siboot X (\S+) for Node\.js Lab/.exec(text.slice(0, 200));
  return m ? m[1] : null;
}

/** What latest.json says: {version, sha256}, or null. */
function published(text) {
  let j;
  try { j = JSON.parse(text); } catch (e) { return null; }
  if (!j || typeof j.version !== 'string' || typeof j.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(j.sha256)) return null;
  return { version: j.version, sha256: j.sha256 };
}

async function latestFrom(base) {
  const r = await catalog.client().get(base + '/nodelab/bin/latest.json', { timeout: 30000 });
  const text = (await r.read()).toString('utf8');
  if (!r.ok) throw new Error(`${catalog.hostOf(base)} answered HTTP ${r.status}`);
  const p = published(text);
  if (!p) throw new Error('latest.json names no build');
  return p;
}

/** The version published when it's newer than this one, else null (nothing answering is null too). */
async function newerAvailable() {
  for (const base of bases()) {
    let p;
    try { p = await latestFrom(base); } catch (e) { log(`update: ${catalog.hostOf(base)}: ${e.message}`); continue; }
    return compare(p.version, VERSION) > 0 ? p.version : null;
  }
  return null;
}

/** A checked build put in place: kept as app/sibootx-<SHA-256>.js, `current` naming it, older builds removed but
 *  the one `current` named until now: siboot X runs from it until it starts again into this one, and an app.js
 *  from before 2.6.1-nodelab.6 looks it up then. Its version. */
function place(file, sha256) {
  const text = fs.readFileSync(file, 'utf8');
  const version = versionIn(text);
  if (!version) throw new Error('the download holds no siboot X');
  fs.mkdirSync(appDir(), { recursive: true });
  const name = `sibootx-${sha256.slice(0, 16)}.js`;
  const target = path.join(appDir(), name);
  const before = current();
  if (path.resolve(file) !== path.resolve(target)) state.writePrivate(target, text);
  state.writePrivate(path.join(appDir(), 'current'), JSON.stringify({ name, version }));
  for (const other of fs.readdirSync(appDir())) {
    if (BUILD.test(other) && other !== name && !(before && other === before.name)) { try { fs.unlinkSync(path.join(appDir(), other)); } catch (e) { /* in use */ } }
  }
  return version;
}

/** The published build in place of this one: its version, or null when this one is it (or newer). */
async function run(progress) {
  let last = 'nothing answered';
  for (const base of bases()) {
    progress('Checking ' + catalog.hostOf(base));
    let p;
    try { p = await latestFrom(base); } catch (e) { last = e.message; continue; }
    if (compare(p.version, VERSION) <= 0) return null;
    progress('Downloading siboot X ' + p.version);
    fs.mkdirSync(appDir(), { recursive: true });
    const part = path.join(appDir(), 'download.part');
    let size, got;
    try { [size, got] = await catalog.fetch(base + '/nodelab/bin/sibootx.js', part, () => {}); } catch (e) { last = e.message; continue; }
    let version;
    try {
      if (got !== p.sha256) { last = "the download doesn't match latest.json's SHA-256 (a copy that's not updated yet)"; continue; }
      version = place(part, got);
    } finally { try { fs.unlinkSync(part); } catch (e) { /* gone */ } }
    log(`update: ${version} (${Math.floor(size / 1000)} KB) in place of ${VERSION}`);
    return version;
  }
  throw new Error(`Couldn't update siboot X (${last}). Try again in a few minutes.`);
}

const sha256Of = data => nodeCrypto.createHash('sha256').update(data).digest('hex');

module.exports = { bases, appDir, current, compare, versionIn, published, newerAvailable, place, run, sha256Of };
