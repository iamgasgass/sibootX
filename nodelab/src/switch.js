'use strict';
// Switching from another version: a file of everything another siboot X (or
// BariStore) keeps, sealed with a password the user chose, opened here and put
// in place of what siboot X keeps: no pairing, no sign-in again. AES-256-GCM
// under PBKDF2-HMAC-SHA256 of the password. Port of ashell/sibootx/switch.py.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const crypto = require('./crypto');
const plist = require('./plist');
const state = require('./state');
const host = require('./host');
const { line: log } = require('./log');

const FORMAT = 1;
const KINDS = { sibootx_switch: Buffer.from('siboot X switch 1'), baristore_switch: Buffer.from('BariStore switch 1') };
const KDF = 'pbkdf2-sha256';
const ITERATIONS = [100000, 5000000];
const MOST = 32 << 20;
const WRONG = 'Wrong password, or the file is damaged. Type the password exactly as you chose it.';
const NOT_ONE = "This isn't a switch file: siboot X takes the one another siboot X, or BariStore (Options › Switch to a-Shell), makes.";
const EXACT = ['account.plist', 'anisette-server', 'team', 'signing-key.der', 'pairing.plist', 'host-uuid', 'device-port',
  'installed.json', 'sources.json', 'settings.json'];
const PATTERNS = [/^anisette-[A-Za-z0-9._-]+\.plist$/, /^app-icons\/[0-9a-f]{24}\.png$/];
const BARISTORE_KINDS = { sidestore: 'sidestore', altstore: 'altstore', 'livecontainer+sidestore': 'livecontainer' };

class SwitchError extends Error {}

const allowed = name => EXACT.includes(name) || PATTERNS.some(p => p.test(name));

/** PBKDF2 off the event loop (600 000 rounds take a while on a phone). */
const key = (password, salt, iterations) => new Promise((resolve, reject) =>
  nodeCrypto.pbkdf2(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256', (e, k) => (e ? reject(e) : resolve(k))));

/** Strict base64 (Python's b64decode(validate=True)). */
function b64(v, length = null) {
  if (typeof v !== 'string' || v.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(v)) throw new Error('not base64');
  const out = Buffer.from(v, 'base64');
  if (length !== null && out.length !== length) throw new Error('wrong length');
  return out;
}

/** A switch file's text (what another siboot X makes; the tests too). */
async function seal(payload, password, kind = 'sibootx_switch', iterations = 600000) {
  const salt = nodeCrypto.randomBytes(16), nonce = nodeCrypto.randomBytes(12);
  const sealed = crypto.aesGcmSeal(await key(password, salt, iterations), nonce, Buffer.from(JSON.stringify(payload)), KINDS[kind]);
  return JSON.stringify({ [kind]: FORMAT, kdf: KDF, iterations, salt: salt.toString('base64'), nonce: nonce.toString('base64'), data: sealed.toString('base64') });
}

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

/** [the payload, which kind of file] of a switch file, opened with its password. */
async function openFile(text, password) {
  let env = null;
  try { env = JSON.parse(text); } catch (e) { env = null; }
  const kind = Object.keys(KINDS).find(k => isObj(env) && env[k] !== undefined && env[k] !== null);
  if (!kind) throw new SwitchError(NOT_ONE);
  if (env[kind] !== FORMAT || env.kdf !== KDF) throw new SwitchError('This switch file is from a newer version: update siboot X (Settings › Check for updates) and try again.');
  let salt, nonce, sealed;
  const iterations = env.iterations;
  try {
    if (!Number.isInteger(iterations) || iterations < ITERATIONS[0] || iterations > ITERATIONS[1]) throw new Error('iterations');
    salt = b64(env.salt, 16); nonce = b64(env.nonce, 12); sealed = b64(env.data);
  } catch (e) { throw new SwitchError('The file is damaged: make it again.'); }
  if (!password) throw new SwitchError("Enter the file's password.");
  let plain;
  try { plain = crypto.aesGcmOpen(await key(password, salt, iterations), nonce, sealed, KINDS[kind]); } catch (e) { throw new SwitchError(WRONG); }
  let payload = null;
  try { payload = JSON.parse(plain.toString('utf8')); } catch (e) { payload = null; }
  if (!isObj(payload) || !isObj(payload.files)) throw new SwitchError('The file is damaged: make it again.');
  return [payload, kind];
}

function plistOf(data) { return plist.loads(data); }

/** The files to put in place, {name: Buffer}, every one known and every one siboot X reads checked first. */
function checked(payload, kind) {
  const identity = require('./pairing/identity');
  const files = {}, skipped = [];
  for (const [name, value] of Object.entries(payload.files)) {
    if (!allowed(name)) { skipped.push(name); continue; }
    try { files[name] = b64(value); } catch (e) { throw new SwitchError(`The file is damaged (${name}): make it again.`); }
  }
  if (skipped.length) log('switch: left out ' + skipped.sort().join(', '));
  if (!('pairing.plist' in files) && !('account.plist' in files)) throw new SwitchError("The file holds no pairing and no Apple ID: there's nothing to take over.");
  if ('pairing.plist' in files && identity.PairingRecord.fromBytes(files['pairing.plist']) === null) throw new SwitchError("The pairing in the file can't be read.");
  if ('account.plist' in files) {
    let account = null;
    try { account = plistOf(files['account.plist']); } catch (e) { account = null; }
    if (!plist.isDict(account) || typeof account.email !== 'string' || !account.email) throw new SwitchError("The Apple ID session in the file can't be read.");
  }
  if ('signing-key.der' in files) {
    try { crypto.rsaFromDer(files['signing-key.der']); } catch (e) { throw new SwitchError("The certificate's key in the file can't be read."); }
  }
  for (const [name, want] of [['installed.json', 'array'], ['sources.json', 'array'], ['settings.json', 'object']]) {
    if (!(name in files)) continue;
    let ok = false;
    try { const v = JSON.parse(files[name].toString('utf8')); ok = want === 'array' ? Array.isArray(v) : isObj(v); } catch (e) { ok = false; }
    if (!ok) throw new SwitchError(`The file is damaged (${name}): make it again.`);
  }
  if ('installed.json' in files) files['installed.json'] = appsHere(JSON.parse(files['installed.json'].toString('utf8')), kind);
  if ('sources.json' in files) files['sources.json'] = sourcesHere(JSON.parse(files['sources.json'].toString('utf8')));
  return files;
}

/** The app list in siboot X's fields, its IPA paths in siboot X's downloads. */
function appsHere(entries, kind) {
  const catalog = require('./catalog');
  const install = require('./install');
  const out = [];
  for (const d of entries) {
    if (!isObj(d)) continue;
    let e;
    if (kind === 'baristore_switch') {
      const text = k => (typeof d[k] === 'string' ? d[k] : '');
      const number = k => (Number.isInteger(d[k]) ? d[k] : 0);
      e = new install.Installed({ bundle_id: text('bundle_id'), original_id: text('original_id'), name: text('name'), version: text('version'),
        build: BARISTORE_KINDS[text('kind')] || '', channel: text('channel'), ipa: text('ipa_path'), team: text('team'),
        cert_serial: text('cert_serial'), expires: number('expires'), installed_at: number('installed_at'), source_url: text('source_url'),
        origin: text('origin'), store_key: text('store_key'),
        options: new install.Options(false, d.increased_memory !== false, text('custom_icon')) });
    } else e = new install.Installed(d);
    if (!e.bundle_id) continue;
    if (e.ipa) e.ipa = path.join(catalog.downloadsDir(), path.basename(e.ipa.replace(/\\/g, '/')));
    out.push(e.json());
  }
  return Buffer.from(JSON.stringify(out, null, 2));
}

/** Sources as siboot X keeps them, its built-in one left to itself. */
function sourcesHere(listed) {
  const sources = require('./sources');
  const kept = listed.filter(s => isObj(s) && typeof s.url === 'string' && (s.url.startsWith('https://') || s.url.startsWith('http://')) && s.url !== sources.BUILT_IN)
    .map(s => ({ url: s.url, name: typeof s.name === 'string' ? s.name : '' }));
  return Buffer.from(JSON.stringify(kept, null, 2));
}

/** siboot X's own files the switch replaces: whatever was set up here before is gone, the downloads stay. */
function forgetCurrent() {
  const enterprise = require('./enterprise');
  const icons = require('./icons');
  for (const name of EXACT.concat(['signing-key.previous.der', 'anisette-choice', 'host.plist', 'lc-apps.json'])) {
    try { fs.unlinkSync(state.path(name)); } catch (e) { /* none */ }
  }
  try {
    for (const name of fs.readdirSync(state.home())) if (name.startsWith('anisette-')) fs.unlinkSync(state.path(name));
  } catch (e) { /* none */ }
  state.removeTree(icons.customDir());
  enterprise.forget();
}

/** Writes the files (after forgetCurrent); settings merged into siboot X's own. */
function putInPlace(files) {
  fs.mkdirSync(state.home(), { recursive: true });
  for (const [name, data] of Object.entries(files)) {
    if (name !== 'settings.json') state.writePrivate(state.path(name), data);
  }
  if ('settings.json' in files) state.saveSettings(JSON.parse(files['settings.json'].toString('utf8')));
}

/** Switch files saved where Node.js Lab sees them: its root folder and siboot X's folder in it, newest first. */
function found() {
  const docs = path.dirname(state.home());
  const out = [];
  for (const folder of [docs, state.exports()]) {
    let names;
    try { names = fs.readdirSync(folder); } catch (e) { continue; }
    for (const name of names) {
      if (!((name.startsWith('sibootX-Switch') || name.startsWith('BariStore-Switch')) && name.endsWith('.json'))) continue;
      const p = path.join(folder, name);
      let st;
      try { st = fs.statSync(p); } catch (e) { continue; }
      if (st.size > 0 && st.size <= MOST) {
        out.push({ name, where: host.appName() + (folder === docs ? '' : ' › sibootx'), path: p, made: Math.floor(st.mtimeMs / 1000) });
      }
    }
  }
  out.sort((a, b) => b.made - a.made);
  return out;
}

/** The text of a file `found` listed (only those). */
function readFound(p) {
  if (!found().some(f => f.path === p)) throw new SwitchError('That file is no longer there.');
  const fd = fs.openSync(p, 'r');
  try {
    const b = Buffer.alloc(MOST + 1);
    const n = fs.readSync(fd, b, 0, b.length, 0);
    return b.subarray(0, n).toString('utf8');
  } finally { fs.closeSync(fd); }
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** [where it came from, what came, when it was made], for the log and the page. */
function summary(payload, kind, files) {
  const identity = require('./pairing/identity');
  const parts = [];
  const record = 'pairing.plist' in files ? identity.PairingRecord.fromBytes(files['pairing.plist']) : null;
  if (record) parts.push('paired with ' + (record.peer.name || 'this iPhone'));
  if ('account.plist' in files) parts.push('signed in as ' + plistOf(files['account.plist']).email);
  const n = 'installed.json' in files ? JSON.parse(files['installed.json'].toString('utf8')).length : 0;
  parts.push(`${n} app${n === 1 ? '' : 's'}`);
  const names = { minis: 'Open Minis', rootshell: 'rootshell', ish: 'iSH', ashell: 'a-Shell', nodelab: 'Node.js Lab' };
  const where = names[payload.from];
  const origin = (kind === 'baristore_switch' ? 'BariStore' : 'siboot X') + (where ? ' on ' + where : '');
  let when = '';
  if (Number.isInteger(payload.made)) {
    const d = new Date(payload.made * 1000), two = v => String(v).padStart(2, '0');
    when = ` (${two(d.getDate())} ${MONTHS[d.getMonth()]} ${d.getFullYear()} ${two(d.getHours())}:${two(d.getMinutes())})`;
  }
  return [origin, parts.join(', '), when];
}

module.exports = { FORMAT, KINDS, KDF, ITERATIONS, MOST, WRONG, NOT_ONE, EXACT, PATTERNS, BARISTORE_KINDS, SwitchError, allowed, key, b64,
  seal, openFile, checked, appsHere, sourcesHere, forgetCurrent, putInPlace, found, readFound, summary };
