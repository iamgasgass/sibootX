'use strict';
// Where siboot X keeps its files, its settings, and how secrets are written.
//
// Node.js Lab runs Node in its Documents/root folder (its Local tab, and the
// Files app's On My iPhone › Node.js Lab). Everything lives in
// Documents/root/.sibootx; what the user should see (exports) goes to
// Documents/root/sibootx.

const fs = require('fs');
const path = require('path');
const os = require('os');

let homeCache = null;

/** `$SIBOOTX_HOME`, else <Node.js Lab's root folder>/.sibootx, else ~/.sibootx. */
function home() {
  if (process.env.SIBOOTX_HOME) return process.env.SIBOOTX_HOME;
  if (homeCache) return homeCache;
  homeCache = path.join(rootFolder(), '.sibootx');
  return homeCache;
}

/** Node.js Lab's root folder (Documents/root), where the bootstrap runs from. */
function rootFolder() {
  if (process.env.SIBOOTX_ROOT) return process.env.SIBOOTX_ROOT;
  const main = require.main && require.main.filename ? path.dirname(require.main.filename) : '';
  // __dirname is the one-file build's own folder (Documents/root); Node.js Lab runs it in vm2, where require.main
  // may not be app.js.
  let cwd = '';
  try { cwd = process.cwd(); } catch (e) { /* none */ }
  for (const d of [main, __dirname, cwd]) {
    if (d && /\/Documents\/root(\/|$)/.test(d)) return d.slice(0, d.indexOf('/Documents/root') + 15);
  }
  return main || cwd || os.homedir();
}

function p(name) { return path.join(home(), name); }

/** A folder Node.js Lab's Local tab and the Files app show: what the user saves. */
function exports_() {
  const d = path.join(path.dirname(home()), 'sibootx');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

function removeTree(target) {
  try { fs.rmSync(target, { recursive: true, force: true }); } catch (e) { /* best effort */ }
}

/** Writes `data` whole or not at all (pairing records, sessions, keys):
 *  to a file beside it, then in its place, readable by this user only. */
function writePrivate(target, data) {
  fs.mkdirSync(path.dirname(target) || '.', { recursive: true });
  const tmp = target + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, Buffer.isBuffer(data) ? data : Buffer.from(String(data)));
    fs.fsyncSync(fd);
  } catch (e) {
    try { fs.closeSync(fd); } catch (e2) { /* closed */ }
    try { fs.unlinkSync(tmp); } catch (e2) { /* gone */ }
    throw e;
  }
  fs.closeSync(fd);
  fs.renameSync(tmp, target);
}

function readText(name, dflt = '') {
  try { return fs.readFileSync(p(name), 'utf8'); } catch (e) { return dflt; }
}

// What settings.json may hold, with the defaults (as the a-Shell build's).
const DEFAULTS = { theme: 'system', oled: false, increased_memory: true, remove_extensions: false,
  main_profile: true, anisette: '', anisette_before: '', anisette_servers: [], jit_scripts: {},
  // quick_refresh: a refresh renews profiles only where it can (AltStore's, SideStore's, BariStore 1.5.3's).
  quick_refresh: true,
  // direct_connection: this iPhone reached without a VPN first (device/direct.js).
  direct_connection: true,
  // pause_vpn: an install through the backup connection waits before the sign-in and before installing, for a VPN
  // Apple is only reached through; color, color2: the page's main and secondary color, six hex digits ('' = garnet).
  pause_vpn: false, color: '', color2: '',
  // store_sign_in: a SideStore or AltStore installed here opens signed in (courier.js); store_password: with the
  // password, for those that take only that. anisette_before: the server to go back to from this iPhone's own engine.
  // anisette_client: what that engine says it is (apple/clientconfig.js); keep_anisette_client: a reset of adi.pb leaves it.
  store_sign_in: true, store_password: false, anisette_client: {}, keep_anisette_client: true };

function typeOf(v) { return Array.isArray(v) ? 'array' : v === null ? 'null' : typeof v; }

function merge(into, patch) {
  if (patch && typeOf(patch) === 'object') {
    for (const k of Object.keys(patch)) {
      if (Object.prototype.hasOwnProperty.call(into, k) && typeOf(into[k]) === typeOf(patch[k])) into[k] = patch[k];
    }
  }
}

function settings() {
  const s = JSON.parse(JSON.stringify(DEFAULTS));
  try { merge(s, JSON.parse(fs.readFileSync(p('settings.json'), 'utf8'))); } catch (e) { /* defaults */ }
  if (!['system', 'light', 'dark'].includes(s.theme)) s.theme = 'system';
  for (const k of ['color', 'color2']) if (!/^[0-9A-Fa-f]{6}$/.test(s[k])) s[k] = '';
  return s;
}

function saveSettings(patch) {
  const s = settings();
  merge(s, patch);
  writePrivate(p('settings.json'), JSON.stringify(s));
  return s;
}

module.exports = { home, rootFolder, path: p, exports: exports_, removeTree, writePrivate, readText,
  DEFAULTS, settings, saveSettings };
