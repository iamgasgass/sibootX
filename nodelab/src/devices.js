'use strict';
// The iPhones siboot X works on (siboot 2.10.0): this iPhone, through the
// loopback as always, and other iPhones on the same Wi-Fi, each reached at its
// own address the way a Mac reaches a paired iPhone over Wi-Fi. The a-Shell
// build's devices.py.
//
// One of them is selected at a time (`current`, kept in `device-target`): the
// tunnel, the Install tab, My Apps and Tools all work on it. What belongs to an
// iPhone is kept apart for each one (`path`): its pairing file, the port its
// pairing service answered on, the apps siboot X installed on it and its
// LiveContainer's apps. This iPhone's stay where they always were; another
// iPhone's are in devices/<UDID>/. What isn't an iPhone's (the Apple ID, the
// team, the certificate, the downloads, the sources) is shared.
//
// The list (devices.json) has, for each other iPhone, what pairing and the
// tunnel told: its name, model, iOS, UDID, the RemotePairing identifier and
// altIRK pairing gave (the altIRK is how it's recognized on the network: its
// `_remotepairing._tcp` service publishes an opaque identifier with an authTag
// only that key makes; isAdvertOf) and the last address it answered at, with
// when and how that address was learned (pairing, the network, or typed).

const fs = require('fs');
const path = require('path');
const state = require('./state');
const plist = require('./plist');
const { authTagMatches } = require('./pairing/siphash');

const TARGET = 'device-target';
const REGISTRY = 'devices.json';
const DIR = 'devices';
// An iPhone's own files: each other iPhone has its own in devices/<UDID>/.
const PER_DEVICE = ['pairing.plist', 'device-port', 'installed.json', 'lc-apps.json'];
const HOW = ['pairing', 'network', 'typed'];

const UDID = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const FIELDS = ['name', 'model', 'ios', 'identifier', 'alt_irk', 'ip', 'ip_at', 'how', 'seen', 'paired_at'];
const HEX32 = /^[0-9a-f]{32}$/;
const TIMES = ['ip_at', 'seen', 'paired_at'];

function validUdid(udid) { return typeof udid === 'string' && UDID.test(udid); }

/** A LAN IPv4 address another iPhone can have: four decimal numbers, none past
 *  255, without leading zeros; not 0.x, the loopback (127.x), multicast or the
 *  reserved range (224 and up). */
function validIpv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = [];
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p) || (p.length > 1 && p[0] === '0')) return false;
    nums.push(parseInt(p, 10));
  }
  return nums.every(n => n <= 255) && nums[0] !== 0 && nums[0] !== 127 && nums[0] < 224;
}

function folder(udid) { return path.join(state.home(), DIR, udid); }

function readRegistry() {
  let raw;
  try { raw = JSON.parse(fs.readFileSync(state.path(REGISTRY), 'utf8')); } catch (e) { return []; }
  const out = [];
  for (const d of Array.isArray(raw) ? raw : []) {
    if (!d || typeof d !== 'object' || Array.isArray(d) || !validUdid(d.udid) || out.some(x => x.udid === d.udid)) continue;
    const e = { udid: d.udid };
    for (const k of FIELDS) {
      const v = d[k];
      if (TIMES.includes(k)) e[k] = Number.isInteger(v) && v >= 0 ? v : 0;
      else e[k] = typeof v === 'string' ? v : '';
    }
    if (e.ip && !validIpv4(e.ip)) e.ip = '';
    if (!HOW.includes(e.how)) e.how = '';
    if (!HEX32.test(e.alt_irk)) e.alt_irk = '';
    out.push(e);
  }
  return out;
}

// The a-Shell build's json.dumps(entries, indent=2): the same file from either.
function writeRegistry(entries) {
  state.writePrivate(state.path(REGISTRY), JSON.stringify(entries, null, 2));
}

/** The other iPhones, in the order they were paired. */
function listed() { return readRegistry(); }

function find(udid) { return readRegistry().find(d => d.udid === udid) || null; }

/** The altIRK another iPhone sent as it paired (16 bytes), an empty Buffer
 *  when it's not known: the list's, else its pairing file's (`peer_alt_irk`,
 *  kept there by every pairing siboot X made). */
function altIrk(d) {
  if (d.alt_irk) return Buffer.from(d.alt_irk, 'hex');
  try {
    const irk = plist.loads(fs.readFileSync(path.join(folder(d.udid), 'pairing.plist'))).peer_alt_irk;
    return Buffer.isBuffer(irk) && irk.length === 16 ? irk : Buffer.alloc(0);
  } catch (e) { return Buffer.alloc(0); }
}

/** Whether `svc` (session.browse's) is another iPhone `d`'s RemotePairing
 *  service. Its identifier is opaque, so its authTag decides: the one only
 *  `d`'s altIRK makes for it. Without an altIRK (an imported file), an
 *  identifier the same as the one pairing gave. */
function isAdvertOf(d, svc) {
  const irk = altIrk(d);
  if (irk.length) return authTagMatches(irk, svc.identifier || '', svc.authTag || '');
  return !!svc.identifier && svc.identifier === d.identifier;
}

/** The iPhone in `known` whose service `svc` is (isAdvertOf), else the one
 *  without an altIRK last at `svc`'s address (paired before siboot X kept
 *  it), else null. */
function which(svc, known) {
  return known.find(x => isAdvertOf(x, svc)) ||
    known.find(x => !altIrk(x).length && x.ip && x.ip === svc.ip) || null;
}

function hasPairing(udid) {
  if (!validUdid(udid)) return false;
  try { return fs.statSync(path.join(folder(udid), 'pairing.plist')).isFile(); } catch (e) { return false; }
}

/** The selected iPhone's UDID, or '' for this one. One no longer in the list
 *  (forgotten) leaves this iPhone selected. One whose pairing file is gone
 *  (the iPhone refused it, an install dropped it) stays selected, so what
 *  comes next pairs it again rather than working on this iPhone. */
function current() {
  const udid = state.readText(TARGET).trim();
  if (!udid || !validUdid(udid) || !find(udid)) return '';
  return udid;
}

/** Selects another iPhone by its UDID, or this one with ''. */
function select(udid) {
  if (!udid) {
    try { fs.unlinkSync(state.path(TARGET)); } catch (e) { /* none */ }
    return '';
  }
  if (!validUdid(udid) || !find(udid) || !hasPairing(udid)) throw new RangeError('siboot X has no pairing for that iPhone.');
  state.writePrivate(state.path(TARGET), udid);
  return udid;
}

/** Where the selected iPhone's (or `udid`'s; '' is this one) file `name` is:
 *  this iPhone's stay in siboot X's folder. */
function devicePath(name, udid = null) {
  if (udid === null || udid === undefined) udid = current();
  return udid ? path.join(folder(udid), name) : state.path(name);
}

/** Notes what's known of another iPhone (pairing, the tunnel, the network);
 *  it's added to the list the first time. */
function remember(udid, fields = {}) {
  if (!validUdid(udid)) throw new RangeError('not a UDID: ' + JSON.stringify(udid));
  const entries = readRegistry();
  let e = entries.find(d => d.udid === udid);
  if (!e) {
    e = { udid };
    for (const k of FIELDS) e[k] = TIMES.includes(k) ? 0 : '';
    entries.push(e);
  }
  for (const [k, v] of Object.entries(fields)) {
    if (!FIELDS.includes(k)) throw new RangeError('not a field: ' + k);
    if (k === 'ip' && v && !validIpv4(v)) throw new RangeError('not a LAN IPv4 address: ' + JSON.stringify(v));
    if (k === 'alt_irk' && v && !HEX32.test(v)) throw new RangeError('not an altIRK: ' + JSON.stringify(v));
    e[k] = v;
  }
  writeRegistry(entries);
  return Object.assign({}, e);
}

/** Another iPhone's address, as `how` learned it; its saved port goes with an
 *  address that changed (iOS may give its pairing service another). */
function noteIp(udid, ip, how) {
  const e = find(udid);
  if (!e) return;
  if (e.ip !== ip) { try { fs.unlinkSync(devicePath('device-port', udid)); } catch (err) { /* none */ } }
  remember(udid, { ip, ip_at: Math.floor(Date.now() / 1000), how });
}

/** Another iPhone gone from the list, with its files; this iPhone is selected
 *  again when it was the selected one. */
function forget(udid) {
  const entries = readRegistry();
  if (!entries.some(d => d.udid === udid)) return false;
  if (state.readText(TARGET).trim() === udid) select('');
  writeRegistry(entries.filter(d => d.udid !== udid));
  if (validUdid(udid)) state.removeTree(folder(udid));
  return true;
}

module.exports = { TARGET, REGISTRY, DIR, PER_DEVICE, HOW, validUdid, validIpv4, folder, listed, find, hasPairing,
  altIrk, isAdvertOf, which, authTagMatches, current, select, path: devicePath, remember, noteIp, forget };
