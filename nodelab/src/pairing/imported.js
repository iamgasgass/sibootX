'use strict';
// A pairing file made on a computer, imported from Files: what an iPhone that
// can't pair with itself (below iOS 27: Settings has no Pair with siboot X
// there) connects with, as iLoader X imports one (Engine.importPairingFile,
// PairingFileKind). It may hold either record, or both:
//
// * RemotePairing (public_key, private_key, identifier): idevice_pair's
//   "Remote pairing", iLoader, or an export from siboot X, siboot or iLoader
//   X. Reaches the iPhone's RemotePairing service through the loopback on iOS
//   17.4 and later; from iOS 26.4 on the only kind that does.
// * Lockdown (HostCertificate, HostPrivateKey, DeviceCertificate, with HostID
//   and SystemBUID): jitterbugpair, idevice_pair's "Lockdown",
//   pymobiledevice3, idevicepair; what StikDebug and SideStore users have.
//   Opens CoreDeviceProxy through lockdownd (device/lockdown.js), which hangs
//   up on the loopback from iOS 26.4 on.
//
// Kept as it came (imported.plist), with its name (imported-name), so apps
// are given the same file and Export saves it back. This iPhone's alone:
// another iPhone (Tools › Devices) takes a RemotePairing file as its own
// pairing.plist. Port of ashell/sibootx/pairing/imported.py (siboot 2.4.0).

const fs = require('fs');
const path = require('path');
const plist = require('../plist');
const state = require('../state');
const { hide } = require('../log');
const identity = require('./identity');

// A pairing file is a few KB; anything far bigger isn't one (maxPairingFileBytes).
const MOST = 1 << 20;
const LOCKDOWN_KEYS = ['HostCertificate', 'HostPrivateKey', 'DeviceCertificate'];
// What opening a lockdown session needs besides the certificates.
const SESSION_KEYS = ['HostID', 'SystemBUID'];
const NOT_A_PAIRING_FILE = "%s isn't a pairing file. Pick the file a computer made: a .mobiledevicepairing or .plist " +
  'holding this iPhone\'s pairing (jitterbugpair, idevice_pair, pymobiledevice3).';

/** What a file holds: a RemotePairing record, a lockdown record, the device's UDID ("" without one). */
class Kind {
  constructor(remote = false, lockdown = false, udid = '') { this.remote = remote; this.lockdown = lockdown; this.udid = udid; }
  get usable() { return this.remote || this.lockdown; }
  /** For the log and the page: "RemotePairing", "lockdown", or both. */
  records() { return [['RemotePairing', this.remote], ['lockdown', this.lockdown]].filter(x => x[1]).map(x => x[0]).join(' and '); }
}

const present = (d, k) => (Buffer.isBuffer(d[k]) || typeof d[k] === 'string') && d[k].length > 0;

/** The file's dictionary, or null when it isn't a plist dictionary. */
function parse(data) {
  if (!data || !data.length || data.length > MOST) return null;
  let d;
  try { d = plist.loads(Buffer.from(data)); } catch (e) { return null; }
  return plist.isDict(d) ? d : null;
}

/** What `data` holds, checked as idevice checks it: a RemotePairing key pair
 *  of 32-byte Ed25519 keys that agree and an identifier; a lockdown record
 *  with its certificates, key and session identifiers. */
function kindOf(data) {
  const d = parse(data);
  if (!d) return new Kind();
  const remote = identity.HostIdentity.fromDict(d) !== null && Buffer.isBuffer(d.public_key) &&
    typeof d.identifier === 'string' && d.identifier.length > 0;
  const lockdown = LOCKDOWN_KEYS.concat(SESSION_KEYS).every(k => present(d, k));
  const udid = ['UDID', 'peer_udid'].map(k => d[k]).find(v => typeof v === 'string' && v) || '';
  return new Kind(remote, lockdown, udid);
}

const filePath = () => state.path('imported.plist');
const namePath = () => state.path('imported-name');

/** The imported file's name, or null when this iPhone's pairing isn't one. */
function name() {
  if (!fs.existsSync(filePath())) return null;
  const kept = state.readText('imported-name').trim() || 'pairing file';
  hide(kept);
  return kept;
}

/** Keeps `data` as the pairing siboot X connects with to this iPhone; its
 *  Kind. Throws Error (the page's message) when it isn't a pairing file. */
function save(data, filename) {
  filename = path.basename(String(filename || '')).trim() || 'pairing file';
  hide(filename);
  const k = kindOf(data);
  if (!k.usable) throw new Error(NOT_A_PAIRING_FILE.replace('%s', filename));
  state.writePrivate(filePath(), Buffer.from(data));
  state.writePrivate(namePath(), filename);
  return k;
}

function clear() {
  for (const p of [filePath(), namePath()]) { try { fs.unlinkSync(p); } catch (e) { /* none */ } }
}

/** The imported file as a PairingRecord (identity.js): `host` from its
 *  RemotePairing keys (null without), `lockdown` its lockdown keys alone
 *  (null without), the UDID it carries as its peer's. null when there's
 *  none, or it no longer reads as a pairing file. */
function loadRecord() {
  let data;
  try { data = fs.readFileSync(filePath()); } catch (e) { return null; }
  const k = kindOf(data);
  if (!k.usable) return null;
  const d = parse(data);
  const host = k.remote ? identity.HostIdentity.fromDict(d) : null;
  let lockdown = null;
  if (k.lockdown) {
    lockdown = {};
    for (const key of Object.keys(d)) if (!identity.REMOTE_KEYS.includes(key)) lockdown[key] = d[key];
  }
  let peer = new identity.Peer(k.udid);
  const own = k.remote ? identity.PairingRecord.fromBytes(data) : null;
  // A pairing file siboot X (or siboot X for iSH) kept: what it knew of the iPhone it's for.
  if (own && own.peer.udid) peer = own.peer;
  return new identity.PairingRecord(host, peer, { lockdown, imported: name(), raw: data });
}

module.exports = { MOST, LOCKDOWN_KEYS, SESSION_KEYS, NOT_A_PAIRING_FILE, Kind, parse, kindOf, path: filePath,
  namePath, name, save, clear, loadRecord };
