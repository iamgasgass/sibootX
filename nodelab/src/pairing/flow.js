'use strict';
// One pairing run in Node.js Lab: announce siboot X as a pairable host and
// wait for Settings to connect. The code is made when the iPhone asks for it
// (after "Pair with siboot X" and the passcode) and shown in the page's
// Picture in Picture over Settings, which is also what keeps Node.js Lab
// running behind Settings. Up to five tries, each with a new code. Port of
// ashell/sibootx/pairing/flow.py.

const fs = require('fs');
const state = require('../state');
const { line: log } = require('../log');
const host = require('../host');
const announcer = require('./announcer');
const identity = require('./identity');
const imported = require('./imported');
const ways = require('./ways');

const DISPLAY_NAME = 'siboot X';
const APP_NAME = 'Node.js Lab';
const TRIES = 5;
const WAIT_FOR_DEVICE = 10 * 60;
// The first sends happen with Node.js Lab in front, where iOS asks for Local
// Network access; nothing sent by then means it was refused.
const LOCAL_NETWORK_WAIT = 20;
const CANCELLED = 'Pairing cancelled.';
const LOCAL_NETWORK = APP_NAME + ' may not use the local network: turn it on in Settings › Privacy & Security › Local Network.';

// iOS 27 is the first to list a pairable host (Pair with siboot X) in
// Settings; below it a pairing file made on a computer is imported
// (imported.js), for this iPhone. Another iPhone (Tools › Devices) pairs as
// ever, or takes a RemotePairing file.
const SELF_PAIRING_IOS = [27, 0];
// From iOS 26.4 on lockdownd hangs up on the loopback (device/lockdown.js).
const LOCKDOWN_CLOSED_IOS = [26, 4];
const REMOTE = 'RemotePairing', LOCKDOWN = 'lockdown';
const atLeast = (v, w) => v[0] > w[0] || (v[0] === w[0] && v[1] >= w[1]);

/** Whether `udid` (null: the selected iPhone) is this iPhone (""). */
function thisIphone(udid) {
  if (udid === null || udid === undefined) udid = require('../devices').current();
  return !udid;
}

/** The selected iPhone's pairing file (devices.path), or `udid`'s. */
function recordPath(udid = null) { return require('../devices').path('pairing.plist', udid); }

/** The pairing siboot X connects with to the selected iPhone (or `udid`'s):
 *  its own pairing.plist; for this iPhone, without one, a pairing file
 *  imported from Files (imported.js). null without either. */
function loadRecord(udid = null) {
  let own = null;
  try { own = identity.PairingRecord.fromBytes(fs.readFileSync(recordPath(udid))); } catch (e) { own = null; }
  if (own || !thisIphone(udid)) return own;
  return imported.loadRecord();
}

/** Whether Settings lists Pair with siboot X on this iPhone: iOS 27 and
 *  later. When iOS can't be told, yes, as before there was an import. */
function canSelfPair() {
  const v = host.iosVersion();
  return !v || atLeast(v, SELF_PAIRING_IOS);
}

/** Whether lockdownd still takes a connection through the loopback: below
 *  iOS 26.4 (lockdownWorksOverLoopback). No when iOS can't be told. */
function lockdownWorks() {
  const v = host.iosVersion();
  return !!v && !atLeast(v, LOCKDOWN_CLOSED_IOS);
}

/** The ways `record` opens a tunnel, the likeliest first: RemotePairing with
 *  its RemotePairing keys, lockdown with a lockdown record (an imported
 *  file, this iPhone's); with both, lockdown first below iOS 26.4, where
 *  lockdownd still takes the loopback (DeviceConnection.connect). */
function routes(record) {
  const out = record.host ? [REMOTE] : [];
  if (record.lockdown) out.splice(lockdownWorks() ? 0 : out.length, 0, LOCKDOWN);
  return out;
}

/** Makes a pairing file from Files the pairing siboot X connects with to this
 *  iPhone, in place of the one before (its own too); its imported.Kind.
 *  Throws Error when it isn't a pairing file. */
function importFile(data, name) {
  require('../device/direct').keepImported();
  const k = imported.save(data, name);
  try { fs.unlinkSync(recordPath('')); } catch (e) { /* none */ }
  return k;
}

/** No pairing left for this iPhone: siboot X's own, an imported file and
 *  Direct Connection's. */
function forget() {
  require('../device/direct').clear();
  for (const f of [recordPath(''), state.path('device-port'), state.path('direct-remote'), state.path('direct-remote-port')]) { try { fs.unlinkSync(f); } catch (e) { /* none */ } }
  imported.clear();
}

class Failed extends Error {}

function why(error) {
  if (String(error).includes('Wi-Fi')) return 'Pairing needs Wi-Fi: join Wi-Fi and try again.';
  return error;
}

/** Pairs; resolves to the PairingRecord, with `ip`: where the device
 * connected from. onEvent(kind, value): ['waiting', null], ['code', [code,
 * attempt]], ['wrong', triesLeft], ['paired', name], ['suspended', seconds].
 * `cancelled` (util.Event): the page's Cancel. options.target: another
 * iPhone's address, announced to as well; options.other: pairing another
 * iPhone (every address of the subnet too: ways.OTHER); options.where(record, ip): the
 * file the record is kept in (the selected iPhone's by default). */
async function run(onEvent, cancelled = null, options = {}) {
  let wrong = 0;
  let done;
  const finished = new Promise(r => { done = r; });
  let ann = null;
  const onState = (st, text) => {
    if (st === 'announcing') onEvent('waiting', null);
    else if (st === 'code') onEvent('code', [text, ann.tries]);
    else if (st === 'wrong') {
      wrong += 1;
      onEvent('wrong', TRIES - wrong);
      if (wrong >= TRIES) done();
    } else if (['paired', 'failed', 'stopped'].includes(st)) done();
  };
  ann = new announcer.Announcer(options.dir || state.home(), { name: DISPLAY_NAME, wayIds: options.ways || ways.DEFAULT,
    netInfo: options.netInfo || null, onState, onLog: l => log('pair: ' + l),
    onSuspend: s => onEvent('suspended', Math.floor(s)), target: options.target || null, other: Boolean(options.other) });
  if (!(await ann.start())) throw new Failed(why(ann.error));
  const started = Date.now();
  try {
    for (;;) {
      const ended = await Promise.race([finished.then(() => true), new Promise(r => setTimeout(() => r(false), 1000))]);
      if (ended) break;
      if (cancelled && cancelled.isSet()) throw new Failed(CANCELLED);
      const waited = (Date.now() - started) / 1000;
      if (waited > LOCAL_NETWORK_WAIT && ann.state === 'announcing' && !ann.sentOnce) {
        log('pair: nothing could be sent (' + ann.ways.map(w => w.lastError).filter(Boolean).join('; ') + '): no Local Network access');
        throw new Failed(LOCAL_NETWORK);
      }
      if (waited > WAIT_FOR_DEVICE && ann.state === 'announcing') throw new Failed('Settings did not connect within 10 minutes');
    }
    if (ann.state === 'paired' && ann.record) {
      const record = ann.record;
      record.ip = ann.peerIp;
      const kept = options.where ? options.where(record, record.ip) : recordPath();
      state.writePrivate(kept, record.toXml());
      if (require('path').resolve(kept) === require('path').resolve(recordPath(''))) {
        // This iPhone paired with itself: that replaces a file imported before
        // (its lockdown record stays, for Direct Connection).
        require('../device/direct').keepImported();
        imported.clear();
      }
      onEvent('paired', record.peer.name);
      return record;
    }
    if (wrong >= TRIES) throw new Failed("Pairing failed: the code didn't match five times. It's the code siboot X shows, not this iPhone's passcode.");
    throw new Failed(ann.error ? why(ann.error) : 'pairing stopped');
  } finally {
    await ann.stop();
  }
}

module.exports = { DISPLAY_NAME, TRIES, WAIT_FOR_DEVICE, LOCAL_NETWORK_WAIT, CANCELLED, LOCAL_NETWORK, SELF_PAIRING_IOS,
  LOCKDOWN_CLOSED_IOS, REMOTE, LOCKDOWN, recordPath, loadRecord, canSelfPair, lockdownWorks, routes, importFile, forget,
  Failed, run };
