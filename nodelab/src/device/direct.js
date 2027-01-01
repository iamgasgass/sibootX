'use strict';
// Direct Connection: this iPhone's own lockdownd, reached at the iPhone's own
// address on Wi-Fi or Personal Hotspot, without a loopback VPN (iLoader X's
// rust-core/src/direct.rs and DirectLink.swift). Port of
// ashell/sibootx/device/direct.py.
//
// * From iOS 26.4 on lockdownd hangs up on what comes through a loopback VPN
//   (lockdown.js), and iOS refuses an app's plain connection to its own
//   address (EPERM). An IPv6 socket connected to the IPv4 address written in
//   IPv6 (::ffff:192.168.1.5) is let through, and lockdownd takes it as a host
//   on the network. Every port lockdownd starts (the heartbeat,
//   CoreDeviceProxy) is dialled the same (`dial`).
// * iLoader X and siboot X for a-Shell bind that socket to the loopback
//   interface too (IPV6_BOUND_IF), which is how iLoader X's tunnels opened on
//   an iPhone15,2 on iOS 27.0.1. Node has no setsockopt, so here it isn't
//   bound: iOS let such a socket reach another of its own ports on the same
//   iPhone; lockdownd's hasn't been seen yet.
// * It takes a pairing file with a lockdown record, which a computer makes:
//   iOS lets no app make one (PairingProhibitedOverThisConnection). The
//   record is kept apart (`keep`), so a pairing with Settings or a remote
//   pairing file imported later doesn't lose it.
// * The pairing siboot X makes with Settings, a RemotePairing one, has a way
//   of its own (direct_remote.js). iOS has been seen to hang up on it at this
//   iPhone's own address, so it's used only once a check has opened it.
// * It goes first, for this iPhone only. Where it isn't there (no address,
//   nothing answers) or doesn't open, everything goes through Loopback as
//   before; one that answered without opening is left out for a while
//   (`holdOff`), so that no action stops at it again.

const fs = require('fs');
const path = require('path');
const net = require('net');
const state = require('../state');
const sock = require('../sock');
const { hide, line: log } = require('../log');
const { TimeoutError } = require('../util');
const identity = require('../pairing/identity');
const imported = require('../pairing/imported');
const netinfo = require('../pairing/netinfo');
const lockdown = require('./lockdown');

// How long an address has to connect, and lockdownd to answer (ms): nothing
// leaves the iPhone, so it takes milliseconds.
const LOOK_WAIT = 1500;
// How long a tunnel that didn't open keeps Direct Connection out, at the same addresses (ms).
const HOLD = 5 * 60 * 1000;

const NO_ADDRESS = 'This iPhone has no Wi-Fi or Personal Hotspot address. Join Wi-Fi, or, on mobile data, turn on Personal ' +
  'Hotspot with Wi-Fi left on.';
const noAnswer = why => `This iPhone doesn't answer at its own address (${why}).`;
const unknownFile = name => `This iPhone doesn't know the Lockdown file ${name}: it's for another iPhone, or this one was ` +
  "erased or its computers' trust reset since. Make a new one on a computer and import it.";
const LOCKED = 'This iPhone is locked. Unlock it, then try again.';
const works = (name, host) => `Direct Connection works with the Lockdown file ${name}: siboot X reached this iPhone without a VPN, at ${host}.`;
const notLockdown = name => `${name} is a remote pairing file, and siboot X has one already, which Check Direct Connection tries. ` +
  'To use this one in its place, tap Import pairing file. Here goes a Lockdown one: on a computer, open idevice_pair, choose ' +
  '“Lockdown”, click “Create”, then “Save to file…”.';
const THIS_IPHONE = 'Direct Connection is for this iPhone: another one is reached over Wi-Fi.';
const NEEDS_FILE = 'This iPhone answers without a VPN. Now it needs a Lockdown pairing file: on a computer, open ' +
  'idevice_pair, choose “Lockdown”, click “Create”, then “Save to file…”, and import that file here.';

// --- the socket -----------------------------------------------------------------------

/** The Lockdown file's name, which stays out of the log. */
function keptName() {
  const name = state.readText('direct-name').trim() || 'pairing file';
  hide(name);
  return name;
}

/** `host` as an IPv6 socket takes it: 192.168.1.5 is ::ffff:192.168.1.5. */
const mapped = host => (net.isIPv4(host) ? '::ffff:' + host : host);

/** A connection to one of this iPhone's own addresses, in sock.connect's place. */
function dial(host, port, ms) { return sock.connect(mapped(host), port, ms, { family: 6 }); }

// --- addresses ------------------------------------------------------------------------

const NOT_OURS = /^(lo|utun|ipsec|ppp|tun|pdp_ip|awdl|llw)/;

/** The IPv4 addresses lockdownd may answer at among `ifaces`
 *  (netinfo.interfaces'), Wi-Fi's first, then Personal Hotspot's (bridge100).
 *  Not mobile data's, a VPN's, AirDrop's, nor a link-local one. */
function hostsAmong(ifaces) {
  const wifi = [], rest = [];
  for (const i of ifaces) {
    if (NOT_OURS.test(i.name)) continue;
    for (const e of i.inet) if (!/^(127\.|0\.|169\.254\.)/.test(e.addr)) (i.name.startsWith('en') ? wifi : rest).push(e.addr);
  }
  return [...new Set(wifi.concat(rest))];
}

/** SIBOOTX_DIRECT=host:port points at a mock lockdownd in tests. */
function mock() {
  const v = process.env.SIBOOTX_DIRECT || '';
  const at = v.lastIndexOf(':');
  return at > 0 && /^\d+$/.test(v.slice(at + 1)) ? [v.slice(0, at), parseInt(v.slice(at + 1), 10)] : null;
}
const mocked = () => mock() !== null;
function hosts() {
  const m = mock();
  return m ? [m[0]] : hostsAmong(netinfo.interfaces());
}
function port() {
  const m = mock();
  return m ? m[1] : lockdown.PORT;
}

/** null when lockdownd answers at `host`, else why not. It says who it is to
 *  anyone (QueryType): whether it then takes the pairing file, only a tunnel
 *  tells. */
async function look(host) {
  let conn = null;
  try {
    conn = new lockdown.Conn(await module.exports.dial(host, port(), LOOK_WAIT));
    const kind = await conn.request({ Label: lockdown.LABEL, Request: 'QueryType' }, LOOK_WAIT);
    return kind.Type === 'com.apple.mobile.lockdown' ? null : `it isn't lockdownd (${JSON.stringify(kind.Type)})`;
  } catch (e) {
    if (e instanceof TimeoutError || e.code === 'ETIMEDOUT') return 'no answer';
    if (e.code === 'EOF') return 'it hung up';
    if (e instanceof sock.ConnError || e instanceof lockdown.LockdownError) return e.message;
    throw e;
  } finally {
    if (conn) conn.close();
  }
}

// --- the lockdown record ----------------------------------------------------------------

const filePath = () => state.path('direct.plist');
const remove = name => { try { fs.unlinkSync(state.path(name)); } catch (e) { /* none */ } };

/** Keeps `data`'s lockdown record for Direct Connection; false when it has
 *  none. Throws lockdown.LockdownError for one that can't be used. */
function keep(data, name) {
  const k = imported.kindOf(data);
  if (!k.lockdown) return false;
  lockdown.context(imported.parse(data));
  state.writePrivate(filePath(), Buffer.from(data));
  hide(name);
  state.writePrivate(state.path('direct-name'), path.basename(String(name || '')).trim() || 'pairing file');
  remove('direct-refused');       // picked by the user: tried again, whatever was said before
  goAhead();
  return true;
}

/** Before the imported pairing file is replaced: its lockdown record stays
 *  Direct Connection's, unless it has one of its own (an import from before
 *  there was a Direct Connection). */
function keepImported() {
  if (fs.existsSync(filePath())) return;
  const r = imported.loadRecord();
  if (!r || !r.lockdown || isRefused(r)) return;
  try { keep(r.raw, r.imported); } catch (e) { log(`direct: the lockdown record isn't kept (${e.message})`); }
}

function clear() {
  for (const name of ['direct.plist', 'direct-name', 'direct-refused']) remove(name);
  goAhead();
}

/** Whether this iPhone said it doesn't know `record` (InvalidHostID). */
function isRefused(record) {
  const refused = state.readText('direct-refused').trim();
  return Boolean(refused && record.lockdown) && record.lockdown.HostID === refused;
}

/** This iPhone doesn't know `record`, and never will: not tried again. */
function refuse(record) {
  const id = (record.lockdown || {}).HostID;
  if (typeof id === 'string' && id) state.writePrivate(state.path('direct-refused'), id);
}

/** The PairingRecord Direct Connection opens with: the one kept for it, else
 *  the imported pairing file's. null without one, or once refused. */
function record() {
  let data = null;
  try { data = fs.readFileSync(filePath()); } catch (e) { data = null; }
  const k = data ? imported.kindOf(data) : null;
  if (k && k.lockdown) {
    const d = imported.parse(data), keys = {};
    for (const key of Object.keys(d)) if (!identity.REMOTE_KEYS.includes(key)) keys[key] = d[key];
    const kept = new identity.PairingRecord(null, new identity.Peer(k.udid),
      { lockdown: keys, imported: keptName(), raw: data });
    if (!isRefused(kept)) return kept;
  }
  const r = imported.loadRecord();
  return r && r.lockdown && !isRefused(r) ? r : null;
}

/** Tools › Pairing › Direct Connection. On by default: without a lockdown record it changes nothing. */
const enabled = () => state.settings().direct_connection;

// --- a tunnel that didn't open ------------------------------------------------------------

let last = null;        // {at, when, why}

function holdOff(at, why) { last = { at: at.slice(), when: Date.now(), why }; }
function goAhead() { last = null; }

/** Why Direct Connection is left out now, or "": it answered at these
 *  addresses less than HOLD ago, and didn't open. A check that opens it, a new
 *  file or another network ends it. */
function held(now = Date.now()) {
  if (last === null || now - last.when >= HOLD || now < last.when) return '';
  return last.at.join() === module.exports.hosts().join() ? last.why : '';
}

/** The iPhone is locked, which says nothing of the file. */
const isLocked = text => /passwordprotected|devicelocked/i.test(text);
/** Why it didn't open, for the user. */
const advice = text => (isLocked(text) ? LOCKED : `This iPhone answered at its own address, but the connection didn't open (${text}).`);

module.exports = { HOLD, NO_ADDRESS, LOCKED, NEEDS_FILE, THIS_IPHONE, notLockdown, noAnswer, unknownFile, works, mapped, dial, hostsAmong, mocked, hosts,
  port, look, keep, keepImported, clear, isRefused, refuse, record, enabled, holdOff, goAhead, held, isLocked, advice };
