'use strict';
// Anisette v3: device-identity headers minted by a remote server that runs
// Apple's ADI. The server never sees the Apple ID or password: it gets a
// random keychain identifier and relays Apple's provisioning blobs. Port of
// ashell/sibootx/apple/anisette.py (whose header says why only macOS- and
// Windows-library servers are used, and why a current Mac is claimed first).

const fs = require('fs');
const crypto = require('crypto');
const http = require('../http');
const plist = require('../plist');
const macadi = require('../macadi');
const { SOURCES } = require('../macadi/source');
const state = require('../state');
const clientconfig = require('./clientconfig');
const { line: log } = require('../log');
const { sleep } = require('../util');

// The servers Settings › Anisette server lists: iLoader X's own list
// (AnisetteServers.swift, `bundledDefaults` + `extras`), names and order as it
// has them (anisette.py's LIST).
const LIST = [
  ['SideStore', 'https://ani.sidestore.io'],
  ['SideStore (.app)', 'https://ani.sidestore.app'],
  ['SideStore (.zip)', 'https://ani.sidestore.zip'],
  ['SideStore (.xyz)', 'https://ani.846969.xyz'],
  ['SideStore (New)', 'https://new.ani.sidestore.io'],
  ['SideStore (Windows ADI)', 'https://win.ani.sidestore.io'],
  ['jkcoxson', 'https://mac-ani.jkcoxson.com'],
  ['jkcoxson (Mac ADI)', 'https://ani.jkcoxson.com'],
  ['nythepegasus', 'https://ani.npeg.us'],
  ['Macley', 'http://5.249.163.88:6969'],
  ['WE. Studio', 'https://anisette.wedotstud.io'],
  ['SteX', 'https://ani.xu30.top'],
  ['owoellen', 'https://ani.owoellen.rocks'],
  ['iDH Server', 'https://ani.idevicehacked.com'],
  ['neoarz', 'https://ani.neoarz.com'],
  ['pythonplayer123', 'https://ani3server.fly.dev'],
  ["Jayden's Server", 'https://ani.jaydenha.uk'],
  ["crystall1nedev's server", 'https://anisette.crystall1ne.dev'],
  ["ethxn's omnisette server :3", 'https://omni.ethxn.xyz'],
  ['iLoader (Mac ADI)', 'https://ani.iloader.app'],
  ['iLoader 2 (Mac ADI)', 'https://ani2.iloader.app'],
  ['StikStore (Mac ADI)', 'https://ani3.stikstore.app'],
  ['StikStore 2 (Mac ADI)', 'https://ani2.stikstore.app'],
  ['lillq', 'https://anisette.lillq.me'],
];
const NAMES = new Map(LIST.map(([name, url]) => [url, name]));

// Apple's ADI library each server runs, as iLoader X tells them (anisette.py). jkcoxson's servers run a
// newer macOS one since December 2026, whose identities the others don't take.
const POOL = 'pool', MAC = 'mac', NEWER_MAC = 'newermac', WINDOWS = 'windows', ANDROID = 'android';
// What stands for the engine on this iPhone (OnDevice, below) where a server's address goes: an identity of its own,
// used only when chosen, never by Auto.
const ON_DEVICE = 'adi://macos', DEVICE = 'device';
const POOL_HOSTS = ['anisette.lillq.me'];
const SHARED = [MAC, NEWER_MAC, WINDOWS];      // libraries several servers run with one identity
const MAC_ORDER = ['ani.iloader.app', 'new.ani.sidestore.io', 'ani3.stikstore.app', 'ani2.stikstore.app', 'ani2.iloader.app'];
const NEWER_MAC_ORDER = ['mac-ani.jkcoxson.com', 'ani.jkcoxson.com'];
const WINDOWS_HOSTS = ['win.ani.sidestore.io'];

const hostOf = url => String(url).split('://').pop().split('/')[0].split(':')[0].toLowerCase();

/** The library `url` runs: a known host's, else what iLoader X's list calls it, else Android's. */
function library(url) {
  if (url === ON_DEVICE) return DEVICE;
  const h = hostOf(url);
  if (POOL_HOSTS.includes(h)) return POOL;
  if (MAC_ORDER.includes(h)) return MAC;
  if (NEWER_MAC_ORDER.includes(h)) return NEWER_MAC;
  if (WINDOWS_HOSTS.includes(h)) return WINDOWS;
  const name = (NAMES.get(String(url).replace(/\/+$/, '')) || '').toLowerCase();
  return name.includes('mac adi') ? MAC : name.includes('windows') ? WINDOWS : ANDROID;
}

function byLibrary(kind) {
  const found = LIST.map(([, u]) => u).filter(u => library(u) === kind);
  const order = kind === MAC ? MAC_ORDER : kind === NEWER_MAC ? NEWER_MAC_ORDER : null;
  if (order) {
    const at = u => { const i = order.indexOf(hostOf(u)); return i < 0 ? order.length : i; };
    found.sort((a, b) => at(a) - at(b));
  }
  return found;
}

// The servers Auto tries, in iLoader X Auto's order: the macOS-library servers, iLoader's first, then
// jkcoxson's, lillq's pool (offline since December 2026) and the Windows-library one. The Android-library ones are listed, never tried (Apple refuses their token: -80046).
const SERVERS = byLibrary(MAC).concat(byLibrary(NEWER_MAC), byLibrary(POOL), byLibrary(WINDOWS));

// A server that failed by itself is tried after the others of its library for this long (iLoader X's RecentFailures).
const FAILED_FOR = 12 * 60 * 60;

function failures(now) {
  let kept;
  try { kept = JSON.parse(state.readText('anisette-failing') || '{}'); } catch (e) { return new Map(); }
  if (!kept || typeof kept !== 'object' || Array.isArray(kept)) return new Map();
  return new Map(Object.entries(kept).filter(([, t]) => typeof t === 'number' && now - t >= 0 && now - t < FAILED_FOR));
}

/** The servers that failed by themselves lately. */
function failing(now = Date.now() / 1000) { return new Set(failures(now).keys()); }

/** Remembers that `server` failed by itself, or forgets it once it signed in. */
function noteAnswer(server, answered) {
  const now = Math.floor(Date.now() / 1000), kept = failures(Date.now() / 1000);
  if (answered === !kept.has(server)) return;
  if (answered) kept.delete(server); else kept.set(server, now);
  try { state.writePrivate(state.path('anisette-failing'), JSON.stringify(Object.fromEntries(kept))); } catch (e) { /* tried again */ }
}

/** Auto's order (anisette.py's candidates): `first` with the rest of its library, then the others; in each library the
 *  servers in `down` (`failing`) go last. lillq's identities work nowhere else, so once its pool has failed it waits
 *  for its own place. */
function candidates(first, down = new Set()) {
  const out = [];
  const add = group => {
    const left = group.filter(u => !out.includes(u));
    for (const u of [...left.filter(x => !down.has(x)), ...left.filter(x => down.has(x))]) if (!out.includes(u)) out.push(u);
  };
  if (first && first !== ON_DEVICE) {
    const kind = library(first);
    if (SHARED.includes(kind)) add([first, ...byLibrary(kind)]);
    else if (kind !== POOL || !down.has(first)) add([first]);
  }
  for (const kind of [MAC, NEWER_MAC, POOL, WINDOWS]) add(byLibrary(kind));
  return out;
}

/** `server` and the servers of Auto's order that share its identity (iLoader X's sameLibrary). */
function sameLibrary(server) {
  const kind = library(server);
  return [server].concat(SHARED.includes(kind) ? SERVERS.filter(u => u !== server && library(u) === kind) : []);
}

/** The other servers asked for `server`'s identity when it doesn't answer: those of its library, none when the user
 *  chose one server. */
const siblings = server => (chosen() ? [] : sameLibrary(server).slice(1));

const AKD_USER_AGENT = 'akd/1.0 CFNetwork/808.1.4';
const CURRENT_MAC_CLIENT_INFO = '<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>';
const CURRENT_MAC_USER_AGENT = 'AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)';
const STOCK_CLIENTS = ['<MacBookPro13,2> <macOS;13.1;22C65>', '<MacBookPro15,1> <Mac OS X;10.15.2;19C57>'];

const isUrl = u => u.startsWith('https://') || u.startsWith('http://');
const trimUrl = u => String(u).trim().replace(/\/+$/, '');

/** A choice kept in anisette-choice (2.0.1 and earlier) moves into the settings. */
function migrate() {
  const old = trimUrl(state.readText('anisette-choice'));
  if (!old) return;
  try { fs.unlinkSync(state.path('anisette-choice')); } catch (e) { /* gone */ }
  if (isUrl(old)) {
    const listed = (state.settings().anisette_servers || []).filter(u => typeof u === 'string');
    if (!NAMES.has(old) && !listed.includes(old)) listed.push(old);
    state.saveSettings({ anisette: old, anisette_servers: listed });
  }
}

/** The server chosen under Settings › Anisette server, if any. */
function chosen() {
  migrate();
  const url = trimUrl(state.settings().anisette || '');
  return isUrl(url) || url === ON_DEVICE ? url : null;
}

/** Whether anisette is made on this iPhone rather than by a server. */
const onDevice = () => chosen() === ON_DEVICE;

/** The servers the user added (with one chosen before that list existed). */
function added() {
  migrate();
  const out = (state.settings().anisette_servers || []).filter(u => typeof u === 'string');
  const c = chosen();
  if (c && c !== ON_DEVICE && !NAMES.has(c) && !out.includes(c)) out.push(c);
  return out;
}

/** Picks `url` (one of siboot X's servers or the user's, or ON_DEVICE), or Auto for "". */
function choose(url) {
  url = trimUrl(url);
  if (url && url !== ON_DEVICE && !isUrl(url)) throw new Error("An anisette server's address starts with https://");
  state.saveSettings({ anisette: url });
}

function androidAdi(info) {
  const c = info.client_info.trim();
  return STOCK_CLIENTS.some(s => c.startsWith(s)) || c.includes('<Android;');
}

/** The macOS version a client info names, as [major, minor], or null. */
function macVersion(client) {
  for (const marker of ['<macOS;', '<Mac OS X;']) {
    const at = client.indexOf(marker);
    if (at < 0) continue;
    const text = client.slice(at + marker.length).replace(/>/g, ';').split(';')[0].trim().split('.');
    if (!/^\s*[+-]?\d+\s*$/.test(text[0])) return null;
    return [parseInt(text[0], 10), text.length > 1 && /^\d+$/.test(text[1]) ? parseInt(text[1], 10) : 0];
  }
  return null;
}

const CURRENT_MAC = 'current-mac', ADVERTISED = 'advertised';
const CLAIMS = [CURRENT_MAC, ADVERTISED];

function claimInfo(claim, adv) {
  if (claim === ADVERTISED) {
    const ua = adv.user_agent.trim();
    // jkcoxson's servers name a Mac in the spelling Apple answers with HTTP 503 (anisette.py).
    return { client_info: adv.client_info.trim().replace('<macOS;', '<Mac OS X;'), user_agent: ua || AKD_USER_AGENT };
  }
  return { client_info: CURRENT_MAC_CLIENT_INFO, user_agent: CURRENT_MAC_USER_AGENT };
}

/** What `server` advertises (/v3/client_info); Android-library servers are refused. */
async function advertised(client, server) {
  if (server === ON_DEVICE) return onDeviceInfo(clientconfig.current());
  let info;
  try {
    const r = await client.get(server + '/v3/client_info', { timeout: 30000 });
    if (!r.ok) { await r.read().catch(() => {}); throw new http.HttpError('HTTP ' + r.status); }
    info = await r.json();
  } catch (e) {
    if (e instanceof http.HttpError) throw new Error(server + ': ' + e.message);
    throw e;
  }
  if (!info || typeof info !== 'object' || typeof info.client_info !== 'string') throw new Error(server + ': bad client_info');
  info = { client_info: info.client_info, user_agent: String(info.user_agent || '') };
  if (androidAdi(info) || !info.client_info.trim()) {
    throw new Error(server + " runs Apple's Android ADI library, which Apple refuses (-80046)");
  }
  return info;
}

/** What `server` advertises, for a sign-in saved before its route kept it; when it doesn't answer, what another server
 *  of its library does, if `claim` with it gives the identity `server` made here. */
async function advertisedFor(client, server, claim) {
  let first = null;
  for (const other of [server, ...siblings(server)]) {
    let adv;
    try { adv = await advertised(client, other); } catch (e) {
      log('anisette: ' + e.message);
      first = first || e;
      continue;
    }
    if (other === server) return adv;
    const a = Anisette.forClaim(server, adv, claim);
    if (a !== null && a.adiPb !== null) return adv;
  }
  throw first;
}

const ON_DEVICE_STATE = 'anisette-on-this-device';

/** What this iPhone's own engine signs in as: siboot X's Mac, or the client configuration's. */
function onDeviceInfo(config) {
  const info = claimInfo(CURRENT_MAC, null);
  const own = { client_info: config.clientInfo, user_agent: config.userAgent, xcode: config.customXcodeVersion,
    locale: config.customLocale, identity: clientconfig.identity(config) };
  for (const [k, v] of Object.entries(own)) if (v) info[k] = v;
  return info;
}

/** The headers sent only when the client configuration sets them. A time zone goes with the time it's said in. */
function configuredHeaders(config, now = Date.now()) {
  const out = [['customLocalUserID', 'X-Apple-I-MD-LU'], ['customSerialNumber', 'X-Apple-I-SRL-NO'], ['customRoutingInfo', 'X-Apple-I-MD-RINFO'],
    ['customLocale', 'X-Apple-Locale'], ['customTimeZone', 'X-Apple-I-TimeZone']].filter(([k]) => config[k]).map(([k, header]) => [header, config[k]]);
  if (config.customTimeZone) out.push(['X-Apple-I-Client-Time', new Date(now).toISOString().replace(/\.\d+Z$/, 'Z')]);
  return out;
}

/** Deletes every identity made on this iPhone, whatever configuration it was made with. */
function forgetIdentities(here) {
  for (const name of fs.readdirSync(state.home())) {
    if (name.startsWith('anisette-') && name.endsWith('.plist') && name !== 'anisette-away-account.plist'
        && name.startsWith(ON_DEVICE_STATE) === here) fs.unlinkSync(state.path(name));
  }
}

class Headers {
  /** `extra`, `locale`: the client configuration's (clientconfig.js). */
  constructor(machineId, otp, routingInfo, deviceId, extra = [], locale = clientconfig.LOCALE) {
    this.machineId = machineId; this.otp = otp; this.routingInfo = routingInfo; this.deviceId = deviceId;
    this.extra = extra; this.locale = locale;
  }
  pairs() { return [['X-Mme-Device-Id', this.deviceId], ['X-Apple-I-MD', this.otp], ['X-Apple-I-MD-M', this.machineId], ...this.extra]; }
  /** The cpd ("client provided data") dictionary GrandSlam requests carry. */
  cpd() {
    const d = { bootstrap: 'true', icscrec: 'true', loc: this.locale, pbe: 'false', prkgen: 'true', svct: 'iCloud' };
    for (const [k, v] of this.pairs()) d[k] = v;
    return d;
  }
}

function uuidFromBytes(b) {
  const h = b.toString('hex');
  return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
}

class Anisette {
  constructor(server, info) {
    if (server === ON_DEVICE) return;     // OnDevice's
    this.server = server;     // made the identity, names its file, provisions
    this.via = server;        // the server that answered last, kept with the identity
    this.info = info;
    this.keychainId = crypto.randomBytes(16); this.adiPb = null;
    try {
      const d = plist.loads(fs.readFileSync(this.statePath()));
      if (Buffer.isBuffer(d.keychain_identifier) && d.keychain_identifier.length === 16 && Buffer.isBuffer(d.adi_pb) && d.adi_pb.length) {
        this.keychainId = Buffer.from(d.keychain_identifier); this.adiPb = Buffer.from(d.adi_pb);
      }
      if (siblings(server).includes(d.via)) this.via = d.via;
    } catch (e) { /* a new identity */ }
  }

  /** null when the claim does not fit: only a server naming a Mac can claim another. */
  static forClaim(server, adv, claim) {
    if (server === ON_DEVICE) return claim === CURRENT_MAC ? new OnDevice() : null;
    if (claim === CURRENT_MAC && macVersion(adv.client_info) === null) return null;
    return new Anisette(server, claimInfo(claim, adv));
  }

  statePath() {
    const hostPart = (this.server.startsWith('https://') ? this.server.slice(8) : this.server).replace(/[/:]/g, '_');
    const kind = crypto.createHash('sha256').update(this.info.client_info, 'utf8').digest('hex').slice(0, 8);
    return state.path('anisette-' + hostPart + '-' + kind + '.plist');
  }

  deviceId() { return uuidFromBytes(this.keychainId); }
  localUser() { return crypto.createHash('sha256').update(this.keychainId).digest('hex'); }

  forget() {
    this.keychainId = crypto.randomBytes(16); this.adiPb = null;
    try { fs.unlinkSync(this.statePath()); } catch (e) { /* none */ }
  }

  save() {
    const d = { keychain_identifier: this.keychainId };
    if (this.adiPb) d.adi_pb = this.adiPb;
    if (this.via !== this.server) d.via = this.via;
    try { state.writePrivate(this.statePath(), plist.dumpsXml(d)); } catch (e) { /* kept in memory */ }
  }

  /** Fresh headers, provisioning first when needed. With `sim`, the server
   * first applies the resync data GrandSlam sent with an hsc 434. */
  async headers(client, gs, sim = null) {
    for (let i = 0; i < 3; i++) {
      if (this.adiPb === null) await this.provision(gs);
      const body = { identifier: this.keychainId.toString('base64'), adi_pb: this.adiPb.toString('base64') };
      if (sim !== null) Object.assign(body, { sim, device_id: this.deviceId(), md_lu: this.localUser() });
      const reply = await this.askHeaders(client, body);
      if (reply.result === 'Headers') {
        return new Headers(String(reply['X-Apple-I-MD-M'] || ''), String(reply['X-Apple-I-MD'] || ''),
          String(reply['X-Apple-I-MD-RINFO'] || '17106176'), this.deviceId());
      }
      const message = String(reply.message || JSON.stringify(reply));
      log('anisette: ' + this.server + ' get_headers: ' + message);
      if (message.includes('-45061')) { this.forget(); continue; }
      throw new Error('anisette server refused: ' + message);
    }
    throw new Error('anisette provisioning kept failing');
  }

  /** The reply of the server that answered last, else of the identity's own, else of another of its library, which
   * stays the one asked (kept with the identity; BariStore 1.6.2). Only the identity's own server can say it's lost
   * (-45061): another that refuses it is passed over. */
  async askHeaders(client, body) {
    const servers = [...new Set([this.via, this.server, ...siblings(this.server)])];
    let first = null, refused = null;
    for (const server of servers) {
      let reply;
      try { reply = await Anisette.getHeaders(client, server, body, servers.length === 1 ? 3 : 2); } catch (e) {
        log('anisette: ' + e.message);
        first = first || e;
        continue;
      }
      if (reply.result !== 'Headers') {
        if (server === this.server) {
          if (String(reply.message || '').includes('-45061')) return reply;
          refused = reply;
        }
        log('anisette: ' + server + ' refuses ' + this.server + "'s identity: " + reply.message);
        first = first || new Error(server + ' refused the identity');
        continue;
      }
      if (server !== this.via) {
        log('anisette: ' + server + ' answers for ' + this.server + "'s identity");
        this.via = server;
        this.save();
      }
      return reply;
    }
    if (refused !== null) return refused;
    throw first;
  }

  /** POST /v3/get_headers; a 5xx is asked again, `tries` times in all. */
  static async getHeaders(client, server, body, tries) {
    for (let asked = 1; asked <= tries; asked++) {
      try {
        const r = await client.post(server + '/v3/get_headers', { json: body, timeout: 20000 });
        if (r.status >= 500 && asked < tries) {
          await r.read().catch(() => {});
          log('anisette: ' + server + ' answered ' + r.status + '; asking again');
          await sleep(1000);
          continue;
        }
        if (!r.ok) { await r.read().catch(() => {}); throw new http.HttpError('HTTP ' + r.status); }
        const reply = await r.json();
        return reply && typeof reply === 'object' && !Array.isArray(reply) ? reply : {};
      } catch (e) {
        if (e instanceof http.HttpError) throw new Error(server + ': ' + e.message);
        throw e;
      }
    }
    throw new Error(server + ': no answer');
  }

  async provision(gs) {
    const start = gs.url('midStartProvisioning'), finish = gs.url('midFinishProvisioning');
    const wsUrl = 'ws' + this.server.slice('http'.length) + '/v3/provisioning_session';
    let ws;
    try { ws = await http.websocket(wsUrl, 30000); } catch (e) {
      if (e instanceof http.HttpError) throw new Error('anisette provisioning socket: ' + e.message);
      throw e;
    }
    const extra = { 'X-Apple-I-MD-LU': this.localUser(), 'X-Mme-Device-Id': this.deviceId() };
    try {
      for (;;) {
        let text;
        try { text = await ws.nextText(30000); } catch (e) {
          if (e instanceof http.HttpError) throw new Error('anisette provisioning: ' + e.message);
          throw e;
        }
        if (text === null) throw new Error('anisette provisioning socket closed');
        const m = JSON.parse(text);
        const result = m.result;
        let reply;
        if (result === 'GiveIdentifier') reply = { identifier: this.keychainId.toString('base64') };
        else if (result === 'GiveStartProvisioningData') {
          const r = await gs.plistPost(start, { Header: {}, Request: {} }, extra);
          reply = { spim: String(r.spim || '') };
        } else if (result === 'GiveEndProvisioningData') {
          const r = await gs.plistPost(finish, { Header: {}, Request: { cpim: String(m.cpim || '') } }, extra);
          reply = { ptm: String(r.ptm || ''), tk: String(r.tk || '') };
        } else if (result === 'ProvisioningSuccess') {
          this.adiPb = Buffer.from(String(m.adi_pb || ''), 'base64');
          this.save();
          log('anisette: provisioned with ' + this.server);
          return;
        } else {
          throw new Error('anisette provisioning failed: ' + result + ' ' + (m.message || ''));
        }
        await ws.sendText(JSON.stringify(reply));
      }
    } finally {
      ws.close();
    }
  }
}

/** Anisette made on this iPhone, by the daemon macOS makes it with (../macadi): downloaded once from Apple, checked, and
 *  run by siboot X's own interpreter. Only Apple is talked to. Its identity works in no other app. */
class OnDevice extends Anisette {
  constructor() {
    super(ON_DEVICE);
    this.server = this.via = ON_DEVICE;
    this.config = clientconfig.current();
    this.info = onDeviceInfo(this.config);
    this.renew();
    try {
      const d = plist.loads(fs.readFileSync(this.statePath()));
      if ([d.identifier, d.host, d.adi_pb].every(b => Buffer.isBuffer(b) && b.length) && d.identifier.length === 16 &&
          d.host.length === 16 && d.provisioned_as === this.info.client_info) {
        this.keychainId = Buffer.from(d.identifier); this.host = Buffer.from(d.host); this.adiPb = Buffer.from(d.adi_pb);
        this.routing = typeof d.routing === 'string' ? d.routing : '';
      }
    } catch (e) { /* a new identity */ }
  }

  statePath() { return state.path(ON_DEVICE_STATE + (this.info.identity ? '-' + this.info.identity : '') + '.plist'); }

  deviceId() { return this.config.customDeviceID || super.deviceId(); }
  localUser() { return this.config.customLocalUserID || super.localUser(); }

  renew() { this.keychainId = crypto.randomBytes(16); this.host = crypto.randomBytes(16); this.adiPb = null; this.routing = ''; }

  forget() {
    this.renew();
    try { fs.unlinkSync(this.statePath()); } catch (e) { /* none */ }
  }

  save() {
    try {
      state.writePrivate(this.statePath(), plist.dumpsXml({ identifier: this.keychainId, host: this.host, adi_pb: this.adiPb,
        routing: this.routing, provisioned_as: this.info.client_info }));
    } catch (e) { log("anisette: the identity couldn't be kept: " + e.message); }
  }

  /** Fresh headers, provisioning first when needed; with `sim`, after the resync GrandSlam asked for with an hsc 434. */
  async headers(client, gs, sim = null) {
    const binary = await appleDaemon();
    let made;
    for (let again = true; !made; again = false) {
      try {
        if (this.adiPb === null) { made = await this.provision(gs, binary); break; }
        made = await macadi.withAdi({ binary, host: this.host, state: this.adiPb }, adi => {
          if (sim !== null) adi.synchronize(Buffer.from(sim, 'base64'));
          return { ...adi.passwords(), kept: adi.state() };
        });
      } catch (e) {
        if (!(e instanceof macadi.AdiError)) throw e;
        if (e.status !== macadi.NOT_PROVISIONED || !again) throw new Error('anisette on this iPhone: ' + e.message);
        log("anisette: this iPhone's identity is no longer provisioned; making another");
        this.forget();
        sim = null;
      }
    }
    if (made.kept && !made.kept.equals(this.adiPb)) { this.adiPb = made.kept; this.save(); }
    return new Headers(made.machine.toString('base64'), made.otp.toString('base64'),
      this.config.customRoutingInfo || this.routing || '17106176', this.deviceId(), configuredHeaders(this.config),
      this.config.customLocale || clientconfig.LOCALE);
  }

  /** Has Apple provision a new identity: the two requests a new Mac makes, with no Apple Account in
   *  them. Its first passwords. */
  async provision(gs, binary) {
    const start = gs.url('midStartProvisioning'), finish = gs.url('midFinishProvisioning');
    const extra = { 'X-Apple-I-MD-LU': this.localUser(), 'X-Mme-Device-Id': this.deviceId() };
    log("anisette: provisioning this iPhone's identity with Apple");
    const spim = blob(await gs.plistPost(start, { Header: {}, Request: {} }, extra), 'spim');
    const made = await macadi.withAdi({ binary, host: this.host }, async adi => {
      const { cpim, session } = adi.startProvisioning(spim);
      const reply = await gs.plistPost(finish, { Header: {}, Request: { cpim: cpim.toString('base64') } }, extra);
      adi.finishProvisioning(session, blob(reply, 'ptm'), blob(reply, 'tk'));
      const routing = String(reply['X-Apple-I-MD-RINFO'] || '');
      if (/^\d{1,19}$/.test(routing)) { adi.setRouting(routing); this.routing = routing; }
      const passwords = adi.passwords();      // checked before it's kept
      return { ...passwords, kept: adi.state() };
    });
    if (!made.kept) throw new Error('anisette on this iPhone: the daemon kept no identity');
    this.adiPb = made.kept;
    this.save();
    log('anisette: provisioned on this iPhone');
    return made;
  }
}

function blob(reply, key) {
  const text = reply[key];
  const data = typeof text === 'string' && /^[A-Za-z0-9+/=\s]+$/.test(text) ? Buffer.from(text, 'base64') : Buffer.alloc(0);
  if (!data.length) throw new Error(`anisette on this iPhone: Apple's provisioning answer has no ${key}`);
  return data;
}

let daemon = null;

/** macOS's ADI daemon: the one kept from before, else downloaded from Apple (2 MB, once). */
function appleDaemon() {
  if (daemon === null) {
    daemon = findDaemon();
    daemon.catch(() => { daemon = null; });
  }
  return daemon;
}

async function findDaemon() {
  const kept = SOURCES.map(s => [s, state.path('anisette-adid-' + s.sha256.slice(0, 16))]);
  for (const [source, file] of kept) {
    let data;
    try { data = fs.readFileSync(file); } catch (e) { continue; }
    if (source.checked(data)) return data;
  }
  const client = new http.Client({ timeout: 60000 });
  let last;
  for (const [source, file] of kept) {
    log(`anisette: downloading ${source.system}'s ADI from Apple (${Math.floor(source.length / 1024)} KB)`);
    let data;
    try { data = await download(client, source); } catch (e) {
      log(`anisette: ${source.system}: ${e.message}`);
      last = e;
      continue;
    }
    try { state.writePrivate(file, data); } catch (e) { log("anisette: Apple's ADI couldn't be kept for next time: " + e.message); }
    return data;
  }
  throw new Error(`anisette on this iPhone: couldn't download macOS's ADI from Apple (${last.message})`);
}

async function download(client, source) {
  const r = await client.get(source.url, { headers: { Range: source.range(), 'Accept-Encoding': 'identity' }, timeout: 60000 });
  const parts = [];
  let size = 0;
  try {
    // A server that ignored the range would send the whole image.
    if (r.status !== 206) throw new Error(`Apple's server didn't send the part asked for (HTTP ${r.status})`);
    while (size <= source.length) {
      const piece = await r.chunk();
      if (!piece.length) break;
      parts.push(piece);
      size += piece.length;
    }
  } finally { r.close(); }
  if (size !== source.length) throw new Error(`Apple's server sent ${size} bytes of ${source.length}`);
  return source.cut(Buffer.concat(parts));
}

module.exports = { onDeviceInfo, configuredHeaders, forgetIdentities, ON_DEVICE, DEVICE, onDevice, OnDevice, appleDaemon, LIST, NAMES, SERVERS, POOL, MAC, NEWER_MAC, WINDOWS, ANDROID, FAILED_FOR, failing, noteAnswer, library, candidates, sameLibrary, AKD_USER_AGENT, CURRENT_MAC_CLIENT_INFO, CURRENT_MAC_USER_AGENT, STOCK_CLIENTS, chosen, added, choose,
  androidAdi, macVersion, CURRENT_MAC, ADVERTISED, CLAIMS, claimInfo, siblings, advertised, advertisedFor, Headers, Anisette };
