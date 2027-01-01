'use strict';
// siboot X while it runs: iLoader X's app, served as a page. The state the
// page shows, the install run with iLoader X's eight steps, the one tool task
// at a time, the popups it asks through, and the device and Apple sessions it
// keeps between them (BariStore's app is the model). Port of
// ashell/sibootx/app.py.
//
// Each install or tool task is an async job. Cancel ends the run on the page
// at once and the job stops at its next status line, question or download
// piece: its Cancel (a util.Event) travels with it in an AsyncLocalStorage (util.job), as
// the Python build keeps it in a thread-local.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

const { VERSION } = require('./index');
const host = require('./host');
const catalog = require('./catalog');
const courier = require('./courier');
const crashes = require('./crashes');
const customize = require('./customize');
const devices = require('./devices');
const enterprise = require('./enterprise');
const expiry = require('./expiry');
const handoff = require('./handoff');
const held = require('./held');
const install = require('./install');
const lcapps = require('./lcapps');
const location = require('./location');
const loopback = require('./loopback');
const maps = require('./maps');
const mobiledata = require('./mobiledata');
const planner = require('./planner');
const routes = require('./routes');
const sources = require('./sources');
const state = require('./state');
const switchMod = require('./switch');
const accounts = require('./apple/accounts');
const anisette = require('./apple/anisette');
const clientconfig = require('./apple/clientconfig');
const gsa = require('./apple/gsa');
const portalMod = require('./apple/portal');
const storelogin = require('./apple/storelogin');
const direct = require('./device/direct');
const directRemote = require('./device/direct_remote');
const remoteRecord = require('./device/remote_record');
const rppairing = require('./device/rppairing');
const dvt = require('./device/dvt');
const jit = require('./device/jit');
const lockdown = require('./device/lockdown');
const services = require('./device/services');
const sessionMod = require('./device/session');
const tcp = require('./device/tcp');
const tlsPsk = require('./device/tls_psk');
const xpc = require('./device/xpc');
const http = require('./http');
const flow = require('./pairing/flow');
const identity = require('./pairing/identity');
const imported = require('./pairing/imported');
const netinfo = require('./pairing/netinfo');
const bundle = require('./sign/bundle');
const codesign = require('./sign/codesign');
const p12 = require('./sign/p12');
const plist = require('./plist');
const { Event, Lock, sleep, withTimeout, TimeoutError, job } = require('./util');
const { line: log } = require('./log');

// iLoader X's eight steps, as its Install tab names them.
const STEPS = ['network', 'pair', 'connect', 'signin', 'download', 'sign', 'install', 'finish'];
const PENDING = 'pending', ACTIVE = 'active', WAITING = 'waiting', DONE = 'done', FAILED = 'failed';

const DEVMODE_OFF = 'Developer Mode is off.';
const NO_DEVICE = "This iPhone isn't paired yet. Pair it in Tools › Pairing.";
// Below iOS 27 Settings has no Pair with siboot X: a pairing file made on a
// computer is imported instead (pairing/imported.js), as iLoader X asks.
const NEEDS_PAIRING_FILE = "iOS %s can't pair with itself: that needs iOS 27. Import a pairing file made on a computer " +
  'in Tools › Pairing.';
const IMPORTED_REFUSED = "This iPhone doesn't take the pairing file you imported (%s): it's for another iPhone, or this " +
  "one was erased or its computers' trust reset since. Make a new one on a computer and import it.";
const IMPORT_STEPS = [
  'On a computer, open idevice_pair with this iPhone plugged in and unlocked.',
  'Choose “Remote pairing” (what Loopback needs from iOS 26.4 on) or “Lockdown” (Direct Connection, without a ' +
  'VPN; Loopback too below iOS 26.4), click “Create”, then “Save to file…”. A jitterbugpair file is a Lockdown one.',
  'Put the file in Files on this iPhone (AirDrop, iCloud Drive).',
  'In siboot X, open Tools › Pairing and tap Import pairing file.'];
const IMPORT_GUIDE = { title: 'Import a pairing file', action: ['Open Tools › Pairing', '#tools/pairing'], steps: IMPORT_STEPS };
// What only another iPhone's RemotePairing record reaches: lockdownd answers
// through this iPhone's loopback alone.
const LOCKDOWN_THIS_IPHONE = '%s holds only a lockdown record, which works for this iPhone alone, through Loopback. For ' +
  'another iPhone import a remote pairing file (idevice_pair › Remote pairing), or pair it in Tools › Devices.';
const BUSY = 'siboot X is busy. Try again when it’s done.';
const PAIRING_NEEDS_WIFI = 'Pairing needs Wi-Fi: siboot X shows itself to Settings over Wi-Fi. Join Wi-Fi and pair once; ' +
  'after that, Mobile Data Mode (beta) works on mobile data.';
// What to try first where Direct Connection is set up and this iPhone doesn't answer.
const OTHER_NETWORK = 'Try the other network first: join Wi-Fi, or turn on Personal Hotspot. Loopback, below, is the backup.';
const LOOK_EVERY = 3000;        // ms between two looks for it under the popup
// Under the Turn on Loopback popup while nothing answers.
const WAITING_LOOPBACK = 'Waiting for Loopback…';

// When only Direct Connection could reach this iPhone (a lockdown record alone, iOS 26.4 on).
const DIRECT_GUIDE = { title: 'Connect without a VPN', action: ['Open Tools › Pairing', '#tools/pairing'], steps: [
  'Join Wi-Fi, or turn on Personal Hotspot with Wi-Fi left on.', 'Keep this iPhone unlocked.',
  "In Tools › Pairing, tap Check Direct Connection: it says what's missing."] };

/** Whether this iPhone's pairing goes nowhere through Loopback: a lockdown
 *  record alone, from iOS 26.4 on (only Direct Connection opens with it). */
function recordAlone() {
  if (sessionMod.remote() !== null || flow.lockdownWorks() || !direct.enabled()) return false;
  const record = flow.loadRecord();
  return record !== null && !record.host;
}

/** An install's guide for a route check that failed (session.route). */
function routeGuide(why) {
  if (sessionMod.remote() !== null) {
    return { title: 'Reach the other iPhone', action: null, steps: [
      'Keep both iPhones on the same Wi-Fi.', 'Unlock the other iPhone.', 'Tap Install again.'] };
  }
  if (why === sessionMod.MOBILE_DATA_WIREGUARD) {
    return { title: 'Join Wi-Fi', action: null, steps: [
      "Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.", 'Tap Install again.'] };
  }
  if (why === sessionMod.WIREGUARD_TAKEN) {
    return { title: 'Close the other app', action: null, steps: [
      'Swipe SideStore and iLoader X away in the App Switcher.', 'Tap Install again.'] };
  }
  return { title: 'Turn on Loopback', action: ['Set up Loopback', 'loopback'], steps: [
    'Join Wi-Fi.', 'Turn on Loopback in WireGuard.', 'Tap Install again.'] };
}

/** A task's end, in words for the page, with iLoader X's guide for it when
 *  there's one ({title, steps, action: [label, what] or null}). */
/** What the page knows of the iPhone before a pairing. `imported`: the
 *  pairing file's name when siboot X connects with one imported. `direct`:
 *  this iPhone's address when lockdownd answers there without a VPN
 *  (device/direct.js), "" when it doesn't (`direct_why`: why), null before it
 *  was looked at. */
function unpairedDevice() {
  return { paired: false, name: '', udid: '', model: '', ios: '', devmode: null, vpn: null, via: null, mobile: null,
    imported: '', direct: null, direct_why: '' };
}

/** Why there's no device yet: not paired, or (this iPhone below iOS 27, which
 *  can't pair with itself) no pairing file imported. */
function notPaired() {
  if (sessionMod.remote() !== null) return NO_DEVICE;
  return flow.canSelfPair() ? NO_DEVICE : NEEDS_PAIRING_FILE.replace('%s', host.iosText());
}

class Failure extends Error {
  constructor(message, guide = null) { super(message); this.guide = guide; }
}
class Cancelled extends Failure {}
class NotPairedYet extends Error {}

/** Whether `e` says no RemotePairing record could be made (remote_record.js), or saved. */
const noRemoteRecord = e => e instanceof sessionMod.OpenError || e instanceof rppairing.VerifyError || Boolean(e.syscall);

// How long the iPhone is asked whether an app landed after iOS's answer was
// lost: at least `least` ms, and a second more every `rate` bytes, every `every` ms.
const CONFIRM = { least: 30000, rate: 20e6, every: 3000 };

const MB = n => Math.floor(n / 1000000);

/** `f()` at most `secs` seconds: after Node.js Lab was in the background, a
 *  tunnel iOS took away may never answer. */
async function bounded(f, secs, why) {
  const p = Promise.resolve().then(f);
  try { return await withTimeout(p, secs * 1000, why); } catch (e) {
    if (e instanceof TimeoutError) {
      // A tunnel that opens after this is closed, not left open beside the next one.
      p.then(late => {
        if (late && typeof late.close === 'function') {
          log(`device: what opened after ${secs} s is closed (too late)`);
          try { late.close(); } catch (err) { /* gone */ }
        }
      }, () => {});
      throw new sessionMod.NoRoute(why);
    }
    throw e;
  }
}

// Errors whose message is meant for the page; any other is a bug, logged with its stack.
const KNOWN = [Failure, NotPairedYet, gsa.LoginError, portalMod.PortalError, install.InstallError, catalog.CatalogError,
  sessionMod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError, services.ServiceError, tcp.TcpError,
  xpc.XpcError, tlsPsk.TlsError, TimeoutError, http.HttpError, codesign.SignError, enterprise.EnterpriseError,
  switchMod.SwitchError, flow.Failed, plist.PlistError, location.LocationError, dvt.DvtError, routes.RouteError,
  planner.PlanError, maps.MapError];
const BUGS = [TypeError, ReferenceError, RangeError, SyntaxError];

/** An error in words for the page; one siboot X didn't expect is logged with where it happened. */
function words(e) {
  if (!(e instanceof Error)) return String(e);
  if (e instanceof portalMod.PortalError && e.code === 1102) return TOO_YOUNG;
  const bug = BUGS.some(c => e instanceof c) && !KNOWN.some(c => e instanceof c);
  if (!bug) return e.message || e.constructor.name;
  log('crashed:\n' + (e.stack || e.message));
  return `siboot X failed: ${e.constructor.name}: ${e.message}`;
}

const BOOT = nodeCrypto.randomBytes(6).toString('hex');
/** This run's id: the page reloads when it changes (a new siboot X). */
const bootId = () => BOOT;

const text = (d, k) => {
  const v = d && typeof d === 'object' ? d[k] : undefined;
  return typeof v === 'string' ? v : '';
};

/** An installed app's name as its Home Screen shows it. */
/** A capability as Apple names it (INCREASED_MEMORY_LIMIT): what Tools › Entitlements may ask for. */
const CAPABILITY = /^[A-Z][A-Z0-9_]{0,63}$/;
/** What an install or Sign again says when the profile came without Increased Memory Limit (app.py's memory_note). */
function memoryNote(prepared) {
  const why = prepared.memoryRefused || '';
  return `Apple didn't add Increased Memory Limit to its profile${why ? ' (' + why.replace(/\.+$/, '') + ')' : ''}.`;
}
const displayName = d => text(d, 'CFBundleDisplayName') || text(d, 'CFBundleName') || text(d, 'CFBundleIdentifier');

function stepsFor(build) {
  const name = catalog.SHORT[build];
  const titles = { network: 'Check the connection', pair: 'Get pairing file', connect: 'Open the device link',
    signin: 'Sign in to Apple ID', download: build === catalog.CUSTOM ? 'Use your imported IPA' : `Download ${name}`,
    sign: 'Sign the app', install: build === catalog.CUSTOM ? 'Install it' : `Install ${name}`, finish: 'Finish setup' };
  return STEPS.map(k => ({ key: k, title: titles[k], state: PENDING }));
}

// How the portal and the sign-in say that a request to Apple didn't get through (not Apple refusing it).
const LOST_WORDS = ['developer services: ', 'gsa.apple.com: '];
const TOO_YOUNG = "Apple's developer services aren't available to this Apple Account: its owner is too young for them, or it "
  + "can't use them. Use another Apple ID.";

/** A signing failure, with iLoader X's guide for it when there's one. */
function signFailure(e) {
  const m = String(e.message).toLowerCase();
  let guide = null;
  if (LOST_WORDS.some(w => m.includes(w))) {
    guide = { title: 'The connection was lost', action: null, steps: [
      'The connection to Apple was lost while signing. Your Apple ID and the app are fine.',
      'Check Wi-Fi or mobile data, and any VPN, then install again.'] };
  } else if (m.includes('app id') && (m.includes('all 10') || m.includes('no app id left'))) {
    guide = { title: 'Out of App IDs', action: null, steps: [
      'A free Apple ID gets 10 App IDs a week, one per app.', 'Wait for one to expire, or use another Apple ID.'] };
  } else if (m.includes('1102')) {
    guide = { title: "Apple won't sign for this Apple ID", action: null, steps: [
      "Apple's developer services aren't available to this Apple Account: its owner is too young for them.", 'Use another Apple ID.'] };
  } else if (m.includes('2160')) {
    guide = { title: "Verify the Apple ID's email", action: null, steps: [
      'Verify your email at account.apple.com.', 'Then install again.'] };
  } else if (m.includes('register this iphone') || m.includes('8220')) {
    guide = { title: "Apple wouldn't register this iPhone", action: null, steps: [
      'A team can register 100 devices a year.', 'Try again later, or use another Apple ID.'] };
  }
  return new Failure(e.message, guide);
}

const SIGNING_ERRORS = [install.InstallError, portalMod.PortalError, bundle.BundleError, p12.P12Error];
const signingError = e => SIGNING_ERRORS.some(c => e instanceof c);

const day = unix => new Date(unix * 1000).toISOString().slice(0, 10);

/** A refresh's answer in one line: the apps refreshed, the ones signed again and why (BariStore's issue 56), the
 *  old copies to delete, and the day the apps it refreshed last until. */
function refreshLine(done, again, moved) {
  if (!done.length) return '';
  const parts = [`Refreshed ${done.map(e => e.name).join(', ')}.`];
  const whys = new Map();
  for (const [name, why] of again) { if (!whys.has(why)) whys.set(why, []); whys.get(why).push(name); }
  for (const [why, names] of whys) parts.push(`${names.join(', ')} ${names.length === 1 ? 'was' : 'were'} signed again: ${why}.`);
  if (moved.length) parts.push(`Delete the old ${moved.length === 1 ? 'copy' : 'copies'} of ${moved.join(', ')}.`);
  const until = done.map(e => e.expires).filter(Boolean);
  if (until.length) parts.push(`${done.length === 1 ? 'It lasts' : 'They last'} until ${day(Math.min(...until))}.`);
  return parts.join(' ');
}

/** The team saved for the signed-in Apple ID: [id, name, free or null]. */
const savedTeam = () => accounts.teamOf();

/** The sources' offer for an app siboot X installed (BariStore's): the same app
 *  from the same source and track; for an app installed before siboot X kept
 *  those, or from Files, the same app's stable version from any source.
 *  Of versions that say the iOS they need, only one `ios` runs.
 *  [catalog app, version index, version] or null. */
function offer(listed, e, ios = '') {
  for (const a of listed) {
    if (a.bundle_id !== e.original_id && a.key !== (e.store_key || null)) continue;
    let at = -1;
    if (e.origin) at = a.versions.findIndex(v => install.runsOn(v.min_os, ios) && v.source_url === e.origin && (v.channel || '') === (e.channel || ''));
    if (at < 0 && !e.origin) at = a.versions.findIndex(v => install.runsOn(v.min_os, ios) && !v.channel);
    if (at >= 0) return [a, at, a.versions[at]];
  }
  return null;
}

/** The tracks the app's source offers it on ("" is the stable one), for My
 *  Apps › an app › Updates (BariStore's beta updates). */
function tracks(listed, e) {
  const out = [];
  for (const a of listed) {
    if (a.bundle_id === e.original_id || a.key === (e.store_key || null)) {
      for (const v of a.versions) {
        if ((!e.origin || v.source_url === e.origin) && !out.includes(v.channel || '')) out.push(v.channel || '');
      }
    }
  }
  return out;
}

function compareNumbers(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return a.length - b.length;
}

/** Apps siboot X installed whose source offers another version (on the app's track). */
/** The apps of the sources that `offer` and `tracks` can pick for the apps installed: a big source lists thousands, and
 *  the page asks every second. */
function about(listed, entries) {
  const wanted = new Set(entries.flatMap(e => (e.store_key ? [e.original_id, e.store_key] : [e.original_id])));
  return listed.filter(a => wanted.has(a.bundle_id) || wanted.has(a.key));
}

function sourcesUpdates(listed, entries, ios = '') {
  const out = [];
  for (const e of entries) {
    if (e.build && e.build !== catalog.CUSTOM) continue;     // iLoader X's builds update from the Install tab
    const o = offer(listed, e, ios);
    if (o === null) continue;
    const [a, index, v] = o;
    if (!v.version || v.version === e.version) continue;
    const have = catalog.versionNumbers(e.version), offered = catalog.versionNumbers(v.version);
    if (!e.origin && offered && have && offered.length && have.length && compareNumbers(offered, have) <= 0) continue;
    out.push({ bundle_id: e.bundle_id, key: a.key, index, name: a.name, from: e.version, version: v.version,
      channel: v.channel || '', icon: a.icon || '' });
  }
  return out;
}

const SAFE = /[A-Za-z0-9\-._~]/;
function percentEncode(s) {
  let out = '';
  for (const b of Buffer.from(String(s), 'utf8')) {
    const c = String.fromCharCode(b);
    out += b < 0x80 && SAFE.test(c) ? c : '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

/** LiveContainer's certificate import (its `livecontainer://certificate` link,
 *  SideStore's export callback): the .p12 and its password, which it keeps
 *  for its JIT-less mode. */
const livecontainerCertificateUrl = (data, password) =>
  `livecontainer://certificate?cert=${percentEncode(Buffer.from(data).toString('base64'))}&password=${percentEncode(password)}`;

// The Apple ID's saved sign-in, and what the other anisette engine's is called while it waits.
const CUSTOM_PART = 'Custom.part';      // an IPA on its way into downloads/Custom.ipa

const isFile = p => { try { return !!p && fs.statSync(p).isFile(); } catch (e) { return false; } };
const remove = p => { try { fs.unlinkSync(p); return true; } catch (e) { return false; } };

class App {
  constructor() {
    this.local = job;
    this.sessionLock = new Lock();
    this.appleLock = new Lock();
    this.working = false;       // an install or task runs (Python's busy_lock)
    this.running = null;        // its promise (tests wait for it)
    this.session = null;
    this.facts = null;          // the iPhone's model and iOS (RSD's ProductType, OSVersion), once connected
    this.applePair = null;      // [GrandSlam, Account]
    this.typed = null;          // [Apple ID, password] typed since siboot X opened: only a store's sign-in reads it
    this.storeNote = '';        // why the store being installed has no sign-in
    this.only = '';             // the Apple ID that has to sign now, whatever else is typed (`signedInAs`)
    this.crashLogs = [];        // what findCrashes read (crashes.kept)
    this.answers = new Map();   // question id -> {ev, value}
    this.job = 0;               // which install or task runs: a cancelled one ends without a word
    this.current = null;        // its Cancel
    this.hiddenAt = 0;          // when the page last went hidden (seconds, wall time): another app came in front
    this.onUpdated = null;      // set by main: siboot X starts again into a new build
    this.headless = false;      // `sibootx refresh` / `openjit` with no page to answer on (main)
    this.mobile = new mobiledata.Mode(this, Cancelled);
    this.opens = 0;
    try { accounts.recover(); } catch (e) { log('accounts: ' + e.message); }
    this.i = this.freshInner();
    this.customizer = new customize.Editor(this);
    this.location = new location.Location(this);
    remove(install.signedPath());
    const stopped = stoppedTask();
    if (stopped !== null) {
      if (stopped.tool === 'install') {
        this.i.run = Object.assign(App.run(catalog.fromKey(stopped.build) || catalog.ILOADERX),
          { build: stopped.build, name: stopped.title, error: stopped.error });
      } else {
        this.i.task = { tool: stopped.tool || 'about', title: stopped.title, status: '', progress: null, running: false,
          error: stopped.error, result: '' };
      }
    }
  }

  /** What the page shows at the start (and after a reset), from what's kept. */
  freshInner() {
    const i = {
      device: unpairedDevice(),
      mobile: { on: false, connecting: false, note: false },
      account: { email: '', team: '', team_name: '', free: null },
      choice: null, custom: null, custom_source: null, options: {},
      enterprise: [], self_update: null,
      run: App.run(catalog.ILOADERX), task: null,
      question: null, next_id: 0, pairing: null, open: null, versions: null, madeira_stable: null,
      apps: null, profiles: null, certs: null, certs_xcode: 0, targets: null, app_ids: null, app_ids_info: null, portal: null, crashes: null, jit_apps: null, jit_txm: false, lc_apps: null,
      discovered: null,
      catalog: sources.cachedCatalog(), sources: sources.sources(), refreshing: false,
    };
    Object.assign(i.device, App.deviceAtRest());
    i.enterprise = enterprise.kept().map(e => e.json());
    i.account = App.accountAtRest();
    i.accounts = accounts.saved();
    return i;
  }

  /** What the saved sign-in says of itself. */
  static accountAtRest() {
    const account = gsa.Account.load(), team = savedTeam() || ['', '', null];
    return { email: account !== null ? account.email : '', team: team[0], team_name: team[1], free: team[2] };
  }

  /** What's known of the selected iPhone before a tunnel says more: its
   *  pairing file's, and for another iPhone what Tools › Devices noted. */
  static deviceAtRest() {
    const d = { paired: false, name: '', udid: '', model: '', ios: '', imported: '' };
    const record = flow.loadRecord();
    if (record !== null) {
      Object.assign(d, { paired: true, udid: record.peer.udid, name: record.peer.name, model: record.peer.model,
        imported: record.imported || '' });
    }
    const other = sessionMod.remote();
    if (other !== null) {
      Object.assign(d, { udid: d.udid || other.udid, name: d.name || other.name, model: d.model || other.model, ios: other.ios });
    }
    return d;
  }

  /** Tools › Devices: this iPhone and the others paired, each with its
   *  pairing, address and the apps siboot X installed on it (days left). */
  devicesView() {
    const now = install.now();
    const apps = udid => install.installed(udid).map(e => ({ bundle_id: e.bundle_id, name: e.name, expires: e.expires,
      days: e.expires ? Math.max(0, Math.floor((e.expires - now) / 86400)) : null }))
      .sort((a, b) => (a.expires || 0) - (b.expires || 0) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const record = flow.loadRecord('');
    const thisOne = { udid: record ? record.peer.udid : '', name: record ? record.peer.name : '',
      model: record ? record.peer.model : '', paired: record !== null, apps: apps('') };
    const others = devices.listed().map(d => ({ ...d, paired: devices.hasPairing(d.udid), apps: apps(d.udid) }));
    return { target: devices.current(), this: thisOne, others };
  }

  static run(build) {
    return { build: '', name: '', running: false, steps: stepsFor(build), status: '', progress: null, error: '',
      guide: null, done: null };
  }

  // ------------------------------------------------------------ the page

  /** Changes with every new catalog, and with every start. */
  catalogRev() {
    if (!this.catalogSeen) this.catalogSeen = { list: null, rev: Date.now() };
    if (this.catalogSeen.list !== this.i.catalog) this.catalogSeen = { list: this.i.catalog, rev: this.catalogSeen.rev + 1 };
    return this.catalogSeen.rev;
  }

  /** The sources' apps, for the page: asked for when `catalog_rev` changed (a source can list thousands). */
  sourcesCatalog() { return { rev: this.catalogRev(), catalog: this.i.catalog }; }

  /** The state. The page's own, asked for every second, comes without the sources' apps (not `whole`). */
  snapshot(whole = true) {
    const entries = install.installed();
    const downloads = catalog.allKept().map(([p, k]) => ({ file: path.basename(p), name: k.name || catalog.NAMES[k.build],
      channel: k.channel, version: k.version, size: k.size }));
    const i = this.i;
    const choice = i.choice || { build: catalog.ILOADERX, channel: catalog.STABLE, version: null };
    const builds = catalog.ALL.map(b => ({ key: b, name: catalog.NAMES[b], short: catalog.SHORT[b],
      channels: catalog.channels(b, i.madeira_stable === true) }));
    let versions = null;
    if (i.versions !== null) {
      const [key, listed] = i.versions;
      versions = Array.isArray(listed) ? { key, list: listed.map(r => r.json()) } : { key, error: listed };
    }
    const trackOf = {}, near = about(i.catalog, entries);
    for (const e of entries) trackOf[e.bundle_id] = tracks(near, e);
    return {
      version: VERSION, app_name: host.appName(), boot: bootId(), device: { ...i.device }, account: { ...i.account }, accounts: i.accounts,
      choice: { ...choice, version: choice.version ? choice.version.json() : null },
      builds, custom: i.custom, customized: this.customizer.changed(), location: this.location.shown(), crashes: i.crashes, sounds: false, run: i.run, task: i.task, question: i.question, pairing: i.pairing, open: i.open,
      versions, apps: i.apps, profiles: i.profiles, devices: this.devicesView(), discovered: i.discovered, certs: i.certs, certs_xcode: i.certs_xcode, targets: i.targets, app_ids: i.app_ids, app_ids_info: i.app_ids_info, portal: i.portal,
      jit_apps: i.jit_apps, jit_txm: i.jit_txm, lc_apps: i.lc_apps, sources: i.sources, suggested: sources.suggested(i.sources),
      catalog: whole ? i.catalog : null, catalog_rev: this.catalogRev(), refreshing: i.refreshing,
      updates: sourcesUpdates(near, entries, this.ios()), tracks: trackOf,
      installed: entries.map(e => ({ ...e.json(), own_icon: customize.ofInstalled(e.bundle_id).hasIcon() })), downloads, settings: state.settings(), options: this.installOptions().json(),
      anisette: anisette.chosen() || '', anisette_servers: anisette.LIST.map(([name, url]) => ({ name, url, library: anisette.library(url) })),
      anisette_client: App.anisetteClient(), anisette_added: anisette.added(),
      enterprise: i.enterprise, self_update: i.self_update, keep_awake: require('./awake').held(),
      mobile: { ...i.mobile }, loopback: loopback.info(),
      direct: this.directView(), self_pair: flow.canSelfPair(), lockdown_works: flow.lockdownWorks(), this_ios: host.iosText(),
    };
  }

  // ------------------------------------------------------------ popups

  /** Shows a popup and waits for its answer (null: closed or cancelled).
   *  `extra`: more for the page to draw it with. */
  async ask(kind, title, { message = '', options = [], steps = [], notes = [], button = '', email = '', ...extra } = {}) {
    if (this.stopped()) return null;
    this.i.next_id += 1;
    const qid = this.i.next_id;
    const slot = { ev: new Event(), value: null };
    this.answers.set(qid, slot);
    this.i.question = { id: qid, kind, title, message, options: [...options], steps: [...steps], notes: [...notes], button,
      email, ...extra };
    await slot.ev.wait();
    this.answers.delete(qid);
    if (this.i.question && this.i.question.id === qid) this.i.question = null;
    return slot.value;
  }

  /** Shows Mobile Data Mode's popup `fields` (a question of kind "mobile")
   *  until `poll()` says true: it closes by itself, as the user does what it
   *  says. A string `poll()` says is what it still waits for, shown under it.
   *  Its Cancel (or the run's or the task's) throws Cancelled(`cancelled`). */
  async hold(fields, poll, cancelled, every = 400) {
    if (this.stopped()) throw new Cancelled(cancelled);
    this.i.next_id += 1;
    const qid = this.i.next_id;
    const slot = { ev: new Event(), value: null };
    this.answers.set(qid, slot);
    this.i.question = { id: qid, kind: 'mobile', title: '', message: '', options: [], steps: [], notes: [], button: '',
      email: '', waiting: null, ...fields };
    try {
      for (;;) {
        const now = await poll();
        if (now === true) return;
        const q = this.i.question;
        if (q && q.id === qid) q.waiting = now;
        if (slot.ev.isSet() || await slot.ev.wait(every) || this.stopped()) throw new Cancelled(cancelled);
      }
    } finally {
      this.answers.delete(qid);
      if (this.i.question && this.i.question.id === qid) this.i.question = null;
    }
  }

  answer(qid, value) {
    const slot = this.answers.get(qid);
    if (!slot) return false;
    slot.value = value === undefined ? null : value;
    slot.ev.set();
    return true;
  }

  /** Every waiting popup answered with null (a cancel). */
  closeQuestions() {
    for (const slot of this.answers.values()) { slot.value = null; slot.ev.set(); }
    this.i.question = null;
  }

  async choose(title, message, options) {
    const v = await this.ask('choice', title, { message, options });
    return typeof v === 'string' ? v : null;
  }

  async confirm(title, message, button) { return (await this.ask('confirm', title, { message, button })) === true; }

  async guide(title, steps, notes, button) { return (await this.ask('guide', title, { steps, notes, button })) === true; }

  // ------------------------------------------------------------ tasks

  busy() { return this.working; }

  /** A tool's failure that came without a task to show it in (SideStore's
   *  answer while siboot X was busy): shown unless a task is running. */
  noteFailure(tool, title, error) { this.note(tool, title, { error }); }

  /** What a tool has to say with no task to show it in (a route's end). */
  note(tool, title, { error = '', result = '' }) {
    log(`${tool}: ${error || result}`);
    if (!(this.i.task && this.i.task.running)) {
      this.i.task = { tool, title, status: '', progress: null, running: false, error, result };
    }
  }

  /** Whether the install or task this code runs for was cancelled. */
  stopped() {
    const store = this.local.getStore();
    return !!(store && store.cancel && store.cancel.isSet());
  }

  checkCancel() { if (this.stopped()) throw new Cancelled('Cancelled.'); }

  /** The run's or task's status line, whatever happened to it. */
  show(textLine) {
    if (this.i.run.running) Object.assign(this.i.run, { status: textLine, progress: null });
    else if (this.i.task !== null) Object.assign(this.i.task, { status: textLine, progress: null });
  }

  /** The status line; a cancelled run's or task's job stops here. */
  status(textLine) { this.checkCancel(); this.show(textLine); }

  /** `pct` null: how much there is isn't known. */
  progress(textLine, pct) {
    this.checkCancel();
    const p = pct === null ? null : Math.min(Math.trunc(pct), 100);
    if (this.i.run.running) Object.assign(this.i.run, { status: textLine, progress: p });
    else if (this.i.task !== null) Object.assign(this.i.task, { status: textLine, progress: p });
  }

  /** A `progress` for catalog.fetch: a percentage, or only how much has arrived when the server doesn't say how much
   *  there is. */
  downloading(what = '') {
    return (done, total) => this.progress(`Downloading ${what}${catalog.amount(done, total)}`, total ? Math.floor(done * 100 / total) : null);
  }

  /** Takes siboot X for a new install or task: [its number, its Cancel], or null while another runs. */
  start() {
    if (this.working) return null;
    this.working = true;
    this.job += 1;
    this.current = new Event();
    return [this.job, this.current];
  }

  /** Runs `job(app)` as the one tool task; its message or error ends it.
   *  False when siboot X is busy. `quiet`: the page's own load as a tool's
   *  page opens, which never asks for Mobile Data Mode, and on mobile data
   *  alone ends without a word. */
  spawnTask(tool, title, job, quiet = false) {
    const started = this.start();
    if (started === null) return false;
    const [number, cancel] = started;
    this.i.task = { tool, title, status: '', progress: null, running: true, error: '', result: '' };
    const run = async () => {
      const startedAt = Date.now() / 1000;
      markTask(title, tool);
      const mobile = this.mobile.begin(title, quiet);
      try {
        log('task: ' + title);
        let result = null, error = null;
        try { result = await job(this); } catch (e) { error = words(e); }
        await this.mobile.finish(mobile);
        const hold = held.last();
        if (error && hold && hold.at > startedAt) {
          error = `${error} iOS stopped ${host.appName()} for ${hold.secs} s meanwhile. ${held.WHY}`;
        }
        if (this.job !== number || cancel.isSet()) { log('task: ended after its cancel: ' + title); return; }
        if (error && mobile.skipped) {
          log('task: not run on mobile data: ' + title);
          if (this.i.task && this.i.task.title === title) this.i.task = null;
          return;
        }
        const t = this.i.task || {};
        Object.assign(t, { running: false, progress: null });
        if (error === null) {
          log('task: done: ' + (typeof result === 'string' ? result : ''));
          t.result = result || '';
        } else {
          log('task: failed: ' + error);
          t.error = error;
        }
        this.i.task = t;
      } finally {
        markTask(null, null);
        this.working = false;
      }
    };
    this.running = this.local.run({ cancel }, run).catch(e => log('task: ' + words(e)));
    return true;
  }

  /** Stops the tool task that runs (a pairing waiting for Settings, JIT
   *  serving an app, a download), as Cancel stops an install. */
  cancelTask() {
    const t = this.i.task;
    if (t && t.running) {
      log('task: cancelled: ' + t.title);
      Object.assign(t, { running: false, progress: null, error: 'Cancelled.' });
      if (this.current !== null) this.current.set();
    }
    if (!this.i.run.running) {
      this.i.pairing = null;
      this.closeQuestions();
    }
  }

  dismiss() {
    if (this.i.task && !this.i.task.running) this.i.task = null;
    const r = this.i.run;
    if (!r.running && (r.done || r.error)) this.i.run = App.run(catalog.fromKey(r.build) || catalog.ILOADERX);
  }

  // ------------------------------------------------------------ the device

  /** The header's tunnel dot: Wi-Fi and Loopback checked in the background,
   *  unless an install or a task is using them. */
  checkNetwork() {
    if (this.busy()) return;
    (async () => {
      if (!await this.lookDirect()) { this.noteRoute(await sessionMod.route()); return; }
      // Loopback isn't needed now: only whether it's on, without a word in the log.
      const up = await sessionMod.vpnUp(1, true);
      Object.assign(this.i.device, { vpn: up, via: up ? sessionMod.loopbackKind() : null, mobile: false });
    })().catch(() => {});
  }

  // ----------------------------------------------------- Direct Connection

  /** Whether Direct Connection may be used at all now: for this iPhone alone, not turned off. */
  static directAllowed() {
    return sessionMod.remote() === null && (!sessionMod.overrideEndpoint() || direct.mocked()) && direct.enabled();
  }

  noteDirect(at, why = '') {
    const changed = (this.i.device.direct || '') !== (at || '');
    Object.assign(this.i.device, { direct: at, direct_why: why });
    return changed;
  }

  /** Whether a file opens Direct Connection: a lockdown record, or the
   *  RemotePairing one in use once a check opened it (direct_remote.js). */
  static directSetUp() { return direct.record() !== null || directRemote.opens(flow.loadRecord('')); }

  /** This iPhone's address where it answers without a VPN (lockdownd, or its
   *  pairing service), for the page's header and Install tab; "" when it
   *  doesn't. */
  async lookDirect() {
    if (!App.directAllowed() || !App.directSetUp()) { this.noteDirect(null); return ''; }
    if (direct.held()) { this.noteDirect('', direct.held()); return ''; }
    const at = direct.hosts();
    let found = '', silent = '';
    const pairing = directRemote.opens(flow.loadRecord('')), lockdownd = direct.record() !== null;
    for (const h of at) {
      if (pairing && (await directRemote.find(h))[0]) { found = h; break; }
      const why = lockdownd ? await direct.look(h) : 'no answer';
      if (why === null) { found = h; break; }
      silent = silent || why;
    }
    if (this.noteDirect(found, found ? '' : at.length ? direct.noAnswer(silent) : direct.NO_ADDRESS)) {
      log(found ? `direct: this iPhone answers at ${found}, without a VPN`
        : "direct: this iPhone doesn't answer at its own address any more");
    }
    return found;
  }

  /** A session through Direct Connection, or null when it isn't there or
   *  doesn't open and Loopback may. `main`: the pairing Loopback would go
   *  with: one that holds a lockdown record alone goes nowhere through
   *  Loopback from iOS 26.4 on, so why Direct Connection didn't open is
   *  thrown then. */
  async openDirect(main = null) {
    if (!App.directAllowed()) return null;
    const alone = main !== null && !main.host && !flow.lockdownWorks();
    let outcome = '', note = '';
    if (directRemote.opens(main) && !direct.held()) {
      let s;
      [s, outcome, note] = await this.dialPairing(main, direct.hosts());
      if (s) return s;
    }
    const s = await this.openLockdown(main, alone);
    if (directRemote.STOPPED.includes(outcome)) {
      // Its service answered, and a tunnel a check had opened didn't open.
      if (s) {
        log('direct: the Remote pairing file is left out until a check opens with it again');
        directRemote.forget();
      } else if (!direct.held()) {
        // Nor anything else: no action stops at it again for a while.
        if (direct.record() === null) this.noteDirect('', note);
        direct.holdOff(direct.hosts(), note);
      }
    }
    return s;
  }

  /** [session, outcome, note] with the RemotePairing record, at the first of
   *  this iPhone's addresses `at` that opens one; without one, how far the one
   *  that got furthest went (direct_remote.js). `search`: a check's, which
   *  looks for the service's port too. */
  async dialPairing(record, at, search = null) {
    let best = [null, directRemote.NOT_REACHED, directRemote.note(directRemote.NOT_REACHED)];
    for (const h of at) {
      // A cancelled check stops the knocking, and ends below.
      const stop = { on: false };
      const progress = search && (pct => { try { search(pct); } catch (e) { stop.on = true; } });
      const [port, said] = await directRemote.find(h, { search: progress, knock: h === at[0], follow: true, stop });
      this.checkCancel();
      let outcome, why = '';
      if (port === null) outcome = said === sessionMod.HUNG_UP ? directRemote.TURNED_AWAY : directRemote.NOT_REACHED;
      else {
        try {
          const s = await bounded(() => sessionMod.Session.open(record, new sessionMod.PairingAt(h, port)), 45, 'no answer in 45 s');
          log(`direct: tunnel open at ${h} with the Remote pairing file, without a VPN`);
          direct.goAhead();
          this.noteDirect(h);
          return [s, directRemote.OPENED, directRemote.note(directRemote.OPENED)];
        } catch (e) {
          if (!(e instanceof sessionMod.OpenError)) throw e;
          [outcome, why] = directRemote.outcomeOf(e);
        }
      }
      log(`direct: the Remote pairing file at ${h}: ${outcome}${why ? ` (${why})` : ''}`);
      if (directRemote.further(outcome, best[1])) best = [null, outcome, directRemote.note(outcome, why)];
    }
    return best;
  }

  /** `openDirect` with the Lockdown file. */
  async openLockdown(main, alone) {
    const record = direct.record();
    if (record === null) {
      if (alone && direct.isRefused(main)) throw new sessionMod.NotPaired();
      return null;
    }
    let why = alone ? '' : direct.held();       // left out for a while only where Loopback can go instead
    if (!why) {
      let s;
      [s, why] = await this.dialDirect(record);
      if (s) return s;
    }
    if (alone) {
      if (direct.record() === null) throw new sessionMod.NotPaired();
      throw new sessionMod.OpenError(why);
    }
    return null;
  }

  /** [session, ''] at the first of this iPhone's addresses that opens one, or
   *  [null, why none did]. */
  async dialDirect(record) {
    const at = direct.hosts();
    if (!at.length) {
      log('direct: no Wi-Fi or Personal Hotspot address');
      this.noteDirect('', direct.NO_ADDRESS);
      return [null, direct.NO_ADDRESS];
    }
    let silent = '', failed = '';
    for (const h of at) {
      const said = await direct.look(h);
      this.checkCancel();
      if (said !== null) {
        log(`direct: ${h}: ${said}`);
        silent = silent || said;
        continue;
      }
      let s;
      try {
        s = await bounded(() => sessionMod.Session.open(record, new sessionMod.LockdownAt(h, direct.port(), true)), 45,
          sessionMod.NO_ANSWER);
      } catch (e) {
        if (e instanceof sessionMod.NotPaired) {
          // Another of its addresses would say the same.
          log(`direct: this iPhone doesn't know the lockdown record of ${record.imported}; it isn't tried again`);
          direct.refuse(record);
          const why = direct.unknownFile(record.imported);
          this.noteDirect('', why);
          return [null, why];
        }
        if (!(e instanceof sessionMod.OpenError)) throw e;
        log(`direct: ${h} answered, but the tunnel didn't open (${e.message})`);
        failed = failed || e.message;
        continue;
      }
      log(`direct: tunnel open at ${h} with the lockdown record of ${record.imported}, without a VPN`);
      direct.goAhead();
      this.noteDirect(h);
      return [s, ''];
    }
    const why = failed ? direct.advice(failed) : direct.noAnswer(silent);
    this.noteDirect('', why);
    if (failed && !direct.isLocked(failed)) {
      direct.holdOff(at, why);
      log(`direct: left out for ${direct.HOLD / 60000} min at these addresses; Loopback is used meanwhile`);
    }
    return [null, why];
  }

  /** An install's first step: whether this iPhone is reached without a VPN
   *  (its session is kept), so nothing asks for Loopback. Throws why not when
   *  Loopback couldn't either. */
  async directOpens() {
    if (sessionMod.remote() !== null || flow.loadRecord() === null || (!App.directSetUp() && !recordAlone())) return false;
    return await this.device(true, true) !== null;
  }

  /** Tools › Pairing › Direct Connection › Check: a tunnel of its own with
   *  each file there is, closed again: the RemotePairing one siboot X made
   *  with Settings, and the Lockdown file. The first is used from then on if it
   *  opened, and left out if it didn't; how far it got is said whatever the
   *  other did. */
  async checkDirect() {
    if (sessionMod.remote() !== null) throw new Failure(direct.THIS_IPHONE);
    const main = flow.loadRecord('');
    let opened = '', note = '';
    if (main !== null && main.host) {
      const at = direct.hosts();
      if (!at.length) throw new Failure(direct.NO_ADDRESS);
      this.status('Trying the Remote pairing file');
      let s, outcome;
      [s, outcome, note] = await this.dialPairing(main, at, pct => this.progress("Looking for this iPhone's pairing service", pct));
      if (s) {
        opened = s.direct;
        s.close();
        directRemote.remember(main);
      } else if (directRemote.STOPPED.includes(outcome)) directRemote.forget();
    }
    const lockdownFile = direct.record() !== null;
    let said;
    try { said = await this.checkLockdown(); } catch (e) {
      if (e instanceof Cancelled || !(e instanceof Failure)) throw e;
      if (!opened) throw new Failure(note ? `${e.message} ${note}` : e.message);
      // The Lockdown file's trouble doesn't keep the other one out.
      direct.goAhead();
      this.noteDirect(opened);
      const works = directRemote.works(opened);
      return lockdownFile ? `${works} The Lockdown file didn't: ${e.message}` : works;
    }
    return note ? `${said} ${note}` : said;
  }

  /** `checkDirect` with the Lockdown file. */
  async checkLockdown() {
    const record = direct.record();
    if (record === null) {
      const at = direct.hosts();
      if (!at.length) throw new Failure(direct.NO_ADDRESS);
      const said = [];
      for (const h of at) {
        said.push(await direct.look(h));
        log(`direct: check: ${h} ${said[said.length - 1] === null ? 'answers' : said[said.length - 1]}`);
      }
      throw new Failure(said.includes(null) ? direct.NEEDS_FILE : direct.noAnswer(said[0]));
    }
    direct.goAhead();
    this.status('Opening Direct Connection');
    const [s, why] = await this.dialDirect(record);
    if (!s) throw new Failure(why);
    s.close();
    return direct.works(record.imported, s.direct);
  }

  /** Direct Connection as the page shows it. `pairing`: the pairing in use
   *  has a RemotePairing record, which a check tries too; `pairing_opens`: one
   *  opened with it. `alone`: the pairing in use goes nowhere through Loopback
   *  (a lockdown record, iOS 26.4 on). */
  directView() {
    const record = direct.record(), main = flow.loadRecord(''), opens = directRemote.opens(main);
    return { on: direct.enabled(), file: record ? record.imported : '', pairing: main !== null && Boolean(main.host),
      pairing_opens: opens, held: (record !== null || opens) && direct.held() !== '',
      alone: main !== null && !main.host && !flow.lockdownWorks() };
  }

  /** Tools › Pairing › Remove Lockdown file: Direct Connection has no file
   *  until another one is imported. The pairing in use stays, unless that
   *  file is all there is of it. */
  async forgetDirect() {
    const main = flow.loadRecord('');
    if (main !== null && !main.host) {
      if (sessionMod.remote() === null) await this.forgetPairing(); else flow.forget();
      return;
    }
    direct.clear();
    if (main !== null && main.lockdown) direct.refuse(main);        // the imported file holds one too
    await this.sessionLock.run(async () => {
      if (this.session !== null && this.session.direct) { this.session.close(); this.session = null; }
    });
    this.noteDirect(null);
    log('direct: its Lockdown file is removed');
  }

  /** What a route check found, for the header and Tools: whether the
   *  loopback answers, and through which app (`via`). It answers on mobile
   *  data too, where only Mobile Data Mode opens a tunnel (not through
   *  WireGuard, which stops in Airplane Mode). */
  noteRoute(why) {
    const up = why === null || why === sessionMod.MOBILE_DATA || why === sessionMod.MOBILE_DATA_WIREGUARD;
    const via = sessionMod.remote() !== null ? (up ? 'lan' : null)
      : up && !sessionMod.overrideEndpoint() ? sessionMod.loopbackKind() : null;
    Object.assign(this.i.device, { vpn: up, via, mobile: why === sessionMod.MOBILE_DATA });
    return why;
  }

  async checkRoute() {
    const why = this.noteRoute(await sessionMod.route());
    if (why) throw new sessionMod.NoRoute(why);
  }

  /** Settings' Device IP, for a LocalDevVPN whose addresses were changed; empty, or the default, for
   *  `session.LOOPBACK`. */
  async setLoopbackIp(typed) {
    const ip = state.ipv4(typed);
    if (typed.trim() && !ip) throw new Failure(`That isn't an IP address. Loopback's is ${sessionMod.LOOPBACK}.`);
    if (ip && (await sessionMod.ownAddresses()).has(ip)) throw new Failure(`${ip} is this iPhone's own address. Type the one the loopback hands back to it.`);
    state.saveSettings({ device_ip: ip === sessionMod.LOOPBACK ? '' : ip });
    Object.assign(this.i.device, { vpn: null, via: null });
  }

  /** Turn on Loopback's Check again: one quick try, then the whole route
   *  check when it answers. Why not, or null. */
  async checkLoopback() {
    if (!sessionMod.overrideEndpoint() && sessionMod.remote() === null && !(await sessionMod.vpnUp(1, true))) {
      return this.noteRoute(sessionMod.notUpWhy());
    }
    return this.noteRoute(await sessionMod.route());
  }

  /** The selected iPhone's iOS as its tunnel said it, else this one's; '' when neither can be told. */
  ios() { return this.i.device.ios || (sessionMod.remote() !== null ? '' : host.iosText()); }

  snapshotDevice() {
    return { ...this.i.device };
  }

  /** The Turn on Loopback popup (WireGuard) until the loopback answers: it
   *  closes by itself once the user turned it on and came back. Under it,
   *  what it still waits for. Where Direct Connection is set up, Loopback is
   *  the backup: the other network is suggested first, and the popup closes
   *  too once this iPhone answers there. True then. Its Cancel throws
   *  Cancelled(`cancelled`). */
  async waitForLoopback(cancelled) {
    const d = this.i.device, silent = d.direct === '' ? d.direct_why : '';
    log('device: ' + (silent ? "this iPhone doesn't answer without a VPN, and Loopback isn't on"
      : "Loopback isn't on; showing how to turn it on"));
    const started = Date.now();
    let looked = started, found = false;
    const poll = async () => {
      if (silent && Date.now() - looked >= LOOK_EVERY) {
        looked = Date.now();
        if (await this.lookDirect()) { found = true; return true; }
      }
      if (await sessionMod.vpnUp(1, true)) {
        log(`device: Loopback answers, after ${Math.round((Date.now() - started) / 1000)} s ` +
          `(${sessionMod.loopbackKind() || "an app siboot X can't tell"})`);
        return true;
      }
      const why = sessionMod.notUpWhy();
      return why === sessionMod.NO_VPN ? WAITING_LOOPBACK : why;
    };
    await this.hold({ kind: 'loopback', title: silent ? "Couldn't connect to this iPhone" : 'Turn on Loopback',
      message: silent ? silent + ' ' + OTHER_NETWORK : '' }, poll, cancelled);
    return found;
  }

  /** Where only Direct Connection reaches this iPhone and it has no address
   *  that answers: how to give it one, until it does. */
  async waitForDirect(why, cancelled) {
    log('device: ' + why);
    let looked = Date.now();
    const poll = async () => {
      if (Date.now() - looked < 1000) return 'Waiting for this iPhone to answer…';
      looked = Date.now();
      return await this.lookDirect() ? true : 'Waiting for this iPhone to answer…';
    };
    await this.hold({ title: "Couldn't connect to this iPhone", message: why, steps: DIRECT_GUIDE.steps.slice(0, 2) }, poll, cancelled);
  }

  /** The connection went away (Wi-Fi left, the VPN turned off): what to turn
   *  on, until this iPhone answers again. */
  async waitForRoute(why, cancelled) {
    const guide = routeGuide(why);
    log('device: waiting for the connection: ' + why);
    let looked = 0, said = why;
    const poll = async () => {
      if (Date.now() - looked >= LOOK_EVERY) {
        if (await this.lookDirect()) return true;
        const now = this.noteRoute(await sessionMod.route());
        if (now === null || now === sessionMod.MOBILE_DATA) return true;
        looked = Date.now(); said = now;
      }
      return said;
    };
    await this.hold({ title: guide.title, message: '', steps: guide.steps.slice(0, -1) }, poll, cancelled);
  }

  /** Before a new tunnel, in what the user started: the Turn on Loopback
   *  popup while the loopback doesn't answer. Elsewhere (a page's own load,
   *  `sibootx refresh` without the page) the route check says so instead.
   *  True when Direct Connection answers meanwhile. */
  async ensureLoopback() {
    if (sessionMod.overrideEndpoint() || sessionMod.remote() !== null || !this.mobile.canAsk()) return false;
    if (await sessionMod.vpnUp()) return false;
    return this.waitForLoopback(this.mobile.action().cancelled);
  }

  /** A live session (reused while it answers), or why there's none. `wait`
   *  false: while the iPhone's pairing service is being looked for, says how
   *  far rather than waiting (BariStore 1.3.3's). On mobile data alone, a new
   *  one asks for Mobile Data Mode first (siboot 2.2.0). Direct Connection
   *  goes before all that; `directOnly`: null when it doesn't open, rather
   *  than going through Loopback. */
  async device(wait = true, directOnly = false) {
    if (!wait && this.sessionLock.locked) {
      const pct = sessionMod.searching();
      if (pct !== null) throw new sessionMod.Searching(sessionMod.SEARCHING.replace('%d%%', pct + '%'));
    }
    return this.sessionLock.run(async () => {
      let s = this.session;
      let kept = false;
      if (s !== null) {
        try {
          this.i.device.devmode = await bounded(() => services.developerMode(s), 10, sessionMod.NO_ROUTE);
          return s;
        } catch (e) {
          log("device: the kept tunnel doesn't answer; opening a new one");
          s.close();
          this.session = null;
          kept = true;
        }
      }
      const record = flow.loadRecord();
      if (record === null) throw new NotPairedYet(notPaired());
      s = await this.openDirect(record);
      if (s === null) {
        if (directOnly) return null;
        s = await this.dial(record, wait, kept);
      }
      let values = {}, dm = null;
      try { values = await services.deviceValues(s); } catch (e) { values = {}; }
      try { dm = await services.developerMode(s); } catch (e) { dm = null; }
      const props = s.properties || {};
      const field = (k, rsd) => {
        for (const v of [values[k], props[rsd]]) if (typeof v === 'string' && v) return v;
        return '';
      };
      Object.assign(this.i.device, { devmode: dm, paired: true, udid: field('UniqueDeviceID', 'UniqueDeviceID') || s.udid,
        name: field('DeviceName', 'DeviceName') || record.peer.name, model: field('ProductType', 'ProductType') || record.peer.model,
        ios: field('ProductVersion', 'OSVersion'), imported: record.imported || '' });
      const other = sessionMod.remote();
      if (other !== null) {
        // Tools › Devices shows what the tunnel said last.
        const d = this.i.device;
        try {
          devices.remember(other.udid, { name: d.name, model: d.model, ios: d.ios, seen: Math.floor(Date.now() / 1000) });
        } catch (e) { log('devices: ' + e.message); }
      }
      // What JIT's choice needs (TXM or not): the model and iOS, as RSD says them.
      this.facts = { ProductType: props.ProductType, OSVersion: props.OSVersion };
      this.session = s;
      return s;
    });
  }

  /** A new tunnel, with the loopback on (`ensureLoopback`) and through
   *  Mobile Data Mode on mobile data alone: it asks for Airplane Mode first
   *  (`mobile.prepare`), and once more when mobile data came back between the
   *  route check and the dial. `kept`: the tunnel kept from Airplane Mode has
   *  closed. */
  async dial(record, wait = true, kept = false) {
    if (sessionMod.remote() !== null) {
      // Another iPhone, over Wi-Fi: no loopback, and Mobile Data Mode is this iPhone's.
      await this.checkRoute();
      return this.openSession(record, wait);
    }
    for (let attempt = 1; attempt <= 2; attempt++) {
      if (await this.ensureLoopback()) {
        const s = await this.openDirect(record);
        if (s !== null) return s;
        await this.ensureLoopback();
      }
      await this.mobile.prepare(kept && attempt === 1 && this.mobile.on);
      let s;
      try {
        await this.checkRoute();
        s = await this.openSession(record, wait);
      } catch (e) {
        await this.mobile.dialEnded(false);
        if (e instanceof sessionMod.RefusedOnMobileData) {
          // Mobile data came back between the check and the dial.
          if (attempt === 2 || !this.mobile.on || !this.mobile.canAsk()) throw e;
          log('Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again');
          continue;
        }
        throw e;
      }
      await this.mobile.dialEnded(true);
      return s;
    }
  }

  /** A new tunnel to the iPhone. Looking for its pairing service can take a
   *  minute or more: the install or task shows how far, and it isn't bounded;
   *  the tunnel then has 45 s. */
  async openSession(record, wait = true) {
    // An imported file may open two ways (flow.routes): the likeliest first,
    // then the other; what the first said is what's reported, unless the
    // loopback itself doesn't carry it (NoRoute), which the other wouldn't
    // change. Another iPhone's pairing is RemotePairing alone: lockdownd
    // answers through this iPhone's loopback only.
    let ways = flow.routes(record);
    if (sessionMod.remote() !== null) ways = ways.filter(w => w !== flow.LOCKDOWN);
    let first = null;
    const other = sessionMod.remote();
    for (let at = 0; at < ways.length; at++) {
      const where = ways[at] === flow.LOCKDOWN ? sessionMod.lockdownEndpoint() : await sessionMod.endpoint(pct => {
        try { this.progress(sessionMod.SEARCHING.replace('%d%%', pct + '%'), pct); } catch (e) { /* cancelled: seen next */ }
      }, wait);
      this.checkCancel();
      try {
        return await bounded(() => sessionMod.Session.open(record, where), 45, sessionMod.NO_ANSWER);
      } catch (e0) {
        let e = e0;
        if (e instanceof sessionMod.NoRoute || !(e instanceof sessionMod.OpenError)) throw e;
        // lockdownd wouldn't take it without a VPN either.
        if (ways[at] === flow.LOCKDOWN && e instanceof sessionMod.NotPaired) direct.refuse(record);
        if (other !== null && !sessionMod.overrideEndpoint()) {
          // What answered at the address kept for another iPhone may be
          // another device now (the Wi-Fi gave the address to it): the iPhone
          // is looked for by its authTag once, and opened where it is.
          const moved = await sessionMod.onNetwork(other, [[where[0], where[1]]]);
          this.checkCancel();
          if (moved !== null) {
            log(`device: ${other.udid} didn't open at ${where[0]}:${where[1]} (${e.message}); it's at ${moved[0]}:${moved[1]} now`);
            try {
              return await bounded(() => sessionMod.Session.open(record, moved), 45, sessionMod.NO_ANSWER);
            } catch (again) {
              if (again instanceof sessionMod.NoRoute || !(again instanceof sessionMod.OpenError)) throw again;
              e = again;
            }
          }
        }
        first = first || e;
        if (at + 1 < ways.length) log(`device: the ${ways[at]} route didn't open (${e.message}); trying ${ways[at + 1]}`);
      }
    }
    throw first || new sessionMod.OpenError('this pairing file holds no record siboot X can use');
  }

  async dropSession() {
    await this.sessionLock.run(async () => {
      if (this.session !== null) this.session.close();
      this.session = null;
    });
  }

  /** The device for a tool: a pairing is needed already. */
  async deviceForTool() {
    try { return await this.device(); } catch (e) {
      if (e instanceof sessionMod.NotPaired || e instanceof NotPairedYet) throw new Failure(notPaired());
      throw e;
    }
  }

  /** A new pairing: announced to Settings, the code shown when it asks (on the
   *  page, and in the Picture in Picture that keeps Node.js Lab running
   *  behind Settings). */
  /** Pairing needs Wi-Fi, mobile data or not: siboot X announces itself to
   *  Settings at the Wi-Fi address. A stand-in iPhone (SIBOOTX_DEVICE)
   *  passes, as it passes the route check (siboot 2.2.0). */
  async pairingNetwork() {
    if (sessionMod.overrideEndpoint()) return;
    const links = await netinfo.links();
    if (links.known && !links.wifi) {
      log(`pairing: not on Wi-Fi (${links.summary()})`);
      throw new Failure(PAIRING_NEEDS_WIFI, { title: 'Pairing needs Wi-Fi', action: null, steps: [
        'Join Wi-Fi and keep Loopback on.', 'Try again. siboot X pairs this iPhone once; after ' +
        'that, Mobile Data Mode (beta) works on mobile data.'] });
    }
  }

  /** A new pairing: announced to Settings, or a pairing file picked on the page (as siboot X for iSH). Below iOS
   *  27 Settings has no Pair with siboot X: this iPhone takes a pairing file only (`why`: what the popup says
   *  first). `other`: another iPhone on this Wi-Fi (Tools › Devices), announced to at `ip` too when it's given;
   *  it's kept apart (placePairing) and selected once paired. `route`: Loopback is checked too before pairing
   *  with Settings (Tools › Pairing). */
  async pairNow(other = false, ip = '', route = false, why = '') {
    // A pairing file needs no network: only pairing with Settings needs Wi-Fi (and Loopback), so that's said when
    // it's asked for.
    if (other) await this.pairingNetwork();
    if (!other && !flow.canSelfPair()) {
      // Only a pairing file (iLoader X's pairing card below iOS 27).
      const a = await this.ask('pairing', 'Import a pairing file', { message: why ||
        `iOS ${host.iosText()} can't pair with itself: that needs iOS 27. siboot X connects with a pairing file made ` +
        'on a computer instead.', steps: IMPORT_STEPS.slice(0, 3), import: true });
      if (!a || typeof a !== 'object' || typeof a.import !== 'string') throw new Cancelled('Pairing cancelled.');
      return this.importPairing(a.import, typeof a.name === 'string' ? a.name : '')[0];
    }
    let answer;
    const go = (other
      ? await this.ask('pairing', 'Pair another iPhone', { button: 'Start pairing', steps: [
        'Keep both iPhones on the same Wi-Fi, and this one in front.',
        'Tap Start pairing, then on the other iPhone open Settings › Privacy & Security › Developer Mode.',
        'Tap Pair with siboot X at the bottom, and enter its passcode.',
        'Enter the code this page shows.'], notes: [
        'Developer Mode already open on the other iPhone? Go back and open it again: it lists siboot X as it opens.',
        "Not listed there? Type the other iPhone's address (Settings › Wi-Fi › ⓘ) in Tools › Devices " +
        'and pair from there: some networks drop what siboot X announces to all.',
        'siboot X keeps its address and finds it again when it changes.',
        'Below iOS 27 an iPhone has no Pair with siboot X: import a remote pairing file made for it on a computer ' +
        'in Tools › Pairing instead, with it selected.'] })
      : (answer = await this.ask('pairing', 'Pair this iPhone', { message: why, button: 'Start pairing', import: true, steps: [
        'Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.',
        'Tap Pair with siboot X at the bottom.',
        "Enter your passcode, then the code siboot X shows (it isn't your passcode).",
        `Come back to ${host.appName()}.`], notes: [
        'No Developer Mode in Settings? It appears once pairing starts.',
        "A Picture in Picture keeps siboot X running while you're in Settings, and shows the code.",
        'No Pair with siboot X after a minute? Import a pairing file instead (from LL Pair: Developer ' +
        'Mode, SideStore or StikDebug, or one a computer made).'] }))) === true;
    if (!other && answer && typeof answer === 'object' && typeof answer.import === 'string') {
      return this.importPairing(answer.import, typeof answer.name === 'string' ? answer.name : '')[0];
    }
    if (!go) throw new Cancelled('Pairing cancelled.');
    if (!other) {
      await this.pairingNetwork();
      if (route && !await this.lookDirect()) await this.checkRoute();
    }
    const release = require('./awake').hold();
    const onEvent = (kind, value) => {
      // Shown, never thrown from.
      if (kind === 'waiting') {
        this.i.pairing = { code: null };
        this.show('Waiting for Settings');
      } else if (kind === 'code') {
        const [code, attempt] = value;
        this.i.pairing = { code };
        this.show(attempt > 1 ? 'Enter the new code in Settings' : 'Enter the code in Settings');
      } else if (kind === 'wrong') {
        this.i.pairing = { code: null };
        this.show(value ? "The code didn't match. It's siboot X's code, not your passcode. Tap Pair with siboot X again for a new "
          + `one (${value} ${value === 1 ? 'try' : 'tries'} left).` : "The code didn't match five times.");
      } else if (kind === 'suspended') {
        // The Picture in Picture was closed (or never played): the page says why Settings showed nothing.
        if (this.i.pairing !== null) this.i.pairing = { ...this.i.pairing, stopped: value };
      } else if (kind === 'paired') {
        this.show('Paired with ' + value);
      }
    };
    let record;
    const placed = {};
    const own = other ? await sessionMod.ownAddresses() : new Set();
    try {
      const store = this.local.getStore();
      record = await flow.run(onEvent, store ? store.cancel : null, { target: ip || null,
        where: other ? (r, at) => App.placePairing(r, at, placed, own) : null, other });
    } catch (e) {
      if (e instanceof flow.Failed) throw e.message === flow.CANCELLED ? new Cancelled(e.message) : new Failure(e.message);
      throw e;
    } finally {
      this.i.pairing = null;
      release();
    }
    await this.dropSession();
    if (other) {
      devices.select(placed.udid || '');
      await this.deviceChanged();
      return record;
    }
    Object.assign(this.i.device, { paired: true, udid: record.peer.udid, name: record.peer.name, model: record.peer.model,
      imported: '' });
    this.i.targets = null;
    return record;
  }

  /** Where another iPhone's pairing is kept (flow.run's `where`): this
   *  iPhone's own place when it was this iPhone that paired (it connected
   *  from one of its own addresses, `own`), else devices/<UDID>/, with the
   *  iPhone noted in the list (name, model, identifier, address). */
  static placePairing(record, ip, placed, own = new Set()) {
    if (!ip || ip.startsWith('127.') || ip === '::1' || own.has(ip)) {
      log("devices: this iPhone paired; kept as this iPhone's pairing");
      placed.udid = '';
      return flow.recordPath('');
    }
    const key = devices.validUdid(record.peer.udid) ? record.peer.udid : record.peer.identifier;
    if (!devices.validUdid(key)) throw new flow.Failed("The other iPhone didn't say who it is: pair it again.");
    const irk = Buffer.isBuffer(record.peer.altIrk) && record.peer.altIrk.length === 16 ? record.peer.altIrk.toString('hex') : '';
    devices.remember(key, { name: record.peer.name, model: record.peer.model, identifier: record.peer.identifier,
      alt_irk: irk, paired_at: Math.floor(Date.now() / 1000) });
    if (devices.validIpv4(ip)) devices.noteIp(key, ip, 'pairing');
    log(`devices: paired ${record.peer.name} (${key}) at ${ip}`);
    placed.udid = key;
    return flow.recordPath(key);
  }

  /** Another iPhone selected (or this one again): its tunnel, its lists and
   *  what the header shows start over. */
  async deviceChanged() {
    await this.dropSession();
    Object.assign(this.i.device, App.deviceAtRest(), { devmode: null, vpn: null, via: null, mobile: null });
    this.i.apps = this.i.profiles = this.i.targets = this.i.jit_apps = this.i.lc_apps = null;
    this.checkNetwork();
  }

  // --- Tools › Devices (siboot 2.10.0) ----------------------------------------------------------

  /** This iPhone (''), or another one paired: what the tunnel, the Install
   *  tab, My Apps and Tools work on. */
  async selectDevice(udid) {
    if (this.busy()) throw new Failure(BUSY);
    try { devices.select(udid); } catch (e) { throw new Failure(e.message); }
    log('devices: ' + (udid || 'this iPhone') + ' selected');
    await this.deviceChanged();
  }

  /** Tools › Devices › Pair another iPhone; at `ip` too when typed. */
  async pairOther(ip = '') {
    ip = (ip || '').trim().replace(/,/g, '.');      // the decimal keypad's comma
    if (ip && !devices.validIpv4(ip)) {
      throw new Failure("Type the other iPhone's Wi-Fi address, like 192.168.1.42 (Settings › Wi-Fi › ⓘ).");
    }
    const record = await this.pairNow(true, ip);
    if (!devices.current()) return "This iPhone paired: it's selected.";
    return `Paired with ${record.peer.name || 'it'}. It's selected: installs and tools work on it now.`;
  }

  /** Tools › Devices › Look on this Wi-Fi: the RemotePairing services that
   *  answer (session.browse). A paired iPhone is recognized by the authTag
   *  its altIRK makes (devices.which), and the address it has now is kept. */
  async findDevices() {
    const links = await netinfo.links();
    if (links.known && !links.wifi) throw new Failure('Join Wi-Fi first: siboot X looks for iPhones on it.');
    this.status('Looking for iPhones on this Wi-Fi');
    const known = devices.listed();
    const found = await sessionMod.browse(2.0, known.filter(d => d.ip).map(d => d.ip));
    const own = await sessionMod.ownAddresses();
    const thisOne = flow.loadRecord('');
    const listed = [], moved = [];
    for (const svc of found) {
      const mine = own.has(svc.ip) ||
        (thisOne !== null && devices.authTagMatches(thisOne.peer.altIrk, svc.identifier, svc.authTag || ''));
      const d = mine ? null : devices.which(svc, known);
      if (d && svc.ip !== d.ip && devices.validIpv4(svc.ip)) {
        devices.noteIp(d.udid, svc.ip, 'network');
        moved.push(d.name || d.udid);
      }
      listed.push({ identifier: svc.identifier, ip: svc.ip, port: svc.port, udid: d ? d.udid : '', name: d ? d.name : '',
        this: !!mine });
    }
    this.i.discovered = listed;
    if (moved.length) await this.dropSession();
    const others = listed.filter(x => !x.this);
    if (!others.length) return sessionMod.whyNone(sessionMod.LAST, own, host.appName());
    const text = `${others.length} other iPhone${others.length === 1 ? '' : 's'} on this Wi-Fi.`;
    return text + (moved.length ? ` New address for ${moved.join(', ')}.` : '');
  }

  /** Tools › Devices › an iPhone's address, typed (Settings › Wi-Fi › ⓘ on
   *  it): kept, then knocked on to say whether it answers there. */
  async setDeviceIp(udid, ip) {
    ip = (ip || '').trim().replace(/,/g, '.');      // the decimal keypad's comma
    const d = devices.find(udid);
    if (!d) throw new Failure('That iPhone is no longer in the list.');
    if (!devices.validIpv4(ip)) throw new Failure('Type a Wi-Fi address like 192.168.1.42 (Settings › Wi-Fi › ⓘ on the other iPhone).');
    devices.noteIp(udid, ip, 'typed');
    if (devices.current() === udid) await this.dropSession();
    const name = d.name || 'The iPhone';
    this.status('Knocking at ' + ip);
    const k = await sessionMod.knock(ip, sessionMod.PAIRING_PORT, 3);
    if (k === sessionMod.ANSWERED) return `${name} answers at ${ip}.`;
    if (k === sessionMod.CLOSED) return `Kept. Something answers at ${ip}; siboot X looks for ${name}'s pairing service there when it connects.`;
    return `Kept, but nothing answers at ${ip} yet: check that ${name} is on this Wi-Fi and unlocked.`;
  }

  /** Tools › Devices › Forget: another iPhone's pairing and lists go (the
   *  apps stay on it); this iPhone is selected when it was. */
  async forgetDevice(udid) {
    if (this.busy()) throw new Failure(BUSY);
    const was = devices.current() === udid;
    if (!devices.forget(udid)) throw new Failure('That iPhone is no longer in the list.');
    log('devices: forgot ' + udid);
    if (was) await this.deviceChanged();
  }

  // ------------------------------------------------------------ Apple

  /** The signed-in Apple ID: kept while its token lasts, the saved one renewed
   *  without a password, else a sign-in popup. */
  async apple() {
    await this.mobile.requireInternet('apple');
    return this.appleLock.run(async () => {
      if (this.applePair && this.applePair[1].tokenFresh()) return this.applePair;
      const saved = gsa.Account.load();
      if (saved !== null) {
        this.status('Signing in with the saved sign-in');
        try {
          this.applePair = await gsa.resume();
          return this.applePair;
        } catch (e) {
          log(`apple: the saved sign-in didn't work (${e.message}); asking for the password`);
        }
      }
      return this.signIn(saved ? saved.email : this.only);
    });
  }

  async askCode(prompt) {
    const v = await this.ask('code', 'Verification code', { message: prompt.message,
      options: prompt.options.map(([value, label]) => `${value}\t${label}`) });
    return typeof v === 'string' ? v : null;
  }

  /** Asks for a password and signs in as whichever Apple ID is typed, which is the one in use from then on (as `only`,
   *  where that one has to sign its apps). Another one's sign-in waits in its folder, and is back when this one fails.
   *  With `appleLock`. */
  async signIn(shown) {
    const answer = await this.ask('signin', this.only ? 'Sign in again' : 'Sign in with your Apple ID', {
      message: 'Your password goes only to Apple and is never saved.', email: shown, only: !!this.only });
    if (!answer || typeof answer !== 'object') throw new Cancelled('Sign-in cancelled.');
    const email = this.only || String(answer.email || '').trim().toLowerCase();
    const password = String(answer.password || '');
    if (!email || !password) throw new Cancelled('Sign-in cancelled.');
    const before = accounts.inUse(), other = email !== before && Boolean(before || accounts.known(email));
    if (other) accounts.changeTo(email);
    let pair;
    try {
      try {
        pair = await gsa.login(email, password, p => this.askCode(p), t => this.status(t), sources.client());
      } catch (e) {
        if (e instanceof gsa.Cancelled) throw new Cancelled('Sign-in cancelled.');
        throw e;
      }
      this.typed = [pair[1].email, password];
      try { pair[1].save(); } catch (e) { throw new Failure(`Signed in, but the sign-in couldn't be kept: ${e.message}`); }
    } catch (e) {
      if (other && before) accounts.changeTo(before, false);
      throw e;
    }
    if (other) this.forgetAccountView();
    this.showAccount();
    this.applePair = pair;
    return pair;
  }

  portal(apple) { return new portalMod.Portal(apple[0], apple[1]); }

  /** The team that signs: saved, or asked once when Apple lists several. */
  async team(apple) {
    const saved = savedTeam();
    if (saved && saved[2] !== null) return new portalMod.Team(saved[0], saved[1], '', saved[2]);
    this.status('Reading your developer teams');
    const teams = await this.portal(apple).teams();
    if (!teams.length) throw new Failure('This Apple ID has no developer team.');
    let team = teams[0];
    if (teams.length > 1) {
      const labels = teams.map(t => `${t.free ? 'Free' : 'Paid'} · ${t.name} (${t.id})`);
      const pick = await this.choose('Which team signs?', "Free teams' apps last 7 days, paid teams' a year.", labels);
      if (!labels.includes(pick)) throw new Cancelled('Cancelled.');
      team = teams[labels.indexOf(pick)];
    }
    try { state.writePrivate(state.path('team'), `${team.id}\n${team.name}\n${team.free ? 'free' : 'paid'}`); } catch (e) { /* asked again */ }
    this.showAccount();
    return team;
  }

  /** What iLoader X, SideStore, AltStore and Madeira take over with a sign-in; `opensSignedIn`: a store that does, with
   *  SignInCourier. `given`: what it opens signed in with (`courier.Choice`), or, for Madeira, the sign-in it goes on
   *  with. */
  async signInHandoff(apple, team, cert, opensSignedIn = false, given = null) {
    const [gs, account] = (given instanceof courier.Choice ? given.signIn : given) || apple;
    let [identifier, adiPb, server, serial] = await gs.lock.run(async () => [gs.anisette.keychainId, gs.anisette.adiPb, gs.anisette.server,
      gs.anisette.madeWith || '']);
    if (server === anisette.ON_DEVICE) {
      // Its identity only works with this iPhone's own engine: what's left is for a store that takes the password.
      log('handoff: the token stays in siboot X, its anisette is made on this iPhone');
      identifier = adiPb = Buffer.alloc(0);
    }
    if (!(adiPb && adiPb.length) && !opensSignedIn) return null;
    // The servers that take this identity (iLoader X's sameLibrary).
    const servers = anisette.sameLibrary(server);
    let data;
    try { data = p12.pkcs12(cert.der, cert.key, cert.machineId, 'siboot X'); } catch (e) {
      log('handoff: no .p12 for the sign-in: ' + e.message);
      return null;
    }
    const s = new handoff.SignIn(account.email, account.adsid, team.id, account.xcodeToken, Math.floor(account.xcodeExpiryMs / 1000),
      data, cert.machineId, identifier, adiPb || Buffer.alloc(0), servers);
    s.anisetteSerial = serial;
    if (opensSignedIn) {
      const p = this.portal(apple);
      s.password = (given && given.password) || '';
      s.teamName = team.name; s.teamType = await p.teamType(team); s.developer = await p.developer(team.id);
    }
    return s;
  }

  /** The password typed for `account` since siboot X opened, when a store may have it without asking (Settings); it's
   *  nowhere but in memory. */
  storePassword(account) { return state.settings().store_password ? this.typedPassword(account) : ''; }

  typedPassword(account) { return this.typed && this.typed[0] === account.email ? this.typed[1] : ''; }

  /** The password of `account`, typed; '' when it's cancelled. */
  async askPassword(account, title, message) {
    const answer = await this.ask('signin', title, { message, email: account.email, only: true });
    return answer && typeof answer === 'object' ? String(answer.password || '') : '';
  }

  /** The password for a store that signs in with nothing else, checked with Apple; '' when it's to ask for it itself. */
  async passwordFor(apple, name) {
    const [gs, account] = apple;
    let password = this.storePassword(account);
    if (password) return password;
    if ((await this.ask('confirm', 'Open it signed in?', { message: `${name} signs in only with your Apple ID's password. siboot X can `
      + `put it in its Keychain, where ${name} would keep it anyway. siboot X doesn't save it.`, button: 'Hand it over',
      cancel: 'It asks for it itself' })) !== true) return '';
    password = this.typedPassword(account);
    let message = "It goes to Apple, to check it, and to the store you're installing.";
    for (let i = 0; i < 3; i++) {
      password = password || await this.askPassword(account, `Your password, for ${name.replace('This', 'this')}`, message);
      if (!password) return '';
      this.status('Checking the password with Apple');
      try { await gsa.srpLogin(gs, account.email, password); } catch (e) {
        if (e instanceof gsa.WrongPassword) {
          log('store sign-in: ' + e.message);
          password = ''; message = e.message;
          continue;
        }
        log("store sign-in: the password couldn't be checked: " + e.message);
      }
      this.typed = [account.email, password];
      return password;
    }
    return '';
  }

  /** The sign-in `name` goes on with by itself (storelogin.js): siboot X's own where it fits, the one made for it
   *  before, or one made now; null when it's to ask for the Apple ID itself. */
  async storeSignIn(apple, kind, name) {
    const account = apple[1];
    this.status(`Looking for a sign-in ${name} can use`);
    if (await storelogin.fits(apple[0], kind, sources.client())) return apple;
    const kept = await storelogin.resume(account.email, kind);
    if (kept !== null) return kept;
    let password = this.typedPassword(account), message = 'Your password goes only to Apple and is never saved.';
    if ((await this.ask('confirm', `Sign in for ${name}?`, { message: `${name} can't use siboot X's own sign-in, so it needs one of its `
      + `own to open signed in. ${password ? '' : message + ' '}Apple sends a code, and it's asked for only this once. Without it, the `
      + 'app is installed all the same and asks for your Apple ID when it opens.', button: `Sign in for ${name}`, cancel: 'Not now' })) !== true) return null;
    for (let i = 0; i < 3; i++) {
      password = password || await this.askPassword(account, `Sign in for ${name}`, message);
      if (!password) return null;
      try {
        const made = await storelogin.login(account.email, password, p => this.askCode(p), t => this.status(t), sources.client(), kind);
        this.typed = [account.email, password];
        return made;
      } catch (e) {
        if (e instanceof gsa.Cancelled) return null;
        log('store sign-in: ' + e.message);
        if (e instanceof gsa.WrongPassword) { this.typed = null; password = ''; message = e.message; continue; }
        this.storeNote = `Couldn't sign in for ${name} (${e.message}), so it asks for your Apple ID when it opens. Install it again to `
          + 'try once more.';
        return null;
      }
    }
    return null;
  }

  /** How apps are signed now: [sign(ipa, build, opts, kept) → Prepared, the team,
   *  the enterprise certificate or null]. With an enterprise certificate
   *  nothing is asked of Apple; else the Apple ID signs in and what Apple has
   *  for it is read once, for every app the task signs. */
  async signer() {
    const ent = enterprise.load();
    if (ent !== null) {
      const sign = async (ipa, build, opts, kept = null) => {
        try { return await enterprise.sign(ent, ipa, build, opts, t => this.status(t), (t, p) => this.progress(t, p), this.ios(), kept); } catch (e) {
          throw signingError(e) ? signFailure(e) : e;
        }
      };
      Object.assign(sign, { team: ent.team, enterprise: ent });
      return [sign, ent.team, ent];
    }
    const apple = await this.apple();
    const team = await this.team(apple);
    const ctx = this.context(apple, team);
    let sh;
    try { sh = await install.shared(ctx); } catch (e) { throw signingError(e) ? signFailure(e) : e; }
    const record = flow.loadRecord();
    const sign = async (ipa, build, opts, kept = null) => {
      try { return await install.sign(ctx, sh, ipa, build, record, opts, this.ios(), kept); } catch (e) {
        throw signingError(e) ? signFailure(e) : e;
      }
    };
    Object.assign(sign, { ctx, sh, team: team.id, enterprise: null });
    return [sign, team.id, null];
  }

  context(apple, team) {
    const d = this.i.device;
    return new install.Context(this.portal(apple), team, d.udid, d.name || 'iPhone', (t, m, o) => this.choose(t, m, o),
      t => this.status(t), (t, p) => this.progress(t, p));
  }

  // ------------------------------------------------------------ Install

  chooseBuild(build, channel) {
    const offered = catalog.channels(build, this.i.madeira_stable === true);
    channel = offered.includes(channel) ? channel : offered[0];
    this.i.choice = { build, channel, version: null };
    this.i.versions = null;
    if (!this.i.run.running) this.i.run = App.run(build);
    if (build === catalog.MADEIRA) {
      catalog.madeiraStableReleased().then(released => { this.i.madeira_stable = released; }, () => {});
    }
  }

  chooseVersion(index) {
    let picked = null;
    if (index !== null && this.i.versions && Array.isArray(this.i.versions[1])) {
      const listed = this.i.versions[1];
      picked = index >= 0 && index < listed.length ? listed[index] : null;
    }
    if (this.i.choice) this.i.choice.version = picked;
  }

  choiceNow() { return { ...(this.i.choice || { build: catalog.ILOADERX, channel: catalog.STABLE, version: null }) }; }

  loadVersions() {
    const c = this.choiceNow();
    const ios = this.i.device.ios || '27.0';
    this.i.versions = null;
    const key = `${c.build}|${c.channel}`;
    return catalog.versions(c.build, c.channel, ios).then(listed => listed, e => (e instanceof catalog.CatalogError ? e.message : words(e)))
      .then(listed => { this.i.versions = [key, listed]; });
  }

  /** Keeps an IPA as Custom. One that just came in (downloads/Custom.part) is read for what it is first, and takes the
   *  last import's place only when it's an app: anything else leaves that one where it is. */
  setCustom(p) {
    const arrived = path.basename(p) === CUSTOM_PART;
    let peek, names;
    try { peek = bundle.peek(p); names = bundle.names(p); } catch (e) {
      if (arrived) remove(p);
      throw e;
    }
    if (arrived) {
      const dest = path.join(path.dirname(p), 'Custom.ipa');
      fs.renameSync(p, dest);
      p = dest;
    }
    const sidestoreInside = names.some(n => n.includes('/Frameworks/SideStoreApp.framework/') || n.includes('/Frameworks/SideStore.framework/'));
    const [extensions, removable] = bundle.extensionCounts(names);
    const custom = { path: p, name: peek.name, bundle_id: peek.id, version: peek.version, size: fs.statSync(p).size,
      recognized: catalog.recognize(peek.id, sidestoreInside), extensions, removable };
    this.i.custom = custom;
    this.i.custom_source = null;
    this.i.choice = { build: catalog.CUSTOM, channel: catalog.STABLE, version: null };
    return custom;
  }

  /** `url` downloaded as downloads/Custom.ipa, checked to be an IPA (and
   *  against `sha256` when given), and kept as Custom. */
  async downloadedCustom(url, sha256 = '') {
    await this.mobile.requireInternet('download');
    const d = catalog.downloadsDir();
    fs.mkdirSync(d, { recursive: true });
    const part = path.join(d, CUSTOM_PART);
    const [, sha] = await catalog.fetch(url, part, this.downloading());
    if (sha256 && sha256.toLowerCase() !== sha) {
      remove(part);
      throw new Failure("The download doesn't match its source's checksum.");
    }
    if (!catalog.isZip(part)) {
      remove(part);
      throw new Failure("That link isn't an IPA.");
    }
    return this.setCustom(part);
  }

  async customFromLink(url) {
    if (!/^https?:\/\//.test(url)) throw new Failure("Paste the IPA's full https:// link.");
    const custom = await this.downloadedCustom(url);
    return `${custom.name || 'The IPA'} is ready to install.`;
  }

  /** `install PATH`: an IPA on this iPhone (Node.js Lab's files, or a folder it was given), copied as
   *  downloads/Custom.ipa and kept as Custom. The file itself stays where it is. */
  async customFromPath(p) {
    if (!p || !isFile(p)) throw new Failure(`There's no file at ${p || 'that path'}.`);
    if (!catalog.isZip(p)) throw new Failure(`${path.basename(p)} isn't an IPA.`);
    const d = catalog.downloadsDir();
    fs.mkdirSync(d, { recursive: true });
    const dest = path.join(d, 'Custom.ipa'), part = path.join(d, CUSTOM_PART), came = path.resolve(p) !== path.resolve(dest);
    if (came) {
      this.status(`Copying ${path.basename(p)}`);
      try { fs.copyFileSync(p, part); } catch (e) {
        remove(part);
        throw new Failure(`siboot X can't copy ${path.basename(p)}: ${e.message}`);
      }
    }
    let custom;
    try { custom = this.setCustom(came ? part : dest); } catch (e) {
      throw new Failure(`${path.basename(p)} isn't an IPA siboot X can read: ${words(e)}`);
    }
    return `${custom.name || 'The IPA'} is ready to install.`;
  }

  /** A custom IPA once installed, kept under a name of its own: the next one
   *  picked would take downloads/Custom.ipa's place, and a refresh that signs
   *  the app again needs this one. Listed with the other downloads. */
  keepCustom(prepared) {
    const src = this.i.custom ? this.i.custom.path : '';
    const dest = path.join(catalog.downloadsDir(), `Custom (${prepared.originalId.replace(/\//g, '-')}).ipa`);
    if (!src || !isFile(src)) return src;
    if (path.resolve(src) !== path.resolve(dest)) {
      try { fs.renameSync(src, dest); } catch (e) {
        log(`install: ${prepared.name} stays at ${src} (${e.message})`);
        return src;
      }
      if (this.i.custom && this.i.custom.path === src) this.i.custom.path = dest;
    }
    catalog.keepInfo(dest, { build: catalog.CUSTOM, channel: catalog.STABLE, version: prepared.version, key: '',
      size: fs.statSync(dest).size, sha256: '', name: prepared.name });
    return dest;
  }

  setStep(key, st) {
    for (const s of this.i.run.steps) if (s.key === key) s.state = st;
  }

  startInstall() {
    const c = this.choiceNow();
    const custom = this.i.custom;
    if (c.build === catalog.CUSTOM && custom === null) throw new Failure('Choose an IPA first.');
    const started = this.start();
    if (started === null) throw new Failure(BUSY);
    const [number, cancel] = started;
    const name = c.build === catalog.CUSTOM ? custom.name : catalog.SHORT[c.build];
    this.i.run = Object.assign(App.run(c.build), { build: c.build, name, running: true });
    this.i.task = null;
    const run = async () => {
      markTask(name, 'install', c.build);
      const mobile = this.mobile.begin('Install', false, 'Install cancelled.');
      try {
        let done = null, error = null, guide = null;
        try { done = await this.installRun(c, custom); } catch (e) {
          if (e instanceof Failure) { error = e.message; guide = e.guide; } else error = words(e);
        }
        await this.mobile.finish(mobile);
        if (this.job !== number || cancel.isSet()) { log('install: ended after its cancel'); return; }
        const r = this.i.run;
        Object.assign(r, { running: false, progress: null });
        if (error === null) {
          log('install: done: ' + done.title);
          r.done = done;
        } else {
          log('install: stopped: ' + error);
          // A cancel (a popup closed) isn't a failure: the step is left undone.
          const st = error.endsWith('cancelled.') ? PENDING : FAILED;
          const s = r.steps.find(x => x.state === ACTIVE || x.state === WAITING);
          if (s) s.state = st;
          r.error = error; r.guide = guide;
        }
        this.i.question = null; this.i.pairing = null;
      } finally {
        markTask(null, null);
        this.working = false;
      }
    };
    this.running = this.local.run({ cancel }, run).catch(e => log('install: ' + words(e)));
  }

  cancelInstall() {
    const r = this.i.run;
    if (r.running) {
      Object.assign(r, { running: false, progress: null, error: 'Install cancelled.' });
      for (const s of r.steps) if (s.state === ACTIVE || s.state === WAITING) s.state = PENDING;
      if (this.current !== null) this.current.set();
    }
    this.i.pairing = null;
    this.closeQuestions();
    log('install: cancelled');
  }

  /** The IPA of one of iLoader X's builds: the newest (or the version picked
   *  under Advanced), downloaded unless it's kept already. When the newest
   *  can't be asked for (GitHub blocked, or no internet), the copy kept from
   *  an earlier install is installed. [path, Release or null] */
  async getBuild(build, c, ios) {
    await this.mobile.requireInternet('download');
    ios = ios || '27.0';
    this.status('Finding the newest ' + catalog.NAMES[build]);
    let release = c.version;
    if (release === null || release === undefined) {
      try { release = await catalog.latest(build, c.channel, ios); } catch (e) {
        if (!(e instanceof catalog.CatalogError)) throw e;
        const keptAt = catalog.keptPath(build, c.channel);
        const k = catalog.kept(keptAt);
        if (k) {
          log(`install: ${e.message}; installing the kept ${catalog.NAMES[build]} ${k.version}`);
          return [keptAt, null];
        }
        throw new Failure(`${e.message} Where GitHub is blocked: turn Loopback off, connect the VPN that reaches ` +
          `GitHub, and tap Install. siboot X gets ${catalog.SHORT[build]} first, then asks for Loopback.`);
      }
    }
    const dest = catalog.keptPath(build, c.channel, c.version ? c.version.version : null);
    const name = catalog.SHORT[build];
    const p = await catalog.download(build, c.channel, release, dest, this.downloading(name + ' · '));
    return [p, release];
  }

  /** Settings › Backup connection › Pause to switch VPNs (SideInstaller
   *  2.7.0): iOS runs one VPN at a time, so where Apple is only reached
   *  through another, the install waits here while the user turns it on in
   *  Loopback's place. Nothing to switch with Direct Connection, for another
   *  iPhone, or when nothing comes from the internet (`online`). Whether it
   *  paused. */
  async switchVpn(session, online) {
    if (!online || this.headless || !state.settings().pause_vpn || sessionMod.remote() !== null || (session && session.direct)) return false;
    this.setStep('signin', WAITING);
    log('install: paused to switch VPNs');
    if (!await this.guide('Switch to your VPN', [
      'Turn on the VPN that reaches Apple. iOS turns Loopback off by itself.',
      'Come back here and tap Continue.'], [
      'siboot X signs in, downloads and signs, then asks for Loopback again.'], 'Continue')) throw new Cancelled('Install cancelled.');
    return true;
  }

  /** The session the app goes over, once it's signed: the one kept while it
   *  answers, else a new one. A connection that went away meanwhile is waited
   *  for, not the end of the install. `away`: the VPN was switched, so its
   *  tunnel is gone. */
  async stillThere(session, away) {
    if (away) await this.dropSession();
    for (let waited = false; ;) {
      try { return await this.device(); } catch (e) {
        if (!(e instanceof sessionMod.OpenError) || e instanceof sessionMod.NotPaired) throw e;
        this.checkCancel();
        const alone = recordAlone();
        if (waited || this.headless || !(alone || e instanceof sessionMod.NoRoute) || (alone && (await this.lookDirect() || direct.held()))) {
          throw new Failure(`The connection to this iPhone was lost (${e.message}). Try again.`);
        }
        waited = true;
        this.setStep('install', WAITING);
        if (alone) await this.waitForDirect(e.message, 'Install cancelled.');
        else await this.waitForRoute(e.message, 'Install cancelled.');
        this.setStep('install', ACTIVE);
      }
    }
  }

  async installRun(c, custom) {
    const build = c.build;

    // 1 · Turn on Loopback (WireGuard, or LocalDevVPN where it's still
    // installed). Where GitHub is blocked it's reached only through another
    // VPN, and iOS runs one VPN at a time: while Loopback isn't on, the IPA is
    // got first (step 5, early), then Loopback is asked for.
    this.setStep('network', ACTIVE);
    this.status('Checking the connection');
    let asked = false, early = null, directUp;
    // Without a VPN first (Direct Connection): Loopback isn't asked for when it opens.
    for (let waited = false; ;) {
      try { directUp = await this.directOpens(); break; } catch (e) {
        if (!(e instanceof sessionMod.OpenError)) throw e;
        if (e instanceof sessionMod.NotPaired) { directUp = true; break; }     // another pairing file is asked for at step 2
        // It answered and didn't open: nothing to wait for (`held`).
        if (waited || this.headless || await this.lookDirect() || direct.held()) throw new Failure(e.message, DIRECT_GUIDE);
        waited = true;
        this.setStep('network', WAITING);
        await this.waitForDirect(e.message, 'Install cancelled.');
        this.setStep('network', ACTIVE);
      }
    }
    while (!directUp) {
      const why = this.noteRoute(await sessionMod.route());
      // On mobile data alone, step 3 asks whether to use Mobile Data Mode.
      if (why === null || why === sessionMod.MOBILE_DATA) break;
      if ((why === sessionMod.NO_VPN || why === sessionMod.WIREGUARD_TAKEN) && !asked) {
        asked = true;
        if (build !== catalog.CUSTOM) {
          this.setStep('download', ACTIVE);
          try {
            early = await this.getBuild(build, c, this.i.device.ios);
            this.setStep('download', DONE);
          } catch (e) {
            if (e instanceof Cancelled) throw e;
            // Tried again at step 5, once Loopback is on.
            log('install: no download before Loopback: ' + words(e));
            this.setStep('download', PENDING);
          }
        }
        this.setStep('network', WAITING);
        const found = await this.waitForLoopback('Install cancelled.');
        this.setStep('network', ACTIVE);
        if (found) {
          try { directUp = await this.directOpens(); } catch (e) {
            throw e instanceof sessionMod.OpenError ? new Failure(e.message, DIRECT_GUIDE) : e;
          }
          asked = directUp;
        }
        continue;
      }
      throw new Failure(why, routeGuide(why));
    }
    this.setStep('network', DONE);

    // 2 · Get pairing file, 3 · Open the device link.
    let pairedNow = false, session, why = '';
    for (;;) {
      if (flow.loadRecord() === null) {
        // Below iOS 27 this iPhone's popup takes a pairing file only (pairNow).
        this.setStep('pair', WAITING);
        const other = sessionMod.remote();
        await this.pairNow(other !== null, (other || {}).ip || '', false, why);
        pairedNow = true;
      }
      this.setStep('pair', DONE);
      this.setStep('connect', ACTIVE);
      this.status('Opening the device link');
      // An iPhone paired just now starts its pairing service then: looked for again a few times.
      let last = null, s = null;
      for (let attempt = 0; attempt < (pairedNow ? 3 : 1); attempt++) {
        if (attempt) { await sleep(3000); this.checkCancel(); }
        try { s = await this.device(); last = null; break; } catch (e) {
          if (e instanceof sessionMod.OpenError || e instanceof NotPairedYet) last = e; else throw e;
        }
      }
      if (last === null) { session = s; break; }
      const record = last instanceof sessionMod.NotPaired ? flow.loadRecord() : null;
      if (record && record.imported && pairedNow) {
        // A file imported just now that this iPhone refuses: made for another one.
        throw new Failure(IMPORTED_REFUSED.replace('%s', record.imported), IMPORT_GUIDE);
      }
      if (last instanceof sessionMod.NotPaired && !pairedNow) {
        if (record && record.imported) {
          // Below iOS 27 another file is asked for; from it on, Settings pairs it.
          log(`install: the iPhone doesn't take the imported pairing file (${record.imported})`);
          if (!flow.canSelfPair()) why = IMPORTED_REFUSED.replace('%s', record.imported);
          imported.clear();
        } else {
          log('install: the iPhone no longer takes the saved pairing; pairing again');
          remove(flow.recordPath());
        }
        this.setStep('connect', PENDING);
        continue;
      }
      if (last instanceof sessionMod.LockdownClosed) throw new Failure(last.message, IMPORT_GUIDE);
      if (last instanceof sessionMod.NoRoute) throw new Failure(last.message);
      if (recordAlone()) throw new Failure(last.message, DIRECT_GUIDE);
      const other = sessionMod.remote();
      if (other !== null) {
        throw new Failure(`Couldn't reach ${sessionMod.remoteName(other)} (${last.message}). Keep both iPhones on the same Wi-Fi and try again.`);
      }
      throw new Failure(`Couldn't reach this iPhone (${last.message}). Check Loopback and try again.`);
    }
    const { devmode, ios } = this.i.device;
    if (devmode === false) {
      throw new Failure(DEVMODE_OFF, { title: 'Turn on Developer Mode', action: ['Show Developer Mode in Settings', 'devmode_show'], steps: [
        'Turn on Settings › Privacy & Security › Developer Mode.',
        'The iPhone restarts. Unlock it and tap Turn On.',
        `Open siboot X in ${host.appName()} and install again.`] });
    }
    const need = catalog.minimumIos(build);
    const have = catalog.versionNumbers(ios);
    if (need && have && have.length && have[0] < need) throw new Failure(`${catalog.NAMES[build]} needs iOS ${need} or later.`);
    this.setStep('connect', DONE);

    // 4 · Sign in to Apple ID (not with an enterprise certificate: it and its
    // profile sign without Apple).
    const ent = enterprise.load();
    const away = await this.switchVpn(session, ent === null || (build !== catalog.CUSTOM && early === null));
    this.setStep('signin', ACTIVE);
    let apple = null, sh = null, team;
    if (ent !== null) {
      team = new portalMod.Team(ent.team, ent.teamName, 'enterprise', false);
      log('install: signing with the enterprise certificate ' + ent.name);
    } else {
      // Mobile Data Mode: Airplane Mode off before the sign-in (siboot 2.2.0).
      await this.mobile.requireInternet('install');
      apple = await this.apple();
      team = await this.team(apple);
    }
    this.setStep('signin', DONE);

    // 5 · Download (done already when it came before Loopback).
    this.setStep('download', ACTIVE);
    let ipa, release;
    if (build === catalog.CUSTOM) [ipa, release] = [custom.path, null];
    else if (early !== null) [ipa, release] = early;
    else [ipa, release] = await this.getBuild(build, c, ios);
    this.setStep('download', DONE);

    // 6 · Sign the app.
    this.setStep('sign', ACTIVE);
    let record = flow.loadRecord();
    const known = build === catalog.CUSTOM ? (custom || {}).recognized || null : build;
    let ctx = null, given = null;
    this.storeNote = '';
    if (ent === null) {
      ctx = this.context(apple, team);
      given = ctx.courier = new courier.Choice(state.settings().store_sign_in,
        () => this.storeSignIn(apple, storelogin.SIDESTORE, 'SideStore'), name => this.passwordFor(apple, name));
      try { sh = await install.shared(ctx); } catch (e) { throw signingError(e) ? signFailure(e) : e; }
    }
    if (build === catalog.CUSTOM && ent === null) {
      const cost = install.appIdCost(sh, custom.bundle_id, team);
      if (cost) {
        const [n, left, next] = cost;
        this.setStep('sign', WAITING);
        const when = next ? ` Another frees up on ${day(next)}.` : '';
        if (!(await this.confirm('Use an App ID?', `${custom.name} uses ${n} of your ${left} App IDs left this week.${when}`, 'Install'))) {
          throw new Cancelled('Install cancelled.');
        }
        this.setStep('sign', ACTIVE);
      }
    }
    let opts = this.installOptions();
    const kept = this.customizer.kept(build);
    const signed = async o => {
      try {
        return ent ? await enterprise.sign(ent, ipa, known, o, t => this.status(t), (t, p) => this.progress(t, p), this.ios(), kept,
          // With no Apple ID there's no sign-in to give a store, but it keeps its settings.
          new courier.Choice(state.settings().store_sign_in, () => null, () => ''))
          : await install.sign(ctx, sh, ipa, known, record, o, this.ios(), kept);
      } catch (e) { throw signingError(e) ? signFailure(e) : e; }
    };
    let prepared = await signed(opts);
    if (prepared.build === catalog.MADEIRA && ent === null && handoff.MADEIRA_SIGNING_KEY in prepared.info) {
      given = await this.storeSignIn(apple, storelogin.MADEIRA, 'Madeira');
    }
    this.setStep('sign', DONE);

    // 7 · Install.
    this.setStep('install', ACTIVE);
    this.checkCancel();
    session = await this.stillThere(session, away);
    try {
      [prepared, opts] = await this.installOrAsk(session, prepared, opts, ent, signed);
    } catch (e) {
      if (e instanceof install.InstallError) throw new Failure(e.message);
      throw e;
    }
    this.setStep('install', DONE);
    session = this.session || session;       // a lost answer opened the tunnel again

    // 8 · Finish setup.
    this.setStep('finish', ACTIVE);
    this.status('Handing over the pairing');
    const notes = this.storeNote ? [this.storeNote] : [];
    if (prepared.build && record !== null) {
      let signIn = null;
      if (!ent && (prepared.opensSignedIn
          || [catalog.ILOADERX, catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA].includes(prepared.build))) {
        signIn = await this.signInHandoff(apple, team, sh.cert, prepared.opensSignedIn, given);
      }
      if (signIn === null && prepared.build === catalog.ILOADERX && ent === null) {
        // iLoader X takes only the certificate, which needs no anisette identity.
        signIn = certificateOnly(team.id, sh.cert);
      }
      // iLoader X takes a lockdown record alone.
      if (prepared.build !== catalog.ILOADERX) record = await this.withRemoteRecord(session, record);
      const what = new handoff.Signed(prepared.info, prepared.source, prepared.sidestoreExecutable || prepared.executable,
        prepared.opensSignedIn, prepared.takesToken, this.ios(), prepared.carriesLibrary);
      try {
        notes.push(...(await handoff.handOver(session, prepared.build, prepared.bundleId, record, what, signIn)).notes);
      } catch (e) {
        if ([catalog.SIDESTORE, catalog.LIVECONTAINER].includes(prepared.build)) {
          throw new Failure(`${prepared.name} is installed, but couldn't be given the pairing file (${e.message}). Write it from Tools › Pairing.`);
        }
        notes.push(`Couldn't give ${prepared.name} the pairing file (${e.message}).`);
      }
    }
    if (prepared.watchApps && prepared.watchApps.length) notes.push("Its Apple Watch app was left out: a sideloaded app can't put one on the Watch.");
    if (build === catalog.CUSTOM) ipa = this.keepCustom(prepared);
    const first = install.installed().every(e => e.team !== team.id);
    const source = build === catalog.CUSTOM ? (this.i.custom_source || {}) : {};
    install.remember(new install.Installed({ bundle_id: prepared.bundleId, original_id: prepared.originalId, name: prepared.name,
      version: prepared.version, build: prepared.build || '', channel: source.channel !== undefined ? source.channel : c.channel,
      ipa, team: team.id, cert_serial: prepared.certSerial, expires: prepared.expires, installed_at: install.now(),
      source_url: source.url || '', origin: source.origin || '', store_key: source.key || '', options: opts,
      jit_requests: prepared.requests, jit_read: true, ext_ids: prepared.extIds, shown_version: prepared.shownVersion }));
    try { kept.copyTo(customize.ofInstalled(prepared.bundleId)); } catch (e) {
      log("install: what was customized isn't kept for a refresh: " + e.message);
    }
    if (opts.increasedMemory && !prepared.increasedMemory && prepared.build !== catalog.MADEIRA && !install.STORES.includes(prepared.special)) {
      notes.push(memoryNote(prepared));
    }
    // New App IDs, maybe: My Apps › App IDs reads them again.
    this.i.apps = this.i.profiles = this.i.targets = this.i.jit_apps = this.i.app_ids = null;
    this.setStep('finish', DONE);
    if (release !== null) log(`install: ${catalog.NAMES[build]} ${release.version} installed as ${prepared.bundleId}`);
    let lcCertificate = null;
    if (prepared.build === catalog.LIVECONTAINER || prepared.originalId === 'com.kdt.livecontainer') {
      try {
        if (ent !== null) {
          const password = nodeCrypto.randomBytes(8).toString('hex');
          lcCertificate = livecontainerCertificateUrl(p12.pkcs12(ent.certDer, ent.key, password, 'siboot X'), password);
        } else {
          lcCertificate = livecontainerCertificateUrl(p12.pkcs12(sh.cert.der, sh.cert.key, sh.cert.machineId, 'siboot X'), sh.cert.machineId);
        }
      } catch (e) { log('install: no certificate link for LiveContainer: ' + e.message); }
    }
    const other = sessionMod.remote();
    if (other !== null) {
      // On another iPhone: it's opened (and LiveContainer given its certificate) there, not from here.
      const name = sessionMod.remoteName(other);
      notes.push(`Installed on ${name}: open it there${first ? ', after trusting it in Settings › General › VPN & Device Management' : ''}.`);
      return { title: `${prepared.name} is installed on ${name}`, notes, trust: first, open: null, lc_certificate: null, device: name };
    }
    return { title: `${prepared.name} is installed`, notes, trust: first,
      open: prepared.build ? catalog.URL_SCHEMES[prepared.build] || null : null, lc_certificate: lcCertificate };
  }

  // ------------------------------------------------------------ Tools

  /** Tools › Sideloaded apps: apps installed with a profile, each with the
   *  profile that expires last. */
  async loadApps() {
    const s = await this.deviceForTool();
    this.status("Reading the iPhone's apps and profiles");
    const apps = await services.installedApps(s);
    let profiles = [];
    try { profiles = (await services.profiles(s)).map(p => bundle.profilePlist(p)); } catch (e) {
      log(`apps: no profiles (${e.message})`);
      profiles = [];
    }
    install.notePlaces(apps);
    const kept = forgetMissing(install.installed(), apps.map(a => text(a, 'CFBundleIdentifier')));
    const listed = [];
    for (const a of apps) {
      if (a.ProfileValidated !== true || text(a, 'SignerIdentity') === 'Apple iPhone OS Application Signing') continue;
      const bid = text(a, 'CFBundleIdentifier');
      const appId = text(a.Entitlements, 'application-identifier');
      let expires = 0;
      for (const p of profiles) {
        const pid = text(p.Entitlements, 'application-identifier');
        if (pid && (pid === appId || pid.endsWith('.' + bid) || (pid.endsWith('*') && appId.startsWith(pid.slice(0, -1))))) {
          expires = Math.max(expires, unixOf(p.ExpirationDate));
        }
      }
      const rec = kept.find(e => e.bundle_id === bid) || null;
      listed.push({ bundle_id: bid, name: displayName(a), version: text(a, 'CFBundleShortVersionString'), app_id: appId,
        expires, refreshable: rec !== null, by_siboot: rec !== null, build: rec ? rec.build : '', original_id: rec ? rec.original_id : '' });
    }
    listed.sort((x, y) => x.expires - y.expires || (x.name < y.name ? -1 : x.name > y.name ? 1 : 0));
    syncExpiry(kept, listed);
    this.i.apps = listed;
    return '';
  }

  /** Tools › Profiles: every provisioning profile on the iPhone, with the apps it covers and
   *  whether it can go (`profileRows`). A free Apple ID leaves one behind for each app deleted on the Home
   *  Screen and for each week's refresh, and expired ones stay too. */
  async loadProfiles() {
    const s = await this.deviceForTool();
    this.status("Reading the iPhone's profiles");
    const apps = await services.installedApps(s);
    if (!apps.length) throw new Failure("The iPhone listed no apps, so siboot X can't tell which profiles they use.");
    const plists = [];
    for (const p of await services.profiles(s)) {
      try { plists.push(bundle.profilePlist(p)); } catch (e) { log(`profiles: one can't be read (${e.message})`); }
    }
    this.i.profiles = profileRows(plists, apps.map(a => ({ bundle_id: text(a, 'CFBundleIdentifier'), name: displayName(a),
      app_id: text(a.Entitlements, 'application-identifier') })), install.now());
    return '';
  }

  /** Removes these profiles (misagent Remove), then reads the list again. `uuids` null removes every one
   *  `profileRows` says can go. */
  async removeProfiles(uuids) {
    if (uuids === null) {
      await this.loadProfiles();
      uuids = (this.i.profiles || []).filter(p => p.removable).map(p => p.uuid);
      if (!uuids.length) return 'No profile to remove.';
    }
    const s = await this.deviceForTool();
    let done = 0;
    const failed = [];
    for (let n = 0; n < uuids.length; n++) {
      this.status(`Removing profile ${n + 1} of ${uuids.length}`);
      try {
        await services.removeProfile(s, uuids[n]);
        done++;
      } catch (e) {
        log(`profiles: ${uuids[n]} not removed: ${e.message}`);
        failed.push(e.message);
      }
    }
    this.i.apps = null;
    try { await this.loadProfiles(); } catch (e) { this.i.profiles = null; }
    if (failed.length) throw new Failure(`Removed ${done} of ${uuids.length} profiles: ${failed[0]}`);
    return `Removed ${done} profile${done === 1 ? '' : 's'}.`;
  }

  /** Refreshes apps siboot X installed: a new profile when it's signed with the
   *  certificate siboot X signs with, else signed and installed again from
   *  the IPA it was installed from. */
  /** Refreshes apps siboot X installed. With Quick refresh (Settings › Refresh; on unless turned off), as AltStore,
   *  SideStore and BariStore do: every app signed with the certificate siboot X signs with gets new profiles, all
   *  asked of Apple at the same time and installed in one pass, and nothing is signed or sent (BariStore 1.5.3's).
   *  The others, and every app with Quick refresh off, are signed and installed again from their IPAs, one after
   *  another, and the answer says why. One line for all, with the day the apps last until. */
  async refresh(only = null) {
    const started = Date.now();
    const entries = install.installed().filter(e => only === null || e.bundle_id === only);
    if (!entries.length) {
      throw new Failure(only ? "siboot X didn't install this app, so it has no IPA to sign it again from."
        : "siboot X hasn't installed an app yet: there's nothing to refresh.");
    }
    const session = await this.deviceForTool();
    const ent = enterprise.load();
    if (ent === null) await this.mobile.requireInternet('refresh');
    let listed = [];
    try { listed = await services.installedApps(session); } catch (e) { log(`refresh: the iPhone's apps weren't listed (${words(e)})`); }
    const onDevice = listed.map(a => text(a, 'CFBundleIdentifier'));
    const entitlements = {};
    for (const a of listed) entitlements[text(a, 'CFBundleIdentifier')] = a.Entitlements;
    const done = [], failed = [], moved = [], again = [], there = [];
    for (const entry of entries) {
      if (onDevice.length && !onDevice.includes(entry.bundle_id)) {
        log(`refresh: ${entry.bundle_id} is gone from the iPhone; forgetting it`);
        install.save(install.installed().filter(e => e.bundle_id !== entry.bundle_id));
        customize.ofInstalled(entry.bundle_id).forget();
      } else there.push(entry);
    }
    const groups = this.byAccount(there);
    for (const [email, group] of groups) {
      try {
        await this.signedInAs(email, () => this.refreshOf(session, group, listed, entitlements, { done, failed, moved, again }));
      } catch (e) {
        if (e instanceof Cancelled || groups.length === 1) throw e;
        failed.push(`${group.map(x => x.name).join(', ')}: ${words(e)}`);
      }
    }
    // Read again, so the list shows the new days.
    try { await this.loadApps(); } catch (e) { this.i.apps = this.i.profiles = null; }
    const line = refreshLine(done, again, moved);
    log(`refresh: ${line || 'nothing'} (${((Date.now() - started) / 1000).toFixed(1)} s)`);
    if (!failed.length) {
      if (ent !== null && !done.length) {
        return ent.until() ? `Every app is signed with the enterprise certificate, until ${day(ent.until())}.`
          : 'Every app is signed with the enterprise certificate.';
      }
      return line || 'Refreshed nothing.';
    }
    throw new Failure(`Refreshed ${done.length} of ${done.length + failed.length}. ${failed.join(' ')}${line ? ' ' + line : ''}`);
  }

  /** Refreshes `entries`, which one Apple ID signs (or the enterprise certificate); what became of each goes into the
   *  lists. */
  async refreshOf(session, entries, listed, entitlements, { done, failed, moved, again }) {
    session = this.session || session;        // opened again meanwhile
    const [sign, team, ent] = await this.signer(), todo = [];
    for (const entry of entries) {
      if (ent !== null && entry.cert_serial === ent.serial) continue;   // signed with it already
      todo.push(entry);
    }
    let slow;
    if (ent !== null) slow = todo.map(e => [e, '']);              // an enterprise certificate has no profile to renew
    else if (state.settings().quick_refresh === false) {
      log('refresh: Quick refresh is off: every app is signed again');
      slow = todo.map(e => [e, '']);
    } else {
      const there = new Map(listed.map(a => [text(a, 'CFBundleIdentifier'), a]));
      const gone = new Set(todo.filter(e => install.replaced(e, there.get(e.bundle_id) || {})));
      slow = [...gone].map(e => [e, install.REPLACED]);
      const plans = install.quickPlans(sign.sh, todo.filter(e => !gone.has(e)), entitlements);
      this.status('Getting new profiles');
      const fetched = await install.fetchQuick(sign.ctx, sign.sh, plans.filter(p => !p.why));
      const results = await install.installQuick(session, plans, fetched, t => this.status(t));
      plans.forEach((plan, n) => {
        const e = plan.entry, r = results[n];
        if (r[0] === 'ok') {
          log(`refresh: ${e.name}: new profiles installed, nothing signed again`);
          e.expires = r[1] || e.expires;
          install.remember(e);
          done.push(e);
        } else {
          log(`refresh: ${e.name}: no quick refresh (${r[1]}): signed again`);
          slow.push([e, r[2]]);
        }
      });
      if (done.length) log(`refresh: ${done.length} app(s) by new profiles`);
    }
    for (const [n, [entry, why]] of slow.entries()) {
      this.status(slow.length > 1 ? `Signing again: ${n + 1} of ${slow.length}` : 'Refreshing ' + entry.name);
      try {
        if (!isFile(entry.ipa)) throw new Failure(`${entry.name}: its IPA is gone; install it again from the Install tab`);
        let opts = install.Options.of(entry.options.json());
        if (ent !== null && entry.team === ent.team) opts.appId = entry.bundle_id;
        else if (ent !== null) {
          // Signed by another team (an Apple ID's): iOS refuses it under the same identifier with another
          // application-identifier, so it's installed anew beside that copy (BariStore 1.3.3).
          moved.push(entry.name);
        } else if (otherTeam(entry, team)) moved.push(entry.name); // signed with a certificate of another team: the same, back again
        const kept = customize.ofInstalled(entry.bundle_id);
        let prepared = await sign(entry.ipa, catalog.fromKey(entry.build), opts, kept);
        // The same team's, under another profile's prefix.
        if (ent !== null && prepared.bundleId !== entry.bundle_id && !moved.includes(entry.name)) moved.push(entry.name);
        // Opened again after a lost answer, or to be.
        if (this.session !== session) session = this.session || await this.deviceForTool();
        [prepared, opts] = await this.installOrAsk(session, prepared, opts, ent, o => sign(entry.ipa, catalog.fromKey(entry.build), o, kept));
        entry.options = opts;
        resigned(entry, prepared, team);
        entry.expires = prepared.expires;
        install.remember(entry);
        done.push(entry);
        if (why) again.push([entry.name, why]);
      } catch (e) {
        if (e instanceof Cancelled) throw e;
        failed.push(`${entry.name}: ${words(e)}`);
      }
    }
  }

  // --- Several Apple IDs (iLoader X's Settings › Account) ------------------------------------------

  /** `entries` by the Apple ID that signs them, [[its address, entries]]: the one whose team signed the app, the one in
   *  use first; '' for that one, which also signs what no team here signed. */
  byAccount(entries) {
    const now = accounts.inUse(), teams = new Map(), groups = new Map([['', []]]);
    if (enterprise.load() === null) {
      for (const a of accounts.saved()) if (a.team && (!teams.has(a.team) || a.email === now)) teams.set(a.team, a.email === now ? '' : a.email);
    }
    for (const e of entries) {
      const its = teams.get(e.team) || '';
      if (!groups.has(its)) groups.set(its, []);
      groups.get(its).push(e);
    }
    const some = [...groups].filter(([, v]) => v.length);
    return some.length ? some : [['', []]];
  }

  /** `f()` with another saved Apple ID in use meanwhile ('': the same one). */
  async signedInAs(email, f) {
    const now = accounts.inUse();
    if (!email || email === now) return f();
    log('accounts: the Apple ID whose team signed it goes on with these apps');
    accounts.goBack(now);
    await this.changeAccount(email);
    this.only = email;
    try { return await f(); } finally {
      this.only = '';
      await this.changeAccount(now);
      accounts.goBack('');
    }
  }

  async changeAccount(email) {
    await this.appleLock.run(async () => { this.applePair = null; accounts.changeTo(email); });
    this.showAccount();
  }

  showAccount() { this.i.account = App.accountAtRest(); this.i.accounts = accounts.saved(); }

  /** Settings › Apple ID › Add an Apple ID. Its team is asked for now: a refresh finds the Apple ID an app was signed
   *  with by it. */
  async addAccount() {
    await this.mobile.requireInternet('apple');
    const pair = await this.appleLock.run(() => this.signIn(''));
    await this.team(pair);
    return `Signed in as ${pair[1].email}.`;
  }

  /** `f()` while no install or task runs. */
  async alone(f) {
    if (this.working) throw new Failure(BUSY);
    this.working = true;
    try { return await f(); } finally { this.working = false; }
  }

  /** Settings › Apple ID: what installs and the tools sign in with. */
  useAccount(email) {
    email = email.trim().toLowerCase();
    return this.alone(async () => {
      if (!accounts.saved().some(a => a.email === email)) throw new Failure('That Apple ID is signed out.');
      if (email === accounts.inUse()) return;
      this.forgetAccountView();
      await this.changeAccount(email);
    });
  }

  // --- Install to LiveContainer (BariStore's) ------------------------------------------------------

  /** My Apps › LiveContainer › Give it the certificate (BariStore's). */
  async lcCertificate() {
    const ent = enterprise.load();
    let der, key, password;
    if (ent !== null) [der, key, password] = [ent.certDer, ent.key, nodeCrypto.randomBytes(8).toString('hex')];
    else {
      const apple = await this.apple();
      const team = await this.team(apple);
      let sh;
      try { sh = await install.shared(this.context(apple, team)); } catch (e) { throw signingError(e) ? signFailure(e) : e; }
      [der, key, password] = [sh.cert.der, sh.cert.key, sh.cert.machineId];
    }
    const url = livecontainerCertificateUrl(p12.pkcs12(der, key, password, 'siboot X'), password);
    this.status('Opening LiveContainer');
    await this.openLivecontainer(url);
    log('livecontainer: given the certificate');
    return 'Sent to LiveContainer: its Settings tab shows the certificate.';
  }

  async openLivecontainer(url) {
    if (!(await this.openApp(url, 'Open LiveContainer'))) {
      throw new Failure("LiveContainer didn't open. Is it installed and trusted (Settings › General › VPN & Device Management)?");
    }
  }

  /** The AltSources LiveContainer lists (LCAltStoreSourceURLs in its
   *  preferences, read through house_arrest). */
  async lcSources() {
    // This iPhone's LiveContainer takes the app; the selected iPhone's isn't the one to read.
    if (sessionMod.remote() !== null) throw new Error('another iPhone is selected');
    const s = await this.deviceForTool();
    const lc = await this.lcId(s);
    const afc = await services.appContainer(s, lc, false);
    let prefs;
    try {
      try { prefs = await afc.readFile(`/Library/Preferences/${lc}.plist`, 4 << 20); } catch (e) {
        if (!(e instanceof services.ServiceError)) throw e;
        prefs = Buffer.alloc(0);
      }
    } finally { afc.close(); }
    if (!prefs || !prefs.length) return [];
    const d = plist.loads(prefs);
    const listed = d && typeof d === 'object' ? d.LCAltStoreSourceURLs : null;
    return Array.isArray(listed) ? listed.filter(u => typeof u === 'string') : [];
  }

  catalogVersion(key, index) {
    const app = this.i.catalog.find(a => a.key === key);
    if (!app) throw new Failure('That app is no longer listed.');
    if (!(index >= 0 && index < app.versions.length)) throw new Failure('That version is no longer listed.');
    return [app, { ...app.versions[index] }];
  }

  /** Install to LiveContainer, for an app from a source (BariStore's). */
  async lcInstall(key, index) {
    const [app, v] = this.catalogVersion(key, index);
    const source = sources.sources().find(x => x.url === v.source_url);
    if (source) {
      this.status("Checking LiveContainer's sources");
      try {
        const listed = await this.lcSources();
        if (!listed.some(u => u.replace(/\/+$/, '') === source.url.replace(/\/+$/, ''))) {
          this.status('Opening LiveContainer');
          await this.openLivecontainer('livecontainer://source?url=' + percentEncode(source.url));
          return `LiveContainer has ${source.name} in its Sources now and shows its apps: tap ${app.name} there to install it.`;
        }
      } catch (e) {
        if (e instanceof Failure) throw e;
        log(`livecontainer: its sources can't be read (${e.message}); installing ${app.name} directly`);
      }
    }
    this.status('Opening LiveContainer');
    await this.openLivecontainer('livecontainer://install?url=' + percentEncode(v.url));
    return `LiveContainer downloads and installs ${app.name}.`;
  }

  /** `install URL --lc`: LiveContainer downloads the IPA itself (livecontainer://install?url=), as for an app
   *  from a source. */
  async lcInstallLink(url) {
    if (!/^https?:\/\//i.test(url)) throw new Failure("Give the IPA's full https:// link.");
    this.status('Opening LiveContainer');
    await this.openLivecontainer('livecontainer://install?url=' + percentEncode(url));
    return 'LiveContainer downloads and installs the app.';
  }

  /** Install to LiveContainer, for the IPA picked on the Install tab
   *  (BariStore's): siboot X hands the file to LiveContainer from its own
   *  address and stays until it was all sent; the page's Picture in Picture
   *  keeps Node.js Lab running behind LiveContainer meanwhile. */
  async lcInstallLocal() {
    const web = require('./web');
    const custom = this.i.custom ? { ...this.i.custom } : null;
    if (custom === null || !isFile(custom.path)) throw new Failure('Choose an IPA first.');
    const share = new web.Share(custom.path);
    const name = custom.name || 'the app';
    const release = require('./awake').hold();
    try {
      this.status('Opening LiveContainer');
      await this.openLivecontainer('livecontainer://install?url=' + percentEncode(share.url()));
      this.status(`Waiting for LiveContainer to ask for ${name}`);
      let lastSent = 0, lastAt = Date.now();
      while (!share.done()) {
        await sleep(500);
        this.checkCancel();
        const sent = share.sent(), size = share.size;
        if (sent !== lastSent) {
          lastSent = sent; lastAt = Date.now();
          this.progress(`LiveContainer is receiving ${name}: ${MB(sent)} of ${MB(size)} MB`, Math.floor(sent * 100 / Math.max(size, 1)));
        } else if (Date.now() - lastAt > (sent === 0 ? 120000 : 60000)) {
          throw new Failure(sent === 0 ? "LiveContainer didn't ask for the app. Open LiveContainer, then try again."
            : 'LiveContainer stopped receiving the app. Try again.');
        }
      }
    } finally {
      share.close();
      release();
    }
    log(`livecontainer: ${name} sent (${MB(share.size)} MB)`);
    return `LiveContainer received ${name} and installs it now.`;
  }

  // --- Updates (BariStore's My Apps › Updates) ------------------------------------------------------

  updates() { return sourcesUpdates([...this.i.catalog], install.installed(), this.ios()); }

  /** Installs the version its source offers over the app, keeping its App ID,
   *  its data and its options. */
  async updateApp(bundleId) {
    const session = await this.deviceForTool();
    const entry = install.installed().filter(e => e.bundle_id === bundleId);
    return this.signedInAs(this.byAccount(entry)[0][0], async () => this.updateOne(session, (await this.signer())[0], bundleId));
  }

  /** Every update in one task: the iPhone, the Apple ID and what Apple says
   *  for all of them are asked for once. */
  async updateAll() {
    const listed = this.updates();
    if (!listed.length) return 'No updates.';
    let session = await this.deviceForTool();
    const wanted = new Set(listed.map(u => u.bundle_id)), failed = [];
    let n = 0;
    for (const [email, group] of this.byAccount(install.installed().filter(e => wanted.has(e.bundle_id)))) {
      await this.signedInAs(email, async () => {
        const sign = (await this.signer())[0];
        for (const e of group) {
          n += 1;
          if (this.i.task) this.i.task.title = `Updating ${n} of ${listed.length}`;
          try {
            // Opened again after a lost answer, or to be.
            if (this.session !== session) session = this.session || await this.deviceForTool();
            await this.updateOne(session, sign, e.bundle_id);
          } catch (err) {
            if (err instanceof Cancelled) throw err;
            log(`update: ${e.name}: ${err.message}`);
            failed.push(`${e.name}: ${words(err)}`);
          }
        }
      });
    }
    if (failed.length) throw new Failure(`Updated ${listed.length - failed.length} of ${listed.length}. ${failed.join(' ')}`);
    return `${listed.length} app${listed.length === 1 ? '' : 's'} updated.`;
  }

  async updateOne(session, sign, bundleId) {
    const e = install.installed().find(x => x.bundle_id === bundleId);
    if (!e) throw new Failure("siboot X didn't install this app.");
    const o = offer([...this.i.catalog], e, this.ios());
    if (o === null) throw new Failure(`Its source no longer offers ${e.name}.`);
    const [a, , v] = o;
    await this.mobile.requireInternet('download');
    const d = catalog.downloadsDir();
    fs.mkdirSync(d, { recursive: true });
    const dest = path.join(d, `Custom (${e.original_id.replace(/\//g, '-')}).ipa`);
    const part = dest.slice(0, -'.ipa'.length) + '.part';
    this.status(`Downloading ${e.name} ${v.version}`);
    const [, sha] = await catalog.fetch(v.url, part, this.downloading());
    if (v.sha256 && v.sha256.toLowerCase() !== sha) {
      remove(part);
      throw new Failure(`The download of ${e.name} doesn't match its source's checksum.`);
    }
    if (!catalog.isZip(part)) {
      remove(part);
      throw new Failure(`What ${e.name}'s source sent isn't an IPA.`);
    }
    fs.renameSync(part, dest);
    catalog.keepInfo(dest, { build: catalog.CUSTOM, channel: catalog.STABLE, version: v.version, key: '',
      size: fs.statSync(dest).size, sha256: sha, name: e.name });
    const old = e.ipa;
    let opts = install.Options.of(e.options.json());
    // Over itself: its App ID and data stay (with an enterprise certificate, beside the copy another team signed).
    let moved = sign.enterprise ? e.team !== sign.team : otherTeam(e, sign.team);
    opts.appId = moved ? '' : e.bundle_id;
    const kept = customize.ofInstalled(e.bundle_id);
    let prepared = await sign(dest, catalog.fromKey(e.build), opts, kept);
    [prepared, opts] = await this.installOrAsk(session, prepared, opts, sign.enterprise || null, o2 => sign(dest, catalog.fromKey(e.build), o2, kept));
    moved = moved || (!!sign.enterprise && prepared.bundleId !== e.bundle_id);
    e.options = opts;
    e.ipa = dest; e.version = prepared.version || v.version; e.source_url = v.url;
    e.origin = e.origin || v.source_url || '';
    e.store_key = e.store_key || a.key;
    resigned(e, prepared, sign.team);
    if (old && path.resolve(old) !== path.resolve(dest) && !install.installed().some(x => x.bundle_id !== e.bundle_id && x.ipa === old)) {
      remove(old);
      if (old.endsWith('.ipa')) remove(old.slice(0, -4) + '.json');
    }
    this.i.apps = this.i.profiles = null;
    return `${e.name} is updated to ${v.version}.${moved ? ' Delete its old copy.' : ''}`;
  }

  /** My Apps › an app › Updates: which of its source's tracks it follows ("" is the stable one). */
  setChannel(bundleId, channel) {
    const entries = install.installed();
    const e = entries.find(x => x.bundle_id === bundleId);
    if (!e) throw new Failure("siboot X didn't install this app.");
    const listed = [...this.i.catalog];
    if (!tracks(listed, e).includes(channel)) throw new Failure("Its source doesn't offer that track.");
    e.channel = channel;
    if (!e.origin) {
      const a = listed.find(x => x.bundle_id === e.original_id);
      const v = a ? a.versions.find(x => (x.channel || '') === channel) : null;
      if (v) { e.origin = v.source_url; e.store_key = a.key; }
    }
    install.save(entries);
  }

  // --- Install options and an app's own (BariStore's) ---------------------------------------------

  /** Installs `prepared`. When iOS refuses an app whose extensions were signed
   *  with its profile (Use main profile), the user picks another way
   *  (BariStore 1.3.4). [what was installed, the options it was signed with] */
  /** A new tunnel for an upload whose connection went. */
  async reopen(tries) {
    this.checkCancel();
    this.status(`Connecting to the iPhone again (${tries}/${services.LOST_TRIES})`);
    await this.dropSession();
    return this.device();
  }

  async installOrAsk(session, prepared, opts, ent, again) {
    for (;;) {
      let before = null, size = 0;
      try {
        before = await bounded(() => services.installedApps(session), 8, 'no app list');
        size = fs.statSync(prepared.ipa).size;
      } catch (e) { log(`install: no list of the apps before it: ${e.message}`); }
      try {
        await install.install(session, prepared, (stage, pct) => this.progress(`${stage} ${pct}%`, pct),
          n => this.reopen(n));
        return [prepared, opts];
      } catch (e) {
        if (e instanceof install.Unconfirmed) {
          if (before === null || !(await this.confirmLanded(prepared, before, size))) throw e;
          log(`install: ${prepared.name} is on the iPhone: the lost answer was only the answer`);
          return [prepared, opts];
        }
        if (!(e instanceof install.InstallError)) throw e;
        const other = await this.mainProfileRefused(e, opts, prepared, ent);
        if (other === null) throw e;
        opts = other;
        this.status(`Signing ${prepared.name} again`);
        prepared = await again(opts);
      }
    }
  }

  /** Whether the app is on the iPhone after all, when iOS's answer to its install was lost (BariStore 1.6.4): the
   *  tunnel is opened again and the apps are read until it's there, longer for a big app, which iOS goes on with by
   *  itself. The install is never sent twice. */
  async confirmLanded(prepared, before, size) {
    this.show(`Checking whether ${prepared.name} is on the iPhone`);
    await this.dropSession();
    const end = Date.now() + CONFIRM.least + size / CONFIRM.rate * 1000;
    let done = false;
    for (;;) {
      this.checkCancel();
      try {
        const s = await this.device();
        done = install.landed(prepared, before, await bounded(() => services.installedApps(s), 12, 'no app list'));
      } catch (e) {
        if (e instanceof Cancelled) throw e;
        log(`install: couldn't check the app: ${e.message}`);
        await this.dropSession();
      }
      if (done || Date.now() >= end) break;
      await sleep(CONFIRM.every);
    }
    if (this.session !== null) await services.clearStaging(this.session);
    return done;
  }

  /** How to install an app iOS refused with its extensions on its profile:
   *  Options for an App ID for each extension, or without them; null: the
   *  refusal stands. */
  async mainProfileRefused(error, opts, prepared, ent) {
    const why = error.message;
    if (ent || !opts.mainProfile || !prepared.extensions || opts.removeExtensions || !SIGNING_WORDS.some(w => why.toLowerCase().includes(w))) return null;
    log(`install: iOS refused ${prepared.name} with its extensions on the main profile: ${why}`);
    const each = `An App ID for each extension (${prepared.extensions} more)`;
    const without = 'Install without extensions';
    const pick = await this.choose('Main profile refused', `iOS refused ${prepared.name} with its extensions on the main profile (${why}).`,
      [each, without, 'Cancel']);
    const o = install.Options.of(opts.json());
    if (pick === each) { o.mainProfile = false; return o; }
    if (pick === without) { o.removeExtensions = true; return o; }
    return null;
  }

  /** What the Install tab's Install options say for the next install, over
   *  Settings › Install options (the defaults). */
  installOptions() { return install.Options.of({ ...(this.i.options || {}) }, state.settings()); }

  /** The Install tab's Install options for the next install. An icon, a name, a minimum iOS and Documents in Files
   *  are Customize's. */
  setInstallOptions(patch) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) return;
    const o = { ...(this.i.options || {}) };
    for (const k of ['remove_extensions', 'increased_memory', 'main_profile', 'any_device']) {
      if (typeof patch[k] === 'boolean') o[k] = patch[k];
    }
    for (const k of ['app_id', 'copy']) if (typeof patch[k] === 'string') o[k] = patch[k];
    if (o.app_id) {
      const team = this.i.account.team;
      if (team) {
        try { install.customIdentifier(o.app_id, team); } catch (e) {
          if (e instanceof install.InstallError) throw new Failure(e.message);
          throw e;
        }
      }
    }
    this.i.options = o;
  }

  /** My Apps › an app › Increased Memory Limit or Change icon, kept in its
   *  options. Whether siboot X still has its IPA to sign it again now. */
  setAppOptions(bundleId, memory, icon) {
    const icons = require('./icons');
    const entries = install.installed();
    const e = entries.find(x => x.bundle_id === bundleId);
    if (!e) throw new Failure("siboot X didn't install this app.");
    if (icon !== null && icon !== undefined) {
      if (icon && icons.customIcon(icon) === null) throw new Failure('The icon you chose is gone: choose it again.');
      e.options.icon = icon;
      const its = customize.ofInstalled(bundleId);
      if (!icon && its.hasIcon()) its.setIcon({});        // the one picked in Customize
    }
    if (memory !== null && memory !== undefined) e.options.increasedMemory = memory;
    install.save(entries);
    return isFile(e.ipa);
  }

  /** My Apps › an app › Sign again: signed from the IPA siboot X still has,
   *  with its options, and installed over itself. */
  async signAgain(bundleId) {
    const e = install.installed().find(x => x.bundle_id === bundleId);
    if (!e) throw new Failure("siboot X didn't install this app.");
    if (!isFile(e.ipa)) throw new Failure('siboot X no longer has this app\'s IPA. The change is kept for its next update.');
    return this.signedInAs(this.byAccount([e])[0][0], () => this.signEntryAgain(e));
  }

  async signEntryAgain(e) {
    const session = await this.deviceForTool();
    const [sign, team, ent] = await this.signer();
    let opts = install.Options.of(e.options.json());
    let moved = ent !== null ? e.team !== ent.team : otherTeam(e, team);
    opts.appId = moved ? '' : e.bundle_id;
    const kept = customize.ofInstalled(e.bundle_id);
    let prepared = await sign(e.ipa, catalog.fromKey(e.build), opts, kept);
    [prepared, opts] = await this.installOrAsk(session, prepared, opts, ent, o => sign(e.ipa, catalog.fromKey(e.build), o, kept));
    moved = moved || (ent !== null && prepared.bundleId !== e.bundle_id);
    e.options = opts;
    resigned(e, prepared, sign.team);
    try { await this.loadApps(); } catch (err) { this.i.apps = this.i.profiles = null; }
    const memory = e.options.increasedMemory && !prepared.increasedMemory && !install.STORES.includes(prepared.special)
      && prepared.build !== catalog.MADEIRA ? ' ' + memoryNote(prepared) : '';
    return `${e.name} is signed again.${moved ? ' Delete its old copy.' : ''}${memory}`;
  }

  /** A picture the page sent as an app's icon: its name in app-icons/. */
  saveIcon(dataBase64) {
    const icons = require('./icons');
    const data = b64(dataBase64);
    if (data === null) throw new Failure("The picture wasn't received whole.");
    try { return icons.saveCustomIcon(data); } catch (e) { throw new Failure(e.message); }
  }

  async deleteApp(bundleId) {
    const s = await this.deviceForTool();
    this.status('Deleting the app');
    await services.uninstall(s, bundleId);
    install.save(install.installed().filter(e => e.bundle_id !== bundleId));
    customize.ofInstalled(bundleId).forget();
    this.i.apps = this.i.profiles = this.i.app_ids = null;
    return 'Deleted.';
  }

  /** Tools › Certificates. */
  async loadCerts() {
    const apple = await this.apple();
    const team = await this.team(apple);
    this.status('Reading the certificates');
    const certs = await this.portal(apple).certificateList(team.id);
    this.i.certs = certs.map(c => c.json());
    this.i.certs_xcode = certs.appleDevelopment || 0;
    return '';
  }

  /** Tools › Certificates › Use SideStore's certificate: SideStore's answer
   *  checked against the team's certificates, then signed with from now on
   *  once the user says yes. The password sent, the empty one, then the
   *  team's certificate IDs are tried. */
  async useCertificate(data, password) {
    let key = null, refused = null;
    try { key = p12.openP12Trying(data, [...new Set([password, ''])])[1]; } catch (e) {
      if (!(e instanceof p12.WrongPassword)) throw e;
      refused = e;
    }
    const apple = await this.apple();
    const team = await this.team(apple);
    if (key === null) key = await this.sidestoreKey(data, new Set([password, '']), apple, team, refused);
    this.status('Checking the certificate');
    const cert = await this.portal(apple).certificateWithKey(team.id, key);
    if (cert === null) throw new Failure("That certificate isn't on this Apple ID. It may be revoked, or SideStore may use another Apple ID.");
    if (portalMod.signsWith(key)) return `siboot X already uses “${cert.name}”.`;
    if (!(await this.confirm("Use SideStore's certificate?", `siboot X will sign with “${cert.name}” (…${cert.serial.slice(-6)}). Nothing is revoked.`, 'Use it'))) {
      throw new Failure('Nothing changed.');
    }
    portalMod.useKey(key);
    log(`certs: signing with ${cert.name} (${cert.serial}) from now on`);
    try { await this.loadCerts(); } catch (e) { /* listed next time */ }
    return `siboot X now signs with “${cert.name}”.`;
  }

  /** The key in SideStore's .p12 when neither the password SideStore sent nor
   *  the empty one opens it: each of the team's certificates' IDs is tried.
   *  The passwords never reach the log. */
  async sidestoreKey(data, tried, apple, team, refused) {
    this.status("Opening SideStore's certificate");
    const more = [];
    for (const c of await this.portal(apple).certificates(team.id)) {
      for (const k of ['machineId', 'serialNumber', 'serialNum']) {
        const v = c && typeof c === 'object' ? c[k] : null;
        if (typeof v === 'string' && v && !tried.has(v)) { tried.add(v); more.push(v); }
      }
    }
    let key;
    try { key = p12.openP12Trying(data, more)[1]; } catch (e) {
      if (!(e instanceof p12.WrongPassword)) throw e;
      log(`certs: SideStore's .p12 opened with none of ${tried.size} passwords (${refused ? refused.message : ''})`);
      throw new Failure("SideStore's certificate didn't open: neither the password SideStore sent, nor the empty one, nor any of this Apple ID's certificate IDs is its password.");
    }
    log("certs: SideStore's .p12 opened with one of the team's certificate IDs");
    return key;
  }

  /** Tools › Certificates › Import a certificate (BariStore's). */
  async importCertificate(dataBase64, password) {
    const data = b64(String(dataBase64).trim());
    if (data === null) throw new Failure("That file isn't a .p12.");
    const [, key] = p12.openP12(data, password);
    const apple = await this.apple();
    const team = await this.team(apple);
    this.status('Checking the certificate with Apple');
    const cert = await this.portal(apple).certificateWithKey(team.id, key);
    if (cert === null) {
      throw new Failure("This Apple ID doesn't list that certificate: it belongs to another Apple ID, or it was revoked. Export it again where it signs.");
    }
    if (portalMod.signsWith(key)) return `siboot X already signs with “${cert.name}”.`;
    if (!(await this.confirm('Sign with this certificate?', `siboot X will sign with “${cert.name}” (…${cert.serial.slice(-6)}), as the app it came ` +
      'from does, so neither revokes the other\'s. Nothing is revoked.', 'Use it'))) throw new Failure('Nothing changed.');
    portalMod.useKey(key);
    log(`certs: imported ${cert.serial}; signing with it from now on`);
    try { await this.loadCerts(); } catch (e) { /* listed next time */ }
    return `siboot X signs with “${cert.name}” now. Apps installed here with another certificate are signed again at their next refresh.`;
  }

  /** Settings › Signing › Use an enterprise certificate (BariStore's). */
  useEnterprise(p12Base64, password, profileBase64) {
    const udid = this.i.device.udid;
    if (!udid) throw new Failure('Pair this iPhone first: the profile has to include it.');
    const data = b64(p12Base64), profile = b64(profileBase64);
    if (data === null || profile === null) throw new Failure("The files weren't received whole.");
    let ent;
    try { ent = enterprise.save(data, password, profile, udid); } catch (e) {
      if (e instanceof enterprise.EnterpriseError) throw new Failure(e.message);
      throw e;
    }
    this.listEnterprise();
    return `${ent.teamName} signs your apps until ${ent.until() ? day(ent.until()) : 'its profile ends'}.`;
  }

  listEnterprise() { this.i.enterprise = enterprise.kept().map(e => e.json()); }

  /** Signs with the kept certificate `id`, or with the Apple ID ('') while
   *  the certificates stay for later (iLoader X's Signing). */
  switchEnterprise(id) {
    if (id) {
      const ent = enterprise.kept().find(e => e.id === id);
      if (!ent) throw new Failure("That certificate isn't here any more.");
      if (ent.until() && ent.until() < Date.now() / 1000) throw new Failure('The certificate or its profile has expired: use another.');
    }
    enterprise.use(id);
    this.listEnterprise();
  }

  /** Deletes the kept certificate `id`; the Apple ID signs if it did. */
  stopEnterprise(id) {
    enterprise.remove(id);
    this.listEnterprise();
    log(`enterprise: ${id} removed`);
  }

  async revoke(serial) {
    const apple = await this.apple();
    const team = await this.team(apple);
    this.status('Revoking');
    await this.portal(apple).revoke(team.id, serial);
    await this.loadCerts();
    return 'Revoked.';
  }

  /** The certificate siboot X signs with, as a .p12 for another signer. */
  async exportCertificate(password) {
    const apple = await this.apple();
    const team = await this.team(apple);
    const cert = await this.portal(apple).ownCertificate(team.id);
    if (cert === null) throw new Failure('siboot X has no certificate on this Apple ID yet: install an app first, which makes it.');
    const data = p12.pkcs12(cert.der, cert.key, password, 'siboot X');
    return { name: `siboot X ${team.id}.p12`, data: data.toString('base64'), type: 'application/x-pkcs12' };
  }

  /** Tools › Pairing: the installed apps that read a pairing file. */
  async loadTargets() {
    const s = await this.deviceForTool();
    this.status('Scanning the apps');
    this.i.targets = handoff.matchTargets(await services.installedApps(s)).map(([t, bid, shown]) => ({ target: t.name, bundle_id: bid, name: shown }));
    return '';
  }

  async writePairing(only = null) {
    const s = await this.deviceForTool();
    let record = flow.loadRecord();
    if (record === null) throw new Failure(notPaired());
    record = await this.withRemoteRecord(s, record);
    const written = [];
    for (const [target, bid, shown] of handoff.matchTargets(await services.installedApps(s))) {
      if (only !== null && bid !== only) continue;
      this.status(`Writing the pairing into ${shown}`);
      try { await handoff.writeInto(s, target, bid, record); } catch (e) { throw new Failure(`${shown}: ${words(e)}`); }
      written.push(shown);
    }
    if (!written.length) throw new Failure('None of your apps uses a pairing file.');
    return `Written to ${written.join(', ')}. Reopen it to use it.`;
  }

  /** The pairing handed to apps. One that holds a lockdown record alone gets a
   *  RemotePairing one beside it where it can be made: from iOS 26.4 on apps
   *  connect with that kind only. */
  async withRemoteRecord(session, record) {
    if (record.host || flow.lockdownWorks() || !session.onLockdown || sessionMod.remote() !== null) return record;
    try { return await this.addRemoteRecord(session) || record; } catch (e) {
      if (!noRemoteRecord(e)) throw e;
      log(`direct: no Remote pairing record could be made (${e.message})`);
      this.status('Handing over the pairing');
      return record;
    }
  }

  /** This iPhone's pairing file, which holds a lockdown record alone, with a
   *  RemotePairing record made beside it over `session` (remote_record.js):
   *  it's the pairing siboot X uses from then on, through Loopback too. A
   *  RemotePairing record there already, siboot X's own pairing first of all,
   *  is never replaced. */
  async addRemoteRecord(session) {
    this.status('Asking this iPhone for a Remote pairing record');
    const made = await bounded(() => remoteRecord.make(session), 60, "this iPhone didn't answer");
    const main = flow.loadRecord('');
    if (main === null || main.host || !main.raw) return main;       // paired, or forgotten, meanwhile
    const d = Object.assign({}, imported.parse(main.raw), made.host.baseDict());
    if (made.peer.udid && !d.UDID) d.UDID = made.peer.udid;
    imported.save(plist.dumps(d), main.imported);
    log('direct: the pairing file holds both records now');
    return flow.loadRecord('');
  }

  /** Tools › Pairing › Direct Connection › Make a Remote pairing record:
   *  `addRemoteRecord` by hand. */
  async makeRemote() {
    if (sessionMod.remote() !== null) throw new Failure(direct.THIS_IPHONE);
    const main = flow.loadRecord('');
    if (main === null) throw new Failure(direct.NEEDS_FILE);
    if (main.host) throw new Failure(directRemote.HAS_ONE);
    const s = await this.device();
    let record;
    try { record = await this.addRemoteRecord(s); } catch (e) {
      if (!noRemoteRecord(e)) throw e;
      throw new Failure(`This iPhone made no Remote pairing record (${e.message}). The Lockdown file works as before.`);
    }
    if (record === null || !record.host) throw new Failure('The pairing file was removed meanwhile.');
    return directRemote.MADE;
  }

  /** The pairing file as apps get it: siboot X's own RemotePairing record, or the file imported, under its own
   *  name (as a .plist, which Files opens and siboot X saves). */
  exportPairing() { return App.pairingFile(this.i.device.udid); }

  /** It touches nothing: a command asks for it while siboot X runs. */
  static pairingFile(udid = '') {
    const record = flow.loadRecord();
    if (record === null) throw new Failure(notPaired());
    let name = 'rp_pairing_file.plist';
    if (record.imported) {
      const base = require('path').basename(record.imported);
      const dot = base.lastIndexOf('.');
      name = ((dot > 0 ? base.slice(0, dot) : base) || 'pairing_file') + '.plist';
    }
    return { name, type: 'application/x-plist', data: Buffer.from(record.handedOver(udid || App.deviceAtRest().udid || '')).toString('base64') };
  }

  /** Tools › Pairing › Pair again: with Settings, or a pairing file picked in its popup, which needs no network
   *  (as siboot X for iSH). */
  async pairAgain() {
    const other = sessionMod.remote();
    if (other !== null) {
      await this.pairingNetwork();
      await this.checkRoute();
    }
    const record = await this.pairNow(other !== null, (other || {}).ip || '', true);
    if (!record.peer.name) return 'Pairing file imported: siboot X uses it from now on.';
    return `Paired with ${record.peer.name}.`;
  }

  /** A pairing file picked in Files (the page sends it whole, in base64, with its name), as iLoader X's Import
   *  pairing file and siboot X for iSH: the pairing siboot X connects with from now on to the iPhone in use, in
   *  place of the one before; [its PairingRecord, the page's words].
   *
   *  For this iPhone it may hold a RemotePairing record, a lockdown record or both (pairing/imported.js:
   *  idevice_pair, jitterbugpair, LL Pair, SideStore, StikDebug, siboot X in iSH), kept as it came. Another iPhone
   *  (Tools › Devices) is reached over Wi-Fi by RemotePairing only: its file needs that record, kept as its
   *  pairing.plist. */
  /** `forDirect` (Direct Connection's own Import Lockdown pairing file): it must hold a lockdown record, and the
   *  pairing in use stays whatever the iOS; without one, the file is this iPhone's pairing too. A remote pairing file
   *  is taken there only where there's none yet. */
  importPairing(dataB64, name = '', forDirect = false) {
    if (typeof dataB64 !== 'string' || dataB64.length > PAIRING_FILE_B64 + 16) throw new Failure("That file couldn't be read.");
    const compact = dataB64.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(compact) || compact.length % 4 !== 0) throw new Failure("That file couldn't be read.");
    const raw = Buffer.from(compact, 'base64');
    const filename = require('path').basename(String(name || '')).trim() || 'pairing file';
    const k = imported.kindOf(raw);
    if (!k.usable) {
      log(`pairing: ${filename} isn't a pairing file (${raw.length} bytes)`);
      throw new Failure(imported.NOT_A_PAIRING_FILE.replace('%s', filename));
    }
    const other = sessionMod.remote();
    let record, directToo = false;
    if (forDirect) {
      if (other !== null) throw new Failure(direct.THIS_IPHONE);
      const main = flow.loadRecord('');
      if (!k.lockdown && main !== null && main.host) {
        log(`direct: ${filename} holds no lockdown record`);
        throw new Failure(direct.notLockdown(filename));
      }
    }
    if (other !== null) {
      if (!k.remote) throw new Failure(LOCKDOWN_THIS_IPHONE.replace('%s', filename));
      record = identity.PairingRecord.fromBytes(raw);
      if (!record) throw new Failure(imported.NOT_A_PAIRING_FILE.replace('%s', filename));
      try { state.writePrivate(flow.recordPath(), record.toXml()); } catch (e) {
        throw new Failure("The pairing file couldn't be saved: " + e.message);
      }
    } else {
      directToo = this.keepForDirect(raw, filename, k, forDirect);
      if (directToo && (forDirect || (!k.remote && !flow.lockdownWorks()))) {
        const now = flow.loadRecord('');
        if (now !== null && now.host) {
          // Picked for Direct Connection, or refused by iOS through Loopback: the pairing in use stays, for
          // Loopback and the apps.
          log(`pairing: imported ${filename} (${raw.length} bytes, ${k.records()}), for Direct Connection alone`);
          this.dropKeptSession();
          this.noteDirect(null);
          return [now, `Imported ${filename} for Direct Connection: siboot X reaches this iPhone without a VPN with it, ` +
            'on Wi-Fi or Personal Hotspot. The pairing it had stays, for Loopback and for your apps.'];
        }
      }
      try { flow.importFile(raw, filename); } catch (e) {
        throw new Failure(e.code ? "The pairing file couldn't be saved: " + e.message : e.message);
      }
      record = flow.loadRecord('');
      if (!record) throw new Failure(imported.NOT_A_PAIRING_FILE.replace('%s', filename));
    }
    // The port stays: it's the iPhone's, not the file's (a file for another iPhone finds its own once this one
    // refuses).
    log(`pairing: imported ${filename} (${raw.length} bytes, ${k.records()} record${k.remote && k.lockdown ? 's' : ''}` +
      `${k.udid ? ', UDID ' + k.udid : ''})${other ? ' for ' + other.udid : ''}`);
    this.dropKeptSession();
    const udid = record.peer.udid || k.udid;
    // Another iPhone's file: what's read of it comes with the next connection.
    if (this.i.device.udid !== udid) Object.assign(this.i.device, { ios: '', devmode: null });
    Object.assign(this.i.device, { paired: true, udid, name: record.peer.name, model: record.peer.model,
      imported: record.imported || '' });
    this.i.targets = this.i.apps = this.i.jit_apps = this.i.lc_apps = null;
    let said = `Imported ${filename}${record.peer.name ? ' (' + record.peer.name + ')' : ''}. siboot X connects with it from now on.`;
    if (other === null && !k.remote && host.iosVersion() !== null && !flow.lockdownWorks()) {
      // Nothing stops the import: the connection says it again, with the way out.
      said += ` It holds only a lockdown record, which iOS ${host.iosText()} refuses through Loopback: it works without a ` +
        'VPN, through Direct Connection. For Loopback, and for apps like SideStore, import a remote pairing file too ' +
        '(idevice_pair › Remote pairing).';
    } else if (other === null && directToo) {
      said += ' Its lockdown record opens Direct Connection, without a VPN.';
    } else if (other === null && direct.record() !== null) {
      said += ` Direct Connection keeps its Lockdown file, ${direct.record().imported}.`;
    }
    return [record, said];
  }

  /** Keeps an imported file's lockdown record for Direct Connection. One that
   *  can't be used is refused, unless the file holds a RemotePairing record
   *  too and it isn't `needed`. */
  keepForDirect(raw, filename, k, needed = false) {
    try { return direct.keep(raw, filename); } catch (e) {
      if (e.code) throw new Failure("The pairing file couldn't be saved: " + e.message);
      if (!(e instanceof lockdown.LockdownError)) throw e;
      log(`direct: the lockdown record of ${filename} can't be used (${e.message})`);
      if (needed || !k.remote) throw new Failure(`${filename} can't be used: ${e.message}. Save it again with idevice_pair.`);
      return false;
    }
  }

  /** The connection made with the pairing that was replaced goes; one in use (a task) is left to end, as in iSH. */
  dropKeptSession() {
    if (this.sessionLock.locked) return;
    if (this.session !== null) this.session.close();
    this.session = null;
  }

  /** The team's App IDs, for Tools › Entitlements and My Apps › App IDs. */
  async loadAppIds() {
    const apple = await this.apple();
    const team = await this.team(apple);
    this.status('Reading the App IDs');
    const ids = await this.portal(apple).appIds(team.id);
    const read = this.i.apps;
    const entries = install.installed();
    const apps = read ? read.filter(a => a.name).map(a => [a.bundle_id, a.name]) : entries.map(e => [e.bundle_id, e.name]);
    const labels = {};
    for (const x of labelAppIds(ids, apps, entries)) labels[x.identifier] = x;
    this.i.app_ids = ids.map(a => ({ id: a.id, identifier: a.identifier, name: a.name, expires: a.expires,
      title: labels[a.identifier].title, note: labels[a.identifier].note, app: labels[a.identifier].app }));
    this.i.app_ids_info = { free: !!team.free, max: portalMod.FREE_APP_IDS, left: Math.max(portalMod.FREE_APP_IDS - ids.length, 0) };
    return '';
  }

  // --- Tools › Developer portal (iLoader X's portal.rs): the team's devices, App IDs and app groups

  async portalOfTeam() {
    const apple = await this.apple();
    return [this.portal(apple), await this.team(apple)];
  }

  async loadPortal() {
    const [p, team] = await this.portalOfTeam();
    this.status('Reading the developer portal');
    const devices_ = await p.devices(team.id), ids = await p.appIds(team.id);
    // A team Apple refuses app groups to still has devices and App IDs to show.
    let groups = [], refused = '';
    try { groups = await p.groups(team.id); } catch (e) {
      if (!(e instanceof portalMod.PortalError)) throw e;
      refused = e.message;
    }
    this.i.portal = { team: team.id, team_name: team.name, free: !!team.free, devices: devices_,
      app_ids: ids.map(a => ({ id: a.id, identifier: a.identifier, name: a.name, expires: a.expires })),
      groups, groups_error: refused, max: portalMod.FREE_APP_IDS,
      left: team.free ? Math.max(portalMod.FREE_APP_IDS - ids.length, 0) : null };
    return '';
  }

  async portalAddDevice(name, udid) {
    udid = portalMod.cleanUdid(udid);
    name = portalMod.cleanDeviceName(name);
    const [p, team] = await this.portalOfTeam();
    this.status('Registering the device');
    if (!(await p.ensureDevice(team.id, udid, name))) throw new Failure('This device is registered with the team already.');
    await this.loadPortal();
    return `${name} is registered.`;
  }

  async portalAddAppId(name, identifier) {
    identifier = portalMod.cleanIdentifier(identifier);
    const [p, team] = await this.portalOfTeam();
    this.status('Creating the App ID');
    await p.addAppId(team.id, identifier, name.trim() || identifier);
    await this.loadPortal();
    this.i.app_ids = null;      // My Apps › App IDs and Tools › Entitlements read them again
    return `${identifier} is on the team.`;
  }

  async portalAddGroup(name, identifier) {
    identifier = portalMod.cleanGroup(identifier);
    const [p, team] = await this.portalOfTeam();
    this.status('Creating the app group');
    await p.addGroup(team.id, identifier, name.trim() || identifier);
    await this.loadPortal();
    return `${identifier} is on the team.`;
  }

  /** `kind`: app_id or group; `id`: Apple's. */
  async portalDelete(kind, id) {
    const [p, team] = await this.portalOfTeam();
    this.status('Deleting it from the team');
    if (kind === 'group') await p.deleteGroup(team.id, id); else await p.deleteAppId(team.id, id);
    await this.loadPortal();
    this.i.app_ids = null;
    return 'Deleted.';
  }

  /** The team's profile for one App ID, which Apple makes when it has none, as a file. */
  async portalProfile(id) {
    const [p, team] = await this.portalOfTeam();
    const app = (await p.appIds(team.id)).find(a => a.id === id);
    if (!app) throw new Failure('That App ID is no longer on the team.');
    this.status(`Getting the profile of ${app.identifier}`);
    const data = await p.profile(team.id, app);
    log('portal: got the profile of ' + app.identifier);
    // A wildcard App ID's name has a *, which no file name should.
    return { name: app.identifier.replace(/\*/g, '_') + '.mobileprovision', type: 'application/octet-stream', data: data.toString('base64') };
  }

  /** My apps › Expiry in Calendar: the dates as a calendar file. */
  expiryCalendar() {
    const entries = install.installed();
    if (!expiry.listed(entries).length) throw new Failure('siboot X has installed no app with an expiry date.');
    return { name: 'App expiry.ics', type: 'text/calendar', data: expiry.calendar(entries, install.now()).toString('base64') };
  }

  /** Tools › Entitlements: capabilities (Apple's ids, INCREASED_MEMORY_LIMIT and the others the page lists) turned on
   *  for an App ID, as GetMoreRam does. The app takes them when it's signed and installed again. */
  async addCapabilities(appId, capabilities) {
    capabilities = [...new Set((Array.isArray(capabilities) ? capabilities : [])
      .filter(c => typeof c === 'string' && CAPABILITY.test(c)))];
    if (!capabilities.length) throw new Failure('Choose the capabilities to add.');
    const apple = await this.apple();
    const team = await this.team(apple);
    const p = this.portal(apple);
    const app = (await p.appIds(team.id)).find(a => a.id === appId);
    if (!app) throw new Failure('That App ID is gone.');
    let ok = [];
    const refused = [];
    // All in one request, as GetMoreRam can; one by one only when Apple refuses them together, to say which it refuses.
    if (capabilities.length > 1) {
      this.status(`Asking Apple for ${capabilities.length} capabilities`);
      try { await p.addCapabilities(team.id, app, capabilities); ok = [...capabilities]; } catch (e) {
        if (!(e instanceof portalMod.PortalError)) throw e;
        log(`entitlements: together refused (${e.message}), one by one`);
      }
    }
    if (!ok.length) {
      for (const cap of capabilities) {
        this.status('Asking Apple for ' + cap);
        try { await p.addCapability(team.id, app, cap); ok.push(cap); } catch (e) {
          if (!(e instanceof portalMod.PortalError)) throw e;
          refused.push(e.message);
        }
      }
    }
    let msg = ok.length ? `${ok.join(', ')} on for ${app.identifier}. The app gets it once it's signed and installed again (My apps › Refresh, or install it again).` : '';
    if (refused.length) msg = (msg + ' ' + refused.join(' ')).trim();
    if (!ok.length) throw new Failure(msg);
    return msg;
  }

  /** Tools › JIT: the apps that can be debugged (get-task-allow). */
  async loadJitApps() {
    const s = await this.deviceForTool();
    this.status('Reading the apps');
    const listed = (await services.installedApps(s))
      .filter(a => a.Entitlements && typeof a.Entitlements === 'object' && a.Entitlements['get-task-allow'] === true)
      .map(a => ({ bundle_id: text(a, 'CFBundleIdentifier'), name: displayName(a),
        jit_auto: jit.choose(displayName(a), text(a, 'CFBundleIdentifier'), jitRequestsOf(text(a, 'CFBundleIdentifier')), this.facts) }))
      .sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0));
    this.i.jit_apps = listed;
    this.i.jit_txm = jit.hasTxm(this.facts || {});
    return '';
  }

  /** JIT for an app: the developer disk image (once), then the app started
   *  under the debugger. `script`: the user's choice, else the one saved for
   *  the app (Tools › JIT), else from StikDebug's lists (BariStore's). */
  async enableJit(bundleId, name, script = null) {
    const chosen = script || state.settings().jit_scripts[bundleId] || null;
    const s = await this.jitDevice();
    const e = install.installed().find(x => x.bundle_id === bundleId);
    if (e && !e.jit_read && !chosen && isFile(e.ipa)) {
      // Signed before siboot X looked: its code is read once now.
      this.status('Reading ' + name);
      try {
        const found = [...(await bundle.jitRequestsOf(e.ipa))].sort();
        log(`jit: ${name} asks for JIT as ${found.join(' and ') || 'no script'}`);
        const saved = install.installed();
        for (const x of saved) if (x.bundle_id === bundleId) { x.jit_requests = found; x.jit_read = true; }
        install.save(saved);
      } catch (err) {
        if (!(err instanceof bundle.BundleError)) throw err;
        log(`jit: ${name}'s code not read: ${err.message}`);
      }
    }
    const chosenScript = jit.choose(name, bundleId, jitRequestsOf(bundleId), this.facts, chosen);
    const record = flow.loadRecord();
    // A served app's own tunnel goes through Mobile Data Mode too: on mobile
    // data alone, Airplane Mode is asked for again before it opens.
    try { return await jit.enable(s, () => this.dial(record), bundleId, name, t => this.status(t), chosenScript); } catch (e) {
      if (e instanceof jit.JitError) await this.jitAllowed(s, bundleId, name);
      throw e;
    }
  }

  /** Says why an app can't have JIT, when it's the app's signing (or it isn't there), in place of debugserver's refusal. */
  async jitAllowed(s, bundleId, name) {
    let listed;
    try { listed = await services.installedApps(s); } catch (e) { log(`jit: the iPhone's apps weren't listed (${words(e)})`); return; }
    const a = listed.find(x => text(x, 'CFBundleIdentifier') === bundleId);
    if (!a) throw new Failure(`${name} isn't on this iPhone.`);
    if (a.Entitlements && typeof a.Entitlements === 'object' && a.Entitlements['get-task-allow'] !== true) {
      throw new Failure(`${name} can't have JIT: it wasn't signed for development (an ad hoc or enterprise profile doesn't allow it).`);
    }
  }

  jitDevice() { return this.developerDevice('JIT'); }

  /** The iPhone's services with the developer disk image on it, which `what` needs (downloaded once, asked first). */
  async developerDevice(what) {
    let s = await this.deviceForTool();
    if (!(await jit.ddiInstalled(s))) {
      // iOS 26.4 and later take a cryptex; iOS 17 to 26.3 (an imported pairing file) the personalized image
      // (jit.usesCryptex).
      if (!jit.ddiKept(s)) {
        let size = 0;
        try { size = await jit.ddiDownloadSize(sources.client(), s); } catch (e) { size = 0; }
        const mb = size > 0 ? ` (${MB(size)} MB)` : '';
        if (!(await this.confirm('Download the Developer Disk Image?', `${what} needs it on this iPhone. siboot X downloads it once${mb}.`, 'Download'))) {
          throw new Cancelled(what + ' cancelled.');
        }
      }
      // Downloaded or not, Apple signs it for this iPhone (siboot 2.2.0).
      await this.mobile.requireInternet('disk image');
    }
    if (await jit.ensureDdi(s, sources.client(), t => this.status(t))) {
      // debugserver appears with the image: RSD is asked again.
      s = await this.servicesAgain(s);
    }
    return s;
  }

  /** `s` is kept by another from here on (a location that's held): the next task opens a tunnel of its own. */
  handOver(s) { if (this.session === s) this.session = null; }

  /** LiveContainer's identifier on the iPhone (the first one: its copies
   *  share its apps), else the one siboot X installed. */
  async lcId(s) {
    const ids = (await services.installedApps(s)).map(a => text(a, 'CFBundleIdentifier'));
    const lc = ids.find(i => i.startsWith('com.kdt.livecontainer')) || (install.installed().find(e => e.build === catalog.LIVECONTAINER
      || e.original_id.startsWith('com.kdt.livecontainer')) || {}).bundle_id;
    if (!lc) throw new Failure("LiveContainer isn't on this iPhone: install it from the Install tab first.");
    return lc;
  }

  /** Tools › JIT › In LiveContainer: LiveContainer's apps, read in its own
   *  Documents (lcapps.js), kept for `openjit lc`. */
  async loadLcApps() {
    const s = await this.deviceForTool();
    const lc = await this.lcId(s);
    this.status('Reading LiveContainer');
    const afc = await services.appContainer(s, lc, false);
    let apps;
    try { apps = await lcapps.read(afc); } finally { afc.close(); }
    lcapps.save(lc, apps);
    this.i.lc_apps = apps;
    this.i.jit_txm = jit.hasTxm(this.facts || {});
    log(`livecontainer: ${apps.length} app(s) in ${lc}`);
    return '';
  }

  /** JIT for an app inside LiveContainer, in one tap: LiveContainer started
   *  under the debugger with the app as its `selected` one, as its own JIT
   *  launch does (lcapps.js), served as StikDebug serves it. `script`: the
   *  user's choice (`openjit lc APP script`), else the one saved for the app
   *  (Tools › JIT: "lc:" and its identifier), else LiveContainer's
   *  (Universal: its apps ask through its process). */
  async enableJitLc(bundleId, script = null) {
    const s = await this.jitDevice();
    const lc = await this.lcId(s);
    const before = (lcapps.saved() || { apps: [] }).apps;
    this.status('Reading LiveContainer');
    const afc = await services.appContainer(s, lc, false);
    let a;
    try {
      a = await lcapps.find(afc, bundleId, before);
      if (a) await lcapps.giveContainer(afc, a.folder, a.bundle_id);
    } finally { afc.close(); }
    if (!a) throw new Failure(`LiveContainer doesn't have ${bundleId.trim()}, or hides or locks it.`);
    const chosen = script || state.settings().jit_scripts[lcapps.PREFIX + a.bundle_id] || null;
    const chosenScript = jit.choose(a.name, lc, [], this.facts, chosen);
    const record = flow.loadRecord();
    return jit.enable(s, () => this.dial(record), lc, a.name, t => this.status(t), chosenScript, ['-selected', a.folder]);
  }

  /** The device's services once the disk image is on. In Mobile Data Mode RSD
   *  is asked through the tunnel open, since a new tunnel needs Airplane Mode
   *  again; otherwise, or when that doesn't list debugserver, a new session
   *  is opened (siboot 2.2.0). */
  async servicesAgain(s) {
    if (this.mobile.on) {
      try {
        await s.discover();
        if (s.services[jit.DEBUG_PROXY] !== undefined) {
          log('jit: RSD asked again through the open tunnel');
          return s;
        }
        log('jit: RSD asked again lists no debugserver; opening a new tunnel');
      } catch (e) {
        if (!(e instanceof sessionMod.OpenError)) throw e;
        log(`jit: RSD asked again through the open tunnel: ${e.message}; opening a new tunnel`);
      }
    }
    await this.dropSession();
    return this.deviceForTool();
  }

  refreshCatalog() {
    if (this.i.refreshing) return this.catalogRefresh;
    this.i.refreshing = true;
    this.catalogRefresh = sources.refresh().then(([listed, kept]) => [listed, kept], e => {
      log('sources: the refresh failed: ' + e.message);
      return [this.i.catalog, sources.sources()];
    }).then(([listed, kept]) => {
      this.i.catalog = listed; this.i.sources = kept; this.i.refreshing = false;
    });
    return this.catalogRefresh;
  }

  addSource(url) {
    url = url.trim().replace(/\/+$/, '');
    if (!/^https?:\/\//.test(url)) throw new Failure("Paste the source's full https:// link.");
    const listed = sources.sources();
    const have = sources.listedAs(listed, url);
    if (have !== null && have !== undefined) throw new Failure(`You have this source already: ${have.name}.`);
    listed.push({ url, name: catalog.hostOf(url), error: '', identifier: '', also: [] });
    sources.saveSources(listed);
    this.i.sources = sources.sources();
    return this.refreshCatalog();
  }

  removeSource(url) {
    sources.saveSources(sources.sources().filter(s => s.url !== url));
    this.i.sources = sources.sources();
    return this.refreshCatalog();
  }

  /** Downloads a source's version, then sets it up as Custom for the Install tab. */
  async sourceDownload(key, index) {
    const [app, v] = this.catalogVersion(key, index);
    await this.downloadedCustom(v.url, v.sha256 || '');
    // Where it came from: its updates follow this source and track (My Apps › Updates).
    this.i.custom_source = { key, url: v.url, origin: v.source_url || '', channel: v.channel || '' };
    return `${app.name} ${v.version} is ready to install.`;
  }

  // ------------------------------------------------------------ Settings

  /** Signs `email` out (the one in use when it isn't said). Another one signed in here is in use then. */
  signOut(email = '') {
    return this.alone(async () => {
      const its = email.trim().toLowerCase() || accounts.inUse();
      await this.appleLock.run(async () => {
        if (its === accounts.inUse()) this.applePair = this.typed = null;
        accounts.forget(its);
      });
      this.forgetAccountView();
      this.showAccount();
    });
  }

  forgetAccountView() {
    this.i.account = { email: '', team: '', team_name: '', free: null };
    this.i.certs = this.i.app_ids = this.i.portal = null;
    this.i.certs_xcode = 0;
  }

  /** [cache, stored IPAs] in bytes. */
  cacheSizes() {
    const stored = storedIpas();
    let cache = 0, ipas = 0;
    for (const p of ipaFiles()) {
      let size;
      try { size = fs.statSync(p).size; } catch (e) { continue; }
      if (stored.has(path.resolve(p))) ipas += size; else cache += size;
    }
    for (const name of ['catalog.json', 'signed.ipa']) {
      try { cache += fs.statSync(state.path(name)).size; } catch (e) { /* none */ }
    }
    return [cache, ipas];
  }

  /** Settings › Clear cache: the sources' copy and every download no installed app is signed from. */
  clearCache() {
    const stored = storedIpas();
    let freed = removeIpas(p => !stored.has(p), this.busy());
    try {
      freed += fs.statSync(state.path('catalog.json')).size;
      fs.unlinkSync(state.path('catalog.json'));
    } catch (e) { /* none */ }
    this.i.catalog = [];
    log(`cache: cleared ${MB(freed)} MB`);
    return `Freed ${MB(freed + 500000)} MB.`;
  }

  /** Settings › Clear stored IPAs: the IPA each installed app was signed from. */
  clearIpas() {
    const stored = storedIpas();
    const freed = removeIpas(p => stored.has(p), this.busy());
    log(`cache: stored IPAs cleared, ${MB(freed)} MB`);
    return `Freed ${MB(freed + 500000)} MB.`;
  }

  /** Settings › Reset siboot X: forgets the Apple ID session, the pairing,
   *  sources, settings, downloads and its app list. Apps stay on the iPhone. */
  async reset() {
    this.crashLogs = [];
    await this.location.shut();
    await this.appleLock.run(async () => { this.applePair = this.typed = null; });
    await this.dropSession();
    for (const name of ['account.plist', 'team', 'pairing.plist', 'places.json', 'installed.json', 'catalog.json',
      'sources.json', 'settings.json', 'signing-key.der', 'signing-key.previous.der', 'anisette-server', 'anisette-choice', 'host-uuid',
      'device-port', 'welcomed', 'live.json', 'task-running', 'signed.ipa', 'host.plist', lcapps.SAVED, ...storelogin.FILES]) remove(state.path(name));
    flow.forget();      // a file imported for it too, and Direct Connection's
    // Other iPhones too (Tools › Devices): their pairings, lists and the selection.
    for (const name of [devices.TARGET, devices.REGISTRY]) remove(state.path(name));
    state.removeTree(state.path(devices.DIR));
    accounts.forgetAll();
    state.removeTree(catalog.downloadsDir());
    enterprise.forget();
    for (const folder of [require('./icons').customDir(), state.path('customize'), state.path('map')]) state.removeTree(folder);
    this.location = new location.Location(this);
    try {
      for (const name of fs.readdirSync(state.home())) if (name.startsWith('anisette-')) remove(state.path(name));
    } catch (e) { /* none */ }
    this.i = this.freshInner();
    log('reset: siboot X forgot everything; apps stay on the iPhone');
  }

  /** Settings › Switching from another version? (BariStore's): the file
   *  another siboot X or BariStore made, opened with its password and put in
   *  place of what siboot X keeps. A file found in Node.js Lab's folder is
   *  deleted once it worked. */
  async switchIn(textIn, password, filePath = '') {
    let payload, kind, files;
    try {
      if (filePath) textIn = switchMod.readFound(filePath);
      [payload, kind] = await switchMod.openFile(textIn, password);
      files = switchMod.checked(payload, kind);
    } catch (e) {
      if (e instanceof switchMod.SwitchError) throw new Failure(e.message);
      throw e;
    }
    if (this.start() === null) throw new Failure(BUSY);
    try {
      await this.appleLock.run(async () => { this.applePair = null; });
      await this.dropSession();
      switchMod.forgetCurrent();
      switchMod.putInPlace(files);
      this.i = this.freshInner();
    } finally {
      this.working = false;
    }
    const [origin, what, when] = switchMod.summary(payload, kind, files);
    log(`switch: took over ${files.length} files from ${origin} ${payload.version || ''}${when}: ${what}`);
    const deleted = filePath ? remove(filePath) : false;
    return { origin, what, deleted };
  }

  /** Settings › Log (BariStore's doctor): the recent log as one block of text,
   *  and with `checks` the network, tunnel and sign-in tried too. */
  report(checks) { return require('./doctor').report(this, checks); }

  // --- Settings › Anisette server (BariStore's Options › Anisette server) --------------------

  /** "" for Auto, else one of siboot X's servers or one the user added. */
  async setAnisette(url) {
    url = url.trim().replace(/\/+$/, '');
    if (!url) {
      await this.chooseEngine('');
      return 'Auto: siboot X tries the servers in turn, the ones most likely to work first.';
    }
    if (!anisette.NAMES.has(url) && !anisette.added().includes(url)) throw new Failure('Add the server first.');
    return this.chooseAnisette(url);
  }

  /** Settings and Tools › Developer portal › Make anisette on this iPhone; off, the server chosen before (or Auto) is
   *  again. */
  async anisetteOnDevice(on) {
    if (on === anisette.onDevice()) return '';
    if (on) {
      const before = anisette.chosen() || '';
      await this.chooseEngine(anisette.ON_DEVICE);
      state.saveSettings({ anisette_before: before });
      return 'Anisette is made on this iPhone from the next sign-in.';
    }
    await this.chooseEngine(state.settings().anisette_before);
    return 'Anisette comes from the servers again.';
  }

  // --- Developer portal › Anisette on this iPhone › Client configuration (SideStore's) ---

  /** What the page shows: the values set, siboot X's own, and the configuration as JSON. */
  static anisetteClient() {
    const values = clientconfig.current();
    return { values, defaults: clientconfig.defaults(), json: clientconfig.asJson(values), keep: state.settings().keep_anisette_client };
  }

  /** `values` in place of the configuration. Which Mac this iPhone says it is belongs to its identity and its sign-in:
   *  with another, both are made again, and those of before wait for the values to come back. */
  async setAnisetteClient(values) {
    try { values = clientconfig.clean(values); } catch (e) { throw new Failure(e.message); }
    const before = clientconfig.current();
    if (JSON.stringify(values) === JSON.stringify(before)) return 'Nothing changed.';
    if (this.working) throw new Failure(BUSY);
    this.working = true;
    try {
      await this.appleLock.run(async () => {
        state.saveSettings({ anisette_client: values });
        if (anisette.onDevice()) this.applePair = null;      // opened again with the new values
      });
    } finally { this.working = false; }
    log('anisette: client configuration: ' + (Object.keys(values).join(', ') || "siboot X's own"));
    if (!anisette.onDevice()) return 'Saved. Used when this iPhone makes the anisette.';
    if (clientconfig.identity(values) !== clientconfig.identity(before)) {
      return 'Saved. Apple sees another Mac now: the next sign-in on this iPhone’s anisette may ask for the password and a verification code.';
    }
    return 'Saved. Used from the next request on.';
  }

  /** A configuration as JSON: typed, a file's, or with `add` a server's answer put over the values set. */
  async setAnisetteClientJson(text, add = false) {
    let values;
    try {
      values = clientconfig.parse(text);
      if (add) {
        const named = clientconfig.named(text);
        values = Object.assign(Object.fromEntries(Object.entries(clientconfig.current()).filter(([k]) => !named.includes(k))), values);
      }
    } catch (e) { throw new Failure(e.message); }
    return this.setAnisetteClient(values);
  }

  /** What the user's anisette server says it is (/v3/client_info), or the first of Auto's that answers. */
  async fetchAnisetteClient() {
    const own = anisette.onDevice() ? state.settings().anisette_before : anisette.chosen();
    let got;
    try { got = await clientconfig.fetch(gsa.httpClient(), own ? [own] : anisette.SERVERS.slice(0, 4)); } catch (e) { throw new Failure(e.message); }
    return { server: anisette.NAMES.get(got[0]) || got[0].replace(/^https?:\/\//, ''), json: got[1] };
  }

  exportAnisetteClient() {
    return { name: 'anisette-config.json', type: 'application/json',
      data: Buffer.from(clientconfig.asJson(clientconfig.current()), 'utf8').toString('base64') };
  }

  /** SideStore's Reset adi.pb: the identities made on this iPhone go, and the sign-in made with one. The signing
   *  certificate stays. Without `keep` the client configuration goes too. */
  async resetAnisetteIdentity(keep) {
    if (this.working) throw new Failure(BUSY);
    this.working = true;
    const here = anisette.onDevice(), email = accounts.inUse();
    try {
      await this.appleLock.run(async () => {
        this.applePair = this.typed = null;
        for (const name of [...accounts.SIGN_IN, ...(here ? [] : storelogin.FILES)]) remove(state.path(name));        // those are the servers' too
        try { anisette.forgetIdentities(here); } catch (e) { throw new Failure("The identity couldn't be deleted: " + e.message); }
        accounts.park(email);          // the copy in its folder had both too
        state.saveSettings(keep ? { keep_anisette_client: true } : { keep_anisette_client: false, anisette_client: {} });
      });
      this.forgetAccountView();
      this.showAccount();
    } finally { this.working = false; }
    log(`anisette: ${here ? "this iPhone's" : "the servers'"} adi.pb was reset` + (keep ? '' : ', and the client configuration'));
    return 'Cleared adi.pb! Signed out of your Apple ID: the next sign-in starts fresh'
      + (keep ? '.' : ', and the client configuration is back to its defaults.');
  }

  /** A server of the user's own: checked, kept in the list and chosen. */
  async addAnisette(url) {
    url = url.trim().replace(/\/+$/, '');
    const hostPart = url.startsWith('https://') ? url.slice(8) : url.startsWith('http://') ? url.slice(7) : '';
    if (!hostPart || /\s/.test(hostPart)) throw new Failure("Enter the server's address, starting with https://");
    const message = await this.chooseAnisette(url);
    // The saved list, not added(): that one counts the chosen server already.
    const listed = (state.settings().anisette_servers || []).filter(u => typeof u === 'string');
    if (!anisette.NAMES.has(url) && !listed.includes(url)) state.saveSettings({ anisette_servers: listed.concat([url]) });
    return message;
  }

  removeAnisette(url) {
    state.saveSettings({ anisette_servers: anisette.added().filter(s => s !== url) });
    if (anisette.chosen() === url) anisette.choose('');
  }

  /** Saves the choice. A sign-in belongs to the identity it was made with, so the one made with the servers waits aside
   *  while this iPhone makes the anisette, and the other way round. */
  async chooseEngine(url) {
    if ((url === anisette.ON_DEVICE) === anisette.onDevice()) { anisette.choose(url); return; }
    if (this.working) throw new Failure(BUSY);
    this.working = true;
    try {
      await this.appleLock.run(async () => {
        this.applePair = null;
        accounts.swapEngine();
        anisette.choose(url);
      });
      this.forgetAccountView();
      this.showAccount();
    } finally { this.working = false; }
    log('anisette: made ' + (url === anisette.ON_DEVICE ? 'on this iPhone' : 'by a server') + ' from now on');
  }

  async chooseAnisette(url) {
    let info;
    try { info = await anisette.advertised(gsa.httpClient(), url); } catch (e) { throw new Failure(e.message); }
    await this.chooseEngine(url);
    log(`anisette: chosen ${url} (${info.client_info})`);
    const shown = info.client_info.split('>')[0].replace(/^</, '');
    return `Saved. ${anisette.NAMES.get(url) || url.split('://').slice(1).join('://') || url} answers as ${shown}.`;
  }

  forgetTeam() {
    remove(state.path('team'));
    this.showAccount();
  }

  async forgetPairing() {
    await this.dropSession();
    const udid = devices.current();
    if (udid) {
      // Another iPhone: it leaves the list with its files; this iPhone is selected again.
      devices.forget(udid);
      await this.deviceChanged();
      return;
    }
    // This iPhone: its own pairing and a file imported for it.
    flow.forget();
    remove(devices.path(lcapps.SAVED));
    this.i.device = unpairedDevice();
    this.i.targets = this.i.apps = this.i.profiles = this.i.jit_apps = this.i.lc_apps = null;
  }

  async developerMode(turnOn) {
    const s = await this.deviceForTool();
    if ((await services.developerMode(s)) === true) return 'Developer Mode is already on.';
    try {
      await services.developerModeRequest(s, turnOn ? services.TURN_ON_DEVELOPER_MODE : services.SHOW_DEVELOPER_MODE);
    } catch (e) {
      if (turnOn && e instanceof services.ServiceError) {
        throw new Failure(`iOS only allows this without a passcode (${e.message}). Show it in Settings instead.`);
      }
      throw e;
    }
    return turnOn ? 'The iPhone is restarting. Unlock it and tap Turn On.' : 'Developer Mode is now in Settings › Privacy & Security.';
  }

  /** Whether the branch siboot X is published on holds a newer build. */
  async checkSelfUpdate() {
    const newer = await require('./update').newerAvailable();
    this.i.self_update = newer;
    return newer;
  }

  /** My Apps › Updates › Check for updates: every source again, and whether a newer siboot X is published. */
  async checkUpdates() {
    this.status('Reading your sources');
    let listed, kept;
    try { [listed, kept] = await sources.refresh(); } catch (e) { throw new Failure(`The sources couldn't be read (${words(e)}).`); }
    this.i.catalog = listed; this.i.sources = kept;
    this.status('Checking for a newer siboot X');
    const newer = await this.checkSelfUpdate();
    const n = sourcesUpdates(listed, install.installed(), this.ios()).length + (newer ? 1 : 0);
    return n ? `${n} update${n === 1 ? '' : 's'}.` : 'Everything is up to date.';
  }

  /** About › Check for updates: the published build in place of this one,
   *  then siboot X starts again into it at the same address (the page
   *  reloads by itself). */
  async updateSiboot() {
    const version = await require('./update').run(t => this.status(t));
    if (version === null) return `siboot X ${VERSION} is the newest.`;
    setTimeout(() => {     // time for the page to see the task's end
      log(`update: ${version} is in place; starting it`);
      if (this.onUpdated) this.onUpdated();
    }, 1500);
    return `Updated to ${version}. siboot X starts again; this page reloads by itself.`;
  }

  /** Settings › Crash logs: the newest ones of the apps siboot X installs, and of the app it runs in. */
  async findCrashes() {
    const s = await this.deviceForTool();
    this.status('Looking for crash logs');
    const installed = install.installed().map(e => e.name);
    this.crashLogs = (await services.crashReports(s, paths => crashes.pick(paths, installed), crashes.MOST))
      .map(([p, data]) => crashes.kept(p, data, installed));
    log(`crashes: ${this.crashLogs.length} on this iPhone from the last ${crashes.DAYS} days`);
    this.i.crashes = this.crashLogs.map(({ name, app, date, why }) => ({ name, app, date, why }));
    return this.crashLogs.length ? '' : `No crash logs from the last ${crashes.DAYS} days.`;
  }

  /** One of those found, to read and to save. */
  crashLog(name) {
    const c = this.crashLogs.find(x => x.name === name);
    if (!c) throw new Failure("That crash log isn't here any more. Look again.");
    return { brief: c.brief, file: { name: c.name + '.txt', type: 'text/plain', data: Buffer.from(c.text, 'utf8').toString('base64') } };
  }

  /** Settings › Help › Report a problem or Request or suggestion: a new GitHub
   *  issue with it, opened from the page. Node.js Lab's page copies the whole
   *  report itself when the address holds less, or when GitHub didn't open
   *  (`copy`: the text to put on the clipboard). */
  async reportIssue(kind, title, body, logs, withCrashes = false) {
    if (!(title.trim() || body.trim())) throw new Failure(kind === 'bug' ? 'Write what happened first.' : 'Write your request first.');
    const [url, whole, cut] = await require('./doctor').issue(this, kind, title, body, logs, withCrashes ? this.crashLogs : []);
    const opened = await this.openApp(url, 'Open GitHub');
    const copy = cut || !opened ? whole : '';
    const message = !opened
      ? "GitHub didn't open. Copy the report and paste it in a new issue at github.com/iamgasgass/sibootX/issues."
      : 'GitHub shows your report: check it and submit it there.' + (cut ? " It was too long for GitHub's link: copy it and paste it there." : '');
    return { opened, url, whole, cut, copied: false, copy, message };
  }

  /** Hands an app's URL to iOS through the page (Node.js Lab's Node has no
   *  `openurl`): the page follows the link, and shows it as a button to tap
   *  when its browser wants a tap for it. Whether the app opened: the page
   *  went hidden meanwhile, or said so; it has 45 s (a tap). */
  async openApp(url, title = 'Open') {
    this.opens += 1;
    const id = this.opens;
    const sent = Date.now() / 1000;
    const answered = new Event();
    this.openAnswer = { id, answered, value: null };
    this.i.open = { id, url, title };
    try {
      const until = Date.now() + 45000;
      while (Date.now() < until) {
        if (this.hiddenAt >= sent) return true;
        if (await answered.wait(250)) {
          if (this.openAnswer && this.openAnswer.id === id && this.openAnswer.value !== null) return this.openAnswer.value;
          return this.hiddenAt >= sent;
        }
        if (this.stopped()) return false;
      }
      return this.hiddenAt >= sent;
    } finally {
      if (this.i.open && this.i.open.id === id) this.i.open = null;
      log(`open: ${url.split('?')[0]} ${this.hiddenAt >= sent ? 'opened' : 'answered'}`);
    }
  }

  /** The page's answer to an open (true: it went to the app; false: closed). */
  opened(id, value) {
    const a = this.openAnswer;
    if (!a || a.id !== id) return false;
    a.value = value === true ? true : value === false ? false : null;
    a.answered.set();
    return true;
  }
}

const b64 = s => {
  const t = String(s || '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length % 4) return null;
  return Buffer.from(t, 'base64');
};

const unixOf = v => (v instanceof Date && !isNaN(v.getTime()) ? Math.floor(v.getTime() / 1000) : 0);

/** The certificate alone, as a sign-in to hand over: what iLoader X reads. */
function certificateOnly(team, cert) {
  let data;
  try { data = p12.pkcs12(cert.der, cert.key, cert.machineId, 'siboot X'); } catch (e) {
    log('handoff: no .p12 for iLoader X: ' + e.message);
    return null;
  }
  return new handoff.SignIn('', '', team, '', 0, data, cert.machineId, Buffer.alloc(16), Buffer.alloc(0), []);
}

/** The kinds of JIT request found in the code of an app siboot X signed, else none known. */
function jitRequestsOf(bundleId) {
  const e = install.installed().find(x => x.bundle_id === bundleId);
  return e ? e.jit_requests : [];
}

/** Apps deleted on the Home Screen are forgotten when the iPhone's list is
 *  read (BariStore's, as AltStore does). An empty list is no answer. */
const PROFILE_REMOVABLE = ['expired', 'unused', 'replaced'];

/** Strings in code point order, as Python compares them. */
function cmpText(a, b) {
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d) return d;
  }
  return x.length - y.length;
}

/** The iPhone's provisioning profiles as Tools lists them (profile_rows in app.py): `plists` are the profiles'
 *  plists, `apps` the apps on the iPhone ({bundle_id, name, app_id}). A profile covers an app when its
 *  application-identifier is the app's or one of its extensions', names the app or one of its extensions, or is
 *  a wildcard the app's bundle identifier starts with. Its state: expired (it has ended), unused (no app on the
 *  iPhone uses it), replaced (another profile for the same identifier ends later and lists every certificate
 *  this one lists), wildcard (kept while valid), in use. The first three can go (`removable`). Removable ones
 *  come first, then by the day they end. */
function profileRows(plists, apps, now) {
  const rows = [];
  for (const p of plists) {
    if (!p || typeof p !== 'object' || Array.isArray(p) || Buffer.isBuffer(p) || p instanceof Date) continue;
    const uuid = text(p, 'UUID');
    if (!uuid) continue;
    const ents = p.Entitlements && typeof p.Entitlements === 'object' && !Array.isArray(p.Entitlements) &&
      !Buffer.isBuffer(p.Entitlements) && !(p.Entitlements instanceof Date) ? p.Entitlements : {};
    const full = text(ents, 'application-identifier');
    const teams = Array.isArray(p.TeamIdentifier) ? p.TeamIdentifier : [];
    const team = teams.length && typeof teams[0] === 'string' ? teams[0] : '';
    let ident;
    if (team && full.startsWith(team + '.')) ident = full.slice(team.length + 1);
    else ident = full.includes('.') ? full.slice(full.indexOf('.') + 1) : full;
    const certs = Array.isArray(p.DeveloperCertificates) ? p.DeveloperCertificates : [];
    rows.push({ uuid, name: text(p, 'Name'), app_id: ident, full, team, expires: unixOf(p.ExpirationDate),
      created: unixOf(p.CreationDate), certs: new Set(certs.filter(c => Buffer.isBuffer(c)).map(c => c.toString('hex'))) });
  }
  const covers = (r, a) => {
    const bid = a.bundle_id, aid = a.app_id;
    if (!r.full) return false;
    if (aid && (r.full === aid || r.full.startsWith(aid + '.'))) return true;
    if (!bid) return false;
    if (r.app_id.endsWith('*')) return bid.startsWith(r.app_id.slice(0, -1));
    return r.app_id === bid || r.app_id.startsWith(bid + '.');
  };
  const newer = (q, r) => (q.expires - r.expires || q.created - r.created || cmpText(q.uuid, r.uuid)) > 0;
  const subset = (a, b) => [...a].every(c => b.has(c));
  const out = [];
  for (const r of rows) {
    const users = apps.filter(a => covers(r, a));
    let st;
    if (r.expires <= now) st = 'expired';
    else if (r.app_id.endsWith('*')) st = 'wildcard';
    else if (!users.length) st = 'unused';
    else if (rows.some(q => q !== r && q.full === r.full && q.expires > now && subset(r.certs, q.certs) && newer(q, r))) st = 'replaced';
    else st = 'in use';
    const names = [];
    for (const a of users) if (!names.includes(a.name)) names.push(a.name);
    out.push({ uuid: r.uuid, name: r.name, app_id: r.app_id, team: r.team, expires: r.expires, created: r.created,
      apps: names, state: st, removable: PROFILE_REMOVABLE.includes(st) });
  }
  out.sort((x, y) => (x.removable === y.removable ? 0 : x.removable ? -1 : 1) || x.expires - y.expires ||
    cmpText(x.name, y.name) || cmpText(x.uuid, y.uuid));
  return out;
}

/** A pairing file's size at most (as the page picks it: 256 KB), in base64. */
// A pairing file's size at most (imported.MOST, as the page picks it), in base64.
const PAIRING_FILE_B64 = Math.floor(4 * (imported.MOST + 2) / 3);

/** What siboot X noted of each app's profile, made what the iPhone has now (loadApps): an app refreshed elsewhere
 *  (by iLoader X, SideStore or another siboot X), or whose profile siboot X noted before a later one, lasts as its
 *  newest profile says. Tools › Devices (its days left), the refresh and its reminders go by it, as My apps does.
 *  True when it changed anything (app.py's sync_expiry). */
function syncExpiry(kept, listed) {
  const byId = new Map(listed.filter(a => a.expires).map(a => [a.bundle_id, a.expires]));
  let changed = false;
  for (const e of kept) {
    const until = byId.get(e.bundle_id);
    if (until && until !== e.expires) {
      log(`apps: ${e.bundle_id}'s profile lasts until ${install.date(until)} (noted ${e.expires ? install.date(e.expires) : 'none'})`);
      e.expires = until;
      changed = true;
    }
  }
  if (changed) install.save(kept);
  return changed;
}

function forgetMissing(entries, onDevice) {
  if (!onDevice.length) return entries;
  const kept = entries.filter(e => onDevice.includes(e.bundle_id));
  if (kept.length !== entries.length) {
    for (const e of entries) if (!onDevice.includes(e.bundle_id)) log(`apps: ${e.name} (${e.bundle_id}) is no longer on the iPhone; siboot X forgets it`);
    for (const e of entries) if (!onDevice.includes(e.bundle_id)) customize.ofInstalled(e.bundle_id).forget();
    install.save(kept);
  }
  return kept;
}

// What installd says when it refuses an app for its signature, entitlements, identifiers, profile or extensions,
// in lower case (BariStore 1.3.4).
const SIGNING_WORDS = ['verif', 'entitlement', 'identifier', 'profile', 'signature', 'plugin', 'extension', 'appex'];

/** Whether another team signed `entry` (a certificate's, or an Apple ID's): iOS won't have it replaced by `team`'s,
 * which is installed beside it. */
function otherTeam(entry, team) { return !!entry.team && entry.team !== team; }

/** Keeps what signing `entry` again gave, in place of the record it had. */
function resigned(entry, prepared, team) {
  const old = entry.bundle_id;
  entry.cert_serial = prepared.certSerial; entry.expires = prepared.expires;
  entry.bundle_id = prepared.bundleId; entry.team = team;
  entry.jit_requests = [...prepared.requests]; entry.jit_read = true;
  entry.ext_ids = [...(prepared.extIds || [])];
  entry.path = ''; entry.shown_version = prepared.shownVersion || '';
  if (entry.bundle_id !== old) customize.ofInstalled(old).copyTo(customize.ofInstalled(entry.bundle_id));
  install.save(install.installed().filter(e => e.bundle_id !== old && e.bundle_id !== entry.bundle_id).concat([entry]));
}

/** The running install or task, kept in a file while it runs (BariStore's
 *  mark_task): one that stops during it leaves the file, and the next start says so. */
function markTask(title, tool, build = '') {
  const p = state.path('task-running');
  try {
    if (title === null) fs.unlinkSync(p);
    else state.writePrivate(p, JSON.stringify({ title, tool, build }));
  } catch (e) { /* best effort */ }
}

/** What the last run stopped during, as a failed task, or null. */
function stoppedTask() {
  const p = state.path('task-running');
  let saved;
  try {
    saved = JSON.parse(fs.readFileSync(p, 'utf8'));
    fs.unlinkSync(p);
  } catch (e) { return null; }
  if (!saved || typeof saved !== 'object' || typeof saved.title !== 'string') return null;
  log(`task: ${saved.title} did not finish: siboot X stopped during it`);
  return { title: saved.title, tool: typeof saved.tool === 'string' ? saved.tool : '',
    build: typeof saved.build === 'string' ? saved.build : '', error: `siboot X stopped before this was done. ${held.WHY}` };
}

/** Every IPA siboot X keeps (downloads/). */
function ipaFiles() {
  const d = catalog.downloadsDir();
  try { return fs.readdirSync(d).filter(n => n.endsWith('.ipa')).map(n => path.join(d, n)); } catch (e) { return []; }
}

/** The IPAs installed apps are signed from. */
const storedIpas = () => new Set(install.installed().filter(e => e.ipa).map(e => path.resolve(e.ipa)));

/** Deletes the kept IPAs `which` picks (with what's kept beside each); while
 *  a task runs, those of the last hour stay. The bytes freed. */
function removeIpas(which, busy) {
  const hourAgo = Date.now() - 3600 * 1000;
  let freed = 0;
  for (const p of ipaFiles()) {
    try {
      const st = fs.statSync(p);
      if (!which(path.resolve(p)) || (busy && st.mtimeMs > hourAgo)) continue;
      fs.unlinkSync(p);
      freed += st.size;
    } catch (e) { continue; }
    remove(p.slice(0, -4) + '.json');
  }
  return freed;
}

/** `openjit APP`: the app named by its bundle id as installed or as
 *  published, in any case; else the id as typed. [bundle id, name to show] */
function jitTarget(name) {
  const entries = install.installed();
  const want = name.trim().toLowerCase();
  const e = entries.find(x => x.bundle_id.toLowerCase() === want) || entries.find(x => x.original_id.toLowerCase() === want);
  return e ? [e.bundle_id, e.name] : [name.trim(), name.trim()];
}

/** What My Apps › App IDs says about each App ID (BariStore's). `apps`:
 *  [bundle id, name] of the apps on the iPhone. */
function labelAppIds(ids, apps, entries) {
  const holder = i => {
    const matches = apps.filter(([b]) => i === b || i.startsWith(b + '.'));
    return matches.length ? matches.reduce((m, x) => (x[0].length > m[0].length ? x : m)) : null;
  };
  const appIdName = i => { const a = ids.find(x => x.identifier === i); return a ? a.name : null; };
  const reused = (b, appName) => {
    const e = entries.find(x => x.bundle_id === b);
    if (e) return !!e.original_id && !b.startsWith(e.original_id);
    const n = appIdName(b);
    return n !== null && n.toLowerCase() !== portalMod.cleanName(appName).toLowerCase();
  };
  const out = [];
  for (const a of ids) {
    const h = holder(a.identifier);
    let title, note, app;
    if (h && h[0] === a.identifier) {
      [title, note, app] = reused(...h) ? [a.name, 'used by ' + h[1], h[1]] : [h[1], '', h[1]];
    } else if (h) {
      const parent = reused(...h) ? appIdName(h[0]) : null;
      [title, note, app] = [h[1], parent ? `created under the ${parent} App ID` : 'extension', h[1]];
    } else {
      const parents = ids.filter(p => a.identifier.startsWith(p.identifier + '.'));
      const parent = parents.length ? parents.reduce((m, x) => (x.identifier.length > m.identifier.length ? x : m)) : null;
      [title, note, app] = [a.name, parent ? 'under ' + parent.name : '', ''];
    }
    out.push({ identifier: a.identifier, name: a.name, expires: a.expires, app, title, note });
  }
  return out;
}

module.exports = { CUSTOM_PART, CONFIRM, memoryNote, STEPS, PENDING, ACTIVE, WAITING, DONE, FAILED, DEVMODE_OFF, NO_DEVICE, NEEDS_PAIRING_FILE,
  IMPORTED_REFUSED, IMPORT_STEPS, IMPORT_GUIDE, LOCKDOWN_THIS_IPHONE, unpairedDevice, notPaired, BUSY, PAIRING_NEEDS_WIFI,
  WAITING_LOOPBACK, routeGuide, Failure, Cancelled,
  NotPairedYet, bounded, words, bootId, displayName, stepsFor, signFailure, day, savedTeam, offer, tracks, sourcesUpdates,
  percentEncode, livecontainerCertificateUrl, App, certificateOnly, jitRequestsOf, forgetMissing, syncExpiry, profileRows, SIGNING_WORDS, resigned,
  markTask, stoppedTask, ipaFiles, storedIpas, removeIpas, jitTarget, labelAppIds };
