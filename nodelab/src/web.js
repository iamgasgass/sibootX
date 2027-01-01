'use strict';
// siboot X's page, in Node.js Lab's own browser: siboot X serves it on this
// iPhone's loopback (main.js). Port of ashell/sibootx/web.py.
//
// The page reads siboot X's state (`api/state`), sends what's tapped
// (`api/action`), uploads an IPA picked from Files (`api/upload`), and reads
// the log (`api/log`). Its art is iLoader X's (`assets/`).
//
// How the page is kept to this iPhone, and to itself:
//
// * Every path starts with 128 random bits, kept from run to run (the key).
//   Any app on the iPhone, and any website open in Safari, can reach a
//   loopback port, but none can guess the key.
// * The listener takes connections on 127.0.0.1 alone, and the Host header
//   must name the loopback and this port: no DNS rebinding.
// * A POST must come from this page's own origin when the browser names one,
//   and an action must be JSON, so a form on another site can't send one.
// * The page loads its scripts from nowhere else, can't be framed and sends
//   no referrer: its address carries the key. Pictures may come from the
//   sources' own https addresses (their apps' icons).
// * What's typed (an Apple ID's password, a code) goes to the question that
//   asked for it and no further: it's never part of the state sent back.
//
// iOS takes a suspended app's sockets: a listener that stops answering is
// made again on the same port (`Web.watch`, BariStore's), and the page, which
// keeps polling, goes on by itself.

const { URLSearchParams } = require('url');   // not a global in Node.js Lab's vm2 sandbox
const fs = require('fs');
const path = require('path');
const nodeHttp = require('http');
const net = require('net');
const nodeCrypto = require('crypto');

const appMod = require('./app');
const host = require('./host');
const catalog = require('./catalog');
const anisette = require('./apple/anisette');
const resources = require('./resources');
const direct = require('./device/direct');
const location = require('./location');
const maps = require('./maps');
const routes = require('./routes');
const state = require('./state');
const switchMod = require('./switch');
const { line: log } = require('./log');
const wireguard = require('./device/wireguard');

const CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; " +
  "img-src 'self' data: blob: https:; media-src 'self' blob: mediastream:; base-uri 'none'; form-action 'none'; " +
  "frame-ancestors 'none'";
// iLoader X's art.
const ART = ['SibootLogo', 'AppLogo', 'SideStoreLogo', 'LiveContainerLogo', 'MadeiraLogo', 'AltStoreLogo', 'AppsLogo',
  'CertsLogo', 'EntitlementsLogo', 'JITLogo', 'PairingLogo', 'SourcesLogo', 'DownloadsLogo', 'DevicesLogo', 'SideBySideLogo', 'ProfilesLogo',
  'PortalLogo', 'LocationLogo'];
const HEAD_WAIT = 15;       // a request's head must come this soon (browsers open connections ahead of need)
const ACTION_MOST = 8 << 20; // an action's bytes: Customize sends an icon at every size it has
const BODY_WAIT = 60;       // an upload that sends nothing for this long has stopped
// Links siboot X may hand to iOS (`open_url`): the apps it installs and hands over to, Shortcuts and web pages
// (About's credits, the App Store).
const OPENABLE = ['iloaderx://', 'sidestore://', 'livecontainer://', 'altstore-classic://', 'shortcuts://', 'https://'];
// What the page may save in the Files app's sibootx folder.
const SAVABLE = ['.plist', '.p12', '.mobileprovision', '.ics'];
const QUIET = new Set(['answer', 'check', 'opened']);

/** `%XX` decoded (a `+` stays a `+`: SideStore encodes base64's). */
function percentDecode(textIn) {
  const b = Buffer.from(textIn, 'utf8');
  const out = [];
  const hex = c => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
  for (let i = 0; i < b.length;) {
    if (b[i] === 0x25 && i + 2 < b.length && hex(b[i + 1]) && hex(b[i + 2])) {
      out.push(parseInt(b.toString('latin1', i + 1, i + 3), 16));
      i += 3;
    } else out.push(b[i++]);
  }
  return Buffer.from(out);
}

const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
/** The .p12 and password in SideStore's callback, `data=<base64,
 *  percent-encoded>&password=<as it is>`: the password comes last and may
 *  hold an `&`. null when there's no certificate in it. */
function certificateLink(query) {
  const at = query.indexOf('password=');
  let fields, password;
  if (at >= 0 && (at === 0 || query[at - 1] === '&')) [fields, password] = [query.slice(0, at), query.slice(at + 9)];
  else [fields, password] = [query, ''];
  const data = fields.split('&').find(f => f.startsWith('data='));
  if (data === undefined) return null;
  const raw = percentDecode(data.slice(5));
  const textIn = raw.toString('utf8');
  if (Buffer.compare(Buffer.from(textIn, 'utf8'), raw) !== 0) return null;      // not UTF-8
  const t = textIn.split(/\s+/).join('');
  let p12 = null;
  const bare = t.replace(/=+$/, '');
  for (const attempt of [
    () => (B64.test(t) && t.length % 4 === 0 ? Buffer.from(t, 'base64') : null),
    () => { const padded = bare + '='.repeat((4 - bare.length % 4) % 4); return B64.test(padded) && bare.length % 4 !== 1 ? Buffer.from(padded, 'base64') : null; },
    () => (/^[A-Za-z0-9_-]*={0,2}$/.test(t) ? Buffer.from(t, 'base64url') : null),
  ]) {
    p12 = attempt();
    if (p12 !== null) break;
  }
  if (p12 === null || !(p12.length > 64 && p12.length < 64 * 1024)) return null;
  return [p12, percentDecode(password).toString('utf8')];
}

const CERTIFICATE_PAGE = (app, key) => `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>siboot X</title>
<style>body{font:17px -apple-system,system-ui,sans-serif;margin:0;padding:48px 24px;text-align:center;
color:#111;background:#f2f2f7}@media(prefers-color-scheme:dark){body{color:#eee;background:#000}}
h1{font-size:22px}a{color:#2669ed}</style></head><body><h1>siboot X has SideStore's certificate</h1>
<p>Go back to ${app}: siboot X asks there before it signs with it.</p>
<p><a href="/${key}/#certs">Open siboot X here</a></p></body></html>`;

const WELCOME_PAGE = app => `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>siboot X</title>
<style>body{font:17px -apple-system,system-ui,sans-serif;margin:0;padding:48px 24px;text-align:center;
color:#fbf3f5;background:#14060a}h1{font-size:22px}code{word-break:break-all}</style></head><body>
<h1>siboot X is running</h1><p>Open the address siboot X showed in ${app}'s console (it ends with a long key),
or run app.js again: this address leads to siboot X for ten minutes after it starts.</p></body></html>`;

/** A file handed to another app on this iPhone by address (Install to
 *  LiveContainer), as BariStore's. Served at /share/<128-bit random>/<name>
 *  to whoever asks 127.0.0.1 for it, without the page's key, until closed. */
class Share {
  constructor(p) {
    this.path = p;
    this.size = fs.statSync(p).size;
    this.id = nodeCrypto.randomBytes(16).toString('hex');
    this.name = path.basename(p).replace(/ /g, '-');
    this.bytes = 0;
    this.whole = false;
    Share.shares.set(this.id, this);
  }
  url() { return `http://127.0.0.1:${Share.port}/share/${this.id}/${encodeURIComponent(this.name)}`; }
  sent() { return this.bytes; }
  done() { return this.whole; }
  close() { Share.shares.delete(this.id); }
}
Share.shares = new Map();
Share.port = 0;

const str = (r, k) => (typeof r[k] === 'string' ? r[k] : '');
const index = (r, k) => (Number.isInteger(r[k]) && r[k] >= 0 ? r[k] : null);

const dict = (r, k) => (r[k] && typeof r[k] === 'object' && !Array.isArray(r[k]) ? r[k] : {});
/** The app a page of Customize is for: "custom", or one of iLoader X's builds. */
const appKey = r => catalog.fromKey(str(r, 'app')) || catalog.CUSTOM;

/** A task started (true) or refused (false: busy), or an error (string). */
function reply(startedOrError) {
  if (startedOrError === true) return { ok: true };
  return { ok: false, message: startedOrError === false ? appMod.BUSY : startedOrError };
}

/** SideStore's certificate export, asked to answer to this page's /certificate. */
function sidestoreCertificateLink(web) {
  const back = `http://127.0.0.1:${web.port}/${web.key}/certificate?data=$(BASE64_CERT)&password=$(PASSWORD)`;
  return 'sidestore://certificate?callback_template=' + appMod.percentEncode(back);
}

/** /api/switch: what the page sent, put in place (app.switchIn). */
async function switchIn(app, r) {
  try {
    const done = await app.switchIn(str(r, 'text'), str(r, 'password'), str(r, 'path'));
    return { ...done, ok: true };
  } catch (e) {
    if (e instanceof appMod.Failure) {
      log('switch: ' + e.message);
      return { ok: false, message: e.message };
    }
    log('switch: failed: ' + (e.stack || e.message));
    return { ok: false, message: 'The switch failed: ' + (e.message || e.constructor.name) };
  }
}

/** A file the page can't hand over: saved where the Files app shows it. */
function saveFile(name, data) {
  name = path.basename(name);
  if (!SAVABLE.some(x => name.endsWith(x)) || name.startsWith('.')) throw new appMod.Failure('Not a file siboot X exports.');
  if (!B64.test(data) || data.length % 4) throw new appMod.Failure("The file wasn't received whole.");
  fs.writeFileSync(path.join(state.exports(), name), Buffer.from(data, 'base64'));
  return `Saved in Files: On My iPhone › ${host.appName()} › root › sibootx › ${name}`;
}

/** A tap on Tools › Location (location.js). */
async function locate(app, r, task) {
  const x = app.location, what = str(r, 'do'), { at } = r, name = str(r, 'name'), number = index(r, 'id') || 0;
  const begin = job => task('location', location.TITLE, job);
  switch (what) {
    case 'set': {
      const moved = await x.move(at, name);
      return moved ? { ok: true, message: moved } : begin(() => x.set(at, name));
    }
    case 'travel': case 'file': return begin(() => x.ask(r));          // a command's (commands.js)
    case 'play': return begin(() => x.play());
    case 'find': return task('location', 'Plan a route', () => x.findRoute());
    case 'way': return { ...x.drawn(), ok: true };
    case 'search': {
      const typed = routes.coordinate(str(r, 'text').trim());
      return { ok: true, found: typed ? [{ at: typed, name: '', where: '' }] : await maps.search(str(r, 'text').trim()) };
    }
    case 'reset': return { ok: true, message: await x.reset() };
    case 'pause': x.pause(); break;
    case 'resume': x.resume(); break;
    case 'stop': x.stop(); break;
    case 'drop': x.drop(); break;
    case 'choose': x.choose({ mode: str(r, 'mode'), fromHere: r.from_here, speed: str(r, 'speed'), end: str(r, 'end') }); break;
    case 'stop_add': x.addStop(at, name); break;
    case 'stop_remove': x.removeStop(number); break;
    case 'stop_move': x.moveStop(number, r.up === true ? -1 : 1); break;
    case 'stops_clear': x.clearStops(); break;
    case 'place_save': x.savePlace(name, at); break;
    case 'place_rename': x.renamePlace(number, name); break;
    case 'place_delete': x.deletePlace(number); break;
    default: return { ok: false, message: `siboot X doesn't know “${what}”.` };
  }
  return { ok: true, message: '' };
}

/** What a tap on the page asks for. Long work runs as a task, and the page follows it in the state. */
async function action(app, r, web) {
  const a = str(r, 'action');
  if (!QUIET.has(a)) log('page: ' + a);
  const ok = { ok: true };
  // `auto`: the page's own load as a tool's page opens, not a tap.
  const task = (tool, title, job) => reply(app.spawnTask(tool, title, job, r.auto === true));
  const failureOf = async f => {
    try { return { ok: true, message: await f() }; } catch (e) {
      if (e instanceof appMod.Failure) return { ok: false, message: e.message };
      throw e;
    }
  };
  try {
    switch (a) {
      case 'settings': {
        // Options: the theme, the black background and the install defaults (BariStore's).
        const before = state.settings().direct_connection;
        const patch = { ...dict(r, 'settings') };
        if (typeof patch.device_ip === 'string') { await app.setLoopbackIp(patch.device_ip); delete patch.device_ip; }
        state.saveSettings(patch);
        if (state.settings().direct_connection !== before) {
          log('direct: turned ' + (before ? 'off' : 'on'));
          direct.goAhead();
          app.checkNetwork();
        }
        return ok;
      }
      case 'choose':
        app.chooseBuild(catalog.fromKey(str(r, 'build')) || catalog.ILOADERX, str(r, 'channel') === catalog.NIGHTLY ? catalog.NIGHTLY : catalog.STABLE);
        return ok;
      case 'version': app.chooseVersion(index(r, 'index')); return ok;
      case 'load_versions': app.loadVersions(); return ok;
      case 'install': app.startInstall(); return ok;
      case 'cancel': app.cancelInstall(); return ok;
      case 'cancel_task': app.cancelTask(); return ok;
      case 'dismiss': app.dismiss(); return ok;
      case 'answer': return { ok: app.answer(index(r, 'id') || 0, r.value === undefined ? null : r.value) };
      case 'opened': return { ok: app.opened(index(r, 'id') || 0, r.value) };
      case 'location': return await locate(app, r, task);
      case 'customize': return { ...await app.customizer.open(appKey(r)), ok: true };
      case 'customize_get': {
        const key = appKey(r);
        return task('customize', 'Downloading ' + catalog.SHORT[key], x => x.customizer.fetch(key));
      }
      case 'customize_set': return { ...await app.customizer.set(appKey(r), dict(r, 'choices')), ok: true };
      case 'customize_icon': return { ...await app.customizer.setIcon(appKey(r), dict(r, 'pictures')), ok: true };
      case 'customize_entitlements': return { ...await app.customizer.setEntitlements(appKey(r), str(r, 'name'), str(r, 'data')), ok: true };
      case 'customize_reset': return { ...await app.customizer.reset(appKey(r)), ok: true };
      case 'custom_link': {
        const url = str(r, 'url').trim();
        return task('install', 'Downloading the IPA', x => x.customFromLink(url));
      }
      case 'custom_path': {
        // `install PATH` typed in the console or run by itself: the IPA it names.
        const p = str(r, 'path');
        return task('install', 'Reading the IPA', x => x.customFromPath(p));
      }
      case 'apps': return task('apps', 'Reading the iPhone', x => x.loadApps());
      case 'refresh': {
        const only = typeof r.bundle_id === 'string' ? r.bundle_id : null;
        return task('apps', 'Refreshing', x => x.refresh(only));
      }
      case 'select_device': await app.selectDevice(str(r, 'udid')); return ok;
      case 'forget_device': await app.forgetDevice(str(r, 'udid')); return ok;
      case 'pair_other': { const ip = str(r, 'ip'); return task('devices', 'Pairing another iPhone', x => x.pairOther(ip)); }
      case 'find_devices': return task('devices', 'Looking on this Wi-Fi', x => x.findDevices());
      case 'device_ip': {
        const udid = str(r, 'udid'), ip = str(r, 'ip');
        return task('devices', 'Checking the address', x => x.setDeviceIp(udid, ip));
      }
      case 'profiles': return task('profiles', 'Reading the profiles', x => x.loadProfiles());
      case 'remove_profiles': {
        const uuids = r.uuids === undefined || r.uuids === null ? null : r.uuids;
        if (uuids !== null && (!Array.isArray(uuids) || !uuids.length || uuids.length > 500 ||
            !uuids.every(u => typeof u === 'string' && u.length > 0 && u.length <= 100))) {
          return { ok: false, message: 'Choose the profiles to remove.' };
        }
        return task('profiles', 'Removing profiles', x => x.removeProfiles(uuids));
      }
      case 'delete_app': { const bid = str(r, 'bundle_id'); return task('apps', 'Deleting', x => x.deleteApp(bid)); }
      case 'certs': return task('certs', 'Reading the certificates', x => x.loadCerts());
      case 'revoke': { const serial = str(r, 'serial'); return task('certs', 'Revoking', x => x.revoke(serial)); }
      case 'export_cert': return { ok: true, file: await app.exportCertificate(str(r, 'password')) };
      case 'sidestore_certificate':
        // The page opens it itself (sidestoreCertificateLink in web.html); the link for a page that asks.
        return { ok: true, url: sidestoreCertificateLink(web) };
      case 'targets': return task('pairing', 'Scanning', x => x.loadTargets());
      case 'write_pairing': {
        const only = typeof r.bundle_id === 'string' ? r.bundle_id : null;
        return task('pairing', 'Writing the pairing', x => x.writePairing(only));
      }
      case 'export_pairing': return { ok: true, file: app.exportPairing() };
      case 'import_direct':       // Direct Connection's own, for a Lockdown file
      case 'import_pairing': {
        // Tools › Pairing › Import pairing file (as siboot X for iSH); not while an install or a tool works on the
        // pairing it replaces.
        if (app.busy()) return { ok: false, message: appMod.BUSY };
        const [, said] = app.importPairing(r.data, typeof r.name === 'string' ? r.name : '', a === 'import_direct');
        return { ok: true, message: said };
      }
      case 'check_direct': return task('pairing', 'Checking Direct Connection', x => x.checkDirect());
      case 'make_remote': return task('pairing', 'Making a Remote pairing record', x => x.makeRemote());
      case 'forget_direct':
        if (app.busy()) return { ok: false, message: appMod.BUSY };
        await app.forgetDirect();
        return ok;
      case 'pair_again': return task('pairing', 'Pairing', x => x.pairAgain());
      case 'portal': return task('portal', 'Reading the developer portal', x => x.loadPortal());
      case 'portal_add_device': case 'portal_add_app_id': case 'portal_add_group': {
        const name = str(r, 'name'), value = str(r, 'value');
        if (a === 'portal_add_device') return task('portal', 'Registering a device', x => x.portalAddDevice(name, value));
        if (a === 'portal_add_app_id') return task('portal', 'Creating an App ID', x => x.portalAddAppId(name, value));
        return task('portal', 'Creating an app group', x => x.portalAddGroup(name, value));
      }
      case 'portal_delete': {
        const kind = str(r, 'kind'), id = str(r, 'id');
        return task('portal', kind === 'group' ? 'Deleting an app group' : 'Deleting an App ID', x => x.portalDelete(kind, id));
      }
      case 'portal_profile': return { ok: true, file: await app.portalProfile(str(r, 'id')) };
      case 'expiry_calendar': return { ok: true, file: app.expiryCalendar() };
      case 'app_ids': return task('entitlements', 'Reading the App IDs', x => x.loadAppIds());
      case 'capabilities': {
        const appId = str(r, 'app_id');
        const caps = Array.isArray(r.capabilities) ? r.capabilities.filter(c => typeof c === 'string') : [];
        return task('entitlements', 'Asking Apple', x => x.addCapabilities(appId, caps));
      }
      case 'jit_apps': return task('jit', 'Reading the apps', x => x.loadJitApps());
      case 'lc_apps': return task('jit', 'Reading LiveContainer', x => x.loadLcApps());
      case 'jit': {
        const bid = str(r, 'bundle_id'), name = str(r, 'name'), script = str(r, 'script') || null;
        if (r.lc === true) return task('jit', 'JIT for ' + name, x => x.enableJitLc(bid, script));
        return task('jit', 'JIT for ' + name, x => x.enableJit(bid, name, script));
      }
      case 'switch_files': return { ok: true, files: switchMod.found() };
      case 'check_self_update':
        try { return { ok: true, version: await app.checkSelfUpdate() }; } catch (e) { return { ok: false, message: e.message }; }
      case 'check_updates': return task('apps', 'Checking for updates', x => x.checkUpdates());
      case 'lc_certificate': return task('apps', 'Certificate for LiveContainer', x => x.lcCertificate());
      case 'sources_refresh': app.refreshCatalog(); return ok;
      case 'add_source': app.addSource(str(r, 'url')); return ok;
      case 'remove_source': app.removeSource(str(r, 'url')); return ok;
      case 'source_get': {
        const key = str(r, 'key'), i = index(r, 'index') || 0;
        return task('install', 'Downloading from the source', x => x.sourceDownload(key, i));
      }
      case 'sign_out': await app.signOut(str(r, 'email')); return ok;
      case 'account_add': return task('settings', 'Add an Apple ID', x => x.addAccount());
      case 'account_use': await app.useAccount(str(r, 'email')); return ok;
      case 'forget_team': app.forgetTeam(); return ok;
      case 'forget_pairing': await app.forgetPairing(); return ok;
      case 'anisette': return failureOf(() => app.setAnisette(str(r, 'url')));
      case 'anisette_add': return failureOf(() => app.addAnisette(str(r, 'url')));
      case 'anisette_on_device': {
        const message = await app.anisetteOnDevice(r.on === true);
        return { ok: true, message, anisette: anisette.chosen() || '' };
      }
      case 'anisette_client': {
        const values = r.values && typeof r.values === 'object' && !Array.isArray(r.values) ? r.values : {};
        return { ok: true, message: await app.setAnisetteClient(values), client: appMod.App.anisetteClient() };
      }
      case 'anisette_client_json':
        return { ok: true, message: await app.setAnisetteClientJson(str(r, 'text'), r.add === true), client: appMod.App.anisetteClient() };
      case 'anisette_client_fetch': return { ok: true, ...await app.fetchAnisetteClient() };
      case 'anisette_client_export': return { ok: true, file: app.exportAnisetteClient() };
      case 'anisette_identity_reset':
        return { ok: true, message: await app.resetAnisetteIdentity(r.keep === true), client: appMod.App.anisetteClient() };
      case 'anisette_remove': app.removeAnisette(str(r, 'url')); return ok;
      case 'delete_download': catalog.deleteKept(str(r, 'file')); return ok;
      case 'devmode_show': case 'devmode_on': {
        const on = a === 'devmode_on';
        return task('settings', 'Developer Mode', x => x.developerMode(on));
      }
      case 'check': {
        if (r.now === true) {
          // Turn on Loopback's Check again: answered when it's done.
          const why = await app.checkLoopback();
          const on = app.snapshotDevice().vpn === true;
          return { ok: true, on, message: on ? '' : why };
        }
        app.checkNetwork();
        return ok;
      }
      case 'mobile_note': app.mobile.closeNote(); return ok;
      case 'update': return task('about', 'Checking for updates', x => x.updateSiboot());
      case 'open_url': {
        const url = str(r, 'url');
        if (!OPENABLE.some(p => url.startsWith(p))) return { ok: false, message: "siboot X doesn't open that link." };
        // The page follows it: answered at once, with the link (siboot X waiting here would hold the page's poll).
        return { ok: true, url };
      }
      case 'save_file': return { ok: true, message: saveFile(str(r, 'name'), str(r, 'data')) };
      case 'save_wireguard': {
        const file = wireguard.writeConfig(state.exports());
        log(`loopback: ${path.basename(file)} saved for WireGuard`);
        return { ok: true, message: `Saved in Files: On My iPhone › ${host.appName()} › root › sibootx › ${path.basename(file)}` };
      }
      case 'lc_install': {
        const key = str(r, 'key'), i = index(r, 'index') || 0, title = str(r, 'name');
        return task('lc', `${title} to LiveContainer`, x => x.lcInstall(key, i));
      }
      case 'lc_install_link': {
        const url = str(r, 'url').trim();
        return task('lc', 'Install to LiveContainer', x => x.lcInstallLink(url));
      }
      case 'lc_install_local': {
        const title = str(r, 'name');
        return task('lc', `${title} to LiveContainer`, x => x.lcInstallLocal());
      }
      case 'update_app': {
        const bid = str(r, 'bundle_id'), title = str(r, 'name');
        return task('apps', 'Updating ' + title, x => x.updateApp(bid));
      }
      case 'update_all': return task('apps', 'Updating', x => x.updateAll());
      case 'set_channel': app.setChannel(str(r, 'bundle_id'), str(r, 'channel')); return ok;
      case 'install_options': app.setInstallOptions(r.options); return ok;
      case 'icon_upload': return { ok: true, name: app.saveIcon(str(r, 'data')) };
      case 'app_options': {
        // My Apps › an app: Increased Memory Limit or its icon. With its IPA still here it's signed again at once
        // (its data stays); without, the change waits for its next signing.
        const bid = str(r, 'bundle_id'), title = str(r, 'name');
        const memory = typeof r.increased_memory === 'boolean' ? r.increased_memory : null;
        const icon = typeof r.icon === 'string' ? r.icon : null;
        if (app.busy()) return { ok: false, message: appMod.BUSY };
        if (app.setAppOptions(bid, memory, icon)) return task('apps', `Signing ${title} again`, x => x.signAgain(bid));
        return { ok: true, message: `Saved: ${title} gets it when it's next signed.` };
      }
      case 'sign_again': {
        const bid = str(r, 'bundle_id'), title = str(r, 'name');
        return task('apps', `Signing ${title} again`, x => x.signAgain(bid));
      }
      case 'import_certificate': {
        const data = str(r, 'p12'), password = str(r, 'password');
        return task('certs', 'Importing the certificate', x => x.importCertificate(data, password));
      }
      case 'enterprise': return failureOf(() => app.useEnterprise(str(r, 'p12'), str(r, 'password'), str(r, 'profile')));
      case 'enterprise_use': return failureOf(() => app.switchEnterprise(str(r, 'id')));
      case 'enterprise_stop': app.stopEnterprise(str(r, 'id')); return ok;
      case 'cache_size': { const [cache, ipas] = app.cacheSizes(); return { ok: true, cache, ipas }; }
      case 'clear_cache': return { ok: true, message: app.clearCache() };
      case 'clear_ipas': return { ok: true, message: app.clearIpas() };
      case 'reset':
        if (app.busy()) return { ok: false, message: appMod.BUSY };
        await app.reset();
        return ok;
      case 'log': case 'checks':
        // The report to share (BariStore's Options › Log); Run checks also tries the network, the tunnel and a
        // sign-in through the anisette server, which takes a moment.
        return { ok: true, message: await app.report(a === 'checks') };
      case 'report': {
        const out = await app.reportIssue(str(r, 'kind') === 'bug' ? 'bug' : 'idea', str(r, 'title'), str(r, 'text'), r.logs === true, r.crashes === true);
        return { ...out, ok: true };
      }
      case 'crashes': return task('crashes', 'Looking for crash logs', x => x.findCrashes());
      case 'crash_log': return { ...app.crashLog(str(r, 'name')), ok: true };
      case 'quit':
        log('quit from the page');
        setTimeout(() => web.quit(), 300);
        return ok;
      default:
        return { ok: false, message: `siboot X doesn't know “${a}”.` };
    }
  } catch (e) {
    return { ok: false, message: appMod.words(e) };
  }
}

/** The page's server at 127.0.0.1:`port`, under `key`. */
class Web {
  constructor(app, port, key, onQuit) {
    Object.assign(this, { app, port, key, quit: onQuit });
    this.server = null;
    this.door = null;            // port 80's Door, made again with the listener
    this.welcomeFor = 600000;    // ms the address without its key leads to the page, from start (or app.js run again)
    this.stopped = false;
    this.timer = null;
    this.every = 3; this.late = 8;      // watch: seconds between checks; a check this late means Node was stopped
    Share.port = port;
  }

  /** Rejects when the port can't be taken. */
  start() {
    // noDelay: the answer goes at once, not after the browser's delayed
    // acknowledgement; said here whatever the default of this Node is.
    const server = nodeHttp.createServer({ requestTimeout: 0, headersTimeout: HEAD_WAIT * 1000, noDelay: true }, (req, res) => {
      this.handle(req, res).catch(e => {
        log('web: ' + (e.stack || e.message));
        if (!res.headersSent) send(res, 500, '');
      });
    });
    server.keepAliveTimeout = 5000;
    server.on('clientError', (e, socket) => { try { socket.destroy(); } catch (err) { /* gone */ } });
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.port, '127.0.0.1', () => {
        server.removeListener('error', reject);
        server.on('error', e => log('web: ' + e.message));
        this.server = server;
        resolve();
      });
    });
  }

  stop() {
    this.stopped = true;
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    if (this.server !== null) {
      this.server.close();
      if (this.server.closeAllConnections) this.server.closeAllConnections();
      this.server = null;
    }
  }

  ours() { return [`127.0.0.1:${this.port}`, `localhost:${this.port}`]; }

  /** Whether its own address answers (a ping, as the page asks). */
  answers() {
    return new Promise(resolve => {
      const s = net.connect({ host: '127.0.0.1', port: this.port });
      let got = '';
      const done = v => { s.destroy(); resolve(v); };
      s.setTimeout(3000, () => done(false));
      s.on('error', () => done(false));
      s.on('connect', () => s.write(`GET /${this.key}/api/ping HTTP/1.0\r\nHost: 127.0.0.1:${this.port}\r\n\r\n`));
      s.on('data', d => { got += d.toString('latin1'); if (got.length >= 12) done(/^HTTP\/1\.[01] 200/.test(got)); });
      s.on('end', () => done(/^HTTP\/1\.[01] 200/.test(got)));
    });
  }

  /** Asks its own address every 3 s; two misses in a row make the listener
   *  again (iOS takes a suspended app's sockets). Gaps from a stopped Node
   *  don't count. */
  watch() {
    let misses = 0, last = Date.now(), checking = false;
    this.timer = setInterval(async () => {
      if (checking || this.stopped) return;
      checking = true;
      try {
        if (Date.now() - last > this.late * 1000) misses = 0;    // late by far: Node was stopped; judge from now on
        const answered = await this.answers();
        last = Date.now();                                      // after the check: one that hung is not a gap
        if (answered) { misses = 0; return; }
        misses += 1;
        log(`web: the page's address didn't answer (${misses})`);
        if (misses < 2 || this.stopped) return;
        log("web: making the page's listener again");
        const old = this.server;
        this.server = null;
        if (old) { try { old.close(); if (old.closeAllConnections) old.closeAllConnections(); } catch (e) { /* gone */ } }
        for (let i = 0; i < 20 && !this.stopped; i++) {
          try { await this.start(); break; } catch (e) { await new Promise(r => setTimeout(r, 500)); }
        }
        if (this.door && !this.stopped) { this.door.stop(); await this.door.start(); }   // iOS took it too
        misses = 0;
      } finally { checking = false; }
    }, this.every * 1000);
    if (this.timer.unref) this.timer.unref();   // vm2 (Node.js Lab) gives timers without unref
  }

  /** [route, query] for a request with the page's key, else null (and the answer sent). */
  route(req, res) {
    if (!this.ours().includes(req.headers.host || '')) { send(res, 403); return null; }
    const rest = (req.url || '/').replace(/^\/+/, '');
    const slash = rest.indexOf('/');
    const key = slash < 0 ? rest.split('?')[0] : rest.slice(0, slash);
    if (key !== this.key) { send(res, 404); return null; }
    if (slash < 0) {
      // The page's address without its last '/': the page's own addresses are relative to it.
      send(res, 301, '', 'text/plain', 'no-store', { Location: `/${this.key}/` });
      return null;
    }
    const r = '/' + rest.slice(slash + 1);
    const q = r.indexOf('?');
    return q < 0 ? [r, ''] : [r.slice(0, q), r.slice(q + 1)];
  }

  async handle(req, res) {
    if (req.method === 'GET' || req.method === 'HEAD') return this.get(req, res);
    if (req.method === 'POST') return this.post(req, res);
    return send(res, 405);
  }

  async get(req, res) {
    const hostHeader = req.headers.host || '';
    if ((req.url || '').startsWith('/share/') && (hostHeader.startsWith('127.0.0.1:') || hostHeader.startsWith('localhost:'))) {
      return this.share(req, res, req.url.slice('/share/'.length));
    }
    if ((req.url === '/' || req.url === '/index.html') && this.ours().includes(hostHeader)) return this.welcome(res);
    const r = this.route(req, res);
    if (r === null) return;
    const [route, query] = r;
    const app = this.app;
    if (route === '/') return send(res, 200, resources.get('web.html'), 'text/html; charset=utf-8');
    if (route.startsWith('/assets/')) {
      const name = route.slice('/assets/'.length).replace(/\.png$/, '');
      if (!ART.includes(name)) return send(res, 404);
      return send(res, 200, resources.get(`assets/${name}.png`), 'image/png', 'private, max-age=86400');
    }
    const picture = /^\/map\/(\d{1,2})\/(\d{1,6})\/(\d{1,6})\.png$/.exec(route);
    if (picture) {
      let png, good;
      try { [png, good] = await maps.tile(...picture.slice(1).map(Number)); } catch (e) {
        if (!(e instanceof maps.MapError)) throw e;
        return send(res, 404);
      }
      return send(res, 200, png, 'image/png', `private, max-age=${good}`);
    }
    if (route === '/certificate') {
      // SideStore's answer to sidestore://certificate?callback_template=…, opened in Safari while the Picture in
      // Picture keeps siboot X running: checked as a task, and nothing changes until the user says yes to its
      // popup, back in Node.js Lab.
      const got = certificateLink(query);
      if (got === null) {
        app.noteFailure('certs', "Use SideStore's certificate", "SideStore's answer carried no certificate siboot X can read.");
      } else if (!app.spawnTask('certs', "Checking SideStore's certificate", x => x.useCertificate(got[0], got[1]))) {
        app.noteFailure('certs', "Use SideStore's certificate", appMod.BUSY);
      }
      return send(res, 200, CERTIFICATE_PAGE(host.appName(), this.key), 'text/html; charset=utf-8');
    }
    if (route === '/api/state') {
      this.welcomeUntil = 0;      // the page found: the address without its key says nothing more this run
      return json(res, app.snapshot(query !== 'light'));
    }
    if (route === '/api/catalog') return json(res, app.sourcesCatalog());
    if (route === '/api/ping') return json(res, { sibootx: true, boot: appMod.bootId(), busy: app.busy() });
    if (route === '/api/icon') {
      // A picture the user chose as an app's icon: by its name (app-icons/), or by the app installed with it (Customize's).
      const icons = require('./icons');
      const asked = new URLSearchParams(query), its = asked.get('app');
      const data = its ? require('./customize').ofInstalled(its).icon() : icons.customIcon(asked.get('name') || '');
      if (data === null) return send(res, 404);
      return send(res, 200, data, icons.kind(data) || 'image/png');
    }
    if (route === '/api/log') {
      const lines = state.readText('sibootx.log').split(/\r?\n/).filter((l, i, all) => l || i < all.length - 1);
      return send(res, 200, lines.slice(-400).map(l => l + '\n').join(''), 'text/plain; charset=utf-8');
    }
    return send(res, 404);
  }

  /** The address without its key (http://127.0.0.1:<port>/, easy to type in Node.js Lab's browser): it leads to
   *  the page while this run waits for its first visit (main.js), and says nothing of the key afterwards. */
  welcome(res) {
    if (this.welcomeUntil && Date.now() < this.welcomeUntil) {
      return send(res, 302, '', 'text/plain', 'no-store', { Location: `/${this.key}/` });
    }
    return send(res, 200, WELCOME_PAGE(host.appName()), 'text/html; charset=utf-8');
  }

  /** A share's address answered with the file, streamed. */
  share(req, res, rest) {
    const share = Share.shares.get(rest.split('/')[0]);
    if (!share) return send(res, 404);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(share.size), 'Cache-Control': 'no-store' });
    if (req.method === 'HEAD') return res.end();
    share.bytes = 0;
    const stream = fs.createReadStream(share.path, { highWaterMark: 1 << 20 });
    stream.on('data', piece => { share.bytes += piece.length; });
    stream.on('error', () => res.destroy());
    res.on('finish', () => { if (share.bytes === share.size) share.whole = true; });
    stream.pipe(res);
  }

  async post(req, res) {
    const r = this.route(req, res);
    if (r === null) return drain(req);
    const origin = req.headers.origin;
    if (origin !== undefined && !this.ours().map(h => 'http://' + h).includes(origin)) { drain(req); return send(res, 403); }
    const [route, query] = r;
    const app = this.app;
    if (route === '/api/upload') return json(res, await this.upload(req, app));
    if (route === '/api/tweak') return json(res, await this.tweak(req, app, Object.fromEntries(new URLSearchParams(query))));
    if (route === '/api/route') return json(res, await this.way(req, app, Object.fromEntries(new URLSearchParams(query))));
    if (route === '/api/hidden') {
      // The page went hidden (a beacon): another app came in front (app.openApp).
      await body(req, 1 << 10);
      app.hiddenAt = Date.now() / 1000;
      return send(res, 204);
    }
    if (route === '/api/switch') {
      // Settings › Switching from another version?: the switch file's text (or a file found in Node.js Lab's
      // folder) and its password.
      const data = await body(req, switchMod.MOST + (1 << 20));
      if (data === null) return send(res, 413);
      return json(res, await switchIn(app, parseJson(data)));
    }
    if (route === '/api/use') { await body(req, 1 << 10); return json(res, {}); }
    if (route === '/api/welcome') {
      // app.js run again while this siboot X runs (Node.js Lab's ■ leaves it running): the address without its key
      // leads to the page again, as it did after start.
      await body(req, 1 << 10);
      this.welcomeUntil = Date.now() + this.welcomeFor;
      return json(res, { ok: true, door: this.door !== null });
    }
    const data = await body(req, ACTION_MOST);
    if (data === null) return send(res, 413);
    const kind = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (route === '/api/action' && kind === 'application/json') return json(res, await action(app, parseJson(data), this));
    return send(res, 404);
  }

  /** An IPA picked from Files: written to downloads/Custom.ipa as it comes
   *  (never all in memory), then read for what it is. */
  async upload(req, app) {
    if (app.busy()) { drain(req); return { ok: false, message: appMod.BUSY }; }
    const part = path.join(catalog.downloadsDir(), appMod.CUSTOM_PART);
    let failure = await this.received(req, part);
    if (failure === null && !catalog.isZip(part)) { fs.unlinkSync(part); failure = "That file isn't an IPA."; }
    if (failure) return { ok: false, message: failure };
    try { return { ok: true, custom: app.setCustom(part) }; } catch (e) { return { ok: false, message: e.message }; }
  }

  /** A tweak picked on the Customize page, for the app `q` names. */
  tweak(req, app, q) {
    return this.picked(req, 'tweak.part', `customize: ${q.name}: `, part => app.customizer.addTweak(appKey(q), q.name || '', part));
  }

  /** A route picked on the Location page. */
  way(req, app, q) {
    return this.picked(req, 'route.part', "location: a route wasn't read: ",
      part => app.location.load(fs.readFileSync(part), path.basename(q.name || 'route')));
  }

  /** A small file sent, kept as `name` only while `f(path)` reads it: its answer. */
  async picked(req, name, said, f) {
    const part = state.path(name), failure = await this.received(req, part);
    if (failure) return { ok: false, message: failure };
    try { return { ...await f(part), ok: true }; } catch (e) {
      log(said + e.message);
      return { ok: false, message: appMod.words(e) };
    } finally { try { fs.unlinkSync(part); } catch (e) { /* taken */ } }
  }

  /** Writes the file sent to `part` as it comes; why it couldn't, with nothing left of it, or null. */
  async received(req, part) {
    // Its length when the browser said it (it does), else whatever comes until the end (chunked).
    const declared = req.headers['content-length'] !== undefined ? parseInt(req.headers['content-length'], 10) : -1;
    if (declared === 0 || Number.isNaN(declared)) { drain(req); return 'The file is empty.'; }
    fs.mkdirSync(path.dirname(part), { recursive: true });
    const failure = await new Promise(resolve => {
      const out = fs.createWriteStream(part);
      let received = 0, settled = false;
      const end = why => { if (!settled) { settled = true; resolve(why); } };
      req.setTimeout(BODY_WAIT * 1000, () => { req.destroy(); });
      req.on('data', piece => {
        received += piece.length;
        if (!out.write(piece)) { req.pause(); out.once('drain', () => req.resume()); }
      });
      req.on('end', () => out.end(() => end(received === 0 ? 'The file is empty.'
        : declared < 0 || received === declared ? null : 'Sending stopped before the end.')));
      req.on('error', () => out.end(() => end('Sending stopped before the end.')));
      req.on('aborted', () => out.end(() => end('Sending stopped before the end.')));
      req.on('close', () => { if (!req.complete) out.end(() => end('Sending stopped before the end.')); });
      out.on('error', () => { req.destroy(); end("Couldn't save the file (is the iPhone full?)."); });
    });
    if (failure) { try { fs.unlinkSync(part); } catch (e) { /* gone */ } }
    return failure;
  }
}

function send(res, code, data = '', kind = 'text/plain', cache = 'no-store', extra = {}) {
  const b = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  try {
    res.writeHead(code, Object.assign({ 'Content-Type': kind, 'Content-Length': String(b.length), 'Cache-Control': cache,
      'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }, extra));
    res.end(res.req && res.req.method === 'HEAD' ? undefined : b);
  } catch (e) { /* the page went */ }
}

/** Port 80, the address Node.js Lab's browser opens by itself (http://127.0.0.1/): its / leads to siboot X's
 *  address, whose own / takes it to the page while siboot X welcomes (Web.welcome). Nothing else is served there,
 *  and only to this iPhone's names for itself. A port iOS doesn't give siboot X is let go without a word.
 *  $SIBOOTX_DOOR: another port, or 0 for none. */
class Door {
  constructor(to, port = Door.port()) { this.to = to; this.port = port; this.server = null; }

  static port() {
    const v = process.env.SIBOOTX_DOOR;
    return v === undefined || v === '' ? 80 : (/^\d+$/.test(v) ? parseInt(v, 10) : 0);
  }

  /** Whether it's open. */
  start() {
    if (!this.port || this.port === this.to) return Promise.resolve(false);
    const server = nodeHttp.createServer({ noDelay: true }, (req, res) => {
      const name = String(req.headers.host || '').replace(/:80$/, '');
      if (!['127.0.0.1', 'localhost', `127.0.0.1:${this.port}`, `localhost:${this.port}`].includes(name)) return send(res, 403);
      if (!['/', '/index.html'].includes(req.url) || !['GET', 'HEAD'].includes(req.method)) return send(res, 404);
      return send(res, 302, '', 'text/plain', 'no-store', { Location: `http://127.0.0.1:${this.to}/` });
    });
    server.keepAliveTimeout = 2000;
    server.on('clientError', (e, socket) => { try { socket.destroy(); } catch (err) { /* gone */ } });
    return new Promise(resolve => {
      server.once('error', () => resolve(false));
      server.listen(this.port, '127.0.0.1', () => {
        server.removeAllListeners('error');
        server.on('error', () => {});
        this.server = server;
        resolve(true);
      });
    });
  }

  stop() {
    if (this.server === null) return;
    this.server.close();
    if (this.server.closeAllConnections) this.server.closeAllConnections();
    this.server = null;
  }
}

const json = (res, value) => send(res, 200, JSON.stringify(value), 'application/json');

function parseJson(data) {
  try {
    const v = JSON.parse(data.toString('utf8') || 'null');
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
  } catch (e) { return {}; }
}

/** The request's body, at most `most` bytes (null: more, and the rest is not read). */
function body(req, most) {
  return new Promise(resolve => {
    const declared = parseInt(req.headers['content-length'] || '0', 10);
    if (declared > most) { req.resume(); return resolve(null); }
    const parts = [];
    let size = 0, done = false;
    req.setTimeout(BODY_WAIT * 1000, () => req.destroy());
    req.on('data', piece => {
      if (done) return;
      size += piece.length;
      if (size > most) { done = true; resolve(null); return; }
      parts.push(piece);
    });
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(parts)); } });
    req.on('error', () => { if (!done) { done = true; resolve(Buffer.alloc(0)); } });
  });
}

function drain(req) { req.resume(); }

module.exports = { WELCOME_PAGE, CSP, ART, HEAD_WAIT, BODY_WAIT, OPENABLE, SAVABLE, percentDecode, certificateLink, CERTIFICATE_PAGE,
  Share, reply, sidestoreCertificateLink, switchIn, saveFile, action, Web, Door };
