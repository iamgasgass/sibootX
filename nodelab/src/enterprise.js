'use strict';
// Signing with a certificate of the user's own instead of an Apple ID: a .p12
// and the .mobileprovision made for it, usually an enterprise profile for
// every device and App ID of the team (`TEAM.*`). Nothing is asked of Apple.
// Any number are kept, each in a folder of its own in .sibootx/enterprise/,
// readable by this app only; one of them signs, or the Apple ID. Port of
// ashell/sibootx/enterprise.py.

const fs = require('fs');
const path = require('path');
const { createHash } = require('crypto');
const crypto = require('./crypto');
const der = require('./der');
const state = require('./state');
const { line: log } = require('./log');
const bundle = require('./sign/bundle');
const codesign = require('./sign/codesign');
const p12 = require('./sign/p12');

const DIR = 'enterprise';
const SELECTED = 'selected'; // the id of the one that signs; not there: the Apple ID does
const CERT = 'cert.der', KEY = 'key.der', PROFILE = 'profile.mobileprovision';
const OFF = 'off'; // when one was kept, its files in DIR itself: there while the Apple ID signed instead

class EnterpriseError extends Error {}

const unix = v => (v instanceof Date && !isNaN(v.getTime()) ? Math.floor(v.getTime() / 1000) : 0);

class Enterprise {
  constructor(certDer, key, profile) {
    this.certDer = certDer; this.key = key; this.profile = profile;
    this.plist = bundle.profilePlist(profile);
    const teams = this.plist.TeamIdentifier;
    this.team = Array.isArray(teams) && teams.length && typeof teams[0] === 'string' ? teams[0] : '';
    this.teamName = typeof this.plist.TeamName === 'string' ? this.plist.TeamName : this.team;
    this.expires = unix(this.plist.ExpirationDate);
    const ents = this.plist.Entitlements;
    this.entitlements = ents && typeof ents === 'object' && !Array.isArray(ents) && !Buffer.isBuffer(ents) ? { ...ents } : {};
    const appId = this.entitlements['application-identifier'];
    const prefix = this.team + '.';
    this.appId = typeof appId === 'string' && appId.startsWith(prefix) ? appId.slice(prefix.length) : '*';
    this.info = der.certInfo(certDer);
    this.name = der.nameValue(this.info.subject, '2.5.4.3') || 'certificate';
    this.serial = this.info.serial.toString('hex');
    // The same certificate for the same App ID (a renewed profile) takes the place of the one kept.
    this.id = createHash('sha256').update(certDer).update(`${this.team}.${this.appId}`).digest('hex').slice(0, 16);
  }

  /** A profile for one App ID (not `TEAM.*` or `TEAM.prefix.*`). */
  oneApp() { return !this.appId.endsWith('*'); }

  /** When the apps it signs stop opening: the profile's end, or the certificate's when that comes first. */
  until() { return this.expires ? Math.min(...[this.expires, this.info.notAfter].filter(Boolean)) : 0; }

  json() { return { id: this.id, name: this.name, team: this.team, team_name: this.teamName, app_id: this.appId, expires: this.until(), one_app: this.oneApp(),
    in_use: this.id === selected() }; }

  /** False when the profile grants no app group SideStore takes as its own: it wouldn't start. */
  signsSidestore() {
    const groups = this.entitlements['com.apple.security.application-groups'];
    return Array.isArray(groups) && groups.some(g => typeof g === 'string' && (g.includes('group.com.SideStore.SideStore') || g.includes('*')));
  }
}

const fileOf = name => path.join(state.path(DIR), name);

const removeFile = name => fs.rmSync(fileOf(name), { force: true });

/** The certificate and profile in `folder`, or null. */
function read(folder) {
  try {
    return new Enterprise(fs.readFileSync(path.join(folder, CERT)), crypto.rsaFromDer(fs.readFileSync(path.join(folder, KEY))),
      fs.readFileSync(path.join(folder, PROFILE)));
  } catch (e) { return null; }
}

function write(ent) {
  const folder = fileOf(ent.id), isNew = !fs.existsSync(folder);
  try {
    state.writePrivate(path.join(folder, CERT), ent.certDer);
    state.writePrivate(path.join(folder, KEY), crypto.rsaToDer(ent.key));
    state.writePrivate(path.join(folder, PROFILE), ent.profile);
  } catch (e) {
    if (isNew) state.removeTree(folder);
    throw e;
  }
}

function select(id) {
  if (id) state.writePrivate(fileOf(SELECTED), id);
  else removeFile(SELECTED);
}

/** The one certificate kept before there could be several (its files in DIR
 *  itself) goes to a folder of its own, signing if it did. */
function moveFirst() {
  const old = [CERT, KEY, PROFILE, OFF];
  if (!old.some(n => fs.existsSync(fileOf(n)))) return;
  const on = !fs.existsSync(fileOf(OFF)); // asked first and removed last
  const ent = read(state.path(DIR));
  if (ent === null && fs.existsSync(fileOf(CERT))) return; // it can't be read, as before: left as it is
  try {
    if (ent !== null) {
      write(ent);
      if (on) select(ent.id);
      log(`enterprise: ${ent.name} has a folder of its own now`);
    }
    old.forEach(removeFile);
  } catch (e) { log(`enterprise: the certificate stays where it was (${e.message})`); }
}

/** The id of the certificate that signs, or '' (the Apple ID). */
function selected() {
  try { return fs.readFileSync(fileOf(SELECTED), 'utf8').trim(); } catch (e) { return ''; }
}

/** Signs with the kept certificate `id`, or with the Apple ID ('') while they all stay. */
function use(id) {
  select(id);
  log('enterprise: ' + (id ? id + ' in use' : 'kept; the Apple ID signs'));
}

/** Every certificate kept, with its profile, in use or not. */
function kept() {
  moveFirst();
  let names;
  try { names = fs.readdirSync(state.path(DIR), { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch (e) { return []; }
  const key = e => [e.name, e.appId, e.id];
  return names.map(n => read(fileOf(n))).filter(Boolean).sort((a, b) => {
    const x = key(a), y = key(b), n = x.findIndex((v, i) => v !== y[i]);
    return n < 0 ? 0 : x[n] < y[n] ? -1 : 1;
  });
}

/** The certificate and profile in use, or null (an Apple ID signs). */
function load() {
  moveFirst();
  const id = selected();
  return (id && kept().find(e => e.id === id)) || null;
}

/** Checks the .p12 and the profile belong together, aren't expired and cover this iPhone, then keeps them beside the
 *  others and signs with them. */
function save(p12Data, password, profile, udid) {
  let cert, key;
  try { [cert, key] = p12.openP12(p12Data, password); } catch (e) {
    if (e instanceof p12.P12Error) throw new EnterpriseError(e.message);
    throw e;
  }
  let ent;
  try { ent = new Enterprise(cert, key, profile); } catch (e) { throw new EnterpriseError(`That isn't a provisioning profile (${e.message}).`); }
  const listed = ent.plist.DeveloperCertificates;
  if (!Array.isArray(listed) || !listed.some(c => Buffer.isBuffer(c) && c.equals(cert))) throw new EnterpriseError("The profile wasn't made for this certificate.");
  const platforms = ent.plist.Platform;
  if (Array.isArray(platforms) && platforms.length && !platforms.includes('iOS')) throw new EnterpriseError("This provisioning profile isn't for iOS.");
  const now = Date.now() / 1000;
  if (ent.expires && ent.expires < now) throw new EnterpriseError('The profile has expired.');
  if (ent.info.notAfter && ent.info.notAfter < now) throw new EnterpriseError('The certificate has expired.');
  const devices = ent.plist.ProvisionedDevices;
  const everywhere = ent.plist.ProvisionsAllDevices === true;
  if (!everywhere && !Array.isArray(devices)) {
    throw new EnterpriseError('This is an App Store profile: iOS takes apps signed with it only from ' +
      'the App Store or TestFlight. Use a development, ad hoc or enterprise profile.');
  }
  if (!everywhere && !devices.some(x => typeof x === 'string' && x.toLowerCase() === udid.toLowerCase())) throw new EnterpriseError("The profile doesn't include this iPhone.");
  if (!ent.team) throw new EnterpriseError('The profile names no team.');
  moveFirst();
  write(ent);
  use(ent.id);
  log(`enterprise: ${ent.name} (team ${ent.team}, App ID ${ent.appId}) in use`);
  return ent;
}

/** Deletes the kept certificate `id`; the Apple ID signs if it did. */
function remove(id) {
  if (id === selected()) select('');
  if (kept().some(e => e.id === id)) state.removeTree(fileOf(id));
}

/** Deletes them all. */
function forget() { state.removeTree(state.path(DIR)); }

/** install.sign for the enterprise certificate: every bundle with the one profile and its entitlements. */
async function sign(ent, ipaPath, build, opts, status, progress, ios = '') {
  const catalog = require('./catalog');
  const icons = require('./icons');
  const install = require('./install');
  if (ent.until() && ent.until() < Date.now() / 1000) throw new install.InstallError('The certificate or its profile has expired: use another in Settings, or your Apple ID.');
  status('Reading the app');
  let shown = -1;
  const ipa = await bundle.Ipa.open(ipaPath, (done, total) => {
    const pct = Math.floor(done * 100 / Math.max(total, 1));
    if (pct !== shown) { shown = pct; progress('Reading the app', pct); }
  });
  if (opts.copy) {
    if (!ipa.mainApp().id.startsWith('com.kdt.livecontainer')) throw new install.InstallError(`Only LiveContainer can be made into ${opts.copy}.`);
    bundle.livecontainerCopy(ipa, opts.copy, ent.team);
  }
  if (opts.removeExtensions) log(`install: ${ipa.dropExtensions()} extension files left out`);
  install.applyInfo(ipa, opts, status);
  const main = ipa.mainApp();
  install.checkIos(main, ios);
  if (ipa.watchApps.length) log(`install: ${main.name}'s Apple Watch app left out (${ipa.watchApps.join(', ')})`);
  if (ipa.leftovers) log(`install: ${ipa.leftovers} file(s) macOS added to the IPA left out (__MACOSX, ._ files)`);
  if (opts.icon) {
    const picture = icons.customIcon(opts.icon);
    if (picture === null) throw new install.InstallError(`The icon chosen for ${main.name} is gone: choose it again.`);
    try { bundle.replaceIcon(ipa, main, picture); } catch (e) {
      throw new install.InstallError(`That picture can't be an icon (${e.message}): choose a PNG or JPEG.`);
    }
  }
  const bundles = ipa.bundles();
  const special = install.specialOf(main, bundles);
  if (special === install.SIDESTORE && !ent.signsSidestore()) {
    throw new install.InstallError("SideStore can't be signed with this certificate: its profile has no " +
      "SideStore app group, and SideStore won't start without one. Sign it with your Apple ID (Settings).");
  }
  build = build || catalog.recognize(main.id, special === install.SIDESTORE_LC);
  const prefix = ent.oneApp() ? '' : ent.appId.slice(0, -1); // "prefix." for TEAM.prefix.*
  let mainNew;
  if (opts.appId) {
    install.customIdentifier(opts.appId, ent.team); // reads as an identifier
    const wanted = opts.appId.trim();
    mainNew = wanted.startsWith(prefix) ? wanted : prefix + install.newIdentifier(wanted, ent.team);
  } else mainNew = prefix + install.newIdentifier(main.id, ent.team);
  const ids = install.identifiers(bundles.filter(b => b.kind !== bundle.FRAMEWORK), main, mainNew);
  const planned = {};
  for (const b of bundles) {
    if (b.kind === bundle.FRAMEWORK) continue;
    const newId = ids[b.dir];
    const entitlements = { ...ent.entitlements };
    entitlements['application-identifier'] = `${ent.team}.${ent.oneApp() ? ent.appId : newId}`;
    entitlements['com.apple.developer.team-identifier'] = ent.team;
    planned[b.dir] = new bundle.Signing(newId, ent.profile, entitlements);
  }
  let chain;
  try { chain = install.chain(ent.certDer); } catch (e) {
    if (!(e instanceof install.InstallError)) throw e;
    log("enterprise: the certificate's issuer is no Apple CA siboot X knows; signing without a chain");
    chain = [];
  }
  const plan = new bundle.Plan(new codesign.Identity(ent.certDer, chain, ent.key, ent.team, ent.name), planned, {}, []);
  status('Signing');
  const started = Date.now();
  const out = install.signedPath();
  const packing = await bundle.sign(ipa, plan, out, (n, t) => progress(`Signing ${n} of ${t}`, Math.floor(n * 100 / Math.max(t, 1))));
  status('Packing the app');
  const size = await ipa.write(packing);
  log(`install: signed with the enterprise certificate and packed in ${((Date.now() - started) / 1000).toFixed(1)} s (${(size / 1e6).toFixed(1)} MB)`);
  const framework = bundles.find(b => b.kind === bundle.FRAMEWORK && b.id === 'com.SideStore.SideStore');
  return new install.Prepared({ ipa: out, source: ipaPath, bundleId: mainNew, originalId: main.id, name: main.name, version: main.version,
    build, expires: ent.until(), certSerial: ent.serial, increasedMemory: ent.entitlements[install.INCREASED_MEMORY_ENTITLEMENT] === true,
    special, info: { ...main.info }, executable: `${main.dir}/${main.executable}`,
    sidestoreExecutable: framework ? `${framework.dir}/${framework.executable}` : null, requests: [...packing.requests], watchApps: [...ipa.watchApps] });
}

module.exports = { DIR, EnterpriseError, Enterprise, selected, use, load, kept, save, remove, forget, sign };
