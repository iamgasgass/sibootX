'use strict';
// From an IPA to an app on the iPhone, signed the way iLoader X signs: one
// App ID per app (extensions under it with the app's profile, unless the user
// chose otherwise), Increased Memory Limit where it's safe, an app group, what
// AltServer gives AltStore-family apps; then the install (AFC to
// /PublicStaging, installation_proxy) and the record Tools › Sideloaded apps
// refreshes from. Port of ashell/sibootx/install.py.

const fs = require('fs');
const nodeCrypto = require('crypto');
const catalog = require('./catalog');
const courier = require('./courier');
const der = require('./der');
const state = require('./state');
const resources = require('./resources');
const portalMod = require('./apple/portal');
const services = require('./device/services');
const { line: log } = require('./log');
const bundle = require('./sign/bundle');
const codesign = require('./sign/codesign');
const p12 = require('./sign/p12');

const INCREASED_MEMORY = 'INCREASED_MEMORY_LIMIT';
const INCREASED_MEMORY_ENTITLEMENT = 'com.apple.developer.kernel.increased-memory-limit';
// Whether the App ID gets Increased Memory Limit first: OFF; REQUIRED, the app needs it (Madeira): a profile
// without it stops the install; PREFERRED, a refusal only leaves it out. What counts is the profile Apple issues
// after the request, not Apple's answer to it (install.py).
const OFF = 'off', REQUIRED = 'required', PREFERRED = 'preferred';
const SIDESTORE = 'sidestore', SIDESTORE_LC = 'sidestore-lc', LIVECONTAINER = 'livecontainer', ALTSTORE = 'altstore',
  STIKSTORE = 'stikstore';
const STORES = [SIDESTORE, SIDESTORE_LC, ALTSTORE, STIKSTORE];
const KEEP_IT = "Don't revoke anything";
const LIVECONTAINER_COPIES = ['LiveContainer2', 'LiveContainer3'];

class InstallError extends Error {}
/** The install was sent, but iOS's answer was lost: only the iPhone knows whether the app is on it (`landed`). */
class Unconfirmed extends InstallError {}

/** What the user chose for an install, kept with the app so every later signing applies them. */
/** What the user chose for an install, kept with the app so every later signing applies them; with what changes
 *  the app's Info.plist (bundle.applyInfoOptions): name, the display name ('' keeps the app's own); anyDevice,
 *  UISupportedDevices left out; fileSharing, the app's Documents in Files; minIos, its MinimumOSVersion. */
class Options {
  constructor(removeExtensions = false, increasedMemory = true, icon = '', appId = '', copy = '', mainProfile = true,
    name = '', anyDevice = false, fileSharing = false, minIos = '') {
    this.removeExtensions = removeExtensions; this.increasedMemory = increasedMemory; this.icon = icon;
    this.appId = appId; this.copy = LIVECONTAINER_COPIES.includes(copy) ? copy : ''; this.mainProfile = mainProfile;
    // Kept only when valid: one read back from an older or edited file is dropped, not refused.
    try { this.name = bundle.validName(name); } catch (e) { this.name = ''; }
    try { this.minIos = bundle.validMinIos(minIos); } catch (e) { this.minIos = ''; }
    this.anyDevice = anyDevice === true; this.fileSharing = fileSharing === true;
  }
  json() {
    return { remove_extensions: this.removeExtensions, increased_memory: this.increasedMemory, icon: this.icon,
      app_id: this.appId, copy: this.copy, main_profile: this.mainProfile, name: this.name, any_device: this.anyDevice,
      file_sharing: this.fileSharing, min_ios: this.minIos };
  }
  /** Whether these options change the app's Info.plist. */
  editsInfo() { return Boolean(this.name || this.anyDevice || this.fileSharing || this.minIos); }
  /** From what the page or installed.json has; what's missing from `defaults` (Settings), else siboot X's. */
  static of(d, defaults = null) {
    d = d && typeof d === 'object' && !Array.isArray(d) ? d : {};
    const base = defaults && typeof defaults === 'object' ? defaults : {};
    const flag = (k, dflt) => (typeof d[k] === 'boolean' ? d[k] : typeof base[k] === 'boolean' ? base[k] : dflt);
    const text = k => (typeof d[k] === 'string' ? d[k] : '');
    return new Options(flag('remove_extensions', false), flag('increased_memory', true), text('icon'), text('app_id'),
      text('copy'), flag('main_profile', true), text('name'), d.any_device === true, d.file_sharing === true, text('min_ios'));
  }
  static defaults() { return Options.of({}, state.settings()); }
}

/** The options that change the app's Info.plist (a name, every device, Documents in Files, a minimum iOS), on the
 *  IPA as read, before signing: siboot X's signing and an enterprise certificate's alike. */
function applyInfo(ipa, opts, status = null) {
  if (!opts.editsInfo()) return;
  if (status) status("Changing the app's Info.plist");
  let changes;
  try { changes = bundle.applyInfoOptions(ipa, opts.name, opts.anyDevice, opts.fileSharing, opts.minIos); } catch (e) {
    if (e instanceof bundle.BundleError || e instanceof RangeError) throw new InstallError(`The app's Info.plist can't be changed (${e.message}).`);
    throw e;
  }
  log('install: Info.plist: ' + (changes.join('; ') || 'nothing to change'));
}

/** The identifier the app gets: its own with the team after it. */
const newIdentifier = (original, team) => (original.endsWith('.' + team) ? original : `${original}.${team}`);

const THREE_APPS = "A free Apple Account can have 3 sideloaded apps at once. Delete one, then try again. An expired app that isn't "
  + 'on the Home Screen still counts: look in Tools › Sideloaded apps, the App Library and Settings › General › iPhone Storage.';

/** "16.4.1" as [16, 4, 1], without the zeros at its end; [] for anything else. */
function numbers(version) {
  const parts = String(version || '').trim().split('.');
  if (!parts.every(p => /^[0-9]+$/.test(p))) return [];
  const out = parts.map(Number);
  while (out.length > 1 && out[out.length - 1] === 0) out.pop();
  return out;
}

/** Whether an app whose oldest iOS is `minimum` runs on `ios`; yes when either can't be told. */
function runsOn(minimum, ios) {
  const need = numbers(minimum), have = numbers(ios);
  if (!need.length || !have.length) return true;
  for (let i = 0; i < Math.max(need.length, have.length); i++) {
    if ((have[i] || 0) !== (need[i] || 0)) return (have[i] || 0) > (need[i] || 0);
  }
  return true;
}

/** Stops an app that needs a newer iOS before it's signed: iOS would refuse it only at the end. */
function checkIos(main, ios) {
  const need = main.info.MinimumOSVersion;
  if (typeof need === 'string' && !runsOn(need, ios)) {
    throw new InstallError(`${main.name} needs iOS ${need} or later, and this iPhone has iOS ${ios}.`);
  }
}

/** An identifier typed for a custom App ID: letters, digits, '-' and '.', with the team appended. */
function customIdentifier(typed, team) {
  const i = typed.trim();
  const ok = i.includes('.') && !i.startsWith('.') && !i.endsWith('.') && !i.includes('..') && /^[A-Za-z0-9.-]+$/.test(i);
  if (!ok) throw new InstallError("A custom App ID looks like com.example.app: letters, digits, '-' and dots.");
  const full = i.endsWith('.' + team) ? i : newIdentifier(i, team);
  if (full.length > 155) throw new InstallError('That App ID is too long.');
  return full;
}

function specialOf(main, bundles) {
  if (main.id === 'com.rileytestut.AltStore') return ALTSTORE;
  if (main.id === 'com.SideStore.SideStore') return SIDESTORE;
  if (main.id === 'app.stik.store') return STIKSTORE;
  if (bundles.some(b => b.kind === bundle.FRAMEWORK && b.id === 'com.SideStore.SideStore')) return SIDESTORE_LC;
  return main.id === 'com.kdt.livecontainer' ? LIVECONTAINER : null;
}

/** What one install, or one refresh pass, asks Apple once for every app. */
class Shared { constructor(cert, appIds) { this.cert = cert; this.appIds = appIds; } }

/** `ask(title, message, options)` → the user's pick (null cancels); `status(text)`, `progress(text, pct)`. */
class Context {
  constructor(portal, team, udid, deviceName, ask, status, progress) {
    Object.assign(this, { portal, team, udid, deviceName, ask, status, progress });
    this.courier = null;      // courier.Choice for an install; a refresh has nothing to hand over
  }
}

const date = unix => new Date(unix * 1000).toISOString().slice(0, 10);

/** What the no-room prompt says of the certificates it can't offer: Xcode's, which Apple doesn't let siboot X
 *  revoke (`portal.iosCertificate`). */
function leftOut(n) {
  return `Not listed: ${n === 1 ? 'an Apple Development certificate' : n + ' Apple Development certificates'}, ` +
    "the kind Xcode makes, which Apple doesn't let siboot X revoke.";
}

/** The certificate siboot X signs with. When the account has no room for a
 * new one, the user picks one to revoke: none is revoked without asking. */
async function certificate(ctx) {
  const team = ctx.team.id;
  try { return await ctx.portal.certificate(team); } catch (e) {
    if (!(e instanceof portalMod.PortalError)) throw e;
    if (e.code !== portalMod.CERTS_FULL) throw new InstallError(e.message);
  }
  const certs = await ctx.portal.certificateList(team);
  const labels = certs.map(c => `Revoke ${c.name}${c.expires ? ', until ' + date(c.expires) : ''} (…${c.serial.slice(-6)})`);
  let message = "Revoke one so siboot X can make its own? Apps signed with it stop opening until they're signed again.";
  if (certs.appleDevelopment) message += ' ' + leftOut(certs.appleDevelopment);
  const pick = await ctx.ask('No room for another certificate', message, labels.concat([KEEP_IT]));
  if (!labels.includes(pick)) throw new InstallError('Stopped. Nothing was revoked.');
  const c = certs[labels.indexOf(pick)];
  ctx.status('Revoking the certificate');
  log(`install: revoking certificate ${c.serial} (${c.name})`);
  await ctx.portal.revoke(team, c.serial);
  return ctx.portal.certificate(team);
}

/** The certificate, this iPhone registered with the team, and the team's App IDs, at the same time. */
async function shared(ctx) {
  ctx.status('Registering this iPhone and getting the certificate');
  const team = ctx.team.id;
  const cert = certificate(ctx), device = ctx.portal.ensureDevice(team, ctx.udid, ctx.deviceName), appIds = ctx.portal.appIds(team);
  // Every one settles before an error is reported (none left running unseen).
  const [c, d, a] = await Promise.allSettled([cert, device, appIds]);
  if (d.status === 'rejected') {
    if (d.reason instanceof portalMod.PortalError) throw new InstallError(`Apple wouldn't register this iPhone (${d.reason.message}).`);
    throw d.reason;
  }
  if (c.status === 'rejected') throw c.reason;
  if (a.status === 'rejected') throw a.reason;
  return new Shared(c.value, a.value);
}

/** A signed IPA ready to install, and what it is (`memoryRefused`: Apple's words when it refused Increased Memory Limit). */
class Prepared {
  constructor(kw) {
    this.increasedMemory = true; this.memoryRefused = ''; this.special = null; this.requests = []; this.watchApps = []; this.extIds = []; this.extensions = 0;
    this.opensSignedIn = this.takesToken = false;     // it carries SignInCourier, and takes the token
    Object.assign(this, kw);
    this.requests = [...this.requests].sort();
  }
}

/** The identifier each app/extension bundle gets, by its folder: the app's new one, an extension's own under it, and
 *  one that isn't under the app's by its last part, numbered when another has that already (iOS refuses two
 *  extensions with one identifier). */
function identifiers(apps, main, mainNew) {
  const out = { [main.dir]: mainNew }, taken = new Set([mainNew]);
  const give = (b, id) => { out[b.dir] = id; taken.add(id); };
  const others = [];
  for (const b of apps) {
    if (b.dir === main.dir) continue;
    if (b.id.startsWith(main.id + '.')) give(b, `${mainNew}.${b.id.slice(main.id.length + 1)}`);
    else others.push(b);
  }
  for (const b of others) {
    const name = `${mainNew}.${b.id.split('.').pop() || 'extension'}`;
    let id = name;
    for (let n = 2; taken.has(id); n++) id = name + n;
    give(b, id);
  }
  return out;
}

/** The name an App ID is registered with: the bundle's name under the app's
 * own identifier, else the identifier as Xcode names its App IDs. */
function appIdName(original, mainIdentifier, identifier, name, team) {
  const plain = i => i.split('.').filter(p => p !== team).join('.');
  const base = plain(mainIdentifier), own = plain(original);
  if (base === own || (base.startsWith(own) && /^\d+$/.test(base.slice(own.length)))) return name;
  return 'XC ' + plain(identifier).replace(/\./g, ' ');
}

const fewer = own => (own.length > 1 ? ' Use main profile needs only one.' : '');

const INTERMEDIATES = ['AppleWWDRCAG3.cer', 'AppleWWDRCAG4.cer', 'AppleWWDRCAG5.cer', 'AppleWWDRCAG6.cer', 'AppleWWDRCAG2.cer'];
const ROOTS = ['AppleRootCA.cer', 'AppleRootCAG3.cer'];
const certFile = name => resources.get('certs/' + name);

/** Apple's intermediate and root for the certificate Apple issued. */
function chain(leaf) {
  const info = der.certInfo(leaf);
  for (const name of INTERMEDIATES) {
    const cert = certFile(name);
    let i;
    try { i = der.certInfo(cert); } catch (e) { continue; }
    if (!i.subject.equals(info.issuer)) continue;
    const out = [cert];
    for (const root of ROOTS) {
      const r = certFile(root);
      if (der.certInfo(r).subject.equals(i.issuer)) { out.push(r); break; }
    }
    return out;
  }
  throw new InstallError("the certificate Apple issued chains to an Apple CA siboot X doesn't know");
}

/** AltServer's seal of the pairing for AltStore 2.3: AES-256-GCM under SHA-256
 * of the certificate's machine id, as CryptoKit's combined box (nonce, ciphertext, tag). */
function sealPairing(pairing, machineId) {
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', nodeCrypto.createHash('sha256').update(machineId, 'utf8').digest(), nonce);
  const body = Buffer.concat([c.update(pairing), c.final()]);
  return Buffer.concat([nonce, body, c.getAuthTag()]);
}

/** What the App IDs signing makes would leave a free team with: [new, left, next expiry], or null. */
function appIdCost(sh, originalId, team) {
  const i = newIdentifier(originalId, team.id);
  if (!team.free || sh.appIds.some(a => a.identifier === i)) return null;
  const times = sh.appIds.map(a => a.expires).filter(e => e > 0);
  return [1, Math.max(portalMod.FREE_APP_IDS - sh.appIds.length, 0), times.length ? Math.min(...times) : null];
}

const unix = v => (v instanceof Date && !isNaN(v.getTime()) ? Math.floor(v.getTime() / 1000) : 0);
const soonest = (a, b) => (a && b ? Math.min(a, b) : a || b);

/** Signs the IPA at `ipaPath` for this iPhone, with the user's `opts`. `record`
 * is the pairing, which AltStore 2.3 takes sealed in its bundle. */
async function sign(ctx, sh, ipaPath, build, record, opts = null, ios = '') {
  opts = opts || new Options();
  const team = ctx.team.id;
  ctx.status('Reading the app');
  let shown = -1;
  const ipa = await bundle.Ipa.open(ipaPath, (done, total) => {
    const pct = Math.floor(done * 100 / Math.max(total, 1));
    if (pct !== shown) { shown = pct; ctx.progress('Reading the app', pct); }
  });
  if (opts.copy) {
    if (!ipa.mainApp().id.startsWith('com.kdt.livecontainer')) throw new InstallError(`Only LiveContainer can be made into ${opts.copy}.`);
    ctx.status('Making ' + opts.copy);
    bundle.livecontainerCopy(ipa, opts.copy, team);
  }
  if (opts.removeExtensions) log(`install: ${ipa.dropExtensions()} extension files left out`);
  applyInfo(ipa, opts, t => ctx.status(t));
  const main = ipa.mainApp();
  checkIos(main, ios);
  const bundles = ipa.bundles();
  if (ipa.watchApps.length) log(`install: ${main.name}'s Apple Watch app left out (${ipa.watchApps.join(', ')})`);
  if (ipa.leftovers) log(`install: ${ipa.leftovers} file(s) macOS added to the IPA left out (__MACOSX, ._ files)`);
  const special = specialOf(main, bundles);
  build = build || catalog.recognize(main.id, special === SIDESTORE_LC);
  const madeira = build === catalog.MADEIRA;
  let memory;
  if (madeira) memory = REQUIRED;
  else if (!opts.increasedMemory) memory = OFF;
  else if (STORES.includes(special)) memory = OFF; // stores that register their App ID again each week without it
  else memory = PREFERRED;
  const mainNew = opts.appId ? customIdentifier(opts.appId, team) : newIdentifier(main.id, team);
  const apps = bundles.filter(b => b.kind !== bundle.FRAMEWORK);
  const ids = identifiers(apps, main, mainNew);
  const own = apps.filter(b => b.dir === main.dir || !opts.mainProfile);

  // The App IDs: the team's, new ones only for what is missing.
  const known = i => sh.appIds.find(a => a.identifier === i) || null;
  const missing = own.filter(b => known(ids[b.dir]) === null);
  const left = ctx.team.free ? Math.max(portalMod.FREE_APP_IDS - sh.appIds.length, 0) : 1 << 30;
  if (missing.length > left) {
    const times = sh.appIds.map(a => a.expires).filter(e => e > 0);
    const when = times.length ? ` Another frees up on ${date(Math.min(...times))}.` : '';
    if (left === 0) throw new InstallError(`This Apple Account has used all ${portalMod.FREE_APP_IDS} App IDs for this week.${when}${fewer(own)}`);
    throw new InstallError(`Not enough App IDs: this app needs ${missing.length}, ${left} of ${portalMod.FREE_APP_IDS} are left this week.${when}${fewer(own)}`);
  }
  const appIds = {};
  for (const b of own) {
    let found = known(ids[b.dir]);
    if (found === null) {
      ctx.status('Registering an App ID for ' + b.name);
      try {
        found = await ctx.portal.addAppId(team, ids[b.dir], appIdName(main.id, mainNew, ids[b.dir], b.name, team));
      } catch (e) {
        if (!(e instanceof portalMod.PortalError)) throw e;
        if (e.code === 9120 || e.code === 9401 || e.message.toLowerCase().includes('maximum')) {
          throw new InstallError(`Apple has no App ID left for ${b.name} this week (${e.message}). Wait for one to expire.${fewer(own)}`);
        }
        throw new InstallError(`Apple refused the App ID ${ids[b.dir]} (${e.message}).`);
      }
      log('install: new App ID ' + found.identifier);
      sh.appIds.push(found);
    }
    appIds[b.dir] = found;
  }
  const appId = appIds[main.dir];

  // Increased Memory Limit (the app's), then the app group, then the profiles.
  let memoryRefused = '';
  if (memory !== OFF) {
    ctx.status('Turning on Increased Memory Limit');
    try {
      await ctx.portal.addCapability(team, appId, INCREASED_MEMORY);
      log('install: Increased Memory Limit on ' + appId.identifier);
    } catch (e) {
      if (!(e instanceof portalMod.PortalError)) throw e;
      // Judged by the profile below: the App ID may have it already.
      memoryRefused = e.message;
      log('install: Apple refused Increased Memory Limit: ' + e.message);
    }
  }
  const group = madeira ? null : special === SIDESTORE_LC ? `group.com.SideStore.SideStore.${team}` : `group.${mainNew}`;
  let grouped = false;
  if (group) {
    ctx.status('Setting up the app group');
    try {
      const groupId = await ctx.portal.groupId(team, group);
      if (groupId) {
        grouped = await ctx.portal.assignGroup(team, appId, groupId);
        for (const b of own.slice(1)) {
          try { await ctx.portal.assignGroup(team, appIds[b.dir], groupId); } catch (e) {
            if (!(e instanceof portalMod.PortalError)) throw e;
            log(`install: app group for ${b.name}: ${e.message}`);
          }
        }
      } else log('install: the team refuses app groups');
    } catch (e) {
      if (!(e instanceof portalMod.PortalError)) throw e;
      log(`install: app group ${group}: ${e.message}`);
    }
  }
  const profiles = {};
  let expires = 0;
  for (const b of own) {
    ctx.status('Getting the profile for ' + b.name);
    let profile;
    try { profile = await ctx.portal.profile(team, appIds[b.dir]); } catch (e) {
      if (!(e instanceof portalMod.PortalError)) throw e;
      throw new InstallError(`Apple wouldn't issue a provisioning profile for ${b.name} (${e.message}).`);
    }
    const p = bundle.profilePlist(profile);
    expires = soonest(expires, unix(p.ExpirationDate));
    const entitlements = p.Entitlements;
    if (!entitlements || typeof entitlements !== 'object' || Array.isArray(entitlements) || Buffer.isBuffer(entitlements)) {
      throw new InstallError("Apple's provisioning profile has no entitlements");
    }
    profiles[b.dir] = [profile, entitlements, ids[b.dir]];
  }
  const increasedMemory = profiles[main.dir][1][INCREASED_MEMORY_ENTITLEMENT] === true;
  if (memory === REQUIRED && !increasedMemory) {
    throw new InstallError(memoryRefused ? `Apple refused Increased Memory Limit, which ${main.name} needs (${memoryRefused}).`
      : `Apple's profile for ${main.name} came without Increased Memory Limit, which it needs. Try again in a minute.`);
  }
  if (own.length < apps.length) log(`install: ${apps.length - own.length} extension(s) signed with the profile of ${mainNew}`);
  else if (own.length > 1) log(`install: ${own.length - 1} extension(s) signed with App IDs of their own`);

  // Every app and extension bundle: its profile and entitlements.
  const planned = {};
  for (const b of apps) {
    const [profile, ent, signedAs] = profiles[b.dir] || profiles[main.dir];
    const entitlements = { ...ent };
    if (b.dir !== main.dir) delete entitlements[INCREASED_MEMORY_ENTITLEMENT]; // the app's
    entitlements['application-identifier'] = `${team}.${signedAs}`;
    entitlements['com.apple.developer.team-identifier'] = team;
    if (special === SIDESTORE_LC || special === LIVECONTAINER) {
      entitlements['keychain-access-groups'] = [`${team}.com.kdt.livecontainer.shared`];
      for (let n = 1; n < 128; n++) entitlements['keychain-access-groups'].push(`${team}.com.kdt.livecontainer.shared.${n}`);
    }
    planned[b.dir] = new bundle.Signing(ids[b.dir], profile, entitlements);
  }

  // What AltServer gives AltStore-family apps.
  const cert = sh.cert;
  const infoEdits = {}, addFiles = [];
  const edit = d => (infoEdits[d] = infoEdits[d] || {});
  if (grouped && group && [SIDESTORE, SIDESTORE_LC, ALTSTORE].includes(special)) {
    for (const b of bundles) if (b.kind !== bundle.FRAMEWORK) edit(b.dir).ALTAppGroups = [group];
  }
  if (special === ALTSTORE) edit(main.dir).ALTDeviceID = ctx.udid;
  if (STORES.includes(special)) {
    let target = main;
    if (special === SIDESTORE_LC) target = bundles.find(b => b.kind === bundle.FRAMEWORK && b.id === 'com.SideStore.SideStore') || null;
    if (target && cert.machineId && cert.serial) {
      const [key, name] = special === STIKSTORE ? ['MachineID', 'Certificate.p12'] : ['ALTCertificateID', 'ALTCertificate.p12'];
      edit(target.dir)[key] = cert.serial;
      addFiles.push([`${target.dir}/${name}`, p12.pkcs12(cert.der, cert.key, cert.machineId, 'siboot X')]);
    }
    if (special === ALTSTORE && cert.machineId && record) {
      addFiles.push([`${main.dir}/ALTPairingFile.dat`, sealPairing(record.handedOver(), cert.machineId)]);
    }
  }

  if (opts.icon) {
    const icons = require('./icons');
    const picture = icons.customIcon(opts.icon);
    if (picture === null) throw new InstallError(`The icon chosen for ${main.name} is gone: choose it again.`);
    ctx.status('Putting in its new icon');
    try { bundle.replaceIcon(ipa, main, picture); } catch (e) {
      if (e instanceof bundle.BundleError) throw e;
      throw new InstallError(`That picture can't be an icon (${e.message}): choose a PNG or JPEG.`);
    }
  }

  const loads = {};
  let takesToken = false;
  if (ctx.courier && ctx.courier.on && courier.BUILDS.includes(build) && [SIDESTORE, SIDESTORE_LC, ALTSTORE].includes(special)) {
    const store = special !== SIDESTORE_LC ? main
      : bundles.find(b => b.kind === bundle.FRAMEWORK && b.id === 'com.SideStore.SideStore');
    if (store) {
      const [room, hasToken] = await ipa.canLoad(`${store.dir}/${store.executable}`, courier.LOAD_PATH, courier.TOKEN_MARKER);
      let add;
      [add, takesToken] = ctx.courier.takes(build, hasToken);
      if (add && room) {
        loads[store.dir] = courier.LOAD_PATH;
        addFiles.push([`${main.dir}/Frameworks/${courier.LIBRARY}`, courier.library()]);
        log('install: the store gets SignInCourier, to open signed in');
      } else {
        log(`install: the store asks for the Apple ID itself (${add ? 'no room for the library'
          : "it takes no token, and it isn't given the password"})`);
      }
    }
  }

  const commonName = der.nameValue(der.certInfo(cert.der).subject, '2.5.4.3') || '';
  const plan = new bundle.Plan(new codesign.Identity(cert.der, module.exports.chain(cert.der), cert.key, team, commonName), planned, infoEdits, addFiles, loads);
  ctx.status('Signing');
  const started = Date.now();
  const out = signedPath();
  const packing = await bundle.sign(ipa, plan, out, (n, t) => ctx.progress(`Signing ${n} of ${t}`, Math.floor(n * 100 / Math.max(t, 1))));
  ctx.status('Packing the app');
  const size = await ipa.write(packing);
  log(`install: signed and packed in ${((Date.now() - started) / 1000).toFixed(1)} s (${(size / 1e6).toFixed(1)} MB${increasedMemory ? ', Increased Memory Limit' : ''})`);
  const framework = bundles.find(b => b.kind === bundle.FRAMEWORK && b.id === 'com.SideStore.SideStore');
  return new Prepared({ ipa: out, source: ipaPath, bundleId: mainNew, originalId: main.id, name: main.name, version: main.version,
    build, expires, certSerial: cert.serial, increasedMemory, memoryRefused, special, info: { ...main.info }, executable: `${main.dir}/${main.executable}`,
    sidestoreExecutable: framework ? `${framework.dir}/${framework.executable}` : null, requests: [...packing.requests],
    watchApps: [...ipa.watchApps], extIds: own.filter(b => b.dir !== main.dir).map(b => ids[b.dir]), extensions: apps.length - 1,
    opensSignedIn: Object.keys(loads).length > 0, takesToken });
}

/** Where a task's signed IPA is written (one task at a time), removed once it's installed. */
const signedPath = () => state.path('signed.ipa');

/** Whether `apps` (the iPhone's, now) has what `prepared` was signed from, put there since `before` (its apps just
 *  before the install; BariStore 1.6.4). The version alone doesn't tell a reinstall or a refresh from the copy that
 *  was there; its folder does: iOS gives an app a new one at every install. */
function landed(prepared, before, apps) {
  const app = listed => listed.find(a => a.CFBundleIdentifier === prepared.bundleId);
  const old = app(before), now = app(apps);
  return !!now && now.ProfileValidated === true &&
    ['CFBundleVersion', 'CFBundleShortVersionString'].every(k => prepared.info[k] && now[k] === prepared.info[k]) &&
    (!old || (!!old.Path && !!now.Path && old.Path !== now.Path));
}

/** Installs the signed IPA, and removes it. */
async function install(session, prepared, status) {
  try {
    await services.install(session, prepared.ipa, status);
  } catch (e) {
    if (e instanceof services.InstallUnconfirmed) throw new Unconfirmed(e.message);
    const m = String(e.message).toLowerCase();
    if (m.includes('maximum number of installed apps') || m.includes('maximum number of apps for free')) {
      throw new InstallError(THREE_APPS);
    }
    if (m.includes('applicationverificationfailed')) throw new InstallError(`iOS refused the app's signature (${e.message}). Try again.`);
    throw new InstallError(`iOS wouldn't install the app (${e.message}).`);
  } finally {
    try { fs.unlinkSync(prepared.ipa); } catch (e) { /* gone */ }
  }
}

// What siboot X remembers about an app it installed (installed.json).
const FIELDS = { bundle_id: '', original_id: '', name: '', version: '', build: '', channel: '', ipa: '', team: '', cert_serial: '',
  expires: 0, installed_at: 0, source_url: '', origin: '', store_key: '' };

class Installed {
  constructor(kw = {}) {
    for (const [k, dflt] of Object.entries(FIELDS)) {
      const v = kw[k];
      const ok = typeof dflt === 'number' ? Number.isInteger(v) : typeof v === 'string';
      this[k] = ok ? v : dflt;
    }
    const r = kw.jit_requests;
    this.jit_requests = Array.isArray(r) ? r.filter(x => typeof x === 'string').sort() : [];
    this.jit_read = kw.jit_read === true;
    const x = kw.ext_ids;
    this.ext_ids = Array.isArray(x) ? x.filter(i => typeof i === 'string') : [];
    const o = kw.options;
    this.options = o instanceof Options ? o : Options.of(o);
  }
  json() {
    const d = {};
    for (const k of Object.keys(FIELDS)) d[k] = this[k];
    d.options = this.options.json();
    d.jit_requests = this.jit_requests; d.jit_read = this.jit_read;
    d.ext_ids = this.ext_ids;
    return d;
  }
}

/** The selected iPhone's list (devices.path), or `udid`'s. */
const registry = (udid = null) => require('./devices').path('installed.json', udid);

function installed(udid = null) {
  let raw;
  try { raw = JSON.parse(fs.readFileSync(registry(udid), 'utf8')); } catch (e) { return []; }
  return Array.isArray(raw) ? raw.filter(d => d && typeof d === 'object' && !Array.isArray(d)).map(d => new Installed(d)) : [];
}

function save(entries) {
  try { state.writePrivate(registry(), JSON.stringify(entries.map(e => e.json()), null, 2)); } catch (e) { /* best effort */ }
}

function remember(entry) { save(installed().filter(e => e.bundle_id !== entry.bundle_id).concat([entry])); }

const now = () => Math.floor(Date.now() / 1000);

const APP_GROUPS = 'com.apple.security.application-groups';
const QUICK_AT_ONCE = 8;      // profiles asked of Apple at the same time (BariStore 1.5.3)
// Why a refresh signs an app again, in short for its answer (BariStore's issue 56).
const ANOTHER_CERTIFICATE = 'it was signed with another certificate';
const APP_ID_EXPIRED = 'its App ID had expired';
const NO_NEW_PROFILE = 'its new profile could not be installed';

/** One app's quick refresh: the App IDs whose new profiles it needs (`appIds`: [appId, groups, caps], what each
 *  profile must grant), or why it can't have one (`why`, for the log; `short`, for the answer). */
class Quick {
  constructor(entry, appIds = [], why = '', short = '') { Object.assign(this, { entry, appIds, why, short }); }
}

/** What an app's new profile has to grant, from the entitlements the app was signed with (as the iPhone lists
 *  them): its app groups, and every capability (com.apple.developer.*) turned on, Increased Memory Limit among
 *  them. A profile without one of them leaves an app iOS won't open. */
function wantedBy(entitlements) {
  const e = entitlements && typeof entitlements === 'object' && !Array.isArray(entitlements) ? entitlements : {};
  const groups = (Array.isArray(e[APP_GROUPS]) ? e[APP_GROUPS] : []).filter(g => typeof g === 'string');
  const caps = Object.keys(e).filter(k => k.startsWith('com.apple.developer.') && k !== 'com.apple.developer.team-identifier'
    && !lacks(e[k])).sort();
  return [groups, caps];
}
const lacks = v => v === undefined || v === null || v === false || v === '' || (Array.isArray(v) && !v.length);

/** The apps a quick refresh can renew, as AltStore, SideStore and BariStore do: one signed with the certificate
 *  siboot X still signs with, whose App IDs are all still there, only needs new profiles. `entitlements`: each
 *  app's own, by bundle ID, as the iPhone lists them ({} when it didn't). */
function quickPlans(sh, entries, entitlements) {
  return entries.map(e => {
    if (e.cert_serial !== sh.cert.serial) return new Quick(e, [], "it's signed with another certificate", ANOTHER_CERTIFICATE);
    const [groups, caps] = wantedBy(entitlements[e.bundle_id]);
    const ids = [];
    for (const identifier of [e.bundle_id].concat(e.ext_ids)) {
      const a = sh.appIds.find(x => x.identifier === identifier);
      if (!a) return new Quick(e, [], `its App ID ${identifier} expired`, APP_ID_EXPIRED);
      // The app's capabilities are its own profile's; its extensions keep theirs as Apple issues them.
      ids.push(identifier === e.bundle_id ? [a, groups, caps] : [a, [], []]);
    }
    return new Quick(e, ids);
  });
}

/** Apple's part of the quick refresh: every profile the plans need, QUICK_AT_ONCE at a time, each checked against
 *  what its app was signed with. A profile without an app group the app has gets the group back on its App ID, one
 *  without Increased Memory Limit gets it turned on again, then is asked for again.
 *  Map of App ID id -> {got: [profile, expires]} or {why}. */
async function fetchQuick(ctx, sh, plans) {
  const team = ctx.team.id;
  const wanted = new Map();
  for (const plan of plans) {
    for (const [a, groups, caps] of plan.appIds) {
      if (!wanted.has(a.id)) wanted.set(a.id, [a, new Set(), new Set()]);
      groups.forEach(g => wanted.get(a.id)[1].add(g));
      caps.forEach(c => wanted.get(a.id)[2].add(c));
    }
  }
  const out = new Map();
  if (!wanted.size) return out;
  ctx.status(`Getting ${wanted.size} new profile${wanted.size === 1 ? '' : 's'}`);
  const check = (a, p, groups, caps) => {
    const e = p.Entitlements && typeof p.Entitlements === 'object' ? p.Entitlements : {};
    if (e['application-identifier'] !== `${team}.${a.identifier}`) return 'the new profile is for another App ID';
    if (unix(p.ExpirationDate) <= now()) return 'the new profile has expired already';
    const listed = Array.isArray(p.DeveloperCertificates) ? p.DeveloperCertificates : [];
    if (!listed.some(c => Buffer.isBuffer(c) && c.equals(sh.cert.der))) return "the new profile doesn't list its certificate";
    const have = new Set((Array.isArray(e[APP_GROUPS]) ? e[APP_GROUPS] : []).filter(g => typeof g === 'string'));
    const lost = groups.filter(g => !have.has(g)).sort();
    if (lost.length) return 'the new profile has no app group ' + lost[0];
    const gone = caps.filter(c => lacks(e[c])).sort();
    if (gone.length) return 'the new profile has no ' + gone[0];
    return '';
  };
  const fetch = async ([a, groups, caps]) => {
    try {
      let profile = await ctx.portal.profile(team, a);
      let p = bundle.profilePlist(profile);
      let why = check(a, p, groups, caps);
      if (why.startsWith('the new profile has no ')) {
        const e = p.Entitlements && typeof p.Entitlements === 'object' ? p.Entitlements : {};
        const have = new Set(Array.isArray(e[APP_GROUPS]) ? e[APP_GROUPS] : []);
        for (const g of groups.filter(x => !have.has(x)).sort()) {
          const gid = await ctx.portal.groupId(team, g);
          if (!gid || !(await ctx.portal.assignGroup(team, a, gid))) return { why: `Apple wouldn't give its App ID the app group ${g} back` };
          log(`refresh: app group ${g} given back to ${a.identifier}`);
        }
        if (caps.includes(INCREASED_MEMORY_ENTITLEMENT) && e[INCREASED_MEMORY_ENTITLEMENT] !== true) {
          await ctx.portal.addCapability(team, a, INCREASED_MEMORY);
          log(`refresh: Increased Memory Limit turned on again for ${a.identifier}`);
        }
        profile = await ctx.portal.profile(team, a);
        p = bundle.profilePlist(profile);
        why = check(a, p, groups, caps);
      }
      return why ? { why } : { got: [profile, unix(p.ExpirationDate)] };
    } catch (e) {
      // A profile that can't come is that app's full refresh, never the others'.
      return { why: (e && e.message) || String(e) };
    }
  };
  const items = [...wanted.entries()].map(([id, v]) => [id, [v[0], [...v[1]].sort(), [...v[2]].sort()]]);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const [id, item] = items[next++];
      out.set(id, await fetch(item));
    }
  };
  await Promise.all(Array.from({ length: Math.min(items.length, QUICK_AT_ONCE) }, worker));
  return out;
}

/** The iPhone's part of the quick refresh: each new profile installed once (an App ID two apps share, once),
 *  through one misagent connection. Per plan, in order: ['ok', expires] or ['full', why, short]. */
async function installQuick(session, plans, fetched, status) {
  const todo = [];
  for (const plan of plans) {
    for (const [a] of plan.appIds) if (fetched.has(a.id) && fetched.get(a.id).got && !todo.includes(a.id)) todo.push(a.id);
  }
  const done = new Map();
  if (todo.length) {
    status(`Installing ${todo.length} new profile${todo.length === 1 ? '' : 's'}`);
    const errors = await services.installProfiles(session, todo.map(i => fetched.get(i).got[0]));
    todo.forEach((i, n) => done.set(i, errors[n]));
  }
  return plans.map(plan => {
    if (plan.why) return ['full', plan.why, plan.short];
    let until = 0, failed = '';
    for (const [a] of plan.appIds) {
      const f = fetched.get(a.id) || { why: 'no profile was asked for' };
      if (!f.got) { failed = failed || f.why; continue; }
      if (done.get(a.id)) { failed = failed || done.get(a.id); continue; }
      until = soonest(until, f.got[1]);
    }
    return failed ? ['full', failed, NO_NEW_PROFILE] : ['ok', until];
  });
}

module.exports = { INCREASED_MEMORY, INCREASED_MEMORY_ENTITLEMENT, OFF, REQUIRED, PREFERRED, SIDESTORE, SIDESTORE_LC, LIVECONTAINER,
  ALTSTORE, STIKSTORE, STORES, KEEP_IT, LIVECONTAINER_COPIES, InstallError, Options, applyInfo, runsOn, checkIos, THREE_APPS, customIdentifier, specialOf, Shared, Context,
  date, leftOut, certificate, shared, Prepared, newIdentifier, identifiers, landed, Unconfirmed, appIdName, fewer, INTERMEDIATES, ROOTS, chain, sealPairing,
  appIdCost, sign, signedPath, install, FIELDS, Installed, installed, remember, save, now, APP_GROUPS, QUICK_AT_ONCE,
  ANOTHER_CERTIFICATE, APP_ID_EXPIRED, NO_NEW_PROFILE, Quick, wantedBy, quickPlans, fetchQuick, installQuick };
