'use strict';
// What an install hands the app it put on the iPhone, as iLoader X does, and
// what Tools › Pairing writes into the apps that read a pairing file: on iOS
// 27 the RemotePairing record, where each app reads it (a file imported below it
// as it came; SideStore each record in its own file); SideStore's anisette
// settings and its certificate; Madeira's sign-in. Port of
// ashell/sibootx/handoff.py.

const catalog = require('./catalog');
const courier = require('./courier');
const plist = require('./plist');
const services = require('./device/services');
const { line: log } = require('./log');
const { ZipReader } = require('./sign/zip');

const SIDESTORE_SERVER = 'https://new.ani.sidestore.io';
const SIDESTORE_CLIENT_INFO = '<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>';
const SIDESTORE_USER_AGENT = 'AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)';
const KEPT_HOSTS = ['new.ani.sidestore.io', 'mac-ani.jkcoxson.com', 'ani.iloader.app', 'ani3.stikstore.app', 'ani2.iloader.app',
  'ani.jkcoxson.com', 'anisette.lillq.me'];
const PROMPTING_IMPORTER = Buffer.from('acctFileChecksum');
const MADEIRA_SIGNING_KEY = 'MadeiraSigningAccountVersion';
const MADEIRA_SERVERS = 6;
const STANDALONE = 'standalone', IN_LIVECONTAINER = 'livecontainer';

const documentsOf = home => (home === STANDALONE ? 'Documents/' : 'Documents/SideStore/Documents/');
const preferencesOf = (home, bundleId) => (home === STANDALONE ? `Library/Preferences/${bundleId}.plist`
  : 'Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist');

const ILOADERX_PAIRING = '/Library/Application Support/rp_pairing_file.plist';
const ILOADERX_MERGED = '/Library/Application Support/combined_pairing_file.plist';
const ILOADERX_CERTIFICATE = '/Library/Application Support/handoff_certificate.p12';
const ILOADERX_CERTIFICATE_PASSWORD = '/Library/Application Support/handoff_certificate.password';
const ILOADERX_PAIRING_NAME_KEY = 'importedPairingFileName';
const ILOADERX_CERTIFICATE_PASSWORD_KEY = 'handoffCertificatePassword';
const ILOADERX_PAIRING_NAME = 'siboot X.plist';

/** A sign-in to hand over: the certificate as a .p12 (its password the machine
 * id), the Apple Account, the developer-portal token, the anisette identity. */
class SignIn {
  constructor(email, adsid, team, token, tokenExpires, p12, p12Password, anisetteIdentifier, anisetteAdiPb, anisetteServers) {
    Object.assign(this, { email, adsid, team, token, tokenExpires, p12, p12Password, anisetteIdentifier, anisetteAdiPb, anisetteServers });
    // What only a store opening signed in is told (courier.js): the password, when it may have it; the team's name and
    // its type as AltSign numbers them (1 free, 2 individual, 3 organization); and Apple's id for the account and its
    // first and last name.
    Object.assign(this, { password: '', teamName: '', teamType: 0, developer: ['', '', ''] });
  }
}

/** What a hand-off came to, for the finished install's popup. */
class Handed { constructor() { this.pairing = false; this.certificate = false; this.signIn = false; this.notes = []; } }

/** What the install signed: the app's Info.plist, and the IPA and its main executable's entry; whether it carries
 *  SignInCourier, and takes the token rather than the password; the iPhone's iOS ('' when unknown). */
class Signed {
  constructor(info, ipa = null, executable = null, opensSignedIn = false, takesToken = false, ios = '') {
    Object.assign(this, { info, ipa, executable, opensSignedIn, takesToken, ios });
  }

  async executableContains(needle) {
    if (!this.ipa || !this.executable) return false;
    let z;
    try { z = new ZipReader(this.ipa); } catch (e) { return false; }
    try {
      const f = z.open(this.executable);
      try {
        let tail = Buffer.alloc(0);
        for (;;) {
          const piece = await f.read(1 << 20);
          if (!piece.length) return false;
          if (Buffer.concat([tail, piece]).includes(needle)) return true;
          tail = piece.subarray(Math.max(0, piece.length - needle.length));
        }
      } finally { f.close(); }
    } catch (e) { return false; } finally { z.close(); }
  }
}

/** An app's container over house_arrest, and whether it's whole (only Documents when it isn't vended). */
async function container(session, bundleId) {
  try { return [await services.appContainer(session, bundleId, false), true]; } catch (whole) {
    if (!(whole instanceof services.ServiceError)) throw whole;
    try { return [await services.appContainer(session, bundleId, true), false]; } catch (e) { throw whole; }
  }
}

/** `p` relative to what was vended: the container's root, or Documents. */
function vended(p, whole) {
  if (whole) return '/' + p;
  return p.startsWith('Documents/') ? '/' + p.slice('Documents/'.length) : null;
}

async function makeParents(afc, p) {
  let at = '';
  for (const part of p.slice(0, p.lastIndexOf('/')).split('/').filter(Boolean)) {
    at += '/' + part;
    try { await afc.mkdir(at); } catch (e) { if (!(e instanceof services.ServiceError)) throw e; }
  }
}

/** Writes `data` to `p`, then reads it back and compares. */
async function writeChecked(afc, p, data) {
  await makeParents(afc, p);
  await afc.writeBytes(p, data);
  const back = await afc.readFile(p, 4 << 20);
  if (!back.equals(data)) throw new services.ServiceError(`${p} reads back different from what was written (${back.length} bytes, not ${data.length})`);
}

/** A plist in the container, edited in place (a new one when there's none). */
async function updatePlist(afc, p, edit) {
  let existing = Buffer.alloc(0);
  try { existing = await afc.readFile(p, 4 << 20); } catch (e) { if (!(e instanceof services.ServiceError)) throw e; }
  let d = {};
  try { d = existing.length ? plist.loads(existing) : {}; } catch (e) { d = {}; }
  if (!plist.isDict(d)) d = {};
  edit(d);
  await writeChecked(afc, p, plist.dumps(d));
}

/** Whether client info SideStore saved signs in as it is: a Mac spelled `Mac OS X`, on 10.13 or later. */
function keepsClientInfo(saved) {
  const at = saved.indexOf('<Mac OS X;');
  if (at < 0) return false;
  let version = '';
  for (const c of saved.slice(at + '<Mac OS X;'.length)) { if (c === ';' || c === '>') break; version += c; }
  const parts = catalog.versionNumbers(version);
  if (!parts.length) return false;
  const minor = parts.length > 1 ? parts[1] : 0;
  return parts[0] > 10 || (parts[0] === 10 && minor >= 13);
}

/** Sets SideStore's anisette the way its users get past Apple's -80046 and 503s; what changed. */
function sidestoreAnisette(prefs) {
  const changes = [];
  if (prefs.useOnDeviceAnisette !== false) { prefs.useOnDeviceAnisette = false; changes.push('on-device anisette off'); }
  if (prefs.disableAnisetteRotation !== true) { prefs.disableAnisetteRotation = true; changes.push('auto-rotation off'); }
  const picked = typeof prefs.menuAnisetteURL === 'string' ? prefs.menuAnisetteURL : '';
  if (!KEPT_HOSTS.includes(catalog.hostOf(picked).toLowerCase())) {
    prefs.menuAnisetteURL = SIDESTORE_SERVER;
    changes.push('server “SideStore (New)”');
  }
  const saved = typeof prefs.customAnisetteClientInfo === 'string' ? prefs.customAnisetteClientInfo : '';
  if (!keepsClientInfo(saved)) {
    prefs.customAnisetteClientInfo = SIDESTORE_CLIENT_INFO;
    prefs.customAnisetteUserAgent = SIDESTORE_USER_AGENT;
    changes.push('client info macOS 26.6, spelled “Mac OS X”');
  }
  return changes;
}

/** SideStore's `Account.sideconf` JSON: the certificate it then signs with, and the anisette identity. */
function accountConfig(signIn) {
  const b64 = b => Buffer.from(b).toString('base64');
  return JSON.stringify({ version: '2.0', email: signIn.email, certificateData: b64(signIn.p12), certType: 'encrypted',
    certificatePassword: signIn.p12Password, anisetteIdentifier: b64(signIn.anisetteIdentifier), anisetteAdiBlob: b64(signIn.anisetteAdiPb) });
}

/** The sign-in as Madeira decodes it; null when the server in use isn't reached over HTTPS. */
function madeiraSigning(signIn) {
  const servers = signIn.anisetteServers;
  if (!servers.length || !servers[0].startsWith('https://') || !signIn.token) return null;
  const d = { version: 1, teamID: signIn.team, adsID: signIn.adsid, token: signIn.token,
    anisetteIdentifier: Buffer.from(signIn.anisetteIdentifier), anisetteProvisioning: Buffer.from(signIn.anisetteAdiPb),
    anisetteServers: servers.filter(s => s.startsWith('https://')).slice(0, MADEIRA_SERVERS) };
  if (signIn.tokenExpires > 0) d.tokenExpires = new Date(signIn.tokenExpires * 1000);
  return d;
}

const isServiceError = e => e instanceof services.ServiceError;
async function ignore(p) { try { await p; } catch (e) { if (!isServiceError(e)) throw e; } }

/** Gives `build`, just installed as `bundleId`, what it reads. Failures are
 * notes, unless the app can't work without the pairing (SideStore). */
async function handOver(session, build, bundleId, record, signed, signIn = null) {
  const handed = new Handed();
  const udid = (session && session.udid) || '';
  /** The note a store carrying SignInCourier waits for. */
  const signedIn = async (afc, whole, name) => {
    const write = async (p, d) => {
      const where = vended(p, whole);
      if (where === null) throw new services.ServiceError("its Library can't be reached");
      await writeChecked(afc, where, plist.dumps(d));
    };
    const why = await courier.leave(write, name, build, signed.takesToken, signIn, udid, signed.ios, Math.floor(Date.now() / 1000));
    handed.signIn = !why;
    handed.notes.push(why || `Open ${name} now: it takes the sign-in the first time it opens`
      + `${signed.takesToken ? '' : ', with your password, and then deletes the file it came in'}.`);
  };
  // The whole pairing file, which each app reads its record of (an imported
  // one may hold a lockdown record besides the RemotePairing one).
  const rp = record.handedOver(udid);
  if (build === catalog.ILOADERX) {
    const [afc] = await container(session, bundleId);
    try {
      await ignore(afc.mkdir('/Library'));
      await writeChecked(afc, ILOADERX_PAIRING, rp);
      await ignore(afc.remove(ILOADERX_MERGED));
      handed.pairing = true;
      // An imported file keeps its name, as iLoader X shows it.
      const prefs = { [ILOADERX_PAIRING_NAME_KEY]: record.imported || ILOADERX_PAIRING_NAME };
      if (signIn) {
        // The certificate siboot X signed iLoader X with: both then sign with one and never revoke each other's.
        try {
          await writeChecked(afc, ILOADERX_CERTIFICATE, signIn.p12);
          await writeChecked(afc, ILOADERX_CERTIFICATE_PASSWORD, Buffer.from(signIn.p12Password, 'utf8'));
          prefs[ILOADERX_CERTIFICATE_PASSWORD_KEY] = signIn.p12Password;
          handed.certificate = true;
        } catch (e) {
          if (!isServiceError(e)) throw e;
          handed.notes.push(`Couldn't give iLoader X the certificate (${e.message}). Import it from Tools › Certificates › Export.`);
        }
      }
      try { await updatePlist(afc, `/Library/Preferences/${bundleId}.plist`, p => Object.assign(p, prefs)); } catch (e) {
        if (!isServiceError(e)) throw e;
        handed.notes.push(`iLoader X may offer to pair again (${e.message}).`);
      }
      if (handed.certificate) handed.notes.push("Open iLoader X and sign in with the same Apple Account: it takes siboot X's certificate and is already paired.");
    } finally { afc.close(); }
  } else if (build === catalog.SIDESTORE || build === catalog.LIVECONTAINER) {
    const home = build === catalog.LIVECONTAINER ? IN_LIVECONTAINER : STANDALONE;
    const [afc, whole] = await container(session, bundleId);
    try {
      const docs = documentsOf(home);
      // Nightlies keep one file per record and reject one holding both; older
      // builds read ALTPairingFile, lockdown first (minimuxer).
      const [lockdownXml, remoteXml] = record.split(udid);
      const files = [['ALTPairingFile.mobiledevicepairing', lockdownXml || remoteXml],
        ['PairingFile_RemoteRP.plist', remoteXml], ['PairingFile_Lockdown.plist', lockdownXml]];
      for (const [name, data] of files) {
        if (!data) continue;
        const p = vended(docs + name, whole);
        if (p === null) throw new services.ServiceError("SideStore's Documents can't be reached");
        await writeChecked(afc, p, data);
      }
      handed.pairing = true;
      // The record SideStore loads: lockdown where lockdownd still takes the
      // loopback (below iOS 26.4) or it's the only one.
      const protocol = lockdownXml && (require('./pairing/flow').lockdownWorks() || !remoteXml) ? 'lockdown' : 'rppairing';
      const prefs = vended(preferencesOf(home, bundleId), whole);
      if (prefs) {
        const changed = [];
        try {
          await updatePlist(afc, prefs, p => {
            p.isPairingReset = false;
            p.activePairingProtocol = protocol;
            changed.push(...sidestoreAnisette(p));
          });
          if (changed.length) log("handoff: SideStore's anisette: " + changed.join(', '));
        } catch (e) {
          if (!isServiceError(e)) throw e;
          handed.notes.push(`Couldn't set SideStore's anisette server (${e.message}). If its sign-in fails, pick “SideStore (New)” in its settings.`);
        }
      }
      if (signed.opensSignedIn) await signedIn(afc, whole, 'SideStore');
      else if (signIn && !(await signed.executableContains(PROMPTING_IMPORTER))) {
        try {
          await writeChecked(afc, vended(docs + 'Account.sideconf', whole) || '/Account.sideconf', Buffer.from(accountConfig(signIn), 'utf8'));
          handed.certificate = true;
        } catch (e) {
          if (!isServiceError(e)) throw e;
          handed.notes.push(`Couldn't give SideStore the certificate (${e.message}). It signs itself at its first sign-in.`);
        }
      } else if (signIn) handed.notes.push('This SideStore signs itself at its first sign-in.');
    } finally { afc.close(); }
  } else if (build === catalog.ALTSTORE) {
    const [afc, whole] = await container(session, bundleId);
    try {
      await writeChecked(afc, vended('Documents/ALTPairingFile.plist', whole), rp);
      handed.pairing = true;
      if (signed.opensSignedIn) await signedIn(afc, whole, 'AltStore');
      handed.notes.push('In AltStore, set up Remote AltServer: it uses the pairing file siboot X left.');
    } finally { afc.close(); }
  } else if (build === catalog.MADEIRA) {
    const [afc, whole] = await container(session, bundleId);
    try {
      try {
        await writeChecked(afc, vended('Documents/StikJIT/pairingFile.plist', whole), rp);
        handed.pairing = true;
      } catch (e) {
        if (!isServiceError(e)) throw e;
        handed.notes.push(`Couldn't give Madeira the pairing file (${e.message}). Write it from Tools › Pairing.`);
      }
      const account = signIn ? madeiraSigning(signIn) : null;
      if (!(MADEIRA_SIGNING_KEY in (signed.info || {}))) handed.notes.push("This Madeira can't refresh itself. Refresh it from My apps.");
      else if (account && whole) {
        try {
          await writeChecked(afc, '/Library/Application Support/SigningAccount.plist', plist.dumps(account));
          handed.signIn = true;
        } catch (e) {
          if (!isServiceError(e)) throw e;
          handed.notes.push(`Couldn't give Madeira the sign-in (${e.message}). Refresh it from My apps.`);
        }
      } else handed.notes.push("Madeira didn't get the sign-in. Refresh it from My apps.");
    } finally { afc.close(); }
  }
  return handed;
}

/** One app that reads a pairing file, and where (relative to its Documents). */
class Target { constructor(name, p, bundleContains = null) { this.name = name; this.path = p; this.bundleContains = bundleContains; } }

const TARGETS = [
  new Target('SideStore', 'ALTPairingFile.mobiledevicepairing'),
  new Target('LiveContainer', 'SideStore/Documents/ALTPairingFile.mobiledevicepairing'),
  new Target('iLoader X', '', 'iloaderx'),
  new Target('Feather', 'pairingFile.plist'),
  new Target('Ksign', 'pairingFile.plist'),
  new Target('StikDebug', 'pairingFile.plist'),
  new Target('StikDebug (Sideloaded)', 'pairingFile.plist', 'com.stik.stikdebug'),
  new Target('StosDebug', 'pairingFile.plist'),
  new Target('StikTest', 'stiktest_pairing.plist'),
  new Target('Protokolle', 'pairingFile.plist'),
  new Target('Antrag', 'pairingFile.plist'),
  new Target('SparseBox', 'pairingFile.plist'),
  new Target('StikStore', 'pairingFile.plist'),
  new Target('ByeTunes', 'pairing file/pairingFile.plist'),
  new Target('Reynard', 'pairingFile.plist'),
  new Target('Auto Capture', 'rpPairingFile.plist'),
  new Target('PanicAnalyzer', 'pairingFile.plist'),
  new Target('Madeira', 'StikJIT/pairingFile.plist'),
  new Target('ARMSX3', 'pairingFile.plist'),
  new Target('AltStore', 'ALTPairingFile.plist'),
];

/** The installed apps the table names: [target, bundle id, display name], in table order. */
function matchTargets(apps) {
  const text = (d, k) => (typeof d[k] === 'string' ? d[k] : '');
  const out = [];
  for (const target of TARGETS) {
    for (const app of apps) {
      const bid = text(app, 'CFBundleIdentifier');
      const shown = text(app, 'CFBundleDisplayName') || text(app, 'CFBundleName');
      const hit = target.bundleContains ? bid.toLowerCase().includes(target.bundleContains)
        : shown === target.name && !(target.name === 'StikDebug' && bid.includes('com.stik.stikdebug'));
      if (hit && !out.some(([, b]) => b === bid)) out.push([target, bid, shown]);
    }
  }
  return out;
}

/** Writes the pairing into one app of the table (Tools › Pairing). */
async function writeInto(session, target, bundleId, record) {
  const build = { SideStore: catalog.SIDESTORE, LiveContainer: catalog.LIVECONTAINER, 'iLoader X': catalog.ILOADERX }[target.name];
  if (build) { await handOver(session, build, bundleId, record, new Signed({})); return; }
  const [afc, whole] = await container(session, bundleId);
  try {
    const p = vended('Documents/' + target.path, whole);
    if (p === null) throw new services.ServiceError("the app's Documents can't be reached");
    await writeChecked(afc, p, record.handedOver((session && session.udid) || ''));
  } finally { afc.close(); }
}

module.exports = { SIDESTORE_SERVER, SIDESTORE_CLIENT_INFO, SIDESTORE_USER_AGENT, KEPT_HOSTS, PROMPTING_IMPORTER, MADEIRA_SIGNING_KEY,
  MADEIRA_SERVERS, STANDALONE, IN_LIVECONTAINER, ILOADERX_PAIRING, ILOADERX_MERGED, ILOADERX_CERTIFICATE, ILOADERX_CERTIFICATE_PASSWORD,
  ILOADERX_PAIRING_NAME_KEY, ILOADERX_CERTIFICATE_PASSWORD_KEY, ILOADERX_PAIRING_NAME, SignIn, Handed, Signed, container, vended,
  writeChecked, updatePlist, sidestoreAnisette, keepsClientInfo, accountConfig, madeiraSigning, handOver, Target, TARGETS, matchTargets, writeInto };
