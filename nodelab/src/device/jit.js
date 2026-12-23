'use strict';
// JIT for apps signed with get-task-allow (every app siboot X installs), the
// way StikDebug does it over the same pairing and loopback. Port of
// ashell/sibootx/device/jit.py:
//
// 1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
//    cryptexd with a Cryptex1 ticket Apple's TSS signs for this device. The
//    files come from doronz88/DeveloperDiskImage (raw.githubusercontent.com,
//    or jsDelivr's copy when GitHub doesn't answer).
// 2. The app is launched (stopped, when it asks for JIT itself) through
//    CoreDevice's app service.
// 3. debugserver attaches. On a device with TXM, apps that ask for their JIT
//    memory (`brk #0xf00d`, universal; `brk #0x69`, legacy and maciOS;
//    Geode's) are served as StikDebug's scripts serve them, until they let go;
//    any other app, and every app without TXM, is detached at once.
//
// Register values and addresses are BigInts: they are 64-bit.
// Protocols read from jkcoxson/idevice (MIT); script behaviour from StikDebug.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const plist = require('../plist');
const state = require('../state');
const host = require('../host');
const http = require('../http');
const awake = require('../awake');
const { line: log } = require('../log');
const { TimeoutError, Event, sleep } = require('../util');
const services = require('./services');
const { I64, FileTransfer, RemoteXpc } = require('./xpc');

const DDI_PATH = 'PersonalizedImages/Xcode_iOS_DDI_Cryptex';
const PERSONALIZED_PATH = 'PersonalizedImages/Xcode_iOS_DDI_Personalized';
// Each disk image: its folder in doronz88/DeveloperDiskImage, and in ~/.sibootx.
const CRYPTEX_DDI = [DDI_PATH, 'ddi'];
const PERSONALIZED_DDI = [PERSONALIZED_PATH, 'ddi-personalized'];
const PERSONALIZED_FILES = ['BuildManifest.plist', 'Image.dmg', 'Image.dmg.trustcache'];
// The first iOS that takes the disk image as a cryptex only.
const CRYPTEX_FROM = [26, 4];
const IMAGE_MOUNTER = ['com.apple.mobile.mobile_image_mounter.shim.remote'];
const DDI_MIRRORS = ['https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main',
  'https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main'];
const TSS_URL = 'http://gs.apple.com/TSS/controller?action=2';
const CRYPTEXD = 'com.apple.security.cryptexd.remote';
const APP_SERVICE = 'com.apple.coredevice.appservice';
const DEBUG_PROXY = 'com.apple.internal.dt.remote.debugproxy';
const DDI_IDENTIFIER = 'com.apple.MobileAsset.DDI';
const PAYLOADS = ['Cryptex1,GenericDmg', 'Cryptex1,GenericTrustCache', 'Cryptex1,CryptexInfoPlist', 'Cryptex1,GenericVolume'];
const APP_NAME = 'Node.js Lab';

class JitError extends Error {}

const isDict = plist.isDict;
function d(v, ...keys) {
  for (const k of keys) v = isDict(v) ? v[k] : undefined;
  return v;
}
const isInt = v => typeof v === 'bigint' || (typeof v === 'number' && Number.isInteger(v));
const repr = v => { try { return JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? String(x) : x)); } catch (e) { return String(v); } };

// --- cryptexd ---------------------------------------------------------------

/** One cryptexd routine on its own connection (the daemon serves one each). */
async function cryptexd(session, routine, argv, files = []) {
  const conn = await session.connect([CRYPTEXD]);
  let reply;
  try {
    const x = await RemoteXpc.connect(conn);
    await x.send({ routine, argv }, true);
    for (const [id, data] of files) await x.sendFile(id, data);
    reply = await x.recv();
  } finally {
    conn.close();
  }
  if (!isDict(reply)) throw new JitError('cryptexd answered without a dictionary');
  const err = reply.cferr;
  if (isDict(err)) throw new JitError('cryptexd ' + routine + ': ' + (d(err, 'cferr_userinfo', 'NSLocalizedDescription') || 'error'));
  const code = reply.error;
  if (code !== undefined && code !== null && Number(code) !== 0) throw new JitError('cryptexd ' + routine + ' failed (errno ' + code + ')');
  return reply.argv;
}

function version(text) {
  const parts = String(text).split('.').slice(0, 2);
  if (!parts[0] || parts.some(p => !/^\d+$/.test(p))) return null;
  return [parseInt(parts[0], 10), parts.length > 1 ? parseInt(parts[1], 10) : 0];
}

/** Whether the disk image goes on as a cryptex (iOS 26.4 and later) or is
 *  mounted personalized (iOS 17 to 26.3), by the iOS RSD gives, else this
 *  iPhone's own (the same iPhone, through the loopback). */
function usesCryptex(session) {
  const props = (session && session.properties) || {};
  let v = version(props.OSVersion || props.ProductVersion || '');
  if (!v) v = host.iosVersion();
  return !v || v[0] > CRYPTEX_FROM[0] || (v[0] === CRYPTEX_FROM[0] && v[1] >= CRYPTEX_FROM[1]);
}

async function ddiInstalled(session) {
  if (!usesCryptex(session)) return (await imagesMounted(session)).length > 0;
  const listed = d(await cryptexd(session, 'copy-installed', {}), 'remote-cryptex-array');
  return (Array.isArray(listed) ? listed : []).some(c => d(c, 'remote-cryptex-identifier') === DDI_IDENTIFIER);
}

/** The build identity whose variant is the developer disk image cryptex. */
function cryptexIdentity(manifest) {
  for (const i of (isDict(manifest) && manifest.BuildIdentities) || []) {
    const variant = d(i, 'Info', 'Variant');
    if (typeof variant === 'string' && variant.endsWith('Developer Disk Image Cryptex')) return i;
  }
  throw new JitError("the disk image's BuildManifest has no cryptex identity");
}

function payloadName(identity, key) {
  const name = d(identity, 'Manifest', key, 'Info', 'Path');
  return typeof name === 'string' ? name : null;
}

/** A non-negative integer from a manifest value (an integer, "0x…" or decimal text). */
function number(v, key) {
  if (typeof v === 'boolean') throw new JitError(key + ' is not a number');
  if (isInt(v)) {
    if (v < 0) throw new JitError(key + ' is negative');
    return Number(v);
  }
  if (typeof v === 'string') {
    const n = v.startsWith('0x') ? (/^[0-9a-fA-F]+$/.test(v.slice(2)) ? parseInt(v.slice(2), 16) : NaN)
      : (/^\s*[+-]?\d+\s*$/.test(v) ? parseInt(v, 10) : NaN);
    if (Number.isNaN(n)) throw new JitError(key + ': ' + v);
    return n;
  }
  throw new JitError('the cryptex identity has no ' + key);
}

/** Where a disk image file comes from, in the order tried. */
function ddiUrls(name, variant = CRYPTEX_DDI) { return DDI_MIRRORS.map(m => m + '/' + variant[0] + '/' + name); }

/** A disk image file kept (`fetchFile`), else null; with `digests`, only while it's what the manifest signs: a
 *  download cut short was kept for good, and JIT failed at every try (BariStore 1.6.4). */
function keptFile(name, variant = CRYPTEX_DDI, digests = []) {
  const p = path.join(state.path(variant[1]), name);
  try {
    if (fs.statSync(p).size > 0 && (!digests.length ||
      digests.includes(crypto.createHash('sha384').update(fs.readFileSync(p)).digest('hex')))) return p;
  } catch (e) { /* not kept */ }
  return null;
}

/** No mirror has the file the manifest signs. */
class NotWhole extends JitError {}

/** `value` as the one SHA-384 digest a file must have, or none when it isn't one. */
const digestsOf = values => [...new Set(values.filter(v => Buffer.isBuffer(v) && v.length === 48).map(v => v.toString('hex')))];

/** What the personalized image's files must be: the digests the manifest's builds give each. */
function personalizedWanted(m) {
  const of = item => digestsOf((m.BuildIdentities || []).map(i => d(i, 'Manifest', item, 'Digest')));
  return [['Image.dmg', of('PersonalizedDMG')], ['Image.dmg.trustcache', of('LoadableTrustCache')]];
}

/** The cryptex's PAYLOADS as [name, digests]. */
function payloadsWanted(m) {
  const identity = cryptexIdentity(m);
  return PAYLOADS.map(key => {
    const name = payloadName(identity, key);
    if (!name) throw new JitError('the manifest names no file for ' + key);
    return [name, digestsOf([d(identity, 'Manifest', key, 'Digest')])];
  });
}

/** The manifest and its files (paths): with the manifest kept, else with a new one, when the mirrors have moved on to
 *  another image. */
async function files(client, variant, wanted) {
  for (const fresh of [false, true]) {
    const m = await manifest(client, variant, fresh);
    try {
      const out = [];
      for (const [name, digests] of wanted(m)) out.push(await fetchFile(client, name, () => {}, variant, digests));
      return [m, out];
    } catch (e) {
      if (!(e instanceof NotWhole)) throw e;
      log('jit: ' + e.message);
      if (fresh) throw e;
    }
  }
  return null;
}

/** The disk image's BuildManifest: the one kept unless `fresh`, or when that one can't be read. */
async function manifest(client, variant = CRYPTEX_DDI, fresh = false) {
  const read = p => { try { const m = plist.loads(fs.readFileSync(p)); return isDict(m) ? m : null; } catch (e) { return null; } };
  const kept = fresh ? null : keptFile('BuildManifest.plist', variant);
  const m = (kept && read(kept)) || read(await fetchFile(client, 'BuildManifest.plist', () => {}, variant, [], true));
  if (m === null) throw new JitError("The disk image's BuildManifest can't be read. Try again later.");
  return m;
}

/** Whether the disk image this device takes was downloaded already. */
function ddiKept(session) {
  if (usesCryptex(session)) return !!keptFile('BuildManifest.plist');
  return PERSONALIZED_FILES.every(n => keptFile(n, PERSONALIZED_DDI));
}

async function size(client, name, variant) {
  for (const url of ddiUrls(name, variant)) {
    let r;
    try { r = await client.head(url); await r.read(); } catch (e) {
      if (e instanceof http.HttpError) continue;
      throw e;
    }
    if (r.ok) return r.contentLength() || 0;
  }
  return 0;
}

/** How many bytes the disk image still needs to download (0 when kept): the
 *  cryptex's manifest, then the size each payload's server gives; the
 *  personalized image's three files (`session` on iOS 17 to 26.3). */
async function ddiDownloadSize(client, session = null) {
  if (session && !usesCryptex(session)) {
    const kept = keptFile('BuildManifest.plist', PERSONALIZED_DDI);
    let wanted = null;
    if (kept) { try { wanted = personalizedWanted(plist.loads(fs.readFileSync(kept))); } catch (e) { /* downloaded again */ } }
    let total = 0;
    for (const [n, digests] of wanted || PERSONALIZED_FILES.map(x => [x, []])) {
      if ((n === 'BuildManifest.plist' && kept) || !keptFile(n, PERSONALIZED_DDI, digests)) total += await size(client, n, PERSONALIZED_DDI);
    }
    return total;
  }
  let identity;
  try { identity = cryptexIdentity(await manifest(client)); } catch (e) {
    if (e instanceof http.HttpError || e instanceof plist.PlistError) throw new JitError('disk image: ' + e.message);
    throw e;
  }
  let total = 0;
  for (const key of PAYLOADS) {
    const name = payloadName(identity, key);
    if (!name || keptFile(name, CRYPTEX_DDI, digestsOf([d(identity, 'Manifest', key, 'Digest')]))) continue;
    total += await size(client, name, CRYPTEX_DDI);
  }
  return total;
}

/** A disk image file, downloaded once into ~/.sibootx/ddi (the personalized
 * image's in ddi-personalized; streamed to disk, not held in memory): its path.
 * The one kept unless `fresh`, or when it isn't what the manifest signs (`digests`). */
async function fetchFile(client, name, onBytes = () => {}, variant = CRYPTEX_DDI, digests = [], fresh = false) {
  const dir = state.path(variant[1]);
  fs.mkdirSync(dir, { recursive: true });
  const kept = fresh ? null : keptFile(name, variant, digests);
  if (kept) return kept;
  const target = path.join(dir, name), tmp = target + '.part';
  const failed = [];
  let ok = false, other = false;
  for (const url of ddiUrls(name, variant)) {
    const host = url.split('/')[2];
    try {
      const r = await client.get(url, { timeout: 900000 });
      if (!r.ok) { await r.read().catch(() => {}); failed.push(host + ': HTTP ' + r.status); continue; }
      const fd = fs.openSync(tmp, 'w');
      const hash = crypto.createHash('sha384');
      let size = 0;
      try {
        for (;;) {
          const piece = await r.chunk(1 << 20, 120000);
          if (!piece.length) break;
          fs.writeSync(fd, piece);
          hash.update(piece);
          size += piece.length;
          onBytes(piece.length);
        }
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (size && (!digests.length || digests.includes(hash.digest('hex')))) { ok = true; break; }
      other = other || size > 0;
      failed.push(host + (size ? ': not the file the manifest signs' : ': empty'));
    } catch (e) {
      if (!(e instanceof http.HttpError)) throw e;
      failed.push(host + ': ' + e.message);
    }
  }
  if (!ok) {
    try { fs.unlinkSync(tmp); } catch (e) { /* none */ }
    throw new (other ? NotWhole : JitError)('disk image download failed (' + name + '): ' + failed.join('; '));
  }
  if (failed.length) log('jit: ' + name + ' came from jsDelivr (' + failed.join('; ') + ')');
  fs.renameSync(tmp, target);
  return target;
}

async function ddiFiles(client, progress) {
  progress('Downloading the developer disk image');
  const [m, paths] = await files(client, CRYPTEX_DDI, payloadsWanted);
  return [cryptexIdentity(m), paths.map(p => fs.readFileSync(p))];
}

/** Apple's Cryptex1 ticket for this device and nonce (TSS). */
async function cryptexTicket(client, identity, chip, nonce) {
  const req = { '@HostPlatformInfo': 'mac', '@VersionInfo': 'libauthinstall-1033.0.2',
    '@UUID': crypto.randomUUID().toUpperCase(), '@Cryptex1,Ticket': true,
    'Cryptex1,ChipID': number(identity['Cryptex1,ChipID'], 'Cryptex1,ChipID'),
    'Cryptex1,ProductClass': number(identity['Cryptex1,ProductClass'], 'Cryptex1,ProductClass') };
  for (const key of ['Cryptex1,Type', 'Cryptex1,SubType', 'Cryptex1,UseProductClass', 'Cryptex1,NonceDomain',
    'Cryptex1,Version', 'Cryptex1,PreauthorizationVersion']) {
    if (!(key in identity)) throw new JitError('the cryptex identity has no ' + key);
    req[key] = identity[key];
  }
  req['Cryptex1,Nonce'] = nonce;
  const production = chip.img4_chip_cpro;
  if (typeof production !== 'boolean' && !isInt(production)) throw new JitError('the device did not say whether it is a production device');
  req['Cryptex1,ProductionMode'] = typeof production === 'boolean' ? production : Number(production) !== 0;
  const field = k => {
    const v = chip[k];
    if (typeof v === 'boolean' || !isInt(v)) throw new JitError('the device sent no ' + k);
    return v;
  };
  const udid = Buffer.alloc(16);
  udid.writeBigUInt64BE(BigInt(field('img4_chip_chip')), 0);
  udid.writeBigUInt64BE(BigInt(field('img4_chip_ecid')), 8);
  req['Cryptex1,UDID'] = udid;
  req['Cryptex1,UniqueTagList'] = Buffer.alloc(0);
  for (const [key, entry] of Object.entries(isDict(identity.Manifest) ? identity.Manifest : {})) {
    if (key.startsWith('Cryptex1,') && isDict(entry) && d(entry, 'Info', 'Personalize') === true && 'Digest' in entry) {
      req[key] = { Digest: entry.Digest };
    }
  }
  const reply = await tss(client, req);
  const ticket = (reply['Cryptex1,Ticket'] || reply.ApImg4Ticket) || null;
  if (!Buffer.isBuffer(ticket)) throw new JitError("Apple's answer has no Cryptex1 ticket");
  return ticket;
}

/** Apple's TSS answer to `req`, a dictionary. */
async function tss(client, req) {
  let text;
  try {
    const r = await client.post(TSS_URL, { headers: { 'Cache-Control': 'no-cache', 'Content-type': 'text/xml; charset="utf-8"',
      'User-Agent': 'InetURL/1.0' }, body: plist.dumpsXml(req), timeout: 60000 });
    text = await r.text();
  } catch (e) {
    if (e instanceof http.HttpError) throw new JitError("Apple's signing server: " + e.message);
    throw e;
  }
  const at = text.indexOf('REQUEST_STRING=');
  if (at < 0) throw new JitError("Apple's signing server refused the disk image (" + text.split('&REQUEST_STRING=')[0].slice(0, 200) + ')');
  let reply;
  try { reply = plist.loads(Buffer.from(text.slice(at + 'REQUEST_STRING='.length), 'utf8')); } catch (e) {
    throw new JitError('TSS answer: ' + e.message);
  }
  if (!isDict(reply)) throw new JitError('TSS answered without a dictionary');
  return reply;
}

/** Installs the developer disk image unless it already is. true when it was
 * installed now (the RSD service list then needs a fresh session). */
async function ensureDdi(session, client, progress) {
  if (await ddiInstalled(session)) return false;
  if (!usesCryptex(session)) return mountPersonalized(session, client, progress);
  const [identity, payloads] = await ddiFiles(client, progress);
  progress('Asking Apple to sign the disk image for this device');
  const chip = await cryptexd(session, 'read-personalization-id', {});
  if (!isDict(chip)) throw new JitError('cryptexd sent no personalization identifiers');
  const domain = number(identity['Cryptex1,NonceDomain'], 'Cryptex1,NonceDomain');
  const blob = d(await cryptexd(session, 'get-nonce', { 'nonce-domain-handle': domain }), 'nonce');
  // A 2-byte lead, the nonce, then its length as little-endian u32.
  if (!Buffer.isBuffer(blob) || blob.length < 6) throw new JitError('cryptexd sent a malformed nonce');
  const n = blob.readUInt32LE(blob.length - 4);
  if (2 + n > blob.length) throw new JitError('cryptexd sent a malformed nonce');
  const ticket = await cryptexTicket(client, identity, chip, Buffer.from(blob.subarray(2, 2 + n)));
  progress('Installing the developer disk image');
  const need = k => {
    if (!(k in identity)) throw new JitError('the cryptex identity has no ' + k);
    return identity[k];
  };
  const properties = { 'Cryptex1,UseProductClass': need('Cryptex1,UseProductClass'), MountedCryptex: false,
    'Cryptex1,SubType': number(need('Cryptex1,SubType'), 'Cryptex1,SubType'),
    'Cryptex1,NonceDomain': domain, 'Cryptex1,Version': need('Cryptex1,Version'),
    'Cryptex1,PreauthVersion': need('Cryptex1,PreauthorizationVersion') };
  // image, trustcache, ticket, info, volume hash: transfer ids 1-5.
  const files = [payloads[0], payloads[1], ticket, payloads[2], payloads[3]];
  const argv = { auth: 0, 'client-version': 3, 'cryptex1-properties': properties, 'image-type-index': new I64(10),
    'nonce-persistence': 1, persistence: 2 };
  ['image', 'trustcache', 'im4m', 'info', 'volumehash'].forEach((key, i) => { argv[key] = new FileTransfer(i + 1, files[i].length); });
  await cryptexd(session, 'install', argv, files.map((f, i) => [i + 1, f]));
  log('jit: developer disk image installed');
  return true;
}

// --- the personalized image (iOS 17 to 26.3) ----------------------------------

/** What the image mounter has mounted (CopyDevices): the developer disk image
 *  once it's on (mountedDeveloperImageCount). */
async function imagesMounted(session) {
  const s = await services.ServiceConn.open(session, IMAGE_MOUNTER);
  let reply;
  try { reply = await s.request({ Command: 'CopyDevices' }); } finally { s.close(); }
  if ('Error' in reply && !('EntryList' in reply)) throw new JitError('the image mounter: ' + reply.Error);
  return Array.isArray(reply.EntryList) ? reply.EntryList : [];
}

// What a restore request rule's condition reads (idevice's tss.rs,
// pymobiledevice3's apply_restore_request_rules).
const RULE_PARAMETERS = { ApRawProductionMode: 'ApProductionMode', ApCurrentProductionMode: 'ApProductionMode',
  ApRawSecurityMode: 'ApSecurityMode', ApRequiresImage4: 'ApSupportsImg4', ApDemotionPolicyOverride: 'DemotionPolicy',
  ApInRomDFU: 'ApInRomDFU' };

const kindOf = v => (typeof v === 'boolean' ? 'bool' : isInt(v) ? 'int' : typeof v);
const same = (a, b) => kindOf(a) === kindOf(b) && (isInt(a) ? BigInt(a) === BigInt(b) : a === b);

/** A manifest entry as its restore request rules have it: each rule whose
 *  conditions all hold sets its actions (255 meaning leave it). */
function applyRules(entry, parameters, rules) {
  for (const rule of rules) {
    if (!isDict(rule) || !isDict(rule.Conditions)) continue;
    let holds = true;
    for (const [key, want] of Object.entries(rule.Conditions)) {
      const have = parameters[RULE_PARAMETERS[key] || ''];
      if (have === undefined || have === null || !same(have, want)) { holds = false; break; }
    }
    if (!holds || !isDict(rule.Actions)) continue;
    for (const [key, value] of Object.entries(rule.Actions)) {
      if (isInt(value) && typeof value !== 'boolean' && Number(value) === 255) continue;
      entry[key] = value;
    }
  }
  return entry;
}

/** The TSS request for the personalized image's ApImg4Ticket: the build
 *  identity for this device's board and chip, its trusted entries with their
 *  digests (idevice's get_manifest_from_tss). */
function personalizedRequest(manifest, identifiers, ecid, nonce) {
  const board = identifiers.BoardId, chip = identifiers.ChipID;
  if (!isInt(board) || typeof board === 'boolean' || !isInt(chip) || typeof chip === 'boolean') {
    throw new JitError('the image mounter sent no board or chip');
  }
  let identity = null;
  for (const i of (isDict(manifest) && manifest.BuildIdentities) || []) {
    try {
      if (number(i.ApBoardID, 'ApBoardID') === Number(board) && number(i.ApChipID, 'ApChipID') === Number(chip)) { identity = i; break; }
    } catch (e) {
      if (!(e instanceof JitError)) throw e;
    }
  }
  if (!identity) {
    throw new JitError('the disk image has no build for this device (board 0x' + Number(board).toString(16) + ', chip 0x' +
      Number(chip).toString(16) + ')');
  }
  const req = { '@HostPlatformInfo': 'mac', '@VersionInfo': 'libauthinstall-1033.0.2',
    '@UUID': crypto.randomUUID().toUpperCase(), '@ApImg4Ticket': true, '@BBTicket': true,
    ApBoardID: board, ApChipID: chip, ApECID: ecid, ApNonce: nonce, ApProductionMode: true,
    ApSecurityDomain: 1, ApSecurityMode: true, SepNonce: Buffer.alloc(20), UID_MODE: false };
  for (const [k, v] of Object.entries(identifiers)) if (k.startsWith('Ap,')) req[k] = v;
  const parameters = { ApProductionMode: true, ApSecurityDomain: 1, ApSecurityMode: true, ApSupportsImg4: true };
  const entries = isDict(identity.Manifest) ? identity.Manifest : {};
  const rules = d(entries, 'LoadableTrustCache', 'Info', 'RestoreRequestRules') || [];
  for (const [key, item] of Object.entries(entries)) {
    if (!isDict(item) || item.Info === undefined || item.Info === null || item.Trusted !== true) continue;
    const entry = {};
    for (const [k, v] of Object.entries(item)) if (k !== 'Info') entry[k] = v;
    if (Array.isArray(rules) && rules.length) applyRules(entry, parameters, rules);
    if (!('Digest' in item)) entry.Digest = Buffer.alloc(0);
    req[key] = entry;
  }
  return req;
}

/** The device's ECID (UniqueChipID), which the image is signed for. */
async function ecid(session) {
  const ok = v => isInt(v) && typeof v !== 'boolean' && BigInt(v) > 0n;
  let v = ((session && session.properties) || {}).UniqueChipID;
  if (!ok(v)) v = (await services.deviceValues(session)).UniqueChipID;
  if (!ok(v)) throw new JitError("the device didn't give its UniqueChipID");
  return v;
}

const mounterError = reply => reply.DetailedError || reply.Error || reply.Status || 'no answer';

/** Mounts the personalized developer disk image (iOS 17 to 26.3): the ticket
 *  the device keeps for it, else one from Apple's TSS, then the image sent
 *  and mounted with its trust cache. true once it's on. */
async function mountPersonalized(session, client, progress) {
  progress('Downloading the developer disk image');
  const [buildManifest, paths] = await files(client, PERSONALIZED_DDI, personalizedWanted);
  const [image, trustcache] = paths.map(p => fs.readFileSync(p));
  progress('Asking Apple to sign the disk image for this device');
  let s = await services.ServiceConn.open(session, IMAGE_MOUNTER);
  try {
    let kept = {};
    try {
      kept = await s.request({ Command: 'QueryPersonalizationManifest', PersonalizedImageType: 'DeveloperDiskImage',
        ImageType: 'DeveloperDiskImage', ImageSignature: crypto.createHash('sha384').update(image).digest() });
    } catch (e) { kept = {}; }
    let ticket = kept.ImageSignature;
    if (!Buffer.isBuffer(ticket) || !ticket.length) {
      // The mounter closes the connection when it has none (idevice).
      s.close();
      s = await services.ServiceConn.open(session, IMAGE_MOUNTER);
      const ids = (await s.request({ Command: 'QueryPersonalizationIdentifiers',
        PersonalizedImageType: 'DeveloperDiskImage' })).PersonalizationIdentifiers;
      if (!isDict(ids)) throw new JitError('the image mounter sent no personalization identifiers');
      const nonce = (await s.request({ Command: 'QueryNonce', PersonalizedImageType: 'DeveloperDiskImage' })).PersonalizationNonce;
      if (!Buffer.isBuffer(nonce)) throw new JitError('the image mounter sent no nonce');
      ticket = (await tss(client, personalizedRequest(buildManifest, ids, await ecid(session), nonce))).ApImg4Ticket;
      if (!Buffer.isBuffer(ticket)) throw new JitError("Apple's answer has no ApImg4Ticket");
    }
    progress('Sending the developer disk image');
    let reply = await s.request({ Command: 'ReceiveBytes', ImageType: 'Personalized', ImageSize: image.length, ImageSignature: ticket });
    if (reply.Status !== 'ReceiveBytesAck') throw new JitError("the image mounter didn't take the disk image: " + mounterError(reply));
    const step = 1 << 20;
    let shown = -1;
    for (let at = 0; at < image.length; at += step) {
      await s.conn.writeAll(image.subarray(at, at + step));
      const pct = Math.floor((at + step) * 100 / image.length);
      if (Math.floor(pct / 10) !== shown) {
        shown = Math.floor(pct / 10);
        progress('Sending the developer disk image ' + Math.min(pct, 100) + '%');
      }
    }
    reply = await s.recv(300);
    if (reply.Status !== 'Complete') throw new JitError("the image mounter didn't take the disk image: " + mounterError(reply));
    progress('Mounting the developer disk image');
    await s.send({ Command: 'MountImage', ImageType: 'Personalized', ImageSignature: ticket, ImageTrustCache: trustcache });
    reply = await s.recv(300);
    if (String(reply.DetailedError || '').includes('Developer mode is not enabled')) {
      throw new JitError('Developer Mode is off: turn it on in Settings › Privacy & Security, then try again.');
    }
    if (reply.Status !== 'Complete') throw new JitError('mounting the developer disk image failed: ' + mounterError(reply));
  } finally {
    s.close();
  }
  log('jit: developer disk image mounted (personalized)');
  return true;
}

// --- app service --------------------------------------------------------------

/** CoreDevice's app service on one RemoteXPC connection, asked again and again. */
class AppService {
  static async open(session) {
    const a = new AppService();
    a.conn = await session.connect([APP_SERVICE]);
    try { a.x = await RemoteXpc.connect(a.conn); } catch (e) { a.conn.close(); throw e; }
    return a;
  }
  close() { this.conn.close(); }

  async invoke(feature, input, what) {
    const version = { originalComponentsCount: new I64(2), components: [629, 3], stringValue: '629.3' };
    await this.x.send({
      'CoreDevice.CoreDeviceDDIProtocolVersion': new I64(0),
      'CoreDevice.action': {},
      'CoreDevice.coreDeviceVersion': version,
      'CoreDevice.deviceIdentifier': crypto.randomUUID(),
      'CoreDevice.featureIdentifier': feature,
      'CoreDevice.input': input,
      'CoreDevice.invocationIdentifier': crypto.randomUUID(),
    }, true);
    const reply = await this.x.recv();
    const output = d(reply, 'CoreDevice.output');
    if (!isDict(output)) throw new JitError('the device refused the ' + what + ': ' + repr(d(reply, 'CoreDevice.error')));
    return output;
  }

  /** Launches the app, stopped at its first instruction when `stopped`, with
   *  `args` (LiveContainer's `-selected FOLDER`: the app it runs); its pid. One
   *  that runs already is ended first, or only brought to the front when not `restart`. */
  async launch(bundleId, stopped, args = [], restart = true) {
    const output = await this.invoke('com.apple.coredevice.feature.launchapplication', {
      applicationSpecifier: { bundleIdentifier: { _0: bundleId } },
      options: { arguments: [...args], environmentVariables: {}, standardIOUsesPseudoterminals: true,
        startStopped: stopped, terminateExisting: restart, user: { active: true },
        platformSpecificOptions: plist.dumpsXml({}) },
      standardIOIdentifiers: {} }, 'launch');
    const pid = d(output, 'processToken', 'processIdentifier');
    if (!isInt(pid) || typeof pid === 'boolean') throw new JitError('the launch answer has no process id');
    return Number(pid);
  }

  /** The processes running on the device: [pid, path] pairs. */
  async processes() {
    return parseProcesses(await this.invoke('com.apple.coredevice.feature.listprocesses', {}, 'process list'));
  }
}

function unquote(s) {
  // Python's urllib.parse.unquote: invalid escapes are kept as they are.
  try { return decodeURIComponent(s); } catch (e) {
    return s.replace(/(%[0-9a-fA-F]{2})+/g, m => { try { return decodeURIComponent(m); } catch (_) { return m; } });
  }
}

/** CoreDevice's `processTokens`: [pid, path] pairs, the path empty when left out. */
function parseProcesses(output) {
  const out = [];
  for (const t of (isDict(output) && Array.isArray(output.processTokens) ? output.processTokens : [])) {
    if (!isDict(t) || !isInt(t.processIdentifier) || typeof t.processIdentifier === 'boolean') continue;
    let url = t.executableURL;
    if (isDict(url)) url = url.relative;
    url = typeof url === 'string' ? url : '';
    out.push([Number(t.processIdentifier), unquote(url.startsWith('file://') ? url.slice(7) : url)]);
  }
  return out;
}

/** The executable's name, the path's last part. */
function processName(p) { const s = p.replace(/\/+$/, ''); return s.slice(s.lastIndexOf('/') + 1); }

/** Launches the app on a connection of its own, with `args`; its pid. */
async function launch(session, bundleId, stopped, args = [], restart = true) {
  const apps = await AppService.open(session);
  try { return await apps.launch(bundleId, stopped, args, restart); } finally { apps.close(); }
}

// --- debugserver -----------------------------------------------------------------

const DOLLAR = 0x24, HASH = 0x23, BRACE = 0x7D, STAR = 0x2A;

function packetBytes(packet) {
  const body = Buffer.from(packet, 'utf8');
  let sum = 0;
  for (const b of body) sum = (sum + b) & 0xFF;
  return Buffer.concat([Buffer.from('$'), body, Buffer.from('#' + sum.toString(16).padStart(2, '0'))]);
}

/** GDB remote serial protocol to debugserver, acknowledgements off. Reads
 * are buffered: a reply is parsed from what has come in without a round of
 * the event loop per byte. */
class Gdb {
  constructor(conn) { this.conn = conn; this.ack = true; this.buf = Buffer.alloc(0); this.pos = 0; }

  async fill(timeout) {
    const got = await this.conn.readSome(1 << 16, timeout);
    if (!got.length) throw new JitError('debugserver closed the connection');
    this.buf = got; this.pos = 0;
  }

  sendRaw(data) { return this.conn.writeAll(data); }

  async command(packet, timeout = 20) {
    await this.sendRaw(packetBytes(packet));
    return this.response(timeout);
  }

  /** One reply packet, with run-length encoding and escapes undone. */
  async response(timeout = 20) {
    // 0: before '$', 1: body, 2: after '}', 3: after '*', 4 and 5: checksum.
    let st = 0;
    let out = Buffer.allocUnsafe(256), n = 0;
    const put = b => {
      if (n === out.length) { const bigger = Buffer.allocUnsafe(out.length * 2); out.copy(bigger, 0, 0, n); out = bigger; }
      out[n++] = b;
    };
    for (;;) {
      if (this.pos >= this.buf.length) await this.fill(timeout);
      const buf = this.buf;
      while (this.pos < buf.length) {
        const b = buf[this.pos++];
        if (st === 0) { if (b === DOLLAR) st = 1; }
        else if (st === 1) {
          if (b === HASH) st = 4;
          else if (b === BRACE) st = 2;
          else if (b === STAR) st = 3;
          else put(b);
        } else if (st === 2) { put(b ^ 0x20); st = 1; }
        else if (st === 3) {
          const count = Math.max(b - 29, 0);
          if (n) { const last = out[n - 1]; for (let i = 0; i < count; i++) put(last); }
          st = 1;
        } else if (st === 4) st = 5;
        else {
          if (this.ack) await this.sendRaw(Buffer.from('+'));
          return out.toString('utf8', 0, n);
        }
      }
    }
  }

  close() { this.conn.close(); }
}

/** A debugserver connection on `session`, acknowledgements off. */
async function openGdb(session) {
  const gdb = new Gdb(await session.connect([DEBUG_PROXY]));
  try {
    await gdb.sendRaw(Buffer.from('++'));
    const answer = await gdb.command('QStartNoAckMode');
    if (answer === 'OK') gdb.ack = false;
    else log('jit: debugserver answered QStartNoAckMode with ' + repr(answer));
  } catch (e) {
    gdb.close();
    if (e instanceof TimeoutError) throw new JitError('debugserver did not answer');
    throw e;
  }
  return gdb;
}

/** An O packet: what the app printed, hex encoded ("OK" is not one). */
const isOutput = answer => answer.startsWith('O') && answer !== 'OK';

const FOREVER = 24 * 3600;

/** Sends `packet` and waits for the stop it ends with (O packets come first). */
async function resume(gdb, packet, timeout = FOREVER) {
  let answer = await gdb.command(packet, timeout);
  while (isOutput(answer)) answer = await gdb.response(timeout);
  return answer;
}

/** Attaches to `pid` (iLoader X's way): an error, or no answer, is tried again
 * once half a second later; an app that ended fails; any other answer that is
 * not a stop is logged and gone on from. */
async function attach(gdb, pid, retryDelay = 500) {
  for (const attempt of [1, 2]) {
    let answer;
    try { answer = await resume(gdb, 'vAttach;' + pid.toString(16), 20); } catch (e) {
      if (e instanceof TimeoutError) throw new JitError('debugserver did not answer the attach');
      throw e;
    }
    if (answer.startsWith('T') || answer.startsWith('S')) return;
    if (answer.startsWith('W') || answer.startsWith('X')) throw new JitError('the app ended before the debugger attached (' + answer + ').');
    if (!answer || answer.startsWith('E')) {
      log('jit: debugserver answered the attach with ' + repr(answer) + ' (attempt ' + attempt + ')');
      if (attempt === 1) { await sleep(retryDelay); continue; }
      throw new JitError('debugserver could not attach (' + answer + ').');
    }
    log('jit: debugserver answered the attach with ' + repr(answer.slice(0, 40)) + '; going on, as StikDebug does');
    return;
  }
}

/** The exit status of a W stop reply ("W2d", "W2d;process:1f3"). */
function exitStatus(stop) {
  if (!stop.startsWith('W')) return null;
  const t = stop.slice(1).split(';')[0];
  return /^[0-9a-fA-F]+$/.test(t) ? parseInt(t, 16) : null;
}

const leToBig = hex => {
  if (!/^[0-9a-fA-F]{16}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex').readBigUInt64LE(0);
};

/** A register from a stop reply ("…;10:0011223344556677;…"): a BigInt. */
function register(stop, number) {
  const key = ';' + number + ':';
  let at = stop.indexOf(key);
  if (at >= 0) at += key.length;
  else if (stop.startsWith(number + ':')) at = number.length + 1;
  else return null;
  return stop.length >= at + 16 ? leToBig(stop.slice(at, at + 16)) : null;
}

function threadOf(stop) {
  const at = stop.indexOf('thread:');
  return at >= 0 ? stop.slice(at + 7).split(';')[0] : null;
}

const MASK64 = (1n << 64n) - 1n;
function leHex(v) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v) & MASK64);
  return b.toString('hex');
}
const hx = v => BigInt(v).toString(16);

// iLoader X's limit on a region (anything larger is not one).
const LARGEST_REGION = 32n << 30n;
const PAGE = 16384n;

/** Writes one byte to every 16 KiB page of the region, which makes the pages
 * usable for JIT (StikDebug's prepare_memory_region), 128 writes a round,
 * then their answers. */
async function prepareRegion(gdb, start, size) {
  start = BigInt(start); size = BigInt(size);
  if (size <= 0n) return;
  if (size > LARGEST_REGION || start + size > MASK64) {
    log('jit: ' + size + ' bytes asked for at 0x' + hx(start) + ': more than any region, skipped');
    return;
  }
  const count = Number((size + PAGE - 1n) / PAGE);
  let refused = 0;
  for (let first = 0; first < count; first += 128) {
    const last = Math.min(first + 128, count);
    const parts = [];
    for (let p = first; p < last; p++) parts.push(packetBytes('M' + hx(start + BigInt(p) * PAGE) + ',1:69'));
    await gdb.sendRaw(Buffer.concat(parts));
    for (let p = first; p < last; p++) if (await gdb.response() !== 'OK') refused += 1;
  }
  log('jit: region ready at 0x' + hx(start) + ' (' + size + ' bytes, ' + count + ' pages' +
    (refused ? ', ' + refused + ' of them refused' : '') + ')');
}

/** Geode's `brk #0x70`: `size` bytes copied from `src` to `dest`, 16 KiB at a time. */
async function copyMemory(gdb, dest, src, size) {
  dest = BigInt(dest); src = BigInt(src); size = BigInt(size);
  if (size > 0x400000n) { log('jit: a copy of ' + size + ' bytes asked for: too big, skipped'); return; }
  for (let at = 0n; at < size; at += 0x4000n) {
    const n = size - at < 0x4000n ? size - at : 0x4000n;
    const data = await gdb.command('m' + hx(src + at) + ',' + hx(n));
    if (!data || data.startsWith('E') || await gdb.command('M' + hx(dest + at) + ',' + hx(n) + ':' + data) !== 'OK') {
      log('jit: the copy stopped at 0x' + hx(at));
      return;
    }
  }
}

const DETACH = 'detach', UNIVERSAL_JS = 'universal', LEGACY_JS = 'legacy', GEODE_JS = 'geode', MACIOS_JS = 'macios';
const SCRIPTS = [DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS];
// The apps StikDebug gives each script (AutoScriptAssignments.swift), by name.
const ASSIGNED = [
  [UNIVERSAL_JS, ['Amethyst', 'Andarium', 'MeloNX', 'XeniOS', 'MeloCafe', 'Manic EMU', 'DukeX', 'TachyonU',
    'touchHLE', 'HyperHLE', 'Applesauce', 'RPCS3', 'AetherPS4', 'Husk', 'Utsuro', 'Henge']],
  [UNIVERSAL_JS, ['LiveContainer']],
  [GEODE_JS, ['Geode']],
  [LEGACY_JS, ['UTM', 'DolphiniOS', 'Flycast', 'ARMSX2 iOS']],
  [MACIOS_JS, ['maciOS']]];
const SERVED_HOSTS = ['com.kdt.livecontainer'];
const UNIVERSAL_BRK = 0xF00D, LEGACY_BRK = 0x69, SCRIPT_BRK = 0x68, COPY_BRK = 0x70, LET_GO_BRK = 0x71;
const LEGACY_REQUESTS = { [LEGACY_JS]: 1, [MACIOS_JS]: 3 };
const RELAUNCH_STATUS = 45;
const LARGEST_RELAUNCHES = 8;
const timing = { RELAUNCH_WAIT: 4.0, MULTITASK_INTERVAL: 0.25, ATTACH_RETRY: 500 };

// Accented Latin letters as their plain ones: Node.js Lab's Node has no ICU (no \\p{…} in a regular expression,
// and normalize() may leave a string as it is), so the letters NFKD takes apart are folded here too.
const FOLDS = [['àáâãäåāăąǎ', 'a'], ['çćĉċč', 'c'], ['ď', 'd'], ['èéêëēĕėęě', 'e'], ['ĝğġģ', 'g'], ['ĥ', 'h'],
  ['ìíîïĩīĭįǐ', 'i'], ['ĵ', 'j'], ['ķ', 'k'], ['ĺļľ', 'l'], ['ñńņň', 'n'], ['òóôõöōŏőǒ', 'o'], ['ŕŗř', 'r'],
  ['śŝşšș', 's'], ['ţťț', 't'], ['ùúûüũūŭůűųǔ', 'u'], ['ŵ', 'w'], ['ýÿŷ', 'y'], ['źżž', 'z']];
const FOLD = new Map(FOLDS.flatMap(([from, to]) => [...from].map(c => [c, to])));
const MARKS = /[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]/g;
const decompose = s => { try { return s.normalize('NFKD'); } catch (e) { return s; } };

/** A name compared without case and accents ("MeloCafé" is "melocafe"). */
const plain = name => [...decompose(String(name)).toLowerCase().replace(MARKS, '')].map(c => FOLD.get(c) || c).join('')
  .trim();

/** Whether the device has TXM (StikDebug's rule, ProcessInfo+TXM.swift). */
function hasTxm(facts) {
  const product = String((facts && facts.ProductType) || '');
  const majorText = String((facts && facts.OSVersion) || '').split('.')[0];
  if (!/^\s*[+-]?\d+\s*$/.test(majorText)) return false;
  const major = parseInt(majorText, 10);
  if (major >= 27) return !['iPad8,11', 'iPad8,12'].includes(product);
  const m = /^(iPhone|iPad)(\d+),(\d+)$/.exec(product);
  if (major < 26 || !m) return false;
  const minor = String(parseInt(m[3], 10));
  const version = parseInt(m[2], 10) + parseInt(minor, 10) / 10 ** minor.length;
  return version >= (m[1] === 'iPad' ? 14.5 : 14.2);
}

/** The script for an app, as iLoader X resolves its JIT modes (see jit.py's choose). */
function choose(name, bundleId, requests, facts, chosen = null) {
  if (facts !== null && facts !== undefined && !hasTxm(facts)) return DETACH;
  if (SCRIPTS.includes(chosen) && chosen !== DETACH) return chosen;
  if (isLiveContainer(bundleId)) return UNIVERSAL_JS;
  const p = plain(name);
  for (const [script, names] of ASSIGNED) if (names.some(n => plain(n) === p)) return script;
  return requests.includes(LEGACY_JS) && !requests.includes(UNIVERSAL_JS) ? LEGACY_JS : UNIVERSAL_JS;
}

function isLiveContainer(bundleId) { const b = bundleId.toLowerCase(); return SERVED_HOSTS.some(h => b.startsWith(h)); }

/** The `.app` folder a path is in, with the slash. */
function appFolder(p) {
  if (p.endsWith('.app')) return p + '/';
  if (p.endsWith('.app/')) return p;
  const at = p.lastIndexOf('.app/');
  return at >= 0 ? p.slice(0, at + 5) : null;
}

function isMultitaskWindow(p, folder) {
  return Boolean(folder && p.startsWith(folder) && p.slice(folder.length).includes('.appex')) ||
    processName(p).startsWith('LiveProcess');
}

const LEGACY_REFUSED = 0xE0000069n;

/** A register of the stopped thread: from the stop, else read (`p`). */
async function reg(gdb, stop, number, tid) {
  const v = register(stop, number);
  if (v !== null) return v;
  const answer = await gdb.command('p' + parseInt(number, 16).toString(16) + ';thread:' + tid + ';');
  return answer.length >= 16 ? leToBig(answer.slice(0, 16)) : null;
}

/** Whether a stop's signal is the debugger's own (none, SIGINT, SIGSTOP). */
const debuggerSignal = stop => ['00', '02', '11'].includes(stop.slice(1, 3));

/** Answers the app's JIT requests until `script` lets go: "detached",
 * "ended", or "relaunched" (exit status 45). See jit.py's serve. */
async function serve(gdb, script) {
  let left = LEGACY_REQUESTS[script] === undefined ? null : LEGACY_REQUESTS[script];
  let unreadable = 0;
  let stop = await resume(gdb, 'c');
  const passed = (s, tid) => (debuggerSignal(s) ? 'c' : 'vCont;S' + s.slice(1, 3) + ':' + tid);
  for (;;) {
    const tid = stop.startsWith('T') ? threadOf(stop) : null;
    if (tid === null) {
      if (exitStatus(stop) === RELAUNCH_STATUS) return 'relaunched';
      if (stop.startsWith('W') || stop.startsWith('X')) { log('jit: the app ended (' + stop + ')'); return 'ended'; }
      unreadable += 1;
      if (unreadable >= 5) throw new JitError('debugserver kept answering ' + repr(stop.slice(0, 40)));
      log('jit: debugserver answered ' + repr(stop.slice(0, 40)) + '; continuing');
      stop = await resume(gdb, 'c');
      continue;
    }
    unreadable = 0;
    const pc = await reg(gdb, stop, '20', tid);
    if (pc === null) { stop = await resume(gdb, passed(stop, tid)); continue; }
    const word = await gdb.command('m' + hx(pc) + ',4');
    const insn = /^[0-9a-fA-F]{8}/.test(word) ? Buffer.from(word.slice(0, 8), 'hex').readUInt32LE(0) : 0;
    const immediate = (insn >>> 5) & 0xFFFF;
    if (((insn & 0xFFE0001F) >>> 0) !== 0xD4200000 || !([UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK].includes(immediate) ||
        (script === GEODE_JS && [COPY_BRK, LET_GO_BRK].includes(immediate)))) {
      stop = await resume(gdb, passed(stop, tid));
      continue;
    }
    const x0 = (await reg(gdb, stop, '00', tid)) || 0n;
    const x1 = (await reg(gdb, stop, '01', tid)) || 0n;
    const x2 = (await reg(gdb, stop, '02', tid)) || 0n;
    const r16 = await reg(gdb, stop, '10', tid);
    const x16 = r16 === null ? -1n : r16;
    await gdb.command('P20=' + leHex(pc + 4n) + ';thread:' + tid + ';'); // past the brk
    if (immediate === UNIVERSAL_BRK) {
      if (x16 === 0n) return 'detached';
      if (x16 === 1n && (x0 || x1)) {
        let page = x0;
        if (page === 0n) {
          const r = await gdb.command('_M' + hx(x1) + ',rx');
          const t = r.trim();
          page = r.startsWith('E') || !/^[0-9a-fA-F]+$/.test(t) ? 0n : BigInt('0x' + t);
          if (page === 0n) log("jit: debugserver couldn't allocate " + x1 + ' bytes (' + repr(r) + ')');
        }
        if (page) {
          await prepareRegion(gdb, page, x1);
          await gdb.command('P0=' + leHex(page) + ';thread:' + tid + ';');
        }
      } else if (x16 === 2n) {
        log("jit: the app sent a script for StikDebug's script engine: not run");
      } else if (x16 !== 1n) {
        log('jit: JIT call ' + (x16 === -1n ? -1 : x16) + ' is unknown: skipped');
      }
    } else if (immediate === LEGACY_BRK && script === UNIVERSAL_JS) {
      if (x0 && x1) await prepareRegion(gdb, x0, x1);
      else {
        await gdb.command('P0=' + leHex(LEGACY_REFUSED) + ';thread:' + tid + ';');
        log('jit: the app made the legacy JIT call (brk #0x69) with nothing to prepare, answered with an ' +
          'error as Universal does (it moves on to the universal calls)');
      }
    } else if (immediate === LEGACY_BRK) {
      const size = x1 || (script === GEODE_JS ? 0x10000n : 0n);
      if (x0 === 0n) log('jit: the app asked for a region at address 0: skipped');
      else await prepareRegion(gdb, x0, size);
      if (left !== null) {
        left -= 1;
        if (left === 0) return 'detached';
      }
    } else if (immediate === SCRIPT_BRK) {
      log("jit: the app sent a script for StikDebug's script engine: not run");
    } else if (immediate === COPY_BRK) {
      await copyMemory(gdb, x0, x1, x2);
    } else {
      return 'detached';
    }
    stop = await resume(gdb, 'c');
  }
}

// --- serving -----------------------------------------------------------------

const serving = new Set();

/** The apps siboot X serves now (promises that settle when theirs lets go or quits). */
function servingNow() { return [...serving]; }

function track(p) {
  serving.add(p);
  p.finally(() => serving.delete(p)).catch(() => {});
  return p;
}

const served = new Map(); // the apps attached now: bundle id -> [pid, script]

/** An app siboot X serves already, with this script, is only brought to the
 * front (iLoader X's Enable JIT): started again it would lose what it was
 * doing. Whether that's the one; LiveContainer isn't, as it's started for the
 * app inside it. */
async function bringBack(session, bundleId, name, script) {
  const [pid, serves] = served.get(bundleId) || [];
  if (pid === undefined || serves !== script || isLiveContainer(bundleId)) return false;
  let same;
  try { same = await launch(session, bundleId, false, [], false) === pid; } catch (e) {
    log('jit: ' + name + " wasn't brought back (" + e.message + '); starting it again');
    return false;
  }
  log('jit: ' + name + ' ' + (same ? 'is served already; brought to the front' : 'had quit; starting it again'));
  return same;
}

async function heartbeatOn(own, done) {
  try { await services.heartbeat(own, done); } catch (e) {
    log('jit: the debugger heartbeat ended (' + e.message + '); the debugger stays attached without it while the ' +
      'tunnel is up, as in iLoader X');
  }
}

/** Serves on the app's own tunnel (`own`): the device's heartbeat answered and
 * Node kept running (awake.hold). An app attached as it was launched
 * (`follow`) is followed through its relaunches; LiveContainer's multitask
 * windows are attached to and served too. The tunnel is closed (`owns`) once
 * everything served on it ends. */
async function serveOn(own, gdb, script, name, bundleId, pid, follow, owns = true) {
  const beating = new Event();
  // One heartbeat per tunnel: a multitask window shares LiveContainer's. On the
  // lockdown route lockdownd's answers already, and a second would end it.
  const beat = owns && !own.onLockdown ? heartbeatOn(own, beating) : Promise.resolve();
  const release = awake.hold();
  let apps = null, proc = null, spare = null, watcher = Promise.resolve();
  const watching = new Event();
  const windows = [];
  const main = [pid];
  try {
    if (follow) {
      try {
        apps = await AppService.open(own);
        proc = (await apps.processes()).find(([p, pth]) => p === pid && pth) || null;
      } catch (e) {
        log('jit: no process list (' + e.message + '): a relaunch of ' + name + ' is not followed');
      }
      if (proc !== null) {
        try { spare = await openGdb(own); } catch (e) { log('jit: no spare debugger connection (' + e.message + ')'); }
      }
    }
    if (follow && isLiveContainer(bundleId)) watcher = watchMultitask(own, main, name, bundleId, watching, windows);
    let relaunches = 0;
    for (;;) {
      const how = await serve(gdb, script);
      if (how === 'relaunched' && proc !== null && relaunches < LARGEST_RELAUNCHES) {
        const found = await followRelaunch(apps, proc, spare, own, name);
        spare = null;
        if (found === null) break;
        relaunches += 1;
        gdb.close();
        [gdb, proc] = found;
        main[0] = proc[0];
        served.set(bundleId, [proc[0], script]);
        try { spare = await openGdb(own); } catch (e) { spare = null; }
        continue;
      }
      if (how === 'detached') await gdb.command('D');
      log('jit: ' + name + ' ' + (how === 'detached' ? 'detached' : 'ended'));
      break;
    }
  } catch (e) {
    // The tunnel went (Node suspended, the device locked and slept): the app runs on with what it was given.
    log('jit: serving ' + name + ' ended: ' + e.message);
  } finally {
    if (follow && (served.get(bundleId) || [])[0] === main[0]) served.delete(bundleId);
    watching.set();
    await watcher.catch(() => {});
    await Promise.allSettled(windows);
    beating.set();
    release();
    for (const c of [gdb, spare]) if (c) c.close();
    if (apps) apps.close();
    if (owns) {
      own.close();
      await beat;
    }
  }
}

/** The copy of the app that started after `old` [pid, path] ended (same path,
 * another pid), attached to over `spare` (or a new connection): [gdb, [pid,
 * path]], or null when none started in time. */
async function followRelaunch(apps, old, spare, own, name) {
  log('jit: ' + name + ' relaunched itself to open an app (exit status 45); looking for the new copy');
  const started = Date.now();
  const gdb = spare || await openGdb(own);
  let found;
  try {
    for (;;) {
      found = (await apps.processes()).find(([p, pth]) => p !== old[0] && pth === old[1]);
      if (found) break;
      if ((Date.now() - started) / 1000 >= timing.RELAUNCH_WAIT) {
        log('jit: no new copy of ' + name + ' started within ' + timing.RELAUNCH_WAIT + ' s');
        gdb.close();
        return null;
      }
      await sleep(30);
    }
    await attach(gdb, found[0], timing.ATTACH_RETRY);
  } catch (e) {
    gdb.close();
    throw e;
  }
  log('jit: attached to the new copy of ' + name + ' (pid ' + found[0] + ') ' + ((Date.now() - started) / 1000).toFixed(2) +
    ' s after the old one ended');
  return [gdb, found];
}

/** LiveContainer's multitask windows: new ones are attached to and served. */
async function watchMultitask(own, main, name, bundleId, done, windows) {
  let apps;
  try { apps = await AppService.open(own); } catch (e) {
    log("jit: couldn't watch LiveContainer's multitask windows (" + e.message + ')');
    return;
  }
  log('jit: watching for apps ' + name + ' opens in multitask windows');
  let seen = null, folder = null, folderPid = null;
  try {
    while (!done.isSet()) {
      let listed;
      try { listed = await apps.processes(); } catch (e) {
        log('jit: the multitask watch ended (' + e.message + ')');
        return;
      }
      if (seen === null) seen = new Set(listed.map(([p]) => p));
      const m = main[0];
      if (m !== folderPid) {
        for (const [p, pth] of listed) {
          if (p === m) {
            folder = appFolder(pth); folderPid = m;
            log('jit: ' + name + ' runs from ' + repr(pth) + '; multitask windows are looked for in ' + repr(folder));
          }
        }
      }
      for (const [p, pth] of listed) {
        if (seen.has(p)) continue;
        seen.add(p);
        if (p === m || !isMultitaskWindow(pth, folder)) continue;
        log('jit: ' + name + ' opened an app in a multitask window (pid ' + p + ', ' + pth + '); attaching to it');
        windows.push(serveWindow(own, p, name + ' multitask window (pid ' + p + ')', bundleId));
      }
      await done.wait(timing.MULTITASK_INTERVAL * 1000);
    }
  } finally {
    apps.close();
  }
}

async function serveWindow(own, pid, name, bundleId) {
  let gdb;
  try {
    gdb = await openGdb(own);
    try { await attach(gdb, pid, timing.ATTACH_RETRY); } catch (e) { gdb.close(); throw e; }
  } catch (e) {
    log('jit: ' + name + ': ' + e.message);
    return;
  }
  await serveOn(own, gdb, UNIVERSAL_JS, name, bundleId, pid, false, false);
}

/** Enables JIT for `bundleId` (`name`: its display name) with `script`
 * (`choose`) and starts it with `args` (an app inside LiveContainer: LiveContainer
 * with `-selected` and the app's folder, lcapps.js). A served app is served in the background on its
 * own tunnel (`openOwn()`); the task ends once the app runs. */
async function enable(session, openOwn, bundleId, name, progress, script, args = []) {
  log('jit: ' + bundleId + ' with ' + script);
  const serves = script !== DETACH;
  if (serves && await bringBack(session, bundleId, name, script)) return name + ' is open again, with JIT still on.';
  let own = null, gdb = null, handed = false;
  if (serves) {
    progress('Connecting for ' + name);
    own = await openOwn();
  }
  try {
    progress('Starting ' + name);
    // An app that is only attached and detached starts running: one started stopped stayed frozen after the detach.
    const pid = await launch(own || session, bundleId, serves, args);
    log('jit: ' + bundleId + ' launched as pid ' + pid);
    progress('Attaching the debugger');
    gdb = await openGdb(own || session);
    await attach(gdb, pid, timing.ATTACH_RETRY);
    if (!serves) {
      try { await gdb.command('D'); } catch (e) { /* detached or gone either way */ }
      return name + ' started with JIT.';
    }
    served.set(bundleId, [pid, script]);
    track(serveOn(own, gdb, script, name, bundleId, pid, true));
    handed = true;
  } finally {
    if (!handed) {
      if (gdb) gdb.close();
      if (own) own.close();
    }
  }
  return name + ' started with JIT. Keep ' + APP_NAME + ' open in the background (Picture in Picture on).';
}

module.exports = { DDI_PATH, PERSONALIZED_PATH, CRYPTEX_DDI, PERSONALIZED_DDI, PERSONALIZED_FILES, CRYPTEX_FROM, IMAGE_MOUNTER,
  DDI_MIRRORS, TSS_URL, CRYPTEXD, APP_SERVICE, DEBUG_PROXY, DDI_IDENTIFIER, PAYLOADS, JitError, usesCryptex, ddiKept,
  imagesMounted, RULE_PARAMETERS, applyRules, personalizedRequest, mountPersonalized, tss,
  cryptexd, ddiInstalled, cryptexIdentity, payloadName, number, ddiUrls, ddiDownloadSize, fetchFile, files, personalizedWanted, NotWhole, cryptexTicket,
  ensureDdi, AppService, parseProcesses, processName, launch, Gdb, packetBytes, openGdb, isOutput, resume, attach,
  exitStatus, register, threadOf, leHex, prepareRegion, copyMemory, DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS,
  MACIOS_JS, SCRIPTS, ASSIGNED, UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK, COPY_BRK, LET_GO_BRK, RELAUNCH_STATUS,
  LARGEST_RELAUNCHES, LARGEST_REGION, LEGACY_REFUSED, FOREVER, timing, plain, hasTxm, choose, isLiveContainer, appFolder,
  isMultitaskWindow, serve, serveOn, followRelaunch, servingNow, served, track, enable };
