'use strict';
// What the Install tab installs, as iLoader X has it: iLoader X itself,
// SideStore, LiveContainer + SideStore, Madeira and AltStore, each from where
// iLoader X gets it, and an IPA of the user's (Custom). Every download is kept
// in .sibootx/downloads with what it is in a JSON beside it: a later run asks
// only where the newest build is. Port of ashell/sibootx/catalog.py.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const { VERSION } = require('./index');
const http = require('./http');
const state = require('./state');
const { line: log } = require('./log');
const { ZipReader } = require('./sign/zip');

class CatalogError extends Error {}

const ILOADERX = 'iloaderx', SIDESTORE = 'sidestore', LIVECONTAINER = 'livecontainer', MADEIRA = 'madeira',
  ALTSTORE = 'altstore', CUSTOM = 'custom';
const ALL = [ILOADERX, SIDESTORE, LIVECONTAINER, MADEIRA, ALTSTORE, CUSTOM];
const STABLE = 'stable', NIGHTLY = 'nightly';

const NAMES = { [ILOADERX]: 'iLoader X', [SIDESTORE]: 'SideStore', [LIVECONTAINER]: 'LiveContainer + SideStore',
  [MADEIRA]: 'Madeira', [ALTSTORE]: 'AltStore', [CUSTOM]: 'Custom .ipa' };
const SHORT = { ...NAMES, [LIVECONTAINER]: 'SS + LiveContainer' };
const MADEIRA_REPO = 'willfaust/Madeira';
const ILOADERX_REPO = 'iamgasgass/iLoaderX';
const ILOADERX_ID = 'com.iamgasgass.iloaderx';
const REPOS = { [ILOADERX]: ILOADERX_REPO, [SIDESTORE]: 'SideStore/SideStore', [LIVECONTAINER]: 'LiveContainer/LiveContainer',
  [MADEIRA]: MADEIRA_REPO };
const ASSETS = { [ILOADERX]: 'iLoaderX.ipa', [SIDESTORE]: 'SideStore.ipa', [LIVECONTAINER]: 'LiveContainer+SideStore.ipa' };
const BUNDLE_IDS = { [ILOADERX]: ILOADERX_ID, [SIDESTORE]: 'com.SideStore.SideStore', [LIVECONTAINER]: 'com.kdt.livecontainer',
  [MADEIRA]: 'com.willfaust.madeora', [ALTSTORE]: 'com.rileytestut.AltStore' };
const URL_SCHEMES = { [ILOADERX]: 'iloaderx://', [SIDESTORE]: 'sidestore://', [LIVECONTAINER]: 'livecontainer://',
  [ALTSTORE]: 'altstore-classic://' };
const STEMS = { [ILOADERX]: 'iLoaderX', [SIDESTORE]: 'SideStore', [LIVECONTAINER]: 'LiveContainer+SideStore',
  [MADEIRA]: 'Madeira', [ALTSTORE]: 'AltStore', [CUSTOM]: 'Custom' };

// LiveContainer's last nightly before its repository went (18 September 2026,
// 4dbe0f9), taken from a copy only by the hash recorded for the official asset.
const LC_MIRROR = 'https://github.com/LiveContainerMirror/LiveContainer/releases/download/nightly/LiveContainer+SideStore.ipa';
const LC_MIRROR_SHA256 = 'bec41bc21d75a0f2e85a0aa589ce5772e24e410deb017486758a3bc0503c8de7';
const MADEIRA_ARTIFACT = 'Madeira-ipa';
const MADEIRA_FIRST_STABLE = [0, 2, 0];
const ALTSTORE_SOURCE = 'https://apps.altstore.io';
const ALTSTORE_OLDEST = [2, 3, 0];

const fromKey = key => (ALL.includes(key) ? key : null);

/** The channels the picker offers. Madeira's stable once a release from 0.2.0 on is out. */
function channels(build, madeiraStableReleased = false) {
  if (build === SIDESTORE || build === LIVECONTAINER) return [STABLE, NIGHTLY];
  if (build === MADEIRA) return madeiraStableReleased ? [STABLE, NIGHTLY] : [NIGHTLY];
  return [STABLE];
}

/** The oldest iOS it runs on, when newer than siboot X needs. */
const minimumIos = build => (build === MADEIRA ? 26 : null);

/** Which of iLoader X's builds an IPA is, by its main app's bundle identifier
 * and whether SideStore is built in. */
function recognize(bundleId, sidestoreInside) {
  const base = b => bundleId === BUNDLE_IDS[b] || bundleId.startsWith(BUNDLE_IDS[b] + '.');
  if (bundleId.startsWith('com.rileytestut.AltStore.Beta')) return null;
  if (base(ALTSTORE)) return ALTSTORE;
  if (base(SIDESTORE)) return SIDESTORE;
  if (base(LIVECONTAINER) && sidestoreInside) return LIVECONTAINER;
  if (base(MADEIRA)) return MADEIRA;
  if (base(ILOADERX)) return ILOADERX;
  return null;
}

/** One build to install: where it downloads from and what it is. */
class Release {
  constructor(version, url, key, sha256 = null, zipped = false, date = '') { Object.assign(this, { version, url, key, sha256, zipped, date }); }
  json() { return { version: this.version, url: this.url, key: this.key, sha256: this.sha256, zipped: this.zipped, date: this.date }; }
  equals(o) { return o instanceof Release && JSON.stringify(this.json()) === JSON.stringify(o.json()); }
}

const downloadsDir = () => state.path('downloads');

/** Where `build` on `channel` is kept; `picked` names a version picked under Advanced. */
function keptPath(build, channel, picked = null) {
  const suffix = channel === NIGHTLY ? '-nightly' : '';
  const name = picked ? `${STEMS[build]}${suffix} (${picked.replace(/\//g, '-').replace(/ /g, '-')}).ipa` : `${STEMS[build]}${suffix}.ipa`;
  return path.join(downloadsDir(), name);
}

const infoPath = ipa => (ipa.endsWith('.ipa') ? ipa.slice(0, -4) + '.json' : ipa + '.json');

/** What is kept at `ipa` ({build, channel, version, key, size, sha256}), while the file is still whole. */
function kept(ipa) {
  try {
    const k = JSON.parse(fs.readFileSync(infoPath(ipa), 'utf8'));
    if (k && typeof k === 'object' && !Array.isArray(k) && fs.statSync(ipa).size === k.size) return k;
  } catch (e) { /* none */ }
  return null;
}

/** Every kept download: [[path, kept]]. */
function allKept() {
  let names;
  try { names = fs.readdirSync(downloadsDir()).sort(); } catch (e) { return []; }
  const out = [];
  for (const n of names) {
    if (!n.endsWith('.ipa')) continue;
    const p = path.join(downloadsDir(), n);
    const k = kept(p);
    if (k && ALL.includes(k.build)) out.push([p, k]);
  }
  return out;
}

function deleteKept(name) {
  if (name.includes('/') || !name.endsWith('.ipa')) throw new CatalogError('Not a download siboot X keeps.');
  const p = path.join(downloadsDir(), name);
  try { fs.unlinkSync(p); } catch (e) { throw new CatalogError(`Couldn't delete ${name}: ${e.message}`); }
  remove(infoPath(p));
}

let shared = null;
/** One client for the catalog's requests (its connections kept between them). */
function client() {
  if (!shared) shared = new http.Client({ timeout: 20000, userAgent: 'sibootx/' + VERSION });
  return shared;
}

function hostOf(url) {
  let rest = url.includes('://') ? url.split('://', 2)[1] : url;
  for (const sep of '/:?') rest = rest.split(sep)[0];
  return rest || url;
}

/** Where a request for `url` is redirected to, without following it. */
async function redirectOf(url) {
  let r;
  try {
    r = await client().head(url, { follow: false, timeout: 20000 });
    await r.read();
  } catch (e) {
    if (e instanceof http.HttpError && e.timeout) throw new CatalogError(`GitHub didn't answer within 20 s, as where it's blocked (${e.message})`);
    throw new CatalogError(e.message);
  }
  const location = r.headers.get('Location');
  if ([301, 302, 303, 307, 308].includes(r.status) && location) return location.startsWith('/') ? 'https://github.com' + location : location;
  if (r.status === 404) throw new CatalogError(`${url} isn't there (HTTP 404)`);
  throw new CatalogError(`${url} answered HTTP ${r.status}, not a redirect`);
}

/** "v2.2.0" in ".../releases/download/v2.2.0/X.ipa" or ".../releases/tag/v2.2.0". */
function tagOf(url) {
  const parts = url.split('?')[0].split('#')[0].split('/');
  let at = -1;
  parts.forEach((p, i) => { if (p === 'download' || p === 'tag') at = i; });
  if (at <= 0 || parts[at - 1] !== 'releases' || at + 1 >= parts.length || !parts[at + 1]) return null;
  return parts[at + 1];
}

const uploadId = location => location.split('?')[0].split('/').pop();
const stripV = s => s.replace(/^v+/, '');

/** "1.2.3" as numbers; the leading numbers of a version that says more. */
function versionNumbers(text) {
  let core = stripV(text.trim());
  for (const sep of '-+ ') core = core.split(sep)[0];
  const out = [];
  for (const part of core.split('.')) {
    const m = /^\d+/.exec(part);
    if (!m) break;
    out.push(parseInt(m[0], 10));
  }
  return out;
}

function atLeast(version, minimum) {
  for (let i = 0; i < Math.max(version.length, minimum.length); i++) {
    const have = version[i] || 0, need = minimum[i] || 0;
    if (have !== need) return have > need;
  }
  return true;
}

/** Whether Madeira's release tagged `tag` is one its stable channel takes. */
function madeiraStable(tag) {
  const version = stripV(tag);
  return !version.includes('-') && versionNumbers(version).length > 0 && atLeast(versionNumbers(version), MADEIRA_FIRST_STABLE);
}

/** Whether Madeira has a stable release yet; null when GitHub couldn't be asked. */
async function madeiraStableReleased() {
  try {
    const t = tagOf(await redirectOf(`https://github.com/${MADEIRA_REPO}/releases/latest`));
    return Boolean(t && madeiraStable(t));
  } catch (e) {
    if (!(e instanceof CatalogError)) throw e;
    return e.message.includes('404') ? false : null;
  }
}

/** Whether `repo` is gone from GitHub: its page is refused, not rate-limited. */
async function repoGone(repo) {
  try {
    const r = await client().head('https://github.com/' + repo, { timeout: 15000 });
    await r.read();
    return !r.ok && r.status !== 429;
  } catch (e) { return false; }
}

/** The newest `build` on `channel` that runs on iOS `ios`, without downloading it. */
async function latest(build, channel, ios) {
  if (build === ALTSTORE) {
    const found = await altstoreVersions(ios);
    if (!found.length) throw new CatalogError(`${ALTSTORE_SOURCE} lists no AltStore from 2.3 on for iOS ${ios}.`);
    return found[0];
  }
  if (build === MADEIRA && channel === NIGHTLY) {
    const found = await madeiraBuilds(1);
    if (!found.length) throw new CatalogError("Madeira's CI has no build of main to install right now. Try again later.");
    return found[0];
  }
  if (build === MADEIRA) {
    const location = await redirectOf(`https://github.com/${MADEIRA_REPO}/releases/latest`);
    const tag = tagOf(location);
    if (!tag) throw new CatalogError('no release tag in ' + location);
    if (!madeiraStable(tag)) throw new CatalogError('Madeira has no stable release from 0.2.0 on yet: pick Nightly.');
    const version = stripV(tag);
    return new Release(version, `https://github.com/${MADEIRA_REPO}/releases/download/${tag}/Madeira-${version}.ipa`, tag);
  }
  if (build === CUSTOM) throw new CatalogError("A custom IPA isn't downloaded.");
  const repo = REPOS[build], asset = ASSETS[build];
  const url = channel === STABLE ? `https://github.com/${repo}/releases/latest/download/${asset}`
    : `https://github.com/${repo}/releases/download/nightly/${asset}`;
  let location;
  try { location = await redirectOf(url); } catch (e) {
    if (build === LIVECONTAINER && await repoGone(repo)) {
      log(`catalog: ${repo} isn't on GitHub (${e.message}); taking its last nightly from the copy`);
      return new Release('nightly (18 September 2026)', LC_MIRROR, LC_MIRROR_SHA256, LC_MIRROR_SHA256, false, '2026-09-18');
    }
    throw e;
  }
  if (channel === STABLE) {
    const tag = tagOf(location);
    if (!tag) throw new CatalogError('no release tag in ' + location);
    return new Release(stripV(tag), location, tag);
  }
  return new Release('nightly', location, uploadId(location));
}

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = v => (v === undefined || v === null ? '' : String(v));

/** The versions the Advanced picker offers for `build` on `channel`, newest first. */
async function versions(build, channel, ios) {
  if (build === ALTSTORE) return altstoreVersions(ios);
  if (build === MADEIRA && channel === NIGHTLY) return madeiraBuilds(10);
  if (build === CUSTOM || channel === NIGHTLY) return [];
  const listed = await api(`repos/${REPOS[build]}/releases?per_page=20`);
  const out = [];
  for (const r of Array.isArray(listed) ? listed : []) {
    const tag = isObj(r) ? r.tag_name : null;
    if (typeof tag !== 'string' || r.draft === true || tag === 'nightly') continue;
    if (build === MADEIRA && !madeiraStable(tag)) continue;
    const name = ASSETS[build];
    const asset = (Array.isArray(r.assets) ? r.assets : []).find(a => isObj(a) && (name ? a.name === name
      : str(a.name).toLowerCase().startsWith('madeira') && str(a.name).endsWith('.ipa')));
    if (!asset || typeof asset.browser_download_url !== 'string') continue;
    const digest = typeof asset.digest === 'string' ? asset.digest : '';
    out.push(new Release(stripV(tag), asset.browser_download_url, tag, digest.startsWith('sha256:') ? digest.slice(7) : null,
      false, str(r.published_at).slice(0, 10)));
  }
  return out;
}

/** GitHub's API, which allows 60 requests an hour without signing in. */
async function api(p) {
  let r;
  try {
    r = await client().get('https://api.github.com/' + p, { headers: { Accept: 'application/vnd.github+json' } });
  } catch (e) { throw new CatalogError("GitHub's API: " + e.message); }
  if (r.status === 403 || r.status === 429) {
    await r.read().catch(() => {});
    throw new CatalogError("GitHub's API is limiting requests from this network for now. Try again in a while.");
  }
  if (!r.ok) { await r.read().catch(() => {}); throw new CatalogError(`GitHub's API answered HTTP ${r.status}`); }
  try { return await r.json(); } catch (e) { throw new CatalogError("GitHub's API: " + e.message); }
}

/** Madeira's newest CI builds of `main`, one per commit, newest first: only
 * the repository's own runs, and only those GitHub records a SHA-256 for. */
async function madeiraBuilds(count) {
  const listed = await api(`repos/${MADEIRA_REPO}/actions/artifacts?name=${MADEIRA_ARTIFACT}&per_page=100`);
  const artifacts = (isObj(listed) && Array.isArray(listed.artifacts) ? listed.artifacts : []).filter(isObj);
  // Python's stable sort, newest first.
  artifacts.sort((a, b) => (str(a.created_at) < str(b.created_at) ? 1 : str(a.created_at) > str(b.created_at) ? -1 : 0));
  const seen = new Set(), out = [];
  for (const a of artifacts) {
    const run = isObj(a.workflow_run) ? a.workflow_run : {};
    const own = run.head_branch === 'main' && run.head_repository_id === run.repository_id;
    const digest = typeof a.digest === 'string' ? a.digest : '';
    const sha = digest.startsWith('sha256:') ? digest.slice(7).toLowerCase() : '';
    const commit = typeof run.head_sha === 'string' ? run.head_sha : '';
    if (!own || a.expired === true || a.name !== MADEIRA_ARTIFACT || !Number.isInteger(a.id) || commit.length < 7 || sha.length !== 64 || seen.has(commit)) continue;
    seen.add(commit);
    out.push(new Release(commit.slice(0, 7), `https://nightly.link/${MADEIRA_REPO}/actions/artifacts/${a.id}.zip`, sha, sha, true,
      str(a.created_at).slice(0, 10)));
    if (out.length >= count) break;
  }
  return out;
}

/** AltStore Classic's versions in its source that run on iOS `ios`, newest first. */
async function altstoreVersions(ios) {
  let doc;
  try {
    const r = await client().get(ALTSTORE_SOURCE);
    if (!r.ok) { await r.read().catch(() => {}); throw new CatalogError(`AltStore's source answered HTTP ${r.status}.`); }
    doc = await r.json();
  } catch (e) {
    if (e instanceof CatalogError) throw e;
    throw new CatalogError(`Couldn't reach AltStore's source (${e.message}).`);
  }
  const app = (isObj(doc) && Array.isArray(doc.apps) ? doc.apps : []).find(a => isObj(a) && a.bundleIdentifier === 'com.rileytestut.AltStore');
  if (!app) throw new CatalogError("AltStore's source doesn't list AltStore.");
  const osVersion = versionNumbers(ios);
  const out = [];
  for (const v of Array.isArray(app.versions) ? app.versions : []) {
    if (!isObj(v)) continue;
    const version = v.version, url = v.downloadURL;
    if (typeof version !== 'string' || typeof url !== 'string' || !url.startsWith('https://')) continue;
    const fits = (bound, low) => {
      const b = versionNumbers(typeof bound === 'string' ? bound : '');
      if (!b.length || !osVersion.length) return true;
      return low ? atLeast(osVersion, b) : atLeast(b, osVersion);
    };
    if (!atLeast(versionNumbers(version), ALTSTORE_OLDEST) || !fits(v.minOSVersion, true) || !fits(v.maxOSVersion, false)) continue;
    const sha = typeof v.sha256 === 'string' && v.sha256.length === 64 ? v.sha256.toLowerCase() : null;
    out.push(new Release(version, url, sha || url, sha, false, str(v.date).slice(0, 10)));
  }
  return out;
}

/** `release` as `dest`, unless the file kept there is it already; checked
 * against its SHA-256 when one is known, and to be an IPA. */
async function download(build, channel, release, dest, progress) {
  const k = kept(dest);
  if (k && k.key === release.key) {
    log(`catalog: ${dest} is ${NAMES[build]} ${k.version} already: not downloaded again`);
    return dest;
  }
  try { fs.mkdirSync(downloadsDir(), { recursive: true }); } catch (e) {
    throw new CatalogError("Couldn't make siboot X's downloads folder: " + e.message);
  }
  const part = dest.slice(0, -4) + '.part';
  let [size, sha256] = await fetch(release.url, part, progress);
  if (release.sha256 && release.sha256.toLowerCase() !== sha256) {
    remove(part);
    throw new CatalogError(`The download isn't the file expected (SHA-256 ${sha256}, not ${release.sha256}), so it isn't installed.`);
  }
  if (release.zipped) {
    const unpacked = dest.slice(0, -4) + '.unzipping';
    try { size = await unzipIpa(part, unpacked); } finally { remove(part); }
    fs.renameSync(unpacked, part);
    sha256 = await hashFile(part);
  }
  if (!isZip(part)) {
    remove(part);
    throw new CatalogError(`What came from ${hostOf(release.url)} isn't an IPA (an error page, say).`);
  }
  fs.renameSync(part, dest);
  keepInfo(dest, { build, channel, version: release.version, key: release.key, size, sha256 });
  return dest;
}

function keepInfo(ipa, info) {
  try { state.writePrivate(infoPath(ipa), JSON.stringify(info, null, 2)); } catch (e) { /* best effort */ }
}

function remove(p) { try { fs.unlinkSync(p); } catch (e) { /* gone */ } }

/** `url` into `dest`, written 4 MB at a time; [size, SHA-256]. */
async function fetch(url, dest, progress) {
  let r;
  try { r = await client().get(url, { timeout: 20 * 60 * 1000 }); } catch (e) {
    throw new CatalogError(`Couldn't download from ${hostOf(url)}: ${e.message}`);
  }
  if (!r.ok) { await r.read().catch(() => {}); throw new CatalogError(`${hostOf(url)} answered HTTP ${r.status}`); }
  const total = r.contentLength() || 0;
  const digest = nodeCrypto.createHash('sha256');
  let received = 0, fd = null;
  try {
    fd = fs.openSync(dest, 'w');
    let pending = [], held = 0;
    for (;;) {
      const piece = await r.chunk(1 << 20, 120000);
      if (!piece.length) break;
      digest.update(piece);
      received += piece.length;
      pending.push(piece);
      held += piece.length;
      if (held >= 4 << 20) { fs.writeSync(fd, Buffer.concat(pending, held)); pending = []; held = 0; }
      progress(received, Math.max(total, received));
    }
    if (held) fs.writeSync(fd, Buffer.concat(pending, held));
    fs.closeSync(fd);
    fd = null;
  } catch (e) {
    if (fd !== null) try { fs.closeSync(fd); } catch (e2) { /* closed */ }
    r.close();
    remove(dest);
    if (e instanceof http.HttpError) throw new CatalogError('The download broke off: ' + e.message);
    throw new CatalogError("Couldn't write the download: " + e.message);
  }
  if (total && received !== total) {
    remove(dest);
    throw new CatalogError(`The download stopped at ${received} of ${total} bytes.`);
  }
  return [received, digest.digest('hex')];
}

/** A file's SHA-256, read in the background (native hashing, no blocking read of a big file). */
function hashFile(p) {
  return new Promise((resolve, reject) => {
    const h = nodeCrypto.createHash('sha256');
    fs.createReadStream(p, { highWaterMark: 1 << 20 }).on('data', c => h.update(c)).on('error', reject)
      .on('end', () => resolve(h.digest('hex')));
  });
}

/** The IPA inside a CI build's zip, written to `dest`; its size. */
async function unzipIpa(zipPath, dest) {
  let z;
  try { z = new ZipReader(zipPath); } catch (e) { throw new CatalogError("The CI build isn't a zip."); }
  let name = null;
  try {
    name = z.namelist().find(n => n.toLowerCase().endsWith('.ipa'));
    if (name === undefined) throw new CatalogError('The CI build holds no IPA.');
    const src = z.open(name);
    const fd = fs.openSync(dest, 'w');
    let size = 0;
    try {
      for (;;) {
        const piece = await src.read(4 << 20);
        if (!piece.length) return size;
        fs.writeSync(fd, piece);
        size += piece.length;
      }
    } finally { src.close(); fs.closeSync(fd); }
  } catch (e) {
    if (e instanceof CatalogError) throw e;
    throw new CatalogError(`Couldn't unpack ${name}: ${e.message}`);
  } finally { z.close(); }
}

/** An IPA is a zip: an error page or a cut-off download isn't. */
function isZip(p) {
  try {
    const fd = fs.openSync(p, 'r');
    try { const b = Buffer.alloc(4); return fs.readSync(fd, b, 0, 4, 0) === 4 && b.equals(Buffer.from('PK\x03\x04', 'latin1')); } finally { fs.closeSync(fd); }
  } catch (e) { return false; }
}

module.exports = { CatalogError, ILOADERX, SIDESTORE, LIVECONTAINER, MADEIRA, ALTSTORE, CUSTOM, ALL, STABLE, NIGHTLY, NAMES, SHORT,
  MADEIRA_REPO, ILOADERX_REPO, ILOADERX_ID, REPOS, ASSETS, BUNDLE_IDS, URL_SCHEMES, STEMS, LC_MIRROR, LC_MIRROR_SHA256,
  MADEIRA_ARTIFACT, ALTSTORE_SOURCE, fromKey, channels, minimumIos, recognize, Release, downloadsDir, keptPath, infoPath, kept,
  allKept, deleteKept, client, hostOf, redirectOf, tagOf, uploadId, versionNumbers, atLeast, madeiraStable, madeiraStableReleased,
  repoGone, latest, versions, api, madeiraBuilds, altstoreVersions, download, keepInfo, fetch, hashFile, unzipIpa, isZip };
