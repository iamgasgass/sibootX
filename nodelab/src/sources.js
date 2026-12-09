'use strict';
// Tools › Sources, as iLoader X has it: AltStore-format sources (an AltSource,
// or SideStore's with beta tracks), iLoader X's own first (it can't be
// removed), any other the user adds by its link, and SideStore's, AltStore's
// and LiveContainer's suggested. Port of ashell/sibootx/sources.py.

const fs = require('fs');
const { VERSION } = require('./index');
const http = require('./http');
const state = require('./state');
const { line: log } = require('./log');
const { sleep } = require('./util');

const BUILT_IN = 'https://iamgasgass.github.io/iLoaderX/iloaderx.json';
const SUGGESTED = [
  ['https://apps.sidestore.io', 'SideStore'],
  ['https://apps.altstore.io', 'AltStore'],
  ['https://github.com/LiveContainer/LiveContainer/releases/download/1.0/apps_ss_lc.json', 'LiveContainer + SideStore'],
];

const client = () => new http.Client({ timeout: 30000, userAgent: 'sibootx/' + VERSION });

const source = (url, name, error = '', identifier = '', also = []) => ({ url, name, error, identifier, also: [...also] });
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

/** A source's address as compared: the same file under another spelling
 * (http or https, www., a trailing slash, the letters of a host or of a GitHub
 * owner and repository, GitHub's raw, blob and refs/heads forms) is one source. */
function address(url) {
  const u = url.trim();
  const i = u.indexOf('://');
  const rest = i < 0 ? u : u.slice(i + 3);
  const slash = rest.indexOf('/');
  let host = (slash < 0 ? rest : rest.slice(0, slash)).toLowerCase();
  let p = slash < 0 ? '' : rest.slice(slash + 1);
  if (host.startsWith('www.')) host = host.slice(4);
  const q = p.indexOf('?');
  let query = q < 0 ? '' : p.slice(q + 1);
  if (q >= 0) p = p.slice(0, q);
  let parts = p.split('/').filter(Boolean);
  if (host === 'github.com' && parts.length > 3 && (parts[2] === 'raw' || parts[2] === 'blob')) {
    host = 'raw.githubusercontent.com';
    parts = parts.slice(0, 2).concat(parts.slice(3));
    if (query === 'raw=true') query = '';
  }
  if (host === 'raw.githubusercontent.com' && parts.length > 2) {
    parts[0] = parts[0].toLowerCase(); parts[1] = parts[1].toLowerCase();
    if (parts[2] === 'refs' && parts[3] === 'heads') parts.splice(2, 2);
  }
  return host + '/' + parts.join('/') + (query ? '?' + query : '');
}

/** The source of `listed` that `url` is (its address, or one of its `also`), or null. */
function listedAs(listed, url) {
  const a = address(url);
  return listed.find(s => a === address(s.url) || (s.also || []).some(x => a === address(x))) || null;
}

function text(v, k) {
  const x = isObj(v) ? v[k] : undefined;
  if (typeof x === 'string') return x;
  if (typeof x === 'number' && isFinite(x)) return String(x);
  return '';
}

function size(v, k = 'size') {
  const x = isObj(v) ? v[k] : undefined;
  return Number.isInteger(x) && x >= 0 ? x : 0;
}

/** The user's sources, iLoader X's first. A saved error is never read back. */
function sources() {
  let saved;
  try { saved = JSON.parse(fs.readFileSync(state.path('sources.json'), 'utf8')); } catch (e) { saved = []; }
  const out = [source(BUILT_IN, 'iLoader X')];
  for (const s of Array.isArray(saved) ? saved : []) {
    if (isObj(s) && typeof s.url === 'string' && listedAs(out, s.url) === null) {
      const also = Array.isArray(s.also) ? s.also.filter(u => typeof u === 'string') : [];
      out.push(source(s.url, typeof s.name === 'string' ? s.name : s.url, '', text(s, 'identifier'), also));
    }
  }
  return out;
}

/** The suggested sources the user's list doesn't have. */
const suggested = listed => SUGGESTED.filter(([u]) => listedAs(listed, u) === null).map(([u, n]) => source(u, n));

function saveSources(listed) {
  const kept = listed.filter(s => s.url !== BUILT_IN).map(s => {
    const d = { url: s.url, name: s.name };
    for (const k of ['identifier', 'also']) if (s[k] && (!Array.isArray(s[k]) || s[k].length)) d[k] = s[k];
    return d;
  });
  try { state.writePrivate(state.path('sources.json'), JSON.stringify(kept, null, 2)); } catch (e) { /* best effort */ }
}

/** A GET tried again (after 1 s, then 3 s) when it got no answer at all or a
 * server error. A request that timed out isn't tried again. */
async function get(c, url, accept) {
  const waits = [1, 3];
  for (;;) {
    let why;
    try {
      const r = await c.get(url, { headers: { Accept: accept } });
      if (r.status < 500 || !waits.length) return r;
      await r.read().catch(() => {});
      why = 'HTTP ' + r.status;
    } catch (e) {
      if (e instanceof http.HttpError && e.timeout) throw new http.HttpError('it did not answer in time', true);
      if (!waits.length) throw e;
      why = e.message;
    }
    const wait = waits.shift();
    log(`sources: ${url}: ${why}; trying again in ${wait} s`);
    await sleep(wait * 1000);
  }
}

/** Screenshots as AltSources give them: URLs, {imageURL} objects, {iphone, ipad}, or the legacy screenshotURLs. */
function screenshots(a) {
  const url = v => (typeof v === 'string' ? v : isObj(v) && typeof v.imageURL === 'string' ? v.imageURL : null);
  const urls = v => (Array.isArray(v) ? v.map(url).filter(Boolean) : []);
  const s = a.screenshots;
  let out = isObj(s) ? urls(s.iphone).concat(urls(s.ipad)) : urls(s);
  if (!out.length) out = urls(a.screenshotURLs);
  return out.filter(u => u.startsWith('https://') || u.startsWith('http://')).slice(0, 6);
}

/** Parses an AltSource document (versions[] or the legacy flat fields), with
 * SideStore's beta tracks. [name, apps] */
function parseSource(doc, src) {
  const name = text(doc, 'name') || src.name;
  const version = (v, channel) => ({ source: name, source_url: src.url, channel, version: text(v, 'version'), date: text(v, 'date'),
    url: text(v, 'downloadURL'), size: size(v), sha256: text(v, 'sha256'), min_os: text(v, 'minOSVersion'),
    notes: text(v, 'localizedDescription'), warning: channel ? `A beta track (${channel}): pre-release builds may be unstable.` : '' });
  const apps = [];
  for (const a of isObj(doc) && Array.isArray(doc.apps) ? doc.apps : []) {
    if (!isObj(a)) continue;
    const bundleId = text(a, 'bundleIdentifier');
    if (!bundleId) continue;
    const tracks = [];
    for (const t of Array.isArray(a.releaseChannels) ? a.releaseChannels : []) {
      const releases = isObj(t) ? t.releases : null;
      const track = text(t, 'track').trim().toLowerCase();
      if (track && Array.isArray(releases) && releases.length && isObj(releases[0])) tracks.push([track, releases[0]]);
    }
    const listed = Array.isArray(a.versions) ? a.versions : [];
    let versions = listed.slice(0, 1).filter(isObj).map(v => version(v, ''));
    if (!versions.length) versions = tracks.filter(([t]) => t === 'stable').map(([, v]) => version(v, ''));
    if (!versions.length && text(a, 'downloadURL')) {
      versions.push({ source: name, source_url: src.url, channel: '', version: text(a, 'version'), date: text(a, 'versionDate'),
        url: text(a, 'downloadURL'), size: size(a), sha256: '', min_os: text(a, 'minOSVersion'), notes: text(a, 'versionDescription'), warning: '' });
    }
    for (const [t, v] of tracks) if (t !== 'stable' && !versions.some(x => x.channel === t)) versions.push(version(v, t));
    versions = versions.filter(v => v.url);
    if (!versions.length) continue;
    apps.push({ key: bundleId, bundle_id: bundleId, name: text(a, 'name'), developer: text(a, 'developerName'), subtitle: text(a, 'subtitle'),
      description: text(a, 'localizedDescription'), icon: text(a, 'iconURL'), tint: text(a, 'tintColor'),
      category: text(a, 'category').toLowerCase(), screenshots: screenshots(a), versions });
  }
  return [name, apps];
}

const byCodeUnit = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** Fetches every source at once; the cached catalog stands in for those that don't answer. [catalog, sources] */
async function refresh() {
  const listed = sources();
  const c = client();
  const fetchOne = async s => {
    try {
      const r = await module.exports.get(c, s.url, 'application/json');
      if (!r.ok) { await r.read().catch(() => {}); return 'the source answered HTTP ' + r.status; }
      const doc = await r.json();
      return isObj(doc) ? doc : 'not an AltSource';
    } catch (e) {
      return `could not reach the source (${e.message})`;
    }
  };
  let results;
  try { results = await Promise.all(listed.map(fetchOne)); } finally { c.close(); }
  const cached = cachedCatalog();
  const merged = new Map(), kept = [];
  listed.forEach((s, i) => {
    const doc = results[i];
    let apps;
    if (isObj(doc)) {
      [s.name, apps] = parseSource(doc, s);
      s.identifier = text(doc, 'identifier'); s.error = '';
    } else {
      log(`sources: ${s.url}: ${doc}`);
      s.error = doc;
      apps = cached.filter(a => a.versions.some(v => v.source_url === s.url));
    }
    // One identifier is one source: a second address of it is kept as the first's (`also`).
    const same = kept.find(k => s.identifier && k.identifier === s.identifier);
    if (same && s.url !== BUILT_IN) {
      log(`sources: ${s.url} is ${same.url} (${s.identifier}): left out`);
      same.also = (same.also || []).concat([s.url], s.also || []);
      return;
    }
    kept.push(s);
    for (const app of apps) {
      const have = merged.get(app.key);
      if (!have) { merged.set(app.key, app); continue; }
      for (const v of app.versions) {
        if (!have.versions.some(x => x.source_url === v.source_url && x.channel === v.channel)) have.versions.push(v);
      }
      for (const k of ['icon', 'screenshots', 'category']) {
        if (!have[k] || (Array.isArray(have[k]) && !have[k].length)) have[k] = app[k];
      }
    }
  });
  const catalog = [...merged.keys()].sort(byCodeUnit).map(k => merged.get(k));
  try {
    fs.mkdirSync(state.home(), { recursive: true });
    fs.writeFileSync(state.path('catalog.json'), JSON.stringify(catalog));
  } catch (e) { /* best effort */ }
  saveSources(kept);
  return [catalog, kept];
}

function cachedCatalog() {
  try {
    const c = JSON.parse(fs.readFileSync(state.path('catalog.json'), 'utf8'));
    return Array.isArray(c) ? c.filter(a => isObj(a) && Array.isArray(a.versions)) : [];
  } catch (e) { return []; }
}

module.exports = { BUILT_IN, SUGGESTED, client, address, listedAs, sources, suggested, saveSources, get, screenshots, parseSource,
  refresh, cachedCatalog, text };
