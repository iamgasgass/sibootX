'use strict';
// App icons and screenshots, served from siboot X's own cache: each one is
// fetched once and kept in .sibootx/icons, so the page loads them from the
// device itself. Node has no Pillow: as a-Shell mini's Python does, pictures
// are kept as they are, Apple's CgBI icons are made plain, and the user's
// icons are read and sized by png.js. Port of ashell/sibootx/icons.py.

const { URL } = require('url');   // not a global in Node.js Lab's vm2 sandbox
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const nodeCrypto = require('crypto');
const png = require('./png');
const state = require('./state');
const { line: log } = require('./log');

const ICON = 120;
const SIZES = [ICON, 1100];
const MAX_BYTES = 8 << 20;
const CAP = 80 << 20;
const AGAIN_MISSING = 3600, AGAIN_LOST = 120, AGAIN_BUSY = 600;
const BUSY = 'is busy (HTTP 429)';

const making = new Map(); // path -> Promise of the picture being made
const failed = new Map(); // path -> [time to try again (ms), why]
const busyHosts = new Map(); // host -> time to ask it again (ms)
const now = () => require('perf_hooks').performance.now();

class PictureError extends Error {
  constructor(message, again = AGAIN_MISSING) { super(message); this.again = again; }
}

function pathOf(url, size) {
  const key = size === ICON ? url : `${url}@${size}`;
  return path.join(state.path('icons'), nodeCrypto.createHash('sha256').update(key).digest('hex').slice(0, 24));
}

/** The MIME type of image bytes, from their magic number. */
function kind(data) {
  const at = (s, o = 0) => data.subarray(o, o + s.length).equals(Buffer.from(s, 'latin1'));
  if (at('\x89PNG')) return 'image/png';
  if (at('\xff\xd8')) return 'image/jpeg';
  if (at('GIF')) return 'image/gif';
  if (at('RIFF') && at('WEBP', 8)) return 'image/webp';
  if (data.subarray(0, 259).includes('<svg')) return 'image/svg+xml';
  return 'application/octet-stream';
}

/** Whether PNG bytes are Apple's "CgBI" variant. */
const crushed = data => data.length > 16 && kind(data) === 'image/png' && data.subarray(12, 16).toString('latin1') === 'CgBI';

/** Apple's "CgBI" PNG as a plain PNG (its alpha still premultiplied), or null:
 * the image data deflated without zlib's wrapper, pixels as BGRA. 8-bit, not
 * interlaced, RGB or RGBA. Red and blue are swapped in the filtered rows as
 * they are (PNG filters work channel by channel). */
function plain(data) {
  let at = 8, width = 0, height = 0, channels = 0, ihdr = null;
  const deflated = [];
  while (at + 8 <= data.length) {
    const n = data.readUInt32BE(at);
    const k = data.subarray(at + 4, at + 8).toString('latin1'), body = data.subarray(at + 8, at + 8 + n);
    if (body.length !== n) return null;
    if (k === 'IHDR' && n === 13) {
      width = body.readUInt32BE(0); height = body.readUInt32BE(4);
      if (body[8] !== 8 || body[12] !== 0 || (body[9] !== 2 && body[9] !== 6)) return null;
      channels = body[9] === 6 ? 4 : 3; ihdr = body;
    } else if (k === 'IDAT') deflated.push(body);
    else if (k === 'IEND') break;
    at += 12 + n;
  }
  if (!ihdr || !(width > 0 && width <= 2048 && height > 0 && height <= 2048)) return null;
  const stride = width * channels;
  let rows;
  try { rows = zlib.inflateRawSync(Buffer.concat(deflated), { finishFlush: zlib.constants.Z_SYNC_FLUSH }); } catch (e) { return null; }
  if (rows.length < (stride + 1) * height) return null;
  rows = Buffer.from(rows.subarray(0, (stride + 1) * height));
  for (let y = 0; y < height; y++) {
    const start = y * (stride + 1) + 1;
    for (let p = start; p < start + stride; p += channels) { const t = rows[p]; rows[p] = rows[p + 2]; rows[p + 2] = t; }
  }
  return Buffer.concat([png.SIGNATURE, png.chunk('IHDR', ihdr), png.chunk('IDAT', zlib.deflateSync(rows)), png.chunk('IEND', Buffer.alloc(0))]);
}

/** ['smaller', bytes], ['fits', null] or ['unreadable', null]: without a
 * picture library pictures stay as they are, a CgBI PNG made plain. */
function shrink(data, size = ICON) { // eslint-disable-line no-unused-vars
  if (!crushed(data)) return ['fits', null];
  const made = plain(data);
  return made ? ['smaller', made] : ['unreadable', null];
}

function cached(url, size) {
  try { const d = fs.readFileSync(pathOf(url, size)); return d.length ? d : null; } catch (e) { return null; }
}

const ipaIconUrl = p => 'ipa:' + path.basename(p);
const customDir = () => state.path('app-icons');

/** The picture called `name` in app-icons/ (names siboot X made only). */
function customIcon(name) {
  if (!(name.length === 28 && name.endsWith('.png') && /^[0-9a-f]{24}$/.test(name.slice(0, 24)))) return null;
  try { return fs.readFileSync(path.join(customDir(), name)); } catch (e) { return null; }
}
const customIconUrl = name => 'custom:' + name;

/** The user's picture (a PNG) as square RGB PNGs of each of `sizes` px: its middle square, made smaller. */
function iconFiles(picture, sizes) {
  const [side, rgb] = png.square(...png.decode(picture));
  return sizes.map(px => png.encode(px, px, png.resized(side, rgb, px)));
}

/** Keeps a picture the page sent as an app's icon (a PNG of at most 2048 px); its name in app-icons/. */
function saveCustomIcon(data) {
  try { png.decode(data); } catch (e) { throw new PictureError('That picture cannot be read: choose a PNG or JPEG.'); }
  const name = nodeCrypto.randomBytes(12).toString('hex') + '.png';
  fs.mkdirSync(customDir(), { recursive: true });
  fs.writeFileSync(path.join(customDir(), name), data);
  return name;
}

/** Retry-After in seconds (only a number of seconds), between a minute and an hour. */
function seconds(retryAfter) {
  const n = parseInt(retryAfter, 10);
  return /^\s*-?\d+\s*$/.test(String(retryAfter)) && !isNaN(n) ? Math.min(Math.max(n, 60), 3600) : AGAIN_BUSY;
}

/** The picture's bytes as they are: from the web, an IPA siboot X keeps ("ipa:"), or the user's ("custom:"). */
async function original(client, url) {
  const http = require('./http');
  const store = require('./sources');
  const bundle = require('./sign/bundle');
  if (url.startsWith('ipa:')) {
    const name = url.slice(4);
    if (name.includes('/') || !name.endsWith('.ipa')) throw new PictureError('not an IPA siboot X keeps');
    try { return bundle.icon(path.join(state.path('ipas'), name)); } catch (e) {
      if (e instanceof bundle.BundleError) throw new PictureError(e.message);
      throw e;
    }
  }
  if (url.startsWith('custom:')) {
    const data = customIcon(url.slice(7));
    if (data === null) throw new PictureError('no such icon');
    return data;
  }
  if (!url.startsWith('https://') && !url.startsWith('http://')) throw new PictureError('not a web address');
  let host = '';
  try { host = new URL(url).hostname; } catch (e) { throw new PictureError('not a web address'); }
  if ((busyHosts.get(host) || 0) > now()) throw new PictureError(`${host} ${BUSY}`, (busyHosts.get(host) - now()) / 1000);
  let r;
  try { r = await store.get(client, url, 'image/*'); } catch (e) {
    if (e instanceof http.HttpError) throw new PictureError(e.message, AGAIN_LOST);
    throw e;
  }
  if (!r.ok) {
    await r.read().catch(() => {});
    if (r.status === 429) {
      const again = seconds(r.headers.get('Retry-After'));
      busyHosts.set(host, now() + again * 1000);
      throw new PictureError('HTTP 429', again);
    }
    throw new PictureError('HTTP ' + r.status, r.status >= 500 ? AGAIN_LOST : AGAIN_MISSING);
  }
  // Read no more than a picture may be.
  const parts = [];
  let total = 0;
  try {
    for (;;) {
      const piece = await r.chunk();
      if (!piece.length) break;
      total += piece.length;
      if (total > MAX_BYTES) { r.close(); throw new PictureError('not an image'); }
      parts.push(piece);
    }
  } catch (e) {
    if (e instanceof PictureError) throw e;
    throw new PictureError(e.message, AGAIN_LOST);
  }
  return Buffer.concat(parts, total);
}

/** The image at `url` for `size` (one of SIZES), from the cache or made (and
 * cached) now; who asks for it meanwhile waits for the same. Rejects with a
 * PictureError, the same one again while it is not to be asked for again. */
async function get(client, url, size) {
  if (!SIZES.includes(size)) throw new PictureError('no such size');
  const hit = cached(url, size);
  if (hit) return hit;
  const p = pathOf(url, size);
  if (making.has(p)) return making.get(p);
  const job = (async () => {
    const again = cached(url, size);
    if (again) return again;
    const f = failed.get(p);
    if (f && f[0] > now()) throw new PictureError(f[1]);
    try { return await make(client, url, size, p); } catch (e) {
      if (e instanceof PictureError && (url.startsWith('https://') || url.startsWith('http://'))) failed.set(p, [now() + e.again * 1000, e.message]);
      throw e;
    }
  })();
  making.set(p, job);
  try { return await job; } finally { making.delete(p); }
}

async function make(client, url, size, p) {
  let data = await original(client, url);
  if (data.length > MAX_BYTES || kind(data) === 'application/octet-stream') throw new PictureError('not an image');
  const [result, small] = shrink(data);
  if (result === 'smaller') data = small;
  else if (result === 'unreadable' && size !== ICON) throw new PictureError('the screenshot is too big or not readable');
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p + '.tmp', data);
  fs.renameSync(p + '.tmp', p);
  return data;
}

/** Makes the images not cached yet at `size`, two at a time. */
async function prefetch(urls, size) {
  const store = require('./sources');
  const missing = urls.filter(u => u && !cached(u, size));
  if (!missing.length) return;
  const client = store.client();
  const started = now();
  const busy = [];
  let next = 0;
  const worker = async () => {
    while (next < missing.length) {
      const url = missing[next++];
      try { await get(client, url, size); } catch (e) {
        if (e.message.endsWith(BUSY)) busy.push(url);
        else log(`icons: ${url}: ${e.message}`);
      }
    }
  };
  try { await Promise.all([worker(), worker()]); } finally { client.close(); }
  log(`icons: ${missing.length} at ${size} px made in ${((now() - started) / 1000).toFixed(1)} s` +
    (busy.length ? `; ${busy.length} left for later: their host is busy` : ''));
}

/** Keeps the pictures of `keep` and drops the rest; then the oldest while the cache is bigger than CAP. */
function prune(keep) {
  const wanted = new Set();
  for (const u of keep) for (const s of SIZES) wanted.add(path.basename(pathOf(u, s)));
  const d = state.path('icons');
  let names;
  try { names = fs.readdirSync(d); } catch (e) { return; }
  let freed = 0;
  const kept = [];
  for (const name of names) {
    const p = path.join(d, name);
    let st;
    try { st = fs.statSync(p); } catch (e) { continue; }
    if (wanted.has(name)) kept.push([st.mtimeMs, st.size, p]);
    else { try { fs.unlinkSync(p); freed += st.size; } catch (e) { /* gone */ } }
  }
  let total = kept.reduce((n, k) => n + k[1], 0);
  kept.sort((a, b) => a[0] - b[0] || a[1] - b[1] || (a[2] < b[2] ? -1 : 1));
  for (const [, size, p] of kept) {
    if (total <= CAP) break;
    try { fs.unlinkSync(p); total -= size; freed += size; } catch (e) { /* gone */ }
  }
  if (freed) log(`icons: ${Math.floor(freed / 1000)} KB of pictures no longer shown removed`);
}

module.exports = { ICON, SIZES, MAX_BYTES, CAP, BUSY, PictureError, kind, crushed, plain, shrink, cached, ipaIconUrl, customDir,
  customIcon, customIconUrl, iconFiles, saveCustomIcon, seconds, original, get, prefetch, prune, pathOf };
