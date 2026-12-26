'use strict';
// An IPA: find the bundles, rewrite identifiers, embed profiles, sign
// deepest-first, seal CodeResources, check the result, write the IPA. The
// archive stays in its file: only what signing changes is in memory, and the
// binaries not even that: each one is read from the archive as it is signed,
// into the signed IPA. Port of ashell/sibootx/sign/bundle.py (byte-identical
// signed entries, tested against it).

const nodeCrypto = require('crypto');
const plist = require('../plist');
const codesign = require('./codesign');
const { line: log } = require('../log');
const { ZipReader, ZipWriter, ZipError } = require('./zip');

class BundleError extends Error {}

const sha1 = b => nodeCrypto.createHash('sha1').update(b).digest();
const sha256 = b => nodeCrypto.createHash('sha256').update(b).digest();

/** Python's sort of str: by code point. */
function byCodePoint(a, b) {
  if (a === b) return 0;
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d) return d;
  }
  return x.length - y.length;
}
const sorted = list => [...list].sort(byCodePoint);

/** `data`: the bytes signing needs (empty for a file only hashed, the first
 * bytes of a thin Mach-O); `raw`: its Info in the original while unchanged;
 * `streamed`: a thin Mach-O's size, signed straight from the archive;
 * `written`: in the signed IPA already, with `signature`. */
class Entry {
  constructor(data, mode, symlink = false, raw = null, digests = null, streamed = null) {
    this.data = data; this.mode = mode; this.symlink = symlink; this.raw = raw;
    this._digests = digests; this.streamed = streamed; this.written = false; this.signature = Buffer.alloc(0);
  }
  digests() {
    if (!this._digests) this._digests = [sha1(this.data), sha256(this.data)];
    return this._digests;
  }
}

const APP = 'app', EXTENSION = 'extension', FRAMEWORK = 'framework';

function bundleKind(name) {
  if (name.endsWith('.app')) return APP;
  if (name.endsWith('.appex')) return EXTENSION;
  if (name.endsWith('.framework')) return FRAMEWORK;
  return null;
}

class Bundle {
  constructor(dir, kind, id, name, version, executable, info) { Object.assign(this, { dir, kind, id, name, version, executable, info }); }
  depth() { return this.dir.split('/').length - 1; }
}

/** What the portal produced for one app or extension bundle. */
class Signing { constructor(newId, profile, entitlements) { Object.assign(this, { newId, profile, entitlements }); } }

/** `bundles`: Signing by bundle dir; `infoEdits`: extra Info.plist keys by dir; `addFiles`: [[path, bytes]]; `loads`:
 *  a library its executable is made to load, by dir. */
class Plan {
  constructor(identity, bundles = {}, infoEdits = {}, addFiles = [], loads = {}) {
    Object.assign(this, { identity, bundles, infoEdits, addFiles, loads });
  }
}

/** The IPA's zip directory; a file that is no zip is refused at once. */
function archive(path) {
  try { return new ZipReader(path); } catch (e) { throw new BundleError('This file is not an IPA.'); }
}

const modeOf = info => { const m = info.externalAttr >>> 16; return m || 0o644; };

function plistDict(data) {
  try { const v = plist.loads(data); return plist.isDict(v) ? v : null; } catch (e) { return null; }
}

function names(path) { const z = archive(path); try { return z.namelist(); } finally { z.close(); } }

const APPLE_DOUBLE = Buffer.from([0x00, 0x05, 0x16, 0x07]);

/** The Apple Watch app a path in an IPA is in, else null. */
function watchApp(name) {
  const parts = name.split('/');
  if (parts.length > 3 && parts[0] === 'Payload' && parts[1].endsWith('.app') && parts[2] === 'Watch') return parts[3];
  return null;
}

/** An entry's first bytes. */
async function headOf(z, info, n = 4) {
  if (info.compressSize <= (1 << 20)) return z.read(info).subarray(0, n);
  const s = z.open(info);
  try { return await s.read(n); } finally { s.close(); }
}

/** Whether an archive entry is something macOS put beside the app's own files. */
async function macosLeftover(z, info) {
  const name = info.filename;
  if (name.startsWith('__MACOSX/')) return true;
  return name.slice(name.lastIndexOf('/') + 1).startsWith('._') && (await headOf(z, info)).equals(APPLE_DOUBLE);
}

/** How many bundles besides the app need an App ID of their own, and how many Remove extensions takes out. */
function extensionCounts(fileNames) {
  const set = new Set();
  for (const n of fileNames) {
    if (!n.endsWith('/Info.plist') || !n.startsWith('Payload/') || watchApp(n)) continue;
    const d = n.slice(0, -'/Info.plist'.length);
    if ([APP, EXTENSION].includes(bundleKind(d.slice(d.lastIndexOf('/') + 1)))) set.add(d);
  }
  const dirs = sorted(set);
  const main = dirs.find(d => d.split('/').length === 2);
  if (main === undefined) return [0, 0];
  const removable = dirs.filter(d => d.startsWith(main + '/PlugIns/') || d.startsWith(main + '/Extensions/')).length;
  return [dirs.length - 1, removable];
}

const mainInfoName = fileNames => fileNames.find(n => n.startsWith('Payload/') && n.endsWith('.app/Info.plist') && n.split('/').length === 3);
const text = (d, k) => (d && typeof d[k] === 'string' ? d[k] : '');

class Peek { constructor(name, id, version, extensions, removable) { Object.assign(this, { name, id, version, extensions, removable }); } }

/** The app an IPA file holds, read without unpacking it. */
function peek(path) {
  const z = archive(path);
  let info;
  let ext, removable;
  try {
    const fileNames = z.namelist();
    [ext, removable] = extensionCounts(fileNames);
    const name = mainInfoName(fileNames);
    if (name === undefined) throw new BundleError('This IPA has no app in Payload/.');
    try { info = plistDict(z.read(name)); } catch (e) { info = null; }
  } finally { z.close(); }
  if (!info) throw new BundleError("The app's Info.plist cannot be read.");
  if (!text(info, 'CFBundleIdentifier')) throw new BundleError('The app has no bundle identifier.');
  const shown = text(info, 'CFBundleDisplayName') || text(info, 'CFBundleName') || text(info, 'CFBundleExecutable');
  return new Peek(shown, text(info, 'CFBundleIdentifier'), text(info, 'CFBundleShortVersionString'), ext, removable);
}

/** The kinds of JIT request in the code of the app an IPA holds (its executable's __TEXT; a fat one's first slice). */
async function jitRequestsOf(path) {
  const found = new Set();
  const z = archive(path);
  try {
    const infoName = mainInfoName(z.namelist());
    if (infoName === undefined) throw new BundleError('This IPA has no app in Payload/.');
    const info = plistDict(z.read(infoName)) || {};
    let member;
    try { member = z.getinfo(infoName.slice(0, -'Info.plist'.length) + info.CFBundleExecutable); } catch (e) {
      throw new BundleError("The app's executable is missing.");
    }
    const f = z.open(member);
    try {
      let first = await codesign.readExact(f, 4), length = member.fileSize;
      if (first.toString('hex') === 'cafebabe' || first.toString('hex') === 'cafebabf') {
        const fat = Buffer.concat([first, await codesign.readExact(f, 24)]);
        if (fat.length < 28) throw new BundleError("The app's executable is cut short.");
        const at = fat.readUInt32BE(16);
        length = fat.readUInt32BE(20);
        await codesign.readExact(f, at - 28);
        first = await codesign.readExact(f, 4);
      }
      const head = await codesign.readHead(f, length, first);
      let t;
      try { t = new codesign.Thin(head, length).text; } catch (e) {
        if (e instanceof codesign.SignError) throw new BundleError(e.message);
        throw e;
      }
      const start = t.fileoff, limit = t.fileoff + t.filesize;
      const scan = (piece, at) => {
        const lo = Math.max(start - at, 0), hi = Math.min(limit - at, piece.length);
        if (lo < hi) codesign.jitRequests(piece.subarray(lo, hi), found);
      };
      scan(head, 0);
      let at = head.length;
      while (at < limit && found.size < codesign.JIT_REQUESTS.length) {
        const piece = await codesign.readExact(f, Math.min(1 << 20, limit - at));
        if (!piece.length) break;
        scan(piece, at);
        at += piece.length;
      }
    } finally { f.close(); }
  } finally { z.close(); }
  return found;
}

/** The app's icon from an IPA file, as it is stored. */
function icon(path) {
  const z = archive(path);
  try {
    const infos = z.infolist();
    const infoName = mainInfoName(infos.map(i => i.filename));
    if (infoName === undefined) throw new BundleError('This IPA has no app in Payload/.');
    const d = infoName.slice(0, -'Info.plist'.length);
    const info = plistDict(z.read(infoName)) || {};
    const wanted = [];
    const strip = v => (v.endsWith('.png') ? v.slice(0, -4) : v);
    const add = v => {
      if (typeof v === 'string') wanted.push(strip(v));
      else if (Array.isArray(v)) for (const s of v) if (typeof s === 'string') wanted.push(strip(s));
    };
    for (const key of ['CFBundleIcons', 'CFBundleIcons~ipad']) {
      const icons = plist.isDict(info[key]) ? info[key] : {};
      const primary = plist.isDict(icons.CFBundlePrimaryIcon) ? icons.CFBundlePrimaryIcon : {};
      add(primary.CFBundleIconFiles);
      add(primary.CFBundleIconName);
    }
    add(info.CFBundleIconFiles);
    add(info.CFBundleIconFile);
    const want = wanted.filter(Boolean);
    const leaf = i => i.filename.slice(i.filename.lastIndexOf('/') + 1);
    const pngs = infos.filter(i => i.filename.startsWith(d) && !i.filename.slice(d.length).includes('/') &&
      i.filename.toLowerCase().endsWith('.png') && i.fileSize <= 2 << 20);
    const named = pngs.filter(i => want.some(w => leaf(i).startsWith(w)));
    const guessed = pngs.filter(i => leaf(i).startsWith('AppIcon') || leaf(i).startsWith('Icon'));
    const pool = named.length ? named : guessed;
    // Python's max keeps the first of equals.
    let pick = null;
    for (const i of pool) if (!pick || i.fileSize > pick.fileSize) pick = i;
    if (!pick) throw new BundleError('no icon file in the app');
    return z.read(pick);
  } finally { z.close(); }
}

/** The plist inside a .mobileprovision (CMS-wrapped). */
function profilePlist(profile) {
  const start = profile.indexOf('<?xml'), end = profile.lastIndexOf('</plist>');
  if (start < 0 || end < 0) throw new BundleError('profile has no plist');
  const d = plistDict(profile.subarray(start, end + 8));
  if (!d) throw new BundleError('profile plist is not a dictionary');
  return d;
}

/** What is written into the signed IPA, hashed on its way when a parent bundle seals it. */
class Sealing {
  constructor(out, sealed) {
    this.out = out;
    this.hashes = sealed ? [nodeCrypto.createHash('sha1'), nodeCrypto.createHash('sha256')] : null;
  }
  async write(data) {
    if (this.hashes) { this.hashes[0].update(data); this.hashes[1].update(data); }
    await this.out.write(data);
  }
}

/** A signed IPA being written: its binaries as they are signed, then the rest (`Ipa.write`). */
class Packing {
  constructor(outPath, sourcePath) {
    this.reader = new ZipReader(sourcePath);
    this.zip = new ZipWriter(outPath);
    this.requests = new Set();
  }
  close() { this.zip.abort(); this.reader.close(); }
}

const ICON_FILES = [['SibootXIcon60x60@2x.png', 120], ['SibootXIcon60x60@3x.png', 180],
  ['SibootXIcon76x76@2x~ipad.png', 152], ['SibootXIcon83.5x83.5@2x~ipad.png', 167]];

const R = v => new plist.Real(v);
const RULES = { '^.*': true, '^.*\\.lproj/': { optional: true, weight: R(1000) },
  '^.*\\.lproj/locversion.plist$': { omit: true, weight: R(1100) }, '^Base\\.lproj/': { weight: R(1010) }, '^version.plist$': true };
const RULES2 = { '.*\\.dSYM($|/)': { weight: R(11) }, '^(.*/)?\\.DS_Store$': { omit: true, weight: R(2000) }, '^.*': true,
  '^.*\\.lproj/': { optional: true, weight: R(1000) }, '^.*\\.lproj/locversion.plist$': { omit: true, weight: R(1100) },
  '^Base\\.lproj/': { weight: R(1010) }, '^Info\\.plist$': { omit: true, weight: R(20) }, '^PkgInfo$': { omit: true, weight: R(20) },
  '^embedded\\.provisionprofile$': { weight: R(20) }, '^version\\.plist$': { weight: R(20) } };

/** Whether the symbolic link at `path` could point outside the app: only a relative target with any `..` at its start,
 *  no more of them than the link is deep in the app, is kept (SideInstaller 2.7.0). The ones frameworks carry
 *  (`Versions/Current`, `X -> Versions/Current/X`) are. */
function leadsOut(path, target) {
  const text = target.toString('utf8');
  if (!text || text.startsWith('/') || text.includes('\0') || !Buffer.from(text, 'utf8').equals(target)) return true;
  const parts = text.split('/').filter(p => p !== '.');
  let up = 0;
  while (up < parts.length && parts[up] === '..') up++;
  // Payload/App.app/X is in the app's own folder: no way up from there.
  return parts.slice(up).includes('..') || up > Math.max(path.split('/').length - 3, 0);
}

class Ipa {
  /** Reads the IPA at `path` (see bundle.py's Ipa): only what signing changes
   * or reads is kept in memory; the file must stay as it is until written. */
  static async open(path, progress = () => {}) {
    const ipa = new Ipa();
    ipa.path = path; ipa.files = new Map(); ipa.order = []; ipa.leftovers = 0; ipa.watchApps = []; ipa.linksOut = [];
    const z = archive(path);
    try {
      const infos = [];
      for (const info of z.infolist()) {
        if (info.isDir()) continue;
        const name = info.filename;
        if (name.startsWith('/') || name.split('/').includes('..')) throw new BundleError('unsafe path in IPA: ' + name);
        if (await macosLeftover(z, info)) { ipa.leftovers += 1; continue; }
        const watch = watchApp(name);
        if (watch) { if (!ipa.watchApps.includes(watch)) ipa.watchApps.push(watch); continue; }
        infos.push(info);
        ipa.order.push(name);
      }
      const total = infos.reduce((n, i) => n + i.compressSize, 0) || 1;
      let done = 0, lastYield = Date.now();
      for (const info of infos) {
        const entry = await Ipa.readEntry(z, info);
        if (entry.symlink && leadsOut(info.filename, entry.data)) ipa.linksOut.push(info.filename);
        else ipa.files.set(info.filename, entry);
        done += info.compressSize;
        progress(done, total);
        // Thousands of small files: the page's requests get in now and then.
        if (Date.now() - lastYield > 50) { await new Promise(r => setImmediate(r)); lastYield = Date.now(); }
      }
      if (ipa.linksOut.length) {
        ipa.order = ipa.order.filter(p => !ipa.linksOut.includes(p));
        log(`install: ${ipa.linksOut.length} link(s) that could lead out of the app left out: ${ipa.linksOut.slice(0, 5).join(', ')}`);
      }
    } catch (e) {
      if (e instanceof ZipError || (e && e.code && /^E[A-Z]+$/.test(e.code)) || /zlib|incorrect|invalid|unexpected end/i.test(e.message)) {
        throw new BundleError('the IPA cannot be read: ' + e.message);
      }
      throw e;
    } finally {
      z.close();
    }
    return ipa;
  }

  /** One entry: kept whole when signing needs its bytes, else only hashed. */
  static async readEntry(z, info) {
    const mode = modeOf(info);
    const symlink = (mode & 0o170000) === 0o120000;
    const keepWhole = n => symlink || n.endsWith('.plist') || n.endsWith('.mobileprovision') || n.endsWith(INFO_STRINGS);
    if (info.compressSize <= (4 << 20) && info.fileSize <= (16 << 20)) {
      // Small: read whole at once (synchronous, CRC checked).
      const data = z.read(info);
      const head = data.subarray(0, 16);
      if (!symlink && codesign.isMacho(head) && codesign.isThin(head)) {
        const first = await codesign.readHead(new codesign.BytesReader(data), info.fileSize);
        return new Entry(Buffer.from(first), mode, false, info, null, info.fileSize);
      }
      if (keepWhole(info.filename) || codesign.isMacho(head)) return new Entry(data, mode, symlink, info);
      return new Entry(Buffer.alloc(0), mode, false, info, [sha1(data), sha256(data)]);
    }
    const f = z.open(info);
    try {
      const head = await codesign.readExact(f, 16);
      if (!symlink && codesign.isMacho(head) && codesign.isThin(head)) {
        const first = await codesign.readHead(f, info.fileSize, head);
        return new Entry(first, mode, false, info, null, info.fileSize);
      }
      if (keepWhole(info.filename) || codesign.isMacho(head)) {
        return new Entry(Buffer.concat([head, await codesign.readExact(f, info.fileSize)]), mode, symlink, info);
      }
      const h1 = nodeCrypto.createHash('sha1').update(head), h2 = nodeCrypto.createHash('sha256').update(head);
      for (;;) {
        const piece = await f.read(1 << 20);
        if (!piece.length) break;
        h1.update(piece); h2.update(piece);
      }
      return new Entry(Buffer.alloc(0), mode, false, info, [h1.digest(), h2.digest()]);
    } finally { f.close(); }
  }

  bundles() {
    const dirs = [];
    const seen = new Set();
    for (const p of this.files.keys()) {
      const parts = p.split('/');
      for (let i = 1; i < parts.length; i++) {
        if (bundleKind(parts[i - 1])) {
          const prefix = parts.slice(0, i).join('/');
          if (!seen.has(prefix)) { seen.add(prefix); dirs.push(prefix); }
        }
      }
    }
    const out = [];
    for (const d of sorted(dirs)) {
      const entry = this.files.get(d + '/Info.plist');
      const info = entry ? plistDict(entry.data) : null;
      if (!info) continue;
      const executable = text(info, 'CFBundleExecutable');
      if (!executable || !this.files.has(d + '/' + executable)) continue;
      out.push(new Bundle(d, bundleKind(d.slice(d.lastIndexOf('/') + 1)), text(info, 'CFBundleIdentifier'),
        text(info, 'CFBundleDisplayName') || text(info, 'CFBundleName') || executable, text(info, 'CFBundleShortVersionString'),
        executable, info));
    }
    if (!out.some(b => b.kind === APP && b.dir.startsWith('Payload/') && b.depth() === 1)) throw new BundleError('no app found in Payload/');
    return out;
  }

  mainApp() { return this.bundles().find(b => b.kind === APP && b.depth() === 1); }

  /** Removes app extensions (PlugIns/ and Extensions/) of the main app. */
  dropExtensions() {
    const app = this.mainApp();
    const prefixes = [app.dir + '/PlugIns/', app.dir + '/Extensions/'];
    const gone = p => prefixes.some(x => p.startsWith(x));
    const before = this.files.size;
    this.files = new Map([...this.files].filter(([p]) => !gone(p)));
    this.order = this.order.filter(p => !gone(p));
    return before - this.files.size;
  }

  put(p, data, mode = 0o644, hashed = false) {
    if (!this.files.has(p)) this.order.push(p);
    const e = new Entry(data, mode);
    if (hashed) e.digests();
    this.files.set(p, e);
  }

  writeInfo(d, info) {
    const p = d + '/Info.plist';
    const old = this.files.get(p);
    const binary = Boolean(old && old.data.subarray(0, 8).toString('latin1') === 'bplist00');
    this.put(p, plist.dumps(info, { binary }), old ? old.mode : 0o644);
  }

  codeResources(d, executable) {
    const prefix = d + '/';
    const files = {}, files2 = {};
    for (const p of sorted([...this.files.keys()].filter(x => x.startsWith(prefix)))) {
      const entry = this.files.get(p);
      const rel = p.slice(prefix.length);
      if (rel.startsWith('_CodeSignature/') || rel === executable) continue;
      const name = rel.slice(rel.lastIndexOf('/') + 1);
      const omitBoth = name === '.DS_Store' || rel.endsWith('.lproj/locversion.plist');
      const omitV2 = rel === 'Info.plist' || rel === 'PkgInfo';
      if (entry.symlink) {
        if (!omitV2 && !omitBoth) files2[rel] = { symlink: entry.data.toString('utf8') };
        continue;
      }
      if (entry.streamed !== null && !entry.written) throw new BundleError(p + ' is sealed before it is signed');
      const [h1, h2] = entry.digests();
      if (!omitBoth) {
        files[rel] = h1;
        if (!omitV2) files2[rel] = { hash2: h2 };
      }
    }
    return codesign.plistXml({ files, files2, rules: RULES, rules2: RULES2 });
  }

  /** Whether the thin Mach-O at `p` has room to load `library`, and whether `needle` is in it. */
  async canLoad(p, library, needle) {
    const entry = this.files.get(p);
    const z = entry.raw !== null ? archive(this.path) : null;
    const f = z ? z.open(entry.raw) : new codesign.BytesReader(entry.data);
    try {
      const head = await codesign.readHead(f, entry.streamed || entry.data.length, Buffer.alloc(0), 1024);
      let room = true;
      try { codesign.weakLoad(head, library); } catch (e) {
        if (!(e instanceof codesign.SignError)) throw e;
        room = false;
      }
      let tail = head, found = head.includes(needle);
      while (!found) {
        const piece = await f.read(1 << 20);
        if (!piece.length) break;
        tail = Buffer.concat([tail.subarray(Math.max(0, tail.length - needle.length)), piece]);
        found = tail.includes(needle);
      }
      return [room, found];
    } finally {
      if (f.close) f.close();
      if (z) z.close();
    }
  }

  /** Signs the Mach-O at `p`: a thin one straight from the archive into the
   * signed IPA, a fat one in memory. `sealed`: a parent bundle seals it. */
  async signEntry(packing, p, target, identity, sealed, now) {
    const entry = this.files.get(p);
    if (entry.written) throw new BundleError('signed twice');
    if (entry.raw === null || entry.streamed === null) {
      const data = entry.raw !== null && entry.data.length < entry.raw.fileSize ? packing.reader.read(entry.raw) : entry.data;
      const signedBytes = await codesign.signMacho(data, target, identity, now);
      this.put(p, signedBytes, entry.mode, sealed);
      return;
    }
    const f = packing.reader.open(entry.raw);
    try {
      const out = packing.zip.start(p, entry.mode);
      const to = new Sealing(out, sealed);
      const signature = await codesign.signThin(f, entry.streamed, target, identity, to, Buffer.alloc(0), now);
      await out.close();
      // What is left (an old signature) is read too: the archive's checksum is checked at its end.
      await f.drain();
      Object.assign(entry, { raw: null, written: true, signature, data: Buffer.alloc(0) });
      if (to.hashes) entry._digests = [to.hashes[0].digest(), to.hashes[1].digest()];
    } finally { f.close(); }
  }

  /** Ends the signed IPA `sign` started: every entry not in it yet, in the archive's order; its size. */
  async write(packing) {
    try {
      for (const p of this.order) {
        const entry = this.files.get(p);
        if (!entry || entry.written) continue;
        if (entry.raw !== null) await packing.zip.copyRaw(packing.reader, entry.raw);
        else if (entry.symlink) packing.zip.symlink(p, entry.data.toString('utf8'));
        else await packing.zip.add(p, entry.data, entry.mode);
      }
      return packing.zip.finish();
    } catch (e) {
      packing.zip.abort();
      throw e;
    } finally {
      packing.reader.close();
    }
  }
}

const COPY_LEAVES_OUT = ['PlugIns/', 'Frameworks/SideStoreSupport.framework/', 'Frameworks/SideStore.framework/',
  'Frameworks/SideStoreApp.framework/', 'Intents.intentdefinition', 'ViewApp.intentdefinition', 'Metadata.appintents/', 'Metadata.appintents'];

/** The Mach-O with a new LC_UUID in each architecture. */
function newUuid(macho) {
  const data = Buffer.from(macho);
  const thin = at => {
    if (at + 32 > data.length || data.readUInt32LE(at) !== 0xFEEDFACF) return;
    const ncmds = data.readUInt32LE(at + 16);
    let off = at + 32;
    for (let k = 0; k < ncmds && off + 8 <= data.length; k++) {
      const cmd = data.readUInt32LE(off), size = data.readUInt32LE(off + 4);
      if (cmd === 0x1B && size >= 24) nodeCrypto.randomBytes(16).copy(data, off + 8);
      if (size < 8) return;
      off += size;
    }
  };
  if (data.length >= 8 && data.readUInt32BE(0) === 0xCAFEBABE) {
    const n = data.readUInt32BE(4);
    for (let i = 0; i < n; i++) thin(data.readUInt32BE(8 + i * 20 + 8));
  } else thin(0);
  return data;
}

/** LiveContainer2 or LiveContainer3 made from LiveContainer as LiveContainer makes them. */
function livecontainerCopy(ipa, name, team) {
  const app = ipa.mainApp();
  const info = { ...app.info };
  info.CFBundleDisplayName = info.CFBundleName = name;
  info.CFBundleIdentifier = 'com.kdt.' + name;
  const types = info.CFBundleURLTypes;
  const first = Array.isArray(types) && types.length && plist.isDict(types[0]) ? { ...types[0] } : {};
  first.CFBundleURLSchemes = [name.toLowerCase()];
  info.CFBundleURLTypes = [first];
  for (const key of ['UTExportedTypeDeclarations', 'INIntentsSupported', 'NSUserActivityTypes']) delete info[key];
  info.CFBundleIconName = 'AppIconGrey';
  for (const [key, files] of [['CFBundleIcons', ['AppIconGrey60x60']], ['CFBundleIcons~ipad', ['AppIconGrey60x60', 'AppIconGrey76x76']]]) {
    const icons = plist.isDict(info[key]) ? { ...info[key] } : {};
    icons.CFBundlePrimaryIcon = { CFBundleIconFiles: files, CFBundleIconName: 'AppIconGrey' };
    info[key] = icons;
  }
  info.PrimaryLiveContainerTeamId = team;
  const gone = COPY_LEAVES_OUT.map(p => app.dir + '/' + p);
  const isGone = p => gone.some(g => p.startsWith(g));
  ipa.files = new Map([...ipa.files].filter(([p]) => !isGone(p)));
  ipa.order = ipa.order.filter(p => !isGone(p));
  const oldPath = app.dir + '/' + app.executable, newPath = app.dir + '/' + name;
  const entry = ipa.files.get(oldPath);
  ipa.files.delete(oldPath);
  let data = entry.data;
  if (entry.raw !== null) { const z = archive(ipa.path); try { data = z.read(entry.raw); } finally { z.close(); } }
  ipa.order = ipa.order.map(p => (p === oldPath ? newPath : p));
  ipa.files.set(newPath, new Entry(newUuid(data), entry.mode));
  info.CFBundleExecutable = name;
  ipa.writeInfo(app.dir, info);
}

// A bundle's localized Info.plist values (its display name among them), kept
// whole as Info.plist is: the install options can rename the app there.
const INFO_STRINGS = '.lproj/InfoPlist.strings';

// What the install options may set: a display name of up to this many
// characters, and a MinimumOSVersion such as 15.0 or 16.4.1.
const NAME_LIMIT = 64;
const MIN_IOS = /^[0-9]{1,2}(\.[0-9]{1,2}){0,2}$/;
// CFBundleDisplayName = "…"; in a text .strings file (the key quoted or not, the value quoted or a bare word), in
// ASCII terms the Python and Rust builds share.
const DISPLAY_NAME = /("CFBundleDisplayName"|(?<![A-Za-z0-9_])CFBundleDisplayName(?![A-Za-z0-9_]))[ \t\r\n\f\v]*=[ \t\r\n\f\v]*("(?:[^"\\]|\\[\s\S])*"|[^; \t\r\n\f\v]+)[ \t\r\n\f\v]*;/g;

/** The display name typed, trimmed: '' keeps the app's own. Throws for one
 *  iOS can't show (too long, or with control characters). */
const trimmed = s => s.replace(/^[ \t\n\r\v\f]+|[ \t\n\r\v\f]+$/g, '');   // ASCII whitespace, as the other builds trim

function validName(name) {
  const n = typeof name === 'string' ? trimmed(name) : '';
  if (Array.from(n).length > NAME_LIMIT) throw new BundleError(`A name has ${NAME_LIMIT} characters at most.`);
  if (/[\u0000-\u001f\u007f]/.test(n)) throw new BundleError("A name can't have line breaks or tabs.");
  return n;
}

/** The MinimumOSVersion typed, trimmed: '' keeps the app's own. Throws when
 *  it isn't a version such as 15.0 or 16.4.1. */
function validMinIos(version) {
  // A comma (the decimal keypad's in many languages) is taken as a dot.
  const v = typeof version === 'string' ? trimmed(version).replace(/,/g, '.') : '';
  if (v && !MIN_IOS.test(v)) throw new BundleError('A minimum iOS version looks like 15.0 or 16.4.1.');
  return v;
}

/** A version as numbers for comparing (16.4 < 16.10); [] when unreadable (each part 1 to 9 ASCII digits). */
function versionKey(v) {
  const parts = String(v).split('.');
  return parts.every(x => /^[0-9]{1,9}$/.test(x)) ? parts.map(Number) : [];
}

/** Python's comparison of two lists of numbers. */
function compareKeys(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return a.length - b.length;
}

/** [text, encoding, bom] of a text .strings file, or null. */
function decodeStrings(data) {
  const starts = bytes => data.length >= bytes.length && bytes.every((x, i) => data[i] === x);
  if (starts([0xef, 0xbb, 0xbf])) return utf8(data.subarray(3), Buffer.from([0xef, 0xbb, 0xbf]));
  if (starts([0xff, 0xfe])) {
    const body = data.subarray(2);
    return body.length % 2 ? null : utf16(body.toString('utf16le'), 'utf16le', Buffer.from([0xff, 0xfe]));
  }
  if (starts([0xfe, 0xff])) {
    const body = Buffer.from(data.subarray(2));
    return body.length % 2 ? null : utf16(body.swap16().toString('utf16le'), 'utf16be', Buffer.from([0xfe, 0xff]));
  }
  return utf8(data, Buffer.alloc(0));
}

/** UTF-16 text, refused (null) with a lone surrogate, as Python's and Rust's decoders refuse it. */
function utf16(t, encoding, bom) {
  return /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(t) ? null : [t, encoding, bom];
}

function utf8(body, bom) {
  const t = body.toString('utf8');
  return Buffer.from(t, 'utf8').equals(body) ? [t, 'utf8', bom] : null;
}

function encodeStrings(text, encoding) {
  if (encoding === 'utf16be') return Buffer.from(text, 'utf16le').swap16();
  return Buffer.from(text, encoding);
}

/** `data`, an InfoPlist.strings (a binary or XML plist, or the text form in
 *  UTF-8 or UTF-16), with its CFBundleDisplayName set to `name`; null when it
 *  names no display name (nothing to change) or can't be read. */
function renamedStrings(data, name) {
  let at = 0;
  while (at < data.length && [0x20, 0x09, 0x0a, 0x0d, 0x0b, 0x0c].includes(data[at])) at++;   // Python's bytes.lstrip()
  const head = data.subarray(at, at + 16).toString('latin1');
  const binary = data.subarray(0, 8).toString('latin1') === 'bplist00';
  if (binary || head.startsWith('<?xml') || head.startsWith('<!DOCTYPE') || head.startsWith('<plist')) {
    const d = plistDict(data);
    if (!d || !Object.prototype.hasOwnProperty.call(d, 'CFBundleDisplayName')) return null;
    d.CFBundleDisplayName = name;
    return plist.dumps(d, { binary });
  }
  const decoded = decodeStrings(data);
  if (!decoded) return null;
  const [t, encoding, bom] = decoded;
  const quoted = '"' + name.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  let n = 0;
  const out = t.replace(DISPLAY_NAME, () => { n++; return '"CFBundleDisplayName" = ' + quoted + ';'; });
  if (!n) return null;
  return Buffer.concat([bom, encodeStrings(out, encoding)]);
}

/** The install options that change Info.plist, before signing (every later
 *  signing applies them again, being kept with the app): `name`, the app's
 *  display name (its localized ones in InfoPlist.strings too, which iOS would
 *  show first); `anyDevice`, UISupportedDevices left out of the app and its
 *  extensions; `fileSharing`, the app's Documents in Files
 *  (UIFileSharingEnabled, LSSupportsOpeningDocumentsInPlace); `minIos`, the
 *  app's MinimumOSVersion (its extensions' too where theirs is higher).
 *  Returns what was changed, for the log. Port of bundle.py's. */
function applyInfoOptions(ipa, name = '', anyDevice = false, fileSharing = false, minIos = '') {
  const app = ipa.mainApp();
  const done = [];
  for (const b of ipa.bundles()) {
    if (b.kind === FRAMEWORK) continue;
    const info = { ...b.info };
    let changed = false;
    const main = b.dir === app.dir;
    if (main && name && info.CFBundleDisplayName !== name) { info.CFBundleDisplayName = name; changed = true; }
    if (main && fileSharing) {
      for (const key of ['UIFileSharingEnabled', 'LSSupportsOpeningDocumentsInPlace']) {
        if (info[key] !== true) { info[key] = true; changed = true; }
      }
    }
    if (anyDevice && Object.prototype.hasOwnProperty.call(info, 'UISupportedDevices')) {
      delete info.UISupportedDevices;
      changed = true;
      done.push('UISupportedDevices out of ' + b.name);
    }
    if (minIos) {
      const current = info.MinimumOSVersion;
      if ((main && current !== minIos) ||
          (!main && typeof current === 'string' && compareKeys(versionKey(current), versionKey(minIos)) > 0)) {
        info.MinimumOSVersion = minIos;
        changed = true;
        done.push(`${b.name} needs iOS ${minIos}`);
      }
    }
    if (changed) ipa.writeInfo(b.dir, info);
  }
  if (name) {
    const prefix = app.dir + '/';
    const paths = sorted([...ipa.files.keys()].filter(p => p.startsWith(prefix) && p.endsWith(INFO_STRINGS) &&
      p.slice(prefix.length).split('/').length === 2));
    for (const p of paths) {
      const entry = ipa.files.get(p);
      if (entry.symlink) continue;
      const data = renamedStrings(entry.data, name);
      if (data !== null) { ipa.put(p, data, entry.mode); done.push('named in ' + p.slice(prefix.length)); }
    }
    done.unshift('named ' + name);
  }
  if (fileSharing) done.push('Documents in Files');
  return done;
}

/** Replaces the app's icon with `picture` (a square PNG): icon files at each size, named in Info.plist. */
function replaceIcon(ipa, app, picture) {
  const icons = require('../icons');
  const made = icons.iconFiles(picture, ICON_FILES.map(([, px]) => px));
  ICON_FILES.forEach(([name], i) => ipa.put(app.dir + '/' + name, made[i]));
  const entry = ipa.files.get(app.dir + '/Info.plist');
  const info = entry ? plistDict(entry.data) : null;
  if (!info) throw new BundleError("the app's Info.plist cannot be read");
  for (const [key, files] of [['CFBundleIcons', ['SibootXIcon60x60']],
    ['CFBundleIcons~ipad', ['SibootXIcon60x60', 'SibootXIcon76x76', 'SibootXIcon83.5x83.5']]]) {
    const icons2 = plist.isDict(info[key]) ? { ...info[key] } : {};
    icons2.CFBundlePrimaryIcon = { CFBundleIconFiles: files };
    info[key] = icons2;
  }
  for (const key of ['CFBundleIconFiles', 'CFBundleIconFile', 'CFBundleIconName']) delete info[key];
  ipa.writeInfo(app.dir, info);
}

/** Signs every bundle in `ipa` according to `plan`, then self-checks. The
 * signed IPA is started at `outPath`; `Ipa.write` ends it (or Packing.close drops it). */
async function sign(ipa, plan, outPath, progress = () => {}, now = undefined) {
  const packing = new Packing(outPath, ipa.path);
  try { await signAll(ipa, plan, packing, progress, now); } catch (e) { packing.close(); throw e; }
  return packing;
}

async function signAll(ipa, plan, packing, progress, now) {
  for (const [p, data] of plan.addFiles) ipa.put(p, data);
  const bundles = ipa.bundles();
  for (const b of bundles) {
    const info = { ...b.info };
    let changed = false;
    const s = plan.bundles[b.dir];
    if (s && b.id !== s.newId) {
      info.CFBundleIdentifier = s.newId;
      const tasks = info.BGTaskSchedulerPermittedIdentifiers;
      if (Array.isArray(tasks)) {
        // An app names its tasks by a fixed text or by its identifier now: both are permitted, the new ones first,
        // for an app that takes the first of a kind (as iLoader X's).
        const renamed = tasks.filter(t => typeof t === 'string' && b.id && t.includes(b.id)).map(t => t.replace(b.id, () => s.newId));
        info.BGTaskSchedulerPermittedIdentifiers = renamed.filter(t => !tasks.includes(t)).concat(tasks);
      }
      b.id = s.newId;
      changed = true;
    }
    const edits = plan.infoEdits[b.dir];
    if (edits && Object.keys(edits).length) { Object.assign(info, edits); changed = true; }
    if (changed) { ipa.writeInfo(b.dir, info); b.info = info; }
  }
  const missing = bundles.find(b => b.kind !== FRAMEWORK && !(b.dir in plan.bundles));
  if (missing) throw new BundleError('no profile was prepared for ' + missing.name + ' (' + missing.id + ')');
  const dirs = bundles.map(b => b.dir);
  const total = bundles.length;
  let done = 0;
  const depths = [...new Set(bundles.map(b => b.depth()))].sort((a, b) => b - a);
  for (const depth of depths) {
    const level = bundles.filter(b => b.depth() === depth);
    for (const b of level) { const s = plan.bundles[b.dir]; if (s) ipa.put(b.dir + '/embedded.mobileprovision', s.profile); }
    const loose = [];
    for (const b of level) {
      const prefix = b.dir + '/';
      const main = prefix + b.executable;
      const nested = dirs.filter(d => d.startsWith(prefix)).map(d => d + '/');
      for (const p of sorted([...ipa.files.keys()].filter(x => x.startsWith(prefix)))) {
        const e = ipa.files.get(p);
        if (p !== main && !e.symlink && !nested.some(n => p.startsWith(n)) && codesign.isMacho(e.data)) loose.push(p);
      }
    }
    for (const p of loose) {
      const name = p.slice(p.lastIndexOf('/') + 1);
      const uuid = codesign.machoUuid(ipa.files.get(p).data);
      const target = new codesign.Target(uuid ? name + '-' + uuid : name, null, null, null, packing.requests);
      try { await ipa.signEntry(packing, p, target, plan.identity, true, now); } catch (e) {
        if (e instanceof codesign.SignError || e instanceof BundleError) throw new BundleError(p + ': ' + e.message);
        throw e;
      }
    }
    for (const b of level) {
      const resources = ipa.codeResources(b.dir, b.executable);
      const info = ipa.files.get(b.dir + '/Info.plist');
      const s = plan.bundles[b.dir];
      const target = new codesign.Target(b.id, s ? s.entitlements : null, info ? info.data : null, resources, packing.requests, plan.loads[b.dir] || null);
      const main = b.dir + '/' + b.executable;
      try { await ipa.signEntry(packing, main, target, plan.identity, depth > 1, now); } catch (e) {
        if (e instanceof codesign.SignError || e instanceof BundleError) throw new BundleError(main + ': ' + e.message);
        throw e;
      }
      const p = b.dir + '/_CodeSignature/CodeResources';
      const old = ipa.files.get(p);
      ipa.put(p, resources, old ? old.mode : 0o644, true);
    }
    done += level.length;
    progress(done, total);
  }
  verify(ipa);
}

function thinArm64(data) {
  if (codesign.isThin(data)) return data;
  if (data.length < 8 || data.readUInt32BE(0) !== 0xCAFEBABE) return null;
  for (let i = 0; i < data.readUInt32BE(4); i++) {
    const b = 8 + i * 20;
    if (data.readUInt32BE(b) === 0x0100000C) { const off = data.readUInt32BE(b + 8), size = data.readUInt32BE(b + 12); return data.subarray(off, off + size); }
  }
  return null;
}

/** The CodeDirectory in a signature (SuperBlob). */
function codeDirectoryIn(sb) {
  const be = o => (o !== null && o + 4 <= sb.length ? sb.readUInt32BE(o) : null);
  const count = be(8);
  for (let i = 0; i < (count || 0); i++) {
    if (be(12 + i * 8) === 0) {
      const at = be(16 + i * 8);
      const size = at !== null ? be(at + 4) : null;
      return size ? sb.subarray(at, at + size) : null;
    }
  }
  return null;
}

function codeDirectoryOf(m) {
  let off = 32;
  for (let k = 0; k < m.readUInt32LE(16); k++) {
    if (m.readUInt32LE(off) === codesign.LC_CODE_SIGNATURE) {
      const dataoff = m.readUInt32LE(off + 8), size = m.readUInt32LE(off + 12);
      return codeDirectoryIn(m.subarray(dataoff, dataoff + size));
    }
    off += m.readUInt32LE(off + 4);
  }
  return null;
}

/** Checks the Info.plist and CodeResources slots of each main executable against the final bytes. */
function verify(ipa) {
  for (const b of ipa.bundles()) {
    const main = b.dir + '/' + b.executable;
    const entry = ipa.files.get(main);
    let cd;
    if (entry.written) cd = codeDirectoryIn(entry.signature);
    else {
      const thin = thinArm64(entry.data);
      if (!thin) throw new BundleError(main + ': no arm64 slice');
      cd = codeDirectoryOf(thin);
    }
    if (!cd || !cd.length) throw new BundleError(main + ': no CodeDirectory');
    const hashOff = cd.readUInt32BE(16), special = cd.readUInt32BE(24);
    const slot = n => (n <= special ? cd.subarray(hashOff - n * 32, hashOff - n * 32 + 32) : null);
    const info = ipa.files.get(b.dir + '/Info.plist');
    if (slot(1) && info && !sha256(info.data).equals(slot(1))) throw new BundleError(main + ': Info.plist slot mismatch');
    const res = ipa.files.get(b.dir + '/_CodeSignature/CodeResources');
    if (slot(3) && res && !sha256(res.data).equals(slot(3))) throw new BundleError(main + ': CodeResources slot mismatch');
  }
}

module.exports = { BundleError, Entry, APP, EXTENSION, FRAMEWORK, bundleKind, Bundle, Signing, Plan, archive, names, APPLE_DOUBLE,
  watchApp, macosLeftover, extensionCounts, Peek, peek, jitRequestsOf, icon, profilePlist, Packing, ICON_FILES, leadsOut, Ipa, COPY_LEAVES_OUT,
  newUuid, livecontainerCopy, replaceIcon, sign, verify, byCodePoint, INFO_STRINGS, NAME_LIMIT, validName, validMinIos,
  versionKey, renamedStrings, applyInfoOptions };
