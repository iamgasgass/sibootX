'use strict';
// Mach-O code signatures, written the way Apple's codesign does: an embedded
// SuperBlob with a CodeDirectory v0x20400 (SHA-256, 16 KiB pages), the
// designated requirement, XML + DER entitlements, and a detached CMS
// SignedData carrying Apple's 1.2.840.113635.100.9.1/.2 cdhash attributes.
// Port of ashell/sibootx/sign/codesign.py; byte-identical output (tested
// against it).

const nodeCrypto = require('crypto');
const crypto = require('../crypto');
const der = require('../der');
const plist = require('../plist');

const PAGE_SHIFT = 14;
const PAGE = 1 << PAGE_SHIFT;
const LC_SEGMENT_64 = 0x19, LC_CODE_SIGNATURE = 0x1D, LC_UUID = 0x1B, LC_LOAD_WEAK_DYLIB = 0x80000018, MH_EXECUTE = 2;
const CSMAGIC_REQUIREMENT = 0xFADE0C00, CSMAGIC_REQUIREMENTS = 0xFADE0C01, CSMAGIC_CODEDIRECTORY = 0xFADE0C02;
const CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0, CSMAGIC_ENTITLEMENTS = 0xFADE7171, CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172;
const CSMAGIC_BLOBWRAPPER = 0xFADE0B01;
const SLOT_CODEDIRECTORY = 0, SLOT_INFO = 1, SLOT_REQUIREMENTS = 2, SLOT_RESOURCES = 3, SLOT_ENTITLEMENTS = 5;
const SLOT_DER_ENTITLEMENTS = 7, SLOT_SIGNATURE = 0x10000;
const MOST_COMMANDS = 4 << 20;

// `brk #0xf00d` (universal.js) and `brk #0x69` (legacy.js), as little-endian words.
const JIT_REQUESTS = [[Buffer.from([0xa0, 0x01, 0x3e, 0xd4]), 'universal'], [Buffer.from([0x20, 0x0d, 0x20, 0xd4]), 'legacy']];

const THIN = Buffer.from([0xcf, 0xfa, 0xed, 0xfe]);
const MACHO_MAGICS = ['cffaedfe', 'feedfacf', 'cefaedfe', 'feedface', 'cafebabe', 'cafebabf'];

class SignError extends Error {}

/** What signs: the leaf certificate (DER), its chain, the key, the team. */
class Identity {
  constructor(leaf, chain, key, team, commonName) { Object.assign(this, { leaf, chain, key, team, commonName }); }
}

/** Per-binary inputs; `requests`: a Set the kinds of JIT request found in its code are added to (or null);
 *  `load`: a library it's made to load as well, weakly (or null). */
class Target {
  constructor(identifier, entitlements = null, infoPlist = null, codeResources = null, requests = null, load = null) {
    Object.assign(this, { identifier, entitlements, infoPlist, codeResources, requests, load });
  }
}

/** Adds to `found` the kinds of JIT request whose instruction is in `page` (4-byte aligned code). */
function jitRequests(page, found) {
  for (const [word, kind] of JIT_REQUESTS) {
    let at = found.has(kind) ? -1 : page.indexOf(word);
    while (at >= 0 && (at & 3)) at = page.indexOf(word, at + 1);
    if (at >= 0) found.add(kind);
  }
}

const isThin = data => data.length >= 4 && data.subarray(0, 4).equals(THIN);
/** Code iOS loads: a program, a library or a bundle, thin or fat, by its first 16 bytes. Not a Java class (it starts
 *  as a fat one does; its version stands where the count of slices would), an object file or a dSYM's: those are
 *  sealed as any other file (BariStore 1.6.4). */
function isMacho(data) {
  if (data.length < 16) return false;
  const magic = data.subarray(0, 4).toString('hex');
  if (!MACHO_MAGICS.includes(magic)) return false;
  if (magic.startsWith('cafe')) { const n = data.readUInt32BE(4); return n > 0 && n <= 16; }
  return [2, 6, 8].includes(magic.endsWith('edfe') ? data.readUInt32LE(12) : data.readUInt32BE(12));
}
const le32 = (d, o) => d.readUInt32LE(o);
const le64 = (d, o) => Number(d.readBigUInt64LE(o));
const sha256 = b => nodeCrypto.createHash('sha256').update(b).digest();

/** A thin Mach-O's header: its first bytes (`readHead`) and its size. */
class Thin {
  constructor(head, length) {
    if (head.length < 32) throw new SignError('truncated Mach-O');
    const magic = head.subarray(0, 4).toString('hex');
    if (magic === 'cefaedfe' || magic === 'feedface') throw new SignError('this IPA contains a 32-bit binary; iOS 27 cannot run it');
    if (!isThin(head)) throw new SignError('not a little-endian 64-bit Mach-O');
    this.head = head; this.len = length;
    this.filetype = le32(head, 12); this.ncmds = le32(head, 16); this.sizeofcmds = le32(head, 20);
    const end = 32 + this.sizeofcmds;
    if (end > head.length) throw new SignError('Mach-O load commands run past the file');
    let text = null, linkedit = null, last = 0, firstSection = null;
    this.signature = null; this.uuid = null;
    let off = 32;
    for (let k = 0; k < this.ncmds; k++) {
      if (off + 8 > end) throw new SignError('truncated load command');
      const cmd = le32(head, off), size = le32(head, off + 4);
      if (size < 8 || off + size > end) throw new SignError('bad load command size');
      if (cmd === LC_SEGMENT_64) {
        const name = head.subarray(off + 8, off + 24);
        const seg = { vmsize: le64(head, off + 32), fileoff: le64(head, off + 40), filesize: le64(head, off + 48), cmdOffset: off };
        if (seg.filesize > 0) last = Math.max(last, seg.fileoff);
        const nsects = le32(head, off + 64);
        for (let i = 0; i < nsects; i++) {
          const s = off + 72 + i * 80;
          if (s + 80 > off + size) break;
          const o = le32(head, s + 48);
          if (o) firstSection = firstSection === null ? o : Math.min(firstSection, o);
        }
        if (name.subarray(0, 7).equals(Buffer.from('__TEXT\0', 'latin1'))) text = seg;
        else if (name.subarray(0, 11).equals(Buffer.from('__LINKEDIT\0', 'latin1'))) linkedit = seg;
      } else if (cmd === LC_CODE_SIGNATURE && size >= 16) {
        this.signature = [off, le32(head, off + 8), le32(head, off + 12)];
      } else if (cmd === LC_UUID && size >= 24) {
        this.uuid = head.subarray(off + 8, off + 24).toString('hex').toUpperCase();
      }
      off += size;
    }
    if (!text) throw new SignError('no __TEXT segment');
    if (!linkedit) throw new SignError('no __LINKEDIT segment');
    this.text = text; this.linkedit = linkedit; this.lastFileoff = last; this.firstSection = firstSection;
  }

  codeEnd() {
    if (this.linkedit.fileoff !== this.lastFileoff) throw new SignError('__LINKEDIT is not the last segment; this binary cannot be re-signed safely');
    const linkeditEnd = this.linkedit.fileoff + this.linkedit.filesize;
    if (this.signature) {
      const [, dataoff, datasize] = this.signature;
      if (dataoff + datasize !== this.len || linkeditEnd !== this.len) throw new SignError('the existing signature is not at the end of the binary');
      return dataoff;
    }
    if (linkeditEnd !== this.len) throw new SignError('the binary has data after __LINKEDIT');
    return this.len;
  }

  /** The head with the load commands announcing a signature of `datasize` bytes at `dataoff`. */
  patched(dataoff, datasize) {
    const d = Buffer.from(this.head);
    if (this.signature) {
      const o = this.signature[0];
      d.writeUInt32LE(dataoff, o + 8); d.writeUInt32LE(datasize, o + 12);
    } else {
      const at = 32 + this.sizeofcmds;
      if (this.firstSection === null || this.firstSection < at + 16 || d.length < at + 16) throw new SignError('no room for a signature load command');
      d.writeUInt32LE(this.ncmds + 1, 16); d.writeUInt32LE(this.sizeofcmds + 16, 20);
      d.writeUInt32LE(LC_CODE_SIGNATURE, at); d.writeUInt32LE(16, at + 4); d.writeUInt32LE(dataoff, at + 8); d.writeUInt32LE(datasize, at + 12);
    }
    const size = (dataoff - this.linkedit.fileoff) + datasize;
    const vmsize = Math.max(this.linkedit.vmsize, Math.ceil(size / 16384) * 16384);
    const c = this.linkedit.cmdOffset;
    d.writeBigUInt64LE(BigInt(vmsize), c + 32);
    d.writeBigUInt64LE(BigInt(size), c + 48);
    return d;
  }
}

/** `head`, a thin Mach-O's first bytes, loading the library at `path` too: last, so that no library already there
 *  changes place, and weakly, so that the program still opens without it. SignError when it has no room. */
function weakLoad(head, path) {
  const mach = new Thin(head, head.length);
  const name = Buffer.from(path + '\0');
  const size = Math.ceil((24 + name.length) / 8) * 8;
  const at = 32 + mach.sizeofcmds;
  // Room for a signature's command too, which `patched` may add.
  if (mach.firstSection === null || mach.firstSection < at + size + 16 || head.length < at + size + 16
      || head.subarray(at, at + size).some(b => b)) throw new SignError('no room for another library to load');
  const d = Buffer.from(head);
  d.writeUInt32LE(mach.ncmds + 1, 16); d.writeUInt32LE(mach.sizeofcmds + size, 20);
  [LC_LOAD_WEAK_DYLIB, size, 24, 2, 0x10000, 0x10000].forEach((v, i) => d.writeUInt32LE(v, at + 4 * i));
  name.copy(d, at + 24);
  return d;
}

/** The UUID of a thin Mach-O (its first bytes are enough). */
function machoUuid(data) {
  try { return new Thin(data, data.length).uuid; } catch (e) { if (e instanceof SignError) return null; throw e; }
}

/** Up to `n` bytes from an async reader (`read(n)`), fewer only at the end. */
async function readExact(f, n) {
  const parts = [];
  let got = 0;
  while (got < n) {
    const piece = await f.read(n - got);
    if (!piece.length) break;
    parts.push(piece);
    got += piece.length;
  }
  return parts.length === 1 ? parts[0] : Buffer.concat(parts, got);
}

/** A thin Mach-O's first bytes: a page at least, and its load commands with room for one more, and for `more`
 *  bytes of others. */
async function readHead(f, length, first = Buffer.alloc(0), more = 0) {
  let head = Buffer.from(first);
  const want = Math.min(length, PAGE);
  if (head.length < want) head = Buffer.concat([head, await readExact(f, want - head.length)]);
  if (head.length >= 24) {
    const commands = Math.min(32 + le32(head, 20) + 16 + more, length, MOST_COMMANDS);
    if (head.length < commands) head = Buffer.concat([head, await readExact(f, commands - head.length)]);
  }
  return head;
}

function be(...values) {
  const b = Buffer.alloc(4 * values.length);
  values.forEach((v, i) => b.writeUInt32BE(v >>> 0, 4 * i));
  return b;
}
const blob = (magic, payload) => Buffer.concat([be(magic, payload.length + 8), payload]);
function padded(raw) {
  const out = Buffer.concat([be(raw.length), raw]);
  return Buffer.concat([out, Buffer.alloc((4 - (out.length % 4)) % 4)]);
}

/** identifier "X" and anchor apple generic and certificate leaf[subject.CN] = "CN"
 * and certificate 1[field.1.2.840.113635.100.6.2.1] exists */
function requirements(identifier, commonName) {
  const wwdr = Buffer.from([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x01]);
  const e = Buffer.concat([be(1), be(6, 2), padded(Buffer.from(identifier, 'utf8')), be(6, 15), be(6, 11, 0), padded(Buffer.from('subject.CN')),
    be(1), padded(Buffer.from(commonName, 'utf8')), be(14, 1), padded(wwdr), be(0)]);
  const inner = blob(CSMAGIC_REQUIREMENT, e);
  return Buffer.concat([be(CSMAGIC_REQUIREMENTS, 20 + inner.length, 1, 3, 20), inner]);
}

/** XML plist, keys sorted (recursively), as codesign writes plists. */
function plistXml(value) { return plist.dumpsXml(value, true); }

function derValue(v) {
  if (typeof v === 'boolean') return der.tlv(0x01, Buffer.from([v ? 0xff : 0]));
  if (typeof v === 'string') return der.utf8(v);
  if (typeof v === 'bigint' || (typeof v === 'number' && Number.isInteger(v))) {
    if (v < 0) throw new SignError('negative entitlement integer');
    return der.integer(BigInt(v));
  }
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return der.octets(Buffer.from(v));
  if (Array.isArray(v)) return der.tlv(0x30, Buffer.concat(v.map(derValue)));
  if (plist.isDict(v)) return der.tlv(0xB0, derEntries(v));
  throw new SignError('entitlement value ' + String(v) + ' cannot be encoded');
}

const pySorted = keys => [...keys].sort((a, b) => {
  // Python sorts str by code point; JavaScript by UTF-16 unit: the same but for astral characters.
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d) return d;
  }
  return x.length - y.length;
});

function derEntries(d) { return Buffer.concat(pySorted(Object.keys(d)).map(k => der.seq(der.utf8(k), derValue(d[k])))); }
function derEntitlements(d) { return der.tlv(0x70, Buffer.concat([der.integer(1n), der.tlv(0xB0, derEntries(d))])); }

function codeDirectory(identifier, team, codeLimit, specials, pages, execBase, execLimit, execFlags) {
  const ident = Buffer.concat([Buffer.from(identifier, 'utf8'), Buffer.alloc(1)]);
  const teamBytes = team ? Buffer.concat([Buffer.from(team, 'utf8'), Buffer.alloc(1)]) : Buffer.alloc(0);
  const slots = Object.keys(specials).map(Number);
  const highest = slots.length ? Math.max(...slots) : 0;
  const header = 0x58;
  const teamOffset = team ? header + ident.length : 0;
  const hashOffset = header + ident.length + teamBytes.length + highest * 32;
  const total = hashOffset + pages.length * 32;
  const q = Buffer.alloc(32);
  q.writeBigUInt64BE(0n, 0); q.writeBigUInt64BE(BigInt(execBase), 8); q.writeBigUInt64BE(BigInt(execLimit), 16); q.writeBigUInt64BE(BigInt(execFlags), 24);
  const parts = [be(CSMAGIC_CODEDIRECTORY, total, 0x20400, 0, hashOffset, header, highest, pages.length, codeLimit),
    Buffer.from([32, 2, 0, PAGE_SHIFT]), be(0, 0, teamOffset, 0), q, ident, teamBytes];
  for (let slot = highest; slot > 0; slot--) parts.push(specials[slot] || Buffer.alloc(32));
  return Buffer.concat(parts.concat(pages));
}

function superblob(blobs) {
  blobs = [...blobs].sort((a, b) => a[0] - b[0]);
  const indexSize = 12 + 8 * blobs.length;
  const index = [], body = [];
  let bodyLen = 0;
  for (const [slot, payload] of blobs) {
    index.push(be(slot, indexSize + bodyLen));
    body.push(payload);
    bodyLen += payload.length;
  }
  return Buffer.concat([be(CSMAGIC_EMBEDDED_SIGNATURE, indexSize + bodyLen, blobs.length), ...index, ...body]);
}

const attribute = (oid, ...values) => der.seq(der.oid(oid), der.setOf(...values));
const algorithm = oid => der.seq(der.oid(oid), der.null());

function keyBytes(key) {
  const d = key.asymmetricKeyDetails;
  return d && d.modulusLength ? Math.ceil(d.modulusLength / 8) : crypto.rsaSignSha256(key, Buffer.alloc(0)).length;
}

/** Detached CMS SignedData over the CodeDirectory. `sign` false: the same
 * structure with a blank signature, to learn its size without the RSA operation. */
function cms(cd, identity, sign = true, now = Math.floor(Date.now() / 1000)) {
  const digest = sha256(cd);
  const info = der.certInfo(identity.leaf);
  const issuerAndSerial = der.seq(info.issuer, info.serial);
  const cdhashes = plistXml({ cdhashes: [digest.subarray(0, 20)] });
  const attributes = [
    attribute('1.2.840.113549.1.9.3', der.oid('1.2.840.113549.1.7.1')),
    attribute('1.2.840.113549.1.9.5', der.utcTime(now)),
    attribute('1.2.840.113549.1.9.4', der.octets(digest)),
    attribute('1.2.840.113635.100.9.2', der.seq(der.oid('2.16.840.1.101.3.4.2.1'), der.octets(digest))),
    attribute('1.2.840.113635.100.9.1', der.octets(cdhashes)),
  ].sort(Buffer.compare);
  const signed = der.setOf(...attributes);
  const signature = sign ? crypto.rsaSignSha256(identity.key, signed) : Buffer.alloc(keyBytes(identity.key));
  const signer = der.seq(der.integer(1n), issuerAndSerial, algorithm('2.16.840.1.101.3.4.2.1'), der.ctx(0, Buffer.concat(attributes)),
    algorithm('1.2.840.113549.1.1.1'), der.octets(signature));
  const certs = [identity.leaf, ...identity.chain].map(c => Buffer.from(c)).sort(Buffer.compare);
  const signedData = der.seq(der.integer(1n), der.setOf(algorithm('2.16.840.1.101.3.4.2.1')), der.seq(der.oid('1.2.840.113549.1.7.1')),
    der.ctx(0, Buffer.concat(certs)), der.setOf(signer));
  return der.seq(der.oid('1.2.840.113549.1.7.2'), der.ctx(0, signedData));
}

/** Signs one architecture in one pass, as its `length` bytes come from `f`
 * (async read(n); `first` already read from it), writing the signed file to
 * `out` (async write(buf)) as it goes; resolves to the signature (SuperBlob).
 * Only the header and the page hashes are kept in memory. */
async function signThin(f, length, target, identity, out, first = Buffer.alloc(0), now = undefined) {
  let head = await readHead(f, length, first, target.load ? 1024 : 0);
  if (target.load) head = weakLoad(head, target.load);
  const mach = new Thin(head, length);
  const codeEnd = mach.codeEnd();
  const dataoff = Math.ceil(codeEnd / 16) * 16;
  const req = requirements(target.identifier, identity.commonName);
  const specials = { [SLOT_REQUIREMENTS]: sha256(req) };
  if (target.infoPlist !== null && target.infoPlist !== undefined) specials[SLOT_INFO] = sha256(target.infoPlist);
  if (target.codeResources !== null && target.codeResources !== undefined) specials[SLOT_RESOURCES] = sha256(target.codeResources);
  const blobs = [[SLOT_REQUIREMENTS, req]];
  let flags = 0;
  const ent = target.entitlements;
  if (ent !== null && ent !== undefined) {
    const xml = blob(CSMAGIC_ENTITLEMENTS, plistXml(ent));
    const derEnt = blob(CSMAGIC_DER_ENTITLEMENTS, derEntitlements(ent));
    specials[SLOT_ENTITLEMENTS] = sha256(xml); specials[SLOT_DER_ENTITLEMENTS] = sha256(derEnt);
    blobs.push([SLOT_ENTITLEMENTS, xml], [SLOT_DER_ENTITLEMENTS, derEnt]);
  }
  if (mach.filetype === MH_EXECUTE) {
    flags = 1;
    if (ent) {
      if (ent['com.apple.private.amfi.can-load-cdhash'] === true) flags |= 0x100;
      if (ent['com.apple.private.amfi.can-execute-cdhash'] === true) flags |= 0x200;
    }
  }
  const execBase = mach.text.fileoff, execLimit = mach.text.fileoff + mach.text.filesize;
  if (dataoff > 0xFFFFFFFF) throw new SignError('the binary is too big to sign');
  const team = identity.team;
  const directory = pages => codeDirectory(target.identifier, team, dataoff, specials, pages, execBase, execLimit, flags);
  const pages = Math.ceil(dataoff / PAGE);
  const blank = directory(new Array(pages).fill(Buffer.alloc(32)));
  const wrapperLen = 8 + cms(blank, identity, false, now).length;
  const size = Math.ceil((12 + 8 * (blobs.length + 2) + blank.length + wrapperLen + blobs.reduce((n, b) => n + b[1].length, 0)) / 16) * 16;
  const patched = mach.patched(dataoff, size);
  // The signed file up to its signature, a page at a time: the patched head,
  // the original's bytes after it up to `codeEnd`, zeros.
  head = patched.subarray(0, Math.min(patched.length, codeEnd));
  let body = Math.max(0, codeEnd - patched.length);
  const hashes = [];
  for (let i = 0; i < pages; i++) {
    const want = Math.min(dataoff - i * PAGE, PAGE);
    const n = Math.min(want, head.length);
    let page = head.subarray(0, n);
    head = head.subarray(n);
    if (n < want && body > 0) {
      const more = Math.min(want - n, body);
      const got = await readExact(f, more);
      if (got.length !== more) throw new SignError('the binary ends early');
      page = n ? Buffer.concat([page, got]) : got;
      body -= more;
    }
    if (page.length < want) page = Buffer.concat([page, Buffer.alloc(want - page.length)]);
    if (target.requests && execBase < (i + 1) * PAGE && i * PAGE < execLimit) jitRequests(page, target.requests);
    hashes.push(sha256(page));
    await out.write(page);
  }
  const cd = directory(hashes);
  blobs.push([SLOT_SIGNATURE, blob(CSMAGIC_BLOBWRAPPER, cms(cd, identity, true, now))]);
  blobs.push([SLOT_CODEDIRECTORY, cd]);
  let sb = superblob(blobs);
  sb = Buffer.concat([sb, Buffer.alloc((16 - (sb.length % 16)) % 16)]);
  if (sb.length !== size) throw new SignError('the signature of ' + target.identifier + ' came out at ' + sb.length + ' bytes, not ' + size);
  await out.write(sb);
  return sb;
}

class BytesReader {
  constructor(data) { this.data = data; this.at = 0; }
  async read(n) { const p = this.data.subarray(this.at, this.at + n); this.at += p.length; return p; }
}

async function signInMemory(data, target, identity, now) {
  const parts = [];
  await signThin(new BytesReader(data), data.length, target, identity, { write: async b => { parts.push(Buffer.from(b)); } }, Buffer.alloc(0), now);
  return Buffer.concat(parts);
}

/** Signs a thin or fat (32-bit header) Mach-O in memory. */
async function signMacho(data, target, identity, now = undefined) {
  if (data.length < 4) throw new SignError('empty binary');
  const magic = data.readUInt32BE(0);
  if (magic === 0xCAFEBABF) throw new SignError('64-bit fat binaries are not supported');
  if (magic !== 0xCAFEBABE) return signInMemory(data, target, identity, now);
  const count = data.readUInt32BE(4);
  if (count > 16 || data.length < 8 + count * 20) throw new SignError('bad fat header');
  const slices = [];
  for (let i = 0; i < count; i++) {
    const b = 8 + i * 20;
    const cpu = data.readUInt32BE(b), sub = data.readUInt32BE(b + 4), off = data.readUInt32BE(b + 8), size = data.readUInt32BE(b + 12);
    const align = data.readUInt32BE(b + 16);
    if (off + size > data.length) throw new SignError('fat slice runs past the file');
    slices.push([cpu, sub, Math.max(align, 4), await signInMemory(data.subarray(off, off + size), target, identity, now)]);
  }
  let pos = 8 + count * 20;
  const placed = [];
  for (const [, , align, d] of slices) {
    const boundary = 2 ** align;
    pos = Math.ceil(pos / boundary) * boundary;
    placed.push(pos);
    pos += d.length;
  }
  const out = Buffer.alloc(pos);
  out.writeUInt32BE(0xCAFEBABE, 0); out.writeUInt32BE(count, 4);
  slices.forEach(([cpu, sub, align, d], i) => {
    const b = 8 + i * 20;
    out.writeUInt32BE(cpu, b); out.writeUInt32BE(sub, b + 4); out.writeUInt32BE(placed[i], b + 8); out.writeUInt32BE(d.length, b + 12);
    out.writeUInt32BE(align, b + 16);
    d.copy(out, placed[i]);
  });
  return out;
}

module.exports = { PAGE_SHIFT, PAGE, LC_SEGMENT_64, LC_CODE_SIGNATURE, LC_UUID, LC_LOAD_WEAK_DYLIB, MH_EXECUTE, SLOT_INFO, SLOT_RESOURCES, JIT_REQUESTS,
  THIN, SignError, Identity, Target, jitRequests, isThin, isMacho, Thin, weakLoad, machoUuid, readExact, readHead, requirements, plistXml,
  derEntitlements, codeDirectory, superblob, cms, signThin, signMacho, BytesReader };
