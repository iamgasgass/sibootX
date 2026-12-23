'use strict';
// Lockdown-style services reached through RSD ("*.shim.remote"): u32 BE
// length + XML plist, opened with the RSDCheckin exchange. On top: AFC,
// installation_proxy, house_arrest, misagent, heartbeat, AMFI and lockdown
// GetValue. Port of ashell/sibootx/device/services.py.

const fs = require('fs');
const crypto = require('crypto');
const plist = require('../plist');
const { TimeoutError } = require('../util');
const { line: log } = require('../log');
const { TcpError } = require('./tcp');

const LOCKDOWN = ['com.apple.mobile.lockdown.remote.trusted', 'com.apple.mobile.lockdown.remote.untrusted'];
const AFC = ['com.apple.afc.shim.remote'];
const INSTALL = ['com.apple.mobile.installation_proxy.shim.remote'];
const HOUSE_ARREST = ['com.apple.mobile.house_arrest.shim.remote'];
const MISAGENT = ['com.apple.misagent.shim.remote'];
const HEARTBEAT = ['com.apple.mobile.heartbeat.shim.remote'];
const AMFI = ['com.apple.amfi.lockdown.shim.remote'];

class ServiceError extends Error {}

const repr = v => {
  try { return JSON.stringify(v, (k, x) => (Buffer.isBuffer(x) || (x && x.type === 'Buffer') ? '<' + (x.length || 0) + ' bytes>' : typeof x === 'bigint' ? String(x) : x)); } catch (e) { return String(v); }
};

class ServiceConn {
  constructor(conn) { this.conn = conn; }

  static async open(session, names) {
    const s = new ServiceConn(await session.connect(names));
    try {
      await s.send({ Label: 'sibootx', ProtocolVersion: '2', Request: 'RSDCheckin' });
      const first = await s.recv();
      if (first.Request !== 'RSDCheckin') throw new ServiceError('unexpected RSDCheckin answer: ' + repr(first));
      const second = await s.recv();
      if ('Error' in second) throw new ServiceError('the device refused ' + names[0] + ': ' + repr(second.Error));
      if (second.Request !== 'StartService') throw new ServiceError('unexpected StartService answer: ' + repr(second));
    } catch (e) {
      s.close();
      throw e;
    }
    return s;
  }

  close() { this.conn.close(); }

  async send(value) {
    const body = plist.dumpsXml(value);
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length);
    await this.conn.writeAll(Buffer.concat([head, body]));
  }

  async recv(timeout = 60) {
    const n = (await this.conn.readExact(4, timeout)).readUInt32BE(0);
    if (n === 0 || n > 64 << 20) throw new ServiceError('bad plist length ' + n);
    let d;
    try { d = plist.loads(await this.conn.readExact(n, timeout)); } catch (e) {
      if (e instanceof plist.PlistError) throw new ServiceError(e.message);
      throw e;
    }
    if (!plist.isDict(d)) throw new ServiceError('service answered with a non-dictionary');
    return d;
  }

  async request(value) { await this.send(value); return this.recv(); }
}

/** Opens a service, runs `fn` with it and always closes it. */
async function using(session, names, fn) {
  const s = await ServiceConn.open(session, names);
  try { return await fn(s); } finally { s.close(); }
}

// --- heartbeat --------------------------------------------------------------

/** Answers the iPhone's heartbeat ("Marco", then "Polo") until `done` is set
 * or the iPhone goes to sleep: iOS closes the service connections of a host
 * that stops answering it. `done` is a util.Event. */
async function heartbeat(session, done) {
  await using(session, HEARTBEAT, async s => {
    while (!done.isSet()) {
      let d;
      try { d = await s.recv(3); } catch (e) {
        if (e instanceof TimeoutError) continue;
        throw e;
      }
      if (d.Command === 'SleepyTime') { log('heartbeat: the iPhone goes to sleep'); return; }
      if ('Interval' in d) await s.send({ Command: 'Polo' });
    }
  });
}

// --- lockdown ---------------------------------------------------------------

/** true/false for Developer Mode, null when the device does not say. */
async function developerMode(session) {
  const reply = await using(session, LOCKDOWN, s => s.request({
    Label: 'sibootx', Request: 'GetValue', Domain: 'com.apple.security.mac.amfi', Key: 'DeveloperModeStatus' }));
  return typeof reply.Value === 'boolean' ? reply.Value : null;
}

/** Every value lockdownd has in its main domain (DeviceName, ProductType…). */
async function deviceValues(session) {
  const reply = await using(session, LOCKDOWN, s => s.request({ Label: 'sibootx', Request: 'GetValue' }));
  if ('Error' in reply) throw new ServiceError('lockdownd refused GetValue: ' + repr(reply.Error));
  return plist.isDict(reply.Value) ? reply.Value : {};
}

// --- AFC --------------------------------------------------------------------

const AFC_MAGIC = Buffer.from('CFA6LPAA');
const OP_STATUS = 0x01, OP_DATA = 0x02, OP_READ_DIR = 0x03, OP_REMOVE = 0x08, OP_MKDIR = 0x09;
const OP_OPEN = 0x0D, OP_OPEN_RESULT = 0x0E, OP_READ = 0x0F, OP_WRITE = 0x10, OP_CLOSE = 0x14;
const READ = 1, WRITE_TRUNCATE = 3;
const CHUNK = 1 << 20;

const u64 = (...values) => {
  const b = Buffer.alloc(8 * values.length);
  values.forEach((v, i) => b.writeBigUInt64LE(BigInt(v), 8 * i));
  return b;
};
const cpath = p => Buffer.concat([Buffer.from(p, 'utf8'), Buffer.alloc(1)]);

class Afc {
  constructor(service) { this.s = service; this.packet = 0; }
  static async open(session) { return new Afc(await ServiceConn.open(session, AFC)); }
  close() { this.s.close(); }

  async op(op, headerPayload, data = Buffer.alloc(0)) {
    const thisLen = 40 + headerPayload.length;
    const head = Buffer.concat([AFC_MAGIC, u64(thisLen + data.length, thisLen, this.packet, op), headerPayload]);
    this.packet += 1;
    // One write for header and data: the TCP stack coalesces it into full segments.
    await this.s.conn.writeAll(data.length ? Buffer.concat([head, data]) : head);
    const reply = await this.s.conn.readExact(40);
    if (!reply.subarray(0, 8).equals(AFC_MAGIC)) throw new ServiceError('bad AFC reply');
    const entire = Number(reply.readBigUInt64LE(8)), rop = Number(reply.readBigUInt64LE(32));
    if (!(entire >= 40 && entire <= 64 << 20)) throw new ServiceError('bad AFC length ' + entire);
    const body = entire > 40 ? await this.s.conn.readExact(entire - 40) : Buffer.alloc(0);
    if (rop === OP_STATUS) {
      const code = body.length >= 8 ? Number(body.readBigUInt64LE(0)) : 0;
      if (code) throw new ServiceError('AFC error ' + code + ' (operation 0x' + op.toString(16).toUpperCase() + ')');
      return Buffer.alloc(0);
    }
    if (rop === OP_DATA || rop === OP_OPEN_RESULT) return body;
    throw new ServiceError('unexpected AFC reply 0x' + rop.toString(16).toUpperCase());
  }

  mkdir(path) { return this.op(OP_MKDIR, cpath(path)); }

  /** The names in a folder, without . and .. */
  async readDir(path) {
    const body = await this.op(OP_READ_DIR, cpath(path));
    return body.toString('utf8').split('\0').filter(n => n && n !== '.' && n !== '..');
  }
  remove(path) { return this.op(OP_REMOVE, cpath(path)); }

  async fopen(path, mode) {
    const body = await this.op(OP_OPEN, Buffer.concat([u64(mode), cpath(path)]));
    if (body.length < 8) throw new ServiceError('AFC open without handle');
    return body.readBigUInt64LE(0);
  }

  fclose(handle) { return this.op(OP_CLOSE, u64(handle)); }

  /** Writes the local file `file` (`total` bytes) to `path`, 1 MiB per write
   * (each write is a round trip). The next megabyte is read from disk while
   * the current one travels. */
  async writeFile(path, file, total, progress = () => {}) {
    const handle = await this.fopen(path, WRITE_TRUNCATE);
    const fd = fs.openSync(file, 'r');
    let sent = 0;
    const readAt = pos => new Promise((resolve, reject) => {
      const buf = Buffer.allocUnsafe(Math.min(CHUNK, Math.max(total - pos, 0)));
      if (!buf.length) { resolve(buf); return; }
      fs.read(fd, buf, 0, buf.length, pos, (err, n) => (err ? reject(err) : resolve(buf.subarray(0, n))));
    });
    try {
      let next = readAt(0);
      for (;;) {
        const chunk = await next;
        if (!chunk.length) break;
        next = readAt(sent + chunk.length);
        next.catch(() => {});
        await this.op(OP_WRITE, u64(handle), chunk);
        sent += chunk.length;
        progress(sent, total);
      }
    } catch (e) {
      try { await this.fclose(handle); } catch (_) { /* the first error matters */ }
      throw e;
    } finally {
      fs.closeSync(fd);
    }
    await this.fclose(handle);
  }

  /** `data` (a Buffer in memory: a pairing file, a plist) written as the file at `path`. */
  async writeBytes(path, data) {
    const handle = await this.fopen(path, WRITE_TRUNCATE);
    try {
      for (let at = 0; at < data.length; at += CHUNK) await this.op(OP_WRITE, u64(handle), data.subarray(at, at + CHUNK));
    } catch (e) {
      try { await this.fclose(handle); } catch (_) { /* the first error matters */ }
      throw e;
    }
    await this.fclose(handle);
  }

  async readFile(path, limit) {
    const handle = await this.fopen(path, READ);
    const parts = [];
    let have = 0;
    try {
      while (have < limit) {
        const block = await this.op(OP_READ, u64(handle, 256 * 1024));
        if (!block.length) break;
        parts.push(block); have += block.length;
      }
    } finally {
      try { await this.fclose(handle); } catch (_) { /* best effort */ }
    }
    return Buffer.concat(parts);
  }
}

// --- installation_proxy -------------------------------------------------------

const STAGING = '/PublicStaging';

/** The install was sent, but its final answer was lost: iOS may still be at it, reading the package, which is left
 *  where it is (`clearStaging` once that is known). */
class InstallUnconfirmed extends ServiceError {}

/** Deletes the packages siboot X left in the iPhone's staging folder: the one just installed, and those of an install
 *  that was stopped in the middle, which took their whole size for good. */
async function clearStaging(session) {
  try {
    const afc = await Afc.open(session);
    try {
      for (const name of await afc.readDir(STAGING)) {
        if (name.startsWith('sibootx-') && name.endsWith('.ipa')) await afc.remove(STAGING + '/' + name);
      }
    } finally { afc.close(); }
  } catch (e) { log("install: staging folder not cleared: " + e.message); }
}

/** Uploads the IPA at `ipa` to /PublicStaging and installs it as a developer
 * package. progress(status, percent). InstallUnconfirmed when iOS's answer to
 * the install was lost. */
async function install(session, ipa, progress) {
  await clearStaging(session);
  const remote = STAGING + '/sibootx-' + crypto.randomBytes(6).toString('hex') + '.ipa';
  const started = Date.now();
  const size = fs.statSync(ipa).size;
  const afc = await Afc.open(session);
  try {
    try { await afc.mkdir(STAGING); } catch (e) { if (!(e instanceof ServiceError)) throw e; }
    let last = -1;
    await afc.writeFile(remote, ipa, size, (done, total) => {
      const pct = Math.floor(done * 100 / Math.max(total, 1));
      if (pct !== last) { last = pct; progress('Sending', pct); }
    });
  } finally {
    afc.close();
  }
  const secs = Math.max((Date.now() - started) / 1000, 0.001);
  log('install: sent ' + Math.floor(size / 1e6) + ' MB in ' + secs.toFixed(1) + ' s (' + (size / 1e6 / secs).toFixed(1) + ' MB/s)');
  let unconfirmed = false;
  try {
    await using(session, INSTALL, async s => {
      await s.send({ Command: 'Install', ClientOptions: { PackageType: 'Developer' }, PackagePath: remote });
      for (;;) {
        let reply;
        try { reply = await s.recv(300); } catch (e) {
          if (!(e instanceof TcpError || e instanceof TimeoutError)) throw e;
          unconfirmed = true;
          log("install: iOS's answer was lost: " + e.message);
          throw new InstallUnconfirmed("iOS's answer to the install was lost: check whether the app is on the iPhone before you try again");
        }
        if ('Error' in reply) {
          throw new ServiceError('install failed: ' + (reply.Error || 'error') + ' ' + (reply.ErrorDescription || ''));
        }
        const status = reply.Status || '';
        if (status === 'Complete') return;
        const pct = reply.PercentComplete;
        progress(status, Number.isInteger(pct) ? pct : 0);
      }
    });
  } finally {
    if (!unconfirmed) await clearStaging(session);
  }
}

async function uninstall(session, bundleId) {
  await using(session, INSTALL, async s => {
    await s.send({ Command: 'Uninstall', ApplicationIdentifier: bundleId });
    for (;;) {
      const reply = await s.recv(120);
      if ('Error' in reply) throw new ServiceError('uninstall failed: ' + repr(reply.Error));
      if (reply.Status === 'Complete') return;
    }
  });
}

/** Installs a provisioning profile (misagent). */
async function installProfile(session, profile) {
  const reply = await using(session, MISAGENT, s => s.request({ MessageType: 'Install', Profile: profile, ProfileType: 'Provisioning' }));
  if (reply.Status !== 0) throw new ServiceError('the iPhone refused the profile (status ' + repr(reply.Status) + ')');
}

/** Installs several provisioning profiles through one misagent connection (the quick refresh's), each request
 *  on it after the other; a connection that ends is opened again once, for the rest. Per profile, in order: ''
 *  when the iPhone took it, else why not. */
async function installProfiles(session, blobs) {
  const out = [];
  let s = null;
  try {
    for (const profile of blobs) {
      for (const attempt of [0, 1]) {
        try {
          if (s === null) s = await ServiceConn.open(session, MISAGENT);
          const reply = await s.request({ MessageType: 'Install', Profile: profile, ProfileType: 'Provisioning' });
          out.push(reply.Status === 0 ? '' : 'the iPhone refused the profile (status ' + repr(reply.Status) + ')');
          break;
        } catch (e) {
          if (s !== null) { s.close(); s = null; }
          if (attempt) out.push((e && e.message) || String(e));
        }
      }
    }
  } finally {
    if (s !== null) s.close();
  }
  return out;
}

/** Every provisioning profile on the iPhone (misagent CopyAll). */
async function profiles(session) {
  const reply = await using(session, MISAGENT, s => s.request({ MessageType: 'CopyAll', ProfileType: 'Provisioning' }));
  if (Number.isInteger(reply.Status) && reply.Status !== 0) {
    throw new ServiceError("the iPhone didn't list its profiles (status " + reply.Status + ')');
  }
  return Array.isArray(reply.Payload) ? reply.Payload.filter(p => Buffer.isBuffer(p)) : [];
}

/** Removes the provisioning profile `uuid` (misagent Remove, as pymobiledevice3's and idevice's clients send
 *  it): the apps it covers stop opening unless another profile covers them. */
async function removeProfile(session, uuid) {
  const reply = await using(session, MISAGENT, s => s.request({ MessageType: 'Remove', ProfileID: uuid, ProfileType: 'Provisioning' }));
  if (reply.Status !== 0) throw new ServiceError("the iPhone didn't remove the profile (status " + repr(reply.Status) + ')');
}

/** User apps: bundle id, names, version, signer, entitlements. */
async function installedApps(session) {
  return using(session, INSTALL, async s => {
    await s.send({ Command: 'Browse', ClientOptions: { ApplicationType: 'User', ReturnAttributes: [
      'CFBundleIdentifier', 'CFBundleDisplayName', 'CFBundleName', 'CFBundleExecutable',
      'CFBundleShortVersionString', 'CFBundleVersion', 'SignerIdentity', 'ProfileValidated', 'Path',
      'Entitlements', 'MadeiraSigningAccountVersion'] } });
    const apps = [];
    for (;;) {
      const reply = await s.recv();
      if (Array.isArray(reply.CurrentList)) for (const a of reply.CurrentList) if (plist.isDict(a)) apps.push(a);
      if ('Error' in reply) throw new ServiceError('listing apps failed: ' + repr(reply.Error));
      if (reply.Status === 'Complete') return apps;
    }
  });
}

// --- AMFI -------------------------------------------------------------------

const SHOW_DEVELOPER_MODE = 0, TURN_ON_DEVELOPER_MODE = 1;

/** Asks AMFI to show Developer Mode's switch or to turn it on (one request per connection). */
async function developerModeRequest(session, action) {
  const reply = await using(session, AMFI, s => s.request({ action }));
  if (!('success' in reply)) throw new ServiceError('AMFI refused: ' + repr(reply.Error || reply.error || reply));
}

// --- house_arrest -------------------------------------------------------------

/** AFC rooted in an app's container (VendContainer) or Documents (VendDocuments). */
async function appContainer(session, bundleId, documentsOnly) {
  const s = await ServiceConn.open(session, HOUSE_ARREST);
  try {
    const reply = await s.request({ Command: documentsOnly ? 'VendDocuments' : 'VendContainer', Identifier: bundleId });
    if ('Error' in reply) throw new ServiceError('cannot open the container of ' + bundleId + ': ' + repr(reply.Error));
  } catch (e) {
    s.close();
    throw e;
  }
  return new Afc(s);
}

module.exports = { LOCKDOWN, AFC, INSTALL, HOUSE_ARREST, MISAGENT, HEARTBEAT, AMFI, ServiceError, ServiceConn, using,
  heartbeat, developerMode, deviceValues, Afc, clearStaging, InstallUnconfirmed, install, uninstall, installProfile, installProfiles, profiles, removeProfile, installedApps,
  SHOW_DEVELOPER_MODE, TURN_ON_DEVELOPER_MODE, developerModeRequest, appContainer };
