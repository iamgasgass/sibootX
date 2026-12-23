'use strict';
// Lockdown-style services against an in-memory stand-in iPhone that speaks
// the RSDCheckin framing, AFC, installation_proxy, misagent and heartbeat.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

process.env.SIBOOTX_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'sibootx-test-'));
const plist = require('../src/plist');
const { TcpError } = require('../src/device/tcp');
const services = require('../src/device/services');
const { Event, TimeoutError } = require('../src/util');

/** One direction of an in-memory byte pipe with the TcpConn read API. */
class Pipe {
  constructor() { this.chunks = []; this.len = 0; this.waiters = []; this.closed = false; }
  push(b) { this.chunks.push(Buffer.from(b)); this.len += b.length; this.waiters.splice(0).forEach(f => f()); }
  async readExact(n, timeout = 60) {
    const end = Date.now() + timeout * 1000;
    while (this.len < n) {
      if (this.closed) throw new TcpError('closed');
      const left = end - Date.now();
      if (left <= 0) throw new TimeoutError('timeout');
      await new Promise(r => { const t = setTimeout(r, left); this.waiters.push(() => { clearTimeout(t); r(); }); });
    }
    const all = Buffer.concat(this.chunks);
    this.chunks = [all.subarray(n)]; this.len -= n;
    return all.subarray(0, n);
  }
  close() { this.closed = true; this.waiters.splice(0).forEach(f => f()); }
}

function pair() {
  const a = new Pipe(), b = new Pipe();
  const end = (rx, tx) => ({ readExact: (n, t) => rx.readExact(n, t), writeAll: async d => tx.push(d), close: () => { rx.close(); tx.close(); } });
  return [end(a, b), end(b, a)];
}

async function recvPlist(c) {
  const n = (await c.readExact(4)).readUInt32BE(0);
  return plist.loads(await c.readExact(n));
}
async function sendPlist(c, v) {
  const body = plist.dumpsXml(v), h = Buffer.alloc(4);
  h.writeUInt32BE(body.length);
  await c.writeAll(Buffer.concat([h, body]));
}

/** A fake iPhone: files in memory, apps, profiles and request log. */
class Phone {
  constructor() { this.files = new Map(); this.dirs = new Set(['/']); this.installed = []; this.profiles = []; this.log = []; }
  session() {
    return { connect: async names => { const [mine, theirs] = pair(); this.serve(names[0], theirs).catch(e => this.log.push('error ' + e.message)); return mine; } };
  }
  async serve(name, c) {
    const checkin = await recvPlist(c);
    assert.deepStrictEqual(checkin, { Label: 'sibootx', ProtocolVersion: '2', Request: 'RSDCheckin' });
    await sendPlist(c, { Request: 'RSDCheckin' });
    await sendPlist(c, { Request: 'StartService' });
    this.log.push(name);
    if (name.includes('afc')) return this.afc(c);
    if (name.includes('installation_proxy')) {
      const req = await recvPlist(c);
      if (req.Command === 'Install') {
        assert.ok(this.files.has(req.PackagePath));
        for (const pct of [10, 50, 90]) await sendPlist(c, { Status: 'Installing', PercentComplete: pct });
        this.installed.push(this.files.get(req.PackagePath));
        if (this.loseAnswer) { c.close(); return; }
        await sendPlist(c, { Status: 'Complete' });
      } else if (req.Command === 'Browse') {
        await sendPlist(c, { CurrentList: [{ CFBundleIdentifier: 'a.b' }], Status: 'BrowsingApplications' });
        await sendPlist(c, { CurrentList: [{ CFBundleIdentifier: 'c.d' }, 'junk'], Status: 'Complete' });
      }
      return;
    }
    if (name.includes('misagent')) {
      const req = await recvPlist(c);
      if (req.MessageType === 'Install') { this.profiles.push(req.Profile); await sendPlist(c, { Status: 0 }); }
      else await sendPlist(c, { Status: 0, Payload: this.profiles });
      return;
    }
    if (name.includes('heartbeat')) {
      await sendPlist(c, { Command: 'Marco', Interval: 10 });
      assert.deepStrictEqual(await recvPlist(c), { Command: 'Polo' });
      await sendPlist(c, { Command: 'SleepyTime' });
    }
  }
  async afc(c) {
    const handles = new Map();
    let next = 1;
    for (;;) {
      let head;
      try { head = await c.readExact(40, 2); } catch (e) { return; }
      assert.strictEqual(head.subarray(0, 8).toString(), 'CFA6LPAA');
      const entire = Number(head.readBigUInt64LE(8)), thisLen = Number(head.readBigUInt64LE(16));
      const packet = Number(head.readBigUInt64LE(24)), op = Number(head.readBigUInt64LE(32));
      const hp = await c.readExact(thisLen - 40), data = entire > thisLen ? await c.readExact(entire - thisLen) : Buffer.alloc(0);
      const str = b => b.subarray(0, b.indexOf(0)).toString();
      const reply = (rop, body = Buffer.alloc(0)) => {
        const h = Buffer.alloc(40);
        Buffer.from('CFA6LPAA').copy(h);
        h.writeBigUInt64LE(BigInt(40 + body.length), 8); h.writeBigUInt64LE(40n, 16);
        h.writeBigUInt64LE(BigInt(packet), 24); h.writeBigUInt64LE(BigInt(rop), 32);
        return c.writeAll(Buffer.concat([h, body]));
      };
      const status = code => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(code)); return reply(1, b); };
      if (op === 0x09) { const p = str(hp); if (this.dirs.has(p)) await status(16); else { this.dirs.add(p); await status(0); } }
      else if (op === 0x03) {
        const names = [...this.files.keys()].filter(p => p.startsWith(str(hp) + '/')).map(p => p.slice(p.lastIndexOf('/') + 1));
        await reply(2, Buffer.from(['.', '..', ...names, ''].join('\0')));
      } else if (op === 0x08) { this.files.delete(str(hp)); await status(0); }
      else if (op === 0x0D) {
        const mode = Number(hp.readBigUInt64LE(0)), p = str(hp.subarray(8));
        if (mode === 3) this.files.set(p, Buffer.alloc(0));
        if (!this.files.has(p)) { await status(8); continue; }
        const h = next++; handles.set(h, { p, pos: 0 });
        const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(h)); await reply(0x0E, b);
      } else if (op === 0x10) {
        const h = handles.get(Number(hp.readBigUInt64LE(0)));
        this.files.set(h.p, Buffer.concat([this.files.get(h.p), data])); await status(0);
      } else if (op === 0x0F) {
        const h = handles.get(Number(hp.readBigUInt64LE(0))), n = Number(hp.readBigUInt64LE(8));
        const f = this.files.get(h.p), b = f.subarray(h.pos, h.pos + n); h.pos += b.length; await reply(2, b);
      } else if (op === 0x14) { handles.delete(Number(hp.readBigUInt64LE(0))); await status(0); }
      else await status(1);
    }
  }
}

test('install: AFC upload in 1 MiB writes, progress, installd, staging removed', async () => {
  const phone = new Phone();
  const ipa = path.join(process.env.SIBOOTX_HOME, 'app.ipa');
  const body = require('crypto').randomBytes(3 * (1 << 20) + 12345);
  fs.writeFileSync(ipa, body);
  const seen = [];
  await services.install(phone.session(), ipa, (s, p) => seen.push(s + ' ' + p));
  assert.strictEqual(phone.installed.length, 1);
  assert.ok(phone.installed[0].equals(body));
  assert.deepStrictEqual(seen.filter(s => s.startsWith('Installing')), ['Installing 10', 'Installing 50', 'Installing 90']);
  assert.strictEqual(seen.filter(s => s.startsWith('Sending')).pop(), 'Sending 100');
  await new Promise(r => setTimeout(r, 20));
  assert.strictEqual([...phone.files.keys()].length, 0, 'staging file removed');
  assert.ok(phone.dirs.has('/PublicStaging'));
});

test('a lost answer to an install keeps the package, and a later clean-up takes only ours', async () => {
  const phone = new Phone();
  phone.loseAnswer = true;
  phone.files.set('/PublicStaging/sibootx-old.ipa', Buffer.from('x'));
  phone.files.set('/PublicStaging/other.ipa', Buffer.from('x'));
  const ipa = path.join(process.env.SIBOOTX_HOME, 'lost.ipa');
  fs.writeFileSync(ipa, 'app');
  await assert.rejects(services.install(phone.session(), ipa, () => {}), services.InstallUnconfirmed);
  assert.strictEqual(phone.installed.length, 1);
  const left = [...phone.files.keys()];
  assert.strictEqual(left.length, 2, 'the one iOS may still be reading, and the other tool’s');
  assert.ok(!left.includes('/PublicStaging/sibootx-old.ipa'));
  await services.clearStaging(phone.session());
  assert.deepStrictEqual([...phone.files.keys()], ['/PublicStaging/other.ipa']);
});

test('AFC read, missing file is an AFC error', async () => {
  const phone = new Phone();
  phone.files.set('/x', Buffer.alloc(600 * 1024, 7));
  const afc = await services.Afc.open(phone.session());
  try {
    const got = await afc.readFile('/x', 1 << 20);
    assert.strictEqual(got.length, 600 * 1024);
    await assert.rejects(afc.readFile('/missing', 10), /AFC error 8/);
  } finally { afc.close(); }
});

test('installed apps, profiles, heartbeat', async () => {
  const phone = new Phone();
  const apps = await services.installedApps(phone.session());
  assert.deepStrictEqual(apps.map(a => a.CFBundleIdentifier), ['a.b', 'c.d']);
  await services.installProfile(phone.session(), Buffer.from('profile'));
  assert.deepStrictEqual(await services.installProfiles(phone.session(), [Buffer.from('p2'), Buffer.from('p3')]), ['', '']);
  const list = await services.profiles(phone.session());
  assert.deepStrictEqual(list.map(x => x.toString()), ['profile', 'p2', 'p3']);
  await services.heartbeat(phone.session(), new Event());
  assert.ok(!phone.log.some(l => l.startsWith('error')), phone.log.join(', '));
});
