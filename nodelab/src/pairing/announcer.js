'use strict';
// One pairing: announce siboot X as a pairable host, wait for the device to
// tap "Pair with siboot X", run pair-setup. Port of
// ashell/sibootx/pairing/announcer.py, whose header says what every rule is
// for: a fresh host identity each time; TTL 120 s, sent every second for as
// long as it waits (mDNSResponder takes a response that didn't come as a
// multicast only within 2 s of the first query of a question it has just
// opened, whenever Settings' Developer Mode page opens); goodbyes at the end and for what the last
// run left announced (live.json); the code made at M1; a suspension noticed
// (a second that took far longer) and every socket made again after it.
//
// Here it runs on Node's event loop: a 200 ms tick sends and renews, the
// listener's 'connection' event takes the device, a 1 s watch notices
// suspensions.

const fs = require('fs');
const net = require('net');
const path = require('path');
const crypto = require('crypto');
const host = require('./host');
const identity = require('./identity');
const mdns = require('./mdns');
const netinfo = require('./netinfo');
const ways = require('./ways');
const sock = require('../sock');

const FAST_FOR = 30.0;
const SERVICE = identity.SERVICE_TYPE + '.local';

function newCode() { return String(crypto.randomInt(1000000)).padStart(6, '0'); }
const nowSec = () => Date.now() / 1000;

/** A TCP listener on every address (dual-stack where there is IPv6), on
 * `prefer` while it's free, else on a random port from 49200 to 61199. */
async function listen(prefer = null, onConnection = () => {}) {
  let last = null;
  for (let i = 0; i < 30; i++) {
    const port = prefer && i === 0 ? prefer : 49200 + crypto.randomInt(12000);
    for (const hostAddr of ['::', '0.0.0.0']) {
      const server = net.createServer({ noDelay: true }, onConnection);
      try {
        await new Promise((resolve, reject) => {
          server.once('error', reject);
          server.listen({ port, host: hostAddr, ipv6Only: false, backlog: 4, exclusive: true }, () => {
            server.removeListener('error', reject);
            resolve();
          });
        });
        return server;
      } catch (e) {
        last = e;
        try { server.close(); } catch (_) { /* never listened */ }
      }
    }
  }
  throw new Error('cannot listen: ' + ways.errText(last));
}

/** state: starting → announcing → connected → code → paired, or failed /
 * stopped / wrong. Callbacks: onState(state, text), onLog(text),
 * onSuspend(seconds). */
class Announcer {
  constructor(dataDir, { name = 'siboot X', wayIds = ways.DEFAULT, ttl = 120, interval = 1.0, onState = null,
    onLog = null, netInfo = null, onSuspend = null, target = null, other = false } = {}) {
    this.dir = dataDir; this.name = name; this.wayIds = [...wayIds]; this.ttl = ttl; this.interval = interval;
    this.target = target || null;     // another iPhone's address, announced to as well (ways.TARGET)
    if (this.target && !this.wayIds.includes(ways.TARGET)) this.wayIds.push(ways.TARGET);
    // Another iPhone: every address of the subnet too (ways.OTHER).
    if (other && !this.wayIds.includes(ways.OTHER)) this.wayIds.push(ways.OTHER);
    this.peerIp = '';                 // where the device that paired connected from
    this.onState = onState || (() => {}); this.log = onLog || (() => {}); this.onSuspend = onSuspend || (() => {});
    this.info = netInfo;
    this.state = 'starting'; this.code = ''; this.tries = 0; this.peer = null; this.record = null; this.error = '';
    this.ways = []; this.listener = null; this.ann = null; this.identity = null;
    this.stopped = false; this.started = 0; this.fastSince = 0; this.label = '';
    this.sentOnce = false; this.renew = false; this.nextRenew = 0; this.due = 0; this.misses = 0;
    this.timers = []; this.busy = false; this.sessions = new Set();
    this.finished = new Promise(resolve => { this.finish = resolve; });
  }

  set(state, text = '') { this.state = state; try { this.onState(state, text); } catch (e) { this.log('state handler: ' + e.message); } }

  async netNow() { return new ways.Net(this.info || await netinfo.discover(), this.target); }

  // -- start ------------------------------------------------------------------

  async start() {
    fs.mkdirSync(this.dir, { recursive: true });
    await this.sweep();
    const n = await this.netNow();
    if (!n.ip && !n.v6Alone.length) return this.fail('no Wi-Fi address: join Wi-Fi');
    this.ways = await this.openWays(n);
    if (!this.ways.length) return this.fail('no way to announce on this network');
    this.identity = identity.HostIdentity.generate();
    this.listener = await listen(null, c => this.connection(c));
    this.watchListener();
    this.label = 'sibootx-' + this.identity.identifier.toLowerCase().replace(/-/g, '').slice(0, 8) + '.local';
    this.announcement(n, this.listener.address().port);
    this.started = this.fastSince = nowSec();
    this.log('announcing “' + this.name + '” on port ' + this.ann.port + ' through ' + this.ways.map(w => w.id).join(', ') +
      '; A ' + (n.ip || n.v6Alone.join(', ')) + ', TTL ' + this.ttl + ' s');
    this.set('announcing');
    this.timers.push(setInterval(() => this.tick(), 200));
    let last = nowSec();
    this.timers.push(setInterval(() => {
      const now = nowSec();
      if (now - last > 3.5) {
        const gone = now - last - 1;
        this.log('Node.js Lab was suspended for ' + Math.round(gone) + ' s: nothing was announced meanwhile');
        this.renew = true;
        try { this.onSuspend(gone); } catch (e) { /* the page's business */ }
      }
      last = now;
    }, 1000));
    this.tick();
    return true;
  }

  fail(why) {
    this.error = why;
    this.set('failed', why);
    this.finish(this.state);
    return false;
  }

  async openWays(n) {
    const opened = [];
    for (const id of [...new Set([...this.wayIds, ...(n.v6Alone.length ? [ways.V6_GLOBAL] : [])])]) {
      const w = new ways.Way(n, id);
      try { await w.open(); opened.push(w); } catch (e) {
        this.log('way ' + id + ' not used: ' + (e.noDestination ? e.message : ways.errText(e)));
      }
    }
    return opened;
  }

  announcement(n, port) {
    this.ann = new mdns.Announcement(SERVICE, this.identity.identifier, this.label, n.ip ? [n.ip] : [], port,
      this.identity.txt(this.name), n.v6Alone);
    this.remember();
  }

  watchListener() {
    // iOS takes a suspended app's sockets: a listener that errors is made again.
    this.listener.on('error', e => {
      this.log('the listener failed (' + ways.errText(e) + '): making it again');
      this.renew = true;
    });
  }

  // -- the loop -------------------------------------------------------------------

  async send(ttl) {
    const packet = this.ann.packet(ttl);
    let through = false;
    for (const w of this.ways) {
      const before = w.sent;
      const err = await w.send(packet);
      through = through || w.sent > before;
      if (err && w.failed === 1) this.log('way ' + w.id + ': ' + err);
    }
    if (through) this.sentOnce = true;
    return through;
  }

  async tick() {
    if (this.busy || this.stopped) return;
    this.busy = true;
    try {
      const now = nowSec();
      if (this.renew && now >= this.nextRenew) {
        this.renew = false;
        this.nextRenew = now + 3.0;
        if (await this.reopen()) this.due = 0; else this.renew = true;
      }
      if (!this.stopped && now >= this.due) {
        if (await this.send(this.ttl)) this.misses = 0;
        else if (this.sentOnce) {
          this.misses += 1;
          if (this.misses === 3) {
            this.log('3 announcements in a row got nowhere: making the sockets again');
            this.renew = true;
          }
        }
        this.due = now + (now - this.fastSince < FAST_FOR ? 1.0 : this.interval);
      }
    } catch (e) {
      this.log('announcing: ' + e.message);
    } finally {
      this.busy = false;
    }
  }

  /** Every socket made again: the same name and identity, on the same port
   * while it's free, announced every second again. false when it can't be yet. */
  async reopen() {
    const n = await this.netNow();
    const there = n.ip || n.v6Alone.length;
    const fresh = there ? await this.openWays(n) : [];
    if (!fresh.length) {
      this.log("can't announce again yet: " + (there ? 'no way opens' : 'no Wi-Fi address'));
      return false;
    }
    for (const w of this.ways) w.close();
    this.ways = fresh;
    const old = this.listener;
    await new Promise(resolve => old.close(() => resolve()));
    try {
      this.listener = await listen(this.ann.port, c => this.connection(c));
      this.watchListener();
    } catch (e) {
      this.log("can't listen again yet: " + e.message);
      this.listener = old;
      return false;
    }
    this.announcement(n, this.listener.address().port);
    this.fastSince = nowSec();
    this.log('announcing again on port ' + this.ann.port + ' through ' + this.ways.map(w => w.id).join(', ') + '; A ' + (n.ip || n.v6Alone.join(', ')));
    return true;
  }

  issue() {
    this.code = newCode();
    this.tries += 1;
    this.log('pairing code made (try ' + this.tries + ')');
    this.set('code', this.code);
    return this.code;
  }

  connection(socket) {
    if (this.stopped) { socket.destroy(); return; }
    const ip = peerAddress(socket.remoteAddress);
    this.log('the device connected from ' + ip);
    this.set('connected');
    socket.setNoDelay(true);
    const conn = new sock.Conn(socket);
    this.sessions.add(socket);
    const h = new host.PairableHost(conn, this.identity, this.name, this.log);
    h.accept(() => this.issue()).then(peer => this.paired(peer, ip), e => {
      if (e instanceof host.WrongCode) {
        this.log('wrong code typed on the device; the next try gets a new one');
        this.set('wrong');
      } else {
        this.log('connection ended: ' + e.message);
        if (['connected', 'code'].includes(this.state)) this.set('announcing');
      }
    }).finally(() => {
      this.sessions.delete(socket);
      conn.close();
    });
  }

  paired(peer, ip = '') {
    this.peer = peer;
    this.peerIp = ip;
    this.record = new identity.PairingRecord(this.identity, peer);
    this.log('paired with ' + peer.name + ' (' + peer.model + ') in ' + (nowSec() - this.started).toFixed(1) + ' s');
    this.set('paired', peer.name);
    this.stop();
  }

  // -- the end --------------------------------------------------------------------------

  /** Withdraws the announcement and closes everything; resolves to the final state. */
  async stop() {
    if (this.stopped) return this.finished;
    this.stopped = true;
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    while (this.busy) await new Promise(r => setTimeout(r, 20));
    if (this.ann) { for (let i = 0; i < 2; i++) await this.send(0); }
    for (const w of this.ways) w.close();
    if (this.listener) await new Promise(r => this.listener.close(() => r()));
    for (const s of this.sessions) s.destroy();
    this.forget();
    this.log('announcement withdrawn');
    if (!['paired', 'failed'].includes(this.state)) this.set('stopped');
    this.finish(this.state);
    return this.finished;
  }

  wait() { return this.finished; }

  // -- what an earlier start left announced ---------------------------------------------

  live() { return path.join(this.dir, 'live.json'); }

  remember() {
    const a = this.ann;
    try {
      fs.writeFileSync(this.live(), JSON.stringify({ service: a.service, instance: a.instance, host: a.host,
        addresses: a.addresses, addresses6: a.addresses6, port: a.port, txt: a.txt, ways: this.ways.map(w => w.id) }));
    } catch (e) { /* not fatal */ }
  }

  forget() { try { fs.unlinkSync(this.live()); } catch (e) { /* none */ } }

  /** Goodbyes for a name the last run left announced. */
  async sweep() {
    let r;
    try { r = JSON.parse(fs.readFileSync(this.live(), 'utf8')); } catch (e) { return; }
    try {
      const a = new mdns.Announcement(r.service, r.instance, r.host, r.addresses, r.port, r.txt.map(kv => [kv[0], kv[1]]),
        r.addresses6 || []);
      const n = await this.netNow();
      // Every address of the subnet only when that run announced to them.
      for (const id of new Set([...(r.ways || []), ...Object.keys(ways.WAYS).filter(w => w !== ways.OTHER)])) {
        if (!ways.WAYS[id]) continue;
        const w = new ways.Way(n, id);
        try { await w.open(); } catch (e) { continue; }
        for (let i = 0; i < 2; i++) await w.send(a.packet(0));
        w.close();
      }
      const txt = new Map(a.txt);
      this.log('withdrew “' + (txt.get('name') || a.instance) + '”, left announced by an earlier run');
    } catch (e) {
      this.log('the earlier announcement could not be withdrawn: ' + e.message);
    }
    this.forget();
  }
}

/** A connecting device's address as plain IPv4 when it is one (the dual-stack listener gives ::ffff:a.b.c.d). */
function peerAddress(addr) {
  addr = String(addr || '').split('%')[0];
  return addr.toLowerCase().startsWith('::ffff:') && addr.includes('.') ? addr.slice(7) : addr;
}

module.exports = { FAST_FOR, SERVICE, newCode, listen, Announcer, peerAddress };
