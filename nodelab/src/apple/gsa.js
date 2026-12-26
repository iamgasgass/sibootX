'use strict';
// GrandSlam (gsa.apple.com): URL bag, SRP-6a sign-in (s2k / s2k_fo), the
// second factor (trusted devices, or a trusted number texted or called), and
// the Xcode app token the developer services take. The password never leaves
// this device: it only feeds PBKDF2 and the SRP proof. Port of
// ashell/sibootx/apple/gsa.py (request shapes from nab138/isideload, MIT).

const crypto = require('../crypto');
const http = require('../http');
const plist = require('../plist');
const srp = require('../srp');
const state = require('../state');
const { line: log } = require('../log');
const { sleep, Lock } = require('../util');
const anisette = require('./anisette');
const clientconfig = require('./clientconfig');

const URL_BAG = 'https://gsa.apple.com/grandslam/GsService2/lookup';
const SERVER_LIST = 'https://servers.sidestore.io/servers.json';

/** GrandSlam's client: a fresh connection per request (GSA has answered reused ones with 5xx). */
function httpClient() { return new http.Client({ timeout: 60000, fresh: true }); }

class LoginError extends Error {
  constructor(detail, message) { super(message === undefined ? detail : message); this.detail = detail; }
}
class WrongPassword extends LoginError {
  /** -20970 answers the first request, which carries the address and not the password (SideInstaller 2.7.1). */
  constructor(d) {
    super(d, d.startsWith('-20970')
      ? `Apple turned this sign-in down before checking the password (${d}). Check the Apple ID's email address for a typo. `
        + "If it's right, the cause is most likely on Apple's side: a new password or more attempts won't help, and too many can lock the account. Try again later"
      : 'Apple rejected the email or password (' + d + '). If they are right, Apple may be limiting sign-ins: wait a while');
  }
}
class IdentityRefused extends LoginError {
  constructor(d) { super(d, 'Apple refused the sign-in identity (' + d + ')'); }
}
/** -29004, "possible environment mismatch": since December 2026 Apple turns down most new anisette
 *  identities before it looks at the Apple ID, and never takes one it has turned down (SideInstaller 2.7.0). `picked`:
 *  only the engine or the server chosen in Settings was tried. */
class IdentityMismatch extends IdentityRefused {
  constructor(d, picked = false) {
    super(d);
    if (picked && anisette.onDevice()) {
      this.message = `Apple refused ${MAX_ON_DEVICE} new anisette identities made on this iPhone (error -29004, “possible environment `
        + "mismatch”) before checking your password. It isn't about your Apple ID or your password: Apple takes only a few "
        + 'new identities, at random. Try again: siboot X goes on with new ones, and the first one Apple takes is kept.';
      return;
    }
    this.message = "Apple refused the sign-in before checking your password (error -29004, “possible environment mismatch”). "
      + "It isn't about your Apple ID or your password: Apple didn't accept the device details the anisette server sent. "
      + 'Try again later, or pick another server in Settings › Anisette server.'
      + (picked ? ' Only the server picked there was tried. Choose Auto to let siboot X try the servers when one fails.' : '');
  }
}
// How many identities a sign-in offers Apple through one server before it gives up on -29004, and on how many servers:
// Apple took one new identity in twelve on 2026-12-25 (one in two the day before), so twenty on each of two servers all
// fail about once in 30 sign-ins (SideInstaller 2.7.1). Each takes 3 to 4 seconds.
const MAX_IDENTITIES = 20;
const MAX_MISMATCHED = 2;
// On this iPhone's own engine, which has no second server to go on with and asks nobody but Apple: on 2026-12-26 Apple
// took 3 of 93 new identities, so twenty failed about every second time. A hundred fail about once in 25; the average is
// two minutes.
const MAX_ON_DEVICE = 100;
/** The app the password exchange (`init`, `complete`) says it comes from: since 2026-12-25 Apple answers an `init` that
 *  names none with -20970, whatever the address (SideInstaller 2.7.1). The other requests are read without a name. */
const APP_HEADERS = { 'X-Apple-I-Client-Bundle-Id': 'com.iamgasgass.sibootx', 'X-Apple-Client-App-Name': 'siboot X' };
/** gsa.apple.com didn't answer its first request, which uses no anisette data: every server would fail it the same way. */
class AppleUnreachable extends Error {}
class ServiceRefused extends LoginError {
  constructor(d) { super(d, "Apple's sign-in server refused every client siboot X can claim to be (" + d + '). Try again later or update siboot X'); }
}
class NoCode extends LoginError {
  constructor(d) { super(d, 'Apple could not send a verification code (' + d + '). Add a trusted phone number at account.apple.com, or wait a while and try again'); }
}
class Stop extends LoginError {}
class Cancelled extends LoginError { constructor() { super('', 'sign-in cancelled'); } }
class Other extends LoginError {}
/** Apple answered the token request and refused it. */
class TokenRefused extends Other {}
/** Apple refused the saved sign-in: only signing in again helps. */
class SessionEnded extends LoginError {
  constructor(why) { super(`Apple ended the saved sign-in (${why}). Try again: siboot X asks for the password.`); }
}

const isDict = plist.isDict;
const isInt = v => (typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint';
const str = (d, k) => (isDict(d) && typeof d[k] === 'string' ? d[k] : '');
const bytes = (d, k) => (isDict(d) && Buffer.isBuffer(d[k]) ? Buffer.from(d[k]) : Buffer.alloc(0));

function check(response) {
  const status = isDict(response.Status) ? response.Status : {};
  const code = isInt(status.ec) ? Number(status.ec) : 0;
  if (code === 0) return;
  const what = code + ' ' + (status.em || '');
  log('gsa: Apple answered ' + what);
  if ([-20101, -20970, -22406].includes(code)) throw new WrongPassword(what);
  if (code === -29004) throw new IdentityMismatch(what);
  if ([-80045, -80046, -23782, -22410].includes(code)) throw new IdentityRefused(what);
  if (code === -20209) throw new Stop('Apple locked this Apple Account for security reasons (' + what + '); unlock it at iforgot.apple.com');
  throw new Other('Apple error ' + what);
}

function requestBody(request) { return { Header: { Version: '1.0.1' }, Request: request }; }

/** A plist dictionary, also when Apple sends a bare <dict> without the <plist> root. */
function barePlist(data) {
  let buf = Buffer.isBuffer(data) ? data : Buffer.from(data || '');
  const text = buf.toString('utf8').trim();
  if (text.startsWith('<dict')) buf = Buffer.from('<plist version="1.0">' + text + '</plist>', 'utf8');
  let d;
  try { d = plist.loads(buf); } catch (e) { return null; }
  return isDict(d) ? d : null;
}

class GrandSlam {
  static async open(server, adv, claim) {
    const gs = new GrandSlam();
    gs.http = httpClient();
    const a = anisette.Anisette.forClaim(server, adv, claim);
    if (a === null) throw new Error(server + ' cannot sign in as ' + claim);
    gs.anisette = a;
    gs.lock = new Lock();
    gs.info = a.info;
    gs.recent = null;
    let bag;
    try {
      const r = await gs.http.get(URL_BAG, { headers: gs.baseHeaders(false) });
      bag = plist.loads(await r.read());
    } catch (e) {
      if (e instanceof http.HttpError) throw new AppleUnreachable('gsa.apple.com: ' + e.message);
      throw new Error('URL bag: ' + e.message);
    }
    const urls = isDict(bag) ? bag.urls : null;
    if (!isDict(urls)) throw new Error('URL bag without urls');
    gs.bag = urls;
    return gs;
  }

  baseHeaders(asJson) {
    const kind = asJson ? 'application/json' : 'text/x-xml-plist';
    return new http.Headers([['Content-Type', kind], ['Accept', kind], ['X-Mme-Client-Info', this.info.client_info],
      ['User-Agent', this.info.user_agent], ['X-Xcode-Version', this.info.xcode || clientconfig.XCODE], ['X-Apple-App-Info', 'com.apple.gs.xcode.auth']]);
  }

  url(key) {
    const v = this.bag[key];
    if (typeof v !== 'string') throw new Error("Apple's URL bag has no " + key);
    return v;
  }

  async plistPost(url, body, extra = null) {
    const headers = this.baseHeaders(false);
    if (extra) headers.update(extra);
    const data = plist.dumpsXml(body);
    let r, text;
    // A 429 is often momentary: ask again after 2 s and 5 s.
    for (const delay of [2, 5, null]) {
      try {
        r = await this.http.post(url, { headers, body: data });
        text = await r.read();
      } catch (e) {
        if (e instanceof http.HttpError) throw new Error(e.message);
        throw e;
      }
      if (r.status === 429 && delay !== null) {
        log('gsa: 429 from Apple; asking again in ' + delay + ' s');
        await sleep(delay * 1000);
        continue;
      }
      break;
    }
    if (!r.ok) {
      const d = barePlist(text);
      if (d && isDict(d.Response) && 'Status' in d.Response) {
        log('gsa: HTTP ' + r.status + ' with a Status');
        return d.Response;
      }
      throw new Error('HTTP ' + r.status + ' from Apple: ' + text.subarray(0, 200).toString('utf8'));
    }
    const d = barePlist(text);
    if (d === null) throw new Error('Apple answered with something that is not a plist: ' + text.subarray(0, 200).toString('utf8'));
    return isDict(d.Response) ? d.Response : d;
  }

  headers() { return this.lock.run(() => this.anisette.headers(this.http, this)); }

  /** Headers for the developer services, reused for 30 s. */
  portalHeaders() {
    return this.lock.run(async () => {
      if (this.recent && Date.now() - this.recent[0] < 30000) return this.recent[1];
      const h = await this.anisette.headers(this.http, this);
      this.recent = [Date.now(), h];
      return h;
    });
  }

  resync(sim) { return this.lock.run(() => this.anisette.headers(this.http, this, sim)); }
}

/** What a signed-in account keeps (no password). */
class Account {
  constructor(email = '', adsid = '', idmsToken = '', sessionKey = Buffer.alloc(0), c = Buffer.alloc(0), firstName = '',
    lastName = '', xcodeToken = '', xcodeExpiryMs = 0) {
    Object.assign(this, { email, adsid, idmsToken, sessionKey, c, firstName, lastName, xcodeToken, xcodeExpiryMs });
  }

  save() {
    const d = { email: this.email, adsid: this.adsid, GsIdmsToken: this.idmsToken, sk: this.sessionKey, c: this.c,
      firstName: this.firstName, lastName: this.lastName, xcodeToken: this.xcodeToken, xcodeExpiry: Math.trunc(Number(this.xcodeExpiryMs)) };
    state.writePrivate(state.path('account.plist'), plist.dumpsXml(d));
  }

  static load() {
    let d;
    try { d = plist.loads(require('fs').readFileSync(state.path('account.plist'))); } catch (e) { return null; }
    if (!isDict(d)) return null;
    const a = new Account(str(d, 'email'), str(d, 'adsid'), str(d, 'GsIdmsToken'), bytes(d, 'sk'), bytes(d, 'c'),
      str(d, 'firstName'), str(d, 'lastName'), str(d, 'xcodeToken'), isInt(d.xcodeExpiry) ? Number(d.xcodeExpiry) : 0);
    return a.email ? a : null;
  }

  /** Apple refused this sign-in: its tokens go, the email stays for the next one, which asks for the password. */
  end() {
    this.xcodeToken = ''; this.xcodeExpiryMs = 0; this.idmsToken = '';
    try { this.save(); } catch (e) { /* in memory */ }
  }

  tokenFresh() { return this.xcodeExpiryMs > Date.now() + 10 * 60 * 1000; }
}

const sessionHmac = (key, label) => crypto.hmac('sha256', key, Buffer.from(label));

function gsaFailure(e) {
  const text = e.message;
  if (text.includes('HTTP 503')) return new ServiceRefused('HTTP 503');
  if (text.includes('HTTP 429')) return new Stop('Apple is limiting sign-ins for this account or network. Wait a while: every attempt can extend the wait');
  return new Other(text);
}

/** The resync data (base64) of a response whose Status asks for an anisette resync (hsc 434). */
function resyncSim(response) {
  const status = response.Status;
  if (!isDict(status) || Number(status.hsc) !== 434) return null;
  const v = status['X-Apple-I-MD-DATA'];
  if (typeof v === 'string') return v;
  if (Buffer.isBuffer(v)) return v.toString('base64');
  return null;
}

async function post(gs, url, body, extra = null) {
  try { return await gs.plistPost(url, body, extra); } catch (e) {
    if (e instanceof LoginError) throw e;
    throw gsaFailure(e);
  }
}

async function other(f) {
  try { return await f(); } catch (e) {
    if (e instanceof LoginError) throw e;
    throw new Other(e.message);
  }
}

/** Ends in ['logged_in', spd], ['devices', spd, sent] or ['phone', spd]. */
async function srpLogin(gs, email, password) {
  const url = await other(() => gs.url('gsService'));
  let headers = await other(() => gs.headers());
  const client = new srp.Client(srp.GRANDSLAM);
  const init = h => requestBody({ A2k: client.public(), cpd: h.cpd(), o: 'init', ps: ['s2k', 's2k_fo'], u: email });

  let r1 = await post(gs, url, init(headers), APP_HEADERS);
  const sim = resyncSim(r1);
  if (sim !== null) {
    log('gsa: Apple asked for an anisette resync (hsc 434)');
    headers = await other(() => gs.resync(sim));
    r1 = await post(gs, url, init(headers), APP_HEADERS);
  }
  check(r1);
  const data = (d, k) => {
    if (!Buffer.isBuffer(d[k])) throw new Other("Apple's answer lacks " + k);
    return d[k];
  };
  const salt = data(r1, 's'), bPub = data(r1, 'B');
  const iterations = r1.i, c = r1.c;
  if (!isInt(iterations) || typeof iterations === 'boolean') throw new Other('no iteration count');
  if (typeof c !== 'string') throw new Other('no c');
  const protocol = typeof r1.sp === 'string' ? r1.sp : 's2k';
  if (!['s2k', 's2k_fo'].includes(protocol)) throw new Other('Apple asked for an unsupported protocol: ' + protocol);
  const digest = crypto.sha256(Buffer.from(password, 'utf8'));
  const pin = protocol === 's2k_fo' ? Buffer.from(digest.toString('hex')) : digest;
  const derived = await new Promise((resolve, reject) => require('crypto').pbkdf2(pin, salt, Number(iterations), 32, 'sha256',
    (e, k) => (e ? reject(e) : resolve(k))));
  const x = srp.xWithoutUser(srp.GRANDSLAM, salt, derived);
  const session = await other(() => client.process(Buffer.from(email, 'utf8'), salt, bPub, x));

  const r2 = await post(gs, url, requestBody({ M1: session.clientProof, c, cpd: headers.cpd(), o: 'complete', u: email }), APP_HEADERS);
  check(r2);
  if (!srp.same(data(r2, 'M2'), session.serverProof)) throw new Other("Apple's server proof did not verify");
  const sealed = data(r2, 'spd');
  // isideload keys the session data on S, pysrp-based clients on H(S): whichever opens it.
  let spd = null;
  for (const base of [session.premaster, crypto.sha256(session.premaster)]) {
    try {
      const key = sessionHmac(base, 'extra data key:'), iv = sessionHmac(base, 'extra data iv:').subarray(0, 16);
      spd = barePlist(crypto.pkcs7Unpad(crypto.aesCbc(key, iv, sealed, false)));
    } catch (e) { spd = null; }
    if (spd !== null) break;
  }
  if (spd === null) throw new Other("cannot decrypt Apple's session data");
  const status = isDict(r2.Status) ? r2.Status : {};
  const au = status.au;
  if (au === 'trustedDeviceSecondaryAuth') { log('gsa: Apple asks for a code from the trusted devices'); return ['devices', spd, false]; }
  if (au === 'secondaryAuth') { log('gsa: Apple asks for a code by phone'); return ['phone', spd]; }
  if (au === 'repair') { log('gsa: no second factor on this Apple ID (repair)'); return ['logged_in', spd]; }
  if (au !== undefined && au !== null) log('gsa: unknown extra step ' + au + '; continuing');
  if (Number(status.hsc) === 409) { log('gsa: Apple sent a code to the trusted devices (hsc 409)'); return ['devices', spd, true]; }
  return ['logged_in', spd];
}

async function secondFactorHeaders(gs, spd, asJson) {
  const a = await other(() => gs.headers());
  const h = gs.baseHeaders(asJson);
  h.update(a.pairs());
  h.set('X-Apple-Identity-Token', Buffer.from(str(spd, 'adsid') + ':' + str(spd, 'GsIdmsToken'), 'utf8').toString('base64'));
  h.set('X-Apple-I-MD-RINFO', a.routingInfo);
  return h;
}

const DEVICES = ['devices'];
const isDevices = way => way[0] === 'devices';

/** The account's ways to get a code: trusted numbers [[id, shown, callsOnly]] and noDevices. */
class Ways { constructor(numbers = [], noDevices = false) { this.numbers = [...numbers]; this.noDevices = noDevices; } }

function waysOf(reply) {
  const numbers = [];
  const listed = isDict(reply) ? reply.trustedPhoneNumbers : null;
  for (const n of Array.isArray(listed) ? listed : []) {
    if (isDict(n) && isInt(n.id) && typeof n.id !== 'boolean' && n.id >= 0) {
      const shown = typeof n.numberWithDialCode === 'string' ? n.numberWithDialCode : 'your trusted number';
      numbers.push([Number(n.id), shown, n.pushMode === 'voice']);
    }
  }
  return new Ways(numbers, isDict(reply) && reply.noTrustedDevices === true);
}

async function json(resp) {
  try {
    const raw = await resp.read();
    const v = JSON.parse(raw.length ? raw.toString('utf8') : 'null');
    return isDict(v) ? v : {};
  } catch (e) { return {}; }
}

async function accountWays(gs, spd) {
  let r;
  try { r = await gs.http.get('https://gsa.apple.com/auth', { headers: await secondFactorHeaders(gs, spd, true) }); } catch (e) {
    if (e instanceof LoginError) throw e;
    throw new Other(e.message);
  }
  const reply = await json(r);
  const ways = waysOf(reply);
  log('gsa: the account\'s ways (' + r.status + '): ' + ways.numbers.length + ' trusted number(s), trusted devices ' +
    (ways.noDevices ? 'none' : 'maybe') + ', type ' + (reply.authenticationType === undefined ? '?' : reply.authenticationType));
  return ways;
}

/** Apple's first `serviceErrors` entry: [code, words] or null. */
function serviceError(reply) {
  const errors = isDict(reply) ? reply.serviceErrors : null;
  if (!Array.isArray(errors) || !errors.length || !isDict(errors[0])) return null;
  const e = errors[0];
  const text = k => (typeof e[k] === 'string' ? e[k] : '');
  return [text('code'), [text('title'), text('message')].filter(Boolean).join(': ')];
}

/** Asks Apple to send a code `way`: [null, way] when one is on its way, else [why, way]. */
async function sendCode(gs, spd, way) {
  try {
    if (isDevices(way)) {
      const r = await gs.http.get(gs.url('trustedDeviceSecondaryAuth'), { headers: await secondFactorHeaders(gs, spd, false) });
      await r.read().catch(() => {});
      log('gsa: code to the trusted devices requested (' + r.status + ')');
      return [null, way];
    }
    let [, number] = way;
    const call = way[2];
    const mode = call ? 'voice' : 'sms';
    for (const retried of [false, true]) {
      const r = await gs.http.put('https://gsa.apple.com/auth/verify/phone', { headers: await secondFactorHeaders(gs, spd, true),
        json: { phoneNumber: { id: number }, mode } });
      const reply = await json(r);
      const error = serviceError(reply);
      log('gsa: code by ' + mode + ' to number ' + number + ' requested (' + r.status + ')' + (error ? ': ' + error[0] + ' ' + error[1] : ''));
      way = ['phone', number, call];
      if (r.status >= 200 && r.status < 300) return [null, way];
      if (r.status === 412) {
        const listed = waysOf(reply).numbers;
        const theirs = listed.length ? listed[0][0] : null;
        if (theirs !== null && theirs !== number && !retried) { number = theirs; continue; }
        return [null, way];
      }
      if (error && ['-22979', '-22981'].includes(error[0])) return [null, way];
      return [error ? error[0] + ' ' + error[1] : 'HTTP ' + r.status, way];
    }
    return [null, way];
  } catch (e) {
    if (e instanceof LoginError) throw e;
    throw new Other(e.message);
  }
}

/** Whether Apple takes `code` for `way` (false: a wrong code). */
async function checkCode(gs, spd, way, code) {
  try {
    if (isDevices(way)) {
      const h = await secondFactorHeaders(gs, spd, false);
      h.set('security-code', code);
      const reply = barePlist(await (await gs.http.get(gs.url('validateCode'), { headers: h })).read()) || {};
      try { check(reply); return true; } catch (e) {
        if (e instanceof Other && e.message.includes('-21669')) return false;
        throw e;
      }
    }
    const [, number, call] = way;
    const r = await gs.http.post('https://gsa.apple.com/auth/verify/phone/securitycode', { headers: await secondFactorHeaders(gs, spd, true),
      json: { securityCode: { code }, phoneNumber: { id: number }, mode: call ? 'voice' : 'sms' } });
    const reply = await json(r);
    if (r.status >= 200 && r.status < 300) return true;
    const error = serviceError(reply);
    if (error && error[0] !== '-21669') throw new Other('Apple refused the code: ' + error[0] + ' ' + error[1]);
    return false;
  } catch (e) {
    if (e instanceof LoginError) throw e;
    throw new Other(e.message);
  }
}

/** What the user is asked: where the code went, and the other ways [[answer, label]]. */
class CodePrompt { constructor(message, options) { this.message = message; this.options = options; } }

function prompt(way, ways, hint = null) {
  const shown = number => { const f = ways.numbers.find(([i]) => i === number); return f ? f[1] : 'your trusted number'; };
  let sent;
  if (isDevices(way)) sent = 'Enter the code Apple sent to your Apple devices.';
  else if (way[2]) sent = 'Apple is calling ' + shown(way[1]) + ': enter the code it reads out.';
  else sent = 'Enter the code Apple texted to ' + shown(way[1]) + '.';
  const options = [];
  for (const [number, label, callsOnly] of ways.numbers) {
    if (!callsOnly) options.push(['text:' + number, 'Text ' + label]);
    options.push(['call:' + number, 'Call ' + label]);
  }
  if (!ways.noDevices) options.push(['devices', 'Send it to my Apple devices']);
  options.push(['again', 'Send the code again']);
  return new CodePrompt(hint ? hint + ' ' + sent : sent, options);
}

/** ['code', digits], ['way', way] or ['again']. */
function answerOf(text) {
  text = String(text).trim();
  const at = text.indexOf(':');
  const kind = at >= 0 ? text.slice(0, at) : text, rest = at >= 0 ? text.slice(at + 1) : '';
  if ((kind === 'text' || kind === 'call') && /^\d+$/.test(rest)) return ['way', ['phone', parseInt(rest, 10), kind === 'call']];
  if (text === 'devices') return ['way', DEVICES];
  if (text === 'again') return ['again'];
  return ['code', text.replace(/[^0-9]/g, '')];
}

/** The second factor, with the other ways on offer. `ask(prompt)` resolves to the answer or null (cancelled). */
async function secondFactor(gs, spd, byPhone, sent, ask) {
  const ways = await accountWays(gs, spd);
  if (!ways.numbers.length && ways.noDevices) throw new NoCode('this Apple ID has no trusted phone number or Apple device');
  let way;
  if (byPhone) {
    const first = ways.numbers.find(n => !n[2]) || ways.numbers[0] || null;
    way = first ? ['phone', first[0], first[2]] : ['phone', 1, false];
  } else way = DEVICES;
  let send = !sent, chosen = false, hint = null;
  for (let i = 0; i < 8; i++) {
    if (send) {
      let why;
      [why, way] = await sendCode(gs, spd, way);
      if (why !== null) {
        if (!chosen) throw new NoCode(why);
        hint = 'Apple did not send it that way (' + why + '): choose another.';
      }
      send = false;
    }
    const answer = await ask(prompt(way, ways, hint));
    hint = null;
    if (answer === null || answer === undefined) throw new Cancelled();
    const a = answerOf(answer);
    if (a[0] === 'way') { way = a[1]; send = true; chosen = true; }
    else if (a[0] === 'again') { send = true; chosen = true; }
    else if (a[1].length === 6) {
      if (await checkCode(gs, spd, way, a[1])) return;
      hint = 'That code was wrong. Try again.';
    } else hint = 'The code has 6 digits.';
  }
  throw new Other('too many tries for the verification code');
}

async function appToken(gs, account) {
  const app = 'com.apple.gs.xcode.auth';
  const headers = await other(() => gs.headers());
  const checksum = crypto.hmac('sha256', account.sessionKey, Buffer.concat([Buffer.from('apptokens'), Buffer.from(account.adsid), Buffer.from(app)]));
  const request = { app: [app], c: account.c, checksum, cpd: headers.cpd(), o: 'apptokens', u: account.adsid, t: account.idmsToken };
  const reply = await post(gs, await other(() => gs.url('gsService')), requestBody(request));
  check(reply);
  const sealed = reply.et;
  if (!Buffer.isBuffer(sealed)) throw new Other('no encrypted token');
  if (sealed.length < 35 || sealed.subarray(0, 3).toString('latin1') !== 'XYZ') throw new Other('unknown app token format');
  let opened;
  try { opened = crypto.aesGcmOpen(account.sessionKey, sealed.subarray(3, 19), sealed.subarray(19), sealed.subarray(0, 3)); } catch (e) {
    throw new Other('cannot decrypt the app token');
  }
  const token = barePlist(opened);
  if (token === null) throw new Other('the app token is not a plist');
  if (Number(token['status-code']) !== 200) throw new TokenRefused('app token refused: ' + JSON.stringify(token, (k, v) => (typeof v === 'bigint' ? String(v) : v)));
  const entry = isDict(token.t) ? token.t[app] : null;
  if (!isDict(entry)) throw new Other('no xcode token');
  account.xcodeToken = typeof entry.token === 'string' ? entry.token : '';
  account.xcodeExpiryMs = isInt(entry.expiry) ? Number(entry.expiry) : 0;
}

/** Full sign-in on one anisette server. */
async function loginOn(gs, email, password, ask) {
  let stage = await srpLogin(gs, email, password);
  for (let i = 0; i < 2; i++) {
    if (stage[0] === 'logged_in') break;
    if (stage[0] === 'devices') await secondFactor(gs, stage[1], false, stage[2], ask);
    else await secondFactor(gs, stage[1], true, false, ask);
    stage = await srpLogin(gs, email, password);
  }
  if (stage[0] !== 'logged_in') throw new Other('Apple kept asking for a second factor');
  const spd = stage[1];
  const account = new Account(email, str(spd, 'adsid'), str(spd, 'GsIdmsToken'), bytes(spd, 'sk'), bytes(spd, 'c'), str(spd, 'fn'), str(spd, 'ln'));
  await appToken(gs, account);
  return account;
}

/** `adv`: what the server advertises, so the sign-in can be used while the server doesn't answer (another of its
 *  library gives the headers). */
function saveRoute(server, claim, adv) {
  try { state.writePrivate(state.path('anisette-server'), server + '\n' + claim + '\n' + JSON.stringify(adv)); } catch (e) { /* next time from the start */ }
}

/** [server, claim] that signed in last, or null. */
function savedRoute() {
  const lines = state.readText('anisette-server').split(/\r?\n/).map(l => l.trim());
  if (!lines.length || !lines[0]) return null;
  const claim = lines.length > 1 && anisette.CLAIMS.includes(lines[1]) ? lines[1] : anisette.ADVERTISED;
  return [lines[0], claim];
}

/** What the server that signed in last advertised then, or null. */
function savedAdvertised() {
  try {
    const adv = JSON.parse(state.readText('anisette-server').split(/\r?\n/)[2]);
    if (typeof adv.client_info === 'string' && adv.client_info && typeof adv.user_agent === 'string') {
      const kept = { client_info: adv.client_info, user_agent: adv.user_agent };
      if (typeof adv.identity === 'string') kept.identity = adv.identity;
      return kept;
    }
  } catch (e) { /* not kept */ }
  return null;
}

/** The server chosen in Options alone; else Auto's order (iLoader X's: the
 * saved server with the rest of its library, lillq's pool, the macOS- and
 * Windows-library servers), then macOS- and Windows-library servers from
 * SideStore's live list. */
async function candidateServers(client) {
  const c = anisette.chosen();
  if (c) return [c];
  const route = savedRoute();
  const out = anisette.candidates(route ? route[0] : null, anisette.failing());
  let listed = [];
  try {
    const v = await (await client.get(SERVER_LIST, { timeout: 10000 })).json();
    listed = (isDict(v) && Array.isArray(v.servers)) ? v.servers : [];
  } catch (e) { listed = []; }
  for (const s of listed) {
    if (isDict(s) && [1, 2].includes(s.kind) && typeof s.address === 'string') {
      const a = s.address.replace(/\/+$/, '');
      if (a.startsWith('https://') && !out.includes(a)) out.push(a);
    }
  }
  return out;
}

/** Signs in through every server and claim in turn until one works (see gsa.py's login). */
async function login(email, password, ask, status, storeClient) {
  email = email.trim().toLowerCase();
  let last = new Other('no anisette server answered');
  const refused = [], noCode = [], mismatched = [];
  let attempts = 0, unreachable = 0;
  const route = savedRoute();
  for (const server of await candidateServers(storeClient)) {
    let adv;
    try { adv = await anisette.advertised(httpClient(), server); } catch (e) {
      log('gsa: ' + e.message);
      anisette.noteAnswer(server, false);
      if (!mismatched.length) last = new Other(e.message);
      continue;
    }
    let claims = server === anisette.ON_DEVICE ? [anisette.CURRENT_MAC] : [...anisette.CLAIMS];
    if (route && route[0] === server && claims.includes(route[1])) claims = [route[1], ...claims.filter(c => c !== route[1])];
    for (const claim of claims) {
      if (refused.filter(c => c === claim).length >= 2 || noCode.includes(claim) || mismatched.includes(server)) continue;
      let gs;
      try { gs = await module.exports.GrandSlam.open(server, adv, claim); } catch (e) {
        log('gsa: ' + e.message);
        if (e instanceof AppleUnreachable) {
          unreachable += 1;
          last = new Other(`Couldn't reach Apple to sign in (${e.message.replace('gsa.apple.com: ', '')}). Check the internet `
            + 'connection, and any VPN or DNS filter, then try again.');
          if (unreachable >= 2) throw last;
        }
        continue;
      }
      const hostName = server.startsWith('https://') ? server.slice(8) : server;
      attempts += 1;
      status(attempts === 1 ? 'Signing in to Apple' : 'Signing in to Apple (attempt ' + attempts + ')');
      log('gsa: trying ' + hostName + ' as ' + claim + ' (' + gs.info.client_info + ')');
      try {
        const account = await loginPastMismatch(gs, email, password, ask, hostName, status);
        anisette.noteAnswer(server, true);
        saveRoute(server, claim, adv);
        return [gs, account];
      } catch (e) {
        if (e instanceof ServiceRefused) { log('gsa: ' + hostName + ' as ' + claim + ': ' + e.detail); refused.push(claim); last = e; }
        else if (e instanceof NoCode) { log('gsa: ' + hostName + ' as ' + claim + ': Apple sent no code (' + e.detail + ')'); noCode.push(claim); last = e; }
        else if (e instanceof IdentityMismatch) {
          last = new IdentityMismatch(e.detail, !!anisette.chosen());
          mismatched.push(server);
          if (mismatched.length >= MAX_MISMATCHED) throw last;
        } else if (e instanceof IdentityRefused) {
          log('gsa: ' + hostName + ' as ' + claim + ': identity refused (' + e.detail + ')');
          await gs.lock.run(async () => gs.anisette.forget());
          last = e;
        } else if (e instanceof WrongPassword || e instanceof Stop || e instanceof Cancelled) throw e;
        else {
          log('gsa: ' + hostName + ' as ' + claim + ': ' + e.message);
          if (String(e.message).startsWith('anisette') || String(e.message).startsWith(server)) anisette.noteAnswer(server, false);
          if (!mismatched.length) last = e instanceof Other ? e : new Other(e.message);
        }
      }
    }
  }
  throw last;
}

/** loginOn, with another anisette identity each time Apple turns one down with -29004. The last one is given up as
 *  well, so the next sign-in doesn't start with it. */
async function loginPastMismatch(gs, email, password, ask, hostName, status) {
  const most = hostName === anisette.ON_DEVICE ? MAX_ON_DEVICE : MAX_IDENTITIES;
  for (let n = 1; ; n++) {
    try { return await module.exports.loginOn(gs, email, password, ask); } catch (e) {
      if (!(e instanceof IdentityMismatch)) throw e;
      await gs.lock.run(async () => gs.anisette.forget());
      if (n === most) {
        log(`gsa: ${hostName}: Apple refused ${n} anisette identities (-29004)`);
        throw e;
      }
      log(`gsa: Apple refused this anisette identity (-29004); trying another (${n + 1} of ${most})`);
      status(`Apple refused an anisette identity; trying another (${n + 1} of ${most})`);
    }
  }
}

/** Reuses the saved session: refreshes the Xcode token without a password, with the anisette identity that signed in
 *  (when its server doesn't answer, another of its library gives its headers). SessionEnded when Apple refuses it. */
async function resume() {
  const account = Account.load();
  if (account === null) throw new Error('not signed in');
  if (!account.idmsToken) throw new SessionEnded('its session is over');
  if (savedRoute() && (savedRoute()[0] === anisette.ON_DEVICE) !== anisette.onDevice()) {
    throw new Error('it was made with the other anisette engine');
  }
  if (anisette.onDevice() && ((savedAdvertised() || {}).identity || '') !== clientconfig.identity(clientconfig.current())) {
    throw new Error('it was made with another client configuration');
  }
  const route = savedRoute() || [anisette.chosen() || anisette.SERVERS[0], anisette.ADVERTISED];
  const kept = savedAdvertised();
  const adv = kept || await anisette.advertisedFor(httpClient(), route[0], route[1]);
  const gs = await GrandSlam.open(route[0], adv, route[1]);
  if (kept === null && savedRoute()) saveRoute(route[0], route[1], adv);
  if (!account.tokenFresh()) await renew(gs, account, account.xcodeToken);
  return [gs, account];
}

const renewing = new Lock();

/** A new Xcode token in place of `stale`, unless another request got one meanwhile. SessionEnded when Apple refuses the
 *  sign-in, another error when it couldn't be asked. */
function renew(gs, account, stale) {
  return renewing.run(async () => {
    if (account.xcodeToken !== stale) return;
    try { await module.exports.appToken(gs, account); } catch (e) {
      if (e instanceof WrongPassword || e instanceof IdentityRefused || e instanceof TokenRefused) {
        account.end();
        throw new SessionEnded(e.detail || e.message);
      }
      if (e instanceof LoginError) throw new Error(e.message);
      throw e;
    }
    try { account.save(); } catch (e) { /* in memory */ }
  });
}

/** Whether Apple takes `claim` through `server` right now, asked with a made-up account. */
async function probe(server, claim) {
  let gs;
  try { gs = await GrandSlam.open(server, await anisette.advertised(httpClient(), server), claim); } catch (e) { return e.message; }
  const email = 'sibootx.probe' + crypto.randomBytes(4).toString('hex') + '@icloud.com';
  try {
    await loginOn(gs, email, 'not-a-password', async () => null);
    return 'signed in?';
  } catch (e) {
    if (e instanceof WrongPassword) return e.detail.startsWith('-20970') ? 'Apple accepts it' : 'WrongPassword(' + e.detail + ')';
    if (e instanceof ServiceRefused) return 'Apple refuses it (' + e.detail + ')';
    if (e instanceof LoginError) return e.constructor.name + '(' + (e.detail || '') + ')';
    return e.message;
  }
}

module.exports = { URL_BAG, SERVER_LIST, httpClient, LoginError, WrongPassword, IdentityRefused, IdentityMismatch, MAX_IDENTITIES, MAX_MISMATCHED, MAX_ON_DEVICE,
  AppleUnreachable, ServiceRefused, NoCode, Stop,
  Cancelled, Other, TokenRefused, SessionEnded, renew, saveRoute, savedAdvertised, check, requestBody, barePlist, GrandSlam, Account, resyncSim, srpLogin, DEVICES, Ways, waysOf, serviceError,
  sendCode, checkCode, CodePrompt, prompt, answerOf, secondFactor, appToken, loginOn, savedRoute, candidateServers, login, resume, probe };
