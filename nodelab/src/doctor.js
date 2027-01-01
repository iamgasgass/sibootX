'use strict';
// Settings › Log: one block of plain text to share when something fails, with
// the recent log; Run checks adds network, tunnel and sign-in checks. Never
// holds the password, tokens, keys or the pairing record; the email and UDID
// are shortened. Settings › Help makes a GitHub issue of it (`issue`). Port of
// ashell/sibootx/doctor.py.

const os = require('os');
const { VERSION } = require('./index');
const host = require('./host');
const install = require('./install');
const sources = require('./sources');
const state = require('./state');
const anisette = require('./apple/anisette');
const gsa = require('./apple/gsa');
const direct = require('./device/direct');
const directRemote = require('./device/direct_remote');
const services = require('./device/services');
const session = require('./device/session');
const flow = require('./pairing/flow');
const { scrub } = require('./log');
const netinfo = require('./pairing/netinfo');

const short = (s, keep) => (s.length <= keep ? s : s.slice(0, keep) + '…');

async function reach(url) {
  const started = Date.now();
  const c = sources.client();
  try {
    const r = await c.get(url, { timeout: 12000 });
    await r.read();
    return `HTTP ${r.status} in ${Date.now() - started} ms`;
  } catch (e) {
    return 'failed: ' + e.message;
  } finally { c.close(); }
}

const pad = (k, n) => (k + ' '.repeat(n)).slice(0, Math.max(n, k.length));

async function report(app, checks) {
  const out = [`siboot X ${VERSION} ${checks ? 'checks' : 'log'}`];
  const add = (k, v) => out.push(pad(k, 11) + ' ' + v);
  add('app', host.isNodeLab() ? host.appName() : `no (${os.platform()})`);
  add('device', `${os.platform()} ${os.arch()}, ${Math.round(os.totalmem() / 1e6)} MB`);
  const versions = process.versions || {}, flags = process.execArgv || [];
  add('Node', `${process.version}; OpenSSL ${versions.openssl}; V8 ${versions.v8}${flags.includes('--jitless') ? ' jitless' : ''}`
    + `${versions.icu ? '' : '; no ICU'}${require('./compat').sandboxed() ? '; vm2' : ''}`);
  add('home', state.home());
  const info = await netinfo.discover();
  const wifi = info.wifi;
  add('Wi-Fi', wifi ? `${wifi.addr} on ${wifi.iface}` : 'not joined');
  add('LocalDevVPN', info.vpn ? info.vpn.addr : 'no tunnel seen');
  const why = await session.route();
  let reached = why === null;
  add('connection', why === null ? 'Wi-Fi and LocalDevVPN' : why);
  const main = flow.loadRecord('');
  if (main !== null && main.host) {
    const opens = directRemote.opens(main);
    add('direct', `Remote pairing file: ${opens ? 'opened it at the last check' : 'not opened by a check (Tools › Pairing)'}`);
    for (const h of checks ? direct.hosts() : []) {
      const [port, said] = await directRemote.find(h);
      add('direct', `${h}: pairing service ${port ? 'answers on ' + port : said}`);
      if (port && opens && direct.enabled()) reached = true;
    }
  }
  const lock = direct.record();
  if (lock === null) add('direct', 'no Lockdown file');
  else if (!direct.enabled()) add('direct', `off (Lockdown file ${lock.imported})`);
  else {
    const at = direct.hosts();
    if (!at.length) add('direct', 'no Wi-Fi or Personal Hotspot address');
    for (const h of at) {
      const said = await direct.look(h);
      add('direct', `${h}: ${said === null ? 'answers' : said}`);
      if (said === null) reached = true;      // without the loopback
    }
    if (direct.held()) add('direct', 'left out for now: ' + direct.held());
  }
  add('device port', String(session.savedPort() || `${session.PAIRING_PORT} (none saved)`));
  if (checks && why === null) {
    try { const e = await session.endpoint(() => {}, false); add('pairing svc', Array.isArray(e) ? `${e[0]}:${e[1]}` : String(e)); } catch (e) { add('pairing svc', e.message); }
  }
  const record = flow.loadRecord();
  if (record) {
    add('pairing', `yes, ${record.peer.name} (${record.peer.model}), udid ${short(record.peer.udid, 8)}`);
    if (checks && reached && app) {
      try {
        const s = await app.device();
        add('tunnel', `ok${s.direct ? ` at ${s.direct}, without a VPN` : ''}, ${Object.keys(s.services).length} services, Developer Mode ${await services.developerMode(s)}`);
        add('iOS', String(s.properties.OSVersion || '?'));
      } catch (e) { add('tunnel', 'FAILED: ' + e.message); }
    }
  } else add('pairing', 'none yet');
  const account = gsa.Account.load();
  add('Apple ID', account ? `${short(account.email, 3)} (token fresh: ${account.tokenFresh() ? 'True' : 'False'})` : 'not signed in');
  const team = state.readText('team').split('\n').filter((l, i, a) => i < a.length - 1 || l);
  add('team', `${team[0] || '-'}${team.length > 2 ? ` (${team[2]})` : ''}`);
  const chosen = anisette.chosen();
  add('anisette', chosen || 'Auto');
  if (checks) {
    const route = gsa.savedRoute();
    const servers = chosen ? [chosen] : anisette.candidates(route ? route[0] : null, anisette.failing());
    const reached = await Promise.all(servers.map(s => s === anisette.ON_DEVICE ? 'made on this iPhone' : reach(s + '/v3/client_info')));
    servers.forEach((s, i) => add('anisette', pad(s, 32) + ' ' + reached[i]));
    for (const claim of anisette.onDevice() ? [anisette.CURRENT_MAC] : anisette.CLAIMS) add('sign-in', `as ${pad(claim, 12)} ${await gsa.probe(servers[0], claim)}`);
    add('github', await reach('https://api.github.com/repos/iamgasgass/iLoaderX/releases?per_page=1'));
  }
  const entries = install.installed();
  add('installed', `${entries.length} app(s)`);
  for (const e of entries) out.push(`  ${e.name} ${e.version} (${Math.floor(Math.max(e.expires - Math.floor(Date.now() / 1000), 0) / 3600)} h left)`);
  out.push('--- last log lines ---');
  out.push(...scrub(state.readText('sibootx.log')).split('\n').filter(Boolean).slice(-200));
  return out.join('\n');
}

const ISSUES = 'https://github.com/iamgasgass/sibootX/issues/new';
const URL_LIMIT = 7800;
const GENERIC = new Set(['iphone', 'ipad', 'ipod touch']);
const PASTE = 'Paste the report siboot X copied here.';

/** siboot X, the app it runs in and the device, in one line. */
function environment() {
  return [`siboot X ${VERSION} (Node.js Lab)`, `${host.appName()} · Node ${process.version}`, `${os.platform()} ${os.arch()}`]
    .map(x => x.trim()).filter(Boolean).join(' · ');
}

/** The log's first line: siboot X's version, the device and its iOS (SideInstaller 2.7.0). */
function deviceLine() {
  const ios = host.iosText();
  return environment() + (ios ? ` · iOS ${ios}` : '');
}

/** What an issue must not show: the Apple ID, its owner's name and its team's, the device's name. */
function privateWords() {
  const words = [];
  const account = gsa.Account.load();
  if (account) {
    words.push(account.email);
    if (account.firstName && account.lastName) words.push(`${account.firstName} ${account.lastName}`);
  }
  const team = state.readText('team').split('\n');
  if (team.length > 1 && team[1]) words.push(team[1]);
  const record = flow.loadRecord();
  if (record && !GENERIC.has(record.peer.name.trim().toLowerCase())) words.push(record.peer.name);
  return [...new Set(words.map(w => w.trim()).filter(w => w.length >= 3))].sort((a, b) => b.length - a.length);
}

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Whether `c` (one character) is part of a word: a digit, `_`, or a letter, any script's (a letter with case,
 *  or one past Latin; Node.js Lab's Node has no ICU, so no \\p{L} in a regular expression). */
function wordChar(c) {
  if (c === undefined) return false;
  if (/[0-9A-Za-z_]/.test(c)) return true;
  const code = c.codePointAt(0);
  if (code < 0xc0) return false;
  if (c.toLowerCase() !== c.toUpperCase()) return true;
  return !(code >= 0x2000 && code <= 0x2bff) && !(code >= 0x3000 && code <= 0x303f) && !(code >= 0xfe30 && code <= 0xfe6f)
    && !(code >= 0xff00 && code <= 0xff0f) && !(code >= 0x1f000 && code <= 0x1faff) && code !== 0xd7 && code !== 0xf7;
}

/** `words` taken out where they stand as words ("Dev" stays in "Developer"), and what no log line shows
 *  (log.js's scrub). */
function redact(text, words) {
  for (const w of words) {
    if (!w) continue;
    let out = '', from = 0, at;
    while ((at = text.indexOf(w, from)) !== -1) {
      const low = at > 1 && /[\udc00-\udfff]/.test(text[at - 1]);
      const before = at > 0 ? text.slice(at - (low ? 2 : 1), at) : undefined;
      const after = at + w.length < text.length ? String.fromCodePoint(text.codePointAt(at + w.length)) : undefined;
      if (!wordChar(before) && !wordChar(after)) { out += text.slice(from, at) + '[hidden]'; from = at + w.length; }
      else { out += text.slice(from, at + 1); from = at + 1; }
    }
    text = out + text.slice(from);
  }
  return scrub(text);
}

/** Python's urllib.parse.quote(safe='/'): what encodeURIComponent leaves, but !'()* encoded and '/' kept. */
const quote = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase()).replace(/%2F/g, '/');

/** A GitHub issue to open: [its address, the whole report, whether the address holds less]. */
async function issue(app, kind, title, text, logs, crashes = [], words = null) {
  words = words === null ? privateWords() : words;
  title = redact(title.split(/\s+/).filter(Boolean).join(' ') || text.split(/\s+/).filter(Boolean).join(' ').slice(0, 80), words);
  title = (kind === 'bug' ? '[Bug] ' : '[Feature Request] ') + title;
  const when = s => { const d = new Date(s * 1000), two = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`; };
  const head = `${redact(text.trim(), words)}\n\n${environment()}` + (kind === 'bug' ? crashes : []).map(c =>
    `\n\n<details><summary>${c.app} crash, ${when(c.date)}</summary>\n\n\`\`\`\n${redact(c.brief, words)}\n\`\`\`\n</details>`).join('');
  const log = kind === 'bug' && logs ? redact(await module.exports.report(app, false), words).split('\n') : [];
  const body = lines => (lines.length ? `${head}\n\n<details><summary>Log</summary>\n\n\`\`\`\n${lines.join('\n')}\n\`\`\`\n</details>` : head);
  const url = b => `${ISSUES}?title=${quote(title)}&body=${quote(b)}&labels=${kind === 'bug' ? 'bug' : 'enhancement'}`;
  // The environment and the newest lines stay; the oldest go first.
  const marker = log.indexOf('--- last log lines ---');
  const first = marker >= 0 ? marker + 1 : log.length;
  let cut = log;
  while (url(body(cut)).length > URL_LIMIT && cut.length > first) {
    cut = cut.slice(0, first).concat(cut.slice(first + Math.max(Math.floor((cut.length - first) / 8), 1)));
  }
  if (url(body(cut)).length > URL_LIMIT) return [url(PASTE), `${title}\n\n${body(log)}`, true];
  return [url(body(cut)), `${title}\n\n${body(log)}`, cut.length !== log.length];
}

module.exports = { short, reach, report, ISSUES, URL_LIMIT, PASTE, environment, deviceLine, privateWords, redact, quote, issue };
