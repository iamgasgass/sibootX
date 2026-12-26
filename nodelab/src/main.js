'use strict';
require('./compat');   // first: what Node.js Lab's vm2 sandbox lacks
// siboot X in Node.js Lab: what runs when sibootx.js is run (through the
// bootstrap, app.js, or by itself). Port of ashell/sibootx/main.py.
//
//     node sibootx.js                 open siboot X
//     node sibootx.js refresh [ID]    refresh the apps siboot X installed (or one)
//     node sibootx.js openjit APP     open APP with JIT
//     node sibootx.js openjit lc APP  open an app inside LiveContainer with JIT
//     node sibootx.js install IPA     sign and install an IPA (a link or a file)
//     node sibootx.js install IPA --lc  install it into LiveContainer
//     node sibootx.js expiry          when the apps expire (--json: as JSON)
//     node sibootx.js update          update siboot X
//     node sibootx.js log             print the log
//     node sibootx.js --version
//
// Node.js Lab runs Node with no way to show a page or open a link itself:
// siboot X serves its page on the loopback and says where, and the user opens
// it in Node.js Lab's browser (🌐). The address without its key,
// http://127.0.0.1:<port>/, leads to the page while this run waits for its
// first visit (the first ten minutes): later, and to anyone else, it says
// nothing. Node.js Lab keeps Node running only while it's in front or a
// Picture in Picture plays: the page starts one when siboot X needs it.
//
// The process is never ended from here (Node.js Lab's Node is the app's own):
// quitting closes what siboot X opened and lets Node's event loop end. After
// an update, `main` resolves to UPDATED and the bootstrap starts the new
// build in the same process, at the same address (the page reloads by itself).

const fs = require('fs');
const net = require('net');
const nodeCrypto = require('crypto');

const { VERSION } = require('./index');
const host = require('./host');
const held = require('./held');
const state = require('./state');
const { line: log } = require('./log');
const { sleep } = require('./util');

const UPDATED = 'updated';
const WELCOME = 10 * 60 * 1000;      // how long the address without its key leads to the page
const PREFERRED_PORT = 8790;         // easy to type in the browser; another when it's taken

const USAGE = `node sibootx.js          open siboot X
node sibootx.js refresh  refresh your apps
node sibootx.js refresh BUNDLE-ID
                         refresh one app
node sibootx.js openjit APP [script]
                         open APP with JIT
                         (its bundle id)
node sibootx.js openjit lc APP [script]
                         open APP with JIT
                         in LiveContainer
                         (its identifier)
node sibootx.js install IPA [--lc]
                         install an IPA
                         (an https link or
                         a file), or into
                         LiveContainer
node sibootx.js expiry [--json]
                         when apps expire
node sibootx.js update   update siboot X
node sibootx.js log      print the log
node sibootx.js --version`;

/** A line for Node.js Lab's console; never fails. (`module.exports.write` takes it: tests read it there.) */
function say(text = '') {
  try { module.exports.write(text + '\n'); } catch (e) { /* no console */ }
}

/** What to set once, before the first start. */
function checklist(app = host.appName()) {
  return ['Before you start:', '',
    '1. Developer Mode: On (Settings › Privacy & Security; not there? it shows once siboot X starts pairing)',
    '2. Loopback: On, on Wi-Fi (in WireGuard: siboot X shows how)',
    `3. Local Network: Allow (when ${app} asks)`,
    `4. Keep ${app} open while siboot X works, or the Picture in Picture siboot X's page starts.`];
}

/** Where siboot X answers: "<port> <key>" in .sibootx/running, kept from one
 *  run to the next (while the port is free), so a page left open finds the next run. */
class Running {
  constructor(port, key) { this.port = port; this.key = key; }
  static load() {
    const parts = state.readText('running').split(/\s+/).filter(Boolean);
    if (parts.length !== 2 || !/^\d+$/.test(parts[0]) || !/^[0-9a-f]{32}$/.test(parts[1])) return null;
    return new Running(parseInt(parts[0], 10), parts[1]);
  }
  save() { try { state.writePrivate(state.path('running'), `${this.port} ${this.key}`); } catch (e) { /* next time */ } }
  url() { return `http://127.0.0.1:${this.port}/${this.key}/`; }
  short() { return `http://127.0.0.1:${this.port}/`; }

  /** The running siboot X's answer (JSON) to a GET, or to a POST of `body`; null when it doesn't answer. */
  async ask(p, body = null, timeout = 8) {
    const http = require('./http');
    try {
      const client = new http.Client({ timeout: timeout * 1000, fresh: true });
      const r = body === null ? await client.get(this.url() + p)
        : await client.request('POST', this.url() + p, { json: body, headers: { Origin: `http://127.0.0.1:${this.port}` } });
      return r.status === 200 ? JSON.parse((await r.read()).toString('utf8')) : null;
    } catch (e) { return null; }
  }

  /** Whether a siboot X answers here (one running already). */
  async answers() {
    const ping = await this.ask('api/ping', null, 4);
    return !!(ping && ping.sibootx === true);
  }
}

/** Whether nothing listens on 127.0.0.1:`p` (bound as the page's server binds). */
function free(p) {
  return new Promise(resolve => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.listen(p, '127.0.0.1', () => s.close(() => resolve(true)));
  });
}

/** A port nothing on the iPhone listens on: the last one while it's free, so a page left open finds siboot X again. */
async function freePort(saved) {
  for (const p of [saved, PREFERRED_PORT]) if (p && await free(p)) return p;
  for (;;) {
    const p = 49200 + nodeCrypto.randomBytes(2).readUInt16BE(0) % 12000;
    if (p !== 62078 && await free(p)) return p;
  }
}

function showPage(r, door = false) {
  say(`Open siboot X in ${host.appName()}'s browser (🌐)${door ? ', which opens http://127.0.0.1/ by itself, or' : ''}:`);
  say('  ' + r.short());
  say('or, any time:');
  say('  ' + r.url());
}

/** `node sibootx.js …`: resolves to the exit status (a number, never used to end the process), or UPDATED. */
async function main(argv = [], { restarted = false, kept = {} } = {}) {
  fs.mkdirSync(state.home(), { recursive: true });
  const command = argv.length ? argv[0] : null;
  if (command === '--version' || command === '-V') { say('siboot X ' + VERSION); return 0; }
  const lc = command === 'openjit' && argv[1] === 'lc';
  const known = { null: 1, update: 1, log: 1, refresh: 2, openjit: lc ? 4 : 3, install: 3, expiry: 2 };
  if (['-h', '--help', 'help'].includes(command) || !(String(command) in known) || argv.length > known[String(command)]
      || (command === 'openjit' && argv.length < (lc ? 3 : 2)) || (command === 'install' && installArgs(argv.slice(1)) === null)
      || (command === 'expiry' && argv.length > 1 && argv[1] !== '--json')) {
    say(USAGE);
    return ['-h', '--help', 'help'].includes(command) ? 0 : 2;
  }
  if (command === 'log') {
    say(state.readText('sibootx.log').trimEnd() || "siboot X hasn't run yet.");
    return 0;
  }
  if (command === 'expiry') return printExpiry(argv.length > 1);
  const running = Running.load();
  const there = running && await running.answers() ? running : null;
  if (command === 'refresh') {
    const only = argv.length > 1 ? argv[1] : null;
    return there ? refreshThere(there, only) : refresh(only);
  }
  if (lc) return openJitLc(argv[2], argv.length > 3 ? argv[3] : null, there);
  if (command === 'openjit') return openJit(argv[1], argv.length > 2 ? argv[2] : null, there);
  if (command === 'install') {
    const [target, toLc] = installArgs(argv.slice(1));
    return installIpa(target, toLc, there);
  }
  if (command === 'update') {
    if (there) {
      say('siboot X is running: update it from About › Check for updates.');
      showPage(there);
      return 0;
    }
    return update();
  }
  if (there && !restarted) {
    say('siboot X is running already.');
    const welcomed = await there.ask('api/welcome', {});
    showPage(there, !!(welcomed && welcomed.door));
    return 0;
  }
  return serve(running, restarted, kept);
}

/** `node sibootx.js expiry`: the apps siboot X installed, soonest to expire first. */
function printExpiry(asJson = false) {
  const expiry = require('./expiry'), install = require('./install');
  const entries = expiry.listed(install.installed()), now = install.now();
  if (asJson) say(expiry.asJson(entries, now));
  else for (const e of entries) say(`${oneLine(e.name)}: ${expiry.left(e.expires, now)}`);
  if (!entries.length && !asJson) say('No apps.');
  return 0;
}

const oneLine = t => String(t).split(/\s+/).filter(Boolean).join(' ');

/** The answer of a task the command followed, in one plain line; whether it went well. */
function ended(task, failing, asked = null) {
  let error = task.error || '';
  if (asked) say(`${failing}: ${asked} needs an answer on siboot X's page. Open siboot X and try there.`);
  else if (error) {
    error = oneLine(error);
    say(`${failing}: ${error.slice(0, 1).toLowerCase()}${error.slice(1)}`);
  } else say(oneLine(task.result || 'Done.'));
  return !error && !asked;
}

/** A task of a siboot X without the page: its answer. A question it asks needs the page: answered with Cancel, and said. */
async function followHere(app, failing) {
  let asked = null;
  for (;;) {
    await sleep(300);
    const snap = app.snapshot();
    const q = snap.question;
    if (q) {
      asked = q.title || 'A question';
      app.answer(q.id, null);
    }
    const task = snap.task;
    if (task && !task.running) return ended(task, failing, asked) ? 0 : 1;
  }
}

/** A task of the running siboot X: started there, its answer here; its page shows a question it asks. */
async function followThere(r, request, failing) {
  if (((await r.ask('api/ping')) || {}).busy) { say(`${failing}: siboot X is busy with something else.`); return 1; }
  if (((await r.ask('api/action', request)) || {}).ok !== true) { say(`${failing}: siboot X didn't answer.`); return 1; }
  let lost = 0, asked = false;
  for (;;) {
    await sleep(500);
    const snap = await r.ask('api/state');
    if (snap === null) {
      lost += 1;
      if (lost === 10) { say(`${failing}: siboot X stopped answering.`); return 1; }
      continue;
    }
    lost = 0;
    if (snap.question && !asked) { asked = true; showPage(r); }
    const task = snap.task;
    if (task && !task.running) return ended(task, failing) ? 0 : 1;
  }
}

/** siboot X's WireGuard server (device/wireguard.js) while siboot X runs: on
 *  with siboot X, off as it quits or updates, so the next build can take the
 *  port. Not with a stand-in iPhone (SIBOOTX_DEVICE: tests). */
function loopback(on) {
  const session = require('./device/session');
  const wireguard = require('./device/wireguard');
  if (!on) wireguard.stop();
  else if (!session.overrideEndpoint()) wireguard.start();
}

/** `refresh [bundle ID]` with no siboot X running: every app (or that one) refreshed, without the page.
 *  Mobile Data Mode isn't offered (`headless`): on mobile data alone, it says so. */
async function refresh(only = null) {
  const { App } = require('./app');
  log(`siboot X ${VERSION} refreshing ${only || 'every app'}, without the page`);
  held.start();
  loopback(true);
  try {
    const app = new App();
    app.headless = true;
    if (!app.spawnTask('apps', 'Refreshing', a => a.refresh(only))) { say("Can't refresh: siboot X is busy."); return 1; }
    const code = await followHere(app, "Can't refresh");
    await app.dropSession();
    return code;
  } finally {
    loopback(false);
    held.stop();
  }
}

function refreshThere(r, only = null) {
  return followThere(r, only ? { action: 'refresh', bundle_id: only } : { action: 'refresh' }, "Can't refresh");
}

/** `openjit APP [script]`: an app opened with JIT, through the running siboot X or here. Here, an app that is
 *  served (an emulator's JIT requests) is served until it detaches or quits, before the command ends. */
async function openJit(name, script, there) {
  const appMod = require('./app');
  const jit = require('./device/jit');
  if (script !== null && !jit.SCRIPTS.includes(script)) { say(USAGE); return 2; }
  const [bundleId, shown] = appMod.jitTarget(name);
  const failing = `Can't open ${shown} with JIT`;
  if (there) return followThere(there, { action: 'jit', bundle_id: bundleId, name: shown, script: script || '' }, failing);
  held.start();
  loopback(true);
  try {
    const app = new appMod.App();
    app.headless = true;            // no page: Mobile Data Mode isn't offered
    if (!app.spawnTask('jit', 'JIT for ' + shown, a => a.enableJit(bundleId, shown, script))) { say(`${failing}: siboot X is busy.`); return 1; }
    const code = await followHere(app, failing);
    await Promise.allSettled(jit.servingNow());
    await app.dropSession();
    return code;
  } finally {
    loopback(false);
    held.stop();
  }
}

/** `openjit lc APP [script]`: an app inside LiveContainer, by its identifier (Tools › JIT › In LiveContainer),
 *  opened with JIT at once: no page, no LiveContainer screen. */
async function openJitLc(name, script, there) {
  const appMod = require('./app');
  const jit = require('./device/jit');
  const lcapps = require('./lcapps');
  if (script !== null && !jit.SCRIPTS.includes(script)) { say(USAGE); return 2; }
  const bundleId = name.trim(), shown = lcapps.nameOf(name);
  const failing = `Can't open ${shown} with JIT`;
  if (there) return followThere(there, { action: 'jit', lc: true, bundle_id: bundleId, name: shown, script: script || '' }, failing);
  held.start();
  loopback(true);
  try {
    const app = new appMod.App();
    app.headless = true;            // no page: Mobile Data Mode isn't offered
    if (!app.spawnTask('jit', 'JIT for ' + shown, a => a.enableJitLc(bundleId, script))) { say(`${failing}: siboot X is busy.`); return 1; }
    const code = await followHere(app, failing);
    await Promise.allSettled(jit.servingNow());
    await app.dropSession();
    return code;
  } finally {
    loopback(false);
    held.stop();
  }
}

async function update() {
  const updater = require('./update');
  let version;
  try { version = await updater.run(step => say(step)); } catch (e) { say('! ' + e.message); return 1; }
  if (version === null) say(`siboot X ${VERSION} is the newest.`);
  else {
    say(`✓ Updated to ${version}.`);
    say(`Run app.js in ${host.appName()} to open it.`);
  }
  return 0;
}

/** `install IPA [--lc]`'s words: [the IPA, into LiveContainer], or null when they aren't that. */
function installArgs(args) {
  const lc = args.includes('--lc');
  const rest = args.filter(a => a !== '--lc');
  if (rest.length !== 1 || args.filter(a => a === '--lc').length > 1 || !rest[0].trim() || rest[0].startsWith('-')) return null;
  return [rest[0].trim(), lc];
}

const isLink = t => /^https?:\/\//i.test(t);

/** `install IPA [--lc]`: an IPA, by its link or a file, signed and installed as the Install tab's Custom (the
 *  options it keeps), or handed to LiveContainer (`--lc`): a link LiveContainer downloads itself, a file siboot
 *  X serves it. Through the running siboot X when there is one (its page shows what it asks), else here without
 *  the page. Node.js Lab opens LiveContainer only from siboot X's page, so `--lc` needs the running siboot X. */
async function installIpa(target, lc, there) {
  const appMod = require('./app');
  const path = require('path');
  const os = require('os');
  const failing = "Can't install";
  if (!isLink(target)) {
    target = path.resolve(target.startsWith('~/') ? path.join(os.homedir(), target.slice(2)) : target);
    let file = false;
    try { file = fs.statSync(target).isFile(); } catch (e) { /* none */ }
    if (!file) { say(`${failing}: there's no file at ${target}.`); return 1; }
  }
  let request, here, title;
  if (lc && isLink(target)) {
    request = { action: 'lc_install_link', url: target }; here = a => a.lcInstallLink(target); title = 'Install to LiveContainer';
  } else if (isLink(target)) {
    request = { action: 'custom_link', url: target }; here = a => a.customFromLink(target); title = 'Downloading the IPA';
  } else {
    request = { action: 'custom_path', path: target }; here = a => a.customFromPath(target); title = 'Reading the IPA';
  }
  if (there) {
    const code = await followThere(there, request, failing);
    if (code || (lc && isLink(target))) return code;
    if (lc) return followThere(there, { action: 'lc_install_local', name: 'IPA' }, failing);
    return installThere(there, failing);
  }
  if (lc) {
    say(`${failing}: LiveContainer opens from siboot X's page. Open siboot X, then type this in its console.`);
    return 1;
  }
  log(`siboot X ${VERSION} installing ${target}, without the page`);
  held.start();
  loopback(true);
  try {
    const app = new appMod.App();
    app.headless = true;            // no page: Mobile Data Mode isn't offered
    if (!app.spawnTask('install', title, here)) { say(`${failing}: siboot X is busy.`); return 1; }
    let code = await followHere(app, failing);
    if (!code) {
      try {
        app.startInstall();
        code = await followInstall(async () => app.snapshot(), q => app.answer(q.id, null), failing, true);
      } catch (e) {
        if (!(e instanceof appMod.Failure)) throw e;
        say(`${failing}: ${oneLine(e.message)}`);
        code = 1;
      }
    }
    await app.dropSession();
    return code;
  } finally {
    loopback(false);
    held.stop();
  }
}

/** The running siboot X's install of the IPA it was given, followed here. */
async function installThere(r, failing) {
  const reply = (await r.ask('api/action', { action: 'install' })) || {};
  if (reply.ok !== true) { say(`${failing}: ${oneLine(reply.message || "siboot X didn't answer.")}`); return 1; }
  const snapshot = async () => {
    for (let lost = 0; lost < 10; lost++) {
      const snap = await r.ask('api/state');
      if (snap !== null) return snap;
      await sleep(500);
    }
    return null;
  };
  return followInstall(snapshot, () => showPage(r), failing);
}

/** An install (the Install tab's run) until it ends: its answer in plain lines. A question it asks goes to
 *  `asked` once: here it's answered with Cancel (it needs the page: `cancels`), there the page is shown. */
async function followInstall(snapshot, asked, failing, cancels = false) {
  const seen = new Set();
  let title = null;
  for (;;) {
    await sleep(500);
    const snap = await snapshot();
    if (snap === null) { say(`${failing}: siboot X stopped answering.`); return 1; }
    const q = snap.question;
    if (q && !seen.has(q.id)) {
      seen.add(q.id);
      title = q.title || 'A question';
      asked(q);
    }
    const run = snap.run || {};
    if (run.running) continue;
    if (run.error && cancels && title) {
      say(`${failing}: ${title} needs an answer on siboot X's page. Open siboot X and try there.`);
      return 1;
    }
    if (run.error) {
      const error = oneLine(run.error);
      say(`${failing}: ${error.slice(0, 1).toLowerCase()}${error.slice(1)}`);
      return 1;
    }
    const done = run.done;
    if (!done) { say(`${failing}: the install stopped.`); return 1; }
    say(oneLine(done.title || 'Installed.'));
    for (const note of done.notes || []) say(oneLine(note));
    if (done.trust) say('Last step: trust it in Settings › General › VPN & Device Management.');
    return 0;
  }
}

/** A line's words as a shell splits them: quotes keep a path's spaces together. null: a quote left open. */
function shellWords(line) {
  const out = [];
  let word = null, quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === '\\' && quote === '"' && i + 1 < line.length && '"\\$`\n'.includes(line[i + 1])) word += line[++i];
      else word += c;
    } else if (c === "'" || c === '"') { quote = c; word = word || ''; }
    else if (c === '\\') { if (i + 1 < line.length) word = (word || '') + line[++i]; }
    else if (/\s/.test(c)) { if (word !== null) { out.push(word); word = null; } }
    else word = (word || '') + c;
  }
  if (quote) return null;
  if (word !== null) out.push(word);
  return out;
}

/** `install IPA [--lc]` typed in siboot X's console: as from another run, its answer said here at its end. */
function installTyped(running, word) {
  const typed = shellWords(word) || word.split(/\s+/);
  const asked = installArgs(typed[0] === 'sibootx' ? typed.slice(2) : typed.slice(1));
  if (asked === null) {
    say('install IPA installs an IPA (an https link or a file); install IPA --lc puts it in LiveContainer.');
    return;
  }
  installIpa(asked[0], asked[1], running).catch(e => say(`Can't install: ${e.message}`));
}

/** `refresh` typed in siboot X's console: the page's refresh, its answer said here at its end. */
function refreshTyped(app, running, parts) {
  const args = parts[0] === 'sibootx' ? parts.slice(2) : parts.slice(1);
  const only = args.length ? args[0] : null;
  if (!app.spawnTask('apps', 'Refreshing', x => x.refresh(only))) { say("Can't refresh: " + require('./app').BUSY); return; }
  (async () => {
    for (;;) {
      await sleep(500);
      const snap = app.snapshot();
      if (snap.question) showPage(running);
      if (snap.task && !snap.task.running) { ended(snap.task, "Can't refresh"); return; }
    }
  })();
}

/** The console's lines, when Node.js Lab gives Node one (kept across builds: a reader of the build before would
 *  take a line meant for this one). */
function typedLines(kept) {
  if (kept.lines) return kept.lines;
  const listeners = new Set();
  kept.lines = { listeners, stop: () => {} };
  if (process.env.SIBOOTX_NO_STDIN) return kept.lines;
  let input = null;
  try { input = process.stdin; } catch (e) { /* none: Node throws for a stdin it doesn't know */ }
  if (!input || typeof input.on !== 'function') return kept.lines;
  try {
    const readline = require('readline');
    const rl = readline.createInterface({ input, terminal: false });
    rl.on('line', l => { for (const f of listeners) f(l); });
    rl.on('error', () => {});
    kept.lines.stop = () => { try { rl.close(); input.pause(); if (input.unref) input.unref(); } catch (e) { /* gone */ } };
  } catch (e) { /* no console input */ }
  return kept.lines;
}

/** siboot X: serves its page until it's quit (Settings › Quit siboot X, or quit typed in the console) or updated
 *  (then main() resolves to UPDATED). */
async function serve(saved, restarted, kept) {
  const appMod = require('./app');
  const web = require('./web');
  if (!restarted) {
    say('siboot X ' + VERSION);
    say('by iamgasgass');
    say();
    if (!fs.existsSync(state.path('welcomed'))) {
      for (const l of checklist()) say(l);
      say();
      try { state.writePrivate(state.path('welcomed'), ''); } catch (e) { /* said again next time */ }
    }
  }
  const port = await freePort(saved ? saved.port : null);
  const running = new Running(port, saved ? saved.key : nodeCrypto.randomBytes(16).toString('hex'));
  held.start();
  loopback(true);
  const app = new appMod.App();
  let finish;
  const finished = new Promise(r => { finish = r; });
  app.onUpdated = () => finish(UPDATED);
  const server = new web.Web(app, port, running.key, () => finish('quit'));
  server.welcomeFor = WELCOME;
  server.welcomeUntil = Date.now() + WELCOME;
  try { await server.start(); } catch (e) {
    loopback(false);
    say(`siboot X can't serve its page on port ${port}: ${e.message}`);
    held.stop();
    return 1;
  }
  running.save();
  server.watch();
  const door = new web.Door(port);
  if (await door.start()) server.door = door;
  require('./pairing/imported').name();         // an imported pairing file's name stays out of the log
  log(require('./doctor').deviceLine());
  log(`siboot X ${VERSION} ${restarted ? 'started again' : 'starting'} on port ${port}`);
  if (!restarted) {
    showPage(running, !!server.door);
    say();
    say(`▶ siboot X runs while ${host.appName()} runs this. quit closes it, log prints its log, refresh refreshes your apps.`);
  }
  app.refreshCatalog();

  const lines = typedLines(kept);
  const onLine = raw => {
    const word = raw.trim();
    if (!word) return;          // an empty line does nothing
    const parts = word.split(/\s+/);
    if (['q', 'quit', 'exit'].includes(word)) finish('quit');
    else if (word === 'log' || word === 'sibootx log') say(state.readText('sibootx.log').trimEnd());
    else if (parts[0] === 'refresh' || (parts[0] === 'sibootx' && parts[1] === 'refresh')) refreshTyped(app, running, parts);
    else if (parts[0] === 'install' || (parts[0] === 'sibootx' && parts[1] === 'install')) installTyped(running, word);
    else say('siboot X runs here: quit closes it, log prints its log, refresh refreshes your apps, install IPA installs one.');
  };
  lines.listeners.add(onLine);
  const event = await finished;
  lines.listeners.delete(onLine);
  door.stop();
  server.stop();
  await app.dropSession();
  loopback(false);
  held.stop();
  if (event === UPDATED) {
    say('✓ siboot X updated; starting it.');
    return UPDATED;
  }
  lines.stop();
  log('quit');
  say(`siboot X closed. Run app.js in ${host.appName()} to open it again.`);
  return 0;
}

/** The console's text: console.log, the one Node.js Lab shows (it runs siboot X in vm2, whose process.stdout writes
 *  nowhere). `t` ends with its line's \n. */
function write(t) {
  console.log(t.endsWith('\n') ? t.slice(0, -1) : t);
}

module.exports = { write, UPDATED, WELCOME, PREFERRED_PORT, USAGE, say, checklist, Running, free, freePort, main, ended, followHere,
  followThere, loopback, refresh, refreshThere, openJit, update, serve, installArgs, installIpa, shellWords };
