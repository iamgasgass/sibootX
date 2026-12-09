// siboot X for Node.js Lab: the one file to keep in Node.js Lab, and to run.
//
// Put it in Node.js Lab's Local folder (On My iPhone › Node.js Lab › root)
// and run it. It runs the newest siboot X it has: the build Check for updates
// kept (.sibootx/app/current), or sibootx.js beside it. With neither, it
// downloads sibootx.js once from siboot X's main branch, checked against its
// SHA-256 in latest.json. After an update siboot X starts again into the new
// build here, in the same process, at the same address.
//
// It never ends Node's process: Node.js Lab's Node is the app's own.
'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const crypto = require('crypto');

const HERE = __dirname;
const HOME = process.env.SIBOOTX_HOME || path.join(HERE, '.sibootx');
const BESIDE = path.join(HERE, 'sibootx.js');
const BASES = ['https://raw.githubusercontent.com/iamgasgass/sibootX/main',
  'https://cdn.jsdelivr.net/gh/iamgasgass/sibootX@main', 'https://fastly.jsdelivr.net/gh/iamgasgass/sibootX@main'];

/** The version a build names on its first line, or null. */
function versionOf(file) {
  try {
    const fd = fs.openSync(file, 'r');
    const head = Buffer.alloc(200);
    const n = fs.readSync(fd, head, 0, 200, 0);
    fs.closeSync(fd);
    const m = /^\/\/ siboot X (\S+) for Node\.js Lab/.exec(head.toString('utf8', 0, n));
    return m ? m[1] : null;
  } catch (e) { return null; }
}

function compare(a, b) {
  const x = a.match(/\d+/g) || [], y = b.match(/\d+/g) || [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = parseInt(x[i] || '0', 10) - parseInt(y[i] || '0', 10);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

/** The newest build here: [path, version], or null. */
function newest() {
  const found = [];
  try {
    const c = JSON.parse(fs.readFileSync(path.join(HOME, 'app', 'current'), 'utf8'));
    if (c && typeof c.name === 'string' && /^sibootx-[0-9a-f]{16}\.js$/.test(c.name)) {
      const p = path.join(HOME, 'app', c.name);
      const v = versionOf(p);
      if (v) found.push([p, v]);
    }
  } catch (e) { /* none kept */ }
  const v = versionOf(BESIDE);
  if (v) found.push([BESIDE, v]);
  found.sort((a, b) => compare(b[1], a[1]));
  return found.length ? found[0] : null;
}

function get(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'sibootx-bootstrap' }, timeout: 60000 }, res => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      const parts = [];
      res.on('data', d => parts.push(d));
      res.on('end', () => resolve(Buffer.concat(parts)));
      res.on('error', reject);
    }).on('error', reject).on('timeout', function () { this.destroy(new Error('no answer in time')); });
  });
}

/** sibootx.js from siboot X's branch, checked, put beside this file. */
async function download() {
  let last = 'nothing answered';
  for (const base of BASES) {
    try {
      const latest = JSON.parse((await get(base + '/nodelab/bin/latest.json')).toString('utf8'));
      console.log(`Downloading siboot X ${latest.version}…`);
      const data = await get(base + '/nodelab/bin/sibootx.js');
      if (crypto.createHash('sha256').update(data).digest('hex') !== latest.sha256) {
        last = "the download doesn't match latest.json";
        continue;
      }
      fs.writeFileSync(BESIDE + '.part', data);
      fs.renameSync(BESIDE + '.part', BESIDE);
      return true;
    } catch (e) { last = `${base.split('/')[2]}: ${e.message}`; }
  }
  console.log(`Couldn't download siboot X (${last}). Check the internet connection (LocalDevVPN off), then run app.js again.`);
  return false;
}

async function run() {
  let restarted = false;
  const kept = {};
  for (;;) {
    let build = newest();
    if (build === null) {
      if (!(await download())) return;
      build = newest();
      if (build === null) return;
    }
    const sibootx = require(build[0]);
    const code = await sibootx.main(process.argv.slice(2), { restarted, kept });
    if (code !== 'updated') return;
    // The next build is another file; this one may be gone already (an update removes older builds). vm2 (Node.js
    // Lab) may have no require.cache.
    try { if (require.cache) delete require.cache[require.resolve(build[0])]; } catch (e) { /* gone */ }
    restarted = true;
  }
}

run().catch(e => console.log('siboot X stopped: ' + (e && e.stack ? e.stack : e)));
