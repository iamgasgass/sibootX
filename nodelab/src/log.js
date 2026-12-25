'use strict';
// One log for everything: timestamped lines in .sibootx/sibootx.log (its
// newest part only, see `trim`), and the last lines in memory for the page.

const fs = require('fs');
const path = require('path');
const state = require('./state');

const KEEP = 400;
const MAX_FILE = 2 << 20;      // a log file longer than this ...
const TRIMMED = 512 << 10;     // ... is cut to its last this many bytes

const recentLines = [];
let written = 0;

function trim(file) {
  let size;
  try { size = fs.statSync(file).size; } catch (e) { return; }
  if (size <= MAX_FILE) return;
  try {
    const fd = fs.openSync(file, 'r');
    const tail = Buffer.alloc(TRIMMED);
    fs.readSync(fd, tail, 0, TRIMMED, size - TRIMMED);
    fs.closeSync(fd);
    state.writePrivate(file, tail.subarray(tail.indexOf(10) + 1));
  } catch (e) { /* kept as it is */ }
}

function stamp() {
  const d = new Date();
  return d.toISOString().slice(11, 23) + 'Z';
}

// What no line shows, though the page may: the names of imported pairing files (people name them after themselves),
// and what a link carries besides its host and path (SideInstaller 2.7.0).
const PAIRING_FILE = 'the pairing file';
const hidden = new Set();

/** Keeps an imported pairing file's `name` out of every line from now on. */
function hide(name) {
  name = path.basename(String(name || '')).trim();
  if (name.length >= 3 && name !== 'pairing file') hidden.add(name);
}

/** `text` without what no log line shows. */
function scrub(text) {
  text = String(text);
  for (const name of [...hidden].sort((a, b) => b.length - a.length)) text = text.split(name).join(PAIRING_FILE);
  if (text.includes('://') || text.includes('?')) {
    text = text.replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^/\s@"']+@/gi, '$1')
      .replace(/(https?:\/\/[^\s#]+)#[^\s"')]+/g, '$1')
      .replace(/\?[^\s?="']*=[^\s"')]*/g, '');
  }
  return text;
}

/** One line, written whole. */
function line(text) {
  const entry = stamp() + ' ' + scrub(text);
  if (process.env.SIBOOTX_ECHO && process.stderr) process.stderr.write(entry + '\n');
  const file = state.path('sibootx.log');
  if (written % 1000 === 0) trim(file);
  written++;
  try {
    fs.mkdirSync(state.home(), { recursive: true });
    fs.appendFileSync(file, entry + '\n');
  } catch (e) { /* the page still has it */ }
  recentLines.push(entry);
  if (recentLines.length > KEEP) recentLines.shift();
}

function recent() { return recentLines.slice(); }

module.exports = { line, recent, trim, hide, scrub, hidden, KEEP };
