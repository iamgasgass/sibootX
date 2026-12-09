'use strict';
// One log for everything: timestamped lines in .sibootx/sibootx.log (its
// newest part only, see `trim`), and the last lines in memory for the page.

const fs = require('fs');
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

/** One line, written whole. */
function line(text) {
  const entry = stamp() + ' ' + text;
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

module.exports = { line, recent, trim, KEEP };
