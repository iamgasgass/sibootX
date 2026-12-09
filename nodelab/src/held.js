'use strict';
// iOS suspends Node.js Lab in the background (when no Picture in Picture
// keeps it running) and takes its sockets, the tunnel to the device too.
// siboot X notices afterwards: a ticker whose second took 5 s or more (the
// wall clock goes on while Node is stopped). The log says so, and so does a
// task that failed meanwhile. Port of ashell/sibootx/held.py.

const host = require('./host');
const { line: log } = require('./log');

const WHY = `Keep ${host.appName()} open, or Picture in Picture on, until siboot X is done.`;

class Hold { constructor(number, secs, at) { this.number = number; this.secs = secs; this.at = at; } }

let last = null, timer = null, count = 0, before = 0;
const listeners = new Set();

function start() {
  if (timer) return;
  before = Date.now();
  timer = setInterval(() => {
    const now = Date.now();
    const gap = (now - before) / 1000 - 1;
    before = now;
    if (gap >= 5) {
      count += 1;
      last = new Hold(count, Math.round(gap), now / 1000);
      log(`held: iOS stopped ${host.appName()} for ${Math.round(gap)} s`);
      for (const f of listeners) { try { f(last); } catch (e) { /* a listener's own */ } }
    }
  }, 1000);
  if (timer.unref) timer.unref();   // vm2 (Node.js Lab) gives timers without unref
}

/** Ends the ticker (siboot X stops, or starts again into a new build). */
function stop() { if (timer) { clearInterval(timer); timer = null; } }

/** `f(hold)` after each stop iOS made: the tunnel and sockets need opening again. */
function onHold(f) { listeners.add(f); return () => listeners.delete(f); }

module.exports = { WHY, Hold, start, stop, onHold, last: () => last };
