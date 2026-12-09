'use strict';
// What keeps Node.js Lab running behind an app whose JIT requests siboot X
// answers: a request that comes while Node is suspended is never answered.
// a-Shell's build plays silent audio; in Node.js Lab silent audio does not
// keep Node alive, Picture in Picture does (probe 4: no pause in 10 minutes
// with PiP, pauses of up to 28 s without). Only the page can start PiP (it
// needs a video element and a tap), so this module only counts who needs Node
// kept running: the page reads `held()` from /api/state and asks for PiP while
// it is true.

let holders = 0;
const listeners = new Set();

function notify() { for (const f of listeners) { try { f(holders > 0); } catch (e) { /* a page went */ } } }

/** Keeps Node running until the returned function is called (once). */
function hold() {
  holders += 1;
  if (holders === 1) notify();
  let released = false;
  return () => {
    if (released) return;
    released = true;
    holders -= 1;
    if (holders === 0) notify();
  };
}

function held() { return holders > 0; }
function count() { return holders; }
/** f(heldNow) whenever it changes; returns the function that stops it. */
function onChange(f) { listeners.add(f); return () => listeners.delete(f); }

module.exports = { hold, held, count, onChange };
