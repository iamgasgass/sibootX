'use strict';
// What siboot X asks of the app it runs in, Node.js Lab (as ashell.py asks of
// a-Shell). Node.js Lab runs Node with no commands of its own: no way to open
// another app's URL, no clipboard, no web view to show. So the page does all
// three, in the app's own browser (the 🌐 button), where the user opens
// http://127.0.0.1:<port>/: a link it follows (livecontainer://,
// shortcuts://), navigator.clipboard, and the page itself. Node stays running
// in the background only while the page plays media (Picture in Picture):
// awake.js counts what needs it, the page asks for it.

const APP_NAME = 'Node.js Lab';

/** Whether siboot X runs in Node.js Lab: iOS, and Node.js Lab's Documents/root folder. */
function isNodeLab() {
  const state = require('./state');
  return process.platform === 'ios' || /\/Documents\/root(\/|$)/.test(state.rootFolder());
}

const appName = () => APP_NAME;

/** This iPhone's iOS as [major, minor], from the Darwin kernel Node.js Lab
 *  runs on (os.release()): Darwin 23 is iOS 17, 24 is 18, 25 is 26 (Apple
 *  skipped 19 to 25), and from 27 on they're the same number: iOS 27.0.1's
 *  is Darwin 27.0. Its minor is iOS's (Darwin 25.4.0 is iOS 26.4).
 *  $SIBOOTX_IOS ("26.3") stands in for it in tests. null when it can't be told
 *  (a computer, a tool that isn't Node.js Lab on iOS), as ashell.py's
 *  ios_version (siboot 2.4.0). */
function iosVersion() {
  const text = process.env.SIBOOTX_IOS;
  const two = t => {
    const parts = String(t).split('.').slice(0, 2).map(p => (/^\d+$/.test(p) ? parseInt(p, 10) : NaN));
    return parts.length && !parts.some(Number.isNaN) ? [parts[0], parts.length > 1 ? parts[1] : 0] : null;
  };
  if (text) return two(text);
  if (process.platform !== 'ios' && !(process.platform === 'darwin' && isNodeLab())) return null;
  let v;
  try { v = two(require('os').release()); } catch (e) { return null; }
  if (!v) return null;
  return [v[0] <= 24 ? v[0] - 6 : v[0] <= 26 ? v[0] + 1 : v[0], v[1]];
}

/** This iPhone's iOS for the page and messages ("26.3"), or "". */
function iosText() {
  const v = iosVersion();
  return v ? v[0] + '.' + v[1] : '';
}

module.exports = { APP_NAME, isNodeLab, appName, iosVersion, iosText };
