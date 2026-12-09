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

module.exports = { APP_NAME, isNodeLab, appName };
