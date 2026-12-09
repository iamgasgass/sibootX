'use strict';
// The files siboot X carries (its page, iLoader X's art, Apple's
// certificates). The built sibootx.js carries them inside itself
// (global.__SIBOOTX_RESOURCES__, set by the bundle); run from the source, they
// are read from ashell/sibootx (certs, assets) and nodelab/src (web.html).

const fs = require('fs');
const path = require('path');

const cache = new Map();

function get(name) {
  if (cache.has(name)) return cache.get(name);
  let data = null;
  const embedded = global.__SIBOOTX_RESOURCES__;
  if (embedded && Object.prototype.hasOwnProperty.call(embedded, name)) {
    data = Buffer.from(embedded[name], 'base64');
  } else {
    for (const base of [__dirname, path.join(__dirname, '..', '..', 'ashell', 'sibootx')]) {
      try { data = fs.readFileSync(path.join(base, name)); break; } catch (e) { /* next */ }
    }
  }
  if (data === null) throw new Error('siboot X lacks ' + name);
  cache.set(name, data);
  return data;
}

function has(name) {
  try { get(name); return true; } catch (e) { return false; }
}

module.exports = { get, has };
