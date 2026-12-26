'use strict';
// Developer portal › Anisette on this iPhone › Client configuration, with the
// fields of SideStore's page of that name: what this iPhone's own anisette
// engine tells Apple it is. A value left out is siboot X's own; servers say
// themselves what they are. Port of ashell/sibootx/apple/clientconfig.py.

const crypto = require('crypto');
const http = require('../http');
const state = require('../state');
const { line: log } = require('../log');

// siboot X's own Xcode version and language (GrandSlam and the developer services).
const XCODE = '14.2 (14C18)', LOCALE = 'en_US';
// Each value: its key in SideStore's file, the other names it goes by in one (an older SideStore's, a server's, the
// header's), what the page calls it, what it has to look like, and how to say so.
const FIELDS = [
  ['clientInfo', ['client_info', 'X-Mme-Client-Info', 'X-MMe-Client-Info'], 'Client Info',
    /^<[^<>;]{1,64}> <[^<>;]{1,32};[^<>;]{1,32};[^<>;]{1,32}> <[^<>]{1,256}>$/,
    'looks like <MacBookPro18,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>'],
  ['userAgent', ['user_agent', 'User-Agent'], 'User Agent', /^[ -~]{1,256}$/, 'is one line of plain letters'],
  ['customDeviceID', ['custom_device_id', 'deviceUniqueIdentifier', 'X-Mme-Device-Id'], 'Device Identifier',
    /^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/, 'is a UUID'],
  ['customLocalUserID', ['custom_local_user_id', 'localUserID', 'X-Apple-I-MD-LU'], 'Local User ID', /^[!-~]{1,128}$/,
    'is letters and digits, with no space'],
  ['customSerialNumber', ['custom_serial_number', 'serialNumber', 'X-Apple-I-SRL-NO'], 'Serial Number', /^[A-Za-z0-9]{1,32}$/,
    'is letters and digits'],
  ['customRoutingInfo', ['custom_routing_info', 'routingInfo', 'X-Apple-I-MD-RINFO'], 'Routing Info', /^[0-9]{1,19}$/, 'is a number'],
  ['customLocale', ['custom_locale', 'locale', 'X-Apple-Locale'], 'Locale', /^[A-Za-z]{2,3}([_-][A-Za-z0-9]{2,8}){0,3}$/, 'looks like en_US'],
  ['customTimeZone', ['custom_time_zone', 'timeZone', 'X-Apple-I-TimeZone'], 'Time Zone', /^[A-Za-z0-9_+:/ -]{1,64}$/, 'looks like UTC or EDT'],
  ['customXcodeVersion', ['custom_xcode_version', 'xcodeVersion', 'X-Xcode-Version'], 'Xcode Version', /^[A-Za-z0-9.() ]{1,64}$/,
    'looks like 26.0 (26A242)'],
];
const PLAIN = /^[ -~]*$/;
// What Apple is told when an identity is made: with another of these it's another Mac, with an identity of its own.
const IDENTITY = ['clientInfo', 'customDeviceID', 'customLocalUserID'];

/** siboot X's own values; empty ones are the identity's or Apple's, or not sent at all. */
function defaults() {
  const anisette = require('./anisette');
  const own = {};
  for (const [key] of FIELDS) own[key] = '';
  return Object.assign(own, { clientInfo: anisette.CURRENT_MAC_CLIENT_INFO, userAgent: anisette.CURRENT_MAC_USER_AGENT,
    customLocale: LOCALE, customXcodeVersion: XCODE });
}

/** The values that differ from siboot X's own, checked; the Error says which one can't be sent. */
function clean(values) {
  const out = {}, own = defaults();
  for (const [key, , title, shape, looks] of FIELDS) {
    let v = Object.prototype.hasOwnProperty.call(values, key) ? values[key] : null;
    if (v === null || v === undefined) continue;
    if (typeof v !== 'string') throw new Error(title + " isn't text.");
    v = v.trim();
    // Apple refuses the newer spelling since November 2026 (claimInfo does the same for a server's).
    if (key === 'clientInfo') v = v.split(/\s+/).join(' ').replace('<macOS;', '<Mac OS X;');
    if (!v || v === own[key]) continue;
    if (!PLAIN.test(v) || !shape.test(v)) throw new Error(title + ' ' + looks + '.');
    out[key] = v;
  }
  return out;
}

/** What's saved. A value that couldn't be sent (settings.json edited by hand) counts as left out. */
function current() {
  const out = {}, saved = state.settings().anisette_client;
  for (const [key] of FIELDS) {
    try { Object.assign(out, clean({ [key]: saved[key] })); } catch (e) { /* left out */ }
  }
  return out;
}

function found(text) {
  let d;
  try { d = JSON.parse(text); } catch (e) { throw new Error("That isn't JSON."); }
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error("That isn't a client configuration.");
  const out = {};
  for (const [key, others] of FIELDS) {
    const name = [key, ...others].find(n => d[n] !== null && d[n] !== undefined);
    if (name !== undefined) out[key] = d[name];
  }
  if (Object.keys(d).length && !Object.keys(out).length) throw new Error("That isn't a client configuration.");
  return out;
}

/** The keys a configuration's JSON gives a value for, siboot X's own or not. */
const named = text => Object.keys(found(text));

/** The values in a configuration file, SideStore's or one siboot X or iLoader X exported, or in a server's answer. */
const parse = text => clean(found(text));

/** As SideStore exports it: the client info and user agent always, the others only when set. */
function asJson(values) {
  const own = defaults(), full = {};
  for (const [key] of FIELDS) {
    const v = values[key] || (key === 'clientInfo' || key === 'userAgent' ? own[key] : '');
    if (v) full[key] = v;
  }
  return JSON.stringify(full, null, 2);
}

/** What tells the identities apart: '' for siboot X's own Mac. */
function identity(values) {
  if (!IDENTITY.some(k => values[k])) return '';
  return crypto.createHash('sha256').update(IDENTITY.map(k => values[k] || '').join('\n')).digest('hex').slice(0, 8);
}

/** [server, its /v3/client_info as text]: the first of `servers` that answers. */
async function fetch(client, servers) {
  let why = 'no server to ask';
  for (const server of servers) {
    try {
      const r = await client.get(server + '/v3/client_info', { timeout: 15000 });
      const text = (await r.read()).toString('utf8');
      if (!r.ok) throw new http.HttpError('HTTP ' + r.status);
      if (text.length > 16384) throw new Error('its answer is too long');
      parse(text);
      return [server, JSON.stringify(JSON.parse(text), null, 2)];
    } catch (e) {
      why = server.replace(/^https?:\/\//, '') + ': ' + e.message;
      log('anisette: client info: ' + why);
    }
  }
  throw new Error('No anisette server answered (' + why + ')');
}

module.exports = { XCODE, LOCALE, FIELDS, defaults, clean, current, named, parse, asJson, identity, fetch };
