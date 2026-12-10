'use strict';
// The app that loops 10.7.0.1 back to this iPhone, now that LocalDevVPN is
// gone from the App Store (December 2026), as the page's Turn on Loopback
// popup shows it: WireGuard, with Loopback.conf (saved in the Files app) and
// siboot X's own WireGuard server (device/wireguard.js). It works only while
// siboot X runs, and WireGuard stops in Airplane Mode.
//
// LocalDevVPN still works where it's installed.

const wireguard = require('./device/wireguard');

const WIREGUARD_STORE = 'https://apps.apple.com/app/id1441195209';

/** What the page's popup needs. */
function info() {
  return { wireguard_store: WIREGUARD_STORE, conf: wireguard.CONFIG_NAME, wireguard: wireguard.status() };
}

module.exports = { WIREGUARD_STORE, info };
