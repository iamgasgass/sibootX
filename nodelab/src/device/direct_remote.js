'use strict';
// Direct Connection with the RemotePairing record: the pairing siboot X made
// with Settings (or a remote pairing file imported), opened at this iPhone's
// own address, without a VPN (iLoader X's DirectLink.swift, `remotePairing`
// route). Port of ashell/sibootx/device/direct_remote.py.
//
// The RemotePairing service's port is dialled as lockdownd's is (direct.dial),
// then it goes as through Loopback: the handshake, pair-verify, createListener
// and the tunnel in TLS-PSK, whose port is dialled the same way.
//
// iOS has been seen to hang up on a connection that comes from the iPhone
// itself at its first message, before it reads anything of the file. So this
// way changes nothing until Check Direct Connection has opened it with the
// very record in use (`opens`): it goes first then, with the Lockdown file
// behind it, and is left again once it stops opening (`forget`). The record
// itself is never touched: through Loopback it works as ever.

const fs = require('fs');
const state = require('../state');
const { line: log } = require('../log');
const direct = require('./direct');
const session = require('./session');

// What came of a try.
const OPENED = 'opened', TURNED_AWAY = 'turned away', NOT_OPENED = 'not opened', NOT_ACCEPTED = 'not accepted',
  LOCKED = 'locked', NOT_REACHED = 'not reached';
// Its service answered, and the record opened nothing.
const STOPPED = [TURNED_AWAY, NOT_OPENED, NOT_ACCEPTED];
// Of two addresses', the one that says more.
const FURTHEST = [LOCKED, NOT_OPENED, NOT_ACCEPTED, TURNED_AWAY, NOT_REACHED];

const works = host => `Direct Connection works with the Remote pairing file: siboot X reached this iPhone without a VPN, at ${host}. It ` +
  'goes first from now on.';
const HAS_ONE = 'The pairing siboot X uses has a Remote pairing record already, and it stays. Check Direct Connection tries it.';
const MADE = 'The pairing file holds a Remote pairing record too now: it works through Loopback and for your apps. Check Direct ' +
  'Connection tries it without a VPN.';
// How long the service has to answer the handshake (s).
const ANSWER_WAIT = 3;
const ASK_EVERY = 60 * 1000;

/** An outcome in the user's words. */
function note(outcome, why = '') {
  return {
    [OPENED]: 'The Remote pairing file opened it too, and goes first from now on.',
    [TURNED_AWAY]: 'Remote pairing file: iOS closed the connection before reading it, as it does when the iPhone connects ' +
      'to itself. The file still works through Loopback.',
    [NOT_OPENED]: `Remote pairing file: the pairing service answered, but the connection didn't open (${why}).`,
    [NOT_ACCEPTED]: "Remote pairing file: the pairing service answered, and doesn't know this file.",
    [LOCKED]: 'Remote pairing file: this iPhone is locked.',
    [NOT_REACHED]: "Remote pairing file: not tried, because this iPhone's pairing service didn't answer.",
  }[outcome];
}

const further = (outcome, than) => FURTHEST.indexOf(outcome) < FURTHEST.indexOf(than);

// --- the record it opened with ------------------------------------------------------------

const keyOf = record => (record && record.host ? record.host.publicKey().toString('hex') : '');

/** Whether a check opened Direct Connection with this very record: another
 *  one, from pairing again or an import, is checked anew. */
function opens(record) {
  const key = keyOf(record);
  return key !== '' && state.readText('direct-remote').trim() === key;
}
function remember(record) { state.writePrivate(state.path('direct-remote'), keyOf(record)); }
/** Left out until a check opens it again. */
function forget() { try { fs.unlinkSync(state.path('direct-remote')); } catch (e) { /* none */ } }

// --- where the service listens --------------------------------------------------------------

function savedPort() {
  const text = state.readText('direct-remote-port').trim();
  const p = /^\d+$/.test(text) ? parseInt(text, 10) : 0;
  return p > 0 && p < 65536 ? p : null;
}

/** Where it was last, where Loopback found it, and its usual port. It moves
 *  with a restart. */
function ports() { return [...new Set([savedPort(), session.savedPort(''), session.PAIRING_PORT].filter(Boolean))]; }

let asked = null;       // when this iPhone was last asked for the port without a check

/** Once a minute at most: the port moves only with a restart. */
function due() {
  const now = Date.now();
  if (asked !== null && now - asked < ASK_EVERY && now >= asked) return false;
  asked = now;
  return true;
}
function askAgain() { asked = null; }

/** [port, ANSWERED] where the RemotePairing service answers at `host`, or
 *  [null, what it did instead]: HUNG_UP when a port that takes the connection
 *  closes it at the first message. `follow`: where it isn't at a port known,
 *  this iPhone's own mDNS is asked. `search`: a check, which also asks this
 *  iPhone's own mDNS for the port and then, when that says nothing, knocks on
 *  every dynamic port; told how far it is (0-100). Not `knock`: that last part
 *  is left out, done at another of its addresses, where the same service
 *  listens. `stop`: {on} ends the knocking. */
async function find(host, { search = null, knock = true, follow = false, stop = null } = {}) {
  const tried = [];
  let hung = false, said = session.SILENT;
  const answers = async port => {
    tried.push(port);
    const what = await session.ask(host, port, ANSWER_WAIT, direct.dial);
    if (what === session.HUNG_UP) hung = true;
    if (search && (what !== session.REFUSED || tried.length <= 4)) log(`direct: the pairing port ${port} at ${host}: ${what}`);
    return what;
  };
  const found = port => {
    if (port !== savedPort()) {
      try { state.writePrivate(state.path('direct-remote-port'), String(port)); } catch (e) { /* next time */ }
    }
    return [port, session.ANSWERED];
  };
  for (const port of module.exports.ports()) {
    said = await answers(port);
    if (said === session.ANSWERED) return found(port);
  }
  if (search || (follow && !hung && due())) {
    const advertised = await session.advertisedPorts();
    log(`direct: this iPhone advertises its pairing service on ${advertised.join(', ') || 'no port'}`);
    for (const port of advertised) {
      if (tried.includes(port)) continue;
      said = await answers(port);
      if (said === session.ANSWERED) return found(port);
    }
    if (search && !advertised.length && knock) {
      const rest = [];
      for (let p = session.PAIRING_PORT + 1; p < 65536; p++) if (!tried.includes(p) && p !== direct.port()) rest.push(p);
      let port = null;
      try { port = await session.sweep(rest, search, 64, 250, 2.0, host, stop, answers); } catch (e) {
        if (!(e instanceof session.NoRoute)) throw e;
      }
      log(`direct: searched ${rest.length} ports at ${host}: ${port || 'none is the pairing service'}`);
      if (port) return found(port);
    }
  }
  return [null, hung ? session.HUNG_UP : said];
}

/** What a tunnel that didn't open says (session's errors): [outcome, why]. */
function outcomeOf(error) {
  if (error instanceof session.NotPaired) return [NOT_ACCEPTED, ''];
  return [direct.isLocked(error.message) ? LOCKED : NOT_OPENED, error.message];
}

module.exports = { OPENED, TURNED_AWAY, NOT_OPENED, NOT_ACCEPTED, LOCKED, NOT_REACHED, STOPPED, HAS_ONE, MADE, works, note, further,
  opens, remember, forget, savedPort, ports, askAgain, find, outcomeOf };
