'use strict';
// Mobile Data Mode (beta): SideInstaller 2.3.0's (its MobileDataMode.swift),
// as siboot 2.2.0 has it (FrizzleM/siboot c4c475c), in siboot X. Port of
// ashell/sibootx/mobiledata.py.
//
// While this iPhone is on mobile data and not on Wi-Fi, iOS keeps its remote
// pairing listener closed, so every new tunnel the loopback would carry to
// it is refused, on every port (`netinfo.Links.mobileOnly`). In Airplane Mode the
// listener is open, and a tunnel opened then keeps working once mobile data is
// back (SideInstaller's notes: iPhone 16, iOS 27.2.1, 2026-11-26), as
// StikDebug's Airplane Mode hint relies on.
//
// So, once the user agrees, what they started has them turn Airplane Mode on
// before each new tunnel, opens it, and has them turn Airplane Mode off again
// before a step that needs the internet. siboot X keeps its tunnel while it
// answers anyway (`App.device`), and every service it uses goes through that
// one tunnel on siboot X's own TCP stack, so the tunnel opened in Airplane
// Mode carries the rest. While the mode is on, JIT asks RSD again through it
// once the disk image is on, instead of opening another; a served app's own
// tunnel (iLoader X 1.6's JIT) is opened through Airplane Mode as well.
//
// Only what the user starts asks: an install, or a task the page asked for
// with a tap. A tool's list read as its page opens (`quiet`) never does, nor
// does `sibootx refresh` or `sibootx openjit` with no page to answer on
// (`App.headless`). Pairing still needs Wi-Fi: siboot X announces itself to
// Settings at the Wi-Fi address.
//
// In Node.js Lab, mobile data is often told by the internet answering rather
// than by pdp_ip0 (netinfo.links says why). Every step is logged under
// "Mobile Data Mode:", to tell which features it works for. The loopback has
// to keep running in Airplane Mode: LocalDevVPN does, WireGuard doesn't (it
// pauses without a network), so through WireGuard it isn't offered.

const host = require('./host');
const sessionMod = require('./device/session');
const netinfo = require('./pairing/netinfo');
const { line } = require('./log');
const { sleep } = require('./util');

// Why Airplane Mode has to go off before the next step: the popup's sentence,
// and the log's words.
const NEEDS = {
  install: ['Next, siboot X signs in to Apple, downloads the app and has Apple sign it, which needs the internet.',
    'sign-in, download and signing'],
  refresh: ['Next, siboot X signs in to Apple and has Apple sign the apps again, which needs the internet.',
    'sign-in and signing'],
  apple: ['Next, siboot X signs in to Apple, which needs the internet.', 'sign-in'],
  download: ['Next, siboot X downloads the app, which needs the internet.', 'the download'],
  'disk image': ['Next, siboot X downloads the developer disk image and has Apple sign it for this iPhone, which ' +
    'needs the internet.', 'the disk image'],
};

// What a popup waits for, shown under its steps.
const WAIT_AIRPLANE = 'Waiting for Airplane Mode…';
const WAIT_MOBILE = 'Waiting for mobile data…';

/** What the Airplane Mode popup waits for when the loopback stopped (`via`:
 *  the app it went through, session.loopbackKind). */
function waitVpn(via) {
  if (via === sessionMod.LOCALDEVVPN) {
    return "Airplane Mode is on, but LocalDevVPN isn't connected. Open it and connect it again.";
  }
  return "Airplane Mode is on, but Loopback isn't. Turn it on again.";
}

function keepOn(via) {
  return via === sessionMod.LOCALDEVVPN ? 'LocalDevVPN connected' : 'Loopback on';
}

const secs = since => (Date.now() - since) / 1000;

/** One thing the user started, from its first step to its last. It asks at
 *  most once whether to use Mobile Data Mode. */
class Action {
  constructor(name, quiet = false, cancelled = 'Cancelled.') {
    this.name = name;
    this.quiet = quiet;           // a page's own load, which never asks
    this.cancelled = cancelled;   // what a Cancel ends it with
    this.started = Date.now();
    this.accepted = null;         // the answer to the offer; null until it's been asked
    this.skipped = false;         // quiet, on mobile data alone: ends without a word
    this.ended = false;
    this.tunnels = 0;             // tunnels opened in Airplane Mode for it
    this.airplane = 0;            // times Airplane Mode was asked for, on and off
  }
}

/** Mobile Data Mode for one App. Its popups are the App's questions (kind
 *  "mobile"); `on`, the "connecting" popup and the "you can turn off Airplane
 *  Mode" note are in the App's state (`i.mobile`). */
class Mode {
  constructor(app, Cancelled) {
    this.app = app;
    this.Cancelled = Cancelled;   // the App's Cancelled
    this.on = false;              // from the first yes until Wi-Fi is back
    this.dialing = false;         // a dial in Airplane Mode, until it ends
    this.watching = false;
  }

  set(values) { Object.assign(this.app.i.mobile, values); }

  log(text) { module.exports.log('Mobile Data Mode: ' + text); }

  // ------------------------------------------------------------ actions

  /** What the user started, in its own job (an install or a task): call it
   *  inside the job's AsyncLocalStorage run. */
  begin(name, quiet = false, cancelled = 'Cancelled.') {
    const action = new Action(name, quiet, cancelled);
    const store = this.app.local.getStore();
    if (store) store.mobile = action;
    return action;
  }

  action() {
    const store = this.app.local.getStore();
    const a = store && store.mobile;
    return a && !a.ended ? a : null;
  }

  canAsk() {
    const a = this.action();
    return a !== null && !a.quiet && !this.app.headless;
  }

  /** At the end of what `begin` started, whichever way it went. */
  async finish(action) {
    action.ended = true;
    if (this.dialing) {
      this.dialing = false;
      this.set({ connecting: false });
    }
    if (action.accepted !== true && !action.airplane) return;
    this.log(`${action.name} ended after ${Math.round(secs(action.started))} s: ${action.tunnels} tunnel(s) opened ` +
      `in Airplane Mode, Airplane Mode asked for ${action.airplane} time(s).`);
    if (this.on && (await netinfo.links()).offline) this.note();
  }

  // ------------------------------------------------------------ tunnels

  /** Before a new tunnel is opened. On mobile data alone, in something the
   *  user started, it asks whether to use Mobile Data Mode (once per action),
   *  then has Airplane Mode turned on and waits for it. Throws the App's
   *  Cancelled when the user would rather use Wi-Fi, or cancels. Otherwise
   *  nothing is asked, and the route check after it says why the tunnel
   *  can't open, if it can't. `again`: the tunnel kept from Airplane Mode has
   *  closed. */
  async prepare(again = false) {
    if (sessionMod.overrideEndpoint()) return;
    const links = await netinfo.links();
    if (links.wifi) {
      this.leaveForWifi();
      return;
    }
    const a = this.action();
    if (!links.mobileOnly) {
      // Airplane Mode is on already (or nothing could be read): the tunnel opens as it is.
      if (this.on && links.known && a !== null) {
        this.dialing = true;
        this.set({ connecting: true, note: false });
      }
      return;
    }
    if (!this.canAsk()) {
      if (a !== null && a.quiet) {
        a.skipped = true;
        this.log(`${a.name} not started on mobile data (${links.summary()}): it wasn't a tap.`);
      }
      return;
    }
    if (!await sessionMod.vpnUp()) return;   // the route check says to turn on Loopback
    const via = sessionMod.loopbackKind();
    if (via === sessionMod.WIREGUARD) {
      this.log(`not offered for ${a.name}: WireGuard stops in Airplane Mode.`);
      return;                                // the route check says to join Wi-Fi
    }
    await this.accept(a, links);
    a.airplane += 1;
    const started = Date.now();
    this.log(again ? `the tunnel kept for ${a.name} has closed; asking for Airplane Mode again.` :
      `asking for Airplane Mode, for a new tunnel (${a.name}).`);

    const poll = async () => {
      const now = await netinfo.links();
      if (now.wifi) {
        this.log('Wi-Fi came on instead, so the tunnel opens the usual way.');
        return true;
      }
      if (now.mobile) return WAIT_AIRPLANE;
      if (await sessionMod.vpnUp(1, true)) {
        this.log(`Airplane Mode is on after ${secs(started).toFixed(1)} s (${now.summary()}).`);
        return true;
      }
      return waitVpn(via);
    };

    await this.app.hold({ stage: 'airplane_on', title: 'Turn on Airplane Mode',
      message: again ? 'The connection siboot X kept has closed, so it needs a new one.' : '',
      steps: ['Open Control Center: swipe down from the top-right corner of the screen.',
        `Tap Airplane Mode to turn it on. Leave Wi-Fi off and ${keepOn(via)}.`,
        `Come back to ${host.appName()}. siboot X carries on by itself.`] }, poll, a.cancelled);
    this.dialing = !(await netinfo.links()).wifi;
    if (this.dialing) this.set({ connecting: true });
  }

  /** After the dial `prepare` was for, whichever way it went. */
  async dialEnded(opened) {
    if (this.dialing && opened) {
      const a = this.action();
      if (a !== null) a.tunnels += 1;
      this.log(`tunnel opened in Airplane Mode (${(await netinfo.links()).summary()}).`);
    }
    this.dialing = false;
    this.set({ connecting: false });
  }

  /** Before a step that needs the internet, while Mobile Data Mode is on, in
   *  something the user started: if Airplane Mode is still on, has it turned
   *  off and waits until the iPhone is online again. The tunnel stays open
   *  meanwhile. Nothing otherwise. */
  async requireInternet(need) {
    if (!this.on || !this.canAsk()) return;
    if (!(await netinfo.links()).offline) return;
    const a = this.action();
    a.airplane += 1;
    const [sentence, words] = NEEDS[need];
    const started = Date.now();
    this.log(`asking for Airplane Mode off, for ${words}.`);

    const poll = async () => {
      const now = await netinfo.links();
      if (now.mobile || now.wifi) {
        this.log(`online again after ${secs(started).toFixed(1)} s (${now.summary()}).`);
        return true;
      }
      return WAIT_MOBILE;
    };

    await this.app.hold({ stage: 'airplane_off', title: 'Turn off Airplane Mode',
      message: 'siboot X is connected, and keeps its connection once mobile data is back.',
      notes: [sentence],
      steps: ['Open Control Center again.', 'Tap Airplane Mode to turn it off.',
        `Come back to ${host.appName()}. siboot X carries on once mobile data is back.`] }, poll, a.cancelled);
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      this.app.checkCancel();
      if (await module.exports.internet()) return;
      await sleep(500);
    }
    this.log(`still no answer from ${netinfo.INTERNET[0]}; going on anyway.`);
  }

  /** Back to the usual way: Wi-Fi is on. */
  leaveForWifi() {
    if (!this.on) return;
    this.on = false;
    this.set({ on: false });
    this.log('Wi-Fi is on, so tunnels open the usual way again.');
  }

  // ------------------------------------------------------------ asking

  async accept(a, links) {
    if (a.accepted === true) return;
    if (a.accepted === false) throw new this.Cancelled(a.cancelled);
    this.log(`offered for ${a.name} (${links.summary()}).`);
    this.set({ note: false });
    const answer = await this.app.ask('mobile', 'Try Mobile Data Mode?', {
      message: "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the " +
        'loopback then.',
      notes: ['Mobile Data Mode works around that with Airplane Mode: you turn it on while siboot X connects, and ' +
        'off again when siboot X needs the internet. siboot X tells you when.'],
      button: 'Try Mobile Data Mode', stage: 'offer',
      tip: 'Wi-Fi is the stable way, and the safer one. To use it, turn on Wi-Fi and try again.' });
    a.accepted = answer === true;
    if (answer !== true) {
      // "Use Wi-Fi Instead" ends it like Cancel: the offer already said how.
      this.log(answer === false ? `declined for ${a.name}.` : 'stopped from its popup.');
      throw new this.Cancelled(a.cancelled);
    }
    this.log(`accepted for ${a.name}.`);
    this.on = true;
    this.set({ on: true });
  }

  /** "You can turn off Airplane Mode", until the iPhone is online. */
  note() {
    this.set({ note: true });
    if (this.watching) return;
    this.watching = true;
    const watch = async () => {
      try {
        for (;;) {
          await sleep(1000);
          if (!this.app.i.mobile.note) return;
          const now = await netinfo.links();
          if (now.mobile || now.wifi) {
            this.set({ note: false });
            return;
          }
        }
      } finally {
        this.watching = false;
      }
    };
    watch().catch(e => this.log('the note: ' + e.message));
  }

  closeNote() { this.set({ note: false }); }
}

/** Whether a request gets through now: mobile data has an address a moment before it does. */
function internet(ms = 2000) { return netinfo.reachable(netinfo.INTERNET[0], netinfo.INTERNET[1], ms); }

module.exports = { NEEDS, WAIT_AIRPLANE, WAIT_MOBILE, waitVpn, keepOn, Action, Mode, internet, log: line };
