"""siboot X while it runs: iLoader X's app, served as a page. The state the
page shows, the install run with iLoader X's eight steps, the one tool
task at a time, the popups it asks through, and the device and Apple
sessions it keeps between them (BariStore's app is the model).

Each install or tool task runs on a thread of its own. Python can't stop a
thread from outside, so Cancel ends the run on the page at once and the
thread stops at its next step, question or download piece."""

import base64
import binascii
import contextlib
import json
import os
import plistlib
import re
import secrets
import threading
import time
import traceback

from . import VERSION, ashell, catalog, courier, crashes, customize, devices, enterprise, expiry, handoff, held, http, install, lcapps, location, loopback, maps, \
    mobiledata, planner, routes, sounds, sources, state, switch
from .apple import accounts, anisette, clientconfig, gsa, portal as portal_mod, storelogin
from .device import direct, direct_remote, dvt, jit, lockdown, remote_record, rppairing, services, session as session_mod, \
    tcp, tls_psk, xpc
from .log import line as log
from .pairing import flow, identity, imported, netinfo
from .sign import bundle, p12

# iLoader X's eight steps, as its Install tab names them.
STEPS = ("network", "pair", "connect", "signin", "download", "sign", "install", "finish")
PENDING, ACTIVE, WAITING, DONE, FAILED = "pending", "active", "waiting", "done", "failed"

DEVMODE_OFF = "Developer Mode is off."
NO_DEVICE = "This iPhone isn't paired yet. Pair it in Tools › Pairing."
# Below iOS 27 Settings has no Pair with siboot X: a pairing file made on a
# computer is imported instead (pairing/imported.py), as iLoader X asks.
NEEDS_PAIRING_FILE = ("iOS %s can't pair with itself: that needs iOS 27. Import a pairing file made on a computer "
                      "in Tools › Pairing.")
IMPORTED_REFUSED = ("This iPhone doesn't take the pairing file you imported (%s): it's for another iPhone, or this "
                    "one was erased or its computers' trust reset since. Make a new one on a computer and import it.")
IMPORT_STEPS = [
    "On a computer, open idevice_pair with this iPhone plugged in and unlocked.",
    "Choose “Remote pairing” (what Loopback needs from iOS 26.4 on) or “Lockdown” (Direct Connection, without a "
    "VPN; Loopback too below iOS 26.4), click “Create”, then “Save to file…”. A jitterbugpair file is a Lockdown one.",
    "Put the file in Files on this iPhone (AirDrop, iCloud Drive).",
    "In siboot X, open Tools › Pairing and tap Import pairing file."]
IMPORT_GUIDE = {"title": "Import a pairing file", "action": ["Open Tools › Pairing", "#tools/pairing"],
                "steps": IMPORT_STEPS}
# What only another iPhone's RemotePairing record reaches: lockdownd answers
# through this iPhone's loopback alone.
LOCKDOWN_THIS_IPHONE = ("%s holds only a lockdown record, which works for this iPhone alone, through Loopback. For "
                        "another iPhone import a remote pairing file (idevice_pair › Remote pairing), or pair it in "
                        "Tools › Devices.")
BUSY = "siboot X is busy. Try again when it’s done."
# The Apple ID's saved sign-in, and what the other anisette engine's is called while it waits.
PAIRING_NEEDS_WIFI = ("Pairing needs Wi-Fi: siboot X shows itself to Settings over Wi-Fi. Join Wi-Fi and pair once; "
                      "after that, Mobile Data Mode (beta) works on mobile data.")
# What to try first where Direct Connection is set up and this iPhone doesn't answer.
OTHER_NETWORK = "Try the other network first: join Wi-Fi, or turn on Personal Hotspot. Loopback, below, is the backup."
LOOK_EVERY = 3.0            # seconds between two looks for it under the popup
# Under the Turn on Loopback popup while nothing answers.
WAITING_LOOPBACK = "Waiting for Loopback…"


# When only Direct Connection could reach this iPhone (a lockdown record alone, iOS 26.4 on).
DIRECT_GUIDE = {"title": "Connect without a VPN", "action": ["Open Tools › Pairing", "#tools/pairing"], "steps": [
    "Join Wi-Fi, or turn on Personal Hotspot with Wi-Fi left on.", "Keep this iPhone unlocked.",
    "In Tools › Pairing, tap Check Direct Connection: it says what's missing."]}


def record_alone():
    """Whether this iPhone's pairing goes nowhere through Loopback: a
    lockdown record alone, from iOS 26.4 on (only Direct Connection opens
    with it)."""
    if session_mod.remote() is not None or flow.lockdown_works() or not direct.enabled():
        return False
    record = flow.load_record()
    return record is not None and record.host is None


def route_guide(why):
    """An install's guide for a route check that failed (session.route)."""
    if session_mod.remote() is not None:
        return {"title": "Reach the other iPhone", "action": None, "steps": [
            "Keep both iPhones on the same Wi-Fi.", "Unlock the other iPhone.", "Tap Install again."]}
    if why == session_mod.MOBILE_DATA_WIREGUARD:
        return {"title": "Join Wi-Fi", "action": None, "steps": [
            "Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.", "Tap Install again."]}
    if why == session_mod.WIREGUARD_TAKEN:
        return {"title": "Close the other app", "action": None, "steps": [
            "Swipe SideStore and iLoader X away in the App Switcher.", "Tap Install again."]}
    return {"title": "Turn on Loopback", "action": ["Set up Loopback", "loopback"], "steps": [
        "Join Wi-Fi.", "Turn on Loopback in WireGuard.", "Tap Install again."]}


class Failure(Exception):
    """A task's end, in words for the page, with iLoader X's guide for it
    when there's one ({title, steps, action: [label, what] or None})."""

    def __init__(self, message, guide=None):
        super().__init__(message)
        self.guide = guide


class Cancelled(Failure):
    pass


def unpaired_device():
    """What the page knows of the iPhone before a pairing. `imported`: the
    pairing file's name when siboot X connects with one imported. `direct`:
    this iPhone's address when lockdownd answers there without a VPN
    (device/direct.py), "" when it doesn't (`direct_why`: why), None before it was looked at."""
    return {"paired": False, "name": "", "udid": "", "model": "", "ios": "", "devmode": None, "vpn": None,
            "via": None, "mobile": None, "imported": "", "direct": None, "direct_why": ""}


def not_paired():
    """Why there's no device yet: not paired, or (this iPhone below iOS 27,
    which can't pair with itself) no pairing file imported."""
    if session_mod.remote() is not None:
        return NO_DEVICE
    return NO_DEVICE if flow.can_self_pair() else NEEDS_PAIRING_FILE % ashell.ios_text()


class NotPairedYet(Exception):
    pass


# How long the iPhone is asked whether an app landed after iOS's answer was
# lost: at least CONFIRM_FOR seconds, and a second more every CONFIRM_RATE
# bytes, every CONFIRM_EVERY.
CONFIRM_FOR, CONFIRM_RATE, CONFIRM_EVERY = 30, 20e6, 3


def _bounded(f, secs, why):
    """f() on a thread of its own, at most `secs` seconds: after a-Shell was
    in the background, a tunnel iOS took away may never answer. What it
    gives after that (a tunnel that opened too late) is closed, not left
    open beside the next one with its threads and socket."""
    out = {}
    guard = threading.Lock()

    def run():
        try:
            value = f()
        except BaseException as e:
            with guard:
                out["error"] = e
            return
        with guard:
            if not out.get("abandoned"):
                out["value"] = value
                return
        close = getattr(value, "close", None)
        if callable(close):
            log("device: what opened after %d s is closed (too late)" % secs)
            try:
                close()
            except Exception:
                pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(secs)
    with guard:
        if "value" not in out and "error" not in out:
            out["abandoned"] = True
            raise session_mod.NoRoute(why)
    if "error" in out:
        raise out["error"]
    return out.get("value")


def words(e):
    """An exception in words for the page; one siboot X didn't expect is
    logged with where it happened."""
    known = (Failure, NotPairedYet, gsa.LoginError, portal_mod.PortalError, install.InstallError,
             catalog.CatalogError, session_mod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError,
             services.ServiceError, location.LocationError, dvt.DvtError, routes.RouteError, planner.PlanError,
             maps.MapError, tcp.TcpError, xpc.XpcError, tls_psk.TlsError, RuntimeError, ValueError, OSError,
             TimeoutError)
    if isinstance(e, known):
        if isinstance(e, portal_mod.PortalError) and e.code == 1102:
            return TOO_YOUNG
        return str(e) or type(e).__name__
    log("crashed:\n%s" % "".join(traceback.format_exception(type(e), e, e.__traceback__)))
    return "siboot X failed: %s: %s" % (type(e).__name__, e)


BOOT = os.urandom(6).hex()


def boot_id():
    """This run's id: the page reloads when it changes (a new siboot X)."""
    return BOOT


def _text(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


# A capability as Apple names it (INCREASED_MEMORY_LIMIT): what Tools › Entitlements may ask for.
_CAPABILITY = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


def memory_note(prepared):
    """What an install or Sign again says when the profile came without
    Increased Memory Limit: with Apple's words when it refused it."""
    why = prepared.memory_refused
    return "Apple didn't add Increased Memory Limit to its profile%s." % (" (%s)" % why.rstrip(".") if why else "")


def display_name(d):
    """An installed app's name as its Home Screen shows it."""
    return _text(d, "CFBundleDisplayName") or _text(d, "CFBundleName") or _text(d, "CFBundleIdentifier")


def steps_for(build):
    name = catalog.SHORT[build]
    titles = {"network": "Check the connection", "pair": "Get pairing file", "connect": "Open the device link",
              "signin": "Sign in to Apple ID", "download": "Use your imported IPA" if build == catalog.CUSTOM
              else "Download %s" % name, "sign": "Sign the app",
              "install": "Install it" if build == catalog.CUSTOM else "Install %s" % name, "finish": "Finish setup"}
    return [{"key": k, "title": titles[k], "state": PENDING} for k in STEPS]


# How the portal and the sign-in say that a request to Apple didn't get through (not Apple refusing it).
LOST_WORDS = ("developer services: ", "gsa.apple.com: ")
TOO_YOUNG = ("Apple's developer services aren't available to this Apple Account: its owner is too young for them, or it "
             "can't use them. Use another Apple ID.")


def sign_failure(e):
    """A signing failure, with iLoader X's guide for it when there's one."""
    m = str(e).lower()
    if any(w in m for w in LOST_WORDS):
        guide = {"title": "The connection was lost", "action": None, "steps": [
            "The connection to Apple was lost while signing. Your Apple ID and the app are fine.",
            "Check Wi-Fi or mobile data, and any VPN, then install again."]}
    elif "app id" in m and ("all 10" in m or "no app id left" in m):
        guide = {"title": "Out of App IDs", "action": None, "steps": [
            "A free Apple ID gets 10 App IDs a week, one per app.", "Wait for one to expire, or use another Apple ID."]}
    elif "1102" in m:
        guide = {"title": "Apple won't sign for this Apple ID", "action": None, "steps": [
            "Apple's developer services aren't available to this Apple Account: its owner is too young for them.",
            "Use another Apple ID."]}
    elif "2160" in m:
        guide = {"title": "Verify the Apple ID's email", "action": None, "steps": [
            "Verify your email at account.apple.com.", "Then install again."]}
    elif "register this iphone" in m or "8220" in m:
        guide = {"title": "Apple wouldn't register this iPhone", "action": None, "steps": [
            "A team can register 100 devices a year.", "Try again later, or use another Apple ID."]}
    else:
        guide = None
    return Failure(str(e), guide)


def day(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def refresh_line(done, again, moved):
    """A refresh's answer in one line: the apps refreshed, the ones signed again and why (BariStore's issue 56),
    the old copies to delete, and the day the apps it refreshed last until."""
    if not done:
        return ""
    parts = ["Refreshed %s." % ", ".join(e.name for e in done)]
    if again:
        whys = {}
        for name, why in again:
            whys.setdefault(why, []).append(name)
        parts += ["%s %s signed again: %s." % (", ".join(names), "was" if len(names) == 1 else "were", why)
                  for why, names in whys.items()]
    if moved:
        parts.append("Delete the old %s of %s." % ("copy" if len(moved) == 1 else "copies", ", ".join(moved)))
    until = min((e.expires for e in done if e.expires), default=0)
    if until:
        parts.append("%s until %s." % ("It lasts" if len(done) == 1 else "They last", day(until)))
    return " ".join(parts)


CUSTOM_PART = "Custom.part"      # an IPA on its way into downloads/Custom.ipa


def saved_team():
    """The team saved for the signed-in Apple ID: (id, name, free or None)."""
    return accounts.team_of()


def offer(listed, e, ios=""):
    """The sources' offer for an app siboot X installed (BariStore's): the same
    app from the same source and track; for an app installed before siboot X
    kept those, or from Files, the same app's stable version from any source.
    Of versions that say the iOS they need, only one `ios` runs.
    (catalog app, version index, version) or None."""
    for a in listed:
        if a["bundle_id"] != e.original_id and a["key"] != (e.store_key or None):
            continue
        at = None
        runs = [(n, v) for n, v in enumerate(a["versions"]) if install.runs_on(v.get("min_os"), ios)]
        if e.origin:
            at = next((n for n, v in runs
                       if v["source_url"] == e.origin and (v["channel"] or "") == (e.channel or "")), None)
        if at is None and not e.origin:
            at = next((n for n, v in runs if not v["channel"]), None)
        if at is not None:
            return a, at, a["versions"][at]
    return None


def tracks(listed, e):
    """The tracks the app's source offers it on ("" is the stable one), for My
    Apps › an app › Updates (BariStore's beta updates)."""
    out = []
    for a in listed:
        if a["bundle_id"] == e.original_id or a["key"] == (e.store_key or None):
            for v in a["versions"]:
                if (not e.origin or v["source_url"] == e.origin) and (v["channel"] or "") not in out:
                    out.append(v["channel"] or "")
    return out


def about(listed, entries):
    """The apps of the sources that `offer` and `tracks` can pick for the apps installed: a big source lists thousands,
    and the page asks every second."""
    wanted = {e.original_id for e in entries} | {e.store_key for e in entries if e.store_key}
    return [a for a in listed if a["bundle_id"] in wanted or a["key"] in wanted]


def sources_updates(listed, entries, ios=""):
    """Apps siboot X installed whose source offers another version (on the
    app's track)."""
    out = []
    for e in entries:
        if e.build and e.build != catalog.CUSTOM:
            continue        # iLoader X's builds update from the Install tab
        o = offer(listed, e, ios)
        if o is None:
            continue
        a, index, v = o
        if not v["version"] or v["version"] == e.version:
            continue
        have, offered = catalog.version_numbers(e.version), catalog.version_numbers(v["version"])
        if not e.origin and offered and have and offered <= have:
            continue        # no source kept: only a newer one counts
        out.append({"bundle_id": e.bundle_id, "key": a["key"], "index": index, "name": a["name"],
                    "from": e.version, "version": v["version"], "channel": v["channel"] or "",
                    "icon": a.get("icon") or ""})
    return out


def percent_encode(text):
    safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(chr(b) if chr(b) in safe else "%%%02X" % b for b in text.encode())


def livecontainer_certificate_url(data, password):
    """LiveContainer's certificate import (its `livecontainer://certificate`
    link, SideStore's export callback): the .p12 and its password, which it
    keeps for its JIT-less mode."""
    return "livecontainer://certificate?cert=%s&password=%s" % (percent_encode(base64.b64encode(data).decode()),
                                                                percent_encode(password))


class App:
    def __init__(self):
        self.lock = threading.RLock()
        self.busy_lock = threading.Lock()
        self.typed = None       # (Apple ID, password) typed since siboot X opened: only a store's sign-in reads it
        self.store_note = ""    # why the store being installed has no sign-in
        self.session_lock = threading.Lock()
        self.apple_lock = threading.Lock()
        self.session = None
        self.facts = None           # the iPhone's model and iOS (RSD's ProductType, OSVersion), once connected
        self.apple_pair = None      # (GrandSlam, Account)
        self.crash_logs = []        # what find_crashes read (crashes.kept)
        self.answers = {}           # question id -> [Event, answer]
        self.job = 0                # which install or task runs: a cancelled one ends without a word
        self.current = None         # its Cancel (an Event), which its thread also has in `local`
        self.worker = None          # its thread's id: a Cancel ends the download it reads (http.hang_up)
        self.local = threading.local()
        self.hidden_at = 0.0        # when the page last went hidden (wall time): another app came in front
        self.on_updated = None      # set by main: siboot X starts again into a new build
        self.headless = False       # `sibootx refresh` / `openjit` with no page to answer on (main)
        self.mobile = mobiledata.Mode(self, Cancelled)
        self.only = ""              # the Apple ID that has to sign now, whatever else is typed (`signed_in_as`)
        try:
            accounts.recover()
        except OSError as e:
            log("accounts: %s" % e)
        self.i = self._fresh_inner()
        self.customizer = customize.Editor(self)
        self.location = location.Location(self)
        try:
            os.remove(install.signed_path())
        except OSError:
            pass
        stopped = stopped_task()
        if stopped is not None:
            if stopped.get("tool") == "install":
                self.i["run"] = dict(self._run(catalog.from_key(stopped.get("build", "")) or catalog.ILOADERX),
                                     build=stopped.get("build", ""), name=stopped["title"], error=stopped["error"])
            else:
                self.i["task"] = {"tool": stopped.get("tool") or "about", "title": stopped["title"], "status": "",
                                  "progress": None, "running": False, "error": stopped["error"], "result": ""}

    def _fresh_inner(self):
        """What the page shows at the start (and after a reset), from what's kept."""
        i = {
            "device": unpaired_device(),
            "mobile": {"on": False, "connecting": False, "note": False},
            "account": {"email": "", "team": "", "team_name": "", "free": None},
            "choice": None, "custom": None, "custom_source": None, "options": {},
            "enterprise": [], "self_update": None,
            "run": self._run(catalog.ILOADERX), "task": None,
            "question": None, "next_id": 0, "pairing": None, "versions": None, "madeira_stable": None,
            "apps": None, "profiles": None, "certs": None, "certs_xcode": 0, "targets": None, "app_ids": None, "app_ids_info": None, "portal": None, "crashes": None, "jit_apps": None, "jit_txm": False,
            "lc_apps": None, "discovered": None,
            "catalog": sources.cached_catalog(), "sources": sources.sources(), "refreshing": False,
        }
        i["device"].update(self._device_at_rest())
        i["enterprise"] = [e.json() for e in enterprise.kept()]
        i["account"], i["accounts"] = self._account_at_rest(), accounts.saved()
        return i

    @staticmethod
    def _account_at_rest():
        """What the saved sign-in says of itself."""
        account, team = gsa.Account.load(), saved_team() or ("", "", None)
        return {"email": account.email if account else "", "team": team[0], "team_name": team[1], "free": team[2]}

    @staticmethod
    def _device_at_rest():
        """What's known of the selected iPhone before a tunnel says more: its
        pairing file's, and for another iPhone what Tools › Devices noted."""
        d = {"paired": False, "name": "", "udid": "", "model": "", "ios": "", "imported": ""}
        record = flow.load_record()
        if record is not None:
            d.update(paired=True, udid=record.peer.udid, name=record.peer.name, model=record.peer.model,
                     imported=record.imported or "")
        other = session_mod.remote()
        if other is not None:
            d.update(udid=d["udid"] or other["udid"], name=d["name"] or other["name"],
                     model=d["model"] or other["model"], ios=other["ios"])
        return d

    def devices_view(self):
        """Tools › Devices: this iPhone and the others paired, each with its
        pairing, address and the apps siboot X installed on it (days left)."""
        now = install.now()

        def apps(udid):
            return sorted(({"bundle_id": e.bundle_id, "name": e.name, "expires": e.expires,
                            "days": max(0, (e.expires - now) // 86400) if e.expires else None}
                           for e in install.installed(udid)), key=lambda a: (a["expires"] or 0, a["name"]))
        record = flow.load_record("")
        this = {"udid": record.peer.udid if record else "", "name": record.peer.name if record else "",
                "model": record.peer.model if record else "", "paired": record is not None, "apps": apps("")}
        others = []
        for d in devices.listed():
            others.append(dict(d, paired=devices.has_pairing(d["udid"]), apps=apps(d["udid"])))
        return {"target": devices.current(), "this": this, "others": others}

    @staticmethod
    def _run(build):
        return {"build": "", "name": "", "running": False, "steps": steps_for(build), "status": "",
                "progress": None, "error": "", "guide": None, "done": None}

    # ------------------------------------------------------------ the page

    def _catalog_rev(self):
        """Changes with every new catalog, and with every start (with the lock held)."""
        seen, rev = getattr(self, "_catalog_seen", (None, int(time.time() * 1000)))
        if self.i["catalog"] is not seen:
            self._catalog_seen = seen, rev = self.i["catalog"], rev + 1
        return rev

    def sources_catalog(self):
        """The sources' apps, for the page: asked for when `catalog_rev` changed (a source can list thousands)."""
        with self.lock:
            return {"rev": self._catalog_rev(), "catalog": self.i["catalog"]}

    def snapshot(self, whole=True):
        """The state. The page's own, asked for every second, comes without the sources' apps (not `whole`)."""
        entries = install.installed()
        downloads = [{"file": os.path.basename(p), "name": k.get("name") or catalog.NAMES[k["build"]],
                      "channel": k.get("channel"),
                      "version": k.get("version"), "size": k.get("size")} for p, k in catalog.all_kept()]
        direct_view = self.direct_view()
        with self.lock:
            i = self.i
            near = about(i["catalog"], entries)
            choice = i["choice"] or {"build": catalog.ILOADERX, "channel": catalog.STABLE, "version": None}
            builds = [{"key": b, "name": catalog.NAMES[b], "short": catalog.SHORT[b],
                       "channels": catalog.channels(b, i["madeira_stable"] is True)} for b in catalog.ALL]
            versions = None
            if i["versions"] is not None:
                key, listed = i["versions"]
                versions = {"key": key, "list": [r.json() for r in listed]} if isinstance(listed, list) else \
                    {"key": key, "error": listed}
            return {
                "version": VERSION, "app_name": ashell.app_name(), "boot": boot_id(), "device": dict(i["device"]),
                "account": dict(i["account"]), "accounts": i["accounts"],
                "choice": dict(choice, version=choice["version"].json() if choice["version"] else None),
                "builds": builds, "custom": i["custom"], "customized": self.customizer.changed(),
                "location": self.location.shown(), "run": i["run"], "task": i["task"],
                "question": i["question"], "pairing": i["pairing"], "versions": versions, "apps": i["apps"], "profiles": i["profiles"],
                "devices": self.devices_view(), "discovered": i["discovered"],
                "certs": i["certs"], "certs_xcode": i["certs_xcode"], "targets": i["targets"], "app_ids": i["app_ids"], "app_ids_info": i["app_ids_info"], "portal": i["portal"], "jit_apps": i["jit_apps"], "jit_txm": i["jit_txm"],
                "lc_apps": i["lc_apps"],
                "sources": i["sources"], "suggested": sources.suggested(i["sources"]), "catalog": i["catalog"] if whole else None,
                "catalog_rev": self._catalog_rev(),
                "refreshing": i["refreshing"], "updates": sources_updates(near, entries, self.ios()),
                "tracks": {e.bundle_id: tracks(near, e) for e in entries},
                "installed": [dict(e.json(), own_icon=customize.of_installed(e.bundle_id).has_icon()) for e in entries], "downloads": downloads,
                "settings": state.settings(), "options": self.install_options().json(),
                "anisette": anisette.chosen() or "",
                "anisette_servers": [{"name": n, "url": u, "library": anisette.library(u)} for n, u in anisette.LIST],
                "anisette_client": self.anisette_client(),
                "anisette_added": anisette.added(), "enterprise": i["enterprise"],
                "self_update": i["self_update"], "mobile": dict(i["mobile"]), "loopback": loopback.info(),
                "crashes": i["crashes"], "sounds": sounds.ready(),
                "self_pair": flow.can_self_pair(), "lockdown_works": flow.lockdown_works(),
                "this_ios": ashell.ios_text(), "direct": direct_view,
            }

    # ------------------------------------------------------------ popups

    def ask(self, kind, title, message="", options=(), steps=(), notes=(), button="", email="", **extra):
        """Shows a popup and waits for its answer (None: closed or cancelled).
        `extra`: more for the page to draw it with."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                return None
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": kind, "title": title, "message": message,
                                       "options": list(options), "steps": list(steps), "notes": list(notes),
                                       "button": button, "email": email}, **extra)
        event.wait()
        with self.lock:
            answer = self.answers.pop(qid, [None, None])[1]
            if self.i["question"] and self.i["question"]["id"] == qid:
                self.i["question"] = None
        return answer

    def hold(self, fields, poll, cancelled, every=0.4):
        """Shows Mobile Data Mode's popup `fields` (a question of kind
        "mobile") until `poll()` says True: it closes by itself, as the user
        does what it says. A string `poll()` says is what it still waits
        for, shown under it. Its Cancel (or the run's or the task's) raises
        Cancelled(`cancelled`)."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                raise Cancelled(cancelled)
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": "mobile", "title": "", "message": "", "options": [],
                                       "steps": [], "notes": [], "button": "", "email": "", "waiting": None},
                                      **fields)
        try:
            while True:
                now = poll()
                if now is True:
                    return
                with self.lock:
                    q = self.i["question"]
                    if q and q["id"] == qid:
                        q["waiting"] = now
                if event.wait(every) or self.stopped():
                    raise Cancelled(cancelled)
        finally:
            with self.lock:
                self.answers.pop(qid, None)
                if self.i["question"] and self.i["question"]["id"] == qid:
                    self.i["question"] = None

    def answer(self, qid, value):
        with self.lock:
            slot = self.answers.get(qid)
            if slot is None:
                return False
            slot[1] = value
            slot[0].set()
            return True

    def _close_questions(self):
        """Every waiting popup answered with None (a cancel)."""
        with self.lock:
            for slot in self.answers.values():
                slot[1] = None
                slot[0].set()
            self.i["question"] = None

    def choose(self, title, message, options):
        v = self.ask("choice", title, message, options)
        return v if isinstance(v, str) else None

    def confirm(self, title, message, button):
        return self.ask("confirm", title, message, button=button) is True

    def guide(self, title, steps, notes, button):
        return self.ask("guide", title, steps=steps, notes=notes, button=button) is True

    # ------------------------------------------------------------ tasks

    def busy(self):
        if self.busy_lock.acquire(blocking=False):
            self.busy_lock.release()
            return False
        return True

    def note_failure(self, tool, title, error):
        """A tool's failure that came without a task to show it in (SideStore's
        answer while siboot X was busy): shown unless a task is running."""
        self.note(tool, title, error)

    def note(self, tool, title, error="", result=""):
        """What a tool has to say with no task to show it in (a route's end)."""
        log("%s: %s" % (tool, error or result))
        with self.lock:
            if not (self.i["task"] and self.i["task"]["running"]):
                self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": False,
                                  "error": error, "result": result}

    def stopped(self):
        """Whether the install or task of this thread was cancelled."""
        cancel = getattr(self.local, "cancel", None)
        return cancel is not None and cancel.is_set()

    def check_cancel(self):
        if self.stopped():
            raise Cancelled("Cancelled.")

    def show(self, text):
        """The run's or task's status line, whatever happened to it."""
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=None)
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=None)

    def status(self, text):
        """The status line; a cancelled run's or task's thread stops here."""
        self.check_cancel()
        self.show(text)

    def downloading(self, what=""):
        """A `progress` for catalog.fetch: a percentage, or only how much has
        arrived when the server doesn't say how much there is."""
        return lambda done, total: self.progress("Downloading %s%s" % (what, catalog.amount(done, total)),
                                                 done * 100 // total if total else None)

    def progress(self, text, pct):
        self.check_cancel()
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=None if pct is None else min(int(pct), 100))
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=None if pct is None else min(int(pct), 100))

    def _start(self):
        """Takes the busy lock for a new install or task: (its number, its
        Cancel), or None while another runs."""
        if not self.busy_lock.acquire(blocking=False):
            return None
        with self.lock:
            self.job += 1
            self.current, self.worker = threading.Event(), None
            return self.job, self.current

    def spawn_task(self, tool, title, job, quiet=False):
        """Runs `job(app)` as the one tool task; its message or error ends it.
        False when siboot X is busy. `quiet`: the page's own load as a tool's
        page opens, which never asks for Mobile Data Mode, and on mobile data
        alone ends without a word."""
        started_job = self._start()
        if started_job is None:
            return False
        number, cancel = started_job
        with self.lock:
            self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": True,
                              "error": "", "result": ""}

        def run():
            started = time.time()
            self.local.cancel, self.worker = cancel, threading.get_ident()
            mark_task(title, tool)
            mobile = self.mobile.begin(title, quiet)
            try:
                log("task: %s" % title)
                result, error = self._call(job)
                self.mobile.finish(mobile)
                hold = held.last()
                if error and hold and hold.at > started:
                    error = "%s iOS stopped %s for %d s meanwhile. %s" % (error, ashell.app_name(), hold.secs, held.WHY)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("task: ended after its cancel: %s" % title)
                        return
                    if error and mobile.skipped:
                        log("task: not run on mobile data: %s" % title)
                        if self.i["task"] and self.i["task"]["title"] == title:
                            self.i["task"] = None
                        return
                    t = self.i["task"] or {}
                    t.update(running=False, progress=None)
                    if error is None:
                        log("task: done: %s" % (result or ""))
                        t["result"] = result or ""
                    else:
                        log("task: failed: %s" % error)
                        t["error"] = error
                    self.i["task"] = t
            finally:
                mark_task(None, None)
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="task").start()
        return True

    def _call(self, job):
        """(result, None) or (None, error in words)."""
        try:
            return job(self), None
        except Exception as e:
            return None, words(e)

    def _stop(self):
        """Tells the install or task under way to stop, and ends the download
        it's reading."""
        if self.current is not None:
            self.current.set()
            http.hang_up(self.worker)

    def cancel_task(self):
        """Stops the tool task that runs (a pairing waiting for Settings, JIT
        serving an app, a download), as Cancel stops an install."""
        with self.lock:
            t = self.i["task"]
            if t and t["running"]:
                log("task: cancelled: %s" % t["title"])
                t.update(running=False, progress=None, error="Cancelled.")
                self._stop()
            if not self.i["run"]["running"]:
                self.i["pairing"] = None
        if not self.i["run"]["running"]:
            self._close_questions()

    def dismiss(self):
        with self.lock:
            if self.i["task"] and not self.i["task"]["running"]:
                self.i["task"] = None
            r = self.i["run"]
            if not r["running"] and (r["done"] or r["error"]):
                self.i["run"] = self._run(catalog.from_key(r["build"]) or catalog.ILOADERX)

    # ------------------------------------------------------------ the device

    def check_network(self):
        """The header's tunnel dot: Wi-Fi and Loopback checked in the
        background, unless an install or a task is using them."""
        if self.busy():
            return

        def check():
            if not self.look_direct():
                self.note_route(session_mod.route())
                return
            # Loopback isn't needed now: only whether it's on, without a word in the log.
            up = session_mod.vpn_up(tries=1, quiet=True)
            with self.lock:
                self.i["device"].update(vpn=up, via=session_mod.loopback_kind() if up else None, mobile=False)

        threading.Thread(target=check, daemon=True, name="route").start()

    # ----------------------------------------------------- Direct Connection

    def direct_usable(self):
        """Whether Direct Connection goes first: for this iPhone alone, not
        turned off, with a file that opens it, and not left out because it
        just didn't open (direct.held)."""
        if session_mod.remote() is not None or (session_mod.override_endpoint() and not direct.mocked()):
            return False
        return direct.enabled() and self.direct_set_up() and not direct.held()

    @staticmethod
    def direct_set_up():
        """Whether a file opens Direct Connection: a lockdown record, or the
        RemotePairing one in use once a check opened it (direct_remote.py)."""
        return direct.record() is not None or direct_remote.opens(flow.load_record(""))

    def note_direct(self, host, why=""):
        with self.lock:
            changed = (self.i["device"].get("direct") or "") != (host or "")
            self.i["device"].update(direct=host, direct_why=why)
        return changed

    def look_direct(self):
        """This iPhone's address where it answers without a VPN (lockdownd, or
        its pairing service), for the page's header and Install tab; "" when
        it doesn't."""
        if not self.direct_usable():
            there = session_mod.remote() is None and direct.enabled() and self.direct_set_up()
            self.note_direct("" if there else None, direct.held() if there else "")
            return ""
        at, host, silent = direct.hosts(), "", ""
        pairing, lockdownd = direct_remote.opens(flow.load_record("")), direct.record() is not None
        for h in at:
            if pairing and direct_remote.find(h)[0]:
                host = h
                break
            why = direct.look(h) if lockdownd else "no answer"
            if why is None:
                host = h
                break
            silent = silent or why
        if self.note_direct(host, "" if host else direct.NO_ANSWER % silent if at else direct.NO_ADDRESS):
            log("direct: this iPhone answers at %s, without a VPN" % host if host
                else "direct: this iPhone doesn't answer at its own address any more")
        return host

    def _open_direct(self, main=None):
        """A session through Direct Connection, or None when it isn't there
        or doesn't open and Loopback may. `main`: the pairing Loopback would
        go with: one that holds a lockdown record alone goes nowhere through
        Loopback from iOS 26.4 on, so why Direct Connection didn't open is
        raised then."""
        if session_mod.remote() is not None or (session_mod.override_endpoint() and not direct.mocked()) or \
                not direct.enabled():
            return None
        alone = main is not None and main.host is None and not flow.lockdown_works()
        outcome = note = ""
        if direct_remote.opens(main) and not direct.held():
            s, outcome, note = self._dial_pairing(main, direct.hosts())
            if s is not None:
                return s
        s = self._open_lockdown(main, alone)
        if outcome in direct_remote.STOPPED:
            # Its service answered, and a tunnel a check had opened didn't open.
            if s is not None:
                log("direct: the Remote pairing file is left out until a check opens with it again")
                direct_remote.forget()
            elif not direct.held():
                # Nor anything else: no action stops at it again for a while.
                if direct.record() is None:
                    self.note_direct("", note)
                direct.hold_off(direct.hosts(), note)
        return s

    def _dial_pairing(self, record, at, search=None):
        """(session, outcome, note) with the RemotePairing record, at the
        first of this iPhone's addresses `at` that opens one; without one,
        how far the one that got furthest went (direct_remote.py). `search`:
        a check's, which looks for the service's port too."""
        best = (None, direct_remote.NOT_REACHED, direct_remote.note(direct_remote.NOT_REACHED))
        for host in at:
            port, said = direct_remote.find(host, search, knock=host == at[0], follow=True)
            if port is None:
                outcome, why = direct_remote.TURNED_AWAY if said == session_mod.HUNG_UP else \
                    direct_remote.NOT_REACHED, ""
            else:
                try:
                    s = _bounded(lambda: session_mod.Session(record, session_mod.PairingAt(host, port)), 45,
                                 "no answer in 45 s")
                except session_mod.OpenError as e:
                    outcome, why = direct_remote.outcome_of(e)
                else:
                    log("direct: tunnel open at %s with the Remote pairing file, without a VPN" % host)
                    direct.go_ahead()
                    self.note_direct(host)
                    return s, direct_remote.OPENED, direct_remote.note(direct_remote.OPENED)
            log("direct: the Remote pairing file at %s: %s%s" % (host, outcome, " (%s)" % why if why else ""))
            if direct_remote.further(outcome, best[1]):
                best = None, outcome, direct_remote.note(outcome, why)
        return best

    def _open_lockdown(self, main, alone):
        """`_open_direct` with the Lockdown file."""
        record = direct.record()
        if record is None:
            if alone and direct.is_refused(main):
                raise session_mod.NotPaired()
            return None
        why = "" if alone else direct.held()       # left out for a while only where Loopback can go instead
        if not why:
            s, why = self._dial_direct(record)
            if s is not None:
                return s
        if alone:
            if direct.record() is None:
                raise session_mod.NotPaired()
            raise session_mod.OpenError(why)
        return None

    def _dial_direct(self, record):
        """(session, "") at the first of this iPhone's addresses that opens
        one, or (None, why none did)."""
        at = direct.hosts()
        if not at:
            log("direct: no Wi-Fi or Personal Hotspot address")
            self.note_direct("", direct.NO_ADDRESS)
            return None, direct.NO_ADDRESS
        silent = failed = ""
        for host in at:
            why = direct.look(host)
            if why is not None:
                log("direct: %s: %s" % (host, why))
                silent = silent or why
                continue
            try:
                s = _bounded(lambda: session_mod.Session(record, session_mod.LockdownAt(host, direct.port(), True)),
                             45, session_mod.NO_ANSWER)
            except session_mod.NotPaired:
                # Another of its addresses would say the same.
                log("direct: this iPhone doesn't know the lockdown record of %s; it isn't tried again" % record.imported)
                direct.refuse(record)
                why = direct.UNKNOWN_FILE % record.imported
                self.note_direct("", why)
                return None, why
            except session_mod.OpenError as e:
                log("direct: %s answered, but the tunnel didn't open (%s)" % (host, e))
                failed = failed or str(e)
                continue
            log("direct: tunnel open at %s with the lockdown record of %s, without a VPN" % (host, record.imported))
            direct.go_ahead()
            self.note_direct(host)
            return s, ""
        why = direct.advice(failed) if failed else direct.NO_ANSWER % silent
        self.note_direct("", why)
        if failed and not direct.is_locked(failed):
            direct.hold_off(at, why)
            log("direct: left out for %d min at these addresses; Loopback is used meanwhile" % (direct.HOLD // 60))
        return None, why

    def direct_opens(self):
        """An install's first step: whether this iPhone is reached without a
        VPN (its session is kept), so nothing asks for Loopback. Raises why
        not when Loopback couldn't either."""
        if session_mod.remote() is not None or flow.load_record() is None or \
                (not self.direct_set_up() and not record_alone()):
            return False
        return self.device(direct_only=True) is not None

    def check_direct(self):
        """Tools › Pairing › Direct Connection › Check: a tunnel of its own
        with each file there is, closed again: the RemotePairing one siboot X
        made with Settings, and the Lockdown file. The first is used from then
        on if it opened, and left out if it didn't; how far it got is said
        whatever the other did."""
        if session_mod.remote() is not None:
            raise Failure(direct.THIS_IPHONE)
        main, opened, note = flow.load_record(""), "", ""
        if main is not None and main.host is not None:
            at = direct.hosts()
            if not at:
                raise Failure(direct.NO_ADDRESS)
            self.status("Trying the Remote pairing file")
            s, outcome, note = self._dial_pairing(main, at, lambda pct: self.progress(
                "Looking for this iPhone's pairing service", pct))
            if s is not None:
                opened = s.direct
                s.close()
                direct_remote.remember(main)
            elif outcome in direct_remote.STOPPED:
                direct_remote.forget()
        lockdown_file = direct.record() is not None
        try:
            said = self._check_lockdown()
        except Cancelled:
            raise
        except Failure as e:
            if not opened:
                raise Failure("%s %s" % (e, note) if note else str(e))
            # The Lockdown file's trouble doesn't keep the other one out.
            direct.go_ahead()
            self.note_direct(opened)
            works = direct_remote.WORKS % opened
            return "%s The Lockdown file didn't: %s" % (works, e) if lockdown_file else works
        return "%s %s" % (said, note) if note else said

    def _check_lockdown(self):
        """`check_direct` with the Lockdown file."""
        record = direct.record()
        if record is None:
            at = direct.hosts()
            if not at:
                raise Failure(direct.NO_ADDRESS)
            said = [direct.look(h) for h in at]
            for h, why in zip(at, said):
                log("direct: check: %s %s" % (h, "answers" if why is None else why))
            raise Failure(direct.NEEDS_FILE if None in said else direct.NO_ANSWER % said[0])
        direct.go_ahead()
        self.status("Opening Direct Connection")
        s, why = self._dial_direct(record)
        if s is None:
            raise Failure(why)
        host = s.direct
        s.close()
        return direct.WORKS % (record.imported, host)

    def direct_view(self):
        """Direct Connection as the page shows it. `pairing`: the pairing in
        use has a RemotePairing record, which a check tries too;
        `pairing_opens`: one opened with it. `alone`: the pairing in
        use goes nowhere through Loopback (a lockdown record, iOS 26.4 on)."""
        record = direct.record()
        main = flow.load_record("")
        pairing = direct_remote.opens(main)
        return {"on": direct.enabled(), "file": record.imported if record else "",
                "pairing": main is not None and main.host is not None, "pairing_opens": pairing,
                "held": (bool(record) or pairing) and bool(direct.held()),
                "alone": main is not None and main.host is None and not flow.lockdown_works()}

    def note_route(self, why):
        """What a route check found, for the header and Tools: whether the
        loopback answers, and through which app (`via`). It answers on
        mobile data too, where only Mobile Data Mode opens a tunnel (not
        through WireGuard, which stops in Airplane Mode)."""
        up = why in (None, session_mod.MOBILE_DATA, session_mod.MOBILE_DATA_WIREGUARD)
        if session_mod.remote() is not None:
            via = "lan" if up else None
        else:
            via = session_mod.loopback_kind() if up and not session_mod.override_endpoint() else None
        with self.lock:
            self.i["device"].update(vpn=up, via=via, mobile=why == session_mod.MOBILE_DATA)
        return why

    def check_route(self):
        why = self.note_route(session_mod.route())
        if why:
            raise session_mod.NoRoute(why)

    def set_loopback_ip(self, typed):
        """Settings' Device IP, for a LocalDevVPN whose addresses were
        changed; empty, or the default, for `session.LOOPBACK`."""
        ip = state.ipv4(typed)
        if typed.strip() and not ip:
            raise Failure("That isn't an IP address. Loopback's is %s." % session_mod.LOOPBACK)
        if ip and ip in session_mod.own_addresses():
            raise Failure("%s is this iPhone's own address. Type the one the loopback hands back to it." % ip)
        state.save_settings({"device_ip": "" if ip == session_mod.LOOPBACK else ip})
        with self.lock:
            self.i["device"].update(vpn=None, via=None)

    def check_loopback(self):
        """Turn on Loopback's Check again: one quick try, then the whole
        route check when it answers. Why not, or None."""
        if not session_mod.override_endpoint() and session_mod.remote() is None and \
                not session_mod.vpn_up(tries=1, quiet=True):
            return self.note_route(session_mod.not_up_why())
        return self.note_route(session_mod.route())

    def ios(self):
        """The selected iPhone's iOS as its tunnel said it, else this one's; "" when neither can be told."""
        return self.i["device"].get("ios") or ("" if session_mod.remote() is not None else ashell.ios_text())

    def snapshot_device(self):
        with self.lock:
            return dict(self.i["device"])

    def wait_for_loopback(self, cancelled):
        """The Turn on Loopback popup (WireGuard) until the
        loopback answers: it closes by itself once the user turned it on and
        came back. Under it, what it still waits for. Where Direct Connection
        is set up, Loopback is the backup: the other network is suggested
        first, and the popup closes too once this iPhone answers there. True
        then. Its Cancel raises Cancelled(`cancelled`)."""
        with self.lock:
            silent = self.i["device"]["direct_why"] if self.i["device"]["direct"] == "" else ""
        log("device: %s" % ("this iPhone doesn't answer without a VPN, and Loopback isn't on" if silent
                            else "Loopback isn't on; showing how to turn it on"))
        started = time.monotonic()
        found, looked = [], [started]

        def poll():
            if silent and time.monotonic() - looked[0] >= LOOK_EVERY:
                looked[0] = time.monotonic()
                if self.look_direct():
                    found.append(True)
                    return True
            if session_mod.vpn_up(tries=1, quiet=True):
                log("device: Loopback answers, after %.0f s (%s)" % (time.monotonic() - started,
                                                                     session_mod.loopback_kind() or "an app siboot X can't tell"))
                return True
            why = session_mod.not_up_why()
            return WAITING_LOOPBACK if why == session_mod.NO_VPN else why

        self.hold(dict(kind="loopback", title="Couldn't connect to this iPhone" if silent else "Turn on Loopback",
                       message="%s %s" % (silent, OTHER_NETWORK) if silent else ""), poll, cancelled)
        return bool(found)

    def wait_for_direct(self, why, cancelled):
        """Where only Direct Connection reaches this iPhone and it has no
        address that answers: how to give it one, until it does."""
        log("device: %s" % why)

        def poll():
            time.sleep(1)
            return True if self.look_direct() else "Waiting for this iPhone to answer…"

        self.hold(dict(title="Couldn't connect to this iPhone", message=why, steps=DIRECT_GUIDE["steps"][:2]),
                  poll, cancelled)

    def wait_for_route(self, why, cancelled):
        """The connection went away (Wi-Fi left, the VPN turned off): what to
        turn on, until this iPhone answers again."""
        guide = route_guide(why)
        log("device: waiting for the connection: %s" % why)
        last = [0.0, why]

        def poll():
            if time.monotonic() - last[0] >= LOOK_EVERY:
                if self.look_direct():
                    return True
                now = self.note_route(session_mod.route())
                if now is None or now == session_mod.MOBILE_DATA:
                    return True
                last[:] = [time.monotonic(), now]
            return last[1]

        self.hold(dict(title=guide["title"], message="", steps=guide["steps"][:-1]), poll, cancelled)

    def ensure_loopback(self):
        """Before a new tunnel, in what the user started: the Turn on
        Loopback popup while the loopback doesn't answer. Elsewhere (a page's
        own load, `sibootx refresh` without the page) the route check says
        so instead. True when Direct Connection answers meanwhile."""
        if session_mod.override_endpoint() or session_mod.remote() is not None or not self.mobile.can_ask():
            return False
        if session_mod.vpn_up():
            return False
        return self.wait_for_loopback(self.mobile.action().cancelled)

    def device(self, wait=True, direct_only=False):
        """A live session (reused while it answers), or why there's none.
        `wait` False: while the iPhone's pairing service is being looked for,
        says how far rather than waiting (BariStore 1.3.3's). On mobile data
        alone, a new one asks for Mobile Data Mode first (siboot 2.2.0).
        Direct Connection goes before all that; `direct_only`: None when it
        doesn't open, rather than going through Loopback."""
        while not self.session_lock.acquire(timeout=0.5):
            pct = session_mod.searching()
            if not wait and pct is not None:
                raise session_mod.Searching(session_mod.SEARCHING % pct)
        try:
            s = self.session
            kept = False
            if s is not None:
                try:
                    dm = _bounded(lambda: services.developer_mode(s), 10, session_mod.NO_ROUTE)
                    with self.lock:
                        self.i["device"]["devmode"] = dm
                    return s
                except Exception:
                    log("device: the kept tunnel doesn't answer; opening a new one")
                    s.close()
                    self.session = None
                    kept = True
            record = flow.load_record()
            if record is None:
                raise NotPairedYet(not_paired())
            s = self._open_direct(record)
            if s is None:
                if direct_only:
                    return None
                s = self._dial(record, wait, kept)
            try:
                values = services.device_values(s)
            except Exception:
                values = {}
            try:
                dm = services.developer_mode(s)
            except Exception:
                dm = None

            def field(k, rsd):
                for v in (values.get(k), s.properties.get(rsd)):
                    if isinstance(v, str) and v:
                        return v
                return ""

            with self.lock:
                d = self.i["device"]
                d.update(devmode=dm, paired=True, udid=field("UniqueDeviceID", "UniqueDeviceID") or s.udid,
                         name=field("DeviceName", "DeviceName") or record.peer.name,
                         model=field("ProductType", "ProductType") or record.peer.model,
                         ios=field("ProductVersion", "OSVersion"), imported=record.imported or "")
                seen = dict(d)
            other = session_mod.remote()
            if other is not None:
                # Tools › Devices shows what the tunnel said last.
                try:
                    devices.remember(other["udid"], name=seen["name"], model=seen["model"], ios=seen["ios"],
                                     seen=int(time.time()))
                except (OSError, ValueError) as e:
                    log("devices: %s" % e)
            # What JIT's choice needs (TXM or not): the model and iOS, as RSD says them.
            self.facts = {k: s.properties.get(k) for k in ("ProductType", "OSVersion")}
            self.session = s
            return s
        finally:
            self.session_lock.release()

    def _dial(self, record, wait=True, kept=False):
        """A new tunnel, with the loopback on (`ensure_loopback`) and through
        Mobile Data Mode on mobile data alone: it asks for Airplane Mode
        first (`mobile.prepare`), and once more when mobile data came back
        between the route check and the dial. `kept`: the tunnel kept from
        Airplane Mode has closed."""
        if session_mod.remote() is not None:
            # Another iPhone, over Wi-Fi: no loopback, and Mobile Data Mode is this iPhone's.
            self.check_route()
            return self._open_session(record, wait)
        for attempt in (1, 2):
            if self.ensure_loopback():
                s = self._open_direct(record)
                if s is not None:
                    return s
                self.ensure_loopback()
            self.mobile.prepare(again=kept and attempt == 1 and self.mobile.on)
            try:
                self.check_route()
                s = self._open_session(record, wait)
            except session_mod.RefusedOnMobileData:
                # Mobile data came back between the check and the dial.
                self.mobile.dial_ended(False)
                if attempt == 2 or not self.mobile.on or not self.mobile.can_ask():
                    raise
                log("Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again")
                continue
            except BaseException:
                self.mobile.dial_ended(False)
                raise
            self.mobile.dial_ended(True)
            return s

    def _open_session(self, record, wait=True):
        """A new tunnel to the iPhone. Looking for its pairing service can take
        a minute or more (session.endpoint: the saved port, 49152, mDNS, then
        every dynamic port): the install or task shows how far, and it isn't
        bounded; the tunnel then has 45 s."""
        def searching(pct):
            self.progress(session_mod.SEARCHING % pct, pct)

        # An imported file may open two ways (flow.routes): the likeliest
        # first, then the other; what the first said is what's reported,
        # unless the loopback itself doesn't carry it (NoRoute), which the
        # other wouldn't change. Another iPhone's pairing is RemotePairing
        # alone: lockdownd answers through this iPhone's loopback only.
        ways = flow.routes(record)
        if session_mod.remote() is not None:
            ways = [w for w in ways if w != flow.LOCKDOWN]
        first = None
        other = session_mod.remote()
        for at, way in enumerate(ways):
            where = session_mod.lockdown_endpoint() if way == flow.LOCKDOWN else session_mod.endpoint(searching, wait)
            try:
                return _bounded(lambda: session_mod.Session(record, where), 45, session_mod.NO_ANSWER)
            except session_mod.NoRoute:
                raise
            except session_mod.OpenError as e:
                if way == flow.LOCKDOWN and isinstance(e, session_mod.NotPaired):
                    direct.refuse(record)       # lockdownd wouldn't take it without a VPN either
                if other is not None and not session_mod.override_endpoint():
                    # What answered at the address kept for another iPhone may
                    # be another device now (the Wi-Fi gave the address to it):
                    # the iPhone is looked for by its authTag once, and opened
                    # where it is.
                    moved = session_mod.on_network(other, [tuple(where)])
                    if moved is not None:
                        log("device: %s didn't open at %s:%d (%s); it's at %s:%d now" % (
                            other["udid"], where[0], where[1], e, moved[0], moved[1]))
                        try:
                            return _bounded(lambda: session_mod.Session(record, moved), 45, session_mod.NO_ANSWER)
                        except session_mod.NoRoute:
                            raise
                        except session_mod.OpenError as again:
                            e = again
                first = first or e
                if at + 1 < len(ways):
                    log("device: the %s route didn't open (%s); trying %s" % (way, e, ways[at + 1]))
        raise first or session_mod.OpenError("this pairing file holds no record siboot X can use")

    def drop_session(self):
        with self.session_lock:
            if self.session is not None:
                self.session.close()
            self.session = None

    def device_for_tool(self):
        """The device for a tool: a pairing is needed already."""
        try:
            return self.device()
        except session_mod.NotPaired:
            raise Failure(not_paired())

    def pairing_network(self):
        """Pairing needs Wi-Fi, mobile data or not: siboot X announces itself
        to Settings at the Wi-Fi address. A stand-in iPhone (SIBOOTX_DEVICE)
        passes, as it passes the route check (siboot 2.2.0)."""
        if session_mod.override_endpoint():
            return
        links = netinfo.links()
        if links.known and not links.wifi:
            log("pairing: not on Wi-Fi (%s)" % links.summary())
            raise Failure(PAIRING_NEEDS_WIFI, {"title": "Pairing needs Wi-Fi", "action": None, "steps": [
                "Join Wi-Fi and keep Loopback on.", "Try again. siboot X pairs this iPhone once; after "
                "that, Mobile Data Mode (beta) works on mobile data."]})

    def pair_now(self, other=False, ip="", route=False, why=""):
        """A new pairing: announced to Settings, the code shown when it asks
        (on the page, and in the Picture in Picture that keeps a-Shell
        running behind Settings), or a pairing file picked on the page (as
        siboot X for iSH). Below iOS 27 Settings has no Pair with siboot X:
        this iPhone takes a pairing file only (`why`: what the popup says
        first). `other`: another iPhone on this Wi-Fi (Tools › Devices),
        announced to at `ip` too when it's given; it's kept apart
        (`_place_pairing`) and selected once paired. `route`: Loopback is
        checked too before pairing with Settings (Tools › Pairing)."""
        # A pairing file needs no network: only pairing with Settings needs
        # Wi-Fi (and Loopback), so that's said when it's asked for.
        if other:
            self.pairing_network()
            go = self.ask("pairing", "Pair another iPhone", button="Start pairing", steps=[
                "Keep both iPhones on the same Wi-Fi, and this one in front.",
                "Tap Start pairing, then on the other iPhone open Settings › Privacy & Security › Developer Mode.",
                "Tap Pair with siboot X at the bottom, and enter its passcode.",
                "Enter the code this page shows."], notes=[
                "Developer Mode already open on the other iPhone? Go back and open it again: it lists siboot X "
                "as it opens.",
                "Not listed there? Type the other iPhone's address (Settings › Wi-Fi › ⓘ) in Tools › Devices "
                "and pair from there: some networks drop what siboot X announces to all.",
                "siboot X keeps its address and finds it again when it changes.",
                "Below iOS 27 an iPhone has no Pair with siboot X: import a remote pairing file made for it "
                "on a computer in Tools › Pairing instead, with it selected."]) is True
        elif not flow.can_self_pair():
            # Only a pairing file (iLoader X's pairing card below iOS 27).
            answer = self.ask("pairing", "Import a pairing file", message=why or (
                "iOS %s can't pair with itself: that needs iOS 27. siboot X connects with a pairing file made on "
                "a computer instead." % ashell.ios_text()), steps=IMPORT_STEPS[:3], **{"import": True})
            data = answer.get("import") if isinstance(answer, dict) else None
            if not isinstance(data, str):
                raise Cancelled("Pairing cancelled.")
            name = answer.get("name") if isinstance(answer.get("name"), str) else ""
            return self.import_pairing(data, name)[0]
        else:
            answer = self.ask("pairing", "Pair this iPhone", message=why, button="Start pairing", steps=[
                "Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.",
                "Tap Pair with siboot X at the bottom.",
                "Enter your passcode, then the code siboot X shows (it isn't your passcode).",
                "Come back to %s." % ashell.app_name()], notes=[
                "No Developer Mode in Settings? It appears once pairing starts.",
                "A Picture in Picture keeps siboot X running while you're in Settings, and shows the code.",
                "No Pair with siboot X after a minute? Import a pairing file instead (from LL Pair: Developer "
                "Mode, SideStore or StikDebug, or one a computer made)."], **{"import": True})
            data = answer.get("import") if isinstance(answer, dict) else None
            if isinstance(data, str):
                name = answer.get("name") if isinstance(answer.get("name"), str) else ""
                return self.import_pairing(data, name)[0]
            go = answer is True
        if not go:
            raise Cancelled("Pairing cancelled.")
        if not other:
            self.pairing_network()
            if route and not self.look_direct():
                self.check_route()

        def on_event(kind, value):
            # Called from the announcer's threads: shown, never raised from.
            if kind == "waiting":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("Waiting for Settings")
            elif kind == "code":
                code, attempt = value
                with self.lock:
                    self.i["pairing"] = {"code": code}
                self.show("Enter the new code in Settings" if attempt > 1 else "Enter the code in Settings")
            elif kind == "wrong":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("The code didn't match. It's siboot X's code, not your passcode. Tap Pair with siboot X again for "
                          "a new one (%d %s left)." % (value, "try" if value == 1 else "tries")
                          if value else "The code didn't match five times.")
            elif kind == "suspended":
                # The Picture in Picture was closed (or never played): the page says why Settings showed nothing.
                with self.lock:
                    if self.i["pairing"] is not None:
                        self.i["pairing"] = dict(self.i["pairing"], stopped=value)
            elif kind == "paired":
                self.show("Paired with %s" % value)

        placed = {}
        try:
            record = flow.run(on_event, getattr(self.local, "cancel", None), target=ip or None,
                              where=(lambda r, at: self._place_pairing(r, at, placed)) if other else None,
                              other=other)
        except flow.Failed as e:
            raise Cancelled(str(e)) if str(e) == flow.CANCELLED else Failure(str(e))
        finally:
            with self.lock:
                self.i["pairing"] = None
        self.drop_session()
        if other:
            devices.select(placed.get("udid", ""))
            self._device_changed()
            return record
        with self.lock:
            self.i["device"].update(paired=True, udid=record.peer.udid, name=record.peer.name,
                                    model=record.peer.model, imported="")
            self.i["targets"] = None
        return record

    @staticmethod
    def _place_pairing(record, ip, placed):
        """Where another iPhone's pairing is kept (flow.run's `where`): this
        iPhone's own place when it was this iPhone that paired (it connected
        from one of its own addresses), else devices/<UDID>/, with the
        iPhone noted in the list (name, model, identifier, address)."""
        if not ip or ip.startswith("127.") or ip == "::1" or ip in session_mod.own_addresses():
            log("devices: this iPhone paired; kept as this iPhone's pairing")
            placed["udid"] = ""
            return flow.record_path("")
        key = record.peer.udid if devices.valid_udid(record.peer.udid) else record.peer.identifier
        if not devices.valid_udid(key):
            raise flow.Failed("The other iPhone didn't say who it is: pair it again.")
        irk = record.peer.alt_irk if len(record.peer.alt_irk or b"") == 16 else b""
        devices.remember(key, name=record.peer.name, model=record.peer.model, identifier=record.peer.identifier,
                         alt_irk=irk.hex(), paired_at=int(time.time()))
        if devices.valid_ipv4(ip):
            devices.note_ip(key, ip, "pairing")
        log("devices: paired %s (%s) at %s" % (record.peer.name, key, ip))
        placed["udid"] = key
        return flow.record_path(key)

    def _device_changed(self):
        """Another iPhone selected (or this one again): its tunnel, its
        lists and what the header shows start over."""
        self.drop_session()
        with self.lock:
            d = self.i["device"]
            d.update(dict(self._device_at_rest(), devmode=None, vpn=None, via=None, mobile=None))
            self.i["apps"] = self.i["profiles"] = self.i["targets"] = self.i["jit_apps"] = self.i["lc_apps"] = None
        self.check_network()

    # --- Tools › Devices (siboot 2.10.0) ----------------------------------------------------------

    def select_device(self, udid):
        """This iPhone (""), or another one paired: what the tunnel, the
        Install tab, My Apps and Tools work on."""
        if self.busy():
            raise Failure(BUSY)
        try:
            devices.select(udid)
        except ValueError as e:
            raise Failure(str(e))
        log("devices: %s selected" % (udid or "this iPhone"))
        self._device_changed()

    def pair_other(self, ip=""):
        """Tools › Devices › Pair another iPhone; at `ip` too when typed."""
        ip = (ip or "").strip().replace(",", ".")      # the decimal keypad's comma
        if ip and not devices.valid_ipv4(ip):
            raise Failure("Type the other iPhone's Wi-Fi address, like 192.168.1.42 (Settings › Wi-Fi › ⓘ).")
        record = self.pair_now(other=True, ip=ip)
        if not devices.current():
            return "This iPhone paired: it's selected."
        return "Paired with %s. It's selected: installs and tools work on it now." % (record.peer.name or "it")

    def find_devices(self):
        """Tools › Devices › Look on this Wi-Fi: the RemotePairing services
        that answer (session.browse). A paired iPhone is recognized by the
        authTag its altIRK makes (devices.which), and the address it has now
        is kept."""
        links = netinfo.links()
        if links.known and not links.wifi:
            raise Failure("Join Wi-Fi first: siboot X looks for iPhones on it.")
        self.status("Looking for iPhones on this Wi-Fi")
        known = devices.listed()
        found = session_mod.browse(2.0, [d["ip"] for d in known if d["ip"]])
        own = session_mod.own_addresses()
        this = flow.load_record("")
        listed, moved = [], []
        for svc in found:
            mine = svc["ip"] in own or (this is not None and devices.auth_tag_matches(
                this.peer.alt_irk, svc["identifier"], svc.get("auth_tag", "")))
            d = None if mine else devices.which(svc, known)
            if d is not None and svc["ip"] != d["ip"] and devices.valid_ipv4(svc["ip"]):
                devices.note_ip(d["udid"], svc["ip"], "network")
                moved.append(d["name"] or d["udid"])
            listed.append({"identifier": svc["identifier"], "ip": svc["ip"], "port": svc["port"],
                           "udid": d["udid"] if d else "", "name": d["name"] if d else "", "this": bool(mine)})
        with self.lock:
            self.i["discovered"] = listed
        if moved:
            self.drop_session()
        others = [x for x in listed if not x["this"]]
        if not others:
            return session_mod.why_none(session_mod.LAST, own)
        text = "%d other iPhone%s on this Wi-Fi." % (len(others), "" if len(others) == 1 else "s")
        return text + (" New address for %s." % ", ".join(moved) if moved else "")

    def set_device_ip(self, udid, ip):
        """Tools › Devices › an iPhone's address, typed (Settings › Wi-Fi ›
        ⓘ on it): kept, then knocked on to say whether it answers there."""
        ip = (ip or "").strip().replace(",", ".")      # the decimal keypad's comma
        d = devices.find(udid)
        if d is None:
            raise Failure("That iPhone is no longer in the list.")
        if not devices.valid_ipv4(ip):
            raise Failure("Type a Wi-Fi address like 192.168.1.42 (Settings › Wi-Fi › ⓘ on the other iPhone).")
        devices.note_ip(udid, ip, "typed")
        if devices.current() == udid:
            self.drop_session()
        name = d["name"] or "The iPhone"
        self.status("Knocking at %s" % ip)
        k = session_mod.knock(ip, session_mod.PAIRING_PORT, 3)
        if k == session_mod.ANSWERED:
            return "%s answers at %s." % (name, ip)
        if k == session_mod.CLOSED:
            return "Kept. Something answers at %s; siboot X looks for %s's pairing service there when it connects." % (
                ip, name)
        return "Kept, but nothing answers at %s yet: check that %s is on this Wi-Fi and unlocked." % (ip, name)

    def forget_device(self, udid):
        """Tools › Devices › Forget: another iPhone's pairing and lists go
        (the apps stay on it); this iPhone is selected when it was."""
        if self.busy():
            raise Failure(BUSY)
        was = devices.current() == udid
        if not devices.forget(udid):
            raise Failure("That iPhone is no longer in the list.")
        log("devices: forgot %s" % udid)
        if was:
            self._device_changed()

    # ------------------------------------------------------------ Apple

    def apple(self):
        """The signed-in Apple ID: kept while its token lasts, the saved one
        renewed without a password, else a sign-in popup."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            if self.apple_pair and self.apple_pair[1].token_fresh():
                return self.apple_pair
            saved = gsa.Account.load()
            if saved is not None:
                self.status("Signing in with the saved sign-in")
                try:
                    self.apple_pair = gsa.resume()
                    return self.apple_pair
                except Exception as e:
                    log("apple: the saved sign-in didn't work (%s); asking for the password" % e)
            return self._sign_in(saved.email if saved else self.only)

    def _ask_code(self, prompt):
        v = self.ask("code", "Verification code", prompt.message,
                     ["%s\t%s" % (value, label) for value, label in prompt.options])
        return v if isinstance(v, str) else None

    def _sign_in(self, email):
        """Asks for a password and signs in as whichever Apple ID is typed,
        which is the one in use from then on (as `only`, where that one has
        to sign its apps). Another one's sign-in waits in its folder, and is
        back when this one fails. With `apple_lock`."""
        answer = self.ask("signin", "Sign in again" if self.only else "Sign in with your Apple ID", "Your password "
                          "goes only to Apple and is never saved.", email=email, only=bool(self.only))
        if not isinstance(answer, dict):
            raise Cancelled("Sign-in cancelled.")
        email = self.only or str(answer.get("email") or "").strip().lower()
        password = str(answer.get("password") or "")
        if not email or not password:
            raise Cancelled("Sign-in cancelled.")

        before = accounts.in_use()
        other = email != before and (before or accounts.known(email))
        if other:
            accounts.change_to(email)
        try:
            try:
                gs, account = gsa.login(email, password, self._ask_code, self.status, sources.client())
            except gsa.Cancelled:
                raise Cancelled("Sign-in cancelled.")
            try:
                account.save()
                self.typed = (account.email, password)
            except OSError as e:
                raise Failure("Signed in, but the sign-in couldn't be kept: %s" % e)
        except BaseException:
            if other and before:
                accounts.change_to(before, park_first=False)
            raise
        if other:
            self._forget_account_view()
        self._show_account()
        self.apple_pair = (gs, account)
        return self.apple_pair

    def portal(self, apple):
        return portal_mod.Portal(apple[0], apple[1])

    def team(self, apple):
        """The team that signs: saved, or asked once when Apple lists several."""
        saved = saved_team()
        if saved and saved[2] is not None:
            return portal_mod.Team(saved[0], saved[1], "", saved[2])
        self.status("Reading your developer teams")
        teams = self.portal(apple).teams()
        if not teams:
            raise Failure("This Apple ID has no developer team.")
        team = teams[0]
        if len(teams) > 1:
            labels = ["%s · %s (%s)" % ("Free" if t.free else "Paid", t.name, t.id) for t in teams]
            pick = self.choose("Which team signs?", "Free teams' apps last 7 days, paid teams' a year.", labels)
            if pick not in labels:
                raise Cancelled("Cancelled.")
            team = teams[labels.index(pick)]
        try:
            state.write_private(state.path("team"), "%s\n%s\n%s" % (team.id, team.name, "free" if team.free else "paid"))
        except OSError:
            pass
        self._show_account()
        return team

    def sign_in_handoff(self, apple, team, cert, opens_signed_in=False, given=None):
        """What iLoader X, SideStore, AltStore and Madeira take over with a
        sign-in; `opens_signed_in`: a store that does, with SignInCourier.
        `given`: what it opens signed in with (`courier.Choice`), or, for
        Madeira, the sign-in it goes on with."""
        gs, account = getattr(given, "sign_in", given) or apple
        with gs.anisette_lock:
            a = gs.anisette
            identifier, adi_pb, server, serial = a.keychain_id, a.adi_pb, a.server, a.made_with or ""
            if server == anisette.ON_DEVICE:
                # Its identity only works with this iPhone's own engine: what's left is for a store that takes the
                # password.
                log("handoff: the token stays in siboot X, its anisette is made on this iPhone")
                identifier, adi_pb = b"", b""
        if not adi_pb and not opens_signed_in:
            return None
        # The servers that take this identity (iLoader X's sameLibrary).
        servers = anisette.same_library(server)
        try:
            data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot X")
        except Exception as e:
            log("handoff: no .p12 for the sign-in: %s" % e)
            return None
        s = handoff.SignIn(account.email, account.adsid, team.id, account.xcode_token,
                           account.xcode_expiry_ms // 1000, data, cert.machine_id, identifier, adi_pb, servers)
        s.anisette_serial = serial
        if opens_signed_in:
            p = self.portal(apple)
            s.password = getattr(given, "password", "")
            s.team_name, s.team_type, s.developer = team.name, p.team_type(team), p.developer(team.id)
        return s

    def store_password(self, account):
        """The password typed for `account` since siboot X opened, when a
        store may have it without asking (Settings); it's nowhere but in
        memory."""
        return self.typed_password(account) if state.settings()["store_password"] else ""

    def typed_password(self, account):
        return self.typed[1] if self.typed and self.typed[0] == account.email else ""

    def ask_password(self, account, title, message):
        """The password of `account`, typed; "" when it's cancelled."""
        answer = self.ask("signin", title, message, email=account.email, only=True)
        return str(answer.get("password") or "") if isinstance(answer, dict) else ""

    def password_for(self, apple, name):
        """The password for a store that signs in with nothing else, checked
        with Apple; "" when it's to ask for it itself."""
        gs, account = apple
        password = self.store_password(account)
        if password:
            return password
        if self.ask("confirm", "Open it signed in?", "%s signs in only with your Apple ID's password. siboot X can put "
                    "it in its Keychain, where %s would keep it anyway. siboot X doesn't save it." % (name, name),
                    button="Hand it over", cancel="It asks for it itself") is not True:
            return ""
        password, title = self.typed_password(account), "Your password, for %s" % name.replace("This", "this")
        message = "It goes to Apple, to check it, and to the store you're installing."
        for _ in range(3):
            password = password or self.ask_password(account, title, message)
            if not password:
                return ""
            self.status("Checking the password with Apple")
            try:
                gsa.srp_login(gs, account.email, password)
            except gsa.WrongPassword as e:
                log("store sign-in: %s" % e)
                password, message = "", str(e)
                continue
            except (gsa.LoginError, RuntimeError) as e:
                log("store sign-in: the password couldn't be checked: %s" % e)
            self.typed = (account.email, password)
            return password
        return ""

    def store_sign_in(self, apple, kind, name):
        """The sign-in `name` goes on with by itself (storelogin.py): siboot
        X's own where it fits, the one made for it before, or one made now;
        None when it's to ask for the Apple ID itself."""
        account = apple[1]
        self.status("Looking for a sign-in %s can use" % name)
        if storelogin.fits(apple[0], kind, sources.client()):
            return apple
        kept = storelogin.resume(account.email, kind)
        if kept is not None:
            return kept
        password = self.typed_password(account)
        if self.ask("confirm", "Sign in for %s?" % name, "%s can't use siboot X's own sign-in, so it needs one of its "
                    "own to open signed in. %sApple sends a code, and it's asked for only this once. Without it, the app "
                    "is installed all the same and asks for your Apple ID when it opens." % (
                        name, "" if password else "Your password goes only to Apple and is never saved. "),
                    button="Sign in for %s" % name, cancel="Not now") is not True:
            return None
        title, message = "Sign in for %s" % name, "Your password goes only to Apple and is never saved."
        for _ in range(3):
            password = password or self.ask_password(account, title, message)
            if not password:
                return None
            try:
                made = storelogin.login(account.email, password, self._ask_code, self.status, sources.client(), kind)
                self.typed = (account.email, password)
                return made
            except gsa.WrongPassword as e:
                log("store sign-in: %s" % e)
                self.typed, password, message = None, "", str(e)
            except gsa.Cancelled:
                return None
            except (gsa.LoginError, RuntimeError, http.HttpError) as e:
                log("store sign-in: %s" % e)
                self.store_note = "Couldn't sign in for %s (%s), so it asks for your Apple ID when it opens. Install it " \
                                  "again to try once more." % (name, e)
                return None
        return None

    def signer(self):
        """How apps are signed now: (sign(ipa, build, opts, kept) -> Prepared, the
        team, the enterprise certificate or None). With an enterprise
        certificate nothing is asked of Apple; else the Apple ID signs in and
        what Apple has for it is read once, for every app the task signs."""
        ent = enterprise.load()
        if ent is not None:
            def sign(ipa, build, opts, kept=None):
                try:
                    return enterprise.sign(ent, ipa, build, opts, self.status, self.progress, self.ios(), kept)
                except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
                    raise sign_failure(e)
            sign.team, sign.enterprise = ent.team, ent
            return sign, ent.team, ent
        apple = self.apple()
        team = self.team(apple)
        ctx = self.context(apple, team)
        try:
            sh = install.shared(ctx)
        except (install.InstallError, portal_mod.PortalError) as e:
            raise sign_failure(e)
        record = flow.load_record()

        def sign(ipa, build, opts, kept=None):
            try:
                return install.sign(ctx, sh, ipa, build, record, opts, self.ios(), kept)
            except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
                raise sign_failure(e)
        sign.ctx, sign.sh, sign.team, sign.enterprise = ctx, sh, team.id, None
        return sign, team.id, None

    def context(self, apple, team):
        with self.lock:
            udid, name = self.i["device"]["udid"], self.i["device"]["name"] or "iPhone"
        return install.Context(self.portal(apple), team, udid, name, self.choose, self.status, self.progress)

    # ------------------------------------------------------------ Install

    def choose_build(self, build, channel):
        with self.lock:
            offered = catalog.channels(build, self.i["madeira_stable"] is True)
            channel = channel if channel in offered else offered[0]
            self.i["choice"] = {"build": build, "channel": channel, "version": None}
            self.i["versions"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(build)
        if build == catalog.MADEIRA:
            def ask_github():
                released = catalog.madeira_stable_released()
                with self.lock:
                    self.i["madeira_stable"] = released
            threading.Thread(target=ask_github, daemon=True).start()

    def choose_version(self, index):
        with self.lock:
            picked = None
            if index is not None and self.i["versions"] and isinstance(self.i["versions"][1], list):
                listed = self.i["versions"][1]
                picked = listed[index] if 0 <= index < len(listed) else None
            if self.i["choice"]:
                self.i["choice"]["version"] = picked

    def _choice(self):
        with self.lock:
            return dict(self.i["choice"] or {"build": catalog.ILOADERX, "channel": catalog.STABLE,
                                             "version": None})

    def load_versions(self):
        c = self._choice()
        with self.lock:
            ios = self.i["device"]["ios"] or "27.0"
            self.i["versions"] = None
        key = "%s|%s" % (c["build"], c["channel"])

        def load():
            try:
                listed = catalog.versions(c["build"], c["channel"], ios)
            except catalog.CatalogError as e:
                listed = str(e)
            with self.lock:
                self.i["versions"] = (key, listed)

        threading.Thread(target=load, daemon=True, name="versions").start()

    def set_custom(self, path):
        """Keeps an IPA as Custom. One that just came in (downloads/Custom.part)
        is read for what it is first, and takes the last import's place only
        when it's an app: anything else leaves that one where it is."""
        arrived = os.path.basename(path) == CUSTOM_PART
        try:
            peek = bundle.peek(path)
            names = bundle.names(path)
        except Exception:
            if arrived:
                os.remove(path)
            raise
        if arrived:
            part, path = path, os.path.join(os.path.dirname(path), "Custom.ipa")
            os.replace(part, path)
        sidestore_inside = any("/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                               for n in names)
        extensions, removable = bundle.extension_counts(names)
        custom = {"path": path, "name": peek.name, "bundle_id": peek.id, "version": peek.version,
                  "size": os.path.getsize(path), "recognized": catalog.recognize(peek.id, sidestore_inside),
                  "extensions": extensions, "removable": removable}
        with self.lock:
            self.i["custom"] = custom
            self.i["custom_source"] = None
            self.i["choice"] = {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": None}
        return custom

    def _downloaded_custom(self, url, sha256=""):
        """`url` downloaded as downloads/Custom.ipa, checked to be an IPA (and
        against `sha256` when given), and kept as Custom."""
        self.mobile.require_internet("download")
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        part = os.path.join(d, CUSTOM_PART)
        _, sha = catalog.fetch(url, part, self.downloading())
        if sha256 and sha256.lower() != sha:
            os.remove(part)
            raise Failure("The download doesn't match its source's checksum.")
        if not catalog.is_zip(part):
            os.remove(part)
            raise Failure("That link isn't an IPA.")
        return self.set_custom(part)

    def custom_from_link(self, url):
        if not url.startswith(("https://", "http://")):
            raise Failure("Paste the IPA's full https:// link.")
        custom = self._downloaded_custom(url)
        return "%s is ready to install." % (custom["name"] or "The IPA")

    def custom_from_path(self, path):
        """`sibootx install PATH`: an IPA on this iPhone (a-Shell's files, or a
        folder it was given), copied as downloads/Custom.ipa and kept as
        Custom. The file itself stays where it is."""
        import shutil
        if not path or not os.path.isfile(path):
            raise Failure("There's no file at %s." % (path or "that path"))
        if not catalog.is_zip(path):
            raise Failure("%s isn't an IPA." % os.path.basename(path))
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, "Custom.ipa")
        part = os.path.join(d, CUSTOM_PART)
        came = os.path.abspath(path) != os.path.abspath(dest)
        if came:
            self.status("Copying %s" % os.path.basename(path))
            try:
                shutil.copyfile(path, part)
            except OSError as e:
                try:
                    os.remove(part)
                except OSError:
                    pass
                raise Failure("siboot X can't copy %s: %s" % (os.path.basename(path), e.strerror or e))
        try:
            custom = self.set_custom(part if came else dest)
        except Exception as e:
            raise Failure("%s isn't an IPA siboot X can read: %s" % (os.path.basename(path), words(e)))
        return "%s is ready to install." % (custom["name"] or "The IPA")

    def keep_custom(self, prepared):
        """A custom IPA once installed, kept under a name of its own: the next
        one picked would take downloads/Custom.ipa's place, and a refresh that
        signs the app again needs this one. Listed with the other downloads."""
        with self.lock:
            src = self.i["custom"]["path"] if self.i["custom"] else ""
        dest = os.path.join(catalog.downloads_dir(), "Custom (%s).ipa" % prepared.original_id.replace("/", "-"))
        if not src or not os.path.isfile(src):
            return src
        if os.path.abspath(src) != os.path.abspath(dest):
            try:
                os.replace(src, dest)
            except OSError as e:
                log("install: %s stays at %s (%s)" % (prepared.name, src, e))
                return src
            with self.lock:
                if self.i["custom"] and self.i["custom"]["path"] == src:
                    self.i["custom"]["path"] = dest
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": prepared.version,
                                 "key": "", "size": os.path.getsize(dest), "sha256": "", "name": prepared.name})
        return dest

    def set_step(self, key, st):
        with self.lock:
            for s in self.i["run"]["steps"]:
                if s["key"] == key:
                    s["state"] = st

    def start_install(self):
        c = self._choice()
        with self.lock:
            custom = self.i["custom"]
        if c["build"] == catalog.CUSTOM and custom is None:
            raise Failure("Choose an IPA first.")
        started_job = self._start()
        if started_job is None:
            raise Failure(BUSY)
        number, cancel = started_job
        name = custom["name"] if c["build"] == catalog.CUSTOM else catalog.SHORT[c["build"]]
        with self.lock:
            self.i["run"] = dict(self._run(c["build"]), build=c["build"], name=name, running=True)
            self.i["task"] = None

        def run():
            self.local.cancel, self.worker = cancel, threading.get_ident()
            mark_task(name, "install", c["build"])
            mobile = self.mobile.begin("Install", cancelled="Install cancelled.")
            try:
                try:
                    done, error, guide = self.install_run(c, custom), None, None
                except Failure as e:
                    done, error, guide = None, str(e), e.guide
                except Exception as e:
                    done, error, guide = None, words(e), None
                self.mobile.finish(mobile)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("install: ended after its cancel")
                        return
                    r = self.i["run"]
                    r.update(running=False, progress=None)
                    if error is None:
                        log("install: done: %s" % done["title"])
                        r["done"] = done
                    else:
                        log("install: stopped: %s" % error)
                        # A cancel (a popup closed) isn't a failure: the step is left undone.
                        st = PENDING if error.endswith("cancelled.") else FAILED
                        for s in r["steps"]:
                            if s["state"] in (ACTIVE, WAITING):
                                s["state"] = st
                                break
                        r["error"], r["guide"] = error, guide
                    self.i["question"], self.i["pairing"] = None, None
            finally:
                mark_task(None, None)
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="install").start()

    def cancel_install(self):
        with self.lock:
            r = self.i["run"]
            if r["running"]:
                r.update(running=False, progress=None, error="Install cancelled.")
                for s in r["steps"]:
                    if s["state"] in (ACTIVE, WAITING):
                        s["state"] = PENDING
                self._stop()
            self.i["pairing"] = None
        self._close_questions()
        log("install: cancelled")

    def get_build(self, build, c, ios):
        """The IPA of one of iLoader X's builds: the newest (or the version
        picked under Advanced), downloaded unless it's kept already. When the
        newest can't be asked for (GitHub blocked, or no internet), the copy
        kept from an earlier install is installed. (path, Release or None)"""
        self.mobile.require_internet("download")
        ios = ios or "27.0"
        self.status("Finding the newest %s" % catalog.NAMES[build])
        release = c["version"]
        if release is None:
            try:
                release = catalog.latest(build, c["channel"], ios)
            except catalog.CatalogError as e:
                kept = catalog.kept_path(build, c["channel"])
                k = catalog.kept(kept)
                if k:
                    log("install: %s; installing the kept %s %s" % (e, catalog.NAMES[build], k.get("version")))
                    return kept, None
                raise Failure("%s Where GitHub is blocked: turn Loopback off, connect the VPN that reaches "
                              "GitHub, and tap Install. siboot X gets %s first, then asks for Loopback."
                              % (e, catalog.SHORT[build]))
        dest = catalog.kept_path(build, c["channel"], c["version"].version if c["version"] else None)
        name = catalog.SHORT[build]
        path = catalog.download(build, c["channel"], release, dest, self.downloading("%s · " % name))
        return path, release

    def install_run(self, c, custom):
        build = c["build"]

        # 1 · Turn on Loopback (WireGuard, or LocalDevVPN where it's
        # still installed). Where GitHub is blocked it's reached only
        # through another VPN, and iOS runs one VPN at a time: while
        # Loopback isn't on, the IPA is got first (step 5, early), then
        # Loopback is asked for.
        self.set_step("network", ACTIVE)
        self.status("Checking the connection")
        asked, early = False, None
        # Without a VPN first (Direct Connection): Loopback isn't asked for when it opens.
        waited = False
        while True:
            try:
                direct_up = self.direct_opens()
            except session_mod.NotPaired:
                direct_up = True            # another pairing file is asked for at step 2
            except session_mod.OpenError as e:
                # It answered and didn't open: nothing to wait for (`held`).
                if waited or self.headless or self.look_direct() or direct.held():
                    raise Failure(str(e), DIRECT_GUIDE)
                waited = True
                self.set_step("network", WAITING)
                self.wait_for_direct(str(e), "Install cancelled.")
                self.set_step("network", ACTIVE)
                continue
            break
        while not direct_up:
            why = self.note_route(session_mod.route())
            # On mobile data alone, step 3 asks whether to use Mobile Data Mode.
            if why is None or why == session_mod.MOBILE_DATA:
                break
            if why in (session_mod.NO_VPN, session_mod.WIREGUARD_TAKEN) and not asked:
                asked = True
                if build != catalog.CUSTOM:
                    self.set_step("download", ACTIVE)
                    with self.lock:
                        ios = self.i["device"]["ios"]
                    try:
                        early = self.get_build(build, c, ios)
                        self.set_step("download", DONE)
                    except Cancelled:
                        raise
                    except Exception as e:
                        # Tried again at step 5, once Loopback is on.
                        log("install: no download before Loopback: %s" % words(e))
                        self.set_step("download", PENDING)
                self.set_step("network", WAITING)
                found = self.wait_for_loopback("Install cancelled.")
                self.set_step("network", ACTIVE)
                if found:
                    try:
                        direct_up = self.direct_opens()
                    except session_mod.OpenError as e:
                        raise Failure(str(e), DIRECT_GUIDE)
                    asked = direct_up
                continue
            raise Failure(why, route_guide(why))
        self.set_step("network", DONE)

        # 2 · Get pairing file, 3 · Open the device link.
        paired_now = False
        why = ""
        while True:
            if flow.load_record() is None:
                # Below iOS 27 this iPhone's popup takes a pairing file only (pair_now).
                self.set_step("pair", WAITING)
                other = session_mod.remote()
                self.pair_now(other=other is not None, ip=(other or {}).get("ip", ""), why=why)
                paired_now = True
            self.set_step("pair", DONE)
            self.set_step("connect", ACTIVE)
            self.status("Opening the device link")
            # An iPhone paired just now starts its pairing service then: looked for again a few times.
            last = None
            for attempt in range(3 if paired_now else 1):
                if attempt:
                    time.sleep(3)
                    self.check_cancel()
                try:
                    s = self.device()
                    last = None
                    break
                except (session_mod.OpenError, NotPairedYet) as e:
                    last = e
            if last is None:
                session = s
                break
            record = flow.load_record() if isinstance(last, session_mod.NotPaired) else None
            if record is not None and record.imported and paired_now:
                # A file imported just now that this iPhone refuses: made for another one.
                raise Failure(IMPORTED_REFUSED % record.imported, IMPORT_GUIDE)
            if isinstance(last, session_mod.NotPaired) and not paired_now:
                if record is not None and record.imported:
                    # Below iOS 27 another file is asked for; from it on, Settings pairs it.
                    log("install: the iPhone doesn't take the imported pairing file (%s)" % record.imported)
                    if not flow.can_self_pair():
                        why = IMPORTED_REFUSED % record.imported
                    imported.clear()
                else:
                    log("install: the iPhone no longer takes the saved pairing; pairing again")
                    try:
                        os.remove(flow.record_path())
                    except OSError:
                        pass
                self.set_step("connect", PENDING)
                continue
            if isinstance(last, session_mod.LockdownClosed):
                raise Failure(str(last), IMPORT_GUIDE)
            if isinstance(last, session_mod.NoRoute):
                raise Failure(str(last))
            if record_alone():
                raise Failure(str(last), DIRECT_GUIDE)
            other = session_mod.remote()
            if other is not None:
                raise Failure("Couldn't reach %s (%s). Keep both iPhones on the same Wi-Fi and try again." % (
                    session_mod.remote_name(other), last))
            raise Failure("Couldn't reach this iPhone (%s). Check Loopback and try again." % last)
        with self.lock:
            devmode, ios = self.i["device"]["devmode"], self.i["device"]["ios"]
        if devmode is False:
            raise Failure(DEVMODE_OFF, {"title": "Turn on Developer Mode", "action": [
                "Show Developer Mode in Settings", "devmode_show"], "steps": [
                "Turn on Settings › Privacy & Security › Developer Mode.",
                "The iPhone restarts. Unlock it and tap Turn On.",
                "Type sibootx in %s and install again." % ashell.app_name()]})
        need = catalog.minimum_ios(build)
        have = catalog.version_numbers(ios)
        if need and have and have[0] < need:
            raise Failure("%s needs iOS %d or later." % (catalog.NAMES[build], need))
        self.set_step("connect", DONE)

        # 4 · Sign in to Apple ID (not with an enterprise certificate: it
        # and its profile sign without Apple).
        ent = enterprise.load()
        away = self.switch_vpn(session, ent is None or (build != catalog.CUSTOM and early is None))
        self.set_step("signin", ACTIVE)
        if ent is not None:
            apple, sh = None, None
            team = portal_mod.Team(ent.team, ent.team_name, "enterprise", False)
            log("install: signing with the enterprise certificate %s" % ent.name)
        else:
            # Mobile Data Mode: Airplane Mode off before the sign-in (siboot 2.2.0).
            self.mobile.require_internet("install")
            apple = self.apple()
            team = self.team(apple)
        self.set_step("signin", DONE)

        # 5 · Download (done already when it came before Loopback).
        self.set_step("download", ACTIVE)
        if build == catalog.CUSTOM:
            ipa, release = custom["path"], None
        elif early is not None:
            ipa, release = early
        else:
            ipa, release = self.get_build(build, c, ios)
        self.set_step("download", DONE)

        # 6 · Sign the app.
        self.set_step("sign", ACTIVE)
        record = flow.load_record()
        known = (custom or {}).get("recognized") if build == catalog.CUSTOM else build
        given, self.store_note = None, ""
        if ent is None:
            ctx = self.context(apple, team)
            given = ctx.courier = courier.Choice(
                state.settings()["store_sign_in"], lambda: self.store_sign_in(apple, storelogin.SIDESTORE, "SideStore"),
                lambda name: self.password_for(apple, name))
            try:
                sh = install.shared(ctx)
            except (install.InstallError, portal_mod.PortalError) as e:
                raise sign_failure(e)
        if build == catalog.CUSTOM and ent is None:
            cost = install.app_id_cost(sh, custom["bundle_id"], team)
            if cost:
                new, left, nxt = cost
                self.set_step("sign", WAITING)
                when = " Another frees up on %s." % day(nxt) if nxt else ""
                if not self.confirm("Use an App ID?", "%s uses %d of your %d App IDs left this week.%s" % (
                        custom["name"], new, left, when), "Install"):
                    raise Cancelled("Install cancelled.")
                self.set_step("sign", ACTIVE)
        opts, kept = self.install_options(), self.customizer.kept(build)

        def signed(opts):
            try:
                # With no Apple ID there's no sign-in to give a store, but it keeps its settings.
                asks = courier.Choice(state.settings()["store_sign_in"], lambda: None, lambda name: "")
                return enterprise.sign(ent, ipa, known, opts, self.status, self.progress, self.ios(), kept, asks) if ent else \
                    install.sign(ctx, sh, ipa, known, record, opts, self.ios(), kept)
            except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
                raise sign_failure(e)
        prepared = signed(opts)
        if prepared.build == catalog.MADEIRA and ent is None and handoff.MADEIRA_SIGNING_KEY in prepared.info:
            given = self.store_sign_in(apple, storelogin.MADEIRA, "Madeira")
        self.set_step("sign", DONE)

        # 7 · Install.
        self.set_step("install", ACTIVE)
        self.check_cancel()
        session = self.still_there(session, away)
        try:
            prepared, opts = self.install_or_ask(session, prepared, opts, ent, signed)
        except install.InstallError as e:
            raise Failure(str(e))
        self.set_step("install", DONE)

        session = self.session or session       # a lost answer opened the tunnel again

        # 8 · Finish setup.
        self.set_step("finish", ACTIVE)
        self.status("Handing over the pairing")
        notes = [self.store_note] if self.store_note else []
        if prepared.build and record is not None:
            sign_in = None if ent else self.sign_in_handoff(apple, team, sh.cert, prepared.opens_signed_in, given) \
                if prepared.opens_signed_in or prepared.build in (
                    catalog.ILOADERX, catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA) else None
            if sign_in is None and prepared.build == catalog.ILOADERX and ent is None:
                # iLoader X takes only the certificate, which needs no
                # anisette identity.
                sign_in = certificate_only(team.id, sh.cert)
            if prepared.build != catalog.ILOADERX:
                record = self.with_remote_record(session, record)       # iLoader X takes a lockdown record alone
            signed = handoff.Signed(prepared.info, prepared.source,
                                    prepared.sidestore_executable or prepared.executable,
                                    prepared.opens_signed_in, prepared.takes_token, self.ios(), prepared.carries_library)
            try:
                notes += handoff.hand_over(session, prepared.build, prepared.bundle_id, record, signed,
                                           sign_in).notes
            except Exception as e:
                if prepared.build in (catalog.SIDESTORE, catalog.LIVECONTAINER):
                    raise Failure("%s is installed, but couldn't be given the pairing file (%s). Write it from "
                                  "Tools › Pairing." % (prepared.name, e))
                notes.append("Couldn't give %s the pairing file (%s)." % (prepared.name, e))
        if prepared.watch_apps:
            notes.append("Its Apple Watch app was left out: a sideloaded app can't put one on the Watch.")
        if build == catalog.CUSTOM:
            ipa = self.keep_custom(prepared)
        first = all(e.team != team.id for e in install.installed())
        source = (self.i.get("custom_source") or {}) if build == catalog.CUSTOM else {}
        install.remember(install.Installed(
            bundle_id=prepared.bundle_id, original_id=prepared.original_id, name=prepared.name,
            version=prepared.version, build=prepared.build or "", channel=source.get("channel", c["channel"]),
            ipa=ipa, team=team.id,
            cert_serial=prepared.cert_serial, expires=prepared.expires, installed_at=install.now(),
            source_url=source.get("url", ""), origin=source.get("origin", ""), store_key=source.get("key", ""),
            options=opts, jit_requests=prepared.requests, jit_read=True, ext_ids=prepared.ext_ids,
            shown_version=prepared.shown_version))
        try:
            kept.copy_to(customize.of_installed(prepared.bundle_id))
        except OSError as e:
            log("install: what was customized isn't kept for a refresh: %s" % e)
        if opts.increased_memory and not prepared.increased_memory and prepared.build != catalog.MADEIRA and \
                prepared.special not in install.STORES:
            notes.append(memory_note(prepared))
        with self.lock:
            # New App IDs, maybe: My Apps › App IDs reads them again.
            self.i["apps"] = self.i["profiles"] = self.i["targets"] = self.i["jit_apps"] = self.i["app_ids"] = None
        self.set_step("finish", DONE)
        if release is not None:
            log("install: %s %s installed as %s" % (catalog.NAMES[build], release.version, prepared.bundle_id))
        lc_certificate = None
        if prepared.build == catalog.LIVECONTAINER or prepared.original_id == "com.kdt.livecontainer":
            try:
                if ent is not None:
                    password = secrets.token_hex(8)
                    lc_certificate = livecontainer_certificate_url(
                        p12.pkcs12(ent.cert_der, ent.key, password, "siboot X"), password)
                else:
                    lc_certificate = livecontainer_certificate_url(
                        p12.pkcs12(sh.cert.der, sh.cert.key, sh.cert.machine_id, "siboot X"), sh.cert.machine_id)
            except Exception as e:
                log("install: no certificate link for LiveContainer: %s" % e)
        other = session_mod.remote()
        if other is not None:
            # On another iPhone: it's opened (and LiveContainer given its certificate) there, not from here.
            notes.append("Installed on %s: open it there%s." % (
                session_mod.remote_name(other), ", after trusting it in Settings › General › VPN & Device Management"
                if first else ""))
            return {"title": "%s is installed on %s" % (prepared.name, session_mod.remote_name(other)),
                    "notes": notes, "trust": first, "open": None, "lc_certificate": None,
                    "device": session_mod.remote_name(other)}
        return {"title": "%s is installed" % prepared.name, "notes": notes, "trust": first,
                "open": catalog.URL_SCHEMES.get(prepared.build) if prepared.build else None,
                "lc_certificate": lc_certificate}

    def switch_vpn(self, session, online):
        """Settings › Backup connection › Pause to switch VPNs (SideInstaller
        2.7.0): iOS runs one VPN at a time, so where Apple is only reached
        through another, the install waits here while the user turns it on in
        Loopback's place. Nothing to switch with Direct Connection, for
        another iPhone, or when nothing comes from the internet (`online`).
        Whether it paused."""
        if not online or self.headless or not state.settings()["pause_vpn"] or session_mod.remote() is not None or \
                getattr(session, "direct", ""):
            return False
        self.set_step("signin", WAITING)
        log("install: paused to switch VPNs")
        if not self.guide("Switch to your VPN", [
                "Turn on the VPN that reaches Apple. iOS turns Loopback off by itself.",
                "Come back here and tap Continue."], [
                "siboot X signs in, downloads and signs, then asks for Loopback again."], "Continue"):
            raise Cancelled("Install cancelled.")
        return True

    def still_there(self, session, away):
        """The session the app goes over, once it's signed: the one kept while
        it answers, else a new one. A connection that went away meanwhile is
        waited for, not the end of the install. `away`: the VPN was switched,
        so its tunnel is gone."""
        if away:
            self.drop_session()
        waited = False
        while True:
            try:
                return self.device()
            except session_mod.NotPaired:
                raise
            except session_mod.OpenError as e:
                self.check_cancel()
                alone = record_alone()
                if waited or self.headless or not (alone or isinstance(e, session_mod.NoRoute)) or \
                        alone and (self.look_direct() or direct.held()):
                    raise Failure("The connection to this iPhone was lost (%s). Try again." % e)
                waited = True
                self.set_step("install", WAITING)
                if alone:
                    self.wait_for_direct(str(e), "Install cancelled.")
                else:
                    self.wait_for_route(str(e), "Install cancelled.")
                self.set_step("install", ACTIVE)

    # ------------------------------------------------------------ Tools

    def load_apps(self):
        """Tools › Sideloaded apps: apps installed with a profile, each with the
        profile that expires last. My apps shows the ones siboot X installed
        (`by_siboot`), which can all be refreshed: a new profile needs no IPA,
        and signing again uses the one siboot X kept."""
        s = self.device_for_tool()
        self.status("Reading the iPhone's apps and profiles")
        apps = services.installed_apps(s)
        try:
            profiles = [bundle.profile_plist(p) for p in services.profiles(s)]
        except Exception as e:
            log("apps: no profiles (%s)" % e)
            profiles = []
        install.note_places(apps)
        kept = forget_missing(install.installed(), [_text(a, "CFBundleIdentifier") for a in apps])
        listed = []
        for a in apps:
            if a.get("ProfileValidated") is not True or _text(a, "SignerIdentity") == \
                    "Apple iPhone OS Application Signing":
                continue
            bid = _text(a, "CFBundleIdentifier")
            app_id = _text(a.get("Entitlements"), "application-identifier")
            expires = 0
            for p in profiles:
                pid = _text(p.get("Entitlements"), "application-identifier")
                if pid and (pid == app_id or pid.endswith("." + bid) or (pid.endswith("*") and
                                                                         app_id.startswith(pid[:-1]))):
                    expires = max(expires, install._unix(p.get("ExpirationDate")))
            record = next((e for e in kept if e.bundle_id == bid), None)
            listed.append({"bundle_id": bid, "name": display_name(a), "version": _text(a, "CFBundleShortVersionString"),
                           "app_id": app_id, "expires": expires, "refreshable": record is not None,
                           "by_siboot": record is not None, "build": record.build if record else "",
                           "original_id": record.original_id if record else ""})
        listed.sort(key=lambda a: (a["expires"], a["name"]))
        sync_expiry(kept, listed)
        with self.lock:
            self.i["apps"] = listed
        return ""

    def load_profiles(self):
        """Tools › Profiles: every provisioning profile on the
        iPhone, with the apps it covers and whether it can go (`profile_rows`).
        A free Apple ID leaves one behind for each app deleted on the Home
        Screen and for each week's refresh, and expired ones stay too."""
        s = self.device_for_tool()
        self.status("Reading the iPhone's profiles")
        apps = services.installed_apps(s)
        if not apps:
            raise Failure("The iPhone listed no apps, so siboot X can't tell which profiles they use.")
        plists = []
        for p in services.profiles(s):
            try:
                plists.append(bundle.profile_plist(p))
            except Exception as e:
                log("profiles: one can't be read (%s)" % e)
        listed = profile_rows(plists, [{"bundle_id": _text(a, "CFBundleIdentifier"), "name": display_name(a),
                                        "app_id": _text(a.get("Entitlements"), "application-identifier")}
                                       for a in apps], install.now())
        with self.lock:
            self.i["profiles"] = listed
        return ""

    def remove_profiles(self, uuids):
        """Removes these profiles (misagent Remove), then reads the list again.
        `uuids` None removes every one `profile_rows` says can go."""
        if uuids is None:
            self.load_profiles()
            with self.lock:
                uuids = [p["uuid"] for p in self.i["profiles"] or [] if p["removable"]]
            if not uuids:
                return "No profile to remove."
        s = self.device_for_tool()
        done, failed = 0, []
        for n, uuid in enumerate(uuids):
            self.status("Removing profile %d of %d" % (n + 1, len(uuids)))
            try:
                services.remove_profile(s, uuid)
                done += 1
            except Exception as e:
                log("profiles: %s not removed: %s" % (uuid, e))
                failed.append(str(e))
        with self.lock:
            self.i["apps"] = None
        try:
            self.load_profiles()
        except Exception:
            with self.lock:
                self.i["profiles"] = None
        if failed:
            raise Failure("Removed %d of %d profiles: %s" % (done, len(uuids), failed[0]))
        return "Removed %d profile%s." % (done, "" if done == 1 else "s")

    def refresh(self, only=None):
        """Refreshes apps siboot X installed. With Quick refresh (Settings › Refresh; on unless turned off), as
        AltStore, SideStore and BariStore do: every app signed with the certificate siboot X signs with gets new
        profiles, all asked of Apple at the same time and installed in one pass, and nothing is signed or sent
        (BariStore 1.5.3's). The others, and every app with Quick refresh off, are signed and installed again from
        the IPA they were installed from, one after another, and the answer says why. One line for all, with the
        day the apps last until."""
        started = time.monotonic()
        entries = [e for e in install.installed() if only is None or e.bundle_id == only]
        if not entries:
            raise Failure("siboot X didn't install this app, so it has no IPA to sign it again from." if only else
                          "siboot X hasn't installed an app yet: there's nothing to refresh.")
        session = self.device_for_tool()
        ent = enterprise.load()
        if ent is None:
            self.mobile.require_internet("refresh")
        try:
            listed = services.installed_apps(session)
        except Exception as e:
            log("refresh: the iPhone's apps weren't listed (%s)" % e)
            listed = []
        on_device = [_text(a, "CFBundleIdentifier") for a in listed]
        entitlements = {_text(a, "CFBundleIdentifier"): a.get("Entitlements") for a in listed}
        gone = [e for e in entries if on_device and e.bundle_id not in on_device]
        for entry in gone:
            log("refresh: %s is gone from the iPhone; forgetting it" % entry.bundle_id)
            install.save([e for e in install.installed() if e.bundle_id != entry.bundle_id])
            customize.of_installed(entry.bundle_id).forget()
        entries = [e for e in entries if e not in gone]
        done, failed, moved, again = [], [], [], []
        groups = self.by_account(entries)
        for email, group in groups:
            try:
                with self.signed_in_as(email):
                    self._refresh(session, group, listed, entitlements, done, failed, moved, again)
            except Cancelled:
                raise
            except Exception as e:
                if len(groups) == 1:
                    raise
                failed.append("%s: %s" % (", ".join(x.name for x in group), words(e)))
        # Read again, so the list shows the new days.
        try:
            self.load_apps()
        except Exception:
            with self.lock:
                self.i["apps"] = self.i["profiles"] = None
        line = refresh_line(done, again, moved)
        log("refresh: %s (%.1f s)" % (line or "nothing", time.monotonic() - started))
        if not failed:
            if ent is not None and not done:
                return "Every app is signed with the enterprise certificate, until %s." % day(ent.until()) \
                    if ent.until() else "Every app is signed with the enterprise certificate."
            return line or "Refreshed nothing."
        raise Failure("Refreshed %d of %d. %s%s" % (len(done), len(done) + len(failed), " ".join(failed),
                                                  " " + line if line else ""))

    def _refresh(self, session, entries, listed, entitlements, done, failed, moved, again):
        """Refreshes `entries`, which one Apple ID signs (or the enterprise
        certificate); what became of each goes into the lists."""
        session = self.session or session          # opened again meanwhile
        sign, team, ent = self.signer()
        todo = []
        for entry in entries:
            if ent is not None and entry.cert_serial == ent.serial:
                continue        # signed with it already: nothing to renew before the profile ends
            todo.append(entry)
        quick = state.settings().get("quick_refresh") is not False
        if ent is not None:
            slow = [(e, "") for e in todo]          # an enterprise certificate has no profile to renew
        elif not quick:
            log("refresh: Quick refresh is off: every app is signed again")
            slow = [(e, "") for e in todo]
        else:
            there = {_text(a, "CFBundleIdentifier"): a for a in listed}
            slow = [(e, install.REPLACED) for e in todo if install.replaced(e, there.get(e.bundle_id) or {})]
            todo = [e for e in todo if all(e is not x for x, _ in slow)]
            plans = install.quick_plans(sign.sh, todo, entitlements)
            self.status("Getting new profiles")
            fetched = install.fetch_quick(sign.ctx, sign.sh, [p for p in plans if not p.why])
            for plan, result in zip(plans, install.install_quick(session, plans, fetched, self.status)):
                e = plan.entry
                if result[0] == "ok":
                    log("refresh: %s: new profiles installed, nothing signed again" % e.name)
                    e.expires = result[1] or e.expires
                    install.remember(e)
                    done.append(e)
                else:
                    log("refresh: %s: no quick refresh (%s): signed again" % (e.name, result[1]))
                    slow.append((e, result[2]))
            if done:
                log("refresh: %d app(s) by new profiles" % len(done))
        for n, (entry, why) in enumerate(slow):
            self.status("Signing again: %d of %d" % (n + 1, len(slow)) if len(slow) > 1 else
                        "Refreshing %s" % entry.name)
            try:
                if not os.path.isfile(entry.ipa):
                    raise Failure("%s: its IPA is gone; install it again from the Install tab" % entry.name)
                opts = install.Options.of(entry.options.json())
                if ent is not None and entry.team == ent.team:
                    opts.app_id = entry.bundle_id
                elif ent is not None:
                    # Signed by another team (an Apple ID's): iOS refuses it under the same identifier with
                    # another application-identifier, so it's installed anew beside that copy (BariStore 1.3.3).
                    moved.append(entry.name)
                elif other_team(entry, team):
                    moved.append(entry.name)        # signed with a certificate of another team: the same, back again
                kept = customize.of_installed(entry.bundle_id)
                prepared = sign(entry.ipa, catalog.from_key(entry.build), opts, kept)
                if ent is not None and prepared.bundle_id != entry.bundle_id and entry.name not in moved:
                    moved.append(entry.name)        # the same team's, under another profile's prefix
                if self.session is not session:         # opened again after a lost answer, or to be
                    session = self.session or self.device_for_tool()
                prepared, opts = self.install_or_ask(session, prepared, opts, ent,
                                                     lambda o: sign(entry.ipa, catalog.from_key(entry.build), o,
                                                                    kept))
                entry.options = opts
                resigned(entry, prepared, team)
                entry.expires = prepared.expires
                install.remember(entry)
                done.append(entry)
                if why:
                    again.append((entry.name, why))
            except Cancelled:
                raise
            except Exception as e:
                failed.append("%s: %s" % (entry.name, e))

    # --- Several Apple IDs (iLoader X's Settings › Account) ------------------------------------------

    def by_account(self, entries):
        """`entries` by the Apple ID that signs them, [(its address, entries)]:
        the one whose team signed the app, the one in use first; "" for that
        one, which also signs what no team here signed."""
        now, teams = accounts.in_use(), {}
        if enterprise.load() is None:
            for a in accounts.saved():
                if a["team"] and (a["team"] not in teams or a["email"] == now):
                    teams[a["team"]] = "" if a["email"] == now else a["email"]
        groups = {"": []}
        for e in entries:
            groups.setdefault(teams.get(e.team, ""), []).append(e)
        return [(k, v) for k, v in groups.items() if v] or [("", [])]

    @contextlib.contextmanager
    def signed_in_as(self, email):
        """Another saved Apple ID is in use meanwhile ("": the same one)."""
        now = accounts.in_use()
        if not email or email == now:
            yield
            return
        log("accounts: the Apple ID whose team signed it goes on with these apps")
        accounts.go_back(now)
        self._change_account(email)
        self.only = email
        try:
            yield
        finally:
            self.only = ""
            self._change_account(now)
            accounts.go_back("")

    def _change_account(self, email, park_first=True):
        with self.apple_lock:
            self.apple_pair = None
            accounts.change_to(email, park_first)
        self._show_account()

    def _show_account(self):
        with self.lock:
            self.i["account"], self.i["accounts"] = self._account_at_rest(), accounts.saved()

    def add_account(self):
        """Settings › Apple ID › Add an Apple ID. Its team is asked for now: a
        refresh finds the Apple ID an app was signed with by it."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            pair = self._sign_in("")
        self.team(pair)
        return "Signed in as %s." % pair[1].email

    def use_account(self, email):
        """Settings › Apple ID: what installs and the tools sign in with."""
        email = email.strip().lower()
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            if not any(a["email"] == email for a in accounts.saved()):
                raise Failure("That Apple ID is signed out.")
            if email != accounts.in_use():
                self._forget_account_view()
                self._change_account(email)
        finally:
            self.busy_lock.release()

    # --- Install to LiveContainer (BariStore's) ------------------------------------------------------

    def lc_certificate(self):
        """My Apps › LiveContainer › Give it the certificate (BariStore's):
        LiveContainer keeps the certificate siboot X signs with, for its
        JIT-less mode, from its livecontainer://certificate link, the way
        SideStore hands it over."""
        ent = enterprise.load()
        if ent is not None:
            der, key, password = ent.cert_der, ent.key, secrets.token_hex(8)
        else:
            apple = self.apple()
            team = self.team(apple)
            try:
                sh = install.shared(self.context(apple, team))
            except (install.InstallError, portal_mod.PortalError) as e:
                raise sign_failure(e)
            der, key, password = sh.cert.der, sh.cert.key, sh.cert.machine_id
        url = livecontainer_certificate_url(p12.pkcs12(der, key, password, "siboot X"), password)
        self.status("Opening LiveContainer")
        self.open_livecontainer(url)
        log("livecontainer: given the certificate")
        return "Sent to LiveContainer: its Settings tab shows the certificate."

    def open_livecontainer(self, url):
        if not self.open_app(url):
            raise Failure("LiveContainer didn't open. Is it installed and trusted (Settings › General › VPN & Device "
                          "Management)?")

    def lc_sources(self):
        """The AltSources LiveContainer lists (LCAltStoreSourceURLs in its
        preferences, read through house_arrest: a development-signed app's
        container)."""
        import plistlib
        if session_mod.remote() is not None:
            # This iPhone's LiveContainer takes the app; the selected iPhone's isn't the one to read.
            raise RuntimeError("another iPhone is selected")
        s = self.device_for_tool()
        ids = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(s)]
        lc = next((i for i in ids if i.startswith("com.kdt.livecontainer")), None) or next(
            (e.bundle_id for e in install.installed() if e.build == catalog.LIVECONTAINER
             or e.original_id.startswith("com.kdt.livecontainer")), None)
        if lc is None:
            raise Failure("LiveContainer isn't on this iPhone: install it from the Install tab first.")
        afc = services.app_container(s, lc, False)
        try:
            try:
                prefs = afc.read_file("/Library/Preferences/%s.plist" % lc, 4 << 20)
            except services.ServiceError:
                prefs = b""
        finally:
            afc.close()
        if not prefs:
            return []
        d = plistlib.loads(prefs)
        listed = d.get("LCAltStoreSourceURLs") if isinstance(d, dict) else None
        return [u for u in listed if isinstance(u, str)] if isinstance(listed, list) else []

    def lc_install(self, key, index):
        """Install to LiveContainer, for an app from a source (BariStore's): an
        app from one of the user's sources goes through LiveContainer's own
        Sources, which get that source when they don't list it yet
        (livecontainer://source?url=) and show its apps, this one installed
        from there with a tap. Otherwise LiveContainer downloads the IPA
        itself (livecontainer://install?url=). iOS lets an app open only one
        other app at a time, so both can't be sent."""
        with self.lock:
            app = next((a for a in self.i["catalog"] if a["key"] == key), None)
            if app is None:
                raise Failure("That app is no longer listed.")
            if not 0 <= index < len(app["versions"]):
                raise Failure("That version is no longer listed.")
            v = dict(app["versions"][index])
        source = next((x for x in sources.sources() if x["url"] == v.get("source_url")), None)
        if source:
            self.status("Checking LiveContainer's sources")
            try:
                listed = self.lc_sources()
                if not any(u.rstrip("/") == source["url"].rstrip("/") for u in listed):
                    self.status("Opening LiveContainer")
                    self.open_livecontainer("livecontainer://source?url=" + percent_encode(source["url"]))
                    return "LiveContainer has %s in its Sources now and shows its apps: tap %s there to install it." % (
                        source["name"], app["name"])
            except Failure:
                raise
            except Exception as e:
                log("livecontainer: its sources can't be read (%s); installing %s directly" % (e, app["name"]))
        self.status("Opening LiveContainer")
        self.open_livecontainer("livecontainer://install?url=" + percent_encode(v["url"]))
        return "LiveContainer downloads and installs %s." % app["name"]

    def lc_install_link(self, url):
        """`sibootx install URL --lc`: LiveContainer downloads the IPA itself
        (livecontainer://install?url=), as for an app from a source."""
        if not url.startswith(("https://", "http://")):
            raise Failure("Give the IPA's full https:// link.")
        self.status("Opening LiveContainer")
        self.open_livecontainer("livecontainer://install?url=" + percent_encode(url))
        return "LiveContainer downloads and installs the app."

    def lc_install_local(self):
        """Install to LiveContainer, for the IPA picked on the Install tab
        (BariStore's): siboot X hands the file to LiveContainer from its own
        address (one made for this one file) and stays until it was all sent;
        the page's Picture in Picture keeps a-Shell running behind
        LiveContainer meanwhile."""
        from . import web
        with self.lock:
            custom = dict(self.i["custom"]) if self.i["custom"] else None
        if custom is None or not os.path.isfile(custom["path"]):
            raise Failure("Choose an IPA first.")
        share = web.Share(custom["path"])
        name = custom["name"] or "the app"
        try:
            self.status("Opening LiveContainer")
            self.open_livecontainer("livecontainer://install?url=" + percent_encode(share.url()))
            self.status("Waiting for LiveContainer to ask for %s" % name)
            last_sent, last_at = 0, time.monotonic()
            while not share.done():
                time.sleep(0.5)
                self.check_cancel()
                sent, size = share.sent(), share.size
                if sent != last_sent:
                    last_sent, last_at = sent, time.monotonic()
                    self.progress("LiveContainer is receiving %s: %d of %d MB" % (name, sent // 1000000, size // 1000000),
                                  sent * 100 // max(size, 1))
                elif time.monotonic() - last_at > (120 if sent == 0 else 60):
                    raise Failure("LiveContainer didn't ask for the app. Open LiveContainer, then try again."
                                  if sent == 0 else "LiveContainer stopped receiving the app. Try again.")
        finally:
            share.close()
        log("livecontainer: %s sent (%d MB)" % (name, share.size // 1000000))
        return "LiveContainer received %s and installs it now." % name

    # --- Updates (BariStore's My Apps › Updates) ------------------------------------------------------

    def updates(self):
        with self.lock:
            listed = list(self.i["catalog"])
        return sources_updates(listed, install.installed(), self.ios())

    def update_app(self, bundle_id):
        """Installs the version its source offers over the app, keeping its App
        ID, its data and its options."""
        session = self.device_for_tool()
        entry = [e for e in install.installed() if e.bundle_id == bundle_id]
        with self.signed_in_as(self.by_account(entry)[0][0]):
            return self._update_one(session, self.signer()[0], bundle_id)

    def update_all(self):
        """Every update in one task: the iPhone, the Apple ID and what Apple
        says for all of them are asked for once."""
        listed = self.updates()
        if not listed:
            return "No updates."
        session = self.device_for_tool()
        by_id = {e.bundle_id: e for e in install.installed()}
        failed, n = [], 0
        for email, group in self.by_account([by_id[u["bundle_id"]] for u in listed if u["bundle_id"] in by_id]):
            with self.signed_in_as(email):
                sign = self.signer()[0]
                for e in group:
                    n += 1
                    with self.lock:
                        if self.i["task"]:
                            self.i["task"]["title"] = "Updating %d of %d" % (n, len(listed))
                    try:
                        if self.session is not session:         # opened again after a lost answer, or to be
                            session = self.session or self.device_for_tool()
                        self._update_one(session, sign, e.bundle_id)
                    except Cancelled:
                        raise
                    except Exception as err:
                        log("update: %s: %s" % (e.name, err))
                        failed.append("%s: %s" % (e.name, words(err)))
        if failed:
            raise Failure("Updated %d of %d. %s" % (len(listed) - len(failed), len(listed), " ".join(failed)))
        return "%d app%s updated." % (len(listed), "" if len(listed) == 1 else "s")

    def _update_one(self, session, sign, bundle_id):
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise Failure("siboot X didn't install this app.")
        with self.lock:
            listed = list(self.i["catalog"])
        o = offer(listed, e, self.ios())
        if o is None:
            raise Failure("Its source no longer offers %s." % e.name)
        a, _, v = o
        self.mobile.require_internet("download")
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, "Custom (%s).ipa" % e.original_id.replace("/", "-"))
        part = dest[:-len(".ipa")] + ".part"
        self.status("Downloading %s %s" % (e.name, v["version"]))
        _, sha = catalog.fetch(v["url"], part, self.downloading())
        if v.get("sha256") and v["sha256"].lower() != sha:
            os.remove(part)
            raise Failure("The download of %s doesn't match its source's checksum." % e.name)
        if not catalog.is_zip(part):
            os.remove(part)
            raise Failure("What %s's source sent isn't an IPA." % e.name)
        os.replace(part, dest)
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": v["version"],
                                 "key": "", "size": os.path.getsize(dest), "sha256": sha, "name": e.name})
        old = e.ipa
        opts = install.Options.of(e.options.json())
        # Over itself: its App ID and data stay (with an enterprise certificate, beside the copy another team signed).
        moved = e.team != sign.team if getattr(sign, "enterprise", None) is not None else other_team(e, sign.team)
        opts.app_id = "" if moved else e.bundle_id
        kept = customize.of_installed(e.bundle_id)
        prepared = sign(dest, catalog.from_key(e.build), opts, kept)
        prepared, opts = self.install_or_ask(session, prepared, opts, getattr(sign, "enterprise", None),
                                             lambda o: sign(dest, catalog.from_key(e.build), o, kept))
        moved = moved or (getattr(sign, "enterprise", None) is not None and prepared.bundle_id != e.bundle_id)
        e.options = opts
        e.ipa, e.version, e.source_url = dest, prepared.version or v["version"], v["url"]
        e.origin = e.origin or v.get("source_url") or ""
        e.store_key = e.store_key or a["key"]
        resigned(e, prepared, sign.team)
        if old and os.path.abspath(old) != os.path.abspath(dest) and \
                not any(x.bundle_id != e.bundle_id and x.ipa == old for x in install.installed()):
            for f in (old, old[:-len(".ipa")] + ".json" if old.endswith(".ipa") else ""):
                try:
                    os.remove(f)
                except OSError:
                    pass
        with self.lock:
            self.i["apps"] = self.i["profiles"] = None
        return "%s is updated to %s.%s" % (e.name, v["version"], " Delete its old copy." if moved else "")

    def set_channel(self, bundle_id, channel):
        """My Apps › an app › Updates: which of its source's tracks it follows
        ("" is the stable one)."""
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise Failure("siboot X didn't install this app.")
        with self.lock:
            listed = list(self.i["catalog"])
        if channel not in tracks(listed, e):
            raise Failure("Its source doesn't offer that track.")
        e.channel = channel
        if not e.origin:
            a = next((x for x in listed if x["bundle_id"] == e.original_id), None)
            v = next((v for v in a["versions"] if (v["channel"] or "") == channel), None) if a else None
            if v:
                e.origin, e.store_key = v["source_url"], a["key"]
        install.save(entries)

    # --- Install options and an app's own (BariStore's) ---------------------------------------------

    def install_or_ask(self, session, prepared, opts, ent, again):
        """Installs `prepared`. When iOS refuses an app whose extensions were
        signed with its profile (Use main profile), the user picks another way
        (BariStore 1.3.4): an App ID for each extension, or without them; the
        app is signed again that way (`again(opts)`) and installed. What was
        installed, and the options it was signed with."""
        while True:
            before = None
            try:
                before = _bounded(lambda: services.installed_apps(session), 8, "no app list")
            except Exception as e:
                log("install: no list of the apps before it: %s" % e)
            try:
                size = os.path.getsize(prepared.ipa) if before is not None else 0
                install.install(session, prepared, lambda stage, pct: self.progress("%s %d%%" % (stage, pct), pct),
                                self.reopen)
                return prepared, opts
            except install.Unconfirmed:
                if before is None or not self.confirm_landed(prepared, before, size):
                    raise
                log("install: %s is on the iPhone: the lost answer was only the answer" % prepared.name)
                return prepared, opts
            except install.InstallError as e:
                other = self.main_profile_refused(e, opts, prepared, ent)
                if other is None:
                    raise
                opts = other
                self.status("Signing %s again" % prepared.name)
                prepared = again(opts)

    def reopen(self, tries):
        """A new tunnel for an upload whose connection went."""
        self.check_cancel()
        self.status("Connecting to the iPhone again (%d/%d)" % (tries, services.LOST_TRIES))
        self.drop_session()
        return self.device()

    def confirm_landed(self, prepared, before, size):
        """Whether the app is on the iPhone after all, when iOS's answer to
        its install was lost (BariStore 1.6.4): the tunnel is opened again and
        the apps are read until it's there, longer for a big app, which iOS
        goes on with by itself. The install is never sent twice."""
        self.show("Checking whether %s is on the iPhone" % prepared.name)
        self.drop_session()
        end, done = time.monotonic() + CONFIRM_FOR + size / CONFIRM_RATE, False
        while True:
            self.check_cancel()
            try:
                s = self.device()
                done = install.landed(prepared, before, _bounded(lambda: services.installed_apps(s), 12, "no app list"))
            except Cancelled:
                raise
            except Exception as e:
                log("install: couldn't check the app: %s" % e)
                self.drop_session()
            if done or time.monotonic() >= end:
                break
            time.sleep(CONFIRM_EVERY)
        if self.session is not None:
            services.clear_staging(self.session)
        return done

    def main_profile_refused(self, error, opts, prepared, ent):
        """How to install an app iOS refused with its extensions on its
        profile, for what that can cause (their signature, entitlements,
        identifiers or profile): Options for an App ID for each extension, or
        without them; None: the refusal stands (Cancel, an enterprise
        certificate, or a refusal of another kind)."""
        why = str(error)
        if ent is not None or not opts.main_profile or not prepared.extensions or opts.remove_extensions or \
                not any(w in why.lower() for w in SIGNING_WORDS):
            return None
        log("install: iOS refused %s with its extensions on the main profile: %s" % (prepared.name, why))
        each = "An App ID for each extension (%d more)" % prepared.extensions
        without = "Install without extensions"
        pick = self.choose("Main profile refused", "iOS refused %s with its extensions on the main profile (%s)."
                           % (prepared.name, why), [each, without, "Cancel"])
        o = install.Options.of(opts.json())
        if pick == each:
            o.main_profile = False
            return o
        if pick == without:
            o.remove_extensions = True
            return o
        return None

    def install_options(self):
        """What the Install tab's Install options say for the next install,
        over Settings › Install options (the defaults)."""
        with self.lock:
            chosen = dict(self.i.get("options") or {})
        return install.Options.of(chosen, state.settings())

    def set_install_options(self, patch):
        """The Install tab's Install options for the next install: remove
        extensions, Increased Memory Limit, every device, an App ID to reuse,
        a LiveContainer copy. An icon, a name, a minimum iOS and Documents in
        Files are Customize's."""
        if not isinstance(patch, dict):
            return
        with self.lock:
            o = dict(self.i.get("options") or {})
            for k in ("remove_extensions", "increased_memory", "main_profile", "any_device"):
                if isinstance(patch.get(k), bool):
                    o[k] = patch[k]
            for k in ("app_id", "copy"):
                if isinstance(patch.get(k), str):
                    o[k] = patch[k]
            if o.get("app_id"):
                team = self.i["account"]["team"]
                if team:
                    try:
                        install.custom_identifier(o["app_id"], team)
                    except install.InstallError as e:
                        raise Failure(str(e))
            self.i["options"] = o

    def set_app_options(self, bundle_id, memory, icon):
        """My Apps › an app › Increased Memory Limit or Change icon, kept in its
        options (every later signing applies them). Whether siboot X still has
        its IPA to sign it again now; nothing is downloaded for this."""
        from . import icons
        entries = install.installed()
        e = next((x for x in entries if x.bundle_id == bundle_id), None)
        if e is None:
            raise Failure("siboot X didn't install this app.")
        if icon is not None:
            if icon and icons.custom_icon(icon) is None:
                raise Failure("The icon you chose is gone: choose it again.")
            e.options.icon = icon
            its = customize.of_installed(bundle_id)
            if not icon and its.has_icon():
                its.set_icon({})        # the one picked in Customize
        if memory is not None:
            e.options.increased_memory = memory
        install.save(entries)
        return os.path.isfile(e.ipa)

    def sign_again(self, bundle_id):
        """My Apps › an app › Sign again: signed from the IPA siboot X still has,
        with its options, and installed over itself: its data and App ID
        stay."""
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is None:
            raise Failure("siboot X didn't install this app.")
        if not os.path.isfile(e.ipa):
            raise Failure("siboot X no longer has this app's IPA. The change is kept for its next update.")
        with self.signed_in_as(self.by_account([e])[0][0]):
            return self._sign_again(e)

    def _sign_again(self, e):
        session = self.device_for_tool()
        sign, team, ent = self.signer()
        opts = install.Options.of(e.options.json())
        # Over itself: under the App ID it has, whatever it was installed under; with an enterprise
        # certificate, an app another team signed is installed anew beside it (BariStore 1.3.3).
        moved = e.team != ent.team if ent is not None else other_team(e, team)
        opts.app_id = "" if moved else e.bundle_id
        kept = customize.of_installed(e.bundle_id)
        prepared = sign(e.ipa, catalog.from_key(e.build), opts, kept)
        prepared, opts = self.install_or_ask(session, prepared, opts, ent,
                                             lambda o: sign(e.ipa, catalog.from_key(e.build), o, kept))
        moved = moved or (ent is not None and prepared.bundle_id != e.bundle_id)
        e.options = opts
        resigned(e, prepared, sign.team)
        try:
            self.load_apps()
        except Exception:
            with self.lock:
                self.i["apps"] = self.i["profiles"] = None
        memory = " " + memory_note(prepared) \
            if e.options.increased_memory and not prepared.increased_memory and prepared.special not in install.STORES \
            and prepared.build != catalog.MADEIRA else ""
        old = " Delete its old copy." if moved else ""
        return "%s is signed again.%s%s" % (e.name, old, memory)

    def save_icon(self, data_base64):
        """A picture the page sent as an app's icon (square PNG, 512 px): its
        name in app-icons/."""
        from . import icons
        try:
            data = base64.b64decode(data_base64, validate=True)
        except (ValueError, binascii.Error):
            raise Failure("The picture wasn't received whole.")
        try:
            return icons.save_custom_icon(data)
        except ValueError as e:
            raise Failure(str(e))

    def delete_app(self, bundle_id):
        s = self.device_for_tool()
        self.status("Deleting the app")
        services.uninstall(s, bundle_id)
        install.save([e for e in install.installed() if e.bundle_id != bundle_id])
        customize.of_installed(bundle_id).forget()
        with self.lock:
            self.i["apps"] = self.i["profiles"] = self.i["app_ids"] = None
        return "Deleted."

    def load_certs(self):
        """Tools › Certificates."""
        apple = self.apple()
        team = self.team(apple)
        self.status("Reading the certificates")
        certs = self.portal(apple).certificate_list(team.id)
        with self.lock:
            self.i["certs"] = [c.json() for c in certs]
            self.i["certs_xcode"] = getattr(certs, "apple_development", 0)
        return ""

    def use_certificate(self, data, password):
        """Tools › Certificates › Use SideStore's certificate: SideStore's
        answer (the .p12 it keeps) checked against the team's certificates,
        then signed with from now on once the user says yes, so on a free
        Apple ID siboot X and SideStore stop revoking each other's. SideStore
        builds on AltSign write it with the empty password, whatever password
        they send (siboot 2.1.1, SideInstaller #130): the one sent, the empty
        one, then the team's certificate IDs are tried."""
        key, refused = None, None
        try:
            key = p12.open_p12_trying(data, list(dict.fromkeys([password, ""])))[1]
        except p12.WrongPassword as e:
            refused = e
        apple = self.apple()
        team = self.team(apple)
        if key is None:
            key = self.sidestore_key(data, {password, ""}, apple, team, refused)
        self.status("Checking the certificate")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("That certificate isn't on this Apple ID. It may be revoked, or SideStore may use another "
                          "Apple ID.")
        if portal_mod.signs_with(key):
            return "siboot X already uses “%s”." % cert.name
        if not self.confirm("Use SideStore's certificate?", "siboot X will sign with “%s” (…%s). Nothing is revoked."
                            % (cert.name, cert.serial[-6:]), "Use it"):
            raise Failure("Nothing changed.")
        portal_mod.use_key(key)
        log("certs: signing with %s (%s) from now on" % (cert.name, cert.serial))
        try:
            self.load_certs()
        except Exception:
            pass
        return "siboot X now signs with “%s”." % cert.name

    def sidestore_key(self, data, tried, apple, team, refused):
        """The key in SideStore's .p12 when neither the password SideStore
        sent nor the empty one opens it: SideStore 0.6.4 sends a certificate
        kept from 0.5.x with its machine identifier, while AltSign wrote it
        with the empty password, and other builds used the certificate's
        machine identifier or serial number. So each of the team's
        certificates' is tried, as SideStore does with its own archive
        (siboot 2.1.1, SideInstaller #130). The passwords never reach the log."""
        self.status("Opening SideStore's certificate")
        more = []
        for c in self.portal(apple).certificates(team.id):
            for k in ("machineId", "serialNumber", "serialNum"):
                v = c.get(k) if isinstance(c, dict) else None
                if isinstance(v, str) and v and v not in tried:
                    tried.add(v)
                    more.append(v)
        try:
            _, key, _ = p12.open_p12_trying(data, more)
        except p12.WrongPassword:
            log("certs: SideStore's .p12 opened with none of %d passwords (%s)" % (len(tried), refused))
            raise Failure("SideStore's certificate didn't open: neither the password SideStore sent, nor the "
                          "empty one, nor any of this Apple ID's certificate IDs is its password.")
        log("certs: SideStore's .p12 opened with one of the team's certificate IDs")
        return key

    def import_certificate(self, data_base64, password):
        """Tools › Certificates › Import a certificate (BariStore's Options ›
        Apple ID › Certificates › Import): a .p12 exported where it signs (siboot
        X or BariStore on another iPhone or iPad with this Apple ID, iLoader X,
        SideStore…), checked against the team's certificates, then signed with
        from now on once the user says yes: both sign with one certificate,
        and on a free Apple ID neither revokes the other's."""
        try:
            data = base64.b64decode(data_base64.strip(), validate=True)
        except (ValueError, binascii.Error):
            raise Failure("That file isn't a .p12.")
        _, key = p12.open_p12(data, password)
        apple = self.apple()
        team = self.team(apple)
        self.status("Checking the certificate with Apple")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("This Apple ID doesn't list that certificate: it belongs to another Apple ID, or it was "
                          "revoked. Export it again where it signs.")
        if portal_mod.signs_with(key):
            return "siboot X already signs with “%s”." % cert.name
        if not self.confirm("Sign with this certificate?", "siboot X will sign with “%s” (…%s), as the app it came "
                            "from does, so neither revokes the other's. Nothing is revoked."
                            % (cert.name, cert.serial[-6:]), "Use it"):
            raise Failure("Nothing changed.")
        portal_mod.use_key(key)
        log("certs: imported %s; signing with it from now on" % cert.serial)
        try:
            self.load_certs()
        except Exception:
            pass
        return ("siboot X signs with “%s” now. Apps installed here with another certificate are signed again at "
                "their next refresh." % cert.name)

    def use_enterprise(self, p12_base64, password, profile_base64):
        """Settings › Signing › Use an enterprise certificate (BariStore's): a
        .p12 and the profile made for it, checked and kept; installs,
        refreshes and updates sign with them from now on, without the Apple
        ID."""
        with self.lock:
            udid = self.i["device"]["udid"]
        if not udid:
            raise Failure("Pair this iPhone first: the profile has to include it.")
        try:
            data = base64.b64decode(p12_base64, validate=True)
            profile = base64.b64decode(profile_base64, validate=True)
        except (ValueError, binascii.Error):
            raise Failure("The files weren't received whole.")
        try:
            ent = enterprise.save(data, password, profile, udid)
        except enterprise.EnterpriseError as e:
            raise Failure(str(e))
        self.list_enterprise()
        until = day(ent.until()) if ent.until() else "its profile ends"
        return "%s signs your apps until %s." % (ent.team_name, until)

    def list_enterprise(self):
        listed = [e.json() for e in enterprise.kept()]
        with self.lock:
            self.i["enterprise"] = listed

    def switch_enterprise(self, id):
        """Signs with the kept certificate `id`, or with the Apple ID ("")
        while the certificates stay for later (iLoader X's Signing)."""
        if id:
            ent = next((e for e in enterprise.kept() if e.id == id), None)
            if ent is None:
                raise Failure("That certificate isn't here any more.")
            if 0 < ent.until() < time.time():
                raise Failure("The certificate or its profile has expired: use another.")
        enterprise.use(id)
        self.list_enterprise()

    def stop_enterprise(self, id):
        """Deletes the kept certificate `id`: apps signed with it keep working
        until it ends. When it was in use the Apple ID signs from now on,
        those apps too at their next refresh."""
        enterprise.remove(id)
        self.list_enterprise()
        log("enterprise: %s removed" % id)

    def revoke(self, serial):
        apple = self.apple()
        team = self.team(apple)
        self.status("Revoking")
        self.portal(apple).revoke(team.id, serial)
        self.load_certs()
        return "Revoked."

    def export_certificate(self, password):
        """The certificate siboot X signs with, as a .p12 for another signer."""
        apple = self.apple()
        team = self.team(apple)
        cert = self.portal(apple).own_certificate(team.id)
        if cert is None:
            raise Failure("siboot X has no certificate on this Apple ID yet: install an app first, which makes it.")
        data = p12.pkcs12(cert.der, cert.key, password, "siboot X")
        return {"name": "siboot X %s.p12" % team.id, "data": base64.b64encode(data).decode(),
                "type": "application/x-pkcs12"}

    def load_targets(self):
        """Tools › Pairing: the installed apps that read a pairing file."""
        s = self.device_for_tool()
        self.status("Scanning the apps")
        listed = [{"target": t.name, "bundle_id": bid, "name": shown}
                  for t, bid, shown in handoff.match_targets(services.installed_apps(s))]
        with self.lock:
            self.i["targets"] = listed
        return ""

    def write_pairing(self, only=None):
        s = self.device_for_tool()
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        record = self.with_remote_record(s, record)
        written = []
        for target, bid, shown in handoff.match_targets(services.installed_apps(s)):
            if only is not None and bid != only:
                continue
            self.status("Writing the pairing into %s" % shown)
            try:
                handoff.write_into(s, target, bid, record)
            except Exception as e:
                raise Failure("%s: %s" % (shown, words(e)))
            written.append(shown)
        if not written:
            raise Failure("None of your apps uses a pairing file.")
        return "Written to %s. Reopen it to use it." % ", ".join(written)

    def with_remote_record(self, session, record):
        """The pairing handed to apps. One that holds a lockdown record alone
        gets a RemotePairing one beside it where it can be made: from iOS 26.4
        on apps connect with that kind only."""
        if record.host is not None or flow.lockdown_works() or not getattr(session, "on_lockdown", False) or \
                session_mod.remote() is not None:
            return record
        try:
            return self.add_remote_record(session) or record
        except (session_mod.OpenError, rppairing.VerifyError, OSError, ValueError) as e:
            log("direct: no Remote pairing record could be made (%s)" % e)
            self.status("Handing over the pairing")
            return record

    def add_remote_record(self, session):
        """This iPhone's pairing file, which holds a lockdown record alone,
        with a RemotePairing record made beside it over `session`
        (remote_record.py): it's the pairing siboot X uses from then on,
        through Loopback too. A RemotePairing record there already, siboot X's
        own pairing first of all, is never replaced."""
        self.status("Asking this iPhone for a Remote pairing record")
        made = _bounded(lambda: remote_record.make(session), 60, "this iPhone didn't answer")
        main = flow.load_record("")
        if main is None or main.host is not None or main.raw is None:
            return main             # paired, or forgotten, meanwhile
        d = imported.parse(main.raw)
        d.update(made.host.base_dict())
        if made.peer.udid and not d.get("UDID"):
            d["UDID"] = made.peer.udid
        imported.save(plistlib.dumps(d, fmt=plistlib.FMT_XML), main.imported)
        log("direct: the pairing file holds both records now")
        return flow.load_record("")

    def make_remote(self):
        """Tools › Pairing › Direct Connection › Make a Remote pairing record:
        `add_remote_record` by hand."""
        if session_mod.remote() is not None:
            raise Failure(direct.THIS_IPHONE)
        main = flow.load_record("")
        if main is None:
            raise Failure(direct.NEEDS_FILE)
        if main.host is not None:
            raise Failure(direct_remote.HAS_ONE)
        s = self.device()
        try:
            record = self.add_remote_record(s)
        except (session_mod.OpenError, rppairing.VerifyError, OSError, ValueError) as e:
            raise Failure("This iPhone made no Remote pairing record (%s). The Lockdown file works as before." % e)
        if record is None or record.host is None:
            raise Failure("The pairing file was removed meanwhile.")
        return direct_remote.MADE

    def export_pairing(self):
        with self.lock:
            udid = self.i["device"]["udid"]
        return self.pairing_file(udid)

    @staticmethod
    def pairing_file(udid=""):
        """The pairing file as apps get it: siboot X's own RemotePairing
        record, or the file imported, under its own name (as a .plist, which
        Files opens and siboot X saves). It touches nothing: a command asks
        for it while siboot X runs."""
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        name = "rp_pairing_file.plist"
        if record.imported:
            stem = os.path.splitext(os.path.basename(record.imported))[0] or "pairing_file"
            name = stem + ".plist"
        return {"name": name, "type": "application/x-plist",
                "data": base64.b64encode(record.handed_over(udid or App._device_at_rest().get("udid", ""))).decode()}

    def pair_again(self):
        """Tools › Pairing › Pair again: with Settings, or a pairing file
        picked in its popup, which needs no network (as siboot X for iSH)."""
        other = session_mod.remote()
        if other is not None:
            self.pairing_network()
            self.check_route()
        record = self.pair_now(other=other is not None, ip=(other or {}).get("ip", ""), route=True)
        if not record.peer.name:
            return "Pairing file imported: siboot X uses it from now on."
        return "Paired with %s." % record.peer.name

    # A pairing file's size at most (imported.MOST, as the page picks it), in base64.
    PAIRING_FILE_B64 = 4 * (imported.MOST + 2) // 3

    def import_pairing(self, data_b64, name="", for_direct=False):
        """A pairing file picked in Files (the page sends it whole, in base64,
        with its name), as iLoader X's Import pairing file and siboot X for
        iSH: the pairing siboot X connects with from now on to the iPhone in
        use, in place of the one before; (its PairingRecord, the page's words).

        For this iPhone it may hold a RemotePairing record, a lockdown record
        or both (pairing/imported.py: idevice_pair, jitterbugpair, LL Pair,
        SideStore, StikDebug, siboot X in iSH), kept as it came. Another
        iPhone (Tools › Devices) is reached over Wi-Fi by RemotePairing only:
        its file needs that record, kept as its pairing.plist.

        `for_direct` (Direct Connection's own Import Lockdown pairing file):
        it must hold a lockdown record, and the pairing in use stays whatever
        the iOS; without one, the file is this iPhone's pairing too. A remote
        pairing file is taken there only where there's none yet."""
        if not isinstance(data_b64, str) or len(data_b64) > self.PAIRING_FILE_B64 + 16:
            raise Failure("That file couldn't be read.")
        try:
            raw = base64.b64decode("".join(data_b64.split()), validate=True)
        except (binascii.Error, ValueError):
            raise Failure("That file couldn't be read.")
        filename = os.path.basename(name or "").strip() or "pairing file"
        k = imported.kind_of(raw)
        if not k.usable:
            log("pairing: %s isn't a pairing file (%d bytes)" % (filename, len(raw)))
            raise Failure(imported.NOT_A_PAIRING_FILE % filename)
        other = session_mod.remote()
        if for_direct:
            if other is not None:
                raise Failure(direct.THIS_IPHONE)
            main = flow.load_record("")
            if not k.lockdown and main is not None and main.host is not None:
                log("direct: %s holds no lockdown record" % filename)
                raise Failure(direct.NOT_LOCKDOWN % filename)
        if other is not None:
            if not k.remote:
                raise Failure(LOCKDOWN_THIS_IPHONE % filename)
            record = identity.PairingRecord.from_bytes(raw)
            if record is None:
                raise Failure(imported.NOT_A_PAIRING_FILE % filename)
            try:
                state.write_private(flow.record_path(), record.to_xml())
            except OSError as e:
                raise Failure("The pairing file couldn't be saved: %s" % e)
        else:
            direct_too = self._keep_for_direct(raw, filename, k, for_direct)
            if direct_too and (for_direct or (not k.remote and not flow.lockdown_works())):
                now = flow.load_record("")
                if now is not None and now.host is not None:
                    # Picked for Direct Connection, or refused by iOS through Loopback: the pairing in use stays,
                    # for Loopback and the apps.
                    log("pairing: imported %s (%d bytes, %s), for Direct Connection alone" % (
                        filename, len(raw), k.records()))
                    self._drop_kept_session()
                    self.note_direct(None)
                    return now, ("Imported %s for Direct Connection: siboot X reaches this iPhone without a VPN with "
                                 "it, on Wi-Fi or Personal Hotspot. The pairing it had stays, for Loopback and for "
                                 "your apps." % filename)
            try:
                flow.import_file(raw, filename)
            except ValueError as e:
                raise Failure(str(e))
            except OSError as e:
                raise Failure("The pairing file couldn't be saved: %s" % e)
            record = flow.load_record("")
            if record is None:
                raise Failure(imported.NOT_A_PAIRING_FILE % filename)
        # The port stays: it's the iPhone's, not the file's (a file for another
        # iPhone finds its own once this one refuses).
        log("pairing: imported %s (%d bytes, %s record%s%s)%s" % (
            filename, len(raw), k.records(), "s" if k.remote and k.lockdown else "",
            ", UDID %s" % k.udid if k.udid else "", " for %s" % other["udid"] if other else ""))
        self._drop_kept_session()
        udid = record.peer.udid or k.udid
        with self.lock:
            d = self.i["device"]
            if d.get("udid") != udid:
                # Another iPhone's file: what's read of it comes with the next connection.
                d.update(ios="", devmode=None)
            d.update(paired=True, udid=udid, name=record.peer.name, model=record.peer.model,
                     imported=record.imported or "")
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = self.i["lc_apps"] = None
        said = "Imported %s%s. siboot X connects with it from now on." % (
            filename, " (%s)" % record.peer.name if record.peer.name else "")
        if other is None and not k.remote and ashell.ios_version() is not None and not flow.lockdown_works():
            # Nothing stops the import: the connection says it again, with the way out.
            said += (" It holds only a lockdown record, which iOS %s refuses through Loopback: it works without a VPN, "
                     "through Direct Connection. For Loopback, and for apps like SideStore, import a remote pairing "
                     "file too (idevice_pair › Remote pairing)." % ashell.ios_text())
        elif other is None and direct_too:
            said += " Its lockdown record opens Direct Connection, without a VPN."
        elif other is None and direct.record() is not None:
            said += " Direct Connection keeps its Lockdown file, %s." % direct.record().imported
        return record, said

    def _keep_for_direct(self, raw, filename, k, needed=False):
        """Keeps an imported file's lockdown record for Direct Connection.
        One that can't be used is refused, unless the file holds a
        RemotePairing record too and it isn't `needed`."""
        try:
            return direct.keep(raw, filename)
        except lockdown.LockdownError as e:
            log("direct: the lockdown record of %s can't be used (%s)" % (filename, e))
            if needed or not k.remote:
                raise Failure("%s can't be used: %s. Save it again with idevice_pair." % (filename, e))
        except OSError as e:
            raise Failure("The pairing file couldn't be saved: %s" % e)
        return False

    def _drop_kept_session(self):
        """The connection made with the pairing that was replaced goes; one in
        use (a task) is left to end, as in iSH."""
        if self.session_lock.acquire(blocking=False):
            try:
                if self.session is not None:
                    self.session.close()
                self.session = None
            finally:
                self.session_lock.release()

    def load_app_ids(self):
        """The team's App IDs, for Tools › Entitlements and My Apps › App IDs
        (BariStore's): each one labelled with the app that holds it (the
        iPhone's apps when My Apps has read them, else siboot X's own list),
        and how many a free team has left (`app_ids_left`)."""
        apple = self.apple()
        team = self.team(apple)
        self.status("Reading the App IDs")
        ids = self.portal(apple).app_ids(team.id)
        with self.lock:
            read = self.i["apps"]
        entries = install.installed()
        apps = [(a["bundle_id"], a["name"]) for a in read if a.get("name")] if read \
            else [(e.bundle_id, e.name) for e in entries]
        labels = {x["identifier"]: x for x in label_app_ids(ids, apps, entries)}
        listed = [dict({"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires},
                       **{k: labels[a.identifier][k] for k in ("title", "note", "app")}) for a in ids]
        with self.lock:
            self.i["app_ids"] = listed
            self.i["app_ids_info"] = {"free": bool(team.free), "max": portal_mod.FREE_APP_IDS,
                                      "left": max(portal_mod.FREE_APP_IDS - len(ids), 0)}
        return ""

    # --- Tools › Developer portal (iLoader X's portal.rs): the team's devices, App IDs and app groups

    def _portal_of_team(self):
        apple = self.apple()
        return self.portal(apple), self.team(apple)

    def load_portal(self):
        p, team = self._portal_of_team()
        self.status("Reading the developer portal")
        devices_, ids = p.devices(team.id), p.app_ids(team.id)
        # A team Apple refuses app groups to still has devices and App IDs to show.
        try:
            groups, refused = p.groups(team.id), ""
        except portal_mod.PortalError as e:
            groups, refused = [], str(e)
        with self.lock:
            self.i["portal"] = {
                "team": team.id, "team_name": team.name, "free": bool(team.free), "devices": devices_,
                "app_ids": [{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires}
                            for a in ids],
                "groups": groups, "groups_error": refused, "max": portal_mod.FREE_APP_IDS,
                "left": max(portal_mod.FREE_APP_IDS - len(ids), 0) if team.free else None}
        return ""

    def portal_add_device(self, name, udid):
        udid = portal_mod.clean_udid(udid)
        p, team = self._portal_of_team()
        self.status("Registering the device")
        name = portal_mod.clean_device_name(name)
        if not p.ensure_device(team.id, udid, name):
            raise Failure("This device is registered with the team already.")
        self.load_portal()
        return "%s is registered." % name

    def portal_add_app_id(self, name, identifier):
        identifier = portal_mod.clean_identifier(identifier)
        p, team = self._portal_of_team()
        self.status("Creating the App ID")
        p.add_app_id(team.id, identifier, name.strip() or identifier)
        self.load_portal()
        self._forget_app_ids()
        return "%s is on the team." % identifier

    def portal_add_group(self, name, identifier):
        identifier = portal_mod.clean_group(identifier)
        p, team = self._portal_of_team()
        self.status("Creating the app group")
        p.add_group(team.id, identifier, name.strip() or identifier)
        self.load_portal()
        return "%s is on the team." % identifier

    def portal_delete(self, kind, id):
        """`kind`: app_id or group; `id`: Apple's."""
        p, team = self._portal_of_team()
        self.status("Deleting it from the team")
        if kind == "group":
            p.delete_group(team.id, id)
        else:
            p.delete_app_id(team.id, id)
        self.load_portal()
        self._forget_app_ids()
        return "Deleted."

    def _forget_app_ids(self):
        """My Apps › App IDs and Tools › Entitlements read them again."""
        with self.lock:
            self.i["app_ids"] = None

    def portal_profile(self, id):
        """The team's profile for one App ID, which Apple makes when it has none, as a file."""
        p, team = self._portal_of_team()
        app = next((a for a in p.app_ids(team.id) if a.id == id), None)
        if app is None:
            raise Failure("That App ID is no longer on the team.")
        self.status("Getting the profile of %s" % app.identifier)
        data = p.profile(team.id, app)
        log("portal: got the profile of %s" % app.identifier)
        # A wildcard App ID's name has a *, which no file name should.
        return {"name": app.identifier.replace("*", "_") + ".mobileprovision", "type": "application/octet-stream",
                "data": base64.b64encode(data).decode()}

    def expiry_calendar(self):
        """My apps › Expiry in Calendar: the dates as a calendar file."""
        entries = install.installed()
        if not expiry.listed(entries):
            raise Failure("siboot X has installed no app with an expiry date.")
        return {"name": "App expiry.ics", "type": "text/calendar",
                "data": base64.b64encode(expiry.calendar(entries, install.now())).decode()}

    def add_capabilities(self, app_id, capabilities):
        """Tools › Entitlements: capabilities (Apple's ids, INCREASED_MEMORY_LIMIT
        and the others the page lists) turned on for an App ID, as GetMoreRam
        does. The app takes them when it's signed and installed again."""
        capabilities = list(dict.fromkeys(c for c in capabilities if isinstance(c, str) and _CAPABILITY.match(c)))
        if not capabilities:
            raise Failure("Choose the capabilities to add.")
        apple = self.apple()
        team = self.team(apple)
        p = self.portal(apple)
        app = next((a for a in p.app_ids(team.id) if a.id == app_id), None)
        if app is None:
            raise Failure("That App ID is gone.")
        ok, refused = [], []
        # All in one request, as GetMoreRam can; one by one only when Apple
        # refuses them together, to say which it refuses.
        if len(capabilities) > 1:
            self.status("Asking Apple for %d capabilities" % len(capabilities))
            try:
                p.add_capabilities(team.id, app, capabilities)
                ok = list(capabilities)
            except portal_mod.PortalError as e:
                log("entitlements: together refused (%s), one by one" % e)
        if not ok:
            for cap in capabilities:
                self.status("Asking Apple for %s" % cap)
                try:
                    p.add_capability(team.id, app, cap)
                    ok.append(cap)
                except portal_mod.PortalError as e:
                    refused.append(str(e))
        msg = "" if not ok else ("%s on for %s. The app gets it once it's signed and installed again (My apps › "
                                 "Refresh, or install it again)." % (", ".join(ok), app.identifier))
        if refused:
            msg = (msg + " " + " ".join(refused)).strip()
        if not ok:
            raise Failure(msg)
        return msg

    def load_jit_apps(self):
        """Tools › JIT: the apps that can be debugged (get-task-allow)."""
        s = self.device_for_tool()
        self.status("Reading the apps")
        listed = sorted(({"bundle_id": _text(a, "CFBundleIdentifier"), "name": display_name(a),
                          "jit_auto": jit.choose(display_name(a), _text(a, "CFBundleIdentifier"),
                                                 jit_requests_of(_text(a, "CFBundleIdentifier")), self.facts)}
                         for a in services.installed_apps(s)
                         if isinstance(a.get("Entitlements"), dict) and a["Entitlements"].get("get-task-allow") is True),
                        key=lambda a: a["name"])
        with self.lock:
            self.i["jit_apps"] = listed
            self.i["jit_txm"] = jit.has_txm(self.facts or {})
        return ""

    def enable_jit(self, bundle_id, name, script=None):
        """JIT for an app: the developer disk image (once), then the app started
        under the debugger. `script`: the user's choice (`sibootx openjit APP
        script`), else the one saved for the app (Tools › JIT), else from
        StikDebug's lists (BariStore's)."""
        chosen = script or state.settings()["jit_scripts"].get(bundle_id) or None
        s = self.jit_device()
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is not None and not e.jit_read and not chosen and os.path.isfile(e.ipa):
            # Signed before siboot X looked (2.2.0 and older): its code is read once now.
            self.status("Reading %s" % name)
            try:
                found = sorted(bundle.jit_requests(e.ipa))
            except bundle.BundleError as err:
                log("jit: %s's code not read: %s" % (name, err))
            else:
                log("jit: %s asks for JIT as %s" % (name, " and ".join(found) or "no script"))
                saved = install.installed()
                for x in saved:
                    if x.bundle_id == bundle_id:
                        x.jit_requests, x.jit_read = found, True
                install.save(saved)
        script = jit.choose(name, bundle_id, jit_requests_of(bundle_id), self.facts, chosen)
        record = flow.load_record()
        # A served app's own tunnel goes through Mobile Data Mode too: on mobile
        # data alone, Airplane Mode is asked for again before it opens.
        try:
            return jit.enable(s, lambda: self._dial(record), bundle_id, name, self.status, script)
        except jit.JitError:
            self.jit_allowed(s, bundle_id, name)
            raise

    def jit_allowed(self, s, bundle_id, name):
        """Says why an app can't have JIT, when it's the app's signing (or it
        isn't there), in place of debugserver's refusal."""
        try:
            listed = services.installed_apps(s)
        except Exception as e:
            log("jit: the iPhone's apps weren't listed (%s)" % e)
            return
        a = next((a for a in listed if _text(a, "CFBundleIdentifier") == bundle_id), None)
        if a is None:
            raise Failure("%s isn't on this iPhone." % name)
        entitlements = a.get("Entitlements")
        if isinstance(entitlements, dict) and entitlements.get("get-task-allow") is not True:
            raise Failure("%s can't have JIT: it wasn't signed for development (an ad"
                          " hoc or enterprise profile doesn't allow it)." % name)

    def jit_device(self):
        return self.developer_device("JIT")

    def developer_device(self, what):
        """The iPhone's services with the developer disk image on it, which
        `what` needs (downloaded once, asked first)."""
        s = self.device_for_tool()
        if not jit.ddi_installed(s):
            # iOS 26.4 and later take a cryptex; iOS 17 to 26.3 (an imported
            # pairing file) the personalized image (jit.uses_cryptex).
            if not jit.ddi_kept(s):
                try:
                    size = jit.ddi_download_size(sources.client(), s)
                except Exception:
                    size = 0
                mb = " (%d MB)" % (size // 1000000) if size > 0 else ""
                if not self.confirm("Download the Developer Disk Image?", "%s needs it on this iPhone. siboot X "
                                    "downloads it once%s." % (what, mb), "Download"):
                    raise Cancelled("%s cancelled." % what)
            # Downloaded or not, Apple signs it for this iPhone (siboot 2.2.0).
            self.mobile.require_internet("disk image")
        if jit.ensure_ddi(s, sources.client(), self.status):
            # debugserver appears with the image: RSD is asked again.
            s = self.services_again(s)
        return s

    def hand_over(self, s):
        """`s` is kept by another from here on (a location that's held): the
        next task opens a tunnel of its own."""
        with self.session_lock:
            if self.session is s:
                self.session = None

    def lc_id(self, s):
        """LiveContainer's identifier on the iPhone (the first one: its copies
        share its apps), else the one siboot X installed."""
        ids = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(s)]
        lc = next((i for i in ids if i.startswith("com.kdt.livecontainer")), None) or next(
            (e.bundle_id for e in install.installed() if e.build == catalog.LIVECONTAINER
             or e.original_id.startswith("com.kdt.livecontainer")), None)
        if lc is None:
            raise Failure("LiveContainer isn't on this iPhone: install it from the Install tab first.")
        return lc

    def load_lc_apps(self):
        """Tools › JIT › In LiveContainer: LiveContainer's apps, read in its
        own Documents (lcapps.py), kept for `sibootx openjit lc`."""
        s = self.device_for_tool()
        lc = self.lc_id(s)
        self.status("Reading LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            apps = lcapps.read(afc)
        finally:
            afc.close()
        lcapps.save(lc, apps)
        with self.lock:
            self.i["lc_apps"] = apps
            self.i["jit_txm"] = jit.has_txm(self.facts or {})
        log("livecontainer: %d app(s) in %s" % (len(apps), lc))
        return ""

    def enable_jit_lc(self, bundle_id, script=None):
        """JIT for an app inside LiveContainer, in one tap: LiveContainer
        started under the debugger with the app as its `selected` one, as its
        own JIT launch does (lcapps.py), served as StikDebug serves it.
        `script`: the user's choice (`sibootx openjit lc APP script`), else the
        one saved for the app (Tools › JIT: "lc:" and its identifier), else
        LiveContainer's (Universal: its apps ask through its process)."""
        s = self.jit_device()
        lc = self.lc_id(s)
        before = (lcapps.saved() or {"apps": []})["apps"]
        self.status("Reading LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            a = lcapps.find(afc, bundle_id, before)
            if a is not None:
                lcapps.give_container(afc, a["folder"], a["bundle_id"])
        finally:
            afc.close()
        if a is None:
            raise Failure("LiveContainer doesn't have %s, or hides or locks it." % bundle_id.strip())
        chosen = script or state.settings()["jit_scripts"].get(lcapps.PREFIX + a["bundle_id"]) or None
        script = jit.choose(a["name"], lc, [], self.facts, chosen)
        record = flow.load_record()
        return jit.enable(s, lambda: self._dial(record), lc, a["name"], self.status, script,
                          ["-selected", a["folder"]])

    def services_again(self, s):
        """The device's services once the disk image is on. In Mobile Data
        Mode RSD is asked through the tunnel open, since a new tunnel needs
        Airplane Mode again; otherwise, or when that doesn't list
        debugserver, a new session is opened (siboot 2.2.0)."""
        if self.mobile.on:
            try:
                s.discover()
                if jit.DEBUG_PROXY in s.services:
                    log("jit: RSD asked again through the open tunnel")
                    return s
                log("jit: RSD asked again lists no debugserver; opening a new tunnel")
            except session_mod.OpenError as e:
                log("jit: RSD asked again through the open tunnel: %s; opening a new tunnel" % e)
        self.drop_session()
        return self.device_for_tool()

    def refresh_catalog(self):
        with self.lock:
            if self.i["refreshing"]:
                return
            self.i["refreshing"] = True

        def fetch():
            try:
                listed, kept = sources.refresh()
            except Exception as e:
                log("sources: the refresh failed: %s" % e)
                listed, kept = self.i["catalog"], sources.sources()
            with self.lock:
                self.i["catalog"], self.i["sources"], self.i["refreshing"] = listed, kept, False

        threading.Thread(target=fetch, daemon=True, name="sources").start()

    def add_source(self, url):
        url = url.strip().rstrip("/")
        if not url.startswith(("https://", "http://")):
            raise Failure("Paste the source's full https:// link.")
        listed = sources.sources()
        have = sources.listed_as(listed, url)
        if have is not None:
            raise Failure("You have this source already: %s." % have["name"])
        listed.append({"url": url, "name": catalog.host_of(url), "error": "", "identifier": "", "also": []})
        sources.save_sources(listed)
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def remove_source(self, url):
        sources.save_sources([s for s in sources.sources() if s["url"] != url])
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def source_download(self, key, index):
        """Downloads a source's version, then sets it up as Custom for the
        Install tab, as iLoader X installs a source's app."""
        with self.lock:
            app = next((a for a in self.i["catalog"] if a["key"] == key), None)
            if app is None:
                raise Failure("That app is no longer listed.")
            if not 0 <= index < len(app["versions"]):
                raise Failure("That version is no longer listed.")
            v = dict(app["versions"][index])
        self._downloaded_custom(v["url"], v.get("sha256") or "")
        # Where it came from: its updates follow this source and track (My Apps › Updates).
        with self.lock:
            self.i["custom_source"] = {"key": key, "url": v["url"], "origin": v.get("source_url") or "",
                                       "channel": v.get("channel") or ""}
        return "%s %s is ready to install." % (app["name"], v["version"])

    # ------------------------------------------------------------ Settings

    def sign_out(self, email=""):
        """Signs `email` out (the one in use when it isn't said). Another one
        signed in here is in use then."""
        email = email.strip().lower() or accounts.in_use()
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            with self.apple_lock:
                if email == accounts.in_use():
                    self.apple_pair = self.typed = None
                accounts.forget(email)
            self._forget_account_view()
            self._show_account()
        finally:
            self.busy_lock.release()

    def _forget_account_view(self):
        with self.lock:
            self.i["account"] = {"email": "", "team": "", "team_name": "", "free": None}
            self.i["certs"] = self.i["app_ids"] = self.i["portal"] = None
            self.i["certs_xcode"] = 0

    # --- Settings: storage, reset (BariStore's Options) ---------------------------------------------

    def cache_sizes(self):
        """(cache, stored IPAs) in bytes: the IPAs installed apps are signed
        from are stored; every other download, the sources' copy and what a
        stopped task left are cache."""
        stored = stored_ipas()
        cache, ipas = 0, 0
        for p in ipa_files():
            try:
                size = os.path.getsize(p)
            except OSError:
                continue
            if os.path.abspath(p) in stored:
                ipas += size
            else:
                cache += size
        for name in ("catalog.json", "signed.ipa"):
            try:
                cache += os.path.getsize(state.path(name))
            except OSError:
                pass
        return cache, ipas

    def clear_cache(self):
        """Settings › Clear cache: the sources' copy and every download no
        installed app is signed from. The stored IPAs have a button of their
        own (BariStore's)."""
        stored = stored_ipas()
        freed = remove_ipas(lambda p: p not in stored, self.busy())
        for name in ("catalog.json",):
            try:
                freed += os.path.getsize(state.path(name))
                os.remove(state.path(name))
            except OSError:
                pass
        with self.lock:
            self.i["catalog"] = []
        log("cache: cleared %d MB" % (freed // 1000000))
        return "Freed %d MB." % ((freed + 500000) // 1000000)

    def clear_ipas(self):
        """Settings › Clear stored IPAs: the IPA each installed app was signed
        from. The apps stay; a refresh that has to sign one again downloads
        it again, and a custom IPA must be picked again."""
        stored = stored_ipas()
        freed = remove_ipas(lambda p: p in stored, self.busy())
        log("cache: stored IPAs cleared, %d MB" % (freed // 1000000))
        return "Freed %d MB." % ((freed + 500000) // 1000000)

    def reset(self):
        """Settings › Reset siboot X: forgets the Apple ID session, the
        pairing, sources, settings, downloads and its app list. Apps stay on
        the iPhone."""
        with self.lock:
            self.crash_logs, self.i["crashes"] = [], None
        self.location.shut()
        with self.apple_lock:
            self.apple_pair = self.typed = None
        self.drop_session()
        for name in ("account.plist", "team", "pairing.plist", "places.json", "installed.json", "catalog.json", "sources.json",
                     "settings.json", "signing-key.der", "signing-key.previous.der", "anisette-server",
                     "anisette-choice", "host-uuid", "device-port", "welcomed", "live.json", "task-running",
                     "signed.ipa", "host.plist", lcapps.SAVED) + storelogin.FILES:
            try:
                os.remove(state.path(name))
            except OSError:
                pass
        flow.forget()       # a file imported for it too, and Direct Connection's
        # Other iPhones too (Tools › Devices): their pairings, lists and the selection.
        for name in (devices.TARGET, devices.REGISTRY):
            try:
                os.remove(state.path(name))
            except OSError:
                pass
        state.remove_tree(state.path(devices.DIR))
        accounts.forget_all()
        state.remove_tree(catalog.downloads_dir())
        enterprise.forget()
        from . import icons
        for folder in (icons.custom_dir(), state.path("customize"), state.path("map")):
            state.remove_tree(folder)
        self.location = location.Location(self)
        try:
            for name in os.listdir(state.home()):
                if name.startswith("anisette-"):
                    os.remove(state.path(name))
        except OSError:
            pass
        with self.lock:
            self.i = self._fresh_inner()
        log("reset: siboot X forgot everything; apps stay on the iPhone")

    def switch_in(self, text, password, path=""):
        """Settings › Switching from another version? (BariStore's): the file
        another siboot X or BariStore made (switch.py), opened with its
        password and put in place of what siboot X keeps: no pairing, no
        sign-in. A file taken from a-Shell's folder is deleted once it
        worked."""
        try:
            if path:
                text = switch.read_found(path)
            payload, kind = switch.open_file(text, password)
            files = switch.checked(payload, kind)
        except switch.SwitchError as e:
            raise Failure(str(e))
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            with self.apple_lock:
                self.apple_pair = None
            self.drop_session()
            switch.forget_current()
            switch.put_in_place(files)
            with self.lock:
                self.i = self._fresh_inner()
        finally:
            self.busy_lock.release()
        origin, what, when = switch.summary(payload, kind, files)
        log("switch: took over %d files from %s %s%s: %s" % (len(files), origin, payload.get("version") or "",
                                                              when, what))
        deleted = False
        if path:
            try:
                os.remove(path)
                deleted = True
            except OSError:
                pass
        return {"origin": origin, "what": what, "deleted": deleted}

    def report(self, checks):
        """Settings › Log (BariStore's doctor): the recent log as one block of
        text to share, and with `checks` the network, tunnel and sign-in
        tried too."""
        from . import doctor
        return doctor.report(self, checks)

    # --- Settings › Anisette server (BariStore's Options › Anisette server) --------------------

    def set_anisette(self, url):
        """"" for Auto, else one of siboot X's servers or one the user added,
        which must answer as an anisette v3 server (asked first)."""
        url = url.strip().rstrip("/")
        if not url:
            self._choose_engine("")
            return "Auto: siboot X tries the servers in turn, the ones most likely to work first."
        if url not in anisette.NAMES and url not in anisette.added():
            raise Failure("Add the server first.")
        return self._choose_anisette(url)

    def anisette_on_device(self, on):
        """Settings and Tools › Developer portal › Make anisette on this
        iPhone; off, the server chosen before (or Auto) is again."""
        if on == anisette.on_device():
            return ""
        if on:
            state.save_settings({"anisette_before": anisette.chosen() or ""})
            self._choose_engine(anisette.ON_DEVICE)
            return "Anisette is made on this iPhone from the next sign-in."
        self._choose_engine(state.settings()["anisette_before"])
        return "Anisette comes from the servers again."

    # --- Developer portal › Anisette on this iPhone › Client configuration (SideStore's) ---------

    @staticmethod
    def anisette_client():
        """What the page shows: the values set, siboot X's own, and the configuration as JSON."""
        values = clientconfig.current()
        return {"values": values, "defaults": clientconfig.defaults(), "json": clientconfig.as_json(values),
                "keep": state.settings()["keep_anisette_client"]}

    def set_anisette_client(self, values):
        """`values` in place of the configuration. Which Mac this iPhone says it is belongs to its identity and its
        sign-in: with another, both are made again, and those of before wait for the values to come back."""
        try:
            values = clientconfig.clean(values)
        except ValueError as e:
            raise Failure(str(e))
        before = clientconfig.current()
        if values == before:
            return "Nothing changed."
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            with self.apple_lock:
                state.save_settings({"anisette_client": values})
                if anisette.on_device():
                    self.apple_pair = None      # opened again with the new values
        finally:
            self.busy_lock.release()
        log("anisette: client configuration: %s" % (", ".join(values) or "siboot X's own"))
        if not anisette.on_device():
            return "Saved. Used when this iPhone makes the anisette."
        if clientconfig.identity(values) != clientconfig.identity(before):
            return "Saved. Apple sees another Mac now: the next sign-in on this iPhone’s anisette may ask for the password " \
                   "and a verification code."
        return "Saved. Used from the next request on."

    def set_anisette_client_json(self, text, add=False):
        """A configuration as JSON: typed, a file's, or with `add` a server's answer put over the values set."""
        try:
            values = clientconfig.parse(text)
        except ValueError as e:
            raise Failure(str(e))
        if add:
            kept = {k: v for k, v in clientconfig.current().items() if k not in clientconfig.named(text)}
            values = dict(kept, **values)
        return self.set_anisette_client(values)

    @staticmethod
    def fetch_anisette_client():
        """What the user's anisette server says it is (/v3/client_info), or the first of Auto's that answers."""
        own = anisette.chosen() if not anisette.on_device() else state.settings()["anisette_before"]
        servers = [own] if own else anisette.SERVERS[:4]
        try:
            server, text = clientconfig.fetch(gsa.http_client(), servers)
        except RuntimeError as e:
            raise Failure(str(e))
        return {"server": anisette.NAMES.get(server) or server.split("://", 1)[-1], "json": text}

    @staticmethod
    def export_anisette_client():
        return {"name": "anisette-config.json", "type": "application/json",
                "data": base64.b64encode(clientconfig.as_json(clientconfig.current()).encode()).decode()}

    def reset_anisette_identity(self, keep):
        """SideStore's Reset adi.pb, for the engine in use: its identities go, and the sign-in made with one. The
        signing certificate and the other engine's stay. Without `keep` the client configuration goes too."""
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            with self.apple_lock:
                here, email = anisette.on_device(), accounts.in_use()
                self.apple_pair = self.typed = None
                for name in accounts.SIGN_IN + (() if here else storelogin.FILES):      # those are the servers' too
                    try:
                        os.remove(state.path(name))
                    except OSError:
                        pass
                try:
                    anisette.forget_identities(here)
                except OSError as e:
                    raise Failure("The identity couldn't be deleted: %s" % e)
                accounts.park(email)        # the copy in its folder had both too
                state.save_settings(dict({"keep_anisette_client": keep}, **({} if keep else {"anisette_client": {}})))
            self._forget_account_view()
            self._show_account()
        finally:
            self.busy_lock.release()
        log("anisette: %s adi.pb was reset%s" % ("this iPhone's" if here else "the servers'",
                                                 "" if keep else ", and the client configuration"))
        return "Cleared adi.pb! Signed out of your Apple ID: the next sign-in starts fresh%s." \
               % ("" if keep else ", and the client configuration is back to its defaults")

    def add_anisette(self, url):
        """A server of the user's own (http:// too, after the page's warning):
        checked, kept in the list and chosen."""
        url = url.strip().rstrip("/")
        host = url[len("https://"):] if url.startswith("https://") else \
            url[len("http://"):] if url.startswith("http://") else ""
        if not host or any(c.isspace() for c in host):
            raise Failure("Enter the server's address, starting with https://")
        message = self._choose_anisette(url)
        # The saved list, not added(): that one counts the chosen server already (BariStore 1.3.2 kept only
        # the choice then, and the server was gone once Auto was picked).
        listed = [u for u in state.settings()["anisette_servers"] if isinstance(u, str)]
        if url not in anisette.NAMES and url not in listed:
            state.save_settings({"anisette_servers": listed + [url]})
        return message

    def remove_anisette(self, url):
        state.save_settings({"anisette_servers": [s for s in anisette.added() if s != url]})
        if anisette.chosen() == url:
            anisette.choose("")

    def _choose_engine(self, url):
        """Saves the choice. A sign-in belongs to the identity it was made
        with, so the one made with the servers waits aside while this iPhone
        makes the anisette, and the other way round."""
        if (url == anisette.ON_DEVICE) == anisette.on_device():
            anisette.choose(url)
            return
        if not self.busy_lock.acquire(blocking=False):
            raise Failure(BUSY)
        try:
            with self.apple_lock:
                self.apple_pair = None
                accounts.swap_engine()
                anisette.choose(url)
            self._forget_account_view()
            self._show_account()
        finally:
            self.busy_lock.release()
        log("anisette: made %s from now on" % ("on this iPhone" if url == anisette.ON_DEVICE else "by a server"))

    def _choose_anisette(self, url):
        try:
            info = anisette.advertised(gsa.http_client(), url)
        except RuntimeError as e:
            raise Failure(str(e))
        self._choose_engine(url)
        log("anisette: chosen %s (%s)" % (url, info["client_info"]))
        shown = info["client_info"].split(">")[0].lstrip("<")
        return "Saved. %s answers as %s." % (anisette.NAMES.get(url) or url.split("://", 1)[-1], shown)

    def forget_team(self):
        try:
            os.remove(state.path("team"))
        except OSError:
            pass
        self._show_account()

    def forget_direct(self):
        """Tools › Pairing › Remove Lockdown file: Direct Connection has no
        file until another one is imported. The pairing in use stays, unless
        that file is all there is of it."""
        main = flow.load_record("")
        if main is not None and main.host is None:
            if session_mod.remote() is None:
                self.forget_pairing()
            else:
                flow.forget()
            return
        direct.clear()
        if main is not None and main.lockdown is not None:
            direct.refuse(main)         # the imported file holds one too
        with self.session_lock:
            if self.session is not None and self.session.direct:
                self.session.close()
                self.session = None
        self.note_direct(None)
        log("direct: its Lockdown file is removed")

    def forget_pairing(self):
        self.drop_session()
        udid = devices.current()
        if udid:
            # Another iPhone: it leaves the list with its files; this iPhone is selected again.
            devices.forget(udid)
            self._device_changed()
            return
        # This iPhone: its own pairing and a file imported for it.
        flow.forget()
        try:
            os.remove(devices.path(lcapps.SAVED))
        except OSError:
            pass
        with self.lock:
            self.i["device"] = unpaired_device()
            self.i["targets"] = self.i["apps"] = self.i["profiles"] = self.i["jit_apps"] = self.i["lc_apps"] = None

    def developer_mode(self, turn_on):
        s = self.device_for_tool()
        if services.developer_mode(s) is True:
            return "Developer Mode is already on."
        try:
            services.developer_mode_request(s, services.TURN_ON_DEVELOPER_MODE if turn_on
                                            else services.SHOW_DEVELOPER_MODE)
        except services.ServiceError as e:
            if turn_on:
                raise Failure("iOS only allows this without a passcode (%s). Show it in Settings instead." % e)
            raise
        if turn_on:
            return "The iPhone is restarting. Unlock it and tap Turn On."
        return "Developer Mode is now in Settings › Privacy & Security."

    def check_self_update(self):
        """Whether the branch siboot X is published on holds a newer build
        (My Apps › Updates lists siboot X then, BariStore's)."""
        from . import update
        newer = update.newer_available()
        with self.lock:
            self.i["self_update"] = newer
        return newer

    def check_updates(self):
        """My Apps › Updates › Check for updates: every source again, and
        whether a newer siboot X is published."""
        self.status("Reading your sources")
        try:
            listed, kept = sources.refresh()
        except Exception as e:
            raise Failure("The sources couldn't be read (%s)." % words(e))
        with self.lock:
            self.i["catalog"], self.i["sources"] = listed, kept
        self.status("Checking for a newer siboot X")
        newer = self.check_self_update()
        n = len(sources_updates(listed, install.installed(), self.ios())) + (1 if newer else 0)
        return "%d update%s." % (n, "" if n == 1 else "s") if n else "Everything is up to date."

    def update_siboot(self):
        """About › Check for updates: the published build in place of this
        one, then siboot X starts again into it at the same address (the page
        reloads by itself)."""
        from . import update
        version = update.run(self.status)
        if version is None:
            return "siboot X %s is the newest." % VERSION

        def restart():
            time.sleep(1.5)     # time for the page to see the task's end
            log("update: %s is in place; starting it" % version)
            if self.on_updated:
                self.on_updated()

        threading.Thread(target=restart, daemon=True).start()
        return "Updated to %s. siboot X starts again; this page reloads by itself." % version

    def find_crashes(self):
        """Settings › Crash logs: the newest ones of the apps siboot X
        installs, and of the app it runs in."""
        s = self.device_for_tool()
        self.status("Looking for crash logs")
        installed = [e.name for e in install.installed()]
        found = [crashes.kept(path, data, installed) for path, data in
                 services.crash_reports(s, lambda paths: crashes.pick(paths, installed), crashes.MOST)]
        log("crashes: %d on this iPhone from the last %d days" % (len(found), crashes.DAYS))
        with self.lock:
            self.crash_logs = found
            self.i["crashes"] = [{k: c[k] for k in ("name", "app", "date", "why")} for c in found]
        return "" if found else "No crash logs from the last %d days." % crashes.DAYS

    def crash_log(self, name):
        """One of those found, to read and to save."""
        c = next((c for c in self.crash_logs if c["name"] == name), None)
        if c is None:
            raise Failure("That crash log isn't here any more. Look again.")
        return {"brief": c["brief"], "file": {"name": c["name"] + ".txt", "type": "text/plain",
                                                "data": base64.b64encode(c["text"].encode()).decode()}}

    def report_issue(self, kind, title, text, logs, with_crashes=False):
        """Settings › Help › Report a problem or Request or suggestion: a new
        GitHub issue with it, opened in the browser (`doctor.issue`). The
        whole report is copied when the address holds less, or when the
        browser didn't open. {opened, url, whole, cut, message}"""
        from . import doctor
        if not (title.strip() or text.strip()):
            raise Failure("Write what happened first." if kind == "bug" else "Write your request first.")
        url, whole, cut = doctor.issue(self, kind, title, text, logs, self.crash_logs if with_crashes else ())
        opened = self.open_app(url)
        copied = bool((cut or not opened) and ashell.copy(whole))
        if not opened:
            message = "GitHub didn't open. " + ("The report is copied: paste it in a new issue at "
                                               "github.com/iamgasgass/sibootX/issues." if copied else
                                               "Open it with the link below.")
        else:
            message = "GitHub shows your report: check it and submit it there." + (
                " It was too long for GitHub's link: it's copied, paste it there." if copied else "")
        return {"opened": opened, "url": url, "whole": whole, "cut": cut, "copied": copied, "message": message}

    def open_app(self, url):
        """Hands an app's URL to iOS (a-Shell's `openurl`): whether it opened."""
        opened = ashell.open_url(url, lambda: self.hidden_at)
        log("open: %s %s" % (url.split("?")[0], "opened" if opened else "not opened"))
        return opened


def certificate_only(team, cert):
    """The certificate alone, as a sign-in to hand over: what iLoader X reads."""
    try:
        data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot X")
    except Exception as e:
        log("handoff: no .p12 for iLoader X: %s" % e)
        return None
    return handoff.SignIn("", "", team, "", 0, data, cert.machine_id, bytes(16), b"", [])


def jit_requests_of(bundle_id):
    """The kinds of JIT request found in the code of an app siboot X signed
    (codesign.jit_requests), else none known."""
    e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
    return e.jit_requests if e is not None else []


PROFILE_REMOVABLE = ("expired", "unused", "replaced")


def profile_rows(plists, apps, now):
    """The iPhone's provisioning profiles as Tools lists them: `plists` are
    the profiles' plists, `apps` the apps on the iPhone ({bundle_id, name,
    app_id}). A profile covers an app when its application-identifier is the
    app's or one of its extensions' (an extension's identifier starts with
    its app's), names the app or one of its extensions, or is a wildcard the
    app's bundle identifier starts with. Its state:
      expired  — it has ended: it lets nothing open;
      unused   — no app on the iPhone uses it (the app was deleted);
      replaced — another profile for the same identifier ends later and lists
                 every certificate this one lists, so the app opens without it;
      wildcard — a wildcard profile still valid: kept, it may cover apps later;
      in use   — an app opens with it.
    The first three can go (`removable`). Removable ones come first, then by
    the day they end."""
    rows = []
    for p in plists:
        if not isinstance(p, dict):
            continue
        uuid = _text(p, "UUID")
        if not uuid:
            continue
        ents = p.get("Entitlements") if isinstance(p.get("Entitlements"), dict) else {}
        full = _text(ents, "application-identifier")
        teams = p.get("TeamIdentifier") if isinstance(p.get("TeamIdentifier"), list) else []
        team = teams[0] if teams and isinstance(teams[0], str) else ""
        if team and full.startswith(team + "."):
            ident = full[len(team) + 1:]
        else:
            ident = full.split(".", 1)[1] if "." in full else full
        certs = p.get("DeveloperCertificates") if isinstance(p.get("DeveloperCertificates"), list) else []
        rows.append({"uuid": uuid, "name": _text(p, "Name"), "app_id": ident, "full": full, "team": team,
                     "expires": install._unix(p.get("ExpirationDate")),
                     "created": install._unix(p.get("CreationDate")),
                     "certs": set(bytes(c) for c in certs if isinstance(c, (bytes, bytearray)))})

    def covers(r, a):
        bid, aid = a["bundle_id"], a["app_id"]
        if not r["full"]:
            return False
        if aid and (r["full"] == aid or r["full"].startswith(aid + ".")):
            return True
        if not bid:
            return False
        if r["app_id"].endswith("*"):
            return bid.startswith(r["app_id"][:-1])
        return r["app_id"] == bid or r["app_id"].startswith(bid + ".")

    def newer(q, r):
        return (q["expires"], q["created"], q["uuid"]) > (r["expires"], r["created"], r["uuid"])

    out = []
    for r in rows:
        users = [a for a in apps if covers(r, a)]
        if r["expires"] <= now:
            st = "expired"
        elif r["app_id"].endswith("*"):
            st = "wildcard"
        elif not users:
            st = "unused"
        elif any(q is not r and q["full"] == r["full"] and q["expires"] > now and r["certs"] <= q["certs"] and
                 newer(q, r) for q in rows):
            st = "replaced"
        else:
            st = "in use"
        names = []
        for a in users:
            if a["name"] not in names:
                names.append(a["name"])
        out.append({"uuid": r["uuid"], "name": r["name"], "app_id": r["app_id"], "team": r["team"],
                    "expires": r["expires"], "created": r["created"], "apps": names, "state": st,
                    "removable": st in PROFILE_REMOVABLE})
    out.sort(key=lambda x: (not x["removable"], x["expires"], x["name"], x["uuid"]))
    return out


def sync_expiry(kept, listed):
    """What siboot X noted of each app's profile, made what the iPhone has
    now (load_apps): an app refreshed elsewhere (by iLoader X, SideStore or
    another siboot X), or whose profile siboot X noted before a later one,
    lasts as its newest profile says. Tools › Devices (its days left), the
    refresh and its reminders go by it, as My apps does. True when it
    changed anything."""
    by_id = {a["bundle_id"]: a["expires"] for a in listed if a.get("expires")}
    changed = False
    for e in kept:
        now_until = by_id.get(e.bundle_id)
        if now_until and now_until != e.expires:
            log("apps: %s's profile lasts until %s (noted %s)" % (e.bundle_id, install.date(now_until),
                                                                  install.date(e.expires) if e.expires else "none"))
            e.expires = now_until
            changed = True
    if changed:
        install.save(kept)
    return changed


def forget_missing(entries, on_device):
    """Apps deleted on the Home Screen are forgotten when the iPhone's list
    is read (BariStore's, as AltStore does): no refresh installs them again.
    An empty list is no answer (the iPhone always lists some apps)."""
    if not on_device:
        return entries
    kept = [e for e in entries if e.bundle_id in on_device]
    if len(kept) != len(entries):
        for e in entries:
            if e.bundle_id not in on_device:
                log("apps: %s (%s) is no longer on the iPhone; siboot X forgets it" % (e.name, e.bundle_id))
                customize.of_installed(e.bundle_id).forget()
        install.save(kept)
    return kept


# What installd says when it refuses an app for its signature, entitlements, identifiers, profile or extensions
# (ApplicationVerificationFailed, MismatchedApplicationIdentifierEntitlement, …), in lower case (BariStore 1.3.4).
SIGNING_WORDS = ("verif", "entitlement", "identifier", "profile", "signature", "plugin", "extension", "appex")


def other_team(entry, team):
    """Whether another team signed `entry` (a certificate's, or an Apple ID's):
    iOS won't have it replaced by `team`'s, which is installed beside it."""
    return bool(entry.team) and entry.team != team


def resigned(entry, prepared, team):
    """Keeps what signing `entry` again gave: its certificate, its end, and
    (with an enterprise certificate, whose profile can give it another) its
    identifier and team, in place of the record it had."""
    old = entry.bundle_id
    entry.cert_serial, entry.expires = prepared.cert_serial, prepared.expires
    entry.bundle_id, entry.team = prepared.bundle_id, team
    entry.jit_requests, entry.jit_read = prepared.requests, True
    entry.ext_ids = list(getattr(prepared, "ext_ids", []))
    entry.path, entry.shown_version = "", prepared.shown_version
    if entry.bundle_id != old:
        customize.of_installed(old).copy_to(customize.of_installed(entry.bundle_id))
    install.save([e for e in install.installed() if e.bundle_id not in (old, entry.bundle_id)] + [entry])


def mark_task(title, tool, build=""):
    """The running install or task, kept in a file while it runs (BariStore's
    mark_task): one that stops during it (iOS ended a-Shell, its window was
    closed) leaves the file, and the next start says so."""
    path = state.path("task-running")
    try:
        if title is None:
            os.remove(path)
        else:
            state.write_private(path, json.dumps({"title": title, "tool": tool, "build": build}))
    except OSError:
        pass


def stopped_task():
    """What the last run stopped during, as a failed task (its card says why),
    or None."""
    path = state.path("task-running")
    try:
        with open(path, "rb") as f:
            saved = json.load(f)
        os.remove(path)
    except (OSError, ValueError):
        return None
    if not isinstance(saved, dict) or not isinstance(saved.get("title"), str):
        return None
    log("task: %s did not finish: siboot X stopped during it" % saved["title"])
    return {"title": saved["title"], "tool": saved.get("tool") if isinstance(saved.get("tool"), str) else "",
            "build": saved.get("build") if isinstance(saved.get("build"), str) else "",
            "error": "siboot X stopped before this was done. %s" % held.WHY}


def ipa_files():
    """Every IPA siboot X keeps (downloads/)."""
    d = catalog.downloads_dir()
    try:
        return [os.path.join(d, n) for n in os.listdir(d) if n.endswith(".ipa")]
    except OSError:
        return []


def stored_ipas():
    """The IPAs installed apps are signed from."""
    return {os.path.abspath(e.ipa) for e in install.installed() if e.ipa}


def remove_ipas(which, busy):
    """Deletes the kept IPAs `which` picks (with what's kept beside each);
    while a task runs, those of the last hour stay (it may be using one). The
    bytes freed."""
    hour_ago = time.time() - 3600
    freed = 0
    for p in ipa_files():
        try:
            st = os.stat(p)
            if not which(os.path.abspath(p)) or (busy and st.st_mtime > hour_ago):
                continue
            os.remove(p)
            freed += st.st_size
        except OSError:
            continue
        try:
            os.remove(p[:-len(".ipa")] + ".json")
        except OSError:
            pass
    return freed


def jit_target(name):
    """`sibootx openjit APP`: the app named by its bundle id as installed (with
    the team) or as published, in any case, among the apps siboot X
    installed; else the id as typed (an app another tool installed).
    (bundle id, name to show)."""
    entries = install.installed()
    want = name.strip().lower()
    e = next((x for x in entries if x.bundle_id.lower() == want), None) or next(
        (x for x in entries if x.original_id.lower() == want), None)
    return (e.bundle_id, e.name) if e else (name.strip(), name.strip())


def label_app_ids(ids, apps, entries):
    """What My Apps › App IDs says about each App ID (BariStore's): an app
    installed under the App ID of another (a reused one) is named as the App
    ID, "used by" the app; its extensions' App IDs, made under that App ID,
    are named as the app, "created under" the App ID. A free App ID under
    another says which. `apps`: (bundle id, name) of the apps on the iPhone."""
    def holder(i):
        matches = [(b, n) for b, n in apps if i == b or i.startswith(b + ".")]
        return max(matches, key=lambda m: len(m[0])) if matches else None

    def app_id_name(i):
        return next((a.name for a in ids if a.identifier == i), None)

    def reused(b, app_name):
        e = next((x for x in entries if x.bundle_id == b), None)
        if e is not None:
            return bool(e.original_id) and not b.startswith(e.original_id)
        n = app_id_name(b)
        return n is not None and n.lower() != portal_mod.clean_name(app_name).lower()

    out = []
    for a in ids:
        h = holder(a.identifier)
        if h and h[0] == a.identifier:
            title, note, app = (a.name, "used by %s" % h[1], h[1]) if reused(*h) else (h[1], "", h[1])
        elif h:
            parent = app_id_name(h[0]) if reused(*h) else None
            title, note, app = h[1], "created under the %s App ID" % parent if parent else "extension", h[1]
        else:
            parents = [p for p in ids if a.identifier.startswith(p.identifier + ".")]
            parent = max(parents, key=lambda p: len(p.identifier)) if parents else None
            title, note, app = a.name, "under %s" % parent.name if parent else "", ""
        out.append({"identifier": a.identifier, "name": a.name, "expires": a.expires, "app": app, "title": title,
                    "note": note})
    return out
