"""Anisette v3: device-identity headers minted by a remote server that runs
Apple's ADI. The server never sees the Apple ID or password: it gets a
random keychain identifier and relays Apple's provisioning blobs.

What Apple accepts changed in October/November 2026 (iLoader X's
`client_info_to_use`, siboot X 0.20): servers on Apple's Android ADI library
lead to -80046 at the token request, so only macOS- and Windows-library
servers are used; the Mac older than 10.13 the macOS-library servers name
is answered with -23782/-22406 for some accounts and refused the text
message for others, so sign-in reports a current Mac first. An identity is
provisioned under the client info it signs in with, so each (server,
client info) pair keeps its own identity."""

import base64
import hashlib
import json
import os
import plistlib
import threading
import time
import uuid

from . import clientconfig
from .. import http, macadi, state
from ..macadi.source import SOURCES
from ..log import line as log

# The servers Settings › Anisette server lists: iLoader X's own list
# (AnisetteServers.swift, `bundledDefaults` + `extras`), names and order as it
# has them: SideStore's community list as iLoader X bundles it, then the
# macOS-library servers that aren't on it, iLoader's first and lillq's pool last.
LIST = [
    ("SideStore", "https://ani.sidestore.io"),
    ("SideStore (.app)", "https://ani.sidestore.app"),
    ("SideStore (.zip)", "https://ani.sidestore.zip"),
    ("SideStore (.xyz)", "https://ani.846969.xyz"),
    ("SideStore (New)", "https://new.ani.sidestore.io"),
    ("SideStore (Windows ADI)", "https://win.ani.sidestore.io"),
    ("jkcoxson", "https://mac-ani.jkcoxson.com"),
    ("jkcoxson (Mac ADI)", "https://ani.jkcoxson.com"),
    ("nythepegasus", "https://ani.npeg.us"),
    ("Macley", "http://5.249.163.88:6969"),
    ("WE. Studio", "https://anisette.wedotstud.io"),
    ("SteX", "https://ani.xu30.top"),
    ("owoellen", "https://ani.owoellen.rocks"),
    ("iDH Server", "https://ani.idevicehacked.com"),
    ("neoarz", "https://ani.neoarz.com"),
    ("pythonplayer123", "https://ani3server.fly.dev"),
    ("Jayden's Server", "https://ani.jaydenha.uk"),
    ("crystall1nedev's server", "https://anisette.crystall1ne.dev"),
    ("ethxn's omnisette server :3", "https://omni.ethxn.xyz"),
    ("iLoader (Mac ADI)", "https://ani.iloader.app"),
    ("iLoader 2 (Mac ADI)", "https://ani2.iloader.app"),
    ("StikStore (Mac ADI)", "https://ani3.stikstore.app"),
    ("StikStore 2 (Mac ADI)", "https://ani2.stikstore.app"),
    ("lillq", "https://anisette.lillq.me"),
]
NAMES = dict((url, name) for name, url in LIST)

# Apple's ADI library each server makes its anisette with, as iLoader X tells
# them (`ADILibrary`): an identity works on every server of its library and
# nowhere else. lillq's pool has identities of its own. The macOS-library
# hosts are in the order Auto tries them (iLoader X's `macADIOrder`); jkcoxson's
# run a newer one since December 2026, whose identities the others don't take.
POOL, MAC, NEWER_MAC, WINDOWS, ANDROID = "pool", "mac", "newermac", "windows", "android"
# What stands for the engine on this iPhone (OnDevice, below) where a server's
# address goes: an identity of its own, used only when chosen, never by Auto.
ON_DEVICE, DEVICE = "adi://macos", "device"
SHARED = (MAC, NEWER_MAC, WINDOWS)      # libraries several servers run with one identity
POOL_HOSTS = ("anisette.lillq.me",)
MAC_ORDER = ("ani.iloader.app", "new.ani.sidestore.io", "ani3.stikstore.app", "ani2.stikstore.app",
             "ani2.iloader.app")
NEWER_MAC_ORDER = ("mac-ani.jkcoxson.com", "ani.jkcoxson.com")
WINDOWS_HOSTS = ("win.ani.sidestore.io",)


def host_of(url):
    return url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()


def library(url):
    """The library `url` runs: a known host's, else what iLoader X's list calls
    it ("… (Mac ADI)", "… (Windows ADI)"), else Android's."""
    if url == ON_DEVICE:
        return DEVICE
    h = host_of(url)
    if h in POOL_HOSTS:
        return POOL
    if h in MAC_ORDER:
        return MAC
    if h in NEWER_MAC_ORDER:
        return NEWER_MAC
    if h in WINDOWS_HOSTS:
        return WINDOWS
    name = NAMES.get(url.rstrip("/"), "").lower()
    return MAC if "mac adi" in name else WINDOWS if "windows" in name else ANDROID


def _by_library(kind):
    found = [u for _, u in LIST if library(u) == kind]
    order = {MAC: MAC_ORDER, NEWER_MAC: NEWER_MAC_ORDER}.get(kind)
    if order:
        found.sort(key=lambda u: order.index(host_of(u)) if host_of(u) in order else len(order))
    return found


# The servers Auto tries, in iLoader X Auto's order (`candidates`): the
# macOS-library servers, iLoader's first, then jkcoxson's, lillq's pool
# (offline since December 2026), and the Windows-library one. The
# Android-library servers are listed but never tried: since 2026-10-21 Apple
# refuses the sign-in token made through them (-80046).
SERVERS = _by_library(MAC) + _by_library(NEWER_MAC) + _by_library(POOL) + _by_library(WINDOWS)


# A server that failed by itself is tried after the others of its library for
# this long (iLoader X's `RecentFailures`).
FAILED_FOR = 12 * 60 * 60


def failing(now=None):
    """The servers that failed by themselves lately."""
    now = time.time() if now is None else now
    try:
        kept = json.loads(state.read_text("anisette-failing") or "{}")
        return {u for u, t in kept.items() if isinstance(t, (int, float)) and 0 <= now - t < FAILED_FOR}
    except (ValueError, AttributeError):
        return set()


def note_answer(server, answered):
    """Remembers that `server` failed by itself, or forgets it once it signed in."""
    there = failing()
    if answered == (server not in there):
        return
    now = int(time.time())
    try:
        kept = json.loads(state.read_text("anisette-failing") or "{}")
        kept = {u: kept[u] for u in there if u != server}
    except (ValueError, AttributeError, KeyError):
        kept = {}
    if not answered:
        kept[server] = now
    try:
        state.write_private(state.path("anisette-failing"), json.dumps(kept))
    except OSError:
        pass


def candidates(first=None, down=()):
    """Auto's order, as iLoader X's: `first` (the server that signed in last)
    with the rest of its library, then the macOS-library servers, jkcoxson's,
    lillq's pool and the Windows-library ones; in each library the servers in
    `down` (`failing`) go last. Staying on the library keeps the anisette
    identity, and with it Apple's trust and the saved token: moving costs a
    new second factor. lillq's identities work nowhere else, so once its pool
    has failed it waits for its own place."""
    out = []

    def add(group):
        group = [u for u in group if u not in out]
        for u in [u for u in group if u not in down] + [u for u in group if u in down]:
            if u not in out:
                out.append(u)
    if first and first != ON_DEVICE:
        kind = library(first)
        if kind in SHARED:
            add([first] + _by_library(kind))
        elif kind != POOL or first not in down:
            add([first])
    for kind in (MAC, NEWER_MAC, POOL, WINDOWS):
        add(_by_library(kind))
    return out


def same_library(server):
    """`server` and the servers of Auto's order that share its identity (iLoader
    X's `sameLibrary`): what Madeira is handed, so a server it moves on to
    takes the identity it's handed."""
    kind = library(server)
    return [server] + ([u for u in SERVERS if u != server and library(u) == kind] if kind in SHARED else [])


def siblings(server):
    """The other servers asked for `server`'s identity when it doesn't answer: those of its library, none when the
    user chose one server."""
    return [] if chosen() else same_library(server)[1:]


AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info with
# `<macOS;` with HTTP 503 (iloader #1203/#1205), the same Mac as
# `<Mac OS X;26.6;25F84>` is taken.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


def _migrate():
    """A choice siboot X 2.0.1 and earlier kept in anisette-choice moves into
    the settings (BariStore keeps it there), added to the user's servers when
    it's none of siboot X's."""
    old = state.read_text("anisette-choice").strip().rstrip("/")
    if not old:
        return
    try:
        os.remove(state.path("anisette-choice"))
    except OSError:
        pass
    if old.startswith(("https://", "http://")):
        listed = [u for u in state.settings().get("anisette_servers") or [] if isinstance(u, str)]
        if old not in NAMES and old not in listed:
            listed.append(old)
        state.save_settings({"anisette": old, "anisette_servers": listed})


def chosen():
    """The server chosen under Settings › Anisette server, or the engine on
    this iPhone, if any: sign-in then uses only it ("Auto" tries them all)."""
    _migrate()
    url = str(state.settings().get("anisette") or "").strip().rstrip("/")
    return url if url.startswith(("https://", "http://")) or url == ON_DEVICE else None


def on_device():
    """Whether anisette is made on this iPhone rather than by a server."""
    return chosen() == ON_DEVICE


def added():
    """The servers the user added (with one chosen before that list existed)."""
    _migrate()
    out = [u for u in state.settings().get("anisette_servers") or [] if isinstance(u, str)]
    c = chosen()
    if c and c != ON_DEVICE and c not in NAMES and c not in out:
        out.append(c)
    return out


def choose(url):
    """Picks `url` (one of siboot X's servers or the user's, or ON_DEVICE), or Auto for ""."""
    url = url.strip().rstrip("/")
    if url and url != ON_DEVICE and not url.startswith(("https://", "http://")):
        raise ValueError("An anisette server's address starts with https://")
    state.save_settings({"anisette": url})


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def mac_version(client):
    """The macOS version a client info names, as (major, minor), or None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1]
            text = rest.replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


# Which client GrandSlam is told it is talking to: a current Mac (as
# SideStore and iLoader X report), or exactly what the server
# advertises. Apple's front end has answered one or another with HTTP 503 at
# different times, so sign-in rotates through them (gsa.login).
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def claim_info(claim, advertised):
    if claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        # jkcoxson's servers name a Mac in the spelling Apple answers with HTTP 503 (above).
        info = advertised["client_info"].strip().replace("<macOS;", "<Mac OS X;")
        return {"client_info": info, "user_agent": ua or AKD_USER_AGENT}
    return {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    if server == ON_DEVICE:
        return on_device_info(clientconfig.current())
    try:
        r = client.get(server + "/v3/client_info", timeout=30)
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise RuntimeError("%s: %s" % (server, e)) from e
    if not isinstance(info, dict) or not isinstance(info.get("client_info"), str):
        raise RuntimeError("%s: bad client_info" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise RuntimeError("%s runs Apple's Android ADI library, which Apple refuses (-80046)" % server)
    return info


def advertised_for(client, server, claim):
    """What `server` advertises, for a sign-in saved before its route kept it; when it doesn't answer, what another
    server of its library does, if `claim` with it gives the identity `server` made here."""
    first = None
    for other in [server] + siblings(server):
        try:
            adv = advertised(client, other)
        except RuntimeError as e:
            log("anisette: %s" % e)
            first = first or e
            continue
        if other == server:
            return adv
        a = Anisette.for_claim(server, adv, claim)
        if a is not None and a.adi_pb is not None:
            return adv
    raise first


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id, extra=(), locale=clientconfig.LOCALE):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id
        self.extra, self.locale = list(extra), locale       # the client configuration's (clientconfig.py)

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp),
                ("X-Apple-I-MD-M", self.machine_id)] + self.extra

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": self.locale, "pbe": "false", "prkgen": "true",
             "svct": "iCloud"}
        d.update(dict(self.pairs()))
        return d


class Anisette:
    def __init__(self, server, info):
        self.server = server      # made the identity, names its file, provisions
        self.via = server         # the server that answered last, kept with the identity
        self.info = info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16 and d["adi_pb"]:
                self.keychain_id, self.adi_pb = bytes(d["keychain_identifier"]), bytes(d["adi_pb"])
            if d.get("via") in siblings(server):
                self.via = d["via"]
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit: only a server naming a Mac can
        claim another."""
        if server == ON_DEVICE:
            return OnDevice() if claim == CURRENT_MAC else None
        if claim == CURRENT_MAC and mac_version(adv["client_info"]) is None:
            return None
        return cls(server, claim_info(claim, adv))

    def state_path(self):
        host = self.server.removeprefix("https://").replace("/", "_").replace(":", "_")
        kind = hashlib.sha256(self.info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s-%s.plist" % (host, kind))

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return hashlib.sha256(self.keychain_id).hexdigest()

    def forget(self):
        self.keychain_id, self.adi_pb = os.urandom(16), None
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def _save(self):
        d = {"keychain_identifier": self.keychain_id}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        if self.via != self.server:
            d["via"] = self.via
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._ask(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id())
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                continue
            raise RuntimeError("anisette server refused: %s" % message)
        raise RuntimeError("anisette provisioning kept failing")

    def _ask(self, client, body):
        """The reply of the server that answered last, else of the identity's
        own, else of another of its library, which stays the one asked (kept
        with the identity; BariStore 1.6.2). Only the identity's own server
        can say it's lost (-45061): another that refuses it is passed over."""
        servers = [self.via]
        for s in [self.server] + siblings(self.server):
            if s not in servers:
                servers.append(s)
        first, refused = None, None
        for server in servers:
            try:
                reply = self._get_headers(client, server, body, 3 if len(servers) == 1 else 2)
            except RuntimeError as e:
                log("anisette: %s" % e)
                first = first or e
                continue
            if reply.get("result") != "Headers":
                if server == self.server:
                    if "-45061" in str(reply.get("message") or ""):
                        return reply
                    refused = reply
                log("anisette: %s refuses %s's identity: %s" % (server, self.server, reply.get("message")))
                first = first or RuntimeError("%s refused the identity" % server)
                continue
            if server != self.via:
                log("anisette: %s answers for %s's identity" % (server, self.server))
                self.via = server
                self._save()
            return reply
        if refused is not None:
            return refused
        raise first

    @staticmethod
    def _get_headers(client, server, body, tries):
        """POST /v3/get_headers; a 5xx is asked again (servers have answered
        one request in three with 502 at times), `tries` times in all."""
        for asked in range(1, tries + 1):
            try:
                r = client.post(server + "/v3/get_headers", json=body, timeout=20)
                if r.status >= 500 and asked < tries:
                    r.read()
                    log("anisette: %s answered %d; asking again" % (server, r.status))
                    time.sleep(1)
                    continue
                if not r.ok:
                    raise http.HttpError("HTTP %d" % r.status)
                reply = r.json()
                return reply if isinstance(reply, dict) else {}
            except http.HttpError as e:
                raise RuntimeError("%s: %s" % (server, e)) from e
        raise RuntimeError("%s: no answer" % server)

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        # https -> wss; a custom server on the local network may be http -> ws.
        ws_url = "ws" + self.server[len("http"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise RuntimeError("anisette provisioning socket: %s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise RuntimeError("anisette provisioning: %s" % e) from e
                if text is None:
                    raise RuntimeError("anisette provisioning socket closed")
                m = json.loads(text)
                result = m.get("result")
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = gs.plist_post(start, {"Header": {}, "Request": {}}, extra)
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": str(m.get("cpim") or "")}}, extra)
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned with %s" % self.server)
                    return
                else:
                    raise RuntimeError("anisette provisioning failed: %s %s" % (result, m.get("message") or ""))
                ws.send_text(json.dumps(reply))
        finally:
            ws.close()


def on_device_info(config):
    """What this iPhone's own engine signs in as: siboot X's Mac, or the client configuration's."""
    info = claim_info(CURRENT_MAC, None)
    own = {"client_info": config.get("clientInfo"), "user_agent": config.get("userAgent"),
           "xcode": config.get("customXcodeVersion"), "locale": config.get("customLocale"),
           "identity": clientconfig.identity(config)}
    info.update((k, v) for k, v in own.items() if v)
    return info


def configured_headers(config, now=None):
    """The headers sent only when the client configuration sets them. A time zone goes with the time it's said in."""
    out = [(header, config[key]) for key, header in (
        ("customLocalUserID", "X-Apple-I-MD-LU"), ("customSerialNumber", "X-Apple-I-SRL-NO"),
        ("customRoutingInfo", "X-Apple-I-MD-RINFO"), ("customLocale", "X-Apple-Locale"),
        ("customTimeZone", "X-Apple-I-TimeZone")) if key in config]
    if "customTimeZone" in config:
        out.append(("X-Apple-I-Client-Time", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))))
    return out


def forget_identities(here):
    """Deletes every identity made on this iPhone (`here`), whatever configuration it was made with, or every one made
    with the servers."""
    for name in os.listdir(state.home()):
        if name.startswith("anisette-") and name.endswith(".plist") and name != "anisette-away-account.plist" \
                and name.startswith(ON_DEVICE_STATE) == here:
            os.remove(state.path(name))


ON_DEVICE_STATE = "anisette-on-this-device"


class OnDevice(Anisette):
    """Anisette made on this iPhone, by the daemon macOS makes it with
    (../macadi): downloaded once from Apple, checked, and run by siboot X's own
    interpreter. Only Apple is talked to. Its identity works in no other app.
    The client configuration says which Mac it is (clientconfig.py)."""

    def __init__(self):
        self.server = self.via = ON_DEVICE
        self.config = clientconfig.current()
        self.info = on_device_info(self.config)
        self.forget(False)
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["identifier"]) == len(d["host"]) == 16 and d["adi_pb"] \
                    and d["provisioned_as"] == self.info["client_info"]:
                self.keychain_id, self.host, self.adi_pb = bytes(d["identifier"]), bytes(d["host"]), bytes(d["adi_pb"])
                self.routing = str(d.get("routing") or "")
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    def state_path(self):
        other = self.info.get("identity")
        return state.path(ON_DEVICE_STATE + ("-" + other if other else "") + ".plist")

    def device_id(self):
        return self.config.get("customDeviceID") or super().device_id()

    def local_user(self):
        return self.config.get("customLocalUserID") or super().local_user()

    def forget(self, saved=True):
        self.keychain_id, self.host, self.adi_pb, self.routing = os.urandom(16), os.urandom(16), None, ""
        if saved:
            try:
                os.remove(self.state_path())
            except OSError:
                pass

    def _save(self):
        try:
            state.write_private(self.state_path(), plistlib.dumps({
                "identifier": self.keychain_id, "host": self.host, "adi_pb": self.adi_pb, "routing": self.routing,
                "provisioned_as": self.info["client_info"]}, fmt=plistlib.FMT_XML))
        except OSError as e:
            log("anisette: the identity couldn't be kept: %s" % e)

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed; with `sim`, after
        the resync GrandSlam asked for with an hsc 434."""
        daemon = apple_daemon()
        try:
            for again in (True, False):
                if self.adi_pb is None:
                    machine, password = self._make(daemon, gs)
                    kept = None
                    break
                try:
                    with macadi.Adi(daemon, self.host, self.adi_pb) as adi:
                        if sim is not None:
                            adi.synchronize(base64.b64decode(sim))
                        machine, password = adi.passwords()
                        kept = adi.state()
                    break
                except macadi.AdiError as e:
                    if e.status != macadi.NOT_PROVISIONED or not again:
                        raise
                    log("anisette: this iPhone's identity is no longer provisioned; making another")
                    self.forget()
                    sim = None
        except (macadi.AdiError, ValueError) as e:
            raise RuntimeError("anisette on this iPhone: %s" % e) from e
        if kept and kept != self.adi_pb:
            self.adi_pb = kept
            self._save()
        return Headers(base64.b64encode(machine).decode(), base64.b64encode(password).decode(),
                       self.config.get("customRoutingInfo") or self.routing or "17106176", self.device_id(),
                       configured_headers(self.config), self.config.get("customLocale") or clientconfig.LOCALE)

    def _make(self, daemon, gs):
        """Has Apple provision a new identity: the two requests a new Mac
        makes, with no Apple Account in them. Its first passwords."""
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        log("anisette: provisioning this iPhone's identity with Apple")
        spim = _blob(gs.plist_post(start, {"Header": {}, "Request": {}}, extra), "spim")
        with macadi.Adi(daemon, self.host) as adi:
            cpim, session = adi.start_provisioning(spim)
            cpim = base64.b64encode(cpim).decode()
            reply = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": cpim}}, extra)
            adi.finish_provisioning(session, _blob(reply, "ptm"), _blob(reply, "tk"))
            routing = str(reply.get("X-Apple-I-MD-RINFO") or "")
            if routing.isascii() and routing.isdigit() and len(routing) < 20:
                adi.set_routing(int(routing))
                self.routing = routing
            passwords = adi.passwords()     # checked before it's kept
            self.adi_pb = adi.state()
        if not self.adi_pb:
            raise ValueError("the daemon kept no identity")
        self._save()
        log("anisette: provisioned on this iPhone")
        return passwords


def _blob(reply, key):
    try:
        data = base64.b64decode(reply.get(key) or "", validate=True)
    except (TypeError, ValueError):
        data = b""
    if not data:
        raise ValueError("Apple's provisioning answer has no %s" % key)
    return data


_daemon = None
_daemon_lock = threading.Lock()


def apple_daemon():
    """macOS's ADI daemon: the one kept from before, else downloaded from
    Apple (2 MB, once). RuntimeError when neither works."""
    global _daemon
    with _daemon_lock:
        if _daemon is not None:
            return _daemon
        kept = [(s, state.path("anisette-adid-" + s.sha256[:16])) for s in SOURCES]
        for source, path in kept:
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if source.checked(data):
                _daemon = data
                return data
        client, last = http.Client(timeout=60), None
        for source, path in kept:
            log("anisette: downloading %s's ADI from Apple (%d KB)" % (source.system, source.length // 1024))
            try:
                data = _download(client, source)
            except (http.HttpError, ValueError) as e:
                log("anisette: %s: %s" % (source.system, e))
                last = e
                continue
            try:
                state.write_private(path, data)
            except OSError as e:
                log("anisette: Apple's ADI couldn't be kept for next time: %s" % e)
            _daemon = data
            return data
        raise RuntimeError("anisette on this iPhone: couldn't download macOS's ADI from Apple (%s)" % last)


def _download(client, source):
    r = client.get(source.url, headers={"Range": source.range(), "Accept-Encoding": "identity"}, timeout=60)
    try:
        # A server that ignored the range would send the whole image.
        if r.status != 206:
            raise ValueError("Apple's server didn't send the part asked for (HTTP %d)" % r.status)
        block = bytearray()
        while len(block) <= source.length:
            part = r.chunk()
            if not part:
                break
            block += part
    finally:
        r.close()
    if len(block) != source.length:
        raise ValueError("Apple's server sent %d bytes of %d" % (len(block), source.length))
    return source.cut(bytes(block))
