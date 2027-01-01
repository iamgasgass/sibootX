"""One live connection to this device: control channel + TLS-PSK CDTunnel +
our TCP stack + RSD service map. The loopback hands every connection for
10.7.0.1 back to the device with source and destination swapped, so it
reaches the device's own RemotePairing service (port 49152, or another
dynamic port) from outside, as a computer's would. WireGuard does that
through siboot X's own WireGuard server (wireguard.py), and LocalDevVPN, gone
from the App Store in December 2026, still does where it's installed.

a-Shell can run `ifconfig` whenever it likes, so Wi-Fi and mobile data are
read at every check (rootshell could only note them at the start; Open Minis
could not read them at all): on mobile data alone the loopback carries the
connection but iOS refuses every new one, so that is said at once, before any
port is knocked on. In Airplane Mode the device takes them again, which
Mobile Data Mode (app.py, mobiledata.py; siboot 2.2.0) has the user turn on.
WireGuard stops in Airplane Mode (the app pauses with no network), so Mobile
Data Mode works only through LocalDevVPN.

Another iPhone on the same Wi-Fi (devices.py) is reached at its own address,
without the loopback: at the address it last answered at, else found on the
network (`browse`: its `_remotepairing._tcp` service, asked for through the
Wi-Fi's broadcast address and at every address of the subnet, recognized by
the authTag its altIRK makes), so an address that changed is found again by
itself."""

import collections
import errno
import json
import os
import queue
import selectors
import socket
import struct
import sys
import threading
import time
import uuid

from .. import devices, state
from ..log import line as log
from ..pairing import mdns, netinfo
from . import direct, lockdown, rppairing, tls_psk, wireguard, xpc
from .tcp import Reassembler, Stack, TcpError

LOOPBACK = "10.7.0.1"
PAIRING_PORT = 49152

# The apps that loop 10.7.0.1 back to this iPhone.
WIREGUARD, LOCALDEVVPN = "WireGuard", "LocalDevVPN"



def loopback_ip():
    """Where the loopback finds this iPhone: 10.7.0.1, or Settings' Device IP
    for a LocalDevVPN whose addresses were changed."""
    return state.settings()["device_ip"] or LOOPBACK


NO_VPN = "Loopback isn't on. Turn it on in WireGuard, then try again."
NO_ROUTE = "No connection to the device. Join Wi-Fi and turn on Loopback in WireGuard."
WIREGUARD_TAKEN = ("WireGuard is on, but another app answers it (SideStore or iLoader X), so siboot X can't. Close "
                   "that app: swipe it away in the App Switcher. Then try again.")
MOBILE_DATA = ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the "
               "loopback then. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot X's page.")
MOBILE_DATA_WIREGUARD = ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through "
                         "the loopback then. Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode "
                         "can't use it.")
REFUSED_ON_MOBILE_DATA = ("This iPhone is on mobile data, and iOS keeps its pairing port closed then, so %s:%d "
                          "refused the connection. Turn on Airplane Mode, keep Loopback on, then try again.")
# Airplane Mode, and no port took the connection: the known ones waited for, then all.
REFUSED_IN_AIRPLANE_MODE = ("In Airplane Mode the iPhone still refused the connection on its pairing port (%s:%d) and on "
                            "every other one. Keep Loopback on and try again, or join Wi-Fi.")
NO_ANSWER = "The device stopped answering. Turn Loopback off and on, then try again."
NOT_FOUND = "The device's pairing service does not answer. Restart the device, then try again."
MOVED = "The device's pairing service moved. Try again."
SEARCHING = "Looking for the device's pairing service (%d%%)."
REMOTE_NEEDS_WIFI = "%s is reached over Wi-Fi: join the Wi-Fi it's on, then try again."
REMOTE_NOT_FOUND = ("%s doesn't answer on this Wi-Fi. Check that it's on the same Wi-Fi, unlocked, with Developer "
                    "Mode on, or type its address (Settings › Wi-Fi › ⓘ) in Tools › Devices.")
LOCKDOWN_CLOSED = ("This iPhone hung up on the connection as soon as it opened. From iOS 26.4 on it does that to "
                   "lockdown pairing files, like this one, when they come through Loopback, so a new one of the same "
                   "kind won't help. A remote pairing file works: on a computer, open idevice_pair, choose "
                   "“Remote pairing”, click “Create”, then “Save to file…”, and import "
                   "that file in siboot X.")
LOCKDOWN_REFUSED = "lockdownd refused the connection: %s"


class OpenError(Exception):
    pass


class NoRoute(OpenError):
    """The loopback doesn't answer, or the iPhone is on mobile data alone:
    the message says which."""


class RefusedOnMobileData(NoRoute):
    """The pairing port refused the dial while this iPhone was on mobile data
    alone: Airplane Mode, not another port, is what it takes."""


class Searching(OpenError):
    """The dynamic ports are being searched: the message says how far."""


class NotPaired(OpenError):
    def __str__(self):
        return "this device no longer accepts siboot X's pairing; pair again"


class LockdownClosed(OpenError):
    """lockdownd hung up at once, as iOS 26.4 and later do through the
    loopback: a RemotePairing file is what it takes."""


def host_uuid():
    """The host UUID every RemoteXPC handshake presents (fixed per install)."""
    try:
        return uuid.UUID(state.read_text("host-uuid").strip()).bytes
    except ValueError:
        u = uuid.uuid4()
        try:
            state.write_private(state.path("host-uuid"), str(u))
        except OSError:
            pass
        return u.bytes


def override_endpoint():
    """SIBOOTX_DEVICE=host:port points at a mock device in tests."""
    v = os.environ.get("SIBOOTX_DEVICE", "")
    host, _, port = v.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


# Where lockdownd answers, for the lockdown route (a pairing file with a
# lockdown record): `Tunnel` takes it in place of the RemotePairing
# service's (host, port).
# `direct`: `host` is this iPhone's own address, dialled as direct.py does.
LockdownAt = collections.namedtuple("LockdownAt", "host port direct", defaults=(False,))
# The RemotePairing service at one of this iPhone's own addresses, without a
# VPN (direct_remote.py): dialled as direct.py does, there and on the tunnel's
# port.
PairingAt = collections.namedtuple("PairingAt", "host port")
# How long the tunnel's TLS may take there: nothing leaves the iPhone.
NEAR_TLS_WAIT = 10


def lockdown_endpoint():
    """lockdownd through the loopback, 10.7.0.1:62078 (its port is fixed);
    SIBOOTX_LOCKDOWN=host:port points at a mock in tests."""
    v = os.environ.get("SIBOOTX_LOCKDOWN", "")
    host, _, port = v.rpartition(":")
    if host and port.isdigit():
        return LockdownAt(host, int(port))
    return LockdownAt(loopback_ip(), lockdown.PORT)


def tcp_echo(host, wait):
    """Whether a connection to host:P reaches siboot X's own listener on P: the
    loopback hands every connection for 10.7.0.1 back to this device with
    the addresses swapped and the ports unchanged (LocalDevVPN's
    PacketTunnelProvider, read 2026-11-28; siboot X's WireGuard server). Without it nothing answers. The
    connection taken has to come from `host`: on a network whose own
    10.7.0.1 answered, nothing reaches the listener."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dial = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        dial.settimeout(wait)
        try:
            dial.connect((host, port))
        except (socket.timeout, OSError):
            return False
        listener.settimeout(0.5)
        try:
            taken, peer = listener.accept()
        except (socket.timeout, OSError):
            return False
        taken.close()
        return peer[0] == host
    finally:
        dial.close()
        listener.close()


def vpn_up(tries=2, quiet=False):
    """Whether the loopback answers (a connection to 10.7.0.1 comes back).
    `quiet`: a miss isn't logged (a popup asks every second)."""
    # Two tries: back in the foreground, the first can go nowhere while the
    # VPN comes back (the owner's log, 1.1.0). Through WireGuard the second
    # waits longer: the WireGuard app waits up to 5 s before it shakes hands
    # again with a server that hadn't answered (siboot X not running yet).
    for at in range(tries):
        if at:
            time.sleep(0.3)
        wait = 5.0 if at and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD else 0.8
        try:
            if tcp_echo(loopback_ip(), wait):
                return True
            if not quiet:
                log("device: nothing came back from %s" % loopback_ip())
        except OSError as e:
            if not quiet:
                log("device: %s: %s" % (loopback_ip(), e))
    return False


def loopback_kind():
    """Which app the loopback is: WIREGUARD when siboot X's WireGuard server
    carried something lately, else by the address the tunnel has
    (Loopback.conf's is siboot X's own; LocalDevVPN's are its defaults); None
    when it can't be told."""
    if wireguard.recently(15):
        return WIREGUARD
    vpn = netinfo.discover_vpn()
    return vpn["kind"] if vpn else None


def not_up_why():
    """Why the loopback doesn't answer: WIREGUARD_TAKEN when WireGuard is on
    but siboot X's server hasn't its port (another app holds it), else
    NO_VPN."""
    held = wireguard.status()
    if held and held["error"] and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD:
        return WIREGUARD_TAKEN
    return NO_VPN


def remote():
    """The selected other iPhone ({udid, name, ip, identifier…}), or None
    for this one."""
    udid = devices.current()
    return devices.find(udid) if udid else None


def remote_name(d):
    return d.get("name") or "The other iPhone"


def route():
    """None when the device can be reached through the loopback, else why
    not: NO_VPN (WIREGUARD_TAKEN when WireGuard is on but another app holds
    its port), or MOBILE_DATA on mobile data without Wi-Fi (the loopback
    answers then too, but iOS refuses the dial; MOBILE_DATA_WIREGUARD through
    WireGuard, which Mobile Data Mode can't use). With neither Wi-Fi nor
    mobile data (Airplane Mode), the loopback alone decides."""
    if override_endpoint():
        return None
    other = remote()
    if other is not None:
        # Another iPhone: this one's Wi-Fi is all it takes (no loopback).
        links = netinfo.links()
        if links.known and not links.wifi:
            log("device: %s needs Wi-Fi (%s)" % (other["udid"], links.summary()))
            return REMOTE_NEEDS_WIFI % remote_name(other)
        return None
    if not vpn_up():
        return not_up_why()
    links = netinfo.links()
    if links.mobile_only:
        log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
        return MOBILE_DATA_WIREGUARD if loopback_kind() == WIREGUARD else MOBILE_DATA
    return None


ANSWERED, CLOSED, SILENT = "answered", "closed", "silent"
# What `ask` tells apart in a CLOSED: nothing listens there, or it took the
# connection and hung up before it answered.
REFUSED, HUNG_UP = "refused", "hung up"


def knock(host, port, answer):
    """Does `port` answer an RPPairing handshake as the device's RemotePairing
    service does? ANSWERED; CLOSED (refused, or something else took it: look
    elsewhere); SILENT (nothing came back: the loopback is not carrying it).
    The loopback hands a packet for 10.7.0.1:P back to this device's own port
    P, so a socket whose own port is P (or two of ours, each on the other's)
    connects to itself and reads its own handshake: not an answer (1.3.2
    took one for the service, saved its port and never connected again: a
    user's log, port 49943)."""
    said = ask(host, port, answer)
    return CLOSED if said in (REFUSED, HUNG_UP) else said


def ask(host, port, answer, dial=None):
    """`knock`, with REFUSED and HUNG_UP told apart from the other CLOSED.
    `dial`: what connects, in socket.create_connection's place."""
    try:
        s = (dial or socket.create_connection)((host, port), timeout=3)
    except ConnectionRefusedError:
        return REFUSED
    except ConnectionResetError:
        return HUNG_UP
    except OSError as e:
        if dial is not None and not isinstance(e, socket.timeout):
            log("device: %s:%d: %s" % (host, port, e))      # what iOS said of a connection to itself
        return SILENT
    try:
        if s.getsockname()[1] == port:
            return CLOSED
        s.sendall(rppairing.frame({"message": {"plain": {"_0": rppairing.handshake()}}, "originatedBy": "host",
                                   "sequenceNumber": 0}))
        s.settimeout(answer)
        head = rppairing.read_exact(s, 11)
        if head[:9] != b"RPPairing":
            return CLOSED
        reply = json.loads(rppairing.read_exact(s, int.from_bytes(head[9:], "big")))
        return ANSWERED if rppairing.answers_handshake(reply) else CLOSED
    except (ConnectionResetError, BrokenPipeError, rppairing.VerifyError):
        return HUNG_UP
    except (OSError, ValueError):
        return CLOSED
    finally:
        s.close()


def _saved_port(udid=None):
    """An iPhone's pairing service's port when it wasn't 49152: the selected
    one's, or `udid`'s ("" is this iPhone). The search names its own, so one
    still running when another iPhone was selected keeps to the one it
    looks for."""
    try:
        with open(devices.path("device-port", udid), encoding="utf-8") as f:
            p = int(f.read().strip())
        return p if p != PAIRING_PORT and 0 < p < 65536 else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _save_port(port, udid=None):
    try:
        state.write_private(devices.path("device-port", udid), str(port))
    except OSError:
        pass


def _forget_port(udid=None):
    try:
        os.remove(devices.path("device-port", udid))
    except OSError:
        pass


SERVICE = "_remotepairing._tcp.local"
# Every Apple device answers which services it has (DNS-SD's own list), so a
# search says who answered at all: nobody, only this iPhone, or another
# device without the pairing service (browse's LAST).
SERVICES = "_services._dns-sd._udp.local"
# What the last browse saw: {"asked", "not_sent", "own", "responders":
# {address: [service types]}}, for find_devices' answer and the log.
LAST = {}


def advertised_ports(wait=1.0):
    """The ports this device's mDNSResponder gives for its RemotePairing
    service (`_remotepairing._tcp`, which StikDebug browses for): a question
    sent as a legacy unicast one (from a port other than 5353, answered to
    it) to this device's own Wi-Fi address, the way the pairing announcement
    reaches mDNSResponder (docs/pairing.md § 4). [] when nothing answers."""
    wifi = netinfo.discover()["wifi"]
    if not wifi:
        return []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ports, instances = [], set()
    try:
        s.bind(("0.0.0.0", 0))

        def ask(name, kind):
            s.sendto(mdns.header(0, flags=0, questions=1) + mdns.name(name) + struct.pack(">HH", kind, 1),
                     (wifi["addr"], mdns.PORT))

        ask(SERVICE, mdns.PTR)
        end, asked = time.monotonic() + wait, False
        while True:
            left = end - time.monotonic()
            if left <= 0:
                if asked or not instances:
                    break
                # PTR answers without their SRV: ask for each instance's.
                for i in instances:
                    ask(i, mdns.SRV)
                end, asked = time.monotonic() + wait, True
                continue
            s.settimeout(left)
            try:
                packet = s.recv(9000)
            except socket.timeout:
                continue
            try:
                _, _, records = mdns.parse(packet)
            except (struct.error, IndexError, UnicodeDecodeError):
                continue
            for _, owner, kind, _, _, rdata, target in records:
                owner = owner.lower()
                if kind == mdns.PTR and owner == SERVICE and target:
                    instances.add(target.lower())
                elif kind == mdns.SRV and owner.endswith("." + SERVICE) and len(rdata) >= 6:
                    port = struct.unpack(">H", rdata[4:6])[0]
                    if port and port not in ports:
                        ports.append(port)
            if ports:
                break
    except OSError as e:
        log("device: mDNS question: %s" % e)
    finally:
        s.close()
    return ports


def _txt(rdata):
    """A TXT record's key=value strings, as a dict."""
    out, i = {}, 0
    while i < len(rdata):
        n = rdata[i]
        entry = rdata[i + 1:i + 1 + n].decode("utf-8", "replace")
        i += 1 + n
        k, eq, v = entry.partition("=")
        if k and k.lower() not in out:
            out[k.lower()] = v if eq else ""
    return out


def browse(wait=1.5, ask=()):
    """Every RemotePairing service (`_remotepairing._tcp`) that answers on
    this Wi-Fi: [{identifier, auth_tag, ip, port, instance}], each iPhone
    once. The question goes as a legacy unicast one (from a port other than
    5353, so each answers to it) to each address in `ask`, to the Wi-Fi's
    broadcast address and to every other address of the subnet one by one
    (netinfo.subnet_hosts): a-Shell can't multicast, and a broadcast it
    sends may never leave the iPhone, so an iPhone at an address nobody
    knew is still asked. An iPhone's address is its A record's when it
    gives one, else where its answer came from. Its identifier and authTag
    are what its TXT record publishes: the identifier is opaque, and only
    the authTag says whose it is (devices.is_advert_of). [] without Wi-Fi."""
    wifi = netinfo.discover()["wifi"]
    LAST.clear()
    if not wifi:
        return []
    dests = []
    own = wifi.get("addr") or ""
    sweep = netinfo.subnet_hosts(wifi["addr"], wifi["mask"]) if wifi.get("mask") and wifi.get("addr") else []
    # This iPhone first: it answers too, which says the question gets out at all.
    for ip in [own] + list(ask) + [wifi.get("broadcast")] + sweep:
        if ip and (ip, mdns.PORT) not in dests:
            dests.append((ip, mdns.PORT))
    found = {}         # instance: {"from", "port", "host", "txt"}
    hosts = {}         # host name: [IPv4, …] (an iPhone may give one for each of its networks)
    responders = {}    # address: the service types it has (what answered at all)
    unsent = [0]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("0.0.0.0", 0))

        def question(owner, kinds, to, also=()):
            asked = [(owner, k) for k in kinds] + list(also)
            q = mdns.header(0, flags=0, questions=len(asked))
            for o, k in asked:
                q += mdns.name(o) + struct.pack(">HH", k, 1)
            failed, first = 0, None
            for d in to:
                try:
                    s.sendto(q, d)
                except OSError as e:
                    # An address nobody has refuses once its ARP fails: said once.
                    failed += 1
                    first = first or "%s: %s" % (d[0], e)
            if failed:
                unsent[0] += failed
                log("device: mDNS question not sent to %d of %d address%s (%s)" % (
                    failed, len(to), "" if len(to) == 1 else "es", first))

        question(SERVICE, (mdns.PTR,), dests, also=[(SERVICES, mdns.PTR)])
        end, asked = time.monotonic() + wait, False
        while True:
            left = end - time.monotonic()
            if left <= 0:
                missing = [(i, f) for i, f in found.items() if not f["port"] or f["txt"] is None]
                if asked or not missing:
                    break
                # A PTR answer without its SRV and TXT: asked of the iPhone that answered.
                for instance, f in missing:
                    question(instance, (mdns.SRV, mdns.TXT), [(f["from"], mdns.PORT)])
                end, asked = time.monotonic() + wait, True
                continue
            s.settimeout(left)
            try:
                packet, sender = s.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                _, _, records = mdns.parse(packet)
            except (struct.error, IndexError, UnicodeDecodeError, ValueError):
                continue
            kinds = responders.setdefault(sender[0], [])
            for _, owner, kind, _, _, rdata, target in records:
                owner = owner.lower()
                if kind == mdns.PTR and owner == SERVICES and target:
                    t = target.lower()
                    t = t[:-len(".local")] if t.endswith(".local") else t
                    if t not in kinds:
                        kinds.append(t)
                elif kind == mdns.PTR and owner == SERVICE and target:
                    found.setdefault(target.lower(), {"from": sender[0], "port": 0, "host": "", "txt": None})
                elif kind == mdns.SRV and owner.endswith("." + SERVICE) and len(rdata) >= 7:
                    f = found.setdefault(owner, {"from": sender[0], "port": 0, "host": "", "txt": None})
                    f["port"] = struct.unpack(">H", rdata[4:6])[0]
                    f["host"] = (target or "").lower()
                elif kind == mdns.TXT and owner.endswith("." + SERVICE):
                    f = found.setdefault(owner, {"from": sender[0], "port": 0, "host": "", "txt": None})
                    f["txt"] = _txt(rdata)
                elif kind == mdns.A and len(rdata) == 4:
                    a = socket.inet_ntoa(rdata)
                    if a not in hosts.setdefault(owner, []):
                        hosts[owner].append(a)
    except OSError as e:
        log("device: mDNS browse: %s" % e)
    finally:
        s.close()
    LAST.update(asked=len(dests), not_sent=unsent[0], own=own, responders=responders)
    log("device: mDNS: asked %d address%s (%d not sent); %s" % (
        len(dests), "" if len(dests) == 1 else "es", unsent[0], who_answered(responders, own)))
    out, seen = [], set()
    for instance in sorted(found):
        f = found[instance]
        identifier = (f["txt"] or {}).get("identifier", "")
        ip = _on_wifi(hosts.get(f["host"]) or [], wifi, f["from"])
        key = identifier or ip
        if not f["port"] or key in seen:
            continue
        seen.add(key)
        out.append({"identifier": identifier, "auth_tag": (f["txt"] or {}).get("authtag", ""), "ip": ip,
                     "port": f["port"], "instance": instance})
    return out


def who_answered(responders, own):
    """The log's line of who answered a browse, and with which services."""
    if not responders:
        return "nothing answered"
    parts = []
    for addr in sorted(responders, key=lambda a: (a != own, a)):
        kinds = responders[addr]
        parts.append("%s%s: %s" % (addr, " (this iPhone)" if addr == own else "",
                                   ", ".join(kinds[:8]) + (" …" if len(kinds) > 8 else "") if kinds else "no services"))
    return "answers from %d: %s" % (len(responders), "; ".join(parts))


def why_none(last, own_addresses):
    """find_devices' answer when no other iPhone's pairing service answered,
    from what browse saw (LAST)."""
    responders = last.get("responders") or {}
    others = [a for a in responders if a not in own_addresses]
    held = last.get("not_sent", 0) > last.get("asked", 0) // 2
    if held:
        return ("Most of this Wi-Fi wasn't asked: iOS holds back for about 20 seconds an address that didn't answer. "
                "Look again in 30 seconds, with the other iPhone unlocked.")
    if not responders:
        return ("Nothing on this Wi-Fi answered, not even this iPhone: the question didn't get out. "
                "Check Settings › Privacy & Security › Local Network › " + _app_name() + ", then look again.")
    if not others:
        return ("Only this iPhone answered. The other iPhone didn't: keep its screen on and unlocked while you "
                "look, on this Wi-Fi (Settings › Wi-Fi), then look again in 30 seconds. " + PAIR_ANYWAY)
    apple = [a for a in others if looks_apple(responders[a])]
    if not apple:
        return ("The other iPhone didn't answer: only %s did, and %s an iPhone. Keep the other iPhone's screen on "
                "and unlocked while you look (a locked iPhone goes quiet on Wi-Fi), then look again in 30 seconds. "
                % (_listed(others), "it isn't" if len(others) == 1 else "none is") + PAIR_ANYWAY)
    return ("%s answered without an iPhone's pairing service: on the other iPhone, turn on Developer Mode "
            "(Settings › Privacy & Security), unlock it, then look again. " % _listed(apple) + PAIR_ANYWAY)


# What any iPhone, iPad or Mac lists among its services (a Chromecast, a
# printer or a Matter device lists none of these); a device that lists none
# at all may be an iPhone too.
APPLE_SERVICES = ("_remotepairing", "_companion-link._tcp", "_rdlink._tcp", "_airplay._tcp", "_raop._tcp",
                  "_device-info._tcp", "_sleep-proxy._udp", "_airdrop._tcp", "_homekit._tcp", "_touch-able._tcp",
                  "_mediaremotetv._tcp", "_apple-")
PAIR_ANYWAY = "Or use Pair another iPhone: the other iPhone finds this one even when it doesn't answer here."


def looks_apple(kinds):
    """Whether a device that answered, with these service types, may be an
    iPhone: one of Apple's, or none listed."""
    return not kinds or any(k.startswith(APPLE_SERVICES) for k in kinds)


def _listed(addrs):
    """Up to three addresses, for an answer."""
    addrs = sorted(addrs)
    shown = ", ".join(addrs[:3]) + (" and %d more" % (len(addrs) - 3) if len(addrs) > 3 else "")
    return shown


def _app_name():
    try:
        from .. import ashell
        return ashell.app_name()
    except Exception:
        return "a-Shell"


def _on_wifi(addrs, wifi, sender):
    """Of an iPhone's A records, where its answer came from when it's one of
    them (it gets through from there), else the one on this Wi-Fi's subnet
    (a Personal Hotspot's or a cable's address doesn't reach it from here),
    else where its answer came from. Never this iPhone's own address: it
    answers the question too, and when its A records were taken for the
    other iPhone's, the other iPhone was given this one's address and left
    out as this iPhone."""
    own = (wifi or {}).get("addr") or ""
    if sender in addrs and sender != own:
        return sender
    try:
        m = int.from_bytes(socket.inet_aton(wifi["mask"]), "big")
        net = int.from_bytes(socket.inet_aton(wifi["addr"]), "big") & m
    except (KeyError, OSError, TypeError, ValueError):
        m = None
    for a in addrs:
        if not devices.valid_ipv4(a) or a == own:
            continue
        if m is None:
            return a
        if int.from_bytes(socket.inet_aton(a), "big") & m == net:
            return a
    return sender


def own_addresses():
    """This iPhone's own IPv4 addresses (an answer from one is its own)."""
    try:
        return {addr for _, addr in netinfo.discover()["inets"]}
    except Exception:
        return set()


def on_network(other, tried=None):
    """Where another iPhone's RemotePairing service is on this Wi-Fi now, by
    its authTag (devices.is_advert_of), leaving out the (ip, port) in
    `tried` (each knocked here is added): the address and port found are
    kept. None when it doesn't answer, or nothing says which service is
    its own (no altIRK nor identifier)."""
    tried = [] if tried is None else tried
    if not (devices.alt_irk(other) or other.get("identifier")):
        return None
    udid, ip = other["udid"], other.get("ip") or ""
    for svc in browse(ask=[ip] if ip else ()):
        if not devices.is_advert_of(other, svc) or (svc["ip"], svc["port"]) in tried:
            continue
        if knock(svc["ip"], svc["port"], 5) == ANSWERED:
            log("device: %s answers at %s:%d (mDNS)" % (udid, svc["ip"], svc["port"]))
            if svc["ip"] != ip and devices.valid_ipv4(svc["ip"]):
                devices.note_ip(udid, svc["ip"], "network")
            if svc["port"] != PAIRING_PORT:
                _save_port(svc["port"], udid)
            else:
                _forget_port(udid)
            devices.remember(udid, seen=int(time.time()))
            return svc["ip"], svc["port"]
        tried.append((svc["ip"], svc["port"]))
    return None


# How long a refusal in Airplane Mode is taken for iOS reopening its
# listeners, which it does a moment after the network changes, and how often
# the port is knocked on again meanwhile.
AIRPLANE_SETTLE = 6.0
AIRPLANE_KNOCK = 0.3


class _Opened(Exception):
    """A known port answered while the others were searched."""

    def __init__(self, port):
        super().__init__(port)
        self.port = port


class _Search:
    """Where the RemotePairing service answers, looked for once for everyone
    who asks meanwhile (the page's checks and a task used to search side by
    side: one's knocks crossed the other's). `other`: another iPhone, looked
    for at its own address (`_find_remote`)."""

    def __init__(self, other=None):
        self.other = other
        self.udid = other["udid"] if other else ""
        self.done = threading.Event()
        self.pct = None             # how far the search of the dynamic ports is
        self.result = self.error = None

    def run(self):
        try:
            self.result = self._find()
        except OpenError as e:
            self.error = e
        except Exception as e:
            self.error = OpenError("looking for the pairing service: %s" % e)
        finally:
            self.done.set()

    def _find(self):
        if self.other is not None:
            return self._find_remote(self.other)
        saved = _saved_port("")
        known = [p for p in (saved, PAIRING_PORT) if p]
        started, rounds = time.monotonic(), 0
        while True:
            rounds += 1
            silent, links = False, None
            for port in known:
                k = knock(loopback_ip(), port, 5)
                if k == ANSWERED:
                    if rounds > 1:
                        log("device: %d answers in Airplane Mode after %.1f s" % (port, time.monotonic() - started))
                    return self._known(port, saved)
                if k == SILENT:
                    silent = True
                    break
                if rounds == 1:
                    log("device: port %d refused" % port)
                links = self._not_on_mobile_data(port)
            links = links or netinfo.links()
            # In Airplane Mode a refusal just after it came on is iOS still
            # reopening its listener, and silence the loopback reconnecting:
            # the search below would only find every other port refusing.
            airplane = links.offline
            if not airplane or time.monotonic() - started >= AIRPLANE_SETTLE:
                break
            if rounds == 1:
                log("device: in Airplane Mode; knocking again for up to %d s" % AIRPLANE_SETTLE)
            time.sleep(AIRPLANE_KNOCK)
        if silent:
            raise NoRoute(NO_ROUTE)
        tried = list(known)
        for port in advertised_ports():
            if port not in tried and knock(loopback_ip(), port, 5) == ANSWERED:
                log("device: the pairing service answers on %d (mDNS)" % port)
                _save_port(port, "")
                return loopback_ip(), port
            tried.append(port)
        log("device: %d is not the pairing service; searching the other dynamic ports" % PAIRING_PORT)
        started = time.monotonic()
        ports = [p for p in range(PAIRING_PORT + 1, 65536) if p != 62078 and p not in tried]
        self.pct = 0
        try:
            found = _sweep(ports, self._watching(known) if airplane else self._progress)
        except _Opened as e:
            log("device: %d answers in Airplane Mode, %.0f s into the search" % (e.port, time.monotonic() - started))
            return self._known(e.port, saved)
        log("device: searched %d ports in %.0f s" % (len(ports), time.monotonic() - started))
        if found is None:
            raise OpenError(REFUSED_IN_AIRPLANE_MODE % (loopback_ip(), known[0]) if airplane else NOT_FOUND)
        log("device: the pairing service answers on %d" % found)
        _save_port(found, "")
        return loopback_ip(), found

    def _known(self, port, saved):
        if port == PAIRING_PORT and saved:
            _forget_port("")
        return loopback_ip(), port

    def _not_on_mobile_data(self, port):
        """The network now, after `port` refused. On mobile data alone every
        port refuses (`route` says so first, but mobile data can come back
        while the dial waits): Airplane Mode, not the other ports, is what it
        takes (siboot 2.2.0)."""
        links = netinfo.links()
        if links.mobile_only:
            log("device: on mobile data, not Wi-Fi (%s): not searching the other ports" % links.summary())
            raise RefusedOnMobileData(REFUSED_ON_MOBILE_DATA % (loopback_ip(), port))
        return links

    def _watching(self, known):
        """`_progress` for a search in Airplane Mode: every second it knocks
        on the known ports too (they aren't among the searched), and stops
        the search when one answers or mobile data is back."""
        last = [time.monotonic()]

        def progress(pct):
            self.pct = pct
            if time.monotonic() - last[0] < 1:
                return
            for port in known:
                k = knock(loopback_ip(), port, 2)
                if k == ANSWERED:
                    raise _Opened(port)
                if k == SILENT:
                    break
            self._not_on_mobile_data(known[0])
            last[0] = time.monotonic()
        return progress

    def _find_remote(self, other):
        """Another iPhone's pairing service: at the address it last answered
        at (its saved port, then 49152), else wherever the network says it
        is now (the address is kept: a changed one is found again by
        itself), else the other dynamic ports at the address it
        has when it answers there at all. It's recognized there by the
        authTag its altIRK makes (devices.is_advert_of)."""
        name, udid = remote_name(other), other["udid"]
        ip, reachable, tried = other.get("ip") or "", False, []
        if ip:
            saved = _saved_port(udid)
            for port in [p for p in (saved, PAIRING_PORT) if p]:
                k = knock(ip, port, 5)
                if k == ANSWERED:
                    if port == PAIRING_PORT and saved:
                        _forget_port(udid)
                    devices.remember(udid, seen=int(time.time()))
                    return ip, port
                reachable = reachable or k == CLOSED
                tried.append((ip, port))
            log("device: %s doesn't answer at %s; looking for it on the network" % (udid, ip))
        at = on_network(other, tried)
        if at is not None:
            return at
        if not ip or not reachable:
            raise NoRoute(REMOTE_NOT_FOUND % name)
        log("device: %s answers at %s, but not on its pairing port; searching the other dynamic ports" % (udid, ip))
        started = time.monotonic()
        ports = [p for p in range(PAIRING_PORT + 1, 65536) if p != 62078 and (ip, p) not in tried]
        self.pct = 0
        found = _sweep(ports, self._progress, host=ip)
        log("device: searched %d ports at %s in %.0f s" % (len(ports), ip, time.monotonic() - started))
        if found is None:
            raise OpenError(NOT_FOUND)
        _save_port(found, udid)
        devices.remember(udid, seen=int(time.time()))
        return ip, found

    def _progress(self, pct):
        self.pct = pct


_search = None
_search_lock = threading.Lock()


def endpoint(progress=lambda pct: None, wait=True):
    """Where the RemotePairing service answers. Usually 49152, but iOS takes
    the first free dynamic port at boot: then mDNSResponder is asked, then
    every other dynamic port is tried (_sweep), and the port found is
    remembered; restarting the device gives it 49152 again. A closed port
    refuses at once; on mobile data alone every port does, so then nothing
    more is searched (RefusedOnMobileData). `progress(pct)`
    while the ports are searched; with `wait` False, Searching is raised
    rather than waiting for that search."""
    e = override_endpoint()
    if e:
        return e
    global _search
    other = remote()
    with _search_lock:
        s = _search
        same = s is not None and (s.other or {}).get("udid") == (other or {}).get("udid")
        if s is None or s.done.is_set() or not same:
            s = _search = _Search(other)
            threading.Thread(target=s.run, daemon=True, name="device-search").start()
    shown = None
    while not s.done.wait(0.25):
        if s.pct is not None:
            if not wait:
                raise Searching(SEARCHING % s.pct)
            if s.pct != shown:
                shown = s.pct
                progress(s.pct)
    if s.error is not None:
        raise s.error
    return s.result


def searching():
    """How far the search of the dynamic ports is (0–100), or None when none
    runs."""
    s = _search
    return s.pct if s is not None and not s.done.is_set() else None


def _sweep(ports, progress, window=64, rate=250, wait=2.0, host=None, asked=None):
    """The first of `ports` (on `host`: 10.7.0.1, or another iPhone's address) that answers as the RemotePairing
    service, or None. Connections are opened without waiting for each,
    `window` at a time and at most `rate` a second (iOS answers at most a few
    hundred connections to closed ports a second); one that accepts is asked
    the handshake (knock). Those that got no answer in `wait` seconds are
    tried again at the end, slower. Raises NoRoute when no port answered at
    all. 1.3.2 waited for 32 at a time, gave up after 90 s and so never saw
    most of them (a user's log: the search ended with "Join Wi-Fi and connect
    LocalDevVPN" though both were on). `asked`: what is asked of a port that
    accepts, in knock's place, over direct.py's socket: `host` is then one of
    this iPhone's own addresses."""
    total, answered = len(ports), [False]
    host = host or loopback_ip()

    def accepted(batch, window, rate, offset):
        silent = []
        for port in _connects(batch, window, rate, wait, silent, answered,
                              lambda n: progress(min(99, (offset + n) * 100 // max(total, 1))), host, asked is not None):
            if (asked(port) if asked else knock(host, port, 3)) == ANSWERED:
                return port, silent
        return None, silent

    found, silent = accepted(ports, window, rate, 0)
    if found is None and silent:
        log("device: %d ports did not answer; trying them again" % len(silent))
        found, silent = accepted(silent, 16, 50, total - len(silent))
    if found is None and not answered[0]:
        raise NoRoute(NO_ROUTE)
    return found


def _connects(ports, window, rate, wait, silent, answered, done, host=None, near=False):
    """Yields the ports that accept a connection; `silent` gets those that
    did not answer, `answered[0]` turns True when any did. `near`: over
    direct.py's socket."""
    host = direct.mapped(host) if near else host or loopback_ip()
    sel = selectors.DefaultSelector()
    pending = {}
    left = iter(ports)
    started, finished, more = 0, 0, True
    begun = time.monotonic()
    try:
        while more or pending:
            now = time.monotonic()
            while more and len(pending) < window and started < (now - begun) * rate + window:
                port = next(left, None)
                if port is None:
                    more = False
                    break
                started += 1
                s = direct.unconnected() if near else socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                err = s.connect_ex((host, port))
                if err not in (0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
                    s.close()
                    finished += 1
                    answered[0] = answered[0] or err == errno.ECONNREFUSED
                    continue
                sel.register(s, selectors.EVENT_WRITE)
                pending[s] = (port, now + wait)
            ready = sel.select(0.05) if pending else []
            for key, _ in ready:
                s = key.fileobj
                port, _ = pending.pop(s)
                sel.unregister(s)
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                try:
                    itself = err == 0 and s.getsockname()[1] == port
                except OSError:
                    itself = True
                s.close()
                finished += 1
                answered[0] = answered[0] or err in (0, errno.ECONNREFUSED)
                if err == 0 and not itself:
                    yield port
            now = time.monotonic()
            for s, (port, deadline) in list(pending.items()):
                if now >= deadline:
                    pending.pop(s)
                    sel.unregister(s)
                    s.close()
                    finished += 1
                    silent.append(port)
            done(finished)
    finally:
        for s in pending:
            sel.unregister(s)
            s.close()
        sel.close()


# sys/socket.h on Darwin: the bytes to read, and those the other end hasn't taken yet.
SO_NREAD, SO_NWRITE = 0x1020, 0x1024


class Tunnel:
    """The CDTunnel to the device and our TCP stack on it, by one of two
    routes. `where` the RemotePairing service's (host, port), as `endpoint`
    found it: pair-verify, createListener, then TLS-PSK. `where` a
    LockdownAt (`lockdown_endpoint`): a lockdown session with the record's
    lockdown keys, then CoreDeviceProxy in TLS, under lockdownd's heartbeat
    (lockdown.py)."""

    def __init__(self, record, where):
        self.heartbeat = None
        if isinstance(where, LockdownAt):
            self.route = "lockdown"
            reader, writer = self._open_lockdown(record, where)
        else:
            self.route = "RemotePairing"
            reader, writer = self._open_rppairing(record, where)
        self._start(reader, writer)

    def _open_lockdown(self, record, where):
        if record.lockdown is None:
            raise OpenError("this pairing has no lockdown record")
        started = time.monotonic()
        try:
            while True:
                try:
                    stream, self.heartbeat = lockdown.core_device_proxy(
                        where.host, where.port, record.lockdown, *([direct.dial] if where.direct else []))
                    break
                except lockdown.Refused:
                    # As the pairing port: refused until iOS has reopened it in Airplane Mode.
                    if where.direct or time.monotonic() - started >= AIRPLANE_SETTLE or not netinfo.links().offline:
                        raise
                    time.sleep(AIRPLANE_KNOCK)
        except lockdown.NotPaired as e:
            log("device: %s" % e)
            raise NotPaired()
        except lockdown.HungUp as e:
            log("device: %s" % e)
            if where.direct:
                raise OpenError("%s" % e)
            raise LockdownClosed(LOCKDOWN_CLOSED)
        except lockdown.Refused as e:
            log("device: %s" % e)
            links = netinfo.links()
            if links.mobile_only and not where.direct:
                log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
                raise RefusedOnMobileData(REFUSED_ON_MOBILE_DATA % (where.host, where.port))
            raise OpenError(LOCKDOWN_REFUSED % e)
        except socket.timeout:
            raise NoRoute(NO_ROUTE)
        except (lockdown.LockdownError, OSError) as e:
            raise OpenError("lockdown: %s" % e)
        self.sock = stream.sock
        log("device: CoreDeviceProxy up through lockdownd (%s)" % ("TLS" if isinstance(stream, lockdown.TlsStream)
                                                                    else "plain"))
        return stream, stream

    def _open_rppairing(self, record, where):
        if record.host is None:
            raise OpenError("this pairing has no RemotePairing record")
        host, pairing_port = where
        near = isinstance(where, PairingAt)
        try:
            self.control = rppairing.Control.open(host, pairing_port, record, *([direct.dial] if near else []))
        except rppairing.NotPaired:
            raise NotPaired()
        except rppairing.Refused as e:
            # It answered a moment ago (endpoint): the next time it is looked for again.
            log("device: %s" % e)
            if near:
                raise OpenError("%s" % e)
            _forget_port()
            raise OpenError(MOVED)
        except rppairing.VerifyError as e:
            if near:
                raise OpenError("pair-verify: %s" % str(e).replace(" (%s)" % rppairing.NO_ANSWER, ""))
            if rppairing.NO_ANSWER in str(e):
                log("device: %s" % e)
                raise NoRoute(NO_ROUTE)
            raise OpenError("pair-verify: %s" % e)
        log("device: pair-verify ok")
        for last in ((False, True) if near else (True,)):
            # At this iPhone's own address a second listener is asked for when the first one fails (iLoader X's).
            try:
                port = self.control.create_tcp_listener()
            except rppairing.VerifyError as e:
                self.control.close()
                raise OpenError("tunnel listener: %s" % e)
            self.sock = None
            try:
                self.sock = self._dial_near(host, port) if near else socket.create_connection((host, port), timeout=15)
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.sock.settimeout(NEAR_TLS_WAIT if near else None)
                reader, writer = tls_psk.connect(self.sock, self.control.psk)
                self.sock.settimeout(None)
                break
            except (OSError, tls_psk.TlsError) as e:
                if near and self.sock is not None:
                    self.sock.close()
                if last:
                    self.control.close()
                    raise OpenError("tunnel port %d: %s" % (port, e))
                log("device: tunnel port %d: %s; asking for another" % (port, e))
        log("device: TLS-PSK tunnel up on port %d" % port)
        return reader, writer

    @staticmethod
    def _dial_near(host, port):
        """The tunnel's port at this iPhone's own address: dialled again for a
        second while nothing listens there yet."""
        for _ in range(5):
            try:
                return direct.dial((host, port), timeout=15)
            except ConnectionRefusedError:
                time.sleep(0.2)
        return direct.dial((host, port), timeout=15)

    def _start(self, reader, writer):
        """The CDTunnel handshake on the stream, then our TCP stack on it."""
        try:
            request = json.dumps({"mtu": 16000, "type": "clientHandshakeRequest"}, separators=(",", ":")).encode()
            writer.write(b"CDTunnel" + len(request).to_bytes(2, "big") + request)
            got = b""
            while True:
                got += reader.read()
                if len(got) >= 10:
                    if got[:8] != b"CDTunnel":
                        raise OpenError("CDTunnel answer without its magic")
                    n = int.from_bytes(got[8:10], "big")
                    if len(got) >= 10 + n:
                        info, rest = json.loads(got[10:10 + n]), got[10 + n:]
                        break
        except (tls_psk.TlsError, ValueError) as e:
            self.close()
            raise OpenError("CDTunnel: %s" % e)

        def addr(v):
            try:
                return socket.inet_pton(socket.AF_INET6, str(v).split("/")[0])
            except (OSError, ValueError):
                return None

        client = addr((info.get("clientParameters") or {}).get("address"))
        server = addr(info.get("serverAddress"))
        try:
            rsd_port = int(info.get("serverRSDPort"))
        except (TypeError, ValueError):
            rsd_port = None
        if not client or not server or not rsd_port:
            self.close()
            raise OpenError("incomplete CDTunnel answer: %s" % json.dumps(info)[:300])
        mtu = (info.get("clientParameters") or {}).get("mtu") or 1280
        log("device: tunnel %s -> %s, RSD port %d, MTU %d" % (socket.inet_ntop(socket.AF_INET6, client),
                                                              socket.inet_ntop(socket.AF_INET6, server),
                                                              rsd_port, mtu))
        self.rsd_port = rsd_port
        self.outgoing = queue.Queue()
        self.stack = Stack(client, server, int(mtu), self.outgoing.put)
        self.came = time.monotonic()
        self.writing = 0            # since when a write to the tunnel waits; 0: none does
        self.stack.sending = self._sending
        self.closed = False
        threading.Thread(target=self._read, args=(reader, rest), daemon=True, name="tunnel-in").start()
        threading.Thread(target=self._write, args=(writer,), daemon=True, name="tunnel-out").start()

    def _sending(self):
        """Which side of the tunnel stopped, for the log: what waits in its socket, on Darwin."""
        since, now = self.writing, time.monotonic()
        out = ", a write to it waits since %d s" % (now - since) if since else ", everything was sent"
        out += ", its last bytes %d s ago" % (now - self.came)
        if sys.platform in ("darwin", "ios"):
            try:
                unread, unsent = (self.sock.getsockopt(socket.SOL_SOCKET, o) for o in (SO_NREAD, SO_NWRITE))
                out += "; iOS hasn't taken %d bytes, siboot X hasn't read %d" % (unsent, unread)
            except (OSError, AttributeError):
                pass
        return out

    def _read(self, reader, rest):
        assembler = Reassembler()
        for p in assembler.push(rest):
            self.stack.deliver(p)
        while True:
            try:
                data = reader.read()
            except Exception as e:      # whatever it is, nobody reads from now on
                if not self.closed:
                    log("device: tunnel closed: %s" % (e if isinstance(e, tls_psk.TlsError) else repr(e)))
                self.stack.link_down("the tunnel closed: %s" % e)
                self.outgoing.put(None)
                return
            self.came = time.monotonic()
            for p in assembler.push(data):
                self.stack.deliver(p)

    def _write(self, writer):
        """One packet a write, so one a TLS record, as idevice and iOS's own tools send them. Joined, packets were cut
        where a record ended, and iOS 28's tunnel stopped for good at the end of a megabyte."""
        while True:
            packet = self.outgoing.get()
            if packet is None:
                return
            self.writing = time.monotonic()
            try:
                writer.write(packet)
            except Exception as e:      # or everything after it would wait for good
                if not self.closed:
                    log("device: the tunnel stopped sending: %s" % (e if isinstance(e, tls_psk.TlsError) else repr(e)))
                self.stack.link_down("the tunnel closed: %s" % e)
                return
            self.writing = 0

    def close(self):
        self.closed = True
        for c in (getattr(self, "sock", None), getattr(self, "control", None)):
            if c is not None:
                try:
                    # Darwin: a thread that reads or writes it isn't woken by close() alone (lockdown.Conn.hang_up).
                    if c is getattr(self, "sock", None):
                        c.shutdown(socket.SHUT_RDWR)
                except (OSError, ValueError):
                    pass
                try:
                    c.close()
                except OSError:
                    pass
        # Last: iOS closes the tunnel once its heartbeat stops, which it does
        # here unless another tunnel is open under it.
        beat, self.heartbeat = self.heartbeat, None
        lockdown.release(beat)


class Session:
    def __init__(self, record, where):
        self.tunnel = Tunnel(record, where)
        # On the lockdown route lockdownd's heartbeat is answered already, and
        # another (JIT's, over RSD) would end it (SideInstaller's
        # startDebugHeartbeat).
        self.on_lockdown = self.tunnel.route == "lockdown"
        # This iPhone's own address when it opened there, without a VPN (direct.py).
        self.direct = where.host if isinstance(where, PairingAt) or isinstance(where, LockdownAt) and where.direct else ""
        try:
            self.discover()
        except OpenError:
            self.close()
            raise
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else record.peer.udid

    def discover(self):
        """Asks RSD for the device's services, through this tunnel. Asked
        again after the developer disk image went on, the list has its
        services too: tunnels kept open (pymobiledevice3's tunneld) do so
        (siboot 2.2.0)."""
        try:
            rsd = self.tunnel.stack.connect(self.tunnel.rsd_port)
            try:
                self.services, self.properties = xpc.rsd_handshake(rsd, host_uuid())
            finally:
                rsd.close()
        except (TcpError, xpc.XpcError, TimeoutError) as e:
            raise OpenError("RSD: %s" % e)
        log("device: RSD lists %d services" % len(self.services))

    def close(self):
        self.tunnel.close()

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise OpenError("the device does not offer %s (Developer Mode off?)" % names[0])

    def connect(self, names):
        try:
            return self.tunnel.stack.connect(self.port(names))
        except TcpError as e:
            raise OpenError(str(e)) from e
