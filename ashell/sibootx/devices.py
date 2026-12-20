"""The iPhones siboot X works on (siboot 2.10.0): this iPhone, through the
loopback as always, and other iPhones on the same Wi-Fi, each reached at its
own address the way a Mac reaches a paired iPhone over Wi-Fi.

One of them is selected at a time (`current`, kept in `device-target`): the
tunnel, the Install tab, My Apps and Tools all work on it. What belongs to an
iPhone is kept apart for each one (`path`): its pairing file, the port its
pairing service answered on, the apps siboot X installed on it and its
LiveContainer's apps. This iPhone's stay where they always were, so nothing
moves for whoever never pairs another one; another iPhone's are in
devices/<UDID>/. What isn't an iPhone's (the Apple ID, the team, the
certificate, the downloads, the sources) is shared.

The list (devices.json) has, for each other iPhone, what pairing and the
tunnel told: its name, model, iOS, UDID, the RemotePairing identifier and
altIRK pairing gave (the altIRK is how it's recognized on the network: its
`_remotepairing._tcp` service publishes an opaque identifier with an
authTag only that key makes; is_advert_of) and the last address it answered
at, with when and how that address was learned (pairing, the network, or
typed)."""

import json
import os
import plistlib
import re
import threading
import time

from . import state
from .pairing.siphash import auth_tag_matches

TARGET = "device-target"
REGISTRY = "devices.json"
DIR = "devices"
# An iPhone's own files: each other iPhone has its own in devices/<UDID>/.
PER_DEVICE = ("pairing.plist", "device-port", "installed.json", "lc-apps.json")
HOW = ("pairing", "network", "typed")

_UDID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
_FIELDS = ("name", "model", "ios", "identifier", "alt_irk", "ip", "ip_at", "how", "seen", "paired_at")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
# The list is read, changed and written whole: by a task, the page and the
# device search's thread (which notes when and where an iPhone answered).
# One at a time, so none of them writes back a list without another's change.
_LOCK = threading.RLock()


def valid_udid(udid):
    return isinstance(udid, str) and bool(_UDID.match(udid))


def valid_ipv4(ip):
    """A LAN IPv4 address another iPhone can have: four decimal numbers,
    none past 255, without leading zeros; not 0.x, the loopback (127.x),
    multicast or the reserved range (224 and up)."""
    if not isinstance(ip, str):
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    nums = []
    for p in parts:
        if not p or len(p) > 3 or not all("0" <= c <= "9" for c in p) or (len(p) > 1 and p[0] == "0"):
            return False
        nums.append(int(p))
    return all(n <= 255 for n in nums) and nums[0] not in (0, 127) and nums[0] < 224


def folder(udid):
    return os.path.join(state.home(), DIR, udid)


def _read_registry():
    try:
        with open(state.path(REGISTRY), "rb") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return []
    out = []
    for d in raw if isinstance(raw, list) else []:
        if not isinstance(d, dict) or not valid_udid(d.get("udid")) or any(x["udid"] == d["udid"] for x in out):
            continue
        e = {"udid": d["udid"]}
        for k in _FIELDS:
            v = d.get(k)
            if k in ("ip_at", "seen", "paired_at"):
                e[k] = v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
            else:
                e[k] = v if isinstance(v, str) else ""
        if e["ip"] and not valid_ipv4(e["ip"]):
            e["ip"] = ""
        if e["how"] not in HOW:
            e["how"] = ""
        if not _HEX32.match(e["alt_irk"]):
            e["alt_irk"] = ""
        out.append(e)
    return out


def _write_registry(entries):
    state.write_private(state.path(REGISTRY), json.dumps(entries, indent=2))


def listed():
    """The other iPhones, in the order they were paired."""
    return _read_registry()


def find(udid):
    return next((d for d in _read_registry() if d["udid"] == udid), None)


def alt_irk(d):
    """The altIRK another iPhone sent as it paired (16 bytes), b"" when it's
    not known: the list's, else its pairing file's (`peer_alt_irk`, kept
    there by every pairing siboot X made)."""
    if d.get("alt_irk"):
        return bytes.fromhex(d["alt_irk"])
    try:
        with open(os.path.join(folder(d["udid"]), "pairing.plist"), "rb") as f:
            irk = plistlib.load(f).get("peer_alt_irk")
    except (OSError, ValueError, KeyError, AttributeError, plistlib.InvalidFileException):
        return b""
    return bytes(irk) if isinstance(irk, bytes) and len(irk) == 16 else b""


def is_advert_of(d, svc):
    """Whether `svc` (session.browse's) is another iPhone `d`'s RemotePairing
    service. Its identifier is opaque, so its authTag decides: the one only
    `d`'s altIRK makes for it. Without an altIRK (an imported file), an
    identifier the same as the one pairing gave."""
    irk = alt_irk(d)
    if irk:
        return auth_tag_matches(irk, svc.get("identifier", ""), svc.get("auth_tag", ""))
    return bool(svc.get("identifier")) and svc["identifier"] == d.get("identifier")


def which(svc, known):
    """The iPhone in `known` whose service `svc` is (is_advert_of), else
    the one without an altIRK last at `svc`'s address (paired before
    siboot X kept it), else None."""
    d = next((x for x in known if is_advert_of(x, svc)), None)
    if d is None:
        d = next((x for x in known if not alt_irk(x) and x["ip"] and x["ip"] == svc.get("ip")), None)
    return d


def has_pairing(udid):
    return valid_udid(udid) and os.path.isfile(os.path.join(folder(udid), "pairing.plist"))


def current():
    """The selected iPhone's UDID, or "" for this one. One no longer in the
    list (forgotten) leaves this iPhone selected. One whose pairing file is
    gone (the iPhone refused it, an install dropped it) stays selected, so
    what comes next pairs it again rather than working on this iPhone."""
    udid = state.read_text(TARGET).strip()
    if not udid or not valid_udid(udid) or find(udid) is None:
        return ""
    return udid


def select(udid):
    """Selects another iPhone by its UDID, or this one with ""."""
    with _LOCK:
        if not udid:
            try:
                os.remove(state.path(TARGET))
            except OSError:
                pass
            return ""
        if not valid_udid(udid) or find(udid) is None or not has_pairing(udid):
            raise ValueError("siboot X has no pairing for that iPhone.")
        state.write_private(state.path(TARGET), udid)
        return udid


def path(name, udid=None):
    """Where the selected iPhone's (or `udid`'s; "" is this one) file `name`
    is: this iPhone's stay in siboot X's folder."""
    if udid is None:
        udid = current()
    return os.path.join(folder(udid), name) if udid else state.path(name)


def remember(udid, **fields):
    """Notes what's known of another iPhone (pairing, the tunnel, the
    network); it's added to the list the first time."""
    with _LOCK:
        if not valid_udid(udid):
            raise ValueError("not a UDID: %r" % (udid,))
        entries = _read_registry()
        e = next((d for d in entries if d["udid"] == udid), None)
        if e is None:
            e = dict({k: "" for k in _FIELDS}, udid=udid, ip_at=0, seen=0, paired_at=0)
            entries.append(e)
        for k, v in fields.items():
            if k not in _FIELDS:
                raise KeyError(k)
            if k == "ip" and v and not valid_ipv4(v):
                raise ValueError("not a LAN IPv4 address: %r" % (v,))
            if k == "alt_irk" and v and not _HEX32.match(v):
                raise ValueError("not an altIRK: %r" % (v,))
            e[k] = v
        _write_registry(entries)
        return dict(e)


def note_ip(udid, ip, how):
    """Another iPhone's address, as `how` learned it; its saved port goes
    with an address that changed (iOS may give its pairing service another)."""
    with _LOCK:
        e = find(udid)
        if e is None:
            return
        if e["ip"] != ip:
            try:
                os.remove(path("device-port", udid))
            except OSError:
                pass
        remember(udid, ip=ip, ip_at=int(time.time()), how=how)


def forget(udid):
    """Another iPhone gone from the list, with its files; this iPhone is
    selected again when it was the selected one."""
    with _LOCK:
        entries = _read_registry()
        if not any(d["udid"] == udid for d in entries):
            return False
        if state.read_text(TARGET).strip() == udid:
            select("")
        _write_registry([d for d in entries if d["udid"] != udid])
        if valid_udid(udid):
            state.remove_tree(folder(udid))
        return True
