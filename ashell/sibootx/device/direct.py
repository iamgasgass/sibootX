"""Direct Connection: this iPhone's own lockdownd, reached at the iPhone's own
address on Wi-Fi or Personal Hotspot, without a loopback VPN (iLoader X's
rust-core/src/direct.rs and DirectLink.swift).

* From iOS 26.4 on lockdownd hangs up on what comes through a loopback VPN
  (lockdown.py), and iOS refuses an app's plain connection to its own address
  (EPERM). An IPv6 socket bound to the loopback interface, connected to the
  IPv4 address written in IPv6 (::ffff:192.168.1.5), is let through, and
  lockdownd takes it as a host on the network. iLoader X's tunnels on an
  iPhone15,2 on iOS 27.0.1, on Wi-Fi and with Personal Hotspot alone, opened
  this way. Every port lockdownd starts (the heartbeat, CoreDeviceProxy) is
  dialled the same (`dial`).
* It takes a pairing file with a lockdown record, which a computer makes:
  iOS lets no app make one (PairingProhibitedOverThisConnection). The record
  is kept apart (`keep`), so a pairing with Settings or a remote pairing file
  imported later doesn't lose it.
* The pairing siboot X makes with Settings, a RemotePairing one, has a way of
  its own (direct_remote.py). iOS has been seen to hang up on it at this
  iPhone's own address, so it's used only once a check has opened it.
* It goes first, for this iPhone only. Where it isn't there (no address,
  nothing answers) or doesn't open, everything goes through Loopback as
  before; one that answered without opening is left out for a while
  (`hold_off`), so that no action stops at it again.
"""

import os
import socket
import sys
import threading
import time

from .. import state
from ..log import hide, line as log
from ..pairing import identity, imported, netinfo
from . import lockdown

# How long an address has to connect, and lockdownd to answer: nothing leaves
# the iPhone, so it takes milliseconds.
LOOK_WAIT = 1.5
# How long a tunnel that didn't open keeps Direct Connection out, at the same addresses.
HOLD = 5 * 60
# Darwin's <netinet6/in6.h>; Python's socket module has no name for it.
IPV6_BOUND_IF = 125

NO_ADDRESS = ("This iPhone has no Wi-Fi or Personal Hotspot address. Join Wi-Fi, or, on mobile data, turn on Personal "
              "Hotspot with Wi-Fi left on.")
NO_ANSWER = "This iPhone doesn't answer at its own address (%s)."
UNKNOWN_FILE = ("This iPhone doesn't know the Lockdown file %s: it's for another iPhone, or this one was erased or its "
                "computers' trust reset since. Make a new one on a computer and import it.")
LOCKED = "This iPhone is locked. Unlock it, then try again."
NOT_OPENED = "This iPhone answered at its own address, but the connection didn't open (%s)."
WORKS = "Direct Connection works with the Lockdown file %s: siboot X reached this iPhone without a VPN, at %s."
NOT_LOCKDOWN = ("%s is a remote pairing file, and siboot X has one already, which Check Direct Connection tries. To use "
                "this one in its place, tap Import pairing file. Here goes a Lockdown one: on a computer, open "
                "idevice_pair, choose “Lockdown”, click “Create”, then “Save to file…”.")
THIS_IPHONE = "Direct Connection is for this iPhone: another one is reached over Wi-Fi."
NEEDS_FILE = ("This iPhone answers without a VPN. Now it needs a Lockdown pairing file: on a computer, open "
              "idevice_pair, choose “Lockdown”, click “Create”, then “Save to file…”, and import that file here.")


# --- the socket -----------------------------------------------------------------------


def _name():
    """The Lockdown file's name, which stays out of the log."""
    name = state.read_text("direct-name").strip() or "pairing file"
    hide(name)
    return name


def mapped(host):
    """`host` as an IPv6 socket takes it: 192.168.1.5 is ::ffff:192.168.1.5."""
    return host if ":" in host else "::ffff:" + host


def unconnected(timeout=None):
    """The socket `dial` connects."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        if sys.platform in ("darwin", "ios"):
            try:
                s.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, socket.if_nametoindex("lo0"))
            except (OSError, AttributeError) as e:
                # iOS has let the unbound one through too, to another port.
                log("direct: the socket isn't bound to lo0 (%s); trying without" % e)
    except BaseException:
        s.close()
        raise
    return s


def dial(address, timeout=None):
    """A connection to one of this iPhone's own addresses, in
    socket.create_connection's place."""
    host, port = address
    s = unconnected(timeout)
    try:
        s.connect((mapped(host), port))
    except BaseException:
        s.close()
        raise
    return s


# --- addresses ------------------------------------------------------------------------

_NOT_OURS = ("lo", "utun", "ipsec", "ppp", "tun", "pdp_ip", "awdl", "llw")


def hosts_among(ifaces):
    """The IPv4 addresses lockdownd may answer at among `ifaces`
    (netinfo.parse_ifconfig's), Wi-Fi's first, then Personal Hotspot's
    (bridge100): of an interface that is up on a network of its own. Not
    mobile data's, a VPN's, AirDrop's, nor a link-local one."""
    wifi, rest = [], []
    for i in ifaces:
        flags = i.get("flags") or ()
        if i["name"].startswith(_NOT_OURS) or "LOOPBACK" in flags or "POINTOPOINT" in flags or \
                (flags and "UP" not in flags):
            continue
        for e in i["inet"]:
            if not e["addr"].startswith(("127.", "0.", "169.254.")):
                (wifi if i["name"].startswith("en") else rest).append(e["addr"])
    return list(dict.fromkeys(wifi + rest))


def _mock():
    """SIBOOTX_DIRECT=host:port points at a mock lockdownd in tests."""
    host, sep, port = os.environ.get("SIBOOTX_DIRECT", "").rpartition(":")
    return (host, int(port)) if sep and port.isdigit() else None


def mocked():
    return _mock() is not None


def hosts():
    mock = _mock()
    if mock:
        return [mock[0]]
    info = netinfo.discover()
    if not info["interfaces"]:
        return [info["wifi"]["addr"]] if info["wifi"] else []      # no ifconfig: the address iOS sends from
    return hosts_among(info["interfaces"])


def port():
    mock = _mock()
    return mock[1] if mock else lockdown.PORT


def look(host):
    """None when lockdownd answers at `host`, else why not. It says who it is
    to anyone (QueryType): whether it then takes the pairing file, only a
    tunnel tells."""
    conn = None
    try:
        conn = lockdown.Conn(dial((host, port()), LOOK_WAIT))
        kind = conn.request({"Label": lockdown.LABEL, "Request": "QueryType"})
        if kind.get("Type") == "com.apple.mobile.lockdown":
            return None
        return "it isn't lockdownd (%r)" % kind.get("Type")
    except socket.timeout:
        return "no answer"
    except EOFError:
        return "it hung up"
    except (OSError, lockdown.LockdownError) as e:
        return str(e)
    finally:
        if conn is not None:
            conn.close()


# --- the lockdown record ----------------------------------------------------------------

def _path():
    return state.path("direct.plist")


def _remove(name):
    try:
        os.remove(state.path(name))
    except OSError:
        pass


def keep(data, name):
    """Keeps `data`'s lockdown record for Direct Connection; False when it
    has none. Raises lockdown.LockdownError for one that can't be used."""
    k = imported.kind_of(data)
    if not k.lockdown:
        return False
    lockdown.context(imported.parse(data))
    state.write_private(_path(), data)
    hide(name)
    state.write_private(state.path("direct-name"), os.path.basename(name or "").strip() or "pairing file")
    _remove("direct-refused")       # picked by the user: tried again, whatever was said before
    go_ahead()
    return True


def keep_imported():
    """Before the imported pairing file is replaced: its lockdown record
    stays Direct Connection's, unless it has one of its own (an import from
    before there was a Direct Connection)."""
    if os.path.isfile(_path()):
        return
    r = imported.load_record()
    if r is not None and r.lockdown is not None and not is_refused(r):
        try:
            keep(r.raw, r.imported)
        except (lockdown.LockdownError, OSError) as e:
            log("direct: the lockdown record isn't kept (%s)" % e)


def clear():
    for name in ("direct.plist", "direct-name", "direct-refused"):
        _remove(name)
    go_ahead()


def is_refused(record):
    """Whether this iPhone said it doesn't know `record` (InvalidHostID)."""
    refused = state.read_text("direct-refused").strip()
    return bool(refused) and record.lockdown is not None and record.lockdown.get("HostID") == refused


def refuse(record):
    """This iPhone doesn't know `record`, and never will: not tried again."""
    host_id = (record.lockdown or {}).get("HostID")
    if isinstance(host_id, str) and host_id:
        state.write_private(state.path("direct-refused"), host_id)


def record():
    """The PairingRecord Direct Connection opens with: the one kept for it,
    else the imported pairing file's. None without one, or once refused."""
    try:
        with open(_path(), "rb") as f:
            data = f.read()
    except OSError:
        data = b""
    k = imported.kind_of(data) if data else None
    if k is not None and k.lockdown:
        kept = identity.PairingRecord(
            None, identity.Peer(udid=k.udid),
            lockdown={key: v for key, v in imported.parse(data).items() if key not in identity.REMOTE_KEYS},
            imported=_name(), raw=data)
        if not is_refused(kept):
            return kept
    r = imported.load_record()
    return r if r is not None and r.lockdown is not None and not is_refused(r) else None


def enabled():
    """Tools › Pairing › Direct Connection. On by default: without a lockdown
    record it changes nothing."""
    return state.settings()["direct_connection"]


# --- a tunnel that didn't open ------------------------------------------------------------

_lock = threading.Lock()
_held = None        # (hosts, when, why)


def hold_off(at, why):
    global _held
    with _lock:
        _held = (list(at), time.monotonic(), why)


def go_ahead():
    global _held
    with _lock:
        _held = None


def held():
    """Why Direct Connection is left out now, or "": it answered at these
    addresses less than HOLD ago, and didn't open. A check that opens it, a
    new file or another network ends it."""
    with _lock:
        h = _held
    if h is None or time.monotonic() - h[1] >= HOLD or h[0] != hosts():
        return ""
    return h[2]


def is_locked(text):
    """The iPhone is locked, which says nothing of the file."""
    text = text.lower()
    return "passwordprotected" in text or "devicelocked" in text


def advice(text):
    """Why it didn't open, for the user."""
    return LOCKED if is_locked(text) else NOT_OPENED % text
