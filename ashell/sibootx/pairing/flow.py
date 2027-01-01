"""One pairing run in a-Shell: announce siboot X as a pairable host through
the ways a-Shell has (announcer.py; BariStore's docs/pairing.md) and wait for
Settings to connect. The code is made when the iPhone asks for it (after
"Pair with siboot X" and the passcode), as Open Minis and rootshell did, and
shown in the page's Picture in Picture over Settings: a-Shell posts no
notifications, and the Picture in Picture is also what keeps a-Shell running
behind Settings. Up to five tries, each with a new code."""

import os
import threading
import time

from .. import ashell, state
from ..log import line as log
from . import announcer, identity, imported, ways

DISPLAY_NAME = "siboot X"
TRIES = 5
WAIT_FOR_DEVICE = 10 * 60
# The first sends happen with a-Shell in front (the tap on Pair), where iOS
# asks for Local Network access; nothing sent by then means it was refused.
LOCAL_NETWORK_WAIT = 20
CANCELLED = "Pairing cancelled."
LOCAL_NETWORK = "%s may not use the local network: turn it on in Settings › Privacy & Security › Local Network." % \
    ashell.app_name()


# iOS 27 is the first to list a pairable host (Pair with siboot X) in
# Settings; below it a pairing file made on a computer is imported
# (imported.py), for this iPhone. Another iPhone (Tools › Devices) pairs as
# ever, or takes a RemotePairing file.
SELF_PAIRING_IOS = (27, 0)
# From iOS 26.4 on lockdownd hangs up on the loopback (device/lockdown.py).
LOCKDOWN_CLOSED_IOS = (26, 4)
REMOTE, LOCKDOWN = "RemotePairing", "lockdown"


def _this_iphone(udid):
    """Whether `udid` (None: the selected iPhone) is this iPhone ("")."""
    if udid is None:
        from .. import devices
        udid = devices.current()
    return not udid


def record_path(udid=None):
    """The selected iPhone's pairing file (devices.path), or `udid`'s."""
    from .. import devices
    return devices.path("pairing.plist", udid)


def load_record(udid=None):
    """The pairing siboot X connects with to the selected iPhone (or
    `udid`'s): its own pairing.plist; for this iPhone, without one, a
    pairing file imported from Files (imported.py). None without either."""
    try:
        with open(record_path(udid), "rb") as f:
            own = identity.PairingRecord.from_bytes(f.read())
    except OSError:
        own = None
    if own is not None or not _this_iphone(udid):
        return own
    return imported.load_record()


def can_self_pair():
    """Whether Settings lists Pair with siboot X on this iPhone: iOS 27 and
    later. When iOS can't be told, yes, as before there was an import."""
    v = ashell.ios_version()
    return v is None or v >= SELF_PAIRING_IOS


def lockdown_works():
    """Whether lockdownd still takes a connection through the loopback: below
    iOS 26.4 (SideInstaller's lockdownWorksOverLoopback). No when iOS can't
    be told."""
    v = ashell.ios_version()
    return v is not None and v < LOCKDOWN_CLOSED_IOS


def routes(record):
    """The ways `record` opens a tunnel, the likeliest first: RemotePairing
    with its RemotePairing keys, lockdown with a lockdown record (an imported
    file, this iPhone's); with both, lockdown first below iOS 26.4, where
    lockdownd still takes the loopback (SideInstaller's
    DeviceConnection.connect)."""
    out = [REMOTE] if record.host is not None else []
    if record.lockdown is not None:
        out.insert(0 if lockdown_works() else len(out), LOCKDOWN)
    return out


def import_file(data, name):
    """Makes a pairing file from Files the pairing siboot X connects with to
    this iPhone, in place of the one before (its own too); its
    imported.Kind. Raises ValueError when it isn't a pairing file."""
    from ..device import direct
    direct.keep_imported()
    k = imported.save(data, name)
    try:
        os.remove(record_path(""))
    except OSError:
        pass
    return k


def forget():
    """No pairing left for this iPhone: siboot X's own, an imported file and
    Direct Connection's."""
    from ..device import direct
    direct.clear()
    for f in (record_path(""), state.path("device-port"), state.path("direct-remote"), state.path("direct-remote-port")):
        try:
            os.remove(f)
        except OSError:
            pass
    imported.clear()


class Failed(Exception):
    pass


def run(on_event, cancelled=None, target=None, where=None, other=False):
    """Pairs; the PairingRecord, with `ip`: where the device connected from.
    `target`: another iPhone's address, announced to as well. `other`:
    another iPhone pairs, so every address of the subnet is announced to
    too (ways.OTHER). `where(record,
    ip)`: the file the record is kept in (the selected iPhone's by
    default). `on_event(kind, value)`: ("waiting", None),
    ("code", (code, attempt)), ("wrong", tries_left), ("paired", name),
    ("suspended", seconds): iOS stopped a-Shell that long (no Picture in
    Picture played), announced again since. `cancelled` (an Event): the
    page's Cancel, within a second."""
    done = threading.Event()
    seen = {"wrong": 0}

    def on_state(st, text):
        if st == "announcing":
            on_event("waiting", None)
        elif st == "code":
            on_event("code", (text, ann.tries))
        elif st == "wrong":
            seen["wrong"] += 1
            on_event("wrong", TRIES - seen["wrong"])
            if seen["wrong"] >= TRIES:
                done.set()
        elif st in ("paired", "failed", "stopped"):
            done.set()

    ann = announcer.Announcer(state.home(), DISPLAY_NAME, ways.DEFAULT, on_state=on_state,
                              on_log=lambda line: log("pair: %s" % line),
                              on_suspend=lambda seconds: on_event("suspended", int(seconds)), target=target,
                              other=other)
    if not ann.start():
        raise Failed(_why(ann.error))
    try:
        started = time.monotonic()
        while not done.wait(1):
            if cancelled is not None and cancelled.is_set():
                raise Failed(CANCELLED)
            waited = time.monotonic() - started
            if waited > LOCAL_NETWORK_WAIT and ann.state == "announcing" and not ann.sent_once:
                log("pair: nothing could be sent (%s): no Local Network access" % "; ".join(
                    w.last_error for w in ann.ways if w.last_error))
                raise Failed(LOCAL_NETWORK)
            if waited > WAIT_FOR_DEVICE and ann.state == "announcing":
                raise Failed("Settings did not connect within 10 minutes")
        if ann.state == "paired" and ann.record:
            record = ann.record
            record.ip = ann.peer_ip
            kept = where(record, record.ip) if where else record_path()
            state.write_private(kept, record.to_xml())
            if os.path.abspath(kept) == os.path.abspath(record_path("")):
                # This iPhone paired with itself: that replaces a file imported before
                # (its lockdown record stays, for Direct Connection).
                from ..device import direct
                direct.keep_imported()
                imported.clear()
            on_event("paired", record.peer.name)
            return record
        if seen["wrong"] >= TRIES:
            raise Failed("Pairing failed: the code didn't match five times. It's the code siboot X shows, not this "
                         "iPhone's passcode.")
        raise Failed(_why(ann.error) if ann.error else "pairing stopped")
    finally:
        ann.stop()


def _why(error):
    if "Wi-Fi" in error:
        return "Pairing needs Wi-Fi: join Wi-Fi and try again."
    return error
