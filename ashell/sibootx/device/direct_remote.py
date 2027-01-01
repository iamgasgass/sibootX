"""Direct Connection with the RemotePairing record: the pairing siboot X made
with Settings (or a remote pairing file imported), opened at this iPhone's own
address, without a VPN (iLoader X's DirectLink.swift, `remotePairing` route).

The RemotePairing service's port is dialled as lockdownd's is (direct.dial),
then it goes as through Loopback: the handshake, pair-verify, createListener
and the tunnel in TLS-PSK, whose port is dialled the same way.

iOS has been seen to hang up on a connection that comes from the iPhone
itself at its first message, before it reads anything of the file. So this
way changes nothing until Check Direct Connection has opened it with the very
record in use (`opens`): it goes first then, with the Lockdown file behind
it, and is left again once it stops opening (`forget`). The record itself is
never touched: through Loopback it works as ever."""

import os
import threading
import time

from .. import state
from ..log import line as log
from . import direct, session

# What came of a try.
OPENED, TURNED_AWAY, NOT_OPENED, NOT_ACCEPTED, LOCKED, NOT_REACHED = (
    "opened", "turned away", "not opened", "not accepted", "locked", "not reached")
# Its service answered, and the record opened nothing.
STOPPED = (TURNED_AWAY, NOT_OPENED, NOT_ACCEPTED)
# Of two addresses', the one that says more.
_FURTHEST = (LOCKED, NOT_OPENED, NOT_ACCEPTED, TURNED_AWAY, NOT_REACHED)

WORKS = ("Direct Connection works with the Remote pairing file: siboot X reached this iPhone without a VPN, at %s. It "
         "goes first from now on.")
NOTES = {
    OPENED: "The Remote pairing file opened it too, and goes first from now on.",
    TURNED_AWAY: "Remote pairing file: iOS closed the connection before reading it, as it does when the iPhone connects "
                 "to itself. The file still works through Loopback.",
    NOT_OPENED: "Remote pairing file: the pairing service answered, but the connection didn't open (%s).",
    NOT_ACCEPTED: "Remote pairing file: the pairing service answered, and doesn't know this file.",
    LOCKED: "Remote pairing file: this iPhone is locked.",
    NOT_REACHED: "Remote pairing file: not tried, because this iPhone's pairing service didn't answer.",
}
HAS_ONE = "The pairing siboot X uses has a Remote pairing record already, and it stays. Check Direct Connection tries it."
MADE = ("The pairing file holds a Remote pairing record too now: it works through Loopback and for your apps. Check Direct "
        "Connection tries it without a VPN.")
# How long the service has to answer the handshake.
ANSWER_WAIT = 3
ASK_EVERY = 60


def note(outcome, why=""):
    """An outcome in the user's words."""
    text = NOTES[outcome]
    return text % why if "%s" in text else text


def further(outcome, than):
    return _FURTHEST.index(outcome) < _FURTHEST.index(than)


# --- the record it opened with ------------------------------------------------------------


def _key(record):
    return record.host.public_key().hex() if record is not None and record.host is not None else ""


def opens(record):
    """Whether a check opened Direct Connection with this very record: another
    one, from pairing again or an import, is checked anew."""
    key = _key(record)
    return bool(key) and state.read_text("direct-remote").strip() == key


def remember(record):
    state.write_private(state.path("direct-remote"), _key(record))


def forget():
    """Left out until a check opens it again."""
    try:
        os.remove(state.path("direct-remote"))
    except OSError:
        pass


# --- where the service listens --------------------------------------------------------------


def _saved_port():
    try:
        p = int(state.read_text("direct-remote-port").strip())
        return p if 0 < p < 65536 else None
    except ValueError:
        return None


def ports():
    """Where it was last, where Loopback found it, and its usual port. It
    moves with a restart."""
    known = (_saved_port(), session._saved_port(""), session.PAIRING_PORT)
    return list(dict.fromkeys(p for p in known if p))


_lock = threading.Lock()
_asked = None       # when this iPhone was last asked for the port without a check


def _due():
    """Once a minute at most: the port moves only with a restart."""
    global _asked
    with _lock:
        now = time.monotonic()
        if _asked is not None and now - _asked < ASK_EVERY:
            return False
        _asked = now
        return True


def find(host, search=None, knock=True, follow=False):
    """(port, ANSWERED) where the RemotePairing service answers at `host`, or
    (None, what it did instead): HUNG_UP when a port that takes the
    connection closes it at the first message. `follow`: where it isn't at a
    port known, this iPhone's own mDNS is asked. `search`: a check, which also
    asks this iPhone's own mDNS for the port and then, when that says nothing,
    knocks on every dynamic port; told how far it is (0-100). Not `knock`: that
    last part is left out, done at another of its addresses, where the same
    service listens."""
    tried, hung, said = [], [], session.SILENT

    def answers(port):
        tried.append(port)
        what = session.ask(host, port, ANSWER_WAIT, direct.dial)
        if what == session.HUNG_UP:
            hung.append(port)
        if search is not None and (what != session.REFUSED or len(tried) <= 4):
            log("direct: the pairing port %d at %s: %s" % (port, host, what))
        return what

    def found(port):
        if port != _saved_port():
            try:
                state.write_private(state.path("direct-remote-port"), str(port))
            except OSError:
                pass
        return port, session.ANSWERED

    for port in ports():
        said = answers(port)
        if said == session.ANSWERED:
            return found(port)
    if search is not None or (follow and not hung and _due()):
        advertised = session.advertised_ports()
        log("direct: this iPhone advertises its pairing service on %s" % (
            ", ".join(map(str, advertised)) or "no port"))
        for port in advertised:
            if port not in tried:
                said = answers(port)
                if said == session.ANSWERED:
                    return found(port)
        if search is not None and not advertised and knock:
            rest = [p for p in range(session.PAIRING_PORT + 1, 65536) if p not in tried and p != direct.port()]
            try:
                port = session._sweep(rest, search, host=host, asked=answers)
            except session.NoRoute:
                port = None
            log("direct: searched %d ports at %s: %s" % (len(rest), host, port or "none is the pairing service"))
            if port:
                return found(port)
    return None, session.HUNG_UP if hung else said


def outcome_of(error):
    """What a tunnel that didn't open says (session's errors): (outcome, why)."""
    if isinstance(error, session.NotPaired):
        return NOT_ACCEPTED, ""
    why = str(error)
    return (LOCKED if direct.is_locked(why) else NOT_OPENED), why
