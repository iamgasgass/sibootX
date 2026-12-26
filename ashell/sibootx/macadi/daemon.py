"""Apple's ADI daemon, started and asked: the requests AuthKit makes of it."""

import os
import struct
import threading
import time

from . import macho, system
from .files import Errno
from .x86 import Fault, Machine

# The guest's memory, from where executables are linked.
BASE = 0x100000000
VALUES = BASE + 0x400000
HEAP = VALUES + 0x10000
STACK = HEAP + 0x400000
END = STACK + 0x100000

STATE = "/var/db/fpsd/adi/adi.pb"       # where the daemon keeps the identity
PATH = b"/System/Library/PrivateFrameworks/CoreADI.framework/adid\0"
BUDGET = 300_000_000                    # instructions: more than any call takes, so that one that goes wrong ends

NO_ACCOUNT = struct.pack(">q", -2)      # the identity of no account in particular, as a sign-in uses
IS_PROVISIONED, START, FINISH, CANCEL = 0xB0EDA7AF, 0x716BD86C, 0x0B2B3196, 0x55A637C0
ONE_TIME_PASSWORD, SYNCHRONIZE, ERASE = 0xCFE0B46A, 0xA54951EC, 0x7715488C
GET_ROUTING, SET_ROUTING = 0x85FE63B0, 0x632B8D6E
NOT_PROVISIONED = -45061                # ADI's answer for a machine Apple hasn't provisioned


class AdiError(Exception):
    """`status`: ADI's own, or 0 when the daemon or the interpreter failed."""

    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


def _clock():
    t = time.time_ns() // 1000
    return t // 1000000, t % 1000000


# The machine is kept between identities: what it has decoded is most of the
# time a request takes, and is the same for the same daemon.
_machines = {}
_lock = threading.Lock()


def _with_length(data):
    return struct.pack(">I", len(data)) + data


class _Reply:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        self.at += n
        if self.at > len(self.data):
            raise AdiError("the ADI daemon's answer is cut short")
        return self.data[self.at - n:self.at]

    def number(self, form=">I"):
        return struct.unpack(form, self.take(struct.calcsize(form)))[0]

    def vector(self):
        return self.take(self.number())


class Adi:
    """The daemon in `binary`, for one identity. `host`: the machine's UUID,
    16 bytes, which its state is tied to; `state`: what `state()` gave last
    time. Used in a `with`, for as short as possible: the daemon's memory is
    one, and another identity waits for it."""

    def __init__(self, binary, host, state=None, random=os.urandom, now=_clock):
        self.binary, self.host, self.saved, self.random, self.now = binary, host, state, random, now

    def __enter__(self):
        _lock.acquire()
        try:
            self._start()
        except (Fault, Errno, ValueError) as e:
            _lock.release()
            raise AdiError("the ADI daemon didn't start: %s" % e) from e
        except BaseException:
            _lock.release()
            raise
        return self

    def __exit__(self, *_):
        self.machine.mem[:] = bytes(self.machine.size)
        _lock.release()

    def _start(self):
        key = hash(bytes(self.binary))
        self.machine = m = _machines.get(key)
        if m is None:
            _machines.clear()
            m = self.machine = _machines[key] = Machine(BASE, END - BASE)
        m.reset()
        image = macho.Image(self.binary)
        self.system = s = system.System(m, system.Heap(HEAP, STACK - HEAP), (VALUES, HEAP), self.random, self.host,
                                        self.now)
        for g in image.segments:
            if g.name == "__PAGEZERO" or g.size == 0:
                continue
            if g.address < BASE or g.address + g.size > VALUES:
                raise ValueError("the daemon is linked elsewhere")
            s.view(g.address, g.file_size)[:] = self.binary[g.offset:g.offset + g.file_size]
        if self.saved:
            s.files.restore(STATE, self.saved)
        for address, symbol, addend in image.binds:
            s.put(address, s.address(symbol) + addend & 0xFFFFFFFFFFFFFFFF)
        # argv: the daemon's path, and the end.
        name, argv = s.allocate(len(PATH)), s.allocate(32)
        s.view(name, len(PATH))[:] = PATH
        s.put(argv, name)
        self._run(image.entry, 1, argv, argv + 8, argv + 8)
        if not s.waiting or s.listener is None:
            raise ValueError("it ended before it listened")

    def _run(self, at, *args):
        """Calls the guest's function at `at`, on a stack of its own."""
        r = self.machine.r
        r[4] = END - 72
        self.system.put(r[4], system.RETURN)
        r[7], r[6], r[2], r[1] = args
        end = self.machine.count + BUDGET
        while True:
            at = self.machine.run(at, end - self.machine.count)
            if at == system.RETURN:
                return
            at = self.system.call(at)

    def state(self):
        """The identity as the daemon keeps it (some 650 bytes), to be saved after every request."""
        return bytes(self.system.files.files.get(STATE) or b"") or None

    def request(self, data):
        """One MIG request (routine 1200): `data` in, the daemon's bytes out."""
        s = self.system
        body, message = s.allocate(len(data), 4096), s.allocate(256)
        if not body or not message:
            raise AdiError("the ADI daemon is out of memory")
        s.view(body, len(data))[:] = data
        # The header, with where the reply goes; memory outside the message, the receiver's to free;
        # NDR's little-endian; and the trailer, with who sent it.
        m = s.view(message, 256)
        struct.pack_into("<6I", m, 0, 0x80001112, 0x38, 0x1203, 0x1103, 0, 1200)
        struct.pack_into("<IQII", m, 0x18, 1, body, 0x01000101, len(data))
        struct.pack_into("<II", m, 0x30, 1, len(data))
        struct.pack_into("<I", m, 0x3C, 0x34)
        struct.pack_into("<10I", m, 0x44, system.UID, system.GID, *system.AUDIT_TOKEN)
        s.reply = None
        callback, info = s.listener
        try:
            self._run(callback, 0x1103, message, 0x38, info)
        except Fault as e:
            raise AdiError("the ADI daemon failed: %s" % e) from e
        finally:
            s.heap.release(message)
        if s.reply is None:
            raise AdiError("the ADI daemon didn't answer")
        return s.reply

    # ---- AuthKit's requests

    def _call(self, code, body=b""):
        r = _Reply(self.request(struct.pack(">III", 1, code, 1) + body))
        status = r.number(">i")
        if status:
            raise AdiError("ADI answered %d" % status, status)
        return r

    def is_provisioned(self):
        try:
            self._call(IS_PROVISIONED, NO_ACCOUNT)
            return True
        except AdiError as e:
            if e.status == NOT_PROVISIONED:
                return False
            raise

    def start_provisioning(self, spim):
        """From Apple's `spim`: the `cpim` to answer with, and the session to finish."""
        r = self._call(START, NO_ACCOUNT + _with_length(spim))
        return r.vector(), r.number()

    def finish_provisioning(self, session, ptm, tk):
        self._call(FINISH, struct.pack(">I", session) + _with_length(ptm) + _with_length(tk))

    def cancel_provisioning(self, session):
        self._call(CANCEL, struct.pack(">I", session))

    def passwords(self):
        """`X-Apple-I-MD-M` and `X-Apple-I-MD`, before Base64."""
        r = self._call(ONE_TIME_PASSWORD, NO_ACCOUNT)
        machine = r.vector()
        return machine, r.vector()

    def synchronize(self, sim):
        """Applies what Apple sends as X-Apple-I-MD-DATA (hsc 434); new passwords are asked for next."""
        self._call(SYNCHRONIZE, NO_ACCOUNT + _with_length(sim))

    def erase(self):
        """Forgets the identity: it has to be provisioned again."""
        self._call(ERASE, NO_ACCOUNT)

    def routing(self):
        """`X-Apple-I-MD-RINFO`."""
        return self._call(GET_ROUTING, NO_ACCOUNT).number(">Q")

    def set_routing(self, routing):
        self._call(SET_ROUTING, NO_ACCOUNT + struct.pack(">Q", routing))
