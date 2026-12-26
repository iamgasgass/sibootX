"""What the daemon's imports answer: the little of macOS it needs to start,
take a request and keep its files. Anything else stops it with a message."""

import bisect
import struct

from .files import ENOENT, GID, UID, Errno, Files
from .x86 import M8, Fault

PID = 1234
IMPORTS = 0x7F0000000000    # where calls to the imports lead, 16 bytes apart: outside the memory, which ends a run
RETURN = 0x7EFF00000000     # where a call the host starts returns to

# The guest's own values, by symbol. Each is a cell that points to 32 bytes.
VALUES = frozenset((
    "stack_chk_guard", "kCFAllocatorDefault", "kCFAllocatorNull", "kCFBooleanFalse", "kCFBooleanTrue",
    "kCFErrorDomainOSStatus", "kCFRunLoopCommonModes", "kCFURLFileSecurityKey", "kCFURLIsDirectoryKey",
    "kCFURLIsHiddenKey", "kCFURLTypeIdentifierKey", "kUTTypePlainText", "CFConstantStringClassReference",
    "mach_task_self_", "bootstrap_port", "NDR_record", "NSConcreteStackBlock", "NSConcreteGlobalBlock"))

# Imports whose answer never changes.
CONSTANTS = {"fchmod": 0, "fcntl": 0, "lockf": 0, "umask": 0o22, "getuid": UID, "audit_token_to_euid": UID,
             "getpid": PID, "getenv": 0, "kqueue": 0x40, "kevent": 0, "CFFileDescriptorGetNativeDescriptor": 0x40,
             "CFNumberGetTypeID": 22, "CFStringGetTypeID": 7, "CFDictionaryGetTypeID": 18, "CFGetTypeID": 1,
             "CFFileSecuritySetMode": 1, "CFURLSetResourcePropertyForKey": 1, "CSBackupSetItemExcluded": 1}
CONSTANTS.update(dict.fromkeys((
    "ptrace", "signal", "notify_post", "sched_yield", "pthread_set_qos_class_self_np", "pthread_rwlock_init",
    "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "pthread_rwlock_destroy",
    "xpc_transaction_begin", "xpc_transaction_end", "mach_msg_destroy", "CFMachPortInvalidate", "CFRunLoopAddSource",
    "CFRunLoopStop", "CFFileDescriptorEnableCallBacks", "CFFileDescriptorInvalidate", "CFErrorGetCode",
    "CFErrorGetDomain", "CFDictionaryGetValue", "CFNumberGetValue", "CSBackupIsItemExcluded"), 0))
OPAQUE = frozenset(("CFMachPortCreateRunLoopSource", "CFFileDescriptorCreate", "CFFileDescriptorCreateRunLoopSource",
                    "CFRunLoopGetMain", "CFRunLoopGetCurrent"))

# The caller the daemon is told of: a process of the user's.
AUDIT_TOKEN = (UID, UID, GID, UID, GID, PID, 100000, 1)


class Heap:
    """First fit over a sorted list of the free ranges."""

    def __init__(self, start, size):
        self.free, self.used = [(start, size)], {}

    def allocate(self, size, align=16):
        """Where, or None when there's no room."""
        size = max(size, 1) + 15 & ~15
        for i, (at, room) in enumerate(self.free):
            start = -(-at // align) * align
            lost = start - at
            if room - lost < size:
                continue
            self.free[i:i + 1] = [f for f in ((at, lost), (start + size, room - lost - size)) if f[1]]
            self.used[start] = size
            return start
        return None

    def release(self, at):
        size = self.used.pop(at, None)
        if size is None:
            return False
        i = bisect.bisect(self.free, (at, 0))
        if i < len(self.free) and at + size == self.free[i][0]:
            size += self.free.pop(i)[1]
        if i > 0 and sum(self.free[i - 1]) == at:
            at, before = self.free.pop(i - 1)
            size, i = size + before, i - 1
        self.free.insert(i, (at, size))
        return True


class System:
    """`now`: a function giving seconds and microseconds since 1970;
    `random`: one giving n random bytes; `host`: the machine's UUID."""

    def __init__(self, machine, heap, values, random, host, now):
        self.m, self.heap, self.values, self.random, self.host, self.now = machine, heap, values, random, host, now
        self.names, self.numbers, self.cells, self.objects, self.files = [], {}, {}, {}, Files()
        self.errno, self.listener, self.waiting, self.reply = 0, None, False, None

    # ---- The guest's memory

    def view(self, at, n):
        """`n` bytes at `at`, to read or to fill; no longer than the guest's memory."""
        o = at - self.m.base
        if o < 0 or n < 0 or o + n > self.m.size:
            raise Fault("the daemon passed a bad pointer (%#x)" % at)
        return memoryview(self.m.mem)[o:o + n]

    def get(self, at, form="<Q"):
        return struct.unpack(form, self.view(at, struct.calcsize(form)))[0]

    def put(self, at, v, form="<Q"):
        self.view(at, struct.calcsize(form))[:] = struct.pack(form, v)

    def text(self, at):
        o = at - self.m.base
        end = self.m.mem.find(b"\0", o, o + 1025) if o >= 0 else -1
        if end < 0:
            raise Fault("the daemon passed a bad path")
        return self.m.mem[o:end].decode("utf-8", "replace")

    def allocate(self, size, align=16):
        """Cleared memory, or 0."""
        at = self.heap.allocate(size, align)
        if at is None:
            return 0
        size = self.heap.used[at]
        self.view(at, size)[:] = bytes(size)
        return at

    def _value(self, n):
        at, end = self.values
        if at + n > end:
            raise Fault("no room for the daemon's values")
        self.values = (at + (n + 15 & ~15), end)
        return at

    def address(self, symbol):
        """What a bind to `symbol` points to."""
        name = symbol.lstrip("_")
        if name in VALUES:
            if name not in self.cells:
                cell, target = self._value(16), self._value(32)
                # The canary, two ports, and the data representation MIG compares.
                self.put(cell, {"stack_chk_guard": int.from_bytes(self.random(8), "little") & ~0xFF,
                                "mach_task_self_": 0x103, "bootstrap_port": 0x707,
                                "NDR_record": 0x100000000}.get(name, target))
                self.cells[name] = cell
            return self.cells[name]
        if name not in self.numbers:
            self.numbers[name] = len(self.names)
            self.names.append(name)
        return IMPORTS + 16 * self.numbers[name]

    def _constant(self, name):
        return self.get(self.cells[name]) if name in self.cells else 0

    def _object(self, o):
        at = self.allocate(32)
        if not at:
            raise Fault("the daemon is out of memory")
        self.objects[at] = o
        return at

    # ---- Calls

    def call(self, ip):
        """Answers the import at `ip`; where the guest goes on."""
        index, odd = divmod(ip - IMPORTS, 16)
        if odd or not 0 <= index < len(self.names):
            raise Fault("the daemon jumped to %#x" % ip)
        name, r = self.names[index], self.m.r
        if name == "CFRunLoopRun":      # started: the daemon is ready
            self.waiting = True
            return RETURN
        if name in CONSTANTS:
            answer = CONSTANTS[name]
        else:
            try:
                answer = self._answer(name, (r[7], r[6], r[2], r[1], r[8], r[9]))
            except Errno as e:
                if self.errno:
                    self.put(self.errno, e.code, "<I")
                answer = M8
        r[0] = answer
        r[4] += 8
        return self.get(r[4] - 8)

    def _answer(self, name, a):
        if name in OPAQUE:
            return self._object(None)
        # ---- Memory
        if name == "malloc":
            return self.allocate(a[0])
        if name == "CFAllocatorAllocate":
            return self.allocate(a[1])
        if name in ("free", "mig_deallocate", "munmap"):
            self.heap.release(a[0])
            return 0
        if name in ("CFAllocatorDeallocate", "vm_deallocate"):
            self.heap.release(a[1])
            return 0
        if name == "vm_allocate":
            at = self.allocate(a[2] + 4095 & ~4095, 4096)
            if not at:
                return 3
            self.put(a[1], at)
            return 0
        if name == "mmap":
            at = self.allocate(a[1] + 4095 & ~4095, 4096)
            if not at:
                raise Errno(12)
            return at
        # ---- Files
        if name == "error":
            self.errno = self.errno or self._value(16)
            return self.errno
        if name == "open":
            return self.files.open(self.text(a[0]), a[1])
        if name == "close":
            self.files.close(a[0])
            return 0
        if name == "read":
            data = self.files.read(a[0], min(a[2], 1 << 22))
            self.view(a[1], len(data))[:] = data
            return len(data)
        if name == "write":
            self.files.write(a[0], self.view(a[1], a[2]))
            return a[2]
        if name == "ftruncate":
            self.files.truncate(a[0], a[1])
            return 0
        if name == "mkdir":
            self.files.make_folder(self.text(a[0]))
            return 0
        if name == "unlink":
            self.files.remove(self.text(a[0]))
            return 0
        if name == "chmod":
            if not self.files.exists(self.text(a[0])):
                raise Errno(ENOENT)
            return 0
        if name in ("lstat$INODE64", "stat$INODE64", "fstat$INODE64"):
            s = self.files.stat_open(a[0]) if name[0] == "f" else self.files.stat(self.text(a[0]))
            self.view(a[1], len(s))[:] = s
            return 0
        if name == "statfs$INODE64":
            s = bytearray(2168)
            # 4096-byte blocks, on the disk `stat` names, and hfs.
            struct.pack_into("<I", s, 0, 4096)
            struct.pack_into("<I", s, 48, 0x01000004)
            s[72:75] = b"hfs"
            self.view(a[1], len(s))[:] = s
            return 0
        # ---- The process and the machine
        if name == "arc4random":
            return int.from_bytes(self.random(4), "little")
        if name == "gettimeofday":
            if a[0]:
                seconds, micros = self.now()
                self.put(a[0], seconds)
                self.put(a[0] + 8, micros)
            return 0
        if name == "gethostuuid":
            self.view(a[0], 16)[:] = self.host
            return 0
        if name == "audit_token_to_au32":
            # The last two outputs are on the stack, after the return address and the token.
            sp = self.m.r[4] + 40
            for to, v in zip(a + (self.get(sp), self.get(sp + 8)), AUDIT_TOKEN):
                if to:
                    self.put(to, v, "<I")
            return 0
        if name == "stack_chk_fail":
            raise Fault("the daemon's stack was overwritten")
        # ---- Its Mach service
        if name == "bootstrap_check_in":
            self.put(a[2], 0x1103, "<I")
            return 0
        if name == "CFMachPortCreateWithPort":
            self.listener = (a[2], self.get(a[3] + 8) if a[3] else 0)
            return self._object(None)
        if name == "mach_msg":
            # MIG's reply: a descriptor of the data, outside the message.
            if not a[1] & 1:
                raise Fault("the daemon asked for a message")
            if not self.get(a[0], "<I") >> 31:
                raise Fault("the daemon refused the request (%d)" % self.get(a[0] + 0x20, "<i"))
            at = self.get(a[0] + 0x1C)
            self.reply = bytes(self.view(at, self.get(a[0] + 0x28, "<I")))
            if self.get(a[0] + 0x24, "<B"):
                self.heap.release(at)
            return 0
        # ---- CoreFoundation
        if name == "CFRelease":
            if a[0] in self.objects:
                del self.objects[a[0]]
                self.heap.release(a[0])
            return 0
        if name == "CFDataCreateWithBytesNoCopy":
            return self._object(bytes(self.view(a[1], a[2])))
        if name == "CFPropertyListCreateWithData":
            if self.objects.get(a[1]) != b"":
                raise Fault("the daemon has a property list to read")
            return 0
        if name == "CFURLCreateFromFileSystemRepresentation":
            return self._object(bytes(self.view(a[1], min(a[2], 1024))).decode("utf-8", "replace"))
        if name == "CFURLCopyResourcePropertyForKey":
            path = self.objects.get(a[0])
            if not isinstance(path, str):
                raise Fault("the daemon passed a bad URL")
            if a[1] == self._constant("kCFURLIsDirectoryKey"):
                v = self._constant("kCFBooleanTrue" if self.files.is_folder(path) else "kCFBooleanFalse")
            elif a[1] == self._constant("kCFURLIsHiddenKey"):
                v = self._constant("kCFBooleanFalse")
            else:
                v = self._object(None)
            self.put(a[2], v)
            return 1
        raise Fault("the daemon needs %s" % name)
