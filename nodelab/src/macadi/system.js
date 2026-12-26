'use strict';
// What the daemon's imports answer: the little of macOS it needs to start,
// take a request and keep its files. Anything else stops it with a message.
// Port of ashell/sibootx/macadi/system.py.

const { Files, Errno, ENOENT, UID, GID } = require('./files');
const { Fault, M8 } = require('./x86');

const PID = 1234;
const IMPORTS = 0x7F0000000000;     // where calls to the imports lead, 16 bytes apart: outside the memory, which ends a run
const RETURN = 0x7EFF00000000;      // where a call the host starts returns to

// The guest's own values, by symbol. Each is a cell that points to 32 bytes.
const VALUES = new Set(['stack_chk_guard', 'kCFAllocatorDefault', 'kCFAllocatorNull', 'kCFBooleanFalse', 'kCFBooleanTrue',
  'kCFErrorDomainOSStatus', 'kCFRunLoopCommonModes', 'kCFURLFileSecurityKey', 'kCFURLIsDirectoryKey', 'kCFURLIsHiddenKey',
  'kCFURLTypeIdentifierKey', 'kUTTypePlainText', 'CFConstantStringClassReference', 'mach_task_self_', 'bootstrap_port',
  'NDR_record', 'NSConcreteStackBlock', 'NSConcreteGlobalBlock']);

// Imports whose answer never changes.
const CONSTANTS = new Map(Object.entries({ fchmod: 0, fcntl: 0, lockf: 0, umask: 0o22, getuid: UID, audit_token_to_euid: UID,
  getpid: PID, getenv: 0, kqueue: 0x40, kevent: 0, CFFileDescriptorGetNativeDescriptor: 0x40, CFNumberGetTypeID: 22,
  CFStringGetTypeID: 7, CFDictionaryGetTypeID: 18, CFGetTypeID: 1, CFFileSecuritySetMode: 1, CFURLSetResourcePropertyForKey: 1,
  CSBackupSetItemExcluded: 1 }));
for (const name of ['ptrace', 'signal', 'notify_post', 'sched_yield', 'pthread_set_qos_class_self_np', 'pthread_rwlock_init',
  'pthread_rwlock_rdlock', 'pthread_rwlock_wrlock', 'pthread_rwlock_unlock', 'pthread_rwlock_destroy', 'xpc_transaction_begin',
  'xpc_transaction_end', 'mach_msg_destroy', 'CFMachPortInvalidate', 'CFRunLoopAddSource', 'CFRunLoopStop',
  'CFFileDescriptorEnableCallBacks', 'CFFileDescriptorInvalidate', 'CFErrorGetCode', 'CFErrorGetDomain', 'CFDictionaryGetValue',
  'CFNumberGetValue', 'CSBackupIsItemExcluded']) CONSTANTS.set(name, 0);
const OPAQUE = new Set(['CFMachPortCreateRunLoopSource', 'CFFileDescriptorCreate', 'CFFileDescriptorCreateRunLoopSource',
  'CFRunLoopGetMain', 'CFRunLoopGetCurrent']);

// The caller the daemon is told of: a process of the user's.
const AUDIT_TOKEN = [UID, UID, GID, UID, GID, PID, 100000, 1];

const letters = b => { let s = ''; for (const c of b) s += String.fromCharCode(c); return s; };
const up = (n, to) => Math.ceil(n / to) * to;

/** First fit over a sorted list of the free ranges. */
class Heap {
  constructor(start, size) { this.free = [[start, size]]; this.used = new Map(); }

  /** Where, or null when there's no room. */
  allocate(size, align = 16) {
    size = up(Math.max(size, 1), 16);
    for (let i = 0; i < this.free.length; i++) {
      const [at, room] = this.free[i], start = up(at, align), lost = start - at;
      if (!(room - lost >= size)) continue;
      this.free.splice(i, 1, ...[[at, lost], [start + size, room - lost - size]].filter(f => f[1]));
      this.used.set(start, size);
      return start;
    }
    return null;
  }

  release(at) {
    let size = this.used.get(at);
    if (size === undefined) return;
    this.used.delete(at);
    let i = this.free.findIndex(f => f[0] > at);
    if (i < 0) i = this.free.length;
    if (i < this.free.length && at + size === this.free[i][0]) size += this.free.splice(i, 1)[0][1];
    if (i > 0 && this.free[i - 1][0] + this.free[i - 1][1] === at) {
      const [before, n] = this.free.splice(--i, 1)[0];
      at = before; size += n;
    }
    this.free.splice(i, 0, [at, size]);
  }
}

/** `now`: a function giving seconds and microseconds since 1970; `random`: one giving n random bytes, a new
 *  Uint8Array; `host`: the
 *  machine's UUID. */
class System {
  constructor(machine, heap, values, random, host, now) {
    Object.assign(this, { m: machine, heap, values, random, host, now });
    this.names = []; this.numbers = new Map(); this.cells = new Map(); this.objects = new Map(); this.files = new Files();
    this.errno = 0; this.listener = null; this.waiting = false; this.reply = null;
  }

  // ---- The guest's memory

  /** Where the `n` bytes at `at` are. */
  place(at, n) {
    const o = at - this.m.base;
    if (!(o >= 0 && n >= 0 && o + n <= this.m.size)) throw new Fault(`the daemon passed a bad pointer (0x${at.toString(16)})`);
    return o;
  }

  /** `n` bytes at `at`, to read or to fill. */
  view(at, n) { const o = this.place(at, n); return this.m.mem.subarray(o, o + n); }

  get(at) { return this.m.d.getBigUint64(this.place(at, 8), true); }
  pointer(at) { return Number(this.get(at)); }
  get32(at) { return this.m.d.getUint32(this.place(at, 4), true); }
  put(at, v) { this.m.d.setBigUint64(this.place(at, 8), BigInt(v), true); }
  put32(at, v) { this.m.d.setUint32(this.place(at, 4), v, true); }

  /** A path or a name, a character for each byte. */
  text(at) {
    const o = at - this.m.base;
    const end = o >= 0 && o < this.m.size ? this.m.mem.indexOf(0, o) : -1;
    if (end < 0 || end - o > 1024) throw new Fault('the daemon passed a bad path');
    return letters(this.view(at, end - o));
  }

  /** Cleared memory, or 0. */
  allocate(size, align = 16) {
    const at = this.heap.allocate(size, align);
    if (at === null) return 0;
    this.view(at, this.heap.used.get(at)).fill(0);
    return at;
  }

  value(n) {
    const [at, end] = this.values;
    if (at + n > end) throw new Fault("no room for the daemon's values");
    this.values = [at + up(n, 16), end];
    return at;
  }

  /** What a bind to `symbol` points to. */
  address(symbol) {
    const name = symbol.replace(/^_+/, '');
    if (VALUES.has(name)) {
      if (!this.cells.has(name)) {
        const cell = this.value(16), target = this.value(32);
        // The canary, two ports, and the data representation MIG compares.
        const own = { mach_task_self_: 0x103, bootstrap_port: 0x707, NDR_record: 0x100000000 }[name] || target;
        this.put(cell, name === 'stack_chk_guard' ? new DataView(this.random(8).buffer).getBigUint64(0, true) & ~0xFFn : own);
        this.cells.set(name, cell);
      }
      return this.cells.get(name);
    }
    if (!this.numbers.has(name)) { this.numbers.set(name, this.names.length); this.names.push(name); }
    return IMPORTS + 16 * this.numbers.get(name);
  }

  constant(name) { return this.cells.has(name) ? this.pointer(this.cells.get(name)) : 0; }

  object(o) {
    const at = this.allocate(32);
    if (!at) throw new Fault('the daemon is out of memory');
    this.objects.set(at, o);
    return at;
  }

  random32() { return new DataView(this.random(4).buffer).getUint32(0, true); }

  // ---- Calls

  /** Answers the import at `ip`; where the guest goes on. */
  call(ip) {
    const index = (ip - IMPORTS) / 16;
    if (!Number.isInteger(index) || index < 0 || index >= this.names.length) throw new Fault(`the daemon jumped to 0x${ip.toString(16)}`);
    const name = this.names[index], r = this.m.r;
    if (name === 'CFRunLoopRun') { this.waiting = true; return RETURN; }      // started: the daemon is ready
    let answer = CONSTANTS.get(name);
    if (answer === undefined) {
      try { answer = this.answer(name, [r[7], r[6], r[2], r[1], r[8], r[9]].map(Number)); } catch (e) {
        if (!(e instanceof Errno)) throw e;
        if (this.errno) this.put32(this.errno, e.code);
        answer = M8;
      }
    }
    r[0] = BigInt(answer);
    r[4] += 8n;
    return this.pointer(Number(r[4]) - 8);
  }

  answer(name, a) {
    if (OPAQUE.has(name)) return this.object(null);
    let at;
    switch (name) {
      // ---- Memory
      case 'malloc': return this.allocate(a[0]);
      case 'CFAllocatorAllocate': return this.allocate(a[1]);
      case 'free': case 'mig_deallocate': case 'munmap': this.heap.release(a[0]); return 0;
      case 'CFAllocatorDeallocate': case 'vm_deallocate': this.heap.release(a[1]); return 0;
      case 'vm_allocate':
        at = this.allocate(up(a[2], 4096), 4096);
        if (!at) return 3;
        this.put(a[1], at);
        return 0;
      case 'mmap':
        at = this.allocate(up(a[1], 4096), 4096);
        if (!at) throw new Errno(12);
        return at;
      // ---- Files
      case 'error': this.errno = this.errno || this.value(16); return this.errno;
      case 'open': return this.files.open(this.text(a[0]), a[1] % 0x100000000);
      case 'close': this.files.close(a[0]); return 0;
      case 'read': {
        const data = this.files.read(a[0], Math.min(a[2], 1 << 22));
        this.view(a[1], data.length).set(data);
        return data.length;
      }
      case 'write': this.files.write(a[0], this.view(a[1], a[2])); return a[2];
      case 'ftruncate': this.files.truncate(a[0], a[1]); return 0;
      case 'mkdir': this.files.makeFolder(this.text(a[0])); return 0;
      case 'unlink': this.files.remove(this.text(a[0])); return 0;
      case 'chmod': if (!this.files.exists(this.text(a[0]))) throw new Errno(ENOENT); return 0;
      case 'lstat$INODE64': case 'stat$INODE64': case 'fstat$INODE64': {
        const s = name[0] === 'f' ? this.files.statOpen(a[0]) : this.files.stat(this.text(a[0]));
        this.view(a[1], s.length).set(s);
        return 0;
      }
      case 'statfs$INODE64': {
        const out = new Uint8Array(2168), s = new DataView(out.buffer);
        // 4096-byte blocks, on the disk `stat` names, and hfs.
        s.setUint32(0, 4096, true);
        s.setUint32(48, 0x01000004, true);
        out.set([0x68, 0x66, 0x73], 72);
        this.view(a[1], out.length).set(out);
        return 0;
      }
      // ---- The process and the machine
      case 'arc4random': return this.random32();
      case 'gettimeofday':
        if (a[0]) { const [seconds, micros] = this.now(); this.put(a[0], seconds); this.put(a[0] + 8, micros); }
        return 0;
      case 'gethostuuid': this.view(a[0], 16).set(this.host); return 0;
      case 'audit_token_to_au32': {
        // The last two outputs are on the stack, after the return address and the token.
        const sp = Number(this.m.r[4]) + 40;
        [...a, this.pointer(sp), this.pointer(sp + 8)].forEach((to, i) => { if (to) this.put32(to, AUDIT_TOKEN[i]); });
        return 0;
      }
      case 'stack_chk_fail': throw new Fault("the daemon's stack was overwritten");
      // ---- Its Mach service
      case 'bootstrap_check_in': this.put32(a[2], 0x1103); return 0;
      case 'CFMachPortCreateWithPort': this.listener = [a[2], a[3] ? this.pointer(a[3] + 8) : 0]; return this.object(null);
      case 'mach_msg':
        // MIG's reply: a descriptor of the data, outside the message.
        if (!(a[1] % 2)) throw new Fault('the daemon asked for a message');
        if (!(this.get32(a[0]) >>> 31)) throw new Fault(`the daemon refused the request (${this.get32(a[0] + 0x20) | 0})`);
        at = this.pointer(a[0] + 0x1C);
        this.reply = this.view(at, this.get32(a[0] + 0x28)).slice();
        if (this.view(a[0] + 0x24, 1)[0]) this.heap.release(at);
        return 0;
      // ---- CoreFoundation
      case 'CFRelease': if (this.objects.delete(a[0])) this.heap.release(a[0]); return 0;
      case 'CFDataCreateWithBytesNoCopy': return this.object(this.view(a[1], a[2]).slice());
      case 'CFPropertyListCreateWithData': {
        const data = this.objects.get(a[1]);
        if (!(data instanceof Uint8Array) || data.length) throw new Fault('the daemon has a property list to read');
        return 0;
      }
      case 'CFURLCreateFromFileSystemRepresentation': return this.object(letters(this.view(a[1], Math.min(a[2], 1024))));
      case 'CFURLCopyResourcePropertyForKey': {
        const path = this.objects.get(a[0]);
        if (typeof path !== 'string') throw new Fault('the daemon passed a bad URL');
        let v;
        if (a[1] === this.constant('kCFURLIsDirectoryKey')) v = this.constant(this.files.isFolder(path) ? 'kCFBooleanTrue' : 'kCFBooleanFalse');
        else if (a[1] === this.constant('kCFURLIsHiddenKey')) v = this.constant('kCFBooleanFalse');
        else v = this.object(null);
        this.put(a[2], v);
        return 1;
      }
      default: throw new Fault('the daemon needs ' + name);
    }
  }
}

module.exports = { System, Heap, IMPORTS, RETURN, AUDIT_TOKEN, UID, GID };
