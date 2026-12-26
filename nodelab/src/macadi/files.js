'use strict';
// The daemon's disk: a few small files in memory, nothing of the device's. A
// refusal is an `Errno`. Bytes are Uint8Arrays. Port of ashell/sibootx/macadi/files.py.

const ENOENT = 2, EBADF = 9, EEXIST = 17, EISDIR = 21, EINVAL = 22, EMFILE = 24, ENOSPC = 28;
const O_CREAT = 0x200, O_TRUNC = 0x400, O_EXCL = 0x800;
const LARGEST = 1 << 20, MOST = 64;
const UID = 501, GID = 20;      // the user the daemon is asked to run for, and as

class Errno extends Error { constructor(code) { super('errno ' + code); this.code = code; } }

const parent = path => path.slice(0, path.lastIndexOf('/')) || '/';

/** `path` without doubled or trailing slashes; EINVAL when it isn't absolute or goes up. */
function clean(path) {
  const parts = path.split('/');
  if (!path.startsWith('/') || path.length > 1024 || parts.includes('..')) throw new Errno(EINVAL);
  return '/' + parts.filter(p => p && p !== '.').join('/');
}

class Files {
  constructor() {
    this.files = new Map(); this.opened = new Map(); this.next = 3;
    this.folders = new Set(['/', '/Users', '/Users/Shared', '/tmp', '/var', '/var/db', '/var/db/fpsd', '/private',
      '/private/var', '/private/var/db', '/private/var/db/fpsd']);
  }

  /** Puts a saved file back, with the folders above it. */
  restore(path, data) {
    path = clean(path);
    if (data.length > LARGEST || this.files.size >= MOST) throw new Errno(ENOSPC);
    for (let up = parent(path); up !== '/'; up = parent(up)) this.folders.add(up);
    this.files.set(path, Uint8Array.from(data));
  }

  open(path, flags) {
    path = clean(path);
    if (this.folders.has(path)) {
      if (flags & 3) throw new Errno(EISDIR);
    } else if (this.files.has(path)) {
      if ((flags & (O_CREAT | O_EXCL)) === (O_CREAT | O_EXCL)) throw new Errno(EEXIST);
      if (flags & O_TRUNC) this.files.set(path, new Uint8Array(0));
    } else {
      if (!(flags & O_CREAT) || !this.folders.has(parent(path))) throw new Errno(ENOENT);
      if (this.files.size >= MOST) throw new Errno(ENOSPC);
      this.files.set(path, new Uint8Array(0));
    }
    if (this.opened.size >= MOST) throw new Errno(EMFILE);
    this.opened.set(this.next, { path, at: 0, mode: flags & 3 });
    return this.next++;
  }

  close(fd) { if (!this.opened.delete(fd)) throw new Errno(EBADF); }

  file(fd, refused) {
    const o = this.opened.get(fd);
    if (!o || o.mode === refused) throw new Errno(EBADF);
    return o;
  }

  read(fd, n) {
    const o = this.file(fd, 1);
    if (!this.files.has(o.path)) throw new Errno(EISDIR);
    const data = this.files.get(o.path).slice(o.at, o.at + n);
    o.at += data.length;
    return data;
  }

  written(fd) {
    const o = this.file(fd, 0);
    if (!this.files.has(o.path)) throw new Errno(EBADF);
    return o;
  }

  /** The file's bytes in a buffer of `n`, zeros after its end. */
  sized(path, n) {
    const out = new Uint8Array(n);
    out.set(this.files.get(path).subarray(0, n));
    this.files.set(path, out);
    return out;
  }

  write(fd, data) {
    const o = this.written(fd), end = o.at + data.length;
    if (end > LARGEST) throw new Errno(ENOSPC);
    this.sized(o.path, Math.max(end, this.files.get(o.path).length)).set(data, o.at);
    o.at = end;
  }

  truncate(fd, n) {
    const o = this.written(fd);
    if (!(n >= 0 && n <= LARGEST)) throw new Errno(ENOSPC);
    this.sized(o.path, n);
  }

  makeFolder(path) {
    path = clean(path);
    if (this.exists(path)) throw new Errno(EEXIST);
    if (!this.folders.has(parent(path))) throw new Errno(ENOENT);
    if (this.folders.size >= MOST) throw new Errno(ENOSPC);
    this.folders.add(path);
  }

  remove(path) { if (!this.files.delete(clean(path))) throw new Errno(ENOENT); }

  exists(path) {
    try { path = clean(path); } catch (e) { return false; }
    return this.files.has(path) || this.folders.has(path);
  }

  isFolder(path) { return this.exists(path) && this.folders.has(clean(path)); }

  /** macOS's `struct stat` (64-bit inodes). */
  stat(path) {
    path = clean(path);
    const folder = this.folders.has(path);
    if (!folder && !this.files.has(path)) throw new Errno(ENOENT);
    const size = folder ? 0 : this.files.get(path).length;
    // A number of its own for each path, the same one every time.
    let inode = 0xCBF29CE484222325n;
    for (let i = 0; i < path.length; i++) inode = (inode ^ BigInt(path.charCodeAt(i))) * 0x100000001B3n & 0xFFFFFFFFFFFFFFFFn;
    const out = new Uint8Array(144), s = new DataView(out.buffer);
    s.setUint32(0, 0x01000004, true);
    s.setUint16(4, folder ? 0o040755 : 0o100644, true);
    s.setUint16(6, folder ? 2 : 1, true);
    s.setBigUint64(8, inode & 0xFFFFFFn | 0x1000000n, true);
    s.setUint32(16, UID, true);
    s.setUint32(20, GID, true);
    s.setBigUint64(96, BigInt(size), true);
    s.setBigUint64(104, BigInt(Math.floor((size + 511) / 512)), true);
    s.setUint32(112, 4096, true);
    return out;
  }

  statOpen(fd) { return this.stat(this.file(fd, -1).path); }
}

module.exports = { Files, Errno, ENOENT, UID, GID };
