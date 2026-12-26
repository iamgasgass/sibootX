"""The daemon's disk: a few small files in memory, nothing of the device's.
A refusal is an `Errno`."""

import struct

ENOENT, EBADF, EEXIST, EISDIR, EINVAL, EMFILE, ENOSPC = 2, 9, 17, 21, 22, 24, 28
O_CREAT, O_TRUNC, O_EXCL = 0x200, 0x400, 0x800
LARGEST, MOST = 1 << 20, 64
UID, GID = 501, 20      # the user the daemon is asked to run for, and as


class Errno(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _parent(path):
    return path.rsplit("/", 1)[0] or "/"


def _clean(path):
    """`path` without doubled or trailing slashes; EINVAL when it isn't absolute or goes up."""
    parts = path.split("/")
    if not path.startswith("/") or len(path) > 1024 or ".." in parts:
        raise Errno(EINVAL)
    return "/" + "/".join(p for p in parts if p not in ("", "."))


class Files:
    def __init__(self):
        self.files, self.opened, self.next = {}, {}, 3
        self.folders = {"/", "/Users", "/Users/Shared", "/tmp", "/var", "/var/db", "/var/db/fpsd", "/private",
                        "/private/var", "/private/var/db", "/private/var/db/fpsd"}

    def restore(self, path, data):
        """Puts a saved file back, with the folders above it."""
        path = _clean(path)
        if len(data) > LARGEST or len(self.files) >= MOST:
            raise Errno(ENOSPC)
        up = _parent(path)
        while up != "/":
            self.folders.add(up)
            up = _parent(up)
        self.files[path] = bytearray(data)

    def open(self, path, flags):
        path = _clean(path)
        if path in self.folders:
            if flags & 3:
                raise Errno(EISDIR)
        elif path in self.files:
            if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL:
                raise Errno(EEXIST)
            if flags & O_TRUNC:
                self.files[path].clear()
        else:
            if not flags & O_CREAT or _parent(path) not in self.folders:
                raise Errno(ENOENT)
            if len(self.files) >= MOST:
                raise Errno(ENOSPC)
            self.files[path] = bytearray()
        if len(self.opened) >= MOST:
            raise Errno(EMFILE)
        self.next += 1
        self.opened[self.next - 1] = [path, 0, flags]
        return self.next - 1

    def close(self, fd):
        if self.opened.pop(fd, None) is None:
            raise Errno(EBADF)

    def _open(self, fd, refused):
        o = self.opened.get(fd)
        if o is None or refused(o[2] & 3):
            raise Errno(EBADF)
        return o

    def read(self, fd, n):
        o = self._open(fd, lambda mode: mode == 1)
        if o[0] not in self.files:
            raise Errno(EISDIR)
        data = bytes(self.files[o[0]][o[1]:o[1] + n])
        o[1] += len(data)
        return data

    def _written(self, fd):
        o = self._open(fd, lambda mode: mode == 0)
        if o[0] not in self.files:
            raise Errno(EBADF)
        return o, self.files[o[0]]

    def write(self, fd, data):
        o, held = self._written(fd)
        end = o[1] + len(data)
        if end > LARGEST:
            raise Errno(ENOSPC)
        if len(held) < o[1]:
            held.extend(bytes(o[1] - len(held)))
        held[o[1]:end] = data
        o[1] = end

    def truncate(self, fd, n):
        _, held = self._written(fd)
        if n > LARGEST:
            raise Errno(ENOSPC)
        del held[n:]
        held.extend(bytes(n - len(held)))

    def make_folder(self, path):
        path = _clean(path)
        if self.exists(path):
            raise Errno(EEXIST)
        if _parent(path) not in self.folders:
            raise Errno(ENOENT)
        if len(self.folders) >= MOST:
            raise Errno(ENOSPC)
        self.folders.add(path)

    def remove(self, path):
        if self.files.pop(_clean(path), None) is None:
            raise Errno(ENOENT)

    def exists(self, path):
        try:
            path = _clean(path)
        except Errno:
            return False
        return path in self.files or path in self.folders

    def is_folder(self, path):
        return self.exists(path) and _clean(path) in self.folders

    def stat(self, path):
        """macOS's `struct stat` (64-bit inodes)."""
        path = _clean(path)
        folder = path in self.folders
        if not folder and path not in self.files:
            raise Errno(ENOENT)
        size = 0 if folder else len(self.files[path])
        # A number of its own for each path, the same one every time.
        inode = 0xCBF29CE484222325
        for b in path.encode():
            inode = (inode ^ b) * 0x100000001B3 & 0xFFFFFFFFFFFFFFFF
        s = bytearray(144)
        struct.pack_into("<IHHQII", s, 0, 0x01000004, 0o040755 if folder else 0o100644, 2 if folder else 1,
                         inode & 0xFFFFFF | 0x1000000, UID, GID)
        struct.pack_into("<QQI", s, 96, size, (size + 511) // 512, 4096)
        return s

    def stat_open(self, fd):
        return self.stat(self._open(fd, lambda mode: False)[0])
