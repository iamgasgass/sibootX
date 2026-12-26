"""Reads a thin x86-64 executable: its segments, entry point and binds. Only
what a daemon built before chained fixups has."""

import struct

M8 = 0xFFFFFFFFFFFFFFFF
LIMIT = 1 << 16


class Segment:
    def __init__(self, name, address, size, offset, file_size):
        self.name, self.address, self.size, self.offset, self.file_size = name, address, size, offset, file_size


def _part(d, at, n):
    if at < 0 or at + n > len(d):
        raise ValueError("truncated Mach-O")
    return d[at:at + n]


class _Stream:
    def __init__(self, d):
        self.d, self.at = d, 0

    def byte(self):
        if self.at >= len(self.d):
            raise ValueError("truncated bind stream")
        self.at += 1
        return self.d[self.at - 1]

    def leb(self, signed=False):
        v = shift = 0
        while True:
            b = self.byte()
            v |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return (v - (1 << shift) if signed and b & 0x40 else v) & M8
            if shift > 63:
                raise ValueError("oversized LEB128")


class Image:
    """`binds`: (address, symbol, addend)."""

    def __init__(self, d):
        self.segments, self.binds, entry, streams = [], [], None, []
        head = struct.unpack("<8I", _part(d, 0, 32))
        if head[0] != 0xFEEDFACF or head[1] != 0x01000007 or head[3] != 2:
            raise ValueError("not an x86-64 executable")
        at = 32
        for _ in range(head[4]):
            kind, size = struct.unpack("<II", _part(d, at, 8))
            if size < 8:
                raise ValueError("bad load command")
            if kind == 0x19:
                name, address, room, offset, file_size = struct.unpack("<16s4Q", _part(d, at + 8, 48))
                _part(d, offset, file_size)
                if file_size > room:
                    raise ValueError("bad segment")
                self.segments.append(Segment(name.split(b"\0")[0].decode("latin-1"), address, room, offset, file_size))
            elif kind in (0x22, 0x80000022):
                for offset, lazy in ((16, False), (24, False), (32, True)):
                    streams.append((_part(d, *struct.unpack("<II", _part(d, at + offset, 8))), lazy))
            elif kind == 0x80000028:
                entry = struct.unpack("<Q", _part(d, at + 8, 8))[0]
            elif kind == 0x80000034:
                raise ValueError("chained fixups aren't supported")
            at += size
        text = next((s for s in self.segments if s.name == "__TEXT"), None)
        if text is None or entry is None:
            raise ValueError("no entry point")
        self.entry = text.address + entry & M8
        for stream, lazy in streams:
            self._bind(_Stream(stream), lazy)

    def _bind(self, s, lazy):
        address, addend, symbol = None, 0, ""
        while s.at < len(s.d):
            b = s.byte()
            op, low = b & 0xF0, b & 0x0F
            if op == 0x00:
                if lazy:
                    continue
                return
            if op in (0x10, 0x30, 0x50):
                continue
            if op == 0x20:
                s.leb()
            elif op == 0x40:
                end = s.d.find(b"\0", s.at)
                if end < 0:
                    raise ValueError("unterminated symbol")
                symbol, s.at = s.d[s.at:end].decode("latin-1"), end + 1
            elif op == 0x60:
                addend = s.leb(True)
            elif op == 0x70:
                if low >= len(self.segments):
                    raise ValueError("bad bind segment")
                address = self.segments[low].address + s.leb() & M8
            elif op == 0x80:
                by = s.leb()
                address = None if address is None else address + by & M8
            else:
                if op == 0x90:
                    times, step = 1, 8
                elif op == 0xA0:
                    times, step = 1, s.leb() + 8
                elif op == 0xB0:
                    times, step = 1, low * 8 + 8
                elif op == 0xC0:
                    times = s.leb()
                    step = s.leb() + 8
                else:
                    raise ValueError("unknown bind opcode")
                for _ in range(times):
                    if address is None:
                        raise ValueError("bind without a segment")
                    if len(self.binds) >= LIMIT:
                        raise ValueError("too many binds")
                    self.binds.append((address, symbol, addend))
                    address = address + step & M8
