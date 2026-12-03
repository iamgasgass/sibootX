"""PNG without Pillow, for a-Shell mini: its Python has `cryptography` but not
Pillow, which only the full a-Shell ships (holzschu/a-shell, read
2026-12-01: mini's Python is python-stdlib and python-mini, full a-Shell's
adds python-full). What siboot X needs of pictures there: an app icon the
user chose (the page sends it as a square PNG, 512 px, drawn on white)
checked, and made into the icon files signing puts in the app; Apple's CgBI
PNGs in an IPA (icons.uncrush) made plain. 8-bit PNGs, not interlaced: grey,
RGB, grey and alpha, RGBA (what browsers' canvases and Xcode write)."""

import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}
MOST = 2048


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def size_of(data):
    """(width, height) from a PNG's header, or None."""
    if len(data) < 24 or data[:8] != SIGNATURE or data[12:16] != b"IHDR":
        return None
    return struct.unpack_from(">II", data, 16)


def decode(data):
    """(width, height, RGB bytes) of an 8-bit, not interlaced PNG, alpha
    put over white (iOS shows an icon's see-through parts black). Raises
    ValueError."""
    if data[:8] != SIGNATURE:
        raise ValueError("not a PNG")
    at, ihdr, idat = 8, None, bytearray()
    while at + 8 <= len(data):
        n = struct.unpack_from(">I", data, at)[0]
        kind, body = data[at + 4:at + 8], data[at + 8:at + 8 + n]
        if len(body) != n:
            raise ValueError("a cut PNG")
        if kind == b"IHDR":
            ihdr = body
        elif kind == b"IDAT":
            idat += body
        elif kind == b"IEND":
            break
        at += 12 + n
    if ihdr is None or len(ihdr) != 13:
        raise ValueError("a PNG without its header")
    width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", ihdr)
    if depth != 8 or color not in CHANNELS or interlace:
        raise ValueError("only 8-bit PNGs that are not interlaced")
    if not (0 < width <= MOST and 0 < height <= MOST):
        raise ValueError("too big")
    channels = CHANNELS[color]
    stride = width * channels
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as e:
        raise ValueError("damaged: %s" % e)
    if len(raw) != (stride + 1) * height:
        raise ValueError("damaged: wrong size")
    pixels = unfilter(raw, stride, height, channels)
    return width, height, to_rgb(pixels, channels)


def unfilter(raw, stride, height, bpp):
    """The rows of a PNG's image data with their filters undone."""
    out = bytearray(stride * height)
    prior = bytearray(stride)
    for y in range(height):
        at = y * (stride + 1)
        kind, row = raw[at], bytearray(raw[at + 1:at + 1 + stride])
        if kind == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 255
        elif kind == 2:
            row = bytearray((a + b) & 255 for a, b in zip(row, prior))
        elif kind == 3:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prior[i]) >> 1)) & 255
        elif kind == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prior[i]
                c = prior[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                row[i] = (row[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif kind != 0:
            raise ValueError("damaged: filter %d" % kind)
        out[y * stride:(y + 1) * stride] = row
        prior = row
    return out


def to_rgb(pixels, channels):
    if channels == 3:
        return bytes(pixels)
    if channels == 1:
        out = bytearray(len(pixels) * 3)
        out[0::3] = out[1::3] = out[2::3] = pixels
        return bytes(out)
    grey, alpha = channels == 2, pixels[channels - 1::channels]
    rgb = bytearray(len(alpha) * 3)
    for c in range(3):
        values = pixels[0::2] if grey else pixels[c::4]
        rgb[c::3] = bytes((v * a + 255 * (255 - a) + 127) // 255 for v, a in zip(values, alpha))
    return bytes(rgb)


def encode(width, height, rgb):
    """An RGB PNG (8-bit, no filters)."""
    stride = width * 3
    rows = b"".join(b"\0" + rgb[y * stride:(y + 1) * stride] for y in range(height))
    return SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")


def square(width, height, rgb):
    """The middle square of an RGB picture: (side, RGB bytes)."""
    side = min(width, height)
    left, top = (width - side) // 2, (height - side) // 2
    out = bytearray()
    for y in range(top, top + side):
        at = (y * width + left) * 3
        out += rgb[at:at + side * 3]
    return side, bytes(out)


def resized(side, rgb, size):
    """A square RGB picture of `side` px made `size` px: averaged down by a
    whole factor first, then sampled bilinearly (fine for icons)."""
    k = max(1, side // size)
    if k > 1:
        small = side // k
        out = bytearray(small * small * 3)
        n = k * k
        for y in range(small):
            for x in range(small):
                for c in range(3):
                    total = 0
                    for dy in range(k):
                        at = ((y * k + dy) * side + x * k) * 3 + c
                        total += sum(rgb[at:at + k * 3:3])
                    out[(y * small + x) * 3 + c] = (total + n // 2) // n
        side, rgb = small, bytes(out)
    if side == size:
        return rgb
    out = bytearray(size * size * 3)
    scale = side / size
    for y in range(size):
        fy = max(0.0, (y + 0.5) * scale - 0.5)
        y0 = min(int(fy), side - 1)
        y1, wy = min(y0 + 1, side - 1), fy - int(fy)
        for x in range(size):
            fx = max(0.0, (x + 0.5) * scale - 0.5)
            x0 = min(int(fx), side - 1)
            x1, wx = min(x0 + 1, side - 1), fx - int(fx)
            for c in range(3):
                a = rgb[(y0 * side + x0) * 3 + c] * (1 - wx) + rgb[(y0 * side + x1) * 3 + c] * wx
                b = rgb[(y1 * side + x0) * 3 + c] * (1 - wx) + rgb[(y1 * side + x1) * 3 + c] * wx
                out[(y * size + x) * 3 + c] = int(a * (1 - wy) + b * wy + 0.5)
    return bytes(out)
