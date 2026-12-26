"""Where Apple keeps the daemon: inside the recovery image of a macOS
installer, on Apple's own download servers. A disk image is compressed in
blocks, and the whole file is in one: some 2 MB are downloaded, not 500.
Every number is fixed, and the file is used only when its SHA-256 is the one
here: it's byte for byte the daemon Apple signed."""

import hashlib
import zlib

BLOCK = 16 << 20        # an inflated block's size, at most


class Source:
    """`offset`, `length`: the block in the image, a zlib stream; `start`,
    `size`: the daemon in the inflated block."""

    def __init__(self, system, url, offset, length, start, size, sha256):
        self.system, self.url, self.offset, self.length = system, url, offset, length
        self.start, self.size, self.sha256 = start, size, sha256

    def range(self):
        return "bytes=%d-%d" % (self.offset, self.offset + self.length - 1)

    def checked(self, daemon):
        return len(daemon) == self.size and hashlib.sha256(daemon).hexdigest() == self.sha256

    def cut(self, block):
        """The daemon in the downloaded block; ValueError when it isn't Apple's."""
        try:
            inflated = zlib.decompressobj().decompress(block, BLOCK)
        except zlib.error as e:
            raise ValueError("the download is damaged (%s)" % e) from e
        daemon = inflated[self.start:self.start + self.size]
        if not self.checked(daemon):
            raise ValueError("the download isn't the file expected (its SHA-256 differs)")
        return daemon


# Asked in order; an identity made with one goes on with the other.
SOURCES = (
    Source("macOS 10.15", "https://swcdn.apple.com/content/downloads/26/37/001-68446/"
           "r1dbqtmf3mtpikjnd04cq31p4jk91dceh8/BaseSystem.dmg", 382327272, 2186219, 1462272, 1709056,
           "6633b9ae42ffa4ae76d3e93fa8d4dd727b7465be24e83d460b23d79716a2b981"),
    Source("macOS 10.13", "https://swcdn.apple.com/content/downloads/06/50/041-91758-A_M8T44LH2AW/"
           "b5r4og05fhbgatve4agwy4kgkzv07mdid9/BaseSystem.dmg", 345788388, 2281694, 139264, 1662880,
           "747e98ed4fe0bafaf36c1cafca852cdf76d4a79891e1cd9af5ff1c947c4f32ab"),
)
