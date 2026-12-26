'use strict';
// Where Apple keeps the daemon: inside the recovery image of a macOS
// installer, on Apple's own download servers. A disk image is compressed in
// blocks, and the whole file is in one: some 2 MB are downloaded, not 500.
// Every number is fixed, and the file is used only when its SHA-256 is the one
// here: it's byte for byte the daemon Apple signed. Port of
// ashell/sibootx/macadi/source.py.

const nodeCrypto = require('crypto');
const zlib = require('zlib');

const BLOCK = 16 << 20;     // an inflated block's size, at most

/** `offset`, `length`: the block in the image, a zlib stream; `start`, `size`: the daemon in the inflated block. */
class Source {
  constructor(system, url, offset, length, start, size, sha256) { Object.assign(this, { system, url, offset, length, start, size, sha256 }); }

  range() { return `bytes=${this.offset}-${this.offset + this.length - 1}`; }

  checked(daemon) {
    return daemon.length === this.size && nodeCrypto.createHash('sha256').update(daemon).digest('hex') === this.sha256;
  }

  /** The daemon in the downloaded block; throws when it isn't Apple's. */
  cut(block) {
    let inflated;
    try { inflated = zlib.inflateSync(block, { maxOutputLength: BLOCK }); } catch (e) { throw new Error(`the download is damaged (${e.message})`); }
    const daemon = Buffer.from(inflated.subarray(this.start, this.start + this.size));
    if (!this.checked(daemon)) throw new Error("the download isn't the file expected (its SHA-256 differs)");
    return daemon;
  }
}

// Asked in order; an identity made with one goes on with the other.
const SOURCES = [
  new Source('macOS 10.15', 'https://swcdn.apple.com/content/downloads/26/37/001-68446/' +
    'r1dbqtmf3mtpikjnd04cq31p4jk91dceh8/BaseSystem.dmg', 382327272, 2186219, 1462272, 1709056,
  '6633b9ae42ffa4ae76d3e93fa8d4dd727b7465be24e83d460b23d79716a2b981'),
  new Source('macOS 10.13', 'https://swcdn.apple.com/content/downloads/06/50/041-91758-A_M8T44LH2AW/' +
    'b5r4og05fhbgatve4agwy4kgkzv07mdid9/BaseSystem.dmg', 345788388, 2281694, 139264, 1662880,
  '747e98ed4fe0bafaf36c1cafca852cdf76d4a79891e1cd9af5ff1c947c4f32ab'),
];

module.exports = { Source, SOURCES };
