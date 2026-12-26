//! Where Apple keeps the daemon: inside the recovery image of a macOS
//! installer, on Apple's own download servers. A disk image is compressed in
//! blocks, and the whole file is in one: some 2 MB are downloaded, not 500.
//!
//! Every number is fixed, and the file is used only when its SHA-256 is the
//! one here: it's byte for byte the daemon Apple signed.

pub struct Source {
    /// The macOS it is of, for messages.
    pub system: &'static str,
    pub url: &'static str,
    /// The block in the image: its first byte and its length, a zlib stream.
    pub offset: u64,
    pub length: u64,
    /// The daemon in the inflated block.
    pub start: usize,
    pub size: usize,
    pub sha256: &'static str,
}

/// An inflated block's size, at most.
pub const BLOCK: usize = 16 << 20;

/// Asked in order; an identity made with one goes on with the other.
pub const SOURCES: [Source; 2] = [
    Source {
        system: "macOS 10.15",
        url: "https://swcdn.apple.com/content/downloads/26/37/001-68446/r1dbqtmf3mtpikjnd04cq31p4jk91dceh8/BaseSystem.dmg",
        offset: 382_327_272,
        length: 2_186_219,
        start: 1_462_272,
        size: 1_709_056,
        sha256: "6633b9ae42ffa4ae76d3e93fa8d4dd727b7465be24e83d460b23d79716a2b981",
    },
    Source {
        system: "macOS 10.13",
        url: "https://swcdn.apple.com/content/downloads/06/50/041-91758-A_M8T44LH2AW/b5r4og05fhbgatve4agwy4kgkzv07mdid9/BaseSystem.dmg",
        offset: 345_788_388,
        length: 2_281_694,
        start: 139_264,
        size: 1_662_880,
        sha256: "747e98ed4fe0bafaf36c1cafca852cdf76d4a79891e1cd9af5ff1c947c4f32ab",
    },
];

impl Source {
    /// The `Range` header's value.
    pub fn range(&self) -> String {
        format!("bytes={}-{}", self.offset, self.offset + self.length - 1)
    }

    /// The daemon in an inflated block; its SHA-256 is still to be checked.
    pub fn cut<'a>(&self, block: &'a [u8]) -> Option<&'a [u8]> {
        block.get(self.start..self.start + self.size)
    }
}
