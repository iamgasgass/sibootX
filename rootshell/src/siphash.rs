//! SipHash-2-4 (Aumasson & Bernstein, public domain algorithm), and the
//! authTag an iPhone publishes in its `_remotepairing._tcp` TXT record. The
//! identifier that record publishes is opaque: neither the UDID nor the
//! identifier pairing gave. The iPhone proves who it is to the hosts paired
//! with it through authTag, SipHash-2-4 keyed with the altIRK it sent in
//! pair-setup, over that identifier (pymobiledevice3's
//! _match_remote_pair_record, jkcoxson/idevice's
//! PeerDevice::validate_auth_tag). The a-Shell build's pairing/siphash.py.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut v = [
        k0 ^ 0x736f6d6570736575,
        k1 ^ 0x646f72616e646f6d,
        k0 ^ 0x6c7967656e657261,
        k1 ^ 0x7465646279746573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = (data.len() as u64 & 0xff) << 56;
    for (i, byte) in chunks.remainder().iter().enumerate() {
        last |= (*byte as u64) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// The 6-byte authTag: SipHash-2-4(key=altIRK, msg=identifier), its 8-byte
/// little-endian result's first six bytes in reverse order.
pub fn auth_tag(alt_irk: &[u8; 16], identifier: &str) -> [u8; 6] {
    let tag = siphash24(alt_irk, identifier.as_bytes()).to_le_bytes();
    core::array::from_fn(|i| tag[5 - i])
}

/// Whether `tag` (base64, as the TXT record has it) is the one the iPhone
/// holding `alt_irk` publishes for `identifier`.
pub fn auth_tag_matches(alt_irk: &[u8], identifier: &str, tag: &str) -> bool {
    let Ok(irk) = <&[u8; 16]>::try_from(alt_irk) else { return false };
    if identifier.is_empty() || tag.is_empty() {
        return false;
    }
    let Ok(raw) = B64.decode(tag) else { return false };
    if raw.len() != 6 {
        return false;
    }
    // Every byte compared, whatever the first that differs.
    raw.iter().zip(auth_tag(irk, identifier)).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    /// The a-Shell build's test: an authTag made and checked; a wrong key,
    /// identifier or tag, or a tag that isn't base64 or six bytes, is not it.
    #[test]
    fn the_auth_tag() {
        let k: [u8; 16] = core::array::from_fn(|i| i as u8);
        let i = "5A7B2C9D-1E3F-4A5B-8C7D-9E0F1A2B3C4D";
        assert_eq!(B64.encode(super::auth_tag(&k, i)), "FOfW5DSk");
        assert!(super::auth_tag_matches(&k, i, "FOfW5DSk"));
        // jkcoxson/idevice's test vector (peer_device.rs): an iPhone's altIRK, identifier and authTag.
        let irk = B64.decode("Mgp6ZGPzXM2ku9br46vsiw==").unwrap();
        assert!(super::auth_tag_matches(&irk, "2BE6E510-0325-4365-923E-B14C6F57DB3A", "kXjlTr2l"));
        let other = [b'x'; 16];
        let seven = B64.encode(b"1234567");
        for (irk, ident, t) in [(&other[..], i, "FOfW5DSk"), (&k[..], "5A7B2C9D-1E3F-4A5B-8C7D-9E0F1A2B3C4D0", "FOfW5DSk"),
                                (&k[..], i, "FOfW5DSl"), (&k[..], i, "not base64!"), (&k[..], i, ""), (&k[..], "", "FOfW5DSk"),
                                (&k[..15], i, "FOfW5DSk"), (&[][..], i, "FOfW5DSk"), (&k[..], i, seven.as_str())] {
            assert!(!super::auth_tag_matches(irk, ident, t), "{ident} {t}");
        }
    }

    #[test]
    fn reference_vector() {
        // Appendix A of the SipHash paper: key 00..0f, message 00..0e.
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0..15).collect();
        assert_eq!(super::siphash24(&key, &msg), 0xa129ca6149be45e5);
    }
}
