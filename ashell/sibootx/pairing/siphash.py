"""SipHash-2-4 (Aumasson & Bernstein, public domain algorithm), and the
`authTag` an iPhone publishes in its `_remotepairing._tcp` TXT record.

The `identifier` that record publishes is opaque: neither the UDID nor the
identifier pairing gave. The iPhone proves who it is to the hosts paired
with it through `authTag`, SipHash-2-4 keyed with the `altIRK` it sent in
pair-setup, over that identifier (pymobiledevice3's
`_match_remote_pair_record`, jkcoxson/idevice's
`PeerDevice::validate_auth_tag`). A pairable host publishes its own the
same way (identity.HostIdentity.auth_tag)."""

import base64
import binascii
import hmac

_M = 0xFFFFFFFFFFFFFFFF


def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & _M


def siphash24(key, data):
    k0 = int.from_bytes(key[:8], "little")
    k1 = int.from_bytes(key[8:16], "little")
    v0 = k0 ^ 0x736F6D6570736575
    v1 = k1 ^ 0x646F72616E646F6D
    v2 = k0 ^ 0x6C7967656E657261
    v3 = k1 ^ 0x7465646279746573

    def rnd(v0, v1, v2, v3):
        v0 = (v0 + v1) & _M
        v1 = _rotl(v1, 13) ^ v0
        v0 = _rotl(v0, 32)
        v2 = (v2 + v3) & _M
        v3 = _rotl(v3, 16) ^ v2
        v0 = (v0 + v3) & _M
        v3 = _rotl(v3, 21) ^ v0
        v2 = (v2 + v1) & _M
        v1 = _rotl(v1, 17) ^ v2
        v2 = _rotl(v2, 32)
        return v0, v1, v2, v3

    n = len(data) - len(data) % 8
    for i in range(0, n, 8):
        m = int.from_bytes(data[i:i + 8], "little")
        v3 ^= m
        v0, v1, v2, v3 = rnd(v0, v1, v2, v3)
        v0, v1, v2, v3 = rnd(v0, v1, v2, v3)
        v0 ^= m
    last = (len(data) & 0xFF) << 56
    for i, byte in enumerate(data[n:]):
        last |= byte << (8 * i)
    v3 ^= last
    v0, v1, v2, v3 = rnd(v0, v1, v2, v3)
    v0, v1, v2, v3 = rnd(v0, v1, v2, v3)
    v0 ^= last
    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = rnd(v0, v1, v2, v3)
    return v0 ^ v1 ^ v2 ^ v3


def auth_tag(alt_irk, identifier):
    """The 6-byte authTag: SipHash-2-4(key=altIRK, msg=identifier), its
    8-byte little-endian result's first six bytes in reverse order."""
    tag = siphash24(alt_irk, identifier.encode()).to_bytes(8, "little")
    return bytes(tag[5 - i] for i in range(6))


def auth_tag_matches(alt_irk, identifier, tag):
    """Whether `tag` (base64, as the TXT record has it) is the one the iPhone
    holding `alt_irk` publishes for `identifier`."""
    if not isinstance(alt_irk, (bytes, bytearray)) or len(alt_irk) != 16 or not identifier or not tag:
        return False
    try:
        raw = base64.b64decode(tag, validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(raw) == 6 and hmac.compare_digest(raw, auth_tag(bytes(alt_irk), identifier))
