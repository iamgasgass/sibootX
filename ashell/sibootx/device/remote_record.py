"""A RemotePairing record made over a lockdown record's tunnel, as a computer
makes one over the cable and iLoader X over Direct Connection
(rust-core/src/direct.rs, `remote_record`): the tunnel's own service for it
takes a host nobody has paired yet, and since lockdownd trusts the tunnel
already, this iPhone shows no code.

For a pairing file that holds a lockdown record alone, which from iOS 26.4 on
opens Direct Connection only: SideStore, StikDebug and Loopback take a
RemotePairing record. siboot X's own pairing with Settings needs none of
this, and is never replaced by it (app.add_remote_record).

The messages are those of rppairing.py, as XPC objects instead of frames, and
pair-setup in the controller's role (M1, M3, M5), the other side of
pairing/host.py; shapes and order follow jkcoxson/idevice (MIT)."""

import os
import uuid

from .. import crypto, srp
from ..log import line as log
from ..pairing import identity, opack, tlv8
from . import rppairing, xpc
from .rppairing import NotPaired, VerifyError, _at
from .tcp import TcpError

SERVICE = "com.apple.internal.dt.coredevice.untrusted.tunnelservice"
ENVELOPE = "RemotePairing.ControlChannelMessageEnvelope"
NAME = "siboot X"
# What an iPhone that shows no code expects.
CODE = b"000000"


class Channel(rppairing.Control):
    """The control channel over RemoteXPC: bytes go as they are, not in base64."""

    def __init__(self, conn):
        super().__init__(conn)
        self.told_failed = False
        self.xpc = xpc.RemoteXpc.connect(conn)
        self.xpc.recv()             # the service says hello first

    def _send_raw(self, message):
        value = {"message": message, "originatedBy": "host", "sequenceNumber": self.sequence}
        self.sequence += 1
        try:
            self.xpc.send({"mangledTypeName": ENVELOPE, "value": value}, wanting_reply=True)
        except (OSError, TcpError, xpc.XpcError) as e:
            raise VerifyError(str(e)) from e

    def _send_plain(self, value):
        self.told_failed = self.told_failed or "pairVerifyFailed" in (_at(value, "event", "_0") or {})
        super()._send_plain(value)

    def _recv(self):
        try:
            reply = self.xpc.recv()
        except (OSError, TcpError, xpc.XpcError) as e:
            raise VerifyError(str(e)) from e
        value = reply.get("value") if isinstance(reply, dict) else None
        if not isinstance(value, dict):
            raise VerifyError("an answer without a value")
        return value

    def _pairing_data(self, data, new_session, kind="verifyManualPairing"):
        told = {"data": data, "kind": kind, "startNewSession": new_session}
        if kind != "verifyManualPairing":
            told["sendingHost"] = NAME
        self._send_plain({"event": {"_0": {"pairingData": {"_0": told}}}})

    def _event(self):
        event = _at(self._recv(), "message", "plain", "_0", "event", "_0")
        if not isinstance(event, dict):
            raise VerifyError("an answer without pairing data")
        if "pairingRejectedWithError" in event:
            why = _at(event, "pairingRejectedWithError", "wrappedError", "userInfo", "NSLocalizedDescription")
            raise VerifyError("this iPhone refused to pair%s" % (": %s" % why if isinstance(why, str) else ""))
        return event

    def _recv_pairing_data(self):
        return self._tlv(self._event())

    @staticmethod
    def _tlv(event):
        data = _at(event, "pairingData", "_0", "data")
        if not isinstance(data, bytes):
            raise VerifyError("an answer without pairing data")
        try:
            return tlv8.decode(data)
        except ValueError as e:
            raise VerifyError(str(e)) from e

    def hello(self, host):
        """The handshake, and the pair-verify an unknown host fails: pair-setup
        follows one (idevice's RemotePairingClient.connect)."""
        self._send_plain({"request": {"_0": {"handshake": {"_0": {
            "hostOptions": {"attemptPairVerify": True}, "wireProtocolVersion": xpc.I64(rppairing.WIRE_VERSION)}}}}})
        if not rppairing.answers_handshake(self._recv()):
            raise VerifyError("the handshake wasn't answered")
        try:
            self._verify(identity.PairingRecord(host, identity.Peer()))
        except NotPaired:
            if not self.told_failed:
                self._send_plain({"event": {"_0": {"pairVerifyFailed": {}}}})
            return
        raise VerifyError("this iPhone knows a host that was just made")

    def _step(self, state, entries):
        """Sends one of pair-setup's messages; what comes back, `state` checked."""
        self._pairing_data(tlv8.encode(entries), state == 2, "setupManualPairing")
        event = self._event()
        if "awaitingUserConsent" in event:
            log("direct: this iPhone asks whether to trust it")
            event = self._event()
        got = self._tlv(event)
        if tlv8.ERROR in got:
            raise VerifyError("this iPhone refused pair-setup's M%d (error %s)" % (state - 1, got[tlv8.ERROR].hex()))
        if got.get(tlv8.STATE, bytes((state,))) != bytes((state,)):
            raise VerifyError("pair-setup's M%d expected" % state)
        return got

    def setup(self, host):
        """Pair-setup M1 to M6 as the host `host`: the Peer paired with."""
        m2 = self._step(2, [(tlv8.METHOD, b"\x00"), (tlv8.STATE, b"\x01")])
        if not m2.get(tlv8.SALT) or not m2.get(tlv8.PUBLIC_KEY):
            raise VerifyError("M2 without a salt or a public key")
        client = srp.Client(srp.PAIR_SETUP)
        try:
            session = client.process(b"Pair-Setup", m2[tlv8.SALT], m2[tlv8.PUBLIC_KEY],
                                     srp.x_with_user(srp.PAIR_SETUP, m2[tlv8.SALT], b"Pair-Setup", CODE))
        except ValueError as e:
            raise VerifyError(str(e)) from e
        m4 = self._step(4, [(tlv8.STATE, b"\x03"), (tlv8.PUBLIC_KEY, client.public()),
                            (tlv8.PROOF, session.client_proof)])
        if not srp.same(m4.get(tlv8.PROOF, b""), session.server_proof):
            raise VerifyError("this iPhone's proof doesn't match")

        key = crypto.hkdf_sha512(session.key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        signed = crypto.hkdf_sha512(session.key, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
        name = host.identifier.encode()
        ours = opack.encode({
            "altIRK": host.alt_irk, "btAddr": "11:22:33:44:55:66", "mac": bytes((0x11, 0x22, 0x33, 0x44, 0x55, 0x66)),
            "remotepairing_serial_number": "AAAAAAAAAAAA", "accountID": host.identifier, "model": identity.MODEL,
            "name": NAME})
        inner = tlv8.encode([(tlv8.IDENTIFIER, name), (tlv8.PUBLIC_KEY, host.public_key()),
                             (tlv8.SIGNATURE, host.sign(signed + name + host.public_key())), (tlv8.INFO, ours)])
        m6 = self._step(6, [(tlv8.ENCRYPTED_DATA, crypto.chacha_seal(key, b"\0\0\0\0PS-Msg05", inner)),
                            (tlv8.STATE, b"\x05")])
        try:
            device = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PS-Msg06", m6.get(tlv8.ENCRYPTED_DATA, b"")))
            info = opack.decode(device.get(tlv8.INFO, b""))
        except ValueError as e:
            raise VerifyError("M6 can't be read (%s)" % e) from e
        if not isinstance(info, dict):
            info = {}
        text = lambda k: info[k] if isinstance(info.get(k), str) else ""
        irk = info.get("altIRK")
        return identity.Peer(udid=text("remotepairing_udid"), identifier=text("accountID"), name=text("name"),
                             model=text("model"), alt_irk=irk if isinstance(irk, bytes) else b"",
                             public_key=device.get(tlv8.PUBLIC_KEY, b""))


def make(session):
    """A new RemotePairing record for this iPhone, over `session`: its
    PairingRecord. Raises rppairing.VerifyError, or session.OpenError where
    the iPhone has no such service."""
    try:
        conn = session.connect((SERVICE,))
        try:
            channel = Channel(conn)
            host = identity.HostIdentity(os.urandom(32), str(uuid.uuid4()).upper(), os.urandom(16))
            channel.hello(host)
            peer = channel.setup(host)
        finally:
            conn.close()
    except (TcpError, xpc.XpcError, OSError) as e:
        raise VerifyError(str(e)) from e
    # The file's alt_irk is this iPhone's, which says it from others on a network (idevice's RpPairingFile).
    kept = identity.HostIdentity(host.seed, host.identifier, peer.alt_irk if len(peer.alt_irk) == 16 else host.alt_irk)
    return identity.PairingRecord(kept, peer)
