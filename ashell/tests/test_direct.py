"""Direct Connection (device/direct.py): this iPhone's own lockdownd at its
own address, without a loopback VPN. The addresses it's tried at, the socket,
the Lockdown record kept apart, and what the app does with it, against the
stand-in lockdownd of test_import.py."""

import base64
import os
import plistlib
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOTX_HOME)
from sibootx import app as app_mod, crypto, srp, state, web  # noqa: E402
from sibootx.device import direct, direct_remote, lockdown, remote_record, rppairing, services, session, xpc  # noqa: E402
from sibootx.pairing import flow, identity, imported, netinfo, opack, tlv8  # noqa: E402
from mock_pairing_device import ed25519_verify  # noqa: E402
from test_device import DEVICE_REPLY, MockDevice, handshake_server  # noqa: E402
from test_import import KEYS, Keys, MockLockdownd, as_file, first_packet, remote_keys  # noqa: E402

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1450
	inet 10.44.3.2 --> 10.44.3.2 netmask 0xffffffff
ap1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::1%ap1 prefixlen 64
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 172.20.10.1 netmask 0xfffffff0 broadcast 172.20.10.15
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.161 netmask 0xffffff00 broadcast 192.168.1.255
en3: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.9.9 netmask 0xffffff00 broadcast 192.168.9.255
en4: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 169.254.7.7 netmask 0xffff0000 broadcast 169.254.255.255
awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.77.1 netmask 0xffffff00
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
	inet 10.7.0.10 --> 10.7.0.10 netmask 0xffffffff
"""


def _ipv6():
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


IPV6 = _ipv6()
if not IPV6:
    # A machine without IPv6: the app's tests go on over IPv4; the socket's own are skipped.
    direct.dial = lambda address, timeout=None: socket.create_connection(address, timeout=timeout)


def _free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def b64(d):
    return base64.b64encode(as_file(d)).decode()


class Addresses(unittest.TestCase):
    def test_wifi_then_hotspot_and_nothing_else(self):
        self.assertEqual(direct.hosts_among(netinfo.parse_ifconfig(IFCONFIG)), ["192.168.1.161", "172.20.10.1"])

    def test_hotspot_alone_on_mobile_data(self):
        text = IFCONFIG.replace("192.168.1.161", "169.254.1.1")
        with mock.patch.object(netinfo, "run_ifconfig", lambda: (text, "test")):
            self.assertEqual(direct.hosts(), ["172.20.10.1"])

    def test_without_ifconfig_the_address_ios_sends_from(self):
        with mock.patch.object(netinfo, "run_ifconfig", lambda: ("", "none")), \
                mock.patch.object(netinfo, "route_address", lambda: "192.168.4.4"):
            self.assertEqual(direct.hosts(), ["192.168.4.4"])


@unittest.skipUnless(IPV6, "no IPv6 on this machine")
class Socket(unittest.TestCase):
    def test_ipv4_written_in_ipv6(self):
        self.assertEqual(direct.mapped("192.168.1.5"), "::ffff:192.168.1.5")
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        s = direct.dial(listener.getsockname(), 2)
        self.addCleanup(s.close)
        self.assertEqual((s.family, s.getpeername()[0]), (socket.AF_INET6, "::ffff:127.0.0.1"))
        taken, peer = listener.accept()
        taken.close()
        self.assertEqual(peer[0], "127.0.0.1", "it goes out as IPv4")

    def test_bound_to_the_loopback_interface_on_ios(self):
        for platform in ("darwin", "ios"):
            made = mock.MagicMock()
            with mock.patch.object(direct.sys, "platform", platform), \
                    mock.patch.object(direct.socket, "if_nametoindex", lambda n: {"lo0": 1}[n]), \
                    mock.patch.object(direct.socket, "socket", return_value=made) as new:
                self.assertIs(direct.dial(("192.168.1.5", 62078), 3), made)
            new.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
            self.assertEqual([c.args for c in made.setsockopt.call_args_list],
                             [(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0), (socket.IPPROTO_IPV6, 125, 1)])
            made.connect.assert_called_once_with(("::ffff:192.168.1.5", 62078))

    def test_a_refusal_closes_the_socket(self):
        made = mock.MagicMock()
        made.connect.side_effect = PermissionError(1, "Operation not permitted")
        with mock.patch.object(direct.socket, "socket", return_value=made):
            self.assertIn("Operation not permitted", direct.look("192.168.1.5"))
        made.close.assert_called_once_with()


class Base(unittest.TestCase):
    ios = "27.0"

    def setUp(self):
        flow.forget()
        os.environ["SIBOOTX_IOS"] = self.ios
        self.app = app_mod.App()
        # Nothing of this machine's own is asked for a pairing service.
        self.pairing_ports([_free_port()])

    def patched(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def pairing_ports(self, ports, advertised=(1,)):
        """Where the RemotePairing service is known to listen, and what mDNS says (port 1: nothing there)."""
        self.patched(direct_remote, "ports", lambda: list(ports))
        self.patched(session, "advertised_ports", lambda wait=1.0: list(advertised))

    def tearDown(self):
        self.app.drop_session()
        os.environ.pop("SIBOOTX_IOS", None)
        os.environ.pop("SIBOOTX_DIRECT", None)
        state.save_settings({"direct_connection": True})
        flow.forget()

    def lockdownd(self, keys=KEYS, **kw):
        d = MockLockdownd(keys, **kw)
        d.start()
        self.addCleanup(d.stop)
        os.environ["SIBOOTX_DIRECT"] = "127.0.0.1:%d" % d.port
        return d

    def own_pairing(self):
        """This iPhone paired with Settings."""
        host, _ = remote_keys()
        state.write_private(flow.record_path(""), identity.record_xml(host, identity.Peer(udid="U", name="Phone")))
        return host

    def import_file(self, d, name="lock.plist"):
        return self.app.import_pairing(b64(d), name)


class Record(Base):
    def test_kept_next_to_the_pairing_in_use(self):
        host = self.own_pairing()
        record, said = self.import_file(KEYS.record())
        self.assertIn("for Direct Connection", said)
        self.assertEqual(record.host.identifier, host.identifier)
        self.assertEqual(flow.load_record("").host.identifier, host.identifier, "the pairing in use stays")
        r = direct.record()
        self.assertEqual((r.imported, r.lockdown["HostID"], r.host), ("lock.plist", KEYS.host_id, None))
        self.assertEqual(self.app.snapshot()["direct"], {"on": True, "file": "lock.plist", "held": False,
                                                         "alone": False, "pairing": True, "pairing_opens": False})

    def test_the_only_pairing_is_both(self):
        _, said = self.import_file(KEYS.record())
        self.assertIn("without a VPN", said)
        self.assertEqual(flow.load_record("").imported, "lock.plist")
        self.assertTrue(self.app.snapshot()["direct"]["alone"])
        # A remote pairing file imported next takes Loopback's place, not Direct Connection's.
        _, said = self.import_file(remote_keys()[1], "rp.plist")
        self.assertIn("keeps its Lockdown file, lock.plist", said)
        self.assertEqual((flow.load_record("").imported, direct.record().imported), ("rp.plist", "lock.plist"))
        self.assertFalse(self.app.snapshot()["direct"]["alone"])

    def test_below_26_4_it_replaces_the_pairing_as_before(self):
        os.environ["SIBOOTX_IOS"] = "18.5"
        self.own_pairing()
        self.import_file(KEYS.record())
        self.assertEqual(flow.load_record("").imported, "lock.plist")
        self.assertEqual(direct.record().imported, "lock.plist")

    def test_a_file_from_before_is_kept_when_its_replaced(self):
        flow.import_file(as_file(KEYS.record()), "old.plist")
        self.assertEqual(direct.record().imported, "old.plist", "used where it is")
        flow.import_file(as_file(remote_keys()[1]), "rp.plist")
        self.assertEqual(direct.record().imported, "old.plist")

    def test_one_that_cant_be_used(self):
        broken = dict(KEYS.record(), HostPrivateKey=b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")
        with self.assertRaises(app_mod.Failure) as e:
            self.import_file(broken)
        self.assertIn("can't be used", str(e.exception))
        self.assertIsNone(direct.record())
        self.assertIsNone(flow.load_record(""))

    def test_removed(self):
        host = self.own_pairing()
        self.import_file(KEYS.record())
        self.app.forget_direct()
        self.assertIsNone(direct.record())
        self.assertEqual(flow.load_record("").host.identifier, host.identifier)
        # An imported file that holds both: its lockdown record isn't used any more.
        self.import_file(dict(KEYS.record(), **remote_keys()[1]), "both.plist")
        self.assertEqual(direct.record().imported, "both.plist")
        self.app.forget_direct()
        self.assertIsNone(direct.record())
        self.assertEqual(flow.load_record("").imported, "both.plist")

    def test_its_own_import(self):
        """Import Lockdown pairing file: a lockdown record or nothing, and the pairing in use stays, whatever the iOS."""
        act = lambda d, name="lock.plist": web.action(self.app, {"action": "import_direct", "name": name, "data": b64(d)}, None)
        host = self.own_pairing()
        j = act(remote_keys()[1], "rp.plist")
        self.assertEqual(j, {"ok": False, "message": direct.NOT_LOCKDOWN % "rp.plist"})
        self.assertIn("isn't a pairing file", act({"a": 1}, "x.plist")["message"])
        self.assertIsNone(direct.record())
        for ios in ("18.5", "27.0"):
            with mock.patch.dict(os.environ, SIBOOTX_IOS=ios):
                for d in (KEYS.record(), dict(KEYS.record(), **remote_keys()[1])):
                    j = act(d)
                    self.assertTrue(j["ok"], j)
                    self.assertIn("for Direct Connection", j["message"])
                    self.assertEqual(flow.load_record("").host.identifier, host.identifier, "the pairing in use stays")
                    self.assertEqual((direct.record().imported, direct.record().host), ("lock.plist", None))
                    direct.clear()
        # Keys that can't be used: refused, with a RemotePairing record beside them too.
        bad = dict(KEYS.record(), HostPrivateKey=b"nope", **remote_keys()[1])
        self.assertIn("can't be used", act(bad)["message"])
        self.assertEqual(flow.load_record("").host.identifier, host.identifier)
        with mock.patch.object(session, "remote", lambda: {"udid": "X", "name": "Other", "ip": "192.168.1.9"}):
            self.assertEqual(act(KEYS.record())["message"], direct.THIS_IPHONE)
        # Without a pairing, it's this iPhone's pairing too, a remote pairing file as well.
        flow.forget()
        self.assertTrue(act(remote_keys()[1], "rp.plist")["ok"])
        self.assertEqual((flow.load_record("").imported, direct.record()), ("rp.plist", None))
        flow.forget()
        self.assertTrue(act(KEYS.record())["ok"])
        self.assertEqual((flow.load_record("").imported, direct.record().imported), ("lock.plist", "lock.plist"))

    def test_forgetting_the_pairing_forgets_it(self):
        self.import_file(KEYS.record())
        self.app.forget_pairing()
        self.assertIsNone(direct.record())
        self.assertFalse(os.path.exists(state.path("direct.plist")))


class Opening(Base):
    """An app whose tunnels open against the stand-ins."""

    def setUp(self):
        super().setUp()
        # The stand-in has no RSD behind its tunnel.
        for target, name, value in ((session.Session, "discover", lambda s: setattr(s, "properties", {}) or
                                     setattr(s, "services", {})),
                                    (services, "device_values", lambda s: {}),
                                    (services, "developer_mode", lambda s: True)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def no_loopback(self):
        def never(*a, **kw):
            raise AssertionError("Loopback isn't asked for")
        for name in ("vpn_up", "route"):
            p = mock.patch.object(session, name, never)
            p.start()
            self.addCleanup(p.stop)

    def loopback(self):
        """Stands in for the tunnel through Loopback."""
        opened = []
        p = mock.patch.object(self.app, "_dial", lambda record, wait, kept: opened.append(record) or mock.MagicMock(
            udid="U", properties={}, direct=""))
        p.start()
        self.addCleanup(p.stop)
        return opened


class Opens(Opening):
    """device() goes through Direct Connection first."""

    def test_the_tunnel_every_port_dialled_the_same(self):
        d = self.lockdownd()
        host = self.own_pairing()
        self.import_file(KEYS.record())
        self.no_loopback()
        dialled = []
        real = direct.dial
        with mock.patch.object(direct, "dial", lambda a, timeout=None: dialled.append(a) or real(a, timeout)):
            s = self.app.device()
        self.assertEqual((s.direct, s.on_lockdown), ("127.0.0.1", True))
        self.assertEqual(d.started, [lockdown.HEARTBEAT, lockdown.CORE_DEVICE_PROXY])
        self.assertEqual(len(dialled), 4, "the look, lockdownd, the heartbeat and CoreDeviceProxy")
        self.assertIsNotNone(first_packet(s.tunnel, d), d.errors)
        self.assertEqual(self.app.snapshot_device()["direct"], "127.0.0.1")
        self.assertEqual(flow.load_record("").host.identifier, host.identifier, "what apps are given")
        self.assertIs(self.app.device(), s, "kept")
        self.assertTrue(self.app.direct_opens())

    def test_the_check_names_the_file(self):
        self.lockdownd()
        self.import_file(KEYS.record())
        self.app.status = lambda text: None
        self.assertEqual(self.app.check_direct(), direct.WORKS % ("lock.plist", "127.0.0.1"))
        self.assertEqual(lockdown._beats, {}, "closed again")

    def test_the_check_without_a_file(self):
        self.lockdownd()
        with self.assertRaises(app_mod.Failure) as e:
            self.app.check_direct()
        self.assertEqual(str(e.exception), direct.NEEDS_FILE)

    def test_one_that_doesnt_open_is_left_out_for_a_while(self):
        d = self.lockdownd()
        self.own_pairing()
        self.import_file(KEYS.record())
        opened = self.loopback()
        with mock.patch.object(session, "Session", side_effect=session.OpenError("lockdown: no CoreDeviceProxy")) as s:
            self.app.device()
            self.app.drop_session()
            self.app.device()
            self.assertEqual((s.call_count, len(opened)), (1, 2), "Loopback both times, tried once")
        self.assertIn("no CoreDeviceProxy", direct.held())
        self.assertTrue(self.app.snapshot()["direct"]["held"])
        self.assertIn("no CoreDeviceProxy", self.app.snapshot_device()["direct_why"])
        # Another network, or time, ends it.
        with mock.patch.object(direct, "hosts", lambda: ["172.20.10.1"]):
            self.assertEqual(direct.held(), "")
        with mock.patch.object(direct.time, "monotonic", lambda: time.time() + 1e9):
            self.assertEqual(direct.held(), "")
        # And a check that opens it.
        self.app.status = lambda text: None
        self.assertIn("works with the Lockdown file", self.app.check_direct())
        self.assertEqual(direct.held(), "")
        self.app.drop_session()
        self.assertEqual(self.app.device().direct, "127.0.0.1")
        self.assertEqual(d.errors, [])

    def test_alone_it_is_tried_every_time(self):
        self.lockdownd()
        self.import_file(KEYS.record())
        with mock.patch.object(session, "Session", side_effect=session.OpenError("lockdown: no CoreDeviceProxy")):
            self.assertRaises(session.OpenError, self.app.device)
        self.assertTrue(direct.held())
        self.assertEqual(self.app.device().direct, "127.0.0.1", "nothing else could open: no wait")

    def test_a_locked_iphone_isnt_the_files_fault(self):
        self.lockdownd()
        self.own_pairing()
        self.import_file(KEYS.record())
        self.loopback()
        with mock.patch.object(session, "Session", side_effect=session.OpenError(
                "lockdown: lockdownd refused the session: PasswordProtected")):
            self.app.device()
        self.assertEqual(direct.held(), "")
        self.assertEqual(self.app.snapshot_device()["direct_why"], direct.LOCKED)

    def test_a_file_this_iphone_doesnt_know(self):
        self.lockdownd(Keys())
        self.own_pairing()
        self.import_file(KEYS.record())
        opened = self.loopback()
        self.app.device()
        self.assertEqual(len(opened), 1)
        self.assertIsNone(direct.record(), "not tried again")
        self.assertIn("doesn't know the Lockdown file lock.plist", self.app.snapshot_device()["direct_why"])
        self.import_file(KEYS.record())
        self.assertIsNotNone(direct.record(), "unless it's picked again")

    def test_alone_it_says_why_rather_than_ask_for_loopback(self):
        self.import_file(KEYS.record())
        self.no_loopback()
        with mock.patch.object(direct, "hosts", lambda: []):
            with self.assertRaises(session.OpenError) as e:
                self.app.device()
        self.assertEqual(str(e.exception), direct.NO_ADDRESS)
        self.lockdownd(Keys())
        with self.assertRaises(session.NotPaired):
            self.app.device()
        with self.assertRaises(session.NotPaired):
            self.app.direct_opens()

    def test_nobody_answers(self):
        self.own_pairing()
        self.import_file(KEYS.record())
        opened = self.loopback()
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        os.environ["SIBOOTX_DIRECT"] = "127.0.0.1:%d" % port
        self.assertFalse(self.app.direct_opens())
        self.app.device()
        self.assertEqual(len(opened), 1)
        self.assertEqual(direct.held(), "", "looked for again the next time")

    def test_off(self):
        self.lockdownd()
        self.own_pairing()
        self.import_file(KEYS.record())
        state.save_settings({"direct_connection": False})
        opened = self.loopback()
        self.app.device()
        self.assertEqual(len(opened), 1)
        self.assertIsNone(self.app.look_direct() or None)

    def test_never_for_another_iphone(self):
        self.lockdownd()
        self.own_pairing()
        self.import_file(KEYS.record())
        with mock.patch.object(session, "remote", lambda: {"udid": "X", "name": "Other", "ip": "192.168.1.9"}):
            self.assertIsNone(self.app._open_direct(None))
            self.assertEqual(self.app.look_direct(), "")
            self.assertIsNone(self.app.snapshot_device()["direct"])
            with self.assertRaises(app_mod.Failure):
                self.app.check_direct()

    def test_the_header_check_asks_nothing_of_loopback(self):
        self.lockdownd()
        self.own_pairing()
        self.import_file(KEYS.record())
        asked = []
        with mock.patch.object(session, "route", lambda: self.fail("not needed")), \
                mock.patch.object(session, "vpn_up", lambda tries=2, quiet=False: asked.append(quiet)):
            self.app.check_network()
            for _ in range(100):
                if self.app.snapshot_device()["vpn"] is not None or asked:
                    break
                time.sleep(0.02)
            time.sleep(0.05)
        d = self.app.snapshot_device()
        self.assertEqual((d["direct"], asked), ("127.0.0.1", [True]))


class HangsUp(threading.Thread):
    """iOS's pairing service, for a connection from the iPhone itself: closed at the first message."""

    def __init__(self):
        super().__init__(daemon=True)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port, self.taken = self.listener.getsockname()[1], 0
        self.start()

    def run(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.taken += 1
            conn.recv(4096)
            conn.close()


class PairingService(MockDevice):
    """test_device.py's RemotePairing service, for the look's handshake and then the tunnels."""

    def serve(self):
        listener = self.listener
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return

            class Once:
                accept = staticmethod(lambda conn=conn: (conn, None))
                close = staticmethod(lambda: None)
            one = MockDevice.__new__(MockDevice)
            threading.Thread.__init__(one, daemon=True)
            one.known, one.listener, one.error, one.verified, one.first_packet = self.known, Once, None, False, None
            self.sessions.append(one)
            one.start()

    def __init__(self, known):
        super().__init__(known)
        self.sessions = []
        self.start()

    @property
    def verified_times(self):
        return sum(s.verified for s in self.sessions)


class Pairing(Opening):
    """The RemotePairing record siboot X made, at this iPhone's own address."""

    def setUp(self):
        super().setUp()
        self.app.status = lambda text: None
        self.app.progress = lambda text, pct: None
        os.environ["SIBOOTX_DIRECT"] = "127.0.0.1:%d" % _free_port()

    def service(self, host):
        d = PairingService(host.public_key())
        self.addCleanup(d.listener.close)
        self.pairing_ports([d.port])
        return d

    def hangs_up(self):
        d = HangsUp()
        self.addCleanup(d.listener.close)
        self.pairing_ports([d.port])
        return d

    def opened(self):
        """This iPhone paired with Settings, and a check opened it."""
        host = self.own_pairing()
        d = self.service(host)
        self.app.check_direct()
        return host, d

    def test_used_only_once_a_check_opened_it(self):
        host = self.own_pairing()
        d = self.service(host)
        opened = self.loopback()
        self.assertFalse(self.app.direct_opens())
        self.app.device()
        self.assertEqual((len(opened), d.sessions), (1, []), "as before the check: Loopback, and nothing knocked on")
        self.app.drop_session()
        before = open(flow.record_path(""), "rb").read()
        self.assertEqual(self.app.check_direct(), direct_remote.WORKS % "127.0.0.1")
        self.assertTrue(self.app.snapshot()["direct"]["pairing_opens"])
        self.no_loopback()
        dialled, real = [], direct.dial
        with mock.patch.object(direct, "dial", lambda a, timeout=None: dialled.append(a) or real(a, timeout)):
            self.assertTrue(self.app.direct_opens())
        s = self.app.device()
        self.assertEqual((s.direct, s.on_lockdown, s.tunnel.route), ("127.0.0.1", False, "RemotePairing"))
        self.assertEqual([p == d.port for _, p in dialled], [True, True, False], "the look, the service, the tunnel's port")
        self.assertEqual(d.verified_times, 2)
        self.assertEqual(self.app.snapshot_device()["direct"], "127.0.0.1")
        self.assertEqual(open(flow.record_path(""), "rb").read(), before, "the pairing file isn't touched")
        self.assertEqual(self.app.look_direct(), "127.0.0.1")

    def test_ios_hangs_up_on_it(self):
        """What iPhones are known to do: said, and nothing changes."""
        self.own_pairing()
        d = self.hangs_up()
        with self.assertRaises(app_mod.Failure) as e:
            self.app.check_direct()
        self.assertIn(direct_remote.note(direct_remote.TURNED_AWAY), str(e.exception))
        self.assertFalse(self.app.snapshot()["direct"]["pairing_opens"])
        # With a Lockdown file that works: both are said.
        self.lockdownd()
        self.import_file(KEYS.record())
        self.assertEqual(self.app.check_direct(), "%s %s" % (
            direct.WORKS % ("lock.plist", "127.0.0.1"), direct_remote.note(direct_remote.TURNED_AWAY)))
        self.assertIsNotNone(direct.record())
        self.assertEqual(direct.held(), "")
        taken = d.taken
        self.assertEqual(self.app.device().tunnel.route, "lockdown")
        self.assertEqual(d.taken, taken, "not knocked on outside a check")

    def test_both_open_and_this_one_goes_first(self):
        self.opened()
        self.lockdownd()
        self.import_file(KEYS.record())
        said = self.app.check_direct()
        self.assertTrue(said.startswith(direct.WORKS % ("lock.plist", "127.0.0.1")))
        self.assertTrue(said.endswith(direct_remote.note(direct_remote.OPENED)))
        self.assertEqual(self.app.device().tunnel.route, "RemotePairing")

    def test_a_lockdown_file_that_fails_doesnt_keep_it_out(self):
        self.opened()
        self.lockdownd(Keys())
        self.import_file(KEYS.record())
        said = self.app.check_direct()
        self.assertTrue(said.startswith(direct_remote.WORKS % "127.0.0.1"), said)
        self.assertIn("doesn't know the Lockdown file", said)
        self.assertEqual((direct.held(), self.app.snapshot_device()["direct"]), ("", "127.0.0.1"))

    def test_it_stops_opening_with_a_lockdown_file_behind(self):
        self.opened()
        self.lockdownd()
        self.import_file(KEYS.record())
        d = self.hangs_up()
        self.no_loopback()
        self.assertEqual(self.app.device().tunnel.route, "lockdown")
        self.assertFalse(direct_remote.opens(flow.load_record("")), "left until a check opens it")
        self.assertEqual(d.taken, 1)
        self.assertIsNotNone(direct.record(), "nothing said against the Lockdown file")

    def test_it_stops_opening_with_loopback_behind(self):
        host, _ = self.opened()
        d = self.hangs_up()
        opened = self.loopback()
        self.app.device()
        self.app.drop_session()
        self.app.device()
        self.assertEqual((len(opened), d.taken), (2, 1), "tried once, then left out for a while")
        self.assertEqual(self.app.snapshot_device()["direct_why"], direct_remote.note(direct_remote.TURNED_AWAY))
        self.assertTrue(self.app.snapshot()["direct"]["held"])
        self.assertEqual(flow.load_record("").host.identifier, host.identifier, "Loopback goes on with it")

    def test_one_this_iphone_doesnt_know_stays_the_pairing(self):
        host = self.own_pairing()
        self.service(identity.HostIdentity.generate())
        with self.assertRaises(app_mod.Failure) as e:
            self.app.check_direct()
        self.assertIn(direct_remote.note(direct_remote.NOT_ACCEPTED), str(e.exception))
        self.assertEqual(flow.load_record("").host.identifier, host.identifier)
        # Nor while it's used: Loopback is asked, never another pairing.
        direct_remote.remember(flow.load_record(""))
        opened = self.loopback()
        self.app.device()
        self.assertEqual(len(opened), 1)

    def test_nobody_listens(self):
        self.opened()
        self.pairing_ports([_free_port()])
        opened = self.loopback()
        self.app.device()
        self.assertEqual((len(opened), direct.held()), (1, ""), "looked for again the next time")
        self.assertTrue(direct_remote.opens(flow.load_record("")))

    def test_another_record_is_checked_anew(self):
        self.opened()
        self.own_pairing()
        self.assertFalse(direct_remote.opens(flow.load_record("")))
        self.assertFalse(self.app.direct_set_up())

    def test_removing_the_lockdown_file_keeps_it(self):
        self.opened()
        self.import_file(KEYS.record())
        self.app.forget_direct()
        self.assertTrue(direct_remote.opens(flow.load_record("")))
        flow.forget()
        self.assertFalse(os.path.exists(state.path("direct-remote")))
        self.assertFalse(os.path.exists(state.path("direct-remote-port")))

    def test_off_and_another_iphone(self):
        self.opened()
        state.save_settings({"direct_connection": False})
        opened = self.loopback()
        self.app.device()
        self.assertEqual(len(opened), 1)
        state.save_settings({"direct_connection": True})
        with mock.patch.object(session, "remote", lambda: {"udid": "X", "name": "Other", "ip": "192.168.1.9"}):
            self.assertIsNone(self.app._open_direct(flow.load_record("")))
            self.assertRaises(app_mod.Failure, self.app.make_remote)

    def test_a_cancelled_check_ends(self):
        self.own_pairing()
        self.hangs_up()

        def cancelled(text):
            if "Lockdown" in text or "Opening" in text:
                raise app_mod.Cancelled("Cancelled.")
        self.import_file(KEYS.record())
        self.app.status = cancelled
        self.assertRaises(app_mod.Cancelled, self.app.check_direct)

    def test_a_second_listener_when_the_first_fails(self):
        host = self.own_pairing()
        d = self.service(host)
        real, asked = rppairing.Control.create_tcp_listener, []

        def listener(control):
            asked.append(1)
            return _free_port() if len(asked) == 1 else real(control)
        self.patched(rppairing.Control, "create_tcp_listener", listener)
        s = session.Session(flow.load_record(""), session.PairingAt("127.0.0.1", d.port))
        self.addCleanup(s.close)
        self.assertEqual((len(asked), s.direct), (2, "127.0.0.1"))


class Finding(Base):
    """Where the RemotePairing service listens."""

    def test_moved(self):
        gone, there = _free_port(), handshake_server(DEVICE_REPLY)
        self.addCleanup(there.close)
        port = there.getsockname()[1]
        self.pairing_ports([gone], [port])
        direct_remote._asked = None
        self.assertEqual(direct_remote.find("127.0.0.1"), (None, session.REFUSED))
        self.assertEqual(direct_remote.find("127.0.0.1", follow=True), (port, session.ANSWERED))
        self.assertEqual(direct_remote._saved_port(), port)
        self.assertIsNone(session._saved_port(""), "Loopback's own stays as it was")
        self.assertEqual(direct_remote.find("127.0.0.1", follow=True), (None, session.REFUSED), "asked once a minute")
        self.assertEqual(direct_remote.find("127.0.0.1", lambda pct: None), (port, session.ANSWERED))

    def test_the_ports_known(self):
        self.assertEqual(direct_remote._saved_port(), None)
        mock.patch.stopall()
        session._save_port(50001, "")
        state.write_private(state.path("direct-remote-port"), "50002")
        self.addCleanup(flow.forget)
        self.assertEqual(direct_remote.ports(), [50002, 50001, 49152])

    def test_every_port_knocked_on_when_nothing_says(self):
        hangs, there = HangsUp(), handshake_server(DEVICE_REPLY)
        self.addCleanup(hangs.listener.close)
        self.addCleanup(there.close)
        port = there.getsockname()[1]
        self.pairing_ports([hangs.port], [])
        swept = []
        real = session._sweep

        def sweep(ports, progress, **kw):
            swept.append(len(ports))
            return real([port], progress, **kw)
        self.patched(session, "_sweep", sweep)
        self.assertEqual(direct_remote.find("127.0.0.1", lambda pct: None, knock=False), (None, session.HUNG_UP))
        self.assertEqual(swept, [])
        if not IPV6:
            # The sweep's own socket, over IPv4 here.
            self.patched(direct, "unconnected", lambda timeout=None: socket.socket())
            self.patched(direct, "mapped", lambda host: host)
        self.assertEqual(direct_remote.find("127.0.0.1", lambda pct: None), (port, session.ANSWERED))
        self.assertGreater(swept[0], 16000)

    def test_what_a_port_says(self):
        hangs = HangsUp()
        self.addCleanup(hangs.listener.close)
        echo = handshake_server(None)
        self.addCleanup(echo.close)
        ask = lambda port, dial=None: session.ask("127.0.0.1", port, 2, dial)
        self.assertEqual(ask(hangs.port), session.HUNG_UP)
        self.assertEqual(ask(_free_port()), session.REFUSED)
        self.assertEqual(ask(echo.getsockname()[1]), session.CLOSED)
        for port in (hangs.port, _free_port(), echo.getsockname()[1]):
            self.assertEqual(session.knock("127.0.0.1", port, 2), session.CLOSED, "as Loopback has it")

        def blocked(address, timeout=None):
            raise PermissionError(1, "Operation not permitted")
        self.assertEqual(ask(49152, blocked), session.SILENT)


class TunnelService(threading.Thread):
    """com.apple.internal.dt.coredevice.untrusted.tunnelservice over RemoteXPC, in the device's role: an HTTP/2
    server's frames, and pair-setup as an iPhone that shows no code does it. `refuse`: the pairing is declined."""

    def __init__(self, refuse=False, consent=True, code=b"000000"):
        super().__init__(daemon=True)
        self.refuse, self.consent, self.code = refuse, consent, code
        self.host, self.error, self.envelopes = None, None, []
        self.irk = bytes(range(16))
        ours, self.sock = socket.socketpair()
        self.conn = self.Conn(ours)
        self.start()

    class Conn:
        """A tcp.py stream's methods on a socket."""

        def __init__(self, sock):
            self.sock = sock
            sock.settimeout(10)

        def write_all(self, data, timeout=120):
            self.sock.sendall(data)

        def read_exact(self, n, timeout=60):
            buf = b""
            while len(buf) < n:
                chunk = self.sock.recv(n - len(buf))
                if not chunk:
                    raise session.TcpError("closed")
                buf += chunk
            return buf

        def close(self):
            self.sock.close()

    def run(self):
        try:
            self.serve()
        except Exception as e:      # the test reports it
            self.error = e

    def frame(self, kind, stream, payload=b""):
        self.sock.sendall(len(payload).to_bytes(3, "big") + bytes((kind, 0)) + stream.to_bytes(4, "big") + payload)

    def say(self, value):
        self.frame(xpc.DATA, 1, xpc.wrapper(0x101, value))

    def hear(self):
        """The next message on the root stream."""
        while True:
            if len(self.got) >= 24 and len(self.got) >= 24 + int.from_bytes(self.got[8:16], "little"):
                size = int.from_bytes(self.got[8:16], "little")
                body, self.got = self.got[24:24 + size], self.got[24 + size:]
                value = xpc.decode_payload(body) if size else {}
                if value:
                    assert value["mangledTypeName"] == remote_record.ENVELOPE, value
                    self.envelopes.append(value["value"])
                    return value["value"]["message"]["plain"]["_0"]
                continue
            head = self.io.read_exact(9)
            payload = self.io.read_exact(int.from_bytes(head[:3], "big"))
            if head[3] == xpc.DATA and int.from_bytes(head[5:9], "big") == 1:
                self.got += payload

    def reply(self, value):
        self.say({"mangledTypeName": remote_record.ENVELOPE, "value": {
            "message": {"plain": {"_0": value}}, "originatedBy": "device", "sequenceNumber": 0}})

    def tlv(self, entries):
        self.reply({"event": {"_0": {"pairingData": {"_0": {"data": tlv8.encode(entries)}}}}})

    def hear_tlv(self, kind, new):
        d = self.hear()["event"]["_0"]["pairingData"]["_0"]
        assert (d["kind"], d["startNewSession"]) == (kind, new), d
        return tlv8.decode(d["data"])

    def serve(self):
        self.io, self.got = self.Conn(self.sock), b""
        assert self.io.read_exact(len(xpc.PREFACE)) == xpc.PREFACE
        self.frame(xpc.SETTINGS, 0)
        self.say({"ServiceVersion": 1})
        hello = self.hear()["request"]["_0"]["handshake"]["_0"]
        assert hello == {"hostOptions": {"attemptPairVerify": True}, "wireProtocolVersion": 19}, hello
        assert isinstance(hello["wireProtocolVersion"], xpc.I64)
        self.reply(DEVICE_REPLY["message"]["plain"]["_0"])
        # Nobody it knows.
        self.hear_tlv("verifyManualPairing", True)
        self.tlv([(tlv8.STATE, b"\x02"), (tlv8.PUBLIC_KEY, crypto.x25519_pair()[1])])
        self.hear_tlv("verifyManualPairing", False)
        self.tlv([(tlv8.STATE, b"\x04"), (tlv8.ERROR, b"\x02")])
        assert self.hear() == {"event": {"_0": {"pairVerifyFailed": {}}}}
        m1 = self.hear_tlv("setupManualPairing", True)
        assert m1 == {tlv8.METHOD: b"\0", tlv8.STATE: b"\x01"}, m1
        if self.refuse:
            self.reply({"event": {"_0": {"pairingRejectedWithError": {"wrappedError": {"userInfo": {
                "NSLocalizedDescription": "Not now"}}}}}})
            return
        if self.consent:
            self.reply({"event": {"_0": {"awaitingUserConsent": {}}}})
        salt = os.urandom(16)
        server = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt,
                            srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", self.code))
        self.tlv([(tlv8.STATE, b"\x02"), (tlv8.SALT, salt), (tlv8.PUBLIC_KEY, server.public())])
        m3 = self.hear_tlv("setupManualPairing", False)
        s = server.process(m3[tlv8.PUBLIC_KEY])
        if not srp.same(s.client_proof, m3[tlv8.PROOF]):
            self.tlv([(tlv8.STATE, b"\x04"), (tlv8.ERROR, b"\x02")])
            return
        self.tlv([(tlv8.STATE, b"\x04"), (tlv8.PROOF, s.server_proof)])
        key = crypto.hkdf_sha512(s.key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        m5 = self.hear_tlv("setupManualPairing", False)
        assert m5[tlv8.STATE] == b"\x05"
        host = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PS-Msg05", m5[tlv8.ENCRYPTED_DATA]))
        signed = crypto.hkdf_sha512(s.key, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
        assert ed25519_verify(host[tlv8.PUBLIC_KEY], host[tlv8.SIGNATURE],
                              signed + host[tlv8.IDENTIFIER] + host[tlv8.PUBLIC_KEY])
        assert opack.decode(host[tlv8.INFO])["accountID"].encode() == host[tlv8.IDENTIFIER]
        info = opack.encode({"altIRK": self.irk, "name": "Phone", "model": "iPhone15,2", "accountID": "A",
                             "remotepairing_udid": "00008120-TEST"})
        inner = tlv8.encode([(tlv8.IDENTIFIER, b"A"), (tlv8.PUBLIC_KEY, bytes(32)), (tlv8.INFO, info)])
        self.tlv([(tlv8.STATE, b"\x06"), (tlv8.ENCRYPTED_DATA, crypto.chacha_seal(key, b"\0\0\0\0PS-Msg06", inner))])
        self.host = host


class MadeFromLockdown(Opening):
    """A RemotePairing record made over the Lockdown file's tunnel."""

    def setUp(self):
        super().setUp()
        self.app.status = lambda text: None

    def service(self, **kw):
        d = TunnelService(**kw)

        def connect(s, names):
            self.assertEqual(names, (remote_record.SERVICE,))
            return d.conn
        self.patched(session.Session, "connect", connect)
        return d

    def test_beside_the_lockdown_record(self):
        for consent in (True, False):
            flow.forget()
            self.app.drop_session()
            self.lockdownd()
            self.import_file(KEYS.record(udid=None))
            d = self.service(consent=consent)
            self.assertEqual(self.app.make_remote(), direct_remote.MADE)
            self.assertIsNone(d.error)
            r = flow.load_record("")
            self.assertEqual((r.host.identifier.encode(), r.host.public_key()),
                             (d.host[tlv8.IDENTIFIER], d.host[tlv8.PUBLIC_KEY]), "the one this iPhone was given")
            self.assertEqual((r.host.alt_irk, r.peer.udid, r.imported), (d.irk, "00008120-TEST", "lock.plist"))
            self.assertEqual(r.lockdown["HostID"], KEYS.host_id)
            self.assertEqual(r.lockdown["HostPrivateKey"], KEYS.record()["HostPrivateKey"])
            k = imported.kind_of(r.handed_over())
            self.assertTrue(k.remote and k.lockdown)
            self.assertIsNotNone(direct.record(), "Direct Connection goes on with the Lockdown file")
            self.assertEqual([e["sequenceNumber"] for e in d.envelopes], list(range(len(d.envelopes))))
            self.assertFalse(self.app.snapshot()["direct"]["alone"], "Loopback works now")

    def test_what_apps_are_handed(self):
        self.lockdownd()
        self.import_file(KEYS.record())
        self.service()
        s, record = self.app.device(), flow.load_record("")
        self.assertIsNotNone(self.app.with_remote_record(s, record).host)
        # Not where it's not needed: a record there already, a tunnel through Loopback, iOS below 26.4.
        self.patched(remote_record, "make", lambda s: self.fail("not needed"))
        both = flow.load_record("")
        self.assertIs(self.app.with_remote_record(s, both), both)
        self.assertIs(self.app.with_remote_record(mock.MagicMock(on_lockdown=False), record), record)
        with mock.patch.dict(os.environ, SIBOOTX_IOS="18.5"):
            self.assertIs(self.app.with_remote_record(s, record), record)

    def test_siboots_own_pairing_is_never_replaced(self):
        host = self.own_pairing()
        self.lockdownd()
        self.import_file(KEYS.record())
        with self.assertRaises(app_mod.Failure) as e:
            self.app.make_remote()
        self.assertEqual(str(e.exception), direct_remote.HAS_ONE)
        # Paired with Settings while the record was made.
        flow.forget()
        self.import_file(KEYS.record())
        made = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer())
        self.patched(remote_record, "make", lambda s: state.write_private(
            flow.record_path(""), identity.record_xml(host, identity.Peer(udid="U"))) or made)
        self.assertEqual(self.app.add_remote_record(None).host.identifier, host.identifier)
        self.assertEqual(flow.load_record("").host.identifier, host.identifier)

    def test_refused_the_file_stays(self):
        for kw, why in ((dict(refuse=True), "Not now"), (dict(code=b"123456"), "M3")):
            self.app.drop_session()
            self.lockdownd()
            self.import_file(KEYS.record())
            before = flow.load_record("").raw
            self.service(**kw)
            with self.assertRaises(app_mod.Failure) as e:
                self.app.make_remote()
            self.assertIn(why, str(e.exception))
            self.assertEqual(flow.load_record("").raw, before)
            self.service(**kw)
            record = flow.load_record("")
            self.assertIs(self.app.with_remote_record(self.app.device(), record), record, "apps get it as it is")

    def test_an_iphone_without_the_service(self):
        self.lockdownd()
        self.import_file(KEYS.record())
        with self.assertRaises(app_mod.Failure) as e:
            self.app.make_remote()
        self.assertIn("does not offer", str(e.exception))

    def test_the_pages_actions(self):
        self.own_pairing()
        self.assertTrue(web.action(self.app, {"action": "make_remote"}, None)["ok"])
        for _ in range(200):
            if not self.app.busy():
                break
            time.sleep(0.01)
        self.assertIn("already", self.app.snapshot()["task"]["error"])


if __name__ == "__main__":
    unittest.main()
