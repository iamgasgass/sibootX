"""Direct Connection (device/direct.py): this iPhone's own lockdownd at its
own address, without a loopback VPN. The addresses it's tried at, the socket,
the Lockdown record kept apart, and what the app does with it, against the
stand-in lockdownd of test_import.py."""

import base64
import os
import plistlib
import socket
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOTX_HOME)
from sibootx import app as app_mod, state, web  # noqa: E402
from sibootx.device import direct, lockdown, services, session  # noqa: E402
from sibootx.pairing import flow, identity, netinfo  # noqa: E402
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
                                                         "alone": False})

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
        # Without a pairing, it's this iPhone's pairing too.
        flow.forget()
        self.assertTrue(act(KEYS.record())["ok"])
        self.assertEqual((flow.load_record("").imported, direct.record().imported), ("lock.plist", "lock.plist"))

    def test_forgetting_the_pairing_forgets_it(self):
        self.import_file(KEYS.record())
        self.app.forget_pairing()
        self.assertIsNone(direct.record())
        self.assertFalse(os.path.exists(state.path("direct.plist")))


class Opens(Base):
    """device() goes through Direct Connection first."""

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

    def loopback(self):
        """Stands in for the tunnel through Loopback."""
        opened = []
        p = mock.patch.object(self.app, "_dial", lambda record, wait, kept: opened.append(record) or mock.MagicMock(
            udid="U", properties={}, direct=""))
        p.start()
        self.addCleanup(p.stop)
        return opened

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


if __name__ == "__main__":
    unittest.main()
