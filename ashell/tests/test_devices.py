"""Other iPhones on the same Wi-Fi (Tools › Devices, siboot 2.10.0): the
list and each iPhone's own files, the RemotePairing services found on the
network (a stand-in mDNSResponder), finding an iPhone again at its new
address by its identifier, and where another iPhone's pairing is kept.

    python3 -I tests/test_devices.py"""

import base64
import errno
import json
import os
import socket
import struct
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOTX_HOME)
from test_device import DEVICE_REPLY, handshake_server  # noqa: E402
from sibootx import app as app_mod, devices, install, state, web  # noqa: E402
from sibootx.device import session  # noqa: E402
from sibootx.pairing import announcer, flow, identity, mdns, netinfo, siphash, ways  # noqa: E402

# The altIRK every paired stand-in iPhone sent (record()), and the authTag
# its `_remotepairing._tcp` service publishes with an identifier of the
# moment: opaque, never the one pairing gave.
IRK = b"k" * 16


def tag(identifier, irk=IRK):
    return base64.b64encode(siphash.auth_tag(irk, identifier)).decode()

WIFI = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255
"""


def clean():
    for name in (devices.TARGET, devices.REGISTRY, "pairing.plist", "installed.json", "device-port", "imported.plist", "imported-name"):
        try:
            os.remove(state.path(name))
        except OSError:
            pass
    state.remove_tree(state.path(devices.DIR))


def record(udid="00008110-000A1B2C3D4E5F60", name="Other", identifier="5F2C1A4E-0000-4000-8000-00000000BEEF"):
    r = identity.PairingRecord(identity.HostIdentity.generate(),
                               identity.Peer(udid, identifier, name, "iPhone15,2", b"k" * 16, b"p" * 32))
    return r


def paired(udid, ip="", identifier="ID-" + "1" * 8, name="Other"):
    devices.remember(udid, name=name, identifier=identifier)
    if ip:
        devices.note_ip(udid, ip, "typed")
    state.write_private(flow.record_path(udid), record(udid, name, identifier).to_xml())


class Registry(unittest.TestCase):
    def setUp(self):
        clean()

    def test_addresses(self):
        for ip in ("192.168.1.42", "10.0.0.1", "172.16.5.4", "1.2.3.4", "223.255.255.255"):
            self.assertTrue(devices.valid_ipv4(ip), ip)
        for ip in ("", "192.168.1", "192.168.1.256", "192.168.01.4", "127.0.0.1", "0.1.2.3", "224.0.0.251",
                   "255.255.255.255", "a.b.c.d", " 192.168.1.4", "192.168.1.4 ", "1..2.3", None, 5, "１.2.3.4"):
            self.assertFalse(devices.valid_ipv4(ip), repr(ip))
        for udid in ("00008110-000A1B2C3D4E5F60", "abc", "A" * 64):
            self.assertTrue(devices.valid_udid(udid))
        for udid in ("", "-a", "a/b", "../x", "A" * 65, "a b", None):
            self.assertFalse(devices.valid_udid(udid), repr(udid))

    def test_each_iphone_keeps_its_own_files(self):
        udid = "00008110-000A1B2C3D4E5F60"
        self.assertEqual(devices.current(), "")
        self.assertEqual(devices.path("installed.json"), state.path("installed.json"))
        install.save([install.Installed(bundle_id="com.this.app", name="This")])
        with self.assertRaises(ValueError):
            devices.select(udid)            # not paired yet
        paired(udid, "192.168.1.50")
        devices.select(udid)
        self.assertEqual(devices.current(), udid)
        self.assertEqual(devices.path("installed.json"), os.path.join(state.home(), "devices", udid, "installed.json"))
        self.assertEqual(install.installed(), [])
        install.save([install.Installed(bundle_id="com.other.app", name="Other app", expires=123)])
        self.assertEqual([e.bundle_id for e in install.installed()], ["com.other.app"])
        self.assertEqual([e.bundle_id for e in install.installed("")], ["com.this.app"])
        self.assertEqual(flow.load_record().peer.udid, udid)
        # A changed address takes the saved port with it.
        state.write_private(devices.path("device-port"), "50001")
        devices.note_ip(udid, "192.168.1.50", "network")
        self.assertTrue(os.path.exists(devices.path("device-port")))
        devices.note_ip(udid, "192.168.1.51", "network")
        self.assertFalse(os.path.exists(devices.path("device-port")))
        d = devices.find(udid)
        self.assertEqual((d["ip"], d["how"]), ("192.168.1.51", "network"))
        self.assertGreater(d["ip_at"], 0)
        with self.assertRaises(ValueError):
            devices.remember(udid, ip="127.0.0.1")
        # Forgotten: its files go, this iPhone is selected again, its own list stays.
        self.assertTrue(devices.forget(udid))
        self.assertEqual(devices.current(), "")
        self.assertFalse(os.path.exists(devices.folder(udid)))
        self.assertEqual([e.bundle_id for e in install.installed()], ["com.this.app"])
        self.assertFalse(devices.forget(udid))

    def test_a_damaged_list_is_read_as_far_as_it_goes(self):
        state.write_private(state.path(devices.REGISTRY), json.dumps([
            {"udid": "good", "name": "A", "ip": "192.168.1.9", "ip_at": 5, "how": "typed"},
            {"udid": "../evil", "name": "B"}, {"udid": "good", "name": "dup"}, "junk",
            {"udid": "bad-ip", "ip": "999.1.1.1", "how": "magic", "seen": -1, "name": 3}]))
        listed = devices.listed()
        self.assertEqual([d["udid"] for d in listed], ["good", "bad-ip"])
        self.assertEqual((listed[1]["ip"], listed[1]["how"], listed[1]["seen"], listed[1]["name"]), ("", "", 0, ""))
        # A selection whose pairing went stays (what comes next pairs it again); one not listed is this iPhone.
        state.write_private(state.path(devices.TARGET), "good")
        self.assertEqual(devices.current(), "good")
        self.assertFalse(devices.has_pairing("good"))
        state.write_private(state.path(devices.TARGET), "gone")
        self.assertEqual(devices.current(), "")
        state.write_private(state.path(devices.REGISTRY), "{not json")
        self.assertEqual(devices.listed(), [])


class Responder(threading.Thread):
    """A stand-in mDNSResponder: answers a PTR question for
    _remotepairing._tcp with PTR, SRV, TXT and A records (or only the PTR,
    then SRV and TXT when asked for the instance)."""

    def __init__(self, identifier, ip, port, split=False, auth_tag="AAAA"):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.identifier, self.ip, self.service_port, self.split = identifier, ip, port, split
        self.auth_tag = auth_tag
        self.asked = []

    def run(self):
        instance = "a1b2c3d4e5f6.%s" % session.SERVICE
        host = "Other-iPhone.local"
        while True:
            try:
                packet, sender = self.sock.recvfrom(9000)
            except OSError:
                return
            _, questions, _ = mdns.parse(packet)
            self.asked.append([(q[0], q[1]) for q in questions])
            txt = b"".join(bytes((len(e),)) + e for e in (
                b"identifier=" + self.identifier.encode(), b"authTag=" + self.auth_tag.encode(), b"ver=26"))
            srv = mdns.record(instance, mdns.SRV, struct.pack(">HHH", 0, 0, self.service_port) + mdns.name(host), 120)
            records = []
            if any(q[1] == mdns.PTR for q in questions):
                records.append(mdns.record(session.SERVICE, mdns.PTR, mdns.name(instance), 120))
                if not self.split:
                    records += [srv, mdns.record(instance, mdns.TXT, txt, 120),
                                mdns.record(host, mdns.A, socket.inet_aton(self.ip), 120)]
            else:
                records += [srv, mdns.record(instance, mdns.TXT, txt, 120)]
            self.sock.sendto(mdns.header(len(records)) + b"".join(records), sender)

    def close(self):
        self.sock.close()


class Browse(unittest.TestCase):
    def setUp(self):
        clean()
        self.patches = [mock.patch.object(netinfo, "discover", lambda: {
            "wifi": {"addr": "127.0.0.1", "broadcast": None}, "inets": [("en0", "192.168.1.127")]})]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def responder(self, *a, **kw):
        r = Responder(*a, **kw)
        r.start()
        self.addCleanup(r.close)
        p = mock.patch.object(mdns, "PORT", r.port)
        p.start()
        self.addCleanup(p.stop)
        return r

    def test_services_with_their_identifier(self):
        self.responder("5F2C1A4E-BEEF", "192.168.1.50", 49152)
        found = session.browse(0.5, ["127.0.0.1"])
        self.assertEqual(found, [{"identifier": "5F2C1A4E-BEEF", "auth_tag": "AAAA", "ip": "192.168.1.50",
                                  "port": 49152, "instance": "a1b2c3d4e5f6._remotepairing._tcp.local"}])

    def test_srv_and_txt_asked_for_when_only_the_ptr_came(self):
        r = self.responder("ID-2", "192.168.1.60", 50111, split=True)
        found = session.browse(0.4, ["127.0.0.1"])
        self.assertEqual([(f["identifier"], f["ip"], f["port"]) for f in found], [("ID-2", "127.0.0.1", 50111)])
        self.assertEqual(r.asked[1], [("a1b2c3d4e5f6._remotepairing._tcp.local", mdns.SRV),
                                      ("a1b2c3d4e5f6._remotepairing._tcp.local", mdns.TXT)])

    def test_who_answered_is_kept_for_the_answer(self):
        r = self.responder("ID-3", "192.168.1.70", 49152)
        session.browse(0.3, [])
        # This iPhone is asked first, and both questions go in one packet.
        self.assertEqual(r.asked[0], [(session.SERVICE, mdns.PTR), (session.SERVICES, mdns.PTR)])
        self.assertEqual(session.LAST["own"], "127.0.0.1")
        self.assertIn("127.0.0.1", session.LAST["responders"])

    def test_why_no_other_iphone_answered(self):
        own = {"192.168.1.161"}
        none = session.why_none({"asked": 254, "not_sent": 1, "responders": {}}, own)
        self.assertIn("not even this iPhone", none)
        alone = session.why_none({"asked": 254, "not_sent": 0, "responders": {"192.168.1.161": ["_remotepairing._tcp"]}}, own)
        self.assertIn("Only this iPhone answered", alone)
        other = session.why_none({"asked": 254, "not_sent": 0, "responders": {
            "192.168.1.161": [], "192.168.1.20": ["_airplay._tcp"]}}, own)
        self.assertTrue(other.startswith("192.168.1.20 answered without an iPhone's pairing service"), other)
        # As in a log from a real Wi-Fi: a Chromecast and a Matter device answered, the other iPhone didn't.
        silent = session.why_none({"asked": 255, "not_sent": 0, "responders": {
            "192.168.1.161": ["_remotepairing._tcp"], "192.168.1.224": ["_googlecast._tcp"],
            "192.168.1.95": ["_matterd._udp", "_t35._sub._matterd._udp"]}}, own)
        self.assertTrue(silent.startswith("The other iPhone didn't answer: only 192.168.1.224, 192.168.1.95 did, "
                                          "and none is an iPhone."), silent)
        self.assertNotIn("Developer Mode", silent)
        self.assertIn("Pair another iPhone", silent)
        quiet = session.why_none({"asked": 255, "not_sent": 0, "responders": {
            "192.168.1.161": [], "192.168.1.7": []}}, own)
        self.assertIn("192.168.1.7 answered without", quiet)
        self.assertTrue(session.looks_apple(["_companion-link._tcp"]))
        self.assertFalse(session.looks_apple(["_googlecast._tcp"]))
        held = session.why_none({"asked": 254, "not_sent": 249, "responders": {}}, own)
        self.assertIn("about 20 seconds", held)
        self.assertEqual(session.who_answered({}, ""), "nothing answered")
        self.assertEqual(session.who_answered({"192.168.1.20": ["_airplay._tcp"], "192.168.1.161": []}, "192.168.1.161"),
                         "answers from 2: 192.168.1.161 (this iPhone): no services; 192.168.1.20: _airplay._tcp")

    def test_without_wifi_nothing_is_asked(self):
        with mock.patch.object(netinfo, "discover", lambda: {"wifi": None, "inets": []}):
            self.assertEqual(session.browse(0.2, ["127.0.0.1"]), [])

    def test_the_other_iphone_is_found_again_by_its_auth_tag(self):
        udid = "00008110-000A1B2C3D4E5F60"
        device = handshake_server(DEVICE_REPLY)
        self.addCleanup(device.close)
        port = device.getsockname()[1]
        # It publishes an identifier of the moment, not the one pairing gave:
        # the authTag its altIRK makes says it's this one.
        self.responder("OPAQUE-7", "127.0.0.1", port, auth_tag=tag("OPAQUE-7"))
        paired(udid, "192.168.1.50", identifier="ID-OTHER")
        devices.select(udid)
        knocked = []
        real, real_browse = session.knock, session.browse

        def knock(host, p, answer):
            knocked.append((host, p))
            # Its old address answers no more: nothing comes back from there.
            return session.SILENT if host == "192.168.1.50" else real(host, p, answer)
        with mock.patch.object(session, "knock", knock), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): real_browse(0.3, ["127.0.0.1"])):
            self.assertEqual(session.endpoint(), ("127.0.0.1", port))
        self.assertEqual(knocked, [("192.168.1.50", 49152), ("127.0.0.1", port)])
        # Not a LAN address (a test's): kept as it was; the port is the one found.
        self.assertEqual(devices.find(udid)["ip"], "192.168.1.50")
        self.assertEqual(open(devices.path("device-port")).read(), str(port))
        self.assertGreater(devices.find(udid)["seen"], 0)
        # Nowhere on the network either: said in words, not a sweep of a silent address.
        with mock.patch.object(session, "knock", lambda host, p, answer: session.SILENT), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): []), \
                mock.patch.object(session, "_sweep", lambda *a, **kw: self.fail("swept")):
            with self.assertRaises(session.NoRoute) as e:
                session.endpoint()
        self.assertIn("Other doesn't answer on this Wi-Fi", str(e.exception))

    def test_a_new_lan_address_is_kept(self):
        udid = "00008110-000A1B2C3D4E5F61"
        paired(udid, "192.168.1.50", identifier="ID-NEW")
        devices.select(udid)
        answers = {("192.168.1.66", 49152): session.ANSWERED, ("192.168.1.77", 49152): session.ANSWERED}
        with mock.patch.object(session, "knock", lambda host, p, answer: answers.get((host, p), session.SILENT)), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): [
                    # Another iPhone's, even with the identifier pairing gave: not its authTag.
                    {"identifier": "ID-NEW", "auth_tag": tag("ID-NEW", b"x" * 16), "ip": "192.168.1.66",
                     "port": 49152, "instance": "x"},
                    {"identifier": "OPAQUE-1", "auth_tag": tag("OPAQUE-1"), "ip": "192.168.1.77", "port": 49152,
                     "instance": "y"}]):
            self.assertEqual(session.endpoint(), ("192.168.1.77", 49152))
        self.assertEqual((devices.find(udid)["ip"], devices.find(udid)["how"]), ("192.168.1.77", "network"))

    def test_route_for_another_iphone_is_wifi_alone(self):
        udid = "00008110-000A1B2C3D4E5F62"
        paired(udid, "192.168.1.50")
        devices.select(udid)
        with mock.patch.object(netinfo, "run_ifconfig", lambda: (WIFI, "test")), \
                mock.patch.object(session, "vpn_up", lambda *a, **kw: self.fail("loopback asked for")):
            self.assertIsNone(session.route())
        with mock.patch.object(netinfo, "run_ifconfig", lambda: ("en0: flags=8822<BROADCAST> mtu 1500\n", "test")):
            self.assertEqual(session.route(), session.REMOTE_NEEDS_WIFI % "Other")


class Stability(unittest.TestCase):
    """What made Tools › Devices unstable: a search still running for one
    iPhone noting a port on the one selected since; the list written by two
    threads at once; an address the Wi-Fi gave to another device; an
    iPhone's A record of another network."""

    def setUp(self):
        clean()

    def test_a_search_keeps_the_port_to_the_iphone_it_looks_for(self):
        udid = "00008110-000A1B2C3D4E5F70"
        paired(udid, "192.168.1.50")
        devices.select(udid)
        # This iPhone's search, done after another iPhone was selected.
        session._save_port(50123, "")
        self.assertEqual(state.read_text("device-port").strip(), "50123")
        self.assertFalse(os.path.exists(devices.path("device-port", udid)))
        self.assertIsNone(session._saved_port(udid))
        self.assertEqual(session._saved_port(""), 50123)
        session._save_port(50999, udid)
        self.assertEqual(session._saved_port(), 50999)
        session._forget_port("")
        self.assertIsNone(session._saved_port(""))
        self.assertEqual(session._saved_port(udid), 50999)

    def test_the_list_written_by_threads_at_once_loses_nothing(self):
        udids = ["00008110-0000000000000%03d" % i for i in range(8)]
        errors = []

        def note(u):
            try:
                for n in range(15):
                    devices.remember(u, name="N%d" % n, seen=n + 1)
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=note, args=(u,)) for u in udids]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(d["udid"] for d in devices.listed()), udids)
        self.assertTrue(all(d["seen"] == 15 and d["name"] == "N14" for d in devices.listed()))
        self.assertEqual([f for f in os.listdir(state.home()) if f.endswith(".tmp")], [])

    def test_the_a_record_on_this_wifi(self):
        wifi = {"addr": "192.168.1.127", "mask": "255.255.255.0"}
        self.assertEqual(session._on_wifi(["172.20.10.1", "192.168.1.50"], wifi, "192.168.1.9"), "192.168.1.50")
        self.assertEqual(session._on_wifi(["172.20.10.1"], wifi, "192.168.1.9"), "192.168.1.9")
        self.assertEqual(session._on_wifi([], wifi, "192.168.1.9"), "192.168.1.9")
        self.assertEqual(session._on_wifi(["10.0.0.5"], {"addr": "10.0.0.2"}, "10.0.0.9"), "10.0.0.5")
        # Where it answered from, when it's one of its addresses; never this iPhone's own address.
        self.assertEqual(session._on_wifi(["192.168.1.50", "192.168.1.60"], wifi, "192.168.1.60"), "192.168.1.60")
        self.assertEqual(session._on_wifi(["192.168.1.127", "192.168.1.60"], wifi, "192.168.1.60"), "192.168.1.60")
        self.assertEqual(session._on_wifi(["192.168.1.127"], wifi, "192.168.1.60"), "192.168.1.60")
        self.assertEqual(session._on_wifi(["192.168.1.127", "192.168.1.61"], wifi, "192.168.1.9"), "192.168.1.61")

    def test_an_address_given_to_another_device_is_left_for_where_the_iphone_is(self):
        udid = "00008110-000A1B2C3D4E5F71"
        paired(udid, "192.168.1.50", identifier="ID-MOVED")
        devices.select(udid)
        app = app_mod.App()
        opened = []

        class Session:
            def __init__(self, record, where):
                opened.append(tuple(where))
                if tuple(where) == ("192.168.1.50", 49152):
                    raise session.NotPaired("not paired")
        found = [{"identifier": "OPAQUE-M", "auth_tag": tag("OPAQUE-M"), "ip": "192.168.1.51", "port": 49152,
                  "instance": "m"}]
        with mock.patch.object(session, "Session", Session), \
                mock.patch.object(session, "endpoint", lambda *a, **kw: ("192.168.1.50", 49152)), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): found), \
                mock.patch.object(session, "knock", lambda host, p, answer: session.ANSWERED):
            s = app._open_session(flow.load_record())
        self.assertIsInstance(s, Session)
        self.assertEqual(opened, [("192.168.1.50", 49152), ("192.168.1.51", 49152)])
        self.assertEqual((devices.find(udid)["ip"], devices.find(udid)["how"]), ("192.168.1.51", "network"))
        # Nowhere else: what the first said is what's reported.
        opened.clear()
        with mock.patch.object(session, "Session", Session), \
                mock.patch.object(session, "endpoint", lambda *a, **kw: ("192.168.1.50", 49152)), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): []):
            with self.assertRaises(session.NotPaired):
                app._open_session(flow.load_record())
        self.assertEqual(opened, [("192.168.1.50", 49152)])


class Pairing(unittest.TestCase):
    def setUp(self):
        clean()

    def test_another_iphones_pairing_is_kept_apart(self):
        placed = {}
        r = record()
        with mock.patch.object(session, "own_addresses", lambda: {"192.168.1.127"}):
            where = app_mod.App._place_pairing(r, "192.168.1.50", placed)
            self.assertEqual(where, flow.record_path(r.peer.udid))
            self.assertEqual(placed, {"udid": r.peer.udid})
            d = devices.find(r.peer.udid)
            self.assertEqual((d["name"], d["model"], d["identifier"], d["alt_irk"], d["ip"], d["how"]),
                             ("Other", "iPhone15,2", r.peer.identifier, IRK.hex(), "192.168.1.50", "pairing"))
            # This iPhone pairing itself connects from its own address: kept as this iPhone's.
            placed = {}
            self.assertEqual(app_mod.App._place_pairing(r, "192.168.1.127", placed), state.path("pairing.plist"))
            self.assertEqual(placed, {"udid": ""})
            self.assertEqual(app_mod.App._place_pairing(r, "127.0.0.1", {}), state.path("pairing.plist"))
            nameless = record(udid="", identifier="")
            with self.assertRaises(flow.Failed):
                app_mod.App._place_pairing(nameless, "192.168.1.51", {})

    def test_a_typed_address_is_announced_to(self):
        from sibootx.pairing import announcer, ways
        net = ways.Net({"wifi": {"addr": "192.168.1.127", "broadcast": "192.168.1.255"}}, "192.168.1.50")
        self.assertEqual(ways.Way(net, ways.TARGET).destinations(), [("192.168.1.50", mdns.PORT)])
        self.assertEqual(ways.Way(ways.Net({"wifi": None}), ways.TARGET).destinations(), [])
        a = announcer.Announcer(state.home(), target="192.168.1.50")
        self.assertEqual(a.way_ids, list(ways.DEFAULT) + [ways.TARGET])
        self.assertEqual(announcer.Announcer(state.home()).way_ids, list(ways.DEFAULT))

    def test_peer_address(self):
        from sibootx.pairing import announcer
        self.assertEqual(announcer.peer_address("::ffff:192.168.1.50"), "192.168.1.50")
        self.assertEqual(announcer.peer_address("192.168.1.50"), "192.168.1.50")
        self.assertEqual(announcer.peer_address("fe80::1%en0"), "fe80::1")


class Tools(unittest.TestCase):
    def setUp(self):
        clean()
        self.app = app_mod.App()
        self.app.status = lambda t: None

    def test_selecting_and_the_page(self):
        udid = "00008110-000A1B2C3D4E5F63"
        paired(udid, "192.168.1.50", name="Kid's iPhone")
        devices.remember(udid, ios="27.1")
        install.save([install.Installed(bundle_id="com.this.app", name="This", expires=install.now() + 3 * 86400 + 60)])
        with mock.patch.object(app_mod.App, "check_network", lambda self: None):
            with self.assertRaises(app_mod.Failure):
                self.app.select_device("nope")
            self.app.select_device(udid)
            install.save([install.Installed(bundle_id="com.kid.app", name="Kid app",
                                            expires=install.now() + 5 * 86400 + 60)])
            snap = self.app.snapshot()
            self.assertEqual(snap["device"]["name"], "Kid's iPhone")
            self.assertEqual(snap["device"]["ios"], "27.1")
            view = snap["devices"]
            self.assertEqual(view["target"], udid)
            self.assertEqual([(a["bundle_id"], a["days"]) for a in view["this"]["apps"]], [("com.this.app", 3)])
            other = view["others"][0]
            self.assertEqual((other["udid"], other["name"], other["ip"], other["paired"]),
                             (udid, "Kid's iPhone", "192.168.1.50", True))
            self.assertEqual([(a["bundle_id"], a["days"]) for a in other["apps"]], [("com.kid.app", 5)])
            self.assertEqual([e.bundle_id for e in install.installed()], ["com.kid.app"])
            self.app.select_device("")
            self.assertEqual([e.bundle_id for e in install.installed()], ["com.this.app"])
            self.app.select_device(udid)
            self.app.forget_device(udid)
            self.assertEqual(devices.current(), "")
            self.assertEqual(self.app.snapshot()["devices"]["others"], [])

    def test_typed_address(self):
        udid = "00008110-000A1B2C3D4E5F64"
        paired(udid, "192.168.1.50")
        for bad in ("", "999.1.1.1", "localhost", "127.0.0.1"):
            with self.assertRaises(app_mod.Failure):
                self.app.set_device_ip(udid, bad)
        with self.assertRaises(app_mod.Failure):
            self.app.set_device_ip("nope", "192.168.1.9")
        for k, said in ((session.ANSWERED, "answers at"), (session.CLOSED, "Something answers"),
                        (session.SILENT, "nothing answers")):
            with mock.patch.object(session, "knock", lambda host, port, answer, k=k: k):
                self.assertIn(said, self.app.set_device_ip(udid, " 192.168.1.9 "))
        self.assertEqual((devices.find(udid)["ip"], devices.find(udid)["how"]), ("192.168.1.9", "typed"))

    def test_looking_on_the_wifi(self):
        udid = "00008110-000A1B2C3D4E5F65"
        paired(udid, "192.168.1.50", identifier="ID-KNOWN", name="Known")
        with mock.patch.object(netinfo, "run_ifconfig", lambda: (WIFI, "test")), \
                mock.patch.object(session, "own_addresses", lambda: {"192.168.1.127"}), \
                mock.patch.object(session, "browse", lambda wait=1.5, ask=(): [
                    {"identifier": "ID-MINE", "auth_tag": "", "ip": "192.168.1.127", "port": 49152, "instance": "a"},
                    {"identifier": "OPAQUE-K", "auth_tag": tag("OPAQUE-K"), "ip": "192.168.1.88", "port": 49152,
                     "instance": "b"},
                    {"identifier": "ID-KNOWN", "auth_tag": tag("ID-KNOWN", b"n" * 16), "ip": "192.168.1.90",
                     "port": 50000, "instance": "c"}]):
            said = self.app.find_devices()
        self.assertEqual(said, "2 other iPhones on this Wi-Fi. New address for Known.")
        self.assertEqual(devices.find(udid)["ip"], "192.168.1.88")
        self.assertEqual([(x["ip"], x["udid"], x["this"]) for x in self.app.snapshot()["discovered"]],
                         [("192.168.1.127", "", True), ("192.168.1.88", udid, False), ("192.168.1.90", "", False)])
        with mock.patch.object(netinfo, "run_ifconfig", lambda: ("en0: flags=8822<BROADCAST> mtu 1500\n", "test")):
            with self.assertRaises(app_mod.Failure):
                self.app.find_devices()

    def test_an_install_on_another_iphone_isnt_opened_here(self):
        udid = "00008110-000A1B2C3D4E5F66"
        paired(udid, "192.168.1.50", name="Kid's iPhone")
        devices.select(udid)
        self.assertEqual(app_mod.route_guide("x")["title"], "Reach the other iPhone")
        with self.assertRaises(RuntimeError):
            self.app.lc_sources()


class ImportPairing(unittest.TestCase):
    """Tools › Pairing › Import pairing file and the pairing popup's, as
    siboot X for iSH has them (app.rs import_pairing, pairing_question)."""

    def setUp(self):
        clean()
        self.app = app_mod.App()
        self.app.status = lambda t: None

    @staticmethod
    def b64(data):
        import base64
        return base64.b64encode(data).decode()

    def test_a_pairing_file_kept_in_place_of_this_iphones(self):
        r = record("00008120-0011223344556677", "Nick's iPhone")
        self.app.i["device"].update(udid="00008120-OLD", ios="18.5")
        got, _ = self.app.import_pairing(self.b64(r.to_xml()))
        self.assertEqual(self.app.i["device"]["ios"], "", "another iPhone's: read at the next connection")
        self.assertEqual(got.peer.name, "Nick's iPhone")
        kept = flow.load_record("")
        self.assertEqual((kept.host.identifier, kept.peer.udid), (r.host.identifier, "00008120-0011223344556677"))
        d = self.app.i["device"]
        self.assertEqual((d["paired"], d["udid"], d["name"], d["model"]),
                         (True, "00008120-0011223344556677", "Nick's iPhone", "iPhone15,2"))
        # One from elsewhere (LL Pair, SideStore) has only our side: it's enough. A binary plist too.
        import plistlib
        bare = plistlib.dumps(r.host.base_dict(), fmt=plistlib.FMT_BINARY)
        self.assertEqual(self.app.import_pairing(self.b64(bare) + "\n")[0].peer.name, "")
        self.assertEqual(flow.load_record("").host.identifier, r.host.identifier)

    def test_what_isnt_one(self):
        for data, words in (("not base64!", "couldn't be read"), (self.b64(b"hello"), "isn't a pairing file"),
                            (self.b64(b'<?xml version="1.0"?><plist><dict><key>HostID</key><string>x</string>'
                                      b'</dict></plist>'), "isn't a pairing file"),
                            ("A" * (self.app.PAIRING_FILE_B64 + 100), "couldn't be read"), (None, "couldn't be read")):
            with self.assertRaises(app_mod.Failure) as e:
                self.app.import_pairing(data)
            self.assertIn(words, str(e.exception))
        self.assertIsNone(flow.load_record(""))

    def test_from_the_pairing_popup_with_no_network(self):
        r = record("00008120-0011223344556677", "Nick's iPhone")
        asked = []

        def ask(kind, title, **kw):
            asked.append(dict(kw, kind=kind, title=title))
            return {"import": self.b64(r.to_xml())}
        self.app.ask = ask
        refuse = lambda *a: (_ for _ in ()).throw(AssertionError("no network check for a pairing file"))
        with mock.patch.object(app_mod.App, "pairing_network", refuse), \
                mock.patch.object(app_mod.App, "check_route", refuse):
            self.assertEqual(self.app.pair_again(), "Paired with Nick's iPhone.")
        self.assertTrue(asked[0]["import"])
        self.assertEqual(asked[0]["button"], "Start pairing")
        self.assertIn("Import a pairing file instead", asked[0]["notes"][-1])
        self.assertEqual(flow.load_record("").peer.name, "Nick's iPhone")
        # Start pairing still checks the network first, then Loopback (Tools › Pairing).
        checked = []
        self.app.ask = lambda kind, title, **kw: True
        with mock.patch.object(app_mod.App, "pairing_network", lambda s: checked.append("wifi") or (_ for _ in ()).throw(
                app_mod.Failure("Pairing needs Wi-Fi"))), mock.patch.object(app_mod.App, "check_route",
                                                                           lambda s: checked.append("route")):
            with self.assertRaises(app_mod.Failure):
                self.app.pair_again()
        self.assertEqual(checked, ["wifi"])
        # Closed: cancelled.
        self.app.ask = lambda kind, title, **kw: None
        with self.assertRaises(app_mod.Cancelled):
            self.app.pair_now()

    def test_the_page_action(self):
        r = record("00008120-0011223344556677", "Nick's iPhone")
        reply = web.action(self.app, {"action": "import_pairing", "data": self.b64(r.to_xml())}, None)
        self.assertEqual(reply, {"ok": True, "message": "Imported pairing file (Nick's iPhone). siboot X connects with "
                                                        "it from now on."})
        import plistlib
        bare = self.b64(plistlib.dumps(identity.HostIdentity.generate().base_dict()))
        self.assertEqual(web.action(self.app, {"action": "import_pairing", "data": bare, "name": "rp.plist"}, None),
                         {"ok": True, "message": "Imported rp.plist. siboot X connects with it from now on."})
        self.assertFalse(web.action(self.app, {"action": "import_pairing", "data": "x"}, None)["ok"])
        # Not while siboot X works with the pairing it would replace.
        with mock.patch.object(app_mod.App, "busy", lambda s: True):
            self.assertEqual(web.action(self.app, {"action": "import_pairing", "data": self.b64(r.to_xml())}, None),
                             {"ok": False, "message": app_mod.BUSY})


class Expiry(unittest.TestCase):
    """Tools › Devices' days left: what the iPhone's profiles say, as My apps
    shows them, not the note siboot X made when it installed (the bug: two
    apps refreshed elsewhere, listed as expired)."""

    def setUp(self):
        clean()

    def test_the_iphones_profiles_win(self):
        now = install.now()
        install.save([install.Installed(bundle_id="com.a.TEAM", name="A", expires=now - 3 * 86400),
                      install.Installed(bundle_id="com.b.TEAM", name="B", expires=now + 86400),
                      install.Installed(bundle_id="com.c.TEAM", name="C", expires=now - 60)])
        kept = install.installed()
        listed = [{"bundle_id": "com.a.TEAM", "expires": now + 5 * 86400 + 60},
                  {"bundle_id": "com.b.TEAM", "expires": now + 86400},
                  {"bundle_id": "com.c.TEAM", "expires": 0}]
        self.assertTrue(app_mod.sync_expiry(kept, listed))
        got = {e.bundle_id: e.expires for e in install.installed()}
        self.assertEqual(got, {"com.a.TEAM": now + 5 * 86400 + 60, "com.b.TEAM": now + 86400, "com.c.TEAM": now - 60})
        self.assertFalse(app_mod.sync_expiry(install.installed(), listed))
        view = app_mod.App().devices_view()["this"]["apps"]
        self.assertEqual({a["bundle_id"]: a["days"] for a in view}, {"com.a.TEAM": 5, "com.b.TEAM": 1, "com.c.TEAM": 0})


class Recognized(unittest.TestCase):
    """Whose a `_remotepairing._tcp` service is: its identifier is opaque,
    the authTag its altIRK makes says (pymobiledevice3, jkcoxson/idevice)."""

    def setUp(self):
        clean()

    def test_siphash_and_the_auth_tag(self):
        # SipHash-2-4's own test vector: key 00..0f, message 00..0e.
        self.assertEqual(siphash.siphash24(bytes(range(16)), bytes(range(15))), 0xa129ca6149be45e5)
        k, i = bytes(range(16)), "5A7B2C9D-1E3F-4A5B-8C7D-9E0F1A2B3C4D"
        self.assertEqual(base64.b64encode(siphash.auth_tag(k, i)).decode(), "FOfW5DSk")
        self.assertTrue(siphash.auth_tag_matches(k, i, "FOfW5DSk"))
        # jkcoxson/idevice's test vector (peer_device.rs): an iPhone's altIRK, identifier and authTag.
        self.assertTrue(siphash.auth_tag_matches(base64.b64decode("Mgp6ZGPzXM2ku9br46vsiw=="),
                                                 "2BE6E510-0325-4365-923E-B14C6F57DB3A", "kXjlTr2l"))
        for irk, ident, t in ((b"x" * 16, i, "FOfW5DSk"), (k, i + "0", "FOfW5DSk"), (k, i, "FOfW5DSl"),
                              (k, i, "not base64!"), (k, i, ""), (k, "", "FOfW5DSk"), (k[:15], i, "FOfW5DSk"),
                              (b"", i, "FOfW5DSk"), (k, i, base64.b64encode(b"1234567").decode())):
            self.assertFalse(siphash.auth_tag_matches(irk, ident, t), (irk, ident, t))
        # The host's own, as it publishes it (identity.HostIdentity.txt).
        h = identity.HostIdentity.generate()
        self.assertTrue(siphash.auth_tag_matches(h.alt_irk, h.identifier, dict(h.txt("x"))["authTag"]))

    def test_which_iphone(self):
        a, b = "00008110-00000000000000A1", "00008110-00000000000000B2"
        paired(a, "192.168.1.50", identifier="ID-A")
        paired(b, "192.168.1.51", identifier="ID-B")
        devices.remember(b, alt_irk=(b"b" * 16).hex())        # its list has its own altIRK
        known = devices.listed()
        svc = lambda ident, t, ip: {"identifier": ident, "auth_tag": t, "ip": ip, "port": 49152}
        self.assertEqual(devices.which(svc("Q1", tag("Q1"), "10.0.0.9"), known)["udid"], a)      # pairing file's
        self.assertEqual(devices.which(svc("Q2", tag("Q2", b"b" * 16), "10.0.0.9"), known)["udid"], b)
        # The identifier pairing gave, or the address, without the authTag: nobody.
        self.assertIsNone(devices.which(svc("ID-A", tag("ID-A", b"z" * 16), "10.0.0.9"), known))
        self.assertIsNone(devices.which(svc("Q3", "", "192.168.1.50"), known))
        with self.assertRaises(ValueError):
            devices.remember(a, alt_irk="nothex")

    def test_paired_before_the_alt_irk_was_kept(self):
        udid = "00008110-00000000000000C3"
        devices.remember(udid, name="Old", identifier="ID-OLD")
        devices.note_ip(udid, "192.168.1.60", "pairing")
        r = identity.PairingRecord(identity.HostIdentity.generate(),
                                   identity.Peer(udid, "ID-OLD", "Old", "iPhone15,2", b"", b"p" * 32))
        state.write_private(flow.record_path(udid), r.to_xml())
        d = devices.find(udid)
        self.assertEqual(devices.alt_irk(d), b"")
        # Recognized where it last answered, or by the identifier pairing gave.
        self.assertEqual(devices.which({"identifier": "Z", "auth_tag": "AAAAAAAA", "ip": "192.168.1.60"}, [d]), d)
        self.assertEqual(devices.which({"identifier": "ID-OLD", "auth_tag": "", "ip": "10.1.1.1"}, [d]), d)
        self.assertIsNone(devices.which({"identifier": "Z", "auth_tag": "", "ip": "192.168.1.61"}, [d]))


class Subnet(unittest.TestCase):
    """What's asked and announced one address at a time, where a-Shell can't
    multicast and a broadcast may never leave the iPhone."""

    def test_the_subnets_addresses(self):
        h = netinfo.subnet_hosts("192.168.1.127", "255.255.255.0")
        self.assertEqual((len(h), h[:3]), (253, ["192.168.1.126", "192.168.1.128", "192.168.1.125"]))
        self.assertFalse({"192.168.1.0", "192.168.1.127", "192.168.1.255"} & set(h))
        wide = netinfo.subnet_hosts("10.0.0.5", "255.255.0.0")
        self.assertEqual((len(wide), wide[:2]), (netinfo.SUBNET_LIMIT, ["10.0.0.4", "10.0.0.6"]))
        self.assertEqual(netinfo.subnet_hosts("192.168.1.2", "255.255.255.252"), ["192.168.1.1"])
        for addr, mask in (("x", "255.0.0.0"), ("1.2.3.4", "255.0.255.0"), ("1.2.3.4", "255.255.255.255"),
                           ("1.2.3.4", "0.0.0.0"), (None, None)):
            self.assertEqual(netinfo.subnet_hosts(addr, mask), [], (addr, mask))

    def test_an_iphone_nobody_knew_the_address_of_is_asked(self):
        # Only through the subnet: no broadcast, no address asked.
        r = Responder("OPAQUE-S", "127.0.0.2", 49152)
        r.sock.close()
        r.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        r.sock.bind(("127.0.0.2", 0))
        r.start()
        self.addCleanup(r.close)
        with mock.patch.object(mdns, "PORT", r.sock.getsockname()[1]), \
                mock.patch.object(netinfo, "discover", lambda: {
                    "wifi": {"addr": "127.0.0.1", "mask": "255.255.255.252", "broadcast": None}, "inets": []}):
            found = session.browse(0.4)
        self.assertEqual([(f["identifier"], f["ip"]) for f in found], [("OPAQUE-S", "127.0.0.2")])

    def test_announced_to_every_address_and_nobodys_left_out_a_while(self):
        net = ways.Net({"wifi": {"addr": "192.168.1.127", "mask": "255.255.255.0", "broadcast": "192.168.1.255"}})
        w = ways.Way(net, ways.OTHER)
        w.dests = w.destinations()
        self.assertEqual(len(w.dests), 253)
        sent = []

        class Sock:
            def sendto(self, data, dest):
                sent.append(dest[0])
                if dest[0] != "192.168.1.50":
                    raise OSError(errno.EHOSTDOWN, "Host is down")
        w.sock = Sock()
        self.assertIsNone(w.send(b"x"))         # nobody's addresses aren't errors
        self.assertEqual((len(sent), w.sent, w.failed), (253, 1, 0))
        sent.clear()
        w.send(b"x")                            # only the one that took it, for DOWN_FOR
        self.assertEqual(sent, ["192.168.1.50"])
        with mock.patch.object(ways.time, "monotonic", lambda: 10 ** 9):
            sent.clear()
            w.send(b"x")
            self.assertEqual(len(sent), 253)

    def test_the_announcement_every_second_and_to_whom(self):
        a = announcer.Announcer(state.home(), target="192.168.1.50", other=True)
        self.assertEqual(a.interval, 1.0)
        self.assertEqual(a.way_ids, list(ways.DEFAULT) + [ways.TARGET, ways.OTHER])
        self.assertEqual(announcer.Announcer(state.home()).way_ids, list(ways.DEFAULT))


if __name__ == "__main__":
    unittest.main()
