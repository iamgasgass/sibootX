"""What SideInstaller 2.7.0 changed, here too: sign-in past -29004, the log
without names and links' secrets, links that lead out of an IPA, the oldest
iOS checked before signing, a Wi-Fi with IPv6 alone, and Pause to switch
VPNs."""

import json
import os
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402,F401
from sibootx import app as app_mod, install, log, state  # noqa: E402
from sibootx.apple import anisette, gsa  # noqa: E402
from sibootx.device import session as session_mod  # noqa: E402
from sibootx.pairing import announcer, mdns, netinfo, ways  # noqa: E402
from sibootx.sign import bundle  # noqa: E402

CURRENT = {"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>", "user_agent": "akd"}


class Patched(unittest.TestCase):
    def patch(self, owner, name, value):
        old = getattr(owner, name)
        setattr(owner, name, value)
        self.addCleanup(setattr, owner, name, old)


class Mismatch(Patched):
    """Apple refuses the first `refused` identities with -29004."""

    def setUp(self):
        state.save_settings({"anisette": ""})
        for f in ("anisette-failing", "anisette-server"):
            if os.path.exists(state.path(f)):
                os.remove(state.path(f))
        self.addCleanup(state.save_settings, {"anisette": ""})
        self.identities, self.refused = [], 0
        test = self

        class Gs:
            def __init__(self, server, adv, claim):
                import threading
                self.server, self.anisette_lock = server, threading.Lock()
                self.anisette, self.info = self, anisette.claim_info(claim, adv)
                self.identity = 0

            def forget(self):
                self.identity += 1

        def login_on(gs, email, password, ask):
            test.identities.append((gs.server, gs.identity))
            if len(test.identities) <= test.refused:
                gsa.check({"Status": {"ec": -29004, "em": "possible environment mismatch"}})
            return "account"

        self.patch(gsa, "GrandSlam", Gs)
        self.patch(gsa, "login_on", login_on)
        self.patch(gsa, "_save_route", lambda *a: None)
        self.patch(anisette, "advertised", lambda client, server: CURRENT)
        self.patch(gsa, "candidate_servers", lambda client: ["https://a", "https://b", "https://c"])

    def login(self):
        return gsa.login("a@b.c", "pw", None, lambda s: None, None)

    def test_another_identity_is_made_on_the_same_server(self):
        self.refused = 3
        self.assertEqual(self.login()[1], "account")
        self.assertEqual(self.identities, [("https://a", n) for n in range(4)])

    def test_twenty_on_each_of_two_servers_and_no_more(self):
        self.refused = 99
        with self.assertRaises(gsa.IdentityMismatch) as e:
            self.login()
        self.assertEqual([s for s, _ in self.identities], ["https://a"] * 20 + ["https://b"] * 20)
        self.assertIn("It isn't about your Apple ID", str(e.exception))
        self.assertNotIn("Choose Auto", str(e.exception))

    def test_this_iphones_engine_goes_on_to_a_hundred(self):
        self.refused = 60
        state.save_settings({"anisette": anisette.ON_DEVICE})
        self.patch(gsa, "candidate_servers", lambda client: [anisette.ON_DEVICE])
        self.assertEqual(self.login()[1], "account")
        self.assertEqual(len(self.identities), 61)
        self.identities, self.refused = [], 999
        with self.assertRaises(gsa.IdentityMismatch) as e:
            self.login()
        self.assertEqual(len(self.identities), gsa.MAX_ON_DEVICE)
        self.assertIn("made on this iPhone", str(e.exception))
        self.assertNotIn("server", str(e.exception))

    def test_20970_doesnt_blame_the_password(self):
        with self.assertRaises(gsa.WrongPassword) as e:
            gsa.check({"Status": {"ec": -20970, "em": "Your account information was entered incorrectly."}})
        self.assertIn("before checking the password", str(e.exception))
        self.assertIn("rejected the email or password", str(gsa.WrongPassword("-22406 x")))

    def test_a_server_picked_points_to_auto(self):
        self.refused = 99
        state.save_settings({"anisette": "https://a"})
        self.patch(gsa, "candidate_servers", lambda client: ["https://a"])
        with self.assertRaises(gsa.IdentityMismatch) as e:
            self.login()
        self.assertEqual(len(self.identities), 20)
        self.assertIn("Choose Auto", str(e.exception))

    def test_apple_out_of_reach_says_why_after_two_servers(self):
        asked = []

        def unreachable(server, adv, claim):
            asked.append(server)
            raise gsa.AppleUnreachable("gsa.apple.com: DNS lookup failed")
        self.patch(gsa, "GrandSlam", unreachable)
        with self.assertRaises(gsa.Other) as e:
            self.login()
        self.assertEqual(len(asked), 2)
        self.assertIn("Couldn't reach Apple to sign in (DNS lookup failed)", str(e.exception))

    def test_a_server_that_fails_is_remembered_until_it_answers(self):
        anisette.note_answer("https://a", False)
        self.assertEqual(anisette.failing(), {"https://a"})
        self.assertEqual(anisette.failing(now=__import__("time").time() + anisette.FAILED_FOR + 5), set())
        anisette.note_answer("https://a", True)
        self.assertEqual(anisette.failing(), set())

    def test_jkcoxsons_mac_is_named_as_apple_takes_it(self):
        info = {"client_info": "<Mac16,8> <macOS;26.0;25A354> <x>", "user_agent": "akd"}
        self.assertEqual(anisette.claim_info(anisette.ADVERTISED, info)["client_info"], "<Mac16,8> <Mac OS X;26.0;25A354> <x>")


class Log(unittest.TestCase):
    def test_links_lose_their_secrets(self):
        for text, shown in (
                ("got https://u:p@h.example/a.ipa?token=x&sig=y#z done", "got https://h.example/a.ipa done"),
                ("h.example/a b.ipa?rlkey=1 failed", "h.example/a b.ipa failed"),
                ("open: sidestore://install?url=https://h/a.ipa?a=b", "open: sidestore://install"),
                ("why? because a=b", "why? because a=b"),
                ("https://h.example/a.ipa: HTTP 404", "https://h.example/a.ipa: HTTP 404")):
            self.assertEqual(log.scrub(text), shown)

    def test_an_imported_files_name_is_left_out(self):
        self.addCleanup(log._hidden.clear)
        log.hide("/x/Jane Appleseed's iPhone.plist")
        log.hide("pairing file")
        log.line("pairing: imported Jane Appleseed's iPhone.plist (12 bytes)")
        self.assertTrue(log.recent()[-1].endswith("pairing: imported the pairing file (12 bytes)"))


class LeadsOut(unittest.TestCase):
    def test_what_is_kept(self):
        app = "Payload/A.app/"
        for path, target, out in (
                ("Frameworks/X.framework/X", b"Versions/Current/X", False),
                ("Frameworks/X.framework/Versions/Current", b"A", False),
                ("Frameworks/X.framework/Y", b"../Z.framework/Y", False),
                ("embedded.mobileprovision", b"../../../Library/x", True),
                ("a", b"../b", True), ("d/a", b"../b", False), ("d/a", b"../../b", True),
                ("a", b"/etc/hosts", True), ("a", b"Versions/Current/../A", True), ("a", b"", True)):
            self.assertIs(bundle.leads_out(app + path, target), out, (path, target))

    def test_one_in_an_ipa_is_left_out(self):
        path = os.path.join(helpers.scratch(), "a.ipa")
        import plistlib
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("Payload/A.app/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "a.b", "CFBundleExecutable": "A", "MinimumOSVersion": "28.1"}))
            z.writestr("Payload/A.app/A", helpers.macho(0x4000))
            for name, target in (("bad", "/etc/hosts"), ("good", "A")):
                i = zipfile.ZipInfo("Payload/A.app/" + name)
                i.create_system, i.external_attr = 3, 0o120777 << 16
                z.writestr(i, target)
        ipa = bundle.Ipa(path)
        self.assertEqual(ipa.links_out, ["Payload/A.app/bad"])
        self.assertIn("Payload/A.app/good", ipa.order)
        self.assertNotIn("Payload/A.app/bad", ipa.order + list(ipa.files))
        with self.assertRaisesRegex(install.InstallError, "needs iOS 28.1 or later, and this iPhone has iOS 27.0"):
            install.check_ios(ipa.main_app(), "27.0")
        install.check_ios(ipa.main_app(), "28.1.1")
        install.check_ios(ipa.main_app(), "")


class OldestIOS(unittest.TestCase):
    def test_runs_on(self):
        for need, have, runs in (("17.0", "17", True), ("17", "16.7.1", False), ("26.4", "26.10", True), ("", "17", True),
                                 ("abc", "17", True), ("17.4", "", True)):
            self.assertIs(install.runs_on(need, have), runs, (need, have))

    def test_a_source_offers_the_newest_this_iphone_runs(self):
        v = lambda version, ios: {"version": version, "min_os": ios, "channel": "", "source_url": "s", "url": "u"}
        listed = [{"bundle_id": "a.b", "key": "k", "name": "A", "versions": [v("3", "28.0"), v("2", "17.0"), v("1", "")]}]
        e = install.Installed(bundle_id="a.b.T", original_id="a.b", name="A", version="1", origin="s")
        self.assertEqual(app_mod.offer(listed, e, "27.0")[1], 1)
        self.assertEqual(app_mod.offer(listed, e)[1], 0)
        self.assertEqual([u["version"] for u in app_mod.sources_updates(listed, [e], "27.0")], ["2"])
        self.assertIsNone(app_mod.offer([dict(listed[0], versions=listed[0]["versions"][:1])], e, "27.0"))


V6 = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1c2b:3aff:fe4d:5e6f%en0 prefixlen 64 secured scopeid 0xe
\tinet6 2001:db8:1::25 prefixlen 64 autoconf secured
"""


class IPv6Alone(Patched):
    def test_it_counts_as_wifi(self):
        links = netinfo.links_of(V6)
        self.assertEqual((links.wifi, links.mobile), (True, False))
        self.assertFalse(netinfo.links_of(V6.replace("inet6 2001", "inet7 2001")).wifi, "a link-local address alone")

    def test_the_announcement_gives_ipv6_addresses(self):
        self.patch(netinfo, "run_ifconfig", lambda: (V6, "test"))
        self.patch(netinfo, "route_address", lambda: None)
        self.patch(netinfo, "_index", lambda iface: 14)
        net = ways.Net(netinfo.discover())
        self.assertEqual((net.ip, net.v6, net.ifindex, net.v6_alone),
                         (None, "fe80::1c2b:3aff:fe4d:5e6f", 14, ["2001:db8:1::25"]))
        self.patch(ways.Way, "open", lambda w: None if w.destinations() else (_ for _ in ()).throw(ValueError("none")))
        ann = announcer.Announcer(helpers.scratch())
        self.assertEqual([w.id for w in ann._open_ways(net)], ["uni6", "uni6-global"])
        from sibootx.pairing import identity
        ann.identity, ann.label = identity.HostIdentity.generate(), "x.local"
        ann._announcement(net, 50000)
        kinds = [r[2] for r in mdns.parse(ann.ann.packet(120))[2]]
        self.assertIn(mdns.AAAA, kinds)
        self.assertNotIn(mdns.A, kinds)
        self.assertEqual(json.load(open(ann._live()))["addresses6"], ["2001:db8:1::25"])


class Settings(Patched):
    def test_only_a_hex_color_is_kept(self):
        self.addCleanup(state.save_settings, {"color": "", "color2": ""})
        state.save_settings({"color": "2669ED", "color2": "red;}"})
        self.assertEqual((state.settings()["color"], state.settings()["color2"]), ("2669ED", ""))

    def test_the_pause_is_only_for_the_backup_connection(self):
        siboot = app_mod.App()
        asked = []
        self.patch(siboot, "guide", lambda title, *a: asked.append(title) or True)

        class S:
            direct = ""
        self.addCleanup(state.save_settings, {"pause_vpn": False})
        self.assertFalse(siboot.switch_vpn(S(), True))
        state.save_settings({"pause_vpn": True})
        self.assertTrue(siboot.switch_vpn(S(), True))
        self.assertFalse(siboot.switch_vpn(S(), False), "nothing comes from the internet")
        S.direct = "192.168.1.5"
        self.assertFalse(siboot.switch_vpn(S(), True), "Direct Connection: no VPN to switch")
        self.assertEqual(asked, ["Switch to your VPN"])

    def test_a_connection_lost_before_installing_is_waited_for(self):
        siboot = app_mod.App()
        answers, waited = [session_mod.NoRoute(session_mod.NO_VPN), "session"], []

        def device():
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
        self.patch(siboot, "device", device)
        self.patch(siboot, "wait_for_route", lambda why, cancelled: waited.append(why))
        self.assertEqual(siboot.still_there("old", False), "session")
        self.assertEqual(waited, [session_mod.NO_VPN])
        answers[:] = [session_mod.NoRoute(session_mod.NO_VPN)] * 2
        with self.assertRaisesRegex(app_mod.Failure, "was lost"):
            siboot.still_there("old", False)


if __name__ == "__main__":
    unittest.main()
