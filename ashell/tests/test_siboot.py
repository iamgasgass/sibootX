"""siboot X's own: what the Install tab installs (catalog), how each app is
signed (install), what it's handed (handoff), Tools › Sources, the page's
server, and an install run through its eight steps with the iPhone and Apple
stood in for. The Rust build's tests, ported, and more.

    python3 -I tests/test_siboot.py"""

import base64
import contextlib
import datetime
import hashlib
import http.server
import io
import json
import os
import plistlib
import socket
import sys
import threading
import time
import tempfile
import unittest
from unittest import mock
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from helpers import identity, macho, make_ipa, scratch  # noqa: E402
from sibootx import app as app_mod, catalog, handoff, http as http_mod, install, main, mobiledata, sources, state, web  # noqa: E402
from sibootx.apple import portal  # noqa: E402
from sibootx.device import jit, services  # noqa: E402
from sibootx.pairing import identity as pairing_identity, netinfo  # noqa: E402
from sibootx.sign import bundle, p12  # noqa: E402

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402


def info(bid, exe, extra=None):
    d = {"CFBundleIdentifier": bid, "CFBundleExecutable": exe, "CFBundleName": exe,
         "CFBundleShortVersionString": "1.0"}
    d.update(extra or {})
    return plistlib.dumps(d)


def record():
    return pairing_identity.PairingRecord(pairing_identity.HostIdentity.generate(), pairing_identity.Peer(
        "00008140-TEST", "11111111-2222-3333-4444-555555555555", "Test iPhone", "iPhone17,1", bytes(16), bytes(32)))


class Server:
    """A local web server answering from `routes` {path: (status, headers, body)}."""

    def __init__(self, routes):
        self.routes, self.hits = routes, []
        owner = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, body=True):
                owner.hits.append(self.path)
                status, headers, data = owner.routes.get(self.path, (404, {}, b""))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if body:
                    self.wfile.write(data)

            def do_GET(self):
                self.answer()

            def do_HEAD(self):
                self.answer(False)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def ipa_bytes(bid="com.example.app", extra_files=()):
    path = os.path.join(scratch("ipa"), "a.ipa")
    make_ipa(path, [("Payload/A.app/Info.plist", info(bid, "A"), 0o644), ("Payload/A.app/A", macho(0x8000), 0o755)]
             + list(extra_files))
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- catalog

class Catalog(unittest.TestCase):
    def test_tags_and_versions(self):
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/download/v1.4.0/iLoaderX.ipa"), "v1.4.0")
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/tag/0.7.0-alpha"), "0.7.0-alpha")
        self.assertIsNone(catalog.tag_of("https://github.com/x/y/releases/latest"))
        self.assertEqual(catalog.upload_id(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc-def?sp=r"), "abc-def")
        self.assertEqual(catalog.version_numbers("v0.2.0"), [0, 2, 0])
        self.assertEqual(catalog.version_numbers("2.3rc"), [2, 3])
        self.assertTrue(catalog.madeira_stable("v0.2.0") and catalog.madeira_stable("0.10.1"))
        for tag in ("v0.1.3", "v0.2.0-beta", "nightly"):
            self.assertFalse(catalog.madeira_stable(tag), tag)
        self.assertTrue(catalog.at_least([27, 2], [17, 4]) and not catalog.at_least([2, 2, 9], [2, 3]))

    def test_builds_are_recognized_by_their_bundle_id(self):
        r = catalog.recognize
        self.assertEqual(r("com.SideStore.SideStore", False), catalog.SIDESTORE)
        self.assertEqual(r("com.SideStore.SideStore.ABCDE12345", False), catalog.SIDESTORE)
        self.assertEqual(r("com.kdt.livecontainer", True), catalog.LIVECONTAINER)
        self.assertIsNone(r("com.kdt.livecontainer", False))
        self.assertEqual(r("com.willfaust.madeora", False), catalog.MADEIRA)
        self.assertEqual(r("com.rileytestut.AltStore", False), catalog.ALTSTORE)
        self.assertIsNone(r("com.rileytestut.AltStore.Beta", False))
        self.assertEqual(r("com.iamgasgass.iloaderx", False), catalog.ILOADERX)
        self.assertEqual(r("com.iamgasgass.iloaderx.ABCDE12345", False), catalog.ILOADERX)
        self.assertIsNone(r("com.frizzlem.sideinstaller", False))
        self.assertIsNone(r("com.example.app", False))
        self.assertEqual(catalog.channels(catalog.MADEIRA), [catalog.NIGHTLY])
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)), "SideStore-nightly.ipa")
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.ALTSTORE, catalog.STABLE, "2.3.3")),
                         "AltStore (2.3.3).ipa")

    def test_redirects_are_read_not_followed(self):
        s = Server({"/r": (302, {"Location": "/x/releases/download/v1.2/A.ipa"}, b""), "/missing": (404, {}, b"")})
        try:
            self.assertEqual(catalog.redirect_of(s.url + "/r"), "https://github.com/x/releases/download/v1.2/A.ipa")
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.redirect_of(s.url + "/missing")
            self.assertIn("404", str(e.exception))
            self.assertNotIn("/x/releases/download/v1.2/A.ipa", s.hits)
        finally:
            s.close()

    def test_downloads_are_checked_kept_and_reused(self):
        ipa = ipa_bytes("com.SideStore.SideStore")
        sha = hashlib.sha256(ipa).hexdigest()
        zipped = os.path.join(scratch("ci"), "build.zip")
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("Madeira.ipa", ipa)
        with open(zipped, "rb") as f:
            ci = f.read()
        s = Server({"/a.ipa": (200, {}, ipa), "/page": (200, {}, b"<html>no</html>"),
                    "/ci.zip": (200, {}, ci)})
        try:
            dest = catalog.kept_path(catalog.SIDESTORE, catalog.STABLE)
            seen = []
            got = catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2", sha),
                                   dest, lambda done, total: seen.append((done, total)))
            self.assertEqual(got, dest)
            self.assertEqual(seen[-1], (len(ipa), len(ipa)))
            kept = catalog.kept(dest)
            self.assertEqual((kept["version"], kept["sha256"], kept["size"]), ("0.6.2", sha, len(ipa)))
            # The same release again: nothing is downloaded.
            hits = len(s.hits)
            catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2"),
                             dest, lambda d, t: None)
            self.assertEqual(len(s.hits), hits)
            self.assertIn(("SideStore.ipa", "0.6.2"), [(os.path.basename(p), k["version"]) for p, k in catalog.all_kept()])
            # A SHA-256 that isn't the file's, or an error page, is refused and leaves nothing.
            other = catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)
            with self.assertRaises(catalog.CatalogError):
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/a.ipa", "k", "0" * 64),
                                 other, lambda d, t: None)
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/page", "k2"),
                                 other, lambda d, t: None)
            self.assertIn("isn't an IPA", str(e.exception))
            self.assertFalse(os.path.exists(other))
            # A CI build: the zip's SHA-256 checked, the IPA inside kept.
            madeira = catalog.kept_path(catalog.MADEIRA, catalog.NIGHTLY)
            catalog.download(catalog.MADEIRA, catalog.NIGHTLY, catalog.Release(
                "abcdef1", s.url + "/ci.zip", hashlib.sha256(ci).hexdigest(), hashlib.sha256(ci).hexdigest(), True),
                madeira, lambda d, t: None)
            with open(madeira, "rb") as f:
                self.assertEqual(f.read(), ipa)
            catalog.delete_kept("SideStore.ipa")
            self.assertFalse(os.path.exists(dest) or os.path.exists(dest[:-4] + ".json"))
            with self.assertRaises(catalog.CatalogError):
                catalog.delete_kept("../x.ipa")
        finally:
            s.close()


# ---------------------------------------------------------------- install

class Profiles(unittest.TestCase):
    """Tools › Profiles: which of the iPhone's profiles can go."""
    NOW = 1000000

    @classmethod
    def vector(cls):
        def at(t):
            return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).replace(tzinfo=None)

        def p(uuid, name, aid, expires, created=0, certs=(b"c1",)):
            d = {"Name": name, "TeamIdentifier": ["T1"], "Entitlements": {"application-identifier": aid},
                 "ExpirationDate": at(cls.NOW + expires), "CreationDate": at(created),
                 "DeveloperCertificates": list(certs)}
            if uuid:
                d["UUID"] = uuid
            return d
        plists = [p("A", "Old app", "T1.com.gone.app", 100), p("B", "Live ended", "T1.com.live.app", -1),
                  p("C", "Live old", "T1.com.live.app", 100, 10, [b"c1"]),
                  p("D", "Live", "T1.com.live.app", 500, 20, [b"c1", b"c2"]),
                  p("E", "Widget", "T1.com.live.app.widget", 50), p("F", "Wild", "T1.*", 100),
                  p("G", "Live other", "T1.com.live.app", 400, 30, [b"c3"]),
                  p("H", "Ent", "T1.com.ent.one", 100), p("", "No id", "T1.com.x", 100), "junk"]
        apps = [{"bundle_id": "com.live.app", "name": "Live", "app_id": "T1.com.live.app"},
                {"bundle_id": "com.other.bid", "name": "Other", "app_id": "T1.com.ent.one"}]
        return plists, apps

    def test_states_and_order(self):
        plists, apps = self.vector()
        rows = app_mod.profile_rows(plists, apps, self.NOW)
        self.assertEqual([(r["uuid"], r["state"], r["removable"]) for r in rows], [
            ("B", "expired", True), ("C", "replaced", True), ("A", "unused", True), ("E", "in use", False),
            ("H", "in use", False), ("F", "wildcard", False), ("G", "in use", False), ("D", "in use", False)])
        by = {r["uuid"]: r for r in rows}
        self.assertEqual(by["F"]["apps"], ["Live", "Other"])
        self.assertEqual(by["H"]["apps"], ["Other"])
        self.assertEqual(by["E"]["apps"], ["Live"])
        self.assertEqual(by["A"]["apps"], [])
        self.assertEqual((by["D"]["app_id"], by["D"]["team"], by["D"]["expires"], by["D"]["created"]),
                         ("com.live.app", "T1", self.NOW + 500, 20))
        self.assertEqual(sorted(by["D"]), ["app_id", "apps", "created", "expires", "name", "removable", "state",
                                           "team", "uuid"])

    def test_removing(self):
        plists, apps = self.vector()
        a = app_mod.App.__new__(app_mod.App)
        a.lock = threading.RLock()
        a.i = {"profiles": None, "apps": []}
        removed = []
        a.device_for_tool = lambda: "session"
        a.status = lambda t: None
        installed = [{"CFBundleIdentifier": x["bundle_id"], "CFBundleName": x["name"],
                      "Entitlements": {"application-identifier": x["app_id"]}} for x in apps]

        def remove(session, uuid):
            if uuid == "C":
                raise services.ServiceError("the iPhone didn't remove the profile (status 1)")
            removed.append(uuid)
            plists[:] = [x for x in plists if not isinstance(x, dict) or x.get("UUID") != uuid]
        with mock.patch.object(services, "installed_apps", lambda s: installed), \
                mock.patch.object(services, "profiles", lambda s: [
                    b"cms" + plistlib.dumps(x) + b"signature" for x in plists
                    if isinstance(x, dict)]), \
                mock.patch.object(services, "remove_profile", remove), \
                mock.patch.object(install, "now", lambda: self.NOW):
            self.assertEqual(a.load_profiles(), "")
            self.assertEqual([r["uuid"] for r in a.i["profiles"] if r["removable"]], ["B", "C", "A"])
            with self.assertRaises(app_mod.Failure) as e:
                a.remove_profiles(None)
            self.assertIn("Removed 2 of 3 profiles", str(e.exception))
            self.assertEqual(removed, ["B", "A"])
            self.assertEqual([r["uuid"] for r in a.i["profiles"]], ["C", "E", "H", "F", "G", "D"])
            self.assertIsNone(a.i["apps"])
            self.assertEqual(a.remove_profiles(["G"]), "Removed 1 profile.")
            self.assertEqual([(r["uuid"], r["state"]) for r in a.i["profiles"]],
                             [("C", "replaced"), ("E", "in use"), ("H", "in use"), ("F", "wildcard"), ("D", "in use")])


class FakePortal:
    """The developer portal as a free team's: App IDs made on request, a
    group, a profile whose entitlements and dates are Apple's. Increased
    Memory Limit is in the profile of an App ID it was turned on for
    (`memory`: "had" an App ID that had it already, "dropped" a profile that
    comes without it all the same)."""

    def __init__(self, cert, refuse_memory=False, memory=""):
        self.cert, self.refuse_memory, self.memory = cert, refuse_memory, memory
        self.calls = []
        self.listed = []
        self.granted = set()

    def certificates(self, team):
        """listAllDevelopmentCerts' dictionaries."""
        self.calls.append(("certificates", team))
        return self.listed

    def add_app_id(self, team, identifier, name):
        self.calls.append(("add_app_id", identifier))
        return portal.AppId("ID-" + identifier, identifier, name, {}, 0)

    def add_capability(self, team, app, capability):
        self.calls.append(("add_capability", app.identifier, capability))
        if self.refuse_memory:
            raise portal.PortalError("not for you")
        self.granted.add(app.identifier)

    def group_id(self, team, group):
        self.calls.append(("group_id", group))
        return "GRP-" + group

    def assign_group(self, team, app, group_id):
        self.calls.append(("assign_group", app.identifier, group_id))
        return True

    def profile(self, team, app):
        p = {"Entitlements": {"application-identifier": "%s.%s" % (team, app.identifier), "get-task-allow": True},
             "ExpirationDate": datetime.datetime(2030, 1, 2, 3, 4, 5), "DeveloperCertificates": [self.cert.der]}
        if (app.identifier in self.granted or self.memory == "had") and self.memory != "dropped":
            p["Entitlements"][install.INCREASED_MEMORY_ENTITLEMENT] = True
        return b"cms-head" + plistlib.dumps(p) + b"cms-tail"


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ident, key_path, cert_path = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL123456", "MACHINE-ID")
        cls.chain = install.chain
        install.chain = lambda leaf: []         # a test certificate chains to no Apple CA

    @classmethod
    def tearDownClass(cls):
        install.chain = cls.chain

    def test_extensions_go_under_the_app(self):
        self.assertEqual(install.new_identifier("com.SideStore.SideStore", "T1"), "com.SideStore.SideStore.T1")
        self.assertEqual(install.new_identifier("com.a.b.T1", "T1"), "com.a.b.T1")
        b = lambda d, i: bundle.Bundle(d, bundle.APP if d == "A" else bundle.EXTENSION, i, d, "1", d, {})
        apps = [b("A", "com.a.b"), b("A/1", "x.y.ui"), b("A/2", "com.a.b.ui"), b("A/3", "z.ui"), b("A/4", "com.a.b.Widget"),
                b("A/5", "org.other.Lone")]
        self.assertEqual(install.identifiers(apps, apps[0], "com.a.b.T1"), {
            "A": "com.a.b.T1", "A/1": "com.a.b.T1.ui2", "A/2": "com.a.b.T1.ui", "A/3": "com.a.b.T1.ui3",
            "A/4": "com.a.b.T1.Widget", "A/5": "com.a.b.T1.Lone"})

    def test_the_pairing_is_sealed_for_altstore(self):
        sealed = install.seal_pairing(b"pairing", "MACHINE")
        self.assertEqual(len(sealed), 12 + 7 + 16)
        opened = AESGCM(hashlib.sha256(b"MACHINE").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, b"pairing")

    def test_every_apple_certificate_chains_to_a_root(self):
        from sibootx import der
        for name in install.INTERMEDIATES:
            i = der.cert_info(install._cert(name))
            self.assertTrue(any(der.cert_info(install._cert(r)).subject == i.issuer for r in install.ROOTS), name)
        self.assertEqual(install.date(0), "1970-01-01")

    def sign(self, files, build=None, refuse_memory=False, team_free=True, app_ids=(), opts=None, memory=""):
        src = os.path.join(scratch("in"), "in.ipa")
        make_ipa(src, files)
        fake = FakePortal(self.cert, refuse_memory, memory)
        team = portal.Team("TEAM123456", "Test", "", team_free)
        ctx = install.Context(fake, team, "00008140-TEST", "Test iPhone", lambda *a: None, lambda t: None,
                              lambda t, p: None)
        sh = install.Shared(self.cert, list(app_ids))
        self.record = record()
        prepared = install.sign(ctx, sh, src, build, self.record, opts)
        with zipfile.ZipFile(prepared.ipa) as z:
            out = {n: z.read(n) for n in z.namelist()}
        return prepared, fake, out

    APP_WITH_WIDGET = [
        ("Payload/Emu.app/Info.plist", info("com.example.emu", "Emu"), 0o644),
        ("Payload/Emu.app/Emu", macho(0x8000), 0o755),
        ("Payload/Emu.app/PlugIns/W.appex/Info.plist", info("com.example.emu.Widget", "W"), 0o644),
        ("Payload/Emu.app/PlugIns/W.appex/W", macho(0x8000), 0o755)]

    def test_install_options_as_baristores(self):
        # Remove extensions, no Increased Memory Limit, an App ID typed.
        opts = install.Options(remove_extensions=True, increased_memory=False, app_id="com.me.emulator")
        prepared, fake, out = self.sign(self.APP_WITH_WIDGET, opts=opts)
        self.assertEqual(prepared.bundle_id, "com.me.emulator.TEAM123456")
        self.assertFalse(any("PlugIns/" in n for n in out), "the widget is left out")
        self.assertFalse(any(c[0] == "add_capability" for c in fake.calls), "no Increased Memory Limit asked")
        self.assertEqual(plistlib.loads(out["Payload/Emu.app/Info.plist"])["CFBundleIdentifier"],
                         "com.me.emulator.TEAM123456")
        # The defaults: the widget stays, Increased Memory Limit is asked for.
        prepared, fake, out = self.sign(self.APP_WITH_WIDGET)
        self.assertEqual(prepared.bundle_id, "com.example.emu.TEAM123456")
        self.assertTrue(any("PlugIns/W.appex/W" in n for n in out))
        self.assertIn(("add_capability", "com.example.emu.TEAM123456", "INCREASED_MEMORY_LIMIT"), fake.calls)

    def test_use_main_profile_and_its_alternative(self):
        # Use main profile (the default): one App ID; the widget signed with the app's profile, without the app's
        # Increased Memory Limit.
        prepared, fake, out = self.sign(self.APP_WITH_WIDGET)
        self.assertEqual([c[1] for c in fake.calls if c[0] == "add_app_id"], ["com.example.emu.TEAM123456"])
        self.assertEqual((prepared.ext_ids, prepared.extensions), ([], 1))
        # An App ID for each extension: the widget's own App ID and profile, in the app's group.
        prepared, fake, out = self.sign(self.APP_WITH_WIDGET, opts=install.Options(main_profile=False))
        self.assertEqual([c[1] for c in fake.calls if c[0] == "add_app_id"],
                         ["com.example.emu.TEAM123456", "com.example.emu.TEAM123456.Widget"])
        self.assertEqual(prepared.ext_ids, ["com.example.emu.TEAM123456.Widget"])
        self.assertIn(("assign_group", "com.example.emu.TEAM123456.Widget", "GRP-group.com.example.emu.TEAM123456"),
                      fake.calls)
        # Too few App IDs left for both: said, with what needs fewer.
        nine = [portal.AppId(str(n), "com.x%d.TEAM123456" % n, "X", {}, 1900000000 + n) for n in range(9)]
        with self.assertRaises(install.InstallError) as e:
            self.sign(self.APP_WITH_WIDGET, app_ids=nine, opts=install.Options(main_profile=False))
        self.assertIn("needs 2, 1 of 10", str(e.exception))
        self.assertIn("Use main profile needs only one", str(e.exception))

    def test_a_custom_app_id_is_not_named_after_the_app(self):
        # BariStore's issue 22: an App ID typed is registered as Xcode names them, not with the app's name.
        self.assertEqual(install.app_id_name("com.a.emu", "com.a.emu.T", "com.a.emu.T", "Emu", "T"), "Emu")
        self.assertEqual(install.app_id_name("com.a.emu", "com.a.emu2.T", "com.a.emu2.T", "Emu", "T"), "Emu")
        self.assertEqual(install.app_id_name("com.a.emu", "com.me.x.T", "com.me.x.T.W", "W", "T"), "XC com me x W")

    def test_an_icon_of_the_users(self):
        from sibootx import icons, png
        picture = png.encode(64, 64, bytes([200, 30, 60]) * 64 * 64)
        name = icons.save_custom_icon(picture)
        prepared, fake, out = self.sign(self.APP_WITH_WIDGET, opts=install.Options(icon=name))
        i = plistlib.loads(out["Payload/Emu.app/Info.plist"])
        self.assertEqual(i["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconFiles"], ["SibootXIcon60x60"])
        for f, px in bundle.ICON_FILES:
            self.assertEqual(png.size_of(out["Payload/Emu.app/" + f]), (px, px), f)
        with self.assertRaises(install.InstallError):
            self.sign(self.APP_WITH_WIDGET, opts=install.Options(icon="0" * 24 + ".png"))

    def test_livecontainer2_made_as_livecontainer_makes_it(self):
        lc = [("Payload/LiveContainer.app/Info.plist", info("com.kdt.livecontainer", "LiveContainer", {
                  "CFBundleURLTypes": [{"CFBundleURLSchemes": ["livecontainer"]}]}), 0o644),
              ("Payload/LiveContainer.app/LiveContainer", macho(0x8000), 0o755),
              ("Payload/LiveContainer.app/PlugIns/X.appex/Info.plist", info("com.kdt.livecontainer.X", "X"), 0o644),
              ("Payload/LiveContainer.app/PlugIns/X.appex/X", macho(0x8000), 0o755)]
        prepared, fake, out = self.sign(lc, opts=install.Options(copy="LiveContainer2"))
        self.assertEqual(prepared.bundle_id, "com.kdt.LiveContainer2.TEAM123456")
        i = plistlib.loads(out["Payload/LiveContainer.app/Info.plist"])
        self.assertEqual((i["CFBundleDisplayName"], i["CFBundleExecutable"], i["CFBundleURLTypes"][0]["CFBundleURLSchemes"]),
                         ("LiveContainer2", "LiveContainer2", ["livecontainer2"]))
        self.assertEqual(i["PrimaryLiveContainerTeamId"], "TEAM123456")
        self.assertIn("Payload/LiveContainer.app/LiveContainer2", out)
        self.assertFalse(any("PlugIns/" in n for n in out), "LiveContainer leaves its extensions out of a copy")
        with self.assertRaises(install.InstallError):
            self.sign(self.APP_WITH_WIDGET, opts=install.Options(copy="LiveContainer3"))

    def test_options_are_kept_with_the_app(self):
        self.assertEqual(install.custom_identifier("com.me.app", "TEAM123456"), "com.me.app.TEAM123456")
        self.assertEqual(install.custom_identifier("com.me.app.TEAM123456", "TEAM123456"), "com.me.app.TEAM123456")
        for bad in ("app", ".com.me", "com..me", "com.me app", "com.mè.app"):
            with self.assertRaises(install.InstallError):
                install.custom_identifier(bad, "TEAM123456")
        e = install.Installed(bundle_id="a.b.T", options={"remove_extensions": True, "icon": "x.png", "name": "Mia",
                                                           "any_device": True, "min_ios": "17.0"})
        back = install.Installed(**json.loads(json.dumps(e.json())))
        self.assertEqual(back.options.json(), {"remove_extensions": True, "increased_memory": True, "icon": "x.png",
                                               "app_id": "", "copy": "", "main_profile": True, "name": "Mia",
                                               "any_device": True, "file_sharing": False, "min_ios": "17.0"})
        # What an edited or older file holds that isn't valid is dropped, not refused.
        odd = install.Options.of({"name": "x" * 70, "min_ios": "17", "any_device": "yes", "file_sharing": True})
        self.assertEqual((odd.name, odd.min_ios, odd.any_device, odd.file_sharing, odd.edits_info()),
                         ("", "17", False, True, True))
        old = install.Installed(bundle_id="a.b.T")     # a record from before options: siboot X's defaults
        self.assertEqual((old.options.remove_extensions, old.options.increased_memory), (False, True))
        state.save_settings({"increased_memory": False})
        self.assertFalse(install.Options.defaults().increased_memory)
        self.assertTrue(install.Options.of({"increased_memory": True}, state.settings()).increased_memory)
        state.save_settings({"increased_memory": True})

    def test_sidestore_is_set_up_as_altserver_does(self):
        prepared, fake, out = self.sign([
            ("Payload/SideStore.app/Info.plist", info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/SideStore.app/SideStore", macho(0x8000), 0o755),
            ("Payload/SideStore.app/PlugIns/W.appex/Info.plist", info("com.SideStore.SideStore.Widget", "W"), 0o644),
            ("Payload/SideStore.app/PlugIns/W.appex/W", macho(0x8000), 0o755)])
        self.assertEqual((prepared.bundle_id, prepared.build), ("com.SideStore.SideStore.TEAM123456", catalog.SIDESTORE))
        self.assertEqual(prepared.expires, int(datetime.datetime(2030, 1, 2, 3, 4, 5,
                                                                 tzinfo=datetime.timezone.utc).timestamp()))
        # One App ID; no Increased Memory Limit for a store that renews its own; its group.
        self.assertEqual([c for c in fake.calls if c[0] == "add_app_id"], [("add_app_id", "com.SideStore.SideStore.TEAM123456")])
        self.assertFalse(any(c[0] == "add_capability" for c in fake.calls))
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        main = plistlib.loads(out["Payload/SideStore.app/Info.plist"])
        widget = plistlib.loads(out["Payload/SideStore.app/PlugIns/W.appex/Info.plist"])
        self.assertEqual(main["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456")
        self.assertEqual(widget["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456.Widget")
        self.assertEqual(main["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(widget["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(main["ALTCertificateID"], "SERIAL123456")
        cert, _ = p12.open_p12(out["Payload/SideStore.app/ALTCertificate.p12"], "MACHINE-ID")
        self.assertEqual(cert, self.cert.der)

    def test_altstore_gets_its_device_and_the_sealed_pairing(self):
        _, _, out = self.sign([("Payload/AltStore.app/Info.plist", info("com.rileytestut.AltStore", "AltStore"), 0o644),
                               ("Payload/AltStore.app/AltStore", macho(0x8000), 0o755)])
        main = plistlib.loads(out["Payload/AltStore.app/Info.plist"])
        self.assertEqual(main["ALTDeviceID"], "00008140-TEST")
        sealed = out["Payload/AltStore.app/ALTPairingFile.dat"]
        opened = AESGCM(hashlib.sha256(b"MACHINE-ID").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, self.record.remote_only_xml())

    def test_livecontainer_with_sidestore_inside(self):
        prepared, fake, out = self.sign([
            ("Payload/LiveContainer.app/Info.plist", info("com.kdt.livecontainer", "LiveContainer"), 0o644),
            ("Payload/LiveContainer.app/LiveContainer", macho(0x8000), 0o755),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist",
             info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore", macho(0x8000), 0o755)])
        self.assertEqual(prepared.build, catalog.LIVECONTAINER)
        self.assertEqual(prepared.sidestore_executable, "Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore")
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        fw = plistlib.loads(out["Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist"])
        self.assertEqual(fw["ALTCertificateID"], "SERIAL123456")
        self.assertIn("Payload/LiveContainer.app/Frameworks/SideStore.framework/ALTCertificate.p12", out)
        self.assertNotIn("ALTCertificateID", plistlib.loads(out["Payload/LiveContainer.app/Info.plist"]))

    def test_madeira_needs_increased_memory_and_no_group(self):
        files = [("Payload/Madeira.app/Info.plist", info("com.willfaust.madeora", "Madeira"), 0o644),
                 ("Payload/Madeira.app/Madeira", macho(0x8000), 0o755)]
        prepared, fake, out = self.sign(files)
        self.assertIn(("add_capability", "com.willfaust.madeora.TEAM123456", "INCREASED_MEMORY_LIMIT"), fake.calls)
        self.assertFalse(any(c[0] == "group_id" for c in fake.calls))
        self.assertTrue(prepared.increased_memory)
        self.assertEqual(prepared.memory_refused, "")
        with self.assertRaises(install.InstallError) as e:
            self.sign(files, refuse_memory=True)
        self.assertIn("Apple refused Increased Memory Limit, which Madeira needs (not for you)", str(e.exception))
        # Judged by the profile: an App ID that has it already goes on, whatever Apple answered...
        prepared, _, _ = self.sign(files, refuse_memory=True, memory="had")
        self.assertTrue(prepared.increased_memory)
        # ...and one Apple accepted it for but whose profile came without it stops.
        with self.assertRaises(install.InstallError) as e:
            self.sign(files, memory="dropped")
        self.assertIn("came without Increased Memory Limit", str(e.exception))
        # Another app goes on without it, Apple's words kept for the note.
        prepared, _, _ = self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                                    ("Payload/A.app/A", macho(0x8000), 0o755)], refuse_memory=True)
        self.assertEqual(prepared.bundle_id, "com.example.a.TEAM123456")
        self.assertFalse(prepared.increased_memory)
        self.assertEqual(prepared.memory_refused, "not for you")
        self.assertEqual(app_mod.memory_note(prepared), "Apple didn't add Increased Memory Limit to its profile (not for you).")
        self.assertEqual(app_mod.memory_note(install.Prepared()), "Apple didn't add Increased Memory Limit to its profile.")

    def test_a_free_team_out_of_app_ids(self):
        full = [portal.AppId(str(n), "com.x%d.TEAM123456" % n, "X", {}, 1900000000 + n) for n in range(10)]
        with self.assertRaises(install.InstallError) as e:
            self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                       ("Payload/A.app/A", macho(0x8000), 0o755)], app_ids=full)
        self.assertIn("all 10 App IDs", str(e.exception))
        self.assertIsNotNone(app_mod.sign_failure(e.exception).guide)
        sh = install.Shared(self.cert, full[:7])
        team = portal.Team("TEAM123456", "Test", "", True)
        self.assertEqual(install.app_id_cost(sh, "com.example.a", team), (1, 3, 1900000000))
        self.assertIsNone(install.app_id_cost(sh, "com.x1", team))
        self.assertIsNone(install.app_id_cost(sh, "com.example.a", portal.Team("T", "", "", False)))


# ---------------------------------------------------------------- handoff

class Afc:
    """An app's container in memory, as house_arrest vends it."""

    def __init__(self, files):
        self.files = files

    def mkdir(self, path):
        pass

    def remove(self, path):
        self.files.pop(path, None)

    def write_file(self, path, f, total, progress=None):
        self.files[path] = f.read(total)

    def read_file(self, path, limit):
        if path not in self.files:
            raise services.ServiceError("AFC error 8")
        return self.files[path]

    def read_dir(self, path):
        names = {p[len(path) + 1:].split("/")[0] for p in self.files if p.startswith(path + "/")}
        if not names:
            raise services.ServiceError("AFC error 8")
        return sorted(names) + [".", ".."]

    def close(self):
        pass


class Certificates(unittest.TestCase):
    """listAllDevelopmentCerts also has Xcode's "Apple Development"
    certificates, which revokeDevelopmentCert refuses (7252)."""

    def listed(self, leaf):
        return [
            {"serialNumber": "IOS1", "machineName": "SideStore", "certificatePlatform": "ios", "certContent": leaf},
            {"serialNumber": "IOS2", "machineName": "AltStore", "certificateType": {"name": "iOS Development",
                                                                                   "platform": "ios"}},
            {"serialNumber": "XCODE", "name": "Apple Development: Someone",
             "certificateType": {"name": "Apple Development"}},
            {"serialNumber": "MAC", "certificatePlatform": "mac"},
            {"serialNumber": "UNSAID", "machineName": "Old tool"},
        ]

    def test_only_ios_certificates_are_listed(self):
        ident, _, _ = identity()
        p = portal.Portal(None, None)
        p.certificates = lambda team: self.listed(ident.leaf)
        certs = p.certificate_list("T1", ident.key)
        self.assertEqual(sorted(c.serial for c in certs), ["IOS1", "IOS2", "UNSAID"])
        self.assertEqual(certs.apple_development, 2)
        self.assertEqual([c.serial for c in certs if c.current], ["IOS1"])
        self.assertEqual(p.certificate_with_key("T1", ident.key).serial, "IOS1")

    def test_an_imported_xcode_certificate_still_signs(self):
        """Only revoking is refused: one made from the key is found even when
        it's Xcode's, so Import a certificate takes it."""
        ident, _, _ = identity()
        p = portal.Portal(None, None)
        p.certificates = lambda team: [{"serialNumber": "XCODE", "name": "Apple Development: Someone",
                                        "certificateType": {"name": "Apple Development"},
                                        "certContent": ident.leaf}]
        self.assertEqual(list(p.certificate_list("T1", ident.key)), [])
        self.assertEqual(p.certificate_with_key("T1", ident.key).serial, "XCODE")

    def test_a_full_team_says_what_was_left_out(self):
        asked = []

        class Full:
            def certificate(self, team):
                raise portal.PortalError("no room", portal.CERTS_FULL)

            def certificate_list(self, team):
                certs = portal.CertList([portal.CertSummary("IOS1", "SideStore", 0, False)])
                certs.apple_development = 1
                return certs

        ctx = type("Ctx", (), {})()
        ctx.team, ctx.portal = type("Team", (), {"id": "T1"})(), Full()
        ctx.status = lambda text: None
        ctx.ask = lambda title, message, options: asked.append((message, options)) or install.KEEP_IT
        with self.assertRaises(install.InstallError):
            install.certificate(ctx)
        message, options = asked[0]
        self.assertIn("Not listed: an Apple Development certificate, the kind Xcode makes", message)
        self.assertEqual(len(options), 2)
        self.assertIn("3 Apple Development certificates", install.left_out(3))

    def test_iloaders_second_server_is_among_the_mac_ones(self):
        from sibootx.apple import anisette
        servers = anisette.SERVERS
        self.assertIn("https://ani2.iloader.app", servers)
        self.assertLess(servers.index("https://ani3.stikstore.app"), servers.index("https://ani2.iloader.app"))
        self.assertLess(servers.index("https://ani2.iloader.app"), servers.index("https://ani.jkcoxson.com"))
        self.assertIn("ani2.iloader.app", handoff.KEPT_HOSTS)

    def test_the_anisette_list_is_iloader_xs_and_auto_keeps_to_a_library(self):
        from sibootx.apple import anisette
        self.assertEqual(len(anisette.LIST), 24)
        self.assertEqual(anisette.LIST[0], ("SideStore", "https://ani.sidestore.io"))
        self.assertEqual(anisette.LIST[-1], ("lillq", "https://anisette.lillq.me"))
        self.assertEqual(anisette.SERVERS[0], "https://ani.iloader.app")
        self.assertEqual(anisette.SERVERS[-1], "https://win.ani.sidestore.io")
        self.assertEqual(len(anisette.SERVERS), 9)
        for u in ("https://ani.sidestore.io", "http://5.249.163.88:6969", "https://own.example"):
            self.assertEqual(anisette.library(u), anisette.ANDROID)
            self.assertNotIn(u, anisette.SERVERS)
        c = anisette.candidates("https://ani.iloader.app")
        self.assertEqual(c[:3], ["https://ani.iloader.app", "https://new.ani.sidestore.io", "https://ani3.stikstore.app"])
        self.assertEqual(c.index("https://anisette.lillq.me"), 7)
        self.assertEqual(sorted(c), sorted(anisette.SERVERS))
        self.assertEqual(anisette.candidates(None), anisette.SERVERS)
        self.assertEqual(anisette.candidates("https://own.example")[:2], ["https://own.example", "https://ani.iloader.app"])
        self.assertEqual(anisette.same_library("https://anisette.lillq.me"), ["https://anisette.lillq.me"])
        mac = anisette.same_library("https://ani2.stikstore.app")
        self.assertEqual(len(mac), 5)
        self.assertTrue(all(anisette.library(u) == anisette.MAC for u in mac))
        self.assertEqual(anisette.same_library("https://ani.jkcoxson.com"),
                         ["https://ani.jkcoxson.com", "https://mac-ani.jkcoxson.com"])
        # lillq's pool, picked by a sign-in before: first until it has failed, then at its own place.
        lillq = "https://anisette.lillq.me"
        self.assertEqual(anisette.candidates(lillq)[0], lillq)
        self.assertEqual(anisette.candidates(lillq, {lillq}).index(lillq), 7)
        self.assertEqual(anisette.candidates("https://ani.iloader.app", {"https://ani.iloader.app"})[:5],
                         ["https://new.ani.sidestore.io", "https://ani3.stikstore.app", "https://ani2.stikstore.app",
                          "https://ani2.iloader.app", "https://ani.iloader.app"])
        self.assertEqual(anisette.same_library("https://win.ani.sidestore.io"), ["https://win.ani.sidestore.io"])


def sign_in():
    return handoff.SignIn("a@b.c", "000123-45-6789", "ABCDE12345", "tok", 1900000000, b"\x01\x02\x03", "MACHINE-ID",
                          bytes([7] * 16), bytes([9] * 40), ["https://ani.example", "http://insecure.example"])


class Handoff(unittest.TestCase):
    def setUp(self):
        self.containers = {}
        self.vend = services.app_container
        services.app_container = lambda session, bid, documents: Afc(self.containers.setdefault((bid, documents), {}))

    def tearDown(self):
        services.app_container = self.vend

    def test_sidestore_gets_its_certificate_and_its_anisette(self):
        j = json.loads(handoff.account_config(sign_in()))
        self.assertEqual((j["version"], j["certificateData"], j["certificatePassword"]), ("2.0", "AQID", "MACHINE-ID"))
        self.assertEqual(base64.b64decode(j["anisetteIdentifier"]), bytes([7] * 16))
        self.assertNotIn("password", j)
        prefs = {"menuAnisetteURL": "https://ani.sidestore.io",
                 "customAnisetteClientInfo": "<MacBookPro18,3> <macOS;26.6;25F84>"}
        self.assertEqual(len(handoff.sidestore_anisette(prefs)), 4)
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(handoff.sidestore_anisette(prefs), [], "a second pass changes nothing")
        self.assertTrue(handoff.keeps_client_info("<MacBookPro16,1> <Mac OS X;10.15.7;19H2>"))
        self.assertFalse(handoff.keeps_client_info("<MacBookPro13,3> <Mac OS X;10.12.6;16G29>"))

    def test_madeira_gets_only_https_servers(self):
        d = handoff.madeira_signing(sign_in())
        self.assertEqual(d["teamID"], "ABCDE12345")
        self.assertEqual(len(d["anisetteIdentifier"]), 16)
        self.assertEqual(d["anisetteServers"], ["https://ani.example"])
        self.assertEqual(d["tokenExpires"], datetime.datetime(2030, 3, 17, 17, 46, 40))
        plistlib.dumps(d, fmt=plistlib.FMT_XML)
        insecure = sign_in()
        insecure.anisette_servers.reverse()
        self.assertIsNone(handoff.madeira_signing(insecure), "the server in use must be https")

    def test_apps_are_matched_by_name_and_stikdebug_by_bundle(self):
        app = lambda bid, name: {"CFBundleIdentifier": bid, "CFBundleDisplayName": name}
        apps = [app("com.SideStore.SideStore.T", "SideStore"), app("com.stik.stikdebug.T", "StikDebug"),
                app("com.example.x", "Feather"), app("com.other", "Notes")]
        self.assertEqual([t.name for t, _, _ in handoff.match_targets(apps)], ["SideStore", "Feather", "StikDebug (Sideloaded)"])
        self.assertEqual(handoff.vended("Documents/pairingFile.plist", False), "/pairingFile.plist")
        self.assertIsNone(handoff.vended("Library/x.plist", False))

    def test_sidestore_hand_over(self):
        rec = record()
        signed = handoff.Signed({})
        handed = handoff.hand_over(None, catalog.SIDESTORE, "com.SideStore.SideStore.T", rec, signed, sign_in())
        files = self.containers[("com.SideStore.SideStore.T", False)]
        rp = rec.remote_only_xml()
        self.assertEqual(files["/Documents/ALTPairingFile.mobiledevicepairing"], rp)
        self.assertEqual(files["/Documents/PairingFile_RemoteRP.plist"], rp)
        prefs = plistlib.loads(files["/Library/Preferences/com.SideStore.SideStore.T.plist"])
        self.assertEqual((prefs["isPairingReset"], prefs["activePairingProtocol"]), (False, "rppairing"))
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(json.loads(files["/Documents/Account.sideconf"])["email"], "a@b.c")
        self.assertTrue(handed.pairing and handed.certificate)

    def test_livecontainer_and_a_prompting_sidestore(self):
        src = os.path.join(scratch("lc"), "lc.ipa")
        make_ipa(src, [("Payload/L.app/Frameworks/SideStore.framework/SideStore", b"..acctFileChecksum..", 0o755)])
        signed = handoff.Signed({}, src, "Payload/L.app/Frameworks/SideStore.framework/SideStore")
        self.assertTrue(signed.executable_contains(handoff.PROMPTING_IMPORTER))
        handed = handoff.hand_over(None, catalog.LIVECONTAINER, "com.kdt.livecontainer.T", record(), signed, sign_in())
        files = self.containers[("com.kdt.livecontainer.T", False)]
        self.assertIn("/Documents/SideStore/Documents/PairingFile_RemoteRP.plist", files)
        self.assertIn("/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist", files)
        self.assertNotIn("/Documents/SideStore/Documents/Account.sideconf", files)
        self.assertFalse(handed.certificate)
        self.assertEqual(handed.notes, ["This SideStore signs itself at its first sign-in."])

    def test_iloaderx_gets_its_pairing_and_certificate(self):
        rec = record()
        s = sign_in()
        handed = handoff.hand_over(None, catalog.ILOADERX, "com.iamgasgass.iloaderx.T", rec, handoff.Signed({}), s)
        files = self.containers[("com.iamgasgass.iloaderx.T", False)]
        self.assertEqual(files["/Library/Application Support/rp_pairing_file.plist"], rec.remote_only_xml())
        self.assertEqual(files["/Library/Application Support/handoff_certificate.p12"], s.p12)
        self.assertEqual(files["/Library/Application Support/handoff_certificate.password"], s.p12_password.encode())
        prefs = plistlib.loads(files["/Library/Preferences/com.iamgasgass.iloaderx.T.plist"])
        self.assertEqual(prefs["importedPairingFileName"], "siboot X.plist")
        self.assertEqual(prefs["handoffCertificatePassword"], s.p12_password)
        self.assertTrue(handed.pairing and handed.certificate)
        # Tools › Pairing: the pairing alone, no certificate.
        handed = handoff.hand_over(None, catalog.ILOADERX, "com.iamgasgass.iloaderx.U", rec, handoff.Signed({}))
        files = self.containers[("com.iamgasgass.iloaderx.U", False)]
        self.assertNotIn("/Library/Application Support/handoff_certificate.p12", files)
        self.assertTrue(handed.pairing and not handed.certificate)

    def test_madeira_and_altstore(self):
        rec = record()
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.T", rec,
                                   handoff.Signed({handoff.MADEIRA_SIGNING_KEY: 1}), sign_in())
        files = self.containers[("com.willfaust.madeora.T", False)]
        self.assertIn("/Documents/StikJIT/pairingFile.plist", files)
        account = plistlib.loads(files["/Library/Application Support/SigningAccount.plist"])
        self.assertEqual(account["token"], "tok")
        self.assertTrue(handed.sign_in)
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.U", rec, handoff.Signed({}), sign_in())
        self.assertEqual(handed.notes, ["This Madeira can't refresh itself. Refresh it from My apps."])
        handoff.hand_over(None, catalog.ALTSTORE, "com.rileytestut.AltStore.T", rec, handoff.Signed({}))
        self.assertIn("/Documents/ALTPairingFile.plist", self.containers[("com.rileytestut.AltStore.T", False)])


# ---------------------------------------------------------------- sources

SRC = {"url": "https://s", "name": "S", "error": ""}


class Sources(unittest.TestCase):
    def test_parses_versions_and_legacy(self):
        doc = {"name": "Demo", "apps": [
            {"name": "A", "bundleIdentifier": "a.b", "versions": [{"version": "2", "downloadURL": "https://x/a.ipa", "size": 5}]},
            {"name": "B", "bundleIdentifier": "c.d", "version": "1", "downloadURL": "https://x/b.ipa"},
            {"name": "C", "bundleIdentifier": ""}]}
        name, apps = sources.parse_source(doc, SRC)
        self.assertEqual(name, "Demo")
        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0]["versions"][0]["version"], "2")
        self.assertEqual(apps[1]["versions"][0]["url"], "https://x/b.ipa")

    def test_beta_tracks(self):
        doc = {"apps": [{"name": "S", "bundleIdentifier": "s",
                         "versions": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}],
                         "releaseChannels": [
                             {"track": "nightly", "releases": [{"version": "0.7.0-2", "downloadURL": "https://x/n.ipa"}]},
                             {"track": "Alpha", "releases": [{"version": "0.7.0-1", "downloadURL": "https://x/a.ipa"}]},
                             {"track": "stable", "releases": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}]},
                             {"track": "empty", "releases": []}]},
                        {"name": "T", "bundleIdentifier": "t", "releaseChannels": [
                            {"track": "stable", "releases": [{"version": "1", "downloadURL": "https://x/t.ipa"}]}]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual([(v["channel"], v["version"]) for v in apps[0]["versions"]],
                         [("", "0.6.4"), ("nightly", "0.7.0-2"), ("alpha", "0.7.0-1")])
        self.assertTrue(not apps[0]["versions"][0]["warning"] and apps[0]["versions"][1]["warning"])
        self.assertEqual(apps[1]["versions"][0]["channel"], "")

    def test_screenshots_in_every_format(self):
        doc = {"apps": [
            {"name": "A", "bundleIdentifier": "a", "downloadURL": "https://x/a.ipa",
             "screenshots": ["https://s/1.png", {"imageURL": "https://s/2.png", "width": 1, "height": 2}]},
            {"name": "B", "bundleIdentifier": "b", "downloadURL": "https://x/b.ipa",
             "screenshots": {"ipad": [{"imageURL": "https://s/pad.png"}], "iphone": ["https://s/phone.png"]}},
            {"name": "C", "bundleIdentifier": "c", "downloadURL": "https://x/c.ipa", "category": "Games",
             "screenshotURLs": ["https://s/old.png", "file:///etc/passwd"]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual(apps[0]["screenshots"], ["https://s/1.png", "https://s/2.png"])
        self.assertEqual(apps[1]["screenshots"], ["https://s/phone.png", "https://s/pad.png"])
        self.assertEqual((apps[2]["screenshots"], apps[2]["category"]), (["https://s/old.png"], "games"))

    def test_a_lost_connection_is_tried_again(self):
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            first, _ = listener.accept()
            first.close()
            second, _ = listener.accept()
            second.recv(1024)
            second.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            second.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        started = time.monotonic()
        r = sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/apps.json" % port, "application/json")
        self.assertEqual(r.status, 200)
        self.assertGreaterEqual(time.monotonic() - started, 1)
        t.join(5)
        listener.close()
        closed = socket.create_server(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        with self.assertRaises(http_mod.HttpError) as e:
            sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/" % port, "application/json")
        self.assertIn("refused", str(e.exception))

    def test_iloaderxs_source_comes_first_and_stays(self):
        sources.save_sources([{"url": "https://other", "name": "Other"}, {"url": sources.BUILT_IN, "name": "x"}])
        listed = sources.sources()
        self.assertEqual([s["url"] for s in listed], [sources.BUILT_IN, "https://other"])
        self.assertEqual([s["name"] for s in sources.suggested(listed)], ["SideStore", "AltStore", "LiveContainer + SideStore"])

    def test_one_source_under_another_spelling(self):
        # BariStore 1.3.4: http or https, www., a trailing slash, GitHub's raw/blob/refs-heads forms are one file.
        a = sources.address
        self.assertEqual(a("https://www.Example.com/apps.json/"), a("http://example.com/apps.json"))
        self.assertEqual(a("https://github.com/Luqmanfadlli/NuvioMobile-Enhanced/raw/refs/heads/enhanced/store.json"),
                         a("https://raw.githubusercontent.com/luqmanfadlli/nuviomobile-enhanced/enhanced/store.json"))
        self.assertEqual(a("https://github.com/o/r/blob/main/s.json?raw=true"), a("https://raw.githubusercontent.com/o/r/main/s.json"))
        self.assertNotEqual(a("https://example.com/a.json"), a("https://example.com/b.json"))
        listed = [{"url": "https://example.com/x.json", "name": "X", "also": ["https://mirror.example/x.json"]}]
        self.assertEqual(sources.listed_as(listed, "http://www.example.com/x.json/")["name"], "X")
        self.assertEqual(sources.listed_as(listed, "https://mirror.example/x.json")["name"], "X")
        self.assertIsNone(sources.listed_as(listed, "https://example.com/y.json"))
        # A suggested source the list has under another spelling isn't suggested again.
        sources.save_sources([{"url": "http://www.apps.sidestore.io/", "name": "Mine"}])
        self.assertNotIn("SideStore", [s["name"] for s in sources.suggested(sources.sources())])

    def test_two_addresses_of_one_identifier_are_one_source(self):
        doc = lambda name: {"name": name, "identifier": "com.example.source", "apps": [
            {"bundleIdentifier": "com.example.app", "name": name + " App",
             "versions": [{"version": "1", "downloadURL": "https://example.com/%s.ipa" % name}]}]}
        sources.save_sources([{"url": "https://one.example/s.json", "name": "One"},
                              {"url": "https://two.example/s.json", "name": "Two"}])
        answers = {"https://one.example/s.json": doc("One"), "https://two.example/s.json": doc("Two")}

        class R:
            def __init__(self, d):
                self.d, self.ok, self.status = d, d is not None, 200 if d else 404

            def json(self):
                return self.d

            def read(self):
                return b""

        with mock.patch.object(sources, "get", lambda c, url, accept: R(answers.get(url))):
            catalog, listed = sources.refresh()
        self.assertEqual([s["url"] for s in listed], [sources.BUILT_IN, "https://one.example/s.json"])
        self.assertEqual(listed[1]["also"], ["https://two.example/s.json"])
        self.assertIsNotNone(sources.listed_as(sources.sources(), "https://two.example/s.json"))
        app = next(a for a in catalog if a["key"] == "com.example.app")
        self.assertEqual(len(app["versions"]), 1)

    def test_an_issue_hides_what_is_private(self):
        from sibootx import doctor
        words = ["me@example.com", "Dev"]
        self.assertEqual(doctor.redact("Dev of me@example.com, Developer", words), "[hidden] of [hidden], Developer")
        log = "siboot X log\n--- last log lines ---\n" + "".join("line %d by me@example.com\n" % n for n in range(2000))
        with mock.patch.object(doctor, "report", lambda app, checks: log):
            url, whole, cut = doctor.issue(None, "bug", "", "It broke  badly", True, words=words)
            self.assertTrue(url.startswith("https://github.com/iamgasgass/sibootX/issues/new?title=%5BBug%5D%20It%20broke%20badly"))
            self.assertTrue(len(url) <= doctor.URL_LIMIT and cut)
            self.assertIn("line%201999", url)
            self.assertNotIn("me@example.com", whole)
            url, _, cut = doctor.issue(None, "idea", "More", "Please", True, words=words)
            self.assertIn("labels=enhancement", url)
            self.assertFalse(cut or "line" in url)


# ---------------------------------------------------------------- the page

class Page(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            os.environ["SIBOOTX_DEVICE"] = "127.0.0.1:%d" % s.getsockname()[1]   # no iPhone, no network
        cls.app = app_mod.App()
        cls.key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.quits = []
        cls.web = web.Web(cls.app, cls.port, cls.key, lambda: cls.quits.append(1))
        cls.web.start()

    @classmethod
    def tearDownClass(cls):
        cls.web.stop()
        os.environ.pop("SIBOOTX_DEVICE", None)

    def request(self, method, path, body=None, headers=None):
        c = http_mod.Client(timeout=10, fresh=True)
        r = c.request(method, "http://127.0.0.1:%d%s" % (self.port, path), headers=headers or {}, body=body, follow=False)
        return r.status, r.headers, r.read()

    def action(self, **r):
        _, _, body = self.request("POST", "/%s/api/action" % self.key, json.dumps(r).encode(),
                                  {"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % self.port})
        return json.loads(body)

    def test_a_switch_file_over_its_own_route(self):
        # Bigger than an action may be (BariStore's /api/switch), and checked as any request is.
        o = {"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % self.port}
        body = json.dumps({"text": "x" * (2 << 20), "password": "p"}).encode()
        status, _, data = self.request("POST", "/%s/api/switch" % self.key, body, o)
        self.assertEqual((status, json.loads(data)["ok"]), (200, False))
        self.assertIn("isn't a switch file", json.loads(data)["message"])
        status, _, _ = self.request("POST", "/%s/api/switch" % self.key, b"{}",
                                    dict(o, Origin="http://evil.example"))
        self.assertEqual(status, 403)
        self.assertEqual(self.action(action="switch_files"), {"ok": True, "files": []})

    def test_sidestores_answer_is_read(self):
        data = bytes(i * 7 % 256 for i in range(300))
        b64 = base64.b64encode(data).decode()
        encoded = b64.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        self.assertEqual(web.certificate_link("data=%s&password=A1&B2" % encoded), (data, "A1&B2"))
        self.assertEqual(web.certificate_link("data=" + b64), (data, ""))
        self.assertIsNone(web.certificate_link("password=x"))
        self.assertIsNone(web.certificate_link("data=%%%"))
        self.assertEqual(web.percent_decode("a%2Bb%zz%4"), b"a+b%zz%4")

    def test_the_page_sets_text_never_markup(self):
        with open(os.path.join(helpers.ROOT, "sibootx", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(risky, page)
        for name in web.ART:
            with open(os.path.join(helpers.ROOT, "sibootx", "assets", name + ".png"), "rb") as f:
                self.assertTrue(f.read(4) == b"\x89PNG", name)
            self.assertIn(name, page, "%s is unused" % name)

    def test_the_key_the_host_and_the_origin(self):
        status, headers, page = self.request("GET", "/%s/" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"sibootx", page)
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy"))
        self.assertEqual(self.request("GET", "/%s" % self.key)[0], 301)
        self.assertEqual(self.request("GET", "/%s/" % ("0" * 32))[0], 404)
        with socket.create_connection(("127.0.0.1", self.port)) as s:      # a name that isn't the loopback's
            s.sendall(("GET /%s/ HTTP/1.0\r\nHost: evil.example:%d\r\n\r\n" % (self.key, self.port)).encode())
            self.assertTrue(s.recv(64).startswith(b"HTTP/1.0 403"))
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "application/json", "Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "text/plain"})[0], 404)
        self.assertEqual(self.request("GET", "/%s/assets/SibootLogo.png" % self.key)[2][:4], b"\x89PNG")
        self.assertEqual(self.request("GET", "/%s/assets/../web.py" % self.key)[0], 404)
        ping = json.loads(self.request("GET", "/%s/api/ping" % self.key)[2])
        self.assertTrue(ping["sibootx"] is True and ping["boot"] == app_mod.boot_id())

    def test_the_state_never_carries_a_password(self):
        s = json.loads(self.request("GET", "/%s/api/state" % self.key)[2])
        for k in ("device", "account", "choice", "builds", "run", "installed", "downloads", "anisette_servers"):
            self.assertIn(k, s)
        self.assertEqual([b["key"] for b in s["builds"]], list(catalog.ALL))
        self.assertEqual(len(s["run"]["steps"]), 8)

    def test_actions(self):
        self.assertEqual(self.action(action="nope")["ok"], False)
        self.assertEqual(self.action(action="open_url", url="file:///etc/passwd"),
                         {"ok": False, "message": "siboot X doesn't open that link."})
        self.assertEqual(self.action(action="choose", build="sidestore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"]["channel"], "nightly")
        self.assertEqual(self.action(action="choose", build="altstore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"], {"build": "altstore", "channel": "stable", "version": None})
        # The install waits at its start, so the second finds siboot busy
        # however soon the first would fail (no iPhone here; after the other
        # tests, before the second request).
        go, first = threading.Event(), self.app.install_run

        def held(c, custom):
            go.wait(10)
            return first(c, custom)
        self.app.install_run = held
        try:
            r = self.action(action="install")
            self.assertTrue(r["ok"])
            r = self.action(action="install")
            self.assertEqual(r, {"ok": False, "message": app_mod.BUSY})
            self.action(action="cancel")
            self.assertEqual(self.app.snapshot()["run"]["error"], "Install cancelled.")
        finally:
            go.set()
            del self.app.install_run
        for _ in range(100):
            if not self.app.busy():
                break
            time.sleep(0.1)
        self.assertEqual(self.action(action="save_file", name="../evil.sh", data="AAAA")["ok"], False)
        saved = self.action(action="save_file", name="rp_pairing_file.plist", data=base64.b64encode(b"<plist/>").decode())
        self.assertTrue(saved["ok"])
        with open(os.path.join(state.exports(), "rp_pairing_file.plist"), "rb") as f:
            self.assertEqual(f.read(), b"<plist/>")

    def test_loopback_actions(self):
        """Turn on Loopback's buttons: WireGuard's App Store page opens (no
        other app's link does), Loopback.conf is saved in Files, and Check
        again answers (a stand-in iPhone here: on)."""
        opened = []
        self.app.open_app = lambda url: opened.append(url) or True
        try:
            link = self.app.snapshot()["loopback"]["wireguard_store"]
            self.assertEqual(self.action(action="open_url", url=link), {"ok": True})
            self.assertEqual(self.action(action="open_url", url="sing-box://import-remote-profile?url=x")["ok"], False)
            self.assertEqual(opened, [link])
        finally:
            del self.app.open_app
        saved = self.action(action="save_wireguard")
        self.assertTrue(saved["ok"])
        self.assertTrue(saved["message"].endswith("› sibootx › Loopback.conf"), saved)
        with open(os.path.join(state.exports(), "Loopback.conf"), encoding="utf-8") as f:
            self.assertIn("Endpoint = 127.0.0.1:51820", f.read())
        self.assertEqual(self.action(action="check", now=True), {"ok": True, "on": True, "message": ""})

    def test_an_ipa_from_files(self):
        url = "/%s/api/upload" % self.key
        o = {"Origin": "http://127.0.0.1:%d" % self.port, "Content-Type": "application/octet-stream"}
        r = json.loads(self.request("POST", url, b"not a zip at all", o)[2])
        self.assertEqual(r, {"ok": False, "message": "That file isn't an IPA."})
        r = json.loads(self.request("POST", url, ipa_bytes("com.SideStore.SideStore"), o)[2])
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["custom"]["bundle_id"], r["custom"]["recognized"]), ("com.SideStore.SideStore", "sidestore"))
        self.assertEqual(self.app.snapshot()["choice"]["build"], "custom")

    def test_sidestores_certificate_link_answers_with_a_page(self):
        status, _, page = self.request("GET", "/%s/certificate?data=nothing" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"Go back to a-Shell", page)
        for _ in range(50):
            if self.app.snapshot()["task"]:
                break
            time.sleep(0.05)
        self.assertEqual(self.app.snapshot()["task"]["error"], "SideStore's answer carried no certificate siboot X can read.")
        link = web.sidestore_certificate_link(self.web)
        self.assertTrue(link.startswith("sidestore://certificate?callback_template=http%3A%2F%2F127.0.0.1%3A"))
        self.assertIn("%24%28BASE64_CERT%29", link)


# ---------------------------------------------------------------- the install run

class Session:
    udid, properties = "00008140-TEST", {}

    def close(self):
        pass


class Run(unittest.TestCase):
    """An install through its eight steps: the iPhone, Apple and the download
    stood in for; siboot X's popups answered as the page would."""

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved.setdefault((owner, name), getattr(owner, name))   # the first: the original
            setattr(owner, name, value)

        self.patch = patch
        self.rec = record()
        self.ipa = os.path.join(scratch("dl"), "SideStore.ipa")
        with open(self.ipa, "wb") as f:
            f.write(ipa_bytes("com.SideStore.SideStore"))
        patch(app_mod.session_mod, "route", lambda: None)
        patch(app_mod.flow, "load_record", lambda udid=None: self.rec)
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert, opens=False: None)
        patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        cert = portal.DevCert(b"der", None, "SERIAL", "MID")
        patch(install, "shared", lambda ctx: install.Shared(cert, []))
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec, opts=None, ios="": self.signed.append((ipa, build)) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: status("Uploading", 50))
        self.handed = []
        patch(handoff, "hand_over", lambda *a: self.handed.append(a[1:3]) or handoff.Handed())
        install.save([])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def wait(self, siboot, cond, what):
        for _ in range(200):
            if cond(siboot.snapshot()):
                return
            time.sleep(0.05)
        self.fail("timed out: " + what)

    def test_sidestore_through_eight_steps(self):
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual(run["error"], "")
        self.assertEqual([s["state"] for s in run["steps"]], ["done"] * 8)
        self.assertEqual(run["done"], {"title": "SideStore is installed", "notes": [], "trust": True,
                                       "open": "sidestore://", "lc_certificate": None})
        self.assertEqual(self.signed, [(self.ipa, catalog.SIDESTORE)])
        self.assertEqual(self.handed, [(catalog.SIDESTORE, "com.SideStore.SideStore.TEAM123456")])
        kept = install.installed()
        self.assertEqual([(e.bundle_id, e.build, e.ipa, e.cert_serial) for e in kept],
                         [("com.SideStore.SideStore.TEAM123456", "sidestore", self.ipa, "SERIAL")])
        self.assertFalse(siboot.busy())

    def loopback_off(self):
        """Loopback off until the stand-in user turns it on (`on`)."""
        routes = iter([app_mod.session_mod.NO_VPN, None])
        self.patch(app_mod.session_mod, "route", lambda: next(routes))
        loopback = {"on": False}
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: loopback["on"])
        return loopback

    def test_where_github_is_blocked_the_ipa_comes_first(self):
        """Loopback off: the IPA is got first, then Turn on Loopback shows
        until it answers, and closes by itself."""
        loopback = self.loopback_off()
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"] and s["question"].get("waiting"), "Turn on Loopback")
        s = siboot.snapshot()
        self.assertEqual((s["question"]["kind"], s["question"]["title"], s["question"]["waiting"]),
                         ("loopback", "Turn on Loopback", app_mod.WAITING_LOOPBACK))
        steps = {x["key"]: x["state"] for x in s["run"]["steps"]}
        self.assertEqual((steps["network"], steps["download"]), ("waiting", "done"))
        self.assertEqual(s["loopback"]["wireguard_store"], "https://apps.apple.com/app/id1441195209")
        self.assertNotIn("import", s["loopback"])
        self.assertEqual(s["loopback"]["conf"], "Loopback.conf")
        loopback["on"] = True
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "")

    def test_turn_on_loopback_cancelled(self):
        self.loopback_off()
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Turn on Loopback")
        siboot.answer(siboot.snapshot()["question"]["id"], None)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "Install cancelled.")

    def test_a_download_that_breaks_before_loopback_is_tried_again(self):
        loopback = self.loopback_off()
        tries = []

        def download(build, channel, release, dest, progress):
            tries.append(dest)
            if len(tries) == 1:
                raise catalog.CatalogError("The download broke off: reset")
            return self.ipa

        self.patch(catalog, "download", download)
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Turn on Loopback")
        s = siboot.snapshot()
        self.assertEqual({x["key"]: x["state"] for x in s["run"]["steps"]}["download"], "pending")
        loopback["on"] = True
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual((siboot.snapshot()["run"]["error"], len(tries)), ("", 2))

    def test_a_custom_ipa_asks_for_an_app_id_and_is_kept_by_its_name(self):
        siboot = app_mod.App()
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        custom = os.path.join(d, "Custom.ipa")
        with open(custom, "wb") as f:
            f.write(ipa_bytes("com.example.mine"))
        siboot.set_custom(custom)
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec, opts=None, ios="": install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.mine.TEAM123456", original_id="com.example.mine", name="A",
            version="1.0", build=None, expires=0, cert_serial="SERIAL", info={}, executable="", sidestore_executable=None))
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the App ID question")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["kind"], q["title"], q["button"]), ("confirm", "Use an App ID?", "Install"))
        self.assertIn("uses 1 of your 10 App IDs left this week", q["message"])
        siboot.answer(q["id"], True)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual((run["error"], run["done"]["title"], run["done"]["open"]), ("", "A is installed", None))
        kept = os.path.join(d, "Custom (com.example.mine).ipa")
        self.assertTrue(os.path.isfile(kept) and not os.path.exists(custom))
        self.assertEqual(install.installed()[0].ipa, kept)
        self.assertEqual(siboot.snapshot()["custom"]["path"], kept)
        self.assertIn("A", [x["name"] for x in siboot.snapshot()["downloads"]])
        self.assertEqual(self.handed, [])

    def test_an_install_with_an_enterprise_certificate(self):
        # No Apple ID; a profile for one App ID no longer replaces the app there (BariStore 1.3.3).
        from sibootx import enterprise
        ident, _, _ = identity()
        enterprise.save(p12.pkcs12(ident.leaf, ident.key, "", "T"), "", enterprise_profile(ident.leaf, Entitlements={
            "application-identifier": "ENTTEAM123.com.corp.one"}), "00008140-TEST")
        self.addCleanup(enterprise.forget)
        ent = enterprise.load()

        def no_apple(a):
            raise AssertionError("the Apple ID was asked for")

        self.patch(app_mod.App, "apple", no_apple)
        self.patch(services, "installed_apps", lambda s: [{"CFBundleIdentifier": "com.corp.one",
                                                           "CFBundleDisplayName": "Old app"}])
        used = []
        self.patch(enterprise, "sign", lambda e, ipa, build, opts, status, progress, ios="": used.append(e.serial) or
                   install.Prepared(ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.ENTTEAM123",
                                    original_id="com.SideStore.SideStore",
                                    name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=e.until(),
                                    cert_serial=e.serial, info={}, executable="Payload/A.app/A",
                                    sidestore_executable=None))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertIsNone(siboot.snapshot()["question"], "nothing asked")
        run = siboot.snapshot()["run"]
        self.assertEqual((run["error"], run["done"]["title"]), ("", "SideStore is installed"))
        self.assertEqual((used, self.signed), ([ent.serial], []))
        self.assertEqual(self.handed, [(catalog.SIDESTORE, "com.SideStore.SideStore.ENTTEAM123")],
                         "the pairing still handed over")
        kept = install.installed()
        self.assertEqual([(e.bundle_id, e.team, e.cert_serial) for e in kept],
                         [("com.SideStore.SideStore.ENTTEAM123", "ENTTEAM123", ent.serial)])

    def test_cancel_while_a_popup_waits(self):
        self.patch(app_mod.App, "apple", lambda a: a.ask("signin", "Sign in") or (_ for _ in ()).throw(
            app_mod.Cancelled("Sign-in cancelled.")))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the sign-in popup")
        siboot.cancel_install()
        run = siboot.snapshot()["run"]
        self.assertEqual((run["running"], run["error"]), (False, "Install cancelled."))
        self.assertEqual({s["key"]: s["state"] for s in run["steps"]}["signin"], "pending")
        for _ in range(100):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertFalse(siboot.busy())
        self.assertEqual(siboot.snapshot()["run"]["error"], "Install cancelled.")
        self.assertEqual(self.signed, [])

    def test_a_shell_mini_is_named_as_the_iphone_names_it(self):
        from sibootx import ashell, main
        saved = os.environ.get("APPNAME")
        try:
            os.environ["APPNAME"] = "a-Shell-mini"
            self.assertEqual(ashell.app_name(), "a-Shell mini")
            self.assertEqual(app_mod.App().snapshot()["app_name"], "a-Shell mini")
            lines = main.checklist()
            self.assertIn("   (when a-Shell mini asks)", lines)
            self.assertTrue(all(len(l) <= main.COLUMNS for l in lines), lines)
            os.environ["APPNAME"] = "a-Shell"
            self.assertEqual(ashell.app_name(), "a-Shell")
        finally:
            if saved is None:
                os.environ.pop("APPNAME", None)
            else:
                os.environ["APPNAME"] = saved

    def test_steps_and_guides(self):
        steps = app_mod.steps_for(catalog.SIDESTORE)
        self.assertEqual((len(steps), steps[4]["title"], steps[6]["title"]), (8, "Download SideStore", "Install SideStore"))
        self.assertEqual(app_mod.steps_for(catalog.CUSTOM)[4]["title"], "Use your imported IPA")
        self.assertEqual(app_mod.steps_for(catalog.LIVECONTAINER)[4]["title"], "Download SS + LiveContainer")
        self.assertEqual(app_mod.sign_failure(Exception("Your Apple ID has used all 10 App IDs")).guide["title"], "Out of App IDs")
        self.assertIsNotNone(app_mod.sign_failure(Exception("Apple refused: developer error 2160")).guide)
        self.assertIsNone(app_mod.sign_failure(Exception("something else")).guide)
        self.assertEqual(app_mod.livecontainer_certificate_url(b"\xfb\xff", "a b"),
                         "livecontainer://certificate?cert=%2B%2F8%3D&password=a%20b")


class Tools(unittest.TestCase):
    """The tools' tasks with the iPhone and Apple stood in for: My apps'
    refresh (a new profile, or signed again), the app list and its days,
    SideStore's certificate, the pairing written into apps, Developer Mode."""

    @classmethod
    def setUpClass(cls):
        ident, _, _ = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL", "MID")

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved.setdefault((owner, name), getattr(owner, name))   # the first: the original
            setattr(owner, name, value)

        self.patch = patch
        self.fake = FakePortal(self.cert)
        self.fake.app_ids = lambda team: [portal.AppId("A1", "com.example.quick.TEAM123456", "Quick", {}, 0)]
        self.fake.teams = lambda: [portal.Team("TEAM123456", "Test", "", True)]
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "portal", lambda a, apple: self.fake)
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(install, "shared", lambda ctx: install.Shared(self.cert, ctx.portal.app_ids("TEAM123456")))
        self.on_device = ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"]
        patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": b, "CFBundleDisplayName": b.split(".")[2].title(), "ProfileValidated": True,
             "SignerIdentity": "Apple Development: Test", "Entitlements": {"application-identifier": "TEAM123456." + b,
                                                                            "get-task-allow": True}}
            for b in self.on_device] + [{"CFBundleIdentifier": "com.apple.store", "ProfileValidated": False}])
        self.profiles = []
        patch(services, "install_profile", lambda s, profile: self.profiles.append(profile))
        patch(services, "install_profiles", lambda s, blobs: [self.profiles.append(b) or "" for b in blobs])
        patch(services, "profiles", lambda s: [self.fake.profile("TEAM123456", portal.AppId(
            "A1", "com.example.quick.TEAM123456", "Q", {}, 0))])
        self.signed = []
        self.options = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec, opts=None, ios="": self.options.append(
            opts.json() if opts else None) or self.signed.append(ipa) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.slow.TEAM123456", original_id="com.example.slow", name="Slow",
            version="1", build=None, expires=1900000000, cert_serial="SERIAL", info={}, executable="",
            sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: None)
        ipa = os.path.join(scratch("kept"), "slow.ipa")
        with open(ipa, "wb") as f:
            f.write(b"PK")
        entry = lambda b, serial, path="": install.Installed(bundle_id=b, original_id=b.rsplit(".", 1)[0],
                                                             name=b.split(".")[2].title(), ipa=path, team="TEAM123456",
                                                             cert_serial=serial)
        install.save([entry("com.example.quick.TEAM123456", "SERIAL"), entry("com.example.slow.TEAM123456", "OLD", ipa),
                      entry("com.example.gone.TEAM123456", "SERIAL")])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def task(self, siboot, tool, job):
        # The task before shows as ended a moment before siboot X takes another.
        for _ in range(40):
            if siboot.spawn_task(tool, "t", job):
                break
            time.sleep(0.05)
        else:
            self.fail("siboot X stayed busy")
        for _ in range(200):
            t = siboot.snapshot()["task"]
            if t and not t["running"]:
                return t
            time.sleep(0.05)
        self.fail("the task didn't end")

    def test_refresh_all(self):
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh())
        self.assertEqual((t["error"], t["result"]), ("", "Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. They last until 2030-01-02."))
        self.assertEqual(len(self.profiles), 1, "the quick refresh: a new profile, nothing signed")
        self.assertEqual(len(self.signed), 1, "the other one signed again from its IPA")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertNotIn("com.example.gone.TEAM123456", kept, "an app gone from the iPhone is forgotten")
        self.assertEqual(kept["com.example.quick.TEAM123456"].expires, 1893553445)
        self.assertEqual(kept["com.example.slow.TEAM123456"].cert_serial, "SERIAL")
        apps = {a["bundle_id"]: a for a in siboot.snapshot()["apps"]}
        self.assertEqual(sorted(apps), ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"])
        self.assertEqual(apps["com.example.quick.TEAM123456"]["expires"], 1893553445)
        self.assertTrue(apps["com.example.quick.TEAM123456"]["by_siboot"])

    def test_quick_refresh_off_signs_every_app_again(self):
        state.save_settings({"quick_refresh": False})
        try:
            siboot = app_mod.App()
            t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
            self.assertEqual(t["error"], "")
            self.assertEqual(self.profiles, [], "no profile alone")
            self.assertEqual(len(self.signed), 1)
            t = self.task(siboot, "apps", lambda a: a.refresh("com.example.quick.TEAM123456"))
            self.assertEqual(self.profiles, [], "with Quick refresh off, an app signed with the certificate too")
            self.assertIn("its IPA is gone", t["error"], "signed again from its IPA, which this one has not")
        finally:
            state.save_settings({"quick_refresh": True})

    def test_quick_refresh_gives_back_an_app_group_and_increased_memory(self):
        # The app was signed with a group and Increased Memory Limit; Apple's new profile came without them.
        quick = "com.example.quick.TEAM123456"
        groups = {}
        fake, original = self.fake, self.fake.profile

        def profile(team, app):
            p = plistlib.loads(original(team, app)[len(b"cms-head"):-len(b"cms-tail")])
            if groups.get(app.identifier):
                p["Entitlements"][install.APP_GROUPS] = sorted(groups[app.identifier])
            return b"cms-head" + plistlib.dumps(p) + b"cms-tail"

        def assign(team, app, gid):
            fake.calls.append(("assign_group", app.identifier, gid))
            groups.setdefault(app.identifier, set()).add(gid[len("GRP-"):])
            return True

        fake.profile, fake.assign_group = profile, assign
        listed = services.installed_apps

        def apps(s):
            out = listed(s)
            for a in out:
                if a["CFBundleIdentifier"] == quick:
                    a["Entitlements"].update({install.APP_GROUPS: ["group." + quick],
                                              install.INCREASED_MEMORY_ENTITLEMENT: True})
            return out

        self.patch(services, "installed_apps", apps)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh(quick))
        self.assertEqual((t["error"], t["result"]), ("", "Refreshed Quick. It lasts until 2030-01-02."))
        self.assertIn(("assign_group", quick, "GRP-group." + quick), fake.calls)
        self.assertIn(("add_capability", quick, install.INCREASED_MEMORY), fake.calls)
        self.assertEqual(len(self.profiles), 1, "the profile asked for again, with both, installed")
        self.assertEqual(self.signed, [], "nothing signed")

    def test_quick_refresh_signs_again_when_the_profile_stays_without_the_group(self):
        quick = "com.example.quick.TEAM123456"
        self.fake.assign_group = lambda team, app, gid: False      # the team refuses groups now
        listed = services.installed_apps
        self.patch(services, "installed_apps", lambda s: [
            dict(a, Entitlements=dict(a.get("Entitlements") or {}, **({install.APP_GROUPS: ["group.x"]}
                                                                    if a["CFBundleIdentifier"] == quick else {})))
            for a in listed(s)])
        kept = install.installed()
        ipa = next(e.ipa for e in kept if e.ipa)
        for e in kept:
            if e.bundle_id == quick:
                e.ipa = ipa
        install.save(kept)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh(quick))
        self.assertEqual(t["error"], "")
        self.assertTrue(t["result"].startswith("Refreshed Quick. Quick was signed again: its new profile could not "
                                               "be installed."), t["result"])
        self.assertEqual(self.profiles, [], "a profile without the app's group is never installed")
        self.assertEqual(len(self.signed), 1)

    def test_one_profile_for_an_app_id_two_apps_share(self):
        sh = install.Shared(self.cert, [portal.AppId("A1", "com.example.quick.TEAM123456", "Q", {}, 0)])
        e = install.Installed(bundle_id="com.example.quick.TEAM123456", cert_serial="SERIAL", name="Q")
        twin = install.Installed(bundle_id="com.example.quick.TEAM123456", cert_serial="SERIAL", name="Q2")
        plans = install.quick_plans(sh, [e, twin], {})
        ctx = install.Context(self.fake, portal.Team("TEAM123456", "Test", "", True), "U", "iPhone", None,
                              lambda t: None, lambda t, p: None)
        fetched = install.fetch_quick(ctx, sh, plans)
        self.assertEqual(list(fetched), ["A1"])
        out = install.install_quick(Session(), plans, fetched, lambda t: None)
        self.assertEqual(out, [("ok", 1893553445), ("ok", 1893553445)])
        self.assertEqual(len(self.profiles), 1, "installed once")

    def test_install_profiles_opens_misagent_again_once(self):
        opened, answers = [], [ConnectionError("gone"), {"Status": 0}, {"Status": 0}, {"Status": 7}]

        class Conn:
            def request(self, value):
                a = answers.pop(0)
                if isinstance(a, Exception):
                    raise a
                return a

            def close(self):
                pass

        self.patch(services.ServiceConn, "open", classmethod(lambda cls, session, names: opened.append(1) or Conn()))
        real = self.saved[(services, "install_profiles")]       # the setUp stands in for it
        out = real(Session(), [b"a", b"b", b"c"])
        self.assertEqual(out, ["", "", "the iPhone refused the profile (status 7)"])
        self.assertEqual(len(opened), 2, "opened again after the connection ended, then kept")

    def catalog_with(self, versions):
        return [{"key": "com.example.slow", "bundle_id": "com.example.slow", "name": "Slow", "icon": "",
                 "versions": [dict({"source": "S", "source_url": "https://s", "channel": "", "date": "", "size": 0,
                                    "sha256": "", "min_os": "", "notes": "", "warning": ""}, **v) for v in versions]}]

    def test_updates_follow_the_source_and_track_and_go_over_the_app(self):
        kept = install.installed()
        slow = next(e for e in kept if e.bundle_id == "com.example.slow.TEAM123456")
        slow.version, slow.origin, slow.channel = "1.0", "https://s", "beta"
        slow.options = install.Options(remove_extensions=True)
        install.save(kept)
        siboot = app_mod.App()
        with siboot.lock:
            siboot.i["catalog"] = self.catalog_with([{"version": "1.1", "url": "https://s/1.1.ipa"},
                                                     {"version": "2.0b", "url": "https://s/2.0b.ipa", "channel": "beta"}])
        u = siboot.snapshot()["updates"]
        self.assertEqual([(x["bundle_id"], x["from"], x["version"], x["channel"]) for x in u],
                         [("com.example.slow.TEAM123456", "1.0", "2.0b", "beta")], "its own track")
        self.assertEqual(siboot.snapshot()["tracks"]["com.example.slow.TEAM123456"], ["", "beta"])
        fetched = []

        def fetch(url, dest, progress):
            fetched.append(url)
            make_ipa(dest, [("Payload/S.app/Info.plist", info("com.example.slow", "S"), 0o644)])
            return 10, hashlib.sha256(open(dest, "rb").read()).hexdigest()

        self.patch(catalog, "fetch", fetch)
        t = self.task(siboot, "apps", lambda a: a.update_app("com.example.slow.TEAM123456"))
        self.assertEqual((t["error"], t["result"]), ("", "Slow is updated to 2.0b."))
        self.assertEqual(fetched, ["https://s/2.0b.ipa"])
        self.assertEqual(self.options[-1]["remove_extensions"], True, "its options")
        self.assertEqual(self.options[-1]["app_id"], "com.example.slow.TEAM123456", "over itself")
        e = next(x for x in install.installed() if x.bundle_id == "com.example.slow.TEAM123456")
        self.assertEqual((e.version, e.source_url), ("1", "https://s/2.0b.ipa"))
        self.assertTrue(e.ipa.endswith("Custom (com.example.slow).ipa") and os.path.isfile(e.ipa))
        # Back to stable: what the stable track offers is the update now.
        siboot.set_channel("com.example.slow.TEAM123456", "")
        self.assertEqual([x["version"] for x in siboot.snapshot()["updates"]], ["1.1"])
        with self.assertRaises(app_mod.Failure):
            siboot.set_channel("com.example.slow.TEAM123456", "nightly")
        t = self.task(siboot, "apps", lambda a: a.update_all())
        self.assertEqual(t["result"], "1 app updated.")
        self.assertEqual(fetched[-1], "https://s/1.1.ipa")

    def test_an_app_from_before_sources_were_kept_takes_only_a_newer_stable(self):
        kept = install.installed()
        slow = next(e for e in kept if e.bundle_id == "com.example.slow.TEAM123456")
        slow.version = "3.0"
        install.save(kept)
        siboot = app_mod.App()
        with siboot.lock:
            siboot.i["catalog"] = self.catalog_with([{"version": "2.0", "url": "https://s/2.ipa"}])
        self.assertEqual(siboot.snapshot()["updates"], [])
        with siboot.lock:
            siboot.i["catalog"] = self.catalog_with([{"version": "3.1", "url": "https://s/3.1.ipa"}])
        self.assertEqual([x["version"] for x in siboot.snapshot()["updates"]], ["3.1"])

    def test_an_apps_options_and_sign_again(self):
        siboot = app_mod.App()
        # The slow one still has its IPA: changed now, signed again with its options, over itself.
        self.assertTrue(siboot.set_app_options("com.example.slow.TEAM123456", False, None))
        t = self.task(siboot, "apps", lambda a: a.sign_again("com.example.slow.TEAM123456"))
        self.assertEqual((t["error"], t["result"]), ("", "Slow is signed again."))
        self.assertEqual(self.options[-1]["increased_memory"], False)
        self.assertEqual(self.options[-1]["app_id"], "com.example.slow.TEAM123456", "over itself")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertFalse(kept["com.example.slow.TEAM123456"].options.increased_memory)
        self.assertEqual(kept["com.example.slow.TEAM123456"].expires, 1900000000)
        # The quick one has none: the change waits for its next signing.
        self.assertFalse(siboot.set_app_options("com.example.quick.TEAM123456", None, ""))
        t = self.task(siboot, "apps", lambda a: a.sign_again("com.example.quick.TEAM123456"))
        self.assertIn("no longer has this app's IPA", t["error"])
        with self.assertRaises(app_mod.Failure):
            siboot.set_app_options("com.example.quick.TEAM123456", None, "0" * 24 + ".png")
        with self.assertRaises(app_mod.Failure):
            siboot.set_app_options("com.not.mine", True, None)
        # A refresh that signs again applies them too.
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
        self.assertEqual(self.options[-1]["increased_memory"], False)

    def command(self, *argv):
        """`sibootx …` as typed: (its answer, what it printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(list(argv))
        return code, out.getvalue()

    def test_siboot_refresh_without_siboot_running(self):
        """A Shortcut's `siboot refresh` with no siboot running: refreshed
        without the page, answered in one line."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass
        self.assertEqual(self.command("refresh"), (0, "Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. They last until 2030-01-02.\n"))
        self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick. It lasts until 2030-01-02.\n"))
        self.assertEqual(self.command("refresh", "com.not.mine")[0], 1)
        self.assertEqual(self.command("refresh", "a", "b")[0], 2)

    def test_siboot_refresh_stops_at_a_question(self):
        """What only the page can answer (here, which team) is cancelled and said."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass

        def team(a, apple):
            a.choose("Which team signs?", "", ["One", "Two"])
            raise app_mod.Cancelled("Cancelled.")

        self.patch(app_mod.App, "team", team)
        self.assertEqual(self.command("refresh"), (1, "Can't refresh: Which team signs? needs an answer on siboot X's "
                                                      "page. Open siboot X and try there.\n"))

    def test_siboot_refresh_asks_the_running_siboot(self):
        """With siboot running (another window), that one refreshes; the
        command follows it to its answer."""
        siboot = app_mod.App()
        key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = web.Web(siboot, port, key, lambda: None)
        server.start()
        try:
            main.Running(port, key).save()
            self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick. It lasts until 2030-01-02.\n"))
            self.assertEqual(siboot.snapshot()["task"]["result"], "Refreshed Quick. It lasts until 2030-01-02.")
            # Typed in siboot's own window: the same refresh, answered there too.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main.refresh_typed(siboot, main.Running(port, key), ["sibootx", "refresh"])
                for _ in range(100):
                    if out.getvalue():
                        break
                    time.sleep(0.05)
            self.assertEqual(out.getvalue(), "Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. They last until 2030-01-02.\n")
        finally:
            server.stop()
            os.remove(state.path("running"))

    def test_one_app_without_its_ipa(self):
        os.remove(install.installed()[1].ipa)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
        self.assertEqual(t["error"], "Refreshed 0 of 1. Slow: Slow: its IPA is gone; install it again from the Install tab")
        t = self.task(siboot, "apps", lambda a: a.refresh("com.not.mine"))
        self.assertIn("siboot X didn't install this app", t["error"])

    def test_sidestores_certificate(self):
        password = "pw"
        data = p12.pkcs12(self.cert.der, self.cert.key, password, "SideStore")
        self.fake.certificate_list = lambda team, key=None, ios_only=True: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        used = []
        self.patch(portal, "use_key", lambda key: used.append(key))
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("confirm", "Use SideStore's certificate?"))
        self.assertIn("“SideStore” (…ERIALX). Nothing is revoked.", q["message"])
        siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["result"], "siboot X now signs with “SideStore”.")
        self.assertEqual(len(used), 1)
        with self.assertRaises(app_mod.Failure) as e:
            siboot.use_certificate(data, "wrong")
        self.assertIn("didn't open", str(e.exception))

    def sidestore_answer(self, data, password):
        """use_certificate as the /certificate link runs it: the popup's
        message, then the task's result once it's said yes to."""
        self.fake.certificate_list = lambda team, key=None, ios_only=True: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        self.patch(portal, "use_key", lambda key: None)
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        q = None
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q or not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        if q:
            siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        t = siboot.snapshot()["task"]
        return t["result"] or t["error"]

    def test_sidestores_certificate_kept_from_altsign(self):
        """siboot 2.1.1 (SideInstaller #130): SideStore 0.6.4 sends a
        certificate kept from 0.5.x with its machine identifier, while AltSign
        wrote it with the empty password; the team isn't asked for its
        certificates then."""
        data = p12.pkcs12(self.cert.der, self.cert.key, "", "SideStore")
        self.assertEqual(self.sidestore_answer(data, "3A1F2C4B-MACHINE"), "siboot X now signs with “SideStore”.")
        self.assertNotIn("certificates", [c[0] for c in self.fake.calls])

    def test_sidestores_certificate_with_another_certificates_id(self):
        """An archive whose password is the machine identifier (or serial)
        of one of the team's certificates, not the one SideStore sent."""
        for field, value in (("machineId", "OTHER-MACHINE-ID"), ("serialNumber", "5A3C9F01D2E4B6A8")):
            self.fake.listed = [{"machineId": "SENT-ID", "serialNumber": "1111"}, {field: value}]
            data = p12.pkcs12(self.cert.der, self.cert.key, value, "SideStore")
            self.assertEqual(self.sidestore_answer(data, "SENT-ID"), "siboot X now signs with “SideStore”.")
        self.fake.listed = [{"machineId": "SENT-ID"}]
        data = p12.pkcs12(self.cert.der, self.cert.key, "nobody's", "SideStore")
        self.assertIn("didn't open", self.sidestore_answer(data, "SENT-ID"))

    def test_a_certificate_imported_from_files(self):
        password = "exported"
        data = base64.b64encode(p12.pkcs12(self.cert.der, self.cert.key, password, "BariStore")).decode()
        self.fake.certificate_list = lambda team, key=None, ios_only=True: [portal.CertSummary("SERIALY", "iPad", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        used = []
        self.patch(portal, "use_key", lambda key: used.append(key))
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Importing", lambda a: a.import_certificate(data, password)))
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("confirm", "Sign with this certificate?"))
        siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        self.assertTrue(siboot.snapshot()["task"]["result"].startswith("siboot X signs with “iPad” now."))
        self.assertEqual(len(used), 1)
        with self.assertRaises(app_mod.Failure):
            siboot.import_certificate("not base64!", password)
        with self.assertRaises(p12.P12Error):
            siboot.import_certificate(data, "wrong")
        # Another Apple ID's certificate: nothing changes.
        self.fake.certificate_list = lambda team, key=None, ios_only=True: []
        with self.assertRaises(app_mod.Failure):
            siboot.import_certificate(data, password)
        self.assertEqual(len(used), 1)

    def test_certificates_say_how_many_of_xcodes_are_left_out(self):
        def listed(team, key=None, ios_only=True):
            certs = portal.CertList([portal.CertSummary("SERIALY", "iPad", 0, True)])
            certs.apple_development = 2
            return certs
        self.fake.certificate_list = listed
        siboot = app_mod.App()
        self.assertEqual(siboot.snapshot()["certs_xcode"], 0)
        siboot.load_certs()
        self.assertEqual([c["serial"] for c in siboot.snapshot()["certs"]], ["SERIALY"])
        self.assertEqual(siboot.snapshot()["certs_xcode"], 2)

    def test_pairing_into_apps_and_developer_mode(self):
        self.on_device.append("com.example.feather")
        self.patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": "com.example.feather", "CFBundleDisplayName": "Feather"},
            {"CFBundleIdentifier": "com.other", "CFBundleDisplayName": "Notes"}])
        written = []
        self.patch(handoff, "write_into", lambda s, target, bid, rec: written.append((target.name, bid)))
        self.patch(app_mod.flow, "load_record", lambda udid=None: record())
        siboot = app_mod.App()
        t = self.task(siboot, "pairing", lambda a: a.load_targets())
        self.assertEqual(siboot.snapshot()["targets"], [{"target": "Feather", "bundle_id": "com.example.feather",
                                                         "name": "Feather"}])
        t = self.task(siboot, "pairing", lambda a: a.write_pairing())
        self.assertEqual((t["result"], written), ("Written to Feather. Reopen it to use it.",
                                                  [("Feather", "com.example.feather")]))
        asked = []
        self.patch(services, "developer_mode", lambda s: False)
        self.patch(services, "developer_mode_request", lambda s, action: asked.append(action))
        t = self.task(siboot, "settings", lambda a: a.developer_mode(False))
        self.assertEqual((t["result"], asked), ("Developer Mode is now in Settings › Privacy & Security.",
                                                [services.SHOW_DEVELOPER_MODE]))
        t = self.task(siboot, "jit", lambda a: a.load_jit_apps())
        self.assertEqual(siboot.snapshot()["jit_apps"], [])



# ---------------------------------------------------------------- settings (BariStore's Options)

class Settings(unittest.TestCase):
    def setUp(self):
        for name in ("settings.json", "anisette-choice"):
            try:
                os.remove(state.path(name))
            except OSError:
                pass

    def test_defaults_and_only_known_keys_of_the_same_type(self):
        self.assertEqual(state.settings()["theme"], "system")
        state.save_settings({"theme": "light", "oled": True, "nonsense": 1, "increased_memory": "yes"})
        s = state.settings()
        # Increased Memory Limit is on by default (siboot X turns it on where it's safe); a string doesn't change it.
        self.assertEqual((s["theme"], s["oled"], s["increased_memory"]), ("light", True, True))
        self.assertNotIn("nonsense", s)
        state.save_settings({"theme": "purple"})
        self.assertEqual(state.settings()["theme"], "system")

    def test_anisette_servers_added_checked_chosen_and_removed(self):
        from sibootx.apple import anisette

        class Answers(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 "
                                                  "(com.apple.akd/1.0)>", "user_agent": "akd/1.0"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Answers)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = "http://127.0.0.1:%d" % server.server_port
        # A choice siboot X 2.0.1 kept in its own file moves into the settings.
        state.write_private(state.path("anisette-choice"), "https://old.example")
        self.assertEqual((anisette.chosen(), anisette.added()), ("https://old.example", ["https://old.example"]))
        self.assertFalse(os.path.exists(state.path("anisette-choice")))
        a = app_mod.App()
        self.assertIn("answers as MacBookPro18,3", a.add_anisette(url + "/"))
        self.assertEqual(anisette.chosen(), url)
        self.assertEqual(anisette.added(), ["https://old.example", url])
        with self.assertRaises(app_mod.Failure):
            a.set_anisette("https://not-added.example")
        with self.assertRaises(app_mod.Failure):
            a.add_anisette("ani.example.com")
        a.set_anisette("")
        self.assertIsNone(anisette.chosen())
        a.set_anisette(url)
        a.remove_anisette(url)
        self.assertEqual((anisette.chosen(), anisette.added()), (None, ["https://old.example"]))



class Housekeeping(unittest.TestCase):
    """Settings › Storage, Reset, the report and a stopped task (BariStore's Options)."""

    def setUp(self):
        state.remove_tree(catalog.downloads_dir())
        os.makedirs(catalog.downloads_dir(), exist_ok=True)
        for name in ("installed.json", "catalog.json", "task-running"):
            try:
                os.remove(state.path(name))
            except OSError:
                pass

    def put(self, name, size):
        p = os.path.join(catalog.downloads_dir(), name)
        with open(p, "wb") as f:
            f.write(b"x" * size)
        return p

    def test_stored_ipas_and_cache_are_counted_and_cleared_apart(self):
        stored = self.put("SideStore.ipa", 3000000)
        self.put("Madeira.ipa", 2000000)
        with open(state.path("catalog.json"), "w") as f:
            f.write("[]")
        install.save([install.Installed(bundle_id="com.SideStore.SideStore.T", name="SideStore", ipa=stored)])
        a = app_mod.App()
        cache, ipas = a.cache_sizes()
        self.assertEqual((cache, ipas), (2000002, 3000000))
        self.assertEqual(a.clear_cache(), "Freed 2 MB.")
        self.assertTrue(os.path.exists(stored))
        self.assertFalse(os.path.exists(state.path("catalog.json")))
        self.assertEqual(a.clear_ipas(), "Freed 3 MB.")
        self.assertEqual(a.cache_sizes(), (0, 0))
        self.assertEqual(len(install.installed()), 1, "the apps stay")

    def test_reset_forgets_everything_but_the_apps(self):
        self.put("SideStore.ipa", 10)
        install.save([install.Installed(bundle_id="a.b.T", name="A")])
        state.save_settings({"theme": "light"})
        a = app_mod.App()
        a.reset()
        self.assertEqual(install.installed(), [])
        self.assertEqual(state.settings()["theme"], "system")
        self.assertEqual(os.listdir(catalog.downloads_dir()) if os.path.isdir(catalog.downloads_dir()) else [], [])
        self.assertFalse(a.snapshot()["device"]["paired"])

    def test_a_task_siboot_x_stopped_during_is_said_at_the_next_start(self):
        app_mod.mark_task("Refreshing apps", "apps")
        a = app_mod.App()
        t = a.snapshot()["task"]
        self.assertEqual((t["tool"], t["title"], t["running"]), ("apps", "Refreshing apps", False))
        self.assertTrue(t["error"].startswith("siboot X stopped before this was done."))
        self.assertIsNone(app_mod.App().snapshot()["task"], "said once")
        app_mod.mark_task("SideStore", "install", catalog.SIDESTORE)
        r = app_mod.App().snapshot()["run"]
        self.assertEqual((r["build"], r["name"]), (catalog.SIDESTORE, "SideStore"))
        self.assertTrue(r["error"].startswith("siboot X stopped"))

    def test_the_report_has_no_secrets(self):
        # Only this test's lines: another test's Apple answer ("…Apple ID or password…") isn't one.
        with open(state.path("sibootx.log"), "w"):
            pass
        from sibootx import log as log_mod
        log_mod.line("gsa: signing in as a@b.c")
        text = app_mod.App().report(False)
        self.assertTrue(text.startswith("siboot X %s log" % app_mod.VERSION))
        self.assertIn("--- last log lines ---", text)
        for word in ("password", "token=", "BEGIN"):
            self.assertNotIn(word, text)



class Commands(unittest.TestCase):
    """`sibootx refresh` and `sibootx openjit APP` (BariStore's commands, for Shortcuts)."""

    def run_main(self, argv):
        import contextlib
        import io
        from sibootx import main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(argv)
        return code, out.getvalue()

    def setUp(self):
        for f in (state.path("running"), state.path("pairing.plist"), state.path("rp_pairing_file.plist")):
            try:
                os.remove(f)
            except OSError:
                pass

    def test_usage_fits_the_terminal_and_names_the_commands(self):
        from sibootx import main
        self.assertTrue(all(len(l) <= main.COLUMNS for l in main.USAGE.splitlines()), main.USAGE)
        for cmd in ("sibootx refresh", "sibootx openjit APP", "sibootx openjit lc APP"):
            self.assertIn(cmd, main.USAGE)
        self.assertEqual(self.run_main(["openjit"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "a.b", "nonsense"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc", "a.b", "nonsense"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc", "a.b", "universal", "more"])[0], 2)

    def test_refresh_without_the_page_says_why_in_one_line(self):
        code, out = self.run_main(["refresh"])
        self.assertEqual(code, 1)
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertTrue(lines[-1].startswith("Can't refresh: "), out)

    def test_openjit_finds_the_app_by_either_id(self):
        install.save([install.Installed(bundle_id="com.example.emu.ABCDE12345", original_id="com.example.emu",
                                        name="Emu")])
        self.assertEqual(app_mod.jit_target("COM.EXAMPLE.EMU"), ("com.example.emu.ABCDE12345", "Emu"))
        self.assertEqual(app_mod.jit_target("com.example.emu.abcde12345"), ("com.example.emu.ABCDE12345", "Emu"))
        self.assertEqual(app_mod.jit_target("com.other.app"), ("com.other.app", "com.other.app"))
        code, out = self.run_main(["openjit", "com.example.emu"])
        self.assertEqual(code, 1)
        self.assertTrue([l for l in out.splitlines() if l.strip()][-1].startswith("Can't open Emu with JIT: "), out)
        install.save([])

    def test_openjit_lc_names_the_app_as_liveContainer_was_read(self):
        from sibootx import lcapps
        lcapps.save("com.kdt.livecontainer", [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu",
                                               "version": "1.0", "jit": True}])
        try:
            self.assertEqual(lcapps.name_of("COM.EXAMPLE.EMU"), "Emu")
            self.assertEqual(lcapps.name_of("com.other.app "), "com.other.app")
            code, out = self.run_main(["openjit", "lc", "com.example.emu"])
            self.assertEqual(code, 1)
            self.assertTrue([l for l in out.splitlines() if l.strip()][-1].startswith("Can't open Emu with JIT: "),
                            out)
        finally:
            os.remove(state.path(lcapps.SAVED))


    def test_install_words(self):
        from sibootx import main
        self.assertIn("sibootx install IPA", main.USAGE)
        self.assertEqual(main.install_args(["a.ipa"]), ("a.ipa", False))
        self.assertEqual(main.install_args(["--lc", " https://x/a.ipa "]), ("https://x/a.ipa", True))
        self.assertEqual(main.install_args(["a.ipa", "--lc"]), ("a.ipa", True))
        for bad in ([], ["--lc"], ["a.ipa", "b.ipa"], ["a.ipa", "--lc", "--lc"], ["-x"], [" "]):
            self.assertIsNone(main.install_args(bad), bad)
        for argv in (["install"], ["install", "--lc"], ["install", "a", "b"], ["install", "a", "--lc", "x"]):
            self.assertEqual(self.run_main(argv)[0], 2, argv)

    def test_install_a_file_without_the_page(self):
        d = scratch("cli")
        code, out = self.run_main(["install", os.path.join(d, "none.ipa")])
        self.assertEqual(code, 1)
        self.assertIn("Can't install: there's no file at", out)
        bad = os.path.join(d, "bad.ipa")
        with open(bad, "wb") as f:
            f.write(b"<html>")
        code, out = self.run_main(["install", bad])
        self.assertEqual(code, 1)
        self.assertTrue([l for l in out.splitlines() if l.strip()][-1].startswith("Can't install: bad.ipa isn't an IPA"),
                        out)
        good = os.path.join(d, "My App.ipa")
        make_ipa(good, [("Payload/A.app/Info.plist", info("com.example.cli", "A", {"CFBundleName": "Cli"}), 0o644),
                                ("Payload/A.app/A", macho(0x8000), 0o755)])
        code, out = self.run_main(["install", "--lc", good])
        self.assertEqual(code, 1)
        self.assertIn("through siboot X's page", out)
        code, out = self.run_main(["install", good])
        self.assertEqual(code, 1)
        last = [l for l in out.splitlines() if l.strip()][-1]
        self.assertTrue(last.startswith("Can't install: "), out)
        self.assertNotIn("isn't an IPA", out)
        self.assertTrue(os.path.isfile(good))      # the file stays where it was: a copy is installed
        self.assertTrue(os.path.isfile(os.path.join(catalog.downloads_dir(), "Custom.ipa")))

    def test_custom_from_path(self):
        d = scratch("cli")
        good = os.path.join(d, "a.ipa")
        make_ipa(good, [("Payload/A.app/Info.plist", info("com.example.cli", "A", {"CFBundleName": "Cli"}), 0o644)])
        a = app_mod.App()
        a.status = lambda t: None
        self.assertEqual(a.custom_from_path(good), "Cli is ready to install.")
        self.assertEqual(a.i["custom"]["bundle_id"], "com.example.cli")
        self.assertEqual(a.i["choice"]["build"], catalog.CUSTOM)
        self.assertEqual(os.path.dirname(a.i["custom"]["path"]), catalog.downloads_dir())
        with self.assertRaises(app_mod.Failure):
            a.custom_from_path(os.path.join(d, "none"))
        with self.assertRaises(app_mod.Failure):
            a.lc_install_link("file:///a.ipa")


def lc_app(info, lc=None):
    files = {"Info.plist": plistlib.dumps(info)}
    if lc is not None:
        files["LCAppInfo.plist"] = plistlib.dumps(lc, fmt=plistlib.FMT_BINARY)
    return files


def lc_container(apps):
    """LiveContainer's container: its apps' folders under Documents/Applications."""
    files = {}
    for folder, parts in apps.items():
        for name, data in parts.items():
            files["/Documents/Applications/%s/%s" % (folder, name)] = data
    return files


class InLiveContainer(unittest.TestCase):
    """Tools › JIT › In LiveContainer and `sibootx openjit lc`: LiveContainer's apps as it lists them, and JIT as
    its own JIT launch gives it (LiveContainer with `-selected` and the app's folder)."""

    def files(self):
        return lc_container({
            "Emu.app": lc_app({"CFBundleIdentifier": "com.example.emu", "CFBundleDisplayName": "Emu",
                               "CFBundleShortVersionString": "2.1"}, {"isJITNeeded": True}),
            "Renamed.app": lc_app({"CFBundleIdentifier": "com.example.game.lc1234", "CFBundleName": "Game",
                                   "CFBundleVersion": "7"},
                                  {"doUseLCBundleId": True, "LCOrignalBundleIdentifier": "com.example.game",
                                   "LCDataUUID": "AAAA"}),
            "Hidden.app": lc_app({"CFBundleIdentifier": "com.example.hidden"}, {"isHidden": True}),
            "Locked.app": lc_app({"CFBundleIdentifier": "com.example.locked"}, {"isLocked": True}),
            "NoId.app": lc_app({"CFBundleName": "No id"}),
            "Broken.app": {"Info.plist": b"not a plist"},
            "notes.txt": {"x": b""},
        })

    def test_the_apps_as_liveContainer_lists_them(self):
        from sibootx import lcapps
        apps = lcapps.read(Afc(self.files()))
        self.assertEqual([(a["name"], a["bundle_id"], a["folder"], a["version"], a["jit"]) for a in apps],
                         [("Emu", "com.example.emu", "Emu.app", "2.1", True),
                          ("Game", "com.example.game", "Renamed.app", "7", False)])
        self.assertEqual(lcapps.read(Afc({})), [], "no Applications folder: no apps")

    def test_found_by_its_identifier_in_any_case_hidden_and_locked_left_out(self):
        from sibootx import lcapps
        afc = Afc(self.files())
        self.assertEqual(lcapps.find(afc, " COM.EXAMPLE.GAME ")["folder"], "Renamed.app")
        moved = [{"folder": "Old.app", "bundle_id": "com.example.emu", "name": "Emu"}]
        self.assertEqual(lcapps.find(afc, "com.example.emu", moved)["folder"], "Emu.app", "a folder gone: read anew")
        hinted = [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu"}]
        self.assertEqual(lcapps.find(afc, "com.example.emu", hinted)["name"], "Emu")
        for gone in ("com.example.hidden", "com.example.locked", "com.example.none"):
            self.assertIsNone(lcapps.find(afc, gone), gone)

    def test_an_app_never_run_gets_its_data_container(self):
        from sibootx import lcapps
        files = self.files()
        afc = Afc(files)
        self.assertTrue(lcapps.give_container(afc, "Emu.app", "com.example.emu"))
        lc = plistlib.loads(files["/Documents/Applications/Emu.app/LCAppInfo.plist"])
        name = lc["LCDataUUID"]
        self.assertEqual(lc["LCContainers"], [{"folderName": name, "name": name}])
        self.assertTrue(lc["isJITNeeded"], "the rest kept")
        info = plistlib.loads(files["/Documents/Data/Application/%s/LCContainerInfo.plist" % name])
        self.assertEqual((info["appIdentifier"], info["name"]), ("com.example.emu", name))
        self.assertTrue(0 <= info["keychainGroupId"] < lcapps.KEYCHAIN_GROUPS)
        self.assertFalse(lcapps.give_container(afc, "Emu.app", "com.example.emu"), "once")
        self.assertFalse(lcapps.give_container(afc, "Renamed.app", "com.example.game"), "it has one")
        files["/Documents/Applications/Two.app/LCAppInfo.plist"] = plistlib.dumps(
            {"LCContainers": [{"folderName": "BBBB", "name": "Work"}, {"folderName": "CCCC", "name": "Home"}]})
        self.assertTrue(lcapps.give_container(afc, "Two.app", "com.example.two"))
        two = plistlib.loads(files["/Documents/Applications/Two.app/LCAppInfo.plist"])
        self.assertEqual((two["LCDataUUID"], len(two["LCContainers"])), ("BBBB", 2), "its first as the default")

    def test_kept_between_runs(self):
        from sibootx import lcapps
        self.assertIsNone(lcapps.saved())
        lcapps.save("com.kdt.livecontainer", [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu"},
                                              {"folder": 3, "bundle_id": "x"}])
        try:
            d = lcapps.saved()
            self.assertEqual((d["lc"], [a["bundle_id"] for a in d["apps"]]), ("com.kdt.livecontainer",
                                                                              ["com.example.emu"]))
        finally:
            os.remove(state.path(lcapps.SAVED))

    def test_jit_starts_liveContainer_with_the_app_selected(self):
        from sibootx import lcapps
        files = self.files()
        calls = {}
        a = app_mod.App()
        a.facts = {"ProductVersion": "26.0"}
        with mock.patch.object(app_mod.App, "jit_device", lambda self: "session"), \
                mock.patch.object(app_mod.App, "lc_id", lambda self, s: "com.kdt.livecontainer"), \
                mock.patch.object(services, "app_container", lambda s, bid, docs: calls.setdefault(
                    "vended", (bid, docs)) and Afc(files)), \
                mock.patch.object(app_mod.flow, "load_record", lambda udid=None: None), \
                mock.patch.object(jit, "has_txm", lambda facts: True), \
                mock.patch.object(jit, "enable", lambda s, own, bid, name, progress, script, arguments=():
                                  calls.update(enable=(s, bid, name, script, list(arguments))) or "started"):
            self.assertEqual(a.enable_jit_lc("COM.EXAMPLE.EMU"), "started")
            self.assertEqual(calls["vended"], ("com.kdt.livecontainer", False))
            self.assertEqual(calls["enable"], ("session", "com.kdt.livecontainer", "Emu", jit.UNIVERSAL_JS,
                                               ["-selected", "Emu.app"]))
            self.assertIn("LCDataUUID", plistlib.loads(files["/Documents/Applications/Emu.app/LCAppInfo.plist"]))
            state.save_settings({"jit_scripts": {"lc:com.example.game": "legacy"}})
            try:
                a.enable_jit_lc("com.example.game")
                self.assertEqual(calls["enable"][2:], ("Game", jit.LEGACY_JS, ["-selected", "Renamed.app"]))
                a.enable_jit_lc("com.example.game", "geode")
                self.assertEqual(calls["enable"][3], jit.GEODE_JS, "the command's choice first")
            finally:
                state.save_settings({"jit_scripts": {}})
            with self.assertRaises(app_mod.Failure) as e:
                a.enable_jit_lc("com.example.hidden")
            self.assertIn("hides or locks", str(e.exception))

    def test_the_page_asks_for_either(self):
        siboot = app_mod.App()
        asked = []
        with mock.patch.object(app_mod.App, "enable_jit_lc", lambda self, bid, script: asked.append(
                ("lc", bid, script)) or "lc started"), \
                mock.patch.object(app_mod.App, "enable_jit", lambda self, bid, name, script: asked.append(
                    ("app", bid, script)) or "app started"), \
                mock.patch.object(app_mod.App, "load_lc_apps", lambda self: asked.append(("read",)) or ""):
            for r in ({"action": "jit", "lc": True, "bundle_id": "com.example.emu", "name": "Emu"},
                      {"action": "jit", "bundle_id": "com.example.app", "name": "App", "script": "legacy"},
                      {"action": "lc_apps"}):
                self.assertEqual(web.action(siboot, r, None), {"ok": True})
                deadline = time.monotonic() + 5
                while siboot.busy() and time.monotonic() < deadline:
                    time.sleep(0.01)
        self.assertEqual(asked, [("lc", "com.example.emu", None), ("app", "com.example.app", "legacy"), ("read",)])
        self.assertIsNone(siboot.snapshot()["lc_apps"])

    def test_the_launch_carries_the_arguments(self):
        sent = {}
        apps = jit.AppService.__new__(jit.AppService)
        apps.invoke = lambda feature, body, what: sent.update(body=body) or {"processToken": {"processIdentifier": 7}}
        self.assertEqual(apps.launch("com.kdt.livecontainer", True, ["-selected", "Emu.app"]), 7)
        self.assertEqual(sent["body"]["options"]["arguments"], ["-selected", "Emu.app"])
        apps.launch("com.example.app", False)
        self.assertEqual(sent["body"]["options"]["arguments"], [])


class InstallOptionsOnThePage(unittest.TestCase):
    def test_icon_upload_and_the_options_for_the_next_install(self):
        from sibootx import png
        a = app_mod.App()
        picture = base64.b64encode(png.encode(16, 16, bytes([1, 2, 3]) * 256)).decode()
        name = a.save_icon(picture)
        self.assertTrue(name.endswith(".png") and len(name) == 28)
        with self.assertRaises(app_mod.Failure):
            a.save_icon(base64.b64encode(b"not a picture").decode())
        a.set_install_options({"remove_extensions": True, "icon": name, "nonsense": 1})
        o = a.snapshot()["options"]
        self.assertEqual((o["remove_extensions"], o["icon"], o["increased_memory"]), (True, name, True))
        with a.lock:
            a.i["account"]["team"] = "ABCDE12345"
        with self.assertRaises(app_mod.Failure):
            a.set_install_options({"app_id": "not an id"})
        a.set_install_options({"app_id": "com.me.app"})
        self.assertEqual(a.install_options().app_id, "com.me.app")



def free_tcp_port():
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


class ToLiveContainer(unittest.TestCase):
    """Install to LiveContainer (BariStore's): a source's app through LiveContainer's Sources or its own download,
    a picked IPA served from siboot X's own address until LiveContainer took it all."""

    def setUp(self):
        self.saved = []

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)

    def test_a_sources_app_goes_through_livecontainers_sources(self):
        opened = []
        self.patch(app_mod.App, "open_app", lambda a, url: opened.append(url) or True)
        self.patch(sources, "sources", lambda: [{"url": "https://s.example/apps.json", "name": "S", "error": ""}])
        a = app_mod.App()
        with a.lock:
            a.i["catalog"] = [{"key": "k", "bundle_id": "com.example.a", "name": "A", "versions": [
                {"url": "https://s.example/a.ipa", "source_url": "https://s.example/apps.json", "channel": "",
                 "version": "1"}]}]
        self.patch(app_mod.App, "lc_sources", lambda x: [])
        self.assertIn("in its Sources now", a.lc_install("k", 0))
        self.assertEqual(opened[-1], "livecontainer://source?url=https%3A%2F%2Fs.example%2Fapps.json")
        self.patch(app_mod.App, "lc_sources", lambda x: ["https://s.example/apps.json/"])
        self.assertEqual(a.lc_install("k", 0), "LiveContainer downloads and installs A.")
        self.assertEqual(opened[-1], "livecontainer://install?url=https%3A%2F%2Fs.example%2Fa.ipa")

    def test_a_picked_ipa_is_served_until_livecontainer_took_it_all(self):
        from sibootx import web
        ipa = os.path.join(scratch("lc-local"), "Custom.ipa")
        make_ipa(ipa, [("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644)])
        a = app_mod.App()
        a.set_custom(ipa)
        server = web.Web(a, free_tcp_port(), "k" * 32, lambda: None)
        server.start()
        self.addCleanup(server.server.shutdown)

        def take(url):
            assert url.startswith("livecontainer://install?url=")
            link = urllib.parse.unquote(url.split("url=", 1)[1])
            threading.Thread(target=lambda: urllib.request.urlopen(link, timeout=10).read(), daemon=True).start()
            return True

        self.patch(app_mod.App, "open_app", lambda x, url: take(url))
        self.assertTrue(a.spawn_task("lc", "A to LiveContainer", lambda x: x.lc_install_local()))
        for _ in range(200):
            t = a.snapshot()["task"]
            if not t["running"]:
                break
            time.sleep(0.05)
        self.assertEqual((t["error"], t["result"]), ("", "LiveContainer received A and installs it now."))
        self.assertEqual(web.Share.shares, {}, "the address is closed")


def enterprise_profile(cert, **change):
    d = {"TeamIdentifier": ["ENTTEAM123"], "TeamName": "Example Corp", "ProvisionsAllDevices": True,
         "DeveloperCertificates": [cert], "ExpirationDate": datetime.datetime.now(datetime.timezone.utc)
         + datetime.timedelta(days=300),
         "Entitlements": {"application-identifier": "ENTTEAM123.*", "keychain-access-groups": ["ENTTEAM123.*"],
                          "get-task-allow": False, "com.apple.developer.team-identifier": "ENTTEAM123"}}
    d.update(change)
    # A .mobileprovision is CMS around this plist; siboot X reads the plist from inside.
    return b"\x30\x80" + plistlib.dumps(d) + b"\x00\x00"


class Enterprise(unittest.TestCase):
    """BariStore's enterprise certificate: the .p12 and its profile checked
    (password, made for it, not expired, this iPhone) and kept; apps signed
    with the profile's entitlements, no Apple ID; a profile for one App ID
    signs one app, asking before it replaces another."""

    UDID = "00008140-TEST"

    @classmethod
    def setUpClass(cls):
        ident, _, _ = identity()
        cls.cert, cls.key = ident.leaf, ident.key
        cls.p12 = p12.pkcs12(cls.cert, cls.key, "secret", "Test")
        cls.chain = install.chain
        install.chain = lambda leaf: []

    @classmethod
    def tearDownClass(cls):
        install.chain = cls.chain

    def tearDown(self):
        from sibootx import enterprise
        enterprise.forget()

    def test_refused(self):
        from sibootx import enterprise
        other, _, _ = identity()
        cases = [("wrong", enterprise_profile(self.cert), "Wrong password"),
                 ("secret", enterprise_profile(other.leaf), "wasn't made for this certificate"),
                 ("secret", enterprise_profile(self.cert, ExpirationDate=datetime.datetime(2020, 1, 1)), "expired"),
                 ("secret", enterprise_profile(self.cert, ProvisionsAllDevices=False), "App Store profile"),
                 ("secret", enterprise_profile(self.cert, Platform=["OSX"]), "isn't for iOS"),
                 ("secret", enterprise_profile(self.cert, ProvisionsAllDevices=False, ProvisionedDevices=["other"]),
                  "doesn't include this iPhone"),
                 ("secret", b"not a profile", "isn't a provisioning profile")]
        for password, prof, words in cases:
            with self.assertRaises(enterprise.EnterpriseError) as e:
                enterprise.save(self.p12, password, prof, self.UDID)
            self.assertIn(words, str(e.exception))
        self.assertIsNone(enterprise.load())
        enterprise.save(self.p12, "secret", enterprise_profile(self.cert, ProvisionsAllDevices=False,
                                                               ProvisionedDevices=[self.UDID]), self.UDID)
        self.assertIsNotNone(enterprise.load())

    def test_several_are_kept(self):
        from sibootx import enterprise
        other, _, _ = identity()
        first = enterprise.save(self.p12, "secret", enterprise_profile(self.cert), self.UDID)
        second = enterprise.save(p12.pkcs12(other.leaf, other.key, "", "T"), "", enterprise_profile(
            other.leaf, TeamIdentifier=["OTHERTEAM1"], Entitlements={"application-identifier": "OTHERTEAM1.*"}), self.UDID)
        self.assertEqual({e.id for e in enterprise.kept()}, {first.id, second.id})
        self.assertEqual(enterprise.load().team, "OTHERTEAM1", "the one just added signs")
        enterprise.use(first.id)
        self.assertEqual((enterprise.load().id, enterprise.load().cert_der), (first.id, self.cert))
        self.assertEqual([e.json()["in_use"] for e in enterprise.kept()].count(True), 1)
        # A renewed profile for the same App ID takes the old one's place.
        later = datetime.datetime(2040, 1, 1)
        enterprise.use(second.id)
        renewed = enterprise.save(self.p12, "secret", enterprise_profile(self.cert, ExpirationDate=later), self.UDID)
        self.assertEqual((renewed.id, len(enterprise.kept())), (first.id, 2))
        self.assertEqual(enterprise.load().plist["ExpirationDate"], later)
        # One not in use goes, and the one that signs stays; nothing outside the folder is ever deleted.
        enterprise.remove(second.id)
        enterprise.remove("../enterprise")
        enterprise.remove("")
        self.assertEqual((enterprise.load().id, len(enterprise.kept())), (first.id, 1))
        for name in (enterprise.CERT, enterprise.KEY, enterprise.PROFILE):
            self.assertEqual(os.stat(os.path.join(state.path("enterprise"), first.id, name)).st_mode & 0o077, 0)
        enterprise.remove(first.id)
        self.assertEqual((enterprise.load(), enterprise.kept()), (None, []))

    def test_the_one_kept_before_moves_to_its_folder(self):
        from sibootx import enterprise
        for off in (False, True):
            ent = enterprise.save(self.p12, "secret", enterprise_profile(self.cert), self.UDID)
            top, own = state.path("enterprise"), os.path.join(state.path("enterprise"), ent.id)
            for name in os.listdir(own):
                os.rename(os.path.join(own, name), os.path.join(top, name))
            os.rmdir(own)
            os.remove(os.path.join(top, enterprise.SELECTED))
            if off:
                state.write_private(os.path.join(top, enterprise.OFF), b"")
            self.assertEqual([e.id for e in enterprise.kept()], [ent.id])
            self.assertEqual(enterprise.load() is None, off)
            self.assertEqual(sorted(os.listdir(top)), sorted([ent.id] + ([] if off else [enterprise.SELECTED])))
            enterprise.forget()

    def sign(self, ent, files, opts=None):
        from sibootx import enterprise
        src = os.path.join(scratch("ent"), "in.ipa")
        make_ipa(src, files)
        prepared = enterprise.sign(ent, src, None, opts or install.Options(), lambda t: None, lambda t, p: None)
        with zipfile.ZipFile(prepared.ipa) as z:
            return prepared, {n: z.read(n) for n in z.namelist()}

    def test_every_app_signed_with_the_profile(self):
        from sibootx import enterprise
        ent = enterprise.save(self.p12, "secret", enterprise_profile(self.cert), self.UDID)
        self.assertFalse(ent.signs_sidestore())
        for groups, signs in (["group.com.other"], False), (["group.com.SideStore.SideStore.T"], True), (["group.*"], True):
            ent.entitlements["com.apple.security.application-groups"] = groups
            self.assertIs(ent.signs_sidestore(), signs, groups)
        again = enterprise.load()
        self.assertEqual((again.team, again.app_id, again.serial, again.one_app()), ("ENTTEAM123", "*", ent.serial, False))
        prepared, out = self.sign(again, Install.APP_WITH_WIDGET)
        self.assertEqual(prepared.bundle_id, "com.example.emu.ENTTEAM123")
        self.assertEqual(prepared.cert_serial, ent.serial)
        self.assertEqual(prepared.expires, ent.until())
        self.assertEqual(out["Payload/Emu.app/embedded.mobileprovision"], ent.profile)
        self.assertEqual(plistlib.loads(out["Payload/Emu.app/PlugIns/W.appex/Info.plist"])["CFBundleIdentifier"],
                         "com.example.emu.ENTTEAM123.Widget")
        # Signed again over itself: its own identifier, which the profile covers, stays (and its data).
        prepared, _ = self.sign(again, Install.APP_WITH_WIDGET, install.Options(app_id="com.example.emu.TEAM123456"))
        self.assertEqual(prepared.bundle_id, "com.example.emu.TEAM123456")
        self.assertEqual(again.json()["team_name"], "Example Corp")

    def test_a_prefix_profile_and_a_one_app_profile(self):
        from sibootx import enterprise
        ent = enterprise.save(self.p12, "secret", enterprise_profile(self.cert, Entitlements={
            "application-identifier": "ENTTEAM123.com.corp.*"}), self.UDID)
        prepared, _ = self.sign(ent, Install.APP_WITH_WIDGET)
        self.assertEqual(prepared.bundle_id, "com.corp.com.example.emu.ENTTEAM123")
        prepared, _ = self.sign(ent, Install.APP_WITH_WIDGET, install.Options(app_id="com.corp.emu"))
        self.assertEqual(prepared.bundle_id, "com.corp.emu")
        ent = enterprise.save(self.p12, "secret", enterprise_profile(self.cert, Entitlements={
            "application-identifier": "ENTTEAM123.com.corp.one"}), self.UDID)
        self.assertTrue(ent.one_app())
        prepared, out = self.sign(ent, Install.APP_WITH_WIDGET)
        # BariStore 1.3.3: each app under an identifier of its own (side by side), every bundle, the widget
        # included, with the App ID's application-identifier, as Feather and zsign sign.
        self.assertEqual(prepared.bundle_id, "com.example.emu.ENTTEAM123")
        self.assertEqual(plistlib.loads(out["Payload/Emu.app/PlugIns/W.appex/Info.plist"])["CFBundleIdentifier"],
                         "com.example.emu.ENTTEAM123.Widget")
        for exe in ("Payload/Emu.app/Emu", "Payload/Emu.app/PlugIns/W.appex/W"):
            self.assertIn(b"<string>ENTTEAM123.com.corp.one</string>", out[exe], exe)
        prepared, _ = self.sign(ent, Install.APP_WITH_WIDGET, install.Options(app_id="com.example.emu.ENTTEAM123"))
        self.assertEqual(prepared.bundle_id, "com.example.emu.ENTTEAM123", "signed again over itself")


class EnterpriseTools(unittest.TestCase):
    """My Apps with an enterprise certificate in use: no Apple ID is asked
    for, apps signed with it already are left alone, the others are signed
    with it over themselves."""

    setUpClass = classmethod(Tools.setUpClass.__func__)
    setUp, tearDown, task = Tools.setUp, Tools.tearDown, Tools.task

    def test_refresh_signs_with_it(self):
        from sibootx import enterprise
        ident, _, _ = identity()
        data = p12.pkcs12(ident.leaf, ident.key, "", "Test")
        siboot = app_mod.App()
        b64 = lambda b: base64.b64encode(b).decode()
        siboot.i["device"]["udid"] = None
        with self.assertRaises(app_mod.Failure):
            siboot.use_enterprise(b64(data), "", b64(enterprise_profile(ident.leaf)))
        siboot.i["device"]["udid"] = "00008140-TEST"
        self.assertIn("Example Corp signs your apps until",
                      siboot.use_enterprise(b64(data), "", b64(enterprise_profile(ident.leaf))))
        self.addCleanup(enterprise.forget)
        ent = enterprise.load()
        self.assertEqual([e["team"] for e in siboot.snapshot()["enterprise"]], ["ENTTEAM123"])

        def no_apple(a):
            raise AssertionError("the Apple ID was asked for")

        self.patch(app_mod.App, "apple", no_apple)
        signed = []
        self.patch(enterprise, "sign", lambda e, ipa, build, opts, status, progress, ios="": signed.append(opts.app_id) or
                   install.Prepared(ipa=ipa, source=ipa, bundle_id=opts.app_id or "com.example.slow.ENTTEAM123",
                                    original_id="com.example.slow",
                                    name="Slow", version="1", build=None, expires=ent.until(), cert_serial=ent.serial,
                                    info={}, executable="", sidestore_executable=None))
        entries = install.installed()
        entries[0].cert_serial = ent.serial         # Quick: signed with it already
        install.save(entries)
        self.on_device.append("com.example.slow.ENTTEAM123")     # where the new copy will be
        t = self.task(siboot, "apps", lambda a: a.refresh())
        # Signed by the Apple ID's team: iOS can't take it over itself with another application-identifier, so
        # it's installed anew beside that copy (BariStore 1.3.3), and its record follows the new one.
        self.assertEqual(t["error"], "")
        self.assertRegex(t["result"], r"^Refreshed Slow\. Delete the old copy of Slow\. It lasts until \d{4}-\d\d-\d\d\.$")
        self.assertEqual(signed, [""], "a new identifier")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertNotIn("com.example.slow.TEAM123456", kept)
        self.assertEqual((kept["com.example.slow.ENTTEAM123"].team, kept["com.example.slow.ENTTEAM123"].cert_serial),
                         ("ENTTEAM123", ent.serial))
        t = self.task(siboot, "apps", lambda a: a.refresh())
        self.assertTrue(t["result"].startswith("Every app is signed with the enterprise certificate, until "), t)
        # Sign again goes through it too, over itself now.
        t = self.task(siboot, "apps", lambda a: a.sign_again("com.example.slow.ENTTEAM123"))
        self.assertEqual((t["error"], t["result"]), ("", "Slow is signed again."))
        self.assertEqual(signed[-1], "com.example.slow.ENTTEAM123")
        # The Apple ID again, the certificate kept for later.
        siboot.switch_enterprise("")
        self.assertIsNone(enterprise.load())
        self.assertEqual([e.serial for e in enterprise.kept()], [ent.serial])
        self.assertIs(siboot.snapshot()["enterprise"][0]["in_use"], False)
        self.assertIs(app_mod.App().snapshot()["enterprise"][0]["in_use"], False, "kept over a start")
        siboot.switch_enterprise(ent.id)
        self.assertEqual(enterprise.load().serial, ent.serial)
        # Another one of the same team, for a prefix: the app goes under it, beside its old copy.
        siboot.use_enterprise(b64(data), "", b64(enterprise_profile(ident.leaf, Entitlements={
            "application-identifier": "ENTTEAM123.com.corp.*"})))
        self.assertEqual([(e["app_id"], e["in_use"]) for e in siboot.snapshot()["enterprise"]],
                         [("*", False), ("com.corp.*", True)])
        self.patch(enterprise, "sign", lambda e, ipa, build, opts, status, progress, ios="": install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.corp.slow", original_id="com.example.slow", name="Slow", version="1",
            build=None, expires=ent.until(), cert_serial=ent.serial, info={}, executable="", sidestore_executable=None))
        t = self.task(siboot, "apps", lambda a: a.sign_again("com.example.slow.ENTTEAM123"))
        self.assertEqual((t["error"], t["result"]), ("", "Slow is signed again. Delete its old copy."))
        # The one in use removed: the Apple ID signs, the other stays.
        siboot.stop_enterprise(enterprise.load().id)
        self.assertIsNone(enterprise.load())
        self.assertEqual([(e["id"], e["in_use"]) for e in siboot.snapshot()["enterprise"]], [(ent.id, False)])
        siboot.stop_enterprise(ent.id)
        self.assertEqual(siboot.snapshot()["enterprise"], [])
        with self.assertRaises(app_mod.Failure):
            siboot.switch_enterprise(ent.id)

    def test_whose_copy_stays(self):
        e = install.Installed(bundle_id="com.x.ENTTEAM123", name="X", team="ENTTEAM123")
        self.assertTrue(app_mod.other_team(e, "TEAM123456"))
        self.assertFalse(app_mod.other_team(e, "ENTTEAM123"))
        e.team = ""
        self.assertFalse(app_mod.other_team(e, "TEAM123456"), "not known")

    def test_an_app_that_cant_have_jit_says_why(self):
        listed = [{"CFBundleIdentifier": "a.adhoc", "Entitlements": {"get-task-allow": False}},
                  {"CFBundleIdentifier": "a.dev", "Entitlements": {"get-task-allow": True}}]
        self.patch(app_mod.services, "installed_apps", lambda s: listed)
        siboot = app_mod.App()
        for bundle_id, words in (("a.adhoc", "wasn't signed for development"), ("a.gone", "isn't on this iPhone")):
            with self.assertRaises(app_mod.Failure) as e:
                siboot.jit_allowed(None, bundle_id, "App")
            self.assertIn(words, str(e.exception))
        siboot.jit_allowed(None, "a.dev", "App")        # debugserver's own words stand


class MoreOfBariStore(unittest.TestCase):
    """BariStore's My Apps extras: apps deleted on the Home Screen forgotten
    when the list is read, a newer siboot X listed in Updates, and
    LiveContainer given the certificate whenever it's asked."""

    setUpClass = classmethod(Tools.setUpClass.__func__)
    setUp, tearDown, task = Tools.setUp, Tools.tearDown, Tools.task

    def test_deleted_apps_are_forgotten(self):
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.load_apps())
        self.assertEqual(t["error"], "")
        self.assertEqual(sorted(e.bundle_id for e in install.installed()),
                         ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"])
        self.assertEqual(len(app_mod.forget_missing(install.installed(), [])), 2, "no list, no change")
        self.assertEqual(len(install.installed()), 2)

    def test_a_newer_siboot_x_is_listed(self):
        from sibootx import VERSION, update
        server = Server({"/ashell/install.sh": (200, {}, b"#!/bin/sh\nSHA256=" + b"0" * 64 + b"\nVERSION=99.0.0\n")})
        self.addCleanup(server.close)
        saved = os.environ.get("SIBOOTX_BASE")
        os.environ["SIBOOTX_BASE"] = server.url
        self.addCleanup(lambda: os.environ.pop("SIBOOTX_BASE") if saved is None else
                        os.environ.__setitem__("SIBOOTX_BASE", saved))
        siboot = app_mod.App()
        self.assertEqual(siboot.check_self_update(), "99.0.0")
        self.assertEqual(siboot.snapshot()["self_update"], "99.0.0")
        server.routes["/ashell/install.sh"] = (200, {}, ("VERSION=%s\n" % VERSION).encode())
        self.assertIsNone(siboot.check_self_update())
        self.assertTrue(update.version_key("2.10.0") > update.version_key("2.9.1"))
        # Check for updates: the sources read again, and siboot X.
        self.patch(sources, "refresh", lambda: ([], []))
        t = self.task(siboot, "apps", lambda a: a.check_updates())
        self.assertEqual((t["error"], t["result"]), ("", "Everything is up to date."))

    def test_jit_as_stikdebug_from_the_apps_code(self):
        # BariStore 1.3.3: the kinds of JIT request found in an app's code when it's signed are kept, and Auto
        # serves an app StikDebug doesn't list by them; without TXM (iOS before 26 on most), attach only.
        from sibootx.device import jit
        e = install.Installed(bundle_id="com.x.emu.T", name="Emu", jit_requests=["legacy", 3], jit_read=True)
        again = install.Installed(**json.loads(json.dumps(e.json())))
        self.assertEqual((again.jit_requests, again.jit_read), (["legacy"], True))
        install.save([again])
        self.assertEqual(app_mod.jit_requests_of("com.x.emu.T"), ["legacy"])
        self.assertEqual(jit.choose("Emu", "com.x.emu.T", app_mod.jit_requests_of("com.x.emu.T"), None), "legacy")
        self.assertEqual(jit.choose("Emu", "com.x.emu.T", [], None), "universal")
        self.assertEqual(jit.choose("Emu", "com.x.emu.T", ["legacy"], None, "macios"), "macios")
        self.assertEqual(install.Prepared(requests={"universal", "legacy"}).requests, ["legacy", "universal"])

    def test_livecontainer_is_given_the_certificate(self):
        opened = []
        self.patch(app_mod.App, "open_app", lambda a, url: opened.append(url) or True)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.lc_certificate())
        self.assertEqual((t["error"], t["result"]), ("", "Sent to LiveContainer: its Settings tab shows the certificate."))
        url = urllib.parse.urlparse(opened[0])
        q = urllib.parse.parse_qs(url.query)
        self.assertEqual((url.scheme, url.netloc), ("livecontainer", "certificate"))
        cert, _ = p12.open_p12(base64.b64decode(q["cert"][0]), q["password"][0])
        self.assertEqual(cert, self.cert.der)


class Switching(unittest.TestCase):
    """BariStore's "Switching from another version?": a switch file opened
    with its password, checked, and put in place of what siboot X keeps;
    BariStore's app list written again in siboot X's fields."""

    def tearDown(self):
        app_mod.App().reset()

    def files(self, installed):
        import plistlib as pl
        b = lambda d: base64.b64encode(d).decode()
        return {"pairing.plist": b(record().to_xml()),
                "account.plist": b(pl.dumps({"email": "me@example.com", "adsid": "A", "GsIdmsToken": "T"})),
                "team": b(b"TEAM123456\nTest\nfree\n"),
                "installed.json": b(json.dumps(installed).encode()),
                "sources.json": b(json.dumps([{"url": "https://example.com/src.json", "name": "Ex"},
                                              {"url": "javascript:x", "name": "bad"}]).encode()),
                "settings.json": b(json.dumps({"theme": "dark", "setup_done": True}).encode()),
                "../../evil": b(b"no")}

    def test_from_baristore(self):
        from sibootx import switch
        installed = [{"bundle_id": "com.SideStore.SideStore.TEAM123456", "original_id": "com.SideStore.SideStore",
                      "name": "SideStore", "version": "0.6.2", "ipa_path": "/var/mobile/BariStore/ipas/SideStore.ipa",
                      "team": "TEAM123456", "expires": 1900000000, "kind": "sidestore", "cert_serial": "AB",
                      "increased_memory": False, "custom_icon": "", "channel": "nightly"}]
        text = switch.seal({"from": "minis", "version": "1.1.3", "made": 1764600000, "files": self.files(installed)},
                           "pässwörd", "baristore_switch", 100000)
        siboot = app_mod.App()
        for words, args in (("Wrong password", (text, "nope")), ("isn't a switch file", ("{}", "x")),
                            ("Enter the file's password", (text, ""))):
            with self.assertRaises(app_mod.Failure) as e:
                siboot.switch_in(*args)
            self.assertIn(words, str(e.exception))
        done = siboot.switch_in(text, "pässwörd")
        self.assertEqual(done["origin"], "BariStore on Open Minis")
        self.assertEqual(done["what"], "paired with Test iPhone, signed in as me@example.com, 1 app")
        s = siboot.snapshot()
        self.assertEqual((s["device"]["paired"], s["account"]["email"], s["account"]["team"]),
                         (True, "me@example.com", "TEAM123456"))
        e = install.installed()[0]
        self.assertEqual((e.bundle_id, e.build, e.channel, e.cert_serial, e.expires, e.options.increased_memory),
                         ("com.SideStore.SideStore.TEAM123456", "sidestore", "nightly", "AB", 1900000000, False))
        self.assertEqual(e.ipa, os.path.join(catalog.downloads_dir(), "SideStore.ipa"))
        self.assertEqual([x["url"] for x in sources.sources() if x["url"] != sources.BUILT_IN],
                         ["https://example.com/src.json"])
        self.assertEqual(state.settings()["theme"], "dark")
        self.assertFalse(os.path.exists(os.path.join(state.home(), "..", "..", "evil")))

    def test_a_file_found_in_a_shells_folder(self):
        from sibootx import switch
        entry = install.Installed(bundle_id="com.a.TEAM123456", original_id="com.a", name="A", ipa="/x/y/A.ipa")
        text = switch.seal({"from": "ish", "version": "1.1.2", "files": self.files([entry.json()])}, "pw")
        folder = state.exports()
        path = os.path.join(folder, "sibootX-Switch.json")
        with open(path, "w") as f:
            f.write(text)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        found = switch.found()
        self.assertEqual([f["name"] for f in found], ["sibootX-Switch.json"])
        with self.assertRaises(app_mod.Failure):
            app_mod.App().switch_in("", "pw", "/etc/passwd")
        done = app_mod.App().switch_in("", "pw", path)
        self.assertEqual((done["origin"], done["deleted"]), ("siboot X on iSH", True))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(install.installed()[0].ipa, os.path.join(catalog.downloads_dir(), "A.ipa"))


# ---------------------------------------------------------------- Mobile Data Mode

NETWORKS = {
    # en0 and pdp_ip0 as a-Shell's ifconfig shows them.
    "wifi": "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255\n",
    "mobile": "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
              "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500\n"
              "\tinet 10.98.76.54 --> 10.98.76.54 netmask 0xff000000\n",
    "airplane": "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
                "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500\n"
                "\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2\n",
}
# The loopback's tunnel: LocalDevVPN's, another loopback app's, WireGuard's with Loopback.conf.
VPN_IFACE = "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n"
OTHER_IFACE = "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 4064\n\tinet 10.7.0.2 --> 10.7.0.2 netmask 0xffffff00\n"
WIREGUARD_IFACE = "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n\tinet 10.7.0.10 --> 10.7.0.10 netmask 0xffffff00\n"


class MobileDataMode(unittest.TestCase):
    """Mobile Data Mode (beta), from siboot 2.2.0 (SideInstaller's): on mobile
    data alone what the user starts offers it, has Airplane Mode turned on
    for the tunnel and off for the internet, and keeps the tunnel. The
    iPhone's network is ifconfig's text, which the stand-in user changes as
    each popup says; the iPhone refuses a dial while it is on mobile data.
    siboot X's port search (endpoint) is stood in for: it has its own tests."""

    def setUp(self):
        self.saved = []
        self.env = os.environ.pop("SIBOOTX_DEVICE", None)
        self.net = {"now": "mobile", "vpn": VPN_IFACE, "up": True}
        self.patch(netinfo, "run_ifconfig", lambda: (NETWORKS[self.net["now"]] + self.net["vpn"], "test"))
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: self.net["up"])
        self.patch(app_mod.session_mod, "endpoint", lambda progress=None, wait=True: ("10.7.0.1", 49152))
        self.patch(mobiledata, "internet", lambda timeout=2: True)
        self.logged = []
        self.patch(mobiledata, "log", self.logged.append)
        self.dials = []
        test = self

        class Dialled:
            udid, properties, services = "00008140-TEST", {}, {}

            def __init__(self, rec, where=None):
                test.dials.append(test.net["now"])
                if test.net["now"] == "mobile":
                    raise app_mod.session_mod.RefusedOnMobileData("refused on mobile data")
                self.alive = True

            def close(self):
                self.alive = False

            def discover(self):
                self.services = {jit.DEBUG_PROXY: 1}

        self.patch(app_mod.session_mod, "Session", Dialled)

        def developer_mode(s):
            if not s.alive:
                raise OSError("the tunnel closed")
            return True

        self.patch(services, "developer_mode", developer_mode)
        self.patch(services, "device_values", lambda s: {})
        self.rec = record()
        self.patch(app_mod.flow, "load_record", lambda udid=None: self.rec)
        # The install's other steps, stood in for as Run does.
        self.ipa = os.path.join(scratch("mobile"), "SideStore.ipa")
        with open(self.ipa, "wb") as f:
            f.write(ipa_bytes("com.SideStore.SideStore"))
        self.patch(app_mod.App, "apple", lambda a: (None, None))
        self.patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        self.patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert, opens=False: None)
        self.patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        self.patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        self.patch(install, "shared", lambda ctx: install.Shared(portal.DevCert(b"der", None, "SERIAL", "MID"), []))
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec, opts=None, ios="": install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None))
        self.installed_on = []
        self.patch(install, "install", lambda session, prepared, status: self.installed_on.append(self.net["now"]))
        self.patch(handoff, "hand_over", lambda *a: handoff.Handed())
        install.save([])

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        # Back on Wi-Fi, a note's watcher ends before the stand-ins go.
        self.net["now"] = "wifi"
        for _ in range(60):
            if not any(t.name == "mobile-note" for t in threading.enumerate()):
                break
            time.sleep(0.05)
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        if self.env is not None:
            os.environ["SIBOOTX_DEVICE"] = self.env

    def drive(self, siboot, done, offer=True):
        """The user: answers the offer, and turns Airplane Mode on or off as
        each popup says. The popups' stages, in order."""
        seen = []
        for _ in range(400):
            s = siboot.snapshot()
            q = s["question"]
            if q and q["kind"] == "mobile" and (not seen or seen[-1][0] != q["id"]):
                seen.append((q["id"], q["stage"], q["message"], q["steps"]))
                if q["stage"] == "offer":
                    siboot.answer(q["id"], offer)
                elif q["stage"] == "airplane_on":
                    self.net["now"] = "airplane"
                elif q["stage"] == "airplane_off":
                    self.net["now"] = "mobile"
            if done(s):
                self.seen = seen
                return [x[1] for x in seen]
            time.sleep(0.05)
        self.fail("timed out; popups so far: %s" % seen)

    def install(self, offer=True):
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        stages = self.drive(siboot, lambda s: not s["run"]["running"] and not siboot.busy(), offer)
        return siboot, stages

    def task(self, siboot, job, offer=True, quiet=False):
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", job, quiet=quiet))
        return self.drive(siboot, lambda s: not siboot.busy(), offer)

    def test_an_install_on_mobile_data(self):
        siboot, stages = self.install()
        snap = siboot.snapshot()
        self.assertEqual(snap["run"]["error"], "")
        self.assertEqual([x["state"] for x in snap["run"]["steps"]], ["done"] * 8)
        self.assertEqual(stages, ["offer", "airplane_on", "airplane_off"])
        self.assertEqual(self.dials, ["airplane"], "one tunnel, opened in Airplane Mode")
        self.assertEqual(self.installed_on, ["mobile"], "installed through it once mobile data was back")
        self.assertEqual(snap["mobile"], {"on": True, "connecting": False, "note": False})
        self.assertTrue(snap["device"]["vpn"])
        self.assertIn("Mobile Data Mode: accepted for Install.", self.logged)
        self.assertIn("Mobile Data Mode: asking for Airplane Mode off, for sign-in, download and signing.", self.logged)
        self.assertTrue(any(l.startswith("Mobile Data Mode: Install ended after ") and
                            "1 tunnel(s) opened in Airplane Mode, Airplane Mode asked for 2 time(s)." in l
                            for l in self.logged), self.logged)

    def test_through_another_loopback(self):
        """A loopback app siboot X can't name may keep running in Airplane Mode:
        the popup says to keep Loopback on."""
        self.net["vpn"] = OTHER_IFACE
        siboot, stages = self.install()
        self.assertEqual(siboot.snapshot()["run"]["error"], "")
        self.assertEqual(stages, ["offer", "airplane_on", "airplane_off"])
        self.assertIn("Tap Airplane Mode to turn it on. Leave Wi-Fi off and Loopback on.", self.seen[1][3])
        self.assertIsNone(siboot.snapshot()["device"]["via"])

    def test_not_through_wireguard(self):
        """WireGuard stops in Airplane Mode: Mobile Data Mode isn't offered,
        and the install says to join Wi-Fi."""
        self.net["vpn"] = WIREGUARD_IFACE
        siboot, stages = self.install()
        run = siboot.snapshot()["run"]
        self.assertEqual(stages, [])
        self.assertEqual(run["error"], app_mod.session_mod.MOBILE_DATA_WIREGUARD)
        self.assertEqual(run["guide"]["title"], "Join Wi-Fi")
        self.assertEqual(self.dials, [])
        # A tool started by a tap: not offered either; the route check says why.
        self.task(siboot, lambda a: a.device())
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.MOBILE_DATA_WIREGUARD)
        self.assertIn("Mobile Data Mode: not offered for Reading the iPhone: WireGuard stops in Airplane Mode.",
                      self.logged)

    def test_what_you_start_asks_for_loopback(self):
        """Loopback off: a tool started by a tap shows Turn on Loopback, and
        goes on once it's on; a page's own load doesn't ask."""
        self.net.update(now="wifi", up=False)
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", lambda a: a.device(), quiet=True))
        for _ in range(200):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.NO_VPN)
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", lambda a: a.device()))
        for _ in range(200):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("loopback", "Turn on Loopback"))
        self.net["up"] = True
        for _ in range(200):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["error"], "")
        self.assertEqual(self.dials, ["wifi"])

    def test_use_wifi_instead(self):
        siboot, stages = self.install(offer=False)
        run = siboot.snapshot()["run"]
        self.assertEqual(stages, ["offer"])
        self.assertEqual(run["error"], "Install cancelled.")
        self.assertEqual({x["key"]: x["state"] for x in run["steps"]}["connect"], "pending")
        self.assertEqual(self.dials, [])
        self.assertFalse(siboot.snapshot()["mobile"]["on"])

    def test_on_wifi_nothing_is_asked(self):
        self.net["now"] = "wifi"
        siboot, stages = self.install()
        self.assertEqual((stages, self.dials, siboot.snapshot()["run"]["error"]), ([], ["wifi"], ""))

    def test_on_wifi_at_another_interface_nothing_is_asked(self):
        # siboot X takes Wi-Fi at any en interface with an address (BariStore 1.3.4).
        NETWORKS["wifi_en2"] = NETWORKS["mobile"] + NETWORKS["wifi"].replace("en0", "en2")
        self.addCleanup(NETWORKS.pop, "wifi_en2")
        self.net["now"] = "wifi_en2"
        siboot, stages = self.install()
        self.assertEqual((stages, self.dials, siboot.snapshot()["run"]["error"]), ([], ["wifi_en2"], ""))

    def test_a_tool_keeps_the_tunnel_and_says_airplane_mode_can_go_off(self):
        siboot = app_mod.App()
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "read"), ["offer", "airplane_on"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "read")
        self.assertTrue(siboot.snapshot()["mobile"]["note"], "ended in Airplane Mode")
        # Another task, Airplane Mode still on: the kept tunnel, nothing asked.
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "again"), [])
        self.assertEqual(self.dials, ["airplane"])
        # Online again, the note goes by itself.
        self.net["now"] = "mobile"
        for _ in range(60):
            if not siboot.snapshot()["mobile"]["note"]:
                break
            time.sleep(0.05)
        self.assertFalse(siboot.snapshot()["mobile"]["note"])
        # The tunnel closed: the next task asks again, and says why.
        siboot.session.alive = False
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "new"), ["offer", "airplane_on"])
        self.assertEqual(self.seen[-1][2], "The connection siboot X kept has closed, so it needs a new one.")
        self.assertEqual(self.dials, ["airplane", "airplane"])

    def test_airplane_mode_off_before_apple(self):
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        self.assertEqual(self.net["now"], "airplane")
        # siboot X's own apple(), with a sign-in whose token is still fresh.
        self.patch(app_mod.App, "apple", next(v for o, n, v in self.saved if o is app_mod.App and n == "apple"))
        siboot.apple_pair = (None, type("Fresh", (), {"token_fresh": lambda self: True})())
        self.assertEqual(self.task(siboot, lambda a: a.apple() and "signed in"), ["airplane_off"])
        self.assertEqual((self.net["now"], siboot.snapshot()["task"]["result"]), ("mobile", "signed in"))
        self.assertIn("Mobile Data Mode: asking for Airplane Mode off, for sign-in.", self.logged)

    def test_a_pages_own_load_isnt_run_on_mobile_data(self):
        siboot = app_mod.App()
        reply = web.action(siboot, {"action": "apps", "auto": True}, None)
        self.assertEqual(reply, {"ok": True})
        self.assertEqual(self.drive(siboot, lambda s: not siboot.busy()), [])
        self.assertIsNone(siboot.snapshot()["task"], "no error box for a load that wasn't a tap")
        self.assertEqual(self.dials, [])
        # A tap on Load apps is asked.
        self.patch(services, "installed_apps", lambda s: [])
        self.patch(services, "profiles", lambda s: [])
        self.assertEqual(web.action(siboot, {"action": "apps"}, None), {"ok": True})
        self.assertEqual(self.drive(siboot, lambda s: not siboot.busy()), ["offer", "airplane_on"])
        self.assertEqual(siboot.snapshot()["apps"], [])

    def test_sibootx_refresh_without_the_page(self):
        siboot = app_mod.App()
        siboot.headless = True
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool()), [])
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.MOBILE_DATA)

    def test_pairing_needs_wifi(self):
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        # As in iSH: the popup first (a pairing file needs no network), then Start pairing finds mobile data.
        asked = []

        def start(s):
            q = s["question"]
            if q and q["kind"] == "pairing" and q["id"] not in asked:
                asked.append(q["id"])
                self.assertTrue(q.get("import"))
                siboot.answer(q["id"], True)
            return not siboot.busy()
        self.assertEqual(self.drive(siboot, start), [])
        self.assertEqual(len(asked), 1)
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.PAIRING_NEEDS_WIFI)

    def test_a_dial_refused_as_mobile_data_came_back_asks_again(self):
        siboot = app_mod.App()
        turned = {"n": 0}

        def poll_then_off():
            # The first time Airplane Mode is on, mobile data is back before the dial.
            turned["n"] += 1
            return "mobile" if turned["n"] == 1 else "airplane"

        dial = app_mod.session_mod.Session

        def flaky(rec, where=None):
            if self.net["now"] == "airplane" and poll_then_off() == "mobile":
                self.net["now"] = "mobile"
            return dial(rec, where)

        self.patch(app_mod.session_mod, "Session", flaky)
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "read"),
                         ["offer", "airplane_on", "airplane_on"])
        self.assertEqual(self.dials, ["mobile", "airplane"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "read")

    def test_jit_asks_rsd_again_through_the_kept_tunnel(self):
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        s = siboot.session
        self.assertIs(siboot.services_again(s), s)
        self.assertEqual(self.dials, ["airplane"], "no new tunnel")
        # Not in Mobile Data Mode: a new session, as before.
        siboot.mobile.on = False
        self.net["now"] = "wifi"
        self.assertIsNot(siboot.services_again(s), s)
        self.assertEqual(self.dials, ["airplane", "wifi"])

    def test_a_served_apps_own_tunnel_asks_for_airplane_mode_again(self):
        # siboot X's own: jit.enable opens a second tunnel for an app it serves
        # (the debugserver connection stays with the app); in Mobile Data Mode
        # that one is dialled through Airplane Mode too.
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        self.net["now"] = "mobile"
        own = self.task(siboot, lambda a: a._dial(app_mod.flow.load_record()) and "own")
        self.assertIn("airplane_on", own)
        self.assertEqual(self.dials, ["airplane", "airplane"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "own")


class FullTunnelInternet(unittest.TestCase):
    """Through a full-tunnel VPN (a mihomo app's TUN at 198.18.0.1, every
    route) the VPN takes each connection itself, Airplane Mode or not: only
    an answer says the internet is there."""

    def serve(self, reply):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        asked = []

        def run():
            c, _ = server.accept()
            with c:
                asked.append(c.recv(256))
                if reply:
                    c.sendall(reply)
            server.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return server.getsockname(), t, asked

    def test_only_an_answer_says_the_internet_is_there(self):
        at, t, asked = self.serve(b"HTTP/1.0 200 OK\r\n\r\nSuccess")
        self.assertTrue(mobiledata.answers(at, 2))
        t.join(5)
        self.assertTrue(asked[0].startswith(b"GET /hotspot-detect.html HTTP/1.0\r\n"))
        # The VPN in Airplane Mode: it takes the connection, then closes it without a byte.
        at, t, _ = self.serve(b"")
        self.assertFalse(mobiledata.answers(at, 2))
        t.join(5)
        gone = socket.socket()
        gone.bind(("127.0.0.1", 0))
        addr = gone.getsockname()
        gone.close()
        self.assertFalse(mobiledata.answers(addr, 2))

    def test_a_full_tunnel_is_both_routes_through_one_utun(self):
        full = "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffffffff\n"
        sources = {}
        with mock.patch.object(mobiledata, "_route_source", lambda host, port: sources.get(host)), \
                mock.patch.object(netinfo, "run_ifconfig", lambda: (NETWORKS["mobile"] + full, "test")):
            sources.update({"1.1.1.1": "198.18.0.1", "10.7.0.1": "198.18.0.1"})
            self.assertTrue(mobiledata.full_tunnel())
            with mock.patch.object(mobiledata, "answers", lambda at, timeout=2: at == mobiledata.ANSWERS):
                self.assertTrue(mobiledata.internet())
            with mock.patch.object(mobiledata, "answers", lambda at, timeout=2: False):
                self.assertFalse(mobiledata.internet())
            # The usual loopback: 10.7.0.1 through its utun, the internet through mobile data.
            sources.update({"1.1.1.1": "10.98.76.54", "10.7.0.1": "10.7.0.0"})
            self.assertFalse(mobiledata.full_tunnel())
            # No VPN: both through mobile data, which isn't a utun.
            sources.update({"1.1.1.1": "10.98.76.54", "10.7.0.1": "10.98.76.54"})
            self.assertFalse(mobiledata.full_tunnel())
            sources.clear()
            self.assertFalse(mobiledata.full_tunnel())


class Capabilities(unittest.TestCase):
    """Tools › Entitlements: what it asks Apple for, as GetMoreRam does."""

    class Portal:
        def __init__(self, refuse_together=False, refuse=()):
            self.calls, self.refuse_together, self.refuse = [], refuse_together, set(refuse)
            self.app = portal.AppId("ID1", "com.example.a.TEAM123456", "A", {}, 0)

        def app_ids(self, team):
            return [self.app]

        def add_capabilities(self, team, app, caps):
            self.calls.append(tuple(caps))
            if self.refuse_together or self.refuse & set(caps):
                raise portal.PortalError("Apple refused %s (HTTP 409): no" % ", ".join(caps))

        def add_capability(self, team, app, cap):
            self.add_capabilities(team, app, [cap])

    def run_with(self, fake, caps):
        siboot = app_mod.App()
        siboot.apple = lambda: None
        siboot.team = lambda apple: portal.Team("TEAM123456", "Test", "", True)
        siboot.portal = lambda apple: fake
        return siboot.add_capabilities("ID1", caps)

    def test_all_in_one_request(self):
        fake = self.Portal()
        msg = self.run_with(fake, ["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING", "INCREASED_MEMORY_LIMIT"])
        self.assertEqual(fake.calls, [("INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING")])
        self.assertIn("INCREASED_MEMORY_LIMIT, EXTENDED_VIRTUAL_ADDRESSING on for com.example.a.TEAM123456", msg)

    def test_one_by_one_when_refused_together(self):
        fake = self.Portal(refuse={"GAME_CENTER"})
        msg = self.run_with(fake, ["INCREASED_MEMORY_LIMIT", "GAME_CENTER"])
        self.assertEqual(fake.calls, [("INCREASED_MEMORY_LIMIT", "GAME_CENTER"), ("INCREASED_MEMORY_LIMIT",), ("GAME_CENTER",)])
        self.assertIn("INCREASED_MEMORY_LIMIT on for", msg)
        self.assertIn("Apple refused GAME_CENTER", msg)
        with self.assertRaises(app_mod.Failure) as e:
            self.run_with(self.Portal(refuse_together=True), ["INCREASED_MEMORY_LIMIT"])
        self.assertIn("Apple refused INCREASED_MEMORY_LIMIT", str(e.exception))

    def test_the_request_is_xcodes_as_getmorerams(self):
        """The PATCH StosSign's updateAppID sends for GetMoreRam: the App ID's
        attributes and one bundleIdCapabilities entry for each capability."""
        sent = []

        class Reply:
            ok, status = True, 200

            def read(self):
                return b'{"data": {}}'

        class Http:
            def patch(self, url, headers, body):
                sent.append((url, headers, json.loads(body)))
                return Reply()

        class GS:
            http = Http()

            def portal_headers(self):
                return gsa_headers

            def base_headers(self, as_json):
                return http_mod.Headers([("Content-Type", "text/x-xml-plist"), ("User-Agent", "Xcode")])

        gsa_headers = type("Anisette", (), {"pairs": lambda self: [("X-Apple-I-MD", "otp")]})()
        account = type("Account", (), {"xcode_token": "tok", "adsid": "dsid"})()
        p = portal.Portal(GS(), account)
        p.add_capabilities("TEAM123456", portal.AppId("ID1", "com.example.a.TEAM123456", "A", {}, 0),
                           ["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING"])
        url, headers, body = sent[0]
        self.assertEqual(url, "https://developerservices2.apple.com/services/v1/bundleIds/ID1")
        self.assertEqual(headers.get("content-type"), "application/vnd.api+json")
        self.assertEqual([k for k, _ in headers.pairs].count("Content-Type"), 1)
        self.assertEqual((headers.get("X-Apple-GS-Token"), headers.get("X-Apple-I-Identity-Id")), ("tok", "dsid"))
        self.assertEqual(body["data"]["attributes"], {"hasExclusiveManagedCapabilities": False, "teamId": "TEAM123456",
                                                      "bundleType": "bundle", "identifier": "com.example.a.TEAM123456",
                                                      "seedId": "TEAM123456", "name": "A"})
        caps = body["data"]["relationships"]["bundleIdCapabilities"]["data"]
        self.assertEqual([c["relationships"]["capability"]["data"] for c in caps],
                         [{"id": "INCREASED_MEMORY_LIMIT", "type": "capabilities"},
                          {"id": "EXTENDED_VIRTUAL_ADDRESSING", "type": "capabilities"}])
        self.assertTrue(all(c["attributes"] == {"settings": [], "enabled": True} for c in caps))

    def test_only_capabilities_as_apple_names_them(self):
        fake = self.Portal()
        with self.assertRaises(app_mod.Failure) as e:
            self.run_with(fake, ["", "lower", "A B", 7, "X" * 65])
        self.assertEqual(str(e.exception), "Choose the capabilities to add.")
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()


class AppIdLabels(unittest.TestCase):
    """My Apps › App IDs (BariStore's): which app each App ID is for."""

    def test_labels(self):
        from sibootx.apple import portal
        ids = [portal.AppId(**{"id": "", "identifier": i, "name": n, "features": {}, "expires": 0})
               for i, n in (("com.a.app.T", "App"), ("com.a.app.T.Widget", "Widget"), ("com.old.thing.T", "Old Thing"),
                            ("com.old.thing.T.Share", "Share"), ("com.gone.T", "Gone"), ("com.gone.T.Ext", "Gone Ext"))]
        apps = [("com.a.app.T", "App"), ("com.old.thing.T", "Delta")]
        entries = [install.Installed(bundle_id="com.old.thing.T", original_id="com.delta")]
        got = [(x["title"], x["note"], x["app"]) for x in app_mod.label_app_ids(ids, apps, entries)]
        self.assertEqual(got, [("App", "", "App"), ("App", "extension", "App"),
                               ("Old Thing", "used by Delta", "Delta"),
                               ("Delta", "created under the Old Thing App ID", "Delta"),
                               ("Gone", "", ""), ("Gone Ext", "under Gone", "")])


class MainProfileRefused(unittest.TestCase):
    """BariStore 1.3.4: iOS refuses an app whose extensions are on its profile; the user picks another way."""

    def run_with(self, pick, error="iOS wouldn't install the app (ApplicationVerificationFailed)", ent=None):
        a = app_mod.App()
        asked, signed = [], []
        a.choose = lambda title, message, options: asked.append(options) or (
            next((o for o in options if o.startswith(pick)), None) if pick else None)
        tries = [install.InstallError(error)]

        def fake_install(session, prepared, status):
            if tries:
                raise tries.pop()
        old = install.install
        install.install = fake_install
        try:
            prepared = install.Prepared(name="Emu", extensions=2)

            def again(o):
                signed.append(o.json())
                return install.Prepared(name="Emu", extensions=0 if o.remove_extensions else 2)
            return a.install_or_ask(None, prepared, install.Options(), ent, again), asked, signed
        finally:
            install.install = old

    def test_an_app_id_for_each_extension(self):
        (prepared, opts), asked, signed = self.run_with("An App ID")
        self.assertEqual(asked, [["An App ID for each extension (2 more)", "Install without extensions", "Cancel"]])
        self.assertFalse(opts.main_profile)
        self.assertFalse(signed[0]["main_profile"])

    def test_without_extensions(self):
        (prepared, opts), _, signed = self.run_with("Install without")
        self.assertTrue(opts.remove_extensions)

    def test_cancel_and_other_refusals_stand(self):
        with self.assertRaises(install.InstallError):
            self.run_with(None)
        with self.assertRaises(install.InstallError):
            self.run_with("An App ID", error="A free Apple Account can have 3 apps at once.")
        with self.assertRaises(install.InstallError):
            self.run_with("An App ID", ent=object())
