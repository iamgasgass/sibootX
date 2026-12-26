"""What BariStore 1.6.0 to 1.6.4 fixed, in siboot X: an answer to an install
that was lost, a saved sign-in whose anisette server is down or whose token
Apple ended, a download cut short, a disk image that isn't the manifest's,
and what an unusual IPA is signed into.

    python3 -I tests/test_fixes.py"""

import hashlib
import os
import plistlib
import socket
import struct
import sys
import threading
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402

from sibootx import app as app_mod, http, install, state  # noqa: E402
from sibootx.apple import anisette, gsa, portal  # noqa: E402
from sibootx.device import jit, services, tcp  # noqa: E402
from sibootx.sign import bundle, codesign, zipwriter  # noqa: E402

MAC = "https://new.ani.sidestore.io"
OTHER = "https://ani.iloader.app"
ADV = {"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>", "user_agent": "akd"}


class Phone:
    """installation_proxy and AFC as services.install asks them."""

    def __init__(self, replies):
        self.replies, self.staged = replies, ["sibootx-old.ipa", "other.ipa"]

    def conn(self, session, names):
        return self

    def close(self):
        pass

    def send(self, value):
        self.sent = value

    def recv(self, timeout=60):
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    def mkdir(self, path):
        pass

    def read_dir(self, path):
        return list(self.staged)

    def remove(self, path):
        self.staged.remove(path.rsplit("/", 1)[1])

    def write_file(self, path, f, total, progress):
        self.staged.append(path.rsplit("/", 1)[1])


class LostAnswer(unittest.TestCase):
    def install(self, *replies):
        phone = Phone(list(replies))
        ipa = os.path.join(helpers.scratch(), "a.ipa")
        with open(ipa, "wb") as f:
            f.write(b"x")
        with mock.patch.object(services.ServiceConn, "open", phone.conn), \
                mock.patch.object(services.Afc, "open", lambda session: phone):
            try:
                services.install(None, ipa, lambda *a: None)
                return phone, None
            except services.ServiceError as e:
                return phone, e

    def test_the_package_stays_while_ios_may_read_it(self):
        phone, e = self.install({"Status": "InstallingApplication"}, tcp.TcpError("reset"))
        self.assertIsInstance(e, services.InstallUnconfirmed)
        self.assertEqual(len(phone.staged), 2)
        self.assertNotIn("sibootx-old.ipa", phone.staged)

    def test_it_goes_after_an_answer(self):
        self.assertEqual(self.install({"Status": "Complete"})[0].staged, ["other.ipa"])
        phone, e = self.install({"Error": "ApplicationVerificationFailed"})
        self.assertNotIsInstance(e, services.InstallUnconfirmed)
        self.assertEqual(phone.staged, ["other.ipa"])

    def test_landed(self):
        p = install.Prepared(bundle_id="a.T", info={"CFBundleVersion": "7", "CFBundleShortVersionString": "1.2"})
        now = {"CFBundleIdentifier": "a.T", "CFBundleVersion": "7", "CFBundleShortVersionString": "1.2",
               "ProfileValidated": True, "Path": "/new"}
        self.assertTrue(install.landed(p, [], [now]))
        self.assertTrue(install.landed(p, [dict(now, Path="/old")], [now]))
        self.assertFalse(install.landed(p, [now], [now]), "the copy that was there")
        self.assertFalse(install.landed(p, [], [dict(now, CFBundleVersion="6")]))
        self.assertFalse(install.landed(p, [], []))

    def run_app(self, listings):
        a = app_mod.App()
        ipa = os.path.join(helpers.scratch(), "a.ipa")
        open(ipa, "wb").close()
        p = install.Prepared(ipa=ipa, name="Emu", bundle_id="a.T", extensions=0,
                             info={"CFBundleVersion": "7", "CFBundleShortVersionString": "1.2"})
        sent = []

        def fake(session, prepared, status):
            sent.append(prepared)
            raise install.Unconfirmed("lost")
        a.device = lambda wait=True: "new tunnel"
        with mock.patch.object(install, "install", fake), \
                mock.patch.object(services, "installed_apps", lambda s: listings.pop(0) if len(listings) > 1
                                  else listings[0]), \
                mock.patch.multiple(app_mod, CONFIRM_FOR=0.05, CONFIRM_EVERY=0.01):
            try:
                return a.install_or_ask("old", p, "opts", None, None), sent
            except install.InstallError as e:
                return e, sent

    def test_the_app_is_looked_for_and_never_sent_twice(self):
        now = {"CFBundleIdentifier": "a.T", "CFBundleVersion": "7", "CFBundleShortVersionString": "1.2",
               "ProfileValidated": True, "Path": "/new"}
        done, sent = self.run_app([[], [], [now]])
        self.assertEqual((done[1], len(sent)), ("opts", 1))
        done, sent = self.run_app([[]])
        self.assertIsInstance(done, install.Unconfirmed)
        self.assertEqual(len(sent), 1)


class Servers:
    """Anisette servers by address: a reply, or None for one that's down."""

    def __init__(self, **by):
        self.by, self.asked = by, []

    def post(self, url, json=None, timeout=None):
        server = url[:-len("/v3/get_headers")]
        self.asked.append(server)
        reply = self.by.get("mac" if server == MAC else "other")
        if reply is None:
            raise http.HttpError("down")
        return mock.Mock(status=200, ok=True, json=lambda: reply)

    def get(self, url, timeout=None):
        raise http.HttpError("down")


HEADERS = {"result": "Headers", "X-Apple-I-MD-M": "m", "X-Apple-I-MD": "o"}


class SavedSignIn(unittest.TestCase):
    def setUp(self):
        state.save_settings({"anisette": ""})
        self.a = anisette.Anisette(MAC, ADV)
        self.a.adi_pb, self.a.via = b"adi", MAC
        self.a._save()

    def test_another_server_of_the_library_answers(self):
        s = Servers(mac=None, other=HEADERS)
        self.assertEqual(self.a.headers(s, None).machine_id, "m")
        self.assertEqual(self.a.via, OTHER)
        again = anisette.Anisette(MAC, ADV)
        self.assertEqual((again.via, again.adi_pb), (OTHER, b"adi"))
        s.asked.clear()
        again.headers(s, None)
        self.assertEqual(s.asked, [OTHER])

    def test_only_its_own_server_can_lose_an_identity(self):
        s = Servers(mac=None, other={"result": "Error", "message": "-45061"})
        with self.assertRaises(RuntimeError):
            self.a.headers(s, None)
        self.assertEqual(self.a.adi_pb, b"adi")

    def test_a_server_the_user_chose_is_the_only_one(self):
        state.save_settings({"anisette": MAC})
        s = Servers(mac=None, other=HEADERS)
        with self.assertRaises(RuntimeError):
            self.a.headers(s, None)
        self.assertEqual(set(s.asked), {MAC})

    def test_the_route_keeps_what_the_server_advertises(self):
        gsa._save_route(MAC, anisette.CURRENT_MAC, ADV)
        self.assertEqual(gsa.saved_route(), (MAC, anisette.CURRENT_MAC))
        self.assertEqual(gsa.saved_advertised(), ADV)
        state.write_private(state.path("anisette-server"), "%s\n%s" % (MAC, anisette.CURRENT_MAC))     # an older one's
        self.assertEqual(gsa.saved_route(), (MAC, anisette.CURRENT_MAC))
        self.assertIsNone(gsa.saved_advertised())


class EndedToken(unittest.TestCase):
    def portal(self, *answers):
        answers = list(answers)
        gs = mock.Mock(info={})
        gs.base_headers.return_value = http.Headers()
        gs.portal_headers.return_value = anisette.Headers("m", "o", "r", "d")
        self.tokens = []

        def post(url, headers=None, body=None):
            self.tokens.append(headers.get("X-Apple-GS-Token"))
            code = answers.pop(0)
            return mock.Mock(status=401 if code == 401 else 200,
                             read=lambda: b"no" if code == 401 else plistlib.dumps({"resultCode": code}))
        gs.http.post = post
        self.account = gsa.Account("a@b.c", "adsid", "idms", xcode_token="old", xcode_expiry_ms=1 << 60)
        return portal.Portal(gs, self.account)

    def test_a_new_token_and_the_request_again(self):
        def token(gs, account):
            account.xcode_token = "new"
        for refusal in (1100, 401):
            p = self.portal(refusal, 0)
            with mock.patch.object(gsa, "app_token", token):
                p.call("listTeams")
            self.assertEqual(self.tokens, ["old", "new"])

    def test_a_sign_in_apple_ended_asks_for_the_password_next(self):
        p = self.portal(1100)
        with mock.patch.object(gsa, "app_token", side_effect=gsa.TokenRefused("no")), \
                self.assertRaises(portal.PortalError):
            p.call("listTeams")
        self.assertFalse(self.account.token_fresh())
        with self.assertRaises(gsa.SessionEnded):
            gsa.resume()

    def test_no_network_ends_nothing(self):
        p = self.portal(1100)
        with mock.patch.object(gsa, "app_token", side_effect=gsa.Other("down")), self.assertRaises(portal.PortalError):
            p.call("listTeams")
        self.assertEqual(self.account.idms_token, "idms")


class CutShort(unittest.TestCase):
    def fetch(self, head, body):
        s = socket.create_server(("127.0.0.1", 0))

        def serve():
            c, _ = s.accept()
            c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n" + body)
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            return http.Client(timeout=5).get("http://127.0.0.1:%d/a" % s.getsockname()[1]).read()
        finally:
            s.close()

    def test_an_answer_cut_short_is_an_error(self):
        import gzip
        packed = gzip.compress(os.urandom(5000))
        for head, body in ((b"Content-Length: 1000\r\n", b"x" * 400), (b"Content-Encoding: gzip\r\n", packed[:900])):
            with self.assertRaises(http.HttpError):
                self.fetch(head, body)
        self.assertEqual(self.fetch(b"Content-Length: 3\r\n", b"abc"), b"abc")
        self.assertEqual(self.fetch(b"", b"until the end"), b"until the end")
        self.assertEqual(len(self.fetch(b"Content-Encoding: gzip\r\n", packed)), 5000)


class Mirror:
    def __init__(self, files):
        self.files, self.asked = files, []

    def get(self, url, timeout=None):
        name = url.rsplit("/", 1)[1]
        self.asked.append(name)
        data = self.files.get(name)
        return mock.Mock(ok=data is not None, status=200 if data is not None else 404, read=lambda: data or b"")


class DiskImage(unittest.TestCase):
    def files(self, image, trust):
        item = lambda d: {"Digest": hashlib.sha384(d).digest(), "Info": {}}
        return {"Image.dmg": image, "Image.dmg.trustcache": trust, "BuildManifest.plist": plistlib.dumps(
            {"BuildIdentities": [{"Manifest": {"PersonalizedDMG": item(image), "LoadableTrustCache": item(trust)}}]})}

    def read(self, mirror):
        return jit._files(mirror, jit.PERSONALIZED_DDI, jit._personalized)[1]

    def test_only_what_the_manifest_signs_is_kept(self):
        m = Mirror(self.files(b"image" * 50, b"trust"))
        self.assertEqual(self.read(m), [b"image" * 50, b"trust"])
        self.assertEqual(self.read(Mirror({})), [b"image" * 50, b"trust"], "kept: nothing downloaded")
        with open(os.path.join(state.path(jit.PERSONALIZED_DDI[1]), "Image.dmg"), "wb") as f:
            f.write(b"image")                                      # cut short, as an older siboot X kept it
        m.asked.clear()
        self.assertEqual(self.read(m), [b"image" * 50, b"trust"])
        self.assertEqual(m.asked, ["Image.dmg"])
        newer = Mirror(self.files(b"newer", b"newer trust"))       # the mirrors moved on, and the image kept is gone
        os.remove(os.path.join(state.path(jit.PERSONALIZED_DDI[1]), "Image.dmg"))
        self.assertEqual(self.read(newer), [b"newer", b"newer trust"])
        os.remove(os.path.join(state.path(jit.PERSONALIZED_DDI[1]), "Image.dmg"))
        with self.assertRaises(jit.NotWhole):
            self.read(Mirror(dict(self.files(b"right", b"t"), **{"Image.dmg": b"wrong"})))


class UnusualIpas(unittest.TestCase):
    def test_what_code_is(self):
        thin = helpers.macho(0x4000)
        self.assertTrue(codesign.is_macho(thin[:16]))
        self.assertTrue(codesign.is_macho(helpers.fat(thin)[:16]))
        self.assertFalse(codesign.is_macho(b"\xca\xfe\xba\xbe\0\0\0\x34" + bytes(20)), "a Java class")
        for kind in (1, 10):        # an object file, a dSYM
            self.assertFalse(codesign.is_macho(thin[:12] + struct.pack("<I", kind)))

    def test_names_without_the_flag_and_modes(self):
        d = helpers.scratch()
        path, out, name = os.path.join(d, "a.ipa"), os.path.join(d, "o.ipa"), "Payload/A.app/Şarkı.txt"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr(name, b"song")
        data, raw = bytearray(open(path, "rb").read()), name.encode()
        local, central = data.index(b"PK\3\4"), data.index(b"PK\1\2")
        self.assertEqual((data[local + 30:local + 30 + len(raw)], data[central + 46:central + 46 + len(raw)]), (raw, raw))
        data[local + 7] &= ~8
        data[central + 9] &= ~8
        data[central + 38:central + 42] = bytes(4)
        with open(path, "wb") as f:
            f.write(data)
        with bundle.archive(path) as z:
            self.assertEqual((z.namelist(), z.read(name)), ([name], b"song"))
            w = zipwriter.ZipWriter(out)
            with open(path, "rb") as f:
                w.copy_raw(f, z.infolist()[0])
            w.finish()
        with zipfile.ZipFile(out) as z:
            i = z.infolist()[0]
            self.assertEqual((i.filename, oct(i.external_attr >> 16), z.read(i)), (name, "0o100644", b"song"))

    def test_background_tasks_keep_their_names_too(self):
        path = os.path.join(helpers.scratch(), "a.ipa")
        info = {"CFBundleIdentifier": "com.a", "CFBundleExecutable": "A",
                "BGTaskSchedulerPermittedIdentifiers": ["com.a.refresh", "fixed"]}
        helpers.make_ipa(path, [("Payload/A.app/Info.plist", plistlib.dumps(info), 0o644),
                                ("Payload/A.app/A", helpers.macho(0x4000), 0o755)])
        ipa = bundle.Ipa(path)
        out = os.path.join(helpers.scratch(), "o.ipa")
        plan = bundle.Plan(helpers.identity()[0], {"Payload/A.app": bundle.Signing("com.a.T", b"p", {})}, {}, [])
        ipa.write(bundle.sign(ipa, plan, out, lambda *a: None))
        with zipfile.ZipFile(out) as z:
            self.assertEqual(plistlib.loads(z.read("Payload/A.app/Info.plist"))["BGTaskSchedulerPermittedIdentifiers"],
                             ["com.a.T.refresh", "com.a.refresh", "fixed"])


if __name__ == "__main__":
    unittest.main()
