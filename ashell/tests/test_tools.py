"""The processor that runs Apple's ADI daemon, against what a real one did
(x86-vectors.bin.gz: made on an x86-64 machine; every form of every
instruction the daemon uses); anisette made on this iPhone as an engine beside
the servers; SideStore and AltStore opening signed in; Tools › Developer
portal; and the apps' expiry dates.

    python3 -I tests/test_tools.py

MACOS_ADI=<Apple's adid, x86-64 slice> also starts the daemon itself."""

import base64
import gzip
import json
import os
import plistlib
import re
import struct
import sys
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import helpers  # noqa: E402
from helpers import identity, macho, make_ipa, scratch  # noqa: E402
from sibootx import app as app_mod, catalog, courier, expiry, handoff, install, main, state, web  # noqa: E402
from sibootx.apple import anisette, clientconfig, gsa, portal  # noqa: E402
from sibootx.device import services  # noqa: E402
from sibootx.macadi import Adi, AdiError, NOT_PROVISIONED, x86  # noqa: E402
from sibootx.sign import bundle, codesign  # noqa: E402

M64 = 0xFFFFFFFFFFFFFFFF


class Random:
    """The generator the vectors' starting states come from."""

    def __init__(self, seed):
        self.s = seed

    def next(self):
        s = self.s
        s ^= s << 13 & M64
        s ^= s >> 7
        s ^= s << 17 & M64
        self.s = s
        return s * 0x2545F4914F6CDD1D & M64

    def below(self, n):
        return (self.next() >> 20) % n

    def value(self):
        kind = self.below(6)
        if kind == 0:
            return [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, M64 >> 1,
                    1 << 63, M64][self.below(14)]
        if kind == 1:
            return self.below(300)
        if kind == 2:
            return -self.below(300) & M64
        return self.next()


def vectors():
    """(code, registers, SSE registers, flags, data, the flags defined, the outcome's hash)."""
    with gzip.open(os.path.join(HERE, "x86-vectors.bin.gz")) as f:
        d = f.read()
    at = 0
    while at < len(d):
        seed, defined, n = struct.unpack_from("<QHB", d, at)
        code = d[at + 11:at + 11 + n]
        at += 11 + n
        backwards, changed = d[at], d[at + 1]
        at += 2
        rng = Random(seed)
        r = [rng.value() for _ in range(16)]
        x = []
        for _ in range(16):
            high = rng.value()
            x.append(high << 64 | rng.value())
        flags = rng.next() & 0x8D5 | 0x202 | backwards << 10
        data = b"".join(struct.pack("<Q", rng.value()) for _ in range(16))
        for _ in range(changed):
            i, v = struct.unpack_from("<BQ", d, at)
            r[i] = v
            at += 9
        yield code, r, x, flags, data, defined, struct.unpack_from("<Q", d, at)[0]
        at += 8


class Processor(unittest.TestCase):
    BASE = 0x10000000

    def outcomes(self, hot):
        m, count = x86.Machine(self.BASE, 4096), 0
        for code, r, x, flags, data, defined, want in vectors():
            m.mem[:len(code)] = code
            m.mem[0x800:0x880] = data
            m.r[:], m.x[:] = r, x
            m.set_flags(flags)
            at = m._compile(m._block(self.BASE, 1))() if hot else m.step(self.BASE)
            self.assertEqual(at, self.BASE + len(code), code.hex())
            got = 0xCBF29CE484222325
            for b in struct.pack("<16Q", *m.r) + b"".join(v.to_bytes(16, "little") for v in m.x) + \
                    struct.pack("<Q", m.flags() & defined) + m.mem[0x800:0x880]:
                got = (got ^ b) * 0x100000001B3 & M64
            self.assertEqual(got, want, code.hex())
            count += 1
        self.assertGreater(count, 4000)

    def test_a_step_does_what_the_processor_does(self):
        self.outcomes(False)

    def test_compiled_code_does_what_the_processor_does(self):
        self.outcomes(True)

    def test_what_it_does_not_know_stops_it(self):
        m = x86.Machine(self.BASE, 4096)
        m.mem[:2] = b"\x0f\x05"     # syscall
        with self.assertRaises(x86.Fault):
            m.run(self.BASE, 10)
        m = x86.Machine(self.BASE, 4096)
        m.mem[:2] = b"\xeb\xfe"     # a jump to itself
        with self.assertRaises(x86.Fault):
            m.run(self.BASE, 1000)


@unittest.skipUnless(os.environ.get("MACOS_ADI"), "Apple's daemon isn't ours to keep here: MACOS_ADI names it")
class Daemon(unittest.TestCase):
    def test_apples_daemon_answers(self):
        with open(os.environ["MACOS_ADI"], "rb") as f:
            binary = f.read()
        with Adi(binary, bytes(range(16))) as adi:
            self.assertFalse(adi.is_provisioned())
            with self.assertRaises(AdiError) as e:
                adi.passwords()
            self.assertEqual(e.exception.status, NOT_PROVISIONED)
            with self.assertRaises(AdiError):
                adi.start_provisioning(b"not Apple's")
            self.assertFalse(adi.is_provisioned())


class Patched(unittest.TestCase):
    def setUp(self):
        self.undo = []

    def patch(self, owner, name, value):
        self.undo.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.undo):
            setattr(owner, name, value)
        state.save_settings({"anisette": "", "anisette_before": "", "store_sign_in": True, "store_password": False})


class OnThisIPhone(Patched):
    def test_only_when_chosen(self):
        self.assertFalse(anisette.on_device())
        self.assertNotIn(anisette.ON_DEVICE, anisette.candidates())

    def test_each_engine_keeps_its_own_sign_in(self):
        app = app_mod.App()
        name = app_mod.SIGN_IN_FILES[0]
        with open(state.path(name), "w") as f:
            f.write("the servers'")
        read = lambda: state.read_text(name) or None
        state.save_settings({"anisette": "https://ani.example"})
        self.assertIn("this iPhone", app.anisette_on_device(True))
        self.assertTrue(anisette.on_device())
        self.assertNotIn(anisette.ON_DEVICE, anisette.candidates(), "Auto never picks it")
        self.assertIsNone(read())
        with open(state.path(name), "w") as f:
            f.write("this iPhone's")
        app.anisette_on_device(False)
        self.assertEqual(state.settings()["anisette"], "https://ani.example")
        self.assertEqual(read(), "the servers'")
        app.anisette_on_device(True)
        self.assertEqual(read(), "this iPhone's")
        app.sign_out()
        app.anisette_on_device(False)
        self.assertIsNone(read(), "signing out forgets both")


class ClientConfiguration(Patched):
    MAC = "<Mac15,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"

    def tearDown(self):
        state.save_settings({"anisette_client": {}})
        anisette.forget_identities(True)
        super().tearDown()

    def test_left_out_nothing_changes(self):
        self.assertEqual(clientconfig.current(), {})
        engine = anisette.OnDevice()
        self.assertEqual(engine.info, anisette.claim_info(anisette.CURRENT_MAC, None))
        self.assertTrue(engine.state_path().endswith("anisette-on-this-device.plist"))
        self.assertEqual(anisette.configured_headers({}), [])
        own = anisette.Headers("m", "o", "1", "d")
        self.assertEqual((own.cpd()["loc"], len(own.pairs())), ("en_US", 3))
        self.assertEqual(clientconfig.clean(clientconfig.defaults()), {}, "siboot X's own values count as left out")

    def test_every_value_goes_where_apple_reads_it(self):
        app = app_mod.App()
        device = "01234567-89AB-CDEF-0123-456789ABCDEF"
        app.set_anisette_client({
            "clientInfo": self.MAC.replace("Mac OS X", "macOS"), "userAgent": "akd/9", "customDeviceID": device,
            "customLocalUserID": "0", "customSerialNumber": "C02X", "customRoutingInfo": "42", "customLocale": "it_IT",
            "customTimeZone": "CET", "customXcodeVersion": "26.0 (26A242)", "other": "x"})
        engine = anisette.OnDevice()
        self.assertEqual((engine.info["client_info"], engine.info["user_agent"], engine.info["xcode"], engine.info["locale"]),
                         (self.MAC, "akd/9", "26.0 (26A242)", "it_IT"))
        self.assertEqual((engine.device_id(), engine.local_user()), (device, "0"))
        self.assertEqual(anisette.configured_headers(engine.config, 0), [
            ("X-Apple-I-MD-LU", "0"), ("X-Apple-I-SRL-NO", "C02X"), ("X-Apple-I-MD-RINFO", "42"),
            ("X-Apple-Locale", "it_IT"), ("X-Apple-I-TimeZone", "CET"), ("X-Apple-I-Client-Time", "1970-01-01T00:00:00Z")])
        gs = gsa.GrandSlam.__new__(gsa.GrandSlam)
        gs.info = engine.info
        h = gs.base_headers(False)
        self.assertEqual((h.get("X-Mme-Client-Info"), h.get("User-Agent"), h.get("X-Xcode-Version")),
                         (self.MAC, "akd/9", "26.0 (26A242)"))
        cpd = anisette.Headers("m", "o", "42", device, [("X-Apple-I-SRL-NO", "C02X")], "it_IT").cpd()
        self.assertEqual((cpd["loc"], cpd["X-Apple-I-SRL-NO"]), ("it_IT", "C02X"))
        self.assertNotIn("other", clientconfig.current())
        # A server keeps saying what it says itself.
        adv = {"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>", "user_agent": "akd"}
        self.assertEqual(anisette.Anisette("https://ani.example", anisette.claim_info(anisette.CURRENT_MAC, adv)).info,
                         anisette.claim_info(anisette.CURRENT_MAC, None))

    def test_what_couldnt_be_sent_is_refused(self):
        app = app_mod.App()
        for values in ({"clientInfo": "a Mac"}, {"userAgent": "akd\r\nX: y"}, {"customDeviceID": "123"},
                       {"customRoutingInfo": "abc"}, {"customLocale": "it IT"}, {"customSerialNumber": "é"},
                       {"customTimeZone": "UTC\nX: y"}, {"customXcodeVersion": 26}):
            with self.assertRaises(app_mod.Failure, msg=values):
                app.set_anisette_client(values)
        self.assertEqual(clientconfig.current(), {})
        # The settings' file is read leniently: the rest of it still counts.
        state.save_settings({"anisette_client": {"customLocale": "it\nIT", "customTimeZone": "UTC"}})
        self.assertEqual(clientconfig.current(), {"customTimeZone": "UTC"})

    def test_files_and_servers(self):
        app = app_mod.App()
        app.set_anisette_client_json(json.dumps({"clientInfo": self.MAC, "userAgent": "akd/9", "customLocale": "it_IT"}))
        self.assertEqual(clientconfig.current(), {"clientInfo": self.MAC, "userAgent": "akd/9", "customLocale": "it_IT"})
        exported = json.loads(base64.b64decode(app.export_anisette_client()["data"]))
        self.assertEqual(exported, {"clientInfo": self.MAC, "userAgent": "akd/9", "customLocale": "it_IT"})
        # A server's answer goes over what it names, and leaves the rest.
        app.set_anisette_client_json(json.dumps({"client_info": self.MAC.replace("15,3", "16,1"), "user_agent": "akd/8"}), True)
        self.assertEqual(clientconfig.current(), {"clientInfo": self.MAC.replace("15,3", "16,1"), "userAgent": "akd/8",
                                                  "customLocale": "it_IT"})
        app.set_anisette_client_json(json.dumps({"client_info": anisette.CURRENT_MAC_CLIENT_INFO}), True)
        self.assertNotIn("clientInfo", clientconfig.current(), "siboot X's own value takes the place of one set")
        app.set_anisette_client_json('{"serialNumber": "0", "X-Apple-I-MD-LU": "7"}')
        self.assertEqual(clientconfig.current(), {"customSerialNumber": "0", "customLocalUserID": "7"})
        for text in ("nonsense", "[]", '{"some": "file"}', '{"locale": 3}'):
            with self.assertRaises(app_mod.Failure, msg=text):
                app.set_anisette_client_json(text)
        app.set_anisette_client_json("{}")
        self.assertEqual(clientconfig.current(), {})
        self.assertEqual(set(json.loads(clientconfig.as_json({}))), {"clientInfo", "userAgent"})

    def test_a_server_is_asked_what_it_says(self):
        asked = []

        class Answer:
            ok, status = True, 200

            def __init__(self, body):
                self.read = lambda: body

        class Client:
            def get(self, url, timeout=0):
                asked.append(url)
                return Answer(b"<html>" if "one" in url else b'{"client_info": "<a> <b;1;2> <c>", "user_agent": "akd"}')

        server, text = clientconfig.fetch(Client(), ["https://one", "https://two", "https://three"])
        self.assertEqual((server, json.loads(text)["user_agent"]), ("https://two", "akd"))
        self.assertEqual(asked, ["https://one/v3/client_info", "https://two/v3/client_info"])
        with self.assertRaises(RuntimeError):
            clientconfig.fetch(Client(), ["https://one"])

    def test_another_mac_has_an_identity_and_a_sign_in_of_its_own(self):
        app = app_mod.App()
        app.anisette_on_device(True)
        first = anisette.OnDevice()
        first.adi_pb = b"state"
        first._save()
        gsa._save_route(anisette.ON_DEVICE, anisette.CURRENT_MAC, anisette.advertised(None, anisette.ON_DEVICE))
        gsa.Account("a@b.c", "1", "t").save()
        app.apple_pair = "open"
        self.assertIn("another Mac", app.set_anisette_client({"clientInfo": self.MAC}))
        self.assertIsNone(app.apple_pair)
        self.assertIsNone(anisette.OnDevice().adi_pb)
        with self.assertRaisesRegex(RuntimeError, "another client configuration"):
            gsa.resume()
        self.assertTrue(gsa.Account.load().idms_token, "the sign-in of before isn't ended")
        # A value Apple isn't told when the identity is made keeps it.
        self.assertIn("next request", app.set_anisette_client({"clientInfo": self.MAC, "customTimeZone": "UTC"}))
        app.set_anisette_client({"customXcodeVersion": "26.0 (26A242)"})
        self.assertEqual(anisette.OnDevice().keychain_id, first.keychain_id, "back to siboot X's Mac")
        self.assertEqual(gsa.saved_advertised().get("identity", ""), "")

        app.busy_lock.acquire()
        with self.assertRaises(app_mod.Failure):
            app.set_anisette_client({})
        with self.assertRaises(app_mod.Failure):
            app.reset_anisette_identity(False)
        app.busy_lock.release()

        app.reset_anisette_identity(True)
        self.assertIsNone(anisette.OnDevice().adi_pb)
        self.assertIsNone(gsa.Account.load())
        self.assertTrue(clientconfig.current())
        app.reset_anisette_identity(False)
        self.assertEqual(clientconfig.current(), {})

    def test_a_reset_is_for_the_engine_in_use(self):
        app = app_mod.App()
        app.anisette_on_device(True)
        gsa.Account("own@b.c", "1", "t").save()
        app.anisette_on_device(False)
        gsa.Account("server@b.c", "1", "t").save()
        server, phone = state.path("anisette-ani.example-0123abcd.plist"), state.path("anisette-on-this-device.plist")
        for path in (server, phone):
            open(path, "w").close()
        app.reset_anisette_identity(True)
        self.assertIsNone(gsa.Account.load())
        self.assertEqual((os.path.exists(server), os.path.exists(phone)), (False, True))
        app.anisette_on_device(True)
        self.assertEqual(gsa.Account.load().email, "own@b.c")
        open(server, "w").close()
        app.reset_anisette_identity(False)
        self.assertIsNone(gsa.Account.load())
        self.assertEqual((os.path.exists(server), os.path.exists(phone)), (True, False))
        self.assertFalse(app.anisette_client()["keep"])
        os.remove(server)


def sign_in(**more):
    s = handoff.SignIn("a@b.c", "000123", "ABCDE12345", "tok", 1900000000, b"\x01\x02", "MACHINE-ID",
                       bytes([7] * 16), bytes([9] * 40), ["https://ani.example"])
    s.team_name, s.team_type, s.developer = "Ann", 1, ("42", "Ann", "Bee")
    s.__dict__.update(more)
    return s


class Courier(Patched):
    NOW = 1800000000

    def test_the_note_for_a_store_that_takes_the_token(self):
        n = courier.note(catalog.SIDESTORE, True, sign_in(password="secret"), "UDID", "26.1", self.NOW)
        self.assertEqual(n["keychain"], {
            "appleIDEmailAddress": "a@b.c", "appleIDAdsid": "000123", "appleIDXcodeToken": "tok",
            "identifier": "BwcHBwcHBwcHBwcHBwcHBw==", "adiPb": "CQkJ" * 13 + "CQ==", "deviceUDID": "UDID",
            "signingCertificate": b"\x01\x02", "signingCertificatePassword": "MACHINE-ID"})
        self.assertNotIn(b"secret", plistlib.dumps(n), "the password isn't needed, so it isn't there")
        self.assertEqual(n["defaults"], {"isDeviceRegistered": True, "activeAppsLimit": 3})
        self.assertEqual(n["account"], {"identifier": "42", "appleID": "a@b.c", "firstName": "Ann", "lastName": "Bee"})
        self.assertEqual(n["team"], {"identifier": "ABCDE12345", "name": "Ann", "type": 1})
        self.assertEqual(n["services"], ["com.SideStore.SideStore"])
        self.assertIsNone(courier.note(catalog.SIDESTORE, True, sign_in(anisette_adi_pb=b""), "", "", self.NOW))

    def test_the_note_for_altstore(self):
        self.assertIsNone(courier.note(catalog.ALTSTORE, False, sign_in(), "U", "26.1", self.NOW))
        n = courier.note(catalog.ALTSTORE, False, sign_in(password="secret", anisette_adi_pb=b""), "U", "17.0", self.NOW)
        self.assertEqual(n["keychain"]["appleIDPassword"], "secret")
        self.assertNotIn("appleIDXcodeToken", n["keychain"])
        self.assertEqual(n["defaults"], {"activeAppsLimit": 3})

    def test_ios_that_limits_a_free_apple_id(self):
        for ios, limited in (("17.7", False), ("18.7.1", False), ("18.7.2", True), ("26.0", False), ("26.0.1", False),
                             ("26.0.2", True), ("27.0", True), ("", False)):
            self.assertEqual(courier.limits_active_apps(ios), limited, ios)

    def test_what_an_install_may_do(self):
        choice = lambda on, token, password: courier.Choice(on, token, password)
        self.assertEqual(choice(True, True, False).takes(catalog.SIDESTORE, True), (True, True))
        self.assertEqual(choice(True, True, False).takes(catalog.SIDESTORE, False), (False, False))
        self.assertEqual(choice(True, False, False).takes(catalog.SIDESTORE, True), (False, False))
        self.assertEqual(choice(True, True, True).takes(catalog.ALTSTORE, True), (True, False))
        self.assertEqual(choice(False, True, True).takes(catalog.SIDESTORE, True)[0], False)

    def test_the_password_goes_nowhere_unless_asked(self):
        app = app_mod.App()
        account = type("A", (), {"email": "a@b.c"})
        app.typed = ("a@b.c", "secret")
        self.assertEqual(app.store_password(account), "")
        state.save_settings({"store_password": True})
        self.assertEqual(app.store_password(account), "secret")
        self.assertEqual(app.store_password(type("A", (), {"email": "other"})), "")
        self.assertNotIn("secret", json.dumps(app.snapshot()))
        app.sign_out()
        self.assertEqual(app.store_password(account), "")

    def test_a_store_that_does_not_take_it(self):
        def write(path, d):
            raise services.ServiceError("full")
        said = courier.leave(write, "SideStore", catalog.SIDESTORE, True, sign_in(), "U", "26.1", self.NOW)
        self.assertIn("full", said)
        got = []
        self.assertEqual("", courier.leave(lambda *a: got.append(a), "SideStore", catalog.LIVECONTAINER, True, sign_in(),
                                           "U", "26.1", self.NOW))
        self.assertEqual(got[0][0], "Documents/SideStore/Library/Preferences/signin-courier.plist")

    def test_the_library_is_loaded_weakly_and_sealed(self):
        who, _, _ = identity()
        exe = bytearray(macho(0x8000))
        exe[0x1800:0x1800 + len(courier.TOKEN_MARKER)] = courier.TOKEN_MARKER
        src = os.path.join(scratch("load"), "s.ipa")
        info = plistlib.dumps({"CFBundleIdentifier": "com.x", "CFBundleExecutable": "S", "CFBundlePackageType": "APPL"})
        make_ipa(src, [("Payload/S.app/Info.plist", info, 0o644), ("Payload/S.app/S", bytes(exe), 0o755)])
        ipa = bundle.Ipa(src)
        self.assertEqual(ipa.can_load("Payload/S.app/S", courier.LOAD_PATH, courier.TOKEN_MARKER), (True, True))
        self.assertEqual(ipa.can_load("Payload/S.app/S", "@executable_path/" + "x" * 900, b"nowhere"), (True, False))
        plan = bundle.Plan(who, {"Payload/S.app": bundle.Signing("com.x", b"profile", {})}, {},
                           [("Payload/S.app/Frameworks/" + courier.LIBRARY, courier.library())],
                           {"Payload/S.app": courier.LOAD_PATH})
        out = os.path.join(scratch("load"), "o.ipa")
        ipa.write(bundle.sign(ipa, plan, out))
        with zipfile.ZipFile(out) as z:
            signed, library = z.read("Payload/S.app/S"), z.read("Payload/S.app/Frameworks/" + courier.LIBRARY)
        n, size = struct.unpack_from("<II", signed, 16)
        commands, at = [], 32
        for _ in range(n):
            kind, length = struct.unpack_from("<II", signed, at)
            commands.append((kind, signed[at + 24:at + length].rstrip(b"\0")))
            at += length
        self.assertEqual(at, 32 + size)
        self.assertIn((codesign.LC_LOAD_WEAK_DYLIB, courier.LOAD_PATH.encode()), commands)
        self.assertGreater(len(library), 10000)

    def test_no_room_for_it(self):
        full = bytearray(macho(0x8000))
        struct.pack_into("<I", full, 104 + 48, 32 + 152 + 72 + 40)    # the code starts right after the commands
        with self.assertRaises(codesign.SignError):
            codesign.weak_load(bytes(full[:0x1000]), courier.LOAD_PATH)


class FakePortal(portal.Portal):
    """Apple's developer services for one team."""

    def __init__(self, free=True):
        self.asked, self.devices_, self.ids, self.groups_ = [], [], [], []

    def call(self, endpoint, team, args=None):
        args = args or {}
        self.asked.append((endpoint, args))
        if endpoint == "listDevices":
            return {"devices": self.devices_}
        if endpoint == "addDevice":
            self.devices_.append({"name": args["name"], "deviceNumber": args["deviceNumber"], "status": "c"})
        if endpoint == "listAppIds":
            return {"appIds": self.ids}
        if endpoint == "addAppId":
            self.ids.append({"appIdId": "AID%d" % len(self.ids), "identifier": args["identifier"], "name": args["name"],
                             "features": {}})
            return {"appId": self.ids[-1]}
        if endpoint == "deleteAppId":
            self.ids = [a for a in self.ids if a["appIdId"] != args["appIdId"]]
        if endpoint == "listApplicationGroups":
            return {"applicationGroupList": self.groups_}
        if endpoint == "addApplicationGroup":
            self.groups_.append({"applicationGroup": "G%d" % len(self.groups_), "identifier": args["identifier"],
                                 "name": args["name"]})
        if endpoint == "deleteApplicationGroup":
            self.groups_ = [g for g in self.groups_ if g["applicationGroup"] != args["applicationGroup"]]
        if endpoint == "viewDeveloper":
            return {"developer": {"personId": 42, "dsFirstName": "Ann", "lastName": "Bee"}}
        if endpoint == "downloadTeamProvisioningProfile":
            return {"provisioningProfile": {"encodedProfile": b"PROFILE", "provisioningProfileId": "P"}}
        return {}


class DeveloperPortal(Patched):
    def setUp(self):
        super().setUp()
        self.p = p = FakePortal()
        self.patch(app_mod.App, "apple", lambda a: (None, None))
        self.patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        self.patch(app_mod.App, "portal", lambda a, apple: p)
        self.app = app_mod.App()

    def view(self):
        return self.app.snapshot()["portal"]

    def test_devices(self):
        self.assertIsNone(self.view())
        self.app.portal_add_device("  Ann's iPhone ", "0000814000fa1234 0000001c")
        self.assertEqual(self.view()["devices"], [{"name": "Ann's iPhone", "udid": "00008140-00FA12340000001C",
                                                   "status": "c"}])
        with self.assertRaises(app_mod.Failure):
            self.app.portal_add_device("again", "00008140-00FA12340000001C")
        for bad in ("", "12", "z" * 40, "0" * 41):
            with self.assertRaises(portal.PortalError):
                self.app.portal_add_device("x", bad)
        self.assertEqual(portal.clean_udid("AB" * 20), "ab" * 20)
        self.assertEqual(portal.clean_device_name("\n"), "iPhone")

    def test_app_ids_and_groups(self):
        self.app.portal_add_app_id("", "com.example.app")
        self.app.portal_add_group("Shared", "com.example.shared")
        v = self.view()
        self.assertEqual([(a["identifier"], v["left"]) for a in v["app_ids"]], [("com.example.app", 9)])
        self.assertEqual([g["identifier"] for g in v["groups"]], ["group.com.example.shared"])
        f = self.app.portal_profile("AID0")
        self.assertEqual((f["name"], f["data"]), ("com.example.app.mobileprovision", "UFJPRklMRQ=="))
        self.app.portal_delete("app_id", "AID0")
        self.app.portal_delete("group", "G0")
        self.assertEqual((self.view()["app_ids"], self.view()["groups"]), ([], []))
        with self.assertRaises(app_mod.Failure):
            self.app.portal_profile("AID0")
        asked = len(self.p.asked)
        for bad in ("app", "com..x", "com.a b", "com.x/../y", ""):
            for add in (self.app.portal_add_app_id, self.app.portal_add_group):
                with self.assertRaises(portal.PortalError):
                    add("x", bad)
        self.assertEqual(len(self.p.asked), asked, "Apple isn't asked for what can't be")
        with self.assertRaises(portal.PortalError):
            self.app.portal_delete("app_id", "../x")

    def test_a_team_without_groups_still_shows_the_rest(self):
        real = self.p.call

        def call(endpoint, team, args=None):
            if endpoint == "listApplicationGroups":
                raise portal.PortalError("Not for this team.")
            return real(endpoint, team, args)
        self.p.call = call
        self.app.load_portal()
        self.assertEqual((self.view()["groups"], self.view()["groups_error"]), ([], "Not for this team."))

    def test_who_the_developer_is(self):
        self.assertEqual(self.p.developer("TEAM123456"), ("42", "Ann", "Bee"))
        self.assertEqual([self.p.team_type(portal.Team("T", "n", kind, free)) for kind, free in
                          (("", True), ("Individual", False), ("Company/Organization", False))], [1, 2, 3])


class Expiry(unittest.TestCase):
    NOW = 1800000000

    def entry(self, name, expires):
        return type("E", (), {"name": name, "bundle_id": "com.x." + name.split()[0], "expires": expires})

    def test_words(self):
        for s, words in ((-1, "expired"), (60, "under an hour left"), (3700, "1 hour left"), (86400, "1 day left"),
                         (6.5 * 86400, "6 days left")):
            self.assertEqual(expiry.left(self.NOW + int(s), self.NOW), words)
        self.assertEqual(expiry.left(0, self.NOW), "no date")

    def test_calendar(self):
        entries = [self.entry("Late", self.NOW + 9), self.entry("Però; a, b\\c " + "è" * 60, self.NOW), self.entry("No", 0)]
        text = expiry.calendar(entries, self.NOW)
        self.assertTrue(all(len(l) <= 75 for l in text.split(b"\r\n")))
        text = text.decode().replace("\r\n ", "")
        self.assertEqual(text.count("BEGIN:VEVENT"), 2)
        self.assertLess(text.index("Però"), text.index("Late"))
        self.assertIn("SUMMARY:Però\\; a\\, b\\\\c " + "è" * 60 + " expires\r\n", text)
        self.assertIn("DTSTART:20270115T080000Z", text)
        self.assertEqual([a["days"] for a in json.loads(expiry.as_json(entries, self.NOW))], [0, 0])

    def test_the_command(self):
        for args in (["expiry", "x"], ["expiry", "--json", "y"]):
            self.assertEqual(main.main(args), 2)
        self.assertEqual(main.main(["expiry", "--json"]), 0)

    def test_every_line_fits_the_terminal(self):
        for line in main.USAGE.split("\n"):
            self.assertLessEqual(len(line), main.COLUMNS, line)


class Page(unittest.TestCase):
    def test_every_action_the_page_sends_is_answered(self):
        with open(os.path.join(helpers.ROOT, "sibootx", "web.html"), encoding="utf-8") as f:
            page = f.read()
        with open(web.__file__, encoding="utf-8") as f:
            server = f.read()
        for a in sorted(set(re.findall(r"\bact\('([a-z_]+)'", page))):
            self.assertIn('"%s"' % a, server, a)
        for a in ("portal_add_device", "portal_add_app_id", "portal_add_group"):
            self.assertIn("'%s'" % a, page)


if __name__ == "__main__":
    unittest.main()
