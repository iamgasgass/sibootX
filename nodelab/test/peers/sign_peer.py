"""The a-Shell build's signing, run for the Node tests: argv a scratch
directory and a fixed time. Writes there an identity (k.pem, c.der), the
inputs (thin, fat, in.ipa, watch.ipa, peek.ipa) and what the Python port
signs from them at that time (thin.py, fat.py, resigned.py, out.ipa,
watch-out.ipa, infoplist-out.ipa), so the JavaScript port's output can be compared byte for byte."""
import os
import plistlib
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "..", "ashell"), os.path.join(HERE, "..", "..", "..", "ashell", "tests")]

import helpers  # noqa: E402
from helpers import fat, identity, macho, make_ipa  # noqa: E402
from sibootx.sign import bundle, codesign  # noqa: E402

d, now = sys.argv[1], int(sys.argv[2])
codesign.time.time = lambda: now


def info(id, exe, extra=None):
    v = {"CFBundleIdentifier": id, "CFBundleExecutable": exe}
    v.update(extra or {})
    return plistlib.dumps(v)


def put(name, data):
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


ident, key, cert = identity()
shutil.copy(key, os.path.join(d, "k.pem"))
shutil.copy(cert, os.path.join(d, "c.der"))
target = codesign.Target("com.example.test", {"get-task-allow": True, "a": ["x", 3]}, b"info", b"resources")
thin, fatm = macho(0x48000), fat(macho(0x8000))
put("thin", thin)
put("fat", fatm)
put("thin.py", codesign.sign_macho(thin, target, ident))
put("fat.py", codesign.sign_macho(fatm, target, ident))
put("resigned.py", codesign.sign_macho(codesign.sign_macho(thin, target, ident), target, ident))

plan = bundle.Plan(ident, {"Payload/A.app": bundle.Signing("com.a.T", b"profile", {"application-identifier": "T.com.a.T"})})
make_ipa(os.path.join(d, "in.ipa"), [
    ("Payload/A.app/Info.plist", info("com.a", "A", {"BGTaskSchedulerPermittedIdentifiers": ["com.a.refresh"]}), 0o644),
    ("Payload/A.app/A", macho(0x8000), 0o755),
    ("Payload/A.app/res.txt", b"resource" * 5000, 0o644),
    ("Payload/A.app/big.bin", os.urandom(6 << 20), 0o644),
    ("Payload/A.app/en.lproj/locversion.plist", b"v", 0o644),
    ("Payload/A.app/Frameworks/libx.dylib", macho(0xC000), 0o755),
    ("Payload/A.app/Frameworks/libfat.dylib", fat(macho(0x8000)), 0o755),
    ("Payload/A.app/Frameworks/F.framework/Info.plist", info("com.f", "F"), 0o644),
    ("Payload/A.app/Frameworks/F.framework/F", macho(0x8000), 0o755),
])
ipa = bundle.Ipa(os.path.join(d, "in.ipa"))
ipa.write(bundle.sign(ipa, plan, os.path.join(d, "out.ipa")))

double = bundle.APPLE_DOUBLE + b"\x00\x02\x00\x00" + b"\x00" * 40
make_ipa(os.path.join(d, "watch.ipa"), [
    ("Payload/A.app/Info.plist", info("com.a", "A"), 0o644),
    ("Payload/A.app/A", macho(0x8000), 0o755),
    ("Payload/._A.app", double, 0o644),
    ("Payload/A.app/._A", double, 0o644),
    ("__MACOSX/Payload/A.app/._Info.plist", double, 0o644),
    ("Payload/A.app/._legit", b"not AppleDouble", 0o644),
    ("Payload/A.app/Watch/W.app/Info.plist", info("com.a.watchkitapp", "W", {"WKCompanionAppBundleIdentifier": "com.a"}), 0o644),
    ("Payload/A.app/Watch/W.app/W", macho(0x8000), 0o755),
    ("Payload/A.app/Watch/W.app/PlugIns/E.appex/Info.plist", info("com.a.watchkitapp.e", "E"), 0o644),
    ("Payload/A.app/Watch/W.app/PlugIns/E.appex/E", macho(0x8000), 0o755),
])
ipa = bundle.Ipa(os.path.join(d, "watch.ipa"))
ipa.write(bundle.sign(ipa, plan, os.path.join(d, "watch-out.ipa")))

# The install options that change Info.plist (siboot X 2.10.0): a name (in
# Info.plist and the InfoPlist.strings that name one), every device,
# Documents in Files, a minimum iOS.
utf16 = b"\xff\xfe" + '/* x */\n"CFBundleDisplayName" = "Vecchio";\n"CFBundleName" = "N";\n'.encode("utf-16-le")
make_ipa(os.path.join(d, "infoplist.ipa"), [
    ("Payload/A.app/Info.plist", info("com.a", "A", {"CFBundleDisplayName": "Old", "MinimumOSVersion": "18.0",
                                                    "UISupportedDevices": ["iPhone17,1"]}), 0o644),
    ("Payload/A.app/A", macho(0x8000), 0o755),
    ("Payload/A.app/it.lproj/InfoPlist.strings", utf16, 0o644),
    ("Payload/A.app/de.lproj/InfoPlist.strings", plistlib.dumps({"CFBundleDisplayName": "Alt"}, fmt=plistlib.FMT_BINARY),
     0o644),
    ("Payload/A.app/es.lproj/InfoPlist.strings", '\ufeffCFBundleDisplayName = "Viejo";'.encode("utf-8"), 0o644),
    ("Payload/A.app/fr.lproj/InfoPlist.strings", b'"NSCameraUsageDescription" = "x";', 0o644),
    ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.w", "W", {"MinimumOSVersion": "18.2",
                                                                      "UISupportedDevices": ["x"]}), 0o644),
    ("Payload/A.app/PlugIns/W.appex/W", macho(0x8000), 0o755),
])
ipa = bundle.Ipa(os.path.join(d, "infoplist.ipa"))
bundle.apply_info_options(ipa, "Nuovo \"nome\" ✓", True, True, "17.0")
ext = bundle.Plan(ident, {"Payload/A.app": bundle.Signing("com.a.T", b"profile", {"application-identifier": "T.com.a.T"}),
                          "Payload/A.app/PlugIns/W.appex": bundle.Signing("com.a.T.w", b"profile",
                                                                          {"application-identifier": "T.com.a.T.w"})})
ipa.write(bundle.sign(ipa, ext, os.path.join(d, "infoplist-out.ipa")))

make_ipa(os.path.join(d, "peek.ipa"), [
    ("Payload/A.app/Info.plist", info("com.a", "A", {"CFBundleDisplayName": "Ä", "CFBundleShortVersionString": "2.1"}), 0o644),
    ("Payload/A.app/A", macho(0x8000), 0o755),
    ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.w", "W"), 0o644),
    ("Payload/A.app/Watch/X.app/Info.plist", info("com.a.x", "X"), 0o644),
    ("Payload/A.app/Frameworks/F.framework/Info.plist", info("com.f", "F"), 0o644),
])
print("ok", flush=True)
