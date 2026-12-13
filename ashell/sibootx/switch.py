"""Switching from another version (BariStore's switch.py): a file of
everything another version keeps, sealed with a password the user chose,
opened here and put in place of what siboot X keeps, so siboot X goes on
where that one was: no pairing, no sign-in.

Two kinds of file are taken:
  - siboot X's ("sibootx_switch"), from its other builds;
  - BariStore's ("baristore_switch"), which BariStore 1.1.3 on Open Minis and
    1.2.4 on rootshell make with Options › Switch to a-Shell. siboot X runs on
    BariStore's engine, so its pairing, Apple ID session, team, certificate
    key and anisette identity are the same files in the same formats; its
    app list (installed.json) is written again in siboot X's fields.

The file, UTF-8 JSON:
    {"sibootx_switch" | "baristore_switch": 1, "kdf": "pbkdf2-sha256",
     "iterations": N, "salt": b64(16 bytes), "nonce": b64(12 bytes),
     "data": b64(sealed)}
`sealed` is AES-256-GCM of the payload with AAD ("siboot X switch 1" or
"BariStore switch 1"), its 16-byte tag last; the key is PBKDF2-HMAC-SHA256
of the password's UTF-8, 32 bytes. The payload, UTF-8 JSON:
    {"from": "...", "version": "...", "made": unix seconds,
     "files": {name: b64(bytes)}}
IPAs stay behind: an app signed again needs its IPA again (or a new profile
only, while its certificate is the one siboot X signs with)."""

import base64
import hashlib
import json
import os
import re
import time

from . import ashell, crypto, state
from .log import line as log

FORMAT = 1
KINDS = {"sibootx_switch": b"siboot X switch 1", "baristore_switch": b"BariStore switch 1"}
KDF = "pbkdf2-sha256"
# Files are made with 600 000 rounds; one asking for far more would only
# hold siboot X up.
ITERATIONS = (100000, 5000000)
MOST = 32 << 20

WRONG = "Wrong password, or the file is damaged. Type the password exactly as you chose it."
NOT_ONE = "This isn't a switch file: siboot X takes the one another siboot X, or BariStore (Options › Switch to " \
          "a-Shell), makes."

# What may come in, and nothing else: the files siboot X keeps under the same
# names (the reset list in app.py) and the user's app icons.
EXACT = ("account.plist", "anisette-server", "team", "signing-key.der", "pairing.plist", "host-uuid",
         "device-port", "installed.json", "sources.json", "settings.json")
PATTERNS = (re.compile(r"anisette-[A-Za-z0-9._-]+\.plist"), re.compile(r"app-icons/[0-9a-f]{24}\.png"))

# BariStore's kinds of app, as siboot X's builds.
BARISTORE_KINDS = {"sidestore": "sidestore", "altstore": "altstore", "livecontainer+sidestore": "livecontainer"}


class SwitchError(Exception):
    pass


def allowed(name):
    return name in EXACT or any(p.fullmatch(name) for p in PATTERNS)


def key(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)


def _b64(v, length=None):
    if not isinstance(v, str):
        raise ValueError("not text")
    out = base64.b64decode(v, validate=True)
    if length is not None and len(out) != length:
        raise ValueError("wrong length")
    return out


def seal(payload, password, kind="sibootx_switch", iterations=600000):
    """A switch file's text (what another siboot X makes; the tests too)."""
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = crypto.AESGCM(key(password, salt, iterations)).encrypt(nonce, json.dumps(payload).encode(), KINDS[kind])
    return json.dumps({kind: FORMAT, "kdf": KDF, "iterations": iterations,
                       "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
                       "data": base64.b64encode(sealed).decode()})


def open_file(text, password):
    """(the payload, which kind of file) of a switch file, opened with its
    password."""
    try:
        env = json.loads(text)
    except ValueError:
        env = None
    kind = next((k for k in KINDS if isinstance(env, dict) and env.get(k) is not None), None)
    if kind is None:
        raise SwitchError(NOT_ONE)
    if env.get(kind) != FORMAT or env.get("kdf") != KDF:
        raise SwitchError("This switch file is from a newer version: update siboot X (Settings › Check for "
                          "updates) and try again.")
    iterations = env.get("iterations")
    try:
        if not isinstance(iterations, int) or isinstance(iterations, bool) or \
                not ITERATIONS[0] <= iterations <= ITERATIONS[1]:
            raise ValueError("iterations")
        salt, nonce, sealed = _b64(env.get("salt"), 16), _b64(env.get("nonce"), 12), _b64(env.get("data"))
    except ValueError:
        raise SwitchError("The file is damaged: make it again.")
    if not password:
        raise SwitchError("Enter the file's password.")
    try:
        plain = crypto.aes_gcm_open(key(password, salt, iterations), nonce, sealed, KINDS[kind])
    except ValueError:
        raise SwitchError(WRONG)
    try:
        payload = json.loads(plain.decode("utf-8"))
    except ValueError:
        payload = None
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        raise SwitchError("The file is damaged: make it again.")
    return payload, kind


def checked(payload, kind):
    """The files to put in place, {name: bytes}, every one known and every
    one siboot X reads checked first: nothing is changed for a file that would
    leave siboot X half set up. BariStore's app list is written again in
    siboot X's fields."""
    from .pairing import identity
    files, skipped = {}, []
    for name, value in payload["files"].items():
        if not isinstance(name, str) or not allowed(name):
            skipped.append(str(name))
            continue
        try:
            files[name] = _b64(value)
        except ValueError:
            raise SwitchError("The file is damaged (%s): make it again." % name)
    if skipped:
        log("switch: left out %s" % ", ".join(sorted(skipped)))
    if "pairing.plist" not in files and "account.plist" not in files:
        raise SwitchError("The file holds no pairing and no Apple ID: there's nothing to take over.")
    if "pairing.plist" in files and identity.PairingRecord.from_bytes(files["pairing.plist"]) is None:
        raise SwitchError("The pairing in the file can't be read.")
    if "account.plist" in files:
        try:
            account = _plist(files["account.plist"])
        except ValueError:
            account = None
        if not isinstance(account, dict) or not isinstance(account.get("email"), str) or not account["email"]:
            raise SwitchError("The Apple ID session in the file can't be read.")
    if "signing-key.der" in files:
        try:
            crypto.rsa_from_der(files["signing-key.der"])
        except (ValueError, TypeError):
            raise SwitchError("The certificate's key in the file can't be read.")
    for name, want in (("installed.json", list), ("sources.json", list), ("settings.json", dict)):
        if name in files:
            try:
                ok = isinstance(json.loads(files[name].decode("utf-8")), want)
            except ValueError:
                ok = False
            if not ok:
                raise SwitchError("The file is damaged (%s): make it again." % name)
    if "installed.json" in files:
        files["installed.json"] = _apps_here(json.loads(files["installed.json"].decode("utf-8")), kind)
    if "sources.json" in files:
        files["sources.json"] = _sources_here(json.loads(files["sources.json"].decode("utf-8")))
    return files


def _plist(data):
    import plistlib
    try:
        return plistlib.loads(data)
    except Exception as e:
        raise ValueError(str(e))


def _apps_here(entries, kind):
    """The app list in siboot X's fields, its IPA paths in siboot X's
    downloads (the IPAs stayed behind: refresh says so when one is needed)."""
    from . import catalog, install
    out = []
    for d in entries:
        if not isinstance(d, dict):
            continue
        if kind == "baristore_switch":
            text = lambda k: d.get(k) if isinstance(d.get(k), str) else ""
            number = lambda k: d.get(k) if isinstance(d.get(k), int) and not isinstance(d.get(k), bool) else 0
            e = install.Installed(
                bundle_id=text("bundle_id"), original_id=text("original_id"), name=text("name"),
                version=text("version"), build=BARISTORE_KINDS.get(text("kind"), ""), channel=text("channel"),
                ipa=text("ipa_path"), team=text("team"), cert_serial=text("cert_serial"), expires=number("expires"),
                installed_at=number("installed_at"), source_url=text("source_url"), origin=text("origin"),
                store_key=text("store_key"),
                options=install.Options(increased_memory=d.get("increased_memory") is not False,
                                        icon=text("custom_icon")))
        else:
            e = install.Installed(**d)
        if not e.bundle_id:
            continue
        if e.ipa:
            e.ipa = os.path.join(catalog.downloads_dir(), os.path.basename(e.ipa.replace("\\", "/")))
        out.append(e.json())
    return json.dumps(out, indent=2).encode()


def _sources_here(listed):
    """Sources as siboot X keeps them: their address and name, siboot X's
    built-in one left to itself."""
    from . import sources
    kept = [{"url": s["url"], "name": s.get("name") if isinstance(s.get("name"), str) else ""}
            for s in listed if isinstance(s, dict) and isinstance(s.get("url"), str)
            and s["url"].startswith(("https://", "http://")) and s["url"] != sources.BUILT_IN]
    return json.dumps(kept, indent=2).encode()


def forget_current():
    """siboot X's own files the switch replaces (the reset list): whatever was
    set up here before is gone, the downloads stay."""
    from . import enterprise, icons
    for name in EXACT + ("signing-key.previous.der", "anisette-choice", "host.plist", "lc-apps.json"):
        try:
            os.remove(state.path(name))
        except OSError:
            pass
    try:
        for name in os.listdir(state.home()):
            if name.startswith("anisette-"):
                os.remove(state.path(name))
    except OSError:
        pass
    state.remove_tree(icons.custom_dir())
    enterprise.forget()


def put_in_place(files):
    """Writes the files (after `forget_current`); settings merged into
    siboot X's own (only what siboot X knows)."""
    os.makedirs(state.home(), exist_ok=True)
    for name, data in files.items():
        if name == "settings.json":
            continue
        state.write_private(state.path(name), data)
    if "settings.json" in files:
        state.save_settings(json.loads(files["settings.json"].decode("utf-8")))


def found():
    """Switch files saved where a-Shell sees them: its folder in the Files
    app (On My iPhone › a-Shell, or a-Shell mini) and siboot X's folder in
    it, newest first."""
    docs = os.path.dirname(state.home())
    out = []
    for folder in (docs, state.exports()):
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            if not (name.startswith(("sibootX-Switch", "BariStore-Switch")) and name.endswith(".json")):
                continue
            path = os.path.join(folder, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if 0 < st.st_size <= MOST:
                where = ashell.app_name() + ("" if folder == docs else " › siboot X")
                out.append({"name": name, "where": where, "path": path, "made": int(st.st_mtime)})
    out.sort(key=lambda f: -f["made"])
    return out


def read_found(path):
    """The text of a file `found` listed (only those)."""
    if path not in {f["path"] for f in found()}:
        raise SwitchError("That file is no longer there.")
    with open(path, "rb") as f:
        return f.read(MOST + 1).decode("utf-8", "replace")


def summary(payload, kind, files):
    """(where it came from, what came, when it was made), for the log and
    the page."""
    from .pairing import identity
    parts = []
    record = identity.PairingRecord.from_bytes(files["pairing.plist"]) if "pairing.plist" in files else None
    if record is not None:
        parts.append("paired with %s" % (record.peer.name or "this iPhone"))
    if "account.plist" in files:
        parts.append("signed in as %s" % _plist(files["account.plist"])["email"])
    n = len(json.loads(files["installed.json"].decode("utf-8"))) if "installed.json" in files else 0
    parts.append("%d app%s" % (n, "" if n == 1 else "s"))
    names = {"minis": "Open Minis", "rootshell": "rootshell", "ish": "iSH", "ashell": "a-Shell"}
    where = names.get(payload.get("from"))
    origin = ("BariStore" if kind == "baristore_switch" else "siboot X") + (" on " + where if where else "")
    made = payload.get("made")
    when = time.strftime(" (%d %b %Y %H:%M)", time.localtime(made)) if isinstance(made, int) else ""
    return origin, ", ".join(parts), when
