"""Where siboot X keeps its files, its settings, and how secrets are written.

a-Shell's $HOME is the app's container and can't be written; its Documents
folder can (the terminal starts there). Everything lives in
~/Documents/.sibootx, which the Files app doesn't show; what the user should
see (exports) goes to ~/Documents/sibootx."""

import json
import os
import re
import threading


def home():
    """`$SIBOOTX_HOME`, else ~/Documents/.sibootx (a-Shell), else ~/.sibootx."""
    if os.environ.get("SIBOOTX_HOME"):
        return os.environ["SIBOOTX_HOME"]
    base = os.path.expanduser("~")
    docs = os.path.join(base, "Documents")
    return os.path.join(docs if os.path.isdir(docs) else base, ".sibootx")


def path(name):
    return os.path.join(home(), name)


def exports():
    """A folder the Files app shows (On My iPhone › a-Shell › sibootx): what
    the user saves when the page can't hand a file over."""
    d = os.path.join(os.path.dirname(home()), "sibootx")
    os.makedirs(d, exist_ok=True)
    return d


def remove_tree(path):
    """Deletes a folder and everything in it, one name at a time. Not
    shutil.rmtree: in a-Shell it never answered and the whole program stopped
    (BariStore 1.2.4-alpha.1); its dir_fd calls (openat, unlinkat, fdopendir)
    are what nothing else here does."""
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            p = os.path.join(root, name)
            try:
                if name in dirs and not os.path.islink(p):
                    os.rmdir(p)
                else:
                    os.remove(p)
            except OSError:
                pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def write_private(target, data):
    """Writes `data` whole or not at all (pairing records, sessions, keys):
    to a file beside it, then in its place, readable by this user only."""
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    # Its own file beside it for each writer: two threads writing the same
    # file (the device search noting an iPhone while a task does) each
    # replace it whole instead of one renaming the other's half-written one.
    tmp = "%s.%d-%d.tmp" % (target, os.getpid(), threading.get_ident())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, (bytes, bytearray)) else data.encode())
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, target)


def read_text(name, default=""):
    try:
        with open(path(name), encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return default


# What settings.json may hold, with the defaults (BariStore's state.settings):
# the page's theme ("system", "light", "dark") and its black background
# (OLED), the install defaults (Increased Memory Limit on where it's safe, as
# siboot X always did), the anisette server chosen ("" = Auto) and
# the one to go back to from this iPhone's own engine, the ones the user added, and the JIT script chosen for each app.
# main_profile: Use main profile, one App ID for an app and its extensions (BariStore 1.3.4, issues 26-28).
# quick_refresh: a refresh renews profiles only where it can (AltStore's, SideStore's, BariStore 1.5.3's);
# full_screen: the page in a view of its own over a-Shell, without a-Shell's bar (BariStore 1.5's own view).
# pause_vpn: an install through the backup connection waits before the sign-in and before installing, for a VPN Apple
# is only reached through; store_sign_in: SideStore and AltStore open signed in, store_password: with the password where
# a token isn't enough (courier.py); anisette_client: what this iPhone's own anisette engine says it is
# (apple/clientconfig.py), keep_anisette_client: a reset of adi.pb leaves it; color, color2: the page's main and secondary color, six hex digits ("" = garnet).
DEFAULTS = {"theme": "system", "oled": False, "increased_memory": True, "remove_extensions": False,
            "main_profile": True, "anisette": "", "anisette_before": "", "anisette_servers": [], "jit_scripts": {},
            "quick_refresh": True, "full_screen": False, "direct_connection": True, "pause_vpn": False,
            "color": "", "color2": "", "store_sign_in": True, "store_password": False, "anisette_client": {},
            "keep_anisette_client": True}

_settings_lock = threading.Lock()


def _merge(into, patch):
    """Known keys of `patch` with the same type replace the saved ones."""
    if isinstance(patch, dict):
        for k, v in patch.items():
            if k in into and type(into[k]) is type(v):
                into[k] = v


def settings():
    s = json.loads(json.dumps(DEFAULTS))
    try:
        with open(path("settings.json"), "rb") as f:
            _merge(s, json.load(f))
    except (OSError, ValueError):
        pass
    if s["theme"] not in ("system", "light", "dark"):
        s["theme"] = "system"
    for k in ("color", "color2"):
        if not re.fullmatch(r"[0-9A-Fa-f]{6}", s[k]):
            s[k] = ""
    return s


def save_settings(patch):
    with _settings_lock:
        s = settings()
        _merge(s, patch)
        write_private(path("settings.json"), json.dumps(s))
    return s
