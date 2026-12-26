"""The `sibootx` command in a-Shell.

    sibootx                open siboot X
    sibootx refresh        refresh the apps siboot X installed
    sibootx refresh ID     refresh one (its bundle ID)
    sibootx openjit APP    open APP with JIT
    sibootx openjit lc APP open an app inside LiveContainer with JIT
    sibootx install IPA    sign and install an IPA (a link or a file)
    sibootx install IPA --lc
                           install it into LiveContainer
    sibootx expiry         when the apps expire (--json: as JSON)
    sibootx update         update siboot X
    sibootx log            print the log
    sibootx --version

siboot X runs in the a-Shell window it was started in and shows its page in
that window's own browser (`internalbrowser`): a-Shell keeps running only
while it's in front, or while a Picture in Picture it plays is shown
(pairing), and Safari would leave it in the background with nothing playing.
Typed in that window while it runs: `quit` quits, `log` prints the log,
`refresh` refreshes; an empty line does nothing. `sibootx` typed in another
window finds the running one and shows its page there, and `sibootx refresh`
(a Shortcut's Execute Command, README) has it refresh, or refreshes without
the page when none runs, answering in one line as BariStore's `baristore
refresh` does. As BariStore does, siboot X makes its page's listener again
when iOS took it (web.py), and starts again into a new build after an update,
at the same address (the page reloads by itself)."""

import os
import queue
import shlex
import socket
import sys
import textwrap
import threading
import time

from . import VERSION, ashell, held, state
from .log import line as log

UPDATED = 75        # main()'s answer when siboot X is to start again into a new build

USAGE = """sibootx          open siboot X
sibootx refresh  refresh your apps
sibootx refresh BUNDLE-ID
                 refresh one app
sibootx openjit APP [script]
                 open APP with JIT
                 (its bundle id)
sibootx openjit lc APP [script]
                 open APP with JIT
                 in LiveContainer
                 (its identifier)
sibootx install IPA [--lc]
                 install an IPA
                 (an https link or
                 a file), or into
                 LiveContainer
sibootx expiry [--json]
                 when apps expire
sibootx update   update siboot X
sibootx log      print the log
sibootx --version"""

BOLD, DIM, GREEN, RED, CYAN = "1", "2", "32", "31", "36"
# Terminal lines are 34 columns at most: the smallest iPhone upright.
COLUMNS = 34


def say(text=""):
    """A line for the terminal; never fails (a closed window)."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


def style(code, text):
    return "\x1b[%sm%s\x1b[0m" % (code, text)


def lines(text, how=None):
    for line in textwrap.wrap(text, COLUMNS) or [""]:
        say(style(how, line) if how else line)


# What to set once, before the first start: lines of 34 columns at most. The
# README says the same in more words.
def checklist(app=None):
    app = app or ashell.app_name()
    keep = textwrap.wrap("Keep %s open while siboot X works. While you pair, a Picture in Picture keeps "
                         "it running and shows the code." % app, COLUMNS - 3)
    return ["Before you start:",
            "",
            "1. Developer Mode: On",
            "   Settings › Privacy & Security",
            "   (not there? it shows once",
            "   siboot X starts pairing)",
            "2. Loopback: On, on Wi-Fi",
            "   (in WireGuard:",
            "   siboot X shows how)",
            "3. Local Network: Allow",
            "   (when %s asks)" % app] + ["4. " + keep[0]] + ["   " + l for l in keep[1:]]


def read_line():
    """A line typed in the window, None at the input's end."""
    try:
        line = sys.stdin.readline()
    except (OSError, ValueError, KeyboardInterrupt):
        return None
    return line if line else None


def first_start():
    """The checklist, the first time siboot X starts, until Return."""
    seen = state.path("welcomed")
    if os.path.exists(seen):
        return
    for i, line in enumerate(checklist()):
        say(style(BOLD + ";" + CYAN, line) if i == 0 else line)
    say()
    say(style(BOLD, "Press Return to open siboot X."))
    read_line()
    try:
        state.write_private(seen, b"")
    except OSError:
        pass
    say()


def local_network_first():
    """Before the first pairing: pairing announces siboot X on the local
    network, which iOS lets a-Shell do only once the user allowed it, and
    asks that only while a-Shell is in front. So, unpaired and on Wi-Fi, one
    mDNS question to this iPhone's own Wi-Fi address makes iOS ask now;
    refused, the window says where to allow it and waits for Return
    (BariStore's way)."""
    from .pairing import flow, netinfo
    if flow.load_record() is not None:
        return
    wifi = (netinfo.discover().get("wifi") or {}).get("addr")
    if not wifi:
        return
    if _ask_local_network(wifi):
        return
    say(style(BOLD + ";" + CYAN, "Local Network"))
    lines("Pairing needs it: tap Allow, or turn it on in Settings › Privacy & Security › Local Network.")
    say()
    say(style(BOLD, "Then press Return."))
    read_line()
    if _ask_local_network(wifi):
        log("pair: Local Network allowed")
    else:
        say(style(RED, "! Still off: pairing can't work."))
    say()


def _ask_local_network(addr):
    from .pairing import mdns
    question = mdns.header(0, flags=0, questions=1) + mdns.name("_remotepairing._tcp.local") + b"\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(question, (addr, mdns.PORT))
        return True
    except OSError as e:
        log("pair: no Local Network access yet (%s)" % e)
        return False
    finally:
        s.close()


class Running:
    """Where siboot X answers: "<port> <key>" in ~/Documents/.sibootx/running,
    kept from one run to the next (while the port is free), so a page left
    open, or restored by a-Shell after iOS ended it, finds the next run."""

    def __init__(self, port, key):
        self.port, self.key = port, key

    @classmethod
    def load(cls):
        parts = state.read_text("running").split()
        try:
            return cls(int(parts[0]), parts[1]) if len(parts) == 2 and len(parts[1]) == 32 else None
        except ValueError:
            return None

    def save(self):
        try:
            state.write_private(state.path("running"), "%d %s" % (self.port, self.key))
        except OSError:
            pass

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def ask(self, path, body=None, timeout=8):
        """The running siboot X's answer (JSON) to a GET, or to a POST of
        `body`; None when it doesn't answer."""
        from . import http
        try:
            client = http.Client(timeout=timeout, fresh=True)
            r = client.get(self.url() + path) if body is None else client.request("POST", self.url() + path,
                                                                                   json=body)
            return r.json() if r.ok else None
        except Exception:
            return None

    def answers(self):
        """Whether a siboot X answers here (one running in another window)."""
        from . import http
        try:
            r = http.Client(timeout=4, fresh=True).get(self.url() + "api/ping")
            return r.ok and (r.json() or {}).get("sibootx") is True
        except Exception:
            return None


def free_port(saved):
    """A port nothing on the iPhone listens on: the last one while it's free,
    so a page left open finds siboot X again."""
    def taken(p):
        # Bound as the page's server binds (SO_REUSEADDR): the last run's
        # closed connections on that port don't make it taken.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return False
        except OSError:
            return True
        finally:
            s.close()

    if saved and not taken(saved):
        return saved
    while True:
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and not taken(p):
            return p


def show_page(url):
    from . import fullscreen
    if fullscreen.view().on:
        return          # in siboot X's own view already (Full screen)
    if not ashell.show_page(url):
        say("Open this address in a browser:")
        say(url)


def open_page(running, restarted, kept, window):
    """The page as siboot X starts: kept in siboot X's own view across an update (it reloads by itself), else in
    the own view with Full screen on (Settings › Appearance), else in a-Shell's browser."""
    from . import fullscreen
    v = fullscreen.view()
    if restarted:
        v.adopt(kept.pop("fullscreen", None))
        return
    settings = state.settings()
    if settings.get("full_screen") is True and v.present(running.url() + "?view=own", window, settings["theme"]):
        return
    show_page(running.url())


def leave_group_folder():
    """A command a Shortcut runs starts in a-Shell's shared App Group folder:
    the window then stays there after siboot X. Documents instead, where the
    terminal starts."""
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            os.chdir(os.path.dirname(state.home()))
    except OSError:
        pass


def main(argv, restarted=False, kept=None):
    os.makedirs(state.home(), exist_ok=True)
    leave_group_folder()
    command = argv[0] if argv else None
    if command in ("--version", "-V"):
        say("siboot X %s" % VERSION)
        return 0
    known = {None: 1, "update": 1, "log": 1, "refresh": 2, "openjit": 4 if argv[1:2] == ["lc"] else 3,
             "install": 3, "expiry": 2}
    if command in ("-h", "--help", "help") or command not in known or len(argv) > known[command] or \
            (command == "openjit" and len(argv) < (3 if argv[1:2] == ["lc"] else 2)) or \
            (command == "install" and install_args(argv[1:]) is None) or \
            (command == "expiry" and argv[1:] not in ([], ["--json"])):
        say(USAGE)
        return 0 if command in ("-h", "--help", "help") else 2
    if command == "log":
        text = state.read_text("sibootx.log").rstrip()
        say(text or "siboot X hasn't run yet.")
        return 0
    if command == "expiry":
        return print_expiry(len(argv) > 1)
    running = Running.load()
    there = running if running and running.answers() else None
    if command == "refresh":
        only = argv[1] if len(argv) > 1 else None
        return refresh_there(there, only) if there else refresh(only)
    if command == "openjit" and argv[1] == "lc":
        return open_jit_lc(argv[2], argv[3] if len(argv) > 3 else None, there)
    if command == "openjit":
        return open_jit(argv[1], argv[2] if len(argv) > 2 else None, there)
    if command == "install":
        target, lc = install_args(argv[1:])
        return install_ipa(target, lc, there)
    if command == "update":
        if there:
            say(style(BOLD, "siboot X is running: update it"))
            say(style(BOLD, "from About › Check for updates."))
            show_page(there.url())
            return 0
        return update()
    if there and not restarted:
        say(style(BOLD, "siboot X is running already."))
        show_page(there.url())
        return 0
    return serve(running, restarted, {} if kept is None else kept)


def print_expiry(as_json=False):
    """`sibootx expiry`: the apps siboot X installed, soonest to expire first, for a Shortcut too."""
    from . import expiry, install
    entries, now = expiry.listed(install.installed()), int(time.time())
    if as_json:
        say(expiry.as_json(entries, now))
    for e in [] if as_json else entries:
        say("%s: %s" % (one_line(e.name), expiry.left(e.expires, now)))
    if not entries and not as_json:
        say("No apps.")
    return 0


def one_line(text):
    return " ".join(str(text).split())


def ended(task, failing, asked=None):
    """The answer of a task the command followed, in one plain line (a
    Shortcut gets the command's output, as BariStore's); whether it went
    well."""
    error = task.get("error") or ""
    if asked:
        say("%s: %s needs an answer on siboot X's page. Open siboot X and try there." % (failing, asked))
    elif error:
        error = one_line(error)
        say("%s: %s" % (failing, error[:1].lower() + error[1:]))
    else:
        say(one_line(task.get("result") or "Done."))
    return not error and not asked


def follow_here(app, failing):
    """A task of a siboot X without the page (none ran): its answer. A question
    it asks (a certificate to revoke, a download to confirm) needs the page:
    it's answered with Cancel and said."""
    import time
    asked = None
    while True:
        time.sleep(0.3)
        snapshot = app.snapshot()
        q = snapshot.get("question")
        if q:
            asked = q.get("title") or "A question"
            app.answer(q["id"], None)
        task = snapshot.get("task")
        if task and not task.get("running"):
            return 0 if ended(task, failing, asked) else 1


def follow_there(r, request, failing):
    """A task of the running siboot X: started there, its answer here; its page
    shows a question it asks."""
    import time
    if (r.ask("api/ping") or {}).get("busy"):
        say("%s: siboot X is busy with something else." % failing)
        return 1
    if (r.ask("api/action", request) or {}).get("ok") is not True:
        say("%s: siboot X didn't answer." % failing)
        return 1
    lost, asked = 0, False
    while True:
        time.sleep(0.5)
        snapshot = r.ask("api/state")
        if snapshot is None:
            lost += 1
            if lost == 10:
                say("%s: siboot X stopped answering." % failing)
                return 1
            continue
        lost = 0
        if snapshot.get("question") and not asked:
            asked = True
            show_page(r.url())
        task = snapshot.get("task")
        if task and not task.get("running"):
            return 0 if ended(task, failing) else 1


def refresh(only=None):
    """`sibootx refresh [bundle ID]` with no siboot X running: every app (or
    that one) refreshed, without the page (the Refresh all Shortcut; in the
    background too, where a-Shell gives the output to Shortcuts). Mobile
    Data Mode isn't offered (`headless`): on mobile data alone, it says so."""
    from . import app as app_mod
    log("siboot X %s refreshing %s, without the page" % (VERSION, only or "every app"))
    held.start()
    loopback(True)
    try:
        app = app_mod.App()
        app.headless = True
        if not app.spawn_task("apps", "Refreshing", lambda a: a.refresh(only)):
            say("Can't refresh: siboot X is busy.")
            return 1
        return follow_here(app, "Can't refresh")
    finally:
        loopback(False)


def refresh_there(r, only=None):
    """`sibootx refresh [bundle ID]` while siboot X runs: that one refreshes."""
    return follow_there(r, {"action": "refresh", "bundle_id": only} if only else {"action": "refresh"},
                        "Can't refresh")


def loopback(on):
    """siboot X's WireGuard server (device/wireguard.py) while siboot X runs:
    on with siboot X, off as it quits or updates, so the next build can take
    the port. Not with a stand-in iPhone (SIBOOTX_DEVICE: tests)."""
    from .device import session, wireguard
    if not on:
        wireguard.stop()
    elif not session.override_endpoint():
        wireguard.start()


def open_jit(name, script, there):
    """`sibootx openjit APP [script]`: a Shortcut on the Home Screen opens an
    app with JIT, through the running siboot X or here. Here, an app that is
    served (an emulator's JIT requests) is served until it detaches or quits,
    before the command ends."""
    from . import app as app_mod
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(USAGE)
        return 2
    bundle_id, shown = app_mod.jit_target(name)
    failing = "Can't open %s with JIT" % shown
    if there:
        return follow_there(there, {"action": "jit", "bundle_id": bundle_id, "name": shown, "script": script or ""},
                            failing)
    held.start()
    loopback(True)
    try:
        app = app_mod.App()
        app.headless = True               # no page: Mobile Data Mode isn't offered
        if not app.spawn_task("jit", "JIT for %s" % shown, lambda a: a.enable_jit(bundle_id, shown, script)):
            say("%s: siboot X is busy." % failing)
            return 1
        code = follow_here(app, failing)
        for t in jit.serving():
            t.join()
        return code
    finally:
        loopback(False)


def open_jit_lc(bundle_id, script, there):
    """`sibootx openjit lc APP [script]`: an app inside LiveContainer, by its
    identifier (Tools › JIT › In LiveContainer), opened with JIT at once: no
    page, no LiveContainer screen."""
    from . import app as app_mod, lcapps
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(USAGE)
        return 2
    bundle_id = bundle_id.strip()
    shown = lcapps.name_of(bundle_id)
    failing = "Can't open %s with JIT" % shown
    if there:
        return follow_there(there, {"action": "jit", "lc": True, "bundle_id": bundle_id, "name": shown,
                                    "script": script or ""}, failing)
    held.start()
    loopback(True)
    try:
        app = app_mod.App()
        app.headless = True               # no page: Mobile Data Mode isn't offered
        if not app.spawn_task("jit", "JIT for %s" % shown, lambda a: a.enable_jit_lc(bundle_id, script)):
            say("%s: siboot X is busy." % failing)
            return 1
        code = follow_here(app, failing)
        for t in jit.serving():
            t.join()
        return code
    finally:
        loopback(False)


def install_args(args):
    """`sibootx install IPA [--lc]`'s words: (the IPA, into LiveContainer), or
    None when they aren't that."""
    lc = "--lc" in args
    rest = [a for a in args if a != "--lc"]
    if len(rest) != 1 or args.count("--lc") > 1 or not rest[0].strip() or rest[0].startswith("-"):
        return None
    return rest[0].strip(), lc


def is_link(target):
    return target.lower().startswith(("https://", "http://"))


def install_ipa(target, lc, there):
    """`sibootx install IPA [--lc]`: an IPA, by its link or a file, signed
    and installed as the Install tab's Custom (the options it keeps), or
    handed to LiveContainer (`--lc`): a link LiveContainer downloads itself, a
    file siboot X serves it. Through the running siboot X when there is one
    (its page shows what it asks), else here without the page. A file handed
    to LiveContainer needs the running siboot X: its page's Picture in
    Picture keeps a-Shell running while LiveContainer takes the file."""
    from . import app as app_mod
    failing = "Can't install"
    if not is_link(target):
        target = os.path.abspath(os.path.expanduser(target))
        if not os.path.isfile(target):
            say("%s: there's no file at %s." % (failing, target))
            return 1
    if lc and is_link(target):
        request, here = {"action": "lc_install_link", "url": target}, lambda a: a.lc_install_link(target)
        title = "Install to LiveContainer"
    elif is_link(target):
        request, here = {"action": "custom_link", "url": target}, lambda a: a.custom_from_link(target)
        title = "Downloading the IPA"
    else:
        request, here = {"action": "custom_path", "path": target}, lambda a: a.custom_from_path(target)
        title = "Reading the IPA"
    if there:
        code = follow_there(there, request, failing)
        if code or (lc and is_link(target)):
            return code
        if lc:
            return follow_there(there, {"action": "lc_install_local", "name": "IPA"}, failing)
        return install_there(there, failing)
    if lc and not is_link(target):
        say("%s: a file goes to LiveContainer through siboot X's page. Type sibootx, then this again in "
            "another window." % failing)
        return 1
    log("siboot X %s installing %s, without the page" % (VERSION, target))
    held.start()
    loopback(True)
    try:
        app = app_mod.App()
        app.headless = True               # no page: Mobile Data Mode isn't offered
        if not app.spawn_task("lc" if lc else "install", title, here):
            say("%s: siboot X is busy." % failing)
            return 1
        code = follow_here(app, failing)
        if code or lc:
            return code
        try:
            app.start_install()
        except app_mod.Failure as e:
            say("%s: %s" % (failing, one_line(e)))
            return 1
        return follow_install(app.snapshot, lambda q: app.answer(q["id"], None), failing, cancels=True)
    finally:
        loopback(False)


def install_there(r, failing):
    """The running siboot X's install of the IPA it was given, followed here."""
    reply = r.ask("api/action", {"action": "install"}) or {}
    if reply.get("ok") is not True:
        say("%s: %s" % (failing, one_line(reply.get("message") or "siboot X didn't answer.")))
        return 1
    lost = [0]

    def snapshot():
        while True:
            snap = r.ask("api/state")
            if snap is not None:
                lost[0] = 0
                return snap
            lost[0] += 1
            if lost[0] >= 10:
                return None
            time.sleep(0.5)
    return follow_install(snapshot, lambda q: show_page(r.url()), failing)


def follow_install(snapshot, asked, failing, cancels=False):
    """An install (the Install tab's run) until it ends: its answer in plain
    lines. A question it asks goes to `asked` once: here it's answered with
    Cancel (it needs the page: `cancels`), there the page is shown."""
    seen, title = set(), None
    while True:
        time.sleep(0.5)
        snap = snapshot()
        if snap is None:
            say("%s: siboot X stopped answering." % failing)
            return 1
        q = snap.get("question")
        if q and q.get("id") not in seen:
            seen.add(q.get("id"))
            title = q.get("title") or "A question"
            asked(q)
        run = snap.get("run") or {}
        if run.get("running"):
            continue
        if run.get("error") and cancels and title:
            say("%s: %s needs an answer on siboot X's page. Open siboot X and try there." % (failing, title))
            return 1
        if run.get("error"):
            error = one_line(run["error"])
            say("%s: %s" % (failing, error[:1].lower() + error[1:]))
            return 1
        done = run.get("done")
        if not done:
            say("%s: the install stopped." % failing)
            return 1
        say(one_line(done.get("title") or "Installed."))
        for note in done.get("notes") or []:
            say(one_line(note))
        if done.get("trust"):
            say("Last step: trust it in Settings › General › VPN & Device Management.")
        return 0


def update():
    from . import update as updater
    try:
        version = updater.run(lambda step: say(step))
    except RuntimeError as e:
        say(style(RED, "! %s" % e))
        return 1
    if version is None:
        say("siboot X %s is the newest." % VERSION)
    else:
        say(style(GREEN, "✓") + " " + style(BOLD, "Updated to %s." % version))
        say("Type sibootx to open it.")
    return 0


def refresh_typed(app, running, parts):
    """`refresh` (or `sibootx refresh`, with a bundle ID or not) typed in
    siboot X's window: the page's refresh, its answer said here at its end
    (siboot 2.1.0)."""
    from .app import BUSY
    args = parts[2:] if parts[0] == "sibootx" else parts[1:]
    only = args[0] if args else None
    if not app.spawn_task("apps", "Refreshing", lambda x: x.refresh(only)):
        say("Can't refresh: %s" % BUSY)
        return

    def wait():
        import time
        while True:
            time.sleep(0.5)
            snap = app.snapshot()
            if snap.get("question"):
                show_page(running.url())
            task = snap.get("task")
            if task and not task.get("running"):
                ended(task, "Can't refresh")
                return

    threading.Thread(target=wait, daemon=True, name="refresh").start()


def read_lines(typed):
    """The window's lines into `typed`, then None at the input's end."""
    while True:
        line = read_line()
        typed.put(line)
        if line is None:
            return


def serve(saved, restarted, kept):
    """siboot X: serves its page until it's quit (Settings › Quit siboot X, quit
    or Ctrl-C in its window) or updated (then main() answers UPDATED). The
    window's lines come from one reader kept across builds (launcher.py): a
    reader of the build before would take a Return meant for this one."""
    from . import app as app_mod
    from . import web
    if not restarted:
        say(style(BOLD, "siboot X %s" % VERSION))
        say(style(DIM, "by iamgasgass"))
        say()
        first_start()
        local_network_first()
    port = free_port(saved.port if saved else None)
    running = Running(port, saved.key if saved else os.urandom(16).hex())
    held.start()
    loopback(True)
    app = app_mod.App()
    events = queue.Queue()
    app.on_updated = lambda: events.put("updated")
    server = web.Web(app, port, running.key, lambda: events.put("quit"))
    from . import fullscreen
    server.window = fullscreen.context()        # this command's a-Shell window: the own view goes over it
    try:
        server.start()
    except OSError as e:
        loopback(False)
        say("siboot X can't serve its page on port %d: %s" % (port, e))
        return 1
    running.save()
    threading.Thread(target=server.watch, daemon=True, name="watch").start()
    from . import doctor
    from .pairing import imported
    imported.name()         # an imported pairing file's name stays out of the log
    log(doctor.device_line())
    log("siboot X %s %s on port %d" % (VERSION, "started again" if restarted else "starting", port))
    open_page(running, restarted, kept, server.window)
    if not restarted:
        say(style(GREEN, "▶") + " " + style(BOLD, "siboot X runs in this window."))
        say(style(DIM, "Type quit to close it, log for"))
        say(style(DIM, "its log, refresh to refresh your"))
        say(style(DIM, "apps."))
    app.refresh_catalog()

    typed = kept.get("lines")
    if typed is None:
        typed = kept["lines"] = queue.Queue()
        threading.Thread(target=read_lines, args=(typed,), daemon=True, name="stdin").start()
    try:
        while True:
            try:
                event = events.get(timeout=0.3)
                break
            except queue.Empty:
                pass
            try:
                line = typed.get_nowait()
            except queue.Empty:
                continue
            # "quit" quits, "log" prints the log, "refresh" refreshes, other
            # words get a hint; an empty line and the input's end do nothing
            # (a Shortcut's Execute Command can send one: BariStore 1.2.4-alpha.1).
            if line is None or not line.strip():
                continue
            word = line.strip()
            parts = word.split()
            if word in ("q", "quit", "exit"):
                event = "quit"
                break
            if word in ("log", "sibootx log"):
                say(state.read_text("sibootx.log").rstrip())
            elif parts[:1] == ["refresh"] or parts[:2] == ["sibootx", "refresh"]:
                refresh_typed(app, running, parts)
            elif parts[:1] == ["install"] or parts[:2] == ["sibootx", "install"]:
                # `install IPA [--lc]` typed here: as from another window, its answer said here at its end.
                try:
                    words_typed = shlex.split(word)      # a file's path in quotes may have spaces
                except ValueError:
                    words_typed = parts
                asked = install_args(words_typed[2:] if words_typed[0] == "sibootx" else words_typed[1:])
                if asked is None:
                    lines("install IPA installs an IPA (an https link or a file); install IPA --lc puts it in "
                          "LiveContainer.")
                else:
                    threading.Thread(target=install_ipa, args=(asked[0], asked[1], running), daemon=True,
                                     name="install").start()
            else:
                lines("siboot X runs here: quit closes it, log prints its log, refresh refreshes your apps, "
                      "install IPA installs one.")
    except KeyboardInterrupt:
        event = "quit"
    server.stop()
    app.drop_session()
    loopback(False)
    held.stop()
    if event == "updated":
        kept["fullscreen"] = fullscreen.view().hand_over()      # the next build keeps showing the page in it
    else:
        fullscreen.view().close()                               # the terminal comes back in front
    if event == "updated":
        say(style(GREEN, "✓") + " siboot X updated; starting it.")
        return UPDATED
    log("quit")
    say("siboot X closed. Type sibootx to open it again.")
    return 0
