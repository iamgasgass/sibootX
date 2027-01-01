"""siboot X's page, in a-Shell's own browser: siboot X serves it on this iPhone's
loopback and opens it there (main.py).

The page reads siboot X's state (`api/state`), sends what's tapped
(`api/action`), uploads an IPA picked from Files (`api/upload`), and reads
the log (`api/log`). Its art is iLoader X's (`assets/`).

How the page is kept to this iPhone, and to itself:

* Every path starts with 128 random bits, kept from run to run (the key).
  Any app on the iPhone, and any website open in Safari, can reach a
  loopback port, but none can guess the key.
* The listener takes connections on 127.0.0.1 alone, and the Host header
  must name the loopback and this port: no DNS rebinding.
* A POST must come from this page's own origin when the browser names one,
  and an action must be JSON, so a form on another site can't send one.
* The page loads its scripts from nowhere else, can't be framed and sends no
  referrer: its address carries the key. Pictures may come from the
  sources' own https addresses (their apps' icons).
* What's typed (an Apple ID's password, a code) goes to the question that
  asked for it and no further: it's never part of the state sent back.

iOS takes a suspended app's sockets: a listener that stops answering is made
again on the same port (`Web.watch`, BariStore's), and the page, which keeps
polling, goes on by itself.

a-Shell's browser opens no other app and offers no share sheet or
clipboard to the page: siboot X does those for it (`openurl`, the Files
app's siboot X folder, `pbcopy`; ashell.py)."""

import base64
import binascii
import json
import os
import pkgutil
import re
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import app as app_mod
from . import ashell, catalog, fullscreen, location, maps, routes, sounds, state, switch
from .apple import anisette
from .device import direct, wireguard
from .log import line as log

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data: blob: https:; media-src 'self' blob: mediastream:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
# iLoader X's art.
ART = ("SibootLogo", "AppLogo", "SideStoreLogo", "LiveContainerLogo", "MadeiraLogo", "AltStoreLogo", "AppsLogo",
       "CertsLogo", "EntitlementsLogo", "JITLogo", "PairingLogo", "SourcesLogo", "DownloadsLogo", "DevicesLogo", "SideBySideLogo", "ProfilesLogo",
       "PortalLogo", "LocationLogo")
HEAD_WAIT = 15      # a request's head must come this soon (browsers open connections ahead of need)
BODY_WAIT = 60      # an upload that sends nothing for this long has stopped
PIECE = 4 << 20
# Links the page may hand to iOS (`open_url`): the apps siboot X installs and
# hands over to, Settings' Shortcuts and web pages (About's credits, the
# App Store).
OPENABLE = ("iloaderx://", "sidestore://", "livecontainer://", "altstore-classic://", "shortcuts://",
            "https://")
# What the page may save in the Files app's siboot X folder.
SAVABLE = (".plist", ".p12", ".mobileprovision", ".ics")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # a-Shell's browser drops a request it no longer needs (a poll cut
        # short when a-Shell goes to the background): no traceback for that.
        import sys
        e = sys.exc_info()[1]
        if not isinstance(e, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout,
                              TimeoutError)):
            log("web: %s" % e)


def percent_decode(text):
    """`%XX` decoded (a `+` stays a `+`: SideStore encodes base64's)."""
    out, b, i = bytearray(), text.encode("utf-8", "replace"), 0
    hexdigits = b"0123456789abcdefABCDEF"
    while i < len(b):
        if b[i] == 0x25 and i + 2 < len(b) and b[i + 1] in hexdigits and b[i + 2] in hexdigits:
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return bytes(out)


def certificate_link(query):
    """The .p12 and password in SideStore's callback, `data=<base64,
    percent-encoded>&password=<as it is>`: the password comes last and may
    hold an `&`. None when there's no certificate in it."""
    at = query.find("password=")
    if at >= 0 and (at == 0 or query[at - 1] == "&"):
        fields, password = query[:at], query[at + len("password="):]
    else:
        fields, password = query, ""
    data = next((f[len("data="):] for f in fields.split("&") if f.startswith("data=")), None)
    if data is None:
        return None
    try:
        text = "".join(percent_decode(data).decode("utf-8").split())
    except UnicodeDecodeError:
        return None
    p12 = None
    for attempt in (lambda: base64.b64decode(text, validate=True),
                    lambda: base64.b64decode(text.rstrip("=") + "=" * (-len(text.rstrip("=")) % 4), validate=True),
                    lambda: base64.urlsafe_b64decode(text)):
        try:
            p12 = attempt()
            break
        except (binascii.Error, ValueError):
            continue
    if p12 is None or not 64 < len(p12) < 64 * 1024:
        return None
    return p12, percent_decode(password).decode("utf-8", "replace")


CERTIFICATE_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>siboot X</title>
<style>body{font:17px -apple-system,system-ui,sans-serif;margin:0;padding:48px 24px;text-align:center;
color:#111;background:#f2f2f7}@media(prefers-color-scheme:dark){body{color:#eee;background:#000}}
h1{font-size:22px}a{color:#2669ed}</style></head><body><h1>siboot X has SideStore's certificate</h1>
<p>Go back to %s: siboot X asks there before it signs with it.</p>
<p><a href="/%s/#certs">Open siboot X here</a></p></body></html>"""


ACTION_MOST = 8 << 20       # an action's bytes: Customize sends an icon at every size it has


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"       # every answer closes its connection
    timeout = HEAD_WAIT
    # The head and the body leave in one write, and at once: unbuffered, the
    # body waited for the head's acknowledgement, which iOS delays (Nagle's
    # algorithm and delayed ACKs), up to a fifth of a second for each answer.
    disable_nagle_algorithm = True
    wbufsize = 1 << 16

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", kind="text/plain", cache="no-store", extra=()):
        body = body.encode() if isinstance(body, str) else body
        try:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout, TimeoutError):
            pass

    def _json(self, value):
        self._send(200, json.dumps(value), "application/json")

    def _ours(self):
        port = self.server.web.port
        return ("127.0.0.1:%d" % port, "localhost:%d" % port)

    def _route(self):
        """(route, query) for a request with the page's key, else None (and
        the answer sent)."""
        web = self.server.web
        if (self.headers.get("Host") or "") not in self._ours():
            self._send(403)
            return None
        rest = self.path.lstrip("/")
        key, slash, route = rest.partition("/")
        if key != web.key:
            self._send(404)
            return None
        if not slash:
            # The page's address without its last '/': the page's own
            # addresses are relative to it.
            self._send(301, extra=[("Location", "/%s/" % web.key)])
            return None
        route, _, query = ("/" + route).partition("?")
        return route, query

    def _body(self, most):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = most + 1
        if n > most:
            self._send(413)
            return None
        self.connection.settimeout(BODY_WAIT)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        if self.path.startswith("/share/") and (self.headers.get("Host") or "").startswith(("127.0.0.1:",
                                                                                            "localhost:")):
            return self._share(self.path[len("/share/"):])
        r = self._route()
        if r is None:
            return
        route, query = r
        web = self.server.web
        app = web.app
        if route == "/":
            return self._send(200, pkgutil.get_data(__package__, "web.html"), "text/html; charset=utf-8")
        if route.startswith("/assets/"):
            name = route[len("/assets/"):].removesuffix(".png")
            if name not in ART:
                return self._send(404)
            return self._send(200, pkgutil.get_data(__package__, "assets/%s.png" % name), "image/png",
                              "private, max-age=86400")
        picture = re.fullmatch(r"/map/(\d{1,2})/(\d{1,6})/(\d{1,6})\.png", route)
        if picture:
            try:
                png, good = maps.tile(*map(int, picture.groups()))
            except maps.MapError:
                return self._send(404)
            return self._send(200, png, "image/png", "private, max-age=%d" % good)
        if route == "/certificate":
            # SideStore's answer to sidestore://certificate?callback_template=…,
            # opened in Safari while the Picture in Picture keeps siboot X
            # running: checked as a task, and nothing changes until the user
            # says yes to its popup, back in a-Shell.
            got = certificate_link(query)
            if got is None:
                app.note_failure("certs", "Use SideStore's certificate",
                                 "SideStore's answer carried no certificate siboot X can read.")
            elif not app.spawn_task("certs", "Checking SideStore's certificate",
                                    lambda a: a.use_certificate(got[0], got[1])):
                app.note_failure("certs", "Use SideStore's certificate", app_mod.BUSY)
            return self._send(200, CERTIFICATE_PAGE % (ashell.app_name(), web.key), "text/html; charset=utf-8")
        if route == "/api/state":
            return self._json(app.snapshot(whole=query != "light"))
        if route == "/api/catalog":
            return self._json(app.sources_catalog())
        if route == "/api/ping":
            return self._json({"sibootx": True, "boot": app_mod.boot_id(), "busy": app.busy()})
        if route == "/api/icon":
            # A picture the user chose as an app's icon: by its name (app-icons/), or by the app installed with
            # it (Customize's).
            from . import customize, icons
            asked = urllib.parse.parse_qs(query)
            its = (asked.get("app") or [""])[0]
            data = customize.of_installed(its).icon() if its else icons.custom_icon((asked.get("name") or [""])[0])
            if data is None:
                return self._send(404)
            return self._send(200, data, icons.kind(data) or "image/png")
        if route == "/api/log":
            text = state.read_text("sibootx.log")
            return self._send(200, "".join(l + "\n" for l in text.splitlines()[-400:]), "text/plain; charset=utf-8")
        self._send(404)

    def _share(self, rest):
        """A share's address answered with the file, a mebibyte at a time."""
        with Share.lock:
            share = Share.shares.get(rest.split("/", 1)[0])
        if share is None:
            return self._send(404)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(share.size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            done = 0
            share.bytes = 0
            with open(share.path, "rb") as f:
                while done < share.size:
                    piece = f.read(1 << 20)
                    if not piece:
                        break
                    self.wfile.write(piece)
                    done += len(piece)
                    share.bytes = done
            self.wfile.flush()
            if done == share.size:
                share.whole = True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout, TimeoutError):
            pass

    def do_POST(self):
        r = self._route()
        if r is None:
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ["http://" + h for h in self._ours()]:
            return self._send(403)
        route, query = r
        app = self.server.web.app
        if route == "/api/upload":
            return self._json(self._upload(app))
        if route == "/api/tweak":
            return self._json(self._tweak(app, dict(urllib.parse.parse_qsl(query))))
        if route == "/api/route":
            return self._json(self._way(app, dict(urllib.parse.parse_qsl(query))))
        if route == "/api/hidden":
            # The page went hidden (a beacon): another app came in front (ashell.open_url).
            self._body(1 << 10)
            app.hidden_at = time.time()
            return self._send(204)
        if route == "/api/sound":
            self._body(1 << 10)
            self._send(204)
            return sounds.play(query)
        if route == "/api/switch":
            # Settings › Switching from another version?: the switch file's
            # text (or a file found in a-Shell's folder) and its password.
            body = self._body(switch.MOST + (1 << 20))
            if body is None:
                return
            try:
                request = json.loads(body or b"null")
            except ValueError:
                request = None
            return self._json(switch_in(app, request if isinstance(request, dict) else {}))
        if route == "/api/use":
            self._body(1 << 10)
            return self._json({})
        body = self._body(ACTION_MOST)
        if body is None:
            return
        if route == "/api/action" and (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() == \
                "application/json":
            try:
                request = json.loads(body or b"null")
            except ValueError:
                request = None
            return self._json(action(app, request if isinstance(request, dict) else {}, self.server.web))
        self._send(404)

    def _upload(self, app):
        """An IPA picked from Files: written to downloads/Custom.ipa a few MB
        at a time (never all in memory), then read for what it is."""
        if app.busy():
            return {"ok": False, "message": app_mod.BUSY}
        d = catalog.downloads_dir()
        part = os.path.join(d, app_mod.CUSTOM_PART)
        failure = self._received(part)
        if failure is None and not catalog.is_zip(part):
            os.remove(part)
            failure = "That file isn't an IPA."
        if failure:
            return {"ok": False, "message": failure}
        try:
            return {"ok": True, "custom": app.set_custom(part)}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def _tweak(self, app, q):
        """A tweak picked on the Customize page, for the app `q` names."""
        part = state.path("tweak.part")
        failure = self._received(part)
        if failure:
            return {"ok": False, "message": failure}
        try:
            return dict(app.customizer.add_tweak(app_key(q), q.get("name", ""), part), ok=True)
        except Exception as e:
            log("customize: %s: %s" % (q.get("name"), e))
            return {"ok": False, "message": app_mod.words(e)}
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _way(self, app, q):
        """A route picked on the Location page."""
        part = state.path("route.part")
        failure = self._received(part)
        if failure:
            return {"ok": False, "message": failure}
        try:
            with open(part, "rb") as f:
                return dict(app.location.load(f.read(), os.path.basename(q.get("name") or "route")), ok=True)
        except Exception as e:
            log("location: a route wasn't read: %s" % e)
            return {"ok": False, "message": app_mod.words(e)}
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _received(self, part):
        """Writes the file sent to `part` a few MB at a time (never all in
        memory); why it couldn't, with nothing left of it, or None."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return "The file is empty."
        os.makedirs(os.path.dirname(part), exist_ok=True)
        self.connection.settimeout(BODY_WAIT)
        received, failure = 0, None
        with open(part, "wb") as f:
            while received < n:
                try:
                    piece = self.rfile.read(min(PIECE, n - received))
                except OSError:
                    piece = b""
                if not piece:
                    failure = "Sending stopped before the end."
                    break
                try:
                    f.write(piece)
                except OSError:
                    failure = "Couldn't save the file (is the iPhone full?)."
                    break
                received += len(piece)
        if failure:
            os.remove(part)
        return failure


class Share:
    """A file handed to another app on this iPhone by address (Install to
    LiveContainer: LiveContainer downloads it like any other IPA), as
    BariStore's. Served at /share/<128-bit random>/<file name> to whoever
    asks 127.0.0.1 for it, without the page's key, until closed."""

    shares = {}
    lock = threading.Lock()
    port = 0

    def __init__(self, path):
        self.path, self.size = path, os.path.getsize(path)
        self.id = os.urandom(16).hex()
        self.name = os.path.basename(path).replace(" ", "-")
        self.bytes, self.whole = 0, False
        with Share.lock:
            Share.shares[self.id] = self

    def url(self):
        return "http://127.0.0.1:%d/share/%s/%s" % (Share.port, self.id, urllib.parse.quote(self.name))

    def sent(self):
        return self.bytes

    def done(self):
        return self.whole

    def close(self):
        with Share.lock:
            Share.shares.pop(self.id, None)


class Web:
    """The page's server at 127.0.0.1:`port`, under `key`."""

    every, late = 3, 8      # watch: seconds between checks; a check this late means a-Shell was stopped

    def __init__(self, app, port, key, on_quit):
        self.app, self.port, self.key, self.quit = app, port, key, on_quit
        self.window = ""        # the a-Shell window siboot X runs in (fullscreen.context), for Full screen
        self.server = None
        self.stopped = threading.Event()
        Share.port = port

    def start(self):
        """Raises OSError when the port can't be taken."""
        self.server = Server(("127.0.0.1", self.port), Handler)
        self.server.web = self
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True,
                         name="web").start()

    def page_url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def full_screen(self, on, theme):
        """Full screen turned on or off while siboot X runs: the page in siboot X's own view (fullscreen.py), or
        back in a-Shell's browser. Whether the own view shows it now."""
        v = fullscreen.view()
        if on:
            return v.present(self.page_url() + "?view=own", self.window, theme)
        if v.close():
            ashell.show_page(self.page_url())
        return False

    def stop(self):
        self.stopped.set()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()

    def answers(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
                s.sendall(("GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n" % (self.key, self.port)).encode())
                return s.recv(16).startswith(b"HTTP/1.0 200")
        except OSError:
            return False

    def watch(self):
        """Asks its own address every 3 s; two misses in a row make the
        listener again (iOS takes a suspended app's sockets). Gaps from a
        stopped a-Shell don't count."""
        misses, last = 0, time.time()
        while not self.stopped.wait(self.every):
            if time.time() - last > self.late:
                misses = 0          # late by far: a-Shell was stopped; judge from now on
            answered = self.answers()
            last = time.time()      # after the check: one that hung is not a gap
            if answered:
                misses = 0
                continue
            misses += 1
            log("web: the page's address didn't answer (%d)" % misses)
            if misses >= 2:
                log("web: making the page's listener again")
                try:
                    self.server.shutdown()
                    self.server.server_close()
                except OSError:
                    pass
                for _ in range(20):
                    try:
                        self.start()
                        break
                    except OSError:
                        time.sleep(0.5)
                misses = 0


def _s(r, k):
    v = r.get(k)
    return v if isinstance(v, str) else ""


def _dict(r, k):
    v = r.get(k)
    return v if isinstance(v, dict) else {}


def app_key(r):
    """The app a page of Customize is for: "custom", or one of iLoader X's builds."""
    return catalog.from_key(_s(r, "app")) or catalog.CUSTOM


def _index(r, k):
    v = r.get(k)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def reply(started_or_error):
    """A task started (True) or refused (False: busy), or an error (str)."""
    if started_or_error is True:
        return {"ok": True}
    return {"ok": False, "message": app_mod.BUSY if started_or_error is False else started_or_error}


def sidestore_certificate_link(web):
    """SideStore's certificate export, asked to answer to this page's
    /certificate (`$(BASE64_CERT)` and `$(PASSWORD)` are SideStore's)."""
    back = "http://127.0.0.1:%d/%s/certificate?data=$(BASE64_CERT)&password=$(PASSWORD)" % (web.port, web.key)
    return "sidestore://certificate?callback_template=" + app_mod.percent_encode(back)


def switch_in(app, r):
    """/api/switch: what the page sent, put in place (app.switch_in)."""
    try:
        done = app.switch_in(_s(r, "text"), _s(r, "password"), _s(r, "path"))
    except app_mod.Failure as e:
        log("switch: %s" % e)
        return {"ok": False, "message": str(e)}
    except Exception as e:
        log("switch: failed: %r" % e)
        return {"ok": False, "message": "The switch failed: %s" % (str(e) or type(e).__name__)}
    done["ok"] = True
    return done


def locate(app, r, task):
    """A tap on Tools › Location (location.py)."""
    x, do, at, name, number = app.location, _s(r, "do"), r.get("at"), _s(r, "name"), _index(r, "id") or 0
    if do == "set":
        moved = x.move(at, name)
        return {"ok": True, "message": moved} if moved else \
            task("location", location.TITLE, lambda _: x.set(at, name))
    if do in ("travel", "file"):        # a command's (commands.py)
        return task("location", location.TITLE, lambda _: x.ask(r))
    if do == "play":
        return task("location", location.TITLE, lambda _: x.play())
    if do == "find":
        return task("location", "Plan a route", lambda _: x.find_route())
    if do == "way":
        return dict(x.drawn(), ok=True)
    if do == "search":
        text = _s(r, "text").strip()
        typed = routes.coordinate(text)
        return {"ok": True, "found": [{"at": list(typed), "name": "", "where": ""}] if typed else maps.search(text)}
    return {"ok": True, "message": {
        "reset": x.reset, "pause": x.pause, "resume": x.resume, "stop": x.stop, "drop": x.drop,
        "choose": lambda: x.choose(_s(r, "mode"), r.get("from_here"), _s(r, "speed"), _s(r, "end")),
        "stop_add": lambda: x.add_stop(at, name), "stop_remove": lambda: x.remove_stop(number),
        "stop_move": lambda: x.move_stop(number, -1 if r.get("up") is True else 1), "stops_clear": x.clear_stops,
        "place_save": lambda: x.save_place(name, at) and None, "place_rename": lambda: x.rename_place(number, name),
        "place_delete": lambda: x.delete_place(number),
    }[do]() or ""}


def action(app, r, web):
    """What a tap on the page asks for. Long work runs as a task, and the page
    follows it in the state."""
    a = _s(r, "action")
    if a not in ("answer", "check"):
        log("page: %s" % a)
    ok = {"ok": True}
    # `auto`: the page's own load as a tool's page opens, not a tap.
    task = lambda tool, title, job: reply(app.spawn_task(tool, title, job, quiet=r.get("auto") is True))
    try:
        if a == "settings":
            # Options: the theme, the black background, Full screen, Quick refresh and the install defaults
            # (BariStore's).
            before = state.settings()
            patch = dict(r.get("settings")) if isinstance(r.get("settings"), dict) else {}
            if isinstance(patch.get("device_ip"), str):
                app.set_loopback_ip(patch.pop("device_ip"))
            state.save_settings(patch)
            after = state.settings()
            if after["full_screen"] != before["full_screen"]:
                return {"ok": True, "own": web.full_screen(after["full_screen"], after["theme"])}
            if after["direct_connection"] != before["direct_connection"]:
                log("direct: turned %s" % ("on" if after["direct_connection"] else "off"))
                direct.go_ahead()
                app.check_network()
            if after["theme"] != before["theme"]:
                fullscreen.view().look(after["theme"])
            return ok
        if a == "choose":
            app.choose_build(catalog.from_key(_s(r, "build")) or catalog.ILOADERX,
                             catalog.NIGHTLY if _s(r, "channel") == catalog.NIGHTLY else catalog.STABLE)
            return ok
        if a == "version":
            app.choose_version(_index(r, "index"))
            return ok
        if a == "load_versions":
            app.load_versions()
            return ok
        if a == "install":
            app.start_install()
            return ok
        if a == "cancel":
            app.cancel_install()
            return ok
        if a == "cancel_task":
            app.cancel_task()
            return ok
        if a == "dismiss":
            app.dismiss()
            return ok
        if a == "answer":
            value = r.get("value")
            return {"ok": app.answer(_index(r, "id") or 0, value)}
        if a == "location":
            return locate(app, r, task)
        if a == "customize":
            return dict(app.customizer.open(app_key(r)), ok=True)
        if a == "customize_get":
            key = app_key(r)
            return task("customize", "Downloading %s" % catalog.SHORT[key], lambda x: x.customizer.fetch(key))
        if a == "customize_set":
            return dict(app.customizer.set(app_key(r), _dict(r, "choices")), ok=True)
        if a == "customize_icon":
            return dict(app.customizer.set_icon(app_key(r), _dict(r, "pictures")), ok=True)
        if a == "customize_entitlements":
            return dict(app.customizer.set_entitlements(app_key(r), _s(r, "name"), _s(r, "data")), ok=True)
        if a == "customize_reset":
            return dict(app.customizer.reset(app_key(r)), ok=True)
        if a == "custom_link":
            url = _s(r, "url").strip()
            return task("install", "Downloading the IPA", lambda x: x.custom_from_link(url))
        if a == "custom_path":
            # `sibootx install PATH` typed in another window: the IPA it names.
            path = _s(r, "path")
            return task("install", "Reading the IPA", lambda x: x.custom_from_path(path))
        if a == "apps":
            return task("apps", "Reading the iPhone", lambda x: x.load_apps())
        if a == "refresh":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("apps", "Refreshing", lambda x: x.refresh(only))
        if a == "select_device":
            app.select_device(_s(r, "udid"))
            return ok
        if a == "forget_device":
            app.forget_device(_s(r, "udid"))
            return ok
        if a == "pair_other":
            ip = _s(r, "ip")
            return task("devices", "Pairing another iPhone", lambda x: x.pair_other(ip))
        if a == "find_devices":
            return task("devices", "Looking on this Wi-Fi", lambda x: x.find_devices())
        if a == "device_ip":
            udid, ip = _s(r, "udid"), _s(r, "ip")
            return task("devices", "Checking the address", lambda x: x.set_device_ip(udid, ip))
        if a == "profiles":
            return task("profiles", "Reading the profiles", lambda x: x.load_profiles())
        if a == "remove_profiles":
            uuids = r.get("uuids")
            if uuids is not None and (not isinstance(uuids, list) or not uuids or len(uuids) > 500 or
                                      not all(isinstance(u, str) and 0 < len(u) <= 100 for u in uuids)):
                return {"ok": False, "message": "Choose the profiles to remove."}
            return task("profiles", "Removing profiles", lambda x: x.remove_profiles(uuids))
        if a == "delete_app":
            bid = _s(r, "bundle_id")
            return task("apps", "Deleting", lambda x: x.delete_app(bid))
        if a == "certs":
            return task("certs", "Reading the certificates", lambda x: x.load_certs())
        if a == "revoke":
            serial = _s(r, "serial")
            return task("certs", "Revoking", lambda x: x.revoke(serial))
        if a == "export_cert":
            return {"ok": True, "file": app.export_certificate(_s(r, "password"))}
        if a == "sidestore_certificate":
            if not app.open_app(sidestore_certificate_link(web)):
                return {"ok": False, "message": "SideStore didn't open. Is it installed?"}
            return ok
        if a == "targets":
            return task("pairing", "Scanning", lambda x: x.load_targets())
        if a == "write_pairing":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("pairing", "Writing the pairing", lambda x: x.write_pairing(only))
        if a == "export_pairing":
            return {"ok": True, "file": app.export_pairing()}
        if a in ("import_pairing", "import_direct"):
            # Tools › Pairing › Import pairing file (as siboot X for iSH); not while an install or a tool works on
            # the pairing it replaces.
            if app.busy():
                return {"ok": False, "message": app_mod.BUSY}
            # import_direct: Direct Connection's own, for a Lockdown file.
            _, said = app.import_pairing(r.get("data"), _s(r, "name"), for_direct=a == "import_direct")
            return {"ok": True, "message": said}
        if a == "check_direct":
            return task("pairing", "Checking Direct Connection", lambda x: x.check_direct())
        if a == "make_remote":
            return task("pairing", "Making a Remote pairing record", lambda x: x.make_remote())
        if a == "forget_direct":
            if app.busy():
                return {"ok": False, "message": app_mod.BUSY}
            app.forget_direct()
            return ok
        if a == "pair_again":
            return task("pairing", "Pairing", lambda x: x.pair_again())
        if a == "portal":
            return task("portal", "Reading the developer portal", lambda x: x.load_portal())
        if a in ("portal_add_device", "portal_add_app_id", "portal_add_group"):
            name, value = _s(r, "name"), _s(r, "value")
            return task("portal", {"portal_add_device": "Registering a device", "portal_add_app_id": "Creating an App ID",
                                   "portal_add_group": "Creating an app group"}[a],
                        lambda x: getattr(x, a)(name, value))
        if a == "portal_delete":
            kind, id = _s(r, "kind"), _s(r, "id")
            return task("portal", "Deleting an app group" if kind == "group" else "Deleting an App ID",
                        lambda x: x.portal_delete(kind, id))
        if a == "portal_profile":
            return {"ok": True, "file": app.portal_profile(_s(r, "id"))}
        if a == "expiry_calendar":
            return {"ok": True, "file": app.expiry_calendar()}
        if a == "app_ids":
            return task("entitlements", "Reading the App IDs", lambda x: x.load_app_ids())
        if a == "capabilities":
            app_id = _s(r, "app_id")
            caps = [c for c in r.get("capabilities") or [] if isinstance(c, str)] \
                if isinstance(r.get("capabilities"), list) else []
            return task("entitlements", "Asking Apple", lambda x: x.add_capabilities(app_id, caps))
        if a == "jit_apps":
            return task("jit", "Reading the apps", lambda x: x.load_jit_apps())
        if a == "lc_apps":
            return task("jit", "Reading LiveContainer", lambda x: x.load_lc_apps())
        if a == "jit":
            bid, name, script = _s(r, "bundle_id"), _s(r, "name"), _s(r, "script") or None
            if r.get("lc") is True:
                return task("jit", "JIT for %s" % name, lambda x: x.enable_jit_lc(bid, script))
            return task("jit", "JIT for %s" % name, lambda x: x.enable_jit(bid, name, script))
        if a == "switch_files":
            return {"ok": True, "files": switch.found()}
        if a == "check_self_update":
            try:
                return {"ok": True, "version": app.check_self_update()}
            except Exception as e:
                return {"ok": False, "message": str(e)}
        if a == "check_updates":
            return task("apps", "Checking for updates", lambda x: x.check_updates())
        if a == "lc_certificate":
            return task("apps", "Certificate for LiveContainer", lambda x: x.lc_certificate())
        if a == "sources_refresh":
            app.refresh_catalog()
            return ok
        if a == "add_source":
            app.add_source(_s(r, "url"))
            return ok
        if a == "remove_source":
            app.remove_source(_s(r, "url"))
            return ok
        if a == "source_get":
            key, index = _s(r, "key"), _index(r, "index") or 0
            return task("install", "Downloading from the source", lambda x: x.source_download(key, index))
        if a == "sign_out":
            app.sign_out(_s(r, "email"))
            return ok
        if a == "account_add":
            return task("settings", "Add an Apple ID", lambda x: x.add_account())
        if a == "account_use":
            app.use_account(_s(r, "email"))
            return ok
        if a == "forget_team":
            app.forget_team()
            return ok
        if a == "forget_pairing":
            app.forget_pairing()
            return ok
        if a in ("anisette", "anisette_add"):
            # Checked against the server first (a few seconds), as BariStore does.
            url = _s(r, "url")
            try:
                return {"ok": True, "message": app.add_anisette(url) if a == "anisette_add" else app.set_anisette(url)}
            except app_mod.Failure as e:
                return {"ok": False, "message": str(e)}
        if a == "anisette_on_device":
            message = app.anisette_on_device(r.get("on") is True)
            return {"ok": True, "message": message, "anisette": anisette.chosen() or ""}
        if a == "anisette_client":
            values = r.get("values")
            return {"ok": True, "message": app.set_anisette_client(values if isinstance(values, dict) else {}),
                    "client": app.anisette_client()}
        if a == "anisette_client_json":
            return {"ok": True, "message": app.set_anisette_client_json(_s(r, "text"), r.get("add") is True),
                    "client": app.anisette_client()}
        if a == "anisette_client_fetch":
            return dict(app.fetch_anisette_client(), ok=True)
        if a == "anisette_client_export":
            return {"ok": True, "file": app.export_anisette_client()}
        if a == "anisette_identity_reset":
            return {"ok": True, "message": app.reset_anisette_identity(r.get("keep") is True),
                    "client": app.anisette_client()}
        if a == "anisette_remove":
            app.remove_anisette(_s(r, "url"))
            return ok
        if a == "delete_download":
            catalog.delete_kept(_s(r, "file"))
            return ok
        if a in ("devmode_show", "devmode_on"):
            on = a == "devmode_on"
            return task("settings", "Developer Mode", lambda x: x.developer_mode(on))
        if a == "check":
            if r.get("now") is True:
                # Turn on Loopback's Check again: answered when it's done.
                why = app.check_loopback()
                on = app.snapshot_device()["vpn"] is True
                return {"ok": True, "on": on, "message": "" if on else why}
            app.check_network()
            return ok
        if a == "mobile_note":
            app.mobile.close_note()
            return ok
        if a == "update":
            return task("about", "Checking for updates", lambda x: x.update_siboot())
        if a == "open_url":
            url = _s(r, "url")
            if not url.startswith(OPENABLE):
                return {"ok": False, "message": "siboot X doesn't open that link."}
            return {"ok": app.open_app(url)}
        if a == "copy":
            return {"ok": ashell.copy(_s(r, "text"))}
        if a == "save_file":
            return {"ok": True, "message": save_file(_s(r, "name"), _s(r, "data"))}
        if a == "save_wireguard":
            path = wireguard.write_config(state.exports())
            log("loopback: %s saved for WireGuard" % os.path.basename(path))
            return {"ok": True, "message": "Saved in Files: On My iPhone › %s › sibootx › %s"
                                           % (ashell.app_name(), os.path.basename(path))}
        if a == "lc_install":
            key, index, title = _s(r, "key"), _index(r, "index") or 0, _s(r, "name")
            return task("lc", "%s to LiveContainer" % title, lambda x: x.lc_install(key, index))
        if a == "lc_install_link":
            url = _s(r, "url").strip()
            return task("lc", "Install to LiveContainer", lambda x: x.lc_install_link(url))
        if a == "lc_install_local":
            title = _s(r, "name")
            return task("lc", "%s to LiveContainer" % title, lambda x: x.lc_install_local())
        if a == "update_app":
            bid, title = _s(r, "bundle_id"), _s(r, "name")
            return task("apps", "Updating %s" % title, lambda x: x.update_app(bid))
        if a == "update_all":
            return task("apps", "Updating", lambda x: x.update_all())
        if a == "set_channel":
            app.set_channel(_s(r, "bundle_id"), _s(r, "channel"))
            return ok
        if a == "install_options":
            app.set_install_options(r.get("options"))
            return ok
        if a == "icon_upload":
            return {"ok": True, "name": app.save_icon(_s(r, "data"))}
        if a == "app_options":
            # My Apps › an app: Increased Memory Limit or its icon. With its IPA still here it's signed again at
            # once (its data stays); without, the change waits for its next signing.
            bid, title = _s(r, "bundle_id"), _s(r, "name")
            memory = r.get("increased_memory") if isinstance(r.get("increased_memory"), bool) else None
            icon = r.get("icon") if isinstance(r.get("icon"), str) else None
            if app.busy():
                return {"ok": False, "message": app_mod.BUSY}
            if app.set_app_options(bid, memory, icon):
                return task("apps", "Signing %s again" % title, lambda x: x.sign_again(bid))
            return {"ok": True, "message": "Saved: %s gets it when it's next signed." % title}
        if a == "sign_again":
            bid, title = _s(r, "bundle_id"), _s(r, "name")
            return task("apps", "Signing %s again" % title, lambda x: x.sign_again(bid))
        if a == "import_certificate":
            data, password = _s(r, "p12"), _s(r, "password")
            return task("certs", "Importing the certificate", lambda x: x.import_certificate(data, password))
        if a == "enterprise":
            try:
                return {"ok": True, "message": app.use_enterprise(_s(r, "p12"), _s(r, "password"), _s(r, "profile"))}
            except app_mod.Failure as e:
                return {"ok": False, "message": str(e)}
        if a == "enterprise_use":
            try:
                app.switch_enterprise(_s(r, "id"))
            except app_mod.Failure as e:
                return {"ok": False, "message": str(e)}
            return ok
        if a == "enterprise_stop":
            app.stop_enterprise(_s(r, "id"))
            return ok
        if a == "cache_size":
            cache, ipas = app.cache_sizes()
            return {"ok": True, "cache": cache, "ipas": ipas}
        if a == "clear_cache":
            return {"ok": True, "message": app.clear_cache()}
        if a == "clear_ipas":
            return {"ok": True, "message": app.clear_ipas()}
        if a == "reset":
            if app.busy():
                return {"ok": False, "message": app_mod.BUSY}
            app.reset()
            return ok
        if a in ("log", "checks"):
            # The report to share (BariStore's Options › Log); Run checks also tries the network, the tunnel and
            # a sign-in through the anisette server, which takes a moment.
            return {"ok": True, "message": app.report(a == "checks")}
        if a == "report":
            out = app.report_issue("bug" if _s(r, "kind") == "bug" else "idea", _s(r, "title"), _s(r, "text"),
                                   r.get("logs") is True, r.get("crashes") is True)
            return dict(out, ok=True)
        if a == "crashes":
            return task("crashes", "Looking for crash logs", lambda x: x.find_crashes())
        if a == "crash_log":
            return dict(app.crash_log(_s(r, "name")), ok=True)
        if a == "open_shortcuts":
            return {"ok": app.open_app("shortcuts://")}
        if a == "quit":
            log("quit from the page")
            threading.Thread(target=lambda: (time.sleep(0.3), web.quit()), daemon=True).start()
            return ok
        return {"ok": False, "message": "siboot X doesn't know “%s”." % a}
    except Exception as e:
        return {"ok": False, "message": app_mod.words(e)}


def save_file(name, data):
    """A file the page can't hand over (a-Shell's browser has no share sheet):
    saved where the Files app shows it."""
    name = os.path.basename(name)
    if not name.endswith(SAVABLE) or name.startswith("."):
        raise app_mod.Failure("Not a file siboot X exports.")
    try:
        content = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise app_mod.Failure("The file wasn't received whole.")
    with open(os.path.join(state.exports(), name), "wb") as f:
        f.write(content)
    return "Saved in Files: On My iPhone › %s › sibootx › %s" % (ashell.app_name(), name)
