"""Settings › Log: one block of plain text to share when something fails,
with the recent log; Run checks adds network, tunnel and sign-in checks
(BariStore's doctor). Never holds the password, tokens, keys or the pairing
record; the email and UDID are shortened. Settings › Help › Report a problem
and Request or suggestion make a GitHub issue of it (`issue`, BariStore
1.3.4)."""

import os
import platform
import re
import sys
import time
import urllib.parse

from . import VERSION, ashell, install, sources, state
from .apple import anisette, gsa
from .log import scrub
from .device import direct, direct_remote, services, session
from .pairing import flow, netinfo


def short(s, keep):
    return s if len(s) <= keep else s[:keep] + "…"


def reach(url):
    started = time.monotonic()
    try:
        r = sources.client().get(url, timeout=12)
        r.read()
        return "HTTP %d in %d ms" % (r.status, (time.monotonic() - started) * 1000)
    except Exception as e:
        return "failed: %s" % e


def _versions():
    out = []
    for name in ("cryptography",):
        try:
            module = __import__(name)
            out.append("%s %s" % (name, getattr(module, "__version__", "?")))
        except ImportError:
            out.append("%s MISSING" % name)
    return ", ".join(out)


def report(app, checks):
    out = ["siboot X %s %s" % (VERSION, "checks" if checks else "log")]
    add = lambda k, v: out.append("%-11s %s" % (k, v))
    add("a-Shell", "%s %s" % (ashell.app_name(), os.environ.get("APPVERSION", "")) if ashell.is_ashell()
        else "no (%s)" % platform.system())
    add("device", platform.machine())
    add("Python", "%s; %s" % (sys.version.split()[0], _versions()))
    add("home", state.home())
    info = netinfo.discover()
    wifi = info.get("wifi") or {}
    add("Wi-Fi", "%s on %s" % (wifi.get("addr"), wifi.get("iface")) if wifi else "not joined")
    add("LocalDevVPN", "%s" % (info.get("vpn") or {}).get("addr", "no tunnel seen"))
    why = session.route()
    reached = why is None
    add("connection", "Wi-Fi and LocalDevVPN" if why is None else why)
    lockdown = direct.record()
    main = flow.load_record("")
    if main is not None and main.host is not None:
        add("direct", "Remote pairing file: %s" % ("opened it at the last check" if direct_remote.opens(main)
                                                   else "not opened by a check (Tools › Pairing)"))
        if checks:
            for host in direct.hosts():
                port, said = direct_remote.find(host)
                add("direct", "%s: pairing service %s" % (host, "answers on %d" % port if port else said))
                if port and direct_remote.opens(main) and direct.enabled():
                    reached = True
    if lockdown is None:
        add("direct", "no Lockdown file")
    elif not direct.enabled():
        add("direct", "off (Lockdown file %s)" % lockdown.imported)
    else:
        for host in direct.hosts() or [""]:
            said = direct.look(host) if host else "no Wi-Fi or Personal Hotspot address"
            add("direct", "%s: %s" % (host, "answers" if said is None else said) if host else said)
            if said is None:
                reached = True      # without the loopback
        if direct.held():
            add("direct", "left out for now: %s" % direct.held())
    add("device port", "%s" % (session._saved_port() or "%d (none saved)" % session.PAIRING_PORT))
    if checks and why is None:
        try:
            add("pairing svc", "%s:%d" % session.endpoint())
        except Exception as e:
            add("pairing svc", str(e))
    record = flow.load_record()
    if record:
        add("pairing", "yes, %s (%s), udid %s" % (record.peer.name, record.peer.model, short(record.peer.udid, 8)))
        if checks and reached:
            try:
                s = app.device()
                add("tunnel", "ok%s, %d services, Developer Mode %s" % (
                    " at %s, without a VPN" % s.direct if s.direct else "", len(s.services), services.developer_mode(s)))
                add("iOS", s.properties.get("OSVersion", "?"))
            except Exception as e:
                add("tunnel", "FAILED: %s" % e)
    else:
        add("pairing", "none yet")
    account = gsa.Account.load()
    add("Apple ID", "%s (token fresh: %s)" % (short(account.email, 3), account.token_fresh()) if account
        else "not signed in")
    team = state.read_text("team").splitlines()
    add("team", "%s%s" % (team[0] if team else "-", " (%s)" % team[2] if len(team) > 2 else ""))
    chosen = anisette.chosen()
    add("anisette", chosen or "Auto")
    if checks:
        route = gsa.saved_route()
        servers = [chosen] if chosen else anisette.candidates(route[0] if route else None, anisette.failing())
        for server in servers:
            add("anisette", "made on this iPhone" if server == anisette.ON_DEVICE else
                "%-32s %s" % (server, reach(server + "/v3/client_info")))
        # A made-up account through the first (or the chosen) server: tells
        # which client Apple takes from this network today.
        for claim in (anisette.CURRENT_MAC,) if anisette.on_device() else anisette.CLAIMS:
            add("sign-in", "as %-12s %s" % (claim, gsa.probe(servers[0], claim)))
        add("github", reach("https://api.github.com/repos/iamgasgass/iLoaderX/releases?per_page=1"))
    entries = install.installed()
    add("installed", "%d app(s)" % len(entries))
    for e in entries:
        out.append("  %s %s (%d h left)" % (e.name, e.version, max(e.expires - int(time.time()), 0) // 3600))
    out.append("--- last log lines ---")
    out += scrub(state.read_text("sibootx.log")).splitlines()[-200:]
    return "\n".join(out)


ISSUES = "https://github.com/iamgasgass/sibootX/issues/new"
# GitHub answers 414 to a longer address (about 8 KB): the log's oldest lines
# are left out to fit.
URL_LIMIT = 7800
GENERIC = {"iphone", "ipad", "ipod touch"}
PASTE = "Paste the report siboot X copied here."


def environment():
    """siboot X, the app it runs in and the device, in one line."""
    shell = "%s %s" % (ashell.app_name(), os.environ.get("APPVERSION", "")) if ashell.is_ashell() else platform.system()
    return " · ".join(x.strip() for x in ("siboot X %s (a-Shell)" % VERSION, shell, platform.machine()) if x.strip())


def device_line():
    """The log's first line: siboot X's version, the iPhone's model and its iOS (SideInstaller 2.7.0)."""
    ios = ashell.ios_text()
    return environment() + (" · iOS %s" % ios if ios else "")


def private_words():
    """What an issue must not show: the Apple ID, its owner's name and its
    team's, the device's name (unless it's only its kind)."""
    words = []
    account = gsa.Account.load()
    if account:
        words.append(account.email)
        if account.first_name and account.last_name:
            words.append("%s %s" % (account.first_name, account.last_name))
    team = state.read_text("team").splitlines()
    if len(team) > 1:
        words.append(team[1])
    record = flow.load_record()
    if record and record.peer.name.strip().lower() not in GENERIC:
        words.append(record.peer.name)
    return sorted({w.strip() for w in words if len(w.strip()) >= 3}, key=len, reverse=True)


def redact(text, words):
    """`words` taken out where they stand as words ("Dev" stays in
    "Developer"), and what no log line shows (log.scrub)."""
    for w in words:
        text = re.sub(r"(?<!\w)%s(?!\w)" % re.escape(w), "[hidden]", text)
    return scrub(text)


def issue(app, kind, title, text, logs, crashes=(), words=None):
    """A GitHub issue to open (`kind` "bug": Report a problem, "idea":
    Request or suggestion): (its address, the whole report, whether the
    address holds less: the log's oldest lines, or all of it when the text
    alone is too long, are then left for the clipboard). `crashes`: the crash
    logs that go with it, each in a few lines (crashes.brief)."""
    words = private_words() if words is None else words
    title = redact(" ".join(title.split()) or " ".join(text.split())[:80], words)
    title = ("[Bug] " if kind == "bug" else "[Feature Request] ") + title
    head = "%s\n\n%s" % (redact(text.strip(), words), environment())
    if kind == "bug":
        head += "".join("\n\n<details><summary>%s crash, %s</summary>\n\n```\n%s\n```\n</details>" % (
            c["app"], time.strftime("%Y-%m-%d %H:%M", time.localtime(c["date"])), redact(c["brief"], words)) for c in crashes)
    log = redact(report(app, False), words).splitlines() if kind == "bug" and logs else []

    def body(lines):
        return "%s\n\n<details><summary>Log</summary>\n\n```\n%s\n```\n</details>" % (head, "\n".join(lines)) \
            if lines else head

    def url(b):
        query = {"title": title, "body": b, "labels": "bug" if kind == "bug" else "enhancement"}
        return ISSUES + "?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)

    # The environment and the newest lines stay; the oldest go first.
    first = next((i + 1 for i, line in enumerate(log) if line == "--- last log lines ---"), len(log))
    cut = log
    while len(url(body(cut))) > URL_LIMIT and len(cut) > first:
        cut = cut[:first] + cut[first + max((len(cut) - first) // 8, 1):]
    if len(url(body(cut))) > URL_LIMIT:
        return url(PASTE), "%s\n\n%s" % (title, body(log)), True
    return url(body(cut)), "%s\n\n%s" % (title, body(log)), cut != log
