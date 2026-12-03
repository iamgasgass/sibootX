"""Settings › Log: one block of plain text to share when something fails,
with the recent log; Run checks adds network, tunnel and sign-in checks
(BariStore's doctor). Never holds the password, tokens, keys or the pairing
record; the email and UDID are shortened."""

import os
import platform
import sys
import time

from . import VERSION, ashell, install, sources, state
from .apple import anisette, gsa
from .device import services, session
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
    add("connection", "Wi-Fi and LocalDevVPN" if why is None else why)
    add("device port", "%s" % (session._saved_port() or "%d (none saved)" % session.PAIRING_PORT))
    if checks and why is None:
        try:
            add("pairing svc", "%s:%d" % session.endpoint())
        except Exception as e:
            add("pairing svc", str(e))
    record = flow.load_record()
    if record:
        add("pairing", "yes, %s (%s), udid %s" % (record.peer.name, record.peer.model, short(record.peer.udid, 8)))
        if checks and why is None:
            try:
                s = app.device()
                add("tunnel", "ok, %d services, Developer Mode %s" % (len(s.services), services.developer_mode(s)))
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
        servers = [chosen] if chosen else anisette.SERVERS
        for server in servers:
            add("anisette", "%-32s %s" % (server, reach(server + "/v3/client_info")))
        # A made-up account through the first (or the chosen) server: tells
        # which client Apple takes from this network today.
        for claim in anisette.CLAIMS:
            add("sign-in", "as %-12s %s" % (claim, gsa.probe(servers[0], claim)))
        add("github", reach("https://api.github.com/repos/iamgasgass/iLoaderX/releases?per_page=1"))
    entries = install.installed()
    add("installed", "%d app(s)" % len(entries))
    for e in entries:
        out.append("  %s %s (%d h left)" % (e.name, e.version, max(e.expires - int(time.time()), 0) // 3600))
    out.append("--- last log lines ---")
    out += state.read_text("sibootx.log").splitlines()[-200:]
    return "\n".join(out)
