"""Developer portal › Anisette on this iPhone › Client configuration, with the
fields of SideStore's page of that name: what this iPhone's own anisette
engine tells Apple it is. A value left out is siboot X's own. Servers keep
what they say themselves: none of this reaches a sign-in made through one."""

import hashlib
import json
import re
import uuid

from .. import http, state
from ..log import line as log

# siboot X's own Xcode version and language (GrandSlam and the developer services).
XCODE, LOCALE = "14.2 (14C18)", "en_US"
_ZONE = r"[A-Za-z0-9_+:/ -]{1,64}"
# Each value: its key in SideStore's file, the other names it goes by in one (an older SideStore's, a server's, the
# header's), what the page calls it, what it has to look like, and how to say so.
FIELDS = (
    ("clientInfo", ("client_info", "X-Mme-Client-Info", "X-MMe-Client-Info"), "Client Info",
     r"<[^<>;]{1,64}> <[^<>;]{1,32};[^<>;]{1,32};[^<>;]{1,32}> <[^<>]{1,256}>",
     "looks like <MacBookPro18,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"),
    ("userAgent", ("user_agent", "User-Agent"), "User Agent", r"[ -~]{1,256}", "is one line of plain letters"),
    ("customDeviceID", ("custom_device_id", "deviceUniqueIdentifier", "X-Mme-Device-Id"), "Device Identifier",
     r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", "is a UUID"),
    ("customLocalUserID", ("custom_local_user_id", "localUserID", "X-Apple-I-MD-LU"), "Local User ID",
     r"[!-~]{1,128}", "is letters and digits, with no space"),
    ("customSerialNumber", ("custom_serial_number", "serialNumber", "X-Apple-I-SRL-NO"), "Serial Number",
     r"[A-Za-z0-9]{1,32}", "is letters and digits"),
    ("customRoutingInfo", ("custom_routing_info", "routingInfo", "X-Apple-I-MD-RINFO"), "Routing Info",
     r"[0-9]{1,19}", "is a number"),
    ("customLocale", ("custom_locale", "locale", "X-Apple-Locale"), "Locale",
     r"[A-Za-z]{2,3}([_-][A-Za-z0-9]{2,8}){0,3}", "looks like en_US"),
    ("customTimeZone", ("custom_time_zone", "timeZone", "X-Apple-I-TimeZone"), "Time Zone", _ZONE, "looks like UTC or EDT"),
    ("customXcodeVersion", ("custom_xcode_version", "xcodeVersion", "X-Xcode-Version"), "Xcode Version",
     r"[A-Za-z0-9.() ]{1,64}", "looks like 26.0 (26A242)"),
)
# What Apple is told when an identity is made: with another of these it's another Mac, with an identity of its own.
IDENTITY = ("clientInfo", "customDeviceID", "customLocalUserID")


def defaults():
    """siboot X's own values; empty ones are the identity's or Apple's, or not sent at all."""
    from . import anisette
    own = {key: "" for key, *_ in FIELDS}
    own.update(clientInfo=anisette.CURRENT_MAC_CLIENT_INFO, userAgent=anisette.CURRENT_MAC_USER_AGENT,
               customLocale=LOCALE, customXcodeVersion=XCODE)
    return own


def clean(values):
    """The values that differ from siboot X's own, checked. ValueError says which one can't be sent."""
    out, own = {}, defaults()
    for key, _, title, shape, looks in FIELDS:
        v = values.get(key)
        if v is None:
            continue
        if not isinstance(v, str):
            raise ValueError("%s isn't text." % title)
        v = v.strip()
        if key == "clientInfo":
            # Apple refuses the newer spelling since November 2026 (claim_info does the same for a server's).
            v = " ".join(v.split()).replace("<macOS;", "<Mac OS X;")
        if not v or v == own[key]:
            continue
        if not re.fullmatch("[ -~]+", v) or not re.fullmatch(shape, v):
            raise ValueError("%s %s." % (title, looks))
        out[key] = v
    return out


def current():
    """What's saved. A value that couldn't be sent (settings.json edited by hand) counts as left out."""
    out, saved = {}, state.settings()["anisette_client"]
    for key, *_ in FIELDS:
        try:
            out.update(clean({key: saved.get(key)}))
        except ValueError:
            pass
    return out


def _found(text):
    try:
        d = json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError("That isn't JSON.") from None
    if not isinstance(d, dict):
        raise ValueError("That isn't a client configuration.")
    found = {}
    for key, others, *_ in FIELDS:
        name = next((n for n in (key,) + others if d.get(n) is not None), None)
        if name is not None:
            found[key] = d[name]
    if d and not found:
        raise ValueError("That isn't a client configuration.")
    return found


def named(text):
    """The keys a configuration's JSON gives a value for, siboot X's own or not."""
    return set(_found(text))


def parse(text):
    """The values in a configuration file, SideStore's or one siboot X or iLoader X exported, or in what a server
    answers. ValueError when it's neither."""
    return clean(_found(text))


def as_json(values):
    """As SideStore exports it: the client info and user agent always, the others only when set."""
    own = defaults()
    full = {key: values.get(key) or (own[key] if key in ("clientInfo", "userAgent") else "") for key, *_ in FIELDS}
    return json.dumps({k: v for k, v in full.items() if v}, indent=2)


def identity(values):
    """What tells the identities apart: "" for siboot X's own Mac."""
    if not any(k in values for k in IDENTITY):
        return ""
    return hashlib.sha256("\n".join(values.get(k, "") for k in IDENTITY).encode()).hexdigest()[:8]


def fetch(client, servers):
    """(server, its /v3/client_info as text): the first of `servers` that answers. RuntimeError when none does."""
    why = "no server to ask"
    for server in servers:
        try:
            r = client.get(server + "/v3/client_info", timeout=15)
            if not r.ok:
                raise http.HttpError("HTTP %d" % r.status)
            text = r.read().decode("utf-8", "replace")
            if len(text) > 16384:
                raise ValueError("its answer is too long")
            parse(text)
            return server, json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except (http.HttpError, ValueError) as e:
            why = "%s: %s" % (server.split("://", 1)[-1], e)
            log("anisette: client info: %s" % why)
    raise RuntimeError("No anisette server answered (%s)" % why)
