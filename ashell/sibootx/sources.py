"""Tools › Sources, as iLoader X has it: AltStore-format sources (an
AltSource, or SideStore's with beta tracks), iLoader X's own first (with
iLoader X in it; it can't be removed), any other the user adds by its
link, and SideStore's, AltStore's and LiveContainer's suggested. Their apps,
versions and release notes show there, and an app installs as a custom IPA
does. Parsing and fetching from BariStore's store."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

from . import VERSION, http, state
from .log import line as log

# iLoader X's own source, which every copy starts with and can't remove:
# iLoader X is in it, kept up to date with each release.
BUILT_IN = "https://iamgasgass.github.io/iLoaderX/iloaderx.json"

# The official sources of the apps siboot X installs, one tap to add.
SUGGESTED = [
    ("https://apps.sidestore.io", "SideStore"),
    ("https://apps.altstore.io", "AltStore"),
    ("https://github.com/LiveContainer/LiveContainer/releases/download/1.0/apps_ss_lc.json", "LiveContainer + SideStore"),
    # BariStore 1.3.4: the addresses their READMEs and site give.
    ("https://ios.armsx2.net/apps.json", "ARMSX2"),
    ("https://raw.githubusercontent.com/NuvioMedia/NuvioMobile/cmp-rewrite/store.json", "Nuvio"),
    ("https://github.com/luqmanfadlli/NuvioMobile-Enhanced/raw/refs/heads/enhanced/store.json", "Nuvio Enhanced"),
    # Stremio's own source is for AltStore PAL (Apple's encrypted marketplace
    # packages, which can't be signed); this one serves Stremio's own IPA.
    ("https://gorlev.github.io/stremio-altstore/stremio-ios.json", "Stremio"),
]


def client():
    return http.Client(timeout=30, user_agent="sibootx/%s" % VERSION)


def _source(url, name, error="", identifier="", also=()):
    return {"url": url, "name": name, "error": error, "identifier": identifier, "also": list(also)}


def address(url):
    """A source's address as compared (BariStore 1.3.4): the same file under
    another spelling (http or https, www., a trailing slash, the letters of a
    host or of a GitHub owner and repository, GitHub's raw, blob and
    refs/heads forms of one file) is the same source."""
    u = url.strip()
    scheme, sep, rest = u.partition("://")
    if not sep:
        rest = u
    host, _, path = rest.partition("/")
    host = host.lower()
    if host.startswith("www."):
        host = host[4:]
    path, _, query = path.partition("?")
    parts = [p for p in path.split("/") if p]
    if host == "github.com" and len(parts) > 3 and parts[2] in ("raw", "blob"):
        host, parts = "raw.githubusercontent.com", parts[:2] + parts[3:]
        query = "" if query == "raw=true" else query
    if host == "raw.githubusercontent.com" and len(parts) > 2:
        parts[:2] = [parts[0].lower(), parts[1].lower()]
        if parts[2:4] == ["refs", "heads"]:
            del parts[2:4]
    return host + "/" + "/".join(parts) + ("?" + query if query else "")


def listed_as(listed, url):
    """The source of `listed` that `url` is (its address, or one found to be
    the same source: `also`), or None."""
    a = address(url)
    return next((s for s in listed if a == address(s["url"]) or any(a == address(u) for u in s.get("also") or [])),
                None)


def sources():
    """The user's sources, iLoader X's first. A saved error is never read back:
    one an earlier run saved showed as soon as the page opened, before the
    new fetch had even started (BariStore 1.1.0)."""
    try:
        with open(state.path("sources.json"), "rb") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = []
    out = [_source(BUILT_IN, "iLoader X")]
    for s in saved if isinstance(saved, list) else []:
        if isinstance(s, dict) and isinstance(s.get("url"), str) and listed_as(out, s["url"]) is None:
            also = [u for u in s.get("also") or [] if isinstance(u, str)] if isinstance(s.get("also"), list) else []
            out.append(_source(s["url"], s.get("name") if isinstance(s.get("name"), str) else s["url"],
                               identifier=_text(s, "identifier"), also=also))
    return out


def suggested(listed):
    """The suggested sources the user's list doesn't have."""
    return [_source(u, n) for u, n in SUGGESTED if listed_as(listed, u) is None]


def save_sources(listed):
    def saved(s):
        d = {"url": s["url"], "name": s["name"]}
        d.update({k: s[k] for k in ("identifier", "also") if s.get(k)})
        return d

    kept = [saved(s) for s in listed if s["url"] != BUILT_IN]
    try:
        state.write_private(state.path("sources.json"), json.dumps(kept, indent=2))
    except OSError:
        pass


def get(c, url, accept):
    """A GET tried again (after 1 s, then 3 s) when it got no answer at all or
    a server error: a connection can get lost (back from the background
    especially), and a source that failed at once answered a moment later
    (BariStore 1.1.0). A request that timed out isn't tried again."""
    waits = [1, 3]
    while True:
        try:
            r = c.get(url, headers={"Accept": accept})
            if r.status < 500 or not waits:
                return r
            r.read()
            why = "HTTP %d" % r.status
        except http.HttpError as e:
            if e.timeout:
                raise http.HttpError("it did not answer in time", True)
            if not waits:
                raise
            why = str(e)
        wait = waits.pop(0)
        log("sources: %s: %s; trying again in %d s" % (url, why, wait))
        time.sleep(wait)


def _text(v, k):
    x = v.get(k) if isinstance(v, dict) else None
    if isinstance(x, str):
        return x
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        return str(x)
    return ""


def _size(v, k="size"):
    x = v.get(k) if isinstance(v, dict) else None
    return x if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else 0


def screenshots(a):
    """Screenshots as AltSources give them: `screenshots` as URLs, as
    {imageURL, width, height} objects, or as {iphone: […], ipad: […]}; or the
    legacy `screenshotURLs`."""
    def url(v):
        if isinstance(v, str):
            return v
        if isinstance(v, dict) and isinstance(v.get("imageURL"), str):
            return v["imageURL"]
        return None

    def urls(v):
        return [u for u in (url(x) for x in v) if u] if isinstance(v, list) else []

    s = a.get("screenshots")
    out = urls(s.get("iphone")) + urls(s.get("ipad")) if isinstance(s, dict) else urls(s)
    if not out:
        out = urls(a.get("screenshotURLs"))
    return [u for u in out if u.startswith(("https://", "http://"))][:6]


def parse_source(doc, source):
    """Parses an AltSource document (versions[] or the legacy flat fields),
    with the beta tracks of SideStore's format (`releaseChannels`: a track
    name and its releases, newest first). (name, apps)"""
    name = _text(doc, "name") or source["name"]

    def version(v, channel):
        return {"source": name, "source_url": source["url"], "channel": channel, "version": _text(v, "version"),
                "date": _text(v, "date"), "url": _text(v, "downloadURL"), "size": _size(v),
                "sha256": _text(v, "sha256"), "min_os": _text(v, "minOSVersion"),
                "notes": _text(v, "localizedDescription"),
                "warning": "A beta track (%s): pre-release builds may be unstable." % channel if channel else ""}

    apps = []
    for a in doc.get("apps") or [] if isinstance(doc, dict) else []:
        if not isinstance(a, dict):
            continue
        bundle_id = _text(a, "bundleIdentifier")
        if not bundle_id:
            continue
        tracks = []
        for t in a.get("releaseChannels") or [] if isinstance(a.get("releaseChannels"), list) else []:
            releases = t.get("releases") if isinstance(t, dict) else None
            track = _text(t, "track").strip().lower()
            if track and isinstance(releases, list) and releases and isinstance(releases[0], dict):
                tracks.append((track, releases[0]))
        listed = a.get("versions") if isinstance(a.get("versions"), list) else []
        versions = [version(v, "") for v in listed[:1] if isinstance(v, dict)]
        if not versions:
            versions = [version(v, "") for t, v in tracks if t == "stable"]
        if not versions and _text(a, "downloadURL"):
            versions.append({"source": name, "source_url": source["url"], "channel": "",
                             "version": _text(a, "version"), "date": _text(a, "versionDate"),
                             "url": _text(a, "downloadURL"), "size": _size(a), "sha256": "",
                             "min_os": _text(a, "minOSVersion"), "notes": _text(a, "versionDescription"),
                             "warning": ""})
        for t, v in tracks:
            if t != "stable" and not any(x["channel"] == t for x in versions):
                versions.append(version(v, t))
        versions = [v for v in versions if v["url"]]
        if not versions:
            continue
        apps.append({"key": bundle_id, "bundle_id": bundle_id, "name": _text(a, "name"),
                     "developer": _text(a, "developerName"), "subtitle": _text(a, "subtitle"),
                     "description": _text(a, "localizedDescription"), "icon": _text(a, "iconURL"),
                     "tint": _text(a, "tintColor"), "category": _text(a, "category").lower(),
                     "screenshots": screenshots(a), "versions": versions})
    return name, apps


def refresh():
    """Fetches every source (at the same time); the cached catalog stands in
    for sources that don't answer. (catalog, sources)"""
    listed = sources()
    c = client()

    def fetch(s):
        try:
            r = get(c, s["url"], "application/json")
            if not r.ok:
                r.read()
                return "the source answered HTTP %d" % r.status
            doc = r.json()
            return doc if isinstance(doc, dict) else "not an AltSource"
        except http.HttpError as e:
            return "could not reach the source (%s)" % e

    with ThreadPoolExecutor(max(1, min(len(listed), 8))) as pool:
        results = list(pool.map(fetch, listed))
    cached = cached_catalog()
    merged, kept = {}, []
    for s, doc in zip(listed, results):
        if isinstance(doc, dict):
            s["name"], apps = parse_source(doc, s)
            s["identifier"], s["error"] = _text(doc, "identifier"), ""
        else:
            log("sources: %s: %s" % (s["url"], doc))
            s["error"] = doc
            # Its own versions only, in copies: another source's cached ones
            # would keep that source's newer ones out (BariStore 1.3.4).
            apps = [dict(a, versions=[dict(v) for v in a["versions"] if v.get("source_url") == s["url"]])
                    for a in cached if any(v.get("source_url") == s["url"] for v in a["versions"])]
        # One identifier is one source (AltStore adds a source once by it): a
        # second address of it is kept as the first's (`also`), not listed.
        same = next((k for k in kept if s.get("identifier") and k.get("identifier") == s["identifier"]), None)
        if same is not None and s["url"] != BUILT_IN:
            log("sources: %s is %s (%s): left out" % (s["url"], same["url"], s["identifier"]))
            same["also"] = (same.get("also") or []) + [s["url"]] + (s.get("also") or [])
            continue
        kept.append(s)
        for app in apps:
            have = merged.get(app["key"])
            if have is None:
                merged[app["key"]] = app
                continue
            for v in app["versions"]:
                if not any(x["source_url"] == v["source_url"] and x["channel"] == v["channel"]
                           for x in have["versions"]):
                    # The name this source gives it, when it's another (Nuvio
                    # Enhanced has Nuvio's bundle identifier).
                    name = v.pop("app_name", None) or app["name"]
                    if name and name != have["name"]:
                        v["app_name"] = name
                    have["versions"].append(v)
            for k in ("icon", "screenshots", "category"):
                if not have[k]:
                    have[k] = app[k]
    catalog = [merged[k] for k in sorted(merged)]
    try:
        os.makedirs(state.home(), exist_ok=True)
        with open(state.path("catalog.json"), "w", encoding="utf-8") as f:
            json.dump(catalog, f)
    except OSError:
        pass
    listed = kept
    save_sources(listed)
    return catalog, listed


def cached_catalog():
    try:
        with open(state.path("catalog.json"), "rb") as f:
            c = json.load(f)
        return [a for a in c if isinstance(a, dict) and isinstance(a.get("versions"), list)] \
            if isinstance(c, list) else []
    except (OSError, ValueError):
        return []
