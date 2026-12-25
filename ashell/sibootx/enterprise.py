"""Signing with a certificate of the user's own instead of an Apple ID
(BariStore's "Use an enterprise certificate"): a .p12 (its certificate and
key) and the .mobileprovision made for it, usually an enterprise (in-house)
profile for every device and every App ID of the team (`TEAM.*`). Nothing is
asked of Apple: the profile gives the team, the entitlements and how long the
apps last, so there's nothing to refresh until it expires. Any number are
kept, each in a folder of its own in ~/Documents/.sibootx/enterprise/, readable
by this app only; one of them signs, or the Apple ID."""

import datetime
import hashlib
import os
import time

from . import crypto, der, state
from .log import line as log
from .sign import bundle, codesign, p12

DIR = "enterprise"
SELECTED = "selected"       # the id of the one that signs; not there: the Apple ID does
CERT, KEY, PROFILE = "cert.der", "key.der", "profile.mobileprovision"
OFF = "off"                 # when one was kept, its files in DIR itself: there while the Apple ID signed instead


class EnterpriseError(Exception):
    pass


class Enterprise:
    def __init__(self, cert_der, key, profile):
        self.cert_der, self.key, self.profile = cert_der, key, profile
        self.plist = bundle.profile_plist(profile)
        teams = self.plist.get("TeamIdentifier")
        self.team = teams[0] if isinstance(teams, list) and teams and isinstance(teams[0], str) else ""
        self.team_name = self.plist.get("TeamName") if isinstance(self.plist.get("TeamName"), str) else self.team
        self.expires = _unix(self.plist.get("ExpirationDate"))
        ents = self.plist.get("Entitlements")
        self.entitlements = dict(ents) if isinstance(ents, dict) else {}
        app_id = self.entitlements.get("application-identifier")
        prefix = self.team + "."
        self.app_id = app_id[len(prefix):] if isinstance(app_id, str) and app_id.startswith(prefix) else "*"
        self.info = der.cert_info(cert_der)
        self.name = der.name_value(self.info.subject, "2.5.4.3") or "certificate"
        self.serial = self.info.serial.hex()
        # The same certificate for the same App ID (a renewed profile) takes the place of the one kept.
        self.id = hashlib.sha256(cert_der + ("%s.%s" % (self.team, self.app_id)).encode()).hexdigest()[:16]

    def one_app(self):
        """A profile for one App ID (not `TEAM.*` or `TEAM.prefix.*`): every
        app is signed with that App ID's application-identifier, as Feather
        and zsign sign, each under an identifier of its own (iOS tells apps
        apart by CFBundleIdentifier, so they stay side by side; BariStore
        1.3.3)."""
        return not self.app_id.endswith("*")

    def until(self):
        """When the apps it signs stop opening: the profile's end, or the
        certificate's when that comes first (unix seconds; 0 unknown)."""
        return min(x for x in (self.expires, self.info.not_after) if x) if self.expires else 0

    def json(self):
        return {"id": self.id, "name": self.name, "team": self.team, "team_name": self.team_name, "app_id": self.app_id,
                "expires": self.until(), "one_app": self.one_app(), "in_use": self.id == selected()}

    def signs_sidestore(self):
        """False when the profile grants no app group SideStore takes as its
        own: it wouldn't start ("App Group Container Inaccessible")."""
        groups = self.entitlements.get("com.apple.security.application-groups")
        return isinstance(groups, list) and any(isinstance(g, str) and ("group.com.SideStore.SideStore" in g or "*" in g)
                                                for g in groups)


def _unix(v):
    if isinstance(v, datetime.datetime):
        return int(v.replace(tzinfo=v.tzinfo or datetime.timezone.utc).timestamp())
    return 0


def _path(name):
    return os.path.join(state.path(DIR), name)


def _read(folder):
    """The certificate and profile in `folder`, or None."""
    try:
        with open(os.path.join(folder, CERT), "rb") as f:
            cert = f.read()
        with open(os.path.join(folder, KEY), "rb") as f:
            key = crypto.rsa_from_der(f.read())
        with open(os.path.join(folder, PROFILE), "rb") as f:
            profile = f.read()
        return Enterprise(cert, key, profile)
    except (OSError, ValueError, bundle.BundleError):
        return None


def _write(ent):
    folder = _path(ent.id)
    new = not os.path.exists(folder)
    try:
        state.write_private(os.path.join(folder, CERT), ent.cert_der)
        state.write_private(os.path.join(folder, KEY), crypto.rsa_to_der(ent.key))
        state.write_private(os.path.join(folder, PROFILE), ent.profile)
    except OSError:
        if new:
            state.remove_tree(folder)
        raise


def _select(id):
    if id:
        state.write_private(_path(SELECTED), id)
    else:
        _remove(SELECTED)


def _remove(name):
    try:
        os.remove(_path(name))
    except FileNotFoundError:
        pass


def _move_first():
    """The one certificate kept before there could be several (its files in
    DIR itself) goes to a folder of its own, signing if it did."""
    if not any(os.path.exists(_path(n)) for n in (CERT, KEY, PROFILE, OFF)):
        return
    on = not os.path.exists(_path(OFF))     # asked first and removed last
    ent = _read(state.path(DIR))
    if ent is None and os.path.exists(_path(CERT)):
        return                              # it can't be read, as before: left as it is
    try:
        if ent is not None:
            _write(ent)
            if on:
                _select(ent.id)
            log("enterprise: %s has a folder of its own now" % ent.name)
        for name in (CERT, KEY, PROFILE, OFF):
            _remove(name)
    except OSError as e:
        log("enterprise: the certificate stays where it was (%s)" % e)


def selected():
    """The id of the certificate that signs, or "" (the Apple ID)."""
    try:
        with open(_path(SELECTED), encoding="utf-8") as f:
            return f.read().strip()
    except (OSError, ValueError):
        return ""


def use(id):
    """Signs with the kept certificate `id`, or with the Apple ID ("")
    while they all stay."""
    _select(id)
    log("enterprise: %s" % ("%s in use" % id if id else "kept; the Apple ID signs"))


def kept():
    """Every certificate kept, with its profile, in use or not."""
    _move_first()
    try:
        names = os.listdir(state.path(DIR))
    except OSError:
        return []
    ents = [e for e in (_read(_path(n)) for n in names if os.path.isdir(_path(n))) if e is not None]
    return sorted(ents, key=lambda e: (e.name, e.app_id, e.id))


def load():
    """The certificate and profile in use, or None (an Apple ID signs)."""
    _move_first()
    id = selected()
    return next((e for e in kept() if e.id == id), None) if id else None


def save(p12_data, password, profile, udid):
    """Checks the .p12 and the profile belong together, aren't expired and
    cover this iPhone, then keeps them beside the others and signs with them;
    the Enterprise."""
    try:
        cert, key = p12.open_p12(p12_data, password)
    except p12.P12Error as e:
        raise EnterpriseError(str(e))
    try:
        ent = Enterprise(cert, key, profile)
    except (ValueError, bundle.BundleError) as e:
        raise EnterpriseError("That isn't a provisioning profile (%s)." % e)
    listed = ent.plist.get("DeveloperCertificates")
    if not isinstance(listed, list) or not any(bytes(c) == cert for c in listed if isinstance(c, (bytes, bytearray))):
        raise EnterpriseError("The profile wasn't made for this certificate.")
    platforms = ent.plist.get("Platform")
    if isinstance(platforms, list) and platforms and "iOS" not in platforms:
        raise EnterpriseError("This provisioning profile isn't for iOS.")
    now = time.time()
    if ent.expires and ent.expires < now:
        raise EnterpriseError("The profile has expired.")
    if ent.info.not_after and ent.info.not_after < now:
        raise EnterpriseError("The certificate has expired.")
    devices = ent.plist.get("ProvisionedDevices")
    everywhere = ent.plist.get("ProvisionsAllDevices") is True
    if not everywhere and not isinstance(devices, list):
        raise EnterpriseError("This is an App Store profile: iOS takes apps signed with it only from "
                              "the App Store or TestFlight. Use a development, ad hoc or enterprise profile.")
    if not everywhere and udid.lower() not in [d.lower() for d in devices if isinstance(d, str)]:
        raise EnterpriseError("The profile doesn't include this iPhone.")
    if not ent.team:
        raise EnterpriseError("The profile names no team.")
    _move_first()
    _write(ent)
    use(ent.id)
    log("enterprise: %s (team %s, App ID %s) in use" % (ent.name, ent.team, ent.app_id))
    return ent


def remove(id):
    """Deletes the kept certificate `id`; the Apple ID signs if it did."""
    if id == selected():
        _select("")
    if any(e.id == id for e in kept()):
        state.remove_tree(_path(id))


def forget():
    """Deletes them all."""
    state.remove_tree(state.path(DIR))


def sign(ent, ipa_path, build, opts, status, progress, ios=""):
    """install.sign for the enterprise certificate: the same reading and
    signing, every bundle with the one profile and its entitlements. A
    profile for `TEAM.*` takes siboot X's usual identifiers (the original with
    the team appended), one for `TEAM.prefix.*` the same under its prefix; one
    for a single App ID gives every bundle, extensions included, that App
    ID's application-identifier, each app under an identifier of its own, as
    Feather and zsign sign (BariStore 1.3.3: 1.3.2 gave every app the App
    ID, so each install replaced the last). `opts.app_id` (typed, or an app's own when it's signed again over
    itself, its data kept) is used as it is when the profile covers it."""
    from . import catalog, icons, install
    if 0 < ent.until() < time.time():
        raise install.InstallError("The certificate or its profile has expired: use another in Settings, or your Apple ID.")
    status("Reading the app")
    shown = [-1]

    def reading(done, total):
        pct = done * 100 // max(total, 1)
        if pct != shown[0]:
            shown[0] = pct
            progress("Reading the app", pct)

    ipa = bundle.Ipa(ipa_path, reading)
    if opts.copy:
        if not ipa.main_app().id.startswith("com.kdt.livecontainer"):
            raise install.InstallError("Only LiveContainer can be made into %s." % opts.copy)
        bundle.livecontainer_copy(ipa, opts.copy, ent.team)
    if opts.remove_extensions:
        log("install: %d extension files left out" % ipa.drop_extensions())
    install.apply_info(ipa, opts, status)
    main = ipa.main_app()
    install.check_ios(main, ios)
    if ipa.watch_apps:
        log("install: %s's Apple Watch app left out (%s)" % (main.name, ", ".join(ipa.watch_apps)))
    if ipa.leftovers:
        log("install: %d file(s) macOS added to the IPA left out (__MACOSX, ._ files)" % ipa.leftovers)
    if opts.icon:
        picture = icons.custom_icon(opts.icon)
        if picture is None:
            raise install.InstallError("The icon chosen for %s is gone: choose it again." % main.name)
        try:
            bundle.replace_icon(ipa, main, picture)
        except ValueError as e:
            raise install.InstallError("That picture can't be an icon (%s): choose a PNG or JPEG." % e)
    bundles = ipa.bundles()
    special = install.special_of(main, bundles)
    if special == install.SIDESTORE and not ent.signs_sidestore():
        raise install.InstallError("SideStore can't be signed with this certificate: its profile has no "
                                   "SideStore app group, and SideStore won't start without one. Sign it with your Apple ID (Settings).")
    build = build or catalog.recognize(main.id, special == install.SIDESTORE_LC)
    prefix = "" if ent.one_app() else ent.app_id[:-1]       # "prefix." for TEAM.prefix.*
    if opts.app_id:
        install.custom_identifier(opts.app_id, ent.team)        # reads as an identifier
        wanted = opts.app_id.strip()
        main_new = wanted if wanted.startswith(prefix) else prefix + install.new_identifier(wanted, ent.team)
    else:
        main_new = prefix + install.new_identifier(main.id, ent.team)
    ids = install.identifiers([b for b in bundles if b.kind != bundle.FRAMEWORK], main, main_new)
    planned = {}
    for b in bundles:
        if b.kind == bundle.FRAMEWORK:
            continue
        new_id = ids[b.dir]
        entitlements = dict(ent.entitlements)
        entitlements["application-identifier"] = "%s.%s" % (ent.team, ent.app_id if ent.one_app() else new_id)
        entitlements["com.apple.developer.team-identifier"] = ent.team
        planned[b.dir] = bundle.Signing(new_id, ent.profile, entitlements)
    try:
        chain = install.chain(ent.cert_der)
    except install.InstallError:
        log("enterprise: the certificate's issuer is no Apple CA siboot X knows; signing without a chain")
        chain = []
    plan = bundle.Plan(codesign.Identity(ent.cert_der, chain, ent.key, ent.team, ent.name), planned, {}, [])
    status("Signing")
    started = time.monotonic()
    out = install.signed_path()
    packing = bundle.sign(ipa, plan, out, lambda n, t: progress("Signing %d of %d" % (n, t), n * 100 // max(t, 1)))
    status("Packing the app")
    size = ipa.write(packing)
    log("install: signed with the enterprise certificate and packed in %.1f s (%.1f MB)"
        % (time.monotonic() - started, size / 1e6))
    framework = next((b for b in bundles if b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore"), None)
    return install.Prepared(ipa=out, source=ipa_path, bundle_id=main_new, original_id=main.id, name=main.name,
                            version=main.version, build=build, expires=ent.until(), cert_serial=ent.serial,
                            increased_memory=ent.entitlements.get(install.INCREASED_MEMORY_ENTITLEMENT) is True,
                            special=special, info=dict(main.info), executable="%s/%s" % (main.dir, main.executable),
                            sidestore_executable="%s/%s" % (framework.dir, framework.executable) if framework else None,
                            requests=packing.requests, watch_apps=list(ipa.watch_apps))
