"""From an IPA to an app on the iPhone, signed the way iLoader X signs
(its vendored isideload, `Engine.performSign`):

* One App ID per app: the app's identifier with the team after it, made only
  when the team lacks it. Every extension is signed with the app's profile
  and entitlements, under the app's identifier plus its own suffix, so it
  costs no App ID of its own.
* Increased Memory Limit on the App ID, where it's safe: not for an app
  store that renews its own App ID (SideStore, AltStore), which would
  register the next one without it. Madeira needs it.
* An app group, `group.<App ID>` (SideStore's inside LiveContainer), for
  every app but Madeira, which can't restore one on a new App ID.
* What AltServer gives AltStore-family apps: `ALTAppGroups`, the certificate
  as `ALTCertificate.p12` with `ALTCertificateID`, AltStore's `ALTDeviceID`
  and the pairing sealed as `ALTPairingFile.dat`; StikStore's
  `Certificate.p12`; LiveContainer's keychain groups.

Then the install (AFC to /PublicStaging, installation_proxy) and the record
Tools › Sideloaded apps and My apps refresh from."""

import calendar
import datetime
import hashlib
import json
import os
import pkgutil
import time
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import catalog, courier, der, state
from .apple import portal as portal_mod
from .device import services
from .log import line as log
from .sign import bundle, codesign, p12

INCREASED_MEMORY = "INCREASED_MEMORY_LIMIT"
INCREASED_MEMORY_ENTITLEMENT = "com.apple.developer.kernel.increased-memory-limit"

# Whether the App ID gets Increased Memory Limit first: OFF; REQUIRED, the
# app needs it (Madeira): a profile without it stops the install; PREFERRED,
# a refusal only leaves it out. What counts is the profile Apple issues after
# the request, not Apple's answer to it: an App ID that has it already keeps
# it whatever the answer, and an accepted request can still come back
# without it.
OFF, REQUIRED, PREFERRED = "off", "required", "preferred"

# The apps signing sets up as AltServer does (isideload's `SpecialApp`).
SIDESTORE, SIDESTORE_LC, LIVECONTAINER, ALTSTORE, STIKSTORE = (
    "sidestore", "sidestore-lc", "livecontainer", "altstore", "stikstore")

# The stores siboot X never asks Increased Memory Limit for.
STORES = (SIDESTORE, SIDESTORE_LC, ALTSTORE, STIKSTORE)

# What the user answers to stop rather than revoke a certificate.
KEEP_IT = "Don't revoke anything"


class InstallError(Exception):
    pass


# LiveContainer's own copies, which run more apps at once (BariStore's).
LIVECONTAINER_COPIES = ("LiveContainer2", "LiveContainer3")


class Options:
    """What the user chose for an install (BariStore's install options), kept
    with the app so every later signing applies them: remove_extensions,
    leave app extensions out (no widgets; fewer bundles to sign);
    increased_memory, ask Apple for Increased Memory Limit (siboot X turns it
    on where it's safe unless this is off; Madeira always needs it); icon, a
    picture of the user's as the app's icon (a file in app-icons/), "" keeps
    the app's own; app_id, an App ID the user typed or picked to reuse (with
    the team), "" for siboot X's own; copy, "LiveContainer2" or
    "LiveContainer3" made from LiveContainer as LiveContainer makes them, ""
    for the app as it is; main_profile, the extensions signed with the app's
    App ID and profile, as SideStore's "Keep App Extensions (Use Main
    Profile)" and BariStore 1.3.4 sign them (one App ID for the whole app,
    siboot X's way since its start), else an App ID and profile for each.

    And what changes the app's Info.plist (bundle.apply_info_options): name,
    the display name ("" keeps the app's own); any_device, UISupportedDevices
    left out; file_sharing, the app's Documents in Files (UIFileSharingEnabled
    and LSSupportsOpeningDocumentsInPlace); min_ios, its MinimumOSVersion
    ("" keeps the app's own)."""

    def __init__(self, remove_extensions=False, increased_memory=True, icon="", app_id="", copy="", main_profile=True,
                 name="", any_device=False, file_sharing=False, min_ios=""):
        self.remove_extensions, self.increased_memory, self.icon = remove_extensions, increased_memory, icon
        self.app_id = app_id
        self.copy = copy if copy in LIVECONTAINER_COPIES else ""
        self.main_profile = main_profile
        # Kept only when valid: one read back from an older or edited file is dropped, not refused.
        try:
            self.name = bundle.valid_name(name)
        except ValueError:
            self.name = ""
        try:
            self.min_ios = bundle.valid_min_ios(min_ios)
        except ValueError:
            self.min_ios = ""
        self.any_device, self.file_sharing = any_device is True, file_sharing is True

    def json(self):
        return {"remove_extensions": self.remove_extensions, "increased_memory": self.increased_memory,
                "icon": self.icon, "app_id": self.app_id, "copy": self.copy, "main_profile": self.main_profile,
                "name": self.name, "any_device": self.any_device, "file_sharing": self.file_sharing,
                "min_ios": self.min_ios}

    def edits_info(self):
        """Whether these options change the app's Info.plist."""
        return bool(self.name or self.any_device or self.file_sharing or self.min_ios)

    @classmethod
    def of(cls, d, defaults=None):
        """From what the page or installed.json has; what's missing from
        `defaults` (Settings › Install options), else siboot X's."""
        d = d if isinstance(d, dict) else {}
        base = defaults if isinstance(defaults, dict) else {}
        flag = lambda k, default: d[k] if isinstance(d.get(k), bool) else \
            base[k] if isinstance(base.get(k), bool) else default
        text = lambda k: d.get(k) if isinstance(d.get(k), str) else ""
        return cls(flag("remove_extensions", False), flag("increased_memory", True), text("icon"), text("app_id"),
                   text("copy"), flag("main_profile", True), text("name"), d.get("any_device") is True,
                   d.get("file_sharing") is True, text("min_ios"))

    @classmethod
    def defaults(cls):
        return cls.of({}, state.settings())


def apply_info(ipa, opts, status=None):
    """The options that change the app's Info.plist (a name, every device,
    Documents in Files, a minimum iOS), on the IPA as read, before signing:
    siboot X's signing and an enterprise certificate's alike."""
    if not opts.edits_info():
        return
    if status:
        status("Changing the app's Info.plist")
    try:
        changes = bundle.apply_info_options(ipa, opts.name, opts.any_device, opts.file_sharing, opts.min_ios)
    except (bundle.BundleError, ValueError, OverflowError) as e:
        raise InstallError("The app's Info.plist can't be changed (%s)." % e)
    log("install: Info.plist: %s" % ("; ".join(changes) or "nothing to change"))


def runs_on(minimum, ios):
    """Whether an app whose oldest iOS is `minimum` runs on `ios`; yes when
    either can't be told."""
    need, have = numbers(minimum), numbers(ios)
    return not need or not have or have >= need


def numbers(version):
    """"16.4.1" as [16, 4, 1], without the zeros at its end; [] for anything else."""
    parts = str(version or "").strip().split(".")
    if not all(p.isascii() and p.isdigit() for p in parts):
        return []
    out = [int(p) for p in parts]
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def check_ios(main, ios):
    """Stops an app that needs a newer iOS before it's signed: iOS would refuse it only at the end."""
    need = main.info.get("MinimumOSVersion")
    if isinstance(need, str) and not runs_on(need, ios):
        raise InstallError("%s needs iOS %s or later, and this iPhone has iOS %s." % (main.name, need, ios))


def custom_identifier(typed, team):
    """An identifier typed for a custom App ID (BariStore's): letters, digits,
    '-' and '.', with the team appended as siboot X's own are (an App ID
    belongs to one team everywhere)."""
    i = typed.strip()
    ok = "." in i and not i.startswith(".") and not i.endswith(".") and ".." not in i and \
        all(c.isascii() and (c.isalnum() or c in ".-") for c in i)
    if not ok:
        raise InstallError("A custom App ID looks like com.example.app: letters, digits, '-' and dots.")
    full = i if i.endswith("." + team) else new_identifier(i, team)
    if len(full) > 155:
        raise InstallError("That App ID is too long.")
    return full


def special_of(main, bundles):
    if main.id == "com.rileytestut.AltStore":
        return ALTSTORE
    if main.id == "com.SideStore.SideStore":
        return SIDESTORE
    if main.id == "app.stik.store":
        return STIKSTORE
    if any(b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore" for b in bundles):
        return SIDESTORE_LC
    return LIVECONTAINER if main.id == "com.kdt.livecontainer" else None


class Shared:
    """What one install, or one refresh pass, asks Apple once for every app:
    the certificate, and the team's App IDs (ones the task makes join them)."""

    def __init__(self, cert, app_ids):
        self.cert, self.app_ids = cert, app_ids


class Context:
    """`ask(title, message, options)`: the user's pick (None cancels);
    `status(text)`, `progress(text, pct)` for the page."""

    def __init__(self, portal, team, udid, device_name, ask, status, progress):
        self.portal, self.team, self.udid, self.device_name = portal, team, udid, device_name
        self.ask, self.status, self.progress = ask, status, progress
        self.courier = None     # courier.Choice for an install; a refresh has nothing to hand over


def left_out(n):
    """What the no-room prompt says of the certificates it can't offer:
    Xcode's, which Apple doesn't let siboot X revoke (`portal.ios_certificate`)."""
    return "Not listed: %s, the kind Xcode makes, which Apple doesn't let siboot X revoke." % (
        "an Apple Development certificate" if n == 1 else "%d Apple Development certificates" % n)


def date(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def certificate(ctx):
    """The certificate siboot X signs with. When the Apple Account has no room
    for a new one (7460), the user picks one to revoke: none is revoked
    without asking."""
    team = ctx.team.id
    try:
        return ctx.portal.certificate(team)
    except portal_mod.PortalError as e:
        if e.code != portal_mod.CERTS_FULL:
            raise InstallError(str(e))
    certs = ctx.portal.certificate_list(team)
    labels = ["Revoke %s%s (…%s)" % (c.name, ", until %s" % date(c.expires) if c.expires else "", c.serial[-6:])
              for c in certs]
    message = ("Revoke one so siboot X can make its own? Apps signed with it stop opening until they're signed "
               "again.")
    if certs.apple_development:
        message += " " + left_out(certs.apple_development)
    pick = ctx.ask("No room for another certificate", message, labels + [KEEP_IT])
    if pick not in labels:
        raise InstallError("Stopped. Nothing was revoked.")
    c = certs[labels.index(pick)]
    ctx.status("Revoking the certificate")
    log("install: revoking certificate %s (%s)" % (c.serial, c.name))
    ctx.portal.revoke(team, c.serial)
    return ctx.portal.certificate(team)


def shared(ctx):
    """The certificate, this iPhone registered with the team, and the team's
    App IDs, at the same time."""
    ctx.status("Registering this iPhone and getting the certificate")
    team = ctx.team.id
    with ThreadPoolExecutor(3) as pool:
        cert = pool.submit(certificate, ctx)
        device = pool.submit(ctx.portal.ensure_device, team, ctx.udid, ctx.device_name)
        app_ids = pool.submit(ctx.portal.app_ids, team)
        try:
            device.result()
        except portal_mod.PortalError as e:
            raise InstallError("Apple wouldn't register this iPhone (%s)." % e)
        return Shared(cert.result(), app_ids.result())


class Prepared:
    """A signed IPA ready to install, and what it is: `bundle_id` as
    installed (with the team), `build` which of iLoader X's builds it
    is, `expires` its profile's end (unix seconds; 0 unknown), `info` the
    app's Info.plist, `executable` / `sidestore_executable` the zip entries
    of the main executable and SideStore's inside LiveContainer, for the
    hand-off; `increased_memory` whether its profile has Increased Memory
    Limit (`memory_refused`, Apple's words when it refused it), `special`
    which AltServer-like setup it got, `requests` the kinds of JIT request
    found in its code (codesign.jit_requests), `watch_apps` the Apple Watch
    apps signing left out."""

    def __init__(self, **kw):
        self.increased_memory, self.special, self.requests = True, None, []
        self.memory_refused = ""
        self.watch_apps, self.ext_ids, self.extensions = [], [], 0
        self.opens_signed_in = self.takes_token = False     # it carries SignInCourier, and takes the token
        self.__dict__.update(kw)
        self.requests = sorted(self.requests)


def new_identifier(original, team):
    """The identifier the app gets: its own with the team after it."""
    return original if original.endswith("." + team) else "%s.%s" % (original, team)


def identifiers(apps, main, main_new):
    """The identifier each app/extension bundle gets, by its folder: the app's
    new one, an extension's own under it, and one that isn't under the app's
    by its last part, numbered when another has that already (iOS refuses two
    extensions with one identifier)."""
    under = [b for b in apps if b.dir != main.dir and b.id.startswith(main.id + ".")]
    out = {b.dir: "%s.%s" % (main_new, b.id[len(main.id) + 1:]) for b in under}
    out[main.dir] = main_new
    for b in apps:
        if b.dir not in out:
            name = "%s.%s" % (main_new, b.id.rsplit(".", 1)[-1] or "extension")
            out[b.dir] = next(i for i in [name] + ["%s%d" % (name, n) for n in range(2, len(apps) + 2)]
                              if i not in out.values())
    return out


def app_id_name(original, main_identifier, identifier, name, team):
    """The name the App ID `identifier` of a bundle called `name` is
    registered with, for an app first `original` installed as
    `main_identifier` (BariStore 1.3.4): the bundle's name under the app's
    own identifier, else the identifier as Xcode names its App IDs ("XC com
    example app"): an app under a custom or random identifier is not named to
    Apple (BariStore's issue 22: a custom App ID still sent the app's name)."""
    plain = lambda i: ".".join(p for p in i.split(".") if p != team)
    base, own = plain(main_identifier), plain(original)
    if base == own or (base.startswith(own) and base[len(own):].isdigit()):
        return name
    return "XC " + plain(identifier).replace(".", " ")


def fewer(own):
    """What makes an app need fewer App IDs, said when Apple has too few."""
    return " Use main profile needs only one." if len(own) > 1 else ""


INTERMEDIATES = ("AppleWWDRCAG3.cer", "AppleWWDRCAG4.cer", "AppleWWDRCAG5.cer", "AppleWWDRCAG6.cer",
                 "AppleWWDRCAG2.cer")
ROOTS = ("AppleRootCA.cer", "AppleRootCAG3.cer")


def _cert(name):
    return pkgutil.get_data(__package__, "certs/" + name)


def chain(leaf):
    """Apple's intermediate and root for the certificate Apple issued."""
    info = der.cert_info(leaf)
    for name in INTERMEDIATES:
        cert = _cert(name)
        try:
            i = der.cert_info(cert)
        except ValueError:
            continue
        if i.subject != info.issuer:
            continue
        out = [cert]
        for root in ROOTS:
            r = _cert(root)
            if der.cert_info(r).subject == i.issuer:
                out.append(r)
                break
        return out
    raise InstallError("the certificate Apple issued chains to an Apple CA siboot X doesn't know")


def seal_pairing(pairing, machine_id):
    """AltServer's seal of the pairing for AltStore 2.3: AES-256-GCM under
    SHA-256 of the certificate's machine id, laid out as CryptoKit's combined
    box (12-byte nonce, ciphertext, tag)."""
    nonce = os.urandom(12)
    return nonce + AESGCM(hashlib.sha256(machine_id.encode()).digest()).encrypt(nonce, pairing, None)


def app_id_cost(sh, original_id, team):
    """What the App IDs signing makes would leave a free team with, for the
    question before a custom IPA is signed: (new, left, next expiry), or
    None when it makes none."""
    i = new_identifier(original_id, team.id)
    if not team.free or any(a.identifier == i for a in sh.app_ids):
        return None
    nxt = min((a.expires for a in sh.app_ids if a.expires > 0), default=None)
    return 1, max(portal_mod.FREE_APP_IDS - len(sh.app_ids), 0), nxt


def _unix(v):
    if isinstance(v, datetime.datetime):
        return calendar.timegm(v.utctimetuple())
    return 0


def sign(ctx, sh, ipa_path, build, record, opts=None, ios=""):
    """Signs the IPA at `ipa_path` for this iPhone, with the user's `opts`
    (Options). `ios`: the iPhone's, which has to be the app's minimum or newer. `record` is the pairing, which AltStore 2.3 takes sealed in its
    bundle."""
    opts = opts or Options()
    team = ctx.team.id
    ctx.status("Reading the app")
    shown = [-1]

    def reading(done, total):
        pct = done * 100 // max(total, 1)
        if pct != shown[0]:
            shown[0] = pct
            ctx.progress("Reading the app", pct)

    ipa = bundle.Ipa(ipa_path, reading)
    if opts.copy:
        if not ipa.main_app().id.startswith("com.kdt.livecontainer"):
            raise InstallError("Only LiveContainer can be made into %s." % opts.copy)
        ctx.status("Making %s" % opts.copy)
        bundle.livecontainer_copy(ipa, opts.copy, team)
    if opts.remove_extensions:
        log("install: %d extension files left out" % ipa.drop_extensions())
    apply_info(ipa, opts, ctx.status)
    main = ipa.main_app()
    check_ios(main, ios)
    bundles = ipa.bundles()
    if ipa.watch_apps:
        log("install: %s's Apple Watch app left out (%s)" % (main.name, ", ".join(ipa.watch_apps)))
    if ipa.leftovers:
        log("install: %d file(s) macOS added to the IPA left out (__MACOSX, ._ files)" % ipa.leftovers)
    special = special_of(main, bundles)
    build = build or catalog.recognize(main.id, special == SIDESTORE_LC)
    madeira = build == catalog.MADEIRA
    if madeira:
        memory = REQUIRED
    elif not opts.increased_memory:
        memory = OFF        # the user turned it off
    elif special in (SIDESTORE, SIDESTORE_LC, ALTSTORE, STIKSTORE):
        memory = OFF        # stores that register their App ID again each week without it
    else:
        memory = PREFERRED
    main_new = custom_identifier(opts.app_id, team) if opts.app_id else new_identifier(main.id, team)
    apps = [b for b in bundles if b.kind != bundle.FRAMEWORK]
    ids = identifiers(apps, main, main_new)
    # Use main profile (the default): the app alone gets an App ID and a profile; else each extension too.
    own = [b for b in apps if b.dir == main.dir or not opts.main_profile]

    # The App IDs: the team's, new ones only for what is missing.
    known = lambda i: next((a for a in sh.app_ids if a.identifier == i), None)
    missing = [b for b in own if known(ids[b.dir]) is None]
    left = max(portal_mod.FREE_APP_IDS - len(sh.app_ids), 0) if ctx.team.free else 1 << 30
    if len(missing) > left:
        nxt = min((a.expires for a in sh.app_ids if a.expires > 0), default=None)
        when = " Another frees up on %s." % date(nxt) if nxt else ""
        if left == 0:
            raise InstallError("This Apple Account has used all %d App IDs for this week.%s%s" % (
                portal_mod.FREE_APP_IDS, when, fewer(own)))
        raise InstallError("Not enough App IDs: this app needs %d, %d of %d are left this week.%s%s" % (
            len(missing), left, portal_mod.FREE_APP_IDS, when, fewer(own)))
    app_ids = {}
    for b in own:
        found = known(ids[b.dir])
        if found is None:
            ctx.status("Registering an App ID for %s" % b.name)
            try:
                found = ctx.portal.add_app_id(team, ids[b.dir], app_id_name(main.id, main_new, ids[b.dir], b.name,
                                                                            team))
            except portal_mod.PortalError as e:
                if e.code in (9120, 9401) or "maximum" in e.message.lower():
                    raise InstallError("Apple has no App ID left for %s this week (%s). Wait for one to expire.%s"
                                       % (b.name, e, fewer(own)))
                raise InstallError("Apple refused the App ID %s (%s)." % (ids[b.dir], e))
            log("install: new App ID %s" % found.identifier)
            sh.app_ids.append(found)
        app_ids[b.dir] = found
    app_id = app_ids[main.dir]

    # Increased Memory Limit (the app's), then the app group, then the profiles.
    memory_refused = ""
    if memory != OFF:
        ctx.status("Turning on Increased Memory Limit")
        try:
            ctx.portal.add_capability(team, app_id, INCREASED_MEMORY)
            log("install: Increased Memory Limit on %s" % app_id.identifier)
        except portal_mod.PortalError as e:
            # Judged by the profile below: the App ID may have it already.
            memory_refused = str(e)
            log("install: Apple refused Increased Memory Limit: %s" % e)
    group = None if madeira else (
        "group.com.SideStore.SideStore.%s" % team if special == SIDESTORE_LC else "group.%s" % main_new)
    grouped = False
    if group:
        ctx.status("Setting up the app group")
        try:
            group_id = ctx.portal.group_id(team, group)
            if group_id:
                grouped = ctx.portal.assign_group(team, app_id, group_id)
                for b in own[1:]:
                    try:
                        ctx.portal.assign_group(team, app_ids[b.dir], group_id)
                    except portal_mod.PortalError as e:
                        log("install: app group for %s: %s" % (b.name, e))
            else:
                log("install: the team refuses app groups")
        except portal_mod.PortalError as e:
            log("install: app group %s: %s" % (group, e))
    profiles = {}
    expires = 0
    for b in own:
        ctx.status("Getting the profile for %s" % b.name)
        try:
            profile = ctx.portal.profile(team, app_ids[b.dir])
        except portal_mod.PortalError as e:
            raise InstallError("Apple wouldn't issue a provisioning profile for %s (%s)." % (b.name, e))
        p = bundle.profile_plist(profile)
        until = _unix(p.get("ExpirationDate"))
        expires = min(expires, until) if expires and until else expires or until
        entitlements = p.get("Entitlements")
        if not isinstance(entitlements, dict):
            raise InstallError("Apple's provisioning profile has no entitlements")
        profiles[b.dir] = (profile, entitlements, ids[b.dir])
    increased_memory = profiles[main.dir][1].get(INCREASED_MEMORY_ENTITLEMENT) is True
    if memory == REQUIRED and not increased_memory:
        raise InstallError("Apple refused Increased Memory Limit, which %s needs (%s)." % (main.name, memory_refused)
                           if memory_refused else
                           "Apple's profile for %s came without Increased Memory Limit, which it needs. Try again in a "
                           "minute." % main.name)
    if len(own) < len(apps):
        log("install: %d extension(s) signed with the profile of %s" % (len(apps) - len(own), main_new))
    elif len(own) > 1:
        log("install: %d extension(s) signed with App IDs of their own" % (len(own) - 1))

    # Every app and extension bundle: its profile (the app's, with Use main profile) and entitlements.
    planned = {}
    for b in apps:
        profile, entitlements, signed_as = profiles.get(b.dir) or profiles[main.dir]
        entitlements = dict(entitlements)
        if b.dir != main.dir:
            # Increased Memory Limit is the app's (BariStore 1.3.4).
            entitlements.pop(INCREASED_MEMORY_ENTITLEMENT, None)
        entitlements["application-identifier"] = "%s.%s" % (team, signed_as)
        entitlements["com.apple.developer.team-identifier"] = team
        if special in (SIDESTORE_LC, LIVECONTAINER):
            entitlements["keychain-access-groups"] = ["%s.com.kdt.livecontainer.shared" % team] + [
                "%s.com.kdt.livecontainer.shared.%d" % (team, n) for n in range(1, 128)]
        planned[b.dir] = bundle.Signing(ids[b.dir], profile, entitlements)

    # What AltServer gives AltStore-family apps.
    cert = sh.cert
    info_edits, add_files = {}, []
    if grouped and group and special in (SIDESTORE, SIDESTORE_LC, ALTSTORE):
        for b in bundles:
            if b.kind != bundle.FRAMEWORK:
                info_edits.setdefault(b.dir, {})["ALTAppGroups"] = [group]
    if special == ALTSTORE:
        info_edits.setdefault(main.dir, {})["ALTDeviceID"] = ctx.udid
    if special in (SIDESTORE, SIDESTORE_LC, ALTSTORE, STIKSTORE):
        target = main
        if special == SIDESTORE_LC:
            target = next((b for b in bundles if b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore"),
                          None)
        if target is not None and cert.machine_id and cert.serial:
            key, name = ("MachineID", "Certificate.p12") if special == STIKSTORE else (
                "ALTCertificateID", "ALTCertificate.p12")
            info_edits.setdefault(target.dir, {})[key] = cert.serial
            add_files.append(("%s/%s" % (target.dir, name), p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot X")))
        if special == ALTSTORE and cert.machine_id and record is not None:
            add_files.append(("%s/ALTPairingFile.dat" % main.dir, seal_pairing(record.handed_over(),
                                                                                cert.machine_id)))

    loads, takes_token = {}, False
    if ctx.courier is not None and ctx.courier.on and build in courier.BUILDS and \
            special in (SIDESTORE, SIDESTORE_LC, ALTSTORE):
        store = main if special != SIDESTORE_LC else next(
            (b for b in bundles if b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore"), None)
        if store is not None:
            room, has_token = ipa.can_load("%s/%s" % (store.dir, store.executable), courier.LOAD_PATH,
                                           courier.TOKEN_MARKER)
            add, takes_token = ctx.courier.takes(build, has_token)
            if add and room:
                loads[store.dir] = courier.LOAD_PATH
                add_files.append(("%s/Frameworks/%s" % (main.dir, courier.LIBRARY), courier.library()))
                log("install: the store gets SignInCourier, to open signed in")
            else:
                log("install: the store asks for the Apple ID itself (%s)" % (
                    "no room for the library" if add else "it takes no token, and it isn't given the password"))

    if opts.icon:
        from . import icons
        picture = icons.custom_icon(opts.icon)
        if picture is None:
            raise InstallError("The icon chosen for %s is gone: choose it again." % main.name)
        ctx.status("Putting in its new icon")
        try:
            bundle.replace_icon(ipa, main, picture)
        except ValueError as e:
            raise InstallError("That picture can't be an icon (%s): choose a PNG or JPEG." % e)

    leaf_info = der.cert_info(cert.der)
    common_name = der.name_value(leaf_info.subject, "2.5.4.3") or ""
    plan = bundle.Plan(codesign.Identity(cert.der, chain(cert.der), cert.key, team, common_name),
                       planned, info_edits, add_files, loads)
    ctx.status("Signing")
    started = time.monotonic()
    out = signed_path()
    packing = bundle.sign(ipa, plan, out,
                          lambda n, t: ctx.progress("Signing %d of %d" % (n, t), n * 100 // max(t, 1)))
    ctx.status("Packing the app")
    size = ipa.write(packing)
    log("install: signed and packed in %.1f s (%.1f MB%s)" % (time.monotonic() - started, size / 1e6,
                                                             ", Increased Memory Limit" if increased_memory else ""))
    framework = next((b for b in bundles if b.kind == bundle.FRAMEWORK and b.id == "com.SideStore.SideStore"), None)
    return Prepared(ipa=out, source=ipa_path, bundle_id=main_new, original_id=main.id, name=main.name,
                    version=main.version, build=build, expires=expires, cert_serial=cert.serial,
                    increased_memory=increased_memory, memory_refused=memory_refused, special=special,
                    info=dict(main.info), executable="%s/%s" % (main.dir, main.executable),
                    sidestore_executable="%s/%s" % (framework.dir, framework.executable) if framework else None,
                    requests=packing.requests, watch_apps=list(ipa.watch_apps),
                    ext_ids=[ids[b.dir] for b in own if b.dir != main.dir],
                    extensions=len(apps) - 1, opens_signed_in=bool(loads), takes_token=takes_token)


def signed_path():
    """Where a task's signed IPA is written (one task at a time), removed once
    it's installed."""
    return state.path("signed.ipa")


def landed(prepared, before, apps):
    """Whether `apps` (the iPhone's, now) has what `prepared` was signed from, put there since `before` (its apps
    just before the install; BariStore 1.6.4). The version alone doesn't tell a reinstall or a refresh from the copy
    that was there; its folder does: iOS gives an app a new one at every install."""
    app = lambda listed: next((a for a in listed if a.get("CFBundleIdentifier") == prepared.bundle_id), None)
    old, new = app(before), app(apps)
    return bool(new and new.get("ProfileValidated") is True and
                all(prepared.info.get(k) and new.get(k) == prepared.info[k]
                    for k in ("CFBundleVersion", "CFBundleShortVersionString")) and
                (old is None or bool(old.get("Path") and new.get("Path")) and old["Path"] != new["Path"]))


THREE_APPS = ("A free Apple Account can have 3 sideloaded apps at once. Delete one, then try again. An expired app that "
              "isn't on the Home Screen still counts: look in Tools › Sideloaded apps, the App Library and Settings › "
              "General › iPhone Storage.")


class Unconfirmed(InstallError):
    """The install was sent, but iOS's answer was lost: only the iPhone knows whether the app is on it (`landed`)."""


def install(session, prepared, status):
    """Installs the signed IPA, and removes it."""
    try:
        services.install(session, prepared.ipa, status)
    except services.InstallUnconfirmed as e:
        raise Unconfirmed(str(e))
    except (services.ServiceError, OSError, Exception) as e:
        m = str(e).lower()
        if "maximum number of installed apps" in m or "maximum number of apps for free" in m:
            raise InstallError(THREE_APPS)
        if "applicationverificationfailed" in m:
            raise InstallError("iOS refused the app's signature (%s). Try again." % e)
        raise InstallError("iOS wouldn't install the app (%s)." % e)
    finally:
        try:
            os.remove(prepared.ipa)
        except OSError:
            pass


# Installed: what siboot X remembers about an app it installed, for a refresh
# (installed.json): `build` which of iLoader X's builds it is ("" for
# another app), `ipa` the IPA it was signed from, kept for signing it again.
FIELDS = {"bundle_id": "", "original_id": "", "name": "", "version": "", "build": "", "channel": "", "ipa": "",
          "team": "", "cert_serial": "", "expires": 0, "installed_at": 0, "source_url": "", "origin": "",
          "store_key": ""}


class Installed:
    def __init__(self, **kw):
        for k, default in FIELDS.items():
            v = kw.get(k)
            ok = isinstance(v, int) and not isinstance(v, bool) if isinstance(default, int) else isinstance(v, str)
            setattr(self, k, v if ok else default)
        # The kinds of JIT request found in its code when it was signed (BariStore 1.3.3's), or
        # since: `jit_read` whether its code was read (apps 2.2.0 and older signed were not).
        r = kw.get("jit_requests")
        self.jit_requests = sorted(x for x in r if isinstance(x, str)) if isinstance(r, list) else []
        self.jit_read = kw.get("jit_read") is True
        # Its extensions' own App IDs, when it was signed without Use main profile (their profiles are
        # refreshed with the app's).
        x = kw.get("ext_ids")
        self.ext_ids = [i for i in x if isinstance(i, str)] if isinstance(x, list) else []
        # The install options it was signed with (Options), applied again at every signing.
        o = kw.get("options")
        self.options = o if isinstance(o, Options) else Options.of(o)

    def json(self):
        d = {k: getattr(self, k) for k in FIELDS}
        d["options"] = self.options.json()
        d["jit_requests"], d["jit_read"] = self.jit_requests, self.jit_read
        d["ext_ids"] = self.ext_ids
        return d


def _registry(udid=None):
    """The selected iPhone's list (devices.path), or `udid`'s."""
    from . import devices
    return devices.path("installed.json", udid)


def installed(udid=None):
    try:
        with open(_registry(udid), "rb") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return []
    return [Installed(**d) for d in raw if isinstance(d, dict)] if isinstance(raw, list) else []


def remember(entry):
    save([e for e in installed() if e.bundle_id != entry.bundle_id] + [entry])


def save(entries):
    try:
        state.write_private(_registry(), json.dumps([e.json() for e in entries], indent=2))
    except OSError:
        pass


def now():
    return int(time.time())


APP_GROUPS = "com.apple.security.application-groups"
QUICK_AT_ONCE = 8       # profiles asked of Apple at the same time (BariStore 1.5.3)
# Why a refresh signs an app again, in short for its answer (BariStore's issue 56).
ANOTHER_CERTIFICATE = "it was signed with another certificate"
APP_ID_EXPIRED = "its App ID had expired"
NO_NEW_PROFILE = "its new profile could not be installed"
QUICK_OFF = "Quick refresh is off"


class Quick:
    """One app's quick refresh: the App IDs whose new profiles it needs (`app_ids`, with what each profile must
    grant), or why it can't have one (`why`, for the log; `short`, for the answer)."""

    def __init__(self, entry, app_ids=None, why="", short=""):
        self.entry, self.app_ids, self.why, self.short = entry, app_ids or [], why, short


def wanted_by(entitlements):
    """What an app's new profile has to grant, from the entitlements the app was signed with (as the iPhone lists
    them): its app groups, Increased Memory Limit, and every other capability (com.apple.developer.*) turned on.
    A profile without one of them leaves an app iOS won't open; a key the signing adds itself (the team, the
    application identifier, keychain groups) is no capability."""
    e = entitlements if isinstance(entitlements, dict) else {}
    groups = [g for g in e.get(APP_GROUPS) or [] if isinstance(g, str)]
    caps = sorted(k for k, v in e.items() if isinstance(k, str) and k.startswith("com.apple.developer.")
                  and k != "com.apple.developer.team-identifier" and v not in (False, None, "", []))
    return groups, caps


def quick_plans(sh, entries, entitlements):
    """The apps a quick refresh can renew, as AltStore, SideStore and BariStore do: one signed with the certificate
    siboot X still signs with, and whose App IDs (the app's, and its extensions' when they have their own) are all
    still there, only needs new profiles. `entitlements`: each app's own, by bundle ID, as the iPhone lists them
    ({} when it didn't list them)."""
    plans = []
    for e in entries:
        if e.cert_serial != sh.cert.serial:
            plans.append(Quick(e, why="it's signed with another certificate", short=ANOTHER_CERTIFICATE))
            continue
        groups, caps = wanted_by(entitlements.get(e.bundle_id))
        ids, missing = [], None
        for identifier in [e.bundle_id] + e.ext_ids:
            a = next((x for x in sh.app_ids if x.identifier == identifier), None)
            if a is None:
                missing = identifier
                break
            # The app's capabilities are its own profile's; its extensions keep theirs as Apple issues them.
            ids.append((a, groups, caps) if identifier == e.bundle_id else (a, [], []))
        if missing:
            plans.append(Quick(e, why="its App ID %s expired" % missing, short=APP_ID_EXPIRED))
        else:
            plans.append(Quick(e, ids))
    return plans


def fetch_quick(ctx, sh, plans):
    """Apple's part of the quick refresh: every profile the plans need, asked at the same time (QUICK_AT_ONCE),
    each checked against what its app was signed with. A profile without an app group the app has gets the group
    back on its App ID, and one without Increased Memory Limit gets it turned on again, then is asked for again.
    App ID id -> ((profile, expires), None) or (None, why)."""
    team = ctx.team.id
    wanted = {}
    for plan in plans:
        for a, groups, caps in plan.app_ids:
            got = wanted.setdefault(a.id, [a, set(), set()])
            got[1].update(groups)
            got[2].update(caps)
    if not wanted:
        return {}
    ctx.status("Getting %d new profile%s" % (len(wanted), "" if len(wanted) == 1 else "s"))

    def check(a, p, groups, caps):
        e = p.get("Entitlements") if isinstance(p.get("Entitlements"), dict) else {}
        if e.get("application-identifier") != "%s.%s" % (team, a.identifier):
            return "the new profile is for another App ID"
        if _unix(p.get("ExpirationDate")) <= now():
            return "the new profile has expired already"
        if not any(c == sh.cert.der for c in p.get("DeveloperCertificates") or []):
            return "the new profile doesn't list its certificate"
        have = set(g for g in e.get(APP_GROUPS) or [] if isinstance(g, str))
        lost = sorted(set(groups) - have)
        if lost:
            return "the new profile has no app group %s" % lost[0]
        gone = sorted(c for c in caps if e.get(c) in (None, False, "", []))
        if gone:
            return "the new profile has no %s" % gone[0]
        return ""

    def fetch(item):
        a, groups, caps = item
        try:
            profile = ctx.portal.profile(team, a)
            p = bundle.profile_plist(profile)
            why = check(a, p, groups, caps)
            if why.startswith("the new profile has no "):
                e = p.get("Entitlements") if isinstance(p.get("Entitlements"), dict) else {}
                have = set(e.get(APP_GROUPS) or [])
                for g in sorted(set(groups) - have):
                    gid = ctx.portal.group_id(team, g)
                    if not gid or not ctx.portal.assign_group(team, a, gid):
                        return None, "Apple wouldn't give its App ID the app group %s back" % g
                    log("refresh: app group %s given back to %s" % (g, a.identifier))
                if INCREASED_MEMORY_ENTITLEMENT in caps and e.get(INCREASED_MEMORY_ENTITLEMENT) is not True:
                    ctx.portal.add_capability(team, a, INCREASED_MEMORY)
                    log("refresh: Increased Memory Limit turned on again for %s" % a.identifier)
                profile = ctx.portal.profile(team, a)
                p = bundle.profile_plist(profile)
                why = check(a, p, groups, caps)
            if why:
                return None, why
            return (profile, _unix(p.get("ExpirationDate"))), None
        except Exception as e:      # a profile that can't come is that app's full refresh, never the others'
            return None, str(e) or type(e).__name__

    items = [(v[0], sorted(v[1]), sorted(v[2])) for v in wanted.values()]
    with ThreadPoolExecutor(min(len(items), QUICK_AT_ONCE)) as pool:
        return dict(zip(wanted, pool.map(fetch, items)))


def install_quick(session, plans, fetched, status):
    """The iPhone's part of the quick refresh: each new profile installed once (an App ID two apps share, once),
    through one misagent connection. Per plan, in order: ("ok", expires) or ("full", why, short)."""
    done, out = {}, []
    todo = [a.id for plan in plans for a, _, _ in plan.app_ids
            if fetched.get(a.id, (None, ""))[0] is not None]
    todo = [i for n, i in enumerate(todo) if i not in todo[:n]]
    if todo:
        status("Installing %d new profile%s" % (len(todo), "" if len(todo) == 1 else "s"))
        for i, error in zip(todo, services.install_profiles(session, [fetched[i][0][0] for i in todo])):
            done[i] = error
    for plan in plans:
        if plan.why:
            out.append(("full", plan.why, plan.short))
            continue
        until, failed = 0, ""
        for a, _, _ in plan.app_ids:
            got, why = fetched.get(a.id, (None, "no profile was asked for"))
            if got is None:
                failed = failed or why
                continue
            if done.get(a.id):
                failed = failed or done[a.id]
                continue
            until = min(until, got[1]) if until and got[1] else until or got[1]
        out.append(("full", failed, NO_NEW_PROFILE) if failed else ("ok", until))
    return out