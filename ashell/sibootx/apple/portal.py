"""Developer services (developerservices2.apple.com, protocol QH65B2): teams,
devices, development certificates, App IDs, app groups, profiles, and the
v1 bundleIds PATCH that turns a capability on (Increased Memory Limit and
the others Tools › Entitlements offers)."""

import base64
import calendar
import datetime
import json
import plistlib
import re
import uuid

from .. import crypto, der, http, state
from ..log import line as log
from . import gsa

MACHINE_NAME = "siboot X"
CERTS_FULL = 7460           # submitDevelopmentCSR's code when the team has no room for a certificate
FREE_APP_IDS = 10           # App IDs a free team may hold at once (they expire 7 days after creation)
SESSION_EXPIRED = 1100      # the developer services' answer to a token they no longer take


class PortalError(Exception):
    def __init__(self, message, code=0):
        super().__init__(message)
        self.message, self.code = message, code

    def __str__(self):
        return self.message if self.code == 0 else "%s (Apple code %d)" % (self.message, self.code)


class DevCert:
    """A development certificate: DER, its key, the serial AltStore-family
    apps match ALTCertificateID against, and the machineId sent with the CSR
    (the password of ALTCertificate.p12)."""

    def __init__(self, der_bytes, key, serial, machine_id):
        self.der, self.key, self.serial, self.machine_id = der_bytes, key, serial, machine_id

    @classmethod
    def listed(cls, c, content, key):
        return cls(content, key, _s(c, "serialNumber") or _s(c, "serialNum"), _s(c, "machineId"))


class Team:
    """`free`: a free Apple ID's team (the Xcode free provisioning
    membership): 10 App IDs a week, 7-day profiles, 3 apps on a device. Paid
    teams (the Apple Developer Program) have none of these limits."""

    def __init__(self, id, name, kind, free):
        self.id, self.name, self.kind, self.free = id, name, kind, free


def is_free(t):
    """Whether listTeams describes a free team, as AltSign reads it: a company
    is paid; an individual is free when its only membership is the free one
    (no memberships at all: treated as free, the stricter case)."""
    if _s(t, "type") in ("Company/Organization", "In-House"):
        return False
    names = [_s(m, "name").lower() for m in _list(t, "memberships")]
    return not names or (len(names) == 1 and "free" in names[0])


class AppId:
    """`expires`: unix seconds; 0 when Apple gives none (paid teams)."""

    def __init__(self, id, identifier, name, features, expires):
        self.id, self.identifier, self.name, self.features, self.expires = id, identifier, name, features, expires


def _s(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def _list(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _unix(v):
    if isinstance(v, datetime.datetime):
        return calendar.timegm(v.utctimetuple()) if v.tzinfo else calendar.timegm(v.timetuple())
    return 0


def to_app_id(d):
    features = d.get("features") if isinstance(d.get("features"), dict) else {}
    return AppId(_s(d, "appIdId"), _s(d, "identifier"), _s(d, "name"), dict(features), _unix(d.get("expirationDate")))


def clean_name(name):
    """Apple accepts letters, digits and spaces in App ID names."""
    cleaned = "".join(c if (c.isascii() and c.isalnum()) or c == " " else " " for c in name)
    trimmed = " ".join(cleaned.split())
    return trimmed[:60] if trimmed else "siboot X App"


# What Tools › Developer portal is given to ask, checked before Apple sees it, so that a typo says what's wrong
# (iLoader X's portal.rs). Each raises PortalError.

def clean_udid(raw):
    """A UDID as Apple registers it: 40 hexadecimal digits (up to the iPhone
    X), or 8, a dash and 16 (since the XS), however it was typed or pasted."""
    digits = "".join(c for c in raw if not c.isspace() and c != "-")
    if not re.fullmatch(r"[0-9A-Fa-f]*", digits):
        raise PortalError("A UDID has only the digits 0-9 and the letters A-F.")
    if len(digits) == 40:
        return digits.lower()
    if len(digits) == 24:
        return "%s-%s" % (digits[:8].upper(), digits[8:].upper())
    raise PortalError("A UDID has 24 or 40 digits; this one has %d." % len(digits))


def clean_identifier(raw):
    """A reverse-DNS identifier as Apple takes it."""
    i = raw.strip()
    if len(i) > 155 or not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", i):
        raise PortalError("“%s” isn't an identifier. Write it like com.example.app." % i[:80])
    return i


def clean_group(raw):
    """An app group's identifier, with the `group.` Apple wants in front."""
    return "group." + clean_identifier(raw.strip().removeprefix("group."))


def clean_device_name(raw):
    """A device's name, which Apple refuses when it's empty."""
    return "".join(c for c in raw.strip() if c.isprintable())[:50] or "iPhone"


def opaque(id):
    if not re.fullmatch(r"[A-Za-z0-9]{1,64}", id):
        raise PortalError("That isn't one of the portal's ids.")
    return id


def spki_matches(spki, pkcs1_public):
    return pkcs1_public in spki


def load_key():
    try:
        with open(state.path("signing-key.der"), "rb") as f:
            return crypto.rsa_from_der(f.read())
    except (OSError, ValueError, TypeError):
        return None


def load_or_create_key():
    key = load_key()
    if key is not None:
        return key
    log("portal: generating a 2048-bit signing key")
    key = crypto.rsa_generate(2048)
    state.write_private(state.path("signing-key.der"), crypto.rsa_to_der(key))
    return key


def build_csr(key):
    """PKCS#10 request, PEM, subject CN/O/C as Xcode's."""
    rdn = lambda o, v: der.set_of(der.seq(der.oid(o), v))
    subject = der.seq(rdn("2.5.4.6", der.printable("US")), rdn("2.5.4.10", der.utf8("siboot X")),
                      rdn("2.5.4.3", der.utf8("siboot X")))
    spki = der.seq(der.seq(der.oid("1.2.840.113549.1.1.1"), der.null()), der.bits(crypto.rsa_public_pkcs1(key)))
    info = der.seq(der.integer(0), subject, spki, der.ctx(0, b""))
    signature = crypto.rsa_sign_sha256(key, info)
    csr = der.seq(info, der.seq(der.oid("1.2.840.113549.1.1.11"), der.null()), der.bits(signature))
    b64 = base64.b64encode(csr).decode()
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN CERTIFICATE REQUEST-----\n%s\n-----END CERTIFICATE REQUEST-----\n" % lines


class CertSummary:
    """A development certificate as Options › Apple ID › Certificates lists
    it: serial, the machine name the tool that made it gave, expiry (unix
    seconds), whether siboot X signs with it."""

    def __init__(self, serial, name, expires, current):
        self.serial, self.name, self.expires, self.current = serial, name, expires, current

    def json(self):
        return {"serial": self.serial, "name": self.name, "expires": self.expires, "current": self.current}


class CertList(list):
    """`certificate_list`'s certificates, and how many it left out because
    Apple doesn't let siboot X revoke them (`apple_development`)."""

    apple_development = 0


def ios_certificate(c):
    """Whether a certificate from listAllDevelopmentCerts is an iOS one, which
    revokeDevelopmentCert takes. The list has the cross-platform "Apple
    Development" certificates Xcode makes too, whose type names no platform,
    and Apple refuses to revoke those by serial ("There is no 'ios' certificate
    with serial number …", code 7252), as isideload aa13fec and siboot found
    (2026-12-14). One that says nothing either way stays."""
    platform = c.get("certificatePlatform")
    if isinstance(platform, str):
        return platform.lower() == "ios"
    kind = c.get("certificateType")
    if isinstance(kind, dict):
        platform = kind.get("platform")
        return isinstance(platform, str) and platform.lower() == "ios"
    return True


class Portal:
    def __init__(self, gs, account):
        self.gs, self.account = gs, account

    def _headers(self):
        try:
            a = self.gs.portal_headers()
        except Exception as e:
            raise PortalError(str(e)) from e
        h = self.gs.base_headers(False)
        h.update(dict(a.pairs()))
        h["X-Apple-GS-Token"] = self.account.xcode_token
        h["X-Apple-I-Identity-Id"] = self.account.adsid
        return h

    def call(self, endpoint, team=None, body=None):
        platform = "" if endpoint in ("listTeams", "viewDeveloper") else "ios/"
        url = "https://developerservices2.apple.com/services/QH65B2/%s%s.action?clientId=XABBG36SBA" % (
            platform, endpoint)
        body = dict(body or {})
        body.update({"clientId": "XABBG36SBA", "protocolVersion": "QH65B2",
                     "requestId": str(uuid.uuid4()).upper(), "userLocale": [self.gs.info.get("locale") or "en_US"]})
        if team:
            body["teamId"] = team
        for again in (True, False):
            token = self.account.xcode_token
            try:
                r = self.gs.http.post(url, headers=self._headers(), body=plistlib.dumps(body, fmt=plistlib.FMT_XML))
                text = r.read()
            except http.HttpError as e:
                raise PortalError("developer services: %s" % e) from e
            try:
                reply = plistlib.loads(text)
                if not isinstance(reply, dict):
                    raise ValueError
            except Exception:
                reply = None
            if r.status != 401 and (reply is None or reply.get("resultCode") != SESSION_EXPIRED):
                break
            # The token ended before its time: a new one from the saved sign-in, and the request once more.
            log("portal: %s: Apple no longer takes the sign-in's token" % endpoint)
            if not again:
                self.account.end()
                raise PortalError(str(gsa.SessionEnded("its token was refused")), SESSION_EXPIRED)
            try:
                gsa.renew(self.gs, self.account, token)
            except (gsa.SessionEnded, RuntimeError) as e:
                raise PortalError(str(e), SESSION_EXPIRED if isinstance(e, gsa.SessionEnded) else 0) from e
        if reply is None:
            raise PortalError("developer services answered HTTP %d: %s" % (r.status, text[:160].decode(
                "utf-8", "replace")))
        code = reply.get("resultCode", 0)
        if isinstance(code, int) and code != 0:
            message = _s(reply, "userString") or _s(reply, "resultString") or "refused"
            log("portal: %s -> %d %s" % (endpoint, code, message))
            raise PortalError(message, code)
        return reply

    def teams(self):
        r = self.call("listTeams")
        return [Team(_s(t, "teamId"), _s(t, "name"), _s(t, "type"), is_free(t)) for t in _list(r, "teams")]

    def team_type(self, team):
        """A team's type as AltSign numbers them: 1 free, 2 an individual's
        paid one, 3 an organization's."""
        if team.free:
            return 1
        kind = team.kind
        if not kind:
            try:
                kind = next((t.kind for t in self.teams() if t.id == team.id), "")
            except PortalError:
                pass
        return 2 if kind == "Individual" else 3

    def developer(self, team):
        """(Apple's id for the account, first name, last name), as AltSign's
        ALTAccount reads them; the team's id, as SideStore does, when Apple
        doesn't say."""
        try:
            d = self.call("viewDeveloper", None).get("developer")
        except PortalError:
            d = None
        d = d if isinstance(d, dict) else {}
        person = d.get("personId")
        return (str(person) if isinstance(person, (int, str)) and person else team,
                _s(d, "firstName") or _s(d, "dsFirstName"), _s(d, "lastName") or _s(d, "dsLastName"))

    def devices(self, team):
        """The team's devices: name, UDID and Apple's status letter (c: in use)."""
        return [{"name": _s(d, "name"), "udid": _s(d, "deviceNumber"), "status": _s(d, "status")}
                for d in _list(self.call("listDevices", team), "devices")]

    def ensure_device(self, team, udid, name):
        """Registers the device unless the team already has it; whether it did."""
        norm = lambda u: u.replace("-", "").lower()
        if any(norm(d["udid"]) == norm(udid) for d in self.devices(team)):
            return False
        self.call("addDevice", team, {"deviceNumber": udid, "name": name})
        return True

    def certificates(self, team):
        return _list(self.call("listAllDevelopmentCerts", team), "certificates")

    def certificate_list(self, team, key=None, ios_only=True):
        """The team's iOS development certificates (`ios_certificate`; all of
        them when not `ios_only`), newest expiry last; `current` on the one
        made from `key` (siboot X's own when None)."""
        key = key if key is not None else load_key()
        modulus = crypto.rsa_public_pkcs1(key) if key is not None else None
        out = CertList()
        for c in self.certificates(team):
            if ios_only and not ios_certificate(c):
                out.apple_development += 1
                continue
            content = c.get("certContent") if isinstance(c.get("certContent"), bytes) else b""
            try:
                info = der.cert_info(content)
            except ValueError:
                info = None
            expires = _unix(c.get("expirationDate")) or (info.not_after if info else 0)
            current = bool(info and modulus and spki_matches(info.spki, modulus))
            name = _s(c, "machineName") or _s(c, "name") or "Unnamed"
            out.append(CertSummary(_s(c, "serialNumber") or _s(c, "serialNum"), name, expires, current))
        out.sort(key=lambda c: c.expires)
        return out

    def certificate_with_key(self, team, key):
        """The certificate Apple lists for the team that was made from `key`
        (SideStore's, say), or None. Xcode's count too: siboot X can sign with
        an imported Apple Development certificate, only not revoke one."""
        return next((c for c in self.certificate_list(team, key, ios_only=False) if c.current), None)

    def own_certificate(self, team):
        """The certificate siboot X signs with, while Apple still lists it;
        never makes one (Tools › Certificates › Export)."""
        key = load_key()
        if key is None:
            return None
        modulus = crypto.rsa_public_pkcs1(key)
        for c in self.certificates(team):
            content = c.get("certContent")
            if isinstance(content, bytes):
                try:
                    if spki_matches(der.cert_info(content).spki, modulus):
                        return DevCert.listed(c, content, key)
                except ValueError:
                    pass
        return None

    def revoke(self, team, serial):
        self.call("revokeDevelopmentCert", team, {"serialNumber": serial})

    def certificate(self, team):
        """Our development certificate and its key, reused while Apple still
        lists it; a new one otherwise. When the team has no room (7460),
        nothing is revoked here: a certificate siboot X cannot sign with is
        another tool's, or siboot X's on another device with this Apple ID,
        and revoking it stops that one's apps; the caller asks (CERTS_FULL)."""
        key = load_or_create_key()
        modulus = crypto.rsa_public_pkcs1(key)
        for c in self.certificates(team):
            content = c.get("certContent")
            if isinstance(content, bytes):
                try:
                    if spki_matches(der.cert_info(content).spki, modulus):
                        return DevCert.listed(c, content, key)
                except ValueError:
                    pass
        machine_id = str(uuid.uuid4()).upper()
        submitted = self.call("submitDevelopmentCSR", team, {"csrContent": build_csr(key),
                                                             "machineName": MACHINE_NAME, "machineId": machine_id})
        request = submitted.get("certRequest") if isinstance(submitted.get("certRequest"), dict) else {}
        request_id = _s(request, "certRequestId")
        for c in self.certificates(team):
            content = c.get("certContent") if isinstance(c.get("certContent"), bytes) else b""
            try:
                matches_key = spki_matches(der.cert_info(content).spki, modulus)
            except ValueError:
                matches_key = False
            if (request_id and _s(c, "certificateId") == request_id) or matches_key:
                cert = DevCert.listed(c, content, key)
                cert.machine_id = cert.machine_id or machine_id
                log("portal: new certificate %s" % cert.serial)
                return cert
        raise PortalError("Apple issued a certificate but does not list it yet; try again in a minute")

    def app_ids(self, team):
        return [to_app_id(d) for d in _list(self.call("listAppIds", team), "appIds")]

    def add_app_id(self, team, identifier, name):
        r = self.call("addAppId", team, {"identifier": identifier, "name": clean_name(name)})
        if not isinstance(r.get("appId"), dict):
            raise PortalError("addAppId answered without an App ID")
        return to_app_id(r["appId"])

    def delete_app_id(self, team, id):
        self.call("deleteAppId", team, {"appIdId": opaque(id)})

    def groups(self, team):
        """The team's app groups: Apple's id, identifier and name."""
        return [{"id": _s(g, "applicationGroup"), "identifier": _s(g, "identifier"), "name": _s(g, "name")}
                for g in _list(self.call("listApplicationGroups", team), "applicationGroupList")]

    def add_group(self, team, identifier, name):
        self.call("addApplicationGroup", team, {"identifier": identifier, "name": clean_name(name)})

    def delete_group(self, team, id):
        self.call("deleteApplicationGroup", team, {"applicationGroup": opaque(id)})

    def update_features(self, team, app, features):
        body = dict(features)
        body["appIdId"] = app.id
        r = self.call("updateAppId", team, body)
        return to_app_id(r["appId"]) if isinstance(r.get("appId"), dict) else app

    def group_id(self, team, group):
        """The portal's id of an app group, created when missing; None when
        the team refuses groups."""
        r = self.call("listApplicationGroups", team)
        for g in _list(r, "applicationGroupList"):
            if _s(g, "identifier") == group:
                return _s(g, "applicationGroup")
        try:
            r = self.call("addApplicationGroup", team, {"identifier": group,
                                                        "name": clean_name("siboot X %s" % group)})
            return _s(r["applicationGroup"], "applicationGroup") if isinstance(r.get("applicationGroup"), dict) \
                else None
        except PortalError as e:
            log("portal: cannot create group %s: %s" % (group, e))
            return None

    def assign_group(self, team, app, group_id):
        """Enables App Groups on the App ID when it is off and assigns the
        group. False when the team refuses."""
        if app.features.get("APG3427HIY") is not True:
            try:
                self.update_features(team, app, {"APG3427HIY": True})
            except PortalError:
                return False
        try:
            self.call("assignApplicationGroupToAppId", team, {"appIdId": app.id, "applicationGroups": group_id})
            return True
        except PortalError:
            return False

    def profile(self, team, app):
        r = self.call("downloadTeamProvisioningProfile", team, {"appIdId": app.id})
        p = r.get("provisioningProfile") if isinstance(r.get("provisioningProfile"), dict) else {}
        if not isinstance(p.get("encodedProfile"), bytes):
            raise PortalError("Apple sent no provisioning profile")
        return bytes(p["encodedProfile"])

    def add_capability(self, team, app, capability):
        """Turns `capability` (Apple's id: INCREASED_MEMORY_LIMIT, …) on for an
        App ID, through the JSON:API route Xcode uses (as GetMoreRam and
        iLoader X do; free teams too). Profiles issued after it carry it;
        the app has to be signed and installed again to take it."""
        self.add_capabilities(team, app, [capability])

    def add_capabilities(self, team, app, capabilities):
        """Turns several capabilities on in one request, as StosSign's
        updateAppID (GetMoreRam) can: what the App ID's capabilities become
        never depends on whether Apple adds a request's list to them or puts
        it in their place."""
        body = {"data": {
            "type": "bundleIds", "id": app.id,
            "attributes": {"hasExclusiveManagedCapabilities": False, "teamId": team, "bundleType": "bundle",
                           "identifier": app.identifier, "seedId": team, "name": app.name},
            "relationships": {"bundleIdCapabilities": {"data": [{
                "type": "bundleIdCapabilities",
                "attributes": {"settings": [], "enabled": True},
                "relationships": {"capability": {"data": {"id": capability, "type": "capabilities"}}},
            } for capability in capabilities]}},
        }}
        capability = ", ".join(capabilities)
        h = self._headers()
        h["Content-Type"] = "application/vnd.api+json"
        h["Accept"] = "application/vnd.api+json"
        try:
            r = self.gs.http.patch("https://developerservices2.apple.com/services/v1/bundleIds/" + app.id, headers=h,
                                   body=json.dumps(body, separators=(",", ":")))
            text = r.read()
        except http.HttpError as e:
            raise PortalError(str(e)) from e
        if r.ok:
            return
        # Apple's own words, from the JSON:API errors when it sends some.
        detail = text[:200].decode("utf-8", "replace")
        try:
            detail = json.loads(text)["errors"][0]["detail"]
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        raise PortalError("Apple refused %s (HTTP %d): %s" % (capability, r.status, detail))


def signs_with(key):
    """Whether siboot X signs with `key` already."""
    own = load_key()
    return own is not None and crypto.rsa_public_pkcs1(own) == crypto.rsa_public_pkcs1(key)


def use_key(key):
    """Signs with `key` from now on: the key of a certificate Apple lists for
    the team (Tools › Certificates › Use SideStore's certificate), so siboot X
    stops making a certificate of its own. The key it had is kept beside it."""
    path = state.path("signing-key.der")
    try:
        with open(path, "rb") as f:
            state.write_private(state.path("signing-key.previous.der"), f.read())
    except OSError:
        pass
    state.write_private(path, crypto.rsa_to_der(key))
