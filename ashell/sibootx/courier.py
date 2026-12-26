"""SideStore and AltStore opening signed in, with the Apple ID that signs them.

Neither has a way to be told an account that doesn't end in a question, so
siboot X does as iLoader X does (`StoreSignIn.swift`): it adds a small library,
SignInCourier (iLoader X's signin-courier/, assets/SignInCourier.bin here), to
the store it signs, and leaves a note in the store's container once it's
installed. The first time the store opens, the library moves the note into the
store's Keychain, marks the account active in its database and deletes it.

SideStore takes the developer-portal token of this sign-in in place of the
password. AltStore, and SideStore builds from before it kept tokens, sign in
with the password only: they get it when the user turned that on and signed in
while siboot X was open, since siboot X never saves it."""

import base64
import datetime
import pkgutil
import re

from . import catalog
from .device import services
from .log import line as log

LIBRARY = "SignInCourier.dylib"
LOAD_PATH = "@executable_path/Frameworks/" + LIBRARY
# In every SideStore build that signs in with a token: the Keychain name it keeps it under.
TOKEN_MARKER = b"appleIDXcodeToken"
# How long a store that isn't opened keeps its note: the library throws away an older one unread.
LIFETIME = 7 * 86400
BUILDS = (catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.ALTSTORE)
# The Keychain services each may keep its sign-in under: SideStore uses LiveContainer's bundle ID inside it, and its own
# in older builds.
SERVICES = {catalog.SIDESTORE: ["com.SideStore.SideStore"],
            catalog.LIVECONTAINER: ["com.kdt.livecontainer", "com.SideStore.SideStore"],
            catalog.ALTSTORE: ["com.rileytestut.AltStore"]}


def library():
    return pkgutil.get_data(__package__, "assets/SignInCourier.bin")


def note_path(build):
    """Where the note goes in the container: the store's own Library, which
    the Files app doesn't show (in LiveContainer it's inside Documents, which
    it does)."""
    return ("Documents/SideStore/" if build == catalog.LIVECONTAINER else "") + \
        "Library/Preferences/signin-courier.plist"


def limits_active_apps(ios):
    """Whether SideStore keeps to iOS's 3 apps for a free Apple ID on `ios`:
    it doesn't where the limit could be lifted, before 18.7.2 and on 26.0 and
    26.0.1."""
    v = [int(n) for n in re.findall(r"\d+", ios or "")[:3]]
    if not v:
        return False
    return v >= ([18, 7, 2] if v[0] == 18 else [26, 0, 2])


def note(build, takes_token, sign_in, udid, ios, now):
    """The note for `build`, just installed (its format is in iLoader X's
    SignInCourier.m); None when the sign-in lacks what that store needs."""
    if not sign_in.email or not sign_in.team:
        return None
    keychain, until = {"appleIDEmailAddress": sign_in.email}, now + LIFETIME
    if takes_token:
        if not (sign_in.adsid and sign_in.token and sign_in.anisette_adi_pb):
            return None
        # The token goes with the identity it was issued to.
        keychain.update(appleIDAdsid=sign_in.adsid, appleIDXcodeToken=sign_in.token,
                        identifier=base64.b64encode(sign_in.anisette_identifier).decode(),
                        adiPb=base64.b64encode(sign_in.anisette_adi_pb).decode())
        if udid:
            keychain["deviceUDID"] = udid
        if sign_in.token_expires > 0:
            until = min(until, sign_in.token_expires)
    elif sign_in.password:
        keychain["appleIDPassword"] = sign_in.password
    else:
        return None
    if sign_in.p12:
        keychain.update(signingCertificate=bytes(sign_in.p12), signingCertificatePassword=sign_in.p12_password)
    # Signing has just registered the device with this team.
    defaults = {"isDeviceRegistered": True} if takes_token else {}
    if sign_in.team_type == 1 and (build == catalog.ALTSTORE or limits_active_apps(ios)):
        defaults["activeAppsLimit"] = 3
    identifier, first, last = sign_in.developer
    return {"format": 1, "services": SERVICES[build], "keychain": keychain, "defaults": defaults,
            "until": datetime.datetime.fromtimestamp(until, datetime.timezone.utc).replace(tzinfo=None),
            "account": {"identifier": identifier or sign_in.team, "appleID": sign_in.email,
                        "firstName": first, "lastName": last},
            "team": {"identifier": sign_in.team, "name": sign_in.team_name or sign_in.email,
                     "type": sign_in.team_type}}


class Choice:
    """What an install may do to a store: add the library (`on`), rely on a
    token (`token`: not one made with this iPhone's own anisette, which no
    other app can use) or on the password (`password`: it may be handed over
    and is at hand)."""

    def __init__(self, on, token, password):
        self.on, self.token, self.password = on, token, password

    def takes(self, build, binary_has_token):
        """(add the library, the store takes the token)."""
        takes_token = self.token and build != catalog.ALTSTORE and binary_has_token
        return self.on and (takes_token or self.password), takes_token


def leave(write, name, build, takes_token, sign_in, udid, ios, now):
    """Leaves the note through `write(path, plist)`; what to tell the user,
    "" when it went well. Only the kind of what is in it is logged."""
    d = note(build, takes_token, sign_in, udid, ios, now) if sign_in is not None else None
    if d is None:
        return "%s asks for the Apple ID when it opens: the sign-in to give it was incomplete." % name
    try:
        write(note_path(build), d)
    except services.ServiceError as e:
        return "Couldn't give %s the sign-in (%s). It asks for the Apple ID when it opens." % (name, e)
    log("handoff: %s opens signed in, with %s" % (name, "a developer-portal token" if takes_token else "the password"))
    return ""
