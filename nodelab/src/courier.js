'use strict';
// SideStore and AltStore opening signed in, with the Apple ID that signs them.
// Neither has a way to be told an account that doesn't end in a question, so
// siboot X does as iLoader X does (`StoreSignIn.swift`): it adds a small
// library, SignInCourier (iLoader X's signin-courier/, SignInCourier.bin
// here), to the store it signs, and leaves a note in the store's container
// once it's installed. The first time the store opens, the library moves the
// note into the store's Keychain, marks the account active in its database and
// deletes it. Port of ashell/sibootx/courier.py, which says who gets a token
// and who the password.

const catalog = require('./catalog');
const services = require('./device/services');
const resources = require('./resources');
const { line: log } = require('./log');

const LIBRARY = 'SignInCourier.dylib';
const LOAD_PATH = '@executable_path/Frameworks/' + LIBRARY;
// In every SideStore build that signs in with a token: the Keychain name it keeps it under.
const TOKEN_MARKER = Buffer.from('appleIDXcodeToken');
// How long a store that isn't opened keeps its note: the library throws away an older one unread.
const LIFETIME = 7 * 86400;
const BUILDS = [catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.ALTSTORE];
// The Keychain services each may keep its sign-in under: SideStore uses LiveContainer's bundle ID inside it, and its
// own in older builds.
const SERVICES = { [catalog.SIDESTORE]: ['com.SideStore.SideStore'],
  [catalog.LIVECONTAINER]: ['com.kdt.livecontainer', 'com.SideStore.SideStore'], [catalog.ALTSTORE]: ['com.rileytestut.AltStore'] };

const library = () => resources.get('assets/SignInCourier.bin');

/** Where the note goes in the container: the store's own Library, which the Files app doesn't show (in LiveContainer
 *  it's inside Documents, which it does). */
const notePath = build => (build === catalog.LIVECONTAINER ? 'Documents/SideStore/' : '') + 'Library/Preferences/signin-courier.plist';

/** Whether SideStore keeps to iOS's 3 apps for a free Apple ID on `ios`: it doesn't where the limit could be lifted,
 *  before 18.7.2 and on 26.0 and 26.0.1. */
function limitsActiveApps(ios) {
  const v = (String(ios || '').match(/\d+/g) || []).slice(0, 3).map(Number);
  if (!v.length) return false;
  const least = v[0] === 18 ? [18, 7, 2] : [26, 0, 2];
  for (let i = 0; i < 3; i++) if ((v[i] || 0) !== least[i]) return (v[i] || 0) > least[i];
  return true;
}

/** The note for `build`, just installed (its format is in iLoader X's SignInCourier.m); null when the sign-in lacks
 *  what that store needs. */
function note(build, takesToken, signIn, udid, ios, now) {
  if (!signIn.email || !signIn.team) return null;
  const keychain = { appleIDEmailAddress: signIn.email };
  let until = now + LIFETIME;
  if (takesToken) {
    if (!signIn.adsid || !signIn.token || !signIn.anisetteAdiPb.length) return null;
    // The token goes with the identity it was issued to.
    Object.assign(keychain, { appleIDAdsid: signIn.adsid, appleIDXcodeToken: signIn.token,
      identifier: signIn.anisetteIdentifier.toString('base64'), adiPb: signIn.anisetteAdiPb.toString('base64') });
    if (udid) keychain.deviceUDID = udid;
    if (signIn.tokenExpires > 0) until = Math.min(until, signIn.tokenExpires);
  } else if (signIn.password) keychain.appleIDPassword = signIn.password;
  else return null;
  if (signIn.p12.length) Object.assign(keychain, { signingCertificate: Buffer.from(signIn.p12), signingCertificatePassword: signIn.p12Password });
  // Signing has just registered the device with this team.
  const defaults = takesToken ? { isDeviceRegistered: true } : {};
  if (signIn.teamType === 1 && (build === catalog.ALTSTORE || limitsActiveApps(ios))) defaults.activeAppsLimit = 3;
  const [identifier, firstName, lastName] = signIn.developer;
  return { format: 1, services: SERVICES[build], keychain, defaults, until: new Date(until * 1000),
    account: { identifier: identifier || signIn.team, appleID: signIn.email, firstName, lastName },
    team: { identifier: signIn.team, name: signIn.teamName || signIn.email, type: signIn.teamType } };
}

/** What an install may do to a store: add the library (`on`), rely on a token (`token`: not one made with this
 *  iPhone's own anisette, which no other app can use) or on the password (`password`: it may be handed over and is at
 *  hand). */
class Choice {
  constructor(on, token, password) { Object.assign(this, { on, token, password }); }
  /** [add the library, the store takes the token]. */
  takes(build, binaryHasToken) {
    const takesToken = this.token && build !== catalog.ALTSTORE && binaryHasToken;
    return [this.on && (takesToken || this.password), takesToken];
  }
}

/** Leaves the note through `write(path, plist)`; what to tell the user, '' when it went well. Only the kind of what
 *  is in it is logged. */
async function leave(write, name, build, takesToken, signIn, udid, ios, now) {
  const d = signIn ? note(build, takesToken, signIn, udid, ios, now) : null;
  if (d === null) return `${name} asks for the Apple ID when it opens: the sign-in to give it was incomplete.`;
  try { await write(notePath(build), d); } catch (e) {
    if (!(e instanceof services.ServiceError)) throw e;
    return `Couldn't give ${name} the sign-in (${e.message}). It asks for the Apple ID when it opens.`;
  }
  log(`handoff: ${name} opens signed in, with ${takesToken ? 'a developer-portal token' : 'the password'}`);
  return '';
}

module.exports = { LIBRARY, LOAD_PATH, TOKEN_MARKER, LIFETIME, BUILDS, SERVICES, library, notePath, limitsActiveApps, note, Choice, leave };
