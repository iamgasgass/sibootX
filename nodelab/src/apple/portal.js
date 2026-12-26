'use strict';
// Developer services (developerservices2.apple.com, protocol QH65B2): teams,
// devices, development certificates, App IDs, app groups, profiles, and the
// v1 bundleIds PATCH that turns a capability on. Port of
// ashell/sibootx/apple/portal.py.

const fs = require('fs');
const nodeCrypto = require('crypto');
const crypto = require('../crypto');
const der = require('../der');
const http = require('../http');
const plist = require('../plist');
const state = require('../state');
const { line: log } = require('../log');
const gsa = require('./gsa');

const MACHINE_NAME = 'siboot X';
const CERTS_FULL = 7460;
const FREE_APP_IDS = 10;
const SESSION_EXPIRED = 1100;     // the developer services' answer to a token they no longer take

/** Whether a certificate from listAllDevelopmentCerts is an iOS one, which revokeDevelopmentCert takes. The list
 *  has the cross-platform "Apple Development" certificates Xcode makes too, whose type names no platform, and
 *  Apple refuses to revoke those by serial ("There is no 'ios' certificate with serial number …", code 7252), as
 *  isideload aa13fec and siboot found (2026-12-14). One that says nothing either way stays. */
function iosCertificate(c) {
  if (typeof c.certificatePlatform === 'string') return c.certificatePlatform.toLowerCase() === 'ios';
  const kind = c.certificateType;
  if (isDict(kind)) {
    return typeof kind.platform === 'string' && kind.platform.toLowerCase() === 'ios';
  }
  return true;
}

class PortalError extends Error {
  constructor(message, code = 0) {
    super(code === 0 ? message : message + ' (Apple code ' + code + ')');
    this.detail = message; this.code = code;
  }
}

const isDict = plist.isDict;
const s = (d, k) => (isDict(d) && typeof d[k] === 'string' ? d[k] : '');
const list = (d, k) => (isDict(d) && Array.isArray(d[k]) ? d[k].filter(isDict) : []);
const unix = v => (v instanceof Date ? Math.floor(v.getTime() / 1000) : 0);
const upperUuid = () => nodeCrypto.randomUUID().toUpperCase();

class DevCert {
  constructor(derBytes, key, serial, machineId) { this.der = derBytes; this.key = key; this.serial = serial; this.machineId = machineId; }
  static listed(c, content, key) { return new DevCert(content, key, s(c, 'serialNumber') || s(c, 'serialNum'), s(c, 'machineId')); }
}

class Team { constructor(id, name, kind, free) { this.id = id; this.name = name; this.kind = kind; this.free = free; } }

/** Whether listTeams describes a free team, as AltSign reads it. */
function isFree(t) {
  if (['Company/Organization', 'In-House'].includes(s(t, 'type'))) return false;
  const names = list(t, 'memberships').map(m => s(m, 'name').toLowerCase());
  return !names.length || (names.length === 1 && names[0].includes('free'));
}

class AppId {
  constructor(id, identifier, name, features, expires) {
    this.id = id; this.identifier = identifier; this.name = name; this.features = features; this.expires = expires;
  }
}

function toAppId(d) {
  const features = isDict(d.features) ? { ...d.features } : {};
  return new AppId(s(d, 'appIdId'), s(d, 'identifier'), s(d, 'name'), features, unix(d.expirationDate));
}

/** Apple accepts letters, digits and spaces in App ID names. */
function cleanName(name) {
  const cleaned = Array.from(String(name), ch => (/^[A-Za-z0-9 ]$/.test(ch) ? ch : ' ')).join('');
  const trimmed = cleaned.split(/\s+/).filter(Boolean).join(' ');
  return trimmed ? trimmed.slice(0, 60) : 'siboot X App';
}

// What Tools › Developer portal is given to ask, checked before Apple sees it, so that a typo says what's wrong (iLoader
// X's portal.rs). Each throws PortalError.

/** A UDID as Apple registers it: 40 hexadecimal digits (up to the iPhone X), or 8, a dash and 16 (since the XS),
 *  however it was typed or pasted. */
function cleanUdid(raw) {
  const digits = String(raw).replace(/[\s-]/g, '');
  if (/[^0-9A-Fa-f]/.test(digits)) throw new PortalError('A UDID has only the digits 0-9 and the letters A-F.');
  if (digits.length === 40) return digits.toLowerCase();
  if (digits.length === 24) return (digits.slice(0, 8) + '-' + digits.slice(8)).toUpperCase();
  throw new PortalError(`A UDID has 24 or 40 digits; this one has ${digits.length}.`);
}

/** A reverse-DNS identifier as Apple takes it. */
function cleanIdentifier(raw) {
  const i = String(raw).trim();
  if (i.length > 155 || !/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(i)) {
    throw new PortalError(`“${i.slice(0, 80)}” isn't an identifier. Write it like com.example.app.`);
  }
  return i;
}

/** An app group's identifier, with the `group.` Apple wants in front. */
const cleanGroup = raw => 'group.' + cleanIdentifier(String(raw).trim().replace(/^group\./, ''));

/** A device's name, which Apple refuses when it's empty. */
// eslint-disable-next-line no-control-regex
const cleanDeviceName = raw => Array.from(String(raw).trim().replace(/[\u0000-\u001f\u007f-\u009f]/g, '')).slice(0, 50).join('') || 'iPhone';

function opaque(id) {
  if (!/^[A-Za-z0-9]{1,64}$/.test(id)) throw new PortalError("That isn't one of the portal's ids.");
  return id;
}

function spkiMatches(spki, pkcs1Public) { return Buffer.from(spki).indexOf(pkcs1Public) >= 0; }

function loadKey() {
  try { return crypto.rsaFromDer(fs.readFileSync(state.path('signing-key.der'))); } catch (e) { return null; }
}

async function loadOrCreateKey() {
  const key = loadKey();
  if (key) return key;
  log('portal: generating a 2048-bit signing key');
  // Off the JavaScript thread: the page and the tunnel go on meanwhile.
  const made = await crypto.rsaGenerateAsync(2048);
  state.writePrivate(state.path('signing-key.der'), crypto.rsaToDer(made));
  return made;
}

/** PKCS#10 request, PEM, subject C/O/CN as Xcode's. */
function buildCsr(key) {
  const rdn = (o, v) => der.setOf(der.seq(der.oid(o), v));
  const subject = der.seq(rdn('2.5.4.6', der.printable('US')), rdn('2.5.4.10', der.utf8('siboot X')), rdn('2.5.4.3', der.utf8('siboot X')));
  const spki = der.seq(der.seq(der.oid('1.2.840.113549.1.1.1'), der.null()), der.bits(crypto.rsaPublicPkcs1(key)));
  const info = der.seq(der.integer(0), subject, spki, der.ctx(0, Buffer.alloc(0)));
  const signature = crypto.rsaSignSha256(key, info);
  const csr = der.seq(info, der.seq(der.oid('1.2.840.113549.1.1.11'), der.null()), der.bits(signature));
  const b64 = csr.toString('base64');
  const lines = b64.match(/.{1,64}/g).join('\n');
  return '-----BEGIN CERTIFICATE REQUEST-----\n' + lines + '\n-----END CERTIFICATE REQUEST-----\n';
}

class CertSummary {
  constructor(serial, name, expires, current) { this.serial = serial; this.name = name; this.expires = expires; this.current = current; }
  json() { return { serial: this.serial, name: this.name, expires: this.expires, current: this.current }; }
}

function certInfoOrNull(content) { try { return der.certInfo(content); } catch (e) { return null; } }

class Portal {
  constructor(gs, account) { this.gs = gs; this.account = account; }

  async headers() {
    let a;
    try { a = await this.gs.portalHeaders(); } catch (e) { throw new PortalError(e.message); }
    const h = this.gs.baseHeaders(false);
    h.update(a.pairs());
    h.set('X-Apple-GS-Token', this.account.xcodeToken);
    h.set('X-Apple-I-Identity-Id', this.account.adsid);
    return h;
  }

  async call(endpoint, team = null, body = null) {
    const platform = ['listTeams', 'viewDeveloper'].includes(endpoint) ? '' : 'ios/';
    const url = 'https://developerservices2.apple.com/services/QH65B2/' + platform + endpoint + '.action?clientId=XABBG36SBA';
    body = Object.assign({}, body || {}, { clientId: 'XABBG36SBA', protocolVersion: 'QH65B2', requestId: upperUuid(), userLocale: [this.gs.info && this.gs.info.locale || 'en_US'] });
    if (team) body.teamId = team;
    let r, text, reply;
    for (const again of [true, false]) {
      const token = this.account.xcodeToken;
      try {
        r = await this.gs.http.post(url, { headers: await this.headers(), body: plist.dumpsXml(body) });
        text = await r.read();
      } catch (e) {
        if (e instanceof http.HttpError) throw new PortalError('developer services: ' + e.message);
        throw e;
      }
      try { reply = plist.loads(text); } catch (e) { reply = null; }
      if (r.status !== 401 && !(isDict(reply) && Number(reply.resultCode) === SESSION_EXPIRED)) break;
      // The token ended before its time: a new one from the saved sign-in, and the request once more.
      log('portal: ' + endpoint + ": Apple no longer takes the sign-in's token");
      if (!again) {
        this.account.end();
        throw new PortalError(new gsa.SessionEnded('its token was refused').message, SESSION_EXPIRED);
      }
      try { await gsa.renew(this.gs, this.account, token); } catch (e) {
        throw new PortalError(e.message, e instanceof gsa.SessionEnded ? SESSION_EXPIRED : 0);
      }
    }
    if (!isDict(reply)) throw new PortalError('developer services answered HTTP ' + r.status + ': ' + text.subarray(0, 160).toString('utf8'));
    const code = reply.resultCode === undefined ? 0 : reply.resultCode;
    if ((typeof code === 'number' || typeof code === 'bigint') && Number(code) !== 0) {
      const message = s(reply, 'userString') || s(reply, 'resultString') || 'refused';
      log('portal: ' + endpoint + ' -> ' + code + ' ' + message);
      throw new PortalError(message, Number(code));
    }
    return reply;
  }

  async teams() {
    return list(await this.call('listTeams'), 'teams').map(t => new Team(s(t, 'teamId'), s(t, 'name'), s(t, 'type'), isFree(t)));
  }

  /** Registers the device unless the team already has it. */
  /** A team's type as AltSign numbers them: 1 free, 2 an individual's paid one, 3 an organization's. */
  async teamType(team) {
    if (team.free) return 1;
    let kind = team.kind;
    if (!kind) {
      try { kind = ((await this.teams()).find(t => t.id === team.id) || {}).kind; } catch (e) {
        if (!(e instanceof PortalError)) throw e;
      }
    }
    return kind === 'Individual' ? 2 : 3;
  }

  /** [Apple's id for the account, first name, last name], as AltSign's ALTAccount reads them; the team's id, as
   *  SideStore does, when Apple doesn't say. */
  async developer(team) {
    let d = null;
    try { d = (await this.call('viewDeveloper', null)).developer; } catch (e) { if (!(e instanceof PortalError)) throw e; }
    d = isDict(d) ? d : {};
    const person = ['number', 'bigint', 'string'].includes(typeof d.personId) && d.personId ? String(d.personId) : team;
    return [person, s(d, 'firstName') || s(d, 'dsFirstName'), s(d, 'lastName') || s(d, 'dsLastName')];
  }

  /** The team's devices: name, UDID and Apple's status letter (c: in use). */
  async devices(team) {
    return list(await this.call('listDevices', team), 'devices')
      .map(d => ({ name: s(d, 'name'), udid: s(d, 'deviceNumber'), status: s(d, 'status') }));
  }

  /** Registers the device unless the team already has it; whether it did. */
  async ensureDevice(team, udid, name) {
    const norm = u => u.replace(/-/g, '').toLowerCase();
    if ((await this.devices(team)).some(d => norm(d.udid) === norm(udid))) return false;
    await this.call('addDevice', team, { deviceNumber: udid, name });
    return true;
  }

  async certificates(team) { return list(await this.call('listAllDevelopmentCerts', team), 'certificates'); }

  /** The team's iOS development certificates (`iosCertificate`; all of them when not `iosOnly`), newest expiry
   *  last; `current` on the one made from `key`. `appleDevelopment` on the list: how many of Xcode's it left out. */
  async certificateList(team, key = null, iosOnly = true) {
    key = key || loadKey();
    const modulus = key ? crypto.rsaPublicPkcs1(key) : null;
    const out = [];
    out.appleDevelopment = 0;
    for (const c of await this.certificates(team)) {
      if (iosOnly && !iosCertificate(c)) {
        out.appleDevelopment += 1;
        continue;
      }
      const content = Buffer.isBuffer(c.certContent) ? c.certContent : Buffer.alloc(0);
      const info = certInfoOrNull(content);
      const expires = unix(c.expirationDate) || (info ? info.notAfter : 0);
      const current = Boolean(info && modulus && spkiMatches(info.spki, modulus));
      const name = s(c, 'machineName') || s(c, 'name') || 'Unnamed';
      out.push(new CertSummary(s(c, 'serialNumber') || s(c, 'serialNum'), name, expires, current));
    }
    out.sort((a, b) => a.expires - b.expires);
    return out;
  }

  /** Xcode's count too: siboot X can sign with an imported Apple Development certificate, only not revoke one. */
  async certificateWithKey(team, key) { return (await this.certificateList(team, key, false)).find(c => c.current) || null; }

  async findOwn(team, key) {
    const modulus = crypto.rsaPublicPkcs1(key);
    for (const c of await this.certificates(team)) {
      if (!Buffer.isBuffer(c.certContent)) continue;
      const info = certInfoOrNull(c.certContent);
      if (info && spkiMatches(info.spki, modulus)) return DevCert.listed(c, c.certContent, key);
    }
    return null;
  }

  /** The certificate siboot X signs with, while Apple still lists it; never makes one. */
  async ownCertificate(team) {
    const key = loadKey();
    return key ? this.findOwn(team, key) : null;
  }

  revoke(team, serial) { return this.call('revokeDevelopmentCert', team, { serialNumber: serial }); }

  /** Our development certificate and its key, reused while Apple still lists
   * it; a new one otherwise. Nothing is revoked here (CERTS_FULL: the caller asks). */
  async certificate(team) {
    const key = await loadOrCreateKey();
    const found = await this.findOwn(team, key);
    if (found) return found;
    const modulus = crypto.rsaPublicPkcs1(key);
    const machineId = upperUuid();
    const submitted = await this.call('submitDevelopmentCSR', team, { csrContent: buildCsr(key), machineName: MACHINE_NAME, machineId });
    const requestId = s(isDict(submitted.certRequest) ? submitted.certRequest : {}, 'certRequestId');
    for (const c of await this.certificates(team)) {
      const content = Buffer.isBuffer(c.certContent) ? c.certContent : Buffer.alloc(0);
      const info = certInfoOrNull(content);
      const matchesKey = Boolean(info && spkiMatches(info.spki, modulus));
      if ((requestId && s(c, 'certificateId') === requestId) || matchesKey) {
        const cert = DevCert.listed(c, content, key);
        cert.machineId = cert.machineId || machineId;
        log('portal: new certificate ' + cert.serial);
        return cert;
      }
    }
    throw new PortalError('Apple issued a certificate but does not list it yet; try again in a minute');
  }

  async appIds(team) { return list(await this.call('listAppIds', team), 'appIds').map(toAppId); }

  async addAppId(team, identifier, name) {
    const r = await this.call('addAppId', team, { identifier, name: cleanName(name) });
    if (!isDict(r.appId)) throw new PortalError('addAppId answered without an App ID');
    return toAppId(r.appId);
  }

  deleteAppId(team, id) { return this.call('deleteAppId', team, { appIdId: opaque(id) }); }

  /** The team's app groups: Apple's id, identifier and name. */
  async groups(team) {
    return list(await this.call('listApplicationGroups', team), 'applicationGroupList')
      .map(g => ({ id: s(g, 'applicationGroup'), identifier: s(g, 'identifier'), name: s(g, 'name') }));
  }

  addGroup(team, identifier, name) { return this.call('addApplicationGroup', team, { identifier, name: cleanName(name) }); }
  deleteGroup(team, id) { return this.call('deleteApplicationGroup', team, { applicationGroup: opaque(id) }); }

  async updateFeatures(team, app, features) {
    const r = await this.call('updateAppId', team, Object.assign({}, features, { appIdId: app.id }));
    return isDict(r.appId) ? toAppId(r.appId) : app;
  }

  /** The portal's id of an app group, created when missing; null when the team refuses groups. */
  async groupId(team, group) {
    const r = await this.call('listApplicationGroups', team);
    for (const g of list(r, 'applicationGroupList')) if (s(g, 'identifier') === group) return s(g, 'applicationGroup');
    try {
      const made = await this.call('addApplicationGroup', team, { identifier: group, name: cleanName('siboot X ' + group) });
      return isDict(made.applicationGroup) ? s(made.applicationGroup, 'applicationGroup') : null;
    } catch (e) {
      if (!(e instanceof PortalError)) throw e;
      log('portal: cannot create group ' + group + ': ' + e.message);
      return null;
    }
  }

  /** Enables App Groups on the App ID when it is off and assigns the group. false when the team refuses. */
  async assignGroup(team, app, groupId) {
    if (app.features.APG3427HIY !== true) {
      try { await this.updateFeatures(team, app, { APG3427HIY: true }); } catch (e) {
        if (e instanceof PortalError) return false;
        throw e;
      }
    }
    try {
      await this.call('assignApplicationGroupToAppId', team, { appIdId: app.id, applicationGroups: groupId });
      return true;
    } catch (e) {
      if (e instanceof PortalError) return false;
      throw e;
    }
  }

  async profile(team, app) {
    const r = await this.call('downloadTeamProvisioningProfile', team, { appIdId: app.id });
    const p = isDict(r.provisioningProfile) ? r.provisioningProfile : {};
    if (!Buffer.isBuffer(p.encodedProfile)) throw new PortalError('Apple sent no provisioning profile');
    return Buffer.from(p.encodedProfile);
  }

  /** Turns `capability` (Apple's id: INCREASED_MEMORY_LIMIT, …) on for an App ID, through the JSON:API route Xcode uses
   *  (as GetMoreRam and iLoader X do; free teams too). The app has to be signed and installed again to take it. */
  async addCapability(team, app, capability) {
    return this.addCapabilities(team, app, [capability]);
  }

  /** Several capabilities in one request, as StosSign's updateAppID (GetMoreRam) can: what the App ID's capabilities
   *  become never depends on whether Apple adds a request's list to them or puts it in their place. */
  async addCapabilities(team, app, capabilities) {
    const capability = capabilities.join(', ');
    const body = { data: {
      type: 'bundleIds', id: app.id,
      attributes: { hasExclusiveManagedCapabilities: false, teamId: team, bundleType: 'bundle', identifier: app.identifier,
        seedId: team, name: app.name },
      relationships: { bundleIdCapabilities: { data: capabilities.map(id => ({
        type: 'bundleIdCapabilities',
        attributes: { settings: [], enabled: true },
        relationships: { capability: { data: { id, type: 'capabilities' } } },
      })) } },
    } };
    const h = await this.headers();
    h.set('Content-Type', 'application/vnd.api+json');
    h.set('Accept', 'application/vnd.api+json');
    let r, text;
    try {
      r = await this.gs.http.patch('https://developerservices2.apple.com/services/v1/bundleIds/' + app.id, { headers: h, body: JSON.stringify(body) });
      text = await r.read();
    } catch (e) {
      if (e instanceof http.HttpError) throw new PortalError(e.message);
      throw e;
    }
    if (r.ok) return;
    let detail = text.subarray(0, 200).toString('utf8');
    try { const d = JSON.parse(text.toString('utf8')).errors[0].detail; if (d !== undefined) detail = d; } catch (e) { /* the raw words */ }
    throw new PortalError('Apple refused ' + capability + ' (HTTP ' + r.status + '): ' + detail);
  }
}

/** Whether siboot X signs with `key` already. */
function signsWith(key) {
  const own = loadKey();
  return Boolean(own) && crypto.rsaPublicPkcs1(own).equals(crypto.rsaPublicPkcs1(key));
}

/** Signs with `key` from now on; the key it had is kept beside it. */
function useKey(key) {
  const p = state.path('signing-key.der');
  try { state.writePrivate(state.path('signing-key.previous.der'), fs.readFileSync(p)); } catch (e) { /* none yet */ }
  state.writePrivate(p, crypto.rsaToDer(key));
}

module.exports = { cleanUdid, cleanIdentifier, cleanGroup, cleanDeviceName, MACHINE_NAME, CERTS_FULL, FREE_APP_IDS, PortalError, DevCert, Team, isFree, AppId, toAppId, cleanName,
  spkiMatches, loadKey, loadOrCreateKey, buildCsr, CertSummary, iosCertificate, Portal, signsWith, useKey };
