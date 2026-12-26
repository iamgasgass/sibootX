//! Developer services (developerservices2.apple.com, protocol QH65B2): teams,
//! devices, development certificates, App IDs, app groups, profiles, and the
//! v1 bundleIds PATCH that turns a capability on (Increased Memory Limit and
//! the others Tools › Entitlements offers).

use plist::{Dictionary, Value};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};

use super::gsa::{Account, GrandSlam};
use crate::{der, logf, state};

/// The name Apple lists siboot X's certificate under, as siboot X for Open
/// Minis named it.
pub const MACHINE_NAME: &str = "siboot X";
/// submitDevelopmentCSR's code when the team has no room for a certificate.
pub const CERTS_FULL: i64 = 7460;

#[derive(Clone, Debug)]
/// A development certificate as the portal lists it.
pub struct DevCert {
    pub der: Vec<u8>,
    pub key: RsaPrivateKey,
    /// What AltStore-family apps match `ALTCertificateID` against.
    pub serial: String,
    /// The machineId sent with the CSR: the password of ALTCertificate.p12.
    pub machine_id: String,
}

impl DevCert {
    fn listed(c: &Dictionary, content: &[u8], key: RsaPrivateKey) -> DevCert {
        let serial = Some(s(c, "serialNumber")).filter(|v| !v.is_empty()).unwrap_or_else(|| s(c, "serialNum"));
        DevCert { der: content.to_vec(), key, serial, machine_id: s(c, "machineId") }
    }
}

/// A development certificate as Options › Apple ID › Certificates lists it.
#[derive(Clone, Debug, serde::Serialize)]
pub struct CertSummary {
    pub serial: String,
    /// The machine name the tool that made it gave ("siboot X", "AltStore", …).
    pub name: String,
    /// Unix seconds (0 when Apple's answer has no readable date).
    pub expires: u64,
    /// The one siboot X signs with (made from its own key).
    pub current: bool,
}

/// `certificate_list`'s certificates, and how many it left out because Apple
/// doesn't let siboot X revoke them (`apple_development`).
#[derive(Clone, Debug, Default)]
pub struct CertList {
    pub certs: Vec<CertSummary>,
    pub apple_development: usize,
}

/// Whether a certificate from listAllDevelopmentCerts is an iOS one, which
/// revokeDevelopmentCert takes. The list has the cross-platform "Apple
/// Development" certificates Xcode makes too, whose type names no platform,
/// and Apple refuses to revoke those by serial ("There is no 'ios'
/// certificate with serial number …", code 7252), as isideload aa13fec and
/// siboot found (2026-12-14). One that says nothing either way stays.
pub fn ios_certificate(c: &Dictionary) -> bool {
    if let Some(Value::String(platform)) = c.get("certificatePlatform") {
        return platform.eq_ignore_ascii_case("ios");
    }
    if let Some(Value::Dictionary(kind)) = c.get("certificateType") {
        return matches!(kind.get("platform"), Some(Value::String(p)) if p.eq_ignore_ascii_case("ios"));
    }
    true
}

pub struct PortalError {
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for PortalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code == TOO_YOUNG {
            return write!(f, "Apple's developer services aren't available to this Apple Account: its owner is too young for \
                              them, or it can't use them. Use another Apple ID (Apple code {TOO_YOUNG}).");
        }
        if self.code == 0 { write!(f, "{}", self.message) } else { write!(f, "{} (Apple code {})", self.message, self.code) }
    }
}

/// The developer services' answer to an account whose owner is too young.
const TOO_YOUNG: i64 = 1102;
/// The developer services' answer to a token they no longer take.
const SESSION_EXPIRED: i64 = 1100;

fn token_refused(status: u16, text: &str) -> bool {
    status == 401 || plist::from_bytes::<Dictionary>(text.as_bytes()).ok()
        .and_then(|r| r.get("resultCode").and_then(Value::as_signed_integer)) == Some(SESSION_EXPIRED)
}

fn err(message: impl Into<String>) -> PortalError {
    PortalError { code: 0, message: message.into() }
}

#[derive(Clone, Debug)]
pub struct Team {
    pub id: String,
    pub name: String,
    /// A free Apple ID's team (the Xcode free provisioning membership):
    /// 10 App IDs a week, 7-day profiles, 3 apps on a device. Paid teams
    /// (the Apple Developer Program) have none of these limits.
    pub free: bool,
    /// Apple's word for what it is ("Individual", "Company/Organization"…);
    /// "" for a team saved before.
    pub kind: String,
}

/// A device of the team: Apple's status letter is c while it's in use.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Device {
    pub name: String,
    pub udid: String,
    pub status: String,
}

/// An app group: Apple's id for it, its identifier and its name.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Group {
    pub id: String,
    pub identifier: String,
    pub name: String,
}

// What Tools › Developer portal is given to ask, checked before Apple sees it,
// so that a typo says what's wrong (iLoader X's portal.rs).

/// A UDID as Apple registers it: 40 hexadecimal digits (up to the iPhone X),
/// or 8, a dash and 16 (since the XS), however it was typed or pasted.
pub fn clean_udid(raw: &str) -> Result<String, String> {
    let digits: String = raw.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("A UDID has only the digits 0-9 and the letters A-F.".into());
    }
    match digits.len() {
        40 => Ok(digits.to_ascii_lowercase()),
        24 => Ok(format!("{}-{}", &digits[..8], &digits[8..]).to_ascii_uppercase()),
        n => Err(format!("A UDID has 24 or 40 digits; this one has {n}.")),
    }
}

/// A reverse-DNS identifier as Apple takes it.
pub fn clean_identifier(raw: &str) -> Result<String, String> {
    let id = raw.trim();
    let part = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if id.len() > 155 || !id.contains('.') || !id.split('.').all(part) {
        return Err(format!("“{}” isn't an identifier. Write it like com.example.app.", id.chars().take(80).collect::<String>()));
    }
    Ok(id.into())
}

/// An app group's identifier, with the `group.` Apple wants in front.
pub fn clean_group(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    Ok(format!("group.{}", clean_identifier(raw.strip_prefix("group.").unwrap_or(raw))?))
}

/// A device's name, which Apple refuses when it's empty.
pub fn clean_device_name(raw: &str) -> String {
    let name: String = raw.trim().chars().filter(|c| !c.is_control()).take(50).collect();
    if name.is_empty() { "iPhone".into() } else { name }
}

fn opaque(id: &str) -> Result<Value, PortalError> {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(err("That isn't one of the portal's ids."));
    }
    Ok(Value::String(id.into()))
}

/// Who `viewDeveloper` says the account is; `team` when it doesn't.
fn developer_of(reply: Option<&Dictionary>, team: &str) -> (String, String, String) {
    let empty = Dictionary::new();
    let d = reply.and_then(|r| r.get("developer")).and_then(Value::as_dictionary).unwrap_or(&empty);
    let id = match d.get("personId") {
        Some(Value::Integer(n)) => n.to_string(),
        Some(Value::String(t)) => t.clone(),
        _ => String::new(),
    };
    let either = |a: &str, b: &str| [s(d, a), s(d, b)].into_iter().find(|n| !n.is_empty()).unwrap_or_default();
    (if id.is_empty() || id == "0" { team.into() } else { id }, either("firstName", "dsFirstName"), either("lastName", "dsLastName"))
}

/// The team's certificates (only iOS ones when `ios_only`), newest expiry
/// last, `current` on the one made from `key`.
fn marked(listed: &[Dictionary], key: Option<&RsaPrivateKey>, ios_only: bool) -> CertList {
    let modulus = key.and_then(|k| k.to_public_key().to_pkcs1_der().ok()).map(|d| d.as_bytes().to_vec());
    let mut out = CertList::default();
    for c in listed {
        if ios_only && !ios_certificate(c) {
            out.apple_development += 1;
            continue;
        }
        let content = c.get("certContent").and_then(Value::as_data).unwrap_or(&[]);
        let info = der::cert_info(content).ok();
        let expires = match c.get("expirationDate") {
            Some(Value::Date(t)) => std::time::SystemTime::from(*t).duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs()).unwrap_or(0),
            _ => info.as_ref().map(|i| i.not_after).unwrap_or(0),
        };
        let current = match (&info, &modulus) {
            (Some(i), Some(m)) => spki_matches(i.spki, m),
            _ => false,
        };
        let name = [s(c, "machineName"), s(c, "name")].into_iter().find(|n| !n.is_empty())
            .unwrap_or_else(|| "Unnamed".into());
        let serial = Some(s(c, "serialNumber")).filter(|v| !v.is_empty()).unwrap_or_else(|| s(c, "serialNum"));
        out.certs.push(CertSummary { serial, name, expires, current });
    }
    out.certs.sort_by_key(|c| c.expires);
    out
}

/// Whether listTeams describes a free team, as AltSign reads it: a company
/// is paid; an individual is free when its only membership is the free one
/// (no memberships at all: treated as free, the stricter case).
fn is_free(t: &Dictionary) -> bool {
    if s(t, "type") == "Company/Organization" || s(t, "type") == "In-House" {
        return false;
    }
    let names: Vec<String> = list(t, "memberships").iter().map(|m| s(m, "name").to_lowercase()).collect();
    names.is_empty() || (names.len() == 1 && names[0].contains("free"))
}

#[derive(Clone, Debug)]
pub struct AppId {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub features: Dictionary,
    /// Unix seconds; 0 when Apple gives none (paid teams).
    pub expires: u64,
}

/// App IDs a free team may hold at once (they expire 7 days after creation).
pub const FREE_APP_IDS: usize = 10;

pub struct Portal<'a> {
    pub gs: &'a GrandSlam,
    pub account: &'a Account,
}

fn s(d: &Dictionary, k: &str) -> String {
    d.get(k).and_then(Value::as_string).unwrap_or("").to_string()
}

fn list<'d>(d: &'d Dictionary, k: &str) -> Vec<&'d Dictionary> {
    d.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_dictionary).collect()).unwrap_or_default()
}

impl Portal<'_> {
    /// `token`: the sign-in's.
    async fn headers(&self, token: String) -> Result<crate::http::HeaderMap, PortalError> {
        let a = self.gs.portal_headers().await.map_err(err)?;
        let mut h = self.gs.base_headers(false);
        for (k, v) in a.pairs() {
            h.insert(k, v);
        }
        h.insert("X-Apple-GS-Token", token);
        h.insert("X-Apple-I-Identity-Id", self.account.adsid.clone());
        Ok(h)
    }

    pub async fn call(&self, endpoint: &str, team: Option<&str>, mut body: Dictionary) -> Result<Dictionary, PortalError> {
        let platform = if matches!(endpoint, "listTeams" | "viewDeveloper") { "" } else { "ios/" };
        let url = format!("https://developerservices2.apple.com/services/QH65B2/{platform}{endpoint}.action?clientId=XABBG36SBA");
        body.insert("clientId".into(), Value::String("XABBG36SBA".into()));
        body.insert("protocolVersion".into(), Value::String("QH65B2".into()));
        body.insert("requestId".into(), Value::String(uuid::Uuid::new_v4().to_string().to_uppercase()));
        body.insert("userLocale".into(), Value::Array(vec![Value::String(self.gs.info.locale().into())]));
        if let Some(team) = team {
            body.insert("teamId".into(), Value::String(team.into()));
        }
        let mut again = true;
        let (status, text) = loop {
            let token = self.gs.current(self.account).xcode_token;
            let resp = self.gs.http.post(&url).headers(self.headers(token.clone()).await?)
                .body(crate::pairing::record::plist_xml(&body)).send().await
                .map_err(|e| err(format!("developer services: {e}")))?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| err(format!("developer services: {e}")))?;
            if !token_refused(status.as_u16(), &text) {
                break (status, text);
            }
            // The token ended before its time: a new one from the saved sign-in, and the request once more.
            logf!("portal: {endpoint}: Apple no longer takes the sign-in's token");
            if !again {
                return Err(PortalError { code: SESSION_EXPIRED, message: self.gs.end(self.account, "its token was refused") });
            }
            self.gs.renew(self.account, &token).await
                .map_err(|(message, ended)| PortalError { code: if ended { SESSION_EXPIRED } else { 0 }, message })?;
            again = false;
        };
        let reply: Dictionary = plist::from_bytes(text.as_bytes())
            .map_err(|_| err(format!("developer services answered HTTP {status}: {}", text.chars().take(160).collect::<String>())))?;
        let code = reply.get("resultCode").and_then(Value::as_signed_integer).unwrap_or(0);
        if code != 0 {
            let message = reply.get("userString").or(reply.get("resultString"))
                .and_then(Value::as_string).unwrap_or("refused").to_string();
            logf!("portal: {endpoint} -> {code} {message}");
            return Err(PortalError { code, message });
        }
        Ok(reply)
    }

    pub async fn teams(&self) -> Result<Vec<Team>, PortalError> {
        let r = self.call("listTeams", None, Dictionary::new()).await?;
        Ok(list(&r, "teams").into_iter()
            .map(|t| Team { id: s(t, "teamId"), name: s(t, "name"), free: is_free(t), kind: s(t, "type") }).collect())
    }

    /// A team's type as AltSign numbers them: 1 free, 2 an individual's paid
    /// one, 3 an organization's.
    pub async fn team_type(&self, team: &Team) -> u8 {
        if team.free {
            return 1;
        }
        let mut kind = team.kind.clone();
        if kind.is_empty() {
            kind = self.teams().await.ok().and_then(|l| l.into_iter().find(|t| t.id == team.id)).map(|t| t.kind)
                .unwrap_or_default();
        }
        if kind == "Individual" { 2 } else { 3 }
    }

    /// (Apple's id for the account, first name, last name), as AltSign's
    /// ALTAccount reads them; the team's id, as SideStore does, when Apple
    /// doesn't say.
    pub async fn developer(&self, team: &str) -> (String, String, String) {
        developer_of(self.call("viewDeveloper", None, Dictionary::new()).await.ok().as_ref(), team)
    }

    pub async fn devices(&self, team: &str) -> Result<Vec<Device>, PortalError> {
        let r = self.call("listDevices", Some(team), Dictionary::new()).await?;
        Ok(list(&r, "devices").into_iter()
            .map(|d| Device { name: s(d, "name"), udid: s(d, "deviceNumber"), status: s(d, "status") }).collect())
    }

    /// Registers the device unless the team already has it; whether it did.
    pub async fn ensure_device(&self, team: &str, udid: &str, name: &str) -> Result<bool, PortalError> {
        let norm = |u: &str| u.replace('-', "").to_lowercase();
        if self.devices(team).await?.iter().any(|d| norm(&d.udid) == norm(udid)) {
            return Ok(false);
        }
        let mut body = Dictionary::new();
        body.insert("deviceNumber".into(), Value::String(udid.into()));
        body.insert("name".into(), Value::String(name.into()));
        self.call("addDevice", Some(team), body).await.map(|_| true)
    }

    pub async fn certificates(&self, team: &str) -> Result<Vec<Dictionary>, PortalError> {
        let r = self.call("listAllDevelopmentCerts", Some(team), Dictionary::new()).await?;
        Ok(list(&r, "certificates").into_iter().cloned().collect())
    }

    /// The team's iOS development certificates (`ios_certificate`), newest
    /// expiry last.
    pub async fn certificate_list(&self, team: &str) -> Result<CertList, PortalError> {
        Ok(marked(&self.certificates(team).await?, load_key().as_ref(), true))
    }

    /// The certificate Apple lists for the team that was made from `key`.
    /// Xcode's count too: siboot X can sign with an imported Apple
    /// Development certificate, only not revoke one.
    pub async fn certificate_with_key(&self, team: &str, key: &RsaPrivateKey) -> Result<Option<CertSummary>, PortalError> {
        Ok(marked(&self.certificates(team).await?, Some(key), false).certs.into_iter().find(|c| c.current))
    }

    pub async fn revoke(&self, team: &str, serial: &str) -> Result<(), PortalError> {
        let mut body = Dictionary::new();
        body.insert("serialNumber".into(), Value::String(serial.into()));
        self.call("revokeDevelopmentCert", Some(team), body).await.map(|_| ())
    }

    /// Our development certificate and its key, reused while Apple still
    /// lists it; a new one otherwise. When the team has no room (7460),
    /// nothing is revoked here: a certificate siboot X cannot sign with is
    /// another tool's, or siboot X's on another iPhone with this Apple ID,
    /// and revoking it stops that one's apps; the caller asks (CERTS_FULL).
    pub async fn certificate(&self, team: &str) -> Result<DevCert, PortalError> {
        let key = load_or_create_key().map_err(err)?;
        let modulus = key.to_public_key().to_pkcs1_der().map_err(|e| err(e.to_string()))?.as_bytes().to_vec();
        for c in &self.certificates(team).await? {
            if let Some(content) = c.get("certContent").and_then(Value::as_data) {
                if der::cert_info(content).is_ok_and(|info| spki_matches(info.spki, &modulus)) {
                    return Ok(DevCert::listed(c, content, key));
                }
            }
        }
        let csr = build_csr(&key).map_err(err)?;
        let mut body = Dictionary::new();
        body.insert("csrContent".into(), Value::String(csr));
        body.insert("machineName".into(), Value::String(MACHINE_NAME.into()));
        let machine_id = uuid::Uuid::new_v4().to_string().to_uppercase();
        body.insert("machineId".into(), Value::String(machine_id.clone()));
        let submitted = self.call("submitDevelopmentCSR", Some(team), body).await?;
        let request_id = submitted.get("certRequest").and_then(Value::as_dictionary)
            .map(|d| s(d, "certRequestId")).unwrap_or_default();
        for c in self.certificates(team).await? {
            let content = c.get("certContent").and_then(Value::as_data).unwrap_or(&[]);
            let matches_id = !request_id.is_empty() && s(&c, "certificateId") == request_id;
            let matches_key = der::cert_info(content).map(|i| spki_matches(i.spki, &modulus)).unwrap_or(false);
            if matches_id || matches_key {
                let mut cert = DevCert::listed(&c, content, key);
                if cert.machine_id.is_empty() {
                    cert.machine_id = machine_id;
                }
                logf!("portal: new certificate {}", cert.serial);
                return Ok(cert);
            }
        }
        Err(err("Apple issued a certificate but does not list it yet; try again in a minute"))
    }

    /// The certificate siboot X signs with, while Apple still lists it; never
    /// makes one (Tools › Certificates › Export).
    pub async fn own_certificate(&self, team: &str) -> Result<Option<DevCert>, PortalError> {
        let Some(key) = load_key() else { return Ok(None) };
        let modulus = key.to_public_key().to_pkcs1_der().map_err(|e| err(e.to_string()))?.as_bytes().to_vec();
        for c in &self.certificates(team).await? {
            if let Some(content) = c.get("certContent").and_then(Value::as_data) {
                if der::cert_info(content).is_ok_and(|info| spki_matches(info.spki, &modulus)) {
                    return Ok(Some(DevCert::listed(c, content, key)));
                }
            }
        }
        Ok(None)
    }

    pub async fn app_ids(&self, team: &str) -> Result<Vec<AppId>, PortalError> {
        let r = self.call("listAppIds", Some(team), Dictionary::new()).await?;
        Ok(list(&r, "appIds").into_iter().map(to_app_id).collect())
    }

    pub async fn add_app_id(&self, team: &str, identifier: &str, name: &str) -> Result<AppId, PortalError> {
        let mut body = Dictionary::new();
        body.insert("identifier".into(), Value::String(identifier.into()));
        body.insert("name".into(), Value::String(clean_name(name)));
        let r = self.call("addAppId", Some(team), body).await?;
        r.get("appId").and_then(Value::as_dictionary).map(to_app_id).ok_or_else(|| err("addAppId answered without an App ID"))
    }

    pub async fn delete_app_id(&self, team: &str, id: &str) -> Result<(), PortalError> {
        let mut body = Dictionary::new();
        body.insert("appIdId".into(), opaque(id)?);
        self.call("deleteAppId", Some(team), body).await.map(|_| ())
    }

    pub async fn groups(&self, team: &str) -> Result<Vec<Group>, PortalError> {
        let r = self.call("listApplicationGroups", Some(team), Dictionary::new()).await?;
        Ok(list(&r, "applicationGroupList").into_iter()
            .map(|g| Group { id: s(g, "applicationGroup"), identifier: s(g, "identifier"), name: s(g, "name") }).collect())
    }

    pub async fn add_group(&self, team: &str, identifier: &str, name: &str) -> Result<(), PortalError> {
        let mut body = Dictionary::new();
        body.insert("identifier".into(), Value::String(identifier.into()));
        body.insert("name".into(), Value::String(clean_name(name)));
        self.call("addApplicationGroup", Some(team), body).await.map(|_| ())
    }

    pub async fn delete_group(&self, team: &str, id: &str) -> Result<(), PortalError> {
        let mut body = Dictionary::new();
        body.insert("applicationGroup".into(), opaque(id)?);
        self.call("deleteApplicationGroup", Some(team), body).await.map(|_| ())
    }

    pub async fn update_features(&self, team: &str, app: &AppId, features: Dictionary) -> Result<AppId, PortalError> {
        let mut body = features;
        body.insert("appIdId".into(), Value::String(app.id.clone()));
        let r = self.call("updateAppId", Some(team), body).await?;
        Ok(r.get("appId").and_then(Value::as_dictionary).map(to_app_id).unwrap_or_else(|| app.clone()))
    }

    /// The portal's id of an app group, created when missing; None when the
    /// team refuses groups.
    pub async fn group_id(&self, team: &str, group: &str) -> Result<Option<String>, PortalError> {
        let r = self.call("listApplicationGroups", Some(team), Dictionary::new()).await?;
        if let Some(g) = list(&r, "applicationGroupList").into_iter().find(|g| s(g, "identifier") == group) {
            return Ok(Some(s(g, "applicationGroup")));
        }
        let mut body = Dictionary::new();
        body.insert("identifier".into(), Value::String(group.into()));
        body.insert("name".into(), Value::String(clean_name(&format!("siboot X {group}"))));
        match self.call("addApplicationGroup", Some(team), body).await {
            Ok(r) => Ok(r.get("applicationGroup").and_then(Value::as_dictionary).map(|g| s(g, "applicationGroup"))),
            Err(e) => {
                logf!("portal: cannot create group {group}: {e}");
                Ok(None)
            }
        }
    }

    /// Enables App Groups on the App ID when it is off and assigns the group
    /// (`group_id`). Returns false when the team refuses.
    pub async fn assign_group(&self, team: &str, app: &AppId, group_id: &str) -> Result<bool, PortalError> {
        if app.features.get("APG3427HIY").and_then(Value::as_boolean) != Some(true) {
            let mut f = Dictionary::new();
            f.insert("APG3427HIY".into(), Value::Boolean(true));
            if self.update_features(team, app, f).await.is_err() {
                return Ok(false);
            }
        }
        let mut body = Dictionary::new();
        body.insert("appIdId".into(), Value::String(app.id.clone()));
        body.insert("applicationGroups".into(), Value::String(group_id.into()));
        Ok(self.call("assignApplicationGroupToAppId", Some(team), body).await.is_ok())
    }

    /// Turns `capability` (Apple's id: INCREASED_MEMORY_LIMIT, …) on for an
    /// App ID, through the JSON:API route Xcode uses (as GetMoreRam and
    /// iLoader X do). Profiles issued after it carry it; the app has to
    /// be signed and installed again to take it.
    pub async fn add_capability(&self, team: &str, app: &AppId, capability: &str) -> Result<(), PortalError> {
        self.add_capabilities(team, app, &[capability.to_string()]).await
    }

    /// Several capabilities in one request, as StosSign's updateAppID
    /// (GetMoreRam) can: what the App ID's capabilities become never depends
    /// on whether Apple adds a request's list to them or puts it in their place.
    pub async fn add_capabilities(&self, team: &str, app: &AppId, capabilities: &[String]) -> Result<(), PortalError> {
        let body = capabilities_body(team, app, capabilities);
        let capability = capabilities.join(", ");
        let mut h = self.headers(self.gs.current(self.account).xcode_token).await?;
        h.insert("Content-Type", "application/vnd.api+json");
        h.insert("Accept", "application/vnd.api+json");
        let resp = self.gs.http.patch(format!("https://developerservices2.apple.com/services/v1/bundleIds/{}", app.id))
            .headers(h).body(body.to_string()).send().await.map_err(|e| err(e.to_string()))?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        // Apple's own words, from the JSON:API errors when it sends some.
        let detail = serde_json::from_str::<serde_json::Value>(&text).ok()
            .and_then(|v| v.pointer("/errors/0/detail").and_then(|d| d.as_str()).map(str::to_string))
            .unwrap_or_else(|| text.chars().take(200).collect());
        Err(err(format!("Apple refused {capability} (HTTP {status}): {detail}")))
    }

    pub async fn profile(&self, team: &str, app: &AppId) -> Result<Vec<u8>, PortalError> {
        let mut body = Dictionary::new();
        body.insert("appIdId".into(), Value::String(app.id.clone()));
        let r = self.call("downloadTeamProvisioningProfile", Some(team), body).await?;
        r.get("provisioningProfile").and_then(Value::as_dictionary)
            .and_then(|p| p.get("encodedProfile")).and_then(Value::as_data).map(<[u8]>::to_vec)
            .ok_or_else(|| err("Apple sent no provisioning profile"))
    }
}

/// Xcode's JSON:API body that turns `capabilities` on for an App ID, as
/// StosSign's updateAppID sends it for GetMoreRam.
fn capabilities_body(team: &str, app: &AppId, capabilities: &[String]) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = capabilities.iter().map(|id| serde_json::json!({
        "type": "bundleIdCapabilities",
        "attributes": {"settings": [], "enabled": true},
        "relationships": {"capability": {"data": {"id": id, "type": "capabilities"}}}
    })).collect();
    serde_json::json!({"data": {
        "type": "bundleIds", "id": app.id,
        "attributes": {"hasExclusiveManagedCapabilities": false, "teamId": team, "bundleType": "bundle",
                       "identifier": app.identifier, "seedId": team, "name": app.name},
        "relationships": {"bundleIdCapabilities": {"data": entries}}
    }})
}

fn to_app_id(d: &Dictionary) -> AppId {
    AppId {
        id: s(d, "appIdId"),
        identifier: s(d, "identifier"),
        name: s(d, "name"),
        features: d.get("features").and_then(Value::as_dictionary).cloned().unwrap_or_default(),
        expires: match d.get("expirationDate") {
            Some(Value::Date(t)) => std::time::SystemTime::from(*t).duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs()).unwrap_or(0),
            _ => 0,
        },
    }
}

/// Apple accepts letters, digits and spaces in App ID names.
pub fn clean_name(name: &str) -> String {
    let cleaned: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == ' ' { c } else { ' ' }).collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() { "siboot X App".into() } else { trimmed.chars().take(60).collect() }
}

fn spki_matches(spki: &[u8], pkcs1_public: &[u8]) -> bool {
    spki.windows(pkcs1_public.len()).any(|w| w == pkcs1_public)
}

fn load_key() -> Option<RsaPrivateKey> {
    RsaPrivateKey::from_pkcs8_der(&std::fs::read(state::path("signing-key.der")).ok()?).ok()
}

/// Whether siboot X signs with `key` already.
pub fn signs_with(key: &RsaPrivateKey) -> bool {
    load_key().is_some_and(|k| k.to_public_key() == key.to_public_key())
}

/// Signs with `key` from now on: the key of a certificate Apple lists for
/// the team (Tools › Certificates › Use SideStore's certificate), so siboot X
/// stops making a certificate of its own. The key it had is kept beside it.
pub fn use_key(key: &RsaPrivateKey) -> Result<(), String> {
    let path = state::path("signing-key.der");
    if let Ok(old) = std::fs::read(&path) {
        let _ = state::write_private(&state::path("signing-key.previous.der"), &old);
    }
    let der = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    state::write_private(&path, der.as_bytes()).map_err(|e| e.to_string())
}

fn load_or_create_key() -> Result<RsaPrivateKey, String> {
    if let Some(key) = load_key() {
        return Ok(key);
    }
    let path = state::path("signing-key.der");
    logf!("portal: generating a 2048-bit signing key");
    // Seconds of work: the allocator keeps rootshell's web view going; in
    // iSH a thread of its own does it, beside the page and the tunnel.
    let key = crate::rt::wait_beside(|| RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)).map_err(|e| e.to_string())?;
    let der = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    state::write_private(&path, der.as_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

/// PKCS#10 request, PEM, subject CN/O/C as Xcode's.
fn build_csr(key: &RsaPrivateKey) -> Result<String, String> {
    let rdn = |o: &str, v: Vec<u8>| der::set(&[der::seq(&[der::oid(o), v])]);
    let subject = der::seq(&[
        rdn("2.5.4.6", der::printable("US")),
        rdn("2.5.4.10", der::utf8("siboot X")),
        rdn("2.5.4.3", der::utf8("siboot X")),
    ]);
    let public = key.to_public_key().to_pkcs1_der().map_err(|e| e.to_string())?;
    let spki = der::seq(&[der::seq(&[der::oid("1.2.840.113549.1.1.1"), der::null()]), der::bits(public.as_bytes())]);
    let info = der::seq(&[der::int(0), subject, spki, der::ctx(0, &[])]);
    let digest = Sha256::digest(&info);
    let signature = key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).map_err(|e| e.to_string())?;
    let csr = der::seq(&[info, der::seq(&[der::oid("1.2.840.113549.1.1.11"), der::null()]), der::bits(&signature)]);
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(csr);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    Ok(format!("-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n", lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_apple_no_longer_takes() {
        let answer = |code: i64| {
            let mut d = Dictionary::new();
            d.insert("resultCode".into(), Value::Integer(code.into()));
            String::from_utf8(crate::pairing::record::plist_xml(&d)).unwrap()
        };
        assert!(token_refused(200, &answer(1100)) && token_refused(401, "no"));
        assert!(!token_refused(200, &answer(0)) && !token_refused(200, &answer(7460)) && !token_refused(500, "no"));
    }

    /// The PATCH StosSign's updateAppID sends for GetMoreRam: the App ID's
    /// attributes and one bundleIdCapabilities entry for each capability.
    #[test]
    fn capabilities_body_is_xcodes_as_getmorerams() {
        let app = AppId { id: "ID1".into(), identifier: "com.example.a.TEAM123456".into(), name: "A".into(),
                          features: Dictionary::new(), expires: 0 };
        let b = capabilities_body("TEAM123456", &app,
                                  &["INCREASED_MEMORY_LIMIT".to_string(), "EXTENDED_VIRTUAL_ADDRESSING".to_string()]);
        assert_eq!(b["data"]["type"], "bundleIds");
        assert_eq!(b["data"]["id"], "ID1");
        assert_eq!(b["data"]["attributes"], serde_json::json!({"hasExclusiveManagedCapabilities": false,
            "teamId": "TEAM123456", "bundleType": "bundle", "identifier": "com.example.a.TEAM123456",
            "seedId": "TEAM123456", "name": "A"}));
        let caps = b["data"]["relationships"]["bundleIdCapabilities"]["data"].as_array().unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0]["relationships"]["capability"]["data"],
                   serde_json::json!({"id": "INCREASED_MEMORY_LIMIT", "type": "capabilities"}));
        assert_eq!(caps[1]["relationships"]["capability"]["data"]["id"], "EXTENDED_VIRTUAL_ADDRESSING");
        assert!(caps.iter().all(|c| c["attributes"] == serde_json::json!({"settings": [], "enabled": true})));
    }

    #[test]
    fn csr_verifies_with_openssl() {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let pem = build_csr(&key).unwrap();
        let path = crate::state::scratch("csr.pem");
        std::fs::write(&path, pem).unwrap();
        let out = std::process::Command::new("openssl")
            .args(["req", "-in", path.to_str().unwrap(), "-noout", "-verify", "-subject"])
            .output().unwrap();
        let _ = std::fs::remove_file(&path);
        let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("verify OK") || text.contains("Certificate request self-signature verify OK"), "{text}");
        assert!(text.contains("siboot X"), "{text}");
    }

    #[test]
    fn free_and_paid_teams() {
        let team = |kind: &str, memberships: &[&str]| {
            let mut d = Dictionary::new();
            d.insert("type".into(), Value::String(kind.into()));
            d.insert("memberships".into(), Value::Array(memberships.iter().map(|n| {
                let mut m = Dictionary::new();
                m.insert("name".into(), Value::String((*n).into()));
                Value::Dictionary(m)
            }).collect()));
            d
        };
        assert!(is_free(&team("Individual", &["Xcode Free Provisioning Program"])));
        assert!(is_free(&team("Individual", &[])));
        assert!(!is_free(&team("Individual", &["Apple Developer Program"])));
        assert!(!is_free(&team("Individual", &["Apple Developer Program", "Xcode Free Provisioning Program"])));
        assert!(!is_free(&team("Company/Organization", &[])));
    }

    fn cert(fields: &[(&str, Value)]) -> Dictionary {
        fields.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
    }

    fn platform_type(name: &str, platform: Option<&str>) -> Value {
        let mut kind = Dictionary::new();
        kind.insert("name".into(), Value::String(name.into()));
        if let Some(p) = platform {
            kind.insert("platform".into(), Value::String(p.into()));
        }
        Value::Dictionary(kind)
    }

    /// listAllDevelopmentCerts also has Xcode's "Apple Development"
    /// certificates, which revokeDevelopmentCert refuses (7252).
    #[test]
    fn only_ios_certificates_are_listed() {
        let id = crate::sign::codesign::tests::identity();
        let listed = vec![
            cert(&[("serialNumber", Value::String("IOS1".into())), ("machineName", Value::String("SideStore".into())),
                   ("certificatePlatform", Value::String("ios".into())), ("certContent", Value::Data(id.leaf.clone()))]),
            cert(&[("serialNumber", Value::String("IOS2".into())), ("machineName", Value::String("AltStore".into())),
                   ("certificateType", platform_type("iOS Development", Some("ios")))]),
            cert(&[("serialNumber", Value::String("XCODE".into())), ("name", Value::String("Apple Development: Someone".into())),
                   ("certificateType", platform_type("Apple Development", None)), ("certContent", Value::Data(id.leaf.clone()))]),
            cert(&[("serialNumber", Value::String("MAC".into())), ("certificatePlatform", Value::String("mac".into()))]),
            cert(&[("serialNumber", Value::String("UNSAID".into())), ("machineName", Value::String("Old tool".into()))]),
        ];
        let ios = marked(&listed, Some(&id.key), true);
        let mut serials: Vec<&str> = ios.certs.iter().map(|c| c.serial.as_str()).collect();
        serials.sort();
        assert_eq!(serials, ["IOS1", "IOS2", "UNSAID"]);
        assert_eq!(ios.apple_development, 2);
        assert_eq!(ios.certs.iter().filter(|c| c.current).map(|c| c.serial.as_str()).collect::<Vec<_>>(), ["IOS1"]);
        // Signing with an imported Xcode certificate still works: only
        // revoking one is refused, so certificate_with_key looks at all.
        let all = marked(&listed[2..3], Some(&id.key), false);
        assert_eq!(all.apple_development, 0);
        assert!(all.certs[0].current);
        assert_eq!(crate::install::left_out(1),
                   "Not listed: an Apple Development certificate, the kind Xcode makes, which Apple doesn't let siboot X revoke.");
        assert!(crate::install::left_out(3).starts_with("Not listed: 3 Apple Development certificates,"));
    }

    #[test]
    fn iloaders_second_server_is_among_the_mac_ones() {
        let at = |s: &str| super::super::anisette::SERVERS.iter().position(|x| *x == s).unwrap();
        assert!(at("https://ani.iloader.app") < at("https://ani3.stikstore.app"));
        assert!(at("https://ani2.iloader.app") < at("https://ani.jkcoxson.com"));
    }

    #[test]
    fn what_the_portal_is_asked_is_checked_first() {
        assert_eq!(clean_udid("0000814000fa1234 0000001c").as_deref(), Ok("00008140-00FA12340000001C"));
        assert_eq!(clean_udid(&"AB".repeat(20)), Ok("ab".repeat(20)));
        for bad in ["", "12", &"z".repeat(40), &"0".repeat(41), "è"] {
            assert!(clean_udid(bad).is_err(), "{bad}");
        }
        assert_eq!(clean_identifier(" com.example.app-2 ").as_deref(), Ok("com.example.app-2"));
        for bad in ["app", "com..x", "com.a b", "com.x/../y", "", "com.è", "group."] {
            assert!(clean_identifier(bad).is_err() && clean_group(bad).is_err(), "{bad}");
        }
        assert_eq!(clean_group("group.com.x").as_deref(), Ok("group.com.x"));
        assert_eq!(clean_group("com.x").as_deref(), Ok("group.com.x"));
        assert_eq!((clean_device_name(" Ann's iPhone "), clean_device_name("\n")), ("Ann's iPhone".into(), "iPhone".into()));
        assert!(opaque("AB12").is_ok() && opaque("../x").is_err() && opaque("").is_err());
    }

    #[test]
    fn who_the_developer_is() {
        let mut person = Dictionary::new();
        person.insert("personId".into(), Value::Integer(42.into()));
        person.insert("dsFirstName".into(), Value::String("Ann".into()));
        person.insert("lastName".into(), Value::String("Bee".into()));
        let mut reply = Dictionary::new();
        reply.insert("developer".into(), Value::Dictionary(person));
        assert_eq!(developer_of(Some(&reply), "TEAM"), ("42".into(), "Ann".into(), "Bee".into()));
        assert_eq!(developer_of(None, "TEAM"), ("TEAM".into(), String::new(), String::new()));
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("LiveContainer+SideStore"), "LiveContainer SideStore");
        assert_eq!(clean_name("!!!"), "siboot X App");
    }
}
