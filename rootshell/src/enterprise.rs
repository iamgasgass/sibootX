//! Signing with a certificate of the user's own instead of an Apple ID
//! (BariStore's "Use an enterprise certificate"): a .p12 (its key) and the
//! .mobileprovision made for it, usually an enterprise (in-house) profile for
//! every device and every App ID of the team (`TEAM.*`). Nothing is asked of
//! Apple: the profile gives the team, the entitlements and how long the apps
//! last, so there's nothing to refresh until it expires. Any number are kept,
//! each in a folder of its own in ~/.sibootx/enterprise/, readable by siboot X
//! only; one of them signs, or the Apple ID (a-Shell's enterprise.py).

use plist::{Dictionary, Value};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

use crate::{der, logf, state};

const DIR: &str = "enterprise";
/// The id of the one that signs; not there: the Apple ID does.
const SELECTED: &str = "selected";
const CERT: &str = "cert.der";
const KEY: &str = "key.der";
const PROFILE: &str = "profile.mobileprovision";
/// When one was kept, its files in DIR itself: there while the Apple ID
/// signed instead.
const OFF: &str = "off";

pub struct Enterprise {
    /// Its folder's name. The same certificate for the same App ID (a renewed
    /// profile) takes the place of the one kept.
    pub id: String,
    pub cert_der: Vec<u8>,
    pub key: RsaPrivateKey,
    pub profile: Vec<u8>,
    pub plist: Dictionary,
    pub team: String,
    pub team_name: String,
    /// The profile's end (unix seconds; 0 unknown).
    pub expires: u64,
    pub entitlements: Dictionary,
    /// What the profile is for, after the team: "*", "prefix.*" or one App ID.
    pub app_id: String,
    pub name: String,
    pub serial: String,
    not_after: u64,
}

fn unix(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0),
        _ => 0,
    }
}

fn path(name: &str) -> std::path::PathBuf {
    state::path(DIR).join(name)
}

impl Enterprise {
    fn new(cert_der: Vec<u8>, key: RsaPrivateKey, profile: Vec<u8>) -> Result<Enterprise, String> {
        let plist = crate::sign::bundle::profile_plist(&profile)?;
        let team = plist.get("TeamIdentifier").and_then(Value::as_array).and_then(|t| t.first())
            .and_then(Value::as_string).unwrap_or("").to_string();
        let team_name = plist.get("TeamName").and_then(Value::as_string).map(str::to_string).unwrap_or_else(|| team.clone());
        let expires = unix(plist.get("ExpirationDate"));
        let entitlements = plist.get("Entitlements").and_then(Value::as_dictionary).cloned().unwrap_or_default();
        let prefix = format!("{team}.");
        let app_id = entitlements.get("application-identifier").and_then(Value::as_string)
            .and_then(|a| a.strip_prefix(prefix.as_str())).unwrap_or("*").to_string();
        let info = der::cert_info(&cert_der)?;
        let name = der::name_value(info.subject, "2.5.4.3").unwrap_or_else(|| "certificate".into());
        let serial = hex::encode(info.serial);
        let not_after = info.not_after;
        let id = hex::encode(Sha256::new().chain_update(&cert_der).chain_update(format!("{team}.{app_id}")).finalize())[..16].to_string();
        Ok(Enterprise { id, cert_der, key, profile, plist, team, team_name, expires, entitlements, app_id, name, serial, not_after })
    }

    /// A profile for one App ID (not `TEAM.*` or `TEAM.prefix.*`): every app
    /// is signed with that App ID's application-identifier, as Feather and
    /// zsign sign, each under an identifier of its own (iOS tells apps apart
    /// by CFBundleIdentifier, so they stay side by side; BariStore 1.3.3).
    pub fn one_app(&self) -> bool {
        !self.app_id.ends_with('*')
    }

    /// When the apps it signs stop opening: the profile's end, or the
    /// certificate's when that comes first (unix seconds; 0 unknown).
    pub fn until(&self) -> u64 {
        if self.expires == 0 {
            return 0;
        }
        [self.expires, self.not_after].into_iter().filter(|x| *x > 0).min().unwrap_or(0)
    }

    pub fn json(&self) -> Json {
        json!({"id": self.id, "name": self.name, "team": self.team, "team_name": self.team_name, "app_id": self.app_id,
               "expires": self.until(), "one_app": self.one_app(), "in_use": self.id == selected()})
    }

    /// False when the profile grants no app group SideStore takes as its
    /// own: it wouldn't start ("App Group Container Inaccessible").
    pub fn signs_sidestore(&self) -> bool {
        self.entitlements.get("com.apple.security.application-groups").and_then(Value::as_array)
            .is_some_and(|l| l.iter().filter_map(Value::as_string)
                .any(|g| g.contains("group.com.SideStore.SideStore") || g.contains('*')))
    }

    /// Whether the certificate or its profile has run out.
    pub fn expired(&self) -> bool {
        self.until() > 0 && self.until() < crate::install::now()
    }
}

/// The certificate and profile in `folder`, or None.
fn read(folder: &std::path::Path) -> Option<Enterprise> {
    let cert = std::fs::read(folder.join(CERT)).ok()?;
    let key = RsaPrivateKey::from_pkcs8_der(&std::fs::read(folder.join(KEY)).ok()?).ok()?;
    let profile = std::fs::read(folder.join(PROFILE)).ok()?;
    Enterprise::new(cert, key, profile).ok()
}

fn write(ent: &Enterprise) -> Result<(), String> {
    let folder = path(&ent.id);
    let new = !folder.exists();
    let key_der = ent.key.to_pkcs8_der().map_err(|e| e.to_string())?;
    for (name, data) in [(CERT, &ent.cert_der[..]), (KEY, key_der.as_bytes()), (PROFILE, &ent.profile[..])] {
        if let Err(e) = state::write_private(&folder.join(name), data) {
            if new {
                state::remove_tree(&folder);
            }
            return Err(format!("Couldn't keep the certificate ({e})."));
        }
    }
    Ok(())
}

fn remove_file(name: &str) -> Result<(), String> {
    match std::fs::remove_file(path(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("Couldn't keep the choice ({e}).")),
        _ => Ok(()),
    }
}

fn select(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return remove_file(SELECTED);
    }
    state::write_private(&path(SELECTED), id.as_bytes()).map_err(|e| format!("Couldn't keep the choice ({e})."))
}

/// The one certificate kept before there could be several (its files in DIR
/// itself) goes to a folder of its own, signing if it did.
fn move_first() {
    let old = [CERT, KEY, PROFILE, OFF];
    if !old.iter().any(|n| path(n).exists()) {
        return;
    }
    let on = !path(OFF).exists();       // asked first and removed last
    let ent = read(&state::path(DIR));
    if ent.is_none() && path(CERT).exists() {
        return;                         // it can't be read, as before: left as it is
    }
    let moved = || -> Result<(), String> {
        if let Some(ent) = &ent {
            write(ent)?;
            if on {
                select(&ent.id)?;
            }
            logf!("enterprise: {} has a folder of its own now", ent.name);
        }
        old.iter().try_for_each(|n| remove_file(n))
    };
    if let Err(e) = moved() {
        logf!("enterprise: the certificate stays where it was ({e})");
    }
}

/// The id of the certificate that signs, or "" (the Apple ID).
fn selected() -> String {
    std::fs::read_to_string(path(SELECTED)).map(|t| t.trim().to_string()).unwrap_or_default()
}

/// Signs with the kept certificate `id`, or with the Apple ID ("") while
/// they all stay.
pub fn switch(id: &str) -> Result<(), String> {
    select(id)?;
    logf!("enterprise: {}", if id.is_empty() { "kept; the Apple ID signs".to_string() } else { format!("{id} in use") });
    Ok(())
}

/// The certificate and profile in use, or None (an Apple ID signs).
pub fn load() -> Option<Enterprise> {
    move_first();
    let id = selected();
    if id.is_empty() {
        return None;
    }
    kept().into_iter().find(|e| e.id == id)
}

/// Every certificate kept, with its profile, in use or not.
pub fn kept() -> Vec<Enterprise> {
    move_first();
    let Ok(names) = std::fs::read_dir(state::path(DIR)) else { return Vec::new() };
    let mut ents: Vec<Enterprise> = names.flatten().map(|n| n.path()).filter(|p| p.is_dir()).filter_map(|p| read(&p)).collect();
    ents.sort_by(|a, b| (&a.name, &a.app_id, &a.id).cmp(&(&b.name, &b.app_id, &b.id)));
    ents
}

/// The certificate in the profile made for `key` (the profile lists the
/// certificates it was made for, so the .p12's own certificate bag, which
/// may be encrypted the old way, needn't be read).
fn certificate_for(plist: &Dictionary, key: &RsaPrivateKey) -> Option<Vec<u8>> {
    let public = key.to_public_key();
    plist.get("DeveloperCertificates")?.as_array()?.iter().filter_map(Value::as_data).find(|c| {
        der::cert_info(c).ok().and_then(|i| RsaPublicKey::from_public_key_der(i.spki).ok()).as_ref() == Some(&public)
    }).map(<[u8]>::to_vec)
}

/// Checks the .p12 and the profile belong together, aren't expired and
/// cover this iPhone, then keeps them beside the others and signs with them;
/// the Enterprise.
pub fn save(p12: &[u8], password: &str, profile: &[u8], udid: &str) -> Result<Enterprise, String> {
    let key = crate::sign::p12::key(p12, password)?;
    let plist = crate::sign::bundle::profile_plist(profile)
        .map_err(|e| format!("That isn't a provisioning profile ({e})."))?;
    let cert = certificate_for(&plist, &key).ok_or("The profile wasn't made for this certificate.")?;
    let ent = Enterprise::new(cert, key, profile.to_vec()).map_err(|e| format!("That isn't a provisioning profile ({e})."))?;
    let platforms = ent.plist.get("Platform").and_then(Value::as_array);
    if platforms.is_some_and(|l| !l.is_empty() && !l.iter().any(|p| p.as_string() == Some("iOS"))) {
        return Err("This provisioning profile isn't for iOS.".into());
    }
    let now = crate::install::now();
    if ent.expires != 0 && ent.expires < now {
        return Err("The profile has expired.".into());
    }
    if ent.not_after != 0 && ent.not_after < now {
        return Err("The certificate has expired.".into());
    }
    let all = ent.plist.get("ProvisionsAllDevices").and_then(Value::as_boolean) == Some(true);
    let devices = ent.plist.get("ProvisionedDevices").and_then(Value::as_array);
    if !all && devices.is_none() {
        return Err("This is an App Store profile: iOS takes apps signed with it only from \
                    the App Store or TestFlight. Use a development, ad hoc or enterprise profile.".into());
    }
    let listed = devices.is_some_and(|d| d.iter().filter_map(Value::as_string).any(|x| x.eq_ignore_ascii_case(udid)));
    if !all && !listed {
        return Err("The profile doesn't include this iPhone.".into());
    }
    if ent.team.is_empty() {
        return Err("The profile names no team.".into());
    }
    move_first();
    write(&ent)?;
    switch(&ent.id)?;
    logf!("enterprise: {} (team {}, App ID {}) in use", ent.name, ent.team, ent.app_id);
    Ok(ent)
}

/// Deletes the kept certificate `id`; the Apple ID signs if it did.
pub fn remove(id: &str) -> Result<(), String> {
    if id == selected() {
        select("")?;
    }
    if kept().iter().any(|e| e.id == id) {
        state::remove_tree(&path(id));
    }
    Ok(())
}

/// Deletes them all.
pub fn forget() {
    state::remove_tree(&state::path(DIR));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A profile made for the test certificate (sign/p12.rs's), for every
    /// device of team T1, saved and read back.
    #[test]
    fn a_p12_and_its_profile() {
        let _home = state::test_home();
        let dir = state::scratch("enterprise-test");
        std::fs::create_dir_all(&dir).unwrap();
        let (key_path, cert_path) = (dir.join("k.pem"), dir.join("c.der"));
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Team One Distribution", "-days", "1",
                   "-outform", "DER", "-keyout", key_path.to_str().unwrap(), "-out", cert_path.to_str().unwrap()])
            .output().unwrap().status.success();
        assert!(made);
        let key = RsaPrivateKey::from_pkcs8_pem(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
        let cert = std::fs::read(&cert_path).unwrap();
        let p12 = crate::sign::p12::pkcs12(&cert, &key, "pw", "test").unwrap();
        let profile = |devices: Option<&str>, app_id: &str, certs: Vec<Vec<u8>>| {
            let mut d = Dictionary::new();
            d.insert("TeamIdentifier".into(), Value::Array(vec![Value::String("T1".into())]));
            d.insert("TeamName".into(), Value::String("Team One".into()));
            let mut ents = Dictionary::new();
            ents.insert("application-identifier".into(), Value::String(format!("T1.{app_id}")));
            d.insert("Entitlements".into(), Value::Dictionary(ents));
            d.insert("DeveloperCertificates".into(), Value::Array(certs.into_iter().map(Value::Data).collect()));
            match devices {
                Some(u) => d.insert("ProvisionedDevices".into(), Value::Array(vec![Value::String(u.into())])),
                None => d.insert("ProvisionsAllDevices".into(), Value::Boolean(true)),
            };
            let mut xml = b"\x30\x80junk".to_vec();       // a profile is a CMS message around its plist
            plist::to_writer_xml(&mut xml, &Value::Dictionary(d)).unwrap();
            xml.extend_from_slice(b"\x00\x00");
            xml
        };
        assert_eq!(save(&p12, "nope", &profile(None, "*", vec![cert.clone()]), "U").err().unwrap_or_default()
                       .starts_with("Wrong password"), true);
        assert_eq!(save(&p12, "pw", &profile(None, "*", vec![]), "U").err().as_deref(),
                   Some("The profile wasn't made for this certificate."));
        assert_eq!(save(&p12, "pw", &profile(Some("OTHER"), "*", vec![cert.clone()]), "U").err().as_deref(),
                   Some("The profile doesn't include this iPhone."));
        let ent = save(&p12, "pw", &profile(Some("U"), "com.one.app", vec![cert.clone()]), "u").unwrap();
        // The Apple ID signs while the certificate is kept.
        switch("").unwrap();
        switch("").unwrap();
        assert!(load().is_none() && kept().len() == 1 && kept()[0].json()["in_use"] == false);
        // Kept as when there was only one, its files beside the choice: it gets a folder of its own.
        for off in [true, false] {
            let own = path(&ent.id);
            for name in [CERT, KEY, PROFILE] {
                std::fs::rename(own.join(name), path(name)).unwrap();
            }
            std::fs::remove_dir(&own).unwrap();
            if off {
                state::write_private(&path(OFF), b"").unwrap();
            }
            assert_eq!(kept().iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), [ent.id.as_str()]);
            assert_eq!(load().is_none(), off);
            assert!(!path(OFF).exists() && !path(CERT).exists() && !path(KEY).exists() && !path(PROFILE).exists());
        }
        // One for another platform, or for the App Store.
        let changed = |change: &dyn Fn(&mut Dictionary)| {
            let mut d = crate::sign::bundle::profile_plist(&profile(None, "*", vec![cert.clone()])).unwrap();
            change(&mut d);
            let mut xml = b"\x30\x80junk".to_vec();
            plist::to_writer_xml(&mut xml, &Value::Dictionary(d)).unwrap();
            xml.extend_from_slice(b"\x00\x00");
            save(&p12, "pw", &xml, "U").err().unwrap()
        };
        assert!(changed(&|d| { d.remove("ProvisionsAllDevices"); }).starts_with("This is an App Store profile"));
        assert_eq!(changed(&|d| { d.insert("Platform".into(), Value::Array(vec![Value::String("OSX".into())])); }),
                   "This provisioning profile isn't for iOS.");
        // SideStore needs its app group.
        let groups = |g: &str| {
            let mut e = kept().remove(0);
            e.entitlements.insert("com.apple.security.application-groups".into(), Value::Array(vec![Value::String(g.into())]));
            e.signs_sidestore()
        };
        assert!(!ent.signs_sidestore() && !groups("group.com.other") && groups("group.com.SideStore.SideStore.T1"));
        assert!(ent.one_app() && ent.team == "T1" && ent.team_name == "Team One");
        let back = load().unwrap();
        assert_eq!((back.app_id.as_str(), back.serial.as_str()), ("com.one.app", ent.serial.as_str()));
        // Signing: a profile for one App ID keeps each app's own identifier; one for `TEAM.prefix.*` puts
        // them under the prefix.
        use crate::sign::bundle::tests::{info, zipped_as};
        use crate::sign::codesign::tests::macho;
        let ipa = zipped_as("enterprise.ipa", &[
            ("Payload/D.app/Info.plist", info("com.demo", "D", &[]), 0o644),
            ("Payload/D.app/D", macho(0x8000), 0o755),
            ("Payload/D.app/PlugIns/W.appex/Info.plist", info("com.demo.widget", "W", &[]), 0o644),
            ("Payload/D.app/PlugIns/W.appex/W", macho(0x8000), 0o755),
        ]);
        let opts = crate::install::Options { increased_memory: true, ..Default::default() };
        let quiet = |_: String| {};
        let quiet2 = |_: String, _: u32| {};
        let p = crate::install::sign_enterprise(&back, &ipa, None, &opts, "", &quiet, &quiet2).unwrap();
        assert_eq!((p.bundle_id.as_str(), p.original_id.as_str(), p.cert_serial.as_str()), ("com.demo.T1", "com.demo", ent.serial.as_str()));
        let prefixed = save(&p12, "pw", &profile(None, "com.one.*", vec![cert.clone()]), "U").unwrap();
        let p = crate::install::sign_enterprise(&prefixed, &ipa, None, &opts, "", &quiet, &quiet2).unwrap();
        assert_eq!(p.bundle_id, "com.one.com.demo.T1");
        let typed = crate::install::Options { app_id: "com.one.mine".into(), ..opts.clone() };
        assert_eq!(crate::install::sign_enterprise(&prefixed, &ipa, None, &typed, "", &quiet, &quiet2).unwrap().bundle_id, "com.one.mine");
        let _ = std::fs::remove_file(ipa);
        // Both are kept, one signs; the same certificate and App ID again takes the old one's place.
        assert_eq!(kept().iter().map(|e| (e.app_id.clone(), e.json()["in_use"] == true)).collect::<Vec<_>>(),
                   [("com.one.*".to_string(), true), ("com.one.app".to_string(), false)]);
        switch(&ent.id).unwrap();
        assert_eq!(load().unwrap().id, ent.id);
        assert_eq!(save(&p12, "pw", &profile(None, "com.one.*", vec![cert.clone()]), "U").unwrap().id, prefixed.id);
        assert_eq!((kept().len(), load().unwrap().id), (2, prefixed.id.clone()));
        // One not in use goes, and the one that signs stays; nothing outside the folder is ever deleted.
        for id in [ent.id.as_str(), "../enterprise", ""] {
            remove(id).unwrap();
        }
        assert_eq!((kept().len(), load().unwrap().id), (1, prefixed.id.clone()));
        remove(&prefixed.id).unwrap();
        assert!(load().is_none() && kept().is_empty());
        forget();
        assert!(load().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

}
