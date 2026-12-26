//! What an install hands the app it put on the iPhone, as iLoader X does
//! (`Engine.performWritePairing`, PairingTargets.swift), and what Tools ›
//! Pairing writes into the apps that read a pairing file.
//!
//! On iOS 27 the only pairing there is is the RemotePairing (RPPairing)
//! record: lockdownd pairs no more, and no app could use a lockdown record
//! through the loopback anyway (iLoader X's `placementPairingFile`). So
//! every app gets that record, where it reads it. A pairing file imported
//! from a computer (below iOS 27: pairing/imported.rs) goes as it came, its
//! lockdown record given the UDID if it lacks one, and SideStore gets each
//! record in its own file, loading the lockdown one below iOS 26.4
//! (siboot 2.4.0):
//!
//! * iLoader X: `Library/Application Support/rp_pairing_file.plist`,
//!   marked imported, as Side by Side hands one over, and the certificate
//!   siboot X signed it with (`handoff_certificate.p12`, its password beside
//!   it and in iLoader X's preferences), as iLoader X for rootshell hands it.
//! * SideStore (and the SideStore inside LiveContainer, under
//!   `Documents/SideStore`): `ALTPairingFile.mobiledevicepairing` for older
//!   builds, `PairingFile_RemoteRP.plist` with `isPairingReset` off and
//!   `activePairingProtocol` set for nightlies from 20 September 2026 on;
//!   its anisette settings set the way its users get past Apple's 503s; and
//!   `Account.sideconf`, the signing certificate, for builds that import it
//!   without asking for a password.
//! * AltStore Classic 2.3.1+: `Documents/ALTPairingFile.plist`.
//! * Madeira: `Documents/StikJIT/pairingFile.plist`, and, for a build that
//!   says it reads it, the sign-in it renews its own signing with
//!   (`Library/Application Support/SigningAccount.plist`): a developer-portal
//!   token and the anisette identity it was issued to, never the password.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use plist::{Dictionary, Value};

use crate::catalog::Build;
use crate::device::services::{self, Afc};
use crate::device::session::Session;
use crate::{courier, logf};
use crate::pairing::record::{plist_xml, PairingRecord};

/// Where iLoader X keeps its pairing file, the merged one it builds from it,
/// and the certificate it is handed, relative to its container (iLoader X's
/// `SideBySideView.sideInstallerPairingPath`, `.sideInstallerMergedPath` and
/// `CertManager.handoffCertificateURL`). Application Support, not Documents:
/// iLoader X moves a pairing file from Documents only when it has none.
pub const ILOADERX_PAIRING: &str = "/Library/Application Support/rp_pairing_file.plist";
pub const ILOADERX_MERGED: &str = "/Library/Application Support/combined_pairing_file.plist";
pub const ILOADERX_CERTIFICATE: &str = "/Library/Application Support/handoff_certificate.p12";
/// The .p12's password, beside it. The copy in the preferences is not
/// enough: iOS's preferences daemon can hand the app a cached copy of the
/// domain from an earlier install.
pub const ILOADERX_CERTIFICATE_PASSWORD: &str = "/Library/Application Support/handoff_certificate.password";
/// The UserDefaults keys iLoader X reads: the imported pairing file's name
/// (`Engine.importedPairingNameKey`) and the handed-over certificate's
/// password (`CertManager.handoffCertificatePasswordKey`).
const ILOADERX_PAIRING_NAME_KEY: &str = "importedPairingFileName";
const ILOADERX_CERTIFICATE_PASSWORD_KEY: &str = "handoffCertificatePassword";
/// The name iLoader X shows the handed-over pairing file under.
const ILOADERX_PAIRING_NAME: &str = "siboot X.plist";

/// SideStore's server "SideStore (New)", and the current Mac iLoader X
/// reports, spelled "Mac OS X": Apple answers `macOS` with HTTP 503 since
/// 2026-11-20 (iLoader X's `SideStoreAnisetteHandoff`).
const SIDESTORE_SERVER: &str = "https://new.ani.sidestore.io";
const SIDESTORE_CLIENT_INFO: &str = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
const SIDESTORE_USER_AGENT: &str = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)";
/// Anisette hosts SideStore keeps when they're picked already: macOS-library
/// servers, and lillq's pool.
const KEPT_HOSTS: [&str; 7] = ["new.ani.sidestore.io", "mac-ani.jkcoxson.com", "ani.iloader.app", "ani3.stikstore.app",
                               "ani2.iloader.app", "ani.jkcoxson.com", "anisette.lillq.me"];
/// Found only in SideStore binaries whose account importer asks for a
/// password, which would re-ask on every launch for a plain file.
const PROMPTING_IMPORTER: &[u8] = b"acctFileChecksum";
/// Madeira's Info.plist key naming the version of the sign-in it reads.
pub const MADEIRA_SIGNING_KEY: &str = "MadeiraSigningAccountVersion";
/// Anisette servers Madeira is given at most.
const MADEIRA_SERVERS: usize = 6;

/// Where SideStore lives in the app that carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideStoreHome {
    Standalone,
    /// LiveContainer's built-in SideStore, at Documents/SideStore.
    LiveContainer,
}

impl SideStoreHome {
    fn documents(self) -> &'static str {
        match self {
            SideStoreHome::Standalone => "Documents/",
            SideStoreHome::LiveContainer => "Documents/SideStore/Documents/",
        }
    }

    fn preferences(self, bundle_id: &str) -> String {
        match self {
            SideStoreHome::Standalone => format!("Library/Preferences/{bundle_id}.plist"),
            SideStoreHome::LiveContainer => "Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist".into(),
        }
    }
}

/// What the install signed, for the hand-off to read.
pub struct Signed<'a> {
    /// The signed app's main executable and Info.plist, and, for
    /// LiveContainer + SideStore, SideStore's framework executable.
    pub main_executable: &'a [u8],
    pub sidestore_executable: Option<&'a [u8]>,
    pub info: &'a Dictionary,
    /// It carries SignInCourier, and takes the token rather than the password
    /// (courier.rs).
    pub opens_signed_in: bool,
    pub takes_token: bool,
    /// The iPhone's iOS, "" when unknown.
    pub ios: &'a str,
}

/// A sign-in to hand over: the certificate as a .p12 (its password is the
/// certificate's machine id), the Apple ID, the developer-portal token, and
/// the anisette identity it was issued to.
#[derive(Default)]
pub struct SignIn {
    pub email: String,
    pub adsid: String,
    pub team: String,
    pub token: String,
    /// Unix seconds; 0 when Apple stated none.
    pub token_expires: u64,
    pub p12: Vec<u8>,
    pub p12_password: String,
    pub anisette_identifier: [u8; 16],
    pub anisette_adi_pb: Vec<u8>,
    /// The server the identity is from first, then the others of its kind.
    pub anisette_servers: Vec<String>,
    // What only a store opening signed in is told (courier.rs): the password,
    // when it may have it; the team's name and its type as AltSign numbers
    // them (1 free, 2 individual, 3 organization); and Apple's id for the
    // account and its first and last name.
    pub password: String,
    pub team_name: String,
    pub team_type: u8,
    pub developer: (String, String, String),
}

/// What a hand-off came to, for the finished install's popup.
#[derive(Debug, Default)]
pub struct Handed {
    pub pairing: bool,
    pub certificate: bool,
    pub sign_in: bool,
    pub notes: Vec<String>,
}

/// An app's container over house_arrest; Documents only when the whole
/// container isn't vended (an App Store app with file sharing).
async fn container(session: &Session, bundle_id: &str) -> Result<(Afc, bool), String> {
    match services::app_container(session, bundle_id, false).await {
        Ok(afc) => Ok((afc, true)),
        Err(whole) => match services::app_container(session, bundle_id, true).await {
            Ok(afc) => Ok((afc, false)),
            Err(_) => Err(whole),
        },
    }
}

/// `path` relative to what was vended: the container's root, or Documents.
fn vended(path: &str, whole: bool) -> Option<String> {
    if whole {
        Some(format!("/{path}"))
    } else {
        path.strip_prefix("Documents/").map(|p| format!("/{p}"))
    }
}

async fn make_parents(afc: &mut Afc, path: &str) {
    let mut at = String::new();
    let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    for part in parent.split('/').filter(|p| !p.is_empty()) {
        at.push('/');
        at.push_str(part);
        let _ = afc.mkdir(&at).await;
    }
}

/// Writes `data` to `path`, then reads it back and compares.
async fn write_checked(afc: &mut Afc, path: &str, data: &[u8]) -> Result<(), String> {
    make_parents(afc, path).await;
    afc.write_file(path, &mut &data[..], data.len() as u64, &mut |_, _| {}).await?;
    let back = afc.read_file(path, 4 << 20).await?;
    if back != data {
        return Err(format!("{path} reads back different from what was written ({} bytes, not {})", back.len(), data.len()));
    }
    Ok(())
}

/// A plist in the container, edited in place (a new one when there's none).
async fn update_plist(afc: &mut Afc, path: &str, edit: impl FnOnce(&mut Dictionary)) -> Result<(), String> {
    let existing = afc.read_file(path, 4 << 20).await.unwrap_or_default();
    let mut d = if existing.is_empty() {
        Dictionary::new()
    } else {
        plist::from_bytes::<Value>(&existing).ok().and_then(Value::into_dictionary).unwrap_or_default()
    };
    edit(&mut d);
    write_checked(afc, path, &plist_xml(&d)).await
}

/// Sets SideStore's anisette the way its users get past Apple's -80046 and
/// 503s; what changed, for the log.
fn sidestore_anisette(prefs: &mut Dictionary) -> Vec<&'static str> {
    let mut changes = Vec::new();
    if prefs.get("useOnDeviceAnisette").and_then(Value::as_boolean) != Some(false) {
        prefs.insert("useOnDeviceAnisette".into(), Value::Boolean(false));
        changes.push("on-device anisette off");
    }
    if prefs.get("disableAnisetteRotation").and_then(Value::as_boolean) != Some(true) {
        prefs.insert("disableAnisetteRotation".into(), Value::Boolean(true));
        changes.push("auto-rotation off");
    }
    let picked = prefs.get("menuAnisetteURL").and_then(Value::as_string).unwrap_or("");
    if !KEPT_HOSTS.contains(&crate::catalog::host_of(picked).to_lowercase().as_str()) {
        prefs.insert("menuAnisetteURL".into(), Value::String(SIDESTORE_SERVER.into()));
        changes.push("server “SideStore (New)”");
    }
    let saved = prefs.get("customAnisetteClientInfo").and_then(Value::as_string).unwrap_or("");
    if !keeps_client_info(saved) {
        prefs.insert("customAnisetteClientInfo".into(), Value::String(SIDESTORE_CLIENT_INFO.into()));
        prefs.insert("customAnisetteUserAgent".into(), Value::String(SIDESTORE_USER_AGENT.into()));
        changes.push("client info macOS 26.6, spelled “Mac OS X”");
    }
    changes
}

/// Whether client info SideStore saved signs in as it is: a Mac spelled
/// `Mac OS X`, on 10.13 or later.
fn keeps_client_info(saved: &str) -> bool {
    let Some(at) = saved.find("<Mac OS X;") else { return false };
    let version: String = saved[at + 10..].chars().take_while(|c| *c != ';' && *c != '>').collect();
    let parts = crate::catalog::version_numbers(&version);
    parts.first().is_some_and(|major| (*major, parts.get(1).copied().unwrap_or(0)) >= (10, 13))
}

/// SideStore's `Account.sideconf` JSON: the certificate it then signs with
/// instead of making its own (and revoking siboot X's), and the anisette
/// identity the sign-in passed with. No password: SideStore asks for it
/// anyway, and the file sits in Documents until it's imported.
pub fn account_config(sign_in: &SignIn) -> String {
    serde_json::json!({
        "version": "2.0",
        "email": sign_in.email,
        "certificateData": B64.encode(&sign_in.p12),
        "certType": "encrypted",
        "certificatePassword": sign_in.p12_password,
        "anisetteIdentifier": B64.encode(sign_in.anisette_identifier),
        "anisetteAdiBlob": B64.encode(&sign_in.anisette_adi_pb),
    }).to_string()
}

/// The sign-in as Madeira decodes it (its `SigningAccount`). None when the
/// server in use isn't reached over HTTPS, which Madeira refuses.
pub fn madeira_signing(sign_in: &SignIn) -> Option<Dictionary> {
    let secure: Vec<Value> = sign_in.anisette_servers.iter().filter(|s| s.starts_with("https://"))
        .take(MADEIRA_SERVERS).map(|s| Value::String(s.clone())).collect();
    if sign_in.anisette_servers.first().is_none_or(|s| !s.starts_with("https://")) || sign_in.token.is_empty() {
        return None;
    }
    let mut d = Dictionary::new();
    d.insert("version".into(), Value::Integer(1.into()));
    d.insert("teamID".into(), Value::String(sign_in.team.clone()));
    d.insert("adsID".into(), Value::String(sign_in.adsid.clone()));
    d.insert("token".into(), Value::String(sign_in.token.clone()));
    d.insert("anisetteIdentifier".into(), Value::Data(sign_in.anisette_identifier.to_vec()));
    d.insert("anisetteProvisioning".into(), Value::Data(sign_in.anisette_adi_pb.clone()));
    d.insert("anisetteServers".into(), Value::Array(secure));
    if sign_in.token_expires > 0 {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(sign_in.token_expires);
        d.insert("tokenExpires".into(), Value::Date(at.into()));
    }
    Some(d)
}

/// The pairing file the apps read: siboot X's RemotePairing record alone, or
/// an imported file whole, each app reading the record it knows.
fn record_xml(record: &PairingRecord, session: &Session) -> Vec<u8> {
    record.handed_over(&session.udid)
}

/// Leaves the note a store carrying SignInCourier waits for. Only the kind of
/// what is in it is logged.
#[allow(clippy::too_many_arguments)]
async fn leave_sign_in(afc: &mut Afc, whole: bool, name: &str, build: Build, signed: &Signed<'_>,
                       sign_in: Option<&SignIn>, udid: &str, handed: &mut Handed) {
    let note = sign_in.and_then(|s| courier::note(build, signed.takes_token, s, udid, signed.ios, crate::install::now()));
    let Some(note) = note else {
        handed.notes.push(format!("{name} asks for the Apple ID when it opens: the sign-in to give it was incomplete."));
        return;
    };
    let left = match vended(courier::note_path(build), whole) {
        Some(path) => write_checked(afc, &path, &plist_xml(&note)).await,
        None => Err("its Library can't be reached".into()),
    };
    if let Err(e) = left {
        handed.notes.push(format!("Couldn't give {name} the sign-in ({e}). It asks for the Apple ID when it opens."));
        return;
    }
    logf!("handoff: {name} opens signed in, with {}", if signed.takes_token { "a developer-portal token" } else { "the password" });
    handed.sign_in = true;
    handed.notes.push(format!("Open {name} now: it takes the sign-in the first time it opens{}.",
                              if signed.takes_token { "" } else { ", with your password, and then deletes the file it came in" }));
}

/// Gives `build`, just installed as `bundle_id`, what it reads. Failures
/// are notes, unless the app can't work without the pairing (SideStore).
pub async fn hand_over(session: &Session, build: Build, bundle_id: &str, record: &PairingRecord, signed: &Signed<'_>,
                       sign_in: Option<&SignIn>) -> Result<Handed, String> {
    let mut handed = Handed::default();
    let rp = record_xml(record, session);
    match build {
        Build::ILoaderX => {
            let (mut afc, _) = container(session, bundle_id).await?;
            let _ = afc.mkdir("/Library").await;
            write_checked(&mut afc, ILOADERX_PAIRING, &rp).await?;
            let _ = afc.remove(ILOADERX_MERGED).await;
            handed.pairing = true;
            // An imported file keeps its name, as iLoader X shows it.
            let shown = record.imported.clone().unwrap_or_else(|| ILOADERX_PAIRING_NAME.into());
            let mut prefs: Vec<(&str, Value)> = vec![(ILOADERX_PAIRING_NAME_KEY, Value::String(shown))];
            if let Some(s) = sign_in {
                // The certificate siboot X signed iLoader X with, which
                // iLoader X imports once its Apple ID is signed in
                // (`CertManager.importHandedOverCertificate`): both then sign
                // with one certificate and never revoke each other's.
                let password = s.p12_password.clone();
                match write_checked(&mut afc, ILOADERX_CERTIFICATE, &s.p12).await {
                    Ok(()) => match write_checked(&mut afc, ILOADERX_CERTIFICATE_PASSWORD, password.as_bytes()).await {
                        Ok(()) => {
                            handed.certificate = true;
                            prefs.push((ILOADERX_CERTIFICATE_PASSWORD_KEY, Value::String(password)));
                        }
                        Err(e) => handed.notes.push(format!("Couldn't give iLoader X the certificate ({e}). Import it \
                                                             from Tools › Certificates › Export.")),
                    },
                    Err(e) => handed.notes.push(format!("Couldn't give iLoader X the certificate ({e}). Import it from \
                                                         Tools › Certificates › Export.")),
                }
            }
            match update_plist(&mut afc, &format!("/Library/Preferences/{bundle_id}.plist"), |p| {
                for (key, value) in prefs {
                    p.insert(key.into(), value);
                }
            }).await {
                Ok(()) => {}
                Err(e) => handed.notes.push(format!("iLoader X may offer to pair again ({e}).")),
            }
            if handed.certificate {
                handed.notes.push("Open iLoader X and sign in with the same Apple Account: it takes siboot X's \
                                   certificate and is already paired.".into());
            }
        }
        Build::SideStore | Build::LiveContainer => {
            let home = if build == Build::LiveContainer { SideStoreHome::LiveContainer } else { SideStoreHome::Standalone };
            let (mut afc, whole) = container(session, bundle_id).await?;
            let docs = home.documents();
            // Nightlies keep one file per record and reject one holding both;
            // older builds read ALTPairingFile, lockdown first (minimuxer).
            let (lockdown_xml, remote_xml) = record.split(&session.udid);
            let files = [("ALTPairingFile.mobiledevicepairing", lockdown_xml.clone().or_else(|| remote_xml.clone())),
                         ("PairingFile_RemoteRP.plist", remote_xml.clone()),
                         ("PairingFile_Lockdown.plist", lockdown_xml.clone())];
            for (name, data) in files {
                let Some(data) = data else { continue };
                let path = vended(&format!("{docs}{name}"), whole).ok_or("SideStore's Documents can't be reached")?;
                write_checked(&mut afc, &path, &data).await?;
            }
            handed.pairing = true;
            // The record SideStore loads: lockdown where lockdownd still takes the
            // loopback (below iOS 26.4) or it's the only one.
            let protocol = if lockdown_xml.is_some() && (crate::pairing::flow::lockdown_works() || remote_xml.is_none()) {
                "lockdown"
            } else {
                "rppairing"
            };
            if let Some(prefs) = vended(&home.preferences(bundle_id), whole) {
                let mut changed = Vec::new();
                match update_plist(&mut afc, &prefs, |p| {
                    p.insert("isPairingReset".into(), Value::Boolean(false));
                    p.insert("activePairingProtocol".into(), Value::String(protocol.into()));
                    changed = sidestore_anisette(p);
                }).await {
                    Ok(()) if !changed.is_empty() => logf!("handoff: SideStore's anisette: {}", changed.join(", ")),
                    Ok(()) => {}
                    Err(e) => handed.notes.push(format!("Couldn't set SideStore's anisette server ({e}). If its sign-in \
                        fails, pick “SideStore (New)” in its settings.")),
                }
            }
            let executable = signed.sidestore_executable.unwrap_or(signed.main_executable);
            match sign_in {
                _ if signed.opens_signed_in =>
                    leave_sign_in(&mut afc, whole, "SideStore", build, signed, sign_in, &session.udid, &mut handed).await,
                Some(s) if !contains(executable, PROMPTING_IMPORTER) => {
                    let path = vended(&format!("{docs}Account.sideconf"), whole).unwrap_or_default();
                    match write_checked(&mut afc, &path, account_config(s).as_bytes()).await {
                        Ok(()) => handed.certificate = true,
                        Err(e) => handed.notes.push(format!("Couldn't give SideStore the certificate ({e}). It signs itself \
                                                             at its first sign-in.")),
                    }
                }
                Some(_) => handed.notes.push("This SideStore signs itself at its first sign-in.".into()),
                None => {}
            }
        }
        Build::AltStore => {
            let (mut afc, whole) = container(session, bundle_id).await?;
            let path = vended("Documents/ALTPairingFile.plist", whole).unwrap_or_default();
            write_checked(&mut afc, &path, &rp).await?;
            handed.pairing = true;
            if signed.opens_signed_in {
                leave_sign_in(&mut afc, whole, "AltStore", build, signed, sign_in, &session.udid, &mut handed).await;
            }
            handed.notes.push("In AltStore, set up Remote AltServer: it uses the pairing file siboot X left.".into());
        }
        Build::Madeira => {
            let (mut afc, whole) = container(session, bundle_id).await?;
            let path = vended("Documents/StikJIT/pairingFile.plist", whole).unwrap_or_default();
            match write_checked(&mut afc, &path, &rp).await {
                Ok(()) => handed.pairing = true,
                Err(e) => handed.notes.push(format!("Couldn't give Madeira the pairing file ({e}). Write it from Tools \
                                                     › Pairing.")),
            }
            let reads_sign_in = signed.info.get(MADEIRA_SIGNING_KEY).is_some();
            match (sign_in.and_then(madeira_signing), reads_sign_in, whole) {
                (Some(account), true, true) => {
                    match write_checked(&mut afc, "/Library/Application Support/SigningAccount.plist", &plist_xml(&account)).await {
                        Ok(()) => handed.sign_in = true,
                        Err(e) => handed.notes.push(format!("Couldn't give Madeira the sign-in ({e}). Refresh it from \
                                                             Tools › Sideloaded apps.")),
                    }
                }
                (_, false, _) => handed.notes.push("This Madeira can't refresh itself. Refresh it from Tools › Sideloaded \
                                                    apps.".into()),
                _ => handed.notes.push("Madeira didn't get the sign-in. Refresh it from Tools › Sideloaded apps.".into()),
            }
        }
        Build::Custom => {}
    }
    Ok(handed)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// One app that reads a pairing file, and where: iLoader's PAIRING_APPS
/// table, StikDebug's and idevice_pair's, as iLoader X has it.
pub struct Target {
    pub name: &'static str,
    /// Relative to the app's Documents.
    pub path: &'static str,
    /// Restricts the entry to bundle ids containing this.
    pub bundle_contains: Option<&'static str>,
}

pub const TARGETS: &[Target] = &[
    Target { name: "SideStore", path: "ALTPairingFile.mobiledevicepairing", bundle_contains: None },
    Target { name: "LiveContainer", path: "SideStore/Documents/ALTPairingFile.mobiledevicepairing", bundle_contains: None },
    Target { name: "iLoader X", path: "", bundle_contains: Some("iloaderx") },
    Target { name: "Feather", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "Ksign", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "StikDebug", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "StikDebug (Sideloaded)", path: "pairingFile.plist", bundle_contains: Some("com.stik.stikdebug") },
    Target { name: "StosDebug", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "StikTest", path: "stiktest_pairing.plist", bundle_contains: None },
    Target { name: "Protokolle", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "Antrag", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "SparseBox", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "StikStore", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "ByeTunes", path: "pairing file/pairingFile.plist", bundle_contains: None },
    Target { name: "Reynard", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "Auto Capture", path: "rpPairingFile.plist", bundle_contains: None },
    Target { name: "PanicAnalyzer", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "Madeira", path: "StikJIT/pairingFile.plist", bundle_contains: None },
    Target { name: "ARMSX3", path: "pairingFile.plist", bundle_contains: None },
    Target { name: "AltStore", path: "ALTPairingFile.plist", bundle_contains: None },
];

/// The installed apps the table names: (target, bundle id, display name),
/// by display name, sideloaded StikDebug by its bundle id. In table order.
pub fn match_targets(apps: &[Dictionary]) -> Vec<(&'static Target, String, String)> {
    let text = |d: &Dictionary, k: &str| d.get(k).and_then(Value::as_string).unwrap_or("").to_string();
    let mut out: Vec<(&'static Target, String, String)> = Vec::new();
    for target in TARGETS {
        for app in apps {
            let id = text(app, "CFBundleIdentifier");
            let shown = [text(app, "CFBundleDisplayName"), text(app, "CFBundleName")].into_iter()
                .find(|n| !n.is_empty()).unwrap_or_default();
            let hit = match target.bundle_contains {
                Some(part) => id.to_lowercase().contains(part),
                None => shown == target.name && !(target.name == "StikDebug" && id.contains("com.stik.stikdebug")),
            };
            if hit && !out.iter().any(|(_, b, _)| *b == id) {
                out.push((target, id, shown));
            }
        }
    }
    out
}

/// Writes the pairing into one app of the table (Tools › Pairing): the
/// record where it reads it, and for SideStore and LiveContainer their
/// newer files and settings too.
pub async fn write_into(session: &Session, target: &Target, bundle_id: &str, record: &PairingRecord) -> Result<(), String> {
    let build = match target.name {
        "SideStore" => Some(Build::SideStore),
        "LiveContainer" => Some(Build::LiveContainer),
        "iLoader X" => Some(Build::ILoaderX),
        _ => None,
    };
    if let Some(build) = build {
        let empty = Dictionary::new();
        let signed = Signed { main_executable: &[], sidestore_executable: None, info: &empty,
                              opens_signed_in: false, takes_token: false, ios: "" };
        return hand_over(session, build, bundle_id, record, &signed, None).await.map(|_| ());
    }
    let (mut afc, whole) = container(session, bundle_id).await?;
    let path = vended(&format!("Documents/{}", target.path), whole).ok_or("the app's Documents can't be reached")?;
    write_checked(&mut afc, &path, &record_xml(record, session)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_in() -> SignIn {
        SignIn { adsid: "000123-45-6789".into(), p12: vec![1, 2, 3],
                 anisette_servers: vec!["https://ani.example".into(), "http://insecure.example".into()],
                 ..courier::tests::sign_in("") }
    }

    #[test]
    fn sidestore_gets_its_certificate_and_its_anisette() {
        let json: serde_json::Value = serde_json::from_str(&account_config(&sign_in())).unwrap();
        assert_eq!(json["version"], "2.0");
        assert_eq!(json["certificateData"], "AQID");
        assert_eq!(json["certificatePassword"], "MACHINE-ID");
        assert_eq!(json["anisetteIdentifier"].as_str().map(|s| B64.decode(s).unwrap()), Some(vec![7; 16]));
        assert!(json.get("password").is_none());
        let mut prefs = Dictionary::new();
        prefs.insert("menuAnisetteURL".into(), Value::String("https://ani.sidestore.io".into()));
        prefs.insert("customAnisetteClientInfo".into(), Value::String("<MacBookPro18,3> <macOS;26.6;25F84>".into()));
        assert_eq!(sidestore_anisette(&mut prefs).len(), 4);
        assert_eq!(prefs["menuAnisetteURL"].as_string(), Some(SIDESTORE_SERVER));
        assert_eq!(sidestore_anisette(&mut prefs), Vec::<&str>::new(), "a second pass changes nothing");
        assert!(keeps_client_info("<MacBookPro16,1> <Mac OS X;10.15.7;19H2>"));
        assert!(!keeps_client_info("<MacBookPro13,3> <Mac OS X;10.12.6;16G29>"));
    }

    #[test]
    fn madeira_gets_only_https_servers() {
        let d = madeira_signing(&sign_in()).unwrap();
        assert_eq!(d["teamID"].as_string(), Some("ABCDE12345"));
        assert_eq!(d["anisetteIdentifier"].as_data().map(<[u8]>::len), Some(16));
        assert_eq!(d["anisetteServers"].as_array().unwrap().len(), 1);
        assert!(d.get("tokenExpires").is_some());
        let mut insecure = sign_in();
        insecure.anisette_servers.reverse();
        assert!(madeira_signing(&insecure).is_none(), "the server in use must be https");
    }

    #[test]
    fn apps_are_matched_by_name_and_stikdebug_by_bundle() {
        let app = |id: &str, name: &str| {
            let mut d = Dictionary::new();
            d.insert("CFBundleIdentifier".into(), Value::String(id.into()));
            d.insert("CFBundleDisplayName".into(), Value::String(name.into()));
            d
        };
        let apps = [app("com.SideStore.SideStore.T", "SideStore"), app("com.stik.stikdebug.T", "StikDebug"),
                    app("com.example.x", "Feather"), app("com.other", "Notes")];
        let found: Vec<&str> = match_targets(&apps).iter().map(|(t, _, _)| t.name).collect();
        assert_eq!(found, ["SideStore", "Feather", "StikDebug (Sideloaded)"]);
        assert_eq!(vended("Documents/pairingFile.plist", false).as_deref(), Some("/pairingFile.plist"));
        assert_eq!(vended("Library/x.plist", false), None);
        assert!(contains(b"..acctFileChecksum..", PROMPTING_IMPORTER));
    }
}
