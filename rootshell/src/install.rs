//! From an IPA to an app on the iPhone, signed the way iLoader X signs
//! (its vendored isideload, `Engine.performSign`):
//!
//! * One App ID per app: the app's identifier with the team after it, made
//!   only when the team lacks it. Every extension is signed with the app's
//!   profile and entitlements, under the app's identifier plus its own
//!   suffix, so it costs no App ID of its own.
//! * Increased Memory Limit on the App ID, where it's safe: not for an app
//!   store that renews its own App ID (SideStore, AltStore), which would
//!   register the next one without it. Madeira needs it.
//! * An app group, `group.<App ID>` (SideStore's inside LiveContainer),
//!   for every app but Madeira, which can't restore one on a new App ID.
//! * What AltServer gives AltStore-family apps: `ALTAppGroups`, the
//!   certificate as `ALTCertificate.p12` with `ALTCertificateID`, AltStore's
//!   `ALTDeviceID` and the pairing sealed as `ALTPairingFile.dat`;
//!   StikStore's `Certificate.p12`; LiveContainer's keychain groups.
//!
//! Then the install (AFC to /PublicStaging, installation_proxy) and the
//! record Tools › Sideloaded apps refreshes from.

use aes_gcm::aead::{Aead, KeyInit};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use crate::apple::portal::{self, AppId, DevCert, Portal, Team, FREE_APP_IDS};
use crate::catalog::Build;
use crate::device::{services, session::Session};
use crate::pairing::record::PairingRecord;
use crate::sign::bundle::{self, Ipa, Kind, Plan, Signing};
use crate::sign::codesign::Identity;
use crate::{der, logf, state};

/// Asks the user to pick one of `options` (title, message, options);
/// None cancels.
pub type Asker = dyn Fn(String, String, Vec<String>) -> Pin<Box<dyn Future<Output = Option<String>>>>;

const INCREASED_MEMORY: &str = "INCREASED_MEMORY_LIMIT";
const INCREASED_MEMORY_ENTITLEMENT: &str = "com.apple.developer.kernel.increased-memory-limit";

/// Whether the App ID gets Increased Memory Limit first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLimit {
    Off,
    /// The app needs it (Madeira): a refusal stops the install.
    Required,
    /// Unless the app renews its own App ID; a refusal only leaves it out.
    Preferred,
}

/// LiveContainer's own copies, which run more apps at once (BariStore's).
pub const LIVECONTAINER_COPIES: [&str; 2] = ["LiveContainer2", "LiveContainer3"];

/// What the user chose for an install (BariStore's install options), kept
/// with the app so every later signing applies them: `remove_extensions`
/// leaves app extensions out (no widgets; fewer bundles to sign);
/// `increased_memory` asks Apple for Increased Memory Limit (siboot X turns
/// it on where it's safe unless this is off; Madeira always needs it);
/// `icon`, a picture of the user's as the app's icon (a file in
/// app-icons/), "" keeps the app's own; `app_id`, an App ID the user typed
/// or picked to reuse (with the team), "" for siboot X's own; `copy`,
/// "LiveContainer2" or "LiveContainer3" made from LiveContainer as
/// LiveContainer makes them, "" for the app as it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    pub remove_extensions: bool,
    pub increased_memory: bool,
    pub icon: String,
    pub app_id: String,
    pub copy: String,
}

impl Default for Options {
    fn default() -> Options {
        Options { remove_extensions: false, increased_memory: true, icon: String::new(), app_id: String::new(),
                  copy: String::new() }
    }
}

impl Options {
    /// From what the page or installed.json has; what's missing from
    /// `defaults` (Settings › Install options), else siboot X's.
    pub fn of(d: &serde_json::Value, defaults: &serde_json::Value) -> Options {
        let flag = |k: &str, default: bool| d[k].as_bool().or_else(|| defaults[k].as_bool()).unwrap_or(default);
        let text = |k: &str| d[k].as_str().unwrap_or("").to_string();
        let copy = text("copy");
        Options { remove_extensions: flag("remove_extensions", false), increased_memory: flag("increased_memory", true),
                  icon: text("icon"), app_id: text("app_id"),
                  copy: if LIVECONTAINER_COPIES.contains(&copy.as_str()) { copy } else { String::new() } }
    }
}

/// An identifier typed for a custom App ID (BariStore's): letters, digits,
/// '-' and '.', with the team appended as siboot X's own are (an App ID
/// belongs to one team everywhere).
pub fn custom_identifier(typed: &str, team: &str) -> Result<String, String> {
    let i = typed.trim();
    let ok = i.contains('.') && !i.starts_with('.') && !i.ends_with('.') && !i.contains("..")
        && i.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !ok {
        return Err("A custom App ID looks like com.example.app: letters, digits, '-' and dots.".into());
    }
    let full = if i.ends_with(&format!(".{team}")) { i.to_string() } else { new_identifier(i, team) };
    if full.len() > 155 {
        return Err("That App ID is too long.".into());
    }
    Ok(full)
}

/// Where the pictures the user chose as app icons are kept.
pub fn icons_dir() -> PathBuf {
    state::path("app-icons")
}

/// The picture called `name` in app-icons/ (names siboot X made only).
pub fn custom_icon(name: &str) -> Option<Vec<u8>> {
    let ours = name.len() == 28 && name.ends_with(".png") && name[..24].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
    if !ours {
        return None;
    }
    std::fs::read(icons_dir().join(name)).ok()
}

/// Keeps a picture the page sent as an app's icon (a square PNG it drew),
/// once it is known to be a PNG siboot X can read; its name in app-icons/.
pub fn save_custom_icon(data: &[u8]) -> Result<String, String> {
    crate::png::decode(data).map_err(|_| "That picture cannot be read: choose a PNG or JPEG.".to_string())?;
    let name = format!("{}.png", hex::encode(rand::random::<[u8; 12]>()));
    state::write_private(&icons_dir().join(&name), data).map_err(|e| e.to_string())?;
    Ok(name)
}

/// The apps signing sets up as AltServer does (isideload's `SpecialApp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Special {
    SideStore,
    /// LiveContainer with SideStore built in, as a framework.
    SideStoreLc,
    LiveContainer,
    AltStore,
    StikStore,
}

fn special_of(main: &bundle::Bundle, bundles: &[bundle::Bundle]) -> Option<Special> {
    match main.id.as_str() {
        "com.rileytestut.AltStore" => return Some(Special::AltStore),
        "com.SideStore.SideStore" => return Some(Special::SideStore),
        "app.stik.store" => return Some(Special::StikStore),
        _ => {}
    }
    if bundles.iter().any(|b| b.kind == Kind::Framework && b.id == "com.SideStore.SideStore") {
        return Some(Special::SideStoreLc);
    }
    (main.id == "com.kdt.livecontainer").then_some(Special::LiveContainer)
}

/// What one install, or one refresh pass, asks Apple once for every app:
/// the certificate, and the team's App IDs (ones the task makes join them).
pub struct Shared {
    pub cert: DevCert,
    pub app_ids: Vec<AppId>,
}

pub struct Context<'a> {
    pub portal: Portal<'a>,
    pub team: &'a Team,
    pub udid: &'a str,
    pub device_name: &'a str,
    pub ask: &'a Asker,
    pub status: &'a dyn Fn(String),
    pub progress: &'a dyn Fn(String, u32),
}

fn date(unix: u64) -> String {
    let (y, m, d) = der::civil_from_days((unix / 86400) as i64);
    format!("{y}-{m:02}-{d:02}")
}

/// What the user answers to stop rather than revoke a certificate.
const KEEP_IT: &str = "Don't revoke anything";

/// The certificate siboot X signs with. When the Apple ID has no room for a
/// new one (7460), the user picks one to revoke: none is revoked without
/// asking.
pub async fn certificate(ctx: &Context<'_>) -> Result<DevCert, String> {
    let team = ctx.team.id.as_str();
    match ctx.portal.certificate(team).await {
        Err(e) if e.code == portal::CERTS_FULL => {
            let certs = ctx.portal.certificate_list(team).await.map_err(|e| e.to_string())?;
            let labels: Vec<String> = certs.iter().map(|c| {
                let until = if c.expires > 0 { format!(", until {}", date(c.expires)) } else { String::new() };
                format!("Revoke {}{until} (…{})", c.name, &c.serial[c.serial.len().saturating_sub(6)..])
            }).collect();
            let mut options = labels.clone();
            options.push(KEEP_IT.into());
            let message = "Revoke one so siboot X can make its own? Apps signed with it stop opening until they're \
                signed again.".to_string();
            let pick = (ctx.ask)("No room for another certificate".into(), message, options).await;
            let Some(index) = pick.and_then(|p| labels.iter().position(|l| *l == p)) else {
                return Err("Stopped. Nothing was revoked.".into());
            };
            (ctx.status)("Revoking the certificate".into());
            logf!("install: revoking certificate {} ({})", certs[index].serial, certs[index].name);
            ctx.portal.revoke(team, &certs[index].serial).await.map_err(|e| e.to_string())?;
            ctx.portal.certificate(team).await.map_err(|e| e.to_string())
        }
        other => other.map_err(|e| e.to_string()),
    }
}

/// The certificate, this iPhone registered with the team, and the team's
/// App IDs, at the same time.
pub async fn shared(ctx: &Context<'_>) -> Result<Shared, String> {
    (ctx.status)("Registering this iPhone and getting the certificate".into());
    let team = ctx.team.id.as_str();
    let (cert, device, app_ids) = tokio::join!(certificate(ctx), ctx.portal.ensure_device(team, ctx.udid, ctx.device_name),
                                               ctx.portal.app_ids(team));
    device.map_err(|e| format!("Apple wouldn't register this iPhone ({e})."))?;
    Ok(Shared { cert: cert?, app_ids: app_ids.map_err(|e| e.to_string())? })
}

/// A signed IPA ready to install, and what it is.
pub struct Prepared {
    pub ipa: PathBuf,
    /// The app's identifier as installed (with the team).
    pub bundle_id: String,
    pub original_id: String,
    pub name: String,
    pub version: String,
    /// Which of iLoader X's builds it is, by its identifier.
    pub build: Option<Build>,
    /// When its profile expires (unix seconds; 0 unknown).
    pub expires: u64,
    pub cert_serial: String,
    /// The signed app's Info.plist and executable, and SideStore's inside
    /// LiveContainer, for the hand-off.
    pub info: Dictionary,
    pub executable: Vec<u8>,
    pub sidestore_executable: Option<Vec<u8>>,
    /// The kinds of JIT request found in its code (codesign::jit_requests).
    pub requests: Vec<String>,
    /// Whether its profile has Increased Memory Limit.
    pub increased_memory: bool,
    /// A store that renews its own App ID (never asked Increased Memory Limit).
    pub store: bool,
    /// The Apple Watch apps signing left out.
    pub watch_apps: Vec<String>,
}

/// Says in the log what reading the IPA left out (siboot 2.1.0).
fn log_left_out(ipa: &Ipa) -> Result<(), String> {
    if !ipa.watch_apps.is_empty() {
        logf!("install: {}'s Apple Watch app left out ({})", ipa.main_app()?.name, ipa.watch_apps.join(", "));
    }
    if ipa.leftovers > 0 {
        logf!("install: {} file(s) macOS added to the IPA left out (__MACOSX, ._ files)", ipa.leftovers);
    }
    Ok(())
}

/// The identifier the app gets: its own with the team after it.
pub fn new_identifier(original: &str, team: &str) -> String {
    if original.ends_with(&format!(".{team}")) { original.to_string() } else { format!("{original}.{team}") }
}

/// Each extension's identifier under the app's new one.
fn extension_identifier(ext: &str, main_old: &str, main_new: &str) -> String {
    match ext.strip_prefix(&format!("{main_old}.")) {
        Some(rest) => format!("{main_new}.{rest}"),
        None => format!("{main_new}.{}", ext.rsplit('.').next().unwrap_or("extension")),
    }
}

/// Apple's intermediate and root certificates, to chain the signature to.
const INTERMEDIATES: [&[u8]; 5] = [
    include_bytes!("../assets/certs/AppleWWDRCAG3.cer"), include_bytes!("../assets/certs/AppleWWDRCAG4.cer"),
    include_bytes!("../assets/certs/AppleWWDRCAG5.cer"), include_bytes!("../assets/certs/AppleWWDRCAG6.cer"),
    include_bytes!("../assets/certs/AppleWWDRCAG2.cer"),
];
const ROOTS: [&[u8]; 2] = [include_bytes!("../assets/certs/AppleRootCA.cer"),
                           include_bytes!("../assets/certs/AppleRootCAG3.cer")];

fn chain(leaf: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let leaf = der::cert_info(leaf)?;
    for cert in INTERMEDIATES {
        let Ok(info) = der::cert_info(cert) else { continue };
        if info.subject != leaf.issuer {
            continue;
        }
        let mut chain = vec![cert.to_vec()];
        if let Some(root) = ROOTS.iter().find(|r| der::cert_info(r).is_ok_and(|ri| ri.subject == info.issuer)) {
            chain.push(root.to_vec());
        }
        return Ok(chain);
    }
    Err("the certificate Apple issued chains to an Apple CA siboot X doesn't know".into())
}

/// AltServer's seal of the pairing for AltStore 2.3: AES-256-GCM under
/// SHA-256 of the certificate's machine id, laid out as CryptoKit's
/// combined box (12-byte nonce, ciphertext, tag).
pub fn seal_pairing(pairing: &[u8], machine_id: &str) -> Result<Vec<u8>, String> {
    let key = Sha256::digest(machine_id.as_bytes());
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let nonce: [u8; 12] = rand::random();
    let mut out = nonce.to_vec();
    out.extend(cipher.encrypt(aes_gcm::Nonce::from_slice(&nonce), pairing).map_err(|e| e.to_string())?);
    Ok(out)
}

/// What the App IDs signing makes would leave a free team with, for the
/// question before a custom IPA is signed: (new, left, next expiry).
pub fn app_id_cost(shared: &Shared, original_id: &str, team: &Team) -> Option<(usize, usize, Option<u64>)> {
    let id = new_identifier(original_id, &team.id);
    if !team.free || shared.app_ids.iter().any(|a| a.identifier == id) {
        return None;
    }
    let next = shared.app_ids.iter().map(|a| a.expires).filter(|e| *e > 0).min();
    Some((1, FREE_APP_IDS.saturating_sub(shared.app_ids.len()), next))
}

/// Signs the IPA at `ipa_path` for this iPhone, with the user's `opts`.
/// `record` is the pairing, which AltStore 2.3 takes sealed in its bundle.
pub async fn sign(ctx: &Context<'_>, shared: &mut Shared, ipa_path: &Path, build: Option<Build>,
                  record: Option<&PairingRecord>, opts: &Options) -> Result<Prepared, String> {
    let team = ctx.team.id.as_str();
    (ctx.status)("Reading the app".into());
    let shown = std::cell::Cell::new(u32::MAX);
    let mut ipa = crate::rt::block_in_place(|| Ipa::read(ipa_path, &|done, total| {
        let pct = (done * 100 / total.max(1)) as u32;
        if shown.replace(pct) != pct {
            (ctx.progress)("Reading the app".into(), pct);
        }
    }))?;
    log_left_out(&ipa)?;
    if !opts.copy.is_empty() {
        if !ipa.main_app()?.id.to_lowercase().starts_with("com.kdt.livecontainer") {
            return Err(format!("Only LiveContainer can be made into {}.", opts.copy));
        }
        (ctx.status)(format!("Making {}", opts.copy));
        ipa.livecontainer_copy(&opts.copy, team)?;
    }
    if opts.remove_extensions {
        logf!("install: {} extension files left out", ipa.drop_extensions()?);
    }
    let main = ipa.main_app()?;
    let bundles = ipa.bundles()?;
    let special = special_of(&main, &bundles);
    let build = build.or_else(|| Build::recognize(&main.id, special == Some(Special::SideStoreLc)));
    let madeira = build == Some(Build::Madeira);
    let memory = if madeira {
        MemoryLimit::Required
    } else if !opts.increased_memory {
        // The user turned it off.
        MemoryLimit::Off
    } else if matches!(special, Some(Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)) {
        // Stores that register their App ID again each week without it.
        MemoryLimit::Off
    } else {
        MemoryLimit::Preferred
    };
    let main_new = if opts.app_id.is_empty() { new_identifier(&main.id, team) } else { custom_identifier(&opts.app_id, team)? };

    // The App ID: the team's, or a new one.
    let app_id = match shared.app_ids.iter().find(|a| a.identifier == main_new) {
        Some(a) => a.clone(),
        None => {
            if ctx.team.free && shared.app_ids.len() >= FREE_APP_IDS {
                let next = shared.app_ids.iter().map(|a| a.expires).filter(|e| *e > 0).min();
                return Err(format!("This Apple ID has used all {FREE_APP_IDS} App IDs for this week.{}",
                    next.map(|e| format!(" Another frees up on {}.", date(e))).unwrap_or_default()));
            }
            (ctx.status)(format!("Registering an App ID for {}", main.name));
            let added = ctx.portal.add_app_id(team, &main_new, &main.name).await.map_err(|e| {
                if e.code == 9120 || e.code == 9401 || e.message.to_lowercase().contains("maximum") {
                    format!("Apple has no App ID left for {} this week ({e}). Wait for one to expire.", main.name)
                } else {
                    format!("Apple refused the App ID {main_new} ({e}).")
                }
            })?;
            logf!("install: new App ID {}", added.identifier);
            shared.app_ids.push(added.clone());
            added
        }
    };

    // Increased Memory Limit, then the app group, then the profile.
    if memory != MemoryLimit::Off {
        (ctx.status)("Turning on Increased Memory Limit".into());
        match ctx.portal.add_capability(team, &app_id, INCREASED_MEMORY).await {
            Ok(()) => logf!("install: Increased Memory Limit on {}", app_id.identifier),
            Err(e) if memory == MemoryLimit::Required => {
                return Err(format!("Apple refused Increased Memory Limit, which {} needs ({e}).", main.name));
            }
            Err(e) => logf!("install: Increased Memory Limit left out: {e}"),
        }
    }
    let group = (!madeira).then(|| match special {
        Some(Special::SideStoreLc) => format!("group.com.SideStore.SideStore.{team}"),
        _ => format!("group.{main_new}"),
    });
    let mut grouped = false;
    if let Some(group) = &group {
        (ctx.status)("Setting up the app group".into());
        match ctx.portal.group_id(team, group).await {
            Ok(Some(id)) => grouped = ctx.portal.assign_group(team, &app_id, &id).await.map_err(|e| e.to_string())?,
            Ok(None) => logf!("install: the team refuses app groups"),
            Err(e) => logf!("install: app group {group}: {e}"),
        }
    }
    (ctx.status)(format!("Getting the profile for {}", main.name));
    let profile = ctx.portal.profile(team, &app_id).await
        .map_err(|e| format!("Apple wouldn't issue a provisioning profile for {} ({e}).", main.name))?;
    let p = bundle::profile_plist(&profile)?;
    let expires = match p.get("ExpirationDate") {
        Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0),
        _ => 0,
    };
    let mut entitlements = p.get("Entitlements").and_then(Value::as_dictionary).cloned()
        .ok_or("Apple's provisioning profile has no entitlements")?;
    let increased_memory = entitlements.get(INCREASED_MEMORY_ENTITLEMENT).and_then(Value::as_boolean) == Some(true);
    entitlements.insert("application-identifier".into(), Value::String(format!("{team}.{main_new}")));
    entitlements.insert("com.apple.developer.team-identifier".into(), Value::String(team.into()));
    if matches!(special, Some(Special::SideStoreLc | Special::LiveContainer)) {
        let mut groups = vec![Value::String(format!("{team}.com.kdt.livecontainer.shared"))];
        groups.extend((1..128).map(|n| Value::String(format!("{team}.com.kdt.livecontainer.shared.{n}"))));
        entitlements.insert("keychain-access-groups".into(), Value::Array(groups));
    }

    // Every app and extension bundle: the app's profile and entitlements.
    let mut planned = HashMap::new();
    for b in bundles.iter().filter(|b| b.kind != Kind::Framework) {
        let new_id = if b.dir == main.dir { main_new.clone() } else { extension_identifier(&b.id, &main.id, &main_new) };
        planned.insert(b.dir.clone(), Signing { new_id, profile: profile.clone(), entitlements: entitlements.clone() });
    }

    // What AltServer gives AltStore-family apps.
    let cert = &shared.cert;
    let mut info_edits: HashMap<String, Dictionary> = HashMap::new();
    let mut add_files: Vec<(String, Vec<u8>)> = Vec::new();
    if let (true, Some(group), Some(Special::SideStore | Special::SideStoreLc | Special::AltStore)) = (grouped, &group, special) {
        let groups = Value::Array(vec![Value::String(group.clone())]);
        for b in bundles.iter().filter(|b| b.kind != Kind::Framework) {
            info_edits.entry(b.dir.clone()).or_default().insert("ALTAppGroups".into(), groups.clone());
        }
    }
    if special == Some(Special::AltStore) {
        info_edits.entry(main.dir.clone()).or_default().insert("ALTDeviceID".into(), Value::String(ctx.udid.into()));
    }
    if let Some(s @ (Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)) = special {
        let target = match s {
            Special::SideStoreLc => bundles.iter().find(|b| b.kind == Kind::Framework && b.id == "com.SideStore.SideStore"),
            _ => Some(&main),
        };
        if let (Some(target), false) = (target, cert.machine_id.is_empty() || cert.serial.is_empty()) {
            let (key, file) = if s == Special::StikStore { ("MachineID", "Certificate.p12") }
                              else { ("ALTCertificateID", "ALTCertificate.p12") };
            info_edits.entry(target.dir.clone()).or_default().insert(key.into(), Value::String(cert.serial.clone()));
            add_files.push((format!("{}/{file}", target.dir),
                            crate::sign::p12::pkcs12(&cert.der, &cert.key, &cert.machine_id, "siboot X")?));
        }
        if s == Special::AltStore && !cert.machine_id.is_empty() {
            if let Some(record) = record {
                add_files.push((format!("{}/ALTPairingFile.dat", main.dir),
                                seal_pairing(&record.to_remote_only_xml(), &cert.machine_id)?));
            }
        }
    }

    if !opts.icon.is_empty() {
        let picture = custom_icon(&opts.icon)
            .ok_or_else(|| format!("The icon chosen for {} is gone: choose it again.", main.name))?;
        (ctx.status)("Putting in its new icon".into());
        ipa.replace_icon(&main, &picture).map_err(|e| format!("That picture can't be an icon ({e}): choose a PNG or JPEG."))?;
    }

    let leaf = cert.der.clone();
    let common_name = der::cert_info(&leaf).ok().and_then(|i| der::name_value(i.subject, "2.5.4.3")).unwrap_or_default();
    let plan = Plan {
        identity: Identity { leaf: leaf.clone(), chain: chain(&leaf)?, key: cert.key.clone(), team: team.into(), common_name },
        bundles: planned, info_edits, add_files,
    };
    (ctx.status)("Signing".into());
    let started = std::time::Instant::now();
    let out = signed_path();
    let size = crate::rt::block_in_place(|| {
        bundle::sign(&mut ipa, &plan, &mut |n, t| (ctx.progress)(format!("Signing {n} of {t}"), (n * 100 / t.max(1)) as u32))?;
        (ctx.status)("Packing the app".into());
        ipa.write(&out)
    })?;
    logf!("install: signed and packed in {:.1} s ({:.1} MB{})", started.elapsed().as_secs_f64(), size as f64 / 1e6,
          if increased_memory { ", Increased Memory Limit" } else { "" });
    let read = |path: &str| ipa.files.get(path).map(|e| e.data.clone()).unwrap_or_default();
    let info: Dictionary = plist::from_bytes(&read(&format!("{}/Info.plist", main.dir))).unwrap_or_default();
    let sidestore_executable = bundles.iter().find(|b| b.kind == Kind::Framework && b.id == "com.SideStore.SideStore")
        .map(|b| read(&format!("{}/{}", b.dir, b.executable)));
    let executable = read(&format!("{}/{}", main.dir, main.executable));
    let requests = crate::sign::codesign::jit_requests(&executable);
    Ok(Prepared {
        ipa: out, bundle_id: main_new, original_id: main.id.clone(), name: main.name.clone(),
        version: main.version.clone(), build, expires, cert_serial: cert.serial.clone(), info,
        executable, sidestore_executable, requests, increased_memory,
        store: matches!(special, Some(Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)),
        watch_apps: ipa.watch_apps.clone(),
    })
}

/// `sign` for the enterprise certificate: the same reading and signing,
/// every bundle with the one profile and its entitlements, nothing asked of
/// Apple. A profile for `TEAM.*` takes siboot X's usual identifiers (the
/// original with the team appended), one for `TEAM.prefix.*` the same under
/// its prefix; one for a single App ID gives every bundle, extensions
/// included, that App ID's application-identifier, each app under an
/// identifier of its own, as Feather and zsign sign (BariStore 1.3.3).
/// `opts.app_id` (typed, or an app's own when it's signed again over itself,
/// its data kept) is used as it is when the profile covers it.
pub fn sign_enterprise(ent: &crate::enterprise::Enterprise, ipa_path: &Path, build: Option<Build>, opts: &Options,
                       status: &dyn Fn(String), progress: &dyn Fn(String, u32)) -> Result<Prepared, String> {
    let team = ent.team.as_str();
    status("Reading the app".into());
    let shown = std::cell::Cell::new(u32::MAX);
    let mut ipa = Ipa::read(ipa_path, &|done, total| {
        let pct = (done * 100 / total.max(1)) as u32;
        if shown.replace(pct) != pct {
            progress("Reading the app".into(), pct);
        }
    })?;
    log_left_out(&ipa)?;
    if !opts.copy.is_empty() {
        if !ipa.main_app()?.id.to_lowercase().starts_with("com.kdt.livecontainer") {
            return Err(format!("Only LiveContainer can be made into {}.", opts.copy));
        }
        status(format!("Making {}", opts.copy));
        ipa.livecontainer_copy(&opts.copy, team)?;
    }
    if opts.remove_extensions {
        logf!("install: {} extension files left out", ipa.drop_extensions()?);
    }
    let main = ipa.main_app()?;
    if !opts.icon.is_empty() {
        let picture = custom_icon(&opts.icon)
            .ok_or_else(|| format!("The icon chosen for {} is gone: choose it again.", main.name))?;
        status("Putting in its new icon".into());
        ipa.replace_icon(&main, &picture).map_err(|e| format!("That picture can't be an icon ({e}): choose a PNG or JPEG."))?;
    }
    let main = ipa.main_app()?;
    let bundles = ipa.bundles()?;
    let special = special_of(&main, &bundles);
    let build = build.or_else(|| Build::recognize(&main.id, special == Some(Special::SideStoreLc)));
    // "prefix." for TEAM.prefix.*
    let prefix = if ent.one_app() { "" } else { &ent.app_id[..ent.app_id.len() - 1] };
    let main_new = if opts.app_id.is_empty() {
        format!("{prefix}{}", new_identifier(&main.id, team))
    } else {
        custom_identifier(&opts.app_id, team)?;        // reads as an identifier
        let wanted = opts.app_id.trim();
        if !prefix.is_empty() && wanted.starts_with(prefix) || prefix.is_empty() && wanted.ends_with(&format!(".{team}")) {
            wanted.to_string()
        } else {
            format!("{prefix}{}", new_identifier(wanted, team))
        }
    };
    let mut planned = HashMap::new();
    for b in bundles.iter().filter(|b| b.kind != Kind::Framework) {
        let new_id = if b.dir == main.dir { main_new.clone() } else { extension_identifier(&b.id, &main.id, &main_new) };
        let mut entitlements = ent.entitlements.clone();
        let app_identifier = if ent.one_app() { ent.app_id.clone() } else { new_id.clone() };
        entitlements.insert("application-identifier".into(), Value::String(format!("{team}.{app_identifier}")));
        entitlements.insert("com.apple.developer.team-identifier".into(), Value::String(team.into()));
        planned.insert(b.dir.clone(), Signing { new_id, profile: ent.profile.clone(), entitlements });
    }
    let chain = chain(&ent.cert_der).unwrap_or_else(|_| {
        logf!("enterprise: the certificate's issuer is no Apple CA siboot X knows; signing without a chain");
        Vec::new()
    });
    let plan = Plan {
        identity: Identity { leaf: ent.cert_der.clone(), chain, key: ent.key.clone(), team: team.into(), common_name: ent.name.clone() },
        bundles: planned, info_edits: HashMap::new(), add_files: Vec::new(),
    };
    status("Signing".into());
    let started = std::time::Instant::now();
    let out = signed_path();
    bundle::sign(&mut ipa, &plan, &mut |n, t| progress(format!("Signing {n} of {t}"), (n * 100 / t.max(1)) as u32))?;
    status("Packing the app".into());
    let size = ipa.write(&out)?;
    logf!("install: signed with the enterprise certificate and packed in {:.1} s ({:.1} MB)",
          started.elapsed().as_secs_f64(), size as f64 / 1e6);
    let read = |path: &str| ipa.files.get(path).map(|e| e.data.clone()).unwrap_or_default();
    let info: Dictionary = plist::from_bytes(&read(&format!("{}/Info.plist", main.dir))).unwrap_or_default();
    let sidestore_executable = bundles.iter().find(|b| b.kind == Kind::Framework && b.id == "com.SideStore.SideStore")
        .map(|b| read(&format!("{}/{}", b.dir, b.executable)));
    let executable = read(&format!("{}/{}", main.dir, main.executable));
    let requests = crate::sign::codesign::jit_requests(&executable);
    Ok(Prepared {
        ipa: out, bundle_id: main_new, original_id: main.id.clone(), name: main.name.clone(),
        version: main.version.clone(), build, expires: ent.until(), cert_serial: ent.serial.clone(), info,
        executable, sidestore_executable, requests,
        increased_memory: ent.entitlements.get(INCREASED_MEMORY_ENTITLEMENT).and_then(Value::as_boolean) == Some(true),
        store: matches!(special, Some(Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)),
        watch_apps: ipa.watch_apps.clone(),
    })
}

/// Where a task's signed IPA is written (one task at a time), removed once
/// it's installed.
pub fn signed_path() -> PathBuf {
    state::path("signed.ipa")
}

/// Installs the signed IPA, and removes it.
pub async fn install(session: &Session, prepared: &Prepared, status: &dyn Fn(&str, u32)) -> Result<(), String> {
    let sent = services::install(session, &prepared.ipa, &mut |stage, pct| status(stage, pct)).await;
    let _ = std::fs::remove_file(&prepared.ipa);
    sent.map_err(|e| {
        let m = e.to_lowercase();
        if m.contains("maximum number of installed apps") || m.contains("maximum number of apps for free") {
            "A free Apple ID can have 3 apps at once. Delete one, then try again.".to_string()
        } else if m.contains("applicationverificationfailed") {
            format!("iOS refused the app's signature ({e}). Try again.")
        } else {
            format!("iOS wouldn't install the app ({e}).")
        }
    })
}

/// What siboot X remembers about an app it installed, for a refresh.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Installed {
    pub bundle_id: String,
    pub original_id: String,
    pub name: String,
    pub version: String,
    /// Which of iLoader X's builds it is ("" for another app).
    pub build: String,
    pub channel: String,
    /// The IPA it was signed from, kept for signing it again.
    pub ipa: String,
    pub team: String,
    pub cert_serial: String,
    pub expires: u64,
    pub installed_at: u64,
    /// The kinds of JIT request in its code, and whether it was read
    /// (apps signed by 1.1.2 and older weren't).
    pub jit_requests: Vec<String>,
    pub jit_read: bool,
    /// Where it came from, for its updates: the version's download, the
    /// source it was listed in, and its key in the sources' list.
    pub source_url: String,
    pub origin: String,
    pub store_key: String,
    /// The install options it was signed with, applied again at every signing.
    pub options: Options,
}

fn registry() -> PathBuf {
    state::path("installed.json")
}

pub fn installed() -> Vec<Installed> {
    std::fs::read(registry()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn remember(entry: Installed) {
    let mut list = installed();
    list.retain(|e| e.bundle_id != entry.bundle_id);
    list.push(entry);
    save(&list);
}

pub fn save(list: &[Installed]) {
    if let Ok(b) = serde_json::to_vec_pretty(list) {
        let _ = state::write_private(&registry(), &b);
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// The quick refresh AltStore and SideStore do: an app signed with the
/// certificate siboot X still signs with only needs a new profile for its
/// App ID, which misagent installs; nothing is signed or uploaded. The
/// profile's expiry, or why it needs signing again.
pub async fn refresh_profile(ctx: &Context<'_>, session: &Session, shared: &Shared, entry: &Installed)
    -> Result<u64, String>
{
    if entry.cert_serial != shared.cert.serial {
        return Err("it's signed with another certificate".into());
    }
    let app_id = shared.app_ids.iter().find(|a| a.identifier == entry.bundle_id)
        .ok_or("its App ID expired")?;
    let profile = ctx.portal.profile(&ctx.team.id, app_id).await.map_err(|e| e.to_string())?;
    let p = bundle::profile_plist(&profile)?;
    let lists_cert = p.get("DeveloperCertificates").and_then(Value::as_array).into_iter().flatten()
        .any(|c| c.as_data() == Some(shared.cert.der.as_slice()));
    if !lists_cert {
        return Err("the new profile doesn't list its certificate".into());
    }
    services::install_profile(session, &profile).await?;
    Ok(match p.get("ExpirationDate") {
        Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0),
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_go_under_the_app() {
        assert_eq!(new_identifier("com.SideStore.SideStore", "T1"), "com.SideStore.SideStore.T1");
        assert_eq!(new_identifier("com.a.b.T1", "T1"), "com.a.b.T1");
        assert_eq!(extension_identifier("com.a.b.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget");
        assert_eq!(extension_identifier("org.other.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget");
    }

    /// Sealed as AltServer seals it: AltStore opens it with SHA-256 of the
    /// machine id.
    #[test]
    fn the_pairing_is_sealed_for_altstore() {
        let sealed = seal_pairing(b"pairing", "MACHINE").unwrap();
        assert_eq!(sealed.len(), 12 + 7 + 16);
        let key = Sha256::digest(b"MACHINE");
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
        let opened = cipher.decrypt(aes_gcm::Nonce::from_slice(&sealed[..12]), &sealed[12..]).unwrap();
        assert_eq!(opened, b"pairing");
    }

    #[test]
    fn every_apple_certificate_chains_to_a_root() {
        for cert in INTERMEDIATES {
            let info = der::cert_info(cert).unwrap();
            assert!(ROOTS.iter().any(|r| der::cert_info(r).unwrap().subject == info.issuer));
        }
        assert_eq!(date(0), "1970-01-01");
    }

    #[test]
    fn install_options_and_typed_app_ids() {
        let o = Options::of(&serde_json::json!({"remove_extensions": true, "icon": "x", "copy": "LiveContainer9"}),
                            &serde_json::json!({"increased_memory": false}));
        assert_eq!(o, Options { remove_extensions: true, increased_memory: false, icon: "x".into(), app_id: String::new(),
                                copy: String::new() });
        assert!(Options::of(&serde_json::Value::Null, &serde_json::Value::Null).increased_memory);
        assert_eq!(Options::of(&serde_json::json!({"copy": "LiveContainer3"}), &serde_json::Value::Null).copy, "LiveContainer3");
        assert_eq!(custom_identifier(" com.me.app ", "T1").unwrap(), "com.me.app.T1");
        assert_eq!(custom_identifier("com.me.app.T1", "T1").unwrap(), "com.me.app.T1");
        for bad in ["app", ".com.a", "com.a.", "com..a", "com.a b", "com.é.a"] {
            assert!(custom_identifier(bad, "T1").is_err(), "{bad}");
        }
        // An old installed.json (no options) reads with siboot X's.
        let e: Installed = serde_json::from_str(r#"{"bundle_id": "a.T", "expires": 5}"#).unwrap();
        assert!(e.options.increased_memory && !e.jit_read);
        assert!(custom_icon("../x.png").is_none() && custom_icon("ABCDEF000000000000000000.png").is_none());
    }
}
