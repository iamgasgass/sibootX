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
use crate::{courier, der, logf, state};

/// Asks the user to pick one of `options` (title, message, options);
/// None cancels.
pub type Asker = dyn Fn(String, String, Vec<String>) -> Pin<Box<dyn Future<Output = Option<String>>>>;

const INCREASED_MEMORY: &str = "INCREASED_MEMORY_LIMIT";
const INCREASED_MEMORY_ENTITLEMENT: &str = "com.apple.developer.kernel.increased-memory-limit";

/// Whether the App ID gets Increased Memory Limit first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLimit {
    Off,
    /// The app needs it (Madeira): a profile without it stops the install.
    /// What counts is the profile Apple issues after the request, not
    /// Apple's answer to it (`memory_check`).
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
/// LiveContainer makes them, "" for the app as it is. And what changes the
/// app's Info.plist (`Ipa::apply_info_options`): `name`, the display name
/// ("" keeps the app's own); `any_device`, UISupportedDevices left out;
/// `file_sharing`, the app's Documents in Files; `min_ios`, its
/// MinimumOSVersion ("" keeps the app's own).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    pub remove_extensions: bool,
    pub increased_memory: bool,
    pub icon: String,
    pub app_id: String,
    pub copy: String,
    /// Use main profile: the extensions signed with the app's App ID and
    /// profile, as SideStore's "Keep App Extensions (Use Main Profile)" and
    /// BariStore 1.3.4 sign them (one App ID for the whole app, siboot X's
    /// way since its start); off, an App ID and profile for each.
    pub main_profile: bool,
    pub name: String,
    pub any_device: bool,
    pub file_sharing: bool,
    pub min_ios: String,
}

impl Default for Options {
    fn default() -> Options {
        Options { remove_extensions: false, increased_memory: true, icon: String::new(), app_id: String::new(),
                  copy: String::new(), main_profile: true, name: String::new(), any_device: false, file_sharing: false,
                  min_ios: String::new() }
    }
}

impl Options {
    /// From what the page or installed.json has; what's missing from
    /// `defaults` (Settings › Install options), else siboot X's.
    pub fn of(d: &serde_json::Value, defaults: &serde_json::Value) -> Options {
        let flag = |k: &str, default: bool| d[k].as_bool().or_else(|| defaults[k].as_bool()).unwrap_or(default);
        let text = |k: &str| d[k].as_str().unwrap_or("").to_string();
        let copy = text("copy");
        // Kept only when valid: one read back from an older or edited file is dropped, not refused.
        Options { remove_extensions: flag("remove_extensions", false), increased_memory: flag("increased_memory", true),
                  icon: text("icon"), app_id: text("app_id"),
                  copy: if LIVECONTAINER_COPIES.contains(&copy.as_str()) { copy } else { String::new() },
                  main_profile: flag("main_profile", true), name: bundle::valid_name(&text("name")).unwrap_or_default(),
                  any_device: d["any_device"].as_bool() == Some(true), file_sharing: d["file_sharing"].as_bool() == Some(true),
                  min_ios: bundle::valid_min_ios(&text("min_ios")).unwrap_or_default() }
    }

    /// The Info.plist options, each valid ("" or false for one that isn't,
    /// as an older or edited installed.json may hold).
    fn info_options(&self) -> (String, bool, bool, String) {
        (bundle::valid_name(&self.name).unwrap_or_default(), self.any_device, self.file_sharing,
         bundle::valid_min_ios(&self.min_ios).unwrap_or_default())
    }

    /// Whether these options change the app's Info.plist.
    pub fn edits_info(&self) -> bool {
        let (name, any_device, file_sharing, min_ios) = self.info_options();
        !name.is_empty() || any_device || file_sharing || !min_ios.is_empty()
    }
}

/// The options that change the app's Info.plist (a name, every device,
/// Documents in Files, a minimum iOS), on the IPA as read, before signing:
/// siboot X's signing and an enterprise certificate's alike.
pub fn apply_info(ipa: &mut Ipa, opts: &Options, status: &dyn Fn(String)) -> Result<(), String> {
    if !opts.edits_info() {
        return Ok(());
    }
    status("Changing the app's Info.plist".into());
    let (name, any_device, file_sharing, min_ios) = opts.info_options();
    let changes = ipa.apply_info_options(&name, any_device, file_sharing, &min_ios)
        .map_err(|e| format!("The app's Info.plist can't be changed ({e})."))?;
    logf!("install: Info.plist: {}", if changes.is_empty() { "nothing to change".to_string() } else { changes.join("; ") });
    Ok(())
}

/// "16.4.1" as [16, 4, 1], without the zeros at its end; empty for anything
/// else.
fn numbers(version: &str) -> Vec<u32> {
    let mut out = version.trim().split('.')
        .map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse().ok()).flatten())
        .collect::<Option<Vec<u32>>>().unwrap_or_default();
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out
}

/// Whether an app whose oldest iOS is `minimum` runs on `ios`; yes when
/// either can't be told.
pub fn runs_on(minimum: &str, ios: &str) -> bool {
    let (need, have) = (numbers(minimum), numbers(ios));
    need.is_empty() || have.is_empty() || have >= need
}

/// Stops an app that needs a newer iOS before it's signed: iOS would refuse
/// it only at the end (SideInstaller 2.7.0).
fn check_ios(main: &bundle::Bundle, ios: &str) -> Result<(), String> {
    match main.info.get("MinimumOSVersion").and_then(Value::as_string) {
        Some(need) if !runs_on(need, ios) => {
            Err(format!("{} needs iOS {need} or later, and this iPhone has iOS {ios}.", main.name))
        }
        _ => Ok(()),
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
    /// For an install; a refresh has nothing to hand over.
    pub courier: Option<courier::Choice>,
}

pub(crate) fn date(unix: u64) -> String {
    let (y, m, d) = der::civil_from_days((unix / 86400) as i64);
    format!("{y}-{m:02}-{d:02}")
}

/// What the no-room prompt says of the certificates it can't offer: Xcode's,
/// which Apple doesn't let siboot X revoke (`portal::ios_certificate`).
pub fn left_out(n: usize) -> String {
    let what = if n == 1 { "an Apple Development certificate".to_string() } else { format!("{n} Apple Development certificates") };
    format!("Not listed: {what}, the kind Xcode makes, which Apple doesn't let siboot X revoke.")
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
            let listed = ctx.portal.certificate_list(team).await.map_err(|e| e.to_string())?;
            let certs = &listed.certs;
            let labels: Vec<String> = certs.iter().map(|c| {
                let until = if c.expires > 0 { format!(", until {}", date(c.expires)) } else { String::new() };
                format!("Revoke {}{until} (…{})", c.name, &c.serial[c.serial.len().saturating_sub(6)..])
            }).collect();
            let mut options = labels.clone();
            options.push(KEEP_IT.into());
            let mut message = "Revoke one so siboot X can make its own? Apps signed with it stop opening until \
                they're signed again.".to_string();
            if listed.apple_development > 0 {
                message.push(' ');
                message.push_str(&left_out(listed.apple_development));
            }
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
    /// Whether its profile has Increased Memory Limit; Apple's words when it
    /// refused it ("" when it didn't).
    pub increased_memory: bool,
    pub memory_refused: String,
    /// A store that renews its own App ID (never asked Increased Memory Limit).
    pub store: bool,
    /// The Apple Watch apps signing left out.
    pub watch_apps: Vec<String>,
    /// Its extensions' own App IDs (signed without Use main profile), and
    /// how many extensions it has.
    pub ext_ids: Vec<String>,
    pub extensions: usize,
    /// It carries SignInCourier, and takes the token rather than the password.
    pub opens_signed_in: bool,
    pub takes_token: bool,
}

/// Whether the install goes on, by the profile Apple issued (`granted`:
/// it has Increased Memory Limit) and what Apple answered (`refused`, its
/// words; "" when it accepted): an app that needs it (Madeira) stops without
/// it, whatever the answer, as an App ID that had it keeps it after a refusal
/// and an accepted request can still come back without it.
fn memory_check(memory: MemoryLimit, granted: bool, refused: &str, name: &str) -> Result<(), String> {
    if memory != MemoryLimit::Required || granted {
        return Ok(());
    }
    Err(if refused.is_empty() {
        format!("Apple's profile for {name} came without Increased Memory Limit, which it needs. Try again in a minute.")
    } else {
        format!("Apple refused Increased Memory Limit, which {name} needs ({refused}).")
    })
}

/// What an install or Sign again says when the profile came without
/// Increased Memory Limit: with Apple's words when it refused it
/// (`Prepared::memory_refused`).
pub fn memory_note(refused: &str) -> String {
    let why = refused.trim_end_matches('.');
    if why.is_empty() {
        "Apple didn't add Increased Memory Limit to its profile.".into()
    } else {
        format!("Apple didn't add Increased Memory Limit to its profile ({why}).")
    }
}

/// Says in the log what reading the IPA left out (siboot 2.1.0).
fn log_left_out(ipa: &Ipa) -> Result<(), String> {
    if !ipa.watch_apps.is_empty() {
        logf!("install: {}'s Apple Watch app left out ({})", ipa.main_app()?.name, ipa.watch_apps.join(", "));
    }
    if ipa.leftovers > 0 {
        logf!("install: {} file(s) macOS added to the IPA left out (__MACOSX, ._ files)", ipa.leftovers);
    }
    if !ipa.links_out.is_empty() {
        logf!("install: {} link(s) that could lead out of the app left out: {}", ipa.links_out.len(),
              ipa.links_out.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
    }
    Ok(())
}

/// The identifier the app gets: its own with the team after it.
pub fn new_identifier(original: &str, team: &str) -> String {
    if original.ends_with(&format!(".{team}")) { original.to_string() } else { format!("{original}.{team}") }
}

/// The identifier each app/extension bundle gets, by its folder: the app's
/// new one, an extension's own under it, and one that isn't under the app's
/// by its last part, numbered when another has that already (iOS refuses two
/// extensions with one identifier).
fn identifiers<'a>(apps: impl Iterator<Item = &'a bundle::Bundle> + Clone, main: &bundle::Bundle, main_new: &str)
    -> HashMap<String, String>
{
    let under = format!("{}.", main.id);
    let mut out: HashMap<String, String> = apps.clone().filter(|b| b.dir != main.dir)
        .filter_map(|b| b.id.strip_prefix(&under).map(|rest| (b.dir.clone(), format!("{main_new}.{rest}")))).collect();
    out.insert(main.dir.clone(), main_new.to_string());
    for b in apps {
        if out.contains_key(&b.dir) {
            continue;
        }
        let last = b.id.rsplit('.').next().filter(|l| !l.is_empty()).unwrap_or("extension");
        let mut id = format!("{main_new}.{last}");
        let mut n = 2;
        while out.values().any(|v| *v == id) {
            id = format!("{main_new}.{last}{n}");
            n += 1;
        }
        out.insert(b.dir.clone(), id);
    }
    out
}

/// Whether `apps` (the iPhone's, now) has what `prepared` was signed from,
/// put there since `before` (its apps just before the install; BariStore
/// 1.6.4). The version alone doesn't tell a reinstall or a refresh from the
/// copy that was there; its folder does: iOS gives an app a new one at every
/// install.
pub fn landed(prepared: &Prepared, before: &[Dictionary], apps: &[Dictionary]) -> bool {
    landed_as(&prepared.bundle_id, &prepared.info, before, apps)
}

fn landed_as(bundle_id: &str, info: &Dictionary, before: &[Dictionary], apps: &[Dictionary]) -> bool {
    fn text<'a>(d: &'a Dictionary, k: &str) -> Option<&'a str> {
        d.get(k).and_then(Value::as_string).filter(|v| !v.is_empty())
    }
    let app = |listed: &'_ [Dictionary]| listed.iter()
        .find(|a| text(a, "CFBundleIdentifier") == Some(bundle_id)).cloned();
    let Some(now) = app(apps) else { return false };
    now.get("ProfileValidated").and_then(Value::as_boolean) == Some(true)
        && ["CFBundleVersion", "CFBundleShortVersionString"].iter()
            .all(|k| text(info, k).is_some() && text(&now, k) == text(info, k))
        && app(before).is_none_or(|old| matches!((text(&old, "Path"), text(&now, "Path")), (Some(a), Some(b)) if a != b))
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
                  record: Option<&PairingRecord>, opts: &Options, ios: &str) -> Result<Prepared, String> {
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
    apply_info(&mut ipa, opts, &|t| (ctx.status)(t))?;
    let main = ipa.main_app()?;
    check_ios(&main, ios)?;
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
    let apps: Vec<&bundle::Bundle> = bundles.iter().filter(|b| b.kind != Kind::Framework).collect();
    let ids = identifiers(apps.iter().copied(), &main, &main_new);
    // Use main profile (the default): the app alone gets an App ID and a profile; else each extension too.
    let own: Vec<&bundle::Bundle> = apps.iter().copied().filter(|b| b.dir == main.dir || !opts.main_profile).collect();

    // The App IDs: the team's, new ones only for what is missing.
    let missing = own.iter().filter(|b| !shared.app_ids.iter().any(|a| a.identifier == ids[&b.dir])).count();
    let left = if ctx.team.free { FREE_APP_IDS.saturating_sub(shared.app_ids.len()) } else { usize::MAX };
    if missing > left {
        let next = shared.app_ids.iter().map(|a| a.expires).filter(|e| *e > 0).min();
        let when = next.map(|e| format!(" Another frees up on {}.", date(e))).unwrap_or_default();
        return Err(if left == 0 {
            format!("This Apple ID has used all {FREE_APP_IDS} App IDs for this week.{when}{}", fewer(own.len()))
        } else {
            format!("Not enough App IDs: this app needs {missing}, {left} of {FREE_APP_IDS} are left this week.{when}{}",
                    fewer(own.len()))
        });
    }
    let mut app_ids: HashMap<String, AppId> = HashMap::new();
    for b in &own {
        let wanted = &ids[&b.dir];
        let found = match shared.app_ids.iter().find(|a| &a.identifier == wanted) {
            Some(a) => a.clone(),
            None => {
                (ctx.status)(format!("Registering an App ID for {}", b.name));
                let name = app_id_name(&main.id, &main_new, wanted, &b.name, team);
                let added = ctx.portal.add_app_id(team, wanted, &name).await.map_err(|e| {
                    if e.code == 9120 || e.code == 9401 || e.message.to_lowercase().contains("maximum") {
                        format!("Apple has no App ID left for {} this week ({e}). Wait for one to expire.{}", b.name,
                                fewer(own.len()))
                    } else {
                        format!("Apple refused the App ID {wanted} ({e}).")
                    }
                })?;
                logf!("install: new App ID {}", added.identifier);
                shared.app_ids.push(added.clone());
                added
            }
        };
        app_ids.insert(b.dir.clone(), found);
    }
    let app_id = app_ids[&main.dir].clone();

    // Increased Memory Limit (the app's), then the app group, then the profiles.
    let mut memory_refused = String::new();
    if memory != MemoryLimit::Off {
        (ctx.status)("Turning on Increased Memory Limit".into());
        match ctx.portal.add_capability(team, &app_id, INCREASED_MEMORY).await {
            Ok(()) => logf!("install: Increased Memory Limit on {}", app_id.identifier),
            // Judged by the profile below: the App ID may have it already.
            Err(e) => {
                logf!("install: Apple refused Increased Memory Limit: {e}");
                memory_refused = e.to_string();
            }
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
            Ok(Some(id)) => {
                grouped = ctx.portal.assign_group(team, &app_id, &id).await.map_err(|e| e.to_string())?;
                for b in own.iter().skip(1) {
                    if let Err(e) = ctx.portal.assign_group(team, &app_ids[&b.dir], &id).await {
                        logf!("install: app group for {}: {e}", b.name);
                    }
                }
            }
            Ok(None) => logf!("install: the team refuses app groups"),
            Err(e) => logf!("install: app group {group}: {e}"),
        }
    }
    let mut profiles: HashMap<String, (Vec<u8>, Dictionary)> = HashMap::new();
    let mut expires = 0u64;
    for b in &own {
        (ctx.status)(format!("Getting the profile for {}", b.name));
        let profile = ctx.portal.profile(team, &app_ids[&b.dir]).await
            .map_err(|e| format!("Apple wouldn't issue a provisioning profile for {} ({e}).", b.name))?;
        let p = bundle::profile_plist(&profile)?;
        let until = match p.get("ExpirationDate") {
            Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs()).unwrap_or(0),
            _ => 0,
        };
        expires = if expires > 0 && until > 0 { expires.min(until) } else { expires.max(until) };
        let entitlements = p.get("Entitlements").and_then(Value::as_dictionary).cloned()
            .ok_or("Apple's provisioning profile has no entitlements")?;
        profiles.insert(b.dir.clone(), (profile, entitlements));
    }
    let increased_memory = profiles[&main.dir].1.get(INCREASED_MEMORY_ENTITLEMENT).and_then(Value::as_boolean) == Some(true);
    memory_check(memory, increased_memory, &memory_refused, &main.name)?;
    if own.len() < apps.len() {
        logf!("install: {} extension(s) signed with the profile of {main_new}", apps.len() - own.len());
    } else if own.len() > 1 {
        logf!("install: {} extension(s) signed with App IDs of their own", own.len() - 1);
    }

    // Every app and extension bundle: its profile (the app's, with Use main profile) and entitlements.
    let mut planned = HashMap::new();
    for b in &apps {
        let (signed_as, (profile, entitlements)) = match profiles.get(&b.dir) {
            Some(p) => (ids[&b.dir].clone(), p),
            None => (main_new.clone(), &profiles[&main.dir]),
        };
        let mut entitlements = entitlements.clone();
        if b.dir != main.dir {
            // Increased Memory Limit is the app's (BariStore 1.3.4).
            entitlements.remove(INCREASED_MEMORY_ENTITLEMENT);
        }
        entitlements.insert("application-identifier".into(), Value::String(format!("{team}.{signed_as}")));
        entitlements.insert("com.apple.developer.team-identifier".into(), Value::String(team.into()));
        if matches!(special, Some(Special::SideStoreLc | Special::LiveContainer)) {
            let mut groups = vec![Value::String(format!("{team}.com.kdt.livecontainer.shared"))];
            groups.extend((1..128).map(|n| Value::String(format!("{team}.com.kdt.livecontainer.shared.{n}"))));
            entitlements.insert("keychain-access-groups".into(), Value::Array(groups));
        }
        planned.insert(b.dir.clone(), Signing { new_id: ids[&b.dir].clone(), profile: profile.clone(), entitlements });
    }
    let ext_ids: Vec<String> = own.iter().filter(|b| b.dir != main.dir).map(|b| ids[&b.dir].clone()).collect();
    let extensions = apps.len() - 1;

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
                                seal_pairing(&record.handed_over(""), &cert.machine_id)?));
            }
        }
    }

    let (mut loads, mut takes_token) = (HashMap::new(), false);
    if let (Some(choice), Some(store), Some(s @ (Special::SideStore | Special::SideStoreLc | Special::AltStore))) =
        (ctx.courier.filter(|c| c.on), build.filter(|b| !courier::services(*b).is_empty()), special) {
        let target = match s {
            Special::SideStoreLc => bundles.iter().find(|b| b.kind == Kind::Framework && b.id == "com.SideStore.SideStore"),
            _ => Some(&main),
        };
        if let Some(b) = target {
            let code = ipa.files.get(&format!("{}/{}", b.dir, b.executable)).map(|e| e.data.as_slice()).unwrap_or(&[]);
            let has_token = code.windows(courier::TOKEN_MARKER.len()).any(|w| w == courier::TOKEN_MARKER);
            let (add, token) = choice.takes(store, has_token);
            takes_token = token;
            if add && crate::sign::codesign::weak_load(code, courier::LOAD_PATH).is_ok() {
                loads.insert(b.dir.clone(), courier::LOAD_PATH.to_string());
                add_files.push((format!("{}/Frameworks/{}", main.dir, courier::LIBRARY), courier::BINARY.to_vec()));
                logf!("install: the store gets SignInCourier, to open signed in");
            } else {
                logf!("install: the store asks for the Apple ID itself ({})",
                      if add { "no room for the library" } else { "it takes no token, and it isn't given the password" });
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
        bundles: planned, info_edits, add_files, loads,
    };
    let opens_signed_in = !plan.loads.is_empty();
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
        executable, sidestore_executable, requests, increased_memory, memory_refused,
        store: matches!(special, Some(Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)),
        watch_apps: ipa.watch_apps.clone(),
        ext_ids, extensions, opens_signed_in, takes_token,
    })
}

/// The name the App ID `identifier` of a bundle called `name` is registered
/// with, for an app first `original` installed as `main_identifier`
/// (BariStore 1.3.4): the bundle's name under the app's own identifier, else
/// the identifier as Xcode names its App IDs ("XC com example app"): an app
/// under a custom or random identifier is not named to Apple (BariStore's
/// issue 22: a custom App ID still sent the app's name).
pub fn app_id_name(original: &str, main_identifier: &str, identifier: &str, name: &str, team: &str) -> String {
    let plain = |i: &str| i.split('.').filter(|p| *p != team).collect::<Vec<_>>().join(".");
    let (base, own) = (plain(main_identifier), plain(original));
    if base == own || base.strip_prefix(own.as_str()).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit())) {
        return name.to_string();
    }
    format!("XC {}", plain(identifier).replace('.', " "))
}

/// What makes an app need fewer App IDs, said when Apple has too few.
fn fewer(own: usize) -> &'static str {
    if own > 1 { " Use main profile needs only one." } else { "" }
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
                       ios: &str, status: &dyn Fn(String), progress: &dyn Fn(String, u32)) -> Result<Prepared, String> {
    if ent.expired() {
        return Err("The certificate or its profile has expired: use another in Settings, or your Apple ID.".into());
    }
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
    apply_info(&mut ipa, opts, status)?;
    let main = ipa.main_app()?;
    check_ios(&main, ios)?;
    if !opts.icon.is_empty() {
        let picture = custom_icon(&opts.icon)
            .ok_or_else(|| format!("The icon chosen for {} is gone: choose it again.", main.name))?;
        status("Putting in its new icon".into());
        ipa.replace_icon(&main, &picture).map_err(|e| format!("That picture can't be an icon ({e}): choose a PNG or JPEG."))?;
    }
    let main = ipa.main_app()?;
    let bundles = ipa.bundles()?;
    let special = special_of(&main, &bundles);
    if special == Some(Special::SideStore) && !ent.signs_sidestore() {
        return Err("SideStore can't be signed with this certificate: its profile has no \
                    SideStore app group, and SideStore won't start without one. Sign it with your Apple ID (Settings).".into());
    }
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
    let ids = identifiers(bundles.iter().filter(|b| b.kind != Kind::Framework), &main, &main_new);
    let mut planned = HashMap::new();
    for b in bundles.iter().filter(|b| b.kind != Kind::Framework) {
        let new_id = ids[&b.dir].clone();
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
        bundles: planned, info_edits: HashMap::new(), add_files: Vec::new(), loads: HashMap::new(),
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
        memory_refused: String::new(),
        store: matches!(special, Some(Special::SideStore | Special::SideStoreLc | Special::AltStore | Special::StikStore)),
        watch_apps: ipa.watch_apps.clone(),
        ext_ids: Vec::new(),
        extensions: bundles.iter().filter(|b| b.kind != Kind::Framework).count().saturating_sub(1),
        opens_signed_in: false, takes_token: false,
    })
}

/// Where a task's signed IPA is written (one task at a time), removed once
/// it's installed.
pub fn signed_path() -> PathBuf {
    state::path("signed.ipa")
}

const THREE_APPS: &str = "A free Apple Account can have 3 sideloaded apps at once. Delete one, then try again. An expired app \
                          that isn't on the Home Screen still counts: look in Tools › Sideloaded apps, the App Library and \
                          Settings › General › iPhone Storage.";

/// What an install's failure means to the user (`App::install_prepared`
/// uploads and installs).
pub fn explain(e: &str) -> String {
    let m = e.to_lowercase();
    if m.contains("maximum number of installed apps") || m.contains("maximum number of apps for free") {
        THREE_APPS.to_string()
    } else if m.contains("applicationverificationfailed") {
        format!("iOS refused the app's signature ({e}). Try again.")
    } else {
        format!("iOS wouldn't install the app ({e}).")
    }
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
    /// Its extensions' own App IDs, when it was signed without Use main
    /// profile (their profiles are refreshed with the app's).
    pub ext_ids: Vec<String>,
}

/// The selected iPhone's list (Tools › Devices).
fn registry() -> PathBuf {
    crate::devices::path("installed.json")
}

pub fn installed() -> Vec<Installed> {
    std::fs::read(registry()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// `udid`'s list ("" is this iPhone's).
pub fn installed_for(udid: &str) -> Vec<Installed> {
    std::fs::read(crate::devices::path_for("installed.json", udid)).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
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

pub const APP_GROUPS: &str = "com.apple.security.application-groups";
/// Profiles asked of Apple at the same time (BariStore 1.5.3).
pub const QUICK_AT_ONCE: usize = 8;
// Why a refresh signs an app again, in short for its answer (BariStore's issue 56).
pub const ANOTHER_CERTIFICATE: &str = "it was signed with another certificate";
pub const APP_ID_EXPIRED: &str = "its App ID had expired";
pub const NO_NEW_PROFILE: &str = "its new profile could not be installed";

/// One app's quick refresh: the App IDs whose new profiles it needs, each
/// with the app groups and capabilities its profile must grant, or why it
/// can't have one (`why` for the log, `short` for the answer).
pub struct Quick {
    pub entry: Installed,
    pub app_ids: Vec<(AppId, Vec<String>, Vec<String>)>,
    pub why: String,
    pub short: &'static str,
}

fn lacks(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Boolean(false)) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_string).map(str::to_string).collect()
}

/// A plist date as unix seconds (0 when there is none).
fn secs(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0),
        _ => 0,
    }
}

/// What an app's new profile has to grant, from the entitlements the app
/// was signed with (as the iPhone lists them): its app groups, and every
/// capability (com.apple.developer.*) turned on, Increased Memory Limit
/// among them. A profile without one leaves an app iOS won't open.
pub fn wanted_by(entitlements: Option<&Dictionary>) -> (Vec<String>, Vec<String>) {
    let Some(e) = entitlements else { return (Vec::new(), Vec::new()) };
    let groups = strings(e.get(APP_GROUPS));
    let mut caps: Vec<String> = e.iter()
        .filter(|(k, v)| k.starts_with("com.apple.developer.") && k.as_str() != "com.apple.developer.team-identifier"
                && !lacks(Some(v)))
        .map(|(k, _)| k.clone()).collect();
    caps.sort();
    (groups, caps)
}

/// The apps a quick refresh can renew, as AltStore, SideStore and BariStore
/// do: one signed with the certificate siboot X still signs with, whose App
/// IDs (the app's, and its extensions' when they have their own) are all
/// still there, only needs new profiles. `entitlements`: each app's own,
/// by bundle ID, as the iPhone lists them (empty when it didn't).
pub fn quick_plans(shared: &Shared, entries: Vec<Installed>, entitlements: &HashMap<String, Dictionary>) -> Vec<Quick> {
    entries.into_iter().map(|entry| {
        if entry.cert_serial != shared.cert.serial {
            return Quick { entry, app_ids: Vec::new(), why: "it's signed with another certificate".into(),
                           short: ANOTHER_CERTIFICATE };
        }
        let (groups, caps) = wanted_by(entitlements.get(&entry.bundle_id));
        let mut ids = Vec::new();
        for identifier in std::iter::once(&entry.bundle_id).chain(&entry.ext_ids) {
            let Some(a) = shared.app_ids.iter().find(|a| &a.identifier == identifier) else {
                let why = format!("its App ID {identifier} expired");
                return Quick { entry, app_ids: Vec::new(), why, short: APP_ID_EXPIRED };
            };
            // The app's capabilities are its own profile's; its extensions keep theirs as Apple issues them.
            ids.push(if *identifier == entry.bundle_id { (a.clone(), groups.clone(), caps.clone()) }
                     else { (a.clone(), Vec::new(), Vec::new()) });
        }
        Quick { entry, app_ids: ids, why: String::new(), short: "" }
    }).collect()
}

fn quick_check(team: &str, a: &AppId, p: &Dictionary, cert: &[u8], groups: &[String], caps: &[String]) -> String {
    let empty = Dictionary::new();
    let e = p.get("Entitlements").and_then(Value::as_dictionary).unwrap_or(&empty);
    if e.get("application-identifier").and_then(Value::as_string) != Some(&format!("{team}.{}", a.identifier)) {
        return "the new profile is for another App ID".into();
    }
    if secs(p.get("ExpirationDate")) <= now() {
        return "the new profile has expired already".into();
    }
    if !p.get("DeveloperCertificates").and_then(Value::as_array).into_iter().flatten().any(|c| c.as_data() == Some(cert)) {
        return "the new profile doesn't list its certificate".into();
    }
    let have = strings(e.get(APP_GROUPS));
    if let Some(g) = groups.iter().filter(|g| !have.contains(g)).min() {
        return format!("the new profile has no app group {g}");
    }
    if let Some(c) = caps.iter().filter(|c| lacks(e.get(c.as_str()))).min() {
        return format!("the new profile has no {c}");
    }
    String::new()
}

async fn fetch_one(ctx: &Context<'_>, shared: &Shared, a: AppId, groups: Vec<String>, caps: Vec<String>)
    -> (String, Result<(Vec<u8>, u64), String>)
{
    let team = ctx.team.id.as_str();
    let id = a.id.clone();
    let result: Result<(Vec<u8>, u64), String> = async {
        let mut profile = ctx.portal.profile(team, &a).await.map_err(|e| e.to_string())?;
        let mut p = bundle::profile_plist(&profile)?;
        let mut why = quick_check(team, &a, &p, &shared.cert.der, &groups, &caps);
        if why.starts_with("the new profile has no ") {
            let empty = Dictionary::new();
            let e = p.get("Entitlements").and_then(Value::as_dictionary).unwrap_or(&empty);
            let have = strings(e.get(APP_GROUPS));
            let memory_gone = caps.iter().any(|c| c == INCREASED_MEMORY_ENTITLEMENT)
                && e.get(INCREASED_MEMORY_ENTITLEMENT).and_then(Value::as_boolean) != Some(true);
            let mut lost: Vec<&String> = groups.iter().filter(|g| !have.contains(g)).collect();
            lost.sort();
            for g in lost {
                let gid = ctx.portal.group_id(team, g).await.map_err(|e| e.to_string())?;
                let given = match &gid {
                    Some(gid) => ctx.portal.assign_group(team, &a, gid).await.map_err(|e| e.to_string())?,
                    None => false,
                };
                if !given {
                    return Err(format!("Apple wouldn't give its App ID the app group {g} back"));
                }
                logf!("refresh: app group {g} given back to {}", a.identifier);
            }
            if memory_gone {
                ctx.portal.add_capability(team, &a, INCREASED_MEMORY).await.map_err(|e| e.to_string())?;
                logf!("refresh: Increased Memory Limit turned on again for {}", a.identifier);
            }
            profile = ctx.portal.profile(team, &a).await.map_err(|e| e.to_string())?;
            p = bundle::profile_plist(&profile)?;
            why = quick_check(team, &a, &p, &shared.cert.der, &groups, &caps);
        }
        if !why.is_empty() {
            return Err(why);
        }
        let until = secs(p.get("ExpirationDate"));
        Ok((profile, until))
    }.await;
    (id, result)
}

/// Apple's part of the quick refresh: every profile the plans need,
/// QUICK_AT_ONCE at a time, each checked against what its app was signed
/// with. A profile without an app group the app has gets the group back on
/// its App ID, one without Increased Memory Limit gets it turned on again,
/// then is asked for again. By App ID id: (the profile, its expiry) or why not.
pub async fn fetch_quick(ctx: &Context<'_>, shared: &Shared, plans: &[Quick])
    -> HashMap<String, Result<(Vec<u8>, u64), String>>
{
    use futures_util::stream::StreamExt;
    let mut wanted: Vec<(AppId, Vec<String>, Vec<String>)> = Vec::new();
    for plan in plans.iter().filter(|p| p.why.is_empty()) {
        for (a, groups, caps) in &plan.app_ids {
            let at = match wanted.iter().position(|w| w.0.id == a.id) {
                Some(at) => at,
                None => {
                    wanted.push((a.clone(), Vec::new(), Vec::new()));
                    wanted.len() - 1
                }
            };
            for g in groups {
                if !wanted[at].1.contains(g) { wanted[at].1.push(g.clone()); }
            }
            for c in caps {
                if !wanted[at].2.contains(c) { wanted[at].2.push(c.clone()); }
            }
        }
    }
    if wanted.is_empty() {
        return HashMap::new();
    }
    (ctx.status)(format!("Getting {} new profile{}", wanted.len(), if wanted.len() == 1 { "" } else { "s" }));
    futures_util::stream::iter(wanted.into_iter().map(|(a, g, c)| fetch_one(ctx, shared, a, g, c)))
        .buffer_unordered(QUICK_AT_ONCE).collect::<Vec<_>>().await.into_iter().collect()
}

/// The iPhone's part of the quick refresh: each new profile installed once
/// (an App ID two apps share, once), through one misagent connection. Per
/// plan, in order: Ok(expiry) or Err((why, why in short)).
pub async fn install_quick(session: &Session, plans: &[Quick], fetched: &HashMap<String, Result<(Vec<u8>, u64), String>>,
                           status: &(dyn Fn(String) + Send + Sync)) -> Vec<Result<u64, (String, &'static str)>>
{
    let mut todo: Vec<String> = Vec::new();
    for plan in plans {
        for (a, _, _) in &plan.app_ids {
            if matches!(fetched.get(&a.id), Some(Ok(_))) && !todo.contains(&a.id) {
                todo.push(a.id.clone());
            }
        }
    }
    let mut done: HashMap<String, String> = HashMap::new();
    if !todo.is_empty() {
        status(format!("Installing {} new profile{}", todo.len(), if todo.len() == 1 { "" } else { "s" }));
        let blobs: Vec<&[u8]> = todo.iter().map(|i| match &fetched[i] { Ok((p, _)) => p.as_slice(), Err(_) => &[][..] }).collect();
        for (i, error) in todo.iter().zip(services::install_profiles(session, &blobs).await) {
            done.insert(i.clone(), error);
        }
    }
    plans.iter().map(|plan| {
        if !plan.why.is_empty() {
            return Err((plan.why.clone(), plan.short));
        }
        let (mut until, mut failed) = (0u64, String::new());
        for (a, _, _) in &plan.app_ids {
            match fetched.get(&a.id) {
                Some(Ok((_, t))) => match done.get(&a.id) {
                    Some(e) if !e.is_empty() => if failed.is_empty() { failed = e.clone() },
                    _ => until = if until > 0 && *t > 0 { until.min(*t) } else { until.max(*t) },
                },
                Some(Err(why)) => if failed.is_empty() { failed = why.clone() },
                None => if failed.is_empty() { failed = "no profile was asked for".into() },
            }
        }
        if failed.is_empty() { Ok(until) } else { Err((failed, NO_NEW_PROFILE)) }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_for_a_newer_ios_is_stopped() {
        for (need, have, runs) in [("17.0", "17", true), ("17", "16.7.1", false), ("26.4", "26.10", true), ("", "17", true),
                                   ("abc", "17", true), ("17.4", "", true), ("28.1", "28.1.1", true)] {
            assert_eq!(runs_on(need, have), runs, "{need} on {have}");
        }
        let main = bundle::Bundle { dir: String::new(), kind: Kind::App, id: "a.b".into(), name: "A".into(), version: String::new(),
                                    executable: String::new(), info: Dictionary::from_iter([
                                        ("MinimumOSVersion".to_string(), Value::String("28.1".into()))]) };
        assert_eq!(check_ios(&main, "27.0").unwrap_err(), "A needs iOS 28.1 or later, and this iPhone has iOS 27.0.");
        assert_eq!((check_ios(&main, "28.1"), check_ios(&main, "")), (Ok(()), Ok(())));
        assert!(explain("This device has reached the maximum number of installed apps").contains("Tools › Sideloaded apps"));
    }

    fn quick_profile(team: &str, id: &str, cert: &[u8], extra: &[(&str, Value)], expires: u64) -> Dictionary {
        let mut e = Dictionary::new();
        e.insert("application-identifier".into(), Value::String(format!("{team}.{id}")));
        for (k, v) in extra {
            e.insert((*k).into(), v.clone());
        }
        let mut p = Dictionary::new();
        p.insert("Entitlements".into(), Value::Dictionary(e));
        p.insert("DeveloperCertificates".into(), Value::Array(vec![Value::Data(cert.to_vec())]));
        p.insert("ExpirationDate".into(), Value::Date(plist::Date::from(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires))));
        p
    }

    #[test]
    fn a_quick_refresh_wants_what_the_app_was_signed_with() {
        let mut e = Dictionary::new();
        e.insert(APP_GROUPS.into(), Value::Array(vec![Value::String("group.a".into())]));
        e.insert(INCREASED_MEMORY_ENTITLEMENT.into(), Value::Boolean(true));
        e.insert("com.apple.developer.team-identifier".into(), Value::String("T".into()));
        e.insert("com.apple.developer.off".into(), Value::Boolean(false));
        e.insert("get-task-allow".into(), Value::Boolean(true));
        assert_eq!(wanted_by(Some(&e)), (vec!["group.a".to_string()], vec![INCREASED_MEMORY_ENTITLEMENT.to_string()]));
        assert_eq!(wanted_by(None), (Vec::new(), Vec::new()));

        let a = AppId { id: "A1".into(), identifier: "com.x.T".into(), name: "X".into(), features: Dictionary::new(), expires: 0 };
        let cert = b"CERT";
        let later = now() + 86400;
        let groups = vec!["group.a".to_string()];
        let caps = vec![INCREASED_MEMORY_ENTITLEMENT.to_string()];
        let full = quick_profile("T", "com.x.T", cert, &[(APP_GROUPS, Value::Array(vec![Value::String("group.a".into())])),
                                                   (INCREASED_MEMORY_ENTITLEMENT, Value::Boolean(true))], later);
        assert_eq!(quick_check("T", &a, &full, cert, &groups, &caps), "");
        let no_group = quick_profile("T", "com.x.T", cert, &[(INCREASED_MEMORY_ENTITLEMENT, Value::Boolean(true))], later);
        assert_eq!(quick_check("T", &a, &no_group, cert, &groups, &caps), "the new profile has no app group group.a");
        let no_memory = quick_profile("T", "com.x.T", cert, &[(APP_GROUPS, Value::Array(vec![Value::String("group.a".into())]))], later);
        assert_eq!(quick_check("T", &a, &no_memory, cert, &groups, &caps),
                   format!("the new profile has no {INCREASED_MEMORY_ENTITLEMENT}"));
        assert_eq!(quick_check("T", &a, &full, b"OTHER", &groups, &caps), "the new profile doesn't list its certificate");
        assert_eq!(quick_check("U", &a, &full, cert, &groups, &caps), "the new profile is for another App ID");
        let old = quick_profile("T", "com.x.T", cert, &[], 1);
        assert_eq!(quick_check("T", &a, &old, cert, &[], &[]), "the new profile has expired already");
    }

    #[test]
    fn quick_plans_leave_out_another_certificate_and_an_expired_app_id() {
        let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 512).unwrap();
        let shared = Shared {
            cert: DevCert { der: b"CERT".to_vec(), key, serial: "S1".into(), machine_id: "M".into() },
            app_ids: vec![AppId { id: "A1".into(), identifier: "com.x.T".into(), name: "X".into(),
                                  features: Dictionary::new(), expires: 0 }],
        };
        let mk = |id: &str, serial: &str, ext: &[&str]| Installed { bundle_id: id.into(), cert_serial: serial.into(),
            ext_ids: ext.iter().map(|s| s.to_string()).collect(), ..Default::default() };
        let plans = quick_plans(&shared, vec![mk("com.x.T", "S1", &[]), mk("com.x.T", "OLD", &[]),
                                              mk("com.x.T", "S1", &["com.x.T.Widget"])], &HashMap::new());
        assert!(plans[0].why.is_empty() && plans[0].app_ids.len() == 1);
        assert_eq!((plans[1].why.as_str(), plans[1].short), ("it's signed with another certificate", ANOTHER_CERTIFICATE));
        assert_eq!((plans[2].why.as_str(), plans[2].short), ("its App ID com.x.T.Widget expired", APP_ID_EXPIRED));
    }

    #[test]
    fn increased_memory_is_judged_by_the_profile() {
        // Madeira: a profile with it goes on, whatever Apple answered (an App ID that had it).
        assert!(memory_check(MemoryLimit::Required, true, "", "Madeira").is_ok());
        assert!(memory_check(MemoryLimit::Required, true, "not for you", "Madeira").is_ok());
        // Without it, it stops: with Apple's words, or because the profile came without it.
        assert_eq!(memory_check(MemoryLimit::Required, false, "not for you", "Madeira").unwrap_err(),
                   "Apple refused Increased Memory Limit, which Madeira needs (not for you).");
        assert!(memory_check(MemoryLimit::Required, false, "", "Madeira").unwrap_err()
            .contains("came without Increased Memory Limit"));
        // Another app goes on without it.
        assert!(memory_check(MemoryLimit::Preferred, false, "not for you", "A").is_ok());
        assert!(memory_check(MemoryLimit::Off, false, "", "A").is_ok());
        assert_eq!(memory_note("not for you."), "Apple didn't add Increased Memory Limit to its profile (not for you).");
        assert_eq!(memory_note(""), "Apple didn't add Increased Memory Limit to its profile.");
    }

    /// After a lost answer: the app is there when what was signed is, put
    /// there since; the copy that was there before isn't it.
    #[test]
    fn whether_an_app_landed() {
        let app = |version: &str, path: &str| Dictionary::from_iter([
            ("CFBundleIdentifier", Value::from("a.T")), ("CFBundleVersion", Value::from(version)),
            ("CFBundleShortVersionString", Value::from("1.2")), ("ProfileValidated", Value::from(true)),
            ("Path", Value::from(path))]);
        let is = |before: &[Dictionary], apps: &[Dictionary]| landed_as("a.T", &app("7", ""), before, apps);
        assert!(is(&[], &[app("7", "/new")]));
        assert!(is(&[app("7", "/old")], &[app("7", "/new")]));
        assert!(!is(&[app("7", "/new")], &[app("7", "/new")]));
        assert!(!is(&[], &[app("6", "/new")]));
        assert!(!is(&[], &[]));
    }

    #[test]
    fn extensions_go_under_the_app() {
        assert_eq!(new_identifier("com.SideStore.SideStore", "T1"), "com.SideStore.SideStore.T1");
        assert_eq!(new_identifier("com.a.b.T1", "T1"), "com.a.b.T1");
        let apps: Vec<bundle::Bundle> = [("A", "com.a.b"), ("A/1", "x.y.ui"), ("A/2", "com.a.b.ui"), ("A/3", "z.ui"),
            ("A/4", "com.a.b.Widget"), ("A/5", "org.other.Lone")].into_iter()
            .map(|(dir, id)| bundle::Bundle { dir: dir.into(), id: id.into(),
                kind: if dir == "A" { Kind::App } else { Kind::Extension }, name: dir.into(), version: "1".into(),
                executable: dir.into(), info: Dictionary::new() }).collect();
        let ids = identifiers(apps.iter(), &apps[0], "com.a.b.T1");
        for (dir, id) in [("A", "com.a.b.T1"), ("A/1", "com.a.b.T1.ui2"), ("A/2", "com.a.b.T1.ui"), ("A/3", "com.a.b.T1.ui3"),
                          ("A/4", "com.a.b.T1.Widget"), ("A/5", "com.a.b.T1.Lone")] {
            assert_eq!(ids[dir], id);
        }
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

    /// BariStore 1.3.4 (issue 22): an App ID under the app's own identifier
    /// is named after the bundle; a custom or random one after its identifier.
    #[test]
    fn a_custom_app_id_is_not_named_after_the_app() {
        assert_eq!(app_id_name("com.a.b", "com.a.b.T1", "com.a.b.T1", "Bee", "T1"), "Bee");
        assert_eq!(app_id_name("com.a.b", "com.a.b2.T1", "com.a.b2.T1.ext", "Ext", "T1"), "Ext");
        assert_eq!(app_id_name("com.a.b", "com.me.x.T1", "com.me.x.T1.widget", "Widget", "T1"), "XC com me x widget");
        assert_eq!(fewer(3), " Use main profile needs only one.");
        assert_eq!(fewer(1), "");
    }

    #[test]
    fn install_options_and_typed_app_ids() {
        let o = Options::of(&serde_json::json!({"remove_extensions": true, "icon": "x", "copy": "LiveContainer9"}),
                            &serde_json::json!({"increased_memory": false}));
        assert_eq!(o, Options { remove_extensions: true, increased_memory: false, icon: "x".into(), app_id: String::new(),
                                copy: String::new(), main_profile: true, ..Options::default() });
        // The Info.plist options: kept when valid, dropped (not refused) when an edited file holds one that isn't.
        let i = Options::of(&serde_json::json!({"name": " Mia ", "min_ios": "17.0", "any_device": true, "file_sharing": "yes"}),
                            &serde_json::Value::Null);
        assert_eq!((i.name.as_str(), i.min_ios.as_str(), i.any_device, i.file_sharing, i.edits_info()), ("Mia", "17.0", true, false, true));
        let odd = Options::of(&serde_json::json!({"name": "x".repeat(70), "min_ios": "v17"}), &serde_json::Value::Null);
        assert_eq!((odd.name.as_str(), odd.min_ios.as_str(), odd.edits_info()), ("", "", false));
        let stored: Options = serde_json::from_str(r#"{"name": "a\nb", "min_ios": "17", "any_device": true}"#).unwrap();
        assert_eq!(stored.info_options(), (String::new(), true, false, "17".to_string()));
        assert!(!Options::default().edits_info());
        assert!(Options::of(&serde_json::Value::Null, &serde_json::Value::Null).increased_memory);
        assert!(!Options::of(&serde_json::json!({"main_profile": false}), &serde_json::Value::Null).main_profile);
        assert!(!Options::of(&serde_json::Value::Null, &serde_json::json!({"main_profile": false})).main_profile);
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
