//! JIT for apps signed with get-task-allow (every app siboot X installs),
//! the way StikDebug does it over the same pairing and loopback:
//!
//! 1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
//!    cryptexd (`com.apple.security.cryptexd.remote`) with a Cryptex1 ticket
//!    Apple's TSS signs for this device; on iOS 17 to 26.3 (reached with an
//!    imported pairing file) the personalized image, mounted through the image
//!    mounter (`com.apple.mobile.mobile_image_mounter.shim.remote`) with an
//!    ApImg4Ticket from TSS, as StikDebug and iLoader X mount it there
//!    (siboot 2.4.0). The files come from
//!    doronz88/DeveloperDiskImage, as StikDebug downloads them: from
//!    raw.githubusercontent.com, or jsDelivr's copy when GitHub doesn't
//!    answer (siboot 2.1.1, SideInstaller #179: an HTTP 504).
//! 2. The app is launched stopped through CoreDevice's app service.
//! 3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there once the
//!    image is installed) attaches. Apps that ask for JIT pages the iOS 26
//!    way (`brk #0xf00d`, StikDebug's universal.js, or the older `brk #0x69`,
//!    legacy.js, Geode.js, maciOS.js) are served on a tunnel of their own,
//!    with the device's heartbeat answered, until they let go; without TXM
//!    (before iOS 26, older iPhones) the app is detached at once, which is
//!    all JIT needs there (BariStore 1.3.3, as StikDebug).
//!
//! Protocols read from jkcoxson/idevice (MIT): cryptexd, mobile_image_mounter,
//! tss, core_device app_service, debug_proxy. Script behaviour from StikDebug
//! (AGPL), not code.

use plist::{Dictionary, Value};
use std::time::Duration;

use super::session::Session;
use super::tcp::TcpConn;
use super::xpc::{RemoteXpc, Xpc};
use crate::{logf, state};

/// A disk image: its folder in doronz88/DeveloperDiskImage, and in ~/.sibootx.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    pub path: &'static str,
    pub dir: &'static str,
}

pub const CRYPTEX_DDI: Variant = Variant { path: "PersonalizedImages/Xcode_iOS_DDI_Cryptex", dir: "ddi" };
pub const PERSONALIZED_DDI: Variant = Variant { path: "PersonalizedImages/Xcode_iOS_DDI_Personalized",
                                                dir: "ddi-personalized" };
const PERSONALIZED_FILES: [&str; 3] = ["BuildManifest.plist", "Image.dmg", "Image.dmg.trustcache"];
/// The first iOS that takes the disk image as a cryptex only.
pub const CRYPTEX_FROM: (u32, u32) = (26, 4);
const IMAGE_MOUNTER: &[&str] = &["com.apple.mobile.mobile_image_mounter.shim.remote"];
/// Each file is under jsDelivr's 20 MB limit for GitHub files.
const DDI_MIRRORS: [&str; 2] = ["https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main",
                                "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main"];

/// Where a disk image file comes from, in the order tried.
pub fn ddi_urls(name: &str, variant: Variant) -> Vec<String> {
    DDI_MIRRORS.iter().map(|m| format!("{m}/{}/{name}", variant.path)).collect()
}

/// Why a mirror's file isn't taken (`files` then gets a new manifest).
const NOT_SIGNED: &str = "not the file the manifest signs";

/// A disk image file from the first mirror that gives it: GitHub, then
/// jsDelivr (siboot 2.1.1).
async fn ddi_download(http: &crate::http::Client, name: &str, variant: Variant, digests: &Digests)
    -> Result<Vec<u8>, String>
{
    let mut failed = Vec::new();
    for url in ddi_urls(name, variant) {
        let host = url.split('/').nth(2).unwrap_or("").to_string();
        let answer = match http.get(&url).timeout(Duration::from_secs(900)).send().await {
            Ok(r) if r.status().is_success() => r.bytes().await.map_err(|e| e.to_string()),
            Ok(r) => Err(format!("HTTP {}", r.status().as_u16())),
            Err(e) => Err(e.to_string()),
        };
        match answer {
            Ok(bytes) if !bytes.is_empty() && !signed(&bytes, digests) => failed.push(format!("{host}: {NOT_SIGNED}")),
            Ok(bytes) if !bytes.is_empty() => {
                if !failed.is_empty() {
                    logf!("jit: {name} came from jsDelivr ({})", failed.join("; "));
                }
                return Ok(bytes);
            }
            Ok(_) => failed.push(format!("{host}: empty")),
            Err(e) => failed.push(format!("{host}: {e}")),
        }
    }
    Err(format!("disk image download failed ({name}): {}", failed.join("; ")))
}
const TSS_URL: &str = "http://gs.apple.com/TSS/controller?action=2";
const CRYPTEXD: &str = "com.apple.security.cryptexd.remote";
const APP_SERVICE: &str = "com.apple.coredevice.appservice";
pub const DEBUG_PROXY: &str = "com.apple.internal.dt.remote.debugproxy";
const DDI_IDENTIFIER: &str = "com.apple.MobileAsset.DDI";
/// The four payloads a cryptex install pushes besides the ticket.
const PAYLOADS: [&str; 4] = ["Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache", "Cryptex1,CryptexInfoPlist",
                             "Cryptex1,GenericVolume"];
/// Apps StikDebug serves with universal.js (they ask for JIT through brk).
const UNIVERSAL: [&str; 16] = ["Amethyst", "Andarium", "MeloNX", "XeniOS", "MeloCafe", "Manic EMU", "DukeX",
    "TachyonU", "touchHLE", "HyperHLE", "Applesauce", "RPCS3", "AetherPS4", "Husk", "Utsuro", "Henge"];
/// Apps StikDebug serves with legacy.js (one `brk #0x69` region request).
const LEGACY: [&str; 4] = ["UTM", "DolphiniOS", "Flycast", "ARMSX2 iOS"];

fn d(pairs: Vec<(&str, Xpc)>) -> Xpc {
    Xpc::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn get<'a>(v: &'a Dictionary, k: &str) -> Option<&'a Value> {
    v.get(k)
}

// ------------------------------------------------------------------ cryptexd

/// One cryptexd routine on its own connection (the daemon serves one each).
async fn cryptexd(session: &Session, routine: &str, argv: Xpc, files: &[(u64, &[u8])]) -> Result<Option<Value>, String> {
    let mut x = RemoteXpc::connect(session.connect(&[CRYPTEXD]).await?).await?;
    x.send(&d(vec![("routine", Xpc::String(routine.into())), ("argv", argv)]), true).await?;
    for (id, data) in files {
        x.send_file(*id, data).await?;
    }
    let reply = crate::rt::time::timeout(Duration::from_secs(300), x.recv()).await
        .map_err(|_| format!("cryptexd did not answer {routine}"))??.to_plist();
    let mut reply = reply.into_dictionary().ok_or("cryptexd answered without a dictionary")?;
    if let Some(err) = reply.get("cferr").and_then(Value::as_dictionary) {
        let text = err.get("cferr_userinfo").and_then(Value::as_dictionary)
            .and_then(|u| u.get("NSLocalizedDescription")).and_then(Value::as_string).unwrap_or("error");
        return Err(format!("cryptexd {routine}: {text}"));
    }
    match reply.get("error").and_then(Value::as_signed_integer) {
        Some(0) | None => Ok(reply.remove("argv")),
        Some(code) => Err(format!("cryptexd {routine} failed (errno {code})")),
    }
}

/// Whether the disk image goes on as a cryptex (iOS 26.4 and later) or is
/// mounted personalized (iOS 17 to 26.3), by the iOS RSD gives, else this
/// iPhone's own (the same iPhone, through the loopback).
pub fn uses_cryptex(session: &Session) -> bool {
    let said = ["OSVersion", "ProductVersion"].iter()
        .find_map(|k| session.properties.get(*k).and_then(Value::as_string).and_then(crate::ios::parse));
    said.or_else(crate::ios::version).is_none_or(|v| v >= CRYPTEX_FROM)
}

pub async fn ddi_installed(session: &Session) -> Result<bool, String> {
    if !uses_cryptex(session) {
        return Ok(!images_mounted(session).await?.is_empty());
    }
    let argv = cryptexd(session, "copy-installed", d(vec![]), &[]).await?;
    Ok(argv.as_ref().and_then(Value::as_dictionary).and_then(|a| get(a, "remote-cryptex-array"))
        .and_then(Value::as_array).into_iter().flatten()
        .any(|c| c.as_dictionary().and_then(|c| get(c, "remote-cryptex-identifier")).and_then(Value::as_string)
             == Some(DDI_IDENTIFIER)))
}

/// The build identity whose variant is the developer disk image cryptex.
fn cryptex_identity(manifest: &Dictionary) -> Result<Dictionary, String> {
    get(manifest, "BuildIdentities").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_dictionary)
        .find(|i| get(i, "Info").and_then(Value::as_dictionary).and_then(|i| get(i, "Variant"))
            .and_then(Value::as_string).is_some_and(|v| v.ends_with("Developer Disk Image Cryptex")))
        .cloned().ok_or_else(|| "the disk image's BuildManifest has no cryptex identity".into())
}

fn manifest_entry<'a>(identity: &'a Dictionary, key: &str) -> Option<&'a Dictionary> {
    get(identity, "Manifest").and_then(Value::as_dictionary).and_then(|m| get(m, key)).and_then(Value::as_dictionary)
}

fn number(v: Option<&Value>, key: &str) -> Result<u64, String> {
    match v {
        Some(Value::Integer(i)) => i.as_unsigned().ok_or(format!("{key} is negative")),
        Some(Value::String(s)) => {
            let t = s.trim_start_matches("0x");
            u64::from_str_radix(t, if t.len() == s.len() { 10 } else { 16 }).map_err(|_| format!("{key}: {s}"))
        }
        _ => Err(format!("the cryptex identity has no {key}")),
    }
}

/// The SHA-384 digests a file may have; none: any.
type Digests = Vec<Vec<u8>>;

/// A disk image file kept (`fetch`); with `digests`, only while it's what the
/// manifest signs: a download cut short was kept for good, and JIT failed at
/// every try (BariStore 1.6.4).
fn kept(variant: Variant, name: &str, digests: &Digests) -> Option<Vec<u8>> {
    std::fs::read(state::path(variant.dir).join(name)).ok().filter(|b| !b.is_empty() && signed(b, digests))
}

fn signed(data: &[u8], digests: &Digests) -> bool {
    use sha2::Digest;
    digests.is_empty() || digests.iter().any(|d| d[..] == sha2::Sha384::digest(data)[..])
}

fn digest(identity: &Dictionary, key: &str) -> Option<Vec<u8>> {
    manifest_entry(identity, key).and_then(|e| get(e, "Digest")).and_then(Value::as_data)
        .filter(|d| d.len() == 48).map(<[u8]>::to_vec)
}

/// What the personalized image's files must be: the digests the manifest's
/// builds give each.
fn personalized_wanted(manifest: &Dictionary) -> Result<Vec<(String, Digests)>, String> {
    let of = |key: &str| get(manifest, "BuildIdentities").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_dictionary).filter_map(|i| digest(i, key)).collect();
    Ok(vec![("Image.dmg".into(), of("PersonalizedDMG")), ("Image.dmg.trustcache".into(), of("LoadableTrustCache"))])
}

/// The cryptex's PAYLOADS, by the same.
fn payloads_wanted(manifest: &Dictionary) -> Result<Vec<(String, Digests)>, String> {
    let identity = cryptex_identity(manifest)?;
    PAYLOADS.iter().map(|key| {
        let name = manifest_entry(&identity, key).and_then(|e| get(e, "Info")).and_then(Value::as_dictionary)
            .and_then(|i| get(i, "Path")).and_then(Value::as_string)
            .ok_or(format!("the manifest names no file for {key}"))?;
        Ok((name.to_string(), digest(&identity, key).into_iter().collect()))
    }).collect()
}

/// Whether the disk image this device takes was downloaded already.
pub fn ddi_kept(session: &Session) -> bool {
    if uses_cryptex(session) {
        return state::path(CRYPTEX_DDI.dir).join("BuildManifest.plist").is_file();
    }
    PERSONALIZED_FILES.iter().all(|n| std::fs::metadata(state::path(PERSONALIZED_DDI.dir).join(n)).is_ok_and(|m| m.len() > 0))
}

/// The size a mirror gives for a file (0 when none says).
async fn remote_size(http: &crate::http::Client, name: &str, variant: Variant) -> u64 {
    for url in ddi_urls(name, variant) {
        if let Ok(r) = http.head(&url).send().await {
            if r.status().is_success() {
                return r.content_length().unwrap_or(0);
            }
        }
    }
    0
}

/// How many bytes the disk image still needs to download (0 when it is
/// kept already): the cryptex's manifest, then the size each payload's server
/// gives; the personalized image's three files (iOS 17 to 26.3).
pub async fn ddi_download_size(session: &Session) -> Result<u64, String> {
    let http = crate::http::shared();
    if !uses_cryptex(session) {
        let mut total = 0;
        let manifest = kept(PERSONALIZED_DDI, "BuildManifest.plist", &vec![])
            .and_then(|b| plist::from_bytes::<Dictionary>(&b).ok());
        if manifest.is_none() {
            total += remote_size(&http, "BuildManifest.plist", PERSONALIZED_DDI).await;
        }
        for (name, digests) in personalized_wanted(&manifest.unwrap_or_default())? {
            if kept(PERSONALIZED_DDI, &name, &digests).is_none() {
                total += remote_size(&http, &name, PERSONALIZED_DDI).await;
            }
        }
        return Ok(total);
    }
    let manifest = build_manifest(CRYPTEX_DDI, false).await?;
    let identity = cryptex_identity(&manifest)?;
    let mut total = 0;
    for key in PAYLOADS {
        let Some(name) = manifest_entry(&identity, key).and_then(|e| get(e, "Info")).and_then(Value::as_dictionary)
            .and_then(|i| get(i, "Path")).and_then(Value::as_string) else { continue };
        if kept(CRYPTEX_DDI, name, &digest(&identity, key).into_iter().collect()).is_some() {
            continue;
        }
        total += remote_size(&http, name, CRYPTEX_DDI).await;
    }
    Ok(total)
}

/// A disk image file, downloaded once and kept in ~/.sibootx/ddi (the
/// personalized image's in ddi-personalized): the one kept unless `fresh`, or
/// when it isn't what the manifest signs (`digests`).
async fn fetch(name: &str, variant: Variant, digests: &Digests, fresh: bool) -> Result<Vec<u8>, String> {
    if let Some(bytes) = kept(variant, name, digests).filter(|_| !fresh) {
        return Ok(bytes);
    }
    let bytes = ddi_download(&crate::http::shared(), name, variant, digests).await?;
    let dir = state::path(variant.dir);
    crate::rootshell::files::make_dirs(&dir).map_err(|e| e.to_string())?;
    // Beside its name first: stopped in the middle, no part of it is taken for the whole.
    let part = dir.join(format!("{name}.part"));
    std::fs::write(&part, &bytes).and_then(|()| std::fs::rename(&part, dir.join(name))).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// The disk image's BuildManifest: the one kept unless `fresh`, or when that
/// one can't be read.
async fn build_manifest(variant: Variant, fresh: bool) -> Result<Dictionary, String> {
    const NAME: &str = "BuildManifest.plist";
    let read = |b: Vec<u8>| plist::from_bytes::<Dictionary>(&b);
    if let Some(Ok(m)) = kept(variant, NAME, &vec![]).filter(|_| !fresh).map(read) {
        return Ok(m);
    }
    read(fetch(NAME, variant, &vec![], true).await?).map_err(|e| format!("BuildManifest: {e}"))
}

/// The manifest and its files: with the manifest kept, else with a new one,
/// when the mirrors have moved on to another image.
async fn files(variant: Variant, wanted: fn(&Dictionary) -> Result<Vec<(String, Digests)>, String>)
    -> Result<(Dictionary, Vec<Vec<u8>>), String>
{
    let mut fresh = false;
    loop {
        let manifest = build_manifest(variant, fresh).await?;
        let mut out = Vec::new();
        let mut why = None;
        for (name, digests) in wanted(&manifest)? {
            match fetch(&name, variant, &digests, false).await {
                Ok(bytes) => out.push(bytes),
                Err(e) => {
                    why = Some(e);
                    break;
                }
            }
        }
        match why {
            None => return Ok((manifest, out)),
            Some(e) if fresh || !e.contains(NOT_SIGNED) => return Err(e),
            Some(e) => logf!("jit: {e}"),
        }
        fresh = true;
    }
}

/// Downloads (once, kept in ~/.sibootx/ddi) the manifest and its payloads.
async fn ddi_files(progress: &dyn Fn(String)) -> Result<(Dictionary, Vec<Vec<u8>>), String> {
    progress("Downloading the developer disk image".into());
    let (manifest, payloads) = files(CRYPTEX_DDI, payloads_wanted).await?;
    Ok((cryptex_identity(&manifest)?, payloads))
}

/// Apple's Cryptex1 ticket for this device and nonce (TSS).
async fn cryptex_ticket(identity: &Dictionary, chip: &Dictionary, nonce: &[u8]) -> Result<Vec<u8>, String> {
    let mut req = Dictionary::new();
    let mut put = |k: &str, v: Value| { req.insert(k.into(), v); };
    put("@HostPlatformInfo", Value::String("mac".into()));
    put("@VersionInfo", Value::String("libauthinstall-1033.0.2".into()));
    put("@UUID", Value::String(uuid::Uuid::new_v4().to_string().to_uppercase()));
    put("@Cryptex1,Ticket", Value::Boolean(true));
    put("Cryptex1,ChipID", Value::Integer(number(get(identity, "Cryptex1,ChipID"), "Cryptex1,ChipID")?.into()));
    put("Cryptex1,ProductClass", Value::Integer(number(get(identity, "Cryptex1,ProductClass"), "Cryptex1,ProductClass")?.into()));
    for key in ["Cryptex1,Type", "Cryptex1,SubType", "Cryptex1,UseProductClass", "Cryptex1,NonceDomain",
                "Cryptex1,Version", "Cryptex1,PreauthorizationVersion"] {
        put(key, get(identity, key).cloned().ok_or(format!("the cryptex identity has no {key}"))?);
    }
    put("Cryptex1,Nonce", Value::Data(nonce.to_vec()));
    let production = match get(chip, "img4_chip_cpro") {
        Some(Value::Boolean(b)) => *b,
        Some(Value::Integer(i)) => i.as_unsigned().unwrap_or(0) != 0,
        _ => return Err("the device did not say whether it is a production device".into()),
    };
    put("Cryptex1,ProductionMode", Value::Boolean(production));
    let field = |k: &str| get(chip, k).and_then(Value::as_unsigned_integer).ok_or(format!("the device sent no {k}"));
    let mut udid = field("img4_chip_chip")?.to_be_bytes().to_vec();
    udid.extend_from_slice(&field("img4_chip_ecid")?.to_be_bytes());
    put("Cryptex1,UDID", Value::Data(udid));
    put("Cryptex1,UniqueTagList", Value::Data(Vec::new()));
    if let Some(manifest) = get(identity, "Manifest").and_then(Value::as_dictionary) {
        for (key, entry) in manifest.iter().filter(|(k, _)| k.starts_with("Cryptex1,")) {
            let Some(entry) = entry.as_dictionary() else { continue };
            let personalize = get(entry, "Info").and_then(Value::as_dictionary).and_then(|i| get(i, "Personalize"))
                .and_then(Value::as_boolean).unwrap_or(false);
            if let (true, Some(digest)) = (personalize, get(entry, "Digest")) {
                let mut e = Dictionary::new();
                e.insert("Digest".into(), digest.clone());
                req.insert(key.clone(), Value::Dictionary(e));
            }
        }
    }
    let reply = tss(&req).await?;
    reply.get("Cryptex1,Ticket").or_else(|| reply.get("ApImg4Ticket")).and_then(Value::as_data).map(<[u8]>::to_vec)
        .ok_or_else(|| "Apple's answer has no Cryptex1 ticket".into())
}

/// Apple's TSS answer to `req`.
async fn tss(req: &Dictionary) -> Result<Dictionary, String> {
    let body = crate::pairing::record::plist_xml(req);
    let text = crate::http::shared().post(TSS_URL)
        .header("Cache-Control", "no-cache").header("Content-type", "text/xml; charset=\"utf-8\"")
        .header("User-Agent", "InetURL/1.0").body(body).timeout(Duration::from_secs(60)).send().await
        .map_err(|e| format!("Apple's signing server: {e}"))?.text().await.map_err(|e| e.to_string())?;
    let Some((_, plist_text)) = text.split_once("REQUEST_STRING=") else {
        let why = text.split("&REQUEST_STRING=").next().unwrap_or(&text).chars().take(200).collect::<String>();
        return Err(format!("Apple's signing server refused the disk image ({why})"));
    };
    plist::from_bytes(plist_text.as_bytes()).map_err(|e| format!("TSS answer: {e}"))
}

/// Installs the developer disk image unless it already is. True when it was
/// installed now (the RSD service list then needs a fresh session).
pub async fn ensure_ddi(session: &Session, progress: &dyn Fn(String)) -> Result<bool, String> {
    if ddi_installed(session).await? {
        return Ok(false);
    }
    if !uses_cryptex(session) {
        return mount_personalized(session, progress).await;
    }
    let (identity, payloads) = ddi_files(progress).await?;
    progress("Asking Apple to sign the disk image for this device".into());
    let chip = cryptexd(session, "read-personalization-id", d(vec![]), &[]).await?
        .and_then(Value::into_dictionary).ok_or("cryptexd sent no personalization identifiers")?;
    let domain = number(get(&identity, "Cryptex1,NonceDomain"), "Cryptex1,NonceDomain")?;
    let blob = cryptexd(session, "get-nonce", d(vec![("nonce-domain-handle", Xpc::Uint(domain))]), &[]).await?
        .and_then(Value::into_dictionary).and_then(|a| a.get("nonce").and_then(Value::as_data).map(<[u8]>::to_vec))
        .ok_or("cryptexd sent no nonce")?;
    // A 2-byte lead, the nonce, then its length as little-endian u32.
    let len = blob.len().checked_sub(4).map(|at| u32::from_le_bytes(blob[at..].try_into().unwrap()) as usize)
        .filter(|len| blob.len() >= 6 && 2 + len <= blob.len()).ok_or("cryptexd sent a malformed nonce")?;
    let ticket = cryptex_ticket(&identity, &chip, &blob[2..2 + len]).await?;
    progress("Installing the developer disk image".into());
    let uint = |k: &str| get(&identity, k).and_then(Value::as_unsigned_integer).map(Xpc::Uint)
        .ok_or(format!("the cryptex identity has no {k}"));
    let pass = |k: &str| get(&identity, k).map(Xpc::from_plist).ok_or(format!("the cryptex identity has no {k}"));
    let properties = d(vec![
        ("Cryptex1,UseProductClass", pass("Cryptex1,UseProductClass")?),
        ("MountedCryptex", Xpc::Bool(false)),
        ("Cryptex1,SubType", uint("Cryptex1,SubType")?),
        ("Cryptex1,NonceDomain", uint("Cryptex1,NonceDomain")?),
        ("Cryptex1,Version", pass("Cryptex1,Version")?),
        ("Cryptex1,PreauthVersion", pass("Cryptex1,PreauthorizationVersion")?),
    ]);
    // image, trustcache, ticket, info, volume hash: transfer ids 1-5.
    let files: [&[u8]; 5] = [&payloads[0], &payloads[1], &ticket, &payloads[2], &payloads[3]];
    let mut argv = vec![
        ("auth", Xpc::Uint(0)), ("client-version", Xpc::Uint(3)), ("cryptex1-properties", properties),
        ("image-type-index", Xpc::Int(10)), ("nonce-persistence", Xpc::Uint(1)), ("persistence", Xpc::Uint(2)),
    ];
    for (i, key) in ["image", "trustcache", "im4m", "info", "volumehash"].into_iter().enumerate() {
        argv.push((key, Xpc::FileTransfer { id: i as u64 + 1, size: files[i].len() as u64 }));
    }
    let transfers: Vec<(u64, &[u8])> = files.iter().enumerate().map(|(i, f)| (i as u64 + 1, *f)).collect();
    cryptexd(session, "install", d(argv), &transfers).await?;
    logf!("jit: developer disk image installed");
    Ok(true)
}

// ------------------------------------------- the personalized image (iOS 17 to 26.3)

/// What the image mounter has mounted (CopyDevices): the developer disk
/// image once it's on (iLoader X's mountedDeveloperImageCount).
pub async fn images_mounted(session: &Session) -> Result<Vec<Value>, String> {
    let mut s = super::services::ServiceConn::open(session, IMAGE_MOUNTER).await?;
    let reply = s.request(&one("Command", Value::String("CopyDevices".into()))).await?;
    if let (Some(e), None) = (reply.get("Error"), reply.get("EntryList")) {
        return Err(format!("the image mounter: {}", e.as_string().unwrap_or("an error")));
    }
    Ok(reply.get("EntryList").and_then(Value::as_array).cloned().unwrap_or_default())
}

fn one(k: &str, v: Value) -> Dictionary {
    let mut d = Dictionary::new();
    d.insert(k.into(), v);
    d
}

/// What a restore request rule's condition reads (idevice's tss.rs,
/// pymobiledevice3's apply_restore_request_rules).
const RULE_PARAMETERS: [(&str, &str); 6] = [
    ("ApRawProductionMode", "ApProductionMode"), ("ApCurrentProductionMode", "ApProductionMode"),
    ("ApRawSecurityMode", "ApSecurityMode"), ("ApRequiresImage4", "ApSupportsImg4"),
    ("ApDemotionPolicyOverride", "DemotionPolicy"), ("ApInRomDFU", "ApInRomDFU"),
];

/// A manifest entry as its restore request rules have it: each rule whose
/// conditions all hold sets its actions (255 meaning leave it).
pub fn apply_rules(entry: &mut Dictionary, parameters: &Dictionary, rules: &[Value]) {
    for rule in rules.iter().filter_map(Value::as_dictionary) {
        let Some(conditions) = rule.get("Conditions").and_then(Value::as_dictionary) else { continue };
        let holds = conditions.iter().all(|(key, want)| {
            let name = RULE_PARAMETERS.iter().find(|(k, _)| *k == key.as_str()).map(|(_, p)| *p).unwrap_or("");
            parameters.get(name).is_some_and(|have| have == want)
        });
        let Some(actions) = rule.get("Actions").and_then(Value::as_dictionary).filter(|_| holds) else { continue };
        for (key, value) in actions {
            if matches!(value, Value::Integer(i) if i.as_unsigned() == Some(255)) {
                continue;
            }
            entry.insert(key.clone(), value.clone());
        }
    }
}

/// The TSS request for the personalized image's ApImg4Ticket: the build
/// identity for this device's board and chip, its trusted entries with their
/// digests (idevice's get_manifest_from_tss).
pub fn personalized_request(manifest: &Dictionary, identifiers: &Dictionary, ecid: u64, nonce: &[u8])
                            -> Result<Dictionary, String> {
    let (Some(board), Some(chip)) = (identifiers.get("BoardId").and_then(Value::as_unsigned_integer),
                                     identifiers.get("ChipID").and_then(Value::as_unsigned_integer)) else {
        return Err("the image mounter sent no board or chip".into());
    };
    let identity = get(manifest, "BuildIdentities").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_dictionary)
        .find(|i| number(get(i, "ApBoardID"), "ApBoardID").ok() == Some(board)
              && number(get(i, "ApChipID"), "ApChipID").ok() == Some(chip))
        .ok_or_else(|| format!("the disk image has no build for this device (board {board:#x}, chip {chip:#x})"))?;
    let mut req = Dictionary::new();
    let mut put = |k: &str, v: Value| { req.insert(k.into(), v); };
    put("@HostPlatformInfo", Value::String("mac".into()));
    put("@VersionInfo", Value::String("libauthinstall-1033.0.2".into()));
    put("@UUID", Value::String(uuid::Uuid::new_v4().to_string().to_uppercase()));
    put("@ApImg4Ticket", Value::Boolean(true));
    put("@BBTicket", Value::Boolean(true));
    put("ApBoardID", Value::Integer(board.into()));
    put("ApChipID", Value::Integer(chip.into()));
    put("ApECID", Value::Integer(ecid.into()));
    put("ApNonce", Value::Data(nonce.to_vec()));
    put("ApProductionMode", Value::Boolean(true));
    put("ApSecurityDomain", Value::Integer(1.into()));
    put("ApSecurityMode", Value::Boolean(true));
    put("SepNonce", Value::Data(vec![0; 20]));
    put("UID_MODE", Value::Boolean(false));
    for (k, v) in identifiers.iter().filter(|(k, _)| k.starts_with("Ap,")) {
        req.insert(k.clone(), v.clone());
    }
    let mut parameters = Dictionary::new();
    for (k, v) in [("ApProductionMode", Value::Boolean(true)), ("ApSecurityDomain", Value::Integer(1.into())),
                   ("ApSecurityMode", Value::Boolean(true)), ("ApSupportsImg4", Value::Boolean(true))] {
        parameters.insert(k.into(), v);
    }
    let entries = get(identity, "Manifest").and_then(Value::as_dictionary).cloned().unwrap_or_default();
    let rules: Vec<Value> = entries.get("LoadableTrustCache").and_then(Value::as_dictionary)
        .and_then(|e| get(e, "Info")).and_then(Value::as_dictionary).and_then(|i| get(i, "RestoreRequestRules"))
        .and_then(Value::as_array).cloned().unwrap_or_default();
    for (key, item) in &entries {
        let Some(item) = item.as_dictionary() else { continue };
        if item.get("Info").is_none() || item.get("Trusted").and_then(Value::as_boolean) != Some(true) {
            continue;
        }
        let mut entry = Dictionary::new();
        for (k, v) in item.iter().filter(|(k, _)| k.as_str() != "Info") {
            entry.insert(k.clone(), v.clone());
        }
        if !rules.is_empty() {
            apply_rules(&mut entry, &parameters, &rules);
        }
        if !item.contains_key("Digest") {
            entry.insert("Digest".into(), Value::Data(Vec::new()));
        }
        req.insert(key.clone(), Value::Dictionary(entry));
    }
    Ok(req)
}

/// The device's ECID (UniqueChipID), which the image is signed for.
async fn ecid(session: &Session) -> Result<u64, String> {
    if let Some(v) = session.properties.get("UniqueChipID").and_then(Value::as_unsigned_integer).filter(|v| *v > 0) {
        return Ok(v);
    }
    super::services::device_values(session).await?.get("UniqueChipID").and_then(Value::as_unsigned_integer)
        .filter(|v| *v > 0).ok_or_else(|| "the device didn't give its UniqueChipID".into())
}

fn mounter_error(reply: &Dictionary) -> String {
    ["DetailedError", "Error", "Status"].iter().find_map(|k| reply.get(*k).and_then(Value::as_string))
        .unwrap_or("no answer").to_string()
}

/// Mounts the personalized developer disk image (iOS 17 to 26.3): the
/// ticket the device keeps for it, else one from Apple's TSS, then the image
/// sent and mounted with its trust cache. True once it's on.
pub async fn mount_personalized(session: &Session, progress: &dyn Fn(String)) -> Result<bool, String> {
    use sha2::Digest;
    use super::services::ServiceConn;
    progress("Downloading the developer disk image".into());
    let (manifest, mut payloads) = files(PERSONALIZED_DDI, personalized_wanted).await?;
    let (Some(trustcache), Some(image)) = (payloads.pop(), payloads.pop()) else { return Err("no disk image".into()) };
    progress("Asking Apple to sign the disk image for this device".into());
    let image_type = |d: &mut Dictionary| {
        d.insert("PersonalizedImageType".into(), Value::String("DeveloperDiskImage".into()));
    };
    let mut s = ServiceConn::open(session, IMAGE_MOUNTER).await?;
    let mut query = one("Command", Value::String("QueryPersonalizationManifest".into()));
    image_type(&mut query);
    query.insert("ImageType".into(), Value::String("DeveloperDiskImage".into()));
    query.insert("ImageSignature".into(), Value::Data(sha2::Sha384::digest(&image).to_vec()));
    let kept = s.request(&query).await.unwrap_or_default();
    let ticket = match kept.get("ImageSignature").and_then(Value::as_data).filter(|t| !t.is_empty()) {
        Some(t) => t.to_vec(),
        None => {
            // The mounter closes the connection when it has none (idevice).
            s = ServiceConn::open(session, IMAGE_MOUNTER).await?;
            let mut q = one("Command", Value::String("QueryPersonalizationIdentifiers".into()));
            image_type(&mut q);
            let ids = s.request(&q).await?.get("PersonalizationIdentifiers").and_then(Value::as_dictionary).cloned()
                .ok_or("the image mounter sent no personalization identifiers")?;
            let mut q = one("Command", Value::String("QueryNonce".into()));
            image_type(&mut q);
            let nonce = s.request(&q).await?.get("PersonalizationNonce").and_then(Value::as_data).map(<[u8]>::to_vec)
                .ok_or("the image mounter sent no nonce")?;
            let req = personalized_request(&manifest, &ids, ecid(session).await?, &nonce)?;
            tss(&req).await?.get("ApImg4Ticket").and_then(Value::as_data).map(<[u8]>::to_vec)
                .ok_or("Apple's answer has no ApImg4Ticket")?
        }
    };
    progress("Sending the developer disk image".into());
    let mut receive = one("Command", Value::String("ReceiveBytes".into()));
    receive.insert("ImageType".into(), Value::String("Personalized".into()));
    receive.insert("ImageSize".into(), Value::Integer((image.len() as u64).into()));
    receive.insert("ImageSignature".into(), Value::Data(ticket.clone()));
    let reply = s.request(&receive).await?;
    if reply.get("Status").and_then(Value::as_string) != Some("ReceiveBytesAck") {
        return Err(format!("the image mounter didn't take the disk image: {}", mounter_error(&reply)));
    }
    let step = 1 << 20;
    let mut shown = usize::MAX;
    for (at, chunk) in image.chunks(step).enumerate() {
        s.write_raw(chunk).await?;
        let pct = ((at + 1) * step * 100 / image.len()).min(100);
        if pct / 10 != shown {
            shown = pct / 10;
            progress(format!("Sending the developer disk image {pct}%"));
        }
    }
    let wait = Duration::from_secs(300);
    let reply = crate::rt::time::timeout(wait, s.recv()).await.map_err(|_| "the image mounter didn't answer")??;
    if reply.get("Status").and_then(Value::as_string) != Some("Complete") {
        return Err(format!("the image mounter didn't take the disk image: {}", mounter_error(&reply)));
    }
    progress("Mounting the developer disk image".into());
    let mut mount = one("Command", Value::String("MountImage".into()));
    mount.insert("ImageType".into(), Value::String("Personalized".into()));
    mount.insert("ImageSignature".into(), Value::Data(ticket));
    mount.insert("ImageTrustCache".into(), Value::Data(trustcache));
    s.send(&mount).await?;
    let reply = crate::rt::time::timeout(wait, s.recv()).await.map_err(|_| "the image mounter didn't answer")??;
    if reply.get("DetailedError").and_then(Value::as_string).is_some_and(|e| e.contains("Developer mode is not enabled")) {
        return Err("Developer Mode is off: turn it on in Settings › Privacy & Security, then try again.".into());
    }
    if reply.get("Status").and_then(Value::as_string) != Some("Complete") {
        return Err(format!("mounting the developer disk image failed: {}", mounter_error(&reply)));
    }
    logf!("jit: developer disk image mounted (personalized)");
    Ok(true)
}

// ------------------------------------------------------------- app service

/// CoreDevice's app service on one RemoteXPC connection, asked again and
/// again (the process list is read every 30 ms while a relaunch is followed).
struct AppService {
    x: RemoteXpc,
}

/// A process running on the device: its pid and the path it runs from
/// (`…/LiveContainer.app/LiveContainer`), empty when CoreDevice leaves it out.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    pid: u64,
    path: String,
}

impl Process {
    /// The executable's name, the path's last part.
    fn name(&self) -> &str {
        self.path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
    }
}

impl AppService {
    async fn open(session: &Session) -> Result<AppService, String> {
        Ok(AppService { x: RemoteXpc::connect(session.connect(&[APP_SERVICE]).await?).await? })
    }

    /// One CoreDevice feature with `input`: its output.
    async fn invoke(&mut self, feature: &str, input: Xpc, what: &str) -> Result<Dictionary, String> {
        let version = d(vec![
            ("originalComponentsCount", Xpc::Int(2)),
            ("components", Xpc::Array(vec![Xpc::Uint(629), Xpc::Uint(3)])),
            ("stringValue", Xpc::String("629.3".into())),
        ]);
        let request = d(vec![
            ("CoreDevice.CoreDeviceDDIProtocolVersion", Xpc::Int(0)),
            ("CoreDevice.action", d(vec![])),
            ("CoreDevice.coreDeviceVersion", version),
            ("CoreDevice.deviceIdentifier", Xpc::String(uuid::Uuid::new_v4().to_string())),
            ("CoreDevice.featureIdentifier", Xpc::String(feature.into())),
            ("CoreDevice.input", input),
            ("CoreDevice.invocationIdentifier", Xpc::String(uuid::Uuid::new_v4().to_string())),
        ]);
        self.x.send(&request, true).await?;
        let reply = crate::rt::time::timeout(Duration::from_secs(60), self.x.recv()).await
            .map_err(|_| format!("the device did not answer the {what}"))??.to_plist();
        let mut reply = reply.into_dictionary().ok_or_else(|| format!("the {what} answer is not a dictionary"))?;
        match reply.remove("CoreDevice.output") {
            Some(Value::Dictionary(output)) => Ok(output),
            _ => Err(format!("the device refused the {what}: {:?}", reply.get("CoreDevice.error"))),
        }
    }

    /// Launches the app, stopped at its first instruction when `stopped`
    /// (apps served through brk must not run before the debugger is there),
    /// with `arguments` (LiveContainer's `-selected FOLDER`: the app it
    /// runs); returns its pid. One that runs already is ended first, or only
    /// brought to the front when not `restart`.
    async fn launch(&mut self, bundle_id: &str, stopped: bool, arguments: &[String], restart: bool) -> Result<u64, String> {
        let input = launch_input(bundle_id, stopped, arguments, restart)?;
        let output = self.invoke("com.apple.coredevice.feature.launchapplication", input, "launch").await?;
        output.get("processToken").and_then(Value::as_dictionary).and_then(|t| t.get("processIdentifier"))
            .and_then(Value::as_unsigned_integer).ok_or_else(|| "the launch answer has no process id".into())
    }

    /// The processes running on the device (what iLoader X reads from DVT's
    /// device info, CoreDevice's list here, as Xcode's `devicectl device info
    /// processes`).
    async fn processes(&mut self) -> Result<Vec<Process>, String> {
        let output = self.invoke("com.apple.coredevice.feature.listprocesses", d(vec![]), "process list").await?;
        Ok(parse_processes(&output))
    }
}

/// What CoreDevice's launchapplication is asked: the app, and the options
/// devicectl gives it (`arguments` among them).
fn launch_input(bundle_id: &str, stopped: bool, arguments: &[String], restart: bool) -> Result<Xpc, String> {
    let mut empty_plist = Vec::new();
    plist::to_writer_xml(&mut empty_plist, &Value::Dictionary(Dictionary::new())).map_err(|e| e.to_string())?;
    Ok(d(vec![
        ("applicationSpecifier", d(vec![("bundleIdentifier", d(vec![("_0", Xpc::String(bundle_id.into()))]))])),
        ("options", d(vec![
            ("arguments", Xpc::Array(arguments.iter().map(|a| Xpc::String(a.clone())).collect())),
            ("environmentVariables", d(vec![])),
            ("standardIOUsesPseudoterminals", Xpc::Bool(true)),
            ("startStopped", Xpc::Bool(stopped)),
            ("terminateExisting", Xpc::Bool(restart)),
            ("user", d(vec![("active", Xpc::Bool(true))])),
            ("platformSpecificOptions", Xpc::Data(empty_plist)),
        ])),
        ("standardIOIdentifiers", d(vec![])),
    ]))
}

/// The list CoreDevice answers: `processTokens`, each with
/// `processIdentifier` and `executableURL` (`{relative: "file:///…"}`).
fn parse_processes(output: &Dictionary) -> Vec<Process> {
    output.get("processTokens").and_then(Value::as_array).map(|tokens| tokens.iter().filter_map(|t| {
        let t = t.as_dictionary()?;
        let pid = t.get("processIdentifier").and_then(|v| v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().map(|i| i as u64)))?;
        let url = match t.get("executableURL") {
            Some(Value::Dictionary(u)) => u.get("relative").and_then(Value::as_string).unwrap_or(""),
            Some(Value::String(u)) => u.as_str(),
            _ => "",
        };
        let path = url.strip_prefix("file://").unwrap_or(url);
        let path = percent(path);
        Some(Process { pid, path })
    }).collect()).unwrap_or_default()
}

/// A file URL's path with its %XX escapes undone ("My%20App.app").
fn percent(path: &str) -> String {
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                let v = (h * 16 + l) as u8;
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ------------------------------------------------------------- debugserver

/// GDB remote serial protocol to debugserver, acknowledgements off.
struct Gdb {
    conn: TcpConn,
    ack: bool,
}

impl Gdb {
    async fn byte(&mut self) -> Result<u8, String> {
        Ok(self.conn.read_exact(1).await.map_err(|e| format!("debugserver: {e}"))?[0])
    }

    async fn send_raw(&mut self, data: &[u8]) -> Result<(), String> {
        self.conn.write_all(data).await.map_err(|e| format!("debugserver: {e}"))
    }

    async fn command(&mut self, packet: &str) -> Result<String, String> {
        let sum = packet.bytes().fold(0u8, |a, b| a.wrapping_add(b));
        self.send_raw(format!("${packet}#{sum:02x}").as_bytes()).await?;
        self.response().await
    }

    /// One reply packet, with run-length encoding and escapes undone.
    async fn response(&mut self) -> Result<String, String> {
        let mut c = self.byte().await?;
        while c != b'$' {
            c = self.byte().await?;
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.byte().await? {
                b'#' => break,
                b'}' => { let e = self.byte().await?; out.push(e ^ 0x20); }
                b'*' => {
                    let n = self.byte().await?.saturating_sub(29) as usize;
                    if let Some(&last) = out.last() {
                        out.extend(std::iter::repeat_n(last, n));
                    }
                }
                b => out.push(b),
            }
        }
        self.byte().await?;
        self.byte().await?;
        if self.ack {
            self.send_raw(b"+").await?;
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

impl Gdb {
    /// A debugserver connection on `session`, acknowledgements off (StikDebug
    /// opens it the same way and goes on whatever it answers).
    async fn open(session: &Session) -> Result<Gdb, String> {
        let mut gdb = Gdb { conn: session.connect(&[DEBUG_PROXY]).await?, ack: true };
        crate::rt::time::timeout(Duration::from_secs(20), async {
            gdb.send_raw(b"++").await?;
            let answer = gdb.command("QStartNoAckMode").await?;
            if answer == "OK" {
                gdb.ack = false;
            } else {
                logf!("jit: debugserver answered QStartNoAckMode with {answer:?}");
            }
            Ok::<(), String>(())
        }).await.map_err(|_| "debugserver did not answer".to_string())??;
        Ok(gdb)
    }

    /// Sends `packet` and waits for the stop it ends with: what the app
    /// prints comes first, as O packets.
    async fn resume(&mut self, packet: &str) -> Result<String, String> {
        let mut answer = self.command(packet).await?;
        while is_output(&answer) {
            answer = self.response().await?;
        }
        Ok(answer)
    }

    /// Attaches to `pid` (iLoader X's way): an error, or no answer, is tried
    /// again once half a second later, as the app may not be ready to be
    /// attached to yet; an app that ended fails; any other answer that is not
    /// a stop is logged and gone on from, as StikDebug does.
    async fn attach(&mut self, pid: u64) -> Result<(), String> {
        for attempt in 1..=2 {
            let answer = crate::rt::time::timeout(Duration::from_secs(20), self.resume(&format!("vAttach;{pid:x}")))
                .await.map_err(|_| "debugserver did not answer the attach".to_string())??;
            if answer.starts_with('T') || answer.starts_with('S') {
                return Ok(());
            }
            if answer.starts_with('W') || answer.starts_with('X') {
                return Err(format!("the app ended before the debugger attached ({answer})."));
            }
            if answer.is_empty() || answer.starts_with('E') {
                logf!("jit: debugserver answered the attach with {answer:?} (attempt {attempt})");
                if attempt == 1 {
                    crate::rt::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                return Err(format!("debugserver could not attach ({answer})."));
            }
            logf!("jit: debugserver answered the attach with {:?}; going on, as StikDebug does",
                  answer.chars().take(40).collect::<String>());
            return Ok(());
        }
        unreachable!()
    }
}

/// An O packet: what the app printed, hex encoded ("OK" is not one).
fn is_output(answer: &str) -> bool {
    answer.starts_with('O') && answer != "OK"
}

/// The exit status of a W stop reply ("W2d", "W2d;process:1f3").
fn exit_status(stop: &str) -> Option<u8> {
    let hex = stop.strip_prefix('W')?;
    u8::from_str_radix(hex.split(';').next()?, 16).ok()
}

/// A register from a stop reply ("…;10:0011223344556677;…"), little-endian hex.
fn register(stop: &str, number: &str) -> Option<u64> {
    let at = stop.find(&format!(";{number}:")).map(|i| i + number.len() + 2)
        .or_else(|| stop.find(&format!("{number}:")).filter(|i| *i == 0).map(|_| number.len() + 1))?;
    let hex = stop.get(at..at + 16)?;
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(u64::from_le_bytes(bytes))
}

fn thread_of(stop: &str) -> Option<&str> {
    let at = stop.find("thread:")? + 7;
    stop[at..].split(';').next()
}

fn le_hex(v: u64) -> String {
    hex::encode(v.to_le_bytes())
}

/// Writes one byte to every 16 KiB page of the region, which makes the pages
/// usable for JIT (StikDebug's prepare_memory_region).
async fn prepare_region(gdb: &mut Gdb, start: u64, size: u64) -> Result<(), String> {
    const PAGE: u64 = 16_384;
    if size == 0 {
        return Ok(());
    }
    if size > LARGEST_REGION || start.checked_add(size).is_none() {
        logf!("jit: {size} bytes asked for at {start:#x}: more than any region, skipped");
        return Ok(());
    }
    let pages = size.div_ceil(PAGE);
    let mut refused = 0;
    let mut first = 0;
    while first < pages {
        let count = (pages - first).min(128);
        let mut out = String::new();
        for p in first..first + count {
            let packet = format!("M{:x},1:69", start + p * PAGE);
            let sum = packet.bytes().fold(0u8, |a, b| a.wrapping_add(b));
            out.push_str(&format!("${packet}#{sum:02x}"));
        }
        gdb.send_raw(out.as_bytes()).await?;
        for _ in 0..count {
            if gdb.response().await? != "OK" {
                refused += 1;
            }
        }
        first += count;
    }
    logf!("jit: region ready at {start:#x} ({size} bytes, {pages} pages{})",
          if refused > 0 { format!(", {refused} of them refused") } else { String::new() });
    Ok(())
}

/// Geode's `brk #0x70`: `size` bytes copied from `src` to `dest` in the
/// app's memory, 16 KiB at a time (Geode.js).
async fn copy_memory(gdb: &mut Gdb, dest: u64, src: u64, size: u64) -> Result<(), String> {
    if size > 0x40_0000 {
        logf!("jit: a copy of {size} bytes asked for: too big, skipped");
        return Ok(());
    }
    let mut at = 0;
    while at < size {
        let n = (size - at).min(0x4000);
        let data = gdb.command(&format!("m{:x},{n:x}", src + at)).await?;
        if data.is_empty() || data.starts_with('E')
            || gdb.command(&format!("M{:x},{n:x}:{data}", dest + at)).await? != "OK" {
            logf!("jit: the copy stopped at {at:#x}");
            return Ok(());
        }
        at += n;
    }
    Ok(())
}

// StikDebug's scripts (StikDebug/Scripts, read 2026-12-03) and "attach only".
pub const DETACH: &str = "detach";
pub const UNIVERSAL_JS: &str = "universal";
pub const LEGACY_JS: &str = "legacy";
pub const GEODE_JS: &str = "geode";
pub const MACIOS_JS: &str = "macios";
pub const SCRIPTS: [&str; 5] = [DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS];
/// The apps StikDebug gives each script (AutoScriptAssignments.swift, the
/// same day), by their name on the device.
const ASSIGNED: [(&str, &[&str]); 5] = [
    (UNIVERSAL_JS, &UNIVERSAL),
    (UNIVERSAL_JS, &["LiveContainer"]),
    (GEODE_JS, &["Geode"]),
    (LEGACY_JS, &LEGACY),
    (MACIOS_JS, &["maciOS"]),
];
/// LiveContainer runs its apps in its own process: they ask through it,
/// legacy ones and universal ones alike (StikDebug serves it with the script
/// the user gave the app inside LiveContainer, which siboot X cannot see).
/// Its copies too: com.kdt.LiveContainer2, 3 (compared without case).
const SERVED_HOSTS: [&str; 1] = ["com.kdt.livecontainer"];
// The requests: `brk #0xf00d` with a command in x16 (universal.js), `brk
// #0x69` for one region (legacy.js, maciOS.js, Geode.js), `brk #0x68` with
// a script for StikDebug's JavaScript engine, Geode's `brk #0x70` (copy) and
// `brk #0x71` (let go).
const UNIVERSAL_BRK: u32 = 0xF00D;
const LEGACY_BRK: u32 = 0x69;
const SCRIPT_BRK: u32 = 0x68;
const COPY_BRK: u32 = 0x70;
const LET_GO_BRK: u32 = 0x71;

/// A name compared without case and accents ("MeloCafé" is "melocafe").
fn plain(name: &str) -> String {
    name.trim().chars().map(|c| match c {
        'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' => 'a', 'è' | 'é' | 'ê' | 'ë' => 'e', 'ì' | 'í' | 'î' | 'ï' => 'i',
        'ò' | 'ó' | 'ô' | 'ö' | 'õ' => 'o', 'ù' | 'ú' | 'û' | 'ü' => 'u', 'ç' => 'c', 'ñ' => 'n',
        'À' | 'Á' | 'Â' | 'Ä' | 'Ã' | 'Å' => 'a', 'È' | 'É' | 'Ê' | 'Ë' => 'e', 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
        'Ò' | 'Ó' | 'Ô' | 'Ö' | 'Õ' => 'o', 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u', 'Ç' => 'c', 'Ñ' => 'n',
        c => c,
    }).flat_map(char::to_lowercase).collect()
}

/// Whether the device has TXM, which makes executable memory only through
/// a debugger that answers the app's requests (plain attach and detach is
/// enough without it): StikDebug's rule (ProcessInfo+TXM.swift), from the
/// device's model and iOS (RSD's ProductType and OSVersion). From iOS 27
/// every device but iPad8,11 and iPad8,12; on iOS 26 an iPhone from 14,2 and
/// an iPad from 14,5 (its numbers read as StikDebug does: 14,10 is 14.1);
/// before iOS 26 none.
pub fn has_txm(product: &str, os: &str) -> bool {
    let Some(major) = os.split('.').next().and_then(|m| m.trim().parse::<u32>().ok()) else { return false };
    if major >= 27 {
        return !matches!(product, "iPad8,11" | "iPad8,12");
    }
    let (kind, rest) = if let Some(r) = product.strip_prefix("iPhone") { ("iPhone", r) }
                       else if let Some(r) = product.strip_prefix("iPad") { ("iPad", r) }
                       else { return false };
    let Some((a, b)) = rest.split_once(',') else { return false };
    let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) else { return false };
    if major < 26 {
        return false;
    }
    let version = a as f64 + b as f64 / 10f64.powi(b.to_string().len() as i32);
    version >= if kind == "iPad" { 14.5 } else { 14.2 }
}

/// The script for an app, as iLoader X resolves its JIT modes: without TXM
/// attach and detach whatever was picked (being debugged is all an app needs
/// there); else the user's pick (`chosen`; "detach", a pick of earlier
/// versions, reads as Auto, as it gives no JIT memory on TXM), else
/// StikDebug's lists by bundle ID (LiveContainer and its copies) and by name
/// (LiveContainer included: it hands its apps StikDebug's universal.js), else
/// what siboot X found in the app's code when it signed it (`requests`,
/// codesign::jit_requests: legacy only when it asks for legacy alone), else
/// universal, the calls apps written for iOS 26 make. `facts` (ProductType,
/// OSVersion) None: no connection yet, as with TXM.
pub fn choose(name: &str, bundle_id: &str, requests: &[String], facts: Option<(&str, &str)>, chosen: Option<&str>)
    -> &'static str
{
    if let Some((product, os)) = facts {
        if !has_txm(product, os) {
            return DETACH;
        }
    }
    if let Some(c) = chosen.and_then(|c| SCRIPTS.iter().find(|s| **s == c)).filter(|c| **c != DETACH) {
        return c;
    }
    let lower = bundle_id.to_lowercase();
    if SERVED_HOSTS.iter().any(|h| lower.starts_with(h)) {
        return UNIVERSAL_JS;
    }
    let name = plain(name);
    for (script, names) in ASSIGNED {
        if names.iter().any(|n| plain(n) == name) {
            return script;
        }
    }
    let asks = |s: &str| requests.iter().any(|r| r == s);
    if asks(LEGACY_JS) && !asks(UNIVERSAL_JS) { LEGACY_JS } else { UNIVERSAL_JS }
}

/// How serving ended.
#[derive(Debug, PartialEq, Eq)]
enum Served {
    Detached,
    /// The app quit meanwhile.
    Ended,
    /// The app ended with exit status 45, as LiveContainer does to relaunch
    /// itself into an app: the new copy is looked for.
    Relaunched,
}

/// What PT_DENY_ATTACH ends a debugged process with: LiveContainer relaunches
/// itself that way to open an app (LCSharedUtils launchToGuestApp), and the
/// copy iOS opens would run the app without a debugger.
const RELAUNCH_STATUS: u8 = 45;
/// iLoader X's limits: relaunches followed per session, and how long the new
/// copy is looked for (every 30 ms).
const LARGEST_RELAUNCHES: u32 = 8;
const RELAUNCH_WAIT: Duration = Duration::from_secs(4);
/// How often LiveContainer's multitask windows are looked for.
const MULTITASK_INTERVAL: Duration = Duration::from_millis(250);

/// What Universal answers the legacy call (`brk #0x69`) with, as StikDebug's
/// universal script and iLoader X do: an error in x0, so an app that makes
/// both (LiveContainer 3.8 and the apps it opens) moves on to the universal
/// calls, the debugger still attached.
const LEGACY_REFUSED: u64 = 0xE000_0069;
/// iLoader X's limit on a region (anything larger is not one).
const LARGEST_REGION: u64 = 32 << 30;

/// A register of the stopped thread: from the stop when it came with it,
/// else read (`p`), as iLoader X does.
async fn reg(gdb: &mut Gdb, stop: &str, number: &str, tid: &str) -> Result<Option<u64>, String> {
    if let Some(v) = register(stop, number) {
        return Ok(Some(v));
    }
    let n = u32::from_str_radix(number, 16).unwrap_or(0);
    let answer = gdb.command(&format!("p{n:x};thread:{tid};")).await?;
    let Ok(bytes) = hex::decode(answer.get(..16).unwrap_or("")) else { return Ok(None) };
    Ok(bytes.try_into().ok().map(u64::from_le_bytes))
}

/// Whether a stop's signal is a debugger's own (none, SIGINT, SIGSTOP): the
/// app is resumed without it, as iLoader X does; any other goes back to it.
fn debugger_signal(stop: &str) -> bool {
    matches!(stop.get(1..3), Some("00") | Some("02") | Some("11"))
}

/// Answers the app's JIT requests until `script` lets go, as iLoader X 1.6
/// does. Universal (universal.js): `brk #0xf00d` with the call in x16 (0
/// lets go, 1 a region, allocated by debugserver when x0 is 0), the legacy
/// call given its region when it names one (a legacy app inside
/// LiveContainer), else answered with an error (`LEGACY_REFUSED`), the
/// debugger kept either way.
/// Legacy (legacy.js, maciOS.js): `brk #0x69` regions, letting go after one
/// (maciOS: three). Geode: `#0x69` regions (64 KB when x1 is 0), `#0x70`
/// copies, `#0x71` lets go. Every script answers the universal calls too.
/// Anything else that stops the app goes back to it, as without a debugger
/// (a brk of its own included: kept, it would trap again at once, forever).
async fn serve(gdb: &mut Gdb, script: &str) -> Result<Served, String> {
    let mut left: Option<u32> = match script { LEGACY_JS => Some(1), MACIOS_JS => Some(3), _ => None };
    let mut stop = gdb.resume("c").await?;
    let mut unreadable = 0;
    loop {
        let Some(tid) = thread_of(&stop).map(str::to_string).filter(|_| stop.starts_with('T')) else {
            if exit_status(&stop) == Some(RELAUNCH_STATUS) {
                return Ok(Served::Relaunched);
            }
            if stop.starts_with('W') || stop.starts_with('X') {
                logf!("jit: the app ended ({stop})");
                return Ok(Served::Ended);
            }
            unreadable += 1;
            if unreadable >= 5 {
                return Err(format!("debugserver kept answering {:?}", stop.chars().take(40).collect::<String>()));
            }
            logf!("jit: debugserver answered {:?}; continuing", stop.chars().take(40).collect::<String>());
            stop = gdb.resume("c").await?;
            continue;
        };
        unreadable = 0;
        let pass = |stop: &str, tid: &str| if debugger_signal(stop) { "c".to_string() }
            else { format!("vCont;S{}:{tid}", stop.get(1..3).unwrap_or("00")) };
        let Some(pc) = reg(gdb, &stop, "20", &tid).await? else {
            stop = gdb.resume(&pass(&stop, &tid)).await?;
            continue;
        };
        let word = gdb.command(&format!("m{pc:x},4")).await?;
        let insn = u32::from_le_bytes(hex::decode(word.get(..8).unwrap_or("")).ok()
            .and_then(|b| b.try_into().ok()).unwrap_or([0; 4]));
        let immediate = (insn >> 5) & 0xFFFF;
        let ours = matches!(immediate, UNIVERSAL_BRK | LEGACY_BRK | SCRIPT_BRK)
            || (script == GEODE_JS && matches!(immediate, COPY_BRK | LET_GO_BRK));
        if insn & 0xFFE0_001F != 0xD420_0000 || !ours {
            // The stop's own reply is the next stop: none is lost (a signal
            // sent to a thread included).
            stop = gdb.resume(&pass(&stop, &tid)).await?;
            continue;
        }
        let mut r = [0u64; 4];
        for (i, n) in ["00", "01", "02", "10"].into_iter().enumerate() {
            r[i] = reg(gdb, &stop, n, &tid).await?.unwrap_or(if n == "10" { u64::MAX } else { 0 });
        }
        let [x0, x1, x2, x16] = r;
        // Moves the thread past the brk.
        gdb.command(&format!("P20={};thread:{tid};", le_hex(pc + 4))).await?;
        match immediate {
            UNIVERSAL_BRK => match x16 {
                0 => return Ok(Served::Detached),
                1 if x0 != 0 || x1 != 0 => {
                    let mut page = x0;
                    if page == 0 {
                        let r = gdb.command(&format!("_M{x1:x},rx")).await?;
                        page = u64::from_str_radix(r.trim(), 16).ok().filter(|p| *p != 0 && !r.starts_with('E'))
                            .unwrap_or(0);
                        if page == 0 {
                            logf!("jit: debugserver couldn't allocate {x1} bytes ({r:?})");
                        }
                    }
                    if page != 0 {
                        prepare_region(gdb, page, x1).await?;
                        gdb.command(&format!("P0={};thread:{tid};", le_hex(page))).await?;
                    }
                }
                1 => {}
                2 => logf!("jit: the app sent a script for StikDebug's script engine: not run"),
                other => logf!("jit: JIT call {other} is unknown: skipped"),
            },
            LEGACY_BRK if script == UNIVERSAL_JS && x0 != 0 && x1 != 0 => {
                // A legacy app (inside LiveContainer): its region, and the
                // debugger stays, for the universal calls that may follow.
                prepare_region(gdb, x0, x1).await?;
            }
            LEGACY_BRK if script == UNIVERSAL_JS => {
                gdb.command(&format!("P0={};thread:{tid};", le_hex(LEGACY_REFUSED))).await?;
                logf!("jit: the app made the legacy JIT call (brk #0x69) with nothing to prepare, answered with \
                       an error as Universal does (it moves on to the universal calls)");
            }
            LEGACY_BRK => {
                let size = if x1 == 0 && script == GEODE_JS { 0x10000 } else { x1 };
                if x0 == 0 {
                    logf!("jit: the app asked for a region at address 0: skipped");
                } else {
                    prepare_region(gdb, x0, size).await?;
                }
                if let Some(n) = left.as_mut() {
                    *n -= 1;
                    if *n == 0 {
                        return Ok(Served::Detached);
                    }
                }
            }
            SCRIPT_BRK => logf!("jit: the app sent a script for StikDebug's script engine: not run"),
            COPY_BRK => copy_memory(gdb, x0, x1, x2).await?,
            _ => return Ok(Served::Detached),
        }
        stop = gdb.resume("c").await?;
    }
}

static SERVING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The apps attached now: (bundle id, pid, script).
static SERVED: std::sync::Mutex<Vec<(String, u64, &'static str)>> = std::sync::Mutex::new(Vec::new());

/// Notes `bundle_id` attached as `pid`, in place of the pid it had.
fn attached(bundle_id: &str, pid: u64, script: &'static str) {
    let mut list = SERVED.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|(id, ..)| id != bundle_id);
    list.push((bundle_id.into(), pid, script));
}

/// An app siboot X serves already, with this script, is only brought to the
/// front (iLoader X's Enable JIT): started again it would lose what it was
/// doing. Whether that's the one; LiveContainer isn't, as it's started for
/// the app inside it.
pub async fn bring_back(session: &Session, bundle_id: &str, name: &str, script: &'static str) -> bool {
    let pid = SERVED.lock().unwrap_or_else(|e| e.into_inner()).iter()
        .find(|(id, _, s)| id == bundle_id && *s == script).map(|(_, pid, _)| *pid);
    let Some(pid) = pid.filter(|_| !is_live_container(bundle_id)) else { return false };
    let opened = async { AppService::open(session).await?.launch(bundle_id, false, &[], false).await }.await;
    match opened {
        Ok(now) if now == pid => {
            logf!("jit: {name} is served already; brought to the front");
            true
        }
        Ok(_) => {
            logf!("jit: {name} had quit; starting it again");
            false
        }
        Err(e) => {
            logf!("jit: {name} wasn't brought back ({e}); starting it again");
            false
        }
    }
}

/// How many apps siboot X serves now (`sibootx openjit` waits for them
/// before it ends).
pub fn serving() -> usize {
    SERVING.load(std::sync::atomic::Ordering::SeqCst)
}

/// LiveContainer and its copies (com.kdt.livecontainer2, 3): kept attached,
/// it relaunches itself into apps and opens them in multitask windows.
fn is_live_container(bundle_id: &str) -> bool {
    SERVED_HOSTS.iter().any(|h| bundle_id.to_lowercase().starts_with(h))
}

/// The `.app` folder a path is in, with the slash: CoreDevice gives the
/// executable in it (`…/LiveContainer.app/LiveContainer`) or the bundle.
fn app_folder(path: &str) -> Option<String> {
    if path.ends_with(".app") {
        return Some(format!("{path}/"));
    }
    if path.ends_with(".app/") {
        return Some(path.to_string());
    }
    path.rfind(".app/").map(|i| path[..i + 5].to_string())
}

/// A process of LiveContainer's own extensions (the multitask windows'
/// LiveProcess, `…/LiveContainer.app/PlugIns/LiveProcess.appex/…`), not
/// LiveContainer itself; by name when the path does not tell.
fn is_multitask_window(process: &Process, folder: Option<&str>) -> bool {
    folder.is_some_and(|f| process.path.strip_prefix(f).is_some_and(|rest| rest.contains(".appex")))
        || process.name().starts_with("LiveProcess")
}

/// Serves on the app's own tunnel (`own`), with what StikDebug keeps for a
/// debug session: the device's heartbeat answered. An app attached as it
/// was launched (`follow`) is followed through its relaunches, as iLoader X
/// does: LiveContainer ends with exit status 45 to reopen itself into an
/// app, and the new copy (same path, a new pid, looked for every 30 ms for 4
/// s, 8 times at most) is attached to over a spare debugserver connection,
/// opened beforehand so no time is lost. While LiveContainer is served, the
/// apps it opens in multitask windows are attached to and served too.
async fn serve_on(own: std::sync::Arc<Session>, mut gdb: Gdb, script: &'static str, name: String,
                  bundle_id: String, pid: u64, follow: bool) {
    // One heartbeat per tunnel: a multitask window shares LiveContainer's. On
    // the lockdown route lockdownd's answers already, and a second would end it.
    let beat = (follow && !own.on_lockdown).then(|| {
        let own = own.clone();
        crate::rt::spawn(async move {
            if let Err(e) = super::services::heartbeat(&own).await {
                logf!("jit: the debugger heartbeat ended ({e}); the debugger stays attached without it while \
                       the tunnel is up, as in iLoader X");
            }
        })
    });
    let main = std::rc::Rc::new(std::cell::Cell::new(pid));
    let mut apps = None;
    let mut process = None;
    let mut spare = None;
    if follow {
        match AppService::open(&own).await {
            Ok(mut a) => {
                process = a.processes().await.ok()
                    .and_then(|l| l.into_iter().find(|p| p.pid == pid && !p.path.is_empty()));
                apps = Some(a);
            }
            Err(e) => logf!("jit: no process list ({e}): a relaunch of {name} is not followed"),
        }
        if process.is_some() {
            spare = Gdb::open(&own).await.map_err(|e| logf!("jit: no spare debugger connection ({e})")).ok();
        }
    }
    let watcher = (follow && is_live_container(&bundle_id))
        .then(|| crate::rt::spawn(watch_multitask(own.clone(), main.clone(), name.clone(), bundle_id.clone())));
    let mut relaunches = 0;
    loop {
        match serve(&mut gdb, script).await {
            Ok(Served::Relaunched) if process.is_some() && relaunches < LARGEST_RELAUNCHES => {
                let (Some(old), Some(list)) = (process.take(), apps.as_mut()) else { break };
                match follow_relaunch(list, &old, spare.take(), &own, &name).await {
                    Ok(Some((next, found))) => {
                        relaunches += 1;
                        gdb = next;
                        main.set(found.pid);
                        attached(&bundle_id, found.pid, script);
                        process = Some(found);
                        spare = Gdb::open(&own).await.ok();
                    }
                    Ok(None) => break,
                    Err(e) => {
                        logf!("jit: following {name} failed: {e}");
                        break;
                    }
                }
            }
            Ok(how) => {
                if how == Served::Detached {
                    let _ = crate::rt::time::timeout(Duration::from_secs(20), gdb.command("D")).await;
                }
                logf!("jit: {name} {}", match how { Served::Detached => "detached", _ => "ended" });
                break;
            }
            // The tunnel went (iSH stopped, the device locked and slept): the app
            // runs on with what it was given.
            Err(e) => {
                logf!("jit: serving {name} ended: {e}");
                break;
            }
        }
    }
    if follow {
        SERVED.lock().unwrap_or_else(|e| e.into_inner()).retain(|(id, pid, _)| *id != bundle_id || *pid != main.get());
    }
    if let Some(w) = watcher {
        w.abort();
    }
    if let Some(b) = beat {
        b.abort();
    }
    SERVING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
}

/// The copy of the app that started after `old` ended (same path, another
/// pid), attached to over `spare` (or a new connection: the old one may
/// close with the process it served). None when none started in time.
async fn follow_relaunch(apps: &mut AppService, old: &Process, spare: Option<Gdb>, own: &Session, name: &str)
    -> Result<Option<(Gdb, Process)>, String>
{
    logf!("jit: {name} relaunched itself to open an app (exit status 45); looking for the new copy");
    let started = std::time::Instant::now();
    let mut gdb = match spare {
        Some(g) => g,
        None => Gdb::open(own).await?,
    };
    let found = loop {
        if let Some(p) = apps.processes().await?.into_iter().find(|p| p.pid != old.pid && p.path == old.path) {
            break p;
        }
        if started.elapsed() >= RELAUNCH_WAIT {
            logf!("jit: no new copy of {name} started within {} s", RELAUNCH_WAIT.as_secs());
            return Ok(None);
        }
        crate::rt::time::sleep(Duration::from_millis(30)).await;
    };
    gdb.attach(found.pid).await?;
    logf!("jit: attached to the new copy of {name} (pid {}) {:.2} s after the old one ended",
          found.pid, started.elapsed().as_secs_f64());
    Ok(Some((gdb, found)))
}

/// LiveContainer's multitask windows (its LiveProcess extension, a process
/// per window): new ones are attached to by pid and served the universal
/// calls on a task of their own, as iLoader X does. What already runs when
/// the watch starts is not a window opened from now on.
async fn watch_multitask(own: std::sync::Arc<Session>, main: std::rc::Rc<std::cell::Cell<u64>>, name: String,
                         bundle_id: String) {
    let mut apps = match AppService::open(&own).await {
        Ok(a) => a,
        Err(e) => {
            logf!("jit: couldn't watch LiveContainer's multitask windows ({e})");
            return;
        }
    };
    logf!("jit: watching for apps {name} opens in multitask windows");
    let mut seen: Option<std::collections::HashSet<u64>> = None;
    let (mut folder, mut folder_pid) = (None::<String>, 0);
    loop {
        if let Ok(list) = apps.processes().await {
            let seen = seen.get_or_insert_with(|| list.iter().map(|p| p.pid).collect());
            let m = main.get();
            if m != folder_pid {
                if let Some(p) = list.iter().find(|p| p.pid == m) {
                    folder = app_folder(&p.path);
                    folder_pid = m;
                    logf!("jit: {name} runs from {:?}; multitask windows are looked for in {:?}", p.path, folder);
                }
            }
            for p in list {
                if !seen.insert(p.pid) || p.pid == m || !is_multitask_window(&p, folder.as_deref()) {
                    continue;
                }
                logf!("jit: {name} opened an app in a multitask window (pid {}, {}); attaching to it", p.pid, p.path);
                let (own, window) = (own.clone(), format!("{name} multitask window (pid {})", p.pid));
                let bundle_id = bundle_id.clone();
                SERVING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                crate::rt::spawn(async move {
                    let attached = async {
                        let mut gdb = Gdb::open(&own).await?;
                        gdb.attach(p.pid).await?;
                        Ok::<Gdb, String>(gdb)
                    }.await;
                    match attached {
                        Ok(gdb) => {
                            let serving: std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> =
                                Box::pin(serve_on(own, gdb, UNIVERSAL_JS, window, bundle_id, p.pid, false));
                            serving.await;
                        }
                        Err(e) => {
                            logf!("jit: {window}: {e}");
                            SERVING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                });
            }
        }
        crate::rt::time::sleep(MULTITASK_INTERVAL).await;
    }
}

/// Enables JIT for `bundle_id` (`name`: its display name) with `script`
/// (`choose`) and starts it with `arguments` (an app inside LiveContainer:
/// LiveContainer with `-selected` and the app's folder, lcapps.rs). A served app is served on a task of its own and
/// its own tunnel (`own`, as StikDebug's debug sessions have): siboot X's
/// tasks may close theirs meanwhile. The task ends once the app runs.
pub async fn enable(session: &Session, own: Option<std::sync::Arc<Session>>, bundle_id: &str, name: &str,
                    script: &'static str, arguments: &[String], progress: &dyn Fn(String)) -> Result<String, String> {
    logf!("jit: {bundle_id} with {script}");
    let served = script != DETACH;
    let on: &Session = own.as_deref().unwrap_or(session);
    progress(format!("Starting {name}"));
    // An app that is only attached and detached starts running: one started
    // stopped stayed frozen after the detach (owner: JITProbe hung).
    let pid = AppService::open(on).await?.launch(bundle_id, served, arguments, true).await?;
    logf!("jit: {bundle_id} launched as pid {pid}");
    progress("Attaching the debugger".into());
    let mut gdb = Gdb::open(on).await?;
    gdb.attach(pid).await?;
    match own.filter(|_| served) {
        None => {
            // All JIT takes without TXM (StikDebug runs no script there): the
            // app is marked as debugged and makes its pages itself.
            let _ = crate::rt::time::timeout(Duration::from_secs(20), gdb.command("D")).await;
            Ok(format!("{name} started with JIT."))
        }
        Some(own) => {
            SERVING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            attached(bundle_id, pid, script);
            crate::rt::spawn(serve_on(own, gdb, script, name.to_string(), bundle_id.to_string(), pid, true));
            Ok(format!("{name} started with JIT. Keep {} open in the background.", crate::rootshell::HOST))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a disk image the manifest signs is kept: one cut short, or
    /// another's, is downloaded again.
    #[test]
    fn a_kept_disk_image_is_the_manifests() {
        use sha2::Digest;
        let _home = crate::state::test_home();
        let dir = state::path(PERSONALIZED_DDI.dir);
        std::fs::create_dir_all(&dir).unwrap();
        let item = |b: &[u8]| Value::Dictionary(Dictionary::from_iter([("Digest", Value::Data(sha2::Sha384::digest(b).to_vec()))]));
        let manifest = Dictionary::from_iter([("BuildIdentities", Value::Array(vec![Value::Dictionary(Dictionary::from_iter([
            ("Manifest", Value::Dictionary(Dictionary::from_iter([("PersonalizedDMG", item(b"image")),
                                                                  ("LoadableTrustCache", item(b"trust"))])))]))]))]);
        let wanted = personalized_wanted(&manifest).unwrap();
        for (name, data) in [("BuildManifest.plist", crate::pairing::record::plist_xml(&manifest)),
                             ("Image.dmg", b"image".to_vec()), ("Image.dmg.trustcache", b"trust".to_vec())] {
            std::fs::write(dir.join(name), data).unwrap();
        }
        let (_, got) = crate::rt::block_on(files(PERSONALIZED_DDI, personalized_wanted)).unwrap();
        assert_eq!(got, [b"image", b"trust"]);
        std::fs::write(dir.join("Image.dmg"), b"ima").unwrap();
        assert!(kept(PERSONALIZED_DDI, "Image.dmg", &wanted[0].1).is_none());
        assert!(kept(PERSONALIZED_DDI, "Image.dmg", &vec![]).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A personalized image's manifest as Xcode's has it (two builds, rules on the trust cache).
    fn manifest() -> Dictionary {
        let v: Value = plist::from_bytes(br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>BuildIdentities</key><array>
 <dict><key>ApBoardID</key><string>0x08</string><key>ApChipID</key><string>0x8101</string><key>Manifest</key><dict/></dict>
 <dict><key>ApBoardID</key><string>0x0C</string><key>ApChipID</key><string>0x8101</string><key>Manifest</key><dict>
  <key>LoadableTrustCache</key><dict><key>Digest</key><data>AQ==</data><key>Trusted</key><true/><key>Info</key><dict>
   <key>RestoreRequestRules</key><array>
    <dict><key>Conditions</key><dict><key>ApRawProductionMode</key><true/></dict>
          <key>Actions</key><dict><key>EPRO</key><true/><key>ESEC</key><integer>255</integer></dict></dict>
    <dict><key>Conditions</key><dict><key>ApInRomDFU</key><true/></dict>
          <key>Actions</key><dict><key>EKEY</key><true/></dict></dict>
   </array></dict></dict>
  <key>PersonalizedDMG</key><dict><key>Digest</key><data>Ag==</data><key>Trusted</key><true/><key>Info</key><dict><key>Path</key><string>Image.dmg</string></dict></dict>
  <key>NoDigest</key><dict><key>Trusted</key><true/><key>Info</key><dict/></dict>
  <key>Untrusted</key><dict><key>Digest</key><data>Aw==</data><key>Trusted</key><false/><key>Info</key><dict/></dict>
  <key>NoInfo</key><dict><key>Digest</key><data>BA==</data><key>Trusted</key><true/></dict>
 </dict></dict>
</array></dict></plist>"#).unwrap();
        v.into_dictionary().unwrap()
    }

    /// The TSS request for the personalized image's ticket (siboot 2.4.0,
    /// idevice's get_manifest_from_tss): this board and chip's build, its
    /// trusted entries with digests, the rules applied.
    #[test]
    fn the_personalized_tss_request() {
        let mut ids = Dictionary::new();
        for (k, v) in [("BoardId", 12u64), ("ChipID", 0x8101), ("Ap,Foo", 3), ("Other", 1)] {
            ids.insert(k.into(), Value::Integer(v.into()));
        }
        let req = personalized_request(&manifest(), &ids, 0x1A2B3C4D5E, &[5; 20]).unwrap();
        let int = |k: &str| req.get(k).and_then(Value::as_unsigned_integer);
        assert_eq!((int("ApBoardID"), int("ApChipID"), int("ApECID")), (Some(12), Some(0x8101), Some(0x1A2B3C4D5E)));
        assert_eq!((int("Ap,Foo"), req.contains_key("Other")), (Some(3), false));
        assert_eq!(req.get("ApNonce").and_then(Value::as_data), Some(&[5u8; 20][..]));
        assert_eq!(req.get("SepNonce").and_then(Value::as_data), Some(&[0u8; 20][..]));
        assert_eq!(req.get("@ApImg4Ticket").and_then(Value::as_boolean), Some(true));
        let entry = |k: &str| req.get(k).and_then(Value::as_dictionary).cloned().unwrap();
        let trust = entry("LoadableTrustCache");
        assert_eq!(trust.get("Digest").and_then(Value::as_data), Some(&[1u8][..]));
        assert_eq!((trust.get("EPRO").and_then(Value::as_boolean), trust.contains_key("ESEC"), trust.contains_key("EKEY")),
                   (Some(true), false, false));
        assert!(!trust.contains_key("Info"));
        let dmg = entry("PersonalizedDMG");
        assert_eq!((dmg.get("Digest").and_then(Value::as_data), dmg.get("EPRO").and_then(Value::as_boolean)),
                   (Some(&[2u8][..]), Some(true)));
        assert_eq!(entry("NoDigest").get("Digest").and_then(Value::as_data), Some(&[][..]));
        assert!(!req.contains_key("Untrusted") && !req.contains_key("NoInfo"));
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &Value::Dictionary(req)).unwrap();
        let mut other = Dictionary::new();
        other.insert("BoardId".into(), Value::Integer(1.into()));
        other.insert("ChipID".into(), Value::Integer(2.into()));
        assert!(personalized_request(&manifest(), &other, 1, &[]).unwrap_err().contains("no build for this device"));
        assert!(personalized_request(&manifest(), &Dictionary::new(), 1, &[]).is_err());
        assert!(ddi_urls("Image.dmg", PERSONALIZED_DDI).iter()
            .any(|u| u.ends_with("/PersonalizedImages/Xcode_iOS_DDI_Personalized/Image.dmg")));
    }

    /// siboot 2.1.1: GitHub first, then jsDelivr's copy of the same path.
    /// An app inside LiveContainer: LiveContainer launched with `-selected`
    /// and the app's folder; any other app with no arguments.
    #[test]
    fn the_launch_carries_the_arguments() {
        let args = |x: Xpc| match x.to_plist() {
            Value::Dictionary(d) => d["options"].as_dictionary().unwrap()["arguments"].as_array().unwrap()
                .iter().map(|v| v.as_string().unwrap().to_string()).collect::<Vec<_>>(),
            _ => panic!("not a dictionary"),
        };
        let lc = launch_input("com.kdt.livecontainer", true, &["-selected".into(), "Emu.app".into()], true).unwrap();
        assert_eq!(args(lc), ["-selected", "Emu.app"]);
        assert!(args(launch_input("com.example.app", false, &[], true).unwrap()).is_empty());
        // One served already is brought to the front, not started again.
        let restarts = |restart| {
            let x = format!("{:?}", launch_input("com.example.app", false, &[], restart).unwrap());
            x.contains("\"terminateExisting\", Bool(true)")
        };
        assert!(restarts(true) && !restarts(false));
        attached("a.b", 9, UNIVERSAL_JS);
        attached("a.b", 10, UNIVERSAL_JS);
        let mut list = SERVED.lock().unwrap();
        assert_eq!(list.iter().filter(|(id, ..)| id == "a.b").map(|(_, pid, _)| *pid).collect::<Vec<_>>(), [10]);
        list.clear();
    }

    #[test]
    fn disk_image_mirrors() {
        assert_eq!(ddi_urls("Image.dmg", CRYPTEX_DDI), [
            "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/Xcode_iOS_DDI_Cryptex/Image.dmg",
            "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main/PersonalizedImages/Xcode_iOS_DDI_Cryptex/Image.dmg",
        ]);
    }

    #[test]
    fn stop_reply_registers() {
        let stop = "T05thread:1a2b;name:main;00:0100000000000000;01:0040000000000000;10:0100000000000000;20:f0debc9a78563412;";
        assert_eq!(register(stop, "00"), Some(1));
        assert_eq!(register(stop, "01"), Some(0x4000));
        assert_eq!(register(stop, "10"), Some(1));
        assert_eq!(register(stop, "20"), Some(0x1234_5678_9abc_def0));
        assert_eq!(thread_of(stop), Some("1a2b"));
        assert_eq!(le_hex(0x1234), "3412000000000000");
    }

    #[test]
    fn scripts_follow_stikdebug_assignments() {
        let txm = Some(("iPhone17,1", "26.1"));
        assert_eq!(choose("MeloNX", "a.b", &[], txm, None), UNIVERSAL_JS);
        assert_eq!(choose("MeloCafé", "a.b", &[], txm, None), UNIVERSAL_JS);
        assert_eq!(choose("UTM", "a.b", &[], txm, None), LEGACY_JS);
        assert_eq!(choose("Geode", "a.b", &[], txm, None), GEODE_JS);
        assert_eq!(choose("maciOS", "a.b", &[], txm, None), MACIOS_JS);
        // Unknown apps on TXM make the universal calls (iLoader X's Auto).
        assert_eq!(choose("Delta", "a.b", &[], txm, None), UNIVERSAL_JS);
        assert_eq!(choose("Delta", "a.b", &["legacy".into()], txm, None), LEGACY_JS);
        assert_eq!(choose("Delta", "a.b", &["legacy".into(), "universal".into()], None, None), UNIVERSAL_JS);
        assert_eq!(choose("X", "com.kdt.LiveContainer2.T", &[], txm, None), UNIVERSAL_JS);
        assert_eq!(choose("LiveContainer", "z.y", &[], txm, None), UNIVERSAL_JS);
        // Without TXM, attach and detach is all it takes, whatever was picked.
        assert_eq!(choose("MeloNX", "a.b", &[], Some(("iPhone12,1", "26.1")), None), DETACH);
        assert_eq!(choose("MeloNX", "a.b", &[], Some(("iPhone17,1", "18.5")), None), DETACH);
        assert_eq!(choose("UTM", "a.b", &[], Some(("iPhone17,1", "18.5")), Some("geode")), DETACH);
        assert_eq!(choose("Delta", "a.b", &[], txm, Some("geode")), GEODE_JS);
        assert_eq!(choose("Delta", "a.b", &[], txm, Some("nonsense")), UNIVERSAL_JS);
        // A "detach" saved by an earlier version reads as Auto.
        assert_eq!(choose("UTM", "a.b", &[], txm, Some("detach")), LEGACY_JS);
    }

    #[test]
    fn processes_and_stops_as_iloader_x_reads_them() {
        let mut token = Dictionary::new();
        token.insert("processIdentifier".into(), Value::Integer(512.into()));
        let mut url = Dictionary::new();
        url.insert("relative".into(), "file:///private/var/containers/Bundle/Application/X/LiveContainer.app/LiveContainer".into());
        token.insert("executableURL".into(), Value::Dictionary(url));
        let mut window = Dictionary::new();
        window.insert("processIdentifier".into(), Value::Integer(600.into()));
        window.insert("executableURL".into(), "file:///private/var/containers/Bundle/Application/X/LiveContainer.app/PlugIns/LiveProcess.appex/Live%20Process".into());
        let mut output = Dictionary::new();
        output.insert("processTokens".into(), Value::Array(vec![Value::Dictionary(token), Value::Dictionary(window)]));
        let list = parse_processes(&output);
        assert_eq!(list[0].pid, 512);
        assert_eq!(list[0].name(), "LiveContainer");
        assert_eq!(list[1].name(), "Live Process");
        let folder = app_folder(&list[0].path);
        assert_eq!(folder.as_deref(), Some("/private/var/containers/Bundle/Application/X/LiveContainer.app/"));
        assert!(is_multitask_window(&list[1], folder.as_deref()));
        assert!(!is_multitask_window(&list[0], folder.as_deref()));
        assert!(is_multitask_window(&Process { pid: 1, path: "/x/LiveProcess".into() }, None));
        assert!(!is_multitask_window(&Process { pid: 1, path: "/y/Other.app/PlugIns/W.appex/W".into() }, folder.as_deref()));
        assert_eq!(exit_status("W2d"), Some(45));
        assert_eq!(exit_status("W2d;process:1f3"), Some(45));
        assert_eq!(exit_status("W00"), Some(0));
        assert_eq!(exit_status("T05"), None);
        assert!(is_output("O48656c6c6f"));
        assert!(!is_output("OK"));
        assert!(is_live_container("com.kdt.LiveContainer2.ABCDE"));
        assert!(!is_live_container("com.example.app"));
    }

    #[test]
    fn txm_as_stikdebug_reads_it() {
        assert!(has_txm("iPhone14,2", "26.0"));
        assert!(!has_txm("iPhone14,10", "26.0")); // 14.1
        assert!(!has_txm("iPhone13,4", "26.2"));
        assert!(has_txm("iPad14,5", "26.0"));
        assert!(!has_txm("iPad14,3", "26.0"));
        assert!(has_txm("iPhone11,2", "27.0"));
        assert!(!has_txm("iPad8,11", "27.1"));
        assert!(!has_txm("iPhone17,1", "18.6"));
        assert!(!has_txm("iPhone17,1", ""));
    }

    /// debugserver as a served app's: scripted stops for each "c" or
    /// "vCont", one instruction per pc, every packet kept.
    struct FakeServer {
        stops: std::collections::VecDeque<String>,
        code: std::collections::HashMap<u64, u32>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl FakeServer {
        fn answer(&mut self, got: &mut Vec<u8>) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let Some(start) = got.iter().position(|b| *b == b'$') else { got.clear(); break };
                let Some(end) = got[start..].iter().position(|b| *b == b'#').map(|e| start + e) else { break };
                if got.len() < end + 3 {
                    break;
                }
                let packet = String::from_utf8_lossy(&got[start + 1..end]).into_owned();
                got.drain(..end + 3);
                self.sent.borrow_mut().push(packet.clone());
                let reply = if packet == "c" || packet.starts_with("vCont") {
                    let mut next = self.stops.pop_front().unwrap_or_else(|| "W00".into());
                    // What the app prints goes out ahead of its stop.
                    while is_output(&next) {
                        let sum = next.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                        out.extend(format!("${next}#{sum:02x}").into_bytes());
                        next = self.stops.pop_front().unwrap_or_else(|| "W00".into());
                    }
                    next
                } else if let Some(m) = packet.strip_prefix('m') {
                    let at = u64::from_str_radix(m.split(',').next().unwrap(), 16).unwrap();
                    hex::encode(self.code.get(&at).copied().unwrap_or(0).to_le_bytes())
                } else if packet.starts_with("_M") {
                    "7000000000".into()
                } else {
                    "OK".into()
                };
                let sum = reply.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                out.extend(format!("${reply}#{sum:02x}").into_bytes());
            }
            out
        }
    }

    fn stop(pc: u64, x0: u64, x1: u64, x16: u64, sig: &str) -> String {
        format!("T{sig}thread:1a;00:{};01:{};10:{};20:{};", le_hex(x0), le_hex(x1), le_hex(x16), le_hex(pc))
    }

    fn brk(imm: u32) -> u32 {
        0xD420_0000 | (imm << 5)
    }

    fn served(stops: Vec<String>, code: &[(u64, u32)], script: &'static str) -> (Served, Vec<String>) {
        crate::rt::block_on(async move {
            let (stack, link_rx) = super::super::tcp::Stack::start("fd00::2".parse().unwrap(),
                                                                   "fd00::1".parse().unwrap(), 16000);
            let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let mut fake = FakeServer { stops: stops.into(), code: code.iter().copied().collect(), sent: sent.clone() };
            super::super::tcp::interop::serve(stack.clone(), link_rx, 5200, move |got| fake.answer(got));
            let mut gdb = Gdb { conn: stack.connect(5200).await.expect("connect"), ack: false };
            let how = serve(&mut gdb, script).await.unwrap();
            let sent = sent.borrow().clone();
            (how, sent)
        })
    }

    /// LiveContainer 3.8 (and the app it relaunches into) makes the legacy
    /// call first: Universal answers it with an error and stays attached,
    /// as iLoader X does, and the universal calls that follow are served.
    #[test]
    fn universal_refuses_the_legacy_call_and_stays() {
        let (how, sent) = served(vec![
            stop(0x100, 0x1_08c4_0068, 0, 0, "05"),        // brk #0x69, nothing to prepare
            "O48690a".into(),                               // what the app prints
            stop(0x200, 0, 0x8000, 1, "05"),                // a region, allocated by debugserver
            stop(0x300, 0, 0, 0, "11"),                     // SIGSTOP: resumed, not passed on
            stop(0x400, 0, 0, 0, "0b"),                     // a signal of the app's own
            stop(0x500, 0, 0, 0, "05"),                     // detach
        ], &[(0x100, brk(0x69)), (0x200, brk(0xF00D)), (0x300, 0xD503_201F), (0x400, 0xD503_201F),
             (0x500, brk(0xF00D))], UNIVERSAL_JS);
        assert_eq!(how, Served::Detached);
        assert!(sent.contains(&format!("P0={};thread:1a;", le_hex(LEGACY_REFUSED))), "{sent:?}");
        assert!(!sent.iter().any(|p| p.starts_with("M108c4")), "nothing written for the legacy call");
        assert!(sent.contains(&"_M8000,rx".to_string()));
        assert!(sent.contains(&"M7000000000,1:69".to_string()));
        assert!(sent.contains(&format!("P0={};thread:1a;", le_hex(0x70_0000_0000))));
        assert!(!sent.contains(&"vCont;S11:1a".to_string()), "SIGSTOP is the debugger's own");
        assert!(sent.contains(&"vCont;S0b:1a".to_string()));
    }

    #[test]
    fn a_legacy_app_inside_livecontainer_gets_its_region() {
        let (how, sent) = served(vec![stop(0x100, 0x500_0000, 0x8000, 0, "05"), stop(0x200, 0, 0, 0, "05")],
                                 &[(0x100, brk(0x69)), (0x200, brk(0xF00D))], UNIVERSAL_JS);
        assert_eq!(how, Served::Detached);
        assert!(sent.contains(&"M5004000,1:69".to_string()));
        assert!(!sent.iter().any(|p| p.starts_with("P0=")), "no error for a real request");
    }

    #[test]
    fn legacy_prepares_its_region_then_lets_go() {
        let (how, sent) = served(vec![stop(0x100, 0x9000000, 0x4000, 0, "05")], &[(0x100, brk(0x69))], LEGACY_JS);
        assert_eq!(how, Served::Detached);
        assert!(sent.contains(&"M9000000,1:69".to_string()));
        let (how, _) = served(vec!["W2d".into()], &[], UNIVERSAL_JS);
        assert_eq!(how, Served::Relaunched);
    }
}
