//! JIT for apps signed with get-task-allow (every app siboot X installs),
//! the way StikDebug does it over the same pairing and LocalDevVPN:
//!
//! 1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
//!    cryptexd (`com.apple.security.cryptexd.remote`) with a Cryptex1 ticket
//!    Apple's TSS signs for this device. The files come from
//!    doronz88/DeveloperDiskImage, as StikDebug downloads them.
//! 2. The app is launched stopped through CoreDevice's app service.
//! 3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there once the
//!    image is installed) attaches. Apps that ask for JIT pages the iOS 26
//!    way (`brk #0xf00d`, StikDebug's universal.js, or the older `brk #0x69`,
//!    legacy.js, Geode.js, maciOS.js) are served on a tunnel of their own,
//!    with the device's heartbeat answered, until they let go; without TXM
//!    (before iOS 26, older iPhones) the app is detached at once, which is
//!    all JIT needs there (BariStore 1.3.3, as StikDebug).
//!
//! Protocols read from jkcoxson/idevice (MIT): cryptexd, tss, core_device
//! app_service, debug_proxy. Script behaviour from StikDebug (AGPL), not code.

use plist::{Dictionary, Value};
use std::time::Duration;

use super::session::Session;
use super::tcp::TcpConn;
use super::xpc::{RemoteXpc, Xpc};
use crate::{logf, state};

const DDI_BASE: &str =
    "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/Xcode_iOS_DDI_Cryptex";
const TSS_URL: &str = "http://gs.apple.com/TSS/controller?action=2";
const CRYPTEXD: &str = "com.apple.security.cryptexd.remote";
const APP_SERVICE: &str = "com.apple.coredevice.appservice";
const DEBUG_PROXY: &str = "com.apple.internal.dt.remote.debugproxy";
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

pub async fn ddi_installed(session: &Session) -> Result<bool, String> {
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

/// How many bytes the disk image still needs to download (0 when it is
/// kept already): the manifest, then the size each payload's server gives.
pub async fn ddi_download_size() -> Result<u64, String> {
    let dir = state::path("ddi");
    let http = crate::http::shared();
    let manifest_path = dir.join("BuildManifest.plist");
    let manifest_bytes = match std::fs::read(&manifest_path) {
        Ok(b) if !b.is_empty() => b,
        _ => http.get(format!("{DDI_BASE}/BuildManifest.plist")).send().await.and_then(|r| r.error_for_status())
            .map_err(|e| format!("disk image: {e}"))?.bytes().await.map_err(|e| e.to_string())?.to_vec(),
    };
    let manifest: Dictionary = plist::from_bytes(&manifest_bytes).map_err(|e| format!("BuildManifest: {e}"))?;
    let identity = cryptex_identity(&manifest)?;
    let mut total = 0;
    for key in PAYLOADS {
        let Some(name) = manifest_entry(&identity, key).and_then(|e| get(e, "Info")).and_then(Value::as_dictionary)
            .and_then(|i| get(i, "Path")).and_then(Value::as_string) else { continue };
        if std::fs::metadata(dir.join(name)).is_ok_and(|m| m.len() > 0) {
            continue;
        }
        total += http.head(format!("{DDI_BASE}/{name}")).send().await.ok()
            .and_then(|r| r.content_length()).unwrap_or(0);
    }
    Ok(total)
}

/// Downloads (once, kept in ~/.sibootx/ddi) the manifest and its payloads.
async fn ddi_files(progress: &dyn Fn(String)) -> Result<(Dictionary, Vec<Vec<u8>>), String> {
    let dir = state::path("ddi");
    crate::rootshell::files::make_dirs(&dir).map_err(|e| e.to_string())?;
    let http = crate::http::shared();
    let fetch = |name: String| {
        let http = http.clone();
        let path = dir.join(&name);
        async move {
            if let Ok(bytes) = std::fs::read(&path) {
                if !bytes.is_empty() {
                    return Ok::<Vec<u8>, String>(bytes);
                }
            }
            let bytes = http.get(format!("{DDI_BASE}/{name}")).timeout(Duration::from_secs(900)).send().await
                .and_then(|r| r.error_for_status()).map_err(|e| format!("disk image download failed: {e}"))?
                .bytes().await.map_err(|e| format!("disk image download failed: {e}"))?.to_vec();
            std::fs::write(&path, &bytes).map_err(|e| e.to_string())?;
            Ok(bytes)
        }
    };
    progress("Downloading the developer disk image".into());
    let manifest: Dictionary = plist::from_bytes(&fetch("BuildManifest.plist".into()).await?)
        .map_err(|e| format!("BuildManifest: {e}"))?;
    let identity = cryptex_identity(&manifest)?;
    let mut payloads = Vec::new();
    for key in PAYLOADS {
        let name = manifest_entry(&identity, key).and_then(|e| get(e, "Info")).and_then(Value::as_dictionary)
            .and_then(|i| get(i, "Path")).and_then(Value::as_string)
            .ok_or(format!("the manifest names no file for {key}"))?;
        payloads.push(fetch(name.to_string()).await?);
    }
    Ok((identity, payloads))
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
    let body = crate::pairing::record::plist_xml(&req);
    let text = crate::http::shared().post(TSS_URL)
        .header("Cache-Control", "no-cache").header("Content-type", "text/xml; charset=\"utf-8\"")
        .header("User-Agent", "InetURL/1.0").body(body).timeout(Duration::from_secs(60)).send().await
        .map_err(|e| format!("Apple's signing server: {e}"))?.text().await.map_err(|e| e.to_string())?;
    let Some((_, plist_text)) = text.split_once("REQUEST_STRING=") else {
        let why = text.split("&REQUEST_STRING=").next().unwrap_or(&text).chars().take(200).collect::<String>();
        return Err(format!("Apple's signing server refused the disk image ({why})"));
    };
    let reply: Dictionary = plist::from_bytes(plist_text.as_bytes()).map_err(|e| format!("TSS answer: {e}"))?;
    reply.get("Cryptex1,Ticket").or_else(|| reply.get("ApImg4Ticket")).and_then(Value::as_data).map(<[u8]>::to_vec)
        .ok_or_else(|| "Apple's answer has no Cryptex1 ticket".into())
}

/// Installs the developer disk image unless it already is. True when it was
/// installed now (the RSD service list then needs a fresh session).
pub async fn ensure_ddi(session: &Session, progress: &dyn Fn(String)) -> Result<bool, String> {
    if ddi_installed(session).await? {
        return Ok(false);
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

// ------------------------------------------------------------- app service

/// Launches `bundle_id` stopped; returns its pid.
/// Launches the app, stopped at its first instruction when `stopped` (apps
/// served through brk must not run before the debugger is there).
async fn launch(session: &Session, bundle_id: &str, stopped: bool) -> Result<u64, String> {
    let mut x = RemoteXpc::connect(session.connect(&[APP_SERVICE]).await?).await?;
    let version = d(vec![
        ("originalComponentsCount", Xpc::Int(2)),
        ("components", Xpc::Array(vec![Xpc::Uint(629), Xpc::Uint(3)])),
        ("stringValue", Xpc::String("629.3".into())),
    ]);
    let mut empty_plist = Vec::new();
    plist::to_writer_xml(&mut empty_plist, &Value::Dictionary(Dictionary::new())).map_err(|e| e.to_string())?;
    let input = d(vec![
        ("applicationSpecifier", d(vec![("bundleIdentifier", d(vec![("_0", Xpc::String(bundle_id.into()))]))])),
        ("options", d(vec![
            ("arguments", Xpc::Array(vec![])),
            ("environmentVariables", d(vec![])),
            ("standardIOUsesPseudoterminals", Xpc::Bool(true)),
            ("startStopped", Xpc::Bool(stopped)),
            ("terminateExisting", Xpc::Bool(true)),
            ("user", d(vec![("active", Xpc::Bool(true))])),
            ("platformSpecificOptions", Xpc::Data(empty_plist)),
        ])),
        ("standardIOIdentifiers", d(vec![])),
    ]);
    let request = d(vec![
        ("CoreDevice.CoreDeviceDDIProtocolVersion", Xpc::Int(0)),
        ("CoreDevice.action", d(vec![])),
        ("CoreDevice.coreDeviceVersion", version),
        ("CoreDevice.deviceIdentifier", Xpc::String(uuid::Uuid::new_v4().to_string())),
        ("CoreDevice.featureIdentifier", Xpc::String("com.apple.coredevice.feature.launchapplication".into())),
        ("CoreDevice.input", input),
        ("CoreDevice.invocationIdentifier", Xpc::String(uuid::Uuid::new_v4().to_string())),
    ]);
    x.send(&request, true).await?;
    let reply = crate::rt::time::timeout(Duration::from_secs(60), x.recv()).await
        .map_err(|_| "the device did not answer the launch".to_string())??.to_plist();
    let reply = reply.into_dictionary().ok_or("the launch answer is not a dictionary")?;
    let Some(output) = reply.get("CoreDevice.output").and_then(Value::as_dictionary) else {
        return Err(format!("the device did not launch the app: {:?}", reply.get("CoreDevice.error")));
    };
    output.get("processToken").and_then(Value::as_dictionary).and_then(|t| t.get("processIdentifier"))
        .and_then(Value::as_unsigned_integer).ok_or_else(|| "the launch answer has no process id".into())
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
    let pages = size.div_ceil(PAGE);
    for batch in (0..pages).collect::<Vec<_>>().chunks(128) {
        let mut out = String::new();
        for p in batch {
            let packet = format!("M{:x},1:69", start + p * PAGE);
            let sum = packet.bytes().fold(0u8, |a, b| a.wrapping_add(b));
            out.push_str(&format!("${packet}#{sum:02x}"));
        }
        gdb.send_raw(out.as_bytes()).await?;
        for _ in batch {
            gdb.response().await?;
        }
    }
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
const ASSIGNED: [(&str, &[&str]); 4] = [
    (UNIVERSAL_JS, &UNIVERSAL),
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

/// The script for an app: the user's (`chosen`), else StikDebug's choice:
/// none without TXM, its lists by name, LiveContainer served; for apps it
/// does not list, what siboot X found in the app's code when it signed it
/// (`requests`, codesign::jit_requests), so that any app made to ask is
/// answered; else attach only. `facts` (ProductType, OSVersion) None: no
/// connection yet, as with TXM.
pub fn choose(name: &str, bundle_id: &str, requests: &[String], facts: Option<(&str, &str)>, chosen: Option<&str>)
    -> &'static str
{
    if let Some(c) = chosen.and_then(|c| SCRIPTS.iter().find(|s| **s == c)) {
        return c;
    }
    if let Some((product, os)) = facts {
        if !has_txm(product, os) {
            return DETACH;
        }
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
    [UNIVERSAL_JS, LEGACY_JS].into_iter().find(|s| requests.iter().any(|r| r == s)).unwrap_or(DETACH)
}

/// How serving ended.
#[derive(Debug, PartialEq, Eq)]
enum Served {
    Detached,
    /// The app quit meanwhile.
    Ended,
}

/// Answers the app's JIT requests until `script` lets go. Every script
/// answers a universal and a legacy request alike (an app's universal
/// request under legacy.js, a legacy app inside LiveContainer); what
/// differs is when it lets go, as StikDebug's scripts do: universal.js when
/// the app says so (and, as legacy.js, after a legacy request that came
/// first), legacy.js after one legacy request, maciOS.js after three,
/// Geode.js when Geode says so. Anything else that stops the app goes back
/// to it, as without a debugger (a brk of its own included: kept, it would
/// trap again at once, forever).
async fn serve(gdb: &mut Gdb, script: &str) -> Result<Served, String> {
    let mut left: Option<u32> = match script { LEGACY_JS => Some(1), MACIOS_JS => Some(3), _ => None };
    let mut universal = false;
    let mut stop = gdb.command("c").await?;
    loop {
        let (Some(tid), Some(pc)) = (thread_of(&stop).map(str::to_string), register(&stop, "20")) else {
            if stop.starts_with('W') || stop.starts_with('X') {
                return Ok(Served::Ended);
            }
            stop = gdb.command("c").await?;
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
            stop = gdb.command(&format!("vCont;S{}:{tid}", stop.get(1..3).unwrap_or("00"))).await?;
            continue;
        }
        let r = |n: &str| register(&stop, n).unwrap_or(0);
        let (x0, x1, x2, x16) = (r("00"), r("01"), r("02"), r("10"));
        // Moves the thread past the brk.
        gdb.command(&format!("P20={};thread:{tid};", le_hex(pc + 4))).await?;
        match immediate {
            UNIVERSAL_BRK => {
                universal = true;
                match x16 {
                    0 => return Ok(Served::Detached),
                    1 if x0 != 0 || x1 != 0 => {
                        let mut page = x0;
                        if page == 0 {
                            let r = gdb.command(&format!("_M{x1:x},rx")).await?;
                            page = u64::from_str_radix(r.trim(), 16).map_err(|_| format!("no RX memory: {r}"))?;
                        }
                        prepare_region(gdb, page, x1).await?;
                        gdb.command(&format!("P0={};thread:{tid};", le_hex(page))).await?;
                        logf!("jit: region ready at {page:#x} ({x1} bytes)");
                    }
                    1 => {}
                    2 => logf!("jit: the app sent a script for StikDebug's script engine: not run"),
                    other => logf!("jit: command {other} is unknown"),
                }
            }
            LEGACY_BRK => {
                let size = if x1 == 0 && script == GEODE_JS { 0x10000 } else { x1 };
                prepare_region(gdb, x0, size).await?;
                logf!("jit: legacy region ready at {x0:#x} ({size} bytes)");
                if let Some(n) = left.as_mut() {
                    *n -= 1;
                    if *n == 0 {
                        return Ok(Served::Detached);
                    }
                } else if script == UNIVERSAL_JS && !universal {
                    return Ok(Served::Detached);
                }
            }
            SCRIPT_BRK => logf!("jit: the app sent a script for StikDebug's script engine: not run"),
            COPY_BRK => copy_memory(gdb, x0, x1, x2).await?,
            _ => return Ok(Served::Detached),
        }
        stop = gdb.command("c").await?;
    }
}

static SERVING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many apps siboot X serves now (`sibootx openjit` waits for them
/// before it ends).
pub fn serving() -> usize {
    SERVING.load(std::sync::atomic::Ordering::SeqCst)
}

/// Serves on the app's own tunnel (`own`), with what StikDebug keeps for a
/// debug session: the device's heartbeat answered.
async fn serve_on(own: std::sync::Arc<Session>, mut gdb: Gdb, script: &'static str, name: String) {
    let beat = {
        let own = own.clone();
        crate::rt::spawn(async move {
            if let Err(e) = super::services::heartbeat(&own).await {
                logf!("jit: heartbeat: {e}");
            }
        })
    };
    match serve(&mut gdb, script).await {
        Ok(how) => {
            if how != Served::Ended {
                let _ = crate::rt::time::timeout(Duration::from_secs(20), gdb.command("D")).await;
            }
            logf!("jit: {name} {}", if how == Served::Ended { "ended" } else { "detached" });
        }
        // The tunnel went (iSH stopped, the device locked and slept): the app
        // runs on with what it was given.
        Err(e) => logf!("jit: serving {name} ended: {e}"),
    }
    beat.abort();
    SERVING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
}

/// Enables JIT for `bundle_id` (`name`: its display name) with `script`
/// (`choose`) and starts it. A served app is served on a task of its own and
/// its own tunnel (`own`, as StikDebug's debug sessions have): siboot X's
/// tasks may close theirs meanwhile. The task ends once the app runs.
pub async fn enable(session: &Session, own: Option<std::sync::Arc<Session>>, bundle_id: &str, name: &str,
                    script: &'static str, progress: &dyn Fn(String)) -> Result<String, String> {
    logf!("jit: {bundle_id} with {script}");
    let served = script != DETACH;
    let on: &Session = own.as_deref().unwrap_or(session);
    progress(format!("Starting {name}"));
    // An app that is only attached and detached starts running: one started
    // stopped stayed frozen after the detach (owner: JITProbe hung).
    let pid = launch(on, bundle_id, served).await?;
    logf!("jit: {bundle_id} launched as pid {pid}");
    progress("Attaching the debugger".into());
    let mut gdb = Gdb { conn: on.connect(&[DEBUG_PROXY]).await?, ack: true };
    let step = Duration::from_secs(20);
    let attach = crate::rt::time::timeout(step, async {
        gdb.send_raw(b"++").await?;
        if gdb.command("QStartNoAckMode").await? == "OK" {
            gdb.ack = false;
        }
        gdb.command(&format!("vAttach;{pid:x}")).await
    }).await.map_err(|_| "debugserver did not answer".to_string())??;
    if attach.starts_with('E') {
        return Err(format!("debugserver could not attach ({attach})."));
    }
    match own.filter(|_| served) {
        None => {
            // All JIT takes without TXM (StikDebug runs no script there): the
            // app is marked as debugged and makes its pages itself.
            let _ = crate::rt::time::timeout(step, gdb.command("D")).await;
            Ok(format!("{name} started with JIT."))
        }
        Some(own) => {
            SERVING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            crate::rt::spawn(serve_on(own, gdb, script, name.to_string()));
            Ok(format!("{name} started with JIT. Keep {} open in the background.", crate::rootshell::HOST))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(choose("Delta", "a.b", &[], txm, None), DETACH);
        assert_eq!(choose("Delta", "a.b", &["legacy".into()], txm, None), LEGACY_JS);
        assert_eq!(choose("Delta", "a.b", &["legacy".into(), "universal".into()], None, None), UNIVERSAL_JS);
        assert_eq!(choose("X", "com.kdt.LiveContainer2.T", &[], txm, None), UNIVERSAL_JS);
        // Without TXM, attach and detach is all it takes.
        assert_eq!(choose("MeloNX", "a.b", &[], Some(("iPhone12,1", "26.1")), None), DETACH);
        assert_eq!(choose("MeloNX", "a.b", &[], Some(("iPhone17,1", "18.5")), None), DETACH);
        assert_eq!(choose("Delta", "a.b", &[], txm, Some("geode")), GEODE_JS);
        assert_eq!(choose("Delta", "a.b", &[], txm, Some("nonsense")), DETACH);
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
}
