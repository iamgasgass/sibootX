//! Switching from another version (BariStore's switch, a-Shell's
//! switch.py): a file of everything another version keeps, sealed with a
//! password the user chose, opened here and put in place of what siboot X
//! keeps, so siboot X goes on where that one was: no pairing, no sign-in.
//!
//! Two kinds of file are taken:
//!   - siboot X's ("sibootx_switch"), from its other builds;
//!   - BariStore's ("baristore_switch"), which BariStore makes with Options ›
//!     Switch to a-Shell. siboot X runs on BariStore's engine, so its
//!     pairing, Apple ID session, team, certificate key and anisette
//!     identity are the same files in the same formats; its app list
//!     (installed.json) is written again in siboot X's fields.
//!
//! The file, UTF-8 JSON:
//!     {"sibootx_switch" | "baristore_switch": 1, "kdf": "pbkdf2-sha256",
//!      "iterations": N, "salt": b64(16 bytes), "nonce": b64(12 bytes),
//!      "data": b64(sealed)}
//! `sealed` is AES-256-GCM of the payload with AAD ("siboot X switch 1" or
//! "BariStore switch 1"), its 16-byte tag last; the key is
//! PBKDF2-HMAC-SHA256 of the password's UTF-8, 32 bytes. The payload, UTF-8
//! JSON: {"from": "...", "version": "...", "made": unix seconds,
//! "files": {name: b64(bytes)}}. The pairing comes as pairing.plist, which
//! iSH keeps as rp_pairing_file.plist. IPAs stay behind.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine;
use hmac::Hmac;
use serde_json::{json, Value as Json};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::install::{Installed, Options};
use crate::{logf, state};

const FORMAT: u64 = 1;
const KINDS: [(&str, &[u8]); 2] = [("sibootx_switch", b"siboot X switch 1"), ("baristore_switch", b"BariStore switch 1")];
const KDF: &str = "pbkdf2-sha256";
/// Files are made with 600 000 rounds; one asking for far more would only
/// hold siboot X up.
const ITERATIONS: (u64, u64) = (100_000, 5_000_000);
pub const MOST: u64 = 32 << 20;

const WRONG: &str = "Wrong password, or the file is damaged. Type the password exactly as you chose it.";
const NOT_ONE: &str = "This isn't a switch file: siboot X takes the one another siboot X, or BariStore (Options › \
                       Switch to a-Shell), makes.";
const DAMAGED: &str = "The file is damaged: make it again.";

/// What may come in, and nothing else: the files siboot X keeps under the
/// same names (the reset list) and the user's app icons.
const EXACT: [&str; 10] = ["account.plist", "anisette-server", "team", "signing-key.der", "pairing.plist", "host-uuid",
                           "device-port", "installed.json", "sources.json", "settings.json"];

/// Where a file of the switch is kept here.
fn kept_as(name: &str) -> PathBuf {
    // This iPhone's, whichever iPhone Tools › Devices has selected.
    if name == "pairing.plist" { crate::pairing::flow::record_path_for("") } else { state::path(name) }
}

fn allowed(name: &str) -> bool {
    let hexish = |s: &str| s.len() == 24 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    EXACT.contains(&name)
        || name.strip_prefix("anisette-").and_then(|r| r.strip_suffix(".plist"))
            .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        || name.strip_prefix("app-icons/").and_then(|r| r.strip_suffix(".png")).is_some_and(hexish)
}

fn b64(v: &Json, length: Option<usize>) -> Result<Vec<u8>, ()> {
    let out = base64::engine::general_purpose::STANDARD.decode(v.as_str().ok_or(())?).map_err(|_| ())?;
    if length.is_some_and(|n| n != out.len()) {
        return Err(());
    }
    Ok(out)
}

fn key(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut out);
    out
}

/// A switch file's text (what another siboot X makes; the tests).
#[cfg(test)]
pub fn seal(payload: &Json, password: &str, kind: &str, iterations: u32) -> String {
    let (salt, nonce): ([u8; 16], [u8; 12]) = (rand::random(), rand::random());
    let aad = KINDS.iter().find(|k| k.0 == kind).unwrap().1;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key(password, &salt, iterations)).unwrap();
    let sealed = cipher.encrypt(aes_gcm::Nonce::from_slice(&nonce), Payload { msg: payload.to_string().as_bytes(), aad }).unwrap();
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    json!({kind: FORMAT, "kdf": KDF, "iterations": iterations, "salt": e(&salt), "nonce": e(&nonce), "data": e(&sealed)}).to_string()
}

/// (the payload, which kind of file) of a switch file, opened with its
/// password.
pub fn open_file(text: &str, password: &str) -> Result<(Json, &'static str), String> {
    let env: Json = serde_json::from_str(text).unwrap_or(Json::Null);
    let (kind, aad) = KINDS.iter().copied().find(|k| !env.get(k.0).unwrap_or(&Json::Null).is_null()).ok_or(NOT_ONE)?;
    if env[kind].as_u64() != Some(FORMAT) || env["kdf"].as_str() != Some(KDF) {
        return Err("This switch file is from a newer version: update siboot X (sibootx update) and try again.".into());
    }
    let iterations = env["iterations"].as_u64().filter(|n| (ITERATIONS.0..=ITERATIONS.1).contains(n)).ok_or(DAMAGED)?;
    let (Ok(salt), Ok(nonce), Ok(sealed)) = (b64(&env["salt"], Some(16)), b64(&env["nonce"], Some(12)), b64(&env["data"], None))
    else {
        return Err(DAMAGED.into());
    };
    if password.is_empty() {
        return Err("Enter the file's password.".into());
    }
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key(password, &salt, iterations as u32)).map_err(|e| e.to_string())?;
    let plain = crate::rt::block_in_place(|| cipher.decrypt(aes_gcm::Nonce::from_slice(&nonce), Payload { msg: &sealed, aad }))
        .map_err(|_| WRONG.to_string())?;
    let payload: Json = serde_json::from_slice(&plain).unwrap_or(Json::Null);
    if !payload["files"].is_object() {
        return Err(DAMAGED.into());
    }
    Ok((payload, kind))
}

/// The files to put in place, {name: bytes}, every one known and every one
/// siboot X reads checked first: nothing is changed for a file that would
/// leave siboot X half set up. BariStore's app list is written again in
/// siboot X's fields; a PKCS#1 key is kept as PKCS#8.
pub fn checked(payload: &Json, kind: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut skipped = Vec::new();
    for (name, value) in payload["files"].as_object().into_iter().flatten() {
        if !allowed(name) {
            skipped.push(name.clone());
            continue;
        }
        let data = b64(value, None).map_err(|_| format!("The file is damaged ({name}): make it again."))?;
        files.insert(name.clone(), data);
    }
    if !skipped.is_empty() {
        skipped.sort();
        logf!("switch: left out {}", skipped.join(", "));
    }
    if !files.contains_key("pairing.plist") && !files.contains_key("account.plist") {
        return Err("The file holds no pairing and no Apple ID: there's nothing to take over.".into());
    }
    if files.get("pairing.plist").is_some_and(|b| crate::pairing::record::PairingRecord::from_bytes(b).is_none()) {
        return Err("The pairing in the file can't be read.".into());
    }
    if let Some(b) = files.get("account.plist") {
        let email = plist::from_bytes::<plist::Value>(b).ok().and_then(|v| v.into_dictionary())
            .and_then(|d| d.get("email").and_then(plist::Value::as_string).map(str::to_string));
        if email.is_none_or(|e| e.is_empty()) {
            return Err("The Apple ID session in the file can't be read.".into());
        }
    }
    if let Some(b) = files.get("signing-key.der").cloned() {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
        let key = rsa::RsaPrivateKey::from_pkcs8_der(&b).or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(&b))
            .map_err(|_| "The certificate's key in the file can't be read.".to_string())?;
        files.insert("signing-key.der".into(), key.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes().to_vec());
    }
    for (name, array) in [("installed.json", true), ("sources.json", true), ("settings.json", false)] {
        if let Some(b) = files.get(name) {
            let v: Json = serde_json::from_slice(b).unwrap_or(Json::Null);
            if (array && !v.is_array()) || (!array && !v.is_object()) {
                return Err(format!("The file is damaged ({name}): make it again."));
            }
        }
    }
    if let Some(b) = files.get("installed.json") {
        let list: Vec<Json> = serde_json::from_slice(b).unwrap_or_default();
        files.insert("installed.json".into(), apps_here(&list, kind));
    }
    if let Some(b) = files.get("sources.json") {
        let list: Vec<Json> = serde_json::from_slice(b).unwrap_or_default();
        files.insert("sources.json".into(), sources_here(&list));
    }
    Ok(files)
}

/// BariStore's kinds of app, as siboot X's builds.
fn baristore_build(kind: &str) -> &'static str {
    match kind {
        "sidestore" => "sidestore",
        "altstore" => "altstore",
        "livecontainer+sidestore" => "livecontainer",
        _ => "",
    }
}

/// The app list in siboot X's fields, its IPA paths in siboot X's downloads
/// (the IPAs stayed behind: refresh says so when one is needed).
fn apps_here(entries: &[Json], kind: &str) -> Vec<u8> {
    let mut out: Vec<Installed> = Vec::new();
    for d in entries.iter().filter(|d| d.is_object()) {
        let mut e = if kind == "baristore_switch" {
            let text = |k: &str| d[k].as_str().unwrap_or("").to_string();
            let number = |k: &str| d[k].as_u64().unwrap_or(0);
            Installed {
                bundle_id: text("bundle_id"), original_id: text("original_id"), name: text("name"), version: text("version"),
                build: baristore_build(&text("kind")).into(), channel: text("channel"), ipa: text("ipa_path"),
                team: text("team"), cert_serial: text("cert_serial"), expires: number("expires"),
                installed_at: number("installed_at"), source_url: text("source_url"), origin: text("origin"),
                store_key: text("store_key"),
                options: Options { increased_memory: d["increased_memory"] != Json::Bool(false), icon: text("custom_icon"),
                                   ..Default::default() },
                ..Default::default()
            }
        } else {
            match serde_json::from_value::<Installed>(d.clone()) {
                Ok(e) => e,
                Err(_) => continue,
            }
        };
        if e.bundle_id.is_empty() {
            continue;
        }
        if !e.ipa.is_empty() {
            let file = e.ipa.replace('\\', "/").rsplit('/').next().unwrap_or("").to_string();
            e.ipa = crate::catalog::downloads_dir().join(file).to_string_lossy().into_owned();
        }
        out.push(e);
    }
    serde_json::to_vec_pretty(&out).unwrap_or_default()
}

/// Sources as siboot X keeps them: their address and name, siboot X's
/// built-in one left to itself.
fn sources_here(listed: &[Json]) -> Vec<u8> {
    let kept: Vec<Json> = listed.iter().filter_map(|s| {
        let url = s["url"].as_str()?;
        ((url.starts_with("https://") || url.starts_with("http://")) && url != crate::sources::BUILT_IN)
            .then(|| json!({"url": url, "name": s["name"].as_str().unwrap_or("")}))
    }).collect();
    serde_json::to_vec_pretty(&kept).unwrap_or_default()
}

/// siboot X's own files the switch replaces: whatever was set up here
/// before is gone (the pairing, the Apple ID, the icons, the enterprise
/// certificate); the downloads stay.
pub fn forget_current() {
    for name in EXACT.iter().chain(&["signing-key.previous.der", "anisette-choice", "host.plist", crate::lcapps::SAVED]) {
        let _ = std::fs::remove_file(kept_as(name));
    }
    for e in std::fs::read_dir(state::home()).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with("anisette-") {
            let _ = std::fs::remove_file(e.path());
        }
    }
    state::remove_tree(&state::path("app-icons"));
    crate::enterprise::forget();
}

/// Writes the files (after the app forgot its own); settings merged into
/// siboot X's own (only what siboot X knows).
pub fn put_in_place(files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    for (name, data) in files.iter().filter(|(n, _)| *n != "settings.json") {
        state::write_private(&kept_as(name), data).map_err(|e| format!("Couldn't write {name} ({e})."))?;
    }
    if let Some(b) = files.get("settings.json") {
        state::save_settings(&serde_json::from_slice(b).unwrap_or(Json::Null));
    }
    Ok(())
}

/// The folders searched for switch files: iSH's home (the Files app shows
/// iSH's files under On My iPhone › iSH › root), and its Downloads.
fn folders() -> Vec<(PathBuf, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/root"));
    let label = |p: &std::path::Path| format!("iSH › {}", p.display());
    vec![(home.clone(), label(&home)), (home.join("Downloads"), label(&home.join("Downloads"))),
         (state::home(), "siboot X's folder".into())]
}

/// Switch files saved where siboot X looks, newest first.
pub fn found() -> Vec<Json> {
    let mut out: Vec<(u64, Json)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (folder, where_) in folders() {
        if !seen.insert(std::fs::canonicalize(&folder).unwrap_or(folder.clone())) {
            continue;
        }
        for e in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("sibootX-Switch") || name.starts_with("BariStore-Switch")) || !name.ends_with(".json") {
                continue;
            }
            let Ok(meta) = e.metadata() else { continue };
            if meta.len() == 0 || meta.len() > MOST {
                continue;
            }
            let made = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            out.push((made, json!({"name": name, "where": where_, "path": e.path().to_string_lossy(), "made": made})));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().map(|(_, j)| j).collect()
}

/// The text of a file `found` listed (only those).
pub fn read_found(path: &str) -> Result<String, String> {
    if !found().iter().any(|f| f["path"].as_str() == Some(path)) {
        return Err("That file is no longer there.".into());
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// (where it came from, what came, when it was made), for the log and the
/// page.
pub fn summary(payload: &Json, kind: &str, files: &BTreeMap<String, Vec<u8>>) -> (String, String, String) {
    let mut parts = Vec::new();
    if let Some(r) = files.get("pairing.plist").and_then(|b| crate::pairing::record::PairingRecord::from_bytes(b)) {
        parts.push(format!("paired with {}", if r.peer.name.is_empty() { "this iPhone" } else { &r.peer.name }));
    }
    if let Some(email) = files.get("account.plist").and_then(|b| plist::from_bytes::<plist::Value>(b).ok())
        .and_then(|v| v.into_dictionary()).and_then(|d| d.get("email").and_then(plist::Value::as_string).map(str::to_string)) {
        parts.push(format!("signed in as {email}"));
    }
    let n = files.get("installed.json").and_then(|b| serde_json::from_slice::<Vec<Json>>(b).ok()).map_or(0, |l| l.len());
    parts.push(format!("{n} app{}", if n == 1 { "" } else { "s" }));
    let where_ = match payload["from"].as_str() {
        Some("minis") => " on Open Minis",
        Some("rootshell") => " on rootshell",
        Some("ish") => " on iSH",
        Some("ashell") => " on a-Shell",
        _ => "",
    };
    let origin = format!("{}{where_}", if kind == "baristore_switch" { "BariStore" } else { "siboot X" });
    let when = payload["made"].as_u64().map(|t| format!(" ({})", crate::app::day(t))).unwrap_or_default();
    (origin, parts.join(", "), when)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_may_come_in() {
        assert!(allowed("pairing.plist") && allowed("anisette-ab_1.plist") && allowed("app-icons/0123456789abcdef01234567.png"));
        assert!(!allowed("../x") && !allowed("anisette-.plist") && !allowed("app-icons/x.png") && !allowed("live"));
        assert_eq!(kept_as("pairing.plist"), crate::pairing::flow::record_path());
    }

    /// A file sealed as BariStore seals it opens with its password only;
    /// its app list comes in siboot X's fields and its key as PKCS#8.
    #[test]
    fn a_baristore_switch_file() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        let mut account = Vec::new();
        plist::to_writer_xml(&mut account, &plist::Value::Dictionary(plist::Dictionary::from_iter([
            ("email".to_string(), plist::Value::String("me@example.com".into()))]))).unwrap();
        let apps = json!([{"bundle_id": "com.SideStore.SideStore.T1", "kind": "livecontainer+sidestore", "name": "LiveContainer",
                           "ipa_path": "C:\\x\\downloads\\LC.ipa", "expires": 5, "increased_memory": false},
                          {"name": "no id"}]);
        let payload = json!({"from": "minis", "version": "1.3.3", "made": 1_800_000_000u64, "files": {
            "account.plist": e(&account), "team": e(b"T1\nTeam\nfree"),
            "signing-key.der": e(key.to_pkcs1_der().unwrap().as_bytes()),
            "installed.json": e(apps.to_string().as_bytes()),
            "sources.json": e(json!([{"url": "https://a.example/s.json", "name": "A"}, {"url": crate::sources::BUILT_IN},
                                     {"url": "file:///x"}]).to_string().as_bytes()),
            "../evil": e(b"x"),
        }});
        let text = seal(&payload, "pässword", "baristore_switch", 100_000);
        assert_eq!(open_file(&text, "password").err().as_deref(), Some(WRONG));
        assert_eq!(open_file("{}", "x").err().as_deref(), Some(NOT_ONE));
        let (opened, kind) = open_file(&text, "pässword").unwrap();
        assert_eq!(kind, "baristore_switch");
        let files = checked(&opened, kind).unwrap();
        assert!(!files.contains_key("../evil"));
        use rsa::pkcs8::DecodePrivateKey;
        assert_eq!(rsa::RsaPrivateKey::from_pkcs8_der(&files["signing-key.der"]).unwrap(), key);
        let apps: Vec<Installed> = serde_json::from_slice(&files["installed.json"]).unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!((apps[0].build.as_str(), apps[0].options.increased_memory), ("livecontainer", false));
        assert!(apps[0].ipa.ends_with("downloads/LC.ipa"));
        let sources: Vec<Json> = serde_json::from_slice(&files["sources.json"]).unwrap();
        assert_eq!(sources, vec![json!({"url": "https://a.example/s.json", "name": "A"})]);
        let (origin, what, _) = summary(&opened, kind, &files);
        assert_eq!((origin.as_str(), what.as_str()), ("BariStore on Open Minis", "signed in as me@example.com, 1 app"));
        // Nothing to take over.
        let empty = json!({"files": {"team": e(b"T1")}});
        assert!(checked(&empty, "sibootx_switch").is_err());
    }
}
