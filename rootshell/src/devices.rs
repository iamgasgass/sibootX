//! The iPhones siboot X works on (siboot 2.10.0): this iPhone, through the
//! loopback as always, and other iPhones on the same Wi-Fi, each reached at
//! its own address the way a Mac reaches a paired iPhone over Wi-Fi. The
//! a-Shell build's devices.py.
//!
//! One of them is selected at a time (`current`, kept in `device-target`):
//! the tunnel, the Install tab, My Apps and Tools all work on it. What
//! belongs to an iPhone is kept apart for each one (`path`): its pairing
//! file, the ports its pairing service answered on, the apps siboot X
//! installed on it and its LiveContainer's apps. This iPhone's stay where
//! they always were; another iPhone's are in devices/<UDID>/. What isn't an
//! iPhone's (the Apple ID, the team, the certificate, the downloads, the
//! sources) is shared.
//!
//! The list (devices.json) has, for each other iPhone, what pairing and the
//! tunnel told: its name, model, iOS, UDID, the RemotePairing identifier and
//! altIRK pairing gave (the altIRK is how it's recognized on the network: its
//! `_remotepairing._tcp` service publishes an opaque identifier with an
//! authTag only that key makes; `is_advert_of`) and the last address it
//! answered at, with when and how that address was learned (pairing, the
//! network, or typed).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::state;

pub const TARGET: &str = "device-target";
pub const REGISTRY: &str = "devices.json";
pub const DIR: &str = "devices";
/// How an address was learned.
pub const HOW: [&str; 3] = ["pairing", "network", "typed"];

/// One other iPhone, as devices.json keeps it (the a-Shell build's fields
/// and order, so the file is the same from either).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub udid: String,
    pub name: String,
    pub model: String,
    pub ios: String,
    pub identifier: String,
    /// The altIRK it sent as it paired, 32 hex digits ("" when not known).
    pub alt_irk: String,
    pub ip: String,
    pub ip_at: u64,
    pub how: String,
    pub seen: u64,
    pub paired_at: u64,
}

pub fn valid_udid(udid: &str) -> bool {
    let b = udid.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

/// A LAN IPv4 address another iPhone can have: four decimal numbers, none
/// past 255, without leading zeros; not 0.x, the loopback (127.x),
/// multicast or the reserved range (224 and up).
pub fn valid_ipv4(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let mut nums = [0u16; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return false;
        }
        nums[i] = p.parse().unwrap_or(999);
    }
    nums.iter().all(|n| *n <= 255) && nums[0] != 0 && nums[0] != 127 && nums[0] < 224
}

pub fn folder(udid: &str) -> PathBuf {
    state::home().join(DIR).join(udid)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The list as far as it can be read: entries that aren't an iPhone's, or
/// say one twice, are left out; a field of the wrong kind reads as empty.
fn read_registry() -> Vec<Device> {
    let Ok(raw) = std::fs::read(state::path(REGISTRY)) else { return Vec::new() };
    let Ok(Json::Array(items)) = serde_json::from_slice::<Json>(&raw) else { return Vec::new() };
    let mut out: Vec<Device> = Vec::new();
    for d in items {
        let Some(udid) = d.get("udid").and_then(Json::as_str) else { continue };
        if !valid_udid(udid) || out.iter().any(|x| x.udid == udid) {
            continue;
        }
        let text = |k: &str| d.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        let time = |k: &str| d.get(k).and_then(Json::as_u64).unwrap_or(0);
        let mut e = Device {
            udid: udid.to_string(), name: text("name"), model: text("model"), ios: text("ios"),
            identifier: text("identifier"), alt_irk: text("alt_irk"), ip: text("ip"), ip_at: time("ip_at"), how: text("how"), seen: time("seen"),
            paired_at: time("paired_at"),
        };
        if !e.ip.is_empty() && !valid_ipv4(&e.ip) {
            e.ip.clear();
        }
        if !HOW.contains(&e.how.as_str()) {
            e.how.clear();
        }
        if !hex32(&e.alt_irk) {
            e.alt_irk.clear();
        }
        out.push(e);
    }
    out
}

fn write_registry(entries: &[Device]) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(entries).map_err(std::io::Error::other)?;
    state::write_private(&state::path(REGISTRY), text.as_bytes())
}

/// The other iPhones, in the order they were paired.
pub fn listed() -> Vec<Device> {
    read_registry()
}

pub fn find(udid: &str) -> Option<Device> {
    read_registry().into_iter().find(|d| d.udid == udid)
}

/// 32 lower-case hex digits: an altIRK as the list keeps it.
fn hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The altIRK another iPhone sent as it paired (16 bytes), empty when it's
/// not known: the list's, else its pairing file's (`peer_alt_irk`, kept
/// there by every pairing siboot X made).
pub fn alt_irk(d: &Device) -> Vec<u8> {
    if let Ok(irk) = hex::decode(&d.alt_irk).map_err(|_| ()).and_then(|v| if v.len() == 16 { Ok(v) } else { Err(()) }) {
        return irk;
    }
    if !valid_udid(&d.udid) {
        return Vec::new();
    }
    std::fs::read(folder(&d.udid).join(PAIRING)).ok()
        .and_then(|b| crate::pairing::record::PairingRecord::from_bytes(&b))
        .map(|r| r.peer.alt_irk).filter(|k| k.len() == 16).unwrap_or_default()
}

/// Whether `svc` (mdns::browse's) is another iPhone `d`'s RemotePairing
/// service. Its identifier is opaque, so its authTag decides: the one only
/// `d`'s altIRK makes for it. Without an altIRK (an imported file), an
/// identifier the same as the one pairing gave.
pub fn is_advert_of(d: &Device, svc: &crate::mdns::Service) -> bool {
    let irk = alt_irk(d);
    if !irk.is_empty() {
        return crate::siphash::auth_tag_matches(&irk, &svc.identifier, &svc.auth_tag);
    }
    !svc.identifier.is_empty() && svc.identifier == d.identifier
}

/// The iPhone in `known` whose service `svc` is (`is_advert_of`), else the
/// one without an altIRK last at `svc`'s address (paired before siboot X
/// kept it), else None.
pub fn which<'a>(svc: &crate::mdns::Service, known: &'a [Device]) -> Option<&'a Device> {
    known.iter().find(|x| is_advert_of(x, svc))
        .or_else(|| known.iter().find(|x| !x.ip.is_empty() && x.ip == svc.ip && alt_irk(x).is_empty()))
}

/// The pairing file's name: idevice's RemotePairing file (pairing::flow).
pub const PAIRING: &str = "rp_pairing_file.plist";

pub fn has_pairing(udid: &str) -> bool {
    valid_udid(udid) && folder(udid).join(PAIRING).is_file()
}

/// The selected iPhone's UDID, or "" for this one. One no longer in the
/// list (forgotten) leaves this iPhone selected. One whose pairing file is
/// gone (the iPhone refused it, an install dropped it) stays selected, so
/// what comes next pairs it again rather than working on this iPhone.
pub fn current() -> String {
    let udid = std::fs::read_to_string(state::path(TARGET)).unwrap_or_default().trim().to_string();
    if udid.is_empty() || !valid_udid(&udid) || find(&udid).is_none() {
        return String::new();
    }
    udid
}

/// Selects another iPhone by its UDID, or this one with "".
pub fn select(udid: &str) -> Result<(), String> {
    if udid.is_empty() {
        let _ = std::fs::remove_file(state::path(TARGET));
        return Ok(());
    }
    if !valid_udid(udid) || find(udid).is_none() || !has_pairing(udid) {
        return Err("siboot X has no pairing for that iPhone.".into());
    }
    state::write_private(&state::path(TARGET), udid.as_bytes()).map_err(|e| e.to_string())
}

/// Where the selected iPhone's file `name` is: this iPhone's stay in
/// siboot X's folder.
pub fn path(name: &str) -> PathBuf {
    path_for(name, &current())
}

/// `udid`'s file `name` ("" is this iPhone).
pub fn path_for(name: &str, udid: &str) -> PathBuf {
    if udid.is_empty() { state::path(name) } else { folder(udid).join(name) }
}

/// What can be noted of another iPhone.
#[derive(Default)]
pub struct Fields<'a> {
    pub name: Option<&'a str>,
    pub model: Option<&'a str>,
    pub ios: Option<&'a str>,
    pub identifier: Option<&'a str>,
    pub alt_irk: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub ip_at: Option<u64>,
    pub how: Option<&'a str>,
    pub seen: Option<u64>,
    pub paired_at: Option<u64>,
}

/// Notes what's known of another iPhone (pairing, the tunnel, the
/// network); it's added to the list the first time.
pub fn remember(udid: &str, f: Fields) -> Result<Device, String> {
    let _list = LIST.lock().unwrap_or_else(|e| e.into_inner());
    remember_in(udid, f)
}

/// The list is read, changed and written whole: by a task, the page and the
/// device search (which notes when and where an iPhone answered). One at a
/// time, so none of them writes back a list without another's change.
static LIST: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn remember_in(udid: &str, f: Fields) -> Result<Device, String> {
    if !valid_udid(udid) {
        return Err(format!("not a UDID: {udid:?}"));
    }
    if let Some(ip) = f.ip.filter(|ip| !ip.is_empty() && !valid_ipv4(ip)) {
        return Err(format!("not a LAN IPv4 address: {ip:?}"));
    }
    if let Some(irk) = f.alt_irk.filter(|k| !k.is_empty() && !hex32(k)) {
        return Err(format!("not an altIRK: {irk:?}"));
    }
    let mut entries = read_registry();
    let at = match entries.iter().position(|d| d.udid == udid) {
        Some(i) => i,
        None => {
            entries.push(Device { udid: udid.to_string(), ..Device::default() });
            entries.len() - 1
        }
    };
    let e = &mut entries[at];
    let set = |slot: &mut String, v: Option<&str>| if let Some(v) = v { *slot = v.to_string() };
    set(&mut e.name, f.name);
    set(&mut e.model, f.model);
    set(&mut e.ios, f.ios);
    set(&mut e.identifier, f.identifier);
    set(&mut e.alt_irk, f.alt_irk);
    set(&mut e.ip, f.ip);
    set(&mut e.how, f.how);
    if let Some(v) = f.ip_at { e.ip_at = v }
    if let Some(v) = f.seen { e.seen = v }
    if let Some(v) = f.paired_at { e.paired_at = v }
    let out = e.clone();
    write_registry(&entries).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Another iPhone's address, as `how` learned it; its saved ports go with
/// an address that changed (iOS may give its pairing service another).
pub fn note_ip(udid: &str, ip: &str, how: &str) -> Result<(), String> {
    let _list = LIST.lock().unwrap_or_else(|e| e.into_inner());
    let Some(e) = find(udid) else { return Ok(()) };
    if e.ip != ip {
        let _ = std::fs::remove_file(path_for("device-port", udid));
        let _ = std::fs::remove_file(path_for("device-ports", udid));
    }
    remember_in(udid, Fields { ip: Some(ip), ip_at: Some(now()), how: Some(how), ..Fields::default() }).map(|_| ())
}

/// The tunnel reached it now.
pub fn seen(udid: &str) {
    let _ = remember(udid, Fields { seen: Some(now()), ..Fields::default() });
}

/// Another iPhone gone from the list, with its files; this iPhone is
/// selected again when it was the selected one.
pub fn forget(udid: &str) -> bool {
    let _list = LIST.lock().unwrap_or_else(|e| e.into_inner());
    let entries = read_registry();
    if !entries.iter().any(|d| d.udid == udid) {
        return false;
    }
    if std::fs::read_to_string(state::path(TARGET)).unwrap_or_default().trim() == udid {
        let _ = select("");
    }
    let kept: Vec<Device> = entries.into_iter().filter(|d| d.udid != udid).collect();
    let _ = write_registry(&kept);
    if valid_udid(udid) {
        state::remove_tree(&folder(udid));
    }
    true
}

/// The current time, for the page.
pub fn unix_now() -> u64 {
    now()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const UDID: &str = "00008110-000A1B2C3D4E5F60";

    pub fn clean() {
        for name in [TARGET, REGISTRY, PAIRING, "installed.json", "device-port", "device-ports"] {
            let _ = std::fs::remove_file(state::path(name));
        }
        state::remove_tree(&state::path(DIR));
    }

    /// Another iPhone paired, at `ip`.
    pub fn paired(udid: &str, ip: &str, identifier: &str, name: &str) {
        remember(udid, Fields { name: Some(name), identifier: Some(identifier), ..Fields::default() }).unwrap();
        if !ip.is_empty() {
            note_ip(udid, ip, "typed").unwrap();
        }
        let record = crate::pairing::record::tests::record_for(udid, identifier, name);
        state::write_private(&path_for(PAIRING, udid), &record.to_xml()).unwrap();
    }

    /// The list written by threads at once loses nothing, and no file is
    /// left half-written beside it.
    #[test]
    fn the_list_written_by_threads_at_once_loses_nothing() {
        let _home = state::test_home();
        clean();
        let udids: Vec<String> = (0..8).map(|i| format!("00008110-0000000000000{i:03}")).collect();
        let threads: Vec<_> = udids.iter().cloned().map(|u| std::thread::spawn(move || {
            for n in 0..15u64 {
                remember(&u, Fields { name: Some(&format!("N{n}")), seen: Some(n + 1), ..Fields::default() }).unwrap();
            }
        })).collect();
        for t in threads {
            t.join().unwrap();
        }
        let mut got: Vec<String> = listed().into_iter().map(|d| d.udid).collect();
        got.sort();
        assert_eq!(got, udids);
        assert!(listed().iter().all(|d| d.seen == 15 && d.name == "N14"));
        let left: Vec<_> = std::fs::read_dir(state::home()).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(left.is_empty(), "{left:?}");
        clean();
    }

    #[test]
    fn addresses_and_udids() {
        for ip in ["192.168.1.42", "10.0.0.1", "172.16.5.4", "1.2.3.4", "223.255.255.255"] {
            assert!(valid_ipv4(ip), "{ip}");
        }
        for ip in ["", "192.168.1", "192.168.1.256", "192.168.01.4", "127.0.0.1", "0.1.2.3", "224.0.0.251",
                   "255.255.255.255", "a.b.c.d", " 192.168.1.4", "192.168.1.4 ", "1..2.3", "１.2.3.4", "+1.2.3.4"] {
            assert!(!valid_ipv4(ip), "{ip:?}");
        }
        for udid in ["00008110-000A1B2C3D4E5F60", "abc", &"A".repeat(64)] {
            assert!(valid_udid(udid));
        }
        for udid in ["", "-a", "a/b", "../x", &"A".repeat(65), "a b"] {
            assert!(!valid_udid(udid), "{udid:?}");
        }
    }

    #[test]
    fn each_iphone_keeps_its_own_files() {
        let _home = state::test_home();
        clean();
        assert_eq!(current(), "");
        assert_eq!(path("installed.json"), state::path("installed.json"));
        crate::install::save(&[crate::install::Installed { bundle_id: "com.this.app".into(), name: "This".into(),
                                                            ..Default::default() }]);
        assert!(select(UDID).is_err());     // not paired yet
        paired(UDID, "192.168.1.50", "ID-1", "Other");
        select(UDID).unwrap();
        assert_eq!(current(), UDID);
        assert_eq!(path("installed.json"), state::home().join("devices").join(UDID).join("installed.json"));
        assert!(crate::install::installed().is_empty());
        crate::install::save(&[crate::install::Installed { bundle_id: "com.other.app".into(), name: "Other app".into(),
                                                            expires: 123, ..Default::default() }]);
        assert_eq!(crate::install::installed().iter().map(|e| e.bundle_id.as_str()).collect::<Vec<_>>(), ["com.other.app"]);
        assert_eq!(crate::install::installed_for("").iter().map(|e| e.bundle_id.as_str()).collect::<Vec<_>>(), ["com.this.app"]);
        assert_eq!(crate::pairing::flow::load_record().unwrap().peer.udid, UDID);
        // A changed address takes the saved ports with it.
        std::fs::write(path("device-port"), "50001").unwrap();
        note_ip(UDID, "192.168.1.50", "network").unwrap();
        assert!(path("device-port").exists());
        note_ip(UDID, "192.168.1.51", "network").unwrap();
        assert!(!path("device-port").exists());
        let d = find(UDID).unwrap();
        assert_eq!((d.ip.as_str(), d.how.as_str()), ("192.168.1.51", "network"));
        assert!(d.ip_at > 0);
        assert!(remember(UDID, Fields { ip: Some("127.0.0.1"), ..Fields::default() }).is_err());
        // Forgotten: its files go, this iPhone is selected again, its own list stays.
        assert!(forget(UDID));
        assert_eq!(current(), "");
        assert!(!folder(UDID).exists());
        assert_eq!(crate::install::installed().iter().map(|e| e.bundle_id.as_str()).collect::<Vec<_>>(), ["com.this.app"]);
        assert!(!forget(UDID));
        clean();
        let _ = std::fs::remove_file(state::path("installed.json"));
    }

    #[test]
    fn a_damaged_list_is_read_as_far_as_it_goes() {
        let _home = state::test_home();
        clean();
        std::fs::write(state::path(REGISTRY), serde_json::json!([
            {"udid": "good", "name": "A", "ip": "192.168.1.9", "ip_at": 5, "how": "typed"},
            {"udid": "../evil", "name": "B"}, {"udid": "good", "name": "dup"}, "junk",
            {"udid": "bad-ip", "ip": "999.1.1.1", "how": "magic", "seen": -1, "name": 3}]).to_string()).unwrap();
        let l = listed();
        assert_eq!(l.iter().map(|d| d.udid.as_str()).collect::<Vec<_>>(), ["good", "bad-ip"]);
        assert_eq!((l[1].ip.as_str(), l[1].how.as_str(), l[1].seen, l[1].name.as_str()), ("", "", 0, ""));
        // A selection whose pairing went stays (what comes next pairs it again); one not listed is this iPhone.
        std::fs::write(state::path(TARGET), "good").unwrap();
        assert_eq!(current(), "good");
        assert!(!has_pairing("good"));
        std::fs::write(state::path(TARGET), "gone").unwrap();
        assert_eq!(current(), "");
        std::fs::write(state::path(REGISTRY), "{not json").unwrap();
        assert!(listed().is_empty());
        clean();
    }

    /// Whose a service is: its identifier is opaque, the authTag its altIRK
    /// makes says (pymobiledevice3, jkcoxson/idevice); paired before the
    /// altIRK was kept, where it last answered or by the identifier pairing gave.
    #[test]
    fn which_iphone_a_service_is() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let _home = state::test_home();
        clean();
        let svc = |identifier: &str, irk: Option<u8>, ip: &str| crate::mdns::Service {
            identifier: identifier.into(), ip: ip.into(), port: 49152,
            auth_tag: irk.map(|k| B64.encode(crate::siphash::auth_tag(&[k; 16], identifier))).unwrap_or_default(),
            ..Default::default()
        };
        let (a, b) = ("00008110-00000000000000A1", "00008110-00000000000000B2");
        paired(a, "192.168.1.50", "ID-A", "A");
        paired(b, "192.168.1.51", "ID-B", "B");
        remember(b, Fields { alt_irk: Some(&"62".repeat(16)), ..Fields::default() }).unwrap();   // its list has its own
        let known = listed();
        assert_eq!(which(&svc("Q1", Some(0x6b), "10.0.0.9"), &known).map(|d| d.udid.as_str()), Some(a));   // the file's
        assert_eq!(which(&svc("Q2", Some(0x62), "10.0.0.9"), &known).map(|d| d.udid.as_str()), Some(b));
        assert!(which(&svc("ID-A", Some(0x7a), "10.0.0.9"), &known).is_none());
        assert!(which(&svc("Q3", None, "192.168.1.50"), &known).is_none());
        assert!(remember(a, Fields { alt_irk: Some("nothex"), ..Fields::default() }).is_err());

        let old = "00008110-00000000000000C3";
        remember(old, Fields { name: Some("Old"), identifier: Some("ID-OLD"), ..Fields::default() }).unwrap();
        note_ip(old, "192.168.1.60", "pairing").unwrap();
        let mut r = crate::pairing::record::tests::record_for(old, "ID-OLD", "Old");
        r.peer.alt_irk.clear();
        state::write_private(&path_for(PAIRING, old), &r.to_xml()).unwrap();
        let d = find(old).unwrap();
        assert!(alt_irk(&d).is_empty());
        let one = [d.clone()];
        assert_eq!(which(&svc("Z", Some(1), "192.168.1.60"), &one), Some(&d));
        assert_eq!(which(&svc("ID-OLD", None, "10.1.1.1"), &one), Some(&d));
        assert!(which(&svc("Z", None, "192.168.1.61"), &one).is_none());
        clean();
    }

    #[test]
    fn the_file_is_the_ashell_builds() {
        let _home = state::test_home();
        clean();
        remember(UDID, Fields { name: Some("Kid"), ip: Some("192.168.1.5"), ip_at: Some(7), how: Some("typed"),
                                ..Fields::default() }).unwrap();
        let raw: Json = serde_json::from_slice(&std::fs::read(state::path(REGISTRY)).unwrap()).unwrap();
        assert_eq!(raw, serde_json::json!([{"udid": UDID, "name": "Kid", "model": "", "ios": "", "identifier": "",
            "alt_irk": "", "ip": "192.168.1.5", "ip_at": 7, "how": "typed", "seen": 0, "paired_at": 0}]));
        clean();
    }
}
