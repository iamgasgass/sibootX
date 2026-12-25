//! A pairing file made on a computer, imported from Files: what an iPhone
//! that can't pair with itself (below iOS 27: Settings has no Pair with
//! siboot X there) connects with, as iLoader X imports one (siboot 2.4.0's
//! pairing/imported.py; SideInstaller's Engine.importPairingFile,
//! PairingFileKind). It may hold either record, or both:
//!
//! * RemotePairing (`public_key`, `private_key`, `identifier`): idevice_pair's
//!   "Remote pairing", iLoader X, or an export from siboot X, siboot or
//!   SideInstaller. Reaches the iPhone's RemotePairing service through the
//!   loopback on iOS 17.4 and later; from iOS 26.4 on the only kind that does.
//! * Lockdown (`HostCertificate`, `HostPrivateKey`, `DeviceCertificate`, with
//!   `HostID` and `SystemBUID`): jitterbugpair, idevice_pair's "Lockdown",
//!   pymobiledevice3, idevicepair; what StikDebug and SideStore users have.
//!   Opens CoreDeviceProxy through lockdownd (device/lockdown.rs), which hangs
//!   up on the loopback from iOS 26.4 on.
//!
//! Kept as it came (imported.plist), with its name (imported-name), so apps
//! are given the same file and Export saves it back. It is this iPhone's:
//! another iPhone (Tools › Devices) keeps a RemotePairing record of its own.

use plist::{Dictionary, Value};

use super::record::{HostIdentity, PairingRecord, Peer, REMOTE_KEYS};
use crate::state;

/// A pairing file is a few KB; anything far bigger isn't one (SideInstaller's
/// maxPairingFileBytes).
pub const MOST: usize = 1 << 20;
const LOCKDOWN_KEYS: [&str; 3] = ["HostCertificate", "HostPrivateKey", "DeviceCertificate"];
/// What opening a lockdown session needs besides the certificates.
const SESSION_KEYS: [&str; 2] = ["HostID", "SystemBUID"];

/// The page's words for a file that isn't one.
pub fn not_a_pairing_file(name: &str) -> String {
    format!("{name} isn't a pairing file. Pick the file a computer made: a .mobiledevicepairing or .plist holding \
             this iPhone's pairing (jitterbugpair, idevice_pair, pymobiledevice3).")
}

/// What a file holds: a RemotePairing record, a lockdown record, the
/// device's UDID ("" without one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kind {
    pub remote: bool,
    pub lockdown: bool,
    pub udid: String,
}

impl Kind {
    pub fn usable(&self) -> bool {
        self.remote || self.lockdown
    }

    /// For the log and the page: "RemotePairing", "lockdown", or both.
    pub fn records(&self) -> String {
        [("RemotePairing", self.remote), ("lockdown", self.lockdown)].iter()
            .filter(|(_, on)| *on).map(|(n, _)| *n).collect::<Vec<_>>().join(" and ")
    }
}

fn present(d: &Dictionary, k: &str) -> bool {
    match d.get(k) {
        Some(Value::Data(v)) => !v.is_empty(),
        Some(Value::String(v)) => !v.is_empty(),
        _ => false,
    }
}

/// The file's dictionary, or None when it isn't a plist dictionary (XML or
/// binary).
pub fn parse(data: &[u8]) -> Option<Dictionary> {
    if data.is_empty() || data.len() > MOST {
        return None;
    }
    plist::from_bytes::<Value>(data).ok()?.into_dictionary()
}

/// What `data` holds, checked as idevice checks it: a RemotePairing key
/// pair of 32-byte Ed25519 keys that agree (siboot X's identity) and an
/// identifier; a lockdown record with its certificates, key and session
/// identifiers.
pub fn kind_of(data: &[u8]) -> Kind {
    let Some(d) = parse(data) else { return Kind::default() };
    let remote = HostIdentity::from_dict(&d).is_some()
        && matches!(d.get("public_key"), Some(Value::Data(_)))
        && d.get("identifier").and_then(Value::as_string).is_some_and(|s| !s.is_empty());
    let lockdown = LOCKDOWN_KEYS.iter().chain(SESSION_KEYS.iter()).all(|k| present(&d, k));
    let udid = ["UDID", "peer_udid"].iter()
        .find_map(|k| d.get(*k).and_then(Value::as_string).filter(|s| !s.is_empty()))
        .unwrap_or("").to_string();
    Kind { remote, lockdown, udid }
}

pub fn path() -> std::path::PathBuf {
    state::path("imported.plist")
}

pub fn name_path() -> std::path::PathBuf {
    state::path("imported-name")
}

/// The imported file's name, or None when this iPhone's pairing isn't one.
pub fn name() -> Option<String> {
    if !path().is_file() {
        return None;
    }
    let n = std::fs::read_to_string(name_path()).unwrap_or_default().trim().to_string();
    crate::log::hide(&n);
    Some(if n.is_empty() { "pairing file".into() } else { n })
}

/// A picked file's name as shown: its last part, "pairing file" without one.
pub fn shown_name(filename: &str) -> String {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() { "pairing file".into() } else { base.to_string() }
}

/// Keeps `data` as the pairing siboot X connects with; its Kind. The page's
/// message when it isn't a pairing file, or it can't be saved.
pub fn save(data: &[u8], filename: &str) -> Result<Kind, String> {
    let filename = shown_name(filename);
    crate::log::hide(&filename);
    let k = kind_of(data);
    if !k.usable() {
        return Err(not_a_pairing_file(&filename));
    }
    state::write_private(&path(), data).map_err(|e| format!("The pairing file couldn't be saved: {e}"))?;
    state::write_private(&name_path(), filename.as_bytes())
        .map_err(|e| format!("The pairing file couldn't be saved: {e}"))?;
    Ok(k)
}

pub fn clear() {
    let _ = std::fs::remove_file(path());
    let _ = std::fs::remove_file(name_path());
}

/// The imported file as a PairingRecord: `host` from its RemotePairing keys
/// (None without), `lockdown` its lockdown keys alone (None without), the
/// UDID it carries as its peer's. None when there's none, or it no longer
/// reads as a pairing file.
pub fn load_record() -> Option<PairingRecord> {
    let data = std::fs::read(path()).ok()?;
    let k = kind_of(&data);
    if !k.usable() {
        return None;
    }
    let d = parse(&data)?;
    let host = if k.remote { HostIdentity::from_dict(&d) } else { None };
    let lockdown = k.lockdown.then(|| {
        let mut l = Dictionary::new();
        for (key, v) in d.iter().filter(|(key, _)| !REMOTE_KEYS.contains(&key.as_str())) {
            l.insert(key.clone(), v.clone());
        }
        l
    });
    let mut peer = Peer { udid: k.udid.clone(), ..Default::default() };
    if k.remote {
        // A pairing file siboot X (or siboot X for iSH) kept: what it knew of the iPhone it's for.
        if let Some(own) = PairingRecord::from_bytes(&data).filter(|r| !r.peer.udid.is_empty()) {
            peer = own.peer;
        }
    }
    Some(PairingRecord { host, peer, lockdown, imported: name(), raw: Some(data) })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::pairing::record::plist_xml;

    /// A lockdown record as jitterbugpair writes one (the certificates are
    /// placeholders: only their presence counts here).
    pub fn lockdown_dict(udid: Option<&str>) -> Dictionary {
        let mut d = Dictionary::new();
        for k in ["HostCertificate", "HostPrivateKey", "DeviceCertificate", "RootCertificate", "RootPrivateKey"] {
            d.insert(k.into(), Value::Data(format!("-----BEGIN {k}-----\n").into_bytes()));
        }
        d.insert("HostID".into(), Value::String("3F2C1A55-6A1E-4C8B-9C3D-1E0F2B4A5D6C".into()));
        d.insert("SystemBUID".into(), Value::String("A1B2C3D4-0000-1111-2222-333344445555".into()));
        d.insert("WiFiMACAddress".into(), Value::String("aa:bb:cc:dd:ee:ff".into()));
        if let Some(u) = udid {
            d.insert("UDID".into(), Value::String(u.into()));
        }
        d
    }

    #[test]
    fn kinds_of_files() {
        let host = HostIdentity::generate();
        let remote = plist_xml(&host.base_dict());
        assert_eq!(kind_of(&remote), Kind { remote: true, lockdown: false, udid: String::new() });
        let lockdown = plist_xml(&lockdown_dict(Some("00008110-AAA")));
        assert_eq!(kind_of(&lockdown), Kind { remote: false, lockdown: true, udid: "00008110-AAA".into() });
        let mut both = lockdown_dict(None);
        for (k, v) in host.base_dict() {
            both.insert(k, v);
        }
        let k = kind_of(&plist_xml(&both));
        assert!(k.remote && k.lockdown);
        assert_eq!(k.records(), "RemotePairing and lockdown");
        // Binary plists too; a key pair that doesn't agree, a missing HostID, junk: none.
        let mut binary = Vec::new();
        plist::to_writer_binary(&mut binary, &Value::Dictionary(lockdown_dict(None))).unwrap();
        assert!(kind_of(&binary).lockdown);
        let mut wrong = host.base_dict();
        wrong.insert("public_key".into(), Value::Data(vec![1; 32]));
        assert!(!kind_of(&plist_xml(&wrong)).usable());
        let mut no_id = lockdown_dict(None);
        no_id.remove("HostID");
        assert!(!kind_of(&plist_xml(&no_id)).usable());
        assert!(!kind_of(b"hello").usable());
        assert!(!kind_of(&vec![b' '; MOST + 1]).usable());
        // siboot X's own record names its iPhone.
        let own = PairingRecord::new(host, Peer { udid: "00008120-OWN".into(), ..Default::default() });
        assert_eq!(kind_of(&own.to_xml()).udid, "00008120-OWN");
    }

    #[test]
    fn saved_loaded_and_cleared() {
        let _home = state::test_home();
        assert!(load_record().is_none());
        assert_eq!(save(b"junk", "/var/x/notes.txt").unwrap_err(), not_a_pairing_file("notes.txt"));
        let host = HostIdentity::generate();
        let mut both = lockdown_dict(None);
        for (k, v) in host.base_dict() {
            both.insert(k, v);
        }
        let raw = plist_xml(&both);
        let k = save(&raw, "Mine.mobiledevicepairing").unwrap();
        assert!(k.remote && k.lockdown);
        let r = load_record().unwrap();
        assert_eq!(r.remote().unwrap().identifier, host.identifier);
        assert_eq!(r.imported.as_deref(), Some("Mine.mobiledevicepairing"));
        assert_eq!(r.raw.as_deref(), Some(raw.as_slice()));
        let l = r.lockdown.as_ref().unwrap();
        assert!(l.contains_key("HostID") && !l.contains_key("private_key"), "the lockdown keys alone");
        // Handed over: the UDID put in where the lockdown record lacks it.
        let handed = parse(&r.handed_over("00008110-XYZ")).unwrap();
        assert_eq!(handed.get("UDID").and_then(Value::as_string), Some("00008110-XYZ"));
        assert!(handed.contains_key("private_key"));
        assert_eq!(r.handed_over(""), raw, "no UDID known: as it came");
        let (lock, remote) = r.split("00008110-XYZ");
        let lock = parse(&lock.unwrap()).unwrap();
        let remote = parse(&remote.unwrap()).unwrap();
        assert!(lock.contains_key("HostCertificate") && !lock.contains_key("public_key"));
        assert_eq!(lock.get("UDID").and_then(Value::as_string), Some("00008110-XYZ"));
        assert!(remote.contains_key("private_key") && !remote.contains_key("HostID"));
        clear();
        assert!(load_record().is_none() && name().is_none());
    }
}
