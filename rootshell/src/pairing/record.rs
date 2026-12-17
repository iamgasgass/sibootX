//! Our long-term host identity and the RemotePairing record.
//!
//! The record is an XML plist with `public_key`, `private_key` (32-byte
//! Ed25519 seed), `identifier` and `alt_irk`: the layout jkcoxson/idevice reads
//! (so StikDebug and friends can import it). We add `peer_*` keys about the
//! paired iPhone; readers ignore keys they do not know.
//!
//! A pairing file made on a computer and imported (below iOS 27:
//! `super::imported`) is a PairingRecord too: its RemotePairing keys as
//! `host` (None without them), its lockdown record as `lockdown`, kept as it
//! came (`raw`) under its own name (`imported`).

use ed25519_dalek::SigningKey;
use plist::{Dictionary, Value};

use crate::siphash::siphash24;

#[derive(Clone)]
pub struct HostIdentity {
    seed: [u8; 32],
    pub identifier: String,
    pub alt_irk: [u8; 16],
}

#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub udid: String,
    pub identifier: String,
    pub name: String,
    pub model: String,
    pub alt_irk: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl HostIdentity {
    pub fn generate() -> Self {
        HostIdentity {
            seed: rand::random(),
            identifier: uuid::Uuid::new_v4().to_string().to_uppercase(),
            alt_irk: rand::random(),
        }
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// authTag for the TXT record: SipHash-2-4(altIRK, identifier), first six
    /// bytes of the little-endian result in reverse order.
    pub fn auth_tag(&self) -> [u8; 6] {
        let tag = siphash24(&self.alt_irk, self.identifier.as_bytes()).to_le_bytes();
        let mut out = [0u8; 6];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = tag[5 - i];
        }
        out
    }

    pub(crate) fn base_dict(&self) -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("public_key".into(), Value::Data(self.public_key().to_vec()));
        d.insert("private_key".into(), Value::Data(self.seed.to_vec()));
        d.insert("identifier".into(), Value::String(self.identifier.clone()));
        d.insert("alt_irk".into(), Value::Data(self.alt_irk.to_vec()));
        d
    }

    pub fn from_dict(d: &Dictionary) -> Option<Self> {
        let seed: [u8; 32] = d.get("private_key")?.as_data()?.try_into().ok()?;
        let identifier = d.get("identifier")?.as_string()?.to_string();
        let alt_irk: [u8; 16] = d
            .get("alt_irk")
            .and_then(Value::as_data)
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(rand::random);
        let identity = HostIdentity { seed, identifier, alt_irk };
        if let Some(public) = d.get("public_key").and_then(Value::as_data) {
            if public != identity.public_key() {
                return None;
            }
        }
        Some(identity)
    }
}

/// Every RemotePairing key a pairing file may hold (alt_irk is optional).
pub const REMOTE_KEYS: [&str; 4] = ["public_key", "private_key", "identifier", "alt_irk"];

#[derive(Clone)]
pub struct PairingRecord {
    /// The RemotePairing keys: None for an imported file with a lockdown
    /// record alone.
    pub host: Option<HostIdentity>,
    pub peer: Peer,
    /// An imported file's lockdown record (its keys besides REMOTE_KEYS).
    pub lockdown: Option<Dictionary>,
    /// An imported file's name.
    pub imported: Option<String>,
    /// An imported file's bytes, as it came.
    pub raw: Option<Vec<u8>>,
}

impl PairingRecord {
    /// siboot X's own pairing: its host identity and the iPhone it paired with.
    pub fn new(host: HostIdentity, peer: Peer) -> PairingRecord {
        PairingRecord { host: Some(host), peer, lockdown: None, imported: None, raw: None }
    }

    /// The RemotePairing keys, or why there are none.
    pub fn remote(&self) -> Result<&HostIdentity, String> {
        self.host.as_ref().ok_or_else(|| "this pairing has no RemotePairing record".to_string())
    }

    pub fn to_xml(&self) -> Vec<u8> {
        let Some(host) = &self.host else {
            return self.raw.clone().unwrap_or_default();
        };
        let mut d = host.base_dict();
        d.insert("peer_udid".into(), Value::String(self.peer.udid.clone()));
        d.insert("peer_identifier".into(), Value::String(self.peer.identifier.clone()));
        d.insert("peer_name".into(), Value::String(self.peer.name.clone()));
        d.insert("peer_model".into(), Value::String(self.peer.model.clone()));
        d.insert("peer_alt_irk".into(), Value::Data(self.peer.alt_irk.clone()));
        d.insert("peer_public_key".into(), Value::Data(self.peer.public_key.clone()));
        plist_xml(&d)
    }

    /// Only the RemotePairing keys: what apps import (SideStore rejects a file
    /// that looks like it holds a second, lockdown record).
    pub fn to_remote_only_xml(&self) -> Vec<u8> {
        match &self.host {
            Some(host) => plist_xml(&host.base_dict()),
            None => Vec::new(),
        }
    }

    /// The pairing file apps are given and Export saves. siboot X's own
    /// pairing: the RemotePairing keys alone. An imported file: as it came,
    /// each app reading the record it knows (iLoader X's CompositePairingFile),
    /// with the iPhone's UDID put in when its lockdown record has none, which
    /// minimuxer needs (pymobiledevice3 and idevicepair leave it out).
    pub fn handed_over(&self, udid: &str) -> Vec<u8> {
        let Some(raw) = &self.raw else { return self.to_remote_only_xml() };
        let udid = if udid.is_empty() { self.peer.udid.as_str() } else { udid };
        let has_udid = self.lockdown.as_ref().is_some_and(|l| l.get("UDID").and_then(Value::as_string)
            .is_some_and(|u| !u.is_empty()));
        if self.lockdown.is_none() || has_udid || udid.is_empty() {
            return raw.clone();
        }
        let Some(mut d) = plist::from_bytes::<Value>(raw).ok().and_then(Value::into_dictionary) else {
            return raw.clone();
        };
        d.insert("UDID".into(), Value::String(udid.to_string()));
        plist_xml(&d)
    }

    /// (lockdown, remote): each record alone as an XML plist, None without
    /// it. SideStore nightlies keep one file per protocol and reject a file
    /// holding both (iLoader X's SideStorePairingHandoff).
    pub fn split(&self, udid: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let Some(raw) = &self.raw else { return (None, Some(self.to_remote_only_xml())) };
        let d = plist::from_bytes::<Value>(raw).ok().and_then(Value::into_dictionary).unwrap_or_default();
        let remote = self.host.as_ref().map(|_| {
            let mut r = Dictionary::new();
            for k in REMOTE_KEYS {
                if let Some(v) = d.get(k) {
                    r.insert(k.into(), v.clone());
                }
            }
            plist_xml(&r)
        });
        let lockdown = self.lockdown.as_ref().map(|l| {
            let mut l = l.clone();
            let udid = if udid.is_empty() { self.peer.udid.as_str() } else { udid };
            let has = l.get("UDID").and_then(Value::as_string).is_some_and(|u| !u.is_empty());
            if !udid.is_empty() && !has {
                l.insert("UDID".into(), Value::String(udid.to_string()));
            }
            plist_xml(&l)
        });
        (lockdown, remote)
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let d = plist::from_bytes::<Value>(bytes).ok()?.into_dictionary()?;
        let host = HostIdentity::from_dict(&d)?;
        let text = |k: &str| d.get(k).and_then(Value::as_string).unwrap_or("").to_string();
        let data = |k: &str| d.get(k).and_then(Value::as_data).map(<[u8]>::to_vec).unwrap_or_default();
        Some(PairingRecord::new(
            host,
            Peer {
                udid: text("peer_udid"),
                identifier: text("peer_identifier"),
                name: text("peer_name"),
                model: text("peer_model"),
                alt_irk: data("peer_alt_irk"),
                public_key: data("peer_public_key"),
            },
        ))
    }
}

pub fn plist_xml(d: &Dictionary) -> Vec<u8> {
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &Value::Dictionary(d.clone())).expect("plist to memory");
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A pairing with another iPhone, for tests.
    pub fn record_for(udid: &str, identifier: &str, name: &str) -> PairingRecord {
        PairingRecord::new(
            HostIdentity::generate(),
            Peer { udid: udid.into(), identifier: identifier.into(), name: name.into(), model: "iPhone15,2".into(),
                   alt_irk: vec![0x6b; 16], public_key: vec![0x70; 32] },
        )
    }

    #[test]
    fn record_roundtrip() {
        let host = HostIdentity::generate();
        let record = PairingRecord::new(host.clone(), Peer { udid: "00008110-001A2C3E0E91801E".into(), ..Default::default() });
        let back = PairingRecord::from_bytes(&record.to_xml()).unwrap();
        assert_eq!(back.remote().unwrap().identifier, host.identifier);
        assert_eq!(back.remote().unwrap().public_key(), host.public_key());
        assert_eq!(back.peer.udid, "00008110-001A2C3E0E91801E");
    }
}
