//! A RemotePairing record made over a lockdown record's tunnel, as a computer
//! makes one over the cable and iLoader X over Direct Connection
//! (rust-core/src/direct.rs, `remote_record`): the tunnel's own service for it
//! takes a host nobody has paired yet, and since lockdownd trusts the tunnel
//! already, this iPhone shows no code. As the a-Shell build's
//! device/remote_record.py.
//!
//! For a pairing file that holds a lockdown record alone, which from iOS 26.4
//! on opens Direct Connection only: SideStore, StikDebug and Loopback take a
//! RemotePairing record. siboot X's own pairing with Settings needs none of
//! this, and is never replaced by it (`App::add_remote_record`).
//!
//! The messages are those of rppairing.rs over RemoteXPC, and pair-setup in
//! the controller's role (M1, M3, M5), the other side of pairing/host.rs;
//! shapes and order follow jkcoxson/idevice (MIT).

use super::rppairing::{answers_handshake, other, Control, VerifyError, WIRE_VERSION};
use super::session::Session;
use crate::logf;
use crate::pairing::host::{hkdf_sha512, MODEL};
use crate::pairing::record::{HostIdentity, PairingRecord, Peer};
use crate::pairing::{opack, tlv8};
use crate::srp;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::Signer;
use plist::{Dictionary, Value};
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;

pub const SERVICE: &str = "com.apple.internal.dt.coredevice.untrusted.tunnelservice";
const NAME: &str = "siboot X";
/// What an iPhone that shows no code expects.
const CODE: &[u8] = b"000000";
const USER: &[u8] = b"Pair-Setup";

/// The next message's event, unless the iPhone refused to pair.
async fn event(c: &mut Control) -> Result<Json, VerifyError> {
    let reply = c.recv().await?;
    let event = reply.pointer("/message/plain/_0/event/_0").filter(|e| e.is_object())
        .ok_or_else(|| other("an answer without pairing data"))?;
    if let Some(refused) = event.get("pairingRejectedWithError") {
        let why = refused.pointer("/wrappedError/userInfo/NSLocalizedDescription").and_then(Json::as_str)
            .map(|w| format!(": {w}")).unwrap_or_default();
        return Err(other(format!("this iPhone refused to pair{why}")));
    }
    Ok(event.clone())
}

/// The handshake, and the pair-verify an unknown host fails: pair-setup
/// follows one (idevice's RemotePairingClient.connect).
async fn hello(c: &mut Control, host: &HostIdentity) -> Result<(), VerifyError> {
    c.send_plain(json!({"request": {"_0": {"handshake": {"_0": {
        "hostOptions": {"attemptPairVerify": true}, "wireProtocolVersion": WIRE_VERSION}}}}})).await?;
    if !answers_handshake(&c.recv().await?) {
        return Err(other("the handshake wasn't answered"));
    }
    match c.verify(&PairingRecord::new(host.clone(), Peer::default())).await {
        Err(VerifyError::NotPaired) if c.told_failed => Ok(()),
        Err(VerifyError::NotPaired) => c.send_plain(json!({"event": {"_0": {"pairVerifyFailed": {}}}})).await,
        Err(e) => Err(e),
        Ok(()) => Err(other("this iPhone knows a host that was just made")),
    }
}

/// Sends one of pair-setup's messages; what comes back, `state` checked.
async fn step(c: &mut Control, state: u8, entries: &[(u8, &[u8])]) -> Result<BTreeMap<u8, Vec<u8>>, VerifyError> {
    c.send_plain(json!({"event": {"_0": {"pairingData": {"_0": {
        "data": B64.encode(tlv8::encode(entries)), "kind": "setupManualPairing", "startNewSession": state == 2,
        "sendingHost": NAME}}}}})).await?;
    let mut said = event(c).await?;
    if said.get("awaitingUserConsent").is_some() {
        logf!("direct: this iPhone asks whether to trust it");
        said = event(c).await?;
    }
    let data = said.pointer("/pairingData/_0/data").and_then(Json::as_str).ok_or_else(|| other("an answer without pairing data"))?;
    let got = tlv8::decode(&B64.decode(data).map_err(other)?).map_err(other)?;
    if let Some(code) = got.get(&tlv8::ERROR) {
        return Err(other(format!("this iPhone refused pair-setup's M{} (error {})", state - 1, hex::encode(code))));
    }
    if got.get(&tlv8::STATE).is_some_and(|s| s != &[state]) {
        return Err(other(format!("pair-setup's M{state} expected")));
    }
    Ok(got)
}

/// Pair-setup M1 to M6 as the host `host`: the Peer paired with.
async fn setup(c: &mut Control, host: &HostIdentity) -> Result<Peer, VerifyError> {
    let empty = Vec::new();
    let m2 = step(c, 2, &[(tlv8::METHOD, &[0]), (tlv8::STATE, &[1])]).await?;
    let (Some(salt), Some(theirs)) = (m2.get(&tlv8::SALT).filter(|s| !s.is_empty()),
                                      m2.get(&tlv8::PUBLIC_KEY).filter(|k| !k.is_empty())) else {
        return Err(other("M2 without a salt or a public key"));
    };
    let group = srp::Group::rfc5054_3072_sha512();
    let client = srp::Client::new(&group);
    let session = client.process(USER, salt, theirs, &srp::x_with_user(&group, salt, USER, CODE)).map_err(other)?;
    let m4 = step(c, 4, &[(tlv8::STATE, &[3]), (tlv8::PUBLIC_KEY, &client.public()), (tlv8::PROOF, &session.proof)]).await?;
    if !session.verify_server(m4.get(&tlv8::PROOF).unwrap_or(&empty)) {
        return Err(other("this iPhone's proof doesn't match"));
    }

    let shared = group.hash.digest(&[&session.premaster]);
    let key = hkdf_sha512(&shared, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(other)?;
    let (name, public) = (host.identifier.as_bytes(), host.public_key());
    let mut signed = hkdf_sha512(&shared, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info").to_vec();
    signed.extend_from_slice(name);
    signed.extend_from_slice(&public);
    let signature = host.signing_key().sign(&signed).to_bytes();
    let mut ours = Dictionary::new();
    ours.insert("altIRK".into(), Value::Data(host.alt_irk.to_vec()));
    ours.insert("btAddr".into(), Value::String("11:22:33:44:55:66".into()));
    ours.insert("mac".into(), Value::Data(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66]));
    ours.insert("remotepairing_serial_number".into(), Value::String("AAAAAAAAAAAA".into()));
    ours.insert("accountID".into(), Value::String(host.identifier.clone()));
    ours.insert("model".into(), Value::String(MODEL.into()));
    ours.insert("name".into(), Value::String(NAME.into()));
    let inner = tlv8::encode(&[(tlv8::IDENTIFIER, name), (tlv8::PUBLIC_KEY, &public), (tlv8::SIGNATURE, &signature),
                               (tlv8::INFO, &opack::encode(&Value::Dictionary(ours)))]);
    let sealed = cipher.encrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg05"), Payload { msg: &inner, aad: b"" })
        .map_err(|_| other("cannot encrypt M5"))?;
    let m6 = step(c, 6, &[(tlv8::ENCRYPTED_DATA, &sealed), (tlv8::STATE, &[5])]).await?;
    let plain = cipher.decrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg06"),
                               Payload { msg: m6.get(&tlv8::ENCRYPTED_DATA).unwrap_or(&empty), aad: b"" })
        .map_err(|_| other("M6 can't be read"))?;
    let device = tlv8::decode(&plain).map_err(other)?;
    let info = opack::decode(device.get(&tlv8::INFO).unwrap_or(&empty)).map_err(other)?.into_dictionary().unwrap_or_default();
    let text = |k: &str| info.get(k).and_then(Value::as_string).unwrap_or("").to_string();
    Ok(Peer {
        udid: text("remotepairing_udid"), identifier: text("accountID"), name: text("name"), model: text("model"),
        alt_irk: info.get("altIRK").and_then(Value::as_data).map(<[u8]>::to_vec).unwrap_or_default(),
        public_key: device.get(&tlv8::PUBLIC_KEY).cloned().unwrap_or_default(),
    })
}

/// A new RemotePairing record for this iPhone, over `session`, or why it made
/// none.
pub async fn make(session: &Session) -> Result<PairingRecord, String> {
    let conn = session.connect(&[SERVICE]).await?;
    let pair = async {
        let mut c = Control::over_xpc(conn).await?;
        let mut host = HostIdentity::generate();
        hello(&mut c, &host).await?;
        let peer = setup(&mut c, &host).await?;
        // The file's alt_irk is this iPhone's, which says it from others on a network (idevice's RpPairingFile).
        if let Ok(irk) = peer.alt_irk.as_slice().try_into() {
            host.alt_irk = irk;
        }
        Ok::<_, VerifyError>(PairingRecord::new(host, peer))
    };
    pair.await.map_err(|e| e.to_string())
}
