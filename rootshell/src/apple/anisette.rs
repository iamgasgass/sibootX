//! Anisette v3: device-identity headers minted by a remote server that runs
//! Apple's ADI. The server never sees the Apple ID or password: it gets a
//! random keychain identifier and relays Apple's provisioning blobs.
//!
//! What Apple accepts changed in October/November 2026 (iLoader X's
//! `client_info_to_use`, siboot X 0.20): servers on Apple's Android ADI library
//! lead to -80046 at the token request, so only macOS- and Windows-library
//! servers are used; the Mac older than 10.13 the macOS-library servers name
//! is answered with -23782/-22406 for some accounts and refused the text
//! message for others, so sign-in reports a current Mac first. An identity
//! is provisioned under the client info it signs in with, so each (server,
//! client info) pair keeps its own identity.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

use super::gsa::GrandSlam;
use crate::{logf, state};

#[path = "on_device.rs"]
mod on_device;
pub use on_device::{forget_all as forget_on_device, on_device, ON_DEVICE};

/// The servers Settings › Anisette server lists: iLoader X's own list
/// (AnisetteServers.swift, `bundledDefaults` + `extras`), names and order as
/// it has them: SideStore's community list as iLoader X bundles it, then the
/// macOS-library servers that aren't on it, iLoader's first, and lillq's pool.
pub const LIST: &[(&str, &str)] = &[
    ("SideStore", "https://ani.sidestore.io"),
    ("SideStore (.app)", "https://ani.sidestore.app"),
    ("SideStore (.zip)", "https://ani.sidestore.zip"),
    ("SideStore (.xyz)", "https://ani.846969.xyz"),
    ("SideStore (New)", "https://new.ani.sidestore.io"),
    ("SideStore (Windows ADI)", "https://win.ani.sidestore.io"),
    ("jkcoxson", "https://mac-ani.jkcoxson.com"),
    ("jkcoxson (Mac ADI)", "https://ani.jkcoxson.com"),
    ("nythepegasus", "https://ani.npeg.us"),
    ("Macley", "http://5.249.163.88:6969"),
    ("WE. Studio", "https://anisette.wedotstud.io"),
    ("SteX", "https://ani.xu30.top"),
    ("owoellen", "https://ani.owoellen.rocks"),
    ("iDH Server", "https://ani.idevicehacked.com"),
    ("neoarz", "https://ani.neoarz.com"),
    ("pythonplayer123", "https://ani3server.fly.dev"),
    ("Jayden's Server", "https://ani.jaydenha.uk"),
    ("crystall1nedev's server", "https://anisette.crystall1ne.dev"),
    ("ethxn's omnisette server :3", "https://omni.ethxn.xyz"),
    ("iLoader (Mac ADI)", "https://ani.iloader.app"),
    ("iLoader 2 (Mac ADI)", "https://ani2.iloader.app"),
    ("StikStore (Mac ADI)", "https://ani3.stikstore.app"),
    ("StikStore 2 (Mac ADI)", "https://ani2.stikstore.app"),
    ("lillq", "https://anisette.lillq.me"),
];

/// The servers Auto tries, in iLoader X Auto's order (`candidates`): the
/// macOS-library servers (`MAC_ORDER`), iLoader's first, then jkcoxson's
/// (`NEWER_MAC_ORDER`), lillq's pool (offline since December 2026) and the
/// Windows-library one. The Android-library servers are listed but never
/// tried: since 2026-10-21 Apple refuses the sign-in token made through them
/// (-80046). (A test checks it against `LIST` and `library`.)
pub const SERVERS: &[&str] = &[
    "https://ani.iloader.app",
    "https://new.ani.sidestore.io",
    "https://ani3.stikstore.app",
    "https://ani2.stikstore.app",
    "https://ani2.iloader.app",
    "https://mac-ani.jkcoxson.com",
    "https://ani.jkcoxson.com",
    "https://anisette.lillq.me",
    "https://win.ani.sidestore.io",
];

/// Apple's ADI library a server makes its anisette with, as iLoader X tells
/// them (`ADILibrary`): an identity works on every server of its library and
/// nowhere else; lillq's pool has identities of its own. jkcoxson's servers
/// run a newer macOS one since December 2026, whose identities the other
/// macOS-library servers don't take (nor it theirs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Library { Pool, Mac, NewerMac, Windows, Android, /** On this iPhone (on_device.rs). */ Device }

impl Library {
    /// How the page names it.
    pub fn key(self) -> &'static str {
        match self {
            Library::Pool => "pool",
            Library::Mac => "mac",
            Library::NewerMac => "newermac",
            Library::Windows => "windows",
            Library::Android => "android",
            Library::Device => "device",
        }
    }

    /// Whether several servers run it with one identity.
    fn shared(self) -> bool {
        matches!(self, Library::Mac | Library::NewerMac | Library::Windows)
    }
}

const POOL_HOSTS: &[&str] = &["anisette.lillq.me"];
/// The macOS-library hosts, in the order Auto tries them (iLoader X's `macADIOrder`).
const MAC_ORDER: &[&str] = &["ani.iloader.app", "new.ani.sidestore.io", "ani3.stikstore.app", "ani2.stikstore.app",
                             "ani2.iloader.app"];
/// jkcoxson's, on the newer macOS library.
const NEWER_MAC_ORDER: &[&str] = &["mac-ani.jkcoxson.com", "ani.jkcoxson.com"];
const WINDOWS_HOSTS: &[&str] = &["win.ani.sidestore.io"];

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// A server's name on iLoader X's list.
pub fn name_of(url: &str) -> Option<&'static str> {
    let url = url.trim_end_matches('/');
    LIST.iter().find(|(_, u)| *u == url).map(|(n, _)| *n)
}

/// The library `url` runs: a known host's, else what iLoader X's list calls
/// it ("… (Mac ADI)", "… (Windows ADI)"), else Android's.
pub fn library(url: &str) -> Library {
    if url == ON_DEVICE {
        return Library::Device;
    }
    let h = host_of(url);
    if POOL_HOSTS.contains(&h.as_str()) {
        return Library::Pool;
    }
    if MAC_ORDER.contains(&h.as_str()) {
        return Library::Mac;
    }
    if NEWER_MAC_ORDER.contains(&h.as_str()) {
        return Library::NewerMac;
    }
    if WINDOWS_HOSTS.contains(&h.as_str()) {
        return Library::Windows;
    }
    let name = name_of(url).unwrap_or("").to_ascii_lowercase();
    if name.contains("mac adi") { Library::Mac } else if name.contains("windows") { Library::Windows } else { Library::Android }
}

/// A server that failed by itself is tried after the others of its library
/// for this long, in seconds (iLoader X's RecentFailures).
const FAILED_FOR: u64 = 12 * 60 * 60;

fn failures(now: u64) -> std::collections::BTreeMap<String, u64> {
    let mut kept: std::collections::BTreeMap<String, u64> = std::fs::read(state::path("anisette-failing")).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    kept.retain(|_, at| *at <= now && now - *at < FAILED_FOR);
    kept
}

/// The servers that failed by themselves lately.
pub fn failing() -> Vec<String> {
    failures(crate::install::now()).into_keys().collect()
}

/// Remembers that `server` failed by itself, or forgets it once it signed in.
pub fn note_answer(server: &str, answered: bool) {
    let now = crate::install::now();
    let mut kept = failures(now);
    if answered {
        if kept.remove(server).is_none() {
            return;
        }
    } else if kept.insert(server.to_string(), now).is_some() {
        return; // since it first failed
    }
    if let Ok(b) = serde_json::to_vec(&kept) {
        let _ = state::write_private(&state::path("anisette-failing"), &b);
    }
}

/// Auto's order, as iLoader X's: `first` (the server that signed in last)
/// with the rest of its library, then the macOS-library servers, jkcoxson's,
/// lillq's pool and the Windows-library ones; in each library the servers in
/// `down` (`failing`) go last. Staying on the library keeps the anisette
/// identity, and with it Apple's trust and the saved token: moving costs a
/// new second factor. lillq's identities work nowhere else, so once its pool
/// has failed it waits for its own place.
pub fn candidates(first: Option<&str>, down: &[String]) -> Vec<String> {
    fn add(out: &mut Vec<String>, group: &[&str], down: &[String]) {
        for late in [false, true] {
            for u in group.iter().filter(|u| down.iter().any(|d| d == *u) == late) {
                if !out.iter().any(|o| o == u) {
                    out.push(u.to_string());
                }
            }
        }
    }
    let of = |kind: Library| SERVERS.iter().copied().filter(|u| library(u) == kind).collect::<Vec<_>>();
    let mut out: Vec<String> = Vec::new();
    if let Some(first) = first.filter(|f| *f != ON_DEVICE) {
        let kind = library(first);
        if kind.shared() {
            let mut group = vec![first];
            group.extend(of(kind));
            add(&mut out, &group, down);
        } else if kind != Library::Pool || !down.iter().any(|d| d == first) {
            add(&mut out, &[first], down);
        }
    }
    for kind in [Library::Mac, Library::NewerMac, Library::Pool, Library::Windows] {
        add(&mut out, &of(kind), down);
    }
    out
}

/// `server` and the servers of Auto's order that share its identity (iLoader
/// X's `sameLibrary`): what Madeira is handed.
pub fn same_library(server: &str) -> Vec<String> {
    let kind = library(server);
    let mut out = vec![server.to_string()];
    if kind.shared() {
        out.extend(SERVERS.iter().filter(|u| **u != server && library(u) == kind).map(|u| u.to_string()));
    }
    out
}

/// The other servers asked for `server`'s identity when it doesn't answer:
/// those of its library, none when the user chose one server.
fn siblings(server: &str) -> Vec<String> {
    if chosen().is_some() { Vec::new() } else { same_library(server).split_off(1) }
}

const AKD_USER_AGENT: &str = "akd/1.0 CFNetwork/808.1.4";
/// "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info
/// with `<macOS;` with HTTP 503 (iloader #1203/#1205; 1.1.1's current Mac
/// did, checked again 2026-11-27), the same Mac as `<Mac OS X;26.6;25F84>`
/// is taken.
pub const CURRENT_MAC_CLIENT_INFO: &str = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const CURRENT_MAC_USER_AGENT: &str = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)";
/// Stock client infos of anisette-v3-server/omnisette: every public server
/// that still hands them out runs Apple's Android library.
const STOCK_CLIENTS: [&str; 2] = ["<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>"];

/// A choice siboot X 1.1.2 and earlier kept in anisette-choice moves into
/// the settings (BariStore keeps it there), added to the user's servers when
/// it's none of siboot X's.
fn migrate() {
    let Ok(old) = std::fs::read_to_string(state::path("anisette-choice")) else { return };
    let _ = std::fs::remove_file(state::path("anisette-choice"));
    let old = old.trim().trim_end_matches('/').to_string();
    if old.starts_with("https://") || old.starts_with("http://") {
        let mut listed = listed();
        if name_of(&old).is_none() && !listed.contains(&old) {
            listed.push(old.clone());
        }
        state::save_settings(&serde_json::json!({"anisette": old, "anisette_servers": listed}));
    }
}

/// The user's servers as saved.
pub fn listed() -> Vec<String> {
    state::settings()["anisette_servers"].as_array().map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string))
        .collect()).unwrap_or_default()
}

/// The server picked under Settings › Anisette server, or the engine on this
/// iPhone, if any: sign-in then uses only it ("Auto" tries them all).
pub fn chosen() -> Option<String> {
    migrate();
    let url = state::setting_text("anisette").trim().trim_end_matches('/').to_string();
    (url.starts_with("https://") || url.starts_with("http://") || url == ON_DEVICE).then_some(url)
}

/// The servers the user added (with one chosen before that list existed).
pub fn added() -> Vec<String> {
    migrate();
    let mut out = listed();
    if let Some(c) = chosen().filter(|c| c != ON_DEVICE) {
        if name_of(&c).is_none() && !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Picks `url` (one of siboot X's servers or the user's, or ON_DEVICE), or
/// Auto for "".
pub fn choose(url: &str) -> Result<(), String> {
    let url = url.trim().trim_end_matches('/');
    if !url.is_empty() && url != ON_DEVICE && !url.starts_with("https://") && !url.starts_with("http://") {
        return Err("An anisette server's address starts with https://".into());
    }
    state::save_settings(&serde_json::json!({"anisette": url}));
    Ok(())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientInfo {
    pub client_info: String,
    pub user_agent: String,
    /// The client configuration's (clientconfig.rs), for this iPhone's own
    /// engine alone: the Xcode version, the language, and what tells its
    /// identity from siboot X's Mac's. `Claim::info` drops a server's.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub xcode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub locale: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub identity: String,
}

impl ClientInfo {
    pub fn xcode(&self) -> &str {
        if self.xcode.is_empty() { super::clientconfig::XCODE } else { &self.xcode }
    }

    pub fn locale(&self) -> &str {
        if self.locale.is_empty() { super::clientconfig::LOCALE } else { &self.locale }
    }
}

/// Whether a server advertising `info` runs Apple's Android ADI library.
fn android_adi(info: &ClientInfo) -> bool {
    let c = info.client_info.trim();
    STOCK_CLIENTS.iter().any(|s| c.starts_with(s)) || c.contains("<Android;")
}

/// The macOS version a client info names, as (major, minor).
fn mac_version(client: &str) -> Option<(u32, u32)> {
    let rest = ["<macOS;", "<Mac OS X;"].iter().find_map(|m| client.split_once(m).map(|(_, r)| r))?;
    let mut parts = rest.split([';', '>']).next()?.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

/// Which client GrandSlam is told it is talking to. Apple's front end has
/// answered one or another with HTTP 503 at different times (Android since
/// 2026-10-15, Xcode since September), so sign-in rotates through them; a
/// 503 comes before the password is checked.
///
/// Checked live on 2026-11-27 with a made-up account through the
/// macOS-library servers: Apple answers -20970 ("account information
/// entered incorrectly": it took the client and identity) both as advertised
/// (`<MacBookPro13,3> <Mac OS X;10.12.6>`) and as the current Mac; the
/// current Mac spelt `<macOS;` gets HTTP 503; a Windows PC claimed on them
/// fails provisioning. The current Mac comes first: as the old Mac, Apple
/// asks many accounts for a text message and then refuses to send it (a bare
/// 403 since October 2026, iloader 2.4.1/2.4.2, xtool #345) or answers
/// -23782 (macOS 10.13 required).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// A current Mac, as SideStore and iLoader X report.
    CurrentMac,
    /// Exactly what the server advertises.
    Advertised,
}

impl Claim {
    pub const ALL: [Claim; 2] = [Claim::CurrentMac, Claim::Advertised];

    pub fn name(self) -> &'static str {
        match self {
            Claim::Advertised => "advertised",
            Claim::CurrentMac => "current-mac",
        }
    }

    pub fn from_name(name: &str) -> Option<Claim> {
        Claim::ALL.into_iter().find(|c| c.name() == name)
    }

    /// The client info this claim makes for a server advertising `advertised`.
    pub fn info(self, advertised: &ClientInfo) -> ClientInfo {
        match self {
            Claim::Advertised => {
                let ua = advertised.user_agent.trim();
                // jkcoxson's servers name a Mac in the spelling Apple answers with HTTP 503 (CURRENT_MAC_CLIENT_INFO).
                ClientInfo { client_info: advertised.client_info.trim().replacen("<macOS;", "<Mac OS X;", 1),
                             user_agent: if ua.is_empty() { AKD_USER_AGENT } else { ua }.into(), ..Default::default() }
            }
            Claim::CurrentMac => ClientInfo { client_info: CURRENT_MAC_CLIENT_INFO.into(), user_agent: CURRENT_MAC_USER_AGENT.into(),
                                              ..Default::default() },
        }
    }
}

#[derive(Clone)]
pub struct Anisette {
    /// Made the identity, names its file, provisions.
    pub server: String,
    /// The server that answered last, kept with the identity.
    via: String,
    /// What this identity signs in as.
    pub info: ClientInfo,
    keychain_id: [u8; 16],
    adi_pb: Option<Vec<u8>>,
    /// The Mac this iPhone's own engine is to ADI, whose file only opens with
    /// it, and the routing Apple gave it (on_device.rs).
    host: [u8; 16],
    routing: String,
    /// The client configuration it was opened with; a server's has none.
    config: super::clientconfig::Config,
}

#[derive(Clone, Debug)]
pub struct Headers {
    pub machine_id: String,
    pub otp: String,
    pub routing_info: String,
    pub device_id: String,
    /// The client configuration's (clientconfig.rs): headers sent besides
    /// these, and the cpd's language.
    pub extra: Vec<(&'static str, String)>,
    pub locale: String,
}

fn state_path(server: &str, info: &ClientInfo) -> std::path::PathBuf {
    let host = server.trim_start_matches("https://").replace(['/', ':'], "_");
    let kind = hex::encode(&Sha256::digest(info.client_info.as_bytes())[..4]);
    state::path(&format!("anisette-{host}-{kind}.plist"))
}

impl Anisette {
    /// What `server` advertises (/v3/client_info). Servers on Apple's
    /// Android library are refused: Apple turns down their token (-80046).
    pub async fn advertised(http: &crate::http::Client, server: &str) -> Result<ClientInfo, String> {
        if server == ON_DEVICE {
            return Ok(on_device::info(&super::clientconfig::current()));
        }
        let advertised: ClientInfo = http.get(format!("{server}/v3/client_info"))
            .timeout(Duration::from_secs(30))
            .send().await.map_err(|e| format!("{server}: {e}"))?
            .error_for_status().map_err(|e| format!("{server}: {e}"))?
            .json().await.map_err(|e| format!("{server}: bad client_info: {e}"))?;
        if android_adi(&advertised) || advertised.client_info.trim().is_empty() {
            return Err(format!("{server} runs Apple's Android ADI library, which Apple refuses (-80046)"));
        }
        Ok(advertised)
    }

    /// What `server` advertises, for a sign-in saved before its route kept
    /// it; when it doesn't answer, what another server of its library does,
    /// if `claim` with it gives the identity `server` made here.
    pub async fn advertised_for(http: &crate::http::Client, server: &str, claim: Claim) -> Result<ClientInfo, String> {
        let first = match Anisette::advertised(http, server).await {
            Ok(a) => return Ok(a),
            Err(e) => e,
        };
        logf!("anisette: {first}");
        for other in siblings(server) {
            match Anisette::advertised(http, &other).await {
                Ok(a) if Anisette::new(server, &a, claim).is_some_and(|i| i.adi_pb.is_some()) => return Ok(a),
                Ok(_) => {}
                Err(e) => logf!("anisette: {e}"),
            }
        }
        Err(first)
    }

    /// The anisette identity for `server` signing in as `claim`; None when
    /// the claim does not fit: only a server naming a Mac can claim another.
    pub fn new(server: &str, advertised: &ClientInfo, claim: Claim) -> Option<Anisette> {
        if server == ON_DEVICE {
            return (claim == Claim::CurrentMac).then(Anisette::of_this_iphone);
        }
        if claim == Claim::CurrentMac && mac_version(&advertised.client_info).is_none() {
            return None;
        }
        let info = claim.info(advertised);
        let mut a = Anisette { server: server.into(), via: server.into(), info,
                               keychain_id: rand::random(), adi_pb: None, host: [0; 16], routing: String::new(), config: Default::default() };
        if let Ok(Value::Dictionary(d)) = plist::from_file::<_, Value>(a.state_path()) {
            if let (Some(id), Some(pb)) = (d.get("keychain_identifier").and_then(Value::as_data),
                                           d.get("adi_pb").and_then(Value::as_data)) {
                if let Ok(id) = id.try_into() {
                    a.keychain_id = id;
                    a.adi_pb = Some(pb.to_vec());
                }
            }
            if let Some(via) = d.get("via").and_then(Value::as_string).filter(|v| siblings(server).iter().any(|s| s == v)) {
                a.via = via.into();
            }
        }
        Some(a)
    }

    /// The identity this server signs in with: its 16 bytes and its
    /// provisioning (adi.pb), which SideStore and Madeira take over with a
    /// sign-in (handoff.rs). None before it is provisioned.
    pub fn identity(&self) -> Option<([u8; 16], Vec<u8>)> {
        self.adi_pb.clone().map(|pb| (self.keychain_id, pb))
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn device_id(&self) -> String {
        self.config.get("customDeviceID").cloned()
            .unwrap_or_else(|| uuid::Uuid::from_bytes(self.keychain_id).to_string())
    }

    fn state_path(&self) -> std::path::PathBuf {
        if self.server == ON_DEVICE {
            return on_device::state_path(&self.info);
        }
        state_path(&self.server, &self.info)
    }

    fn local_user(&self) -> String {
        self.config.get("customLocalUserID").cloned().unwrap_or_else(|| hex::encode(Sha256::digest(self.keychain_id)))
    }

    pub fn forget(&mut self) {
        self.keychain_id = rand::random();
        self.adi_pb = None;
        if self.server == ON_DEVICE {
            (self.host, self.routing) = (rand::random(), String::new());
        }
        let _ = std::fs::remove_file(self.state_path());
    }

    fn save(&self) {
        let mut d = Dictionary::new();
        d.insert("keychain_identifier".into(), Value::Data(self.keychain_id.to_vec()));
        if let Some(pb) = &self.adi_pb {
            d.insert("adi_pb".into(), Value::Data(pb.clone()));
        }
        if self.via != self.server {
            d.insert("via".into(), Value::String(self.via.clone()));
        }
        let _ = state::write_private(&self.state_path(), &crate::pairing::record::plist_xml(&d));
    }

    /// Fresh headers, provisioning first when needed. With `sim`, the server
    /// first applies the resync data GrandSlam sent with an hsc 434.
    pub async fn headers(&mut self, http: &crate::http::Client, gs: &GrandSlam, sim: Option<&str>)
        -> Result<Headers, String>
    {
        if self.server == ON_DEVICE {
            return self.headers_on_device(gs, sim).await;
        }
        for _ in 0..3 {
            if self.adi_pb.is_none() {
                self.provision(gs).await?;
            }
            let mut body = serde_json::json!({
                "identifier": B64.encode(self.keychain_id),
                "adi_pb": B64.encode(self.adi_pb.as_ref().unwrap()),
            });
            if let Some(sim) = sim {
                body["sim"] = sim.into();
                body["device_id"] = self.device_id().into();
                body["md_lu"] = self.local_user().into();
            }
            let reply = self.ask_headers(|server, tries| Self::get_headers(http, server, &body, tries)).await?;
            let text = |k: &str| reply.get(k).and_then(|v| v.as_str()).map(str::to_string);
            match text("result").as_deref() {
                Some("Headers") => return Ok(Headers {
                    machine_id: text("X-Apple-I-MD-M").unwrap_or_default(),
                    otp: text("X-Apple-I-MD").unwrap_or_default(),
                    routing_info: text("X-Apple-I-MD-RINFO").unwrap_or_else(|| "17106176".into()),
                    device_id: self.device_id(),
                    extra: Vec::new(),
                    locale: self.info.locale().into(),
                }),
                _ => {
                    let message = text("message").unwrap_or_else(|| reply.to_string());
                    logf!("anisette: {} get_headers: {message}", self.server);
                    if message.contains("-45061") {
                        self.forget();
                        continue;
                    }
                    return Err(format!("anisette server refused: {message}"));
                }
            }
        }
        Err("anisette provisioning kept failing".into())
    }

    /// The reply of the server that answered last, else of the identity's
    /// own, else of another of its library, which stays the one asked (kept
    /// with the identity; BariStore 1.6.2). Only the identity's own server
    /// can say it's lost (-45061): another that refuses it is passed over.
    async fn ask_headers<F>(&mut self, ask: impl Fn(String, u32) -> F) -> Result<serde_json::Value, String>
        where F: std::future::Future<Output = Result<serde_json::Value, String>>
    {
        let mut servers = vec![self.via.clone()];
        for s in std::iter::once(self.server.clone()).chain(siblings(&self.server)) {
            if !servers.contains(&s) {
                servers.push(s);
            }
        }
        let tries = if servers.len() == 1 { 3 } else { 2 };
        let (mut first, mut refused) = (None, None);
        for server in servers {
            let reply = match ask(server.clone(), tries).await {
                Ok(r) => r,
                Err(e) => {
                    logf!("anisette: {e}");
                    first.get_or_insert(e);
                    continue;
                }
            };
            if reply["result"] != "Headers" {
                let message = reply["message"].as_str().unwrap_or("").to_string();
                if server == self.server {
                    if message.contains("-45061") {
                        return Ok(reply);
                    }
                    refused = Some(reply);
                }
                logf!("anisette: {server} refuses {}'s identity: {message}", self.server);
                first.get_or_insert(format!("{server} refused the identity"));
                continue;
            }
            if server != self.via {
                logf!("anisette: {server} answers for {}'s identity", self.server);
                self.via = server;
                self.save();
            }
            return Ok(reply);
        }
        refused.ok_or_else(|| first.unwrap_or_default())
    }

    /// POST /v3/get_headers; a 5xx is asked again (servers have answered one
    /// request in three with 502 at times), `tries` times in all.
    async fn get_headers(http: &crate::http::Client, server: String, body: &serde_json::Value, tries: u32)
        -> Result<serde_json::Value, String>
    {
        let mut asked = 0;
        loop {
            asked += 1;
            let resp = http.post(format!("{server}/v3/get_headers"))
                .json(body).timeout(Duration::from_secs(20)).send().await
                .map_err(|e| format!("{server}: {e}"))?;
            if resp.status().is_server_error() && asked < tries {
                logf!("anisette: {server} answered {}; asking again", resp.status());
                crate::rt::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            return resp.error_for_status().map_err(|e| format!("{server}: {e}"))?
                .json().await.map_err(|e| format!("{server}: {e}"));
        }
    }

    async fn provision(&mut self, gs: &GrandSlam) -> Result<(), String> {
        let start = gs.url("midStartProvisioning")?;
        let finish = gs.url("midFinishProvisioning")?;
        // https -> wss; a custom server on the local network may be http -> ws.
        let ws_url = format!("ws{}/v3/provisioning_session", self.server.trim_start_matches("http"));
        let mut ws = crate::rt::time::timeout(Duration::from_secs(30), crate::http::websocket(&ws_url)).await
            .map_err(|_| "anisette provisioning socket timed out".to_string())?
            .map_err(|e| format!("anisette provisioning socket: {e}"))?;
        let mut extra = crate::http::HeaderMap::new();
        extra.insert("X-Apple-I-MD-LU", self.local_user());
        extra.insert("X-Mme-Device-Id", self.device_id());
        loop {
            let text = crate::rt::time::timeout(Duration::from_secs(30), ws.next_text()).await
                .map_err(|_| "anisette provisioning timed out".to_string())?
                .map_err(|e| e.to_string())?
                .ok_or("anisette provisioning socket closed")?;
            let m: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let field = |k: &str| m.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let reply = match field("result").as_str() {
                "GiveIdentifier" => serde_json::json!({"identifier": B64.encode(self.keychain_id)}),
                "GiveStartProvisioningData" => {
                    let mut body = Dictionary::new();
                    body.insert("Header".into(), Value::Dictionary(Dictionary::new()));
                    body.insert("Request".into(), Value::Dictionary(Dictionary::new()));
                    let r = gs.plist_post(&start, &body, Some(extra.clone())).await?;
                    serde_json::json!({"spim": r.get("spim").and_then(Value::as_string).unwrap_or("")})
                }
                "GiveEndProvisioningData" => {
                    let mut request = Dictionary::new();
                    request.insert("cpim".into(), Value::String(field("cpim")));
                    let mut body = Dictionary::new();
                    body.insert("Header".into(), Value::Dictionary(Dictionary::new()));
                    body.insert("Request".into(), Value::Dictionary(request));
                    let r = gs.plist_post(&finish, &body, Some(extra.clone())).await?;
                    let s = |k: &str| r.get(k).and_then(Value::as_string).unwrap_or("").to_string();
                    serde_json::json!({"ptm": s("ptm"), "tk": s("tk")})
                }
                "ProvisioningSuccess" => {
                    self.adi_pb = Some(B64.decode(field("adi_pb")).map_err(|e| e.to_string())?);
                    ws.close().await;
                    self.save();
                    logf!("anisette: provisioned with {}", self.server);
                    return Ok(());
                }
                other => return Err(format!("anisette provisioning failed: {other} {}", field("message"))),
            };
            ws.send_text(&reply.to_string()).await.map_err(|e| e.to_string())?;
        }
    }
}

impl Headers {
    /// The cpd ("client provided data") dictionary GrandSlam requests carry.
    pub fn cpd(&self) -> Dictionary {
        let mut d = Dictionary::new();
        for (k, v) in [("bootstrap", "true"), ("icscrec", "true"), ("loc", &self.locale),
                       ("pbe", "false"), ("prkgen", "true"), ("svct", "iCloud")] {
            d.insert(k.into(), Value::String(v.into()));
        }
        for (k, v) in self.pairs() {
            d.insert(k.into(), Value::String(v));
        }
        d
    }

    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            ("X-Mme-Device-Id", self.device_id.clone()),
            ("X-Apple-I-MD", self.otp.clone()),
            ("X-Apple-I-MD-M", self.machine_id.clone()),
        ];
        pairs.extend(self.extra.iter().cloned());
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A saved sign-in goes on through another server of its library while
    /// its own is down; only its own can say the identity is lost, and a
    /// server the user chose is the only one asked.
    #[test]
    fn another_server_of_the_library_answers() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        const MAC: &str = "https://new.ani.sidestore.io";
        const OTHER: &str = "https://ani.iloader.app";
        let adv = ClientInfo { client_info: "<MacBookPro18,3> <Mac OS X;26.6;25F84> <x>".into(), user_agent: "akd".into(), ..Default::default() };
        let mut a = Anisette::new(MAC, &adv, Claim::Advertised).unwrap();
        a.adi_pb = Some(b"adi".to_vec());
        a.save();
        let run = |a: &mut Anisette, other: serde_json::Value| {
            let asked = std::cell::RefCell::new(Vec::new());
            let reply = crate::rt::block_on(a.ask_headers(|server, _| {
                asked.borrow_mut().push(server.clone());
                let reply = if server == MAC { Err("down".to_string()) } else { Ok(other.clone()) };
                async move { reply }
            }));
            (reply, asked.into_inner())
        };
        assert!(run(&mut a, serde_json::json!({"result": "Error", "message": "-45061"})).0.is_err());
        assert_eq!(a.via, MAC);
        let good = serde_json::json!({"result": "Headers"});
        assert_eq!(run(&mut a, good.clone()), (Ok(good.clone()), vec![MAC.to_string(), OTHER.to_string()]));
        let mut again = Anisette::new(MAC, &adv, Claim::Advertised).unwrap();
        assert_eq!((again.via.as_str(), again.adi_pb.as_deref()), (OTHER, Some(&b"adi"[..])));
        assert_eq!(run(&mut again, good.clone()).1, [OTHER]);
        choose(MAC).unwrap();
        let mut only = Anisette::new(MAC, &adv, Claim::Advertised).unwrap();
        assert_eq!(run(&mut only, good), (Err("down".into()), vec![MAC.to_string()]));
        choose("").unwrap();
        only.forget();
    }

    #[test]
    fn an_old_choice_moves_into_the_settings_and_the_users_list() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        std::fs::write(state::path("anisette-choice"), "https://own.example/\n").unwrap();
        assert_eq!(chosen().as_deref(), Some("https://own.example"));
        assert!(!state::path("anisette-choice").exists());
        assert_eq!(added(), vec!["https://own.example".to_string()]);
        choose("").unwrap();
        assert_eq!(chosen(), None);
        assert_eq!(added(), vec!["https://own.example".to_string()]);
        choose(SERVERS[0]).unwrap();
        assert_eq!(added(), vec!["https://own.example".to_string()]);
        assert!(choose("ftp://x").is_err());
        let _ = std::fs::remove_file(state::path("settings.json"));
    }

    #[test]
    fn the_list_is_iloader_xs_and_auto_keeps_to_a_library() {
        assert_eq!(LIST.len(), 24);
        assert_eq!(name_of("https://ani2.iloader.app/"), Some("iLoader 2 (Mac ADI)"));
        // Auto's order is the list's macOS servers, jkcoxson's, the pool and Windows, in iLoader X's order.
        let of = |kind: Library, order: &[&str]| {
            let mut l: Vec<&str> = LIST.iter().map(|(_, u)| *u).filter(|u| library(u) == kind).collect();
            l.sort_by_key(|u| order.iter().position(|h| *h == host_of(u)).unwrap_or(order.len()));
            l
        };
        let derived = [of(Library::Mac, MAC_ORDER), of(Library::NewerMac, NEWER_MAC_ORDER), of(Library::Pool, &[]),
                       of(Library::Windows, &[])].concat();
        assert_eq!(derived, SERVERS);
        assert_eq!(library("https://ani.sidestore.io"), Library::Android);
        assert_eq!(library("http://5.249.163.88:6969"), Library::Android);
        assert_eq!(library("https://own.example"), Library::Android);
        assert_eq!(library("https://ani.jkcoxson.com").key(), "newermac");
        // The server that signed in last, then its library, then the others.
        let c = candidates(Some("https://ani2.iloader.app"), &[]);
        assert_eq!(&c[..3], ["https://ani2.iloader.app", "https://ani.iloader.app", "https://new.ani.sidestore.io"]);
        assert_eq!(c.iter().position(|u| u == "https://anisette.lillq.me"), Some(7));
        assert_eq!(c.len(), SERVERS.len());
        assert_eq!(candidates(None, &[]), SERVERS);
        assert_eq!(candidates(Some("https://own.example"), &[])[..2], ["https://own.example", "https://ani.iloader.app"]);
        assert_eq!(candidates(Some("https://ani.jkcoxson.com"), &[])[..3],
                   ["https://ani.jkcoxson.com", "https://mac-ani.jkcoxson.com", "https://ani.iloader.app"]);
        // One that failed lately goes after the others of its library; lillq's pool to its own place.
        let down = [SERVERS[0].to_string()];
        let c = candidates(Some(SERVERS[0]), &down);
        assert_eq!((c[0].as_str(), c[4].as_str(), c.len()), (SERVERS[1], SERVERS[0], SERVERS.len()));
        let lillq = "https://anisette.lillq.me";
        assert_eq!(candidates(Some(lillq), &[])[0], lillq);
        assert_eq!(candidates(Some(lillq), &[lillq.to_string()]).iter().position(|u| u == lillq), Some(7));
        // What Madeira is handed takes the identity.
        assert_eq!(same_library(lillq), [lillq]);
        assert!(same_library("https://ani2.stikstore.app").iter().skip(1).all(|u| library(u) == Library::Mac));
        assert_eq!(same_library("https://ani2.stikstore.app").len(), 5);
        assert_eq!(same_library("https://ani.jkcoxson.com"), ["https://ani.jkcoxson.com", "https://mac-ani.jkcoxson.com"]);
        assert_eq!(same_library("https://win.ani.sidestore.io"), ["https://win.ani.sidestore.io"]);
    }

    #[test]
    fn a_server_that_fails_is_tried_later_until_it_answers() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("anisette-failing"));
        note_answer(SERVERS[0], true);
        assert!(!state::path("anisette-failing").exists());
        note_answer(SERVERS[0], false);
        assert_eq!(failing(), [SERVERS[0]]);
        assert!(failures(crate::install::now() + FAILED_FOR + 5).is_empty());
        note_answer(SERVERS[0], true);
        assert!(failing().is_empty());
        std::fs::write(state::path("anisette-failing"), b"[1]").unwrap();
        assert!(failing().is_empty());
        let _ = std::fs::remove_file(state::path("anisette-failing"));
    }

    fn info(c: &str, ua: &str) -> ClientInfo {
        ClientInfo { client_info: c.into(), user_agent: ua.into(), ..Default::default() }
    }

    const OLD_MAC: &str = "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

    #[test]
    fn claims_on_a_macos_library_server() {
        let adv = info(OLD_MAC, "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0");
        assert_eq!(Claim::Advertised.info(&adv), adv);
        assert_eq!(Claim::CurrentMac.info(&adv).client_info, CURRENT_MAC_CLIENT_INFO);
        assert_eq!(Claim::Advertised.info(&info("<Mac16,8> <macOS;26.0;25A354> <x>", "akd")).client_info,
                   "<Mac16,8> <Mac OS X;26.0;25A354> <x>");
        for c in Claim::ALL {
            assert!(Anisette::new("https://example.invalid", &adv, c).is_some());
        }
    }

    #[test]
    fn a_windows_server_is_only_itself() {
        let adv = info("<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>", "akd/1.0 CFNetwork/808.1.4");
        assert!(Anisette::new("https://example.invalid", &adv, Claim::Advertised).is_some());
        assert!(Anisette::new("https://example.invalid", &adv, Claim::CurrentMac).is_none());
    }

    #[test]
    fn android_library_is_recognised() {
        assert!(android_adi(&info("<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>", "")));
        assert!(android_adi(&info("<Pixel 6> <Android;12;0> <com.apple.AuthKit/1 (com.apple.akd/1.0)>", "")));
        assert!(!android_adi(&info(OLD_MAC, "")));
    }
}
