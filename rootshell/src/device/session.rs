//! One live connection to this device: control channel + TLS-PSK CDTunnel +
//! our TCP stack + RSD service map. The loopback (WireGuard with siboot X's
//! own server, device/wireguard.rs, or LocalDevVPN) loops 10.7.0.1 back to the
//! device's own RemotePairing service (port 49152, or another dynamic port,
//! which Bonjour names: rootshell may browse `_remotepairing._tcp`).
//!
//! Another iPhone on the same Wi-Fi (crate::devices) is reached at its own
//! address, without the loopback: at the address it last answered at, else
//! found on the network (mdns::browse: its `_remotepairing._tcp` service,
//! asked for through the Wi-Fi's broadcast address and at every address of
//! the subnet, recognized by the authTag its altIRK makes:
//! devices::is_advert_of), so an address that changed is found again by
//! itself.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use serde_json::{json, Value as Json};

use super::rppairing::{Control, VerifyError};
use super::tcp::{Reassembler, Stack, TcpConn};
use super::{lockdown, tls_psk, xpc};
use crate::net::TcpStream;
use crate::pairing::record::PairingRecord;
use crate::{logf, rt, state};

pub const LOOPBACK: &str = "10.7.0.1";

/// Where the loopback finds this iPhone: 10.7.0.1, or Settings' Device IP for
/// a LocalDevVPN whose addresses were changed.
pub fn loopback_ip() -> String {
    Some(state::setting_text("device_ip")).filter(|ip| !ip.is_empty()).unwrap_or_else(|| LOOPBACK.into())
}
pub const PAIRING_PORT: u16 = 49152;

/// What keeps a tunnel open, kept while the session is and shared by one
/// asked again (`discover_again`): the RemotePairing control channel, or
/// lockdownd's heartbeat, let go of (`lockdown::release`) when the last
/// session on it goes.
pub enum Keep {
    /// Held, not read: the iPhone closes the tunnel with it.
    #[allow(dead_code)]
    Control(Control),
    Lockdown(Option<std::sync::Arc<lockdown::Heartbeat>>),
}

impl Drop for Keep {
    fn drop(&mut self) {
        if let Keep::Lockdown(beat) = self {
            // Last: iOS closes the tunnel once its heartbeat stops, which it does
            // here unless another tunnel is open under it.
            lockdown::release(beat.take());
        }
    }
}

pub struct Session {
    _keep: std::sync::Arc<Keep>,
    /// Opened through lockdownd (an imported lockdown record): lockdownd's
    /// heartbeat is answered already, and another (JIT's, over RSD) would end
    /// it (iLoader X's startDebugHeartbeat).
    pub on_lockdown: bool,
    /// This iPhone's own address when it opened there, without a VPN
    /// (direct.rs); "" otherwise.
    pub direct: String,
    stack: Stack,
    rsd_port: u16,
    pub services: BTreeMap<String, u16>,
    pub properties: plist::Dictionary,
    pub udid: String,
}

#[derive(Debug)]
pub enum OpenError {
    NoVpn(String),
    NotPaired,
    Failed(String),
    /// lockdownd hung up at once, as iOS 26.4 and later do through the
    /// loopback: a RemotePairing file is what it takes (LOCKDOWN_CLOSED).
    LockdownClosed,
    /// The pairing port refused on mobile data alone (as `netlinks` tells):
    /// mobile data came back between the route check and the dial.
    RefusedOnMobileData(String),
    /// The saved port and 49152 refused, and siboot X can't tell Wi-Fi
    /// from mobile data (iSH): on mobile data alone iOS refuses every port,
    /// on Wi-Fi the service may be on another. Mobile Data Mode asks which
    /// (`endpoint_progress`, `stop_at_refusal`).
    MaybeMobile,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::NoVpn(why) => write!(f, "{why}"),
            OpenError::NotPaired => write!(f, "this iPhone no longer accepts siboot X's pairing; pair again"),
            OpenError::Failed(why) => write!(f, "{why}"),
            OpenError::RefusedOnMobileData(why) => write!(f, "{why}"),
            OpenError::MaybeMobile => write!(f, "{REFUSED_MAYBE_MOBILE}"),
            OpenError::LockdownClosed => write!(f, "{LOCKDOWN_CLOSED}"),
        }
    }
}

/// lockdownd hung up at once (iOS 26.4 and later, through the loopback).
pub const LOCKDOWN_CLOSED: &str = "This iPhone hung up on the connection as soon as it opened. From iOS 26.4 on it does \
                                   that to lockdown pairing files, like this one, when they come through Loopback, so a \
                                   new one of the same kind won't help. A remote pairing file works: on a computer, open \
                                   idevice_pair, choose “Remote pairing”, click “Create”, then “Save to file…”, and \
                                   import that file in siboot X.";

/// Where lockdownd answers, for the lockdown route (a pairing file with a
/// lockdown record): 10.7.0.1:62078 through the loopback (its port is
/// fixed); SIBOOTX_LOCKDOWN=host:port points at a stand-in in tests.
pub fn lockdown_endpoint() -> (String, u16) {
    if let Some((h, p)) = std::env::var("SIBOOTX_LOCKDOWN").ok().as_deref().and_then(|v| v.rsplit_once(':'))
        .and_then(|(h, p)| Some((h.to_string(), p.parse::<u16>().ok()?))) {
        return (h, p);
    }
    (loopback_ip(), lockdown::PORT)
}

/// The host UUID every RemoteXPC handshake presents (fixed per install).
pub fn host_uuid() -> [u8; 16] {
    let path = state::path("host-uuid");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(u) = uuid::Uuid::parse_str(text.trim()) {
            return *u.as_bytes();
        }
    }
    let u = uuid::Uuid::new_v4();
    let _ = state::write_private(&path, u.to_string().as_bytes());
    *u.as_bytes()
}

/// Whether the device was on Wi-Fi as this store started, from the
/// `ifconfig` output the `sibootx` command saves just before it starts
/// the program (install.rs `ROOTSHELLRC`): a WebAssembly program in
/// rootshell cannot ask. None when that file is not from this start.
static WIFI: OnceLock<Option<bool>> = OnceLock::new();

/// Notes `WIFI`, at the store's start.
pub fn note_wifi() {
    let path = state::path("ifconfig.txt");
    let fresh = std::fs::metadata(&path).and_then(|m| m.modified()).ok()
        .and_then(|t| std::time::SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < Duration::from_secs(120));
    let joined = if fresh { std::fs::read_to_string(&path).ok().map(|t| crate::mdns::wifi_joined(&t)) } else { None };
    logf!("device: Wi-Fi at start: {}", match joined { Some(true) => "joined", Some(false) => "not joined", None => "unknown" });
    let _ = WIFI.set(joined);
}

pub const NO_WIFI: &str = "This iPhone isn't on Wi-Fi. Join Wi-Fi, then quit siboot X and open it again.";
#[cfg(not(target_arch = "wasm32"))]
pub const NO_VPN: &str = "Loopback isn't on. Turn it on in Clash Mi or WireGuard, then try again.";
/// rootshell's WebAssembly build has no WireGuard server: LocalDevVPN only.
#[cfg(target_arch = "wasm32")]
pub const NO_VPN: &str = "LocalDevVPN isn't connected. Open it and tap Connect.";
/// The loopback doesn't answer and another app holds WireGuard's port, so
/// siboot X's server can't answer it (device/wireguard.rs). iSH has no
/// interface list to tell WireGuard's tunnel by, so it's said as a maybe.
pub const WIREGUARD_TAKEN: &str = "Loopback doesn't answer, and another app holds WireGuard's port (SideStore or \
                                   iLoader X), so siboot X can't answer it. Close that app: swipe it away in the App \
                                   Switcher. Then try again.";
/// The route check on mobile data alone (as far as `netlinks` tells): the
/// loopback answers then too, but iOS refuses every new connection.
pub const MOBILE_DATA: &str = "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections \
                               through the loopback then. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot X's page.";
/// The same through WireGuard, which Mobile Data Mode can't use.
pub const MOBILE_DATA_WIREGUARD: &str = "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new \
                                         connections through the loopback then. Join Wi-Fi: WireGuard stops in Airplane \
                                         Mode, so Mobile Data Mode can't use it.";
/// A refusal in the search on mobile data alone: Airplane Mode, not another
/// port, is what it takes.
fn refused_on_mobile_data(port: u16) -> String {
    format!("This iPhone is on mobile data, and iOS keeps its pairing port closed then, so {}:{port} refused the \
             connection. Turn on Airplane Mode, keep Loopback on, then try again.", loopback_ip())
}
/// The pairing port refused where siboot X can't tell Wi-Fi from mobile data.
pub const REFUSED_MAYBE_MOBILE: &str = "The iPhone's pairing port refused the connection, as iOS does on mobile data \
                                        without Wi-Fi. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot X's page.";
/// What a pair-verify that couldn't reach the device adds.
pub const NO_ANSWER: &str = "is the loopback on?";

/// Another iPhone, without Wi-Fi here.
pub const REMOTE_NEEDS_WIFI: &str = "The other iPhone is reached over Wi-Fi: join the Wi-Fi it's on, then try again.";

/// Another iPhone, not at its address nor anywhere on the network.
pub fn remote_not_found(name: &str) -> String {
    format!("{name} doesn't answer on this Wi-Fi. Check that it's on the same Wi-Fi, unlocked, with Developer Mode \
             on, or type its address (Settings › Wi-Fi › ⓘ) in Tools › Devices.")
}

/// The selected other iPhone, or None for this one.
pub fn remote() -> Option<crate::devices::Device> {
    let udid = crate::devices::current();
    if udid.is_empty() { None } else { crate::devices::find(&udid) }
}

pub fn remote_name(d: &crate::devices::Device) -> String {
    if d.name.is_empty() { "The other iPhone".into() } else { d.name.clone() }
}

/// Wi-Fi (as siboot X started) and the loopback, or which one is missing.
/// The loopback hands every IPv4 packet for 10.7.0.1 back to the device with
/// source and destination address swapped, ports unchanged (LocalDevVPN's
/// PacketTunnelProvider, read 2026-11-28; siboot X's WireGuard server,
/// device/wireguard.rs, as siboot 2.3.0's), so a datagram from a port P to
/// 10.7.0.1:P comes back to the socket that sent it; without it nothing
/// comes back. It does on mobile data too, which the device's services
/// refuse, hence Wi-Fi first. A datagram first, not a TCP connection:
/// rootshell's connect has no time limit, and a SYN nobody answers would
/// hold up the whole program. Then, off WebAssembly (iSH), a connection with
/// a time limit on a thread of its own (`net::tcp_echo`): Clash Mi's
/// loopback hands back connections only.
pub async fn route() -> Result<(), &'static str> {
    route_logged(true).await
}

/// `route` for whichever iPhone is selected: another one (Tools › Devices)
/// takes this one's Wi-Fi alone, no loopback. Without `log`, for the page's
/// tunnel dot, which asks every 30 seconds.
pub async fn route_selected(log: bool) -> Result<(), &'static str> {
    if override_endpoint().is_none() {
        if let Some(other) = remote() {
            let links = crate::netlinks::links();
            if links.wifi == Some(false) || (!links.online && WIFI.get().copied().flatten() == Some(false)) {
                if log {
                    logf!("device: {} needs Wi-Fi ({})", other.udid, links.summary());
                }
                return Err(REMOTE_NEEDS_WIFI);
            }
            return Ok(());
        }
    }
    route_logged(log).await
}

async fn route_logged(log: bool) -> Result<(), &'static str> {
    if override_endpoint().is_none() && WIFI.get().copied().flatten() == Some(false) {
        return Err(NO_WIFI);
    }
    // Two tries: back in the foreground, the first can go nowhere while
    // the VPN comes back (the owner's log, 1.1.0).
    if vpn_up(2, log).await {
        return mobile_data_or_not(log).await;
    }
    Err(not_up_why())
}

/// Whether the loopback answers, Wi-Fi or not (`route`'s echo, `tries`
/// times). `log`: a miss is logged (Mobile Data Mode's popups ask every
/// half second, quietly).
pub async fn vpn_up(tries: u32, log: bool) -> bool {
    #[cfg(test)]
    if let Some(up) = *FAKE_VPN.lock().unwrap_or_else(|e| e.into_inner()) {
        return up;
    }
    let host = override_endpoint().map_or_else(|| loopback_ip(), |(h, _)| h);
    for at in 0..tries {
        if at > 0 {
            rt::time::sleep(Duration::from_millis(300)).await;
        }
        // The echo that answered last first: Clash Mi's loopback hands back
        // connections, not datagrams, and the datagram's 600 ms would be
        // waited at every check otherwise.
        // Through a full-tunnel VPN too, whose loopback-address does the same.
        let order = if ECHO.load(Ordering::Relaxed) == ECHO_TCP || crate::netlinks::full_tunnel() { [ECHO_TCP, ECHO_UDP] } else { [ECHO_UDP, ECHO_TCP] };
        for kind in order {
            if echo(&host, kind, log).await {
                ECHO.store(kind, Ordering::Relaxed);
                return true;
            }
        }
    }
    false
}

/// Which echo `vpn_up` got an answer to last.
static ECHO: AtomicU8 = AtomicU8::new(ECHO_UDP);
const ECHO_UDP: u8 = 0;
const ECHO_TCP: u8 = 1;

async fn echo(host: &str, kind: u8, log: bool) -> bool {
    if kind == ECHO_UDP {
        let word = format!("siboot X {}", hex::encode(rand::random::<[u8; 8]>()));
        match crate::net::udp_echo(host, word.as_bytes(), Duration::from_millis(600)).await {
            Ok(true) => return true,
            Ok(false) if log => logf!("device: nothing came back from {host}"),
            Err(e) if log => logf!("device: {host}: {e}"),
            _ => {}
        }
        return false;
    }
    #[cfg(not(target_arch = "wasm32"))]
    match crate::net::tcp_echo(host, Duration::from_millis(800)).await {
        Ok(true) => return true,
        Ok(false) if log => logf!("device: no connection came back from {host}"),
        Err(e) if log => logf!("device: {host}: {e}"),
        _ => {}
    }
    false
}

/// Tests: what `vpn_up` says (None: the real check).
#[cfg(test)]
pub static FAKE_VPN: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

/// The loopback answers: on mobile data alone (as `netlinks` tells) iOS
/// refuses the dial all the same, so that's said at once, before any port
/// is knocked on. In Airplane Mode the device takes it again, which Mobile
/// Data Mode has the user turn on (app/mobile.rs; siboot 2.2.0).
async fn mobile_data_or_not(log: bool) -> Result<(), &'static str> {
    if override_endpoint().is_some() {
        return Ok(());
    }
    // Only an address said to be mobile data needs a second look: through a
    // full-tunnel VPN it's the same in Airplane Mode (`links_to_dial`).
    if !crate::netlinks::links().mobile_only() {
        return Ok(());
    }
    let links = crate::netlinks::links_to_dial().await;
    if links.mobile_only() {
        if log {
            logf!("device: on mobile data, not Wi-Fi ({})", links.summary());
        }
        return Err(if crate::netlinks::loopback_kind() == crate::netlinks::WIREGUARD { MOBILE_DATA_WIREGUARD } else { MOBILE_DATA });
    }
    Ok(())
}

/// Why the loopback doesn't answer: WIREGUARD_TAKEN while another app holds
/// WireGuard's port, else NO_VPN.
fn not_up_why() -> &'static str {
    #[cfg(not(target_arch = "wasm32"))]
    if override_endpoint().is_none() && super::wireguard::status().0 == super::wireguard::STATUS_TAKEN {
        return WIREGUARD_TAKEN;
    }
    NO_VPN
}

/// SIBOOTX_DEVICE=host:port points at a mock device in tests.
pub fn override_endpoint() -> Option<(String, u16)> {
    let v = std::env::var("SIBOOTX_DEVICE").ok()?;
    let (h, p) = v.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

/// What a knock on one port found.
#[derive(PartialEq, Eq)]
enum Knock {
    /// The RemotePairing service answered its handshake.
    Answered,
    /// Refused, or something else took the connection: look elsewhere.
    Closed,
    /// Nothing came back in time: the loopback (or Wi-Fi) is not carrying it.
    Silent,
}

/// Does `port` answer an RPPairing handshake (the RemotePairing service)?
/// The RemotePairing handshake a knock sends: the service answers with
/// its own "RPPairing" frame.
pub fn knock_frame() -> Vec<u8> {
    let body = serde_json::to_vec(&json!({"message": {"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
        "hostOptions": {"attemptPairVerify": true},
        "wireProtocolVersion": super::rppairing::WIRE_VERSION}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})).unwrap();
    let mut frame = b"RPPairing".to_vec();
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// What `ask` tells apart in a `Knock::Closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// The RemotePairing service answered its handshake.
    Answered,
    /// Nothing listens there.
    Refused,
    /// It took the connection and hung up before it answered.
    HungUp,
    /// Something else took the connection.
    Closed,
    Silent,
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Said::Answered => "answered",
            Said::Refused => "refused",
            Said::HungUp => "hung up",
            Said::Closed => "closed",
            Said::Silent => "silent",
        })
    }
}

/// `knock` at one of this iPhone's own addresses, without a VPN
/// (direct_remote.rs), its answer read whole.
pub async fn ask(host: &str, port: u16, answer: Duration) -> Said {
    use std::io::ErrorKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = match rt::time::timeout(Duration::from_secs(3), TcpStream::connect(&super::direct::mapped(host), port)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return match e.kind() {
            ErrorKind::ConnectionRefused => Said::Refused,
            ErrorKind::ConnectionReset => Said::HungUp,
            _ => {
                logf!("device: {host}:{port}: {e}"); // what iOS said of a connection to itself
                Said::Silent
            }
        },
        Err(_) => return Said::Silent,
    };
    let asked = async {
        s.write_all(&knock_frame()).await?;
        let mut head = [0u8; 11];
        s.read_exact(&mut head).await?;
        let mut body = vec![0u8; if head.starts_with(b"RPPairing") { u16::from_be_bytes([head[9], head[10]]) as usize } else { 0 }];
        s.read_exact(&mut body).await?;
        Ok::<_, std::io::Error>(body)
    };
    match rt::time::timeout(answer, asked).await {
        Ok(Ok(body)) if serde_json::from_slice(&body).is_ok_and(|reply| super::rppairing::answers_handshake(&reply)) => Said::Answered,
        Ok(Err(e)) if matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => Said::HungUp,
        _ => Said::Closed,
    }
}

async fn knock(host: &str, port: u16, answer: Duration) -> Knock {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = match TcpStream::connect(host, port).await {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => {
            return Knock::Closed;
        }
        Err(_) => return Knock::Silent,
    };
    let frame = knock_frame();
    let mut magic = [0u8; 9];
    let answered = s.write_all(&frame).await.is_ok()
        && matches!(rt::time::timeout(answer, s.read_exact(&mut magic)).await, Ok(Ok(_)))
        && &magic == b"RPPairing";
    if answered { Knock::Answered } else { Knock::Closed }
}

#[cfg(not(target_arch = "wasm32"))]
pub const NO_ROUTE: &str = "Can't reach this iPhone. Join Wi-Fi and turn on Loopback in WireGuard.";
#[cfg(target_arch = "wasm32")]
pub const NO_ROUTE: &str = "Can't reach this iPhone. Check Wi-Fi and LocalDevVPN.";

/// The ports Bonjour lists for `_remotepairing._tcp` (rootshell 1.0.16-177
/// browses it): this device's RemotePairing service among them, the ports
/// at one of this device's own addresses (ifconfig.txt) first.
#[cfg(not(feature = "ish"))]
fn bonjour_ports() -> Vec<u16> {
    let Ok(found) = crate::rootshell::bonjour_lookup("_remotepairing._tcp", 3000) else { return Vec::new() };
    let own: Vec<String> = crate::mdns::ifconfig_addresses(&std::fs::read_to_string(state::path("ifconfig.txt"))
        .unwrap_or_default()).iter().map(|a| std::net::Ipv4Addr::from(*a).to_string()).collect();
    let mut ports: Vec<(bool, u16)> = found.iter()
        .map(|(_, _, port, addrs)| (!addrs.iter().any(|a| own.contains(a)), *port)).collect();
    ports.sort();
    let mut list: Vec<u16> = ports.into_iter().map(|(_, p)| p).collect();
    list.dedup();
    logf!("device: Bonjour lists RemotePairing on port(s) {list:?}");
    list
}

pub const NOT_FOUND: &str = "The iPhone's pairing service does not answer. Restart the iPhone, then try again.";
pub const SEARCHING: &str = "Looking for the iPhone's pairing service";

/// How far the search of the dynamic ports is (0–100), or None when none
/// runs (iSH; rootshell knocks in its own time).
pub fn searching() -> Option<u32> {
    #[cfg(feature = "ish")]
    return super::sweep::searching();
    #[cfg(not(feature = "ish"))]
    None
}

/// Keeps the port `udid`'s ("" is this iPhone) pairing service answered on.
/// The search names the iPhone it looks for, so one still running when
/// another was selected keeps to its own.
fn save_port(port: u16, udid: &str) {
    let _ = state::write_private(&crate::devices::path_for("device-port", udid), port.to_string().as_bytes());
    let mut seen = seen_ports(udid);
    seen.retain(|p| *p != port);
    seen.insert(0, port);
    seen.truncate(PORTS_KEPT);
    let text: Vec<String> = seen.iter().map(u16::to_string).collect();
    let _ = state::write_private(&crate::devices::path_for(PORTS_FILE, udid), (text.join("\n") + "\n").as_bytes());
}

/// The ports the pairing service was found on, latest first: iOS picks one
/// at boot and keeps it until the next, so one seen before is the likeliest
/// after the saved one. Kept through a pairing file's import (the same
/// iPhone, most of the time); gone with Forget pairing and Reset.
pub const PORTS_FILE: &str = "device-ports";
const PORTS_KEPT: usize = 6;

fn seen_ports(udid: &str) -> Vec<u16> {
    std::fs::read_to_string(crate::devices::path_for(PORTS_FILE, udid)).unwrap_or_default()
        .lines().filter_map(|l| l.trim().parse().ok()).filter(|p| *p != PAIRING_PORT).collect()
}

/// The order the search tries `ports` in: nearest the latest port seen first
/// (iOS's next pick is often close to its last), else as given.
fn nearest_first(mut ports: Vec<u16>, near: Option<u16>) -> Vec<u16> {
    if let Some(n) = near {
        ports.sort_by_key(|p| (p.abs_diff(n), *p));
    }
    ports
}

/// Where the RemotePairing service answers. Usually 49152, but iOS takes
/// the first free dynamic port at boot: then mDNSResponder is asked (iSH;
/// rootshell browses Bonjour), then every other dynamic port is tried, and
/// the port found is remembered; restarting the iPhone gives it 49152
/// again. `progress(pct)` while the ports are searched (BariStore 1.3.3).
pub async fn endpoint() -> Result<(String, u16), OpenError> {
    endpoint_progress(&|_| {}, false).await
}

/// `stop_at_refusal`: when the saved port and 49152 both refuse, says
/// OpenError::MaybeMobile rather than searching on (Mobile Data Mode, where
/// siboot X can't tell Wi-Fi from mobile data). On mobile data alone, as
/// `netlinks` tells, it never searches on: every port refuses then.
pub async fn endpoint_progress(progress: &dyn Fn(u32), stop_at_refusal: bool) -> Result<(String, u16), OpenError> {
    endpoint_dial(progress, stop_at_refusal, false).await
}

/// How long a dial just after Airplane Mode came on knocks again on the
/// ports the service was seen on, while they refuse: iOS reopens the
/// pairing listener a moment after the network changes.
/// Then the other ports are searched, these knocked on meanwhile.
pub const AIRPLANE_SETTLE: Duration = Duration::from_secs(6);

/// How often they're knocked on meanwhile.
const AIRPLANE_KNOCK: Duration = Duration::from_millis(300);

/// How long what was found of the network holds for the dial's next step.
const JUST_NOW: Duration = Duration::from_secs(5);

/// The ports the pairing service was seen on, the saved one first, then
/// PAIRING_PORT.
fn known_ports() -> Vec<u16> {
    let saved = std::fs::read_to_string(state::path("device-port")).ok().and_then(|s| s.trim().parse::<u16>().ok());
    let mut known: Vec<u16> = Vec::new();
    for p in saved.into_iter().chain(seen_ports("")).filter(|p| *p != PAIRING_PORT) {
        if !known.contains(&p) {
            known.push(p);
        }
    }
    known.push(PAIRING_PORT);
    known
}

/// The first of the `known` ports to answer now.
async fn known_opened(known: &[u16]) -> Option<u16> {
    for &port in known {
        match knock(&loopback_ip(), port, Duration::from_secs(1)).await {
            Knock::Answered => return Some(port),
            Knock::Closed => {}
            Knock::Silent => return None,
        }
    }
    None
}

/// Whether this iPhone's pairing service answers through the loopback now, on
/// a port it was seen on: milliseconds, refused or not. iOS refuses it on
/// mobile data alone and takes it in Airplane Mode, which tells the two
/// apart where the address can't (netlinks.rs, `sign`).
pub async fn pairing_answers() -> bool {
    #[cfg(test)]
    if let Some(answers) = *FAKE_PORT.lock().unwrap_or_else(|e| e.into_inner()) {
        return answers;
    }
    known_opened(&known_ports()).await.is_some()
}

/// Tests: what `pairing_answers` says (None: the real knock).
#[cfg(test)]
pub static FAKE_PORT: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

/// Airplane Mode, and no port took the connection: the known ones waited
/// for, then all.
#[cfg(feature = "ish")]
fn refused_in_airplane_mode(port: u16) -> String {
    format!("In Airplane Mode the iPhone still refused the connection on its pairing port ({}:{port}) and on every \
             other one. Keep Loopback on and try again, or join Wi-Fi.", loopback_ip())
}

/// `endpoint_progress`; `airplane`: Mobile Data Mode just had Airplane Mode
/// turned on for this dial.
pub async fn endpoint_dial(progress: &dyn Fn(u32), stop_at_refusal: bool, airplane: bool)
                           -> Result<(String, u16), OpenError> {
    if let Some(e) = override_endpoint() {
        return Ok(e);
    }
    if let Some(other) = remote() {
        return find_remote(&other, progress).await;
    }
    let saved = std::fs::read_to_string(state::path("device-port")).ok()
        .and_then(|s| s.trim().parse::<u16>().ok()).filter(|p| *p != PAIRING_PORT);
    let first = known_ports();
    let latest = first.first().copied().filter(|p| *p != PAIRING_PORT);
    let started = std::time::Instant::now();
    let mut rounds = 0u32;
    loop {
        rounds += 1;
        for &port in &first {
            match knock(&loopback_ip(), port, Duration::from_secs(5)).await {
                Knock::Answered => {
                    if port == PAIRING_PORT && saved.is_some() {
                        let _ = std::fs::remove_file(state::path("device-port"));
                    } else if port != PAIRING_PORT && Some(port) != saved {
                        logf!("device: the pairing service answers on {port} (seen before)");
                        save_port(port, "");
                    }
                    if rounds > 1 {
                        logf!("device: {port} answers in Airplane Mode after {:.1} s", started.elapsed().as_secs_f64());
                    }
                    return Ok((loopback_ip(), port));
                }
                // Silence is no route at all (siboot X): knocking on 16 000 more
                // ports would only wait longer.
                Knock::Silent => return Err(OpenError::NoVpn(NO_ROUTE.into())),
                Knock::Closed => {
                    if rounds == 1 {
                        logf!("device: port {port} refused");
                    }
                }
            }
        }
        if !airplane || !crate::netlinks::links_recent(JUST_NOW).await.offline() || started.elapsed() >= AIRPLANE_SETTLE {
            break;
        }
        if rounds == 1 {
            logf!("device: Airplane Mode just came on; knocking again for up to {} s", AIRPLANE_SETTLE.as_secs());
        }
        rt::time::sleep(AIRPLANE_KNOCK).await;
    }
    // Refused all along in Airplane Mode: restarting the iPhone may have given
    // the service another port, so the others are searched, and these are
    // knocked on meanwhile (`known_opened`).
    #[cfg(feature = "ish")]
    let known = (airplane && rounds > 1).then(|| first.clone());
    let mut tried = first;
    // On mobile data alone every port refuses (`route` says so first, but
    // mobile data can come back while the dial waits): Airplane Mode, not
    // the other ports, is what it takes (siboot 2.2.0).
    let links = crate::netlinks::links_recent(JUST_NOW).await;
    if links.mobile_only() {
        logf!("device: on mobile data, not Wi-Fi ({}): not searching the other ports", links.summary());
        return Err(OpenError::RefusedOnMobileData(refused_on_mobile_data(tried.last().copied().unwrap_or(PAIRING_PORT))));
    }
    if stop_at_refusal && links.online && links.wifi != Some(true) {
        logf!("device: the pairing port refused ({}): Wi-Fi or mobile data?", links.summary());
        return Err(OpenError::MaybeMobile);
    }
    #[cfg(feature = "ish")]
    let listed = crate::rt::off_thread(|| crate::mdns::advertised_ports(Duration::from_secs(1))).await;
    #[cfg(not(feature = "ish"))]
    let listed = bonjour_ports();
    let listed: Vec<u16> = listed.into_iter().filter(|p| !tried.contains(p)).collect();
    for port in listed {
        if knock(&loopback_ip(), port, Duration::from_secs(5)).await == Knock::Answered {
            logf!("device: the pairing service answers on {port} (mDNS)");
            save_port(port, "");
            return Ok((loopback_ip(), port));
        }
        tried.push(port);
    }
    logf!("device: {PAIRING_PORT} is not the pairing service; searching the other dynamic ports");
    let ports: Vec<u16> = nearest_first((PAIRING_PORT + 1..=u16::MAX).filter(|p| *p != 62078 && !tried.contains(p)).collect(),
                                        latest);
    #[cfg(feature = "ish")]
    {
        use super::sweep::Found;
        let host: std::net::Ipv4Addr = loopback_ip().parse().unwrap_or(std::net::Ipv4Addr::new(10, 7, 0, 1));
        let search = super::sweep::start(host.octets(), ports);
        let mut shown = None;
        let mut looked = std::time::Instant::now();
        let found = loop {
            if let Some(found) = search.result() {
                break found;
            }
            if let Some(known) = known.as_deref().filter(|_| looked.elapsed() >= Duration::from_secs(1)) {
                if let Some(port) = known_opened(known).await {
                    logf!("device: {port} answers in Airplane Mode after {:.0} s", started.elapsed().as_secs_f64());
                    search.end(Found::Port(port));
                    continue;
                }
                let links = crate::netlinks::links_recent(JUST_NOW).await;
                if links.online && links.wifi != Some(true) {
                    logf!("device: mobile data is back ({}): not searching on", links.summary());
                    search.end(Found::Nothing);
                    return Err(if links.mobile_only() {
                        OpenError::RefusedOnMobileData(refused_on_mobile_data(known[0]))
                    } else {
                        OpenError::MaybeMobile
                    });
                }
                looked = std::time::Instant::now();
            }
            let pct = search.pct();
            if shown != Some(pct) {
                shown = Some(pct);
                progress(pct);
            }
            rt::time::sleep(Duration::from_millis(250)).await;
        };
        match found {
            Found::Port(port) => {
                logf!("device: the pairing service answers on {port}");
                if port != PAIRING_PORT {
                    save_port(port, "");
                }
                Ok((loopback_ip(), port))
            }
            Found::Nothing if known.is_some() => Err(OpenError::NoVpn(refused_in_airplane_mode(tried[0]))),
            Found::NoRoute => Err(OpenError::NoVpn(NO_ROUTE.into())),
            Found::Nothing => Err(OpenError::Failed(NOT_FOUND.into())),
        }
    }
    #[cfg(not(feature = "ish"))]
    {
        let _ = progress;
        let started = std::time::Instant::now();
        for chunk in ports.chunks(32) {
            if started.elapsed() > Duration::from_secs(90) {
                break;
            }
            let probes = chunk.iter().map(|&p| async move { (p, knock(&loopback_ip(), p, Duration::from_millis(300)).await) });
            let results = futures_util::future::join_all(probes).await;
            if let Some((port, _)) = results.iter().find(|(_, k)| *k == Knock::Answered) {
                logf!("device: the pairing service answers on {port}");
                save_port(*port, "");
                return Ok((loopback_ip(), *port));
            }
            if results.iter().all(|(_, k)| *k == Knock::Silent) {
                return Err(OpenError::NoVpn(NO_ROUTE.into()));
            }
        }
        Err(OpenError::Failed(NOT_FOUND.into()))
    }
}

/// `udid`'s saved port ("" is this iPhone), when it wasn't 49152.
pub(super) fn saved_port(udid: &str) -> Option<u16> {
    std::fs::read_to_string(crate::devices::path_for("device-port", udid)).ok()
        .and_then(|s| s.trim().parse::<u16>().ok()).filter(|p| *p != PAIRING_PORT)
}

/// Tests: what `browse` finds (None: the network's answer), and addresses a
/// knock finds silent without dialing them (a test's LAN addresses).
#[cfg(test)]
pub static FAKE_BROWSE: std::sync::Mutex<Option<Vec<crate::mdns::Service>>> = std::sync::Mutex::new(None);
#[cfg(test)]
pub static FAKE_SILENT: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// Tests: a LAN address and port that answer as the RemotePairing service.
#[cfg(test)]
pub static FAKE_ANSWERS: std::sync::Mutex<Vec<(String, u16)>> = std::sync::Mutex::new(Vec::new());

/// RemotePairing services on this Wi-Fi (mdns::browse), on a thread of its
/// own where it blocks.
pub async fn browse(wait: Duration, ask: Vec<String>) -> Vec<crate::mdns::Service> {
    #[cfg(test)]
    if let Some(found) = FAKE_BROWSE.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return found;
    }
    #[cfg(feature = "ish")]
    return crate::rt::off_thread(move || crate::mdns::browse(wait, &ask)).await;
    #[cfg(not(feature = "ish"))]
    crate::mdns::browse(wait, &ask)
}

/// `knock`, or silent for a test's address.
async fn knock_at(host: &str, port: u16, answer: Duration) -> Knock {
    #[cfg(test)]
    {
        if FAKE_ANSWERS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(h, p)| h == host && *p == port) {
            return Knock::Answered;
        }
        if FAKE_SILENT.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|h| h == host) {
            return Knock::Silent;
        }
    }
    knock(host, port, answer).await
}

/// What a knock on another iPhone's address found (Tools › Devices › an
/// address typed): "answered", "closed" or "silent".
pub async fn knock_word(host: &str, port: u16) -> &'static str {
    match knock_at(host, port, Duration::from_secs(3)).await {
        Knock::Answered => "answered",
        Knock::Closed => "closed",
        Knock::Silent => "silent",
    }
}

/// Where another iPhone's RemotePairing service is on this Wi-Fi now, by its
/// authTag (devices::is_advert_of), leaving out the (ip, port) in `tried`
/// (each knocked here is added): the address and port found are kept. None
/// when it doesn't answer, or nothing says which service is its own (no
/// altIRK nor identifier).
pub async fn on_network(other: &crate::devices::Device, tried: &mut Vec<(String, u16)>) -> Option<(String, u16)> {
    if crate::devices::alt_irk(other).is_empty() && other.identifier.is_empty() {
        return None;
    }
    let (udid, ip) = (&other.udid, &other.ip);
    let ask = if ip.is_empty() { Vec::new() } else { vec![ip.clone()] };
    for svc in browse(Duration::from_millis(1500), ask).await {
        if !crate::devices::is_advert_of(other, &svc) || tried.contains(&(svc.ip.clone(), svc.port)) {
            continue;
        }
        if knock_at(&svc.ip, svc.port, Duration::from_secs(5)).await == Knock::Answered {
            logf!("device: {udid} answers at {}:{} (mDNS)", svc.ip, svc.port);
            if svc.ip != *ip && crate::devices::valid_ipv4(&svc.ip) {
                let _ = crate::devices::note_ip(udid, &svc.ip, "network");
            }
            if svc.port != PAIRING_PORT {
                save_port(svc.port, udid);
            } else {
                let _ = std::fs::remove_file(crate::devices::path_for("device-port", udid));
            }
            crate::devices::seen(udid);
            return Some((svc.ip, svc.port));
        }
        tried.push((svc.ip, svc.port));
    }
    None
}

/// Another iPhone's pairing service: at the address it last answered at
/// (its saved port, then 49152), else wherever the network says it is now
/// (the address is kept: a changed one is found again by itself), else the
/// other dynamic ports at the address it has when it answers there at all.
/// It's recognized there by the authTag its altIRK makes
/// (devices::is_advert_of).
async fn find_remote(other: &crate::devices::Device, progress: &dyn Fn(u32)) -> Result<(String, u16), OpenError> {
    let (name, udid, ip) = (remote_name(other), other.udid.clone(), other.ip.clone());
    let mut reachable = false;
    let mut tried: Vec<(String, u16)> = Vec::new();
    if !ip.is_empty() {
        let saved = saved_port(&udid);
        for port in saved.into_iter().chain([PAIRING_PORT]) {
            let k = knock_at(&ip, port, Duration::from_secs(5)).await;
            if k == Knock::Answered {
                if port == PAIRING_PORT && saved.is_some() {
                    let _ = std::fs::remove_file(crate::devices::path_for("device-port", &udid));
                }
                crate::devices::seen(&udid);
                return Ok((ip, port));
            }
            reachable |= k == Knock::Closed;
            tried.push((ip.clone(), port));
        }
        logf!("device: {udid} doesn't answer at {ip}; looking for it on the network");
    }
    if let Some(at) = on_network(other, &mut tried).await {
        return Ok(at);
    }
    if ip.is_empty() || !reachable {
        return Err(OpenError::NoVpn(remote_not_found(&name)));
    }
    logf!("device: {udid} answers at {ip}, but not on its pairing port; searching the other dynamic ports");
    let ports: Vec<u16> = (PAIRING_PORT + 1..=u16::MAX)
        .filter(|p| *p != 62078 && !tried.contains(&(ip.clone(), *p))).collect();
    #[cfg(feature = "ish")]
    {
        use super::sweep::Found;
        let Ok(host) = ip.parse::<std::net::Ipv4Addr>() else { return Err(OpenError::NoVpn(remote_not_found(&name))) };
        let search = super::sweep::start(host.octets(), ports);
        let mut shown = None;
        let found = loop {
            if let Some(found) = search.result() {
                break found;
            }
            let pct = search.pct();
            if shown != Some(pct) {
                shown = Some(pct);
                progress(pct);
            }
            rt::time::sleep(Duration::from_millis(250)).await;
        };
        match found {
            Found::Port(port) => {
                save_port(port, &udid);
                crate::devices::seen(&udid);
                Ok((ip, port))
            }
            Found::NoRoute => Err(OpenError::NoVpn(remote_not_found(&name))),
            Found::Nothing => Err(OpenError::Failed(NOT_FOUND.into())),
        }
    }
    #[cfg(not(feature = "ish"))]
    {
        let _ = progress;
        let started = std::time::Instant::now();
        for chunk in ports.chunks(32) {
            if started.elapsed() > Duration::from_secs(90) {
                break;
            }
            let probes = chunk.iter().map(|&p| { let ip = ip.clone(); async move { (p, knock(&ip, p, Duration::from_millis(300)).await) } });
            let results = futures_util::future::join_all(probes).await;
            if let Some((port, _)) = results.iter().find(|(_, k)| *k == Knock::Answered) {
                save_port(*port, &udid);
                crate::devices::seen(&udid);
                return Ok((ip, *port));
            }
        }
        Err(OpenError::Failed(NOT_FOUND.into()))
    }
}

pub struct Tunnel {
    pub keep: Keep,
    pub stack: Stack,
    pub rsd_port: u16,
}

/// A tunnel's stream, as it reads: TLS-PSK (RemotePairing) or lockdown's
/// (CoreDeviceProxy, in TLS or plain).
enum Reading {
    Psk(tls_psk::TlsReader<crate::net::OwnedReadHalf>),
    Lockdown(lockdown::Reader),
}

enum Writing {
    Psk(tls_psk::TlsWriter<crate::net::OwnedWriteHalf>),
    Lockdown(lockdown::Writer),
}

impl Reading {
    async fn read(&mut self) -> std::io::Result<Vec<u8>> {
        match self {
            Reading::Psk(r) => r.read().await,
            Reading::Lockdown(r) => r.read().await,
        }
    }
}

impl Writing {
    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Writing::Psk(w) => w.write(data).await,
            Writing::Lockdown(w) => w.write(data).await,
        }
    }
}

/// Which way a tunnel opens: the RemotePairing service at (host, port), as
/// `endpoint` found it; lockdownd at (host, port), `lockdown_endpoint`; or
/// lockdownd at this iPhone's own address, without a VPN (direct.rs); or its
/// RemotePairing service there (direct_remote.rs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Where {
    RemotePairing(String, u16),
    Lockdown(String, u16),
    Direct(String, u16),
    DirectPairing(String, u16),
}

/// How long the tunnel's TLS may take at this iPhone's own address: nothing
/// leaves it.
const NEAR_TLS_WAIT: Duration = Duration::from_secs(10);

/// The tunnel's port at this iPhone's own address: dialled again for a second
/// while nothing listens there yet.
async fn dial_near(host: &str, port: u16) -> std::io::Result<TcpStream> {
    for _ in 0..5 {
        match TcpStream::connect(host, port).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => rt::time::sleep(Duration::from_millis(200)).await,
            dialled => return dialled,
        }
    }
    TcpStream::connect(host, port).await
}

/// The iPhone refused the light TLS suite once: both are offered since.
static LIGHT_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Tunnel {
    /// Pair-verify, createListener, TLS-PSK, CDTunnel, and our TCP stack on it,
    /// through the pairing service at `host`:`pairing_port`.
    /// The CDTunnel by one of two routes (`Where`): pair-verify,
    /// createListener, then TLS-PSK; or a lockdown session with the record's
    /// lockdown keys, then CoreDeviceProxy, under lockdownd's heartbeat.
    pub async fn open_where(record: &PairingRecord, at: &Where) -> Result<Tunnel, OpenError> {
        match at {
            Where::RemotePairing(host, port) => Tunnel::open_at(record, host, *port).await,
            Where::Lockdown(host, port) => Tunnel::open_lockdown(record, host, *port, false).await,
            Where::Direct(host, port) => Tunnel::open_lockdown(record, &super::direct::mapped(host), *port, true).await,
            Where::DirectPairing(host, port) => Tunnel::open_near(record, host, *port).await,
        }
    }

    /// `direct`: at this iPhone's own address, where what fails says nothing
    /// of the loopback or of mobile data.
    async fn open_lockdown(record: &PairingRecord, host: &str, port: u16, direct: bool) -> Result<Tunnel, OpenError> {
        let Some(lock) = &record.lockdown else {
            return Err(OpenError::Failed("this pairing has no lockdown record".into()));
        };
        // As the pairing port: refused until iOS has reopened it in Airplane Mode.
        let started = std::time::Instant::now();
        let opened = loop {
            match lockdown::core_device_proxy(host, port, lock).await {
                Err(lockdown::LockdownError::Refused(_)) if !direct && started.elapsed() < AIRPLANE_SETTLE
                    && crate::netlinks::links_recent(JUST_NOW).await.offline() => rt::time::sleep(AIRPLANE_KNOCK).await,
                opened => break opened,
            }
        };
        let (reader, writer, beat) = match opened {
            Ok(opened) => opened,
            Err(lockdown::LockdownError::NotPaired(why)) => {
                logf!("device: {why}");
                return Err(OpenError::NotPaired);
            }
            Err(e) if direct => {
                let why = super::direct::plain(&e.to_string());
                logf!("device: {why}");
                return Err(OpenError::Failed(why));
            }
            Err(lockdown::LockdownError::HungUp(why)) => {
                logf!("device: {why}");
                return Err(OpenError::LockdownClosed);
            }
            Err(lockdown::LockdownError::Refused(why)) => {
                logf!("device: {why}");
                let links = crate::netlinks::links_recent(JUST_NOW).await;
                if links.mobile_only() {
                    logf!("device: on mobile data, not Wi-Fi ({})", links.summary());
                    return Err(OpenError::RefusedOnMobileData(refused_on_mobile_data(port)));
                }
                return Err(OpenError::Failed(format!("lockdownd refused the connection: {why}")));
            }
            Err(lockdown::LockdownError::Silent(why)) => {
                logf!("device: {why}");
                return Err(OpenError::NoVpn(NO_ROUTE.into()));
            }
            Err(e) => return Err(OpenError::Failed(format!("lockdown: {e}"))),
        };
        logf!("device: CoreDeviceProxy up through lockdownd ({})", writer.said());
        let keep = Keep::Lockdown(beat);
        let (stack, rsd_port) = Tunnel::start(Reading::Lockdown(reader), Writing::Lockdown(writer)).await?;
        Ok(Tunnel { keep, stack, rsd_port })
    }

    pub async fn open_at(record: &PairingRecord, host: &str, pairing_port: u16) -> Result<Tunnel, OpenError> {
        if record.host.is_none() {
            return Err(OpenError::Failed("this pairing has no RemotePairing record".into()));
        }
        let before = LIGHT_REFUSED.load(std::sync::atomic::Ordering::Relaxed);
        match Tunnel::open_once(record, host, pairing_port).await {
            // The iPhone refused the light suite and then the second listener too: all over, with both.
            Err(e) if !before && LIGHT_REFUSED.load(std::sync::atomic::Ordering::Relaxed) => {
                logf!("device: {e}; pair-verify again, offering both suites");
                Tunnel::open_once(record, host, pairing_port).await
            }
            opened => opened,
        }
    }

    /// `open_at` with the pairing service at this iPhone's own address `host`:
    /// what fails says nothing of the loopback, and a second listener is asked
    /// for when the first one fails (iLoader X's).
    async fn open_near(record: &PairingRecord, host: &str, pairing_port: u16) -> Result<Tunnel, OpenError> {
        use std::sync::atomic::Ordering::Relaxed;
        if record.host.is_none() {
            return Err(OpenError::Failed("this pairing has no RemotePairing record".into()));
        }
        let host = super::direct::mapped(host);
        let failed = |what: &str, e: &dyn std::fmt::Display|
            OpenError::Failed(format!("{what}: {}", super::direct::plain(&e.to_string()).replace(&format!(" ({NO_ANSWER})"), "")));
        let mut control = match Control::open(&host, pairing_port, record).await {
            Ok(c) => c,
            Err(VerifyError::NotPaired) => return Err(OpenError::NotPaired),
            Err(VerifyError::Other(why)) => return Err(failed("pair-verify", &why)),
        };
        logf!("device: pair-verify ok");
        let light = cfg!(feature = "ish") && !LIGHT_REFUSED.load(Relaxed);
        let mut last = None;
        for suites in [if light { tls_psk::LIGHT } else { tls_psk::BOTH }, tls_psk::BOTH] {
            let port = control.create_tcp_listener().await.map_err(|e| failed("tunnel listener", &e))?;
            let tried = match dial_near(&host, port).await {
                Ok(tunnel) => {
                    let (r, w) = tunnel.into_split();
                    match rt::time::timeout(NEAR_TLS_WAIT, tls_psk::connect(r, w, &control.psk, suites)).await {
                        Ok(tried) => tried.map_err(|e| (true, e.to_string())),
                        Err(_) => Err((false, "no answer to the TLS handshake".into())),
                    }
                }
                Err(e) => Err((false, e.to_string())),
            };
            match tried {
                Ok((reader, writer)) => {
                    if light && last == Some(true) {
                        LIGHT_REFUSED.store(true, Relaxed); // remembered, as through the loopback
                    }
                    logf!("device: TLS-PSK tunnel up on port {port} ({})", writer.suite_name());
                    let (stack, rsd_port) = Tunnel::start(Reading::Psk(reader), Writing::Psk(writer)).await?;
                    return Ok(Tunnel { keep: Keep::Control(control), stack, rsd_port });
                }
                Err((_, why)) if last.is_some() => return Err(failed(&format!("tunnel port {port}"), &why)),
                Err((tls, why)) => {
                    logf!("device: tunnel port {port}: {}; asking for another", super::direct::plain(&why));
                    last = Some(tls);
                }
            }
        }
        unreachable!("the second listener returns")
    }

    async fn open_once(record: &PairingRecord, host: &str, pairing_port: u16) -> Result<Tunnel, OpenError> {
        let mut control = match Control::open(host, pairing_port, record).await {
            Ok(c) => c,
            Err(VerifyError::NotPaired) => return Err(OpenError::NotPaired),
            Err(VerifyError::Other(why)) if why.contains(NO_ANSWER) => {
                logf!("device: {why}");
                return Err(OpenError::NoVpn(NO_ROUTE.into()));
            }
            Err(VerifyError::Other(why)) => return Err(OpenError::Failed(format!("pair-verify: {why}"))),
        };
        logf!("device: pair-verify ok");
        // In iSH the tunnel's encryption is most of an upload's work: the light suite first, both
        // when the iPhone refuses it (remembered, so it's asked once).
        let light = cfg!(feature = "ish") && !LIGHT_REFUSED.load(std::sync::atomic::Ordering::Relaxed);
        let mut offers: Vec<&[u16]> = if light { vec![tls_psk::LIGHT, tls_psk::BOTH] } else { vec![tls_psk::BOTH] };
        let (port, reader, writer) = loop {
            let suites = offers.remove(0);
            let port = control.create_tcp_listener().await
                .map_err(|e| OpenError::Failed(format!("tunnel listener: {e}")))?;
            let tunnel = TcpStream::connect(host, port).await
                .map_err(|e| OpenError::Failed(format!("tunnel port {port}: {e}")))?;
            let (r, w) = tunnel.into_split();
            match tls_psk::connect(r, w, &control.psk, suites).await {
                Ok((reader, writer)) => break (port, reader, writer),
                Err(e) if !offers.is_empty() => {
                    logf!("device: the iPhone refused AES-128/SHA-1 ({e}); offering both suites");
                    LIGHT_REFUSED.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Err(e) => return Err(OpenError::Failed(format!("TLS-PSK: {e}"))),
            }
        };
        logf!("device: TLS-PSK tunnel up on port {port} ({})", writer.suite_name());
        let (stack, rsd_port) = Tunnel::start(Reading::Psk(reader), Writing::Psk(writer)).await?;
        Ok(Tunnel { keep: Keep::Control(control), stack, rsd_port })
    }

    /// The CDTunnel handshake on the stream, then our TCP stack on it.
    async fn start(mut reader: Reading, mut writer: Writing) -> Result<(Stack, u16), OpenError> {
        let request = serde_json::to_vec(&json!({"type": "clientHandshakeRequest", "mtu": 16000})).unwrap();
        let mut hello = b"CDTunnel".to_vec();
        hello.extend_from_slice(&(request.len() as u16).to_be_bytes());
        hello.extend_from_slice(&request);
        writer.write(&hello).await.map_err(|e| OpenError::Failed(format!("CDTunnel: {e}")))?;
        let mut got = Vec::new();
        let (info, rest) = loop {
            got.extend(reader.read().await.map_err(|e| OpenError::Failed(format!("CDTunnel: {e}")))?);
            if got.len() >= 10 {
                if &got[..8] != b"CDTunnel" {
                    return Err(OpenError::Failed("CDTunnel answer without its magic".into()));
                }
                let len = u16::from_be_bytes([got[8], got[9]]) as usize;
                if got.len() >= 10 + len {
                    let info: Json = serde_json::from_slice(&got[10..10 + len])
                        .map_err(|e| OpenError::Failed(format!("CDTunnel JSON: {e}")))?;
                    break (info, got[10 + len..].to_vec());
                }
            }
        };
        let addr = |v: Option<&Json>| v.and_then(Json::as_str).and_then(|s| s.split('/').next())
            .and_then(|s| s.parse::<Ipv6Addr>().ok());
        let client = addr(info.pointer("/clientParameters/address"));
        let server = addr(info.get("serverAddress"));
        let rsd_port = info.get("serverRSDPort")
            .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))
            .and_then(|p| u16::try_from(p).ok());
        let (Some(client), Some(server), Some(rsd_port)) = (client, server, rsd_port) else {
            return Err(OpenError::Failed(format!("incomplete CDTunnel answer: {info}")));
        };
        let mtu = info.pointer("/clientParameters/mtu").and_then(Json::as_u64).unwrap_or(1280) as usize;
        logf!("device: tunnel {client} -> {server}, RSD port {rsd_port}, MTU {mtu}");

        let (stack, mut outgoing) = Stack::start(client, server, mtu);
        let (inbound, sending) = (stack.clone(), stack.clone());
        rt::spawn(async move {
            let mut assembler = Reassembler::default();
            for p in assembler.push(&rest) {
                inbound.deliver(p);
            }
            loop {
                match reader.read().await {
                    Ok(data) => {
                        for p in assembler.push(&data) {
                            inbound.deliver(p);
                        }
                    }
                    Err(e) => {
                        logf!("device: tunnel closed: {e}");
                        inbound.link_down(format!("the tunnel closed: {e}"));
                        return;
                    }
                }
            }
        });
        rt::spawn(async move {
            // One packet a write, so one a TLS record, as idevice and iOS's own tools send them. Joined, packets were
            // cut where a record ended, and iOS 27's tunnel stopped for good at the end of a megabyte.
            while let Some(packet) = outgoing.recv().await {
                if let Err(e) = writer.write(&packet).await {
                    logf!("device: the tunnel stopped sending: {e}");
                    sending.link_down(format!("the tunnel closed: {e}"));
                    return;
                }
            }
        });

        Ok((stack, rsd_port))
    }
}

impl Session {
    pub async fn open(record: &PairingRecord) -> Result<Session, OpenError> {
        let (host, port) = endpoint().await?;
        Session::open_at(record, &host, port).await
    }

    /// A session through the pairing service at `host`:`port` (endpoint).
    pub async fn open_at(record: &PairingRecord, host: &str, port: u16) -> Result<Session, OpenError> {
        Session::open_where(record, &Where::RemotePairing(host.to_string(), port)).await
    }

    /// A session by either route (`Where`).
    pub async fn open_where(record: &PairingRecord, at: &Where) -> Result<Session, OpenError> {
        let on_lockdown = matches!(at, Where::Lockdown(..) | Where::Direct(..));
        let direct = match at { Where::Direct(host, _) | Where::DirectPairing(host, _) => host.clone(), _ => String::new() };
        let Tunnel { keep, stack, rsd_port, .. } = Tunnel::open_where(record, at).await?;
        #[cfg(test)]
        if !direct.is_empty() {
            // The stand-in lockdownd has no RSD behind its tunnel.
            return Ok(Session { _keep: std::sync::Arc::new(keep), on_lockdown, direct, stack, rsd_port, services: BTreeMap::new(),
                                properties: plist::Dictionary::new(), udid: record.peer.udid.clone() });
        }
        let rsd = stack.connect(rsd_port).await.map_err(|e| OpenError::Failed(format!("RSD: {e}")))?;
        let (services, properties) = xpc::rsd_handshake(rsd, host_uuid()).await.map_err(OpenError::Failed)?;
        let udid = properties.get("UniqueDeviceID").and_then(plist::Value::as_string)
            .unwrap_or(&record.peer.udid).to_string();
        logf!("device: RSD lists {} services", services.len());
        Ok(Session { _keep: std::sync::Arc::new(keep), on_lockdown, direct, stack, rsd_port, services, properties, udid })
    }

    /// RSD asked again through this session's tunnel: once the developer
    /// disk image is on, its list has debugserver too, as tunnels kept open
    /// do (pymobiledevice3's tunneld; siboot 2.2.0). Mobile Data Mode uses
    /// it, since a new tunnel needs Airplane Mode again.
    pub async fn discover_again(&self) -> Result<Session, OpenError> {
        let rsd = self.stack.connect(self.rsd_port).await.map_err(|e| OpenError::Failed(format!("RSD: {e}")))?;
        let (services, properties) = xpc::rsd_handshake(rsd, host_uuid()).await.map_err(OpenError::Failed)?;
        logf!("device: RSD asked again lists {} services", services.len());
        Ok(Session { _keep: self._keep.clone(), on_lockdown: self.on_lockdown, direct: self.direct.clone(),
                     stack: self.stack.clone(),
                     rsd_port: self.rsd_port, services, properties, udid: self.udid.clone() })
    }

    pub fn port(&self, names: &[&str]) -> Result<u16, String> {
        for name in names {
            if let Some(p) = self.services.get(*name) {
                return Ok(*p);
            }
        }
        Err(format!("the device does not offer {} (Developer Mode off?)", names[0]))
    }

    pub async fn connect(&self, names: &[&str]) -> Result<TcpConn, String> {
        #[cfg(test)]
        if let Some(port) = FAKE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()).filter(|_| names == [super::remote_record::SERVICE]) {
            return Ok(TcpConn::over(TcpStream::connect("127.0.0.1", port).await.map_err(|e| e.to_string())?));
        }
        let port = self.port(names)?;
        self.stack.connect(port).await
    }
}

/// Tests: where the service that makes a RemotePairing record stands in.
#[cfg(test)]
pub static FAKE_SERVICE: std::sync::Mutex<Option<u16>> = std::sync::Mutex::new(None);

#[cfg(test)]
mod clash_mi {
    use super::*;
    use crate::netlinks::{self, Links};

    /// Through a loopback that hands connections back (mihomo with Clash Mi's
    /// Loopback profile, on Linux), where nothing listens on 49152: the port
    /// refuses, and where siboot X can't tell Wi-Fi from mobile data the
    /// search stops there for Mobile Data Mode to ask; on mobile data it
    /// isn't searched at all. Run with mihomo up: `--ignored`.
    #[test]
    #[ignore]
    fn the_search_stops_at_a_refusal() {
        let _home = state::test_home();
        let _ = std::fs::remove_file(state::path("device-port"));
        rt::block_on(async {
            netlinks::fake(Some(Links { online: true, wifi: None, addr: None }));
            let r = endpoint_progress(&|_| {}, true).await;
            assert!(matches!(r, Err(OpenError::MaybeMobile)), "{r:?}");
            netlinks::fake(Some(Links { online: true, wifi: Some(false), addr: None }));
            let r = endpoint_progress(&|_| {}, false).await;
            assert!(matches!(&r, Err(OpenError::RefusedOnMobileData(why)) if why.contains("10.7.0.1:49152 refused")), "{r:?}");
            assert_eq!(route().await, Err(MOBILE_DATA));
            netlinks::fake(Some(Links { online: false, wifi: None, addr: None }));
            assert_eq!(route().await, Ok(()));
            netlinks::fake(None);
        });
    }

    /// In Airplane Mode (where mDNS has nothing to say) with no port saved, as
    /// after a pairing file's import before 1.7.3: a port the service was seen
    /// on is tried before any search, and answers at once. Run with mihomo up:
    /// `--ignored`.
    #[test]
    #[ignore]
    fn a_port_seen_before_answers_without_a_search() {
        use std::io::{Read, Write};
        let _home = state::test_home();
        let service = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = service.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in service.incoming().flatten() {
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            }
        });
        let _ = std::fs::remove_file(state::path("device-port"));
        std::fs::write(state::path(PORTS_FILE), format!("{port}\n")).unwrap();
        rt::block_on(async {
            netlinks::fake(Some(Links { online: false, wifi: None, addr: None }));
            let started = std::time::Instant::now();
            let r = endpoint_progress(&|p| panic!("searched ({p}%)"), true).await;
            netlinks::fake(None);
            assert_eq!(r.ok().map(|e| e.1), Some(port));
            assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
            assert_eq!(std::fs::read_to_string(state::path("device-port")).unwrap(), port.to_string(), "saved");
        });
        let _ = std::fs::remove_file(state::path("device-port"));
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
    }
}

#[cfg(test)]
mod airplane {
    use super::*;
    use crate::netlinks::{self, Links};

    /// The pairing port tells Airplane Mode from mobile data in milliseconds:
    /// refused, then open. Run with 10.7.0.1 on this machine: `--ignored`.
    #[test]
    #[ignore]
    fn the_pairing_port_tells_at_once() {
        use std::io::{Read, Write};
        let _home = state::test_home();
        let _ = std::fs::remove_file(state::path("device-port"));
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
        let service = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = service.local_addr().unwrap().port();
        drop(service);
        save_port(port, "");
        rt::block_on(async {
            let started = std::time::Instant::now();
            assert!(!pairing_answers().await);
            assert!(started.elapsed() < Duration::from_millis(500), "{:?}", started.elapsed());
            // Airplane Mode a second later, the internet silent all along.
            netlinks::fake_tunnel(Some(false));
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(1));
                let service = std::net::TcpListener::bind(("0.0.0.0", port)).unwrap();
                for mut c in service.incoming().flatten() {
                    let mut buf = [0u8; 64];
                    if c.read(&mut buf).unwrap_or(0) > 0 {
                        let _ = c.write_all(b"RPPairing\x00\x00");
                    }
                }
            });
            let started = std::time::Instant::now();
            assert_eq!(netlinks::sign().await, netlinks::Sign::Port);
            println!("seen {:?} after the port opened", started.elapsed().saturating_sub(Duration::from_secs(1)));
            assert!(started.elapsed() < Duration::from_millis(1700), "{:?}", started.elapsed());
            netlinks::fake_tunnel(None);
        });
        let _ = std::fs::remove_file(state::path("device-port"));
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
    }

    /// Just after Airplane Mode came on, the port seen before refuses for a
    /// while, then answers (iOS reopening its listener): the dial waits for
    /// it. A port that keeps refusing has the others searched after
    /// AIRPLANE_SETTLE, as after a restart. (Without `airplane`, a dial of its own, the first
    /// refusals are final, as `a_port_seen_before_answers_without_a_search`
    /// and the others show.) Run with mihomo up: `--ignored`.
    #[test]
    #[ignore]
    fn the_port_seen_before_is_waited_for() {
        use std::io::{Read, Write};
        let _home = state::test_home();
        let port = std::net::TcpListener::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            let service = std::net::TcpListener::bind(("0.0.0.0", port)).unwrap();
            for mut c in service.incoming().flatten() {
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            }
        });
        let _ = std::fs::remove_file(state::path("device-port"));
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
        save_port(port, "");
        rt::block_on(async {
            netlinks::fake(Some(Links { online: false, wifi: None, addr: None }));
            let started = std::time::Instant::now();
            let r = endpoint_dial(&|p| panic!("searched ({p}%)"), true, true).await;
            assert_eq!(r.ok().map(|e| e.1), Some(port));
            assert!((Duration::from_secs(3)..Duration::from_secs(6)).contains(&started.elapsed()), "{:?}", started.elapsed());

            // 49152 with no port seen before, never written down: waited for as well.
            let _ = std::fs::remove_file(state::path("device-port"));
            let _ = std::fs::remove_file(state::path(PORTS_FILE));
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                let service = std::net::TcpListener::bind(("0.0.0.0", PAIRING_PORT)).unwrap();
                let (mut c, _) = service.accept().unwrap();
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            });
            let started = std::time::Instant::now();
            let r = endpoint_dial(&|p| panic!("searched ({p}%)"), true, true).await;
            assert_eq!(r.ok().map(|e| e.1), Some(PAIRING_PORT));
            assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());

            let answering = |service: std::net::TcpListener| for mut c in service.incoming().flatten() {
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            };
            // The known port opening only once the others are searched ends that.
            save_port(64000, "");
            std::thread::spawn(move || {
                std::thread::sleep(AIRPLANE_SETTLE + Duration::from_secs(2));
                answering(std::net::TcpListener::bind(("0.0.0.0", 64000)).unwrap());
            });
            let started = std::time::Instant::now();
            let r = endpoint_dial(&|_| {}, true, true).await;
            assert_eq!(r.ok().map(|e| e.1), Some(64000));
            assert!(started.elapsed() < AIRPLANE_SETTLE + Duration::from_secs(5), "{:?}", started.elapsed());

            // The iPhone restarted: the port it was on refuses to the end, and the
            // service is on another, which the search finds and keeps.
            let _ = std::fs::remove_file(state::path(PORTS_FILE));
            save_port(62500, "");
            let moved = std::net::TcpListener::bind(("0.0.0.0", 62700)).unwrap();
            std::thread::spawn(move || answering(moved));
            let started = std::time::Instant::now();
            let r = endpoint_dial(&|_| {}, true, true).await;
            assert_eq!(r.ok().map(|e| e.1), Some(62700));
            assert!((AIRPLANE_SETTLE..AIRPLANE_SETTLE + Duration::from_secs(8)).contains(&started.elapsed()), "{:?}", started.elapsed());
            assert_eq!(saved_port(""), Some(62700));

            // Mobile data back during the search: Airplane Mode is what it takes.
            save_port(61000, "");
            let _ = std::fs::write(state::path(PORTS_FILE), "61000\n");
            std::thread::spawn(|| {
                std::thread::sleep(AIRPLANE_SETTLE + Duration::from_secs(1));
                netlinks::fake(Some(Links { online: true, wifi: Some(false), addr: None }));
            });
            let r = endpoint_dial(&|_| {}, true, true).await;
            assert!(matches!(&r, Err(OpenError::RefusedOnMobileData(_))), "{r:?}");
            netlinks::fake(None);
        });
        let _ = std::fs::remove_file(state::path("device-port"));
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
    }
}

#[cfg(test)]
mod ports {
    use super::*;

    /// A search keeps the port to the iPhone it looks for, whichever is
    /// selected when it ends.
    #[test]
    fn a_search_keeps_the_port_to_the_iphone_it_looks_for() {
        let _home = state::test_home();
        crate::devices::tests::clean();
        let udid = "00008110-000A1B2C3D4E5F70";
        crate::devices::tests::paired(udid, "192.168.1.50", "ID-1", "Other");
        crate::devices::select(udid).unwrap();
        save_port(50123, "");
        assert_eq!(std::fs::read_to_string(state::path("device-port")).unwrap(), "50123");
        assert_eq!(saved_port(udid), None);
        assert_eq!(saved_port(""), Some(50123));
        assert_eq!(seen_ports(""), vec![50123]);
        assert!(seen_ports(udid).is_empty());
        save_port(50999, udid);
        assert_eq!(saved_port(&crate::devices::current()), Some(50999));
        assert_eq!(saved_port(""), Some(50123));
        crate::devices::tests::clean();
    }

    /// Of an iPhone's A records, the one on this Wi-Fi.
    #[test]
    fn the_a_record_on_this_wifi() {
        let wifi = Some(([192, 168, 1, 127], [255, 255, 255, 0]));
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(crate::mdns::pick_address(&a(&["172.20.10.1", "192.168.1.50"]), wifi, "192.168.1.9".into()), "192.168.1.50");
        assert_eq!(crate::mdns::pick_address(&a(&["172.20.10.1"]), wifi, "192.168.1.9".into()), "192.168.1.9");
        assert_eq!(crate::mdns::pick_address(&[], wifi, "192.168.1.9".into()), "192.168.1.9");
        assert_eq!(crate::mdns::pick_address(&a(&["10.0.0.5", "10.0.0.6"]), None, "x".into()), "10.0.0.6");
    }

    /// The ports the service was found on are kept, latest first, six of
    /// them; the search starts next to the latest.
    #[test]
    fn seen_ports_and_the_search_order() {
        let _home = state::test_home();
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
        for p in [59871, 65068, 50000, 50001, 50002, 50003, 50004, 65068] {
            save_port(p, "");
        }
        assert_eq!(seen_ports(""), vec![65068, 50004, 50003, 50002, 50001, 50000]);
        assert_eq!(std::fs::read_to_string(state::path("device-port")).unwrap(), "65068");
        let order = nearest_first((49153..=65535).collect(), Some(65068));
        assert_eq!(&order[..5], &[65068, 65067, 65069, 65066, 65070]);
        assert_eq!(order.len(), 65535 - 49153 + 1);
        assert_eq!(nearest_first(vec![49153, 49154], None), vec![49153, 49154]);
        let _ = std::fs::remove_file(state::path(PORTS_FILE));
        let _ = std::fs::remove_file(state::path("device-port"));
    }
}

/// Another iPhone on the same Wi-Fi (Tools › Devices), as the a-Shell
/// build's tests/test_devices.py: found again by the authTag its altIRK
/// makes (its service's identifier is opaque), said not to answer when it's
/// nowhere, and reached on Wi-Fi alone.
#[cfg(test)]
mod other_iphones {
    use super::*;
    use crate::devices::{self, tests::{clean, paired, UDID}};
    use crate::mdns::Service;
    use crate::netlinks::{self, Links};

    /// A stand-in RemotePairing service: answers a knock as the iPhone does.
    fn service() -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in listener.incoming().flatten() {
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            }
        });
        port
    }

    /// A service as the iPhone holding `irk` publishes it (devices::tests::paired's is 0x6b × 16).
    fn svc(identifier: &str, irk: u8, ip: &str, port: u16) -> Service {
        let tag = crate::siphash::auth_tag(&[irk; 16], identifier);
        Service { identifier: identifier.into(), auth_tag: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, tag),
                  ip: ip.into(), port, instance: identifier.to_lowercase() }
    }

    fn fake(browse: Option<Vec<Service>>, silent: &[&str]) {
        *FAKE_BROWSE.lock().unwrap() = browse;
        *FAKE_SILENT.lock().unwrap() = silent.iter().map(|s| s.to_string()).collect();
    }

    #[test]
    fn found_again_by_its_auth_tag_or_said_not_to_answer() {
        let _home = state::test_home();
        clean();
        let port = service();
        paired(UDID, "192.168.1.50", "ID-OTHER", "Other");
        devices::select(UDID).unwrap();
        // Its old address answers no more; the network says where it is now.
        // The identifier pairing gave, with someone else's authTag, is not it; an opaque one with its own is.
        fake(Some(vec![svc("ID-OTHER", 1, "127.0.0.1", 1), svc("OPAQUE-1", 0x6b, "127.0.0.1", port)]), &["192.168.1.50"]);
        let r = rt::block_on(endpoint());
        assert_eq!(r.ok(), Some(("127.0.0.1".to_string(), port)));
        // Not a LAN address (a test's): kept as it was; the port is the one found.
        assert_eq!(devices::find(UDID).unwrap().ip, "192.168.1.50");
        assert_eq!(std::fs::read_to_string(devices::path("device-port")).unwrap(), port.to_string());
        assert!(devices::find(UDID).unwrap().seen > 0);
        // A new LAN address is kept (how: the network), and the saved port goes with the old one.
        let moved = svc("OPAQUE-2", 0x6b, "192.168.1.77", 49152);
        fake(Some(vec![moved]), &["192.168.1.50"]);
        *FAKE_ANSWERS.lock().unwrap() = vec![("192.168.1.77".into(), 49152)];
        let r = rt::block_on(endpoint());
        *FAKE_ANSWERS.lock().unwrap() = Vec::new();
        assert_eq!(r.ok(), Some(("192.168.1.77".to_string(), 49152)));
        let d = devices::find(UDID).unwrap();
        assert_eq!((d.ip.as_str(), d.how.as_str()), ("192.168.1.77", "network"));
        assert!(!devices::path("device-port").exists());
        // Back at the old one, which answers no more: the network doesn't know it either.
        devices::note_ip(UDID, "192.168.1.50", "typed").unwrap();
        fake(Some(vec![svc("OPAQUE-3", 0x6b, "192.168.1.88", 49152)]), &["192.168.1.50", "192.168.1.88"]);
        let r = rt::block_on(endpoint());
        assert!(matches!(&r, Err(OpenError::NoVpn(why)) if why.contains("Other doesn't answer on this Wi-Fi")), "{r:?}");
        // Nowhere on the network either: said in words, not a sweep of a silent address.
        fake(Some(Vec::new()), &["192.168.1.50"]);
        let r = rt::block_on(endpoint());
        assert!(matches!(&r, Err(OpenError::NoVpn(why)) if why.contains("type its address")), "{r:?}");
        fake(None, &[]);
        clean();
    }

    #[test]
    fn the_route_to_another_iphone_is_wifi_alone() {
        let _home = state::test_home();
        clean();
        paired(UDID, "192.168.1.50", "ID-1", "Other");
        devices::select(UDID).unwrap();
        *FAKE_VPN.lock().unwrap() = Some(false);
        netlinks::fake(Some(Links { online: true, wifi: Some(true), addr: None }));
        assert_eq!(rt::block_on(route_selected(false)), Ok(()));
        netlinks::fake(Some(Links { online: true, wifi: Some(false), addr: None }));
        assert_eq!(rt::block_on(route_selected(false)), Err(REMOTE_NEEDS_WIFI));
        // This iPhone again: the loopback decides.
        devices::select("").unwrap();
        netlinks::fake(Some(Links { online: true, wifi: Some(true), addr: None }));
        assert_eq!(rt::block_on(route_selected(false)), Err(NO_VPN));
        netlinks::fake(None);
        *FAKE_VPN.lock().unwrap() = None;
        clean();
    }
}
