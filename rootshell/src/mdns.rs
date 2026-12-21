//! The pairable host's Bonjour advertisement, sent as raw mDNS (RFC 6762
//! §8.3): what Open Minis's `minis-bonjour advertise` had iOS publish.
//!
//! rootshell's Info.plist declares no `_remotepairing-pairable-host._tcp`,
//! so iOS would not publish it for rootshell; but rootshell has Apple's
//! multicast entitlement, so a program it runs may send to 224.0.0.251:5353
//! itself. The device's own mDNSResponder takes the announcement into its
//! cache and Settings › Developer Mode lists "Pair with siboot X" from
//! there (device-proven by siboot's rootshell pairing, MIT, and the programs
//! made from it: PTR, SRV, TXT and an A record with the device's Wi-Fi
//! address, a long TTL, sent more than once; a goodbye with TTL 0 at the end).
//!
//! In iSH, which has no multicast entitlement, the same records go by
//! unicast to this device's own Wi-Fi address and by the subnet's broadcast,
//! as siboot 2.0.0 sends them from a-Shell (`ways` below).
//!
//! The A record needs this device's address, which rootshell does not tell
//! its programs (`getsockname` says 0.0.0.0). `sibootx` saves the output
//! of rootshell's `ifconfig` in ifconfig.txt before it starts the program;
//! failing that, siboot X listens for its own announcement coming back
//! from the group, or asks Bonjour where this device's RemotePairing
//! service is.

use std::time::Duration;

use crate::net::UdpSocket;
use crate::{logf, state};

pub const GROUP: &str = "224.0.0.251";
pub const PORT: u16 = 5353;
/// Long enough to find the entry in Settings; the goodbye withdraws it. In
/// iSH 120 s, as siboot 2.0.0 announces from a-Shell: it is sent again
/// every second or three, and an entry left behind when iSH stops dies
/// within two minutes.
pub const TTL: u32 = if cfg!(feature = "ish") { 120 } else { 75 * 60 };

const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;

pub struct Announcement {
    /// `_remotepairing-pairable-host._tcp.local`.
    pub service: String,
    /// The instance: the host identity's identifier, as the TXT says too.
    pub instance: String,
    /// What the SRV record points at, `<label>.local`.
    pub host: String,
    pub addresses: Vec<[u8; 4]>,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

fn name(n: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in n.trim_end_matches('.').split('.') {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

fn record(owner: &str, kind: u16, rdata: &[u8], ttl: u32, unique: bool) -> Vec<u8> {
    let mut out = name(owner);
    out.extend_from_slice(&kind.to_be_bytes());
    // Class IN; the cache-flush bit on the records only this host answers.
    out.extend_from_slice(&(1u16 | if unique { 0x8000 } else { 0 }).to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

impl Announcement {
    /// The response: PTR, SRV, TXT and an A record per address. TTL 0 is the
    /// goodbye.
    pub fn packet(&self, ttl: u32) -> Vec<u8> {
        let full = format!("{}.{}", self.instance, self.service);
        let mut srv = vec![0, 0, 0, 0];
        srv.extend_from_slice(&self.port.to_be_bytes());
        srv.extend(name(&self.host));
        let mut txt = Vec::new();
        for (k, v) in &self.txt {
            let entry = format!("{k}={v}");
            let bytes = &entry.as_bytes()[..entry.len().min(255)];
            txt.push(bytes.len() as u8);
            txt.extend_from_slice(bytes);
        }
        let mut records = vec![
            record(&self.service, PTR, &name(&full), ttl, false),
            record(&full, SRV, &srv, ttl, true),
            record(&full, TXT, &txt, ttl, true),
        ];
        records.extend(self.addresses.iter().map(|ip| record(&self.host, A, ip, ttl, true)));
        // ID 0, a response with authority; no questions.
        let mut out = vec![0, 0, 0x84, 0, 0, 0];
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        for r in records {
            out.extend(r);
        }
        out
    }
}

/// An announcement out on the network; the goodbye goes when it is dropped.
pub struct Advert {
    #[cfg_attr(feature = "ish", allow(dead_code))]
    socket: UdpSocket,
    announcement: Announcement,
    /// Another iPhone's address (Tools › Devices), announced to as well: a
    /// network that drops broadcasts still carries a unicast.
    target: Option<[u8; 4]>,
    /// Pairing another iPhone (Tools › Devices): in iSH, announced to every
    /// other address of the subnet too, one at a time (`subnet_hosts`): the
    /// subnet's broadcast may never leave this iPhone. With rootshell's
    /// multicast, the group reaches the other iPhone already.
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    other: bool,
    /// An address of the subnet nobody has (its ARP failed): left out until then.
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    down: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<std::net::Ipv4Addr, std::time::Instant>>>,
    /// A round to the subnet is on its way (on a thread of its own).
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    sweeping: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// How long an address of the subnet that refused a send (nobody has it:
/// EHOSTDOWN once its ARP fails) is left out, so the Wi-Fi isn't asked for
/// it every second.
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub const DOWN_FOR: Duration = Duration::from_secs(15);

/// Whether a send's error says nobody has that address.
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn nobody_there(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable};
    // EHOSTDOWN, which std names no kind for: Linux's (iSH's) or Darwin's.
    const EHOSTDOWN: i32 = if cfg!(target_os = "linux") { 112 } else { 64 };
    matches!(e.kind(), HostUnreachable | NetworkUnreachable) || e.raw_os_error() == Some(EHOSTDOWN)
}

impl Advert {
    /// Announced, to `target` too when there's one, and to every address of
    /// the subnet when pairing another iPhone (`other`).
    pub fn start(announcement: Announcement, target: Option<[u8; 4]>, other: bool) -> std::io::Result<Advert> {
        let advert = Advert { socket: UdpSocket::bind(0)?, announcement, target, other, down: Default::default(),
                             sweeping: Default::default() };
        #[cfg(feature = "ish")]
        ways::log_ways(&advert.announcement.addresses);
        advert.announce()?;
        Ok(advert)
    }

    /// Sends the announcement (three times: one may be lost). Repeated
    /// while pairing waits, in case the cache was emptied meanwhile.
    /// The addresses announced.
    pub fn addresses(&self) -> &[[u8; 4]] {
        &self.announcement.addresses
    }

    /// Announced from now on with these addresses (the same name and port).
    pub fn readdress(&mut self, addresses: Vec<[u8; 4]>) {
        self.announcement.addresses = addresses;
    }

    pub fn announce(&self) -> std::io::Result<()> {
        let packet = self.announcement.packet(TTL);
        for _ in 0..3 {
            self.send(&packet)?;
        }
        // Once to each address of the subnet (hundreds of datagrams, on a
        // thread of their own: the page and the tunnel go on meanwhile).
        #[cfg(feature = "ish")]
        self.send_hosts(&packet, false);
        Ok(())
    }

    #[cfg(not(feature = "ish"))]
    fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.send_target(packet);
        self.socket.send_to(packet, GROUP, PORT)
    }

    /// In iSH, as siboot 2.0.0 does in a-Shell (`ways.rs` below).
    #[cfg(feature = "ish")]
    fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.send_target(packet);
        ways::send(&self.announcement.addresses, packet)
    }

    /// Another iPhone being paired: to every other address of the subnet.
    /// One nobody has isn't an error (most are nobody's): it's left out for
    /// DOWN_FOR.
    #[cfg(feature = "ish")]
    fn send_hosts(&self, packet: &[u8], wait: bool) {
        use std::sync::atomic::Ordering;
        if !self.other {
            return;
        }
        let (addresses, down, packet) = (self.announcement.addresses.clone(), self.down.clone(), packet.to_vec());
        let round = move || {
            let Ok(s) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)) else { return };
            let now = std::time::Instant::now();
            let mut down = down.lock().unwrap_or_else(|e| e.into_inner());
            down.retain(|_, until| *until > now);
            let mut failed = None;
            for a in &addresses {
                for h in subnet_hosts(*a, own_mask(*a), SUBNET_LIMIT) {
                    if down.contains_key(&h) {
                        continue;
                    }
                    match s.send_to(&packet, (h, PORT)) {
                        Ok(_) => {}
                        Err(e) if nobody_there(&e) => {
                            down.insert(h, now + DOWN_FOR);
                        }
                        Err(e) => failed = failed.or(Some((h, e))),
                    }
                }
            }
            if let Some((h, e)) = failed {
                logf!("pair: to {h}:{PORT} (and maybe others): {e}");
            }
        };
        if wait {
            return round();
        }
        // One round at a time: a round still on its way skips this one.
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let sweeping = self.sweeping.clone();
        let spawned = std::thread::Builder::new().name("mdns-subnet".into()).stack_size(256 * 1024).spawn(move || {
            round();
            sweeping.store(false, Ordering::SeqCst);
        });
        if spawned.is_err() {
            self.sweeping.store(false, Ordering::SeqCst);
        }
    }

    fn send_target(&self, packet: &[u8]) {
        if let Some(t) = self.target {
            let to = std::net::Ipv4Addr::from(t).to_string();
            if let Err(e) = self.socket.send_to(packet, &to, PORT) {
                logf!("pair: to {to}:{PORT}: {e}");
            }
        }
    }
}

impl Drop for Advert {
    fn drop(&mut self) {
        let goodbye = self.announcement.packet(0);
        for _ in 0..2 {
            let _ = self.send(&goodbye);
        }
        #[cfg(feature = "ish")]
        self.send_hosts(&goodbye, true);
        logf!("pair: announcement withdrawn");
    }
}

/// How the announcement gets from iSH to this iPhone's own mDNSResponder:
/// siboot 2.0.0's ways for a-Shell (`ashell/sibootx/pairing/ways.py`),
/// which has no multicast entitlement either. iOS refuses a send to the mDNS
/// group (224.0.0.251) from an app without it, but lets through a datagram
/// to port 5353 at one of this device's own Wi-Fi addresses, or at the Wi-Fi
/// subnet's broadcast address: mDNSResponder, bound to *:5353, takes the
/// records while it has a question of its own open (Settings' Developer Mode
/// page has one), and "Pair with siboot X" shows. iSH's sockets are iOS's,
/// so the same datagrams go out from here. The group is still tried, last.
#[cfg(feature = "ish")]
mod ways {
    use super::{GROUP, PORT};
    use crate::logf;
    use std::net::{Ipv4Addr, UdpSocket};

    /// (way, destination) for each of this device's Wi-Fi addresses:
    /// unicast to it, and the subnet's broadcast address. iSH shows no
    /// netmask, so the broadcast is the /24's, what home Wi-Fi uses; the
    /// unicast needs none.
    pub fn destinations(addresses: &[[u8; 4]]) -> Vec<(&'static str, Ipv4Addr)> {
        let mut out = Vec::new();
        for a in addresses {
            out.push(("uni-wifi", Ipv4Addr::from(*a)));
            out.push(("bc-subnet", Ipv4Addr::new(a[0], a[1], a[2], 255)));
        }
        out.push(("group", GROUP.parse().expect("the mDNS group")));
        out
    }

    fn socket() -> std::io::Result<UdpSocket> {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let _ = s.set_broadcast(true);
        Ok(s)
    }

    /// To every way; fine when one of them took it.
    pub fn send(addresses: &[[u8; 4]], packet: &[u8]) -> std::io::Result<()> {
        send_to_port(addresses, packet, PORT)
    }

    pub fn send_to_port(addresses: &[[u8; 4]], packet: &[u8], port: u16) -> std::io::Result<()> {
        let s = socket()?;
        let mut last = None;
        let mut sent = false;
        for (_, ip) in destinations(addresses) {
            match s.send_to(packet, (ip, port)) {
                Ok(_) => sent = true,
                Err(e) => last = Some(e),
            }
        }
        if sent { Ok(()) } else { Err(last.unwrap_or_else(|| std::io::Error::other("no Wi-Fi address"))) }
    }

    /// Which ways iOS lets through on this network, for the log.
    pub fn log_ways(addresses: &[[u8; 4]]) {
        let Ok(s) = socket() else { return };
        for (way, ip) in destinations(addresses) {
            // An empty DNS message: mDNSResponder drops it.
            match s.send_to(&[0u8; 12], (ip, PORT)) {
                Ok(_) => logf!("pair: way {way} ({ip}:{PORT}) open"),
                Err(e) => logf!("pair: way {way} ({ip}:{PORT}) refused: {e}"),
            }
        }
    }
}

/// `ifconfig`'s lines as they were meant: rootshell's leaves out the line
/// break after each `hwassist=…<…>` line, so an interface's `inet` or the
/// next interface's header follows on the same line (atelier-install saw
/// it on an iPhone, 14 Nov 2026).
fn ifconfig_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    for mut line in text.lines() {
        while let Some(end) = line.find("hwassist=").and_then(|at| line[at..].find('>').map(|e| at + e + 1)) {
            if end >= line.len() {
                break;
            }
            lines.push(&line[..end]);
            line = &line[end..];
        }
        lines.push(line);
    }
    lines
}

/// The interfaces and IPv4 addresses `ifconfig` output names; never
/// loopback, link-local or the VPN's tunnels.
fn ifconfig_inets(text: &str) -> Vec<(String, [u8; 4])> {
    let mut found = Vec::new();
    let mut iface = String::new();
    for line in ifconfig_lines(text) {
        if !line.starts_with([' ', '\t']) {
            iface = line.split(':').next().unwrap_or("").trim().to_string();
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next() != Some("inet") {
            continue;
        }
        let Some(ip) = words.next().and_then(|a| a.split('/').next()).and_then(|a| a.parse::<std::net::Ipv4Addr>().ok())
        else { continue };
        let o = ip.octets();
        if ip.is_loopback() || o[0] == 169 && o[1] == 254 || iface.starts_with("utun") || iface.starts_with("ipsec") {
            continue;
        }
        found.push((iface.clone(), o));
    }
    found
}

/// Whether an interface is Wi-Fi (or Ethernet through an adapter): any `en`
/// interface. Wi-Fi is usually en0, but not always: interface names are
/// not API, and a user's iPhone14,5 had its Wi-Fi address on en2 and none on
/// en0 (BariStore 1.3.4; Apple's forums report the same since iOS 16).
fn is_lan(iface: &str) -> bool {
    iface.strip_prefix("en").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// The IPv4 addresses `ifconfig` output names, the Wi-Fi's (en0, then any
/// other `en`) first.
pub fn ifconfig_addresses(text: &str) -> Vec<[u8; 4]> {
    let found = ifconfig_inets(text);
    let rank = |i: &str| if i == "en0" { 0 } else if is_lan(i) { 1 } else { 2 };
    let mut ordered: Vec<&(String, [u8; 4])> = found.iter().collect();
    ordered.sort_by_key(|(i, _)| rank(i));
    ordered.into_iter().map(|(_, a)| *a).collect()
}

/// Whether `ifconfig` output shows Wi-Fi joined: an `en` interface has an
/// IPv4 address only then.
pub fn wifi_joined(text: &str) -> bool {
    ifconfig_inets(text).iter().any(|(i, _)| is_lan(i))
}

/// This device's own addresses for the A record, and where they came from.
pub fn own_addresses() -> (Vec<[u8; 4]>, &'static str) {
    // iSH runs no `ifconfig` (it has no interface list to show), but its
    // sockets are iOS's: the address iOS sends from toward the mDNS group,
    // or toward the internet, is the Wi-Fi's while Wi-Fi is joined
    // (the loopback routes only its own addresses). Not one in 10.7.x.x:
    // a loopback's own (WireGuard's 10.7.0.10, Clash Mi's 10.7.1.1).
    #[cfg(feature = "ish")]
    for (ip, port) in [([224, 0, 0, 251], PORT), ([1, 1, 1, 1], 53)] {
        if let Some(own) = crate::rootshell::local_address_toward(ip, port)
            .filter(|a| a[0] != 127 && !(a[0] == 10 && a[1] == 7)) {
            return (vec![own], "the route iOS takes");
        }
    }
    let path = state::path("ifconfig.txt");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let found = ifconfig_addresses(&text);
        if !found.is_empty() {
            return (found, "ifconfig.txt");
        }
    }
    if let Some(ip) = echoed_address() {
        return (vec![ip], "its own announcement");
    }
    let found = bonjour_addresses();
    if !found.is_empty() {
        return (found, "Bonjour (RemotePairing)");
    }
    (Vec::new(), "nowhere")
}

/// A name in an mDNS message at `at` (compression followed): the name and
/// where the field after it starts.
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut labels, mut end, mut jumps) = (Vec::new(), None, 0);
    loop {
        let len = *msg.get(at)? as usize;
        if len & 0xC0 == 0xC0 {
            let to = ((len & 0x3F) << 8) | *msg.get(at + 1)? as usize;
            end.get_or_insert(at + 2);
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            at = to;
        } else if len == 0 {
            return Some((labels.join("."), end.unwrap_or(at + 1)));
        } else {
            labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).into_owned());
            at += 1 + len;
        }
    }
}

/// The records of an mDNS answer: (owner, kind, rdata offset, rdata).
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
fn records(msg: &[u8]) -> Vec<(String, u16, usize, &[u8])> {
    let mut out = Vec::new();
    let count = |i: usize| msg.get(i..i + 2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as usize);
    let (questions, answers) = (count(4), count(6) + count(8) + count(10));
    let mut at = 12;
    for _ in 0..questions {
        let Some((_, next)) = read_name(msg, at) else { return out };
        at = next + 4;
    }
    for _ in 0..answers {
        let Some((owner, next)) = read_name(msg, at) else { return out };
        let Some(head) = msg.get(next..next + 10) else { return out };
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        let Some(rdata) = msg.get(next + 10..next + 10 + len) else { return out };
        out.push((owner.to_lowercase(), kind, next + 10, rdata));
        at = next + 10 + len;
    }
    out
}

/// The ports this device's mDNSResponder gives for its RemotePairing
/// service (`_remotepairing._tcp`, which StikDebug browses for): a question
/// sent as a legacy unicast one (from a port other than 5353, answered to
/// it) to this device's own Wi-Fi address, the way the pairing announcement
/// reaches mDNSResponder (a-Shell's advertised_ports). [] when nothing
/// answers.
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn advertised_ports(wait: Duration) -> Vec<u16> {
    const SERVICE: &str = "_remotepairing._tcp.local";
    let (own, _) = own_addresses();
    let Some(addr) = own.first().map(|a| std::net::Ipv4Addr::from(*a).to_string()) else { return Vec::new() };
    let Ok(socket) = UdpSocket::bind(0) else { return Vec::new() };
    let ask = |owner: &str, kind: u16| {
        let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(name(owner));
        q.extend_from_slice(&kind.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        let _ = socket.send_to(&q, &addr, PORT);
    };
    ask(SERVICE, PTR);
    let (mut ports, mut instances): (Vec<u16>, Vec<String>) = (Vec::new(), Vec::new());
    let (mut end, mut asked) = (std::time::Instant::now() + wait, false);
    let mut buf = [0u8; 9000];
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            if asked || instances.is_empty() {
                break;
            }
            // PTR answers without their SRV: ask for each instance's.
            for i in &instances {
                ask(i, SRV);
            }
            (end, asked) = (std::time::Instant::now() + wait, true);
            continue;
        }
        let Ok(Some((n, _))) = socket.recv_from(&mut buf, left) else { continue };
        let msg = &buf[..n];
        for (owner, kind, at, rdata) in records(msg) {
            if kind == PTR && owner == SERVICE {
                if let Some((target, _)) = read_name(msg, at) {
                    let target = target.to_lowercase();
                    if !instances.contains(&target) {
                        instances.push(target);
                    }
                }
            } else if kind == SRV && owner.ends_with(&format!(".{SERVICE}")) && rdata.len() >= 6 {
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                if port != 0 && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
        if !ports.is_empty() {
            break;
        }
    }
    ports
}

/// One RemotePairing service found on the network (`browse`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    /// What its TXT record publishes: an opaque identifier (neither the UDID
    /// nor the one pairing gave) and the authTag only the altIRK of the
    /// iPhone that publishes it makes for it (devices::is_advert_of).
    pub identifier: String,
    pub auth_tag: String,
    pub ip: String,
    pub port: u16,
    pub instance: String,
}

/// A TXT record's key=value strings (keys in lower case, the first of each kept).
pub fn txt_entries(rdata: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < rdata.len() {
        let n = rdata[i] as usize;
        let entry = String::from_utf8_lossy(rdata.get(i + 1..(i + 1 + n).min(rdata.len())).unwrap_or(&[])).into_owned();
        i += 1 + n;
        let (k, v) = entry.split_once('=').map_or((entry.as_str(), ""), |(k, v)| (k, v));
        let k = k.to_lowercase();
        if !k.is_empty() && !out.iter().any(|(x, _)| *x == k) {
            out.push((k, v.to_string()));
        }
    }
    out
}

/// At most this many addresses of a subnet are asked or announced to one at
/// a time (a /22): a wider one is asked around this iPhone's own address.
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub const SUBNET_LIMIT: usize = 1022;

/// Every other address of the subnet `addr`/`mask`, the nearest to `addr`
/// first, at most `limit`: what's asked and announced to one at a time,
/// where iSH can't multicast and a broadcast it sends may never leave the
/// iPhone (a-Shell's netinfo.subnet_hosts). [] for a mask that isn't one
/// (not contiguous), or one with no other address (0 or /31, /32).
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn subnet_hosts(addr: [u8; 4], mask: [u8; 4], limit: usize) -> Vec<std::net::Ipv4Addr> {
    let (a, m) = (u32::from_be_bytes(addr), u32::from_be_bytes(mask));
    let host = !m;
    if m == 0 || host & host.wrapping_add(1) != 0 || host < 3 {
        return Vec::new();
    }
    let (net, bcast) = (a & m, (a & m) | host);
    let mut out = Vec::new();
    let mut step = 1u32;
    while out.len() < limit && (a.checked_sub(step).is_some_and(|x| x > net) || a.checked_add(step).is_some_and(|x| x < bcast)) {
        for x in [a.checked_sub(step), a.checked_add(step)].into_iter().flatten() {
            if x > net && x < bcast && out.len() < limit {
                out.push(std::net::Ipv4Addr::from(x));
            }
        }
        step += 1;
    }
    out
}

/// The Wi-Fi's netmask for this device's address `addr`: rootshell's
/// `ifconfig` output (ifconfig.txt) says it; iSH shows none, so the /24's,
/// what home Wi-Fi uses (as its broadcast address is taken).
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn own_mask(addr: [u8; 4]) -> [u8; 4] {
    std::fs::read_to_string(state::path("ifconfig.txt")).ok()
        .and_then(|t| ifconfig_mask(&t, addr)).unwrap_or([255, 255, 255, 0])
}

/// `netmask 0xffffff00` on the line of `inet <addr>` in `ifconfig` output.
fn ifconfig_mask(text: &str, addr: [u8; 4]) -> Option<[u8; 4]> {
    let ip = std::net::Ipv4Addr::from(addr).to_string();
    ifconfig_lines(text).into_iter().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let at = words.iter().position(|w| *w == "inet")?;
        if words.get(at + 1).and_then(|a| a.split('/').next()) != Some(ip.as_str()) {
            return None;
        }
        let m = words.iter().position(|w| *w == "netmask").and_then(|i| words.get(i + 1))?;
        u32::from_str_radix(m.trim_start_matches("0x"), 16).ok().map(u32::to_be_bytes)
    })
}

/// Every RemotePairing service (`_remotepairing._tcp`) that answers on this
/// Wi-Fi, each iPhone once (a-Shell's session.browse). The question goes as
/// a legacy unicast one (from a port other than 5353, so each answers to
/// it) to each address in `ask`, to the Wi-Fi's broadcast address and to
/// every other address of the subnet one by one (`subnet_hosts`): iSH
/// can't multicast, and a broadcast it sends may never leave the iPhone, so
/// an iPhone at an address nobody knew is still asked. An iPhone's address
/// is its A record's when it gives one, else where its answer came from.
/// Its identifier and authTag are what its TXT record publishes: the
/// identifier is opaque, and only the authTag says whose it is
/// (devices::is_advert_of). [] without Wi-Fi.
#[cfg(feature = "ish")]
pub fn browse(wait: Duration, ask: &[String]) -> Vec<Service> {
    let (own, _) = own_addresses();
    let Some(a) = own.first().copied() else { return Vec::new() };
    let mut dests: Vec<String> = Vec::new();
    let mask = own_mask(a);
    let sweep = subnet_hosts(a, mask, SUBNET_LIMIT).into_iter().map(|h| h.to_string());
    // The Wi-Fi's own broadcast address (its mask's, not always x.x.x.255).
    let broadcast = std::net::Ipv4Addr::from(u32::from_be_bytes(a) | !u32::from_be_bytes(mask)).to_string();
    // This iPhone first: it answers too, which says the question gets out at all.
    let own_ip = std::net::Ipv4Addr::from(a).to_string();
    for ip in [own_ip].into_iter().chain(ask.iter().cloned()).chain([broadcast]).chain(sweep) {
        if !ip.is_empty() && !dests.contains(&ip) {
            dests.push(ip);
        }
    }
    browse_at(&dests, PORT, wait, Some((a, mask)))
}

/// In rootshell, which may multicast: the same question to the mDNS group
/// (every iPhone on the Wi-Fi answers it, to this question's port) and to
/// each address in `ask`; then what rootshell's Bonjour finds
/// (`_remotepairing._tcp` is declared), whose answers have no TXT, for an
/// iPhone that didn't answer the question.
#[cfg(not(feature = "ish"))]
pub fn browse(wait: Duration, ask: &[String]) -> Vec<Service> {
    let mut dests = vec![GROUP.to_string()];
    for ip in ask {
        if !ip.is_empty() && !dests.contains(ip) {
            dests.push(ip.clone());
        }
    }
    let wifi = own_addresses().0.first().map(|a| (*a, own_mask(*a)));
    let mut out = match UdpSocket::bind(0) {
        Ok(socket) => browse_through(&dests, wait, wifi,
            &|q: &[u8], d: &str| socket.send_to(q, d, PORT),
            &mut |buf: &mut [u8], left: Duration| match socket.recv_from(buf, left) {
                Ok(Some((n, from))) => Some((n, from.map(|f| std::net::Ipv4Addr::from(f).to_string()).unwrap_or_default())),
                _ => None,
            }),
        Err(e) => {
            logf!("device: mDNS question: {e}");
            Vec::new()
        }
    };
    let Ok(found) = crate::rootshell::bonjour_lookup("_remotepairing._tcp", wait.as_millis().clamp(500, 10_000) as u32)
        else { return out };
    for (instance, _, port, addrs) in found {
        let Some(ip) = addrs.iter().find(|a| a.parse::<std::net::Ipv4Addr>().is_ok()) else { continue };
        if port != 0 && !out.iter().any(|s| s.ip == *ip) {
            out.push(Service { ip: ip.clone(), port, instance, ..Service::default() });
        }
    }
    out
}

/// `browse`'s question to `dests` on `port` (tests: a stand-in responder's);
/// `wifi`: this iPhone's Wi-Fi address and mask (`pick_address`).
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn browse_at(dests: &[String], port: u16, wait: Duration, wifi: Option<([u8; 4], [u8; 4])>) -> Vec<Service> {
    if dests.is_empty() {
        return Vec::new();
    }
    let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)) else { return Vec::new() };
    let _ = socket.set_broadcast(true);
    browse_through(dests, wait, wifi,
        &|q: &[u8], d: &str| socket.send_to(q, (d, port)).map(|_| ()),
        &mut |buf: &mut [u8], left: Duration| {
            let left = left.max(Duration::from_millis(1));
            // iSH can't put a time limit on a socket (rootshell/native.rs
            // `readable`): poll waits, or the last receive would never end.
            #[cfg(feature = "ish")]
            crate::rootshell::readable(&socket, Some(left)).ok()?;
            let _ = socket.set_read_timeout(Some(left));
            socket.recv_from(buf).ok().map(|(n, from)| (n, from.ip().to_string()))
        })
}

/// Every Apple device answers which services it has (DNS-SD's own list), so
/// a search says who answered at all: nobody, only this iPhone, or another
/// device without the pairing service (`LAST`).
pub const SERVICES: &str = "_services._dns-sd._udp.local";

/// What the last browse saw, for find_devices' answer and the log.
#[derive(Clone, Debug, Default)]
pub struct Last {
    pub asked: usize,
    pub not_sent: usize,
    pub own: String,
    /// Each address that answered, with the service types it has.
    pub responders: Vec<(String, Vec<String>)>,
}

pub static LAST: std::sync::Mutex<Option<Last>> = std::sync::Mutex::new(None);

/// The log's line of who answered a browse, and with which services.
pub fn who_answered(responders: &[(String, Vec<String>)], own: &str) -> String {
    if responders.is_empty() {
        return "nothing answered".into();
    }
    let mut sorted: Vec<&(String, Vec<String>)> = responders.iter().collect();
    sorted.sort_by(|a, b| (a.0 != own, &a.0).cmp(&(b.0 != own, &b.0)));
    let parts: Vec<String> = sorted.iter().map(|(addr, kinds)| {
        let list = if kinds.is_empty() { "no services".to_string() } else {
            kinds.iter().take(8).cloned().collect::<Vec<_>>().join(", ") + if kinds.len() > 8 { " …" } else { "" }
        };
        format!("{addr}{}: {list}", if addr == own { " (this iPhone)" } else { "" })
    }).collect();
    format!("answers from {}: {}", responders.len(), parts.join("; "))
}

/// find_devices' answer when no other iPhone's pairing service answered,
/// from what browse saw (`LAST`); `app`: iSH or rootshell.
pub fn why_none(last: &Last, own_addresses: &[String], app: &str) -> String {
    let others: Vec<String> = last.responders.iter().filter(|(a, _)| !own_addresses.contains(a))
        .map(|(a, _)| a.clone()).collect();
    if last.not_sent > last.asked / 2 {
        return "Most of this Wi-Fi wasn't asked: iOS holds back for about 20 seconds an address that didn't answer. \
                Look again in 30 seconds, with the other iPhone unlocked.".into();
    }
    if last.responders.is_empty() {
        return format!("Nothing on this Wi-Fi answered, not even this iPhone: the question didn't get out. \
                        Check Settings › Privacy & Security › Local Network › {app}, then look again.");
    }
    if others.is_empty() {
        return format!("Only this iPhone answered. The other iPhone didn't: keep its screen on and unlocked while you \
                        look, on this Wi-Fi (Settings › Wi-Fi), then look again in 30 seconds. {PAIR_ANYWAY}");
    }
    let apple: Vec<String> = last.responders.iter()
        .filter(|(a, k)| !own_addresses.contains(a) && looks_apple(k)).map(|(a, _)| a.clone()).collect();
    if apple.is_empty() {
        return format!("The other iPhone didn't answer: only {} did, and {} an iPhone. Keep the other iPhone's screen \
                        on and unlocked while you look (a locked iPhone goes quiet on Wi-Fi), then look again in 30 \
                        seconds. {PAIR_ANYWAY}", listed(&others), if others.len() == 1 { "it isn't" } else { "none is" });
    }
    format!("{} answered without an iPhone's pairing service: on the other iPhone, turn on Developer Mode \
             (Settings › Privacy & Security), unlock it, then look again. {PAIR_ANYWAY}", listed(&apple))
}

/// What any iPhone, iPad or Mac lists among its services (a Chromecast, a
/// printer or a Matter device lists none of these); a device that lists none
/// at all may be an iPhone too.
const APPLE_SERVICES: [&str; 12] = ["_remotepairing", "_companion-link._tcp", "_rdlink._tcp", "_airplay._tcp",
    "_raop._tcp", "_device-info._tcp", "_sleep-proxy._udp", "_airdrop._tcp", "_homekit._tcp", "_touch-able._tcp",
    "_mediaremotetv._tcp", "_apple-"];
const PAIR_ANYWAY: &str = "Or use Pair another iPhone: the other iPhone finds this one even when it doesn't answer here.";

/// Whether a device that answered, with these service types, may be an
/// iPhone: one of Apple's, or none listed.
pub fn looks_apple(kinds: &[String]) -> bool {
    kinds.is_empty() || kinds.iter().any(|k| APPLE_SERVICES.iter().any(|a| k.starts_with(a)))
}

/// Up to three addresses, for an answer.
fn listed(addrs: &[String]) -> String {
    let mut a = addrs.to_vec();
    a.sort();
    let more = if a.len() > 3 { format!(" and {} more", a.len() - 3) } else { String::new() };
    a.truncate(3);
    a.join(", ") + &more
}

/// The question and its answers, through `send` (a question to an address)
/// and `recv` (an answer and where it came from, or None when none came in
/// the time given).
fn browse_through(dests: &[String], wait: Duration, wifi: Option<([u8; 4], [u8; 4])>,
                  send: &dyn Fn(&[u8], &str) -> std::io::Result<()>,
                  recv: &mut dyn FnMut(&mut [u8], Duration) -> Option<(usize, String)>) -> Vec<Service> {
    const SERVICE: &str = "_remotepairing._tcp.local";
    if dests.is_empty() {
        return Vec::new();
    }
    let unsent = std::cell::Cell::new(0usize);
    let question = |owner: &str, kinds: &[u16], to: &[String], also: &[(&str, u16)]| {
        let asked: Vec<(&str, u16)> = kinds.iter().map(|k| (owner, *k)).chain(also.iter().copied()).collect();
        let mut q = vec![0, 0, 0, 0, 0, asked.len() as u8, 0, 0, 0, 0, 0, 0];
        for (o, k) in &asked {
            q.extend(name(o));
            q.extend_from_slice(&k.to_be_bytes());
            q.extend_from_slice(&1u16.to_be_bytes());
        }
        // An address of the subnet nobody has refuses once its ARP fails: said once.
        let mut failed: Option<(String, std::io::Error)> = None;
        let mut more = 0;
        for d in to {
            if let Err(e) = send(&q, d) {
                unsent.set(unsent.get() + 1);
                if failed.is_none() { failed = Some((d.clone(), e)) } else { more += 1 }
            }
        }
        if let Some((d, e)) = failed {
            logf!("device: mDNS question to {d}: {e}{}", if more > 0 { format!(" (and {more} others)") } else { String::new() });
        }
    };
    question(SERVICE, &[PTR], dests, &[(SERVICES, PTR)]);
    let own = wifi.map(|(a, _)| std::net::Ipv4Addr::from(a).to_string()).unwrap_or_default();
    let mut responders: Vec<(String, Vec<String>)> = Vec::new();
    // instance: (from, port, host, txt)
    let mut found: Vec<(String, String, u16, String, Option<Vec<(String, String)>>)> = Vec::new();
    let mut hosts: Vec<(String, String)> = Vec::new();
    let (mut end, mut asked) = (std::time::Instant::now() + wait, false);
    let mut buf = [0u8; 9000];
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            let missing: Vec<(String, String)> = found.iter().filter(|f| f.2 == 0 || f.4.is_none())
                .map(|f| (f.0.clone(), f.1.clone())).collect();
            if asked || missing.is_empty() {
                break;
            }
            // A PTR answer without its SRV and TXT: asked of the iPhone that answered.
            for (instance, from) in missing {
                question(&instance, &[SRV, TXT], &[from], &[]);
            }
            (end, asked) = (std::time::Instant::now() + wait, true);
            continue;
        }
        let Some((n, from)) = recv(&mut buf, left) else { continue };
        let msg = &buf[..n];
        let entry = |found: &mut Vec<(String, String, u16, String, Option<Vec<(String, String)>>)>, owner: &str| -> usize {
            if let Some(i) = found.iter().position(|f| f.0 == owner) {
                return i;
            }
            found.push((owner.to_string(), from.clone(), 0, String::new(), None));
            found.len() - 1
        };
        let r = match responders.iter().position(|(a, _)| *a == from) {
            Some(i) => i,
            None => { responders.push((from.clone(), Vec::new())); responders.len() - 1 }
        };
        for (owner, kind, at, rdata) in records(msg) {
            if kind == PTR && owner == SERVICES {
                if let Some((target, _)) = read_name(msg, at) {
                    let t = target.to_lowercase();
                    let t = t.strip_suffix(".local").unwrap_or(&t).to_string();
                    if !responders[r].1.contains(&t) {
                        responders[r].1.push(t);
                    }
                }
            } else if kind == PTR && owner == SERVICE {
                if let Some((target, _)) = read_name(msg, at) {
                    entry(&mut found, &target.to_lowercase());
                }
            } else if kind == SRV && owner.ends_with(&format!(".{SERVICE}")) && rdata.len() >= 7 {
                let i = entry(&mut found, &owner);
                found[i].2 = u16::from_be_bytes([rdata[4], rdata[5]]);
                found[i].3 = read_name(msg, at + 6).map(|(h, _)| h.to_lowercase()).unwrap_or_default();
            } else if kind == TXT && owner.ends_with(&format!(".{SERVICE}")) {
                let i = entry(&mut found, &owner);
                found[i].4 = Some(txt_entries(rdata));
            } else if kind == A && rdata.len() == 4 {
                // An iPhone may give one for each of its networks: all kept.
                let a = std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string();
                hosts.retain(|(h, ip)| !(*h == owner && *ip == a));
                hosts.push((owner.clone(), a));
            }
        }
    }
    logf!("device: mDNS: asked {} address{} ({} not sent); {}", dests.len(), if dests.len() == 1 { "" } else { "es" },
          unsent.get(), who_answered(&responders, &own));
    if let Ok(mut last) = LAST.lock() {
        *last = Some(Last { asked: dests.len(), not_sent: unsent.get(), own, responders });
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<Service> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (instance, from, port, host, txt) in found {
        let txt = txt.unwrap_or_default();
        let field = |key: &str| txt.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or_default();
        let (identifier, auth_tag) = (field("identifier"), field("authtag"));
        let addrs: Vec<String> = hosts.iter().filter(|(h, _)| *h == host).map(|(_, ip)| ip.clone()).collect();
        let ip = pick_address(&addrs, wifi, from);
        let key = if identifier.is_empty() { ip.clone() } else { identifier.clone() };
        if port == 0 || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(Service { identifier, auth_tag, ip, port, instance });
    }
    out
}

/// Of an iPhone's A records, where its answer came from when it's one of
/// them (it gets through from there), else the one on this Wi-Fi's subnet
/// (a Personal Hotspot's or a cable's address doesn't reach it from here),
/// else where its answer came from; without the Wi-Fi known, its last A
/// record. Never this iPhone's own address: it answers the question too,
/// and when its A records were taken for the other iPhone's, the other
/// iPhone was given this one's address and left out as this iPhone.
pub fn pick_address(addrs: &[String], wifi: Option<([u8; 4], [u8; 4])>, from: String) -> String {
    let own_ip = wifi.map(|(a, _)| std::net::Ipv4Addr::from(a).to_string()).unwrap_or_default();
    if addrs.contains(&from) && from != own_ip {
        return from;
    }
    let mine = |a: &String| *a == own_ip;
    let Some((own, mask)) = wifi else { return addrs.iter().rev().find(|a| !mine(a)).cloned().unwrap_or(from) };
    let (own, mask) = (u32::from_be_bytes(own), u32::from_be_bytes(mask));
    addrs.iter().filter(|a| !mine(a))
        .find(|a| a.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| u32::from(ip) & mask == own & mask))
        .cloned().unwrap_or(from)
}

/// A question only this run asks, sent to the mDNS group from a socket on
/// 5353 (shared with mDNSResponder): the group sends it back to this
/// device too, from the device's own address.
fn echoed_address() -> Option<[u8; 4]> {
    let socket = UdpSocket::bind(PORT).ok()?;
    let label = format!("sibootx-{}", hex::encode(rand::random::<[u8; 6]>()));
    let id: [u8; 2] = rand::random();
    let mut query = vec![id[0], id[1], 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend(name(&format!("{label}.local")));
    query.extend_from_slice(&A.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    socket.send_to(&query, GROUP, PORT).ok()?;
    let started = std::time::Instant::now();
    let mut buf = [0u8; 9000];
    while started.elapsed() < Duration::from_millis(1500) {
        let Ok(Some((n, Some(from)))) = socket.recv_from(&mut buf, Duration::from_millis(300)) else { continue };
        if buf[..n] == query[..] && from != [127, 0, 0, 1] {
            return Some(from);
        }
    }
    None
}

/// The addresses Bonjour gives for `_remotepairing._tcp`: this device's
/// RemotePairing service, when it is the only one on the network.
fn bonjour_addresses() -> Vec<[u8; 4]> {
    let Ok(found) = crate::rootshell::bonjour_lookup("_remotepairing._tcp", 3000) else { return Vec::new() };
    let mut ips: Vec<[u8; 4]> = found.iter().flat_map(|(_, _, _, addrs)| addrs.iter())
        .filter_map(|a| a.parse::<std::net::Ipv4Addr>().ok()).map(|ip| ip.octets()).collect();
    ips.sort();
    ips.dedup();
    if ips.len() == 1 { ips } else { Vec::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where it answered from when it's one of its A records, else the one on
    /// this Wi-Fi; never this iPhone's own address (a-Shell's `_on_wifi`).
    /// Who answered a browse, and why no other iPhone did (a-Shell's why_none).
    #[test]
    fn why_no_other_iphone_answered() {
        let own = vec!["192.168.1.161".to_string()];
        let last = |not_sent, responders: &[(&str, &[&str])]| Last {
            asked: 254, not_sent, own: own[0].clone(),
            responders: responders.iter().map(|(a, k)| (a.to_string(), k.iter().map(|s| s.to_string()).collect())).collect(),
        };
        assert!(why_none(&last(1, &[]), &own, "iSH").contains("not even this iPhone"));
        assert!(why_none(&last(1, &[]), &own, "iSH").contains("Local Network › iSH"));
        assert!(why_none(&last(0, &[("192.168.1.161", &["_remotepairing._tcp"])]), &own, "iSH").starts_with("Only this iPhone answered"));
        assert!(why_none(&last(0, &[("192.168.1.161", &[]), ("192.168.1.20", &["_airplay._tcp"])]), &own, "iSH")
            .starts_with("192.168.1.20 answered without an iPhone's pairing service"));
        // As in a log from a real Wi-Fi: a Chromecast and a Matter device answered, the other iPhone didn't.
        let silent = why_none(&last(0, &[("192.168.1.161", &["_remotepairing._tcp"]), ("192.168.1.224", &["_googlecast._tcp"]),
                                         ("192.168.1.95", &["_matterd._udp", "_t35._sub._matterd._udp"])]), &own, "iSH");
        assert!(silent.starts_with("The other iPhone didn't answer: only 192.168.1.224, 192.168.1.95 did, and none is an iPhone."),
                "{silent}");
        assert!(!silent.contains("Developer Mode") && silent.contains("Pair another iPhone"));
        assert!(why_none(&last(0, &[("192.168.1.161", &[]), ("192.168.1.7", &[])]), &own, "iSH").starts_with("192.168.1.7 answered without"));
        assert!(looks_apple(&["_companion-link._tcp".to_string()]) && !looks_apple(&["_googlecast._tcp".to_string()]));
        assert!(why_none(&last(249, &[]), &own, "iSH").contains("about 20 seconds"));
        assert_eq!(who_answered(&[], ""), "nothing answered");
        let r = vec![("192.168.1.20".to_string(), vec!["_airplay._tcp".to_string()]), ("192.168.1.161".to_string(), vec![])];
        assert_eq!(who_answered(&r, "192.168.1.161"),
                   "answers from 2: 192.168.1.161 (this iPhone): no services; 192.168.1.20: _airplay._tcp");
    }

    #[test]
    fn the_address_picked_is_never_this_iphones() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let wifi = Some(([192, 168, 1, 127], [255, 255, 255, 0]));
        assert_eq!(pick_address(&v(&["172.20.10.1", "192.168.1.50"]), wifi, "192.168.1.9".into()), "192.168.1.50");
        assert_eq!(pick_address(&v(&["172.20.10.1"]), wifi, "192.168.1.9".into()), "192.168.1.9");
        assert_eq!(pick_address(&v(&["192.168.1.50", "192.168.1.60"]), wifi, "192.168.1.60".into()), "192.168.1.60");
        assert_eq!(pick_address(&v(&["192.168.1.127", "192.168.1.60"]), wifi, "192.168.1.60".into()), "192.168.1.60");
        assert_eq!(pick_address(&v(&["192.168.1.127"]), wifi, "192.168.1.60".into()), "192.168.1.60");
        assert_eq!(pick_address(&v(&["192.168.1.127", "192.168.1.61"]), wifi, "192.168.1.9".into()), "192.168.1.61");
        assert_eq!(pick_address(&v(&["10.0.0.5", "10.0.0.6"]), None, "10.0.0.9".into()), "10.0.0.6");
    }

    /// A stand-in mDNSResponder (the a-Shell build's tests/test_devices.py):
    /// answers a PTR question for _remotepairing._tcp with PTR, SRV, TXT and
    /// A records, or only the PTR (`split`), then SRV and TXT when asked for
    /// the instance. The questions it got.
    fn responder(identifier: &'static str, ip: [u8; 4], service_port: u16, split: bool)
                 -> (u16, std::sync::Arc<std::sync::Mutex<Vec<Vec<(String, u16)>>>>) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            let (instance, host) = ("a1b2c3d4e5f6._remotepairing._tcp.local", "Other-iPhone.local");
            let mut buf = [0u8; 9000];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let msg = &buf[..n];
                let mut questions = Vec::new();
                let mut at = 12;
                for _ in 0..u16::from_be_bytes([msg[4], msg[5]]) {
                    let (q, next) = read_name(msg, at).unwrap();
                    questions.push((q, u16::from_be_bytes([msg[next], msg[next + 1]])));
                    at = next + 4;
                }
                let mut txt = Vec::new();
                for e in [format!("identifier={identifier}"), "authTag=AAAA".into(), "ver=26".into()] {
                    txt.push(e.len() as u8);
                    txt.extend_from_slice(e.as_bytes());
                }
                let mut srv = vec![0, 0, 0, 0];
                srv.extend_from_slice(&service_port.to_be_bytes());
                srv.extend(name(host));
                let mut records = Vec::new();
                if questions.iter().any(|q| q.1 == PTR) {
                    records.push(record("_remotepairing._tcp.local", PTR, &name(instance), 120, false));
                    if !split {
                        records.push(record(instance, SRV, &srv, 120, true));
                        records.push(record(instance, TXT, &txt, 120, true));
                        records.push(record(host, A, &ip, 120, true));
                    }
                } else {
                    records.push(record(instance, SRV, &srv, 120, true));
                    records.push(record(instance, TXT, &txt, 120, true));
                }
                seen.lock().unwrap().push(questions);
                let mut out = vec![0, 0, 0x84, 0, 0, 0];
                out.extend_from_slice(&(records.len() as u16).to_be_bytes());
                out.extend_from_slice(&[0, 0, 0, 0]);
                for r in records {
                    out.extend(r);
                }
                let _ = sock.send_to(&out, from);
            }
        });
        (port, asked)
    }

    #[test]
    fn browse_finds_services_with_their_identifier() {
        let (port, _) = responder("5F2C1A4E-BEEF", [192, 168, 1, 50], 49152, false);
        let found = browse_at(&["127.0.0.1".into()], port, Duration::from_millis(500), None);
        assert_eq!(found, vec![Service { identifier: "5F2C1A4E-BEEF".into(), auth_tag: "AAAA".into(), ip: "192.168.1.50".into(), port: 49152,
                                         instance: "a1b2c3d4e5f6._remotepairing._tcp.local".into() }]);
        // Only the PTR at first: SRV and TXT asked of the one that answered, its address where it answered from.
        let (port, asked) = responder("ID-2", [192, 168, 1, 60], 50111, true);
        let found = browse_at(&["127.0.0.1".into()], port, Duration::from_millis(400), None);
        assert_eq!(found.iter().map(|s| (s.identifier.as_str(), s.ip.as_str(), s.port)).collect::<Vec<_>>(),
                   [("ID-2", "127.0.0.1", 50111)]);
        let instance = "a1b2c3d4e5f6._remotepairing._tcp.local".to_string();
        assert_eq!(asked.lock().unwrap()[1], vec![(instance.clone(), SRV), (instance, TXT)]);
        assert!(browse_at(&[], port, Duration::from_millis(100), None).is_empty());
        assert_eq!(txt_entries(b"\x0eidentifier=ABC\x03x=1\x0fIDENTIFIER=late\x04flag"),
                   vec![("identifier".to_string(), "ABC".to_string()), ("x".into(), "1".into()), ("flag".into(), "".into())]);
    }

    /// An answer as mDNSResponder gives it, names compressed: the PTR's
    /// instance and the SRV's port are read.
    #[test]
    fn reads_an_answer() {
        let a = Announcement {
            service: "_remotepairing._tcp.local".into(), instance: "iPhone".into(), host: "h.local".into(),
            addresses: vec![[10, 0, 0, 2]], port: 49153, txt: vec![],
        };
        let packet = a.packet(TTL);
        let found = records(&packet);
        let ptr = found.iter().find(|r| r.1 == PTR).unwrap();
        assert_eq!(ptr.0, "_remotepairing._tcp.local");
        assert_eq!(read_name(&packet, ptr.2).unwrap().0, "iPhone._remotepairing._tcp.local");
        let srv = found.iter().find(|r| r.1 == SRV).unwrap();
        assert_eq!(u16::from_be_bytes([srv.3[4], srv.3[5]]), 49153);
        // A pointer back to the question's name.
        let mut msg = vec![0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        msg.extend(name("_x._tcp.local"));
        msg.extend_from_slice(&[0, 12, 0, 1, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 2, 0xC0, 12]);
        let r = records(&msg);
        assert_eq!((r[0].0.as_str(), r[0].1), ("_x._tcp.local", PTR));
        assert_eq!(read_name(&msg, r[0].2).unwrap().0, "_x._tcp.local");
    }

    #[cfg(feature = "ish")]
    #[test]
    fn ish_announces_by_unicast_and_broadcast_as_ashell_does() {
        let got: Vec<(&str, String)> = ways::destinations(&[[192, 168, 1, 20]]).into_iter()
            .map(|(w, ip)| (w, ip.to_string())).collect();
        assert_eq!(got, [("uni-wifi", "192.168.1.20".to_string()), ("bc-subnet", "192.168.1.255".to_string()),
                         ("group", "224.0.0.251".to_string())]);
    }

    /// The whole announcement reaches a listener on the device's own
    /// address by unicast, the way mDNSResponder gets it in iSH (here the
    /// loopback, on a port of its own instead of 5353).
    #[cfg(feature = "ish")]
    #[test]
    fn ish_announcement_arrives_by_unicast() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let port = rx.local_addr().unwrap().port();
        let a = Announcement {
            service: "_remotepairing-pairable-host._tcp.local".into(), instance: "X".into(), host: "h.local".into(),
            addresses: vec![[127, 0, 0, 1]], port: 1, txt: vec![("name".into(), "siboot X".into())],
        };
        let packet = a.packet(TTL);
        ways::send_to_port(&a.addresses, &packet, port).unwrap();
        let mut buf = [0u8; 9000];
        let (n, from) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &packet[..]);
        assert!(from.ip().is_loopback());
        assert!(parse(&buf[..n]).iter().any(|(_, kind, _, ttl, _)| *kind == SRV && *ttl == TTL));
    }

    /// (owner, type, class, ttl, rdata) of each answer.
    fn parse(packet: &[u8]) -> Vec<(String, u16, u16, u32, Vec<u8>)> {
        fn read_name(p: &[u8], mut i: usize) -> (String, usize) {
            let mut labels = Vec::new();
            while p[i] != 0 {
                let len = p[i] as usize;
                labels.push(String::from_utf8(p[i + 1..i + 1 + len].to_vec()).unwrap());
                i += 1 + len;
            }
            (labels.join("."), i + 1)
        }
        let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
        let mut i = 12;
        let mut out = Vec::new();
        for _ in 0..count {
            let (owner, j) = read_name(packet, i);
            let kind = u16::from_be_bytes([packet[j], packet[j + 1]]);
            let class = u16::from_be_bytes([packet[j + 2], packet[j + 3]]);
            let ttl = u32::from_be_bytes(packet[j + 4..j + 8].try_into().unwrap());
            let len = u16::from_be_bytes([packet[j + 8], packet[j + 9]]) as usize;
            out.push((owner, kind, class, ttl, packet[j + 10..j + 10 + len].to_vec()));
            i = j + 10 + len;
        }
        assert_eq!(i, packet.len(), "trailing bytes");
        out
    }

    #[test]
    fn the_announcement_has_ptr_srv_txt_and_a() {
        let ad = Announcement {
            service: "_remotepairing-pairable-host._tcp.local".into(), instance: "ABC-123".into(),
            host: "baristore-1a2b.local".into(), addresses: vec![[192, 168, 1, 20]], port: 51234,
            txt: vec![("name".into(), "BariStore".into()), ("ver".into(), "26".into())],
        };
        let records = parse(&ad.packet(TTL));
        let full = "ABC-123._remotepairing-pairable-host._tcp.local";
        assert_eq!((records[0].0.as_str(), records[0].1, records[0].2), ("_remotepairing-pairable-host._tcp.local", PTR, 1));
        assert_eq!(records[0].4, name(full));
        assert_eq!((records[1].0.as_str(), records[1].1, records[1].2), (full, SRV, 0x8001));
        assert_eq!(&records[1].4[4..6], &51234u16.to_be_bytes());
        assert_eq!(records[2].4, b"\x0ename=BariStore\x06ver=26");
        assert_eq!((records[3].0.as_str(), records[3].1, records[3].4.as_slice()), ("baristore-1a2b.local", A, &[192, 168, 1, 20][..]));
        assert!(records.iter().all(|r| r.3 == TTL));
        assert!(parse(&ad.packet(0)).iter().all(|r| r.3 == 0));
    }

    #[test]
    fn addresses_from_ifconfig() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\
                    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether 1a:2b:3c:4d:5e:6f\n\
                    \tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xb\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n\
                    utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n\
                    bridge100: flags=8863<UP> mtu 1500\n\tinet 172.20.10.1 netmask 0xfffffff0\n";
        assert_eq!(ifconfig_addresses(text), vec![[192, 168, 1, 20], [172, 20, 10, 1]]);
    }

    /// rootshell's own `ifconfig` on an iPhone runs the line after each
    /// `hwassist=` line into it: Wi-Fi's inet, and a tunnel's header.
    #[test]
    fn addresses_from_rootshells_run_together_ifconfig() {
        let text = "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1450\n\
                    \thwassist=703000<CSUM_PARTIAL,MULTIPAGES,TSO_V4,TSO_V6>\tinet 10.142.7.9 --> 10.142.7.9 netmask 0xffffffff\n\
                    ipsec2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\
                    \thwassist=703000<CSUM_PARTIAL,TSO_V4>utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\
                    \tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n\
                    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                    \thwassist=20000<VLAN_MTU>\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n";
        assert_eq!(ifconfig_addresses(text), vec![[192, 168, 1, 20], [10, 142, 7, 9]]);
        assert!(wifi_joined(text));
    }

    /// On mobile data en0 has no IPv4 address: only the carrier's
    /// interface and the loopback's tunnel have one.
    #[test]
    fn no_wifi_on_mobile_data() {
        let text = "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1450\n\
                    \tinet 10.142.7.9 --> 10.142.7.9 netmask 0xffffffff\n\
                    utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n\
                    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether 1a:2b:3c:4d:5e:6f\n\
                    \tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xb\n\tstatus: inactive\n";
        assert!(!wifi_joined(text));
        assert_eq!(ifconfig_addresses(text), vec![[10, 142, 7, 9]]);
    }

    /// A user's iPhone14,5: Wi-Fi on en2, nothing on en0 (BariStore 1.3.4).
    #[test]
    fn wifi_on_en2() {
        let text = "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n\tether 1a:2b:3c:4d:5e:6f\n\
                    en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                    \tinet 192.168.1.7 netmask 0xffffff00 broadcast 192.168.1.255\n\
                    pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500\n\tinet 10.120.4.9 --> 10.120.4.9 netmask 0xff000000\n";
        assert!(wifi_joined(text));
        assert_eq!(ifconfig_addresses(text), vec![[192, 168, 1, 7], [10, 120, 4, 9]]);
        assert!(!is_lan("bridge100") && !is_lan("en") && is_lan("en12"));
    }

    /// a-Shell's netinfo.subnet_hosts: the nearest first, never the network,
    /// the broadcast or this address; at most a /22's.
    #[test]
    fn the_subnets_addresses() {
        let s = |v: Vec<std::net::Ipv4Addr>| v.into_iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let h = s(subnet_hosts([192, 168, 1, 127], [255, 255, 255, 0], SUBNET_LIMIT));
        assert_eq!((h.len(), &h[..3]), (253, &["192.168.1.126".to_string(), "192.168.1.128".into(), "192.168.1.125".into()][..]));
        assert!(!h.iter().any(|a| ["192.168.1.0", "192.168.1.127", "192.168.1.255"].contains(&a.as_str())));
        let wide = s(subnet_hosts([10, 0, 0, 5], [255, 255, 0, 0], SUBNET_LIMIT));
        assert_eq!((wide.len(), &wide[..2]), (SUBNET_LIMIT, &["10.0.0.4".to_string(), "10.0.0.6".into()][..]));
        assert_eq!(s(subnet_hosts([192, 168, 1, 2], [255, 255, 255, 252], SUBNET_LIMIT)), ["192.168.1.1"]);
        assert_eq!(s(subnet_hosts([192, 168, 1, 1], [255, 255, 255, 0], 3)), ["192.168.1.2", "192.168.1.3", "192.168.1.4"]);
        for mask in [[255, 0, 255, 0], [255, 255, 255, 255], [255, 255, 255, 254], [0, 0, 0, 0]] {
            assert!(subnet_hosts([1, 2, 3, 4], mask, SUBNET_LIMIT).is_empty(), "{mask:?}");
        }
        let text = "en0: flags=8863<UP> mtu 1500\n\tinet 10.1.2.3 netmask 0xfffffc00 broadcast 10.1.3.255\n";
        assert_eq!(ifconfig_mask(text, [10, 1, 2, 3]), Some([255, 255, 252, 0]));
        assert_eq!(ifconfig_mask(text, [10, 1, 2, 4]), None);
        // An address nobody has refuses a send: left out, not an error.
        assert!(nobody_there(&std::io::Error::from(std::io::ErrorKind::HostUnreachable)));
        assert!(nobody_there(&std::io::Error::from_raw_os_error(if cfg!(target_os = "linux") { 112 } else { 64 })));
        assert!(!nobody_there(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
    }

    #[cfg(not(any(target_arch = "wasm32", feature = "ish")))]
    #[test]
    fn announcements_go_to_the_group() {
        let before = crate::rootshell::multicast_sent();
        let advert = Advert::start(Announcement {
            service: "_remotepairing-pairable-host._tcp.local".into(), instance: "X".into(), host: "h.local".into(),
            addresses: vec![[10, 0, 0, 2]], port: 1, txt: vec![],
        }, None, false).unwrap();
        drop(advert);
        assert!(crate::rootshell::multicast_sent() >= before + 5);
    }
}
