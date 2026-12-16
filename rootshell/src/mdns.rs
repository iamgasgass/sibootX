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
}

impl Advert {
    /// Announced, and to `target` too when there's one.
    pub fn start_to(announcement: Announcement, target: Option<[u8; 4]>) -> std::io::Result<Advert> {
        let advert = Advert { socket: UdpSocket::bind(0)?, announcement, target };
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// What its TXT record publishes: the identifier the iPhone paired with.
    pub identifier: String,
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

/// Every RemotePairing service (`_remotepairing._tcp`) that answers on this
/// Wi-Fi, each iPhone once (a-Shell's session.browse). The question goes as
/// a legacy unicast one (from a port other than 5353, so each answers to
/// it) to the Wi-Fi's broadcast address and to each address in `ask`. An
/// iPhone's address is its A record's when it gives one, else where its
/// answer came from; its identifier is what its TXT record publishes, the
/// one it paired with. [] without Wi-Fi.
#[cfg(feature = "ish")]
pub fn browse(wait: Duration, ask: &[String]) -> Vec<Service> {
    let (own, _) = own_addresses();
    let mut dests: Vec<String> = own.first()
        .map(|a| vec![std::net::Ipv4Addr::new(a[0], a[1], a[2], 255).to_string()]).unwrap_or_default();
    for ip in ask {
        if !ip.is_empty() && !dests.contains(ip) {
            dests.push(ip.clone());
        }
    }
    browse_at(&dests, PORT, wait)
}

/// rootshell's Bonjour (`_remotepairing._tcp` is declared): instances with
/// their addresses and ports, but no TXT, so no identifier.
#[cfg(not(feature = "ish"))]
pub fn browse(wait: Duration, _ask: &[String]) -> Vec<Service> {
    let Ok(found) = crate::rootshell::bonjour_lookup("_remotepairing._tcp", wait.as_millis().clamp(500, 10_000) as u32)
        else { return Vec::new() };
    let mut out: Vec<Service> = Vec::new();
    for (instance, _, port, addrs) in found {
        let Some(ip) = addrs.iter().find(|a| a.parse::<std::net::Ipv4Addr>().is_ok()) else { continue };
        if port != 0 && !out.iter().any(|s| s.ip == *ip) {
            out.push(Service { identifier: String::new(), ip: ip.clone(), port, instance });
        }
    }
    out
}

/// `browse`'s question to `dests` on `port` (tests: a stand-in responder's).
#[cfg_attr(not(feature = "ish"), allow(dead_code))]
pub fn browse_at(dests: &[String], port: u16, wait: Duration) -> Vec<Service> {
    const SERVICE: &str = "_remotepairing._tcp.local";
    if dests.is_empty() {
        return Vec::new();
    }
    let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)) else { return Vec::new() };
    let _ = socket.set_broadcast(true);
    let question = |owner: &str, kinds: &[u16], to: &[String]| {
        let mut q = vec![0, 0, 0, 0, 0, kinds.len() as u8, 0, 0, 0, 0, 0, 0];
        for k in kinds {
            q.extend(name(owner));
            q.extend_from_slice(&k.to_be_bytes());
            q.extend_from_slice(&1u16.to_be_bytes());
        }
        for d in to {
            if let Err(e) = socket.send_to(&q, (d.as_str(), port)) {
                logf!("device: mDNS question to {d}: {e}");
            }
        }
    };
    question(SERVICE, &[PTR], dests);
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
                question(&instance, &[SRV, TXT], &[from]);
            }
            (end, asked) = (std::time::Instant::now() + wait, true);
            continue;
        }
        let _ = socket.set_read_timeout(Some(left.max(Duration::from_millis(1))));
        let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
        let from = from.ip().to_string();
        let msg = &buf[..n];
        let entry = |found: &mut Vec<(String, String, u16, String, Option<Vec<(String, String)>>)>, owner: &str| -> usize {
            if let Some(i) = found.iter().position(|f| f.0 == owner) {
                return i;
            }
            found.push((owner.to_string(), from.clone(), 0, String::new(), None));
            found.len() - 1
        };
        for (owner, kind, at, rdata) in records(msg) {
            if kind == PTR && owner == SERVICE {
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
                hosts.retain(|(h, _)| *h != owner);
                hosts.push((owner.clone(), std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<Service> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (instance, from, port, host, txt) in found {
        let identifier = txt.unwrap_or_default().into_iter().find(|(k, _)| k == "identifier").map(|(_, v)| v).unwrap_or_default();
        let ip = hosts.iter().find(|(h, _)| *h == host).map_or(from, |(_, ip)| ip.clone());
        let key = if identifier.is_empty() { ip.clone() } else { identifier.clone() };
        if port == 0 || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(Service { identifier, ip, port, instance });
    }
    out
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
        let found = browse_at(&["127.0.0.1".into()], port, Duration::from_millis(500));
        assert_eq!(found, vec![Service { identifier: "5F2C1A4E-BEEF".into(), ip: "192.168.1.50".into(), port: 49152,
                                         instance: "a1b2c3d4e5f6._remotepairing._tcp.local".into() }]);
        // Only the PTR at first: SRV and TXT asked of the one that answered, its address where it answered from.
        let (port, asked) = responder("ID-2", [192, 168, 1, 60], 50111, true);
        let found = browse_at(&["127.0.0.1".into()], port, Duration::from_millis(400));
        assert_eq!(found.iter().map(|s| (s.identifier.as_str(), s.ip.as_str(), s.port)).collect::<Vec<_>>(),
                   [("ID-2", "127.0.0.1", 50111)]);
        let instance = "a1b2c3d4e5f6._remotepairing._tcp.local".to_string();
        assert_eq!(asked.lock().unwrap()[1], vec![(instance.clone(), SRV), (instance, TXT)]);
        assert!(browse_at(&[], port, Duration::from_millis(100)).is_empty());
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

    #[cfg(not(any(target_arch = "wasm32", feature = "ish")))]
    #[test]
    fn announcements_go_to_the_group() {
        let before = crate::rootshell::multicast_sent();
        let advert = Advert::start_to(Announcement {
            service: "_remotepairing-pairable-host._tcp.local".into(), instance: "X".into(), host: "h.local".into(),
            addresses: vec![[10, 0, 0, 2]], port: 1, txt: vec![],
        }, None).unwrap();
        drop(advert);
        assert!(crate::rootshell::multicast_sent() >= before + 5);
    }
}
