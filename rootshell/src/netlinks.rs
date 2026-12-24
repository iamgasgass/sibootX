//! Wi-Fi, mobile data or neither, as far as siboot X can tell, for Mobile
//! Data Mode (app/mobile.rs; siboot 2.2.0's, SideInstaller 2.3.0's).
//!
//! a-Shell reads them from `ifconfig` (en0, pdp_ip0). iSH has no interface
//! list: no `ifconfig`, no netlink, no /proc/net (ish-app/ish, fs/sock.c and
//! fs/proc, read 2026-12-12). What it has are iOS's own sockets, so the
//! address iOS sends from toward the internet is the one thing it reads:
//!
//! - **None** (or only a loopback's own address: 10.7.x.x, 172.19.x.x,
//!   fdfe:dcbe:9876::): neither Wi-Fi nor mobile data, Airplane Mode as a
//!   rule. Loopback in Clash Mi or WireGuard carries 10.7.x.x only, so
//!   without a network iOS has no route out. This is certain.
//! - **Wi-Fi**: an address in 192.168.0.0/16 or 172.16.0.0/12 (home routers,
//!   Personal Hotspot's 172.20.10.x), which carriers don't hand out, or one
//!   the user said was Wi-Fi.
//! - **Mobile data**: one in 100.64.0.0/10 (carriers' shared space), IPv6
//!   with no IPv4 at all (IPv6-only carriers), or one the user said was
//!   mobile data.
//! - Anything else (10.x.x.x, a public address): it can't tell. Mobile Data
//!   Mode then asks only after the iPhone's pairing port refused, and says so;
//!   "This iPhone Is on Wi-Fi" carries on the usual way.
//!
//! Every guess is the user's to overrule: the offer always says Wi-Fi is an
//! answer too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::Duration;

/// What `links` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Links {
    /// A route out (Wi-Fi or mobile data): not Airplane Mode.
    pub online: bool,
    /// Wi-Fi (Some(true)), mobile data (Some(false)), or can't tell (None).
    /// None when offline.
    pub wifi: Option<bool>,
    /// The address iOS sends from toward the internet.
    pub addr: Option<IpAddr>,
}

impl Links {
    /// On mobile data and, as far as it can tell, not on Wi-Fi: iOS keeps
    /// the pairing listener closed then.
    pub fn mobile_only(&self) -> bool {
        self.online && self.wifi == Some(false)
    }

    /// Neither Wi-Fi nor mobile data: Airplane Mode, as a rule.
    pub fn offline(&self) -> bool {
        !self.online
    }

    pub fn summary(&self) -> String {
        let at = self.addr.map(|a| format!(" at {a}")).unwrap_or_default();
        match (self.online, self.wifi) {
            (false, _) => "no route out: Airplane Mode".into(),
            (true, Some(true)) => format!("Wi-Fi{at}"),
            (true, Some(false)) => format!("mobile data{at}"),
            (true, None) => format!("online{at}, Wi-Fi or mobile data unknown"),
        }
    }
}

/// Addresses the user said were Wi-Fi (true) or mobile data (false), while
/// siboot X runs.
static TOLD: Mutex<Vec<(IpAddr, bool)>> = Mutex::new(Vec::new());
/// Tests: what `links` says.
#[cfg(test)]
static FAKE: Mutex<Option<Links>> = Mutex::new(None);

fn told() -> std::sync::MutexGuard<'static, Vec<(IpAddr, bool)>> {
    TOLD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Remembers that `addr` is Wi-Fi (`wifi`) or mobile data, as the user said.
/// Wi-Fi answers are kept on disk too (`WIFI_FILE`), so `sibootx refresh`
/// and `openjit` without the page, and the page's own loads, know that
/// network the next time: a home Wi-Fi keeps its address, a carrier's
/// changes, so mobile data answers are kept only while siboot X runs.
pub fn tell(addr: Option<IpAddr>, wifi: bool) {
    if let Some(a) = addr {
        let mut t = told();
        t.retain(|(x, _)| *x != a);
        t.push((a, wifi));
        drop(t);
        if full_tunnel() {
            return; // the tunnel's address, on every network: `forget_tunnel`
        }
        let mut saved = wifi_saved();
        saved.retain(|x| *x != a);
        if wifi {
            saved.push(a);
        }
        let start = saved.len().saturating_sub(WIFI_KEPT);
        let text: String = saved[start..].iter().map(|a| format!("{a}\n")).collect();
        let _ = std::fs::write(crate::state::path(WIFI_FILE), text);
    }
}

/// Once an action has ended: a full-tunnel VPN has one address on every
/// network, so what the user said of it holds for that action only.
pub fn forget_tunnel() {
    if full_tunnel() {
        let at = links().addr;
        told().retain(|(x, _)| Some(*x) != at);
    }
}

/// 198.18.0.0/15, which mihomo apps give their TUN: never a network's own.
fn tunnel_range(a: IpAddr) -> bool {
    matches!(a, IpAddr::V4(v) if v.octets()[0] == 198 && (18..20).contains(&v.octets()[1]))
}

/// The addresses the user said were Wi-Fi, in ~/.sibootx.
const WIFI_FILE: &str = "wifi-addresses";
/// How many of them are kept (the latest).
const WIFI_KEPT: usize = 8;

fn wifi_saved() -> Vec<IpAddr> {
    std::fs::read_to_string(crate::state::path(WIFI_FILE)).unwrap_or_default()
        .lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// A loopback's own address, or none worth reading.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn tunnel_or_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_unspecified() || v.is_loopback() || v.is_link_local() || (o[0] == 10 && o[1] == 7)
                || (o[0] == 172 && o[1] == 19)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified() || v.is_loopback() || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0xfdfe && s[1] == 0xdcbe && s[2] == 0x9876)
        }
    }
}

/// The source address for `to`, as iOS routes it.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn source(to: SocketAddr) -> Option<IpAddr> {
    route_source(to).filter(|a| !tunnel_or_local(*a))
}

/// The source address for `to`, a loopback's own included.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn route_source(to: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if to.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let u = UdpSocket::bind(bind).ok()?;
    u.connect(to).ok()?;
    Some(u.local_addr().ok()?.ip())
}

/// Personal Hotspot's address, this iPhone being the hotspot.
const HOTSPOT: Ipv4Addr = Ipv4Addr::new(172, 20, 10, 1);

/// This iPhone's own IPv4 addresses, for Direct Connection (device/direct.rs):
/// Wi-Fi's, then Personal Hotspot's, then one that doesn't say what it is
/// (10.x: a company's Wi-Fi, or mobile data). iSH shows no interface list, so
/// they're the addresses iOS sends from: toward mDNS's group and the
/// internet, and, where another VPN takes those, toward the usual home
/// networks. A program can bind only an address the iPhone has.
#[cfg(feature = "ish")]
pub fn own_hosts() -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    for to in [[224, 0, 0, 251], [1, 1, 1, 1], [192, 168, 1, 1], [192, 168, 0, 1], [172, 16, 0, 1], [10, 0, 0, 1], [172, 20, 10, 2]] {
        if let Some(IpAddr::V4(a)) = source((Ipv4Addr::from(to), 5353).into()) {
            found.push(a);
        }
    }
    if UdpSocket::bind((HOTSPOT, 0)).is_ok() {
        found.push(HOTSPOT);
    }
    hosts_among(&found)
}

#[cfg(not(feature = "ish"))]
pub fn own_hosts() -> Vec<Ipv4Addr> {
    Vec::new()
}

#[cfg_attr(not(feature = "ish"), allow(dead_code))]
fn hosts_among(found: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let rank = |a: &Ipv4Addr| match guess(Some(*a), None) {
        _ if *a == HOTSPOT => Some(1),
        Some(true) => Some(0),
        None => Some(2),
        Some(false) => None, // mobile data's
    };
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for a in found {
        if !tunnel_or_local(IpAddr::V4(*a)) && !tunnel_range(IpAddr::V4(*a)) && rank(a).is_some() && !out.contains(a) {
            out.push(*a);
        }
    }
    out.sort_by_key(|a| rank(a)); // stable
    out
}

/// What an address says, by itself.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub fn guess(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Option<bool> {
    let addr: Option<IpAddr> = v4.map(IpAddr::V4).or(v6.map(IpAddr::V6));
    if let Some(a) = addr {
        if let Some((_, wifi)) = told().iter().find(|(x, _)| *x == a) {
            return Some(*wifi);
        }
        if !tunnel_range(a) && wifi_saved().contains(&a) {
            return Some(true);
        }
    }
    match v4 {
        Some(v) => {
            let o = v.octets();
            if o[0] == 192 && o[1] == 168 || o[0] == 172 && (16..32).contains(&o[1]) {
                Some(true)
            } else if o[0] == 100 && (64..128).contains(&o[1]) {
                Some(false)
            } else {
                None
            }
        }
        None if v6.is_some() => Some(false),
        None => None,
    }
}

/// Wi-Fi, mobile data or neither, now, by the address iOS sends from.
/// Through a full-tunnel VPN that is the tunnel's, Airplane Mode or not:
/// `links_now` is what decides.
pub fn links() -> Links {
    #[cfg(test)]
    if FAKE_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        let v4 = Ipv4Addr::new(198, 18, 0, 1);
        return Links { online: true, wifi: guess(Some(v4), None), addr: Some(v4.into()) };
    }
    #[cfg(test)]
    if let Some(l) = *FAKE.lock().unwrap_or_else(|e| e.into_inner()) {
        return l;
    }
    read_links()
}

/// rootshell's WebAssembly build has no such sockets: online, can't tell
/// (Mobile Data Mode isn't offered there).
#[cfg(target_arch = "wasm32")]
fn read_links() -> Links {
    Links { online: true, wifi: None, addr: None }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_links() -> Links {
    let v4 = match source("1.1.1.1:53".parse().unwrap()) {
        Some(IpAddr::V4(v)) => Some(v),
        _ => None,
    };
    // IPv6 only when there's no IPv4 route: an IPv6-only carrier.
    let v6 = if v4.is_some() {
        None
    } else {
        match source("[2606:4700:4700::1111]:53".parse().unwrap()) {
            Some(IpAddr::V6(v)) => Some(v),
            _ => None,
        }
    };
    let addr = v4.map(IpAddr::V4).or(v6.map(IpAddr::V6));
    Links { online: addr.is_some(), wifi: if addr.is_some() { guess(v4, v6) } else { None }, addr }
}

/// Tests: `links` says `l` (None: the real one again).
#[cfg(test)]
pub fn fake(l: Option<Links>) {
    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = l;
}

/// Where a request is tried once mobile data is back: the host the sign-in
/// goes to first.
pub const INTERNET: (&str, u16) = ("gsa.apple.com", 443);

/// Whether a connection to the internet gets through now: mobile data has an
/// address a moment before it does. On a thread of its own, with a time
/// limit (rootshell's connect has none).
pub async fn internet(wait: Duration) -> bool {
    #[cfg(test)]
    if FAKE_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        // As it goes: an answer comes at once, none is waited for.
        let until = std::time::Instant::now() + wait;
        loop {
            if *FAKE_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()) == Some(true) {
                return true;
            }
            if std::time::Instant::now() > until {
                return false;
            }
            crate::rt::time::sleep(Duration::from_millis(50)).await;
        }
    }
    #[cfg(test)]
    if let Some(l) = *FAKE.lock().unwrap_or_else(|e| e.into_inner()) {
        return l.online;
    }
    let full = full_tunnel();
    let (tx, rx) = std::sync::mpsc::channel();
    let ask = |host: (&'static str, u16)| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            use std::net::ToSocketAddrs;
            let ok = host.to_socket_addrs().ok().and_then(|mut a| a.next()).is_some_and(|a| {
                if full { answers(a, host.0, wait) } else { std::net::TcpStream::connect_timeout(&a, wait).is_ok() }
            });
            let _ = tx.send(ok);
        });
    };
    // Through a full-tunnel VPN a connection is taken by the VPN itself, so
    // only an answer tells (`answers`), from either host.
    if full { ANSWERS.into_iter().for_each(&ask) } else { ask(INTERNET) }
    let started = std::time::Instant::now();
    let until = started + if full { wait } else { wait + Duration::from_secs(3) };
    let mut again = started + ASK_AGAIN;
    loop {
        match rx.try_recv() {
            Ok(true) => return true,
            Ok(false) if !full => return false,
            _ => {}
        }
        let now = std::time::Instant::now();
        if now > until {
            return false;
        }
        // One asked before mobile data was back may never be answered: asked
        // afresh meanwhile, so that its return shows at once.
        if full && now > again {
            again = now + ASK_AGAIN;
            ask(ANSWERS[0]);
        }
        crate::rt::time::sleep(Duration::from_millis(25)).await;
    }
}

/// How often `internet` asks again through a full-tunnel VPN.
const ASK_AGAIN: Duration = Duration::from_millis(700);
/// How long no answer means there's none. On mobile data one comes in
/// tenths of a second.
const NO_ANSWER: Duration = Duration::from_secs(3);
/// The same while the pairing port answers, which it doesn't on mobile data
/// alone.
const NO_ANSWER_PORT: Duration = Duration::from_secs(1);

/// What a full-tunnel VPN lets through, whichever shows first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sign {
    /// The iPhone's pairing port answers: iOS takes a tunnel now (Airplane
    /// Mode, or Wi-Fi). On mobile data alone it refuses.
    Port,
    /// The internet answers, and the pairing port doesn't.
    Online,
    /// Neither, for NO_ANSWER.
    Silent,
}

/// Whether iOS takes a tunnel now, through a full-tunnel VPN. The pairing
/// port says so in milliseconds, where the internet's silence takes seconds
/// to tell; it's knocked on all the while, as iOS reopens it a moment after
/// Airplane Mode comes on.
pub async fn sign() -> Sign {
    use crate::device::session::pairing_answers;
    let port = async {
        while !pairing_answers().await {
            crate::rt::time::sleep(Duration::from_millis(200)).await;
        }
    };
    // The port first: on Wi-Fi both answer. Bounded, for a loopback that's gone.
    let first = crate::rt::time::timeout(Duration::from_millis(1500), pairing_answers()).await;
    let sign = if matches!(first, Ok(true)) {
        Sign::Port
    } else {
        tokio::select! {
            biased;
            _ = port => Sign::Port,
            online = internet(NO_ANSWER) => if online { Sign::Online } else { Sign::Silent },
        }
    };
    if sign != Sign::Port {
        remember(sign == Sign::Online);
    }
    sign
}

/// The last verdict on the internet through a full-tunnel VPN, and when.
static LAST: Mutex<Option<(std::time::Instant, bool)>> = Mutex::new(None);

fn remember(online: bool) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), online));
}

fn verdict(online: bool) -> Links {
    if online { links() } else { Links { online: false, wifi: None, addr: None } }
}

/// Whether only the internet's answer can tell what `l` is.
fn unsure(l: &Links) -> bool {
    l.online && l.wifi != Some(true) && full_tunnel()
}

/// For the header's words, through a full-tunnel VPN: its address doesn't
/// say mobile data, but the internet answering while the iPhone's pairing
/// port refuses does. Only shown: no dial goes by it, as on Wi-Fi a port
/// never seen (after a restart) looks the same.
pub async fn seems_mobile() -> bool {
    unsure(&links()) && sign().await == Sign::Online
}

/// Whether the address leaves mobile data untold (`seems_mobile`).
pub fn untold() -> bool {
    unsure(&links())
}

/// `links`, as what decides on the internet needs it. Through a full-tunnel
/// VPN (`full_tunnel`) the address says nothing of the network under it, so
/// the internet's answer does: none is Airplane Mode, whatever the user said
/// of that address while mobile data was on.
pub async fn links_now() -> Links {
    let l = links();
    if !unsure(&l) {
        return l;
    }
    let quiet = async {
        crate::rt::time::sleep(NO_ANSWER_PORT).await;
        while !crate::device::session::pairing_answers().await {
            crate::rt::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let online = tokio::select! {
        biased;
        online = internet(NO_ANSWER) => online,
        _ = quiet => false,
    };
    remember(online);
    verdict(online)
}

/// `links_now`, or what it (or `sign`) found within `age`: for a step right
/// after another, and for the log.
pub async fn links_recent(age: Duration) -> Links {
    let l = links();
    if !unsure(&l) {
        return l;
    }
    let last = *LAST.lock().unwrap_or_else(|e| e.into_inner());
    match last {
        Some((at, online)) if at.elapsed() < age => verdict(online),
        _ => links_now().await,
    }
}

/// `links`, before a dial: through a full-tunnel VPN, offline (Airplane
/// Mode, as far as a dial goes) unless `sign` says mobile data.
pub async fn links_to_dial() -> Links {
    let l = links();
    if !unsure(&l) { l } else { verdict(sign().await == Sign::Online) }
}

/// Where `internet` asks through a full-tunnel VPN, over plain HTTP
/// (`answers`): an address that needs no DNS, and Apple's own check.
pub const ANSWERS: [(&str, u16); 2] = [("1.1.1.1", 80), ("captive.apple.com", 80)];

/// Whether `at` answers an HTTP request with anything at all within `wait`
/// for the connection and `wait` for the answer. A full-tunnel VPN on a
/// gVisor stack (mihomo's, sing-tun's `TCPForwarder.Forward`) takes every
/// connection itself before it dials out, Airplane Mode or not, and closes
/// it without a byte when its own dial fails: so a connection alone says
/// nothing there, and the answer does.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn answers(at: SocketAddr, host: &str, wait: Duration) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&at, wait) else { return false };
    let _ = s.set_read_timeout(Some(wait));
    let _ = s.set_write_timeout(Some(wait));
    let ask = format!("GET /hotspot-detect.html HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if s.write_all(ask.as_bytes()).is_err() {
        return false;
    }
    // iSH can't set a receive time limit (native.rs, `readable`).
    #[cfg(feature = "ish")]
    if crate::rootshell::readable(&s, Some(wait)).is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    matches!(s.read(&mut byte), Ok(n) if n > 0)
}

/// True when the route toward the internet goes out from the same address
/// as the route to 10.7.0.1: a VPN that takes every route (some mihomo apps
/// build their TUN from their own settings, at 198.18.0.1, whatever
/// Loopback.yaml says), with its `loopback-address` handing 10.7.0.1 back.
/// Without any VPN the two match too; `links_now` then only asks the
/// internet, which is right there as well.
pub fn full_tunnel() -> bool {
    // Tests: no full tunnel unless one is faked, whatever this machine routes.
    #[cfg(test)]
    return FAKE_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    #[cfg(not(test))]
    one_way_out()
}

/// `full_tunnel`, as this machine routes.
#[cfg(target_arch = "wasm32")]
fn one_way_out() -> bool {
    false
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(test, allow(dead_code))]
fn one_way_out() -> bool {
    match (route_source("1.1.1.1:53".parse().unwrap()), route_source("10.7.0.1:62078".parse().unwrap())) {
        (Some(out), Some(back)) => out == back,
        _ => false,
    }
}

/// Tests: a full-tunnel VPN at 198.18.0.1 is on, and whether the internet
/// answers through it (None: no such VPN).
#[cfg(test)]
static FAKE_TUNNEL: Mutex<Option<bool>> = Mutex::new(None);

#[cfg(test)]
pub fn fake_tunnel(answers: Option<bool>) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *FAKE_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()) = answers;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Direct Connection's addresses: Wi-Fi's, the hotspot's, then one that
    /// says nothing; never mobile data's or a loopback's.
    #[test]
    fn own_addresses_for_direct_connection() {
        let _home = crate::state::test_home();
        let v = |s: &str| -> Vec<Ipv4Addr> { s.split_whitespace().map(|a| a.parse().unwrap()).collect() };
        assert_eq!(hosts_among(&v("10.44.3.2 172.20.10.1 192.168.1.161 192.168.1.161 100.70.1.2 10.7.0.10 198.18.0.1 169.254.3.3")),
                   v("192.168.1.161 172.20.10.1 10.44.3.2"));
        assert_eq!(hosts_among(&v("100.70.1.2")), v(""));
    }

    #[test]
    fn addresses_say_what_they_can() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(crate::state::path(WIFI_FILE));
        let v4 = |s: &str| Some(s.parse::<Ipv4Addr>().unwrap());
        assert_eq!(guess(v4("192.168.1.23"), None), Some(true));
        assert_eq!(guess(v4("172.20.10.2"), None), Some(true)); // Personal Hotspot
        assert_eq!(guess(v4("100.72.1.9"), None), Some(false));
        assert_eq!(guess(None, Some("2a01:4f8::1".parse().unwrap())), Some(false));
        assert_eq!(guess(v4("10.143.2.7"), None), None);
        assert_eq!(guess(v4("151.38.4.1"), None), None);
        tell(Some("10.143.2.7".parse().unwrap()), false);
        assert_eq!(guess(v4("10.143.2.7"), None), Some(false));
        tell(Some("10.143.2.7".parse().unwrap()), true);
        assert_eq!(guess(v4("10.143.2.7"), None), Some(true));
        // A Wi-Fi answer outlives the run; a mobile data one takes it back.
        told().clear();
        assert_eq!(guess(v4("10.143.2.7"), None), Some(true), "kept in ~/.sibootx");
        tell(Some("10.143.2.7".parse().unwrap()), false);
        told().clear();
        assert_eq!(guess(v4("10.143.2.7"), None), None);
        for i in 0..10 {
            tell(Some(format!("10.0.0.{i}").parse().unwrap()), true);
        }
        assert_eq!(wifi_saved().len(), WIFI_KEPT);
        assert!(!wifi_saved().contains(&"10.0.0.0".parse().unwrap()), "the oldest go");
        told().clear();
        let _ = std::fs::remove_file(crate::state::path(WIFI_FILE));
        assert!(tunnel_or_local("10.7.1.1".parse().unwrap()));
        assert!(tunnel_or_local("172.19.0.1".parse().unwrap()));
        assert!(tunnel_or_local("fdfe:dcbe:9876::2".parse().unwrap()));
        assert!(!tunnel_or_local("10.8.0.1".parse().unwrap()));
    }

    #[test]
    fn only_an_answer_says_the_internet_is_there() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let wait = Duration::from_secs(2);
        // A server that answers, as captive.apple.com does.
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let mut ask = [0u8; 256];
            let n = c.read(&mut ask).unwrap();
            assert!(std::str::from_utf8(&ask[..n]).unwrap().starts_with("GET /hotspot-detect.html HTTP/1.0\r\n"));
            c.write_all(b"HTTP/1.0 200 OK\r\n\r\nSuccess").unwrap();
        });
        assert!(answers(at, "captive.apple.com", wait));
        t.join().unwrap();
        // A full-tunnel VPN in Airplane Mode: it takes the connection, then
        // closes it without a byte once its own dial out fails.
        let vpn = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = vpn.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = vpn.accept().unwrap();
            let mut ask = [0u8; 256];
            let _ = c.read(&mut ask);
            drop(c);
        });
        assert!(!answers(at, "captive.apple.com", wait));
        t.join().unwrap();
        // One that takes it and stays silent: given up on in time.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let started = std::time::Instant::now();
        assert!(!answers(silent.local_addr().unwrap(), "captive.apple.com", Duration::from_millis(500)));
        assert!(started.elapsed() < Duration::from_secs(3));
        // Nothing there at all.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(!answers(gone, "captive.apple.com", wait));
    }

    /// 198.18.0.1 on every network: what the user said of it is never kept,
    /// and an answer an earlier version kept isn't read.
    #[test]
    fn a_tunnels_address_is_not_a_network() {
        let _home = crate::state::test_home();
        let at: IpAddr = "198.18.0.1".parse().unwrap();
        std::fs::write(crate::state::path(WIFI_FILE), "198.18.0.1\n").unwrap();
        fake_tunnel(Some(true));
        *crate::device::session::FAKE_PORT.lock().unwrap() = Some(false);
        assert_eq!(links().wifi, None);
        let _ = std::fs::remove_file(crate::state::path(WIFI_FILE));
        tell(Some(at), true);
        assert_eq!(links().wifi, Some(true));
        assert!(wifi_saved().is_empty());
        forget_tunnel();
        assert_eq!(links().wifi, None);
        tell(Some(at), false);
        assert!(crate::rt::block_on(links_now()).mobile_only());
        fake_tunnel(Some(false));
        assert!(crate::rt::block_on(links_now()).offline());
        // Told apart by the pairing port, both ways.
        assert_eq!(crate::rt::block_on(sign()), Sign::Silent);
        fake_tunnel(Some(true));
        assert_eq!(crate::rt::block_on(sign()), Sign::Online);
        *crate::device::session::FAKE_PORT.lock().unwrap() = Some(true);
        assert_eq!(crate::rt::block_on(sign()), Sign::Port);
        assert!(crate::rt::block_on(links_to_dial()).offline());
        *crate::device::session::FAKE_PORT.lock().unwrap() = None;
        forget_tunnel();
        fake_tunnel(None);
    }

    /// What this machine's own routes say, printed: run with the addresses and
    /// routes of each loopback app on each network, `--ignored`.
    #[test]
    #[ignore]
    fn the_routes_as_they_are() {
        let _home = crate::state::test_home();
        let l = read_links();
        println!("ROUTES online={} wifi={:?} full={} kind={}", l.online, l.wifi, one_way_out(), loopback_kind());
    }

    #[test]
    fn links_read_the_route() {
        // Whatever this machine has, it says it consistently.
        let l = links();
        assert_eq!(l.online, l.addr.is_some());
        assert!(l.online || l.wifi.is_none());
    }
}

/// Which app's tunnel carries 10.7.0.1, by this iPhone's address in it, as
/// a-Shell's `loopback_kind` reads it: WireGuard's is 10.7.0.10
/// (Loopback.conf), LocalDevVPN's 10.7.0.0; "Loopback" for any other (Clash
/// Mi's, 10.7.1.1, among them).
pub fn loopback_kind() -> &'static str {
    #[cfg(test)]
    if let Some(k) = *FAKE_KIND.lock().unwrap_or_else(|e| e.into_inner()) {
        return k;
    }
    let Ok(u) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return "Loopback" };
    if u.connect((Ipv4Addr::new(10, 7, 0, 1), 62078)).is_err() {
        return "Loopback";
    }
    match u.local_addr().map(|a| a.ip()) {
        Ok(IpAddr::V4(v)) if v.octets() == [10, 7, 0, 10] => WIREGUARD,
        Ok(IpAddr::V4(v)) if v.octets() == [10, 7, 0, 0] => LOCALDEVVPN,
        _ => "Loopback",
    }
}

pub const WIREGUARD: &str = "WireGuard";
pub const LOCALDEVVPN: &str = "LocalDevVPN";

#[cfg(test)]
static FAKE_KIND: Mutex<Option<&'static str>> = Mutex::new(None);

/// Tests: `loopback_kind` says `k`.
#[cfg(test)]
pub fn fake_kind(k: Option<&'static str>) {
    *FAKE_KIND.lock().unwrap_or_else(|e| e.into_inner()) = k;
}
