//! Pairing in iSH: "Pair with siboot" through unicast DNS (DNS-SD,
//! RFC 6763), since iOS refuses iSH's mDNS (`crate::mdns`).
//!
//! Settings › Privacy & Security › Developer Mode lists a host that
//! announces `_remotepairing-pairable-host._tcp`. An app may send that
//! announcement over mDNS only with Apple's multicast entitlement or with
//! the type in its Info.plist; iSH has neither, and it can't share port 5353
//! with mDNSResponder either (iSH doesn't pass `SO_REUSEPORT` on). But
//! DNS-SD isn't only multicast: mDNSResponder browses the domains DNS
//! points it to as well ("wide-area Bonjour": the `b`, `db` and `lb`
//! `._dns-sd._udp` names under each search domain, §11), with plain DNS
//! queries to the DNS server, and a program needs no entitlement to answer
//! those.
//!
//! So while pairing, the iPhone's Wi-Fi DNS points at the iPhone itself
//! (Settings › Wi-Fi › ⓘ › Configure DNS › Manual, its own address, the
//! search domain `siboot.home.arpa`: RFC 8375's name for a home network),
//! and siboot answers on port 53: the domain's records (the same PTR, SRV,
//! TXT and A records as the mDNS announcement) from here, and every other
//! question passed on to the DNS servers the iPhone had (iSH's
//! /etc/resolv.conf, saved the first time), so the internet keeps working.
//! It keeps serving until siboot quits, in case DNS isn't set back to
//! Automatic at once; the pairing records only while pairing waits.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{logf, state};

/// The search domain to add in Settings, and the zone siboot serves.
pub const DOMAIN: &str = "siboot.home.arpa";
/// The service Settings browses for.
pub const SERVICE: &str = "_remotepairing-pairable-host._tcp";
/// Short, so a browse sees the host come and go within a minute.
const TTL: u32 = 30;
/// How long an upstream DNS server has to answer.
const UPSTREAM_WAIT: Duration = Duration::from_millis(2500);

const A: u16 = 1;
const NS: u16 = 2;
const SOA: u16 = 6;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const ANY: u16 = 255;

const NXDOMAIN: u16 = 3;
const NOERROR: u16 = 0;

/// The pairing host, as Settings will find it.
#[derive(Clone, Debug)]
pub struct Zone {
    /// The instance: the host identity's identifier.
    pub instance: String,
    /// The SRV target's first label (`<host>.siboot.home.arpa`).
    pub host: String,
    pub ip: [u8; 4],
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

pub struct Server {
    zone: Mutex<Option<Zone>>,
    /// What the iPhone asked, for the log and the page: every lookup
    /// counted, only siboot's own names (`_dns-sd._udp` and the zone) kept
    /// by name: the iPhone's other lookups are its browsing, never logged.
    seen: Mutex<Seen>,
    upstreams: Vec<SocketAddr>,
    /// This iPhone's address: the name server's, and never an upstream.
    own: [u8; 4],
    #[cfg_attr(not(test), allow(dead_code))]
    pub port: u16,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The DNS servers the iPhone had: iSH writes iOS's into /etc/resolv.conf
/// as it starts. Saved the first time, since once DNS points at this
/// iPhone, a restarted iSH would write this iPhone's own address there.
/// Public resolvers when there's nothing else.
fn upstreams(own: [u8; 4]) -> Vec<SocketAddr> {
    let usable = |ip: &Ipv4Addr| !ip.is_loopback() && !ip.is_unspecified() && ip.octets() != own;
    let parse = |text: &str| -> Vec<Ipv4Addr> {
        text.lines().filter_map(|l| l.trim().strip_prefix("nameserver"))
            .filter_map(|v| v.trim().parse::<Ipv4Addr>().ok()).filter(usable).collect()
    };
    let saved_path = state::path("dns-upstream");
    let mut found = parse(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    if found.is_empty() {
        found = parse(&std::fs::read_to_string(&saved_path).unwrap_or_default());
    } else {
        let text: String = found.iter().map(|ip| format!("nameserver {ip}\n")).collect();
        let _ = state::write_private(&saved_path, text.as_bytes());
    }
    for fallback in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        if !found.contains(&fallback) {
            found.push(fallback);
        }
    }
    found.into_iter().map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53))).collect()
}

#[derive(Default)]
struct Seen {
    lookups: u64,
    passed_on: u64,
    unanswered: u64,
    browse: u64,
    pairing: u64,
    names: Vec<String>,
}

/// The iPhone's DNS server addresses, as iSH's /etc/resolv.conf has them.
fn system_servers() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver")).filter_map(|v| v.trim().parse().ok()).collect()
}

/// This iPhone's address, when its DNS still points at it (Configure DNS
/// left on Manual after pairing): then nothing answers DNS on the iPhone
/// unless siboot runs.
pub fn points_here() -> Option<[u8; 4]> {
    let own = *crate::mdns::own_addresses().0.first()?;
    system_servers().iter().any(|ip| ip.octets() == own).then_some(own)
}

/// `host`'s IPv4 addresses, asked of the DNS servers the iPhone had (saved
/// while pairing) and public ones: for when the system's DNS doesn't answer,
/// as when the iPhone's DNS still points at itself and siboot isn't serving.
pub fn resolve(host: &str) -> Vec<Ipv4Addr> {
    let own = crate::mdns::own_addresses().0.first().copied().unwrap_or([0; 4]);
    for upstream in upstreams(own) {
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { continue };
        let id: u16 = rand::random();
        if sock.connect(upstream).is_err() || sock.send(&query(id, host, A)).is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        while crate::rootshell::readable(&sock, Some(Duration::from_secs(2))).is_ok() {
            let Ok(n) = sock.recv(&mut buf) else { break };
            if n < 2 || buf[..2] != id.to_be_bytes() {
                continue;
            }
            let found: Vec<Ipv4Addr> = parse_reply(&buf[..n]).map(|(_, rs)| rs).unwrap_or_default().into_iter()
                .filter(|r| r.kind == A && r.data.len() == 4)
                .map(|r| Ipv4Addr::new(r.data[0], r.data[1], r.data[2], r.data[3])).collect();
            if !found.is_empty() {
                logf!("dns: {host} found through {upstream} (the system's DNS didn't answer)");
                return found;
            }
            break;
        }
    }
    Vec::new()
}

static GLOBAL: Mutex<Option<Arc<Server>>> = Mutex::new(None);

/// siboot's server on port 53, started the first time (and kept).
pub fn ensure_started(own: [u8; 4]) -> Result<Arc<Server>, String> {
    let mut global = lock(&GLOBAL);
    if let Some(s) = global.as_ref() {
        return Ok(s.clone());
    }
    let server = Server::start(own, 53, upstreams(own)).map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => "port 53 is taken by another program in iSH".to_string(),
        std::io::ErrorKind::PermissionDenied => "iOS didn't let iSH use port 53".to_string(),
        _ => e.to_string(),
    })?;
    logf!("dns: serving {DOMAIN} on {}:53, passing the rest to {:?}", Ipv4Addr::from(own), server.upstreams);
    *global = Some(server.clone());
    Ok(server)
}

/// The zone's pairing records while this lives.
pub struct Published(Arc<Server>);

impl Drop for Published {
    fn drop(&mut self) {
        *lock(&self.0.zone) = None;
        logf!("dns: pairing host withdrawn from {DOMAIN}");
    }
}

impl Server {
    /// Serves on `port` (UDP and TCP, every address), each on a thread of
    /// its own: siboot's runtime has one thread, and DNS mustn't wait for it.
    pub fn start(own: [u8; 4], port: u16, upstreams: Vec<SocketAddr>) -> std::io::Result<Arc<Server>> {
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
        let server = Arc::new(Server { zone: Mutex::new(None), seen: Mutex::default(), upstreams, own, port });
        let s = server.clone();
        std::thread::Builder::new().name("dns-udp".into()).stack_size(256 * 1024).spawn(move || s.serve_udp(udp))?;
        let s = server.clone();
        std::thread::Builder::new().name("dns-tcp".into()).stack_size(256 * 1024).spawn(move || s.serve_tcp(tcp))?;
        Ok(server)
    }

    pub fn publish(self: &Arc<Self>, zone: Zone) -> Published {
        logf!("dns: pairing host {} published in {DOMAIN} (port {})", zone.instance, zone.port);
        *lock(&self.zone) = Some(zone);
        Published(self.clone())
    }

    fn serve_udp(self: Arc<Self>, udp: UdpSocket) {
        let udp = Arc::new(udp);
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = match udp.recv_from(&mut buf) {
                Ok(got) => got,
                Err(e) => {
                    logf!("dns: udp: {e}");
                    crate::rootshell::nap(Duration::from_millis(200));
                    continue;
                }
            };
            let query = buf[..n].to_vec();
            match self.answer(&query) {
                Some(reply) => {
                    let _ = udp.send_to(&reply, from);
                }
                None => {
                    let (s, udp) = (self.clone(), udp.clone());
                    let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                        let reply = s.forward_udp(&query);
                        let mut seen = lock(&s.seen);
                        if reply.is_some() { seen.passed_on += 1 } else { seen.unanswered += 1 }
                        drop(seen);
                        if let Some(reply) = reply {
                            let _ = udp.send_to(&reply, from);
                        }
                    });
                }
            }
        }
    }

    fn serve_tcp(self: Arc<Self>, tcp: TcpListener) {
        for conn in tcp.incoming() {
            let Ok(conn) = conn else { continue };
            let s = self.clone();
            let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || s.serve_tcp_client(conn));
        }
    }

    fn serve_tcp_client(&self, mut conn: TcpStream) {
        while let Some(query) = read_framed(&mut conn, Duration::from_secs(10)) {
            let reply = match self.answer(&query) {
                Some(r) => r,
                None => match self.forward_tcp(&query) {
                    Some(r) => r,
                    None => return,
                },
            };
            if write_framed(&mut conn, &reply).is_err() {
                return;
            }
        }
    }

    fn forward_udp(&self, query: &[u8]) -> Option<Vec<u8>> {
        for upstream in &self.upstreams {
            let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { continue };
            if sock.connect(upstream).is_err() || sock.send(query).is_err() {
                continue;
            }
            let mut buf = vec![0u8; 4096];
            while crate::rootshell::readable(&sock, Some(UPSTREAM_WAIT)).is_ok() {
                match sock.recv(&mut buf) {
                    Ok(n) if n >= 2 && buf[..2] == query[..2] => return Some(buf[..n].to_vec()),
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        None
    }

    fn forward_tcp(&self, query: &[u8]) -> Option<Vec<u8>> {
        for upstream in &self.upstreams {
            let Ok(mut conn) = TcpStream::connect_timeout(upstream, UPSTREAM_WAIT) else { continue };
            if write_framed(&mut conn, query).is_err() {
                continue;
            }
            if let Some(reply) = read_framed(&mut conn, UPSTREAM_WAIT) {
                return Some(reply);
            }
        }
        None
    }

    /// The reply to a question about siboot's zone (or a browse-domain
    /// question anywhere); None for one to pass on.
    pub fn answer(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let q = Query::parse(raw);
        lock(&self.seen).lookups += 1;
        let q = q?;
        let zone = lock(&self.zone).clone();
        let reply = answer(&q, zone.as_ref(), self.own)?;
        let name = q.name();
        {
            let mut seen = lock(&self.seen);
            if name.contains(&SERVICE.to_ascii_lowercase()) {
                seen.pairing += 1;
            } else if name.contains("._dns-sd._udp") {
                seen.browse += 1;
            }
            let shown = format!("{name} ({})", kind_name(q.qtype));
            if !seen.names.contains(&shown) && seen.names.len() < 40 {
                logf!("dns: asked {shown}");
                seen.names.push(shown);
            }
        }
        Some(reply.encode(&q, raw))
    }
}

impl Server {
    /// What the iPhone has asked so far, in words for the page.
    pub fn summary(&self) -> String {
        let s = lock(&self.seen);
        let asked = if s.pairing > 0 {
            format!("Bonjour asked for siboot {} time(s): Settings should list it.", s.pairing)
        } else if s.browse > 0 {
            "Bonjour found siboot.home.arpa but hasn't asked for siboot in it yet: open Developer Mode in Settings.".into()
        } else if s.lookups > 0 {
            "Bonjour hasn't asked about siboot.home.arpa yet: check the search domain, or turn Wi-Fi off and on.".into()
        } else {
            "Nothing has asked siboot's DNS yet: check that Configure DNS is Manual with this iPhone's address only.".into()
        };
        format!("{} lookup(s) from this iPhone, {} passed on{}. {asked}", s.lookups, s.passed_on,
                if s.unanswered > 0 { format!(", {} unanswered upstream", s.unanswered) } else { String::new() })
    }
}

fn kind_name(t: u16) -> String {
    match t {
        A => "A".into(), NS => "NS".into(), SOA => "SOA".into(), PTR => "PTR".into(), TXT => "TXT".into(),
        SRV => "SRV".into(), 28 => "AAAA".into(), 65 => "HTTPS".into(), ANY => "ANY".into(), n => n.to_string(),
    }
}

/// A DNS message with a two-byte length in front (DNS over TCP), or None.
fn read_framed(conn: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    let mut read_exact = |buf: &mut [u8]| -> Option<()> {
        let mut have = 0;
        while have < buf.len() {
            crate::rootshell::readable(&*conn, Some(wait)).ok()?;
            match conn.read(&mut buf[have..]) {
                Ok(0) | Err(_) => return None,
                Ok(n) => have += n,
            }
        }
        Some(())
    };
    let mut len = [0u8; 2];
    read_exact(&mut len)?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    read_exact(&mut msg)?;
    Some(msg)
}

fn write_framed(conn: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(msg);
    conn.write_all(&out)
}

/// The one question of a standard query.
#[derive(Debug)]
pub struct Query {
    flags: u16,
    /// Its labels, lower-cased.
    labels: Vec<String>,
    qtype: u16,
    /// Where the question ends in the message.
    end: usize,
}

impl Query {
    pub fn parse(raw: &[u8]) -> Option<Query> {
        if raw.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([raw[2], raw[3]]);
        let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
        // A query (QR 0), standard (opcode 0), with one question.
        if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 || qdcount != 1 {
            return None;
        }
        let mut at = 12;
        let mut labels = Vec::new();
        loop {
            let len = *raw.get(at)? as usize;
            at += 1;
            if len == 0 {
                break;
            }
            if len > 63 {
                return None;
            }
            labels.push(String::from_utf8_lossy(raw.get(at..at + len)?).to_ascii_lowercase());
            at += len;
        }
        let qtype = u16::from_be_bytes([*raw.get(at)?, *raw.get(at + 1)?]);
        Some(Query { flags, labels, qtype, end: at + 4 }).filter(|q| q.end <= raw.len())
    }

    fn name(&self) -> String {
        self.labels.join(".")
    }
}

/// An authoritative reply's code and sections.
#[derive(Debug, Default)]
pub struct Reply {
    rcode: u16,
    answers: Vec<Vec<u8>>,
    authority: Vec<Vec<u8>>,
    additional: Vec<Vec<u8>>,
}

impl Reply {
    fn encode(&self, q: &Query, raw: &[u8]) -> Vec<u8> {
        // QR, AA, the query's RD, RA, and the code.
        let flags = 0x8000 | 0x0400 | (q.flags & 0x0100) | 0x0080 | self.rcode;
        let mut out = raw[..2].to_vec();
        out.extend_from_slice(&flags.to_be_bytes());
        for count in [1, self.answers.len(), self.authority.len(), self.additional.len()] {
            out.extend_from_slice(&(count as u16).to_be_bytes());
        }
        out.extend_from_slice(&raw[12..q.end]);
        for r in self.answers.iter().chain(&self.authority).chain(&self.additional) {
            out.extend_from_slice(r);
        }
        out
    }
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

fn record(owner: &str, kind: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = wire_name(owner);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&TTL.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn soa() -> Vec<u8> {
    let mut rdata = wire_name(&format!("ns.{DOMAIN}"));
    rdata.extend(wire_name(&format!("hostmaster.{DOMAIN}")));
    let serial = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32)
        .unwrap_or(1);
    for v in [serial, 3600, 600, 86400, TTL] {
        rdata.extend_from_slice(&v.to_be_bytes());
    }
    record(DOMAIN, SOA, &rdata)
}

fn srv(zone: &Zone) -> Vec<u8> {
    let mut rdata = vec![0, 0, 0, 0];
    rdata.extend_from_slice(&zone.port.to_be_bytes());
    rdata.extend(wire_name(&format!("{}.{DOMAIN}", zone.host)));
    record(&format!("{}.{SERVICE}.{DOMAIN}", zone.instance), SRV, &rdata)
}

fn txt(zone: &Zone) -> Vec<u8> {
    let mut rdata = Vec::new();
    for (k, v) in &zone.txt {
        let entry = format!("{k}={v}");
        let bytes = &entry.as_bytes()[..entry.len().min(255)];
        rdata.push(bytes.len() as u8);
        rdata.extend_from_slice(bytes);
    }
    if rdata.is_empty() {
        rdata.push(0);
    }
    record(&format!("{}.{SERVICE}.{DOMAIN}", zone.instance), TXT, &rdata)
}

fn a(zone: &Zone) -> Vec<u8> {
    record(&format!("{}.{DOMAIN}", zone.host), A, &zone.ip)
}

/// What siboot answers itself; None for a question to pass on.
pub fn answer(q: &Query, zone: Option<&Zone>, own: [u8; 4]) -> Option<Reply> {
    let wants = |t: u16| q.qtype == t || q.qtype == ANY;
    let l = &q.labels;
    // `b`, `db` and `lb._dns-sd._udp.<domain>`, under any domain (search
    // domains, and the reverse-mapping ones of §11): browse here. `r` and
    // `dr` (where to register services) are passed on.
    if l.len() >= 3 && ["b", "db", "lb"].contains(&l[0].as_str()) && l[1] == "_dns-sd" && l[2] == "_udp" {
        let mut reply = Reply::default();
        if wants(PTR) {
            reply.answers.push(record(&q.name(), PTR, &wire_name(DOMAIN)));
        }
        return Some(reply);
    }
    let name = q.name();
    let relative = if name == DOMAIN { "" } else { name.strip_suffix(&format!(".{DOMAIN}"))? };
    let mut reply = Reply::default();
    let no_data = |mut reply: Reply| {
        reply.authority.push(soa());
        reply
    };
    let service = SERVICE.to_ascii_lowercase();
    let instance_of = |z: &Zone| format!("{}.{service}", z.instance.to_ascii_lowercase());
    match (relative, zone) {
        ("", _) => {
            if wants(SOA) {
                reply.answers.push(soa());
            }
            if wants(NS) {
                reply.answers.push(record(DOMAIN, NS, &wire_name(&format!("ns.{DOMAIN}"))));
            }
            if reply.answers.is_empty() {
                return Some(no_data(reply));
            }
        }
        ("ns", _) => {
            if wants(A) {
                reply.answers.push(record(&name, A, &own));
            } else {
                return Some(no_data(reply));
            }
        }
        ("_services._dns-sd._udp", Some(_)) if wants(PTR) => {
            reply.answers.push(record(&name, PTR, &wire_name(&format!("{SERVICE}.{DOMAIN}"))));
        }
        (r, Some(z)) if r == service => {
            if !wants(PTR) {
                return Some(no_data(reply));
            }
            reply.answers.push(record(&name, PTR, &wire_name(&format!("{}.{SERVICE}.{DOMAIN}", z.instance))));
            reply.additional.extend([srv(z), txt(z), a(z)]);
        }
        (r, Some(z)) if r == instance_of(z) => {
            if wants(SRV) {
                reply.answers.push(srv(z));
            }
            if wants(TXT) {
                reply.answers.push(txt(z));
            }
            if reply.answers.is_empty() {
                return Some(no_data(reply));
            }
            if wants(SRV) {
                reply.additional.push(a(z));
            }
        }
        (r, Some(z)) if r == z.host.to_ascii_lowercase() => {
            if !wants(A) {
                return Some(no_data(reply));
            }
            reply.answers.push(a(z));
        }
        _ => {
            reply.rcode = NXDOMAIN;
            reply.authority.push(soa());
        }
    }
    debug_assert!(reply.rcode == NOERROR || reply.rcode == NXDOMAIN);
    Some(reply)
}

/// A query for `name` and `qtype`, as a resolver sends it (for tests and
/// `fake_settings`).
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend(wire_name(name));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// One answer's owner, type and data, read back from a reply.
#[derive(Debug, Clone)]
pub struct Answer {
    #[allow(dead_code)]
    pub name: String,
    pub kind: u16,
    pub data: Vec<u8>,
}

fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            let target = ((len & 0x3f) << 8) | *msg.get(at + 1)? as usize;
            end.get_or_insert(at + 2);
            at = target;
            continue;
        }
        at += 1;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(at)));
        }
        labels.push(String::from_utf8_lossy(msg.get(at..at + len)?).into_owned());
        at += len;
    }
    None
}

/// The rcode and every record of a reply (answers, authority, additional).
pub fn parse_reply(msg: &[u8]) -> Option<(u16, Vec<Answer>)> {
    if msg.len() < 12 {
        return None;
    }
    let rcode = u16::from_be_bytes([msg[2], msg[3]]) & 0xf;
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    let (qd, records) = (count(4), count(6) + count(8) + count(10));
    let mut at = 12;
    for _ in 0..qd {
        at = read_name(msg, at)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..records {
        let (name, next) = read_name(msg, at)?;
        let kind = u16::from_be_bytes([*msg.get(next)?, *msg.get(next + 1)?]);
        let len = u16::from_be_bytes([*msg.get(next + 8)?, *msg.get(next + 9)?]) as usize;
        let start = next + 10;
        let data = msg.get(start..start + len)?.to_vec();
        // Names inside SRV and PTR data, uncompressed for the reader.
        let data = match kind {
            PTR => read_name(msg, start).map(|(n, _)| n.into_bytes()).unwrap_or(data),
            SRV if len > 6 => {
                let mut d = data[..6].to_vec();
                d.extend(read_name(msg, start + 6).map(|(n, _)| n.into_bytes()).unwrap_or_default());
                d
            }
            _ => data,
        };
        out.push(Answer { name, kind, data });
        at = start + len;
    }
    Some((rcode, out))
}

#[cfg_attr(not(test), allow(dead_code))]
/// What Settings does, as far as siboot can play it: browse the search
/// domain the way mDNSResponder does over unicast DNS (`lb._dns-sd._udp`,
/// then the service's PTR, SRV, TXT and A), through the DNS server at
/// `server`. The host's address and port, and its TXT, when it's there.
pub fn browse_like_settings(server: SocketAddr, search: &str) -> Result<(SocketAddrV4, Vec<String>), String> {
    let ask = |name: &str, kind: u16| -> Result<Vec<Answer>, String> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?;
        let id: u16 = rand::random();
        sock.send_to(&query(id, name, kind), server).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        crate::rootshell::readable(&sock, Some(Duration::from_secs(5))).map_err(|_| format!("no answer for {name}"))?;
        let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
        let (rcode, records) = parse_reply(&buf[..n]).ok_or("an answer that doesn't parse")?;
        if rcode != NOERROR {
            return Err(format!("{name}: rcode {rcode}"));
        }
        Ok(records)
    };
    let text = |d: &[u8]| String::from_utf8_lossy(d).into_owned();
    let domain = ask(&format!("lb._dns-sd._udp.{search}"), PTR)?.into_iter().find(|r| r.kind == PTR)
        .map(|r| text(&r.data)).ok_or("no browse domain")?;
    let instance = ask(&format!("{SERVICE}.{domain}"), PTR)?.into_iter().find(|r| r.kind == PTR)
        .map(|r| text(&r.data)).ok_or("no pairable host in the browse domain")?;
    let srv = ask(&instance, SRV)?.into_iter().find(|r| r.kind == SRV).ok_or("no SRV")?;
    let port = u16::from_be_bytes([srv.data[4], srv.data[5]]);
    let target = text(&srv.data[6..]);
    let txt_records = ask(&instance, TXT)?.into_iter().find(|r| r.kind == TXT).ok_or("no TXT")?;
    let mut txt = Vec::new();
    let mut at = 0;
    while at < txt_records.data.len() {
        let len = txt_records.data[at] as usize;
        txt.push(text(&txt_records.data[at + 1..(at + 1 + len).min(txt_records.data.len())]));
        at += 1 + len;
    }
    let ip = ask(&target, A)?.into_iter().find(|r| r.kind == A && r.data.len() == 4).ok_or("no A")?;
    Ok((SocketAddrV4::new(Ipv4Addr::new(ip.data[0], ip.data[1], ip.data[2], ip.data[3]), port), txt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> Zone {
        Zone { instance: "ABCDEF01-2345-6789-ABCD-EF0123456789".into(), host: "siboot-abcdef01".into(),
               ip: [127, 0, 0, 1], port: 49321, txt: vec![("name".into(), "siboot".into())] }
    }

    fn ask(z: Option<&Zone>, name: &str, kind: u16) -> Option<(u16, Vec<Answer>)> {
        let raw = query(7, name, kind);
        let q = Query::parse(&raw)?;
        let reply = answer(&q, z, [192, 168, 1, 20])?.encode(&q, &raw);
        assert_eq!(&reply[..2], &[0, 7]);
        parse_reply(&reply)
    }

    #[test]
    fn browse_domains_point_here_from_any_search_domain() {
        for name in ["lb._dns-sd._udp.siboot.home.arpa", "b._dns-sd._udp.1.168.192.in-addr.arpa", "db._dns-sd._udp.lan"] {
            let (rcode, records) = ask(None, name, PTR).unwrap();
            assert_eq!(rcode, NOERROR);
            assert_eq!(records[0].data, DOMAIN.as_bytes(), "{name}");
        }
        assert!(ask(None, "r._dns-sd._udp.lan", PTR).is_none(), "registration domains are passed on");
        assert!(ask(None, "example.com", A).is_none(), "the rest is passed on");
        assert!(ask(None, "20.1.168.192.in-addr.arpa", PTR).is_none());
    }

    #[test]
    fn the_pairing_host_is_there_only_while_published() {
        let z = zone();
        let ptr_name = format!("{SERVICE}.{DOMAIN}");
        let (rcode, _) = ask(None, &ptr_name, PTR).unwrap();
        assert_eq!(rcode, NXDOMAIN);
        let (rcode, records) = ask(Some(&z), &ptr_name.to_uppercase(), PTR).unwrap();
        assert_eq!(rcode, NOERROR);
        assert_eq!(records[0].kind, PTR);
        assert_eq!(String::from_utf8_lossy(&records[0].data), format!("{}.{SERVICE}.{DOMAIN}", z.instance));
        assert_eq!(records.iter().map(|r| r.kind).collect::<Vec<_>>(), [PTR, SRV, TXT, A]);
        let (_, records) = ask(Some(&z), &format!("{}.{DOMAIN}", z.host), A).unwrap();
        assert_eq!(records[0].data, [127, 0, 0, 1]);
        let (rcode, records) = ask(Some(&z), &format!("{}.{DOMAIN}", z.host), 28).unwrap();
        assert_eq!((rcode, records[0].kind), (NOERROR, SOA), "no IPv6 address: no data, not no name");
        let (rcode, _) = ask(Some(&z), &format!("other.{DOMAIN}"), A).unwrap();
        assert_eq!(rcode, NXDOMAIN);
    }

    #[test]
    fn a_real_resolver_round_trip_and_passing_on() {
        // An upstream that answers everything with one A record.
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up = upstream.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = upstream.recv_from(&mut buf) {
                let q = Query::parse(&buf[..n]).unwrap();
                let mut reply = Reply::default();
                reply.answers.push(record(&q.name(), A, &[93, 184, 216, 34]));
                let _ = upstream.send_to(&reply.encode(&q, &buf[..n]), from);
            }
        });
        let server = Server::start([127, 0, 0, 1], 0, vec![up]).unwrap();
        let at: SocketAddr = (Ipv4Addr::LOCALHOST, server.port).into();
        let _published = server.publish(zone());
        let (host, txt) = browse_like_settings(at, DOMAIN).unwrap();
        assert_eq!(host, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49321));
        assert_eq!(txt, ["name=siboot"]);
        // Passed on, over UDP and TCP.
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&query(9, "example.com", A), at).unwrap();
        crate::rootshell::readable(&sock, Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).unwrap();
        assert_eq!(parse_reply(&buf[..n]).unwrap().1[0].data, [93, 184, 216, 34]);
        let mut tcp = TcpStream::connect(at).unwrap();
        write_framed(&mut tcp, &query(10, "lb._dns-sd._udp.lan", PTR)).unwrap();
        let reply = read_framed(&mut tcp, Duration::from_secs(5)).unwrap();
        assert_eq!(parse_reply(&reply).unwrap().1[0].data, DOMAIN.as_bytes());
        drop(_published);
        assert!(browse_like_settings(at, DOMAIN).is_err(), "withdrawn");
    }
}
