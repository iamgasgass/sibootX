//! Direct Connection (iSH): this iPhone's own lockdownd, reached at the
//! iPhone's own address on Wi-Fi or Personal Hotspot, without a loopback VPN
//! (iLoader X's rust-core/src/direct.rs and DirectLink.swift; the a-Shell
//! build's device/direct.py).
//!
//! - From iOS 26.4 on lockdownd hangs up on what comes through a loopback VPN
//!   (lockdown.rs), and iOS refuses an app's plain connection to its own
//!   address (EPERM). An IPv6 socket connected to the IPv4 address written in
//!   IPv6 (::ffff:192.168.1.5, `mapped`) is let through, and lockdownd takes
//!   it as a host on the network. Every port lockdownd starts (the heartbeat,
//!   CoreDeviceProxy) is dialled at the same address, so the same way.
//! - iLoader X and siboot X for a-Shell bind that socket to the loopback
//!   interface too (IPV6_BOUND_IF), which is how iLoader X's tunnels opened
//!   on an iPhone15,2 on iOS 27.0.1. iSH doesn't pass that option on (EINVAL),
//!   so here it isn't bound: iOS let such a socket reach another of its own
//!   ports on the same iPhone; lockdownd's hasn't been seen yet.
//! - It takes a pairing file with a lockdown record, which a computer makes:
//!   iOS lets no app make one (PairingProhibitedOverThisConnection). The
//!   record is kept apart (`keep`), so a pairing with Settings or a remote
//!   pairing file imported later doesn't lose it.
//! - The pairing siboot X makes with Settings, a RemotePairing one, has a way
//!   of its own (direct_remote.rs). iOS has been seen to hang up on it at this
//!   iPhone's own address, so it's used only once a check has opened it.
//! - It goes first, for this iPhone only. Where it isn't there (no address,
//!   nothing answers) or doesn't open, everything goes through Loopback as
//!   before; one that answered without opening is left out for a while
//!   (`hold_off`), so that no action stops at it again.
//!
//! Rootshell's WebAssembly build has no such socket: `SUPPORTED` is false
//! there and nothing changes.

use super::lockdown;
use crate::pairing::imported;
use crate::pairing::record::{Peer, PairingRecord, REMOTE_KEYS};
use crate::{logf, rt, state};
use plist::Value;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SUPPORTED: bool = cfg!(feature = "ish");

/// How long an address has to connect and lockdownd to answer: nothing
/// leaves the iPhone, so it takes milliseconds.
const LOOK_WAIT: Duration = Duration::from_millis(1500);
/// How long a tunnel that didn't open keeps Direct Connection out, at the
/// same addresses.
pub const HOLD: Duration = Duration::from_secs(5 * 60);

pub const NO_ADDRESS: &str = "This iPhone has no Wi-Fi or Personal Hotspot address. Join Wi-Fi, or, on mobile data, turn \
                              on Personal Hotspot with Wi-Fi left on.";
pub const LOCKED: &str = "This iPhone is locked. Unlock it, then try again.";
pub const NEEDS_FILE: &str = "This iPhone answers without a VPN. Now it needs a Lockdown pairing file: on a computer, open \
                              idevice_pair, choose “Lockdown”, click “Create”, then “Save to file…”, and import that \
                              file here.";

pub const THIS_IPHONE: &str = "Direct Connection is for this iPhone: another one is reached over Wi-Fi.";

pub fn not_lockdown(name: &str) -> String {
    format!("{name} is a remote pairing file, and siboot X has one already, which Check Direct Connection tries. To use \
             this one in its place, tap Import pairing file. Here goes a Lockdown one: on a computer, open idevice_pair, \
             choose “Lockdown”, click “Create”, then “Save to file…”.")
}

pub fn no_answer(why: &str) -> String {
    format!("This iPhone doesn't answer at its own address ({why}).")
}

pub fn unknown_file(name: &str) -> String {
    format!("This iPhone doesn't know the Lockdown file {name}: it's for another iPhone, or this one was erased or its \
             computers' trust reset since. Make a new one on a computer and import it.")
}

pub fn works(name: &str, host: &str) -> String {
    format!("Direct Connection works with the Lockdown file {name}: siboot X reached this iPhone without a VPN, at {host}.")
}

// --- addresses ------------------------------------------------------------------------

/// `host` as an IPv6 socket takes it: 192.168.1.5 is ::ffff:192.168.1.5,
/// which `TcpStream::connect` then dials from an IPv6 socket.
pub fn mapped(host: &str) -> String {
    #[cfg(test)]
    if std::net::UdpSocket::bind("[::]:0").is_err() {
        return host.to_string(); // a machine without IPv6: the rest is tested over IPv4
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() { format!("::ffff:{host}") } else { host.to_string() }
}

/// SIBOOTX_DIRECT=host:port points at a stand-in lockdownd in tests.
fn mock() -> Option<(String, u16)> {
    let v = std::env::var("SIBOOTX_DIRECT").ok()?;
    let (h, p) = v.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

pub fn mocked() -> bool {
    mock().is_some()
}

/// This iPhone's own IPv4 addresses lockdownd may answer at (netlinks.rs).
pub fn hosts() -> Vec<String> {
    #[cfg(test)]
    if let Some(fake) = FAKE_HOSTS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return fake;
    }
    match mock() {
        Some((host, _)) => vec![host],
        None => crate::netlinks::own_hosts().iter().map(|a| a.to_string()).collect(),
    }
}

/// Tests: what `hosts` says (None: the real ones).
#[cfg(test)]
pub static FAKE_HOSTS: Mutex<Option<Vec<String>>> = Mutex::new(None);

pub fn port() -> u16 {
    mock().map_or(lockdown::PORT, |(_, p)| p)
}

/// Why something didn't connect, without the address's IPv6 spelling.
pub fn plain(why: &str) -> String {
    why.replace("::ffff:", "")
}

/// Ok when lockdownd answers at `host`, else why not. It says who it is to
/// anyone (QueryType): whether it then takes the pairing file, only a tunnel
/// tells.
pub async fn look(host: &str) -> Result<(), String> {
    match rt::time::timeout(LOOK_WAIT, lockdown::query_type(&mapped(host), port())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(plain(&e.to_string())),
        Err(_) => Err("no answer".into()),
    }
}

// --- the lockdown record ----------------------------------------------------------------

/// What Direct Connection keeps.
pub const FILES: [&str; 3] = ["direct.plist", "direct-name", "direct-refused"];

fn path() -> PathBuf {
    state::path(FILES[0])
}

fn text(name: &str) -> String {
    std::fs::read_to_string(state::path(name)).unwrap_or_default().trim().to_string()
}

/// Why a lockdown record isn't kept.
#[derive(Debug)]
pub enum KeepError {
    /// Its certificates or key can't be used.
    Unusable(String),
    Disk(std::io::Error),
}

/// Keeps `data`'s lockdown record for Direct Connection; false when it has
/// none (or this build has no Direct Connection).
pub fn keep(data: &[u8], name: &str) -> Result<bool, KeepError> {
    if !SUPPORTED || !imported::kind_of(data).lockdown {
        return Ok(false);
    }
    let record = imported::parse(data).unwrap_or_default();
    lockdown::config(&record).map_err(|e| KeepError::Unusable(e.to_string()))?;
    let name = imported::shown_name(name);
    crate::log::hide(&name); // it stays out of the log
    state::write_private(&path(), data).map_err(KeepError::Disk)?;
    state::write_private(&state::path(FILES[1]), name.as_bytes()).map_err(KeepError::Disk)?;
    let _ = std::fs::remove_file(state::path(FILES[2])); // picked by the user: tried again, whatever was said before
    go_ahead();
    Ok(true)
}

/// Before the imported pairing file is replaced: its lockdown record stays
/// Direct Connection's, unless it has one of its own (an import from before
/// there was a Direct Connection).
pub fn keep_imported() {
    if !SUPPORTED || path().is_file() {
        return;
    }
    let Some(r) = imported::load_record().filter(|r| r.lockdown.is_some() && !is_refused(r)) else { return };
    let Some(raw) = &r.raw else { return };
    match keep(raw, r.imported.as_deref().unwrap_or("")) {
        Ok(_) => {}
        Err(KeepError::Unusable(e)) => logf!("direct: the lockdown record isn't kept ({e})"),
        Err(KeepError::Disk(e)) => logf!("direct: the lockdown record isn't kept ({e})"),
    }
}

pub fn clear() {
    for name in FILES {
        let _ = std::fs::remove_file(state::path(name));
    }
    go_ahead();
}

fn host_id(record: &PairingRecord) -> &str {
    record.lockdown.as_ref().and_then(|l| l.get("HostID")).and_then(Value::as_string).unwrap_or("")
}

/// Whether this iPhone said it doesn't know `record` (InvalidHostID).
pub fn is_refused(record: &PairingRecord) -> bool {
    let refused = text(FILES[2]);
    !refused.is_empty() && host_id(record) == refused
}

/// This iPhone doesn't know `record`, and never will: not tried again.
pub fn refuse(record: &PairingRecord) {
    if SUPPORTED && !host_id(record).is_empty() {
        let _ = state::write_private(&state::path(FILES[2]), host_id(record).as_bytes());
    }
}

/// The record Direct Connection opens with: the one kept for it, else the
/// imported pairing file's. None without one, or once refused.
pub fn record() -> Option<PairingRecord> {
    if !SUPPORTED {
        return None;
    }
    let kept = std::fs::read(path()).ok().and_then(|data| {
        let k = imported::kind_of(&data);
        let mut keys = imported::parse(&data).filter(|_| k.lockdown)?;
        for key in REMOTE_KEYS {
            keys.remove(key);
        }
        let name = text(FILES[1]);
        crate::log::hide(&name);
        Some(PairingRecord { host: None, peer: Peer { udid: k.udid, ..Default::default() }, lockdown: Some(keys),
                             imported: Some(if name.is_empty() { "pairing file".into() } else { name }), raw: Some(data) })
    });
    kept.filter(|r| !is_refused(r))
        .or_else(|| imported::load_record().filter(|r| r.lockdown.is_some() && !is_refused(r)))
}

/// Tools › Pairing › Direct Connection. On by default: without a lockdown
/// record it changes nothing.
pub fn enabled() -> bool {
    SUPPORTED && state::settings()["direct_connection"] != false
}

// --- a tunnel that didn't open ------------------------------------------------------------

struct Held {
    at: Vec<String>,
    when: Instant,
    why: String,
}

static LAST: Mutex<Option<Held>> = Mutex::new(None);

fn last() -> std::sync::MutexGuard<'static, Option<Held>> {
    LAST.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn hold_off(at: Vec<String>, why: String) {
    *last() = Some(Held { at, when: Instant::now(), why });
}

pub fn go_ahead() {
    *last() = None;
}

/// Why Direct Connection is left out now, or None: it answered at these
/// addresses less than HOLD ago, and didn't open. A check that opens it, a
/// new file or another network ends it.
pub fn held() -> Option<String> {
    held_at(Instant::now())
}

fn held_at(now: Instant) -> Option<String> {
    let last = last();
    let h = last.as_ref().filter(|h| now.saturating_duration_since(h.when) < HOLD)?;
    (h.at == hosts()).then(|| h.why.clone())
}

/// The iPhone is locked, which says nothing of the file.
pub fn is_locked(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("passwordprotected") || t.contains("devicelocked")
}

/// Why it didn't open, for the user.
pub fn advice(text: &str) -> String {
    if is_locked(text) {
        LOCKED.into()
    } else {
        format!("This iPhone answered at its own address, but the connection didn't open ({text}).")
    }
}

#[cfg(all(test, feature = "ish"))]
mod tests {
    use super::*;

    #[test]
    fn an_address_written_in_ipv6_goes_out_as_ipv4() {
        if std::net::UdpSocket::bind("[::]:0").is_err() {
            eprintln!("skipped: no IPv6 on this machine");
            return;
        }
        assert_eq!(mapped("192.168.1.5"), "::ffff:192.168.1.5");
        assert_eq!(mapped("localhost"), "localhost");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        rt::block_on(async {
            let _s = crate::net::TcpStream::connect(&mapped("127.0.0.1"), port).await.unwrap();
        });
        assert!(l.accept().unwrap().1.is_ipv4());
    }

    #[test]
    fn a_tunnel_that_did_not_open_is_left_out_for_a_while() {
        let _home = state::test_home();
        *FAKE_HOSTS.lock().unwrap() = Some(vec!["192.168.1.5".into()]);
        go_ahead();
        assert_eq!(held(), None);
        hold_off(hosts(), "why".into());
        assert_eq!(held().as_deref(), Some("why"));
        assert_eq!(held_at(Instant::now() + HOLD), None);
        *FAKE_HOSTS.lock().unwrap() = Some(vec!["172.20.10.1".into()]);
        assert_eq!(held(), None, "another network");
        *FAKE_HOSTS.lock().unwrap() = None;
        go_ahead();
        assert_eq!(advice("lockdown: lockdownd refused the session: PasswordProtected"), LOCKED);
    }
}
