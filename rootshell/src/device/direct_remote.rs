//! Direct Connection with the RemotePairing record: the pairing siboot X made
//! with Settings (or a remote pairing file imported), opened at this iPhone's
//! own address, without a VPN (iLoader X's DirectLink.swift, `remotePairing`
//! route). As the a-Shell build's device/direct_remote.py.
//!
//! The RemotePairing service's port is dialled as lockdownd's is
//! (`direct::mapped`), then it goes as through Loopback: the handshake,
//! pair-verify, createListener and the tunnel in TLS-PSK, whose port is
//! dialled the same way.
//!
//! iOS has been seen to hang up on a connection that comes from the iPhone
//! itself at its first message, before it reads anything of the file. So this
//! way changes nothing until Check Direct Connection has opened it with the
//! very record in use (`opens`): it goes first then, with the Lockdown file
//! behind it, and is left again once it stops opening (`forget`). The record
//! itself is never touched: through Loopback it works as ever.

use super::direct;
use super::session::{self, OpenError, Said};
use crate::pairing::record::PairingRecord;
use crate::{logf, rt, state};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What came of a try that opened nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Locked,
    /// Its service answered, and the connection didn't open (why).
    NotOpened(String),
    /// Its service doesn't know this file.
    NotAccepted,
    /// iOS hung up before it read the file.
    TurnedAway,
    /// Its service didn't answer.
    NotReached,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Locked => write!(f, "locked"),
            Outcome::NotOpened(why) => write!(f, "not opened ({why})"),
            Outcome::NotAccepted => write!(f, "not accepted"),
            Outcome::TurnedAway => write!(f, "turned away"),
            Outcome::NotReached => write!(f, "not reached"),
        }
    }
}

impl Outcome {
    /// Its service answered, and the record opened nothing.
    pub fn stopped(&self) -> bool {
        matches!(self, Outcome::TurnedAway | Outcome::NotOpened(_) | Outcome::NotAccepted)
    }

    fn rank(&self) -> u8 {
        match self {
            Outcome::Locked => 0,
            Outcome::NotOpened(_) => 1,
            Outcome::NotAccepted => 2,
            Outcome::TurnedAway => 3,
            Outcome::NotReached => 4,
        }
    }

    /// Of two addresses', whether this one says more.
    pub fn further(&self, than: &Outcome) -> bool {
        self.rank() < than.rank()
    }

    /// In the user's words.
    pub fn note(&self) -> String {
        match self {
            Outcome::Locked => "Remote pairing file: this iPhone is locked.".into(),
            Outcome::NotOpened(why) =>
                format!("Remote pairing file: the pairing service answered, but the connection didn't open ({why})."),
            Outcome::NotAccepted => "Remote pairing file: the pairing service answered, and doesn't know this file.".into(),
            Outcome::TurnedAway => "Remote pairing file: iOS closed the connection before reading it, as it does when the \
                                    iPhone connects to itself. The file still works through Loopback.".into(),
            Outcome::NotReached => "Remote pairing file: not tried, because this iPhone's pairing service didn't answer.".into(),
        }
    }

    /// What a tunnel that didn't open says.
    pub fn of(e: &OpenError) -> Outcome {
        let why = e.to_string();
        match e {
            OpenError::NotPaired => Outcome::NotAccepted,
            _ if direct::is_locked(&why) => Outcome::Locked,
            _ => Outcome::NotOpened(why),
        }
    }
}

pub const OPENED: &str = "The Remote pairing file opened it too, and goes first from now on.";
pub const HAS_ONE: &str = "The pairing siboot X uses has a Remote pairing record already, and it stays. Check Direct Connection \
                           tries it.";
pub const MADE: &str = "The pairing file holds a Remote pairing record too now: it works through Loopback and for your apps. \
                        Check Direct Connection tries it without a VPN.";

pub fn works(host: &str) -> String {
    format!("Direct Connection works with the Remote pairing file: siboot X reached this iPhone without a VPN, at {host}. It \
             goes first from now on.")
}

/// How long the service has to answer the handshake.
const ANSWER_WAIT: Duration = Duration::from_secs(3);
const ASK_EVERY: Duration = Duration::from_secs(60);

// --- the record it opened with ------------------------------------------------------------

/// The record a check opened it with (its public key), and where the service
/// was last.
pub const FILES: [&str; 2] = ["direct-remote", "direct-remote-port"];

fn text(name: &str) -> String {
    std::fs::read_to_string(state::path(name)).unwrap_or_default().trim().to_string()
}

fn key_of(record: &PairingRecord) -> String {
    record.host.as_ref().map(|h| hex::encode(h.public_key())).unwrap_or_default()
}

/// Whether a check opened Direct Connection with this very record: another
/// one, from pairing again or an import, is checked anew.
pub fn opens(record: &PairingRecord) -> bool {
    let kept = text(FILES[0]);
    direct::SUPPORTED && !kept.is_empty() && key_of(record) == kept
}

pub fn remember(record: &PairingRecord) {
    let _ = state::write_private(&state::path(FILES[0]), key_of(record).as_bytes());
}

/// Left out until a check opens it again.
pub fn forget() {
    let _ = std::fs::remove_file(state::path(FILES[0]));
}

pub fn clear() {
    for name in FILES {
        let _ = std::fs::remove_file(state::path(name));
    }
}

// --- where the service listens --------------------------------------------------------------

pub fn saved_port() -> Option<u16> {
    text(FILES[1]).parse().ok().filter(|p| *p > 0)
}

/// Where it was last, where Loopback found it, and its usual port. It moves
/// with a restart.
fn ports() -> Vec<u16> {
    #[cfg(test)]
    if let Some((known, _)) = &*FAKE.lock().unwrap_or_else(|e| e.into_inner()) {
        return known.clone();
    }
    let mut known: Vec<u16> = Vec::new();
    for p in [saved_port(), session::saved_port(""), Some(session::PAIRING_PORT)].into_iter().flatten() {
        if !known.contains(&p) {
            known.push(p);
        }
    }
    known
}

/// Where this iPhone's own mDNS says it is.
async fn advertised() -> Vec<u16> {
    #[cfg(test)]
    if let Some((_, said)) = &*FAKE.lock().unwrap_or_else(|e| e.into_inner()) {
        return said.clone();
    }
    rt::off_thread(|| crate::mdns::advertised_ports(Duration::from_secs(1))).await
}

/// Tests: the ports known and the ones advertised (None: the real ones), and
/// the ones a check goes through then.
#[cfg(test)]
pub static FAKE: Mutex<Option<(Vec<u16>, Vec<u16>)>> = Mutex::new(None);
#[cfg(test)]
pub static FAKE_REST: Mutex<Option<Vec<u16>>> = Mutex::new(None);

/// When this iPhone was last asked for the port without a check.
static ASKED: Mutex<Option<Instant>> = Mutex::new(None);

/// Once a minute at most: the port moves only with a restart.
fn due() -> bool {
    let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
    if asked.is_some_and(|at| at.elapsed() < ASK_EVERY) {
        return false;
    }
    *asked = Some(Instant::now());
    true
}

/// How `find` looks.
#[derive(Clone, Copy, Default)]
pub struct Look<'a> {
    /// A check: this iPhone's own mDNS is asked for the port and, when it says
    /// nothing, every dynamic port is knocked on. Told how far it is (0-100).
    pub search: Option<&'a dyn Fn(u32)>,
    /// That last part is left out: done at another of its addresses, where the
    /// same service listens.
    pub searched: bool,
    /// Where it isn't at a port known, this iPhone's own mDNS is asked.
    pub follow: bool,
}

/// The port the RemotePairing service answers on at `host`, or what it did
/// instead: `HungUp` when a port that takes the connection closes it at the
/// first message.
pub async fn find(host: &str, look: Look<'_>) -> Result<u16, Said> {
    fn found(port: u16) -> Result<u16, Said> {
        if saved_port() != Some(port) {
            let _ = state::write_private(&state::path(FILES[1]), port.to_string().as_bytes());
        }
        Ok(port)
    }
    let (mut tried, mut hung, mut last) = (ports(), false, Said::Silent);
    let knock = async |port: u16| {
        let said = session::ask(host, port, ANSWER_WAIT).await;
        if look.search.is_some() {
            logf!("direct: the pairing port {port} at {host}: {said}");
        }
        said
    };
    for port in tried.clone() {
        last = knock(port).await;
        hung |= last == Said::HungUp;
        if last == Said::Answered {
            return found(port);
        }
    }
    if look.search.is_some() || (look.follow && !hung && due()) {
        let listed = advertised().await;
        logf!("direct: this iPhone advertises its pairing service on {}",
              if listed.is_empty() { "no port".into() } else { listed.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
        for port in listed.iter().copied().filter(|p| !tried.contains(p)).collect::<Vec<_>>() {
            tried.push(port);
            last = knock(port).await;
            hung |= last == Said::HungUp;
            if last == Said::Answered {
                return found(port);
            }
        }
        #[cfg(feature = "ish")]
        if let Some(progress) = look.search.filter(|_| listed.is_empty() && !look.searched) {
            let (port, turned_away) = sweep(host, &tried, progress).await;
            hung |= turned_away;
            if let Some(port) = port {
                return found(port);
            }
        }
    }
    Err(if hung { Said::HungUp } else { last })
}

/// Every dynamic port but `tried` knocked on at `host`: the service's, and
/// whether one hung up. It ends with the check that asked for it.
#[cfg(feature = "ish")]
async fn sweep(host: &str, tried: &[u16], progress: &dyn Fn(u32)) -> (Option<u16>, bool) {
    use super::sweep::{near, Found, Search};
    struct Ending(std::sync::Arc<Search>);
    impl Drop for Ending {
        fn drop(&mut self) {
            self.0.end(Found::Nothing);
        }
    }
    let Ok(at) = direct::mapped(host).parse() else { return (None, false) };
    let rest: Vec<u16> = (session::PAIRING_PORT + 1..=u16::MAX).filter(|p| !tried.contains(p) && *p != direct::port()).collect();
    #[cfg(test)]
    let rest = FAKE_REST.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(rest);
    let count = rest.len();
    let search = Ending(near(at, rest));
    let mut shown = None;
    let found = loop {
        if let Some(found) = search.0.result() {
            break found;
        }
        let pct = search.0.pct();
        if shown != Some(pct) {
            shown = Some(pct);
            progress(pct);
        }
        rt::time::sleep(Duration::from_millis(250)).await;
    };
    let port = match found { Found::Port(port) => Some(port), _ => None };
    logf!("direct: searched {count} ports at {host}: {}",
          port.map_or_else(|| "none is the pairing service".into(), |p| p.to_string()));
    (port, search.0.hung_up())
}

#[cfg(all(test, feature = "ish"))]
pub mod tests {
    use super::*;
    use crate::pairing::record::{HostIdentity, Peer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A stand-in that answers each connection's first message with `reply`
    /// (None: it hangs up, as iOS does on the iPhone itself); its port, and how
    /// many it took.
    pub fn stand_in(reply: Option<&[u8]>) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let taken = Arc::new(AtomicUsize::new(0));
        let (n, reply) = (taken.clone(), reply.map(<[u8]>::to_vec));
        std::thread::spawn(move || for mut c in listener.incoming().flatten() {
            n.fetch_add(1, Ordering::SeqCst);
            let reply = reply.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    if let Some(reply) = reply {
                        let _ = c.write_all(&reply);
                        let _ = c.read(&mut buf);
                    }
                }
            });
        });
        (port, taken)
    }

    pub fn frame(body: &str) -> Vec<u8> {
        [b"RPPairing", &(body.len() as u16).to_be_bytes()[..], body.as_bytes()].concat()
    }

    pub fn answer() -> Vec<u8> {
        frame(r#"{"message":{"plain":{"_0":{"response":{"_1":{"handshake":{"_0":{}}}}}}}}"#)
    }

    pub fn nobody() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    pub fn at(known: &[u16], said: &[u16]) {
        *FAKE.lock().unwrap() = Some((known.to_vec(), said.to_vec()));
    }

    pub fn ask_again() {
        *ASKED.lock().unwrap() = None;
    }

    #[test]
    fn what_a_pairing_port_says() {
        let (hangs, there) = (stand_in(None).0, stand_in(Some(&answer())).0);
        // Its own handshake back, as a connection to itself would: not the service.
        let (echo, other) = (stand_in(Some(&session::knock_frame())).0, stand_in(Some(b"HTTP/1.1 400 Bad")).0);
        rt::block_on(async {
            let mut said = Vec::new();
            for port in [hangs, nobody(), there, echo, other] {
                said.push(session::ask("127.0.0.1", port, Duration::from_secs(1)).await);
            }
            assert_eq!(said, [Said::HungUp, Said::Refused, Said::Answered, Said::Closed, Said::Closed]);
        });
    }

    #[test]
    fn where_the_service_listens() {
        let _home = state::test_home();
        clear();
        let (there, hangs, gone) = (stand_in(Some(&answer())).0, stand_in(None).0, nobody());
        let shown = Mutex::new(Vec::new());
        let progress = |pct| shown.lock().unwrap().push(pct);
        let search = Look { search: Some(&progress), ..Default::default() };
        let follow = Look { follow: true, ..Default::default() };
        rt::block_on(async {
            at(&[gone], &[there]);
            ask_again();
            assert_eq!(find("127.0.0.1", Look::default()).await, Err(Said::Refused));
            assert_eq!(find("127.0.0.1", follow).await, Ok(there));
            assert_eq!((saved_port(), session::saved_port("")), (Some(there), None), "Loopback's own stays as it was");
            assert_eq!(find("127.0.0.1", follow).await, Err(Said::Refused), "asked once a minute");
            assert_eq!(find("127.0.0.1", search).await, Ok(there));
            // Nothing says where: every port is knocked on.
            at(&[hangs], &[]);
            *FAKE_REST.lock().unwrap() = Some(vec![gone, there]);
            assert_eq!(find("127.0.0.1", Look { searched: true, ..search }).await, Err(Said::HungUp));
            assert!(shown.lock().unwrap().is_empty());
            assert_eq!(find("127.0.0.1", search).await, Ok(there));
            assert!(!shown.lock().unwrap().is_empty());
            // One that hangs up is what's said, wherever it was found.
            at(&[gone], &[]);
            *FAKE_REST.lock().unwrap() = Some(vec![hangs]);
            assert_eq!(find("127.0.0.1", search).await, Err(Said::HungUp));
        });
        (*FAKE.lock().unwrap(), *FAKE_REST.lock().unwrap()) = (None, None);
        assert_eq!(ports().last(), Some(&session::PAIRING_PORT));
        clear();
    }

    #[test]
    fn used_with_the_very_record_it_opened_with() {
        let _home = state::test_home();
        clear();
        let record = || PairingRecord::new(HostIdentity::generate(), Peer::default());
        let (a, b) = (record(), record());
        assert!(!opens(&a));
        remember(&a);
        assert_eq!((opens(&a), opens(&b)), (true, false));
        let bare = PairingRecord { host: None, ..b };
        assert!(!opens(&bare));
        forget();
        assert!(!opens(&a) && !opens(&bare));
    }

    #[test]
    fn what_did_not_open_it() {
        assert_eq!(Outcome::of(&OpenError::NotPaired), Outcome::NotAccepted);
        assert_eq!(Outcome::of(&OpenError::Failed("x: PasswordProtected".into())), Outcome::Locked);
        assert!(Outcome::of(&OpenError::Failed("tunnel port 1: no".into())).note().contains("(tunnel port 1: no)"));
        assert!(Outcome::NotAccepted.further(&Outcome::TurnedAway) && !Outcome::NotReached.further(&Outcome::NotReached));
        assert!(!Outcome::Locked.stopped() && !Outcome::NotReached.stopped() && Outcome::TurnedAway.stopped());
    }
}
