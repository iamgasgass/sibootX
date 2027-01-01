//! Looking through the dynamic ports for the RemotePairing service, as
//! BariStore 1.3.3 does (a-Shell's session._sweep): iOS takes the first
//! free dynamic port at boot, so after 49152, the saved port and the ones
//! mDNSResponder lists, every other one is tried. Connections go out
//! `window` at a time and at most `rate` a second (iOS answers at most a few
//! hundred connections to closed ports a second); one that accepts is asked
//! the handshake. Those that got no answer in time are tried again at the
//! end, slower. There's no time limit: 1.3.2 gave up after 90 s and so
//! never saw most ports.
//!
//! iSH's connect waits for its answer, so the search runs on threads of its
//! own, beside siboot X's runtime (the page keeps answering meanwhile), and
//! one search serves everyone who asks while it runs.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::session::Said;
use crate::logf;

/// What a search found: the port, none (every port refused), or no route
/// (no port answered at all).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    Port(u16),
    Nothing,
    NoRoute,
}

pub struct Search {
    /// How far it is (0–100).
    pct: AtomicU32,
    done: AtomicBool,
    result: Mutex<Option<Found>>,
    /// Ended before its ports ran out (`end`).
    ended: AtomicBool,
    /// A port took the connection and hung up at the handshake.
    hung: AtomicBool,
}

impl Search {
    pub fn pct(&self) -> u32 {
        self.pct.load(Ordering::Relaxed)
    }

    pub fn result(&self) -> Option<Found> {
        if !self.done.load(Ordering::Acquire) {
            return None;
        }
        *self.result.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn hung_up(&self) -> bool {
        self.hung.load(Ordering::Acquire)
    }

    /// Ends the search with `found`, for everyone who waits for it.
    pub fn end(&self, found: Found) {
        let mut result = self.result.lock().unwrap_or_else(|e| e.into_inner());
        if result.is_none() {
            *result = Some(found);
        }
        self.ended.store(true, Ordering::Release);
        self.done.store(true, Ordering::Release);
    }
}

static SEARCH: Mutex<Option<Arc<Search>>> = Mutex::new(None);

/// How far the search of the dynamic ports is (0–100), or None when none
/// runs.
pub fn searching() -> Option<u32> {
    SEARCH.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        .filter(|s| !s.done.load(Ordering::Acquire)).map(|s| s.pct())
}

/// The search running, or a new one of `ports` on `host`.
pub fn start(host: [u8; 4], ports: Vec<u16>) -> Arc<Search> {
    let mut slot = SEARCH.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = slot.as_ref().filter(|s| !s.done.load(Ordering::Acquire)) {
        return s.clone();
    }
    let search = run(host.into(), ports);
    *slot = Some(search.clone());
    search
}

/// A search of its own, at one of this iPhone's own addresses
/// (direct_remote.rs).
pub fn near(host: IpAddr, ports: Vec<u16>) -> Arc<Search> {
    run(host, ports)
}

fn run(host: IpAddr, ports: Vec<u16>) -> Arc<Search> {
    let search = Arc::new(Search { pct: AtomicU32::new(0), done: AtomicBool::new(false), result: Mutex::new(None),
                                   ended: AtomicBool::new(false), hung: AtomicBool::new(false) });
    let s = search.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        let n = ports.len();
        let found = sweep(host, &ports, 64, 250.0, Duration::from_secs(2),
                          &|pct| s.pct.store(pct, Ordering::Relaxed), &s.ended, &s.hung);
        if !s.ended.load(Ordering::Acquire) {
            logf!("device: searched {n} ports in {:.0} s", started.elapsed().as_secs_f64());
        }
        s.end(found);
    });
    search
}

/// The handshake that tells the RemotePairing service from another
/// listener: it answers "RPPairing".
fn ask(addr: SocketAddr, frame: &[u8], wait: Duration) -> Said {
    use std::io::ErrorKind;
    let Ok(mut s) = TcpStream::connect_timeout(&addr, wait) else { return Said::Silent };
    let _ = s.set_read_timeout(Some(wait));
    let mut magic = [0u8; 9];
    if s.write_all(frame).is_err() {
        return Said::HungUp;
    }
    // iSH can't put a time limit on a socket (rootshell/native.rs
    // `readable`): a listener that takes the connection and says nothing
    // would hold this search for ever. poll waits there.
    let until = std::time::Instant::now() + wait;
    let mut have = 0;
    while have < magic.len() {
        #[cfg(feature = "ish")]
        if crate::rootshell::readable(&s, Some(until.saturating_duration_since(std::time::Instant::now()))).is_err() {
            return Said::Closed;
        }
        match s.read(&mut magic[have..]) {
            Ok(0) => return Said::HungUp,
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => return Said::HungUp,
            Err(_) => return Said::Closed,
            Ok(n) => have += n,
        }
        if std::time::Instant::now() > until && have < magic.len() {
            return Said::Closed;
        }
    }
    if &magic == b"RPPairing" { Said::Answered } else { Said::Closed }
}

/// The first of `ports` on `host` that answers as the RemotePairing
/// service. `ended` gives it up; `hung` turns true when one hung up at the
/// handshake.
#[allow(clippy::too_many_arguments)]
pub fn sweep(host: IpAddr, ports: &[u16], window: usize, rate: f64, wait: Duration, progress: &(dyn Fn(u32) + Sync),
             ended: &AtomicBool, hung: &AtomicBool) -> Found {
    let total = ports.len().max(1);
    let answered = AtomicBool::new(false);
    // The first pass is 0–90 %, the second (the ports that didn't answer in
    // time) 90–99 %, so it moves on to the end instead of waiting at 99 %.
    let (found, silent) = pass(host, ports, window, rate, wait, &answered, &|n| progress((n * 90 / total).min(90) as u32),
                               ended, hung);
    let found = match found {
        Some(p) => Some(p),
        None if !silent.is_empty() && !ended.load(Ordering::Acquire) => {
            logf!("device: {} ports did not answer; trying them again", silent.len());
            let again = silent.len();
            pass(host, &silent, (window / 2).max(1), rate / 2.5, wait, &answered,
                 &|n| progress((90 + n * 9 / again).min(99) as u32), ended, hung).0
        }
        None => None,
    };
    progress(100);
    match found {
        Some(p) => Found::Port(p),
        None if !answered.load(Ordering::Relaxed) => Found::NoRoute,
        None => Found::Nothing,
    }
}

/// One pass: (the port found, the ports that didn't answer in `wait`).
#[allow(clippy::too_many_arguments)]
fn pass(host: IpAddr, ports: &[u16], window: usize, rate: f64, wait: Duration, answered: &AtomicBool,
        done: &(dyn Fn(usize) + Sync), ended: &AtomicBool, hung: &AtomicBool) -> (Option<u16>, Vec<u16>) {
    let frame = crate::device::session::knock_frame();
    let next = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let found: Mutex<Option<u16>> = Mutex::new(None);
    let silent: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    let begun = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..window.min(ports.len()) {
            scope.spawn(|| loop {
                if ended.load(Ordering::Acquire) || found.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(&port) = ports.get(i) else { return };
                // At most `rate` a second, the first `window` at once.
                let due = begun + Duration::from_secs_f64(i.saturating_sub(window) as f64 / rate);
                if let Some(left) = due.checked_duration_since(Instant::now()) {
                    crate::rootshell::nap(left);
                }
                let addr = SocketAddr::new(host, port);
                match TcpStream::connect_timeout(&addr, wait) {
                    Ok(s) => {
                        answered.store(true, Ordering::Relaxed);
                        let itself = s.local_addr().map(|a| a.port() == port).unwrap_or(true);
                        drop(s);
                        match if itself { Said::Closed } else { ask(addr, &frame, Duration::from_secs(3)) } {
                            Said::Answered => *found.lock().unwrap_or_else(|e| e.into_inner()) = Some(port),
                            Said::HungUp => hung.store(true, Ordering::Release),
                            _ => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => answered.store(true, Ordering::Relaxed),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {
                        silent.lock().unwrap_or_else(|e| e.into_inner()).push(port);
                    }
                    Err(_) => {}
                }
                done(finished.fetch_add(1, Ordering::Relaxed) + 1);
            });
        }
    });
    let found = *found.lock().unwrap_or_else(|e| e.into_inner());
    let mut silent = silent.into_inner().unwrap_or_default();
    silent.sort_unstable();
    (found, silent)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener that answers like the RemotePairing service, among ports
    /// that refuse and one that accepts but isn't it: the search finds it.
    #[test]
    fn finds_the_pairing_service_among_other_ports() {
        let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, other_port) = (service.local_addr().unwrap().port(), other.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for c in service.incoming().flatten() {
                let mut c = c;
                let mut buf = [0u8; 64];
                if c.read(&mut buf).unwrap_or(0) > 0 {
                    let _ = c.write_all(b"RPPairing\x00\x00");
                }
            }
        });
        std::thread::spawn(move || for c in other.incoming().flatten() { drop(c) });
        // Ports that refuse: ones just freed.
        let mut ports: Vec<u16> = (0..40).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port())
            .collect();
        ports.insert(17, other_port);
        ports.insert(30, port);
        let last = AtomicU32::new(0);
        let (here, hung) = (IpAddr::from([127, 0, 0, 1]), AtomicBool::new(false));
        let found = sweep(here, &ports, 8, 1000.0, Duration::from_secs(1), &|p| last.store(p, Ordering::Relaxed),
                          &AtomicBool::new(false), &hung);
        assert_eq!(found, Found::Port(port));
        assert_eq!(last.load(Ordering::Relaxed), 100);
        let refused: Vec<u16> = ports.iter().copied().filter(|p| *p != port && *p != other_port).collect();
        hung.store(false, Ordering::Relaxed);
        let left = |ports: &[u16]| sweep(here, ports, 8, 1000.0, Duration::from_secs(1), &|_| {}, &AtomicBool::new(false), &hung);
        assert_eq!((left(&refused), hung.load(Ordering::Relaxed)), (Found::Nothing, false));
        assert_eq!((left(&[other_port]), hung.load(Ordering::Relaxed)), (Found::Nothing, true), "it took the connection and hung up");
    }
}
