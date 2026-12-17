//! Waiting for sockets in rootshell, where every call blocks and there is
//! no poll.
//!
//! * A socket a task wants to read (`Sock`) is read by `turn` with a receive
//!   time limit: alone for as long as nothing else is due, a few milliseconds
//!   each in turn when several wait. What comes is kept in the socket's
//!   buffer, so nothing is lost when the reading future gives up.
//! * A listening socket (`Door`) is only `accept`ed once a connection is
//!   known to be waiting, as rootshell's accept waits until one comes:
//!   `turn` knocks, connecting to the door itself and sending a word only
//!   this run knows. Accepting then returns at once, with connections that
//!   came before the knock and, last, the knock itself (closed). A knock that
//!   cannot connect means iOS took the listener (an app suspended in the
//!   background loses its sockets): it is opened again on its port.
//!   (atelier-install found this way, `door.rs`; written anew here.)
//!
//! In iSH, which emulates `poll` and lends sockets that need not block, one
//! `poll` waits for everything at once instead (`turn` there): the bytes of
//! every socket a task reads, the room of every socket a task writes to
//! (a send that would wait gives the thread back: `Sock::poll_send`), and
//! the connections of every listener a task accepts on, taken the moment
//! they come. No knocks, no receive time limits, no waiting on one socket
//! while another has something; a listener iOS took back is opened again
//! when poll says so, or when the runtime's own connection to it (a probe,
//! every few seconds while nothing comes) is refused.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use crate::rootshell::{self as rs, errno, Errno};

/// The longest single wait, so knocks and timers stay on time.
const SLICE: Duration = Duration::from_millis(400);
/// How long each of several waiting sockets is given in a turn.
#[cfg_attr(feature = "ish", allow(dead_code))]
const SHARED_WAIT_MS: u32 = 4;
/// How long a new connection may take to say its first bytes.
const FIRST_BYTES_MS: u32 = 300;
/// iSH: how often a listener nothing came to is tried (`Door::probe`).
#[cfg(feature = "ish")]
const PROBE_EVERY: Duration = Duration::from_secs(5);
/// iSH: how long a send may wait for room before it fails (the peer
/// stopped reading: a suspended Safari, an iPhone gone from the Wi-Fi).
#[cfg(feature = "ish")]
const SEND_STALL: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct Incoming {
    buf: VecDeque<u8>,
    eof: bool,
    error: Option<Errno>,
    waker: Option<Waker>,
}

/// A connected TCP socket in rootshell, closed when the last handle goes.
pub struct Sock {
    pub fd: i32,
    incoming: Mutex<Incoming>,
    wanted: AtomicBool,
    /// The receive time limit rootshell has for it (u32::MAX: unknown).
    limit_ms: Mutex<u32>,
    /// iSH: the task waiting for room to send, and since when it waits.
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    outgoing: Mutex<(Option<Waker>, Option<Instant>)>,
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    wanted_out: AtomicBool,
}

impl Sock {
    pub fn new(fd: i32) -> Arc<Sock> {
        Arc::new(Sock { fd, incoming: Mutex::default(), wanted: AtomicBool::new(false), limit_ms: Mutex::new(0),
                        outgoing: Mutex::default(), wanted_out: AtomicBool::new(false) })
    }

    /// Bytes already received for it (by the knock that found it).
    fn with_first(fd: i32, first: &[u8], limit_ms: u32) -> Arc<Sock> {
        let s = Sock::new(fd);
        lock(&s.incoming).buf.extend(first);
        *lock(&s.limit_ms) = limit_ms;
        s
    }

    fn set_limit(&self, ms: u32) -> rs::Result<()> {
        let mut limit = lock(&self.limit_ms);
        if *limit != ms {
            rs::set_recv_timeout(self.fd, ms)?;
            *limit = ms;
        }
        Ok(())
    }

    /// One receive, waiting `ms` at most. Whether anything happened.
    #[cfg_attr(feature = "ish", allow(dead_code))]
    fn fill(&self, ms: u32) -> bool {
        let mut chunk = [0u8; rs::MOST_RECEIVED];
        let got = self.set_limit(ms.max(1)).and_then(|()| rs::recv(self.fd, &mut chunk));
        self.took(got, &chunk)
    }

    /// iSH: what poll said is there, read without waiting: a few receives
    /// while each fills the buffer (a burst), so a big answer doesn't take
    /// a turn for every 32 KB. Whether anything happened.
    #[cfg(feature = "ish")]
    fn fill_now(&self) -> bool {
        let mut chunk = vec![0u8; rs::MOST_RECEIVED];
        let mut any = false;
        for _ in 0..8 {
            let got = rs::recv_now(self.fd, &mut chunk);
            let full = matches!(got, Ok(n) if n == chunk.len());
            if !self.took(got, &chunk) {
                break;
            }
            any = true;
            if !full {
                break;
            }
        }
        any
    }

    /// What a receive brought, kept, and the reading task woken. Whether it
    /// brought anything (EAGAIN: nothing).
    fn took(&self, got: rs::Result<usize>, chunk: &[u8]) -> bool {
        let waker = {
            let mut i = lock(&self.incoming);
            match got {
                Ok(0) => i.eof = true,
                Ok(n) => i.buf.extend(&chunk[..n]),
                Err(Errno(errno::EAGAIN)) => return false,
                Err(e) => i.error = Some(e),
            }
            i.waker.take()
        };
        self.wanted.store(false, Ordering::SeqCst);
        if let Some(w) = waker {
            w.wake();
        }
        true
    }

    /// AsyncRead's poll: what is buffered, else the end or the error, else
    /// a wait in `turn`.
    pub fn poll_read(self: &Arc<Self>, cx: &mut Context<'_>, out: &mut tokio::io::ReadBuf<'_>)
        -> Poll<std::io::Result<()>>
    {
        let mut i = lock(&self.incoming);
        if !i.buf.is_empty() {
            let n = out.remaining().min(i.buf.len());
            let (a, b) = i.buf.as_slices();
            let first = n.min(a.len());
            out.put_slice(&a[..first]);
            out.put_slice(&b[..n - first]);
            i.buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = i.error {
            return Poll::Ready(Err(e.io()));
        }
        if i.eof {
            return Poll::Ready(Ok(()));
        }
        i.waker = Some(cx.waker().clone());
        drop(i);
        if !self.wanted.swap(true, Ordering::SeqCst) {
            READERS.with(|r| r.borrow_mut().push(Arc::downgrade(self)));
        }
        Poll::Pending
    }

    #[cfg_attr(feature = "ish", allow(dead_code))]
    pub fn send(&self, data: &[u8]) -> std::io::Result<()> {
        rs::send_all(self.fd, data).map_err(Errno::io)
    }

    /// AsyncWrite's poll, in iSH: what the socket takes now, else a wait in
    /// `turn` for room, so a peer that reads slowly holds up only the task
    /// sending to it; after `SEND_STALL` without room, a timeout.
    #[cfg(feature = "ish")]
    pub fn poll_send(self: &Arc<Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match rs::try_send(self.fd, data) {
            Ok(Some(n)) => {
                lock(&self.outgoing).1 = None;
                Poll::Ready(Ok(n))
            }
            Ok(None) => {
                let mut out = lock(&self.outgoing);
                let since = *out.1.get_or_insert_with(Instant::now);
                if since.elapsed() >= SEND_STALL {
                    out.1 = None;
                    return Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
                }
                out.0 = Some(cx.waker().clone());
                drop(out);
                if !self.wanted_out.swap(true, Ordering::SeqCst) {
                    WRITERS.with(|w| w.borrow_mut().push(Arc::downgrade(self)));
                }
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e.io())),
        }
    }

    /// iSH: room came (or the wait is over): the sending task tries again.
    #[cfg(feature = "ish")]
    fn wake_sender(&self) {
        self.wanted_out.store(false, Ordering::SeqCst);
        if let Some(w) = lock(&self.outgoing).0.take() {
            w.wake();
        }
    }

    #[cfg(feature = "ish")]
    fn stalled(&self) -> bool {
        lock(&self.outgoing).1.is_some_and(|since| since.elapsed() >= SEND_STALL)
    }
}

impl Drop for Sock {
    fn drop(&mut self) {
        rs::close(self.fd);
    }
}

/// How a knock starts: what tells it from a real connection. This run's
/// own random word follows, then the knock's number.
const KNOCK: &[u8; 16] = b"sibootx knocks: ";

/// A listening TCP socket on `port` (on every address the device has).
pub struct Door {
    pub port: u16,
    ip: [u8; 4],
    fd: AtomicI32,
    /// What this run's knocks say, and how many it made.
    word: [u8; 16],
    knocks: AtomicU64,
    waiting: Mutex<VecDeque<Arc<Sock>>>,
    waker: Mutex<Option<Waker>>,
    wanted: AtomicBool,
    next_knock: Mutex<Instant>,
    /// A connection came lately: knock often.
    lively_until: Mutex<Instant>,
    opened: Mutex<Instant>,
    /// iSH: when a connection last came or the last probe was made, and
    /// the ports the probes came from (not real connections).
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    seen: Mutex<Instant>,
    #[cfg_attr(not(feature = "ish"), allow(dead_code))]
    probes: Mutex<VecDeque<u16>>,
}

impl Door {
    pub fn open(port: u16) -> std::io::Result<Arc<Door>> {
        Door::open_on(LOCAL, port)
    }

    /// A door the network reaches too (in iSH, whose listeners are on the
    /// loopback otherwise): the pairing host, which Settings dials at this
    /// iPhone's Wi-Fi address.
    pub fn open_on_network(port: u16) -> std::io::Result<Arc<Door>> {
        Door::open_on([0, 0, 0, 0], port)
    }

    fn open_on(ip: [u8; 4], port: u16) -> std::io::Result<Arc<Door>> {
        let fd = listen(ip, port).map_err(Errno::io)?;
        let now = Instant::now();
        Ok(Arc::new(Door {
            port, ip, fd: AtomicI32::new(fd), word: rand::random(), knocks: AtomicU64::new(0),
            waiting: Mutex::default(), waker: Mutex::default(), wanted: AtomicBool::new(false),
            next_knock: Mutex::new(now), lively_until: Mutex::new(now + Duration::from_secs(10)),
            opened: Mutex::new(now), seen: Mutex::new(now), probes: Mutex::default(),
        }))
    }

    pub fn poll_accept(self: &Arc<Self>, cx: &mut Context<'_>) -> Poll<Arc<Sock>> {
        if let Some(s) = lock(&self.waiting).pop_front() {
            return Poll::Ready(s);
        }
        *lock(&self.waker) = Some(cx.waker().clone());
        if !self.wanted.swap(true, Ordering::SeqCst) {
            DOORS.with(|d| d.borrow_mut().push(Arc::downgrade(self)));
        }
        Poll::Pending
    }

    /// iSH: every connection waiting, taken (poll said one came). A probe's
    /// is closed. Whether a real one came.
    #[cfg(feature = "ish")]
    fn take_waiting(&self) -> bool {
        let mut found = Vec::new();
        for _ in 0..64 {
            match rs::try_accept(self.fd.load(Ordering::SeqCst)) {
                Ok(Some(fd)) => {
                    let probe = rs::ports(fd).is_some_and(|(_, peer)| {
                        let mut probes = lock(&self.probes);
                        let at = probes.iter().position(|p| *p == peer);
                        at.map(|i| probes.remove(i)).is_some()
                    });
                    if probe {
                        rs::close(fd);
                    } else {
                        found.push(Sock::new(fd));
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    crate::logf!("web: accept on port {}: {e}; listening again", self.port);
                    self.reopen();
                    break;
                }
            }
        }
        *lock(&self.seen) = Instant::now();
        if found.is_empty() {
            return false;
        }
        lock(&self.waiting).extend(found);
        self.wanted.store(false, Ordering::SeqCst);
        if let Some(w) = lock(&self.waker).take() {
            w.wake();
        }
        true
    }

    /// iSH: a connection to the listener itself when nothing came for
    /// `PROBE_EVERY`: refused, iOS took the listener (an app suspended in
    /// the background loses its sockets) and it is opened again. The
    /// probe's connection is told from real ones by its port.
    #[cfg(feature = "ish")]
    fn probe(&self) {
        *lock(&self.seen) = Instant::now();
        let Ok(client) = rs::socket(rs::SOCK_STREAM) else { return };
        match rs::connect(client, "127.0.0.1", self.port) {
            Ok(()) => {
                if let Some((own, _)) = rs::ports(client) {
                    let mut probes = lock(&self.probes);
                    probes.push_back(own);
                    while probes.len() > 8 {
                        probes.pop_front();
                    }
                }
            }
            Err(e) => {
                if lock(&self.opened).elapsed() > Duration::from_secs(2) {
                    crate::logf!("web: port {} does not take connections ({e}); listening again", self.port);
                    self.reopen();
                }
            }
        }
        rs::close(client);
    }

    #[cfg(feature = "ish")]
    fn probe_due(&self, now: Instant) -> bool {
        now.duration_since(*lock(&self.seen)) >= PROBE_EVERY
    }

    #[cfg_attr(feature = "ish", allow(dead_code))]
    fn due(&self, now: Instant) -> bool {
        now >= *lock(&self.next_knock)
    }

    #[cfg_attr(feature = "ish", allow(dead_code))]
    fn next_knock(&self) -> Instant {
        *lock(&self.next_knock)
    }

    /// Knocks, and takes every connection waiting before the knock. Whether
    /// any came.
    #[cfg_attr(feature = "ish", allow(dead_code))]
    fn knock(&self) -> bool {
        let now = Instant::now();
        let lively = now < *lock(&self.lively_until);
        *lock(&self.next_knock) = now + Duration::from_millis(if lively { 150 } else { 400 });
        let n = self.knocks.fetch_add(1, Ordering::SeqCst);
        let mut word = KNOCK.to_vec();
        word.extend_from_slice(&self.word);
        word.extend_from_slice(&n.to_be_bytes());
        let Ok(client) = rs::socket(rs::SOCK_STREAM) else { return false };
        if let Err(e) = rs::connect(client, "127.0.0.1", self.port).and_then(|()| rs::send_all(client, &word)) {
            rs::close(client);
            // A listener just made may not take connections yet.
            if lock(&self.opened).elapsed() > Duration::from_secs(2) {
                crate::logf!("web: port {} does not take connections ({e}); listening again", self.port);
                self.reopen();
            }
            return false;
        }
        let mut found = Vec::new();
        loop {
            let fd = match rs::accept(self.fd.load(Ordering::SeqCst)) {
                Ok(fd) => fd,
                Err(e) => {
                    crate::logf!("web: accept on port {}: {e}; listening again", self.port);
                    self.reopen();
                    break;
                }
            };
            let mut first = [0u8; 64];
            let mut got = rs::set_recv_timeout(fd, FIRST_BYTES_MS).and_then(|()| rs::recv(fd, &mut first));
            // A knock that came in pieces.
            while let Ok(len) = got {
                if len == 0 || len >= word.len() || !KNOCK.starts_with(&first[..len.min(KNOCK.len())]) {
                    break;
                }
                match rs::recv(fd, &mut first[len..]) {
                    Ok(0) | Err(_) => break,
                    Ok(more) => got = Ok(len + more),
                }
            }
            match got {
                Ok(len) if len >= KNOCK.len() && first.starts_with(KNOCK) => {
                    rs::close(fd);
                    // Ours, this time: everything before it is taken.
                    // Another word is a knock left by an earlier run.
                    if first[..len] == word[..] {
                        break;
                    }
                }
                // A connection that ended before it said anything.
                Ok(0) => rs::close(fd),
                Ok(len) => found.push(Sock::with_first(fd, &first[..len], FIRST_BYTES_MS)),
                // Quiet so far: it may wait for us to speak first.
                Err(Errno(errno::EAGAIN)) => found.push(Sock::with_first(fd, &[], FIRST_BYTES_MS)),
                Err(_) => rs::close(fd),
            }
        }
        rs::close(client);
        if found.is_empty() {
            return false;
        }
        *lock(&self.lively_until) = Instant::now() + Duration::from_secs(3);
        lock(&self.waiting).extend(found);
        self.wanted.store(false, Ordering::SeqCst);
        if let Some(w) = lock(&self.waker).take() {
            w.wake();
        }
        true
    }

    fn reopen(&self) {
        rs::close(self.fd.load(Ordering::SeqCst));
        match listen(self.ip, self.port) {
            Ok(fd) => {
                self.fd.store(fd, Ordering::SeqCst);
                *lock(&self.opened) = Instant::now();
            }
            Err(e) => crate::logf!("web: cannot listen on port {} again: {e}", self.port),
        }
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        rs::close(self.fd.load(Ordering::SeqCst));
    }
}

/// Where a door listens unless it's for the network: rootshell's listener
/// takes every address whatever it's told (so 0.0.0.0, as ever); iSH's
/// sockets are the system's, and the page stays on the loopback.
const LOCAL: [u8; 4] = if cfg!(feature = "ish") { [127, 0, 0, 1] } else { [0, 0, 0, 0] };

fn listen(ip: [u8; 4], port: u16) -> rs::Result<i32> {
    let fd = rs::socket(rs::SOCK_STREAM)?;
    let opened = rs::bind(fd, ip, port).and_then(|()| rs::listen(fd));
    if let Err(e) = opened {
        rs::close(fd);
        return Err(e);
    }
    Ok(fd)
}

thread_local! {
    static READERS: RefCell<Vec<Weak<Sock>>> = const { RefCell::new(Vec::new()) };
    static DOORS: RefCell<Vec<Weak<Door>>> = const { RefCell::new(Vec::new()) };
    static WRITERS: RefCell<Vec<Weak<Sock>>> = const { RefCell::new(Vec::new()) };
    static SLEEPER: Cell<i32> = const { Cell::new(-1) };
    static CURSOR: Cell<usize> = const { Cell::new(0) };
}

/// Waits in rootshell for up to `wait` on a socket nothing is sent to.
#[cfg_attr(feature = "ish", allow(dead_code))]
fn idle(wait: Duration) {
    let ms = wait.as_millis().clamp(1, u32::MAX as u128) as u32;
    let mut fd = SLEEPER.with(Cell::get);
    if fd < 0 {
        match rs::socket(rs::SOCK_DGRAM) {
            Ok(s) => {
                fd = s;
                SLEEPER.with(|c| c.set(s));
            }
            Err(_) => return rs::nap(wait),
        }
    }
    let mut buf = [0u8; 16];
    if rs::set_recv_timeout(fd, ms).and_then(|()| rs::recv(fd, &mut buf)).is_err_and(|e| e.0 != errno::EAGAIN) {
        rs::nap(wait);
    }
}

/// The live ones of `list` that still want something, once each.
fn live<T>(list: &'static std::thread::LocalKey<RefCell<Vec<Weak<T>>>>, wants: impl Fn(&T) -> bool) -> Vec<Arc<T>> {
    list.with(|l| {
        let mut l = l.borrow_mut();
        let mut live: Vec<Arc<T>> = l.iter().filter_map(Weak::upgrade).filter(|x| wants(x)).collect();
        live.sort_by_key(|x| Arc::as_ptr(x) as usize);
        live.dedup_by_key(|x| Arc::as_ptr(x) as usize);
        *l = live.iter().map(Arc::downgrade).collect();
        live
    })
}

/// iSH: one `poll` over every listener, reader and writer a task waits on,
/// until something happens or `deadline` (at once when it has passed;
/// `SLICE` at most).
#[cfg(feature = "ish")]
pub fn turn(deadline: Option<Instant>) {
    use rs::Want;
    let now = Instant::now();
    let end = deadline.unwrap_or(now + SLICE).min(now + SLICE);
    let doors = live(&DOORS, |d: &Door| d.wanted.load(Ordering::SeqCst));
    for door in &doors {
        if door.probe_due(now) {
            door.probe();
        }
    }
    let readers = live(&READERS, |s: &Sock| s.wanted.load(Ordering::SeqCst));
    let writers = live(&WRITERS, |s: &Sock| s.wanted_out.load(Ordering::SeqCst));
    let mut items: Vec<(i32, Want)> = Vec::with_capacity(doors.len() + readers.len() + writers.len());
    items.extend(doors.iter().map(|d| (d.fd.load(Ordering::SeqCst), Want::Accept)));
    items.extend(readers.iter().map(|s| (s.fd, Want::Read)));
    items.extend(writers.iter().map(|s| (s.fd, Want::Write)));
    let ms = end.saturating_duration_since(Instant::now()).as_millis().min(60_000) as u32;
    if items.is_empty() {
        if ms > 0 {
            rs::nap(Duration::from_millis(ms.into()));
        }
        return;
    }
    let got = rs::poll_set(&items, ms);
    let (for_doors, rest) = got.split_at(doors.len());
    let (for_readers, for_writers) = rest.split_at(readers.len());
    for (door, r) in doors.iter().zip(for_doors) {
        if *r & rs::POLL_BROKEN != 0 && *r & 1 == 0 {
            crate::logf!("web: port {} was taken back; listening again", door.port);
            door.reopen();
        } else if *r != 0 {
            door.take_waiting();
        }
    }
    for (s, r) in readers.iter().zip(for_readers) {
        if *r != 0 {
            s.fill_now();
        }
    }
    for (s, r) in writers.iter().zip(for_writers) {
        if *r != 0 || s.stalled() {
            s.wake_sender();
        }
    }
}

/// One wait for sockets, until something happens or `deadline` (at once
/// when it has passed; `SLICE` at most).
#[cfg(not(feature = "ish"))]
pub fn turn(deadline: Option<Instant>) {
    let now = Instant::now();
    let end = deadline.unwrap_or(now + SLICE).min(now + SLICE);
    let quick = end <= now;
    let doors = live(&DOORS, |d: &Door| d.wanted.load(Ordering::SeqCst));
    let mut limit = end;
    for door in &doors {
        if door.due(now) && door.knock() {
            return;
        }
        limit = limit.min(door.next_knock());
    }
    let readers = live(&READERS, |s: &Sock| s.wanted.load(Ordering::SeqCst));
    let now = Instant::now();
    if readers.is_empty() {
        if !quick && limit > now {
            idle(limit - now);
        }
        return;
    }
    let ms = |until: Instant| until.saturating_duration_since(Instant::now()).as_millis().clamp(1, 60_000) as u32;
    let start = CURSOR.with(|c| {
        let s = c.get();
        c.set(s.wrapping_add(1));
        s
    });
    for k in 0..readers.len() {
        let s = &readers[(start + k) % readers.len()];
        let wait = if quick { 1 } else if readers.len() == 1 { ms(limit) } else { SHARED_WAIT_MS };
        if s.fill(wait) || Instant::now() >= limit {
            return;
        }
    }
}
