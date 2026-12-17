//! rootshell's socket calls on the system's own sockets, for `cargo test`,
//! debug builds off WebAssembly, and siboot X for iSH (`--features ish`),
//! whose Linux sockets iSH hands to iOS one for one. They keep rootshell's
//! rules: blocking calls, `accept` without a time limit, receive time limits
//! answered with EAGAIN, socket numbers from 100, listeners on the loopback
//! only.
//!
//! TLS: rootshell's own, which only the device has, so none in tests; in
//! iSH, which lends none, rustls (`tls.rs`). Datagrams to the mDNS group
//! are counted and dropped in tests, so a test never announces "Pair with …"
//! on the network; iSH sends them (iOS refuses them without Apple's
//! multicast entitlement, which iSH lacks: ../../../ish/README.md).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use super::errno::*;

/// Sockets are shared (`Arc`), not cloned, for each call: a clone is a
/// `dup` and a `close`, two more system calls per send and receive, which
/// iSH emulates at a cost.
enum Entry {
    /// TCP, before connect or listen: the port `bind` gave.
    Tcp(u16),
    Listener(Arc<TcpListener>),
    Stream(Arc<TcpStream>),
    Udp(Option<Arc<UdpSocket>>, u16),
    /// rustls's stream and its TCP socket's own number, for `poll`.
    #[cfg(feature = "ish")]
    Tls(super::tls::Shared, std::os::raw::c_int),
}

struct Socket {
    entry: Entry,
    timeout: Option<Duration>,
    /// The address `bind` named. Listeners use it only in iSH's build (the
    /// pairing listener takes the Wi-Fi's connections, the page only the
    /// loopback's); tests always listen on the loopback.
    ip: [u8; 4],
}

fn table() -> &'static Mutex<HashMap<i32, Socket>> {
    static TABLE: OnceLock<Mutex<HashMap<i32, Socket>>> = OnceLock::new();
    TABLE.get_or_init(Default::default)
}

fn lock() -> std::sync::MutexGuard<'static, HashMap<i32, Socket>> {
    table().lock().unwrap_or_else(|e| e.into_inner())
}

fn insert(entry: Entry) -> i32 {
    static NEXT: AtomicI32 = AtomicI32::new(100);
    let fd = NEXT.fetch_add(1, Ordering::Relaxed);
    lock().insert(fd, Socket { entry, timeout: None, ip: [127, 0, 0, 1] });
    fd
}

fn errno_of(e: &std::io::Error) -> i32 {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => ECONNREFUSED,
        K::AddrInUse => EADDRINUSE,
        K::WouldBlock | K::TimedOut => EAGAIN,
        K::BrokenPipe => EPIPE,
        K::PermissionDenied => EACCES,
        K::NetworkUnreachable | K::HostUnreachable => ENETUNREACH,
        K::NotFound => ENOENT,
        _ => EIO,
    }
}

#[cfg(feature = "ish")]
#[repr(C)]
struct PollFd {
    fd: std::os::raw::c_int,
    events: std::os::raw::c_short,
    revents: std::os::raw::c_short,
}

#[cfg(feature = "ish")]
extern "C" {
    fn poll(fds: *mut PollFd, nfds: std::os::raw::c_ulong, timeout: std::os::raw::c_int) -> std::os::raw::c_int;
}

#[cfg(feature = "ish")]
const POLLIN: std::os::raw::c_short = 1;
#[cfg(feature = "ish")]
const POLLOUT: std::os::raw::c_short = 4;
/// What a listener or stream that iOS took back (an app suspended in the
/// background loses its sockets) says to `poll`: POLLERR, POLLHUP, POLLNVAL.
#[cfg(feature = "ish")]
pub const POLL_BROKEN: std::os::raw::c_short = 8 | 16 | 32;

/// One `poll` on one socket for `events`, `timeout` at most (None: for as
/// long as it takes). Whether it came.
#[cfg(feature = "ish")]
fn wait_for(raw: std::os::raw::c_int, events: std::os::raw::c_short, timeout: Option<Duration>)
            -> std::io::Result<bool> {
    use std::os::raw::c_int;
    let deadline = timeout.map(|t| std::time::Instant::now() + t);
    loop {
        let ms = match deadline {
            Some(d) => d.saturating_duration_since(std::time::Instant::now()).as_millis().min(c_int::MAX as u128) as c_int,
            None => -1,
        };
        let mut p = PollFd { fd: raw, events, revents: 0 };
        // SAFETY: one pollfd, alive for the call.
        match unsafe { poll(&mut p, 1, ms) } {
            0 => return Ok(false),
            n if n > 0 => return Ok(true),
            _ => {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

/// Waits until `sock` has something to read, for `timeout` at most
/// (WouldBlock after it; None: for as long as it takes). In iSH the receive
/// time limit can't be set: iSH hands `SO_RCVTIMEO` to iOS untranslated,
/// and a 32-bit program's timeval is not iOS's, so iOS refuses it and a
/// receive would wait for ever, holding up siboot X's one thread. iSH does
/// emulate `poll`, so siboot X waits there first (its TCP sockets don't
/// block either: `unblocked`). Elsewhere the socket's own time limit does it.
#[cfg(feature = "ish")]
pub fn readable(sock: &impl std::os::fd::AsRawFd, timeout: Option<Duration>) -> std::io::Result<()> {
    if wait_for(sock.as_raw_fd(), POLLIN, timeout)? { Ok(()) } else { Err(std::io::ErrorKind::WouldBlock.into()) }
}

/// Until `sock` takes more bytes, `timeout` at most.
#[cfg(feature = "ish")]
pub fn writable(sock: &impl std::os::fd::AsRawFd, timeout: Duration) -> std::io::Result<bool> {
    wait_for(sock.as_raw_fd(), POLLOUT, Some(timeout))
}

/// How long a send may make no progress before the connection counts as
/// lost: a peer that stopped reading (a suspended Safari, an iPhone gone
/// from the Wi-Fi) would otherwise hold up siboot X's one thread for ever.
#[cfg(feature = "ish")]
pub const SEND_STALL: Duration = Duration::from_secs(30);

/// TCP in iSH doesn't block: a receive is only made once `poll` said there
/// is something (`readable`), a send that would wait gives the thread back
/// (`try_send`, or `write_bounded`'s wait with a limit).
#[cfg(feature = "ish")]
fn unblocked(stream: &TcpStream) {
    let _ = stream.set_nonblocking(true);
}

#[cfg(not(feature = "ish"))]
fn unblocked(_: &TcpStream) {}

/// `data` whole on a socket that doesn't block, waiting in `poll` while it
/// takes nothing, for `SEND_STALL` without progress at most.
#[cfg(feature = "ish")]
pub fn write_bounded(w: &TcpStream, mut data: &[u8]) -> std::io::Result<()> {
    use std::io::ErrorKind as K;
    let mut since = std::time::Instant::now();
    while !data.is_empty() {
        match (&*w).write(data) {
            Ok(0) => return Err(K::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                since = std::time::Instant::now();
            }
            Err(e) if e.kind() == K::Interrupted => {}
            Err(e) if e.kind() == K::WouldBlock => {
                let left = SEND_STALL.saturating_sub(since.elapsed());
                if left.is_zero() {
                    return Err(K::TimedOut.into());
                }
                writable(w, left)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// How a socket is looked at by `poll_set`.
#[cfg(feature = "ish")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Want {
    /// Bytes to read (a datagram, a stream's bytes, its end or error).
    Read,
    /// Room to send.
    Write,
    /// A connection waiting on a listener.
    Accept,
}

/// One `poll` over every socket the runtime waits for (`crate::rt::io`):
/// for each of `items`, what poll said (0: nothing; POLL_BROKEN bits for a
/// socket iOS took back). A TLS stream whose rustls already holds decrypted
/// bytes is ready at once; else its TCP socket is looked at. A socket
/// rootshell's table doesn't have reads as broken.
#[cfg(feature = "ish")]
pub fn poll_set(items: &[(i32, Want)], ms: u32) -> Vec<std::os::raw::c_short> {
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_int, c_short};
    let mut out: Vec<c_short> = vec![0; items.len()];
    let mut polled: Vec<PollFd> = Vec::new();
    let mut at: Vec<usize> = Vec::new();
    {
        let t = lock();
        for (i, (fd, want)) in items.iter().enumerate() {
            let raw = match (t.get(fd).map(|s| &s.entry), want) {
                (Some(Entry::Stream(st)), Want::Read | Want::Write) => st.as_raw_fd(),
                (Some(Entry::Udp(Some(u), _)), Want::Read | Want::Write) => u.as_raw_fd(),
                (Some(Entry::Listener(l)), Want::Accept) => l.as_raw_fd(),
                (Some(Entry::Tls(tls, raw)), Want::Read) => {
                    if super::tls::has_plain(tls) {
                        out[i] = POLLIN;
                        continue;
                    }
                    *raw
                }
                (Some(Entry::Tls(_, raw)), Want::Write) => *raw,
                (None, _) => {
                    out[i] = POLL_BROKEN;
                    continue;
                }
                _ => continue,
            };
            let events = if *want == Want::Write { POLLOUT } else { POLLIN };
            polled.push(PollFd { fd: raw, events, revents: 0 });
            at.push(i);
        }
    }
    let wait = if out.iter().any(|r| *r != 0) { 0 } else { ms.min(c_int::MAX as u32) as c_int };
    if polled.is_empty() {
        if wait > 0 {
            nap(Duration::from_millis(wait as u64));
        }
        return out;
    }
    // SAFETY: `polled` is alive and its length is passed.
    let n = unsafe { poll(polled.as_mut_ptr(), polled.len() as std::os::raw::c_ulong, wait) };
    if n > 0 {
        for (p, i) in polled.iter().zip(at) {
            out[i] = p.revents;
        }
    }
    out
}

/// Sleeps for `d`. Not `std::thread::sleep` in iSH: musl sleeps with
/// `clock_nanosleep`, which iSH doesn't have (ENOSYS), and std then panics;
/// `poll` with nothing to wait on sleeps there.
#[cfg(feature = "ish")]
pub fn nap(d: Duration) {
    let until = std::time::Instant::now() + d;
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        // SAFETY: no descriptors to look at.
        unsafe { poll(std::ptr::null_mut(), 0, left.as_millis().clamp(1, i32::MAX as u128) as i32) };
    }
}

#[cfg(not(feature = "ish"))]
pub fn nap(d: Duration) {
    std::thread::sleep(d);
}

#[cfg(not(feature = "ish"))]
fn readable<T>(_: &T, _: Option<Duration>) -> std::io::Result<()> {
    Ok(())
}

/// The socket's receive time limit. Not in iSH, which can't set one
/// (`readable` waits in `poll` there): a call iOS refuses, at every receive.
#[cfg(feature = "ish")]
fn set_limit(_: &TcpStream, _: Option<Duration>) {}

#[cfg(not(feature = "ish"))]
fn set_limit(s: &TcpStream, timeout: Option<Duration>) {
    let _ = s.set_read_timeout(timeout);
}

#[cfg(feature = "ish")]
fn set_limit_udp(_: &UdpSocket, _: Option<Duration>) {}

#[cfg(not(feature = "ish"))]
fn set_limit_udp(u: &UdpSocket, timeout: Option<Duration>) {
    let _ = u.set_read_timeout(timeout);
}

/// What a blocking call works on, cloned so the table is free meanwhile.
enum Handle {
    Listener(Arc<TcpListener>),
    Stream(Arc<TcpStream>, Option<Duration>),
    Udp(Arc<UdpSocket>, Option<Duration>),
    #[cfg(feature = "ish")]
    Tls(super::tls::Shared, Option<Duration>),
}

fn handle(fd: i32) -> Result<Handle, i32> {
    let mut t = lock();
    let s = t.get_mut(&fd).ok_or(EBADF)?;
    Ok(match &mut s.entry {
        Entry::Listener(l) => Handle::Listener(l.clone()),
        Entry::Stream(st) => Handle::Stream(st.clone(), s.timeout),
        Entry::Udp(sock, port) => {
            if sock.is_none() {
                *sock = Some(Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, *port)).map_err(|e| errno_of(&e))?));
            }
            Handle::Udp(sock.as_ref().unwrap().clone(), s.timeout)
        }
        Entry::Tcp(_) => return Err(EINVAL),
        #[cfg(feature = "ish")]
        Entry::Tls(t, _) => Handle::Tls(t.clone(), s.timeout),
    })
}

unsafe fn text<'a>(ptr: *const u8, len: i32) -> &'a str {
    // SAFETY: the callers pass a str's pointer and length.
    unsafe { std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr, len as usize)) }
}

pub unsafe fn rootshell_socket_socket(_domain: i32, kind: i32, fd_out: *mut i32) -> i32 {
    let entry = match kind {
        super::SOCK_STREAM => Entry::Tcp(0),
        super::SOCK_DGRAM => Entry::Udp(None, 0),
        _ => return EINVAL,
    };
    // SAFETY: the caller's out-parameter.
    unsafe { *fd_out = insert(entry) };
    0
}

pub unsafe fn rootshell_socket_bind(fd: i32, addr: *const u8, addrlen: i32) -> i32 {
    if addrlen < 8 {
        return EINVAL;
    }
    // SAFETY: the caller's 16-byte sockaddr_in.
    let port = unsafe { u16::from_be_bytes([*addr.add(2), *addr.add(3)]) };
    // SAFETY: as above.
    let ip = unsafe { [*addr.add(4), *addr.add(5), *addr.add(6), *addr.add(7)] };
    let mut t = lock();
    let Some(s) = t.get_mut(&fd) else { return EBADF };
    s.ip = ip;
    match &mut s.entry {
        Entry::Tcp(p) | Entry::Udp(None, p) => {
            *p = port;
            0
        }
        _ => EINVAL,
    }
}

pub unsafe fn rootshell_socket_listen(fd: i32, _backlog: i32) -> i32 {
    let mut t = lock();
    let Some(s) = t.get_mut(&fd) else { return EBADF };
    let Entry::Tcp(port) = s.entry else { return EINVAL };
    // Loopback only in tests: they must not listen on the network.
    let ip = if cfg!(all(feature = "ish", not(test))) { Ipv4Addr::from(s.ip) } else { Ipv4Addr::LOCALHOST };
    match TcpListener::bind((ip, port)) {
        Ok(l) => {
            // iSH: `accept` only once poll saw a connection (`try_accept`).
            #[cfg(feature = "ish")]
            let _ = l.set_nonblocking(true);
            s.entry = Entry::Listener(Arc::new(l));
            0
        }
        Err(e) => errno_of(&e),
    }
}

/// A connection taken: no Nagle (the page's head and body, the tunnel's
/// small packets go at once, not after the peer's delayed acknowledgement),
/// and in iSH a socket that doesn't block (`unblocked`).
fn taken(stream: TcpStream) -> i32 {
    let _ = stream.set_nodelay(true);
    // A listener that doesn't block may give a stream that doesn't either
    // (BSD's, under iSH): blocking or not is said here, once.
    #[cfg(feature = "ish")]
    unblocked(&stream);
    #[cfg(not(feature = "ish"))]
    let _ = stream.set_nonblocking(false);
    insert(Entry::Stream(Arc::new(stream)))
}

pub unsafe fn rootshell_socket_accept(fd: i32, fd_out: *mut i32) -> i32 {
    let Handle::Listener(l) = (match handle(fd) { Ok(h) => h, Err(e) => return e }) else { return EINVAL };
    loop {
        match l.accept() {
            Ok((stream, _)) => {
                // SAFETY: the caller's out-parameter.
                unsafe { *fd_out = taken(stream) };
                return 0;
            }
            // iSH's listener doesn't block: the wait is poll's.
            #[cfg(feature = "ish")]
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                use std::os::fd::AsRawFd;
                if let Err(e) = wait_for(l.as_raw_fd(), POLLIN, None) {
                    return errno_of(&e);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return errno_of(&e),
        }
    }
}

/// A connection waiting on listener `fd`, taken without waiting: Ok(None)
/// when there is none (any more).
#[cfg(feature = "ish")]
pub fn try_accept(fd: i32) -> Result<Option<i32>, i32> {
    let Handle::Listener(l) = handle(fd)? else { return Err(EINVAL) };
    loop {
        return match l.accept() {
            Ok((stream, _)) => Ok(Some(taken(stream))),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // Gone before it was taken: the next one, if any.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset) => continue,
            Err(e) => Err(errno_of(&e)),
        };
    }
}

/// A stream's own port and its peer's: tells the runtime's own probe of a
/// listener (`crate::rt::io`) from a real connection.
#[cfg(feature = "ish")]
pub fn ports(fd: i32) -> Option<(u16, u16)> {
    let t = lock();
    let Some(Socket { entry: Entry::Stream(st), .. }) = t.get(&fd) else { return None };
    Some((st.local_addr().ok()?.port(), st.peer_addr().ok()?.port()))
}

pub unsafe fn rootshell_socket_connect_host(fd: i32, host: *const u8, host_len: i32, port: u16) -> i32 {
    // SAFETY: the caller's string.
    let host = unsafe { text(host, host_len) };
    if let Ok(Handle::Udp(u, _)) = handle(fd) {
        return match u.connect((host, port)) { Ok(()) => 0, Err(e) => errno_of(&e) };
    }
    if !matches!(lock().get(&fd).map(|s| &s.entry), Some(Entry::Tcp(_))) {
        return EINVAL;
    }
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect(),
        // In iSH the iPhone's DNS may still point at the iPhone itself after
        // pairing: then siboot X asks the servers it had (pairing/dnssd.rs).
        #[cfg(feature = "ish")]
        Err(_) => {
            let found = crate::pairing::dnssd::resolve(host);
            if found.is_empty() {
                return ENOENT;
            }
            found.into_iter().map(|ip| SocketAddr::from((ip, port))).collect()
        }
        #[cfg(not(feature = "ish"))]
        Err(_) => return ENOENT,
    };
    let mut last = ECONNREFUSED;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                unblocked(&stream);
                if let Some(s) = lock().get_mut(&fd) {
                    s.entry = Entry::Stream(Arc::new(stream));
                }
                return 0;
            }
            Err(e) => last = errno_of(&e),
        }
    }
    last
}

/// rootshell's TLS is Network.framework's: not here.
#[cfg(not(feature = "ish"))]
pub unsafe fn rootshell_socket_tls_connect_host(_fd: i32, _host: *const u8, _len: i32, _port: u16) -> i32 {
    ENOSYS
}

/// In iSH: TCP, then rustls over it (`tls.rs`), the handshake done here as
/// rootshell's is done before its call returns.
#[cfg(feature = "ish")]
pub unsafe fn rootshell_socket_tls_connect_host(fd: i32, host: *const u8, host_len: i32, port: u16) -> i32 {
    // SAFETY: the caller's string.
    let code = unsafe { rootshell_socket_connect_host(fd, host, host_len, port) };
    if code != 0 {
        return code;
    }
    // SAFETY: as above.
    let host = unsafe { text(host, host_len) };
    // The number stays taken meanwhile (a TCP socket not connected): closed
    // during the handshake, the TLS stream is dropped instead of kept.
    let taken = lock().get_mut(&fd).map(|s| std::mem::replace(&mut s.entry, Entry::Tcp(0)));
    let stream = match taken {
        Some(Entry::Stream(s)) => match Arc::try_unwrap(s) {
            Ok(s) => s,
            Err(shared) => match shared.try_clone() {
                Ok(s) => s,
                Err(e) => return errno_of(&e),
            },
        },
        _ => return EBADF,
    };
    use std::os::fd::AsRawFd;
    let raw = stream.as_raw_fd();
    match super::tls::connect(host, stream) {
        Ok(tls) => {
            match lock().get_mut(&fd) {
                Some(s) => {
                    s.entry = Entry::Tls(tls, raw);
                    s.timeout = None;
                }
                None => {
                    super::tls::close(&tls);
                    return EBADF;
                }
            }
            0
        }
        Err(e) => {
            crate::logf!("tls: {host}: {e}");
            EIO
        }
    }
}

pub unsafe fn rootshell_socket_send(fd: i32, buf: *const u8, len: i32, sent: *mut u32) -> i32 {
    // SAFETY: the caller's buffer.
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    match handle(fd) {
        Ok(Handle::Stream(s, _)) => match send_stream(&s, data) {
            Ok(()) => {
                // SAFETY: the caller's out-parameter.
                unsafe { *sent = len as u32 };
                0
            }
            Err(_) => EIO,
        },
        #[cfg(feature = "ish")]
        Ok(Handle::Tls(t, _)) => match super::tls::write_all(&t, data) {
            Ok(()) => {
                // SAFETY: the caller's out-parameter.
                unsafe { *sent = len as u32 };
                0
            }
            Err(_) => EIO,
        },
        Ok(Handle::Udp(u, _)) => match u.send(data) {
            Ok(n) => {
                // SAFETY: as above.
                unsafe { *sent = n as u32 };
                0
            }
            Err(e) => errno_of(&e),
        },
        Ok(_) => EINVAL,
        Err(e) => e,
    }
}

#[cfg(feature = "ish")]
fn send_stream(s: &TcpStream, data: &[u8]) -> std::io::Result<()> {
    write_bounded(s, data)
}

#[cfg(not(feature = "ish"))]
fn send_stream(s: &TcpStream, data: &[u8]) -> std::io::Result<()> {
    let mut s = s;
    s.write_all(data)
}

/// What a send without waiting did: Ok(Some(n)) for `n` bytes taken (a TLS
/// stream's are all taken, `write_bounded`), Ok(None) when the socket has
/// no room now.
#[cfg(feature = "ish")]
pub fn try_send(fd: i32, data: &[u8]) -> Result<Option<usize>, i32> {
    use std::io::ErrorKind as K;
    match handle(fd)? {
        Handle::Stream(s, _) => loop {
            return match (&*s).write(data) {
                Ok(0) if !data.is_empty() => Err(EPIPE),
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == K::WouldBlock => Ok(None),
                Err(e) if e.kind() == K::Interrupted => continue,
                Err(e) if matches!(e.kind(), K::BrokenPipe | K::ConnectionReset | K::ConnectionAborted) => Err(EPIPE),
                Err(_) => Err(EIO),
            };
        },
        Handle::Tls(t, _) => super::tls::write_all(&t, data).map(|()| Some(data.len())).map_err(|_| EIO),
        Handle::Udp(u, _) => u.send(data).map(Some).map_err(|e| errno_of(&e)),
        Handle::Listener(_) => Err(EINVAL),
    }
}

/// One receive of what is there already, without waiting (the runtime's
/// poll said there is something): Ok(0) the end, EAGAIN nothing after all.
#[cfg(feature = "ish")]
pub fn recv_now(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    use std::io::ErrorKind as K;
    let result = match handle(fd)? {
        Handle::Stream(s, _) => (&*s).read(buf),
        Handle::Udp(u, _) => readable(&*u, Some(Duration::ZERO)).and_then(|()| u.recv(buf)),
        Handle::Tls(t, _) => super::tls::read(&t, buf, Some(Duration::ZERO)),
        Handle::Listener(_) => return Err(EINVAL),
    };
    match result {
        Ok(n) => Ok(n),
        Err(e) if matches!(e.kind(), K::ConnectionReset | K::ConnectionAborted) => Ok(0),
        Err(e) => Err(errno_of(&e)),
    }
}

pub unsafe fn rootshell_socket_recv(fd: i32, buf: *mut u8, len: i32, got: *mut u32) -> i32 {
    // SAFETY: the caller's buffer.
    let buf = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    let result = match handle(fd) {
        Ok(Handle::Stream(s, timeout)) => {
            set_limit(&*s, timeout);
            readable(&*s, timeout).and_then(|()| (&*s).read(buf))
        }
        Ok(Handle::Udp(u, timeout)) => {
            set_limit_udp(&u, timeout);
            readable(&*u, timeout).and_then(|()| u.recv(buf))
        }
        #[cfg(feature = "ish")]
        Ok(Handle::Tls(t, timeout)) => super::tls::read(&t, buf, timeout),
        Ok(Handle::Listener(_)) => return EINVAL,
        Err(e) => return e,
    };
    match result {
        // rootshell's 64 KB answer slot: a receive this big fails.
        Ok(n) if n > 48 * 1024 => EINVAL,
        Ok(n) => {
            // SAFETY: the caller's out-parameter.
            unsafe { *got = n as u32 };
            0
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            // SAFETY: as above.
            unsafe { *got = 0 };
            0
        }
        Err(e) => errno_of(&e),
    }
}

pub unsafe fn rootshell_socket_set_recv_timeout(fd: i32, timeout_ms: u32) -> i32 {
    match lock().get_mut(&fd) {
        Some(s) => {
            s.timeout = (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms.into()));
            0
        }
        None => EBADF,
    }
}

static MULTICAST: AtomicUsize = AtomicUsize::new(0);

/// How many datagrams went to the mDNS group (and were dropped).
#[cfg(all(test, not(feature = "ish")))]
pub fn multicast_sent() -> usize {
    MULTICAST.load(Ordering::SeqCst)
}

pub unsafe fn rootshell_socket_sendto_host(fd: i32, buf: *const u8, len: i32, host: *const u8, host_len: i32,
                                           port: u16, sent: *mut u32) -> i32 {
    // SAFETY: the caller's string and buffer.
    let (host, data) = unsafe { (text(host, host_len), std::slice::from_raw_parts(buf, len as usize)) };
    let Ok(Handle::Udp(u, _)) = handle(fd) else { return EBADF };
    if host == "224.0.0.251" && (cfg!(test) || cfg!(not(feature = "ish"))) {
        MULTICAST.fetch_add(1, Ordering::SeqCst);
    } else if let Err(e) = u.send_to(data, (host, port)) {
        return errno_of(&e);
    }
    // SAFETY: the caller's out-parameter.
    unsafe { *sent = len as u32 };
    0
}

pub unsafe fn rootshell_socket_recvfrom(fd: i32, buf: *mut u8, len: i32, addr: *mut u8, addrlen_io: *mut i32,
                                        got: *mut u32) -> i32 {
    let Ok(Handle::Udp(u, timeout)) = handle(fd) else { return EBADF };
    set_limit_udp(&u, timeout);
    // SAFETY: the caller's buffer.
    let buf = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    match readable(&*u, timeout).and_then(|()| u.recv_from(buf)) {
        Ok((n, from)) => {
            // SAFETY: the caller's out-parameters, `addr` with 16 bytes room.
            unsafe {
                *got = n as u32;
                if let SocketAddr::V4(v4) = from {
                    *addr = super::AF_INET as u8;
                    std::ptr::copy_nonoverlapping(v4.port().to_be_bytes().as_ptr(), addr.add(2), 2);
                    std::ptr::copy_nonoverlapping(v4.ip().octets().as_ptr(), addr.add(4), 4);
                    *addrlen_io = 16;
                } else {
                    *addrlen_io = 0;
                }
            }
            0
        }
        Err(e) => errno_of(&e),
    }
}

pub unsafe fn rootshell_socket_close(fd: i32) -> i32 {
    match lock().remove(&fd) {
        Some(Socket { entry: Entry::Stream(s), .. }) => {
            let _ = s.shutdown(std::net::Shutdown::Both);
            0
        }
        #[cfg(feature = "ish")]
        Some(Socket { entry: Entry::Tls(t, _), .. }) => {
            super::tls::close(&t);
            0
        }
        Some(_) => 0,
        None => EBADF,
    }
}

/// No Bonjour here: nothing found.
pub unsafe fn rootshell_socket_bonjour_lookup(_kind: *const u8, _kind_len: i32, _timeout_ms: u32, _out: *mut u8,
                                              _out_max: i32, _out_len: *mut u32) -> i32 {
    ETIMEDOUT
}

/// Where a connection taken by a listener came from (IPv4), or None: the
/// iPhone that paired connects from its Wi-Fi address, which tells another
/// iPhone (Tools › Devices) from this one.
#[cfg(not(target_arch = "wasm32"))]
pub fn peer_address(fd: i32) -> Option<[u8; 4]> {
    let table = lock();
    let Some(Socket { entry: Entry::Stream(st), .. }) = table.get(&fd) else { return None };
    match st.peer_addr().ok()? {
        SocketAddr::V4(v4) => Some(v4.ip().octets()),
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map(|a| a.octets()),
    }
}

/// The address this device sends from toward `ip` (a connected UDP
/// socket's own address; nothing is sent): in iSH, the iPhone's Wi-Fi
/// address toward a network on Wi-Fi, which a program can't read from
/// `ifconfig` there.
#[cfg(feature = "ish")]
pub fn local_address_toward(ip: [u8; 4], port: u16) -> Option<[u8; 4]> {
    let u = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    u.connect((Ipv4Addr::from(ip), port)).ok()?;
    match u.local_addr().ok()? {
        SocketAddr::V4(v4) if !v4.ip().is_unspecified() => Some(v4.ip().octets()),
        _ => None,
    }
}
