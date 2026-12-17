//! TLS for siboot X in iSH, which lends its programs none (rootshell lends
//! Network.framework's): rustls with RustCrypto's pure-Rust algorithms, no
//! assembly and no CPU features iSH's emulated x86 lacks. It trusts what the
//! Linux siboot X (isideload, ../minis) trusted: Mozilla's roots and Apple's
//! (gsa.apple.com chains to Apple Root CA), and the PEM certificates in
//! `~/.sibootx/extra-ca.pem` when there is one (a network that inspects TLS).
//!
//! The handshake is done when `connect` returns, as rootshell's is; reads
//! and writes are then the plain bytes, under the socket's receive time limit.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub type Shared = Arc<Mutex<StreamOwned<ClientConnection, TcpStream>>>;

const APPLE_ROOTS: [&[u8]; 2] = [include_bytes!("../../assets/certs/AppleRootCA.cer"),
                                 include_bytes!("../../assets/certs/AppleRootCAG3.cer")];

/// How long the handshake may take: iSH emulates every instruction of it.
const HANDSHAKE: Duration = Duration::from_secs(60);

fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        for der in APPLE_ROOTS {
            let _ = roots.add(CertificateDer::from(der.to_vec()));
        }
        let extra = crate::state::path("extra-ca.pem");
        if let Ok(certs) = CertificateDer::pem_file_iter(&extra) {
            let added = certs.flatten().filter(|c| roots.add(c.clone()).is_ok()).count();
            crate::logf!("tls: {added} certificate(s) trusted from extra-ca.pem");
        }
        let provider = Arc::new(rustls_rustcrypto::provider());
        Arc::new(ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
            .expect("rustls-rustcrypto has TLS 1.2 and 1.3").with_root_certificates(roots).with_no_client_auth())
    }).clone()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// TLS to `host` over `stream` (one that doesn't block: native.rs
/// `unblocked`), handshake done within `HANDSHAKE`. Each wait is poll's, as
/// iSH can't put a time limit on a socket: a server that stops answering
/// ends the handshake instead of holding up siboot X's one thread.
pub fn connect(host: &str, stream: TcpStream) -> Result<Shared, String> {
    use std::io::ErrorKind as K;
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(config(), name).map_err(|e| e.to_string())?;
    let _ = stream.set_nonblocking(true);
    let mut sock = stream;
    let deadline = std::time::Instant::now() + HANDSHAKE;
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    while conn.is_handshaking() {
        if left().is_zero() {
            return Err("the TLS handshake took too long".into());
        }
        if conn.wants_write() {
            flush_tls(&mut conn, &mut sock, left()).map_err(|e| e.to_string())?;
            continue;
        }
        super::native::readable(&sock, Some(left())).map_err(|e| e.to_string())?;
        match conn.read_tls(&mut sock) {
            Ok(0) => return Err("the server closed the connection during the TLS handshake".into()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), K::WouldBlock | K::Interrupted) => continue,
            Err(e) => return Err(e.to_string()),
        }
        if let Err(e) = conn.process_new_packets() {
            let _ = flush_tls(&mut conn, &mut sock, Duration::from_secs(1));
            return Err(e.to_string());
        }
    }
    flush_tls(&mut conn, &mut sock, left().max(Duration::from_secs(1))).map_err(|e| e.to_string())?;
    Ok(Arc::new(Mutex::new(StreamOwned::new(conn, sock))))
}

/// What rustls has to send, sent: a wait in poll while the socket takes
/// nothing, `limit` without progress at most.
fn flush_tls(conn: &mut ClientConnection, sock: &mut TcpStream, limit: Duration) -> std::io::Result<()> {
    use std::io::ErrorKind as K;
    let mut since = std::time::Instant::now();
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) => return Err(K::WriteZero.into()),
            Ok(_) => since = std::time::Instant::now(),
            Err(e) if e.kind() == K::Interrupted => {}
            Err(e) if e.kind() == K::WouldBlock => {
                let left = limit.saturating_sub(since.elapsed());
                if left.is_zero() || !super::native::writable(&*sock, left)? {
                    return Err(K::TimedOut.into());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `data` encrypted and sent, `SEND_STALL` without progress at most.
pub fn write_all(t: &Shared, data: &[u8]) -> std::io::Result<()> {
    let mut guard = lock(t);
    let tls = &mut *guard;
    let mut data = data;
    // rustls keeps a limited buffer: what it doesn't take now goes once
    // what it has is sent.
    while !data.is_empty() {
        let n = tls.conn.writer().write(data)?;
        data = &data[n..];
        flush_tls(&mut tls.conn, &mut tls.sock, super::native::SEND_STALL)?;
    }
    Ok(())
}

/// Whether rustls holds decrypted bytes not read yet (the runtime's poll
/// would wait on the socket for nothing). A stream in use elsewhere counts
/// as ready: the read that follows says.
pub fn has_plain(t: &Shared) -> bool {
    match t.try_lock() {
        Ok(mut tls) => tls.conn.process_new_packets().map(|io| io.plaintext_bytes_to_read() > 0).unwrap_or(true),
        Err(_) => true,
    }
}

/// One read of plain bytes: Ok(0) at the end, WouldBlock once `timeout`
/// passed with nothing. A peer that closes without TLS's goodbye is an end
/// too (many servers do). What rustls has already decrypted comes first;
/// only then does it wait on the socket, with `poll` (native.rs `readable`:
/// iSH can't put a time limit on the socket itself).
pub fn read(t: &Shared, buf: &mut [u8], timeout: Option<Duration>) -> std::io::Result<usize> {
    use std::io::ErrorKind as K;
    let mut guard = lock(t);
    let tls = &mut *guard;
    let deadline = timeout.map(|t| std::time::Instant::now() + t);
    loop {
        match tls.conn.reader().read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == K::UnexpectedEof => return Ok(0),
            Err(e) if e.kind() == K::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let left = deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()));
        super::native::readable(&tls.sock, left)?;
        match tls.conn.read_tls(&mut tls.sock) {
            Ok(0) => return Ok(0),
            Ok(_) => {}
            Err(e) if e.kind() == K::Interrupted => continue,
            Err(e) if matches!(e.kind(), K::WouldBlock | K::TimedOut) => return Err(K::WouldBlock.into()),
            Err(e) => return Err(e),
        }
        if let Err(e) = tls.conn.process_new_packets() {
            // Tell the server why, as rustls's own stream does.
            let _ = flush_tls(&mut tls.conn, &mut tls.sock, Duration::from_secs(1));
            return Err(std::io::Error::new(K::InvalidData, e));
        }
        if tls.conn.wants_write() {
            flush_tls(&mut tls.conn, &mut tls.sock, super::native::SEND_STALL)?;
        }
    }
}

pub fn close(t: &Shared) {
    let mut guard = lock(t);
    let tls = &mut *guard;
    tls.conn.send_close_notify();
    let _ = flush_tls(&mut tls.conn, &mut tls.sock, Duration::from_millis(500));
    let _ = tls.sock.shutdown(std::net::Shutdown::Both);
}
