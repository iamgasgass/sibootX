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

/// TLS to `host` over `stream`, handshake done.
pub fn connect(host: &str, stream: TcpStream) -> Result<Shared, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(config(), name).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE));
    let _ = stream.set_write_timeout(Some(HANDSHAKE));
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| e.to_string())?;
    }
    let _ = tls.sock.set_write_timeout(None);
    Ok(Arc::new(Mutex::new(tls)))
}

pub fn write_all(t: &Shared, data: &[u8]) -> std::io::Result<()> {
    let mut tls = lock(t);
    tls.write_all(data)?;
    tls.flush()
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
            let _ = tls.conn.write_tls(&mut tls.sock);
            return Err(std::io::Error::new(K::InvalidData, e));
        }
        while tls.conn.wants_write() {
            tls.conn.write_tls(&mut tls.sock)?;
        }
    }
}

pub fn close(t: &Shared) {
    let mut guard = lock(t);
    let tls = &mut *guard;
    tls.conn.send_close_notify();
    let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(1)));
    while tls.conn.wants_write() {
        if tls.conn.write_tls(&mut tls.sock).is_err() {
            break;
        }
    }
    let _ = tls.sock.shutdown(std::net::Shutdown::Both);
}
