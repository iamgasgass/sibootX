//! The lockdown route, for an imported pairing file that holds a lockdown
//! record (jitterbugpair, idevice_pair's "Lockdown", pymobiledevice3,
//! idevicepair: pairing/imported.rs): lockdownd at 10.7.0.1:62078 through the
//! loopback, a session in TLS with the record's host certificate, then
//! CoreDeviceProxy, whose stream carries the same CDTunnel the RemotePairing
//! route opens (session.rs). siboot 2.4.0's device/lockdown.py, as iLoader X's
//! CoreDeviceProxy route (DeviceConnection.connectCoreDeviceProxy,
//! LockdownHeartbeat), on jkcoxson/idevice's lockdown, core_device_proxy and
//! heartbeat (MIT).
//!
//! TLS is rustls with RustCrypto's algorithms (as iSH's own TLS,
//! rootshell/tls.rs), driven here through memory over siboot X's own sockets,
//! so it runs the same in iSH and in rootshell, whose TLS can't present a
//! client certificate. lockdownd's certificate is not checked, as every tool
//! does (pymobiledevice3's CERT_NONE): the file's host certificate is what
//! lockdownd checks.
//!
//! * lockdownd sees siboot X as a host on the network, as it sees everything
//!   the loopback hands back, and closes what such a host starts while nobody
//!   answers its heartbeat (a Marco about every 10 s, each answered with a
//!   Polo): CoreDeviceProxy hangs up right after TLS, and an open tunnel
//!   closes 6-9 s after its heartbeat stops. iOS keeps one heartbeat per
//!   pairing and a new one closes what was opened under the one before, so
//!   tunnels share one (`acquire`), and JIT starts no second one over RSD on
//!   this route (jit.rs).
//! * From iOS 26.4 on, lockdownd hangs up at the first request on a connection
//!   that comes through a loopback VPN, however good the pairing: HungUp. A
//!   RemotePairing file is what works there.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use plist::{Dictionary, Value};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::net::{OwnedReadHalf, OwnedWriteHalf, TcpStream};
use crate::{logf, rt};

pub const PORT: u16 = 62078;
pub const CORE_DEVICE_PROXY: &str = "com.apple.internal.devicecompute.CoreDeviceProxy";
pub const HEARTBEAT: &str = "com.apple.mobile.heartbeat";
pub const LABEL: &str = "sibootx";
/// A Marco comes about every 10 s: none for this long, and the heartbeat ended.
const MARCO_WAIT: Duration = Duration::from_secs(45);
/// How long a connection, a TLS handshake (iSH emulates every instruction of
/// its RSA signature) and an answer may take.
const DIAL_WAIT: Duration = Duration::from_secs(10);
const HANDSHAKE_WAIT: Duration = Duration::from_secs(60);
const ANSWER_WAIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockdownError {
    /// lockdownd doesn't know the record: made for another iPhone, or this
    /// one was erased or its computers' trust reset since (InvalidHostID).
    NotPaired(String),
    /// lockdownd closed the connection at its first request, as iOS 26.4 and
    /// later do through the loopback.
    HungUp(String),
    /// Nothing listens on lockdownd's port: on mobile data alone, iOS refuses
    /// every connection the loopback carries.
    Refused(String),
    /// Nothing came back in time: the loopback isn't carrying it.
    Silent(String),
    Other(String),
}

impl std::fmt::Display for LockdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockdownError::NotPaired(w) | LockdownError::HungUp(w) | LockdownError::Refused(w)
            | LockdownError::Silent(w) | LockdownError::Other(w) => f.write_str(w),
        }
    }
}

fn other(e: impl std::fmt::Display) -> LockdownError {
    LockdownError::Other(e.to_string())
}

// --- TLS as lockdownd speaks it ----------------------------------------------------------

/// A certificate or key of the record as bytes (some tools write a string).
fn pem(record: &Dictionary, key: &str) -> Result<Vec<u8>, LockdownError> {
    match record.get(key) {
        Some(Value::Data(v)) if !v.is_empty() => Ok(v.clone()),
        Some(Value::String(v)) if !v.is_empty() => Ok(v.as_bytes().to_vec()),
        _ => Err(other("the pairing file's lockdown record is incomplete")),
    }
}

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(rustls_rustcrypto::provider())).clone()
}

/// lockdownd's certificate, taken as it is: lockdownd checks ours. Its
/// handshake signature is still checked when its certificate can be read
/// (one that can't, as an older tool may have made it, is taken as OpenSSL
/// takes it with CERT_NONE).
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

fn taken(r: Result<HandshakeSignatureValid, rustls::Error>) -> Result<HandshakeSignatureValid, rustls::Error> {
    match r {
        Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature)) => r,
        Err(rustls::Error::InvalidCertificate(_)) => Ok(HandshakeSignatureValid::assertion()),
        r => r,
    }
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8],
                          _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
                              -> Result<HandshakeSignatureValid, rustls::Error> {
        taken(rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
                              -> Result<HandshakeSignatureValid, rustls::Error> {
        taken(rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The record's host key: PEM (PKCS#1 "RSA PRIVATE KEY", PKCS#8, SEC1), or
/// DER as some tools keep it.
fn host_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, LockdownError> {
    if let Ok(k) = PrivateKeyDer::from_pem_slice(bytes) {
        return Ok(k);
    }
    if bytes.first() == Some(&0x30) {
        let p = provider();
        for k in [PrivateKeyDer::Pkcs8(bytes.to_vec().into()), PrivateKeyDer::Pkcs1(bytes.to_vec().into())] {
            if p.key_provider.load_private_key(k.clone_key()).is_ok() {
                return Ok(k);
            }
        }
    }
    Err(other("the pairing file's host key can't be read"))
}

fn host_certificate(bytes: &[u8]) -> Result<CertificateDer<'static>, LockdownError> {
    if let Ok(c) = CertificateDer::from_pem_slice(bytes) {
        return Ok(c);
    }
    if bytes.first() == Some(&0x30) {
        return Ok(CertificateDer::from(bytes.to_vec()));
    }
    Err(other("the pairing file's host certificate can't be read"))
}

/// The TLS client for a record: its host certificate and key, every suite
/// RustCrypto has (TLS 1.2 and 1.3), lockdownd's certificate not checked.
/// One per pairing, kept: a session it resumed skips the host key's
/// signature, which iSH emulates slowly.
pub fn config(record: &Dictionary) -> Result<Arc<ClientConfig>, LockdownError> {
    static CONFIGS: OnceLock<Mutex<HashMap<Vec<u8>, Arc<ClientConfig>>>> = OnceLock::new();
    let cert = pem(record, "HostCertificate")?;
    let key = pem(record, "HostPrivateKey")?;
    let mut id = cert.clone();
    id.extend_from_slice(&key);
    let configs = CONFIGS.get_or_init(Default::default);
    if let Some(c) = configs.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
        return Ok(c.clone());
    }
    let p = provider();
    let built = ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions()
        .map_err(other)?
        .dangerous().with_custom_certificate_verifier(Arc::new(AnyCertificate(p)))
        .with_client_auth_cert(vec![host_certificate(&cert)?], host_key(&key)?)
        .map_err(|e| other(format!("the pairing file's host certificate can't be used ({e})")))?;
    let built = Arc::new(built);
    configs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, built.clone());
    Ok(built)
}

fn tls_error(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

fn closed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the connection closed")
}

/// TLS through memory: what rustls made to send, sent; what came, given to
/// it. Shared by a stream's reader and writer (the tunnel reads and writes at
/// once), under one lock; bytes leave in the order TLS made them, since they
/// are taken and sent under the sending side's lock.
pub struct Tls {
    conn: Mutex<ClientConnection>,
    /// What came and isn't read yet. rustls keeps 16 KB of it at most, and takes nothing more while it holds that.
    plain: Mutex<Vec<u8>>,
    out: AsyncMutex<OwnedWriteHalf>,
}

impl Tls {
    fn lock(&self) -> std::sync::MutexGuard<'_, ClientConnection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sends what TLS has to send.
    async fn flush(&self) -> std::io::Result<()> {
        let mut out = self.out.lock().await;
        let mut data = Vec::new();
        {
            let mut c = self.lock();
            while c.wants_write() {
                c.write_tls(&mut data)?;
            }
        }
        if !data.is_empty() {
            out.write_all(&data).await?;
        }
        Ok(())
    }

    /// Gives TLS what came, all of it, and keeps what it decrypts (`plain`);
    /// Err when it's not TLS lockdownd sent. Whether TLS has something of its
    /// own to send for it: the writer's data, if any, is the writer's to send,
    /// so a reader never waits for one the iPhone isn't reading from yet.
    fn feed(&self, mut data: &[u8]) -> std::io::Result<bool> {
        let mut c = self.lock();
        let writing = c.wants_write();
        while !data.is_empty() {
            if c.read_tls(&mut data)? == 0 {
                break; // after TLS's goodbye nothing more is taken
            }
            let came = c.process_new_packets().map_err(tls_error)?.plaintext_bytes_to_read();
            if came > 0 {
                let mut plain = self.plain.lock().unwrap_or_else(|e| e.into_inner());
                let had = plain.len();
                plain.resize(had + came, 0);
                c.reader().read_exact(&mut plain[had..])?;
            }
        }
        Ok(!writing && c.wants_write())
    }

    /// What came since the last time, if anything did.
    fn taken(&self) -> Option<Vec<u8>> {
        let mut plain = self.plain.lock().unwrap_or_else(|e| e.into_inner());
        (!plain.is_empty()).then(|| std::mem::take(&mut *plain))
    }
}

/// The reading side of a stream: plain, or TLS.
pub enum Reader {
    Plain(OwnedReadHalf),
    Tls(Arc<Tls>, OwnedReadHalf),
}

/// The writing side.
pub enum Writer {
    Plain(OwnedWriteHalf),
    Tls(Arc<Tls>),
}

impl Reader {
    /// The next bytes; Err once the stream ended.
    pub async fn read(&mut self) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; 64 * 1024];
        match self {
            Reader::Plain(sock) => {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    return Err(closed());
                }
                buf.truncate(n);
                Ok(buf)
            }
            Reader::Tls(tls, sock) => loop {
                if let Some(plain) = tls.taken() {
                    return Ok(plain);
                }
                // Nothing left to read: TLS said goodbye (Ok(0)), or more is to come.
                match tls.lock().reader().read(&mut [0u8; 1]) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Ok(_) => return Err(closed()),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(closed()),
                    Err(e) => return Err(e),
                }
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    return Err(closed());
                }
                if tls.feed(&buf[..n])? {
                    tls.flush().await?;
                }
            },
        }
    }
}

impl Writer {
    pub async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Writer::Plain(sock) => sock.write_all(data).await,
            Writer::Tls(tls) => {
                // rustls keeps 64 KB of what goes: what it doesn't take now goes once what it has is sent.
                let mut data = data;
                while !data.is_empty() {
                    let n = tls.lock().writer().write(data)?;
                    data = &data[n..];
                    tls.flush().await?;
                }
                Ok(())
            }
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Writer::Tls(_))
    }
}

/// TLS on a connected socket's halves, its handshake done.
pub async fn handshake(mut sock: OwnedReadHalf, out: OwnedWriteHalf, config: Arc<ClientConfig>)
                       -> std::io::Result<(Reader, Writer)> {
    let name = ServerName::IpAddress(std::net::Ipv4Addr::new(10, 7, 0, 1).into());
    let tls = Arc::new(Tls { conn: Mutex::new(ClientConnection::new(config, name).map_err(tls_error)?),
                             plain: Mutex::new(Vec::new()), out: AsyncMutex::new(out) });
    let mut buf = vec![0u8; 16 * 1024];
    let done = async {
        loop {
            tls.flush().await?;
            if !tls.lock().is_handshaking() {
                return Ok::<(), std::io::Error>(());
            }
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                return Err(closed());
            }
            tls.feed(&buf[..n])?;
        }
    };
    match rt::time::timeout(HANDSHAKE_WAIT, done).await {
        Ok(r) => r?,
        Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no TLS answer")),
    }
    Ok((Reader::Tls(tls.clone(), sock), Writer::Tls(tls)))
}

// --- lockdown's frames ---------------------------------------------------------------------

/// A connection in lockdown's frames (a u32 BE length, then an XML plist),
/// in TLS once `tls` was called.
pub struct Conn {
    reader: Reader,
    writer: Writer,
    got: Vec<u8>,
}

impl Conn {
    pub fn new(sock: TcpStream) -> Conn {
        let (r, w) = sock.into_split();
        Conn { reader: Reader::Plain(r), writer: Writer::Plain(w), got: Vec::new() }
    }

    pub async fn dial(host: &str, port: u16) -> Result<Conn, LockdownError> {
        match rt::time::timeout(DIAL_WAIT, TcpStream::connect(host, port)).await {
            Ok(Ok(s)) => Ok(Conn::new(s)),
            Ok(Err(e)) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => {
                Err(LockdownError::Refused(format!("{host}:{port} refused the connection")))
            }
            Ok(Err(e)) => Err(LockdownError::Silent(format!("{host}:{port}: {e}"))),
            Err(_) => Err(LockdownError::Silent(format!("{host}:{port} didn't answer"))),
        }
    }

    /// Starts TLS (StartSession's EnableSessionSSL, a service's EnableServiceSSL).
    pub async fn tls(self, config: Arc<ClientConfig>) -> Result<Conn, LockdownError> {
        let (Reader::Plain(r), Writer::Plain(w)) = (self.reader, self.writer) else {
            return Err(other("TLS was started twice"));
        };
        let (reader, writer) = handshake(r, w, config).await
            .map_err(|e| other(format!("TLS with lockdownd: {e}")))?;
        Ok(Conn { reader, writer, got: self.got })
    }

    pub fn into_parts(self) -> (Reader, Writer) {
        (self.reader, self.writer)
    }

    pub async fn send(&mut self, value: &Dictionary) -> std::io::Result<()> {
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &Value::Dictionary(value.clone())).map_err(tls_error)?;
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        self.writer.write(&frame).await
    }

    async fn exact(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        while self.got.len() < n {
            let more = self.reader.read().await?;
            self.got.extend_from_slice(&more);
        }
        let rest = self.got.split_off(n);
        Ok(std::mem::replace(&mut self.got, rest))
    }

    pub async fn recv(&mut self) -> std::io::Result<Dictionary> {
        let head = self.exact(4).await?;
        let n = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if n == 0 || n > 16 << 20 {
            return Err(tls_error(format!("bad plist length {n}")));
        }
        let body = self.exact(n).await?;
        plist::from_bytes::<Value>(&body).map_err(tls_error)?.into_dictionary()
            .ok_or_else(|| tls_error("lockdownd answered with a non-dictionary"))
    }

    pub async fn request(&mut self, value: &Dictionary) -> std::io::Result<Dictionary> {
        self.send(value).await?;
        match rt::time::timeout(ANSWER_WAIT, self.recv()).await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "lockdownd didn't answer")),
        }
    }
}

fn dict(pairs: &[(&str, Value)]) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), v.clone());
    }
    d
}

fn text<'a>(d: &'a Dictionary, k: &str) -> Option<&'a str> {
    d.get(k).and_then(Value::as_string)
}

/// Whether an error is the other end closing (lockdownd hanging up).
fn hung_up(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe)
}

/// A lockdown session with a pairing file's lockdown record (`record`).
pub struct Client {
    conn: Conn,
    pub host: String,
    pub record: Dictionary,
    config: Arc<ClientConfig>,
}

/// Whether lockdownd is what listens at `host`:`port`: it says so to anyone.
pub async fn query_type(host: &str, port: u16) -> Result<(), LockdownError> {
    let mut conn = Conn::dial(host, port).await?;
    ask_type(&mut conn, host, port).await
}

async fn ask_type(conn: &mut Conn, host: &str, port: u16) -> Result<(), LockdownError> {
    let kind = match conn.request(&dict(&[("Label", Value::String(LABEL.into())),
                                          ("Request", Value::String("QueryType".into()))])).await {
        Ok(k) => k,
        Err(e) if hung_up(&e) => return Err(LockdownError::HungUp(format!("lockdownd hung up at the first request ({e})"))),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(LockdownError::Silent("lockdownd didn't answer".into())),
        Err(e) => return Err(other(format!("lockdownd: {e}"))),
    };
    if text(&kind, "Type") != Some("com.apple.mobile.lockdown") {
        return Err(other(format!("{host}:{port} isn't lockdownd ({:?})", kind.get("Type"))));
    }
    Ok(())
}

impl Client {
    pub async fn open(host: &str, port: u16, record: &Dictionary) -> Result<Client, LockdownError> {
        let config = config(record)?;
        let mut conn = Conn::dial(host, port).await?;
        ask_type(&mut conn, host, port).await?;
        let mut start = dict(&[("Label", Value::String(LABEL.into())), ("Request", Value::String("StartSession".into()))]);
        for k in ["HostID", "SystemBUID"] {
            if let Some(v) = record.get(k) {
                start.insert(k.into(), v.clone());
            }
        }
        let reply = match conn.request(&start).await {
            Ok(r) => r,
            Err(e) if hung_up(&e) => return Err(LockdownError::HungUp(format!("lockdownd hung up at StartSession ({e})"))),
            Err(e) => return Err(other(format!("lockdownd: {e}"))),
        };
        match text(&reply, "Error") {
            Some("InvalidHostID") => {
                return Err(LockdownError::NotPaired("this iPhone doesn't know the pairing file (InvalidHostID)".into()));
            }
            Some(e) => return Err(other(format!("lockdownd refused the session: {e}"))),
            None => {}
        }
        if reply.get("EnableSessionSSL").and_then(Value::as_boolean) == Some(true) {
            conn = conn.tls(config.clone()).await?;
        }
        Ok(Client { conn, host: host.to_string(), record: record.clone(), config })
    }

    /// (port, in TLS) for the service `name`.
    pub async fn start_service(&mut self, name: &str) -> Result<(u16, bool), LockdownError> {
        let reply = self.conn.request(&dict(&[("Label", Value::String(LABEL.into())),
                                              ("Request", Value::String("StartService".into())),
                                              ("Service", Value::String(name.into()))])).await
            .map_err(|e| other(format!("lockdownd, starting {name}: {e}")))?;
        if let Some(e) = reply.get("Error") {
            return Err(other(format!("lockdownd didn't start {name}: {}", e.as_string().unwrap_or("an error"))));
        }
        let port = reply.get("Port").and_then(Value::as_unsigned_integer)
            .and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
            .ok_or_else(|| other(format!("lockdownd started {name} without a port")))?;
        Ok((port, reply.get("EnableServiceSSL").and_then(Value::as_boolean) == Some(true)))
    }

    /// The service `name`, connected, in TLS when lockdownd says so.
    pub async fn dial_service(&mut self, name: &str) -> Result<Conn, LockdownError> {
        let (port, tls) = self.start_service(name).await?;
        let conn = Conn::dial(&self.host, port).await
            .map_err(|e| other(format!("{name} on port {port}: {e}")))?;
        if tls { conn.tls(self.config.clone()).await } else { Ok(conn) }
    }
}

// --- the heartbeat -------------------------------------------------------------------------

/// lockdownd's heartbeat for one pairing, answered by a task of its own: each
/// Marco gets a Polo, until `stop` or the iPhone goes to sleep.
pub struct Heartbeat {
    key: (String, String),
    users: AtomicUsize,
    answered: AtomicBool,
    ended: AtomicBool,
    stopping: AtomicBool,
    stop: tokio::sync::Notify,
    marco: tokio::sync::Notify,
}

impl Heartbeat {
    fn answering(&self) -> bool {
        self.answered.load(Ordering::Relaxed) && !self.ended.load(Ordering::Relaxed)
            && !self.stopping.load(Ordering::Relaxed)
    }

    fn start(mut conn: Conn, key: (String, String)) -> Arc<Heartbeat> {
        let beat = Arc::new(Heartbeat { key, users: AtomicUsize::new(1), answered: AtomicBool::new(false),
                                        ended: AtomicBool::new(false), stopping: AtomicBool::new(false),
                                        stop: tokio::sync::Notify::new(), marco: tokio::sync::Notify::new() });
        let b = beat.clone();
        rt::spawn(async move {
            let polo = dict(&[("Command", Value::String("Polo".into()))]);
            let why = loop {
                let got = tokio::select! {
                    biased;
                    _ = b.stop.notified() => break None,
                    got = rt::time::timeout(MARCO_WAIT, conn.recv()) => got,
                };
                let d = match got {
                    Ok(Ok(d)) => d,
                    Ok(Err(e)) => break Some(e.to_string()),
                    Err(_) => break Some(format!("no Marco for {} s", MARCO_WAIT.as_secs())),
                };
                if text(&d, "Command") == Some("SleepyTime") {
                    logf!("lockdown: the iPhone goes to sleep; its heartbeat ends");
                    break None;
                }
                if d.contains_key("Interval") || text(&d, "Command") == Some("Marco") {
                    if let Err(e) = conn.send(&polo).await {
                        break Some(e.to_string());
                    }
                    b.answered.store(true, Ordering::Relaxed);
                    b.marco.notify_waiters();
                }
            };
            if let Some(why) = why.filter(|_| !b.stopping.load(Ordering::Relaxed)) {
                logf!("lockdown: the heartbeat ended ({why}). iOS closes the tunnel within seconds without it; another \
                       app with this pairing file (SideStore, StikDebug) starting its own ends this one");
            }
            b.ended.store(true, Ordering::Relaxed);
            b.marco.notify_waiters();
        });
        beat
    }

    fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.stop.notify_one();
    }
}

type Beats = Mutex<HashMap<(String, String), Arc<Heartbeat>>>;

fn beats() -> &'static Beats {
    static BEATS: OnceLock<Beats> = OnceLock::new();
    BEATS.get_or_init(Default::default)
}

/// How many heartbeats are kept (tests).
#[cfg(test)]
pub fn beating() -> usize {
    beats().lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// The heartbeat a new tunnel opens under: the one answering this iPhone for
/// this pairing already, else a new one, once its first Marco is answered
/// (iOS sends one at once). None when it doesn't start: the tunnel is tried
/// without it, and says what fails then.
pub async fn acquire(client: &mut Client) -> Option<Arc<Heartbeat>> {
    let id = text(&client.record, "HostID").unwrap_or("").to_string();
    let key = (client.host.clone(), id);
    {
        let mut all = beats().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(beat) = all.get(&key) {
            if beat.answering() {
                beat.users.fetch_add(1, Ordering::Relaxed);
                logf!("lockdown: this tunnel opens under the heartbeat already answering");
                return Some(beat.clone());
            }
            beat.stop();
            all.remove(&key);
        }
    }
    let conn = match client.dial_service(HEARTBEAT).await {
        Ok(c) => c,
        Err(e) => {
            logf!("lockdown: the heartbeat didn't start ({e}); trying without it");
            return None;
        }
    };
    let beat = Heartbeat::start(conn, key.clone());
    beats().lock().unwrap_or_else(|e| e.into_inner()).insert(key, beat.clone());
    let first = async {
        while !beat.answered.load(Ordering::Relaxed) && !beat.ended.load(Ordering::Relaxed) {
            let waiting = beat.marco.notified();
            if beat.answered.load(Ordering::Relaxed) || beat.ended.load(Ordering::Relaxed) {
                break;
            }
            waiting.await;
        }
    };
    if rt::time::timeout(Duration::from_secs(5), first).await.is_err() || !beat.answered.load(Ordering::Relaxed) {
        logf!("lockdown: no Marco from the iPhone within 5 s; trying anyway");
    }
    Some(beat)
}

/// Lets go of a heartbeat from `acquire`: stopped with the last tunnel open
/// under it.
pub fn release(beat: Option<Arc<Heartbeat>>) {
    let Some(beat) = beat else { return };
    {
        let mut all = beats().lock().unwrap_or_else(|e| e.into_inner());
        if beat.users.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }
        if all.get(&beat.key).is_some_and(|b| Arc::ptr_eq(b, &beat)) {
            all.remove(&beat.key);
        }
    }
    beat.stop();
}

/// CoreDeviceProxy's stream, in TLS when lockdownd says so, and the
/// heartbeat it is open under (release it once the tunnel closes).
pub async fn core_device_proxy(host: &str, port: u16, record: &Dictionary)
                               -> Result<(Reader, Writer, Option<Arc<Heartbeat>>), LockdownError> {
    let mut client = Client::open(host, port, record).await?;
    let beat = acquire(&mut client).await;
    match client.dial_service(CORE_DEVICE_PROXY).await {
        Ok(conn) => {
            let (r, w) = conn.into_parts();
            Ok((r, w, beat))
        }
        Err(e) => {
            release(beat);
            Err(other(format!("CoreDeviceProxy closed the connection ({e}): nobody answered lockdownd's heartbeat, \
                               or another app with this pairing file took it")))
        }
    }
}

#[cfg(test)]
pub mod tests {
    //! A stand-in lockdownd: TLS with a device certificate, the client's
    //! certificate required (rustls's server, with RustCrypto), the
    //! heartbeat and CoreDeviceProxy, from a thread of its own on 127.0.0.1.

    use super::*;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::net::{TcpListener as StdListener, TcpStream as StdStream};

    /// A certificate and its key as PEM, made with the openssl command:
    /// (root cert, root key, host cert, host key, device cert, device key).
    pub struct Certs {
        pub root: Vec<u8>,
        pub host_cert: Vec<u8>,
        pub host_key: Vec<u8>,
        pub device_cert: Vec<u8>,
        pub device_key: Vec<u8>,
    }

    fn openssl(dir: &std::path::Path, args: &[&str]) {
        let ok = std::process::Command::new("openssl").args(args).current_dir(dir)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status()
            .map(|s| s.success()).unwrap_or(false);
        assert!(ok, "openssl {args:?}");
    }

    /// As a pairing makes them: a root, and the host's and the device's
    /// certificates signed by it, RSA 2048 (the host key as PKCS#1, as
    /// libimobiledevice writes it). None without the openssl command.
    pub fn certs() -> Option<Certs> {
        static MADE: OnceLock<Option<Vec<Vec<u8>>>> = OnceLock::new();
        let made = MADE.get_or_init(|| {
            if std::process::Command::new("openssl").arg("version").output().is_err() {
                return None;
            }
            let dir = std::env::temp_dir().join(format!("sibootx-lockdown-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem",
                            "-days", "3650", "-subj", "/CN=Root"]);
            for who in ["host", "device"] {
                openssl(&dir, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{who}.key"), "-out",
                                &format!("{who}.csr"), "-subj", &format!("/CN={who}")]);
                std::fs::write(dir.join("ext.cnf"), "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n\
                                                     extendedKeyUsage=serverAuth,clientAuth\n").unwrap();
                openssl(&dir, &["x509", "-req", "-in", &format!("{who}.csr"), "-CA", "root.pem", "-CAkey", "root.key",
                                "-CAcreateserial", "-out", &format!("{who}.pem"), "-days", "3650", "-extfile", "ext.cnf"]);
            }
            openssl(&dir, &["rsa", "-in", "host.key", "-out", "host.rsa", "-traditional"]);
            let read = |n: &str| std::fs::read(dir.join(n)).unwrap();
            Some(vec![read("root.pem"), read("host.pem"), read("host.rsa"), read("device.pem"), read("device.key")])
        });
        made.as_ref().map(|m| Certs { root: m[0].clone(), host_cert: m[1].clone(), host_key: m[2].clone(),
                                      device_cert: m[3].clone(), device_key: m[4].clone() })
    }

    /// A lockdown record with `certs`'s certificates.
    pub fn record(certs: &Certs, host_id: &str) -> Dictionary {
        dict(&[("HostCertificate", Value::Data(certs.host_cert.clone())),
               ("HostPrivateKey", Value::Data(certs.host_key.clone())),
               ("DeviceCertificate", Value::Data(certs.device_cert.clone())),
               ("RootCertificate", Value::Data(certs.root.clone())),
               ("HostID", Value::String(host_id.into())),
               ("SystemBUID", Value::String("A1B2C3D4-0000-1111-2222-333344445555".into()))])
    }

    /// What the stand-in does.
    #[derive(Clone, Default)]
    pub struct Behaviour {
        /// The HostID it knows; any other is InvalidHostID.
        pub host_id: String,
        /// Hangs up at the first request (iOS 26.4 and later).
        pub hang_up: bool,
        /// What CoreDeviceProxy answers the CDTunnel handshake with, then
        /// echoes; None: it hangs up after TLS.
        pub cdtunnel: Option<serde_json::Value>,
    }

    /// What it saw.
    #[derive(Default)]
    pub struct Seen {
        pub requests: Vec<String>,
        pub polos: usize,
        pub heartbeats: usize,
        pub proxies: usize,
        pub client_certs: usize,
    }

    fn server_config(certs: &Certs) -> Arc<ServerConfig> {
        let p = provider();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&certs.root).unwrap()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), p.clone()).build().unwrap();
        Arc::new(ServerConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![CertificateDer::from_pem_slice(&certs.device_cert).unwrap()],
                              PrivateKeyDer::from_pem_slice(&certs.device_key).unwrap()).unwrap())
    }

    fn write_frame(w: &mut impl Write, d: &Dictionary) -> std::io::Result<()> {
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &Value::Dictionary(d.clone())).unwrap();
        w.write_all(&(body.len() as u32).to_be_bytes())?;
        w.write_all(&body)?;
        w.flush()
    }

    fn read_frame(r: &mut impl Read) -> std::io::Result<Dictionary> {
        let mut head = [0u8; 4];
        r.read_exact(&mut head)?;
        let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
        r.read_exact(&mut body)?;
        plist::from_bytes::<Value>(&body).ok().and_then(Value::into_dictionary)
            .ok_or_else(|| std::io::Error::other("not a dictionary"))
    }

    fn served(config: &Arc<ServerConfig>, sock: StdStream, seen: &Arc<Mutex<Seen>>)
              -> std::io::Result<StreamOwned<ServerConnection, StdStream>> {
        let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), sock);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }
        if tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()) {
            seen.lock().unwrap().client_certs += 1;
        }
        Ok(tls)
    }

    /// Starts the stand-in: its port, and what it saw.
    pub fn start(certs: &Certs, behaviour: Behaviour) -> (u16, Arc<Mutex<Seen>>) {
        let config = server_config(certs);
        let main = StdListener::bind("127.0.0.1:0").unwrap();
        let port = main.local_addr().unwrap().port();
        let heart = StdListener::bind("127.0.0.1:0").unwrap();
        let proxy = StdListener::bind("127.0.0.1:0").unwrap();
        let (heart_port, proxy_port) = (heart.local_addr().unwrap().port(), proxy.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (c, s) = (config.clone(), seen.clone());
        std::thread::spawn(move || {
            for sock in heart.incoming().flatten() {
                s.lock().unwrap().heartbeats += 1;
                let (c, s) = (c.clone(), s.clone());
                std::thread::spawn(move || {
                    let Ok(mut tls) = served(&c, sock, &s) else { return };
                    for _ in 0..3 {
                        if write_frame(&mut tls, &dict(&[("Command", Value::String("Marco".into())),
                                                         ("Interval", Value::Integer(10.into()))])).is_err() {
                            return;
                        }
                        match read_frame(&mut tls) {
                            Ok(d) if d.get("Command").and_then(Value::as_string) == Some("Polo") => s.lock().unwrap().polos += 1,
                            _ => return,
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = read_frame(&mut tls);
                });
            }
        });
        let (c, s, b) = (config.clone(), seen.clone(), behaviour.clone());
        std::thread::spawn(move || {
            for sock in proxy.incoming().flatten() {
                s.lock().unwrap().proxies += 1;
                let (c, s, b) = (c.clone(), s.clone(), b.clone());
                std::thread::spawn(move || {
                    let Ok(mut tls) = served(&c, sock, &s) else { return };
                    let Some(answer) = b.cdtunnel else { return };
                    let mut head = [0u8; 10];
                    if tls.read_exact(&mut head).is_err() || &head[..8] != b"CDTunnel" {
                        return;
                    }
                    let mut req = vec![0u8; u16::from_be_bytes([head[8], head[9]]) as usize];
                    if tls.read_exact(&mut req).is_err() {
                        return;
                    }
                    let body = serde_json::to_vec(&answer).unwrap();
                    let mut frame = b"CDTunnel".to_vec();
                    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&body);
                    let _ = tls.write_all(&frame);
                    let _ = tls.flush();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = tls.read(&mut buf) {
                        if n == 0 || tls.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        let _ = tls.flush();
                    }
                });
            }
        });
        let s = seen.clone();
        std::thread::spawn(move || {
            for sock in main.incoming().flatten() {
                let (c, s, b) = (config.clone(), s.clone(), behaviour.clone());
                std::thread::spawn(move || {
                    let mut plain = sock;
                    let Ok(first) = read_frame(&mut plain) else { return };
                    s.lock().unwrap().requests.push(first.get("Request").and_then(Value::as_string).unwrap_or("").into());
                    if b.hang_up {
                        return;
                    }
                    let _ = write_frame(&mut plain, &dict(&[("Type", Value::String("com.apple.mobile.lockdown".into()))]));
                    let Ok(start) = read_frame(&mut plain) else { return };
                    s.lock().unwrap().requests.push(start.get("Request").and_then(Value::as_string).unwrap_or("").into());
                    if start.get("HostID").and_then(Value::as_string) != Some(b.host_id.as_str()) {
                        let _ = write_frame(&mut plain, &dict(&[("Error", Value::String("InvalidHostID".into()))]));
                        return;
                    }
                    let _ = write_frame(&mut plain, &dict(&[("SessionID", Value::String("S".into())),
                                                            ("EnableSessionSSL", Value::Boolean(true))]));
                    let Ok(mut tls) = served(&c, plain, &s) else { return };
                    while let Ok(req) = read_frame(&mut tls) {
                        let service = req.get("Service").and_then(Value::as_string).unwrap_or("").to_string();
                        s.lock().unwrap().requests.push(format!("StartService {service}"));
                        let port = if service == HEARTBEAT { heart_port } else if service == CORE_DEVICE_PROXY { proxy_port } else { 0 };
                        let answer = if port == 0 {
                            dict(&[("Error", Value::String("InvalidService".into()))])
                        } else {
                            dict(&[("Port", Value::Integer(u64::from(port).into())), ("EnableServiceSSL", Value::Boolean(true))])
                        };
                        if write_frame(&mut tls, &answer).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    pub fn cdtunnel_answer() -> serde_json::Value {
        serde_json::json!({"serverAddress": "fd00::1", "serverRSDPort": 58783,
                           "clientParameters": {"address": "fd00::2", "mtu": 1280}})
    }

    #[test]
    fn keys_as_tools_write_them() {
        let Some(c) = certs() else { return };
        assert!(host_key(&c.host_key).is_ok(), "PKCS#1 PEM");
        assert!(host_key(&c.device_key).is_ok(), "PKCS#8 PEM");
        let der = PrivateKeyDer::from_pem_slice(&c.host_key).unwrap().secret_der().to_vec();
        assert!(host_key(&der).is_ok(), "DER");
        assert!(host_key(b"nothing").is_err());
        assert!(host_certificate(&c.host_cert).is_ok());
        let mut r = record(&c, "H");
        assert!(config(&r).is_ok());
        r.insert("HostCertificate".into(), Value::String(String::from_utf8(c.host_cert.clone()).unwrap()));
        assert!(config(&r).is_ok(), "a string as some tools write it");
        r.remove("HostPrivateKey");
        assert!(matches!(config(&r), Err(LockdownError::Other(_))));
    }

    /// The tests that count the heartbeats (`beating`), one at a time.
    pub static HEARTBEATS: Mutex<()> = Mutex::new(());

    #[test]
    fn a_session_the_heartbeat_and_core_device_proxy() {
        let _one = HEARTBEATS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = certs() else { return };
        let (port, seen) = start(&c, Behaviour { host_id: "HOST-1".into(), cdtunnel: Some(cdtunnel_answer()), ..Default::default() });
        let rec = record(&c, "HOST-1");
        rt::block_on(async {
            let (mut r, mut w, beat) = core_device_proxy("127.0.0.1", port, &rec).await.unwrap();
            assert!(w.is_tls());
            let beat = beat.expect("a heartbeat");
            assert!(beat.answering());
            let hello = b"CDTunnel\x00\x02{}".to_vec();
            w.write(&hello).await.unwrap();
            let mut got = Vec::new();
            while got.len() < 10 {
                got.extend(r.read().await.unwrap());
            }
            assert_eq!(&got[..8], b"CDTunnel");
            // A second tunnel opens under the same heartbeat.
            let (_r2, _w2, again) = core_device_proxy("127.0.0.1", port, &rec).await.unwrap();
            assert!(Arc::ptr_eq(again.as_ref().unwrap(), &beat));
            release(again);
            assert!(beat.answering(), "still the first tunnel's");
            release(Some(beat.clone()));
            assert!(!beat.answering());
            assert_eq!(beating(), 0, "stopped with the last tunnel");
        });
        let s = seen.lock().unwrap();
        assert_eq!(s.heartbeats, 1, "one heartbeat for both tunnels");
        assert!(s.polos >= 1);
        assert_eq!(s.proxies, 2);
        assert!(s.client_certs >= 3, "the host certificate presented: session, heartbeat, proxy");
        assert_eq!(&s.requests[..3], &["QueryType", "StartSession", format!("StartService {HEARTBEAT}").as_str()]);
    }

    /// Whatever the size: rustls keeps 16 KB of what came and 64 KB of what
    /// goes, and the iPhone's list of services and an app's upload are more.
    #[test]
    fn more_than_tls_keeps_at_once() {
        let _one = HEARTBEATS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = certs() else { return };
        let (port, _) = start(&c, Behaviour { host_id: "HOST-3".into(), cdtunnel: Some(cdtunnel_answer()), ..Default::default() });
        let rec = record(&c, "HOST-3");
        let sent: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let want = sent.clone();
        rt::block_on(async move {
            let (mut r, mut w, beat) = core_device_proxy("127.0.0.1", port, &rec).await.unwrap();
            w.write(b"CDTunnel\x00\x02{}").await.unwrap();
            let mut got = Vec::new();
            while got.len() < 10 || got.len() < 10 + u16::from_be_bytes([got[8], got[9]]) as usize {
                got.extend(r.read().await.unwrap());
            }
            // As the tunnel does: written in batches while it reads.
            let writing = rt::spawn(async move {
                for batch in sent.chunks(256 * 1024 + 15_999) {
                    w.write(batch).await?;
                }
                Ok::<_, std::io::Error>(w)
            });
            let mut back = Vec::new();
            while back.len() < want.len() {
                // Time for the answers to pile up, as in iSH.
                rt::time::sleep(Duration::from_millis(5)).await;
                back.extend(rt::time::timeout(Duration::from_secs(20), r.read()).await.expect("stalled").unwrap());
            }
            assert!(back == want, "the same bytes back");
            drop(writing);
            release(beat);
        });
    }

    #[test]
    fn refusals_said_apart() {
        let _one = HEARTBEATS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = certs() else { return };
        let (port, _) = start(&c, Behaviour { host_id: "HOST-2".into(), ..Default::default() });
        let (hung, _) = start(&c, Behaviour { hang_up: true, ..Default::default() });
        rt::block_on(async {
            let unknown = core_device_proxy("127.0.0.1", port, &record(&c, "OTHER")).await;
            assert!(matches!(unknown, Err(LockdownError::NotPaired(_))), "{:?}", unknown.err());
            let closed = core_device_proxy("127.0.0.1", hung, &record(&c, "HOST-2")).await;
            assert!(matches!(closed, Err(LockdownError::HungUp(_))), "{:?}", closed.err());
            // CoreDeviceProxy hanging up after TLS.
            let proxy = core_device_proxy("127.0.0.1", port, &record(&c, "HOST-2")).await;
            match proxy {
                Ok((mut r, _, beat)) => {
                    assert!(r.read().await.is_err());
                    release(beat);
                }
                Err(e) => assert!(e.to_string().contains("CoreDeviceProxy"), "{e}"),
            }
            let free = StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let refused = core_device_proxy("127.0.0.1", free, &record(&c, "HOST-2")).await;
            assert!(matches!(refused, Err(LockdownError::Refused(_))), "{:?}", refused.err());
        });
    }
}
