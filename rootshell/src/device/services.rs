//! Lockdown-style services reached through RSD ("*.shim.remote"): u32 BE
//! length + XML plist, opened with the RSDCheckin exchange. On top: AFC,
//! installation_proxy, house_arrest and lockdown GetValue.

use plist::{Dictionary, Value};
use super::session::Session;
use super::tcp::TcpConn;

pub const LOCKDOWN: &[&str] = &["com.apple.mobile.lockdown.remote.trusted", "com.apple.mobile.lockdown.remote.untrusted"];
pub const AFC: &[&str] = &["com.apple.afc.shim.remote"];
pub const INSTALL: &[&str] = &["com.apple.mobile.installation_proxy.shim.remote"];
pub const HOUSE_ARREST: &[&str] = &["com.apple.mobile.house_arrest.shim.remote"];
pub const MISAGENT: &[&str] = &["com.apple.misagent.shim.remote"];
pub const AMFI: &[&str] = &["com.apple.amfi.lockdown.shim.remote"];
pub const HEARTBEAT: &[&str] = &["com.apple.mobile.heartbeat.shim.remote"];

fn io(e: std::io::Error) -> String {
    e.to_string()
}

pub struct ServiceConn {
    conn: TcpConn,
}

impl ServiceConn {
    pub async fn open(session: &Session, names: &[&str]) -> Result<ServiceConn, String> {
        let conn = session.connect(names).await?;
        let mut s = ServiceConn { conn };
        let mut checkin = Dictionary::new();
        checkin.insert("Label".into(), Value::String("siboot X".into()));
        checkin.insert("ProtocolVersion".into(), Value::String("2".into()));
        checkin.insert("Request".into(), Value::String("RSDCheckin".into()));
        s.send(&checkin).await?;
        let first = s.recv().await?;
        if first.get("Request").and_then(Value::as_string) != Some("RSDCheckin") {
            return Err(format!("unexpected RSDCheckin answer: {first:?}"));
        }
        let second = s.recv().await?;
        if let Some(e) = second.get("Error") {
            return Err(format!("the device refused {}: {e:?}", names[0]));
        }
        if second.get("Request").and_then(Value::as_string) != Some("StartService") {
            return Err(format!("unexpected StartService answer: {second:?}"));
        }
        Ok(s)
    }

    pub async fn send(&mut self, value: &Dictionary) -> Result<(), String> {
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &Value::Dictionary(value.clone())).map_err(|e| e.to_string())?;
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        self.conn.write_all(&frame).await.map_err(io)
    }

    pub async fn recv(&mut self) -> Result<Dictionary, String> {
        let head = self.conn.read_exact(4).await.map_err(io)?;
        let len = u32::from_be_bytes(head.try_into().unwrap()) as usize;
        if len == 0 || len > 64 << 20 {
            return Err(format!("bad plist length {len}"));
        }
        let body = self.conn.read_exact(len).await.map_err(io)?;
        plist::from_bytes::<Value>(&body)
            .map_err(|e| e.to_string())?
            .into_dictionary()
            .ok_or_else(|| "service answered with a non-dictionary".into())
    }

    pub async fn request(&mut self, value: &Dictionary) -> Result<Dictionary, String> {
        self.send(value).await?;
        self.recv().await
    }

    /// Bytes as they are, outside the plist frames (the image mounter's ReceiveBytes).
    pub async fn write_raw(&mut self, data: &[u8]) -> Result<(), String> {
        self.conn.write_all(data).await.map_err(io)
    }
}

fn dict(pairs: &[(&str, Value)]) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), v.clone());
    }
    d
}

/// Answers the iPhone's heartbeat ("Marco", then "Polo") until the task is
/// stopped or the iPhone goes to sleep: iOS closes the service connections
/// of a host that stops answering it (jkcoxson/idevice heartbeat.rs), and
/// StikDebug keeps it answered for as long as a debug session lasts.
pub async fn heartbeat(session: &Session) -> Result<(), String> {
    let mut s = ServiceConn::open(session, HEARTBEAT).await?;
    loop {
        let d = s.recv().await?;
        if d.get("Command").and_then(Value::as_string) == Some("SleepyTime") {
            crate::logf!("heartbeat: the iPhone goes to sleep");
            return Ok(());
        }
        if d.contains_key("Interval") {
            s.send(&dict(&[("Command", Value::String("Polo".into()))])).await?;
        }
    }
}

// --- lockdown --------------------------------------------------------------

/// Some(true/false) for Developer Mode, None when the device does not say.
pub async fn developer_mode(session: &Session) -> Result<Option<bool>, String> {
    let mut s = ServiceConn::open(session, LOCKDOWN).await?;
    let reply = s.request(&dict(&[
        ("Label", Value::String("siboot X".into())),
        ("Request", Value::String("GetValue".into())),
        ("Domain", Value::String("com.apple.security.mac.amfi".into())),
        ("Key", Value::String("DeveloperModeStatus".into())),
    ])).await?;
    Ok(reply.get("Value").and_then(Value::as_boolean))
}

/// Every value lockdownd has in its main domain (DeviceName, ProductType,
/// ProductVersion, UniqueDeviceID…), as `GetValue` without a key gives them.
pub async fn device_values(session: &Session) -> Result<Dictionary, String> {
    let mut s = ServiceConn::open(session, LOCKDOWN).await?;
    let reply = s.request(&dict(&[
        ("Label", Value::String("siboot X".into())),
        ("Request", Value::String("GetValue".into())),
    ])).await?;
    if let Some(e) = reply.get("Error") {
        return Err(format!("lockdownd refused GetValue: {e:?}"));
    }
    Ok(reply.get("Value").and_then(Value::as_dictionary).cloned().unwrap_or_default())
}

// --- AFC -------------------------------------------------------------------

const AFC_MAGIC: &[u8; 8] = b"CFA6LPAA";
const OP_STATUS: u64 = 0x01;
const OP_DATA: u64 = 0x02;
const OP_READ_DIR: u64 = 0x03;
const OP_REMOVE: u64 = 0x08;
const OP_MKDIR: u64 = 0x09;
const OP_FILE_INFO: u64 = 0x0A;
const OP_OPEN: u64 = 0x0D;
const OP_OPEN_RESULT: u64 = 0x0E;
const OP_READ: u64 = 0x0F;
const OP_WRITE: u64 = 0x10;
const OP_CLOSE: u64 = 0x14;
pub const READ: u64 = 1;
pub const WRITE_TRUNCATE: u64 = 3;
/// "a": writes go to the file's end (a resumed upload).
pub const APPEND: u64 = 5;
/// AFC writes in flight at once: the next one is sent while the iPhone
/// writes the one before, so the link never waits for an answer.
const WRITES_IN_FLIGHT: usize = 2;

pub struct Afc {
    s: ServiceConn,
    packet: u64,
}

impl Afc {
    pub async fn open(session: &Session) -> Result<Afc, String> {
        Ok(Afc { s: ServiceConn::open(session, AFC).await?, packet: 0 })
    }

    pub fn from_service(s: ServiceConn) -> Afc {
        Afc { s, packet: 0 }
    }

    async fn op(&mut self, op: u64, header_payload: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
        self.send_op(op, header_payload, data).await?;
        self.answer(op).await
    }

    /// One request out, its answer not read yet (`answer`).
    async fn send_op(&mut self, op: u64, header_payload: &[u8], data: &[u8]) -> Result<(), String> {
        let this = 40 + header_payload.len() as u64;
        let total = this + data.len() as u64;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(AFC_MAGIC);
        for v in [total, this, self.packet, op] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(header_payload);
        out.extend_from_slice(data);
        self.packet += 1;
        self.s.conn.write_all(&out).await.map_err(io)
    }

    /// The answer to the oldest request sent (AFC answers in order).
    async fn answer(&mut self, op: u64) -> Result<Vec<u8>, String> {
        let head = self.s.conn.read_exact(40).await.map_err(io)?;
        if &head[..8] != AFC_MAGIC {
            return Err("bad AFC reply".into());
        }
        let entire = u64::from_le_bytes(head[8..16].try_into().unwrap());
        let rop = u64::from_le_bytes(head[32..40].try_into().unwrap());
        if !(40..=(64 << 20)).contains(&entire) {
            return Err(format!("bad AFC length {entire}"));
        }
        let body = if entire > 40 { self.s.conn.read_exact((entire - 40) as usize).await.map_err(io)? } else { Vec::new() };
        match rop {
            OP_STATUS => {
                let code = body.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                if code != 0 {
                    return Err(format!("AFC error {code} (operation 0x{op:X})"));
                }
                Ok(Vec::new())
            }
            OP_DATA | OP_OPEN_RESULT => Ok(body),
            other => Err(format!("unexpected AFC reply 0x{other:X}")),
        }
    }

    fn path(p: &str) -> Vec<u8> {
        let mut v = p.as_bytes().to_vec();
        v.push(0);
        v
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<(), String> {
        self.op(OP_MKDIR, &Self::path(path), &[]).await.map(|_| ())
    }

    /// The names in a folder, without . and ..
    pub async fn read_dir(&mut self, path: &str) -> Result<Vec<String>, String> {
        let body = self.op(OP_READ_DIR, &Self::path(path), &[]).await?;
        Ok(String::from_utf8_lossy(&body).split('\0').filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .map(str::to_string).collect())
    }

    pub async fn remove(&mut self, path: &str) -> Result<(), String> {
        self.op(OP_REMOVE, &Self::path(path), &[]).await.map(|_| ())
    }

    async fn fopen(&mut self, path: &str, mode: u64) -> Result<u64, String> {
        let mut payload = mode.to_le_bytes().to_vec();
        payload.extend_from_slice(&Self::path(path));
        let body = self.op(OP_OPEN, &payload, &[]).await?;
        body.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).ok_or_else(|| "AFC open without handle".into())
    }

    async fn fclose(&mut self, handle: u64) -> Result<(), String> {
        self.op(OP_CLOSE, &handle.to_le_bytes(), &[]).await.map(|_| ())
    }

    /// Writes `total` bytes from `data` (bytes in memory, or a file read a
    /// piece at a time) to `path`.
    pub async fn write_file(&mut self, path: &str, data: &mut dyn std::io::Read, total: u64,
                            progress: &mut dyn FnMut(u64, u64)) -> Result<(), String> {
        self.write_from(path, WRITE_TRUNCATE, data, 0, total, progress).await
    }

    /// A file's size on the device, None when it isn't there.
    pub async fn size(&mut self, path: &str) -> Option<u64> {
        let body = self.op(OP_FILE_INFO, &Self::path(path), &[]).await.ok()?;
        let mut fields = body.split(|b| *b == 0);
        while let Some(key) = fields.next() {
            let value = fields.next()?;
            if key == b"st_size" {
                return std::str::from_utf8(value).ok()?.parse().ok();
            }
        }
        None
    }

    /// Writes what `data` gives to `path` opened with `mode`, `done` bytes
    /// of `total` being there already. 1 MiB per write, as libimobiledevice's
    /// afcclient and idevice use, `WRITES_IN_FLIGHT` at once; `progress`
    /// counts what the iPhone has written.
    async fn write_from(&mut self, path: &str, mode: u64, data: &mut dyn std::io::Read, mut done: u64, total: u64,
                        progress: &mut dyn FnMut(u64, u64)) -> Result<(), String> {
        let handle = self.fopen(path, mode).await?;
        let mut chunk = vec![0u8; 1 << 20];
        let mut in_flight: std::collections::VecDeque<u64> = std::collections::VecDeque::new();
        let result = async {
            loop {
                let n = loop {
                    match data.read(&mut chunk) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.to_string()),
                    }
                };
                if n > 0 {
                    self.send_op(OP_WRITE, &handle.to_le_bytes(), &chunk[..n]).await?;
                    in_flight.push_back(n as u64);
                }
                while in_flight.len() >= WRITES_IN_FLIGHT || (n == 0 && !in_flight.is_empty()) {
                    self.answer(OP_WRITE).await?;
                    done += in_flight.pop_front().unwrap_or(0);
                    progress(done, total);
                }
                if n == 0 {
                    return Ok(());
                }
            }
        }.await;
        match result {
            Ok(()) => self.fclose(handle).await,
            Err(e) => {
                // Answers still owed come first: the close's own would be taken for one.
                if in_flight.is_empty() {
                    let _ = self.fclose(handle).await;
                }
                Err(e)
            }
        }
    }

    pub async fn read_file(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, String> {
        let handle = self.fopen(path, READ).await?;
        let mut out = Vec::new();
        while out.len() < limit {
            let mut req = handle.to_le_bytes().to_vec();
            req.extend_from_slice(&(256u64 * 1024).to_le_bytes());
            let block = self.op(OP_READ, &req, &[]).await?;
            if block.is_empty() {
                break;
            }
            out.extend_from_slice(&block);
        }
        let _ = self.fclose(handle).await;
        Ok(out)
    }
}

// --- installation_proxy ----------------------------------------------------

/// Where an IPA is staged on the device for installation_proxy.
pub fn staging_path() -> String {
    format!("/PublicStaging/sibootx-{}.ipa", &uuid::Uuid::new_v4().simple().to_string()[..12])
}

/// Why an upload or install stopped: the device answered no (`Refused`), or
/// the connection to it went (`Lost`: the tunnel, the loopback, iOS taking
/// the program's sockets), which a new tunnel can take up again.
#[derive(Debug)]
pub enum Fault {
    Refused(String),
    Lost(String),
    /// The install was sent, but its answer was lost: iOS may still be at it,
    /// or done.
    Unconfirmed(String),
}

impl Fault {
    pub fn text(self) -> String {
        match self {
            Fault::Refused(t) | Fault::Lost(t) | Fault::Unconfirmed(t) => t,
        }
    }
}

/// A failure of AFC's or installation_proxy's own, as opposed to the
/// connection's.
fn refused(e: &str) -> bool {
    e.starts_with("AFC error") || e.starts_with("install failed") || e.starts_with("bad AFC")
        || e.starts_with("unexpected AFC")
}

fn fault(e: String) -> Fault {
    if refused(&e) { Fault::Refused(e) } else { Fault::Lost(e) }
}

/// Uploads the IPA at `ipa` (read from the file a piece at a time) to
/// `remote`, going on from what is there already: after a lost tunnel, a
/// new one resumes where the last write the iPhone answered ended.
pub async fn upload(session: &Session, ipa: &std::path::Path, remote: &str, progress: &mut dyn FnMut(&str, u32))
    -> Result<(), Fault>
{
    use std::io::{Seek, SeekFrom};
    let started = std::time::Instant::now();
    let mut file = std::fs::File::open(ipa).map_err(|e| Fault::Refused(e.to_string()))?;
    let size = file.metadata().map_err(|e| Fault::Refused(e.to_string()))?.len();
    let mut afc = Afc::open(session).await.map_err(fault)?;
    let _ = afc.mkdir("/PublicStaging").await;
    let there = afc.size(remote).await.filter(|n| *n <= size).unwrap_or(0);
    let mode = if there > 0 {
        crate::logf!("install: {} of {} MB on the iPhone already: going on from there", there / 1_000_000,
                     size / 1_000_000);
        file.seek(SeekFrom::Start(there)).map_err(|e| Fault::Refused(e.to_string()))?;
        APPEND
    } else {
        WRITE_TRUNCATE
    };
    afc.write_from(remote, mode, &mut file, there, size, &mut |done, total| {
        progress("Sending", (done * 100 / total.max(1)) as u32);
    }).await.map_err(fault)?;
    let secs = started.elapsed().as_secs_f64();
    crate::logf!("install: sent {} MB in {secs:.1} s ({:.1} MB/s)", (size - there) / 1_000_000,
                 (size - there) as f64 / 1e6 / secs.max(0.001));
    Ok(())
}

/// Deletes the packages siboot X left in the iPhone's staging folder: the
/// one just installed, and those of an install that was stopped in the
/// middle, which took their whole size for good.
pub async fn clear_staging(session: &Session) {
    let result = async {
        let mut afc = Afc::open(session).await?;
        for name in afc.read_dir("/PublicStaging").await? {
            if name.starts_with("sibootx-") && name.ends_with(".ipa") {
                afc.remove(&format!("/PublicStaging/{name}")).await?;
            }
        }
        Ok::<(), String>(())
    }.await;
    if let Err(e) = result {
        crate::logf!("install: staging folder not cleared: {e}");
    }
}

/// Installs the IPA staged at `remote` as a developer package, then removes
/// it, unless iOS may still be reading it (`Unconfirmed`).
pub async fn install_staged(session: &Session, remote: &str, progress: &mut dyn FnMut(&str, u32))
    -> Result<(), Fault>
{
    let mut sent = false;
    let result = async {
        let mut s = ServiceConn::open(session, INSTALL).await?;
        sent = true;
        s.send(&dict(&[
            ("Command", Value::String("Install".into())),
            ("ClientOptions", Value::Dictionary(dict(&[("PackageType", Value::String("Developer".into()))]))),
            ("PackagePath", Value::String(remote.to_string())),
        ])).await?;
        loop {
            let reply = s.recv().await?;
            if let Some(e) = reply.get("Error") {
                let detail = reply.get("ErrorDescription").and_then(Value::as_string).unwrap_or("");
                return Err(format!("install failed: {} {detail}", e.as_string().unwrap_or("error")));
            }
            let status = reply.get("Status").and_then(Value::as_string).unwrap_or("");
            if status == "Complete" {
                return Ok(());
            }
            let pct = reply.get("PercentComplete").and_then(Value::as_unsigned_integer).unwrap_or(0);
            progress(status, pct as u32);
        }
    }.await.map_err(fault);
    match result {
        Err(Fault::Lost(why)) if sent => Err(Fault::Unconfirmed(why)),
        Err(Fault::Lost(why)) => Err(Fault::Lost(why)),
        done => {
            clear_staging(session).await;
            done
        }
    }
}

pub async fn uninstall(session: &Session, bundle_id: &str) -> Result<(), String> {
    let mut s = ServiceConn::open(session, INSTALL).await?;
    s.send(&dict(&[
        ("Command", Value::String("Uninstall".into())),
        ("ApplicationIdentifier", Value::String(bundle_id.into())),
    ])).await?;
    loop {
        let reply = s.recv().await?;
        if let Some(e) = reply.get("Error") {
            return Err(format!("uninstall failed: {e:?}"));
        }
        if reply.get("Status").and_then(Value::as_string) == Some("Complete") {
            return Ok(());
        }
    }
}

/// Installs several provisioning profiles through one misagent connection
/// (the quick refresh's), each request on it after the other; a connection
/// that ends is opened again once, for the rest. Per profile, in order: ""
/// when the iPhone took it, else why not. An installed app signed with a
/// certificate a profile lists runs until that profile expires (misagent,
/// as idevice's client and AltServer/SideStore's refresh use it).
pub async fn install_profiles(session: &Session, blobs: &[&[u8]]) -> Vec<String> {
    let mut out = Vec::with_capacity(blobs.len());
    let mut conn: Option<ServiceConn> = None;
    for profile in blobs {
        for attempt in 0..2 {
            if conn.is_none() {
                match ServiceConn::open(session, MISAGENT).await {
                    Ok(s) => conn = Some(s),
                    Err(e) => {
                        if attempt == 1 { out.push(e); }
                        continue;
                    }
                }
            }
            let s = conn.as_mut().expect("opened above");
            match s.request(&dict(&[
                ("MessageType", Value::String("Install".into())),
                ("Profile", Value::Data(profile.to_vec())),
                ("ProfileType", Value::String("Provisioning".into())),
            ])).await {
                Ok(reply) => {
                    out.push(match reply.get("Status").and_then(Value::as_unsigned_integer) {
                        Some(0) => String::new(),
                        status => format!("the device refused the profile (status {status:?})"),
                    });
                    break;
                }
                Err(e) => {
                    conn = None;
                    if attempt == 1 { out.push(e); }
                }
            }
        }
    }
    out
}

/// Every provisioning profile on the device (misagent CopyAll), as the
/// signed blobs installd keeps.
pub async fn profiles(session: &Session) -> Result<Vec<Vec<u8>>, String> {
    let mut s = ServiceConn::open(session, MISAGENT).await?;
    let reply = s.request(&dict(&[
        ("MessageType", Value::String("CopyAll".into())),
        ("ProfileType", Value::String("Provisioning".into())),
    ])).await?;
    if let Some(status) = reply.get("Status").and_then(Value::as_unsigned_integer).filter(|s| *s != 0) {
        return Err(format!("the device didn't list its profiles (status {status})"));
    }
    Ok(reply.get("Payload").and_then(Value::as_array).into_iter().flatten()
        .filter_map(|v| v.as_data().map(<[u8]>::to_vec)).collect())
}

/// Removes the provisioning profile `uuid` (misagent Remove, as
/// pymobiledevice3's and idevice's clients send it): the apps it covers stop
/// opening unless another profile covers them.
pub async fn remove_profile(session: &Session, uuid: &str) -> Result<(), String> {
    let mut s = ServiceConn::open(session, MISAGENT).await?;
    let reply = s.request(&dict(&[
        ("MessageType", Value::String("Remove".into())),
        ("ProfileID", Value::String(uuid.into())),
        ("ProfileType", Value::String("Provisioning".into())),
    ])).await?;
    match reply.get("Status").and_then(Value::as_unsigned_integer) {
        Some(0) => Ok(()),
        status => Err(format!("the device didn't remove the profile (status {status:?})")),
    }
}

/// User apps: bundle id, names, version, signer, entitlements.
pub async fn installed_apps(session: &Session) -> Result<Vec<Dictionary>, String> {
    let mut s = ServiceConn::open(session, INSTALL).await?;
    let attrs: Vec<Value> = ["CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName", "CFBundleExecutable",
        "CFBundleShortVersionString", "CFBundleVersion", "SignerIdentity", "ProfileValidated", "Path",
        "Entitlements", "MadeiraSigningAccountVersion"]
        .iter().map(|s| Value::String((*s).into())).collect();
    s.send(&dict(&[
        ("Command", Value::String("Browse".into())),
        ("ClientOptions", Value::Dictionary(dict(&[
            ("ApplicationType", Value::String("User".into())),
            ("ReturnAttributes", Value::Array(attrs)),
        ]))),
    ])).await?;
    let mut apps = Vec::new();
    loop {
        let reply = s.recv().await?;
        if let Some(Value::Array(list)) = reply.get("CurrentList") {
            apps.extend(list.iter().filter_map(|v| v.as_dictionary().cloned()));
        }
        if let Some(e) = reply.get("Error") {
            return Err(format!("listing apps failed: {e:?}"));
        }
        if reply.get("Status").and_then(Value::as_string) == Some("Complete") {
            return Ok(apps);
        }
    }
}

// --- AMFI ------------------------------------------------------------------

/// What AMFI is asked about Developer Mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeveloperMode {
    /// Show its switch under Settings › Privacy & Security.
    Show = 0,
    /// Turn it on: the iPhone restarts (iOS allows it only without a
    /// passcode).
    TurnOn = 1,
}

/// Sends `request` on a connection of its own (AMFI answers one request).
pub async fn developer_mode_request(session: &Session, request: DeveloperMode) -> Result<(), String> {
    let mut s = ServiceConn::open(session, AMFI).await?;
    let reply = s.request(&dict(&[("action", Value::Integer((request as i64).into()))])).await?;
    if reply.get("success").is_some() {
        Ok(())
    } else {
        let why = reply.get("Error").or(reply.get("error")).map(|e| format!("{e:?}")).unwrap_or_else(|| format!("{reply:?}"));
        Err(format!("AMFI refused: {why}"))
    }
}

// --- house_arrest ----------------------------------------------------------

/// AFC rooted in an app's container (VendContainer) or Documents (VendDocuments).
pub async fn app_container(session: &Session, bundle_id: &str, documents_only: bool) -> Result<Afc, String> {
    let mut s = ServiceConn::open(session, HOUSE_ARREST).await?;
    let reply = s.request(&dict(&[
        ("Command", Value::String(if documents_only { "VendDocuments" } else { "VendContainer" }.into())),
        ("Identifier", Value::String(bundle_id.into())),
    ])).await?;
    if let Some(e) = reply.get("Error") {
        return Err(format!("cannot open the container of {bundle_id}: {e:?}"));
    }
    Ok(Afc::from_service(s))
}

/// An AFC service in memory, for the tests here and those of what reads an
/// app's container (lcapps.rs).
#[cfg(test)]
pub mod fake_afc {
    use super::*;
    use crate::device::tcp::{interop, Stack};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    /// An AFC service in memory: open (any mode; 3 empties the file, and a
    /// file read must be there), read, write, file info, folders (made,
    /// listed), close. `writes` counts the writes answered, and
    /// `most` how many came before their answer went out at most.
    #[derive(Default)]
    pub struct Fake {
        pub files: HashMap<String, Vec<u8>>,
        pub dirs: Vec<String>,
        handles: HashMap<u64, (String, usize)>,
        pub writes: usize,
        waiting: usize,
        pub most: usize,
    }

    fn reply(packet: u64, op: u64, body: &[u8]) -> Vec<u8> {
        let mut out = AFC_MAGIC.to_vec();
        for v in [40 + body.len() as u64, 40 + body.len() as u64, packet, op] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    impl Fake {
        /// Whole requests out of `got`, their answers. Writes are answered
        /// only once the next request is there or nothing else came, so a
        /// client that sends ahead is seen doing it.
        pub fn answer(&mut self, got: &mut Vec<u8>) -> Vec<u8> {
            let mut out = Vec::new();
            while got.len() >= 40 {
                let total = u64::from_le_bytes(got[8..16].try_into().unwrap()) as usize;
                let this = u64::from_le_bytes(got[16..24].try_into().unwrap()) as usize;
                if got.len() < total {
                    break;
                }
                let packet = u64::from_le_bytes(got[24..32].try_into().unwrap());
                let op = u64::from_le_bytes(got[32..40].try_into().unwrap());
                let header = got[40..this].to_vec();
                let data = got[this..total].to_vec();
                got.drain(..total);
                let name = |h: &[u8]| String::from_utf8_lossy(h.split(|b| *b == 0).next().unwrap()).into_owned();
                match op {
                    OP_OPEN => {
                        let mode = u64::from_le_bytes(header[..8].try_into().unwrap());
                        let path = name(&header[8..]);
                        if mode == READ && !self.files.contains_key(&path) {
                            out.extend(reply(packet, OP_STATUS, &8u64.to_le_bytes()));
                            continue;
                        }
                        let file = self.files.entry(path.clone()).or_default();
                        if mode == WRITE_TRUNCATE {
                            file.clear();
                        }
                        let handle = self.handles.len() as u64 + 1;
                        self.handles.insert(handle, (path, 0));
                        out.extend(reply(packet, OP_OPEN_RESULT, &handle.to_le_bytes()));
                    }
                    OP_READ => {
                        let handle = u64::from_le_bytes(header[..8].try_into().unwrap());
                        let most = u64::from_le_bytes(header[8..16].try_into().unwrap()) as usize;
                        let (path, at) = self.handles[&handle].clone();
                        let file = &self.files[&path];
                        let end = file.len().min(at + most);
                        let block = file[at.min(end)..end].to_vec();
                        self.handles.insert(handle, (path, end));
                        out.extend(reply(packet, OP_DATA, &block));
                    }
                    OP_READ_DIR => {
                        let dir = name(&header);
                        let prefix = format!("{dir}/");
                        let mut names: Vec<String> = self.files.keys().chain(self.dirs.iter())
                            .filter_map(|p| p.strip_prefix(&prefix)).map(|r| r.split('/').next().unwrap().to_string())
                            .collect();
                        names.sort();
                        names.dedup();
                        if names.is_empty() && !self.dirs.contains(&dir) {
                            out.extend(reply(packet, OP_STATUS, &8u64.to_le_bytes()));
                        } else {
                            let mut body = b".\0..\0".to_vec();
                            for n in names {
                                body.extend_from_slice(n.as_bytes());
                                body.push(0);
                            }
                            out.extend(reply(packet, OP_DATA, &body));
                        }
                    }
                    OP_MKDIR => {
                        let dir = name(&header);
                        if !self.dirs.contains(&dir) {
                            self.dirs.push(dir);
                        }
                        out.extend(reply(packet, OP_STATUS, &0u64.to_le_bytes()));
                    }
                    OP_WRITE => {
                        let handle = u64::from_le_bytes(header[..8].try_into().unwrap());
                        let path = self.handles[&handle].0.clone();
                        self.files.get_mut(&path).unwrap().extend_from_slice(&data);
                        self.writes += 1;
                        self.waiting += 1;
                        self.most = self.most.max(self.waiting);
                        out.extend(reply(packet, OP_STATUS, &0u64.to_le_bytes()));
                    }
                    OP_FILE_INFO => match self.files.get(&name(&header)) {
                        Some(f) => out.extend(reply(packet, OP_DATA,
                            format!("st_size\0{}\0st_ifmt\0S_IFREG\0", f.len()).as_bytes())),
                        None => out.extend(reply(packet, OP_STATUS, &8u64.to_le_bytes())),
                    },
                    _ => out.extend(reply(packet, OP_STATUS, &0u64.to_le_bytes())),
                }
            }
            if got.is_empty() {
                self.waiting = 0;
            }
            out
        }
    }

    pub async fn afc(fake: Rc<RefCell<Fake>>) -> Afc {
        let (stack, link_rx) = Stack::start("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap(), 16000);
        interop::serve(stack.clone(), link_rx, 5100, move |got| fake.borrow_mut().answer(got));
        Afc { s: ServiceConn { conn: stack.connect(5100).await.expect("connect") }, packet: 0 }
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use super::fake_afc::{afc, Fake};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A file goes over whole, with writes sent ahead of their answers, and
    /// the progress counts only what the device answered.
    #[test]
    fn uploads_with_writes_in_flight() {
        crate::rt::block_on(async {
            let fake = Rc::new(RefCell::new(Fake::default()));
            let mut a = afc(fake.clone()).await;
            let data: Vec<u8> = (0..3_500_000u32).map(|i| (i * 31 % 251) as u8).collect();
            let mut seen = Vec::new();
            a.write_file("/PublicStaging/x.ipa", &mut &data[..], data.len() as u64, &mut |done, _| seen.push(done))
                .await.unwrap();
            let f = fake.borrow();
            assert!(f.files["/PublicStaging/x.ipa"] == data, "the file arrived whole");
            assert_eq!(f.writes, 4);
            assert_eq!(seen, [1 << 20, 2 << 20, 3 << 20, 3_500_000]);
            drop(f);
            assert_eq!(a.size("/PublicStaging/x.ipa").await, Some(3_500_000));
            assert_eq!(a.size("/PublicStaging/none.ipa").await, None);
        });
    }

    /// After a lost tunnel, the upload goes on from what the device has.
    #[test]
    fn a_resumed_upload_appends_the_rest() {
        crate::rt::block_on(async {
            let fake = Rc::new(RefCell::new(Fake::default()));
            let data: Vec<u8> = (0..2_300_000u32).map(|i| (i * 7 % 253) as u8).collect();
            fake.borrow_mut().files.insert("/PublicStaging/y.ipa".into(), data[..1 << 20].to_vec());
            let mut a = afc(fake.clone()).await;
            let there = a.size("/PublicStaging/y.ipa").await.unwrap();
            assert_eq!(there, 1 << 20);
            let mut rest = &data[there as usize..];
            let mut last = 0;
            a.write_from("/PublicStaging/y.ipa", APPEND, &mut rest, there, data.len() as u64, &mut |done, _| last = done)
                .await.unwrap();
            assert_eq!(last, data.len() as u64);
            assert!(fake.borrow().files["/PublicStaging/y.ipa"] == data, "the rest went after what was there");
            assert_eq!(fake.borrow().writes, 2, "only the rest was sent");
        });
    }

    #[test]
    fn faults_tell_the_device_from_the_connection() {
        assert!(matches!(fault("AFC error 7 (operation 0x10)".into()), Fault::Refused(_)));
        assert!(matches!(fault("install failed: APIInternalError".into()), Fault::Refused(_)));
        assert!(matches!(fault("the tunnel closed: connection reset".into()), Fault::Lost(_)));
        assert!(matches!(fault("early eof".into()), Fault::Lost(_)));
    }
}
