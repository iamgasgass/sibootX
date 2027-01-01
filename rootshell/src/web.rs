//! siboot X's page, in Safari: siboot X serves it on this iPhone and opens it
//! there (main.rs); rootshell keeps siboot X running behind Safari while its
//! Location Diary Mode is on.
//!
//! The page reads siboot X's state (`api/state`), sends what's tapped
//! (`api/action`), uploads an IPA picked from Files (`api/upload`), and reads
//! the log (`api/log`). Its art is iLoader X's (`assets/`).
//!
//! How the page is kept to this iPhone, and to itself:
//!
//! * Every path starts with 128 random bits, new each run (the key). Any app
//!   on the iPhone, and any website open in Safari, can reach a loopback
//!   port, but none can guess the key.
//! * rootshell's listener takes connections on every address the iPhone
//!   has, so the Host header must name the loopback and this port: nothing
//!   from the Wi-Fi gets in, and no DNS rebinding.
//! * A POST must come from this page's own origin when Safari names one, and
//!   an action must be JSON, so a form on another site can't send one.
//! * The page loads its scripts from nowhere else, can't be framed and sends
//!   no referrer: its address carries the key. Pictures may come from the
//!   sources' own https addresses (their apps' icons).
//! * What's typed (an Apple ID's password, a code) goes to the question that
//!   asked for it and no further: it's never part of the state sent back.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::app::App;
use crate::catalog::{Build, Channel};
use crate::net::{TcpListener, TcpStream};
use crate::{logf, rt};

const PAGE: &str = include_str!("web.html");

/// The page, with the terminal's name for its words before the first state.
fn page() -> String {
    PAGE.replacen("<html lang=\"en\">", &format!("<html lang=\"en\" data-host=\"{}\">", crate::rootshell::HOST), 1)
}

const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; \
                   img-src 'self' data: blob: https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/// iLoader X's art.
const ART: &[(&str, &[u8])] = &[
    ("SibootLogo", include_bytes!("../assets/art/SibootLogo.png")),
    ("AppLogo", include_bytes!("../assets/art/AppLogo.png")),
    ("SideStoreLogo", include_bytes!("../assets/art/SideStoreLogo.png")),
    ("LiveContainerLogo", include_bytes!("../assets/art/LiveContainerLogo.png")),
    ("MadeiraLogo", include_bytes!("../assets/art/MadeiraLogo.png")),
    ("AltStoreLogo", include_bytes!("../assets/art/AltStoreLogo.png")),
    ("AppsLogo", include_bytes!("../assets/art/AppsLogo.png")),
    ("CertsLogo", include_bytes!("../assets/art/CertsLogo.png")),
    ("EntitlementsLogo", include_bytes!("../assets/art/EntitlementsLogo.png")),
    ("JITLogo", include_bytes!("../assets/art/JITLogo.png")),
    ("PairingLogo", include_bytes!("../assets/art/PairingLogo.png")),
    ("SourcesLogo", include_bytes!("../assets/art/SourcesLogo.png")),
    ("DownloadsLogo", include_bytes!("../assets/art/DownloadsLogo.png")),
    ("DevicesLogo", include_bytes!("../assets/art/DevicesLogo.png")),
    ("SideBySideLogo", include_bytes!("../assets/art/SideBySideLogo.png")),
    ("ProfilesLogo", include_bytes!("../assets/art/ProfilesLogo.png")),
    ("PortalLogo", include_bytes!("../assets/art/PortalLogo.png")),
    ("LocationLogo", include_bytes!("../assets/art/LocationLogo.png")),
];
/// A request's head must come this soon (Safari opens connections ahead of
/// need and may never use them).
const HEAD_WAIT: Duration = Duration::from_secs(15);
/// An upload that sends nothing for this long has stopped.
const BODY_WAIT: Duration = Duration::from_secs(60);
/// siboot X quits after this long without the page in use or a task.
const IDLE: Duration = Duration::from_secs(10 * 60);

#[derive(Clone)]
struct Served {
    port: u16,
    key: String,
}

static SERVED: Mutex<Option<Served>> = Mutex::new(None);
fn served() -> Option<Served> {
    SERVED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

static LAST_USE: Mutex<Option<Instant>> = Mutex::new(None);

/// What a share has sent, and whether all of it went.
struct Shared {
    path: std::path::PathBuf,
    sent: Arc<AtomicU64>,
    whole: Arc<AtomicBool>,
}

static SHARES: Mutex<Option<HashMap<String, Shared>>> = Mutex::new(None);

/// A file handed to another app on this iPhone by address (Install to
/// LiveContainer: LiveContainer downloads it like any other IPA), as
/// BariStore's. Served at /share/<128-bit random>/<file name> to whoever
/// asks 127.0.0.1 for it, without the page's key, until dropped.
pub struct Share {
    id: String,
    name: String,
    pub size: u64,
    sent: Arc<AtomicU64>,
    whole: Arc<AtomicBool>,
}

impl Share {
    pub fn new(path: &std::path::Path) -> Result<Share, String> {
        let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        let id = hex::encode(rand::random::<[u8; 16]>());
        let name = path.file_name().map(|n| n.to_string_lossy().replace(' ', "-")).unwrap_or_else(|| "app.ipa".into());
        let (sent, whole) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
        SHARES.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new)
            .insert(id.clone(), Shared { path: path.to_path_buf(), sent: sent.clone(), whole: whole.clone() });
        Ok(Share { id, name, size, sent, whole })
    }

    pub fn url(&self) -> String {
        let port = served().map_or(0, |s| s.port);
        format!("http://127.0.0.1:{port}/share/{}/{}", self.id, crate::app::percent_encode(&self.name))
    }

    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    pub fn done(&self) -> bool {
        self.whole.load(Ordering::Relaxed)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        if let Some(m) = SHARES.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            m.remove(&self.id);
        }
    }
}

/// GET /share/<id>/<name>: the shared file, counted as it goes.
async fn send_share(stream: &mut TcpStream, method: &str, id: &str) -> std::io::Result<()> {
    let found = SHARES.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        .and_then(|m| m.get(id).map(|s| (s.path.clone(), s.sent.clone(), s.whole.clone())));
    let Some((path, sent, whole)) = found else {
        return respond(stream, "404 Not Found", "text/plain", b"", "no-store").await;
    };
    let Ok(mut file) = std::fs::File::open(&path) else {
        return respond(stream, "404 Not Found", "text/plain", b"", "no-store").await;
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\n\
                        Cache-Control: no-store\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    if method == "HEAD" {
        return Ok(());
    }
    sent.store(0, Ordering::Relaxed);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n]).await?;
        total += n as u64;
        sent.store(total, Ordering::Relaxed);
        used();
    }
    stream.flush().await?;
    if total == size {
        whole.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn used() {
    *LAST_USE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

/// Serves the page on `listener` under `key`, each connection in a task of
/// its own, until siboot X quits.
///
/// In a task itself, never awaited where it's called: while a task works
/// something out, `rt::check_in` lets the other tasks go on, but not the
/// future `block_on` was given. Up to 1.10.1 that was this one, and the page
/// got no answer for as long as an app was being signed.
pub fn serve(app: App, listener: TcpListener, key: String) -> rt::JoinHandle<()> {
    rt::spawn(accept(app, listener, key))
}

async fn accept(app: App, listener: TcpListener, key: String) {
    *SERVED.lock().unwrap_or_else(|e| e.into_inner()) = Some(Served { port: listener.port(), key });
    used();
    let idle = app.clone();
    rt::spawn(async move {
        loop {
            rt::time::sleep(Duration::from_secs(5)).await;
            // An iPhone held somewhere would be let go of.
            if idle.busy() || idle.location.holding() {
                used();
                continue;
            }
            let since = LAST_USE.lock().unwrap_or_else(|e| e.into_inner()).map_or(Duration::ZERO, |t| t.elapsed());
            if since >= IDLE {
                logf!("idle for {} minutes: quitting", IDLE.as_secs() / 60);
                crate::rootshell::osc::say("siboot X quit after 10 idle minutes.");
                idle.location.shut().await;
                crate::state::end(0);
            }
        }
    });
    app.refresh_catalog();
    loop {
        let Ok(stream) = listener.accept().await else { continue };
        let app = app.clone();
        rt::spawn(async move {
            let _ = handle(stream, app).await;
        });
    }
}

async fn respond(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8], cache: &str) -> std::io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: {cache}\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n",
        body.len()
    ).into_bytes();
    out.extend_from_slice(body);
    stream.write_all(&out).await?;
    stream.flush().await
}

async fn json_reply(stream: &mut TcpStream, value: &Value) -> std::io::Result<()> {
    respond(stream, "200 OK", "application/json", value.to_string().as_bytes(), "no-store").await
}

async fn read_some(stream: &mut TcpStream, buf: &mut [u8], wait: Duration) -> std::io::Result<usize> {
    rt::time::timeout(wait, stream.read(buf)).await
        .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "nothing came")))
}

async fn handle(mut stream: TcpStream, app: App) -> std::io::Result<()> {
    let Some(served) = served() else { return Ok(()) };
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let end = loop {
        let n = read_some(&mut stream, &mut chunk, HEAD_WAIT).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16 * 1024 {
            return respond(&mut stream, "431 Too Large", "text/plain", b"", "no-store").await;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
    let (mut host, mut origin, mut kind, mut length) = (String::new(), None, String::new(), 0usize);
    let mut agent = String::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "host" => host = v.to_string(),
            "origin" => origin = Some(v.to_string()),
            "content-type" => kind = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase(),
            "content-length" => length = v.parse().unwrap_or(usize::MAX),
            "user-agent" => agent = v.to_string(),
            _ => {}
        }
    }
    let ours = [format!("127.0.0.1:{}", served.port), format!("localhost:{}", served.port)];
    if !ours.contains(&host) {
        return respond(&mut stream, "403 Forbidden", "text/plain", b"", "no-store").await;
    }
    let rest = path.strip_prefix('/').unwrap_or(&path);
    if let Some(share) = rest.strip_prefix("share/") {
        if method == "GET" || method == "HEAD" {
            let id = share.split('/').next().unwrap_or("");
            return send_share(&mut stream, &method, id).await;
        }
    }
    let (key, route) = rest.find('/').map_or((rest, ""), |i| (&rest[..i], &rest[i..]));
    if key != served.key {
        return respond(&mut stream, "404 Not Found", "text/plain", b"", "no-store").await;
    }
    // Safari opening the page says which iOS this iPhone runs (crate::ios):
    // iSH and rootshell can't tell otherwise.
    if method == "GET" && (route == "/" || route.starts_with("/api/state")) {
        crate::ios::note_page(&agent);
    }
    if route.is_empty() {
        let head = format!("HTTP/1.1 301 Moved Permanently\r\nLocation: /{key}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return stream.write_all(head.as_bytes()).await;
    }
    if method == "POST" && origin.as_deref().is_some_and(|o| !ours.iter().any(|h| o == format!("http://{h}"))) {
        return respond(&mut stream, "403 Forbidden", "text/plain", b"", "no-store").await;
    }
    let (route, query) = route.split_once('?').unwrap_or((route, ""));
    if method == "POST" && route == "/api/upload" {
        used();
        let reply = upload(&mut stream, &app, &buf[end..], length).await;
        used();
        return json_reply(&mut stream, &reply).await;
    }
    // A tweak picked on the Customize page, or a route on the Location page.
    if method == "POST" && (route == "/api/tweak" || route == "/api/route") {
        used();
        let reply = picked(&mut stream, &app, route == "/api/tweak", query, &buf[end..], length).await;
        used();
        return json_reply(&mut stream, &reply).await;
    }
    // An action's body: an icon at every size it has, a certificate, a switch
    // file (32 MB at most, base64) are the big ones.
    let most = if route == "/api/switch" { 48 << 20 } else { 8 << 20 };
    if length > most {
        return respond(&mut stream, "413 Too Large", "text/plain", b"", "no-store").await;
    }
    let mut body = buf[end..].to_vec();
    while body.len() < length {
        let n = read_some(&mut stream, &mut chunk, BODY_WAIT).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    match (method.as_str(), route) {
        ("GET", "/") => respond(&mut stream, "200 OK", "text/html; charset=utf-8", page().as_bytes(), "no-store").await,
        ("GET", r) if r.starts_with("/assets/") => {
            let name = r.trim_start_matches("/assets/").trim_end_matches(".png");
            match ART.iter().find(|(n, _)| *n == name) {
                Some((_, png)) => respond(&mut stream, "200 OK", "image/png", png, "private, max-age=86400").await,
                None => respond(&mut stream, "404 Not Found", "text/plain", b"", "no-store").await,
            }
        }
        ("GET", r) if r.starts_with("/map/") => {
            let tile: Vec<Option<u32>> = r["/map/".len()..].strip_suffix(".png").unwrap_or("").split('/')
                .map(|n| n.parse().ok().filter(|_| n.len() < 7 && n.bytes().all(|c| c.is_ascii_digit()))).collect();
            let got = match tile[..] {
                [Some(z), Some(x), Some(y)] => crate::maps::tile(z, x, y).await,
                _ => Err(String::new()),
            };
            match got {
                Ok((png, good)) => respond(&mut stream, "200 OK", "image/png", &png, &format!("private, max-age={good}")).await,
                Err(_) => respond(&mut stream, "404 Not Found", "text/plain", b"", "no-store").await,
            }
        }
        ("GET", "/certificate") => {
            // SideStore's answer to sidestore://certificate?callback_template=…,
            // opened in Safari: checked as a task, and nothing changes until
            // the user says yes to its popup.
            let started = match certificate_link(query) {
                Some((p12, password)) => app.spawn_task("certs", "Checking SideStore's certificate", move |app| async move {
                    app.use_certificate(p12, password).await
                }),
                None => Err("SideStore's answer carried no certificate siboot X can read.".into()),
            };
            if let Err(e) = started {
                app.note_failure("certs", "Use SideStore's certificate", &e);
            }
            let head = format!("HTTP/1.1 303 See Other\r\nLocation: /{key}/#certs\r\nContent-Length: 0\r\n\
                                Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).await
        }
        ("GET", "/api/state") => {
            json_reply(&mut stream, &app.snapshot_with(query != "light")).await
        }
        ("GET", "/api/catalog") => {
            let body = rt::off_thread(move || app.sources_catalog()).await;
            respond(&mut stream, "200 OK", "application/json", &body, "no-store").await
        }
        ("GET", "/api/icon") => {
            // A picture the user chose as an app's icon: by its name (app-icons/), or by the app installed with it
            // (Customize's; `v` changes with each install).
            let asked = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)).map(percent_decode)
                .map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let its = asked("app=");
            let picture = if its.is_empty() { crate::install::custom_icon(&asked("name=")) }
                          else { crate::customize::of_installed(&its).icon(180) };
            match picture {
                Some(png) => respond(&mut stream, "200 OK", "image/png", &png, "private, max-age=86400").await,
                None => respond(&mut stream, "404 Not Found", "text/plain", b"", "no-store").await,
            }
        }
        ("POST", "/api/switch") if kind == "application/json" => {
            // Settings › Switching from another version?: the switch file's
            // text (or a file siboot X found) and its password.
            let r: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            used();
            let reply = match app.switch_in(&s(&r, "text"), &s(&r, "password"), &s(&r, "path")).await {
                Ok(mut done) => {
                    done["ok"] = json!(true);
                    done
                }
                Err(e) => {
                    logf!("switch: {e}");
                    json!({"ok": false, "message": e})
                }
            };
            json_reply(&mut stream, &reply).await
        }
        ("GET", "/api/ping") => json_reply(&mut stream, &json!({"siboot X": true, "boot": crate::app::boot_id(), "busy": app.busy()})).await,
        ("GET", "/api/log") => {
            let text = std::fs::read_to_string(crate::state::path("sibootx.log")).unwrap_or_default();
            let tail: String = text.lines().rev().take(400).collect::<Vec<_>>().into_iter().rev()
                .map(|l| format!("{l}\n")).collect();
            respond(&mut stream, "200 OK", "text/plain; charset=utf-8", tail.as_bytes(), "no-store").await
        }
        ("POST", "/api/use") => {
            used();
            json_reply(&mut stream, &json!({})).await
        }
        ("POST", "/api/action") if kind == "application/json" => {
            used();
            let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let reply = action(&app, &request).await;
            json_reply(&mut stream, &reply).await
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"", "no-store").await,
    }
}

/// `%XX` decoded (a `+` stays a `+`: SideStore encodes base64's).
fn percent_decode(text: &str) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let (b'%', Some(Some(hi)), Some(Some(lo))) = (b[i], b.get(i + 1).map(|c| hex(*c)), b.get(i + 2).map(|c| hex(*c))) {
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// The .p12 and password in SideStore's callback, `data=<base64,
/// percent-encoded>&password=<as it is>`: the password comes last and may
/// hold an `&`.
fn certificate_link(query: &str) -> Option<(Vec<u8>, String)> {
    use base64::Engine;
    let (fields, password) = match query.find("password=") {
        Some(at) if at == 0 || query.as_bytes()[at - 1] == b'&' => (&query[..at], &query[at + "password=".len()..]),
        _ => (query, ""),
    };
    let data = fields.split('&').find_map(|f| f.strip_prefix("data="))?;
    let text: String = String::from_utf8(percent_decode(data)).ok()?.chars().filter(|c| !c.is_whitespace()).collect();
    let p12 = base64::engine::general_purpose::STANDARD.decode(&text)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim_end_matches('=')))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&text)).ok()?;
    let password = String::from_utf8(percent_decode(password)).unwrap_or_default();
    (p12.len() > 64 && p12.len() < 64 * 1024).then_some((p12, password))
}

/// Copies `text` through iSH's /dev/clipboard (the iPhone's pasteboard);
/// false where there's none. The page copies with Safari's clipboard first:
/// iOS keeps the pasteboard from iSH while it's behind Safari. Truncated, as
/// `echo > /dev/clipboard` opens it: without it iSH starts from what's on the
/// pasteboard, and a shorter text would keep the end of it.
fn copy(text: &str) -> bool {
    use std::io::Write;
    cfg!(feature = "ish") && std::fs::OpenOptions::new().write(true).truncate(true).open("/dev/clipboard")
        .and_then(|mut f| f.write_all(text.as_bytes())).is_ok()
}

fn s(r: &Value, k: &str) -> String {
    r.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn reply(result: Result<(), String>) -> Value {
    match result {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"ok": false, "message": e}),
    }
}

/// What a page shows, or why it can't.
fn shown(result: Result<Value, String>) -> Value {
    match result {
        Ok(mut v) => {
            v["ok"] = json!(true);
            v
        }
        Err(e) => json!({"ok": false, "message": e}),
    }
}

/// The app a page of Customize is for: "custom", or one of iLoader X's builds.
fn custom_key(r: &Value) -> Build {
    Build::from_key(&s(r, "app")).unwrap_or(Build::Custom)
}

/// What a tap on the page asks for. Long work runs as a task, and the
/// page follows it in the state.
async fn action(app: &App, r: &Value) -> Value {
    let a = s(r, "action");
    // `auto`: the page's own load as a tool's page opens, not a tap (Mobile Data Mode).
    app.quiet_next(r.get("auto") == Some(&Value::Bool(true)));
    match a.as_str() {
        "mobile_note" => {
            app.close_mobile_note();
            json!({"ok": true})
        }
        "choose" => {
            let build = Build::from_key(&s(r, "build")).unwrap_or(Build::ILoaderX);
            app.choose_build(build, Channel::from_key(&s(r, "channel")));
            json!({"ok": true})
        }
        "version" => {
            app.choose_version(r.get("index").and_then(Value::as_u64).map(|n| n as usize));
            json!({"ok": true})
        }
        "load_versions" => {
            app.load_versions();
            json!({"ok": true})
        }
        "install" => reply(app.start_install()),
        "cancel" => {
            app.cancel_install();
            json!({"ok": true})
        }
        "cancel_task" => {
            app.cancel_task();
            json!({"ok": true})
        }
        "dismiss" => {
            app.dismiss();
            json!({"ok": true})
        }
        "answer" => {
            let id = r.get("id").and_then(Value::as_u64).unwrap_or(0);
            let value = r.get("value").cloned().filter(|v| !v.is_null());
            json!({"ok": app.answer(id, value)})
        }
        "custom_link" => {
            let url = s(r, "url");
            reply(app.spawn_task("install", "Downloading the IPA", move |app| async move {
                app.custom_from_link(url.trim()).await
            }))
        }
        "custom_path" => {
            // `sibootx install PATH` run in another tab: the IPA it names.
            let path = s(r, "path");
            reply(app.spawn_task("install", "Reading the IPA", move |app| async move { app.custom_from_path(&path).await }))
        }
        "apps" => reply(app.spawn_task("apps", "Reading the iPhone", |app| async move { app.load_apps().await })),
        "refresh" => {
            let only = r.get("bundle_id").and_then(Value::as_str).map(str::to_string);
            reply(app.spawn_task("apps", "Refreshing", move |app| async move { app.refresh(only).await }))
        }
        "select_device" => match app.select_device(&s(r, "udid")).await {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "forget_device" => match app.forget_device(&s(r, "udid")).await {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "pair_other" => {
            let ip = s(r, "ip");
            reply(app.spawn_task("devices", "Pairing another iPhone", move |app| async move { app.pair_other(&ip).await }))
        }
        "find_devices" => reply(app.spawn_task("devices", "Looking on this Wi-Fi", |app| async move { app.find_devices().await })),
        "device_ip" => {
            let (udid, ip) = (s(r, "udid"), s(r, "ip"));
            reply(app.spawn_task("devices", "Checking the address", move |app| async move { app.set_device_ip(&udid, &ip).await }))
        }
        "profiles" => reply(app.spawn_task("profiles", "Reading the profiles", |app| async move { app.load_profiles().await })),
        "remove_profiles" => {
            let uuids = match r.get("uuids") {
                None | Some(Value::Null) => None,
                Some(Value::Array(list)) if !list.is_empty() && list.len() <= 500 => {
                    let v: Vec<String> = list.iter().filter_map(Value::as_str)
                        .filter(|u| !u.is_empty() && u.chars().count() <= 100).map(str::to_string).collect();
                    if v.len() != list.len() {
                        return json!({"ok": false, "message": "Choose the profiles to remove."});
                    }
                    Some(v)
                }
                _ => return json!({"ok": false, "message": "Choose the profiles to remove."}),
            };
            reply(app.spawn_task("profiles", "Removing profiles", move |app| async move { app.remove_profiles(uuids).await }))
        }
        "delete_app" => {
            let id = s(r, "bundle_id");
            reply(app.spawn_task("apps", "Deleting", move |app| async move { app.delete_app(&id).await }))
        }
        "certs" => reply(app.spawn_task("certs", "Reading the certificates", |app| async move { app.load_certs().await })),
        "revoke" => {
            let serial = s(r, "serial");
            reply(app.spawn_task("certs", "Revoking", move |app| async move { app.revoke(&serial).await }))
        }
        "export_cert" => match app.export_certificate(&s(r, "password")).await {
            Ok(file) => json!({"ok": true, "file": file}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "targets" => reply(app.spawn_task("pairing", "Scanning", |app| async move { app.load_targets().await })),
        "write_pairing" => {
            let only = r.get("bundle_id").and_then(Value::as_str).map(str::to_string);
            reply(app.spawn_task("pairing", "Writing the pairing", move |app| async move { app.write_pairing(only).await }))
        }
        "export_pairing" => match app.export_pairing() {
            Ok(file) => json!({"ok": true, "file": file}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        // Not while siboot X works with the pairing it would replace.
        "import_pairing" | "import_direct" if app.busy() => json!({"ok": false, "message": "siboot X is busy. Try again when it’s done."}),
        "import_pairing" => match app.import_pairing(&s(r, "data"), &s(r, "name")) {
            Ok((_, said)) => json!({"ok": true, "message": said}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "import_direct" => match app.import_lockdown(&s(r, "data"), &s(r, "name")) {
            Ok((_, said)) => json!({"ok": true, "message": said}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "check_direct" => reply(app.spawn_task("pairing", "Checking Direct Connection", |app| async move { app.check_direct().await })),
        "make_remote" => reply(app.spawn_task("pairing", "Making a Remote pairing record", |app| async move { app.make_remote().await })),
        "forget_direct" if app.busy() => json!({"ok": false, "message": "siboot X is busy. Try again when it’s done."}),
        "forget_direct" => {
            app.forget_direct().await;
            json!({"ok": true})
        }
        "pair_again" => reply(app.spawn_task("pairing", "Pairing", |app| async move { app.pair_again().await })),
        "portal" => reply(app.spawn_task("portal", "Reading the developer portal", |app| async move { app.load_portal().await })),
        "portal_add_device" | "portal_add_app_id" | "portal_add_group" => {
            let (name, value) = (s(r, "name"), s(r, "value"));
            let kind = a.trim_start_matches("portal_add_").to_string();
            let title = match kind.as_str() {
                "device" => "Registering a device",
                "app_id" => "Creating an App ID",
                _ => "Creating an app group",
            };
            reply(app.spawn_task("portal", title, move |app| async move { app.portal_add(&kind, &name, &value).await }))
        }
        "portal_delete" => {
            let (kind, id) = (s(r, "kind"), s(r, "id"));
            reply(app.spawn_task("portal", if kind == "group" { "Deleting an app group" } else { "Deleting an App ID" },
                                 move |app| async move { app.portal_delete(&kind, &id).await }))
        }
        "portal_profile" => match app.portal_profile(&s(r, "id")).await {
            Ok(file) => json!({"ok": true, "file": file}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "expiry_calendar" => match app.expiry_calendar() {
            Ok(file) => json!({"ok": true, "file": file}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "app_ids" => reply(app.spawn_task("entitlements", "Reading the App IDs", |app| async move { app.load_app_ids().await })),
        "capabilities" => {
            let id = s(r, "app_id");
            let caps: Vec<String> = r.get("capabilities").and_then(Value::as_array).into_iter().flatten()
                .filter_map(|c| c.as_str().map(str::to_string)).collect();
            reply(app.spawn_task("entitlements", "Asking Apple", move |app| async move { app.add_capabilities(&id, caps).await }))
        }
        "jit_apps" => reply(app.spawn_task("jit", "Reading the apps", |app| async move { app.load_jit_apps().await })),
        "lc_apps" => reply(app.spawn_task("jit", "Reading LiveContainer", |app| async move { app.load_lc_apps().await })),
        "jit" => {
            let (id, name, script) = (s(r, "bundle_id"), s(r, "name"), s(r, "script"));
            if r.get("lc").and_then(Value::as_bool) == Some(true) {
                return reply(app.spawn_task("jit", &format!("JIT for {name}"),
                                            move |app| async move { app.enable_jit_lc(&id, Some(script)).await }));
            }
            reply(app.spawn_task("jit", &format!("JIT for {name}"),
                                 move |app| async move { app.enable_jit(&id, &name, Some(script)).await }))
        }
        "sources_refresh" => {
            app.refresh_catalog();
            json!({"ok": true})
        }
        "add_source" => reply(app.add_source(&s(r, "url"))),
        "remove_source" => {
            app.remove_source(&s(r, "url"));
            json!({"ok": true})
        }
        "source_get" => {
            let (key, index) = (s(r, "key"), r.get("index").and_then(Value::as_u64).unwrap_or(0) as usize);
            reply(app.spawn_task("install", "Downloading from the source", move |app| async move {
                app.source_download(&key, index).await
            }))
        }
        "sign_out" => reply(app.sign_out(&s(r, "email")).await),
        "account_add" => reply(app.spawn_task("settings", "Add an Apple ID", |app| async move { app.add_account().await })),
        "account_use" => reply(app.use_account(&s(r, "email")).await),
        // Tools › Location (location.rs), for the page and the commands.
        "location" => app.location.act(app, r).await,
        // An app's Customize page (app/customizer.rs).
        "customize" => shown(app.customizer.open(app, custom_key(r))),
        "customize_get" => {
            let build = custom_key(r);
            reply(app.spawn_task("customize", &format!("Downloading {}", build.short()),
                                 move |app| async move { app.customizer.fetch(&app, build).await }))
        }
        "customize_set" => shown(app.customizer.set(app, custom_key(r), &r["choices"])),
        "customize_icon" => shown(app.customizer.set_icon(app, custom_key(r), &r["pictures"])),
        "customize_entitlements" => shown(app.customizer.set_entitlements(app, custom_key(r), &s(r, "name"), &s(r, "data"))),
        "customize_reset" => shown(app.customizer.reset(app, custom_key(r))),
        "crashes" => reply(app.spawn_task("crashes", "Looking for crash logs", |app| async move { app.find_crashes().await })),
        "crash_log" => shown(app.crash_log(&s(r, "name"))),
        "forget_team" => {
            app.forget_team();
            json!({"ok": true})
        }
        "forget_pairing" => {
            app.forget_pairing().await;
            json!({"ok": true})
        }
        // Checked against the server first (a few seconds), as BariStore does.
        "anisette" | "anisette_add" => {
            let url = s(r, "url");
            let result = if a == "anisette_add" { app.add_anisette(&url).await } else { app.set_anisette(&url).await };
            match result {
                Ok(m) => json!({"ok": true, "message": m}),
                Err(e) => json!({"ok": false, "message": e}),
            }
        }
        "anisette_on_device" => match app.anisette_on_device(r.get("on") == Some(&Value::Bool(true))).await {
            Ok(m) => json!({"ok": true, "message": m, "anisette": crate::apple::anisette::chosen().unwrap_or_default()}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "anisette_client" | "anisette_client_json" | "anisette_identity_reset" => {
            let yes = |k: &str| r.get(k) == Some(&Value::Bool(true));
            let result = match a.as_str() {
                "anisette_client" => match crate::apple::clientconfig::clean(r.get("values").unwrap_or(&Value::Null)) {
                    Ok(values) => app.set_anisette_client(values).await,
                    Err(e) => Err(e),
                },
                "anisette_client_json" => app.set_anisette_client_json(&s(r, "text"), yes("add")).await,
                _ => app.reset_anisette_identity(yes("keep")).await,
            };
            match result {
                Ok(m) => json!({"ok": true, "message": m, "client": crate::app::anisette_client()}),
                Err(e) => json!({"ok": false, "message": e}),
            }
        }
        "anisette_client_fetch" => match app.fetch_anisette_client().await {
            Ok((server, text)) => json!({"ok": true, "server": server, "json": text}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "anisette_client_export" => json!({"ok": true, "file": app.export_anisette_client()}),
        "anisette_remove" => {
            app.remove_anisette(&s(r, "url"));
            json!({"ok": true})
        }
        // Settings: the theme, the black background and the install defaults (BariStore's Options).
        "install_options" => reply(app.set_install_options(r.get("options").unwrap_or(&Value::Null))),
        "icon_upload" => match app.save_icon(&s(r, "data")) {
            Ok(name) => json!({"ok": true, "name": name}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        // My Apps › an app: Increased Memory Limit or its icon. With its IPA still here it's signed again at once
        // (its data stays); without, the change waits for its next signing.
        "app_options" => {
            let (id, name) = (s(r, "bundle_id"), s(r, "name"));
            let memory = r.get("increased_memory").and_then(Value::as_bool);
            let icon = r.get("icon").and_then(Value::as_str).map(str::to_string);
            if app.busy() {
                return json!({"ok": false, "message": "siboot X is busy. Try again when it’s done."});
            }
            match app.set_app_options(&id, memory, icon) {
                Ok(true) => reply(app.spawn_task("apps", &format!("Signing {name} again"),
                                                 move |app| async move { app.sign_again(&id).await })),
                Ok(false) => json!({"ok": true, "message": format!("Saved: {name} gets it when it's next signed.")}),
                Err(e) => json!({"ok": false, "message": e}),
            }
        }
        "enterprise" => {
            if app.busy() {
                return json!({"ok": false, "message": "siboot X is busy. Try again when it’s done."});
            }
            match app.use_enterprise(&s(r, "p12"), &s(r, "password"), &s(r, "profile")) {
                Ok(message) => json!({"ok": true, "message": message}),
                Err(e) => json!({"ok": false, "message": e}),
            }
        }
        "switch_files" => json!({"ok": true, "files": crate::switch::found()}),
        "enterprise_use" => match app.switch_enterprise(&s(r, "id")) {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "enterprise_stop" => match app.stop_enterprise(&s(r, "id")) {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "message": e}),
        },
        "check_self_update" => {
            let app = app.clone();
            rt::spawn(async move { let _ = app.check_self_update().await; });
            json!({"ok": true})
        }
        "check_updates" => reply(app.spawn_task("apps", "Checking for updates", |app| async move { app.check_updates().await })),
        "update_app" => {
            let (id, name) = (s(r, "bundle_id"), s(r, "name"));
            reply(app.spawn_task("apps", &format!("Updating {name}"), move |app| async move { app.update_app(&id).await }))
        }
        "update_all" => reply(app.spawn_task("apps", "Updating", |app| async move { app.update_all().await })),
        "set_channel" => reply(app.set_channel(&s(r, "bundle_id"), &s(r, "channel"))),
        "lc_certificate" => reply(app.spawn_task("apps", "Giving LiveContainer the certificate",
                                                 |app| async move { app.lc_certificate().await })),
        "lc_install" => {
            let (key, index, name) = (s(r, "key"), r.get("index").and_then(Value::as_u64).unwrap_or(0) as usize, s(r, "name"));
            reply(app.spawn_task("lc", &format!("Installing {name} to LiveContainer"), move |app| async move {
                app.lc_install(&key, index).await
            }))
        }
        "lc_install_link" => {
            let url = s(r, "url");
            reply(app.spawn_task("lc", "Install to LiveContainer", move |app| async move {
                app.lc_install_link(url.trim()).await
            }))
        }
        "lc_install_local" => {
            let name = s(r, "name");
            reply(app.spawn_task("lc", &format!("Installing {name} to LiveContainer"),
                                 |app| async move { app.lc_install_local().await }))
        }
        "sign_again" => {
            let (id, name) = (s(r, "bundle_id"), s(r, "name"));
            reply(app.spawn_task("apps", &format!("Signing {name} again"), move |app| async move { app.sign_again(&id).await }))
        }
        "import_certificate" => {
            let (data, password) = (s(r, "p12"), s(r, "password"));
            reply(app.spawn_task("certs", "Importing the certificate",
                                 move |app| async move { app.import_certificate(&data, &password).await }))
        }
        "settings" => {
            use crate::device::direct;
            let before = direct::enabled();
            let mut patch = r.get("settings").cloned().unwrap_or(Value::Null);
            if let Some(ip) = patch.as_object_mut().and_then(|p| p.remove("device_ip")) {
                if let Err(e) = app.set_loopback_ip(ip.as_str().unwrap_or("")) {
                    return json!({"ok": false, "message": e});
                }
            }
            crate::state::save_settings(&patch);
            if direct::enabled() != before {
                logf!("direct: turned {}", if before { "off" } else { "on" });
                direct::go_ahead();
                app.check_network();
            }
            json!({"ok": true})
        }
        "cache_size" => {
            let (cache, ipas) = app.cache_sizes();
            json!({"ok": true, "cache": cache, "ipas": ipas})
        }
        "clear_cache" => json!({"ok": true, "message": app.clear_cache()}),
        "clear_ipas" => json!({"ok": true, "message": app.clear_ipas()}),
        "reset" => {
            if app.busy() {
                return json!({"ok": false, "message": "siboot X is busy. Try again when it’s done."});
            }
            app.reset().await;
            json!({"ok": true})
        }
        // The report to share (BariStore's Options › Log); Run checks also tries the network, the tunnel and a
        // sign-in through the anisette server, which takes a moment.
        "log" | "checks" => json!({"ok": true, "message": crate::doctor::report(a == "checks").await}),
        // iSH's /dev/clipboard is the iPhone's pasteboard.
        "copy" => json!({"ok": copy(&s(r, "text"))}),
        "report" => match crate::doctor::report_issue(s(r, "kind") == "bug", &s(r, "title"), &s(r, "text"),
                                                       r["logs"] == json!(true),
                                                       &if r["crashes"] == json!(true) { app.crash_logs() } else { vec![] }).await {
            Ok((url, whole, cut)) => {
                // iSH has no way to open GitHub itself: the page's link does, on a tap.
                let copied = cut && copy(&whole);
                json!({"ok": true, "opened": false, "url": url, "whole": whole, "cut": cut, "copied": copied,
                       "message": if cut { "The report was too long for GitHub's link: it's copied, paste it there." }
                                  else { "Open GitHub to check your report and submit it." }})
            }
            Err(e) => json!({"ok": false, "message": e}),
        },
        "delete_download" => reply(crate::catalog::delete_kept(&s(r, "file"))),
        "devmode_show" | "devmode_on" => {
            let on = a == "devmode_on";
            reply(app.spawn_task("settings", "Developer Mode", move |app| async move { app.developer_mode(on).await }))
        }
        // A command's (commands.rs), answered with what it found.
        "check" if r["now"] == json!(true) => json!({"ok": true, "on": app.loopback_on().await}),
        "check" => {
            app.check_network();
            json!({"ok": true})
        }
        "update" => reply(app.spawn_task("about", "Checking for updates", |app| async move { app.update_siboot().await })),
        "quit" => {
            logf!("quit from the page");
            let app = app.clone();
            rt::spawn(async move {
                rt::time::sleep(Duration::from_millis(300)).await;
                app.location.shut().await;
                crate::state::end(0);
            });
            json!({"ok": true})
        }
        _ => json!({"ok": false, "message": format!("siboot X doesn't know “{a}”.")}),
    }
}

/// An IPA picked from Files, read for what it is.
async fn upload(stream: &mut TcpStream, app: &App, first: &[u8], length: usize) -> Value {
    let fail = |m: &str| json!({"ok": false, "message": m});
    if app.busy() {
        return fail("siboot X is busy. Try again when it’s done.");
    }
    let part = crate::catalog::downloads_dir().join(crate::app::CUSTOM_PART);
    if let Err(e) = received(stream, &part, first, length).await {
        return fail(e);
    }
    if !crate::catalog::is_zip(&part) {
        let _ = std::fs::remove_file(&part);
        return fail("That file isn't an IPA.");
    }
    match app.set_custom(&part) {
        Ok(custom) => json!({"ok": true, "custom": custom}),
        Err(e) => fail(&e),
    }
}

/// A small file picked for a tool's page, kept only while it's read: a tweak
/// for the app the query names, or a route.
async fn picked(stream: &mut TcpStream, app: &App, tweak: bool, query: &str, first: &[u8], length: usize) -> Value {
    let field = |k: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|(n, _)| *n == k)
        .map(|(_, v)| String::from_utf8_lossy(&percent_decode(&v.replace('+', " "))).into_owned()).unwrap_or_default();
    let part = crate::state::path(if tweak { "tweak.part" } else { "route.part" });
    if let Err(e) = received(stream, &part, first, length).await {
        return json!({"ok": false, "message": e});
    }
    let name = field("name");
    let result = if tweak {
        app.customizer.add_tweak(app, custom_key(&json!({"app": field("app")})), &name, &part)
    } else {
        let name = name.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("route");
        std::fs::read(&part).map_err(|e| e.to_string()).and_then(|data| app.location.load(&data, name))
    };
    let _ = std::fs::remove_file(&part);
    if let Err(e) = &result {
        logf!("{}: not read: {e}", if tweak { "customize: a tweak" } else { "location: a route" });
    }
    shown(result)
}

/// Writes the file sent to `part` a few MB at a time (never all in memory);
/// why it couldn't, with nothing left of it.
async fn received(stream: &mut TcpStream, part: &std::path::Path, first: &[u8], length: usize) -> Result<(), &'static str> {
    use std::io::Write;
    const PIECE: usize = 4 << 20;
    if length == 0 || length == usize::MAX {
        return Err("The file is empty.");
    }
    let _ = part.parent().map(crate::rootshell::files::make_dirs);
    let mut file = std::fs::File::create(part).map_err(|_| "Couldn't save the file.")?;
    let mut piece = vec![0u8; PIECE.min(length)];
    // The head came with at most a chunk of it.
    let mut filled = first.len().min(piece.len());
    piece[..filled].copy_from_slice(&first[..filled]);
    let mut got = filled;
    let mut saved = true;
    while got < length {
        let want = (piece.len() - filled).min(length - got);
        let n = read_some(stream, &mut piece[filled..filled + want], BODY_WAIT).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        filled += n;
        got += n;
        if filled == piece.len() {
            saved = rt::block_in_place(|| file.write_all(&piece)).is_ok();
            filled = 0;
            if !saved {
                break;
            }
        }
    }
    if saved && filled > 0 {
        saved = rt::block_in_place(|| file.write_all(&piece[..filled])).is_ok();
    }
    drop(file);
    if !saved || got < length {
        let _ = std::fs::remove_file(part);
        return Err(if saved { "Sending stopped before the end." } else { "Couldn't save the file (is the iPhone full?)." });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// The page is answered while a task works something out, as signing does.
    #[test]
    #[cfg_attr(not(feature = "ish"), ignore = "rootshell's sockets wait for each other on this one thread")]
    fn answers_while_a_task_is_busy() {
        use std::io::{Read, Write};
        let _home = crate::state::test_home();
        rt::block_on(async {
            let listener = TcpListener::bind(crate::free_port(None)).unwrap();
            let port = listener.port();
            let _server = serve(App::new(), listener, "k".into());
            let page = std::thread::spawn(move || {
                let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                write!(s, "GET /k/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").unwrap();
                let mut said = String::new();
                let _ = s.read_to_string(&mut said);
                said.starts_with("HTTP/1.1 200")
            });
            // As `main` waits: the work is a task's, the future here only waits for it.
            let answered = rt::spawn(async move {
                rt::block_in_place(|| {
                    let started = Instant::now();
                    while !page.is_finished() && started.elapsed() < Duration::from_secs(12) {
                        rt::check_in();
                    }
                    page.join().unwrap()
                })
            }).await.unwrap();
            assert!(answered, "no answer until the work was done");
        });
    }

    /// The page's own requests, over its real address.
    #[test]
    #[cfg_attr(not(feature = "ish"), ignore = "rootshell's sockets wait for each other on this one thread")]
    fn files_picked_and_what_a_tap_asks() {
        let _home = crate::state::test_home();
        crate::state::remove_tree(&crate::state::path("customize"));
        rt::block_on(async {
            let listener = TcpListener::bind(crate::free_port(None)).unwrap();
            let url = format!("http://127.0.0.1:{}/k", listener.port());
            let app = App::new();
            let server = serve(app.clone(), listener, "k".into());
            let client = crate::http::Client::builder().timeout(Duration::from_secs(20)).fresh_connections().build();
            let act = |r: Value| {
                let ask = client.post(format!("{url}/api/action")).json(&r);
                async move { ask.send().await.unwrap().json::<Value>().await.unwrap() }
            };
            let send = |to: &str, data: Vec<u8>| {
                let ask = client.post(format!("{url}/api/{to}")).body(data);
                async move { ask.send().await.unwrap().json::<Value>().await.unwrap() }
            };
            // An IPA over more than one piece, then a tweak for it.
            let noise: Vec<u8> = (0..2_500_000u32).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
            let files = crate::tweaks::tests::app_files(&[], &[("noise", noise)]);
            let ipa = std::fs::read(crate::tweaks::tests::ipa_at("web.ipa", &files)).unwrap();
            assert!(ipa.len() > 8 << 20);
            let got = send("upload", ipa).await;
            assert_eq!((&got["ok"], &got["custom"]["bundle_id"]), (&json!(true), &json!("com.a")), "{got}");
            let library = crate::sign::macho::tests::plain(&[crate::sign::macho::tests::SYSTEM]);
            let got = send("tweak?app=custom&name=My%20tweak.dylib", library).await;
            assert_eq!((&got["ok"], &got["tweaks"][0]["name"]), (&json!(true), &json!("My tweak.dylib")), "{got}");
            assert_eq!(send("tweak?app=custom&name=x", vec![]).await["message"], "The file is empty.");
            assert_eq!(send("tweak?app=custom&name=x", b"no tweak".to_vec()).await["ok"], false);
            assert_eq!(send("upload", b"no zip".to_vec()).await["message"], "That file isn't an IPA.");
            assert!(["tweak.part", "route.part"].iter().all(|n| !crate::state::path(n).exists()));
            let gpx = r#"<gpx><trk><trkseg><trkpt lat="45" lon="9"/><trkpt lat="45.001" lon="9"/></trkseg></trk></gpx>"#;
            assert_eq!(send("route?name=Way.gpx", gpx.into()).await["ok"], true);
            assert_eq!(app.location.shown()["route"]["name"], "Way");
            let got = act(json!({"action": "customize", "app": "custom"})).await;
            assert_eq!((&got["ok"], &got["contents"]["name"]), (&json!(true), &json!("Ay")));
            assert_eq!(act(json!({"action": "customize_set", "app": "custom", "choices": {"name": "Bee"}})).await["choices"]["name"], "Bee");
            assert_eq!(act(json!({"action": "customize_reset", "app": "custom"})).await["ok"], true);
            assert_eq!(act(json!({"action": "settings", "settings": {"device_ip": "x"}})).await["ok"], false);
            assert_eq!(act(json!({"action": "settings", "settings": {"device_ip": "", "sounds": false}})).await["ok"], true);
            assert_eq!(app.snapshot()["settings"]["sounds"], false);
            assert_eq!(act(json!({"action": "settings", "settings": {"sounds": true}})).await["ok"], true);
            for wrong in [json!({"action": "crash_log", "name": "../x"}), json!({"action": "account_use", "email": "x@example.com"}),
                          json!({"action": "location", "do": "nothing"})] {
                assert_eq!(act(wrong.clone()).await["ok"], false, "{wrong}");
            }
            for tile in ["map/1/2.png", "map/+1/0/0.png", "map/99/0/0.png", "map/x/0/0.png", "map/1/2/3/4.png"] {
                assert_eq!(client.get(format!("{url}/{tile}")).send().await.unwrap().status().as_u16(), 404, "{tile}");
            }
            server.abort();
            app.reset().await;
        });
    }

    #[test]
    fn sidestores_answer_is_read() {
        let p12: Vec<u8> = (0..300u32).map(|i| (i * 7 % 256) as u8).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&p12);
        let encoded: String = b64.chars().map(|c| match c {
            '+' => "%2B".to_string(), '/' => "%2F".to_string(), '=' => "%3D".to_string(), c => c.to_string(),
        }).collect();
        let (got, password) = certificate_link(&format!("data={encoded}&password=A1&B2")).unwrap();
        assert_eq!((got, password.as_str()), (p12.clone(), "A1&B2"));
        let (got, password) = certificate_link(&format!("data={b64}")).unwrap();
        assert_eq!((got, password.as_str()), (p12, ""));
        assert!(certificate_link("password=x").is_none());
        assert!(certificate_link("data=%%%").is_none());
        assert_eq!(percent_decode("a%2Bb%zz%4"), b"a+b%zz%4");
    }

    #[test]
    fn every_action_the_page_sends_is_answered() {
        let server = include_str!("web.rs");
        let sent: Vec<&str> = PAGE.split("act('").skip(1).filter_map(|r| r.split('\'').next())
            .filter(|a| !a.is_empty() && a.chars().all(|c| c.is_ascii_lowercase() || c == '_')).collect();
        assert!(sent.contains(&"portal_profile") && sent.contains(&"expiry_calendar"));
        for a in sent {
            assert!(server.contains(&format!("\"{a}\"")), "{a}");
        }
    }

    #[test]
    fn the_page_knows_its_terminal() {
        assert!(super::page().contains(&format!("data-host=\"{}\"", crate::rootshell::HOST)));
    }

    #[test]
    fn the_page_sets_text_never_markup() {
        for risky in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"] {
            assert!(!PAGE.contains(risky), "{risky}");
        }
        for (name, png) in ART {
            assert!(png.starts_with(b"\x89PNG"), "{name}");
            assert!(PAGE.contains(name), "{name} is unused");
        }
    }
}
