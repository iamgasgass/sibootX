//! `sibootx` for rootshell: iLoader X, from a terminal. It installs
//! iLoader X, SideStore, LiveContainer + SideStore, Madeira, AltStore or
//! any IPA onto the iPhone it runs on, signed with your Apple ID, with no
//! computer, and has iLoader X's tools: sideloaded apps and their
//! refresh, certificates, pairing, entitlements, JIT and sources.
//!
//! rootshell runs WASI Preview 1 programs in a hidden web view and lends
//! them its sockets and TLS, so this is one WebAssembly program, the way
//! BariStore runs in rootshell: its own runtime on rootshell's one thread
//! (rt), HTTP client, pairing host, tunnel, TCP stack, device services,
//! Apple sign-in and code signing. Its page looks and works like
//! iLoader X's app, in Safari, served on this iPhone's loopback
//! (web.rs); rootshell's Location Diary Mode keeps siboot X running behind
//! Safari and Settings. Open Minis, which ran siboot X as a Linux binary
//! (../minis), is gone from the App Store.

mod app;
mod apple;
mod catalog;
mod courier;
mod der;
mod device;
mod devices;
mod doctor;
mod enterprise;
mod expiry;
mod handoff;
mod http;
mod install;
mod ios;
mod lcapps;
mod log;
mod mdns;
mod net;
mod netlinks;
mod pairing;
mod png;
mod rootshell;
mod rt;
mod sign;
mod siphash;
mod sources;
mod srp;
mod state;
mod switch;
mod update;
mod web;

use serde_json::json;
use sha2::{Digest, Sha256};
use std::process::ExitCode;
use std::time::Duration;

use rootshell::osc::{say, style, BOLD, CYAN, DIM, GREEN};

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOCATOR: rootshell::Nudging = rootshell::Nudging;

/// iSH: dlmalloc keeps the memory it got from the system and hands it out
/// again, where musl's allocator maps and unmaps at many allocations, each
/// a system call iSH emulates at a cost.
#[cfg(feature = "ish")]
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

/// Terminal lines are 34 columns at most: the smallest iPhone upright, in
/// rootshell's 13 pt font.
pub const COLUMNS: usize = 34;

const USAGE: &str = "sibootx          open siboot X
sibootx refresh  refresh your apps
sibootx refresh BUNDLE-ID
                 refresh one app
sibootx openjit APP
                 open APP with JIT
                 (its bundle id)
sibootx openjit lc APP
                 open APP with JIT
                 in LiveContainer
                 (its identifier)
sibootx install IPA [--lc]
                 install an IPA
                 (an https link or
                 a file), or into
                 LiveContainer
sibootx expiry [--json]
                 when apps expire
sibootx update   update siboot X
sibootx log      print the log
sibootx --version";

#[derive(Debug, PartialEq)]
enum Command {
    Open,
    Update,
    Log,
    /// `sibootx refresh [BUNDLE-ID]`: every app (or that one) refreshed,
    /// through the running siboot X or without the page (siboot 2.1.0).
    Refresh { only: Option<String> },
    /// `sibootx openjit APP [script]`: an app opened with JIT; `lc`: `sibootx
    /// openjit lc APP [script]`, an app inside LiveContainer (its identifier
    /// as Tools › JIT › In LiveContainer shows it).
    OpenJit { app: String, script: Option<String>, lc: bool },
    /// `sibootx install IPA [--lc]`: an IPA, by its link or a file, signed
    /// and installed as the Install tab's Custom, or handed to LiveContainer.
    InstallIpa { target: String, lc: bool },
    /// `sibootx expiry [--json]`: when the apps siboot X installed expire,
    /// soonest first, for a Shortcut too.
    Expiry { json: bool },
    Version,
    Help,
    /// The install line's step (install.sh): the `sibootx` command.
    Install,
    /// `sibootx verify FILE SHA256`: whether FILE is the build the install
    /// script carries the SHA-256 of (rootshell has no sha256sum).
    Verify { file: String, sha256: String },
}

fn parse(args: &[String]) -> Result<Command, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] => Ok(Command::Open),
        ["update"] => Ok(Command::Update),
        ["log"] => Ok(Command::Log),
        ["refresh"] => Ok(Command::Refresh { only: None }),
        ["refresh", id] => Ok(Command::Refresh { only: Some(id.to_string()) }),
        ["openjit", "lc", app] => Ok(Command::OpenJit { app: app.to_string(), script: None, lc: true }),
        ["openjit", "lc", app, script] if device::jit::SCRIPTS.contains(script) =>
            Ok(Command::OpenJit { app: app.to_string(), script: Some(script.to_string()), lc: true }),
        ["openjit", "lc", ..] => Err("openjit lc takes the identifier of an app inside LiveContainer, and a \
                                     script (detach, universal, legacy, geode or macios)".into()),
        ["openjit", app] => Ok(Command::OpenJit { app: app.to_string(), script: None, lc: false }),
        ["openjit", app, script] if device::jit::SCRIPTS.contains(script) =>
            Ok(Command::OpenJit { app: app.to_string(), script: Some(script.to_string()), lc: false }),
        ["openjit", ..] => Err("openjit takes an app's bundle id, and a script \
                               (detach, universal, legacy, geode or macios)".into()),
        ["install"] => Ok(Command::Install),
        ["install", rest @ ..] => install_args(rest).map(|(target, lc)| Command::InstallIpa { target, lc })
            .ok_or_else(|| "install takes an IPA's https link or a file, and --lc to put it in LiveContainer".into()),
        ["expiry"] => Ok(Command::Expiry { json: false }),
        ["expiry", "--json"] => Ok(Command::Expiry { json: true }),
        ["-V" | "--version"] => Ok(Command::Version),
        ["-h" | "--help" | "help"] => Ok(Command::Help),
        ["verify", file, sha] => Ok(Command::Verify { file: file.to_string(), sha256: sha.to_ascii_lowercase() }),
        [other, ..] => Err(format!("unrecognised argument `{other}`")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let _ = rootshell::files::make_dirs(&state::home());
    // A panic ends the program (WebAssembly can't unwind): its words go to
    // the log first.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        logf!("crash: {info}");
        default_hook(info);
    }));
    if args.first().map(String::as_str) == Some("--join") {
        return rt::block_on(join(&args[1..]));
    }
    #[cfg(debug_assertions)]
    if args.first().map(String::as_str) == Some("dev") {
        return match dev(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                say(&format!("dev: {e}"));
                ExitCode::FAILURE
            }
        };
    }
    match parse(&args) {
        Err(problem) => {
            say(&format!("sibootx: {problem}"));
            say(USAGE);
            ExitCode::from(2)
        }
        Ok(Command::Help) => {
            say(USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            say(&format!("siboot X {}", env!("CARGO_PKG_VERSION")));
            ExitCode::SUCCESS
        }
        Ok(Command::Log) => {
            match std::fs::read_to_string(state::path("sibootx.log")) {
                Ok(text) => say(text.trim_end()),
                Err(_) => say("siboot X hasn't run yet."),
            }
            ExitCode::SUCCESS
        }
        Ok(Command::Install) => {
            set_up_command();
            ExitCode::SUCCESS
        }
        Ok(Command::Expiry { json }) => {
            let (entries, now) = (expiry::listed(install::installed()), install::now());
            if json {
                say(&expiry::as_json(&entries, now));
            } else if entries.is_empty() {
                say("No apps.");
            } else {
                for e in &entries {
                    say(&format!("{}: {}", one_line(&e.name), expiry::left(e.expires, now)));
                }
            }
            ExitCode::SUCCESS
        }
        Ok(Command::Refresh { only }) => rt::block_on(async move {
            let request = match &only {
                Some(id) => json!({"action": "refresh", "bundle_id": id}),
                None => json!({"action": "refresh"}),
            };
            match Running::load() {
                Some(r) if answers(&r).await => follow_there(&r, request, "Can't refresh").await,
                _ => {
                    logf!("siboot X {} refreshing {}, without the page", env!("CARGO_PKG_VERSION"),
                          only.as_deref().unwrap_or("every app"));
                    #[cfg(feature = "ish")]
                    rootshell::keepalive::start();
                    loopback();
                    let app = app::App::new();
                    // No page to answer on: Mobile Data Mode isn't offered.
                    app.set_headless();
                    if app.spawn_task("apps", "Refreshing", move |a| async move { a.refresh(only).await }).is_err() {
                        say("Can't refresh: siboot X is busy.");
                        return ExitCode::from(1);
                    }
                    follow_here(&app, "Can't refresh").await
                }
            }
        }),
        Ok(Command::OpenJit { app: name, script, lc }) => rt::block_on(async move {
            let (bundle_id, shown) = if lc {
                (name.trim().to_string(), lcapps::name_of(&name))
            } else {
                app::jit_target(&name)
            };
            let failing = format!("Can't open {shown} with JIT");
            if let Some(r) = Running::load() {
                if answers(&r).await {
                    let request = json!({"action": "jit", "lc": lc, "bundle_id": bundle_id, "name": shown,
                                         "script": script.clone().unwrap_or_default()});
                    return follow_there(&r, request, &failing).await;
                }
            }
            #[cfg(feature = "ish")]
            rootshell::keepalive::start();
            loopback();
            let app = app::App::new();
            app.set_headless(); // no page: Mobile Data Mode isn't offered
            let title = format!("JIT for {shown}");
            let (id, shown2) = (bundle_id.clone(), shown.clone());
            let started = if lc {
                app.spawn_task("jit", &title, move |a| async move { a.enable_jit_lc(&id, script).await })
            } else {
                app.spawn_task("jit", &title, move |a| async move { a.enable_jit(&id, &shown2, script).await })
            };
            if started.is_err() {
                say(&format!("{failing}: siboot X is busy."));
                return ExitCode::from(1);
            }
            let code = follow_here(&app, &failing).await;
            // An app that is served (an emulator's JIT requests) is served
            // until it lets go or quits, before the command ends.
            while device::jit::serving() > 0 {
                rt::time::sleep(Duration::from_millis(500)).await;
            }
            code
        }),
        Ok(Command::InstallIpa { target, lc }) => rt::block_on(install_ipa(target, lc)),
        Ok(Command::Update) => rt::block_on(async {
            match update::run(&|line| say(&line)).await {
                Ok(msg) => {
                    say(&msg);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    say(&format!("! {e}"));
                    ExitCode::FAILURE
                }
            }
        }),
        Ok(Command::Verify { file, sha256 }) => match std::fs::read(&file) {
            Ok(bytes) if hex::encode(Sha256::digest(&bytes)) == sha256 => ExitCode::SUCCESS,
            Ok(_) => {
                say("! The download isn't the build");
                say("  this install line carries.");
                ExitCode::from(1)
            }
            Err(e) => {
                say(&format!("! Couldn't read {file}: {e}"));
                ExitCode::from(1)
            }
        },
        Ok(Command::Open) => {
            let code = rt::block_on(open());
            let _ = std::fs::remove_file(state::path("running"));
            state::end(code)
        }
    }
}

/// siboot X's WireGuard server (device/wireguard.rs, siboot 2.3.0's
/// Loopback) while siboot X runs: its page, and `refresh` and `openjit`
/// without it. It lets the port go as siboot X ends (`state::end`), an
/// update's restart too. Not with a stand-in iPhone (SIBOOTX_DEVICE: tests),
/// nor in rootshell's WebAssembly build, which has no UDP server.
fn loopback() {
    #[cfg(not(target_arch = "wasm32"))]
    if std::env::var_os("SIBOOTX_DEVICE").is_none() {
        device::wireguard::start();
    }
}

/// Where siboot X answers: "<port> <key>" in ~/.sibootx/running.
struct Running {
    port: u16,
    key: String,
}

impl Running {
    fn load() -> Option<Running> {
        let text = std::fs::read_to_string(state::path("running")).ok()?;
        let mut parts = text.split_whitespace();
        Some(Running { port: parts.next()?.parse().ok()?, key: parts.next()?.to_string() })
    }

    fn save(&self) {
        let _ = state::write_private(&state::path("running"), format!("{} {}", self.port, self.key).as_bytes());
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/{}/", self.port, self.key)
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The answer of a task the command followed, in one plain line (a
/// Shortcut gets the command's output, as BariStore's).
fn ended(task: &serde_json::Value, failing: &str, asked: Option<&str>) -> ExitCode {
    let error = one_line(task["error"].as_str().unwrap_or(""));
    if let Some(q) = asked {
        say(&format!("{failing}: {q} needs an answer on siboot X's page. Open siboot X and try there."));
        ExitCode::from(1)
    } else if !error.is_empty() {
        let mut c = error.chars();
        let first = c.next().map(|f| f.to_lowercase().collect::<String>()).unwrap_or_default();
        say(&format!("{failing}: {first}{}", c.as_str()));
        ExitCode::from(1)
    } else {
        let result = one_line(task["result"].as_str().unwrap_or(""));
        say(if result.is_empty() { "Done." } else { &result });
        ExitCode::SUCCESS
    }
}

/// A task of a siboot X without the page (none ran): its answer. A question
/// it asks (a certificate to revoke, a download to confirm) needs the page:
/// it's answered with Cancel and said.
async fn follow_here(app: &app::App, failing: &str) -> ExitCode {
    let mut asked: Option<String> = None;
    loop {
        rt::time::sleep(Duration::from_millis(300)).await;
        let snapshot = app.snapshot();
        if let Some(q) = snapshot["question"].as_object() {
            asked = Some(q.get("title").and_then(|t| t.as_str()).filter(|t| !t.is_empty()).unwrap_or("A question").to_string());
            if let Some(id) = q.get("id").and_then(|i| i.as_u64()) {
                app.answer(id, None);
            }
        }
        let task = &snapshot["task"];
        if task.is_object() && task["running"] == false {
            return ended(task, failing, asked.as_deref());
        }
    }
}

/// A task of the running siboot X: started there, its answer here; its page
/// shows a question it asks.
async fn follow_there(r: &Running, request: serde_json::Value, failing: &str) -> ExitCode {
    let client = http::Client::builder().timeout(Duration::from_secs(8)).fresh_connections().build();
    let get = |path: &str| {
        let (client, url) = (client.clone(), format!("{}{path}", r.url()));
        async move {
            client.get(url).send().await.ok()?.json::<serde_json::Value>().await.ok()
        }
    };
    if get("api/ping").await.is_some_and(|p| p["busy"] == true) {
        say(&format!("{failing}: siboot X is busy with something else."));
        return ExitCode::from(1);
    }
    let started = async {
        client.post(format!("{}api/action", r.url())).json(&request).send().await.ok()?
            .json::<serde_json::Value>().await.ok()
    }.await;
    if started.as_ref().map(|s| s["ok"] == true) != Some(true) {
        let why = started.as_ref().and_then(|s| s["message"].as_str()).unwrap_or("siboot X didn't answer").to_string();
        say(&format!("{failing}: {why}"));
        return ExitCode::from(1);
    }
    let (mut lost, mut shown) = (0, false);
    loop {
        rt::time::sleep(Duration::from_millis(500)).await;
        let Some(snapshot) = get("api/state").await else {
            lost += 1;
            if lost == 10 {
                say(&format!("{failing}: siboot X stopped answering."));
                return ExitCode::from(1);
            }
            continue;
        };
        lost = 0;
        if snapshot["question"].is_object() && !shown {
            shown = true;
            open_page(&r.url());
        }
        let task = &snapshot["task"];
        if task.is_object() && task["running"] == false {
            return ended(task, failing, None);
        }
    }
}

/// `sibootx install IPA [--lc]`'s words after `install`: (the IPA, into
/// LiveContainer), or None when they aren't that.
fn install_args(args: &[&str]) -> Option<(String, bool)> {
    let lc = args.iter().filter(|a| **a == "--lc").count();
    let rest: Vec<&&str> = args.iter().filter(|a| **a != "--lc").collect();
    if rest.len() != 1 || lc > 1 || rest[0].trim().is_empty() || rest[0].starts_with('-') {
        return None;
    }
    Some((rest[0].trim().to_string(), lc == 1))
}

fn is_link(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// `sibootx install IPA [--lc]`: an IPA, by its link or a file, signed and
/// installed as the Install tab's Custom (the options it keeps), or handed
/// to LiveContainer (`--lc`): a link LiveContainer downloads itself, a file
/// siboot X serves it. Through the running siboot X when there is one (its
/// page shows what it asks), else here without the page. LiveContainer opens
/// from siboot X's page in Safari, so `--lc` needs the running siboot X.
async fn install_ipa(target: String, lc: bool) -> ExitCode {
    let failing = "Can't install";
    let target = if is_link(&target) {
        target
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
        let p = match target.strip_prefix("~/") {
            Some(rest) => std::path::Path::new(&home).join(rest),
            None => std::env::current_dir().map(|d| d.join(&target)).unwrap_or_else(|_| target.clone().into()),
        };
        let p = p.to_string_lossy().into_owned();
        if !std::path::Path::new(&p).is_file() {
            say(&format!("{failing}: there's no file at {p}."));
            return ExitCode::from(1);
        }
        p
    };
    let link = is_link(&target);
    let request = if lc && link {
        json!({"action": "lc_install_link", "url": target})
    } else if link {
        json!({"action": "custom_link", "url": target})
    } else {
        json!({"action": "custom_path", "path": target})
    };
    if let Some(r) = Running::load() {
        if answers(&r).await {
            if lc {
                // The page follows LiveContainer's link: it comes in front.
                open_page(&r.url());
            }
            let code = follow_there(&r, request, failing).await;
            if code != ExitCode::SUCCESS || (lc && link) {
                return code;
            }
            if lc {
                return follow_there(&r, json!({"action": "lc_install_local", "name": "IPA"}), failing).await;
            }
            return install_there(&r, failing).await;
        }
    }
    if lc {
        say(&format!("{failing}: LiveContainer opens from siboot X's page. Open siboot X, then run this again."));
        return ExitCode::from(1);
    }
    logf!("siboot X {} installing {target}, without the page", env!("CARGO_PKG_VERSION"));
    #[cfg(feature = "ish")]
    rootshell::keepalive::start();
    loopback();
    let app = app::App::new();
    app.set_headless(); // no page: Mobile Data Mode isn't offered
    let t = target.clone();
    let started = if link {
        app.spawn_task("install", "Downloading the IPA", move |a| async move { a.custom_from_link(&t).await })
    } else {
        app.spawn_task("install", "Reading the IPA", move |a| async move { a.custom_from_path(&t).await })
    };
    if started.is_err() {
        say(&format!("{failing}: siboot X is busy."));
        return ExitCode::from(1);
    }
    let code = follow_here(&app, failing).await;
    if code != ExitCode::SUCCESS {
        return code;
    }
    if let Err(e) = app.start_install() {
        say(&format!("{failing}: {}", one_line(&e)));
        return ExitCode::from(1);
    }
    let mut seen: Vec<u64> = Vec::new();
    let mut asked: Option<String> = None;
    loop {
        rt::time::sleep(Duration::from_millis(500)).await;
        let snapshot = app.snapshot();
        if let Some(q) = snapshot["question"].as_object() {
            let id = q.get("id").and_then(|i| i.as_u64()).unwrap_or(0);
            if !seen.contains(&id) {
                seen.push(id);
                asked = Some(q.get("title").and_then(|t| t.as_str()).filter(|t| !t.is_empty())
                    .unwrap_or("A question").to_string());
                app.answer(id, None);
            }
        }
        if let Some(code) = install_ended(&snapshot, failing, asked.as_deref()) {
            return code;
        }
    }
}

/// The running siboot X's install of the IPA it was given, followed here.
async fn install_there(r: &Running, failing: &str) -> ExitCode {
    let client = http::Client::builder().timeout(Duration::from_secs(8)).fresh_connections().build();
    let started = async {
        client.post(format!("{}api/action", r.url())).json(&json!({"action": "install"})).send().await.ok()?
            .json::<serde_json::Value>().await.ok()
    }.await;
    if started.as_ref().map(|s| s["ok"] == true) != Some(true) {
        let why = started.as_ref().and_then(|s| s["message"].as_str()).unwrap_or("siboot X didn't answer").to_string();
        say(&format!("{failing}: {}", one_line(&why)));
        return ExitCode::from(1);
    }
    let (mut lost, mut shown) = (0, false);
    loop {
        rt::time::sleep(Duration::from_millis(500)).await;
        let snapshot = async {
            client.get(format!("{}api/state", r.url())).send().await.ok()?.json::<serde_json::Value>().await.ok()
        }.await;
        let Some(snapshot) = snapshot else {
            lost += 1;
            if lost == 10 {
                say(&format!("{failing}: siboot X stopped answering."));
                return ExitCode::from(1);
            }
            continue;
        };
        lost = 0;
        if snapshot["question"].is_object() && !shown {
            shown = true;
            open_page(&r.url());
        }
        if let Some(code) = install_ended(&snapshot, failing, None) {
            return code;
        }
    }
}

/// An install's answer (the Install tab's run) in plain lines once it has
/// ended; None while it runs. `asked`: a question answered with Cancel here
/// (it needs the page).
fn install_ended(snapshot: &serde_json::Value, failing: &str, asked: Option<&str>) -> Option<ExitCode> {
    let run = &snapshot["run"];
    if run["running"] == true {
        return None;
    }
    let error = one_line(run["error"].as_str().unwrap_or(""));
    if !error.is_empty() {
        if let Some(q) = asked {
            say(&format!("{failing}: {q} needs an answer on siboot X's page. Open siboot X and try there."));
        } else {
            let mut c = error.chars();
            let first = c.next().map(|f| f.to_lowercase().collect::<String>()).unwrap_or_default();
            say(&format!("{failing}: {first}{}", c.as_str()));
        }
        return Some(ExitCode::from(1));
    }
    let done = &run["done"];
    if !done.is_object() {
        say(&format!("{failing}: the install stopped."));
        return Some(ExitCode::from(1));
    }
    let title = one_line(done["title"].as_str().unwrap_or(""));
    say(if title.is_empty() { "Installed." } else { &title });
    for note in done["notes"].as_array().into_iter().flatten().filter_map(|n| n.as_str()) {
        say(&one_line(note));
    }
    if done["trust"] == true {
        say("Last step: trust it in Settings › General › VPN & Device Management.");
    }
    Some(ExitCode::SUCCESS)
}

/// Whether a siboot X answers at `r` (one running in another tab).
async fn answers(r: &Running) -> bool {
    let client = http::Client::builder().timeout(Duration::from_secs(4)).fresh_connections().build();
    match client.get(format!("{}api/ping", r.url())).send().await {
        Ok(reply) => reply.status().is_success(),
        Err(_) => false,
    }
}

/// `sibootx.wasm --join …`, which the `sibootx` command runs first while
/// siboot X may be running in another tab (`live`): rootshell holds a new
/// tab's ifconfig, curl and mkdir until the program in another tab ends, so
/// the command runs none of them before this. Opens the running one's page
/// (the install line also sets up the command) and ends with success; ends
/// with 1 when none answers, and the command then starts one.
async fn join(args: &[String]) -> ExitCode {
    match Running::load() {
        Some(r) if answers(&r).await => {
            if args.len() == 1 && args[0] == "install" {
                set_up_command();
            } else if args.first().map(String::as_str) == Some("install") {
                // rootshell holds this tab until the other ends: the page installs it.
                say("siboot X runs in another tab:");
                say("install the IPA from its page.");
            }
            say(&style(BOLD, "siboot X is running already."));
            open_page(&r.url());
            ExitCode::SUCCESS
        }
        _ => {
            let _ = std::fs::remove_file(state::live_path());
            ExitCode::from(1)
        }
    }
}

/// Opens the page in Safari: rootshell does it with its Settings › Terminal
/// › Open Links from Programs on; else the link below opens with a touch
/// and hold (the address is too long for a line).
#[cfg(not(feature = "ish"))]
fn open_page(url: &str) {
    rootshell::osc::open_url(url);
    say(&format!("{} {}", style(GREEN, "▶"), style(BOLD, &rootshell::osc::link(url, "Open siboot X"))));
    say(&style(DIM, "(no Safari? touch and hold it)"));
}

/// Opens the page in iSH: iSH opens no link by itself, but its terminal
/// (hterm) opens an OSC 8 link in Safari when it's tapped
/// (hterm_text_attributes.js, `hterm.openUrl` → iSH's `openLink`). The
/// address also goes to the clipboard and is printed whole, for a paste.
#[cfg(feature = "ish")]
fn open_page(url: &str) {
    let copied = rootshell::osc::open_url(url);
    say(&format!("{} {}", style(GREEN, "▶"), style(BOLD, &rootshell::osc::link(url, "Tap here to open siboot X"))));
    say(&style(DIM, if copied { "(or paste it in Safari: copied)" } else { "(or copy this into Safari:)" }));
    say(url);
}

/// What to set once, before the first start, in iSH: lines of 34 columns
/// at most. ../ish/README.md says the same in more words.
#[cfg(feature = "ish")]
const CHECKLIST: &[&str] = &[
    "Before you start:",
    "",
    "1. Developer Mode: On",
    "   Settings › Privacy & Security",
    "2. Loopback: On, on Wi-Fi",
    "   (in WireGuard: siboot X shows",
    "   how)",
    "3. Location for iSH: Always",
    "   (keeps siboot X running behind",
    "   Safari: iSH asks, or Settings",
    "   › Privacy › Location Services)",
    "4. Local Network: Allow",
    "   (when iSH asks)",
    "5. The first time: a pairing file",
    "   (LL Pair on the App Store;",
    "   siboot X shows the steps)",
];

/// What to set once, before the first start: lines of 34 columns at most.
/// The README says the same in more words.
#[cfg(not(feature = "ish"))]
const CHECKLIST: &[&str] = &[
    "Before you start:",
    "",
    "1. Developer Mode: On",
    "   Settings › Privacy & Security",
    "   (not there? it shows once",
    "   siboot X starts pairing)",
    "2. LocalDevVPN: Connect, on Wi-Fi",
    "3. rootshell › Settings › General",
    "   Location Diary Mode: On",
    "   Terminal Notifications: On",
    "4. rootshell › Settings › Terminal",
    "   Open Links from Programs: On",
    "5. Local Network: Allow",
    "   (when rootshell asks)",
];

/// The checklist, the first time siboot X starts, until Return.
fn first_start() {
    let seen = state::path("welcomed");
    if seen.exists() {
        return;
    }
    for (i, line) in CHECKLIST.iter().enumerate() {
        say(&if i == 0 { style(&format!("{BOLD};{CYAN}"), line) } else { line.to_string() });
    }
    say("");
    say(&style(BOLD, "Press Return to open siboot X."));
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let _ = state::write_private(&seen, b"");
    say("");
}

/// A port no program on the iPhone listens on: the last one while it's
/// free, so a page left open in Safari finds siboot X again.
fn free_port(saved: Option<u16>) -> u16 {
    if let Some(p) = saved.filter(|p| !net::in_use(*p)) {
        return p;
    }
    loop {
        let p = 49200 + rand::random::<u16>() % 12000;
        if p != 62078 && !net::in_use(p) {
            return p;
        }
    }
}

/// siboot X: serves its page until it's quit (its page's ⏻, Ctrl-C, ten
/// idle minutes).
async fn open() -> i32 {
    if !rootshell::has_recv_timeouts() {
        say("Update rootshell from the App Store");
        say("first: this one is too old for");
        say("siboot X.");
        return 1;
    }
    let saved = Running::load();
    if let Some(r) = saved.as_ref() {
        if answers(r).await {
            say(&style(BOLD, "siboot X is running already."));
            open_page(&r.url());
            return 0;
        }
    }
    say(&style(BOLD, &format!("siboot X {}", env!("CARGO_PKG_VERSION"))));
    say(&style(DIM, "by iamgasgass"));
    say("");
    first_start();
    let running = Running {
        port: free_port(saved.as_ref().map(|r| r.port)),
        key: saved.map(|r| r.key).filter(|k| k.len() == 32).unwrap_or_else(|| hex::encode(rand::random::<[u8; 16]>())),
    };
    let listener = match net::TcpListener::bind(running.port) {
        Ok(l) => l,
        Err(e) => {
            say(&format!("siboot X can't serve its page on port {}: {e}", running.port));
            return 1;
        }
    };
    running.save();
    let _ = state::write_private(&state::live_path(), app::boot_id().as_bytes());
    device::session::note_wifi();
    #[cfg(feature = "ish")]
    rootshell::keepalive::start();
    loopback();
    #[cfg(feature = "ish")]
    if let Some(own) = pairing::dnssd::points_here() {
        // Left on Manual after pairing: the iPhone has no DNS but siboot X's.
        let serving = pairing::dnssd::ensure_started(own).is_ok();
        logf!("dns: this iPhone's DNS points at itself; siboot X serving it: {serving}");
        say(&style(BOLD, "! This iPhone's DNS still points"));
        say(&style(BOLD, "  at itself. Set it back:"));
        say("  Settings › Wi-Fi › ⓘ ›");
        say("  Configure DNS › Automatic");
        say(&style(DIM, if serving { "  (siboot X answers DNS meanwhile)" } else { "  (no DNS until you do)" }));
        say("");
    }
    let _ = pairing::imported::name(); // an imported pairing file's name stays out of the log
    logf!("{}", doctor::device_line());
    logf!("siboot X {} starting on port {} in {}", env!("CARGO_PKG_VERSION"), running.port, rootshell::HOST);
    open_page(&running.url());
    say("");
    say(if cfg!(feature = "ish") { "siboot X runs in iSH. It quits" } else { "siboot X runs in this tab. It quits" });
    say(&style(DIM, "after 10 idle minutes, with Quit"));
    say(&style(DIM, "in its Settings, or with Ctrl-C."));
    web::serve(app::App::new(), listener, running.key).await;
    0
}

/// The `sibootx` command, as `sibootx install` puts it in rootshell's startup
/// file, ~/.rootshellrc (sourced in every new tab; the functions it defines
/// stay in the tab's shell). One line, so rootshell's line-by-line fallback
/// reads it too. A siboot X may be running in another tab: rootshell then
/// holds this tab's mkdir and ifconfig until that one ends, so only the
/// shell's own `[` and `cd` come before `sibootx.wasm --join`, which opens
/// the running one's page. Otherwise it saves `ifconfig`'s output: whether
/// the iPhone is on Wi-Fi, and its address for pairing's announcement,
/// which a WebAssembly program can't ask for (mdns.rs, device/session.rs).
/// An update ends siboot X with `update::UPDATED`: the new build starts at
/// once.
const ROOTSHELLRC: &str = "# >>> sibootx >>> (https://github.com/iamgasgass/sibootX)
sibootx() { cd ~ || return 1; if [ -f .sibootx/live ] && sibootx.wasm --join \"$@\"; then return 0; fi; [ -d .sibootx ] || mkdir .sibootx; ifconfig > .sibootx/ifconfig.txt 2>/dev/null; while sibootx.wasm \"$@\"; [ $? -eq 75 ]; do set --; done; }
# <<< sibootx <<<
";

/// The `sibootx` command in iSH: a script in /usr/local/bin (iSH's shell
/// runs as root) that starts siboot X again after an update
/// (`update::UPDATED`), as ~/.rootshellrc's function does.
#[cfg(feature = "ish")]
const ISH_COMMAND: &str = "#!/bin/sh
# siboot X for iSH (https://github.com/iamgasgass/sibootX/tree/main/ish)
while \"$HOME/.sibootx/bin/sibootx-i586\" \"$@\"; [ $? -eq 75 ]; do set --; done
";

/// `sibootx install` in iSH: the `sibootx` command.
#[cfg(feature = "ish")]
fn set_up_command() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::Path::new("/usr/local/bin/sibootx");
    let _ = rootshell::files::make_dirs(path.parent().unwrap());
    let done = std::fs::write(path, ISH_COMMAND)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)));
    match done {
        Ok(()) => say(&format!("{} sibootx command set up", style(GREEN, "✓"))),
        Err(e) => say(&format!("Couldn't set up the sibootx command: {e}")),
    }
}

/// `sibootx install`: the `sibootx` command in ~/.rootshellrc (an older one
/// replaced).
#[cfg(not(feature = "ish"))]
fn set_up_command() {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| "/".into());
    let rc = home.join(".rootshellrc");
    let old = std::fs::read_to_string(&rc).unwrap_or_default();
    match std::fs::write(&rc, with_command(&old)) {
        Ok(()) => say(&format!("{} sibootx command set up", style(GREEN, "✓"))),
        Err(e) => say(&format!("Couldn't set up the sibootx command: {e}")),
    }
}

/// `old` (a ~/.rootshellrc) with siboot X's lines in place of any earlier ones.
#[cfg_attr(feature = "ish", allow(dead_code))]
fn with_command(old: &str) -> String {
    let mut kept = String::new();
    let mut ours = false;
    for line in old.lines() {
        if line.starts_with("# >>> sibootx >>>") {
            ours = true;
        } else if line.starts_with("# <<< sibootx <<<") {
            ours = false;
        } else if !ours {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    if !kept.is_empty() && !kept.ends_with("\n\n") {
        kept.push('\n');
    }
    kept.push_str(ROOTSHELLRC);
    kept
}

/// `sibootx dev sign <in.ipa> <out.ipa> <cert.der> <key.pk8.der> <team>`
/// (debug builds only): signs an IPA as an install does, with a stand-in
/// profile and the entitlements every profile has, for checking the
/// signatures off the iPhone.
#[cfg(debug_assertions)]
fn dev(args: &[String]) -> Result<(), String> {
    use plist::Value;
    use sign::bundle::{self, Kind, Plan, Signing};
    let usage = "dev sign <in.ipa> <out.ipa> <cert.der> <key.pk8.der> <team>";
    let [what, input, output, cert, key, team] = args else { return Err(usage.into()) };
    if what != "sign" {
        return Err(usage.into());
    }
    let leaf = std::fs::read(cert).map_err(|e| e.to_string())?;
    let key = {
        use rsa::pkcs8::DecodePrivateKey;
        rsa::RsaPrivateKey::from_pkcs8_der(&std::fs::read(key).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?
    };
    let started = std::time::Instant::now();
    let mut ipa = bundle::Ipa::read(std::path::Path::new(input), &|_, _| {})?;
    let main = ipa.main_app()?;
    let main_new = install::new_identifier(&main.id, team);
    let mut entitlements = plist::Dictionary::new();
    entitlements.insert("application-identifier".into(), Value::String(format!("{team}.{main_new}")));
    entitlements.insert("com.apple.developer.team-identifier".into(), Value::String(team.clone()));
    entitlements.insert("get-task-allow".into(), Value::Boolean(true));
    let mut planned = std::collections::HashMap::new();
    for b in ipa.bundles()?.iter().filter(|b| b.kind != Kind::Framework) {
        let new_id = if b.dir == main.dir { main_new.clone() }
                     else { b.id.replacen(&main.id, &main_new, 1) };
        say(&format!("{} {} -> {new_id}", b.dir, b.id));
        planned.insert(b.dir.clone(), Signing { new_id, profile: b"profile".to_vec(), entitlements: entitlements.clone() });
    }
    let common_name = der::cert_info(&leaf).ok().and_then(|i| der::name_value(i.subject, "2.5.4.3")).unwrap_or_default();
    let plan = Plan {
        identity: sign::codesign::Identity { leaf, chain: vec![], key, team: team.clone(), common_name },
        bundles: planned, info_edits: Default::default(), add_files: vec![], loads: Default::default(),
    };
    bundle::sign(&mut ipa, &plan, &mut |n, t| say(&format!("signed {n} of {t}")))?;
    let size = ipa.write(std::path::Path::new(output))?;
    say(&format!("{size} bytes in {:.1} s", started.elapsed().as_secs_f64()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Vec<String> {
        text.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn commands_parse() {
        assert_eq!(parse(&[]).unwrap(), Command::Open);
        assert_eq!(parse(&line("update")).unwrap(), Command::Update);
        assert_eq!(parse(&line("log")).unwrap(), Command::Log);
        assert_eq!(parse(&line("expiry --json")).unwrap(), Command::Expiry { json: true });
        assert!(parse(&line("expiry x")).is_err());
        assert_eq!(parse(&line("verify bin/x.wasm ABC")).unwrap(),
                   Command::Verify { file: "bin/x.wasm".into(), sha256: "abc".into() });
        assert_eq!(parse(&line("refresh")).unwrap(), Command::Refresh { only: None });
        assert_eq!(parse(&line("refresh com.a.b")).unwrap(), Command::Refresh { only: Some("com.a.b".into()) });
        assert!(parse(&line("refresh a b")).is_err());
        assert_eq!(parse(&line("openjit com.a.b")).unwrap(),
                   Command::OpenJit { app: "com.a.b".into(), script: None, lc: false });
        assert_eq!(parse(&line("openjit com.a.b geode")).unwrap(),
                   Command::OpenJit { app: "com.a.b".into(), script: Some("geode".into()), lc: false });
        assert_eq!(parse(&line("openjit lc com.a.b")).unwrap(),
                   Command::OpenJit { app: "com.a.b".into(), script: None, lc: true });
        assert_eq!(parse(&line("openjit lc com.a.b legacy")).unwrap(),
                   Command::OpenJit { app: "com.a.b".into(), script: Some("legacy".into()), lc: true });
        assert_eq!(parse(&line("install")).unwrap(), Command::Install);
        assert_eq!(parse(&line("install a.ipa")).unwrap(), Command::InstallIpa { target: "a.ipa".into(), lc: false });
        assert_eq!(parse(&line("install --lc https://x/a.ipa")).unwrap(),
                   Command::InstallIpa { target: "https://x/a.ipa".into(), lc: true });
        assert_eq!(parse(&line("install a.ipa --lc")).unwrap(), Command::InstallIpa { target: "a.ipa".into(), lc: true });
        assert_eq!(parse(&["install".to_string(), "/a b/c.ipa".to_string()]).unwrap(),
                   Command::InstallIpa { target: "/a b/c.ipa".into(), lc: false });
        for bad in ["check", "log now", "pair", "verify x", "openjit", "openjit a nonsense", "openjit lc",
                    "openjit lc a nonsense", "openjit lc a universal more", "install --lc", "install a b",
                    "install a --lc --lc", "install -x", "install a --lc x"] {
            assert!(parse(&line(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_command_replaces_an_older_one_and_keeps_the_rest() {
        let first = with_command("alias ll='ls -l'\n");
        assert!(first.starts_with("alias ll='ls -l'\n\n# >>> sibootx >>>"));
        assert_eq!(with_command(&first.replace("set --; done; }", "old; }")), first);
        assert_eq!(with_command("").matches("sibootx() {").count(), 1);
        assert!(CHECKLIST.iter().chain(USAGE.lines().collect::<Vec<_>>().iter()).all(|l| l.chars().count() <= COLUMNS));
    }
}
