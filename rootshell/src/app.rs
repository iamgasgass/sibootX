//! siboot X while it runs: iLoader X's app, served as a page. The state
//! the page shows, the install run with iLoader X's eight steps, the one
//! tool task at a time, the popups it asks through, and the device and
//! Apple sessions it keeps between them (BariStore's app.rs is the model).

use plist::{Dictionary, Value};
use serde::Serialize;
use serde_json::{json, Value as Json};
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, Mutex as AsyncMutex};

use crate::apple::{accounts, anisette, clientconfig, gsa, portal, storelogin};
use crate::catalog::{self, Build, Channel, Release};
use crate::customize::{self, Kept};
use crate::device::{direct, jit, services, session::{self, OpenError, Session}};
use crate::handoff::{self, SignIn};
use crate::install::{self, Installed};
use crate::pairing::{flow, imported, record::PairingRecord};
use crate::{courier, crashes, devices, expiry, lcapps, logf, rt, sources, state};

/// An IPA on its way into downloads/Custom.ipa.
pub const CUSTOM_PART: &str = "Custom.part";

mod customizer;
mod direct_link;
mod identities;
mod mobile;
mod store;
use direct_link::{direct_view, keep_for_direct};
use mobile::Need;

/// iLoader X's eight steps, as its Install tab names them.
const STEPS: [&str; 8] = ["network", "pair", "connect", "signin", "download", "sign", "install", "finish"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    Pending,
    Active,
    /// Running, but waiting on the user.
    Waiting,
    Done,
    Failed,
}

#[derive(Clone, Serialize)]
pub struct StepView {
    pub key: &'static str,
    pub title: String,
    pub state: StepState,
}

/// What to do about a stop, as iLoader X's guides say it.
#[derive(Clone, Serialize)]
pub struct Guide {
    pub title: String,
    pub steps: Vec<String>,
    /// A button: an action of the page's ("devmode_show", "certs") or a link.
    pub action: Option<(String, String)>,
}

/// Turn on Loopback's words (the page's popup says the same).
const LOOPBACK_WHY: &str = "siboot X reaches this iPhone through a VPN that hands its connections back to it. \
                            LocalDevVPN did that, and it’s gone from the App Store: use WireGuard.";
const LOOPBACK_STEPS: &[&str] = &[
    "Get WireGuard from the App Store.",
    "Tap Save Loopback.conf and save it in Files. In WireGuard, tap +, then Create from file or archive, and pick it.",
    "Turn on Loopback in WireGuard, then come back and tap Continue.",
];
const LOOPBACK_NOTES: &[&str] = &[
    "WireGuard works only while siboot X runs.",
    "Still have LocalDevVPN? Connecting it works too.",
    "Or Clash Mi: add its Loopback profile (iamgasgass.github.io/iLoaderX/loopback.html) and Connect it.",
];
/// WireGuard on the App Store.
#[cfg(not(target_arch = "wasm32"))]
pub const WIREGUARD_STORE: &str = "https://apps.apple.com/app/id1441195209";

/// What the page's Turn on Loopback needs: WireGuard's App Store page,
/// Loopback.conf (its name and text, saved from the page) and how siboot
/// X's server is doing. Null in rootshell's WebAssembly build (no server).
fn loopback_info() -> Json {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::device::wireguard;
        let (code, seen) = wireguard::status();
        json!({
            "wireguard_store": WIREGUARD_STORE, "conf": "Loopback.conf", "text": wireguard::CONFIG,
            "server": match code { wireguard::STATUS_ANSWERING => "answering", wireguard::STATUS_TAKEN => "taken", _ => "stopped" },
            "seen": seen.map(|d| d.as_secs()),
        })
    }
    #[cfg(target_arch = "wasm32")]
    Json::Null
}

/// An install's guide for a route check that failed (session::route).
fn route_guide(why: &str) -> Guide {
    if session::remote().is_some() {
        return Guide { title: "Reach the other iPhone".into(), action: None,
                       steps: vec!["Keep both iPhones on the same Wi-Fi.".into(), "Unlock the other iPhone.".into(),
                                   "Tap Install again.".into()] };
    }
    if why == session::MOBILE_DATA_WIREGUARD {
        return Guide { title: "Join Wi-Fi".into(), action: None,
                       steps: vec!["Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.".into(),
                                   "Tap Install again.".into()] };
    }
    if why == session::WIREGUARD_TAKEN {
        return Guide { title: "Close the other app".into(), action: None,
                       steps: vec!["Swipe SideStore and iLoader X away in the App Switcher.".into(), "Tap Install again.".into()] };
    }
    if cfg!(target_arch = "wasm32") {
        return Guide { title: "Connect LocalDevVPN".into(), action: None,
                       steps: vec!["Join Wi-Fi.".into(), "Open LocalDevVPN and tap Connect.".into(), "Tap Install again.".into()] };
    }
    Guide { title: "Turn on Loopback".into(), action: Some(("Set up Loopback".into(), "loopback".into())),
            steps: vec!["Join Wi-Fi.".into(), "Turn on Loopback in WireGuard.".into(), "Tap Install again.".into()] }
}

/// How an install ended well.
#[derive(Clone, Serialize)]
pub struct Done {
    pub title: String,
    pub notes: Vec<String>,
    /// The Apple ID isn't trusted on this iPhone yet.
    pub trust: bool,
    /// The app's URL scheme, for an Open button.
    pub open: Option<String>,
    /// LiveContainer's certificate import link, for its JIT-less mode.
    pub lc_certificate: Option<String>,
    /// Installed on another iPhone (Tools › Devices): its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

/// The Install tab's run.
#[derive(Clone, Default, Serialize)]
pub struct Run {
    pub build: String,
    pub name: String,
    pub running: bool,
    pub steps: Vec<StepView>,
    pub status: String,
    pub progress: Option<u32>,
    pub error: String,
    pub guide: Option<Guide>,
    pub done: Option<Done>,
}

/// A tool's task (a refresh, a revoke, JIT…), shown on its page.
#[derive(Clone, Default, Serialize)]
pub struct Task {
    pub tool: String,
    pub title: String,
    pub status: String,
    pub progress: Option<u32>,
    pub running: bool,
    pub error: String,
    pub result: String,
    /// An app's link for the page to open (iSH can't open apps; Safari can):
    /// LiveContainer's, while the task waits for it.
    pub open: String,
}

/// A popup waiting for an answer.
#[derive(Clone, Default, Serialize)]
pub struct Question {
    pub id: u64,
    /// "signin" | "code" | "choice" | "confirm" | "guide" | "pairing"
    pub kind: String,
    pub title: String,
    pub message: String,
    pub options: Vec<String>,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
    pub button: String,
    /// A confirm's other button, when it isn't Cancel.
    pub cancel: String,
    pub email: String,
    /// A pairing question that also takes a pairing file picked on the
    /// page: answered `{"import": <base64>}`.
    pub import: bool,
    /// Only this Apple ID will do: it can't be changed.
    pub only: bool,
    /// A guide with Turn on Loopback's buttons too (WireGuard's App Store
    /// page, Save Loopback.conf).
    pub loopback: bool,
    /// Mobile Data Mode's (kind "mobile"): "offer", "airplane_on" or
    /// "airplane_off"; the offer's Wi-Fi tip and its "This iPhone Is on
    /// Wi-Fi" answer; what a popup that closes by itself still waits for.
    pub stage: String,
    pub tip: String,
    pub wifi: bool,
    pub waiting: Option<String>,
}

#[derive(Clone, Default, Serialize)]
pub struct DeviceInfo {
    pub paired: bool,
    pub name: String,
    pub udid: String,
    pub model: String,
    pub ios: String,
    pub devmode: Option<bool>,
    pub vpn: Option<bool>,
    /// On mobile data alone, as far as siboot X tells (Mobile Data Mode).
    pub mobile: Option<bool>,
    /// The pairing file's name when siboot X connects with one imported.
    pub imported: String,
    /// Direct Connection (device/direct.rs): this iPhone's address when
    /// lockdownd answers there without a VPN, "" when it doesn't
    /// (`direct_why`: why), None before it was looked at.
    pub direct: Option<String>,
    pub direct_why: String,
}

#[derive(Clone, Default, Serialize)]
pub struct AccountInfo {
    pub email: String,
    pub team: String,
    pub team_name: String,
    pub free: Option<bool>,
}

/// What the Install tab will install.
#[derive(Clone, Serialize)]
pub struct Choice {
    pub build: Build,
    pub channel: Channel,
    /// One picked under Advanced; None takes the newest.
    pub version: Option<Release>,
}

/// An IPA of the user's, for Custom.
#[derive(Clone, Serialize)]
pub struct Custom {
    pub path: String,
    pub name: String,
    pub bundle_id: String,
    pub version: String,
    pub size: u64,
    /// One of iLoader X's builds, set up as its download is.
    pub recognized: Option<Build>,
    /// Its bundles besides the app that need an App ID of their own, and how
    /// many of them Remove extensions takes out.
    pub extensions: usize,
    pub removable: usize,
}

#[derive(Default)]
struct Inner {
    device: DeviceInfo,
    account: AccountInfo,
    /// Every Apple ID signed in here (Settings › Apple ID).
    accounts: Vec<accounts::Saved>,
    /// Crash logs found, for the page (`find_crashes`).
    crashes: Option<Json>,
    choice: Option<Choice>,
    custom: Option<Custom>,
    run: Run,
    task: Option<Task>,
    question: Option<Question>,
    answers: HashMap<u64, oneshot::Sender<Option<Json>>>,
    next_id: u64,
    /// While pairing waits for Settings, and the code once it asks.
    pairing: Option<Option<String>>,
    /// How long iOS stopped siboot X while pairing waited (s; 0 none).
    pairing_stopped: u64,
    versions: Option<(String, Result<Vec<Release>, String>)>,
    madeira_stable: Option<bool>,
    apps: Option<Vec<Json>>,
    /// Tools › Profiles, once read (`profile_rows`).
    profiles: Option<Vec<Json>>,
    certs: Option<Vec<portal::CertSummary>>,
    /// How many of Xcode's certificates Tools › Certificates leaves out.
    certs_xcode: usize,
    targets: Option<Vec<Json>>,
    app_ids: Option<Vec<Json>>,
    /// A free team's App IDs: {free, left, max}.
    app_ids_info: Option<Json>,
    /// Tools › Developer portal, once read (`load_portal`).
    portal: Option<Json>,
    jit_apps: Option<Vec<Json>>,
    /// Tools › JIT › In LiveContainer: LiveContainer's apps, once read.
    lc_apps: Option<Vec<lcapps::LcApp>>,
    /// Whether the connected iPhone has TXM (JIT memory made by the debugger).
    jit_txm: bool,
    catalog: Vec<sources::App>,
    /// `about` what's installed, of the catalog it was made from.
    near: Option<(NearOf, Vec<sources::App>)>,
    sources: Vec<sources::Source>,
    refreshing: bool,
    /// The Install tab's Install options for the next install, over the
    /// defaults (Settings).
    options: Json,
    /// Where Custom's IPA came from (a source's version): its updates follow it.
    custom_source: Option<Json>,
    /// A newer siboot X published on the branch, once checked.
    self_update: Option<String>,
    /// The enterprise certificates kept (Settings › Signing), as the page shows them.
    enterprise: Vec<Json>,
    /// Tools › Devices › Look on this Wi-Fi: what answered, once looked.
    discovered: Option<Vec<Json>>,
    /// Mobile Data Mode, as the page shows it, and what the user started
    /// (app/mobile.rs).
    mobile: mobile::View,
    action: Option<mobile::Action>,
}

type Apple = (gsa::GrandSlam, gsa::Account);

/// What Developer portal › Client configuration shows: the values set, siboot
/// X's own, and the configuration as JSON.
pub fn anisette_client() -> Json {
    let values = clientconfig::current();
    json!({"values": values, "defaults": clientconfig::defaults(), "json": clientconfig::as_json(&values),
           "keep": state::settings()["keep_anisette_client"]})
}

/// The Apple ID's saved sign-in, and what the other anisette engine's is
/// called while it waits.
const BUSY: &str = "siboot X is busy. Try again when it’s done.";

/// Counts the catalogs (`catalog_rev`).
static CATALOG_REV: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Changes with every new catalog, and with every start: the page keeps the
/// one it has while siboot X starts again.
fn catalog_rev() -> u64 {
    static START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let start = START.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64).unwrap_or(0));
    start + CATALOG_REV.load(std::sync::atomic::Ordering::Relaxed)
}

/// What `Inner::near` was made from: where the catalog is, how long and
/// which, and the apps looked for in it.
type NearOf = (usize, usize, u64, Vec<String>);

#[derive(Clone)]
pub struct App {
    inner: Arc<Mutex<Inner>>,
    session: Arc<AsyncMutex<Option<Arc<Session>>>>,
    apple: Arc<AsyncMutex<Option<Arc<Apple>>>>,
    /// The Apple ID and password typed since siboot X opened: only
    /// a store's sign-in reads it (app/store.rs), and it's nowhere but in
    /// memory.
    typed: Arc<Mutex<Option<(String, String)>>>,
    /// Why the store being installed has no sign-in.
    store_note: Arc<Mutex<String>>,
    busy: Arc<AsyncMutex<()>>,
    run_handle: Arc<Mutex<Option<rt::JoinHandle<()>>>>,
    task_handle: Arc<Mutex<Option<rt::JoinHandle<()>>>>,
    /// Mobile Data Mode: no page to answer on; the next task is the page's
    /// own load; a dial in Airplane Mode; the note's watch (app/mobile.rs).
    headless: Arc<AtomicBool>,
    quiet_next: Arc<AtomicBool>,
    dialing: Arc<AtomicBool>,
    watching: Arc<AtomicBool>,
    /// Tools › Location.
    pub location: crate::location::Location,
    pub customizer: customizer::Customizer,
    /// What `find_crashes` read.
    crash_logs: Arc<Mutex<Vec<crashes::Report>>>,
    /// The Apple ID that has to sign now, whatever else is typed (identities.rs).
    only: Arc<Mutex<String>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn text(d: &Dictionary, k: &str) -> String {
    d.get(k).and_then(Value::as_string).unwrap_or("").to_string()
}

/// An installed app's name as its Home Screen shows it.
fn display_name(d: &Dictionary) -> String {
    [text(d, "CFBundleDisplayName"), text(d, "CFBundleName"), text(d, "CFBundleIdentifier")]
        .into_iter().find(|n| !n.is_empty()).unwrap_or_default()
}

const DEVMODE_OFF: &str = "Developer Mode is off.";
const NO_DEVICE: &str = "This iPhone isn't paired yet. Pair it in Tools › Pairing.";

/// Below iOS 27 Settings has no Pair with siboot X: a pairing file made on a
/// computer is imported instead (pairing/imported.rs), as iLoader X asks.
fn needs_pairing_file() -> String {
    format!("iOS {} can't pair with itself: that needs iOS 27. Import a pairing file made on a computer in Tools › \
             Pairing.", crate::ios::text())
}

fn imported_refused(name: &str) -> String {
    format!("This iPhone doesn't take the pairing file you imported ({name}): it's for another iPhone, or this one \
             was erased or its computers' trust reset since. Make a new one on a computer and import it.")
}

const IMPORT_STEPS: [&str; 4] = [
    "On a computer, open idevice_pair with this iPhone plugged in and unlocked.",
    #[cfg(not(feature = "ish"))]
    "Choose “Remote pairing” (iOS 26.4 and later need it; “Lockdown” works below), click “Create”, then “Save to \
     file…”. A jitterbugpair or StikDebug pairing file works below iOS 26.4 too.",
    #[cfg(feature = "ish")]
    "Choose “Remote pairing” (what Loopback needs from iOS 26.4 on) or “Lockdown” (Direct Connection, without a VPN; \
     Loopback too below iOS 26.4), click “Create”, then “Save to file…”. A jitterbugpair file is a Lockdown one.",
    "Put the file in Files on this iPhone (AirDrop, iCloud Drive).",
    "In siboot X, open Tools › Pairing and tap Import pairing file.",
];

/// When only Direct Connection could reach this iPhone (`record_alone`).
fn direct_guide() -> Guide {
    Guide { title: "Connect without a VPN".into(), action: Some(("Open Tools › Pairing".into(), "#tools/pairing".into())),
            steps: vec!["Join Wi-Fi, or turn on Personal Hotspot with Wi-Fi left on.".into(), "Keep this iPhone unlocked.".into(),
                        "In Tools › Pairing, tap Check Direct Connection: it says what's missing.".into()] }
}

/// Whether `record` goes nowhere through Loopback: a lockdown record alone,
/// from iOS 26.4 on. Not where iOS can't be told: Loopback is tried then.
fn closed_to_loopback(record: &PairingRecord) -> bool {
    record.host.is_none() && crate::ios::version().is_some() && !flow::lockdown_works()
}

/// Whether only Direct Connection opens with this iPhone's pairing.
fn record_alone() -> bool {
    session::remote().is_none() && direct::enabled() && flow::load_record().is_some_and(|r| closed_to_loopback(&r))
}

fn import_guide() -> Guide {
    Guide { title: "Import a pairing file".into(), steps: IMPORT_STEPS.iter().map(|s| s.to_string()).collect(),
            action: Some(("Open Tools › Pairing".into(), "#tools/pairing".into())) }
}

/// What only another iPhone's RemotePairing record reaches: lockdownd answers
/// through this iPhone's loopback alone.
fn lockdown_this_iphone(name: &str) -> String {
    format!("{name} holds only a lockdown record, which works for this iPhone alone, through Loopback. For another \
             iPhone import a remote pairing file (idevice_pair › Remote pairing), or pair it in Tools › Devices.")
}

/// Why there's no device yet: not paired, or (this iPhone below iOS 27,
/// which can't pair with itself) no pairing file imported.
fn not_paired() -> String {
    if session::remote().is_some() || flow::can_self_pair() { NO_DEVICE.into() } else { needs_pairing_file() }
}

impl App {
    pub fn new() -> App {
        if let Err(e) = accounts::recover() {
            logf!("accounts: {e}");
        }
        let app = App {
            inner: Arc::new(Mutex::new(Inner::default())),
            session: Arc::default(),
            apple: Arc::default(),
            typed: Arc::default(),
            store_note: Arc::default(),
            busy: Arc::default(),
            run_handle: Arc::default(),
            task_handle: Arc::default(),
            headless: Arc::default(),
            quiet_next: Arc::default(),
            dialing: Arc::default(),
            watching: Arc::default(),
            location: crate::location::Location::default(),
            customizer: Default::default(),
            crash_logs: Default::default(),
            only: Default::default(),
        };
        {
            let mut i = lock(&app.inner);
            *i = fresh_inner();
            if let Some(stopped) = stopped_task() {
                if stopped["tool"] == "install" {
                    let build = Build::from_key(stopped["build"].as_str().unwrap_or("")).unwrap_or(Build::ILoaderX);
                    i.run = Run { build: build.key().into(), name: stopped["title"].as_str().unwrap_or("").into(),
                                  steps: steps_for(build), error: stopped["error"].as_str().unwrap_or("").into(),
                                  ..Default::default() };
                } else {
                    i.task = Some(Task { tool: stopped["tool"].as_str().filter(|t| !t.is_empty()).unwrap_or("about").into(),
                                         title: stopped["title"].as_str().unwrap_or("").into(),
                                         error: stopped["error"].as_str().unwrap_or("").into(), ..Default::default() });
                }
            }
        }
        let _ = std::fs::remove_file(install::signed_path());
        app
    }

    // ------------------------------------------------------------ the page

    pub fn snapshot(&self) -> Json {
        self.snapshot_with(true)
    }

    /// The sources' apps, for the page: asked for when `catalog_rev` changed.
    /// Written out as it is: a source can list thousands.
    pub fn sources_catalog(&self) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct Catalog<'a> {
            rev: u64,
            catalog: &'a [sources::App],
        }
        let i = lock(&self.inner);
        serde_json::to_vec(&Catalog { rev: catalog_rev(), catalog: &i.catalog }).unwrap_or_default()
    }

    /// The state, with the sources' apps when `whole`. The page's own comes
    /// without: they're most of the state, and the page asks every 0.6 s
    /// while a task runs; in iSH, writing them out each time took from the
    /// upload.
    pub fn snapshot_with(&self, whole: bool) -> Json {
        let rev = catalog_rev();
        let mut i = lock(&self.inner);
        let choice = i.choice.clone().unwrap_or(Choice { build: Build::ILoaderX, channel: Channel::Stable, version: None });
        let builds: Vec<Json> = Build::ALL.iter().map(|b| json!({
            "key": b.key(), "name": b.name(), "short": b.short(),
            "channels": b.channels(i.madeira_stable == Some(true)),
        })).collect();
        let downloads: Vec<Json> = catalog::all_kept().into_iter().map(|(p, k)| json!({
            "file": p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            "name": k.build.name(), "channel": k.channel, "version": k.version, "size": k.size,
        })).collect();
        let installed = install::installed();
        let near_of = (i.catalog.as_ptr() as usize, i.catalog.len(), rev, wanted(&installed));
        if i.near.as_ref().is_none_or(|(of, _)| *of != near_of) {
            let near = about(&i.catalog, &near_of.3);
            i.near = Some((near_of, near));
        }
        let near = i.near.as_ref().map(|(_, near)| near.as_slice()).unwrap_or_default();
        let updates = sources_updates(near, &installed, &ios_of(&i.device));
        let tracks: serde_json::Map<String, Json> = installed.iter()
            .map(|e| (e.bundle_id.clone(), json!(tracks(near, e)))).collect();
        let customized = self.customizer.changed(i.custom.as_ref());
        // `own_icon`: the picture is Customize's, asked for by the app (api/icon?app=).
        let installed: Vec<Json> = installed.iter().map(|e| {
            let mut j = json!(e);
            j["own_icon"] = json!(customize::of_installed(&e.bundle_id).has_icon());
            j
        }).collect();
        let mut out = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "boot": boot_id(),
            "loopback": loopback_info(),
            "host": host_info(),
            "device": i.device,
            "account": i.account,
            "choice": choice,
            "builds": builds,
            "custom": i.custom,
            "run": i.run,
            "task": i.task,
            "question": i.question,
            "pairing": i.pairing.as_ref().map(|code| if i.pairing_stopped > 0 {
                json!({"code": code, "stopped": i.pairing_stopped})
            } else {
                json!({"code": code})
            }),
            "versions": i.versions.as_ref().map(|(k, r)| match r {
                Ok(list) => json!({"key": k, "list": list}),
                Err(e) => json!({"key": k, "error": e}),
            }),
            "apps": i.apps,
            "profiles": i.profiles,
            "certs": i.certs,
            "certs_xcode": i.certs_xcode,
            "targets": i.targets,
            "app_ids": i.app_ids,
            "app_ids_info": i.app_ids_info,
            "jit_apps": i.jit_apps,
            "lc_apps": i.lc_apps,
            "jit_txm": i.jit_txm,
            "sources": i.sources,
            "suggested": sources::suggested(&i.sources),
            "catalog": if whole { json!(i.catalog) } else { Json::Null },
            "catalog_rev": rev,
            "refreshing": i.refreshing,
            "updates": updates,
            "tracks": tracks,
            "self_update": i.self_update,
            "enterprise": i.enterprise,
            "mobile": i.mobile,
            "installed": installed,
            "downloads": downloads,
            "anisette": anisette::chosen().unwrap_or_default(),
            "anisette_added": anisette::added(),
            "anisette_client": anisette_client(),
            "settings": state::settings(),
            "options": install_options(&i.options),
        });
        out["accounts"] = json!(i.accounts);
        out["crashes"] = json!(i.crashes);
        // Tools › Devices (beside: the macro's recursion has its limit).
        out["devices"] = devices_view();
        // iLoader X's anisette list, with each server's library.
        out["anisette_servers"] = anisette::LIST.iter()
            .map(|(name, url)| json!({"name": name, "url": url, "library": anisette::library(url).key()}))
            .collect();
        out["discovered"] = json!(i.discovered);
        out["portal"] = json!(i.portal);
        // Below iOS 27 this iPhone takes a pairing file (siboot 2.4.0).
        out["self_pair"] = json!(flow::can_self_pair());
        out["lockdown_works"] = json!(flow::lockdown_works());
        out["this_ios"] = json!(crate::ios::text());
        // iSH's: the page has no Direct Connection without it.
        out["direct"] = direct_view();
        out["location"] = self.location.shown();
        out["customized"] = customized;
        // The page plays its own (web.html).
        out["sounds"] = json!(false);
        out
    }

    // ------------------------------------------------------------ popups

    /// Shows a popup and waits for its answer (None: closed).
    pub async fn ask(&self, mut q: Question) -> Option<Json> {
        let (tx, rx) = oneshot::channel();
        {
            let mut i = lock(&self.inner);
            i.next_id += 1;
            q.id = i.next_id;
            i.answers.insert(q.id, tx);
            i.question = Some(q);
        }
        let answer = rx.await.ok().flatten();
        lock(&self.inner).question = None;
        answer
    }

    pub fn answer(&self, id: u64, value: Option<Json>) -> bool {
        let tx = lock(&self.inner).answers.remove(&id);
        tx.is_some_and(|tx| tx.send(value).is_ok())
    }

    async fn choose(&self, title: &str, message: &str, options: Vec<String>) -> Option<String> {
        self.ask(Question { kind: "choice".into(), title: title.into(), message: message.into(), options, ..Default::default() })
            .await.and_then(|v| v.as_str().map(str::to_string))
    }

    async fn confirm(&self, title: &str, message: &str, button: &str) -> bool {
        self.ask(Question { kind: "confirm".into(), title: title.into(), message: message.into(), button: button.into(),
                            ..Default::default() }).await == Some(json!(true))
    }

    /// Questions from install.rs, as choice popups.
    fn asker(&self) -> Box<install::Asker> {
        let app = self.clone();
        Box::new(move |title, message, options| {
            let app = app.clone();
            Box::pin(async move { app.choose(&title, &message, options).await })
        })
    }

    // ------------------------------------------------------------ tasks

    /// Whether the install or a tool's task is running.
    pub fn busy(&self) -> bool {
        self.busy.try_lock().is_err()
    }

    /// A tool's failure that came without a task to show it in (SideStore's
    /// answer while siboot X was busy): shown unless a task is running.
    pub fn note_failure(&self, tool: &str, title: &str, error: &str) {
        self.note(tool, title, error, "");
    }

    /// What a tool has to say with no task to show it in (a route's end).
    pub fn note(&self, tool: &str, title: &str, error: &str, result: &str) {
        logf!("{tool}: {}", if error.is_empty() { result } else { error });
        let mut i = lock(&self.inner);
        if !i.task.as_ref().is_some_and(|t| t.running) {
            i.task = Some(Task { tool: tool.into(), title: title.into(), error: error.into(), result: result.into(), ..Default::default() });
        }
    }

    pub fn status(&self, text: impl Into<String>) {
        let text = text.into();
        let mut i = lock(&self.inner);
        if i.run.running {
            i.run.status = text;
            i.run.progress = None;
        } else if let Some(t) = i.task.as_mut() {
            t.status = text;
            t.progress = None;
        }
    }

    fn progress(&self, text: impl Into<String>, pct: u32) {
        self.show_progress(text.into(), Some(pct));
    }

    /// A `progress` for catalog::fetch: a percentage, or only how much has
    /// arrived when the server doesn't say how much there is.
    fn downloading(&self, what: &str) -> impl Fn(u64, u64) + 'static {
        let (app, what) = (self.clone(), what.to_string());
        move |done, total| app.show_progress(format!("Downloading {what}{}", catalog::amount(done, total)),
                                             (done * 100).checked_div(total).map(|p| p as u32))
    }

    fn show_progress(&self, text: String, pct: Option<u32>) {
        let mut i = lock(&self.inner);
        if i.run.running {
            i.run.status = text;
            i.run.progress = pct.map(|p| p.min(100));
        } else if let Some(t) = i.task.as_mut() {
            t.status = text;
            t.progress = pct.map(|p| p.min(100));
        }
    }

    /// Runs `job` as the one tool task; its message or error ends it.
    pub fn spawn_task<F, Fut>(&self, tool: &str, title: &str, job: F) -> Result<(), String>
    where F: FnOnce(App) -> Fut + 'static, Fut: std::future::Future<Output = Result<String, String>> + 'static {
        {
            // The busy lock is taken once the task runs: two taps before then
            // would both pass it.
            let i = lock(&self.inner);
            if self.busy() || i.run.running || i.task.as_ref().is_some_and(|t| t.running) {
                return Err("siboot X is busy. Try again when it’s done.".into());
            }
        }
        let app = self.clone();
        let (tool, title) = (tool.to_string(), title.to_string());
        // The page's own load as a tool's page opens: it never asks for Mobile
        // Data Mode, and on mobile data alone it ends without a word.
        let quiet = self.take_quiet();
        lock(&self.inner).task = Some(Task { tool: tool.clone(), title: title.clone(), running: true, ..Default::default() });
        mark_task(Some((&title, &tool, "")));
        let handle = rt::spawn(async move {
            let _guard = app.busy.lock().await;
            logf!("task: {title}");
            app.mobile_begin(&title, quiet, "Cancelled.");
            let started = std::time::SystemTime::now();
            let result = job(app.clone()).await.map_err(|e| with_hold(e, started));
            let skipped = app.mobile_finish();
            mark_task(None);
            let mut i = lock(&app.inner);
            if result.is_err() && skipped {
                logf!("task: not run on mobile data: {title}");
                if i.task.as_ref().is_some_and(|t| t.title == title) {
                    i.task = None;
                }
                return;
            }
            let t = i.task.get_or_insert_with(Task::default);
            t.running = false;
            t.progress = None;
            match result {
                Ok(msg) => {
                    logf!("task: done: {msg}");
                    t.result = msg;
                }
                Err(e) => {
                    logf!("task: failed: {e}");
                    t.error = e;
                }
            }
        });
        *lock(&self.task_handle) = Some(handle);
        Ok(())
    }

    /// Stops the tool task that runs (a pairing waiting for Settings, JIT
    /// serving an app, a download), as Cancel stops an install.
    pub fn cancel_task(&self) {
        if let Some(h) = lock(&self.task_handle).take() {
            h.abort();
            mark_task(None);
            if !lock(&self.inner).run.running {
                self.mobile_finish();
            }
        }
        let mut i = lock(&self.inner);
        if let Some(t) = i.task.as_mut().filter(|t| t.running) {
            logf!("task: cancelled: {}", t.title);
            t.running = false;
            t.progress = None;
            t.error = "Cancelled.".into();
        }
        if !i.run.running {
            i.question = None;
            i.pairing = None;
            i.answers.clear();
        }
    }

    pub fn dismiss(&self) {
        let mut i = lock(&self.inner);
        if i.task.as_ref().is_some_and(|t| !t.running) {
            i.task = None;
        }
        if !i.run.running && (i.run.done.is_some() || !i.run.error.is_empty()) {
            let build = Build::from_key(&i.run.build).unwrap_or(Build::ILoaderX);
            i.run = Run { steps: steps_for(build), ..Default::default() };
        }
    }

    // ------------------------------------------------------------ the device

    /// Wi-Fi and the loopback, noted for the header.
    /// The header's tunnel dot: Wi-Fi and the loopback checked in the
    /// background, unless an install or a task is using them.
    pub fn check_network(&self) {
        if self.busy() || lock(&self.inner).run.running {
            return;
        }
        let app = self.clone();
        rt::spawn(async move {
            if !app.look_direct().await.is_empty() {
                // Loopback isn't needed now: only whether it's on, without a word in the log.
                let up = session::vpn_up(1, false).await;
                let mut i = lock(&app.inner);
                i.device.vpn = Some(up);
                i.device.mobile = Some(false);
                return;
            }
            let mut route = session::route_selected(false).await;
            if route.is_ok() && session::remote().is_none() && session::override_endpoint().is_none()
                && crate::netlinks::seems_mobile().await {
                route = Err(session::MOBILE_DATA); // for the header alone
            }
            // Something started meanwhile: it notes its own.
            if !app.busy() && !lock(&app.inner).run.running {
                app.note_route(&route);
            }
        });
    }

    /// About › Check for updates: the published build put in place of this
    /// one, which runs the next time siboot X is opened.
    pub async fn update_siboot(&self) -> Result<String, String> {
        let app = self.clone();
        crate::update::run(&move |line| app.status(line)).await
    }

    async fn check_route(&self) -> Result<(), &'static str> {
        let route = session::route_selected(true).await;
        if route.is_ok() && session::remote().is_none() && crate::netlinks::untold() {
            // Mobile data or not isn't known here: what the header says of it stays.
            lock(&self.inner).device.vpn = Some(true);
        } else {
            self.note_route(&route);
        }
        route
    }

    /// A live session (reused while it answers), or why there's none. On
    /// mobile data alone, a new one asks for Mobile Data Mode first. Direct
    /// Connection goes before all that.
    async fn device(&self) -> Result<Arc<Session>, OpenError> {
        self.device_by(false).await.map(|s| s.expect("a session, unless it's Direct Connection's alone"))
    }

    /// `device`; `direct_only`: None when Direct Connection doesn't open,
    /// rather than going through Loopback.
    async fn device_by(&self, direct_only: bool) -> Result<Option<Arc<Session>>, OpenError> {
        let mut guard = self.session.lock().await;
        let kept = guard.is_some();
        if let Some(s) = guard.as_ref() {
            // Bounded: after rootshell was in the background, a tunnel iOS
            // took away may never answer.
            if let Ok(Ok(dm)) = rt::time::timeout(Duration::from_secs(10), services::developer_mode(s)).await {
                lock(&self.inner).device.devmode = dm;
                return Ok(Some(s.clone()));
            }
            logf!("device: the kept tunnel doesn't answer; opening a new one");
            *guard = None;
        }
        let record = flow::load_record().ok_or(OpenError::NotPaired)?;
        // Looking for the pairing service can take a minute or more (the saved port, 49152, mDNS, then
        // every dynamic port): the install or task shows how far, unbounded; the tunnel then has 45 s
        // (BariStore 1.3.3). Through Mobile Data Mode on mobile data alone (`dial`).
        let me = self.clone();
        let s = Arc::new(match self.open_direct(&record).await? {
            Some(s) => s,
            None if direct_only => return Ok(None),
            None => self.dial(&record, kept, &move |pct| {
                me.progress(format!("{} ({pct}%).", session::SEARCHING), pct);
            }).await.map_err(|e| self.name_other_network(e))?,
        });
        let values = services::device_values(&s).await.unwrap_or_default();
        let dm = services::developer_mode(&s).await.ok().flatten();
        {
            let mut i = lock(&self.inner);
            let d = &mut i.device;
            d.devmode = dm;
            d.paired = true;
            let field = |k: &str, rsd: &str| [values.get(k), s.properties.get(rsd)].into_iter().flatten()
                .find_map(Value::as_string).map(str::to_string).filter(|v| !v.is_empty());
            d.udid = field("UniqueDeviceID", "UniqueDeviceID").unwrap_or_else(|| s.udid.clone());
            d.name = field("DeviceName", "DeviceName").unwrap_or_else(|| record.peer.name.clone());
            d.model = field("ProductType", "ProductType").unwrap_or_else(|| record.peer.model.clone());
            d.ios = field("ProductVersion", "OSVersion").unwrap_or_default();
            d.imported = record.imported.clone().unwrap_or_default();
            if session::remote().is_none() && session::override_endpoint().is_none() {
                // What this iPhone's iOS is, for what depends on it (iSH can't tell otherwise).
                crate::ios::note_device(&d.ios);
            }
            if let Some(other) = session::remote() {
                // Tools › Devices shows what the tunnel said last.
                let _ = devices::remember(&other.udid, devices::Fields {
                    name: Some(&d.name), model: Some(&d.model), ios: Some(&d.ios), seen: Some(devices::unix_now()),
                    ..Default::default() });
            }
        }
        *guard = Some(s.clone());
        Ok(Some(s))
    }

    /// Uploads and installs `prepared`, through a lost connection too. The
    /// tunnel is checked right before (signing can take minutes in iSH, and
    /// a tunnel left idle meanwhile may be gone); when it goes during the
    /// upload or the install (LocalDevVPN, Wi-Fi, iOS taking the sockets of
    /// a program it stopped), a new one is opened and the upload goes on
    /// from what the iPhone has, up to `LOST_TRIES` times. The session it
    /// ended on, for what comes after (the hand-off).
    async fn install_prepared(&self, prepared: &install::Prepared, progress: &dyn Fn(&str, u32))
                              -> Result<Arc<Session>, String> {
        const LOST_TRIES: u32 = 8;
        let remote = services::staging_path();
        let size = std::fs::metadata(&prepared.ipa).map_or(0, |m| m.len());
        let mut before = None;
        let mut lost = 0;
        let result = loop {
            let session = match self.device_for_tool().await {
                Ok(s) => s,
                Err(e) if lost > 0 => break Err(format!("the connection to the iPhone went and couldn't be made again: {e}")),
                Err(e) => break Err(e),
            };
            if lost == 0 {
                services::clear_staging(&session).await;
                before = rt::time::timeout(Duration::from_secs(8), services::installed_apps(&session)).await.ok()
                    .and_then(Result::ok);
                if before.is_none() {
                    logf!("install: no list of the apps before it");
                }
            }
            let step = async {
                services::upload(&session, &prepared.ipa, &remote, &mut |stage, pct| progress(stage, pct)).await?;
                services::install_staged(&session, &remote, &mut |stage, pct| progress(stage, pct)).await
            }.await;
            match step {
                Ok(()) => break Ok(session),
                Err(f @ (services::Fault::Lost(_) | services::Fault::Unconfirmed(_))) if lost < LOST_TRIES => {
                    let sent = matches!(f, services::Fault::Unconfirmed(_));
                    let why = f.text();
                    lost += 1;
                    logf!("install: the connection went ({why}); a new tunnel, try {lost} of {LOST_TRIES}");
                    *self.session.lock().await = None;
                    self.status(format!("Connecting to the iPhone again ({lost}/{LOST_TRIES})"));
                    rt::time::sleep(Duration::from_millis(500 * u64::from(lost.min(4)))).await;
                    if let (true, Some(before)) = (sent, &before) {
                        if let Some(s) = self.confirm_landed(prepared, before, size).await {
                            logf!("install: {} is on the iPhone: the lost answer was only the answer", prepared.name);
                            break Ok(s);
                        }
                    }
                }
                Err(services::Fault::Lost(why)) => {
                    break Err(format!("the connection to the iPhone stopped while the app was being sent ({why}). Try again"))
                }
                Err(f) => break Err(f.text()),
            }
        };
        let _ = std::fs::remove_file(&prepared.ipa);
        result.map_err(|e| if e.starts_with("the connection") { format!("{}{}.", e[..1].to_uppercase(), &e[1..]) }
                           else { install::explain(&e) })
    }

    /// The device once the app is on it after all, when iOS's answer to its
    /// install was lost (BariStore 1.6.4): the apps are read through a new
    /// tunnel until it's there, longer for a big app, which iOS goes on with
    /// by itself. None when it isn't: only then is it sent again.
    async fn confirm_landed(&self, prepared: &install::Prepared, before: &[Dictionary], size: u64)
                            -> Option<Arc<Session>> {
        self.status(format!("Checking whether {} is on the iPhone", prepared.name));
        let end = std::time::Instant::now() + Duration::from_secs(30 + size / 20_000_000);
        loop {
            let listed = match self.device_for_tool().await {
                Ok(s) => match rt::time::timeout(Duration::from_secs(12), services::installed_apps(&s)).await {
                    Ok(Ok(apps)) => Ok((s, apps)),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err("no app list".into()),
                },
                Err(e) => Err(e),
            };
            match listed {
                Ok((s, apps)) if install::landed(prepared, before, &apps) => {
                    services::clear_staging(&s).await;
                    return Some(s);
                }
                Ok(_) => {}
                Err(e) => {
                    logf!("install: couldn't check the app: {e}");
                    *self.session.lock().await = None;
                }
            }
            if std::time::Instant::now() >= end {
                return None;
            }
            rt::time::sleep(Duration::from_secs(3)).await;
        }
    }

    /// `install_prepared`, and when iOS refuses an app whose extensions are
    /// signed with its profile (Use main profile) for what that can cause,
    /// the choice BariStore 1.3.4 gives: an App ID for each extension, or
    /// the app without them, signed again from `path` and installed. What
    /// was installed, with the options it was signed with.
    async fn install_or_ask(&self, signer: &mut Signer, path: &std::path::Path, build: Option<Build>,
                            kept: &Kept, mut prepared: install::Prepared, mut opts: install::Options,
                            progress: &dyn Fn(&str, u32))
                            -> Result<(install::Prepared, install::Options, Arc<Session>), String> {
        loop {
            match self.install_prepared(&prepared, progress).await {
                Ok(session) => return Ok((prepared, opts, session)),
                Err(why) => {
                    let enterprise = matches!(signer, Signer::Enterprise(_));
                    let Some(again) = self.main_profile_refused(&why, &opts, &prepared, enterprise).await else {
                        return Err(why);
                    };
                    opts = again;
                    prepared = self.sign_with(signer, path, build, &opts, kept).await.map_err(|e| sign_failure(&e).0)?;
                }
            }
        }
    }

    /// How to install an app iOS refused with its extensions on its profile:
    /// the options to sign it again with, or None (the refusal stands).
    async fn main_profile_refused(&self, why: &str, opts: &install::Options, prepared: &install::Prepared,
                                  enterprise: bool) -> Option<install::Options> {
        if enterprise || !opts.main_profile || prepared.extensions == 0 || opts.remove_extensions
            || !refused_for_signing(why) {
            return None;
        }
        logf!("install: iOS refused {} with its extensions on the main profile: {why}", prepared.name);
        let each = format!("An App ID for each extension ({} more)", prepared.extensions);
        let without = "Install without extensions".to_string();
        let message = format!("iOS refused {} with its extensions on the main profile ({why}).", prepared.name);
        let pick = self.choose("Main profile refused", &message, vec![each.clone(), without.clone(), "Cancel".into()]).await?;
        let mut o = opts.clone();
        if pick == each {
            o.main_profile = false;
        } else if pick == without {
            o.remove_extensions = true;
        } else {
            return None;
        }
        Some(o)
    }

    /// The device for a tool: a pairing is needed already.
    async fn device_for_tool(&self) -> Result<Arc<Session>, String> {
        match self.device().await {
            Ok(s) => Ok(s),
            Err(OpenError::NotPaired) => Err(not_paired()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// A new pairing: announced to Settings, the code shown when it asks,
    /// or a pairing file picked on the page.
    async fn pair_now(&self, why: &str) -> Result<PairingRecord, String> {
        match session::remote() {
            Some(other) => self.pair_with(true, &other.ip, false, why).await,
            None => self.pair_with(false, "", false, why).await,
        }
    }

    /// `other`: another iPhone on this Wi-Fi (Tools › Devices), announced
    /// to at `ip` too when it's given; it's kept apart (`place_pairing`) and
    /// selected once paired. `route`: outside iSH, Loopback is checked too
    /// before pairing with Settings (Tools › Pairing). Below iOS 27 Settings
    /// has no Pair with siboot X: this iPhone takes a pairing file only
    /// (`why`: what the popup says first).
    async fn pair_with(&self, other: bool, ip: &str, route: bool, why: &str) -> Result<PairingRecord, String> {
        // A pairing file needs no network: only pairing with Settings needs
        // Wi-Fi (and Loopback), so that's said when it's asked for.
        let import = !other;
        if !import {
            self.pairing_network().await?;
        }
        let picked = |answer: &Option<Json>| answer.as_ref().and_then(|a| a.get("import")).and_then(Json::as_str)
            .map(|data| (data.to_string(), answer.as_ref().and_then(|a| a.get("name")).and_then(Json::as_str)
                .unwrap_or("").to_string()));
        if import && !flow::can_self_pair() {
            // Only a pairing file (iLoader X's pairing card below iOS 27).
            let answer = self.ask(import_question(why)).await;
            let Some((data, name)) = picked(&answer) else { return Err("Pairing cancelled.".into()) };
            return self.import_pairing(&data, &name).map(|(record, _)| record);
        }
        let mut q = if other { other_pairing_question() } else { pairing_question() };
        if !why.is_empty() {
            q.message = why.to_string();
        }
        let answer = self.ask(q).await;
        if let Some((data, name)) = picked(&answer) {
            return self.import_pairing(&data, &name).map(|(record, _)| record);
        }
        if answer != Some(json!(true)) {
            return Err("Pairing cancelled.".into());
        }
        if import {
            self.pairing_network().await?;
            if route && !cfg!(feature = "ish") {
                self.check_route().await.map_err(str::to_string)?;
            }
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let app = self.clone();
        let watcher = rt::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match ev {
                    flow::Event::Waiting => {
                        let mut i = lock(&app.inner);
                        i.pairing = Some(None);
                        i.pairing_stopped = 0;
                        drop(i);
                        app.status("Waiting for Settings");
                    }
                    flow::Event::Code { code, attempt } => {
                        let mut i = lock(&app.inner);
                        i.pairing = Some(Some(code));
                        i.pairing_stopped = 0;
                        drop(i);
                        app.status(if attempt > 1 { "Enter the new code in Settings" } else { "Enter the code in Settings" });
                    }
                    flow::Event::WrongCode { attempts_left } => {
                        lock(&app.inner).pairing = Some(None);
                        app.status(match attempts_left {
                            0 => "The code didn't match five times.".to_string(),
                            n => format!("The code didn't match. It's siboot X's code, not your passcode. Tap Pair with siboot X \
                                          again for a new one ({n} {} left).", if n == 1 { "try" } else { "tries" }),
                        });
                    }
                    flow::Event::Paired { name } => app.status(format!("Paired with {name}")),
                    // The page says why Settings showed nothing meanwhile.
                    flow::Event::Suspended { seconds } => {
                        let mut i = lock(&app.inner);
                        if i.pairing.is_some() {
                            i.pairing_stopped = seconds;
                        }
                    }
                }
            }
        });
        let target = ip.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets());
        let placed = std::cell::RefCell::new(String::new());
        let place = |r: &PairingRecord, from: Option<std::net::Ipv4Addr>| {
            if !other {
                return Ok(flow::record_path());
            }
            let (path, udid) = place_pairing(r, from)?;
            *placed.borrow_mut() = udid;
            Ok(path)
        };
        let result = flow::run_with(tx, target, other, &place).await;
        let _ = watcher.await;
        lock(&self.inner).pairing = None;
        let (record, _) = result?;
        *self.session.lock().await = None;
        if other {
            let udid = placed.borrow().clone();
            devices::select(&udid)?;
            self.device_changed().await;
            return Ok(record);
        }
        {
            let mut i = lock(&self.inner);
            i.device.paired = true;
            i.device.udid = record.peer.udid.clone();
            i.device.name = record.peer.name.clone();
            i.device.model = record.peer.model.clone();
            i.device.imported.clear();
            i.targets = None;
        }
        Ok(record)
    }

    /// Another iPhone selected (or this one again): its tunnel, its lists
    /// and what the header shows start over.
    async fn device_changed(&self) {
        *self.session.lock().await = None;
        {
            let mut i = lock(&self.inner);
            i.device = device_at_rest();
            i.apps = None;
            i.profiles = None;
            i.targets = None;
            i.jit_apps = None;
            i.lc_apps = None;
        }
        self.check_network();
    }

    // --- Tools › Devices (siboot 2.10.0) ----------------------------------------------------------

    /// This iPhone (""), or another one paired: what the tunnel, the Install
    /// tab, My Apps and Tools work on.
    pub async fn select_device(&self, udid: &str) -> Result<(), String> {
        if self.busy() || lock(&self.inner).run.running {
            return Err("siboot X is busy. Try again when it’s done.".into());
        }
        devices::select(udid)?;
        logf!("devices: {} selected", if udid.is_empty() { "this iPhone" } else { udid });
        self.device_changed().await;
        Ok(())
    }

    /// Tools › Devices › Pair another iPhone; at `ip` too when typed.
    pub async fn pair_other(&self, ip: &str) -> Result<String, String> {
        let ip = ip.trim().replace(',', ".");      // the decimal keypad's comma
        let ip = ip.as_str();
        if !ip.is_empty() && !devices::valid_ipv4(ip) {
            return Err("Type the other iPhone's Wi-Fi address, like 192.168.1.42 (Settings › Wi-Fi › ⓘ).".into());
        }
        let record = self.pair_with(true, ip, false, "").await?;
        if devices::current().is_empty() {
            return Ok("This iPhone paired: it's selected.".into());
        }
        Ok(format!("Paired with {}. It's selected: installs and tools work on it now.",
                   if record.peer.name.is_empty() { "it" } else { &record.peer.name }))
    }

    /// Tools › Devices › Look on this Wi-Fi: the RemotePairing services that
    /// answer (session::browse). A paired iPhone is recognized by the
    /// authTag its altIRK makes (devices::which), and the address it has now
    /// is kept.
    pub async fn find_devices(&self) -> Result<String, String> {
        if crate::netlinks::links().wifi == Some(false) {
            return Err("Join Wi-Fi first: siboot X looks for iPhones on it.".into());
        }
        self.status("Looking for iPhones on this Wi-Fi");
        let known = devices::listed();
        let ask: Vec<String> = known.iter().filter(|d| !d.ip.is_empty()).map(|d| d.ip.clone()).collect();
        let found = session::browse(Duration::from_secs(2), ask).await;
        let own: Vec<String> = crate::mdns::own_addresses().0.iter().map(|a| std::net::Ipv4Addr::from(*a).to_string()).collect();
        let this = flow::load_record_for("");
        let (listed, moved) = discovered(&found, &known, &own, this.as_ref().map_or(&[][..], |r| &r.peer.alt_irk[..]));
        let others = listed.iter().filter(|x| x["this"] != json!(true)).count();
        lock(&self.inner).discovered = Some(listed);
        if !moved.is_empty() {
            *self.session.lock().await = None;
        }
        if others == 0 {
            let last = crate::mdns::LAST.lock().ok().and_then(|l| l.clone()).unwrap_or_default();
            return Ok(crate::mdns::why_none(&last, &own, if cfg!(feature = "ish") { "iSH" } else { "rootshell" }));
        }
        let text = format!("{others} other iPhone{} on this Wi-Fi.", if others == 1 { "" } else { "s" });
        Ok(if moved.is_empty() { text } else { format!("{text} New address for {}.", moved.join(", ")) })
    }

    /// Tools › Devices › an iPhone's address, typed (Settings › Wi-Fi › ⓘ on
    /// it): kept, then knocked on to say whether it answers there.
    pub async fn set_device_ip(&self, udid: &str, ip: &str) -> Result<String, String> {
        let ip = ip.trim().replace(',', ".");      // the decimal keypad's comma
        let ip = ip.as_str();
        let d = devices::find(udid).ok_or("That iPhone is no longer in the list.")?;
        if !devices::valid_ipv4(ip) {
            return Err("Type a Wi-Fi address like 192.168.1.42 (Settings › Wi-Fi › ⓘ on the other iPhone).".into());
        }
        devices::note_ip(udid, ip, "typed")?;
        if devices::current() == udid {
            *self.session.lock().await = None;
        }
        let name = if d.name.is_empty() { "The iPhone".to_string() } else { d.name };
        self.status(format!("Knocking at {ip}"));
        Ok(match session::knock_word(ip, session::PAIRING_PORT).await {
            "answered" => format!("{name} answers at {ip}."),
            "closed" => format!("Kept. Something answers at {ip}; siboot X looks for {name}'s pairing service there when \
                                 it connects."),
            _ => format!("Kept, but nothing answers at {ip} yet: check that {name} is on this Wi-Fi and unlocked."),
        })
    }

    /// Tools › Devices › Forget: another iPhone's pairing and lists go (the
    /// apps stay on it); this iPhone is selected when it was.
    pub async fn forget_device(&self, udid: &str) -> Result<(), String> {
        if self.busy() || lock(&self.inner).run.running {
            return Err("siboot X is busy. Try again when it’s done.".into());
        }
        let was = devices::current() == udid;
        if !devices::forget(udid) {
            return Err("That iPhone is no longer in the list.".into());
        }
        logf!("devices: forgot {udid}");
        if was {
            self.device_changed().await;
        }
        Ok(())
    }

    // ------------------------------------------------------------ Apple

    /// The signed-in Apple ID: kept while its token lasts, the saved one
    /// renewed without a password, else a sign-in popup.
    async fn apple(&self) -> Result<Arc<Apple>, String> {
        self.require_internet(Need::Apple).await?;
        let mut guard = self.apple.lock().await;
        if let Some(a) = guard.as_ref().filter(|a| a.0.current(&a.1).token_fresh()) {
            return Ok(a.clone());
        }
        let saved = gsa::Account::load();
        if saved.is_some() {
            self.status("Signing in with the saved sign-in");
            match identities::resume().await {
                Ok(pair) => {
                    let pair = Arc::new(pair);
                    *guard = Some(pair.clone());
                    return Ok(pair);
                }
                Err(e) => logf!("apple: the saved sign-in didn't work ({e}); asking for the password"),
            }
        }
        let email = saved.map(|a| a.email).unwrap_or_else(|| lock(&self.only).clone());
        let pair = self.sign_in(&email).await?;
        *guard = Some(pair.clone());
        Ok(pair)
    }

    /// The team that signs: saved, or asked once when Apple lists several.
    async fn team(&self, apple: &Apple) -> Result<portal::Team, String> {
        if let Some((id, name, Some(free))) = accounts::team_of("") {
            return Ok(portal::Team { id, name, free, kind: String::new() });
        }
        self.status("Reading your developer teams");
        let teams = identities::teams(apple).await?;
        let team = match teams.len() {
            0 => return Err("This Apple ID has no developer team.".into()),
            1 => teams[0].clone(),
            _ => {
                let labels: Vec<String> = teams.iter().map(|t| format!("{} · {} ({})", if t.free { "Free" } else { "Paid" },
                                                                      t.name, t.id)).collect();
                let pick = self.choose("Which team signs?", "Free teams' apps last 7 days, paid teams' a year.",
                                       labels.clone()).await.ok_or("Cancelled.")?;
                teams.into_iter().zip(labels).find(|(_, l)| *l == pick).map(|(t, _)| t).ok_or("Cancelled.")?
            }
        };
        let _ = state::write_private(&state::path("team"), format!("{}\n{}\n{}", team.id, team.name,
                                                                  if team.free { "free" } else { "paid" }).as_bytes());
        self.show_account();
        Ok(team)
    }

    /// What iLoader X, SideStore, AltStore and Madeira take over with a
    /// sign-in; `opens_signed_in`: a store that does, with SignInCourier.
    /// `given`: what it opens signed in with, or, for Madeira, the sign-in
    /// it goes on with.
    async fn sign_in_handoff(&self, apple: &Apple, team: &portal::Team, cert: &portal::DevCert, opens_signed_in: bool,
                             given: courier::Given) -> Option<SignIn> {
        let from = given.sign_in.as_deref().unwrap_or(apple);
        let (identity, server, serial) = {
            let a = from.0.anisette.lock().await;
            (a.identity(), a.server().to_string(), a.made_with().unwrap_or("").to_string())
        };
        // An identity made on this iPhone only works with its own engine: what's left is for a store that takes the
        // password.
        let identity = if server == anisette::ON_DEVICE {
            logf!("handoff: the token stays in siboot X, its anisette is made on this iPhone");
            None
        } else {
            identity
        };
        if identity.is_none() && !opens_signed_in {
            return None;
        }
        let (identifier, adi_pb) = identity.unwrap_or_default();
        // The servers that take this identity (iLoader X's sameLibrary).
        let servers = anisette::same_library(&server);
        let p12 = crate::sign::p12::pkcs12(&cert.der, &cert.key, &cert.machine_id, "siboot X").ok()?;
        let now = from.0.current(&from.1);
        let (password, team_type, developer) = if opens_signed_in {
            let p = portal::Portal { gs: &apple.0, account: &apple.1 };
            (given.password, p.team_type(team).await, p.developer(&team.id).await)
        } else {
            Default::default()
        };
        Some(SignIn {
            email: from.1.email.clone(), adsid: from.1.adsid.clone(), team: team.id.clone(),
            token: now.xcode_token, token_expires: now.xcode_expiry_ms / 1000, p12,
            p12_password: cert.machine_id.clone(), anisette_identifier: identifier, anisette_adi_pb: adi_pb,
            anisette_servers: servers, anisette_serial: serial, password, team_name: team.name.clone(), team_type, developer,
        })
    }

    // ------------------------------------------------------------ Install

    pub fn choose_build(&self, build: Build, channel: Channel) {
        let mut i = lock(&self.inner);
        let channel = if build.channels(i.madeira_stable == Some(true)).contains(&channel) { channel }
                      else { build.channels(i.madeira_stable == Some(true))[0] };
        i.choice = Some(Choice { build, channel, version: None });
        i.versions = None;
        if !i.run.running {
            i.run = Run { steps: steps_for(build), ..Default::default() };
        }
        drop(i);
        if build == Build::Madeira {
            let app = self.clone();
            rt::spawn(async move {
                let released = catalog::madeira_stable_released().await;
                lock(&app.inner).madeira_stable = released;
            });
        }
    }

    pub fn choose_version(&self, index: Option<usize>) {
        let mut i = lock(&self.inner);
        let picked = index.and_then(|n| i.versions.as_ref().and_then(|(_, r)| r.as_ref().ok()?.get(n).cloned()));
        if let Some(c) = i.choice.as_mut() {
            c.version = picked;
        }
    }

    pub fn load_versions(&self) {
        let (build, channel, ios) = {
            let i = lock(&self.inner);
            let c = i.choice.clone().unwrap_or(Choice { build: Build::ILoaderX, channel: Channel::Stable, version: None });
            (c.build, c.channel, if i.device.ios.is_empty() { "27.0".to_string() } else { i.device.ios.clone() })
        };
        let key = format!("{}|{}", build.key(), serde_json::to_value(channel).unwrap_or_default().as_str().unwrap_or(""));
        lock(&self.inner).versions = None;
        let app = self.clone();
        rt::spawn(async move {
            let list = catalog::versions(build, channel, &ios).await;
            lock(&app.inner).versions = Some((key, list));
        });
    }

    /// Keeps an IPA as Custom. One that just came in (downloads/Custom.part)
    /// is read for what it is first, and takes the last import's place only
    /// when it's an app: anything else leaves that one where it is.
    pub fn set_custom(&self, path: &std::path::Path) -> Result<Json, String> {
        let arrived = path.file_name().is_some_and(|n| n == CUSTOM_PART);
        let peek = crate::sign::bundle::peek(path).inspect_err(|_| if arrived { let _ = std::fs::remove_file(path); })?;
        let names = crate::sign::bundle::names(path).unwrap_or_default();
        let dest = path.with_file_name("Custom.ipa");
        if arrived {
            crate::rootshell::files::replace(path, &dest).map_err(|e| e.to_string())?;
        }
        let path = if arrived { &dest } else { path };
        let sidestore_inside = names.iter().any(|n| n.contains("/Frameworks/SideStoreApp.framework/")
                                                   || n.contains("/Frameworks/SideStore.framework/"));
        let (extensions, removable) = crate::sign::bundle::extension_counts(&names);
        let custom = Custom {
            path: path.to_string_lossy().into_owned(), name: peek.name, bundle_id: peek.id.clone(), version: peek.version,
            size: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            recognized: Build::recognize(&peek.id, sidestore_inside), extensions, removable,
        };
        let reply = json!(custom);
        let mut i = lock(&self.inner);
        i.custom = Some(custom);
        i.custom_source = None;
        i.choice = Some(Choice { build: Build::Custom, channel: Channel::Stable, version: None });
        Ok(reply)
    }

    /// Downloads an IPA from a link as Custom.
    pub async fn custom_from_link(&self, url: &str) -> Result<String, String> {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err("Paste the IPA's full https:// link.".into());
        }
        self.require_internet(Need::Download).await?;
        crate::rootshell::files::make_dirs(&catalog::downloads_dir()).map_err(|e| e.to_string())?;
        let part = catalog::downloads_dir().join(CUSTOM_PART);
        catalog::fetch(url, &part, &self.downloading("")).await?;
        if !catalog::is_zip(&part) {
            let _ = std::fs::remove_file(&part);
            return Err("That link isn't an IPA.".into());
        }
        let custom = self.set_custom(&part)?;
        Ok(format!("{} is ready to install.", custom["name"].as_str().unwrap_or("The IPA")))
    }

    /// `sibootx install PATH`: an IPA on this iPhone (iSH's files, or a
    /// folder mounted in it), copied as downloads/Custom.ipa and kept as
    /// Custom. The file itself stays where it is.
    pub async fn custom_from_path(&self, path: &str) -> Result<String, String> {
        let src = std::path::Path::new(path);
        let base = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_string());
        if path.is_empty() || !src.is_file() {
            return Err(format!("There's no file at {}.", if path.is_empty() { "that path" } else { path }));
        }
        if !catalog::is_zip(src) {
            return Err(format!("{base} isn't an IPA."));
        }
        let dir = catalog::downloads_dir();
        crate::rootshell::files::make_dirs(&dir).map_err(|e| e.to_string())?;
        let dest = dir.join("Custom.ipa");
        let part = dir.join(CUSTOM_PART);
        let same = match (std::fs::canonicalize(src), std::fs::canonicalize(&dest)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !same {
            self.status(format!("Copying {base}"));
            if let Err(e) = std::fs::copy(src, &part) {
                let _ = std::fs::remove_file(&part);
                return Err(format!("siboot X can't copy {base}: {e}"));
            }
        }
        let custom = self.set_custom(if same { &dest } else { &part }).map_err(|e| format!("{base} isn't an IPA siboot X can read: {e}"))?;
        let name = custom["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("The IPA");
        Ok(format!("{name} is ready to install."))
    }

    fn set_step(&self, key: &str, state: StepState) {
        let mut i = lock(&self.inner);
        if let Some(s) = i.run.steps.iter_mut().find(|s| s.key == key) {
            s.state = state;
        }
    }

    /// Starts the Install tab's run.
    pub fn start_install(&self) -> Result<(), String> {
        if self.busy() {
            return Err("siboot X is busy. Try again when it’s done.".into());
        }
        let (choice, custom) = {
            let i = lock(&self.inner);
            (i.choice.clone().unwrap_or(Choice { build: Build::ILoaderX, channel: Channel::Stable, version: None }),
             i.custom.clone())
        };
        if choice.build == Build::Custom && custom.is_none() {
            return Err("Choose an IPA first.".into());
        }
        {
            let mut i = lock(&self.inner);
            let name = match (&custom, choice.build) {
                (Some(c), Build::Custom) => c.name.clone(),
                (_, b) => b.short().to_string(),
            };
            i.run = Run { build: choice.build.key().into(), name, running: true, steps: steps_for(choice.build),
                          ..Default::default() };
        }
        let app = self.clone();
        {
            let i = lock(&self.inner);
            mark_task(Some((&i.run.name, "install", choice.build.key())));
        }
        let handle = rt::spawn(async move {
            let _guard = app.busy.lock().await;
            app.mobile_begin("Install", false, "Install cancelled.");
            let started = std::time::SystemTime::now();
            let result = app.install_run(choice, custom).await.map_err(|(e, guide)| (with_hold(e, started), guide));
            app.mobile_finish();
            mark_task(None);
            let mut i = lock(&app.inner);
            i.run.running = false;
            i.run.progress = None;
            match result {
                Ok(done) => {
                    logf!("install: done: {}", done.title);
                    i.run.done = Some(done);
                }
                Err((error, guide)) => {
                    logf!("install: stopped: {error}");
                    // A cancel (a popup closed) isn't a failure: the step is left undone.
                    let state = if error.ends_with("cancelled.") { StepState::Pending } else { StepState::Failed };
                    if let Some(s) = i.run.steps.iter_mut().find(|s| matches!(s.state, StepState::Active | StepState::Waiting)) {
                        s.state = state;
                    }
                    i.run.error = error;
                    i.run.guide = guide;
                }
            }
            i.question = None;
            i.pairing = None;
            i.answers.clear();
        });
        *lock(&self.run_handle) = Some(handle);
        Ok(())
    }

    /// The IPA of one of iLoader X's builds: the newest (or the version
    /// picked under Advanced), downloaded unless it's kept already. When the
    /// newest can't be asked for (GitHub blocked, or no internet), the copy
    /// kept from an earlier install is installed.
    async fn get_build(&self, build: Build, choice: &Choice, ios: &str) -> Result<(std::path::PathBuf, Option<Release>), String> {
        self.require_internet(Need::Download).await?;
        let ios = if ios.is_empty() { "27.0" } else { ios };
        self.status(format!("Finding the newest {}", build.name()));
        let release = match choice.version.clone() {
            Some(v) => v,
            None => match catalog::latest(build, choice.channel, ios).await {
                Ok(r) => r,
                Err(e) => {
                    let kept = catalog::kept_path(build, choice.channel, None);
                    if let Some(k) = catalog::kept(&kept) {
                        logf!("install: {e}; installing the kept {} {}", build.name(), k.version);
                        return Ok((kept, None));
                    }
                    return Err(format!("{e} Where GitHub is blocked: turn Loopback off, connect the VPN that \
                                        reaches GitHub, and tap Install. siboot X gets {} first, then asks for \
                                        Loopback.", build.short()));
                }
            },
        };
        let dest = catalog::kept_path(build, choice.channel, choice.version.as_ref().map(|v| v.version.as_str()));
        let what = format!("{} · ", build.short());
        let path = catalog::download(build, choice.channel, &release, &dest, &self.downloading(&what)).await?;
        Ok((path, Some(release)))
    }

    pub fn cancel_install(&self) {
        if let Some(h) = lock(&self.run_handle).take() {
            h.abort();
            mark_task(None);
            self.mobile_finish();
        }
        let mut i = lock(&self.inner);
        if i.run.running {
            i.run.running = false;
            i.run.progress = None;
            if let Some(s) = i.run.steps.iter_mut().find(|s| matches!(s.state, StepState::Active | StepState::Waiting)) {
                s.state = StepState::Pending;
            }
            i.run.error = "Install cancelled.".into();
        }
        i.question = None;
        i.pairing = None;
        i.answers.clear();
        logf!("install: cancelled");
    }

    async fn install_run(&self, choice: Choice, custom: Option<Custom>) -> Result<Done, (String, Option<Guide>)> {
        let fail = |e: String| (e, None);
        let build = choice.build;

        // 1 · Check the connection. Where GitHub is blocked it's reached only
        // through another VPN, and iOS runs one VPN at a time: while
        // Loopback isn't on, the IPA is got first (step 5, early), then
        // Loopback is asked for.
        self.set_step("network", StepState::Active);
        self.status(if direct::SUPPORTED { "Checking the connection" } else { "Checking Wi-Fi and Loopback" });
        let mut asked = false;
        let mut early: Option<(std::path::PathBuf, Option<Release>)> = None;
        // Without a VPN first (Direct Connection): Loopback isn't asked for when it opens.
        let mut direct_up = self.direct_first().await?;
        while !direct_up {
            match self.check_route().await {
                // On mobile data alone, step 3 asks whether to use Mobile Data Mode.
                Ok(()) | Err(session::MOBILE_DATA) => break,
                Err(why) if why == session::NO_VPN && !asked => {
                    asked = true;
                    if build != Build::Custom {
                        self.set_step("download", StepState::Active);
                        let ios = lock(&self.inner).device.ios.clone();
                        match self.get_build(build, &choice, &ios).await {
                            Ok(got) => {
                                early = Some(got);
                                self.set_step("download", StepState::Done);
                            }
                            Err(e) => {
                                logf!("install: no download before Loopback: {e}");
                                self.set_step("download", StepState::Pending);
                            }
                        }
                    }
                    self.set_step("network", StepState::Waiting);
                    let how = self.loopback_guide().await;
                    if how == direct_link::Loopback::Cancelled {
                        return Err(fail("Install cancelled.".into()));
                    }
                    self.set_step("network", StepState::Active);
                    if how == direct_link::Loopback::Direct {
                        direct_up = self.direct_first().await?;
                        asked = direct_up; // it answers, but doesn't open: Loopback is asked for after all
                    }
                }
                Err(why) => return Err((why.to_string(), Some(route_guide(why)))),
            }
        }
        self.set_step("network", StepState::Done);

        // 2 · Get pairing file, 3 · Open the device link.
        let mut paired_now = false;
        let mut why = String::new();
        let session = loop {
            if flow::load_record().is_none() {
                // Below iOS 27 this iPhone's popup takes a pairing file only (pair_with).
                self.set_step("pair", StepState::Waiting);
                self.pair_now(&why).await.map_err(|e| {
                    // Pairing needs Wi-Fi, mobile data or not (siboot 2.2.0).
                    let guide = (e == mobile::PAIRING_NEEDS_WIFI).then(|| Guide {
                        title: "Pairing needs Wi-Fi".into(), action: None,
                        steps: vec!["Join Wi-Fi and keep Loopback on.".into(),
                                    "Try again. siboot X pairs this iPhone once; after that, Mobile Data Mode (beta) \
                                     works on mobile data.".into()],
                    });
                    (e, guide)
                })?;
                paired_now = true;
            }
            self.set_step("pair", StepState::Done);
            self.set_step("connect", StepState::Active);
            self.status("Opening the device link");
            // An iPhone paired just now starts its pairing service then:
            // looked for again a few times.
            let mut last = None;
            for attempt in 0..if paired_now { 3 } else { 1 } {
                if attempt > 0 {
                    rt::time::sleep(Duration::from_secs(3)).await;
                }
                match self.device().await {
                    Ok(s) => {
                        last = Some(Ok(s));
                        break;
                    }
                    Err(e) => last = Some(Err(e)),
                }
            }
            match last {
                Some(Ok(s)) => break s,
                Some(Err(OpenError::NotPaired)) if flow::load_record().is_some_and(|r| r.imported.is_some()) => {
                    let name = flow::load_record().and_then(|r| r.imported).unwrap_or_default();
                    if paired_now {
                        // A file imported just now that this iPhone refuses: made for another one.
                        return Err((imported_refused(&name), Some(import_guide())));
                    }
                    // Below iOS 27 another file is asked for; from it on, Settings pairs it.
                    logf!("install: the iPhone doesn't take the imported pairing file ({name})");
                    if !flow::can_self_pair() {
                        why = imported_refused(&name);
                    }
                    imported::clear();
                    self.set_step("connect", StepState::Pending);
                }
                Some(Err(OpenError::NotPaired)) if !paired_now => {
                    logf!("install: the iPhone no longer takes the saved pairing; pairing again");
                    let _ = std::fs::remove_file(flow::record_path());
                    self.set_step("connect", StepState::Pending);
                }
                Some(Err(OpenError::LockdownClosed)) => return Err((session::LOCKDOWN_CLOSED.into(), Some(import_guide()))),
                Some(Err(OpenError::Failed(why))) if record_alone() => return Err((why, Some(direct_guide()))),
                Some(Err(OpenError::NoVpn(why) | OpenError::RefusedOnMobileData(why))) => return Err(fail(why)),
                Some(Err(e)) => return Err(fail(match session::remote() {
                    Some(other) => format!("Couldn't reach {} ({e}). Keep both iPhones on the same Wi-Fi and try again.",
                                           session::remote_name(&other)),
                    None => format!("Couldn't reach this iPhone ({e}). Check Loopback and try again."),
                })),
                None => unreachable!(),
            }
        };
        if lock(&self.inner).device.devmode == Some(false) {
            return Err((DEVMODE_OFF.into(), Some(Guide {
                title: "Turn on Developer Mode".into(),
                steps: vec!["Turn on Settings › Privacy & Security › Developer Mode.".into(),
                            "The iPhone restarts. Unlock it and tap Turn On.".into(),
                            format!("Type sibootx in {} and install again.", crate::rootshell::HOST)],
                action: Some(("Show Developer Mode in Settings".into(), "devmode_show".into())),
            })));
        }
        let ios = lock(&self.inner).device.ios.clone();
        if let Some(min) = build.minimum_ios() {
            if catalog::version_numbers(&ios).first().is_some_and(|major| *major < min) {
                return Err(fail(format!("{} needs iOS {min} or later.", build.name())));
            }
        }
        self.set_step("connect", StepState::Done);

        // 4 · Sign in to Apple ID (not with an enterprise certificate: it
        // and its profile sign without Apple).
        let ent = crate::enterprise::load();
        let away = self.switch_vpn(&session, ent.is_none() || (build != Build::Custom && early.is_none())).await.map_err(fail)?;
        drop(session);
        self.set_step("signin", StepState::Active);
        let signed_in = match &ent {
            Some(e) => {
                logf!("install: signing with the enterprise certificate {}", e.name);
                None
            }
            None => {
                // Mobile Data Mode: Airplane Mode off before the sign-in (siboot 2.2.0).
                self.require_internet(Need::Install).await.map_err(fail)?;
                let apple = self.apple().await.map_err(fail)?;
                let team = self.team(&apple).await.map_err(fail)?;
                Some((apple, team))
            }
        };
        self.set_step("signin", StepState::Done);

        // 5 · Download (done already when it came before Loopback).
        self.set_step("download", StepState::Active);
        let (ipa, release) = match (build, &custom, early) {
            (Build::Custom, Some(c), _) => (std::path::PathBuf::from(&c.path), None),
            (_, _, Some(got)) => got,
            _ => self.get_build(build, &choice, &ios).await.map_err(fail)?,
        };
        self.set_step("download", StepState::Done);

        // 6 · Sign the app.
        self.set_step("sign", StepState::Active);
        let record = flow::load_record();
        let mut signer = match (ent, signed_in) {
            (Some(e), _) => Signer::Enterprise(e),
            (None, Some((apple, team))) => self.apple_signer(apple, team).await.map_err(|e| sign_failure(&e))?,
            (None, None) => unreachable!(),
        };
        match &mut signer {
            Signer::Apple { apple, courier, .. } => *courier = Some(self.store_giver(apple.clone())),
            Signer::Enterprise(ent) => ent.stores_keep_settings = state::settings()["store_sign_in"] == true,
        }
        lock(&self.store_note).clear();
        let known = custom.as_ref().and_then(|c| c.recognized).or((build != Build::Custom).then_some(build));
        let opts = install_options(&lock(&self.inner).options);
        if let (Build::Custom, Some(c)) = (build, &custom) {
            let wanted = if opts.app_id.is_empty() { c.bundle_id.clone() } else { opts.app_id.clone() };
            let cost = match &signer {
                Signer::Apple { shared, team, .. } => install::app_id_cost(shared, &wanted, team),
                Signer::Enterprise(_) => None,
            };
            if let Some((new, left, next)) = cost {
                self.set_step("sign", StepState::Waiting);
                let when = next.map(|e| format!(" Another frees up on {}.", day(e))).unwrap_or_default();
                let message = format!("{} uses {new} of your {left} App IDs left this week.{when}", c.name);
                if !self.confirm("Use an App ID?", &message, "Install").await {
                    return Err(fail("Install cancelled.".into()));
                }
                self.set_step("sign", StepState::Active);
            }
        }
        let kept = self.customizer.kept(self, build).map_err(fail)?;
        let prepared = self.sign_with(&mut signer, &ipa, known, &opts, &kept).await.map_err(|e| sign_failure(&e))?;
        let madeira = match &signer {
            Signer::Apple { apple, .. } if prepared.build == Some(Build::Madeira)
                && prepared.info.contains_key(handoff::MADEIRA_SIGNING_KEY) =>
                self.store_sign_in(apple, storelogin::Kind::Madeira, "Madeira").await,
            _ => None,
        };
        self.set_step("sign", StepState::Done);

        // 7 · Install.
        self.set_step("install", StepState::Active);
        self.still_there(away).await.map_err(fail)?;
        let app = self.clone();
        let (prepared, opts, session) = self.install_or_ask(&mut signer, &ipa, known, &kept, prepared, opts, &move |stage, pct| {
            let what = if stage == "Sending" { "Sending" } else { "Installing" };
            app.progress(format!("{what} {pct}%"), pct);
        }).await.map_err(fail)?;
        self.set_step("install", StepState::Done);

        // 8 · Finish setup.
        self.set_step("finish", StepState::Active);
        self.status("Handing over the pairing");
        let mut notes: Vec<String> = Some(lock(&self.store_note).clone()).filter(|n| !n.is_empty()).into_iter().collect();
        let record = match record {
            // iLoader X takes a lockdown record alone.
            Some(r) if prepared.build.is_some_and(|b| b != Build::ILoaderX) => Some(self.with_remote_record(&session, r).await),
            record => record,
        };
        if let (Some(b), Some(record)) = (prepared.build, &record) {
            let sign_in = match &signer {
                Signer::Apple { apple, team, shared, courier, .. }
                        if prepared.opens_signed_in
                            || matches!(b, Build::ILoaderX | Build::SideStore | Build::LiveContainer | Build::Madeira) => {
                    let given = match courier {
                        Some(c) if prepared.opens_signed_in => c.given(),
                        _ => courier::Given { sign_in: madeira.clone(), ..Default::default() },
                    };
                    match self.sign_in_handoff(apple, team, &shared.cert, prepared.opens_signed_in, given).await {
                        // iLoader X takes only the certificate, which needs no
                        // anisette identity.
                        None if b == Build::ILoaderX => certificate_only(&team.id, &shared.cert),
                        other => other,
                    }
                }
                _ => None,
            };
            let signed = handoff::Signed { main_executable: &prepared.executable,
                                           sidestore_executable: prepared.sidestore_executable.as_deref(),
                                           info: &prepared.info, carries_library: prepared.carries_library,
                                           opens_signed_in: prepared.opens_signed_in,
                                           takes_token: prepared.takes_token, ios: &ios };
            match handoff::hand_over(&session, b, &prepared.bundle_id, record, &signed, sign_in.as_ref()).await {
                Ok(handed) => notes.extend(handed.notes),
                Err(e) if matches!(b, Build::SideStore | Build::LiveContainer) => {
                    return Err(fail(format!("{} is installed, but couldn't be given the pairing file ({e}). Write it \
                                             from Tools › Pairing.", prepared.name)));
                }
                Err(e) => notes.push(format!("Couldn't give {} the pairing file ({e}).", prepared.name)),
            }
        }
        if !prepared.watch_apps.is_empty() {
            notes.push("Its Apple Watch app was left out: a sideloaded app can't put one on the Watch.".into());
        }
        let ipa = if build == Build::Custom {
            let kept = catalog::keep_custom(&ipa, &prepared.original_id, &prepared.version);
            if let Some(c) = lock(&self.inner).custom.as_mut().filter(|c| std::path::Path::new(&c.path) == ipa.as_path()) {
                c.path = kept.to_string_lossy().into_owned();
            }
            kept
        } else {
            ipa
        };
        let first = install::installed().iter().all(|e| e.team != signer.team());
        let source = if build == Build::Custom { lock(&self.inner).custom_source.clone().unwrap_or_default() } else { Json::Null };
        let field = |k: &str| source[k].as_str().unwrap_or("").to_string();
        let channel = serde_json::to_value(choice.channel).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        if opts.increased_memory && !prepared.increased_memory && prepared.build != Some(Build::Madeira) && !prepared.store {
            notes.push(install::memory_note(&prepared.memory_refused));
        }
        install::remember(Installed {
            bundle_id: prepared.bundle_id.clone(), original_id: prepared.original_id.clone(), name: prepared.name.clone(),
            version: prepared.version.clone(), build: prepared.build.map(|b| b.key().to_string()).unwrap_or_default(),
            channel: if field("channel").is_empty() { channel } else { field("channel") },
            ipa: ipa.to_string_lossy().into_owned(), team: signer.team().to_string(), cert_serial: prepared.cert_serial.clone(),
            expires: prepared.expires, installed_at: install::now(),
            jit_requests: prepared.requests.clone(), jit_read: true,
            source_url: field("url"), origin: field("origin"), store_key: field("key"), options: opts.clone(),
            ext_ids: prepared.ext_ids.clone(), path: String::new(), shown_version: prepared.shown_version.clone(),
        });
        if let Err(e) = kept.copy_to(&customize::of_installed(&prepared.bundle_id)) {
            logf!("install: what was customized isn't kept for a refresh: {e}");
        }
        {
            let mut i = lock(&self.inner);
            i.apps = None;
            i.profiles = None;
            i.targets = None;
            i.jit_apps = None;
            // New App IDs, maybe: My Apps › App IDs reads them again.
            i.app_ids = None;
        }
        self.set_step("finish", StepState::Done);
        if let Some(r) = &release {
            logf!("install: {} {} installed as {}", build.name(), r.version, prepared.bundle_id);
        }
        if let Some(other) = session::remote() {
            // On another iPhone: it's opened (and LiveContainer given its certificate) there, not from here.
            let name = session::remote_name(&other);
            let mut notes = notes;
            notes.push(format!("Installed on {name}: open it there{}.", if first {
                ", after trusting it in Settings › General › VPN & Device Management" } else { "" }));
            return Ok(Done { title: format!("{} is installed on {name}", prepared.name), notes, trust: first, open: None,
                             lc_certificate: None, device: Some(name) });
        }
        let lc_certificate = (prepared.build == Some(Build::LiveContainer) || prepared.original_id == "com.kdt.livecontainer")
            .then(|| signer.p12().map_err(|e| logf!("install: no certificate link for LiveContainer: {e}")).ok()).flatten()
            .map(|(p12, password)| livecontainer_certificate_url(&p12, &password));
        Ok(Done {
            title: format!("{} is installed", prepared.name),
            notes,
            trust: first,
            open: prepared.build.and_then(Build::url_scheme).map(str::to_string),
            lc_certificate,
            device: None,
        })
    }

    // ------------------------------------------------------------ Tools

    /// Tools › Sideloaded apps: apps installed with a profile, each with
    /// the profile that expires last. My apps shows the ones siboot X
    /// installed (`by_siboot`), which can all be refreshed: a new profile
    /// needs no IPA, and signing again uses the one siboot X kept.
    pub async fn load_apps(&self) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        self.status("Reading the iPhone's apps and profiles");
        let apps = services::installed_apps(&s).await?;
        let profiles: Vec<Dictionary> = services::profiles(&s).await.unwrap_or_default().iter()
            .filter_map(|p| crate::sign::bundle::profile_plist(p).ok()).collect();
        let on_device: Vec<String> = apps.iter().map(|a| text(a, "CFBundleIdentifier")).collect();
        install::note_places(&apps);
        let mut kept = forget_missing(install::installed(), &on_device);
        let mut list: Vec<Json> = apps.iter().filter(|a| a.get("ProfileValidated").and_then(Value::as_boolean) == Some(true))
            .filter(|a| text(a, "SignerIdentity") != "Apple iPhone OS Application Signing").map(|a| {
                let id = text(a, "CFBundleIdentifier");
                let app_id = a.get("Entitlements").and_then(Value::as_dictionary)
                    .map(|e| text(e, "application-identifier")).unwrap_or_default();
                let expires = profiles.iter().filter(|p| {
                    let pid = p.get("Entitlements").and_then(Value::as_dictionary)
                        .map(|e| text(e, "application-identifier")).unwrap_or_default();
                    !pid.is_empty() && (pid == app_id || pid.ends_with(&format!(".{id}"))
                        || pid.strip_suffix('*').is_some_and(|w| app_id.starts_with(w)))
                }).filter_map(|p| match p.get("ExpirationDate") {
                    Some(Value::Date(d)) => std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH)
                        .ok().map(|d| d.as_secs()),
                    _ => None,
                }).max().unwrap_or(0);
                let record = kept.iter().find(|e| e.bundle_id == id);
                json!({
                    "bundle_id": id, "name": display_name(a),
                    "version": text(a, "CFBundleShortVersionString"), "app_id": app_id, "expires": expires,
                    "refreshable": record.is_some(),
                    "by_siboot": record.is_some(),
                    "build": record.map(|r| r.build.as_str()).unwrap_or(""),
                    "original_id": record.map(|r| r.original_id.as_str()).unwrap_or(""),
                })
            }).collect();
        list.sort_by_key(|a| (a["expires"].as_u64().unwrap_or(u64::MAX), a["name"].as_str().unwrap_or("").to_string()));
        sync_expiry(&mut kept, &list);
        lock(&self.inner).apps = Some(list);
        Ok(String::new())
    }

    /// The apps and profiles read last are no longer what the iPhone has.
    fn forget_apps(&self) {
        let mut i = lock(&self.inner);
        i.apps = None;
        i.profiles = None;
    }

    /// Tools › Profiles: every provisioning profile on the
    /// iPhone, with the apps it covers and whether it can go (`profile_rows`).
    /// A free Apple ID leaves one behind for each app deleted on the Home
    /// Screen and for each week's refresh, and expired ones stay too.
    pub async fn load_profiles(&self) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        self.status("Reading the iPhone's profiles");
        let apps = services::installed_apps(&s).await?;
        if apps.is_empty() {
            return Err("The iPhone listed no apps, so siboot X can't tell which profiles they use.".into());
        }
        let mut plists = Vec::new();
        for p in services::profiles(&s).await? {
            match crate::sign::bundle::profile_plist(&p) {
                Ok(d) => plists.push(d),
                Err(e) => logf!("profiles: one can't be read ({e})"),
            }
        }
        let on_device: Vec<ProfileApp> = apps.iter().map(|a| ProfileApp {
            bundle_id: text(a, "CFBundleIdentifier"),
            name: display_name(a),
            app_id: a.get("Entitlements").and_then(Value::as_dictionary)
                .map(|e| text(e, "application-identifier")).unwrap_or_default(),
        }).collect();
        let list = profile_rows(&plists, &on_device, install::now() as i64);
        lock(&self.inner).profiles = Some(list);
        Ok(String::new())
    }

    /// Removes these profiles (misagent Remove), then reads the list again.
    /// `uuids` None removes every one `profile_rows` says can go.
    pub async fn remove_profiles(&self, uuids: Option<Vec<String>>) -> Result<String, String> {
        let uuids = match uuids {
            Some(u) => u,
            None => {
                self.load_profiles().await?;
                let gone: Vec<String> = lock(&self.inner).profiles.iter().flatten()
                    .filter(|p| p["removable"] == json!(true))
                    .filter_map(|p| p["uuid"].as_str().map(str::to_string)).collect();
                if gone.is_empty() {
                    return Ok("No profile to remove.".into());
                }
                gone
            }
        };
        let s = self.device_for_tool().await?;
        let mut done = 0;
        let mut failed = Vec::new();
        for (n, uuid) in uuids.iter().enumerate() {
            self.status(format!("Removing profile {} of {}", n + 1, uuids.len()));
            match services::remove_profile(&s, uuid).await {
                Ok(()) => done += 1,
                Err(e) => {
                    logf!("profiles: {uuid} not removed: {e}");
                    failed.push(e);
                }
            }
        }
        lock(&self.inner).apps = None;
        if self.load_profiles().await.is_err() {
            lock(&self.inner).profiles = None;
        }
        if let Some(first) = failed.first() {
            return Err(format!("Removed {done} of {} profiles: {first}", uuids.len()));
        }
        Ok(format!("Removed {done} profile{}.", if done == 1 { "" } else { "s" }))
    }

    /// Refreshes apps siboot X installed: a new profile when it's signed with
    /// the certificate siboot X signs with, else signed and installed again
    /// from the IPA it was installed from.
    /// Refreshes apps siboot X installed. With Quick refresh (Settings ›
    /// Refresh; on unless turned off), as AltStore, SideStore and BariStore
    /// do: every app signed with the certificate siboot X signs with gets
    /// new profiles, all asked of Apple at the same time and installed in
    /// one pass, and nothing is signed or sent (BariStore 1.5.3's). The
    /// others, and every app with Quick refresh off, are signed and installed
    /// again from their IPAs, one after another, and the answer says why.
    /// One line for all, with the day the apps last until.
    /// Each app under the Apple ID whose team signed it (identities.rs).
    pub async fn refresh(&self, only: Option<String>) -> Result<String, String> {
        let started = std::time::Instant::now();
        let list: Vec<Installed> = install::installed().into_iter()
            .filter(|e| only.as_ref().is_none_or(|b| *b == e.bundle_id)).collect();
        if list.is_empty() && only.is_none() {
            return Ok("Nothing to refresh: siboot X hasn't installed an app yet.".into());
        }
        if list.is_empty() {
            return Err("siboot X didn't install this app, so it has no IPA to sign it again from.".into());
        }
        let session = self.device_for_tool().await?;
        let enterprise = crate::enterprise::load();
        if enterprise.is_none() {
            self.require_internet(Need::Refresh).await?;
        }
        let listed = match services::installed_apps(&session).await {
            Ok(l) => l,
            Err(e) => {
                logf!("refresh: the iPhone's apps weren't listed ({e})");
                Vec::new()
            }
        };
        let on_device: Vec<String> = listed.iter().map(|a| text(a, "CFBundleIdentifier")).collect();
        let entitlements: HashMap<String, Dictionary> = listed.iter().filter_map(|a| {
            a.get("Entitlements").and_then(Value::as_dictionary).map(|e| (text(a, "CFBundleIdentifier"), e.clone()))
        }).collect();
        let mut out = Refreshed::default();
        let mut todo = Vec::new();
        for entry in list {
            if !on_device.is_empty() && !on_device.contains(&entry.bundle_id) {
                logf!("refresh: {} is gone from the iPhone; forgetting it", entry.bundle_id);
                let mut kept = install::installed();
                kept.retain(|e| e.bundle_id != entry.bundle_id);
                install::save(&kept);
                customize::of_installed(&entry.bundle_id).forget();
                continue;
            }
            todo.push(entry);
        }
        let groups = self.by_account(todo);
        let alone = groups.len() == 1;
        for (email, group) in groups {
            let names = group.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(", ");
            let result = match self.signed_in_as(&email).await {
                Ok(_back) => self.refresh_group(group, &listed, &entitlements, &mut out).await,
                Err(e) => Err(e),
            };
            match result {
                Err(e) if alone => return Err(e),
                // The other Apple IDs' apps are refreshed all the same.
                Err(e) => out.failed.push(format!("{names}: {e}")),
                Ok(()) => {}
            }
        }
        // Read again, so the list shows the new days.
        if self.load_apps().await.is_err() {
            self.forget_apps();
        }
        let Refreshed { done, failed, moved, again } = out;
        let line = refresh_line(&done, &again, &moved);
        logf!("refresh: {} ({:.1} s)", if line.is_empty() { "nothing" } else { line.as_str() }, started.elapsed().as_secs_f64());
        if !failed.is_empty() {
            return Err(format!("Refreshed {} of {}. {}{}", done.len(), done.len() + failed.len(), failed.join(" "),
                               if line.is_empty() { String::new() } else { format!(" {line}") }));
        }
        if let (Some(ent), true) = (enterprise, done.is_empty()) {
            return Ok(if ent.until() > 0 { format!("Every app is signed with the enterprise certificate, until {}.", day(ent.until())) }
                      else { "Every app is signed with the enterprise certificate.".into() });
        }
        Ok(if line.is_empty() { "Refreshed nothing.".into() } else { line })
    }

    /// Refreshes `entries`, which one Apple ID signs (or the enterprise
    /// certificate); what became of each goes into `out`.
    async fn refresh_group(&self, entries: Vec<Installed>, listed: &[Dictionary], entitlements: &HashMap<String, Dictionary>,
                           out: &mut Refreshed) -> Result<(), String> {
        let started = std::time::Instant::now();
        // The one open now: it may have been opened again meanwhile.
        let mut session = self.device_for_tool().await?;
        let mut signer = self.signer().await?;
        let Refreshed { done, failed, moved, again } = out;
        let mut todo = entries;
        if let Signer::Enterprise(ent) = &signer {
            todo.retain(|e| e.cert_serial != ent.serial);   // signed with it already: nothing to renew before the profile ends
        }
        let quick = crate::state::settings().get("quick_refresh").and_then(serde_json::Value::as_bool) != Some(false);
        let mut slow: Vec<(Installed, &str)> = Vec::new();
        match &signer {
            // An enterprise certificate has no profile to renew.
            Signer::Enterprise(_) => slow = todo.into_iter().map(|e| (e, "")).collect(),
            Signer::Apple { .. } if !quick => {
                logf!("refresh: Quick refresh is off: every app is signed again");
                slow = todo.into_iter().map(|e| (e, "")).collect();
            }
            Signer::Apple { apple, team, udid, device_name, ask, shared, .. } => {
                let (app1, app2, app3) = (self.clone(), self.clone(), self.clone());
                let status = move |t: String| app1.status(t);
                let progress = move |t: String, p: u32| app2.progress(t, p);
                let ctx = install::Context { portal: portal::Portal { gs: &apple.0, account: &apple.1 }, team, udid,
                                             device_name, ask: ask.as_ref(), status: &status, progress: &progress,
                                             courier: None };
                let (gone, todo): (Vec<Installed>, Vec<Installed>) = todo.into_iter().partition(|e| {
                    listed.iter().find(|a| text(a, "CFBundleIdentifier") == e.bundle_id).is_some_and(|a| install::replaced(e, a))
                });
                slow.extend(gone.into_iter().map(|e| (e, install::REPLACED)));
                let plans = install::quick_plans(shared, todo, entitlements);
                self.status("Getting new profiles");
                let fetched = install::fetch_quick(&ctx, shared, &plans).await;
                let results = install::install_quick(&session, &plans, &fetched, &move |t: String| app3.status(t)).await;
                for (plan, result) in plans.into_iter().zip(results) {
                    let mut e = plan.entry;
                    match result {
                        Ok(until) => {
                            logf!("refresh: {}: new profiles installed, nothing signed again", e.name);
                            if until > 0 {
                                e.expires = until;
                            }
                            done.push((e.name.clone(), e.expires));
                            install::remember(e);
                        }
                        Err((why, short)) => {
                            logf!("refresh: {}: no quick refresh ({why}): signed again", e.name);
                            slow.push((e, short));
                        }
                    }
                }
                if !done.is_empty() {
                    logf!("refresh: {} app(s) by new profiles in {:.1} s", done.len(), started.elapsed().as_secs_f64());
                }
            }
        }
        let count = slow.len();
        for (n, (entry, why)) in slow.into_iter().enumerate() {
            self.status(if count > 1 { format!("Signing again: {} of {count}", n + 1) }
                        else { format!("Refreshing {}", entry.name) });
            let path = std::path::PathBuf::from(&entry.ipa);
            if !path.is_file() {
                failed.push(format!("{}: its IPA is gone; install it again from the Install tab", entry.name));
                continue;
            }
            let mut opts = entry.options.clone();
            if let Signer::Enterprise(ent) = &signer {
                if entry.team == ent.team {
                    opts.app_id = entry.bundle_id.clone();
                } else {
                    // Signed by another team (an Apple ID's): iOS refuses it under the same identifier with
                    // another application-identifier, so it's installed anew beside that copy (BariStore 1.3.3).
                    moved.push(entry.name.clone());
                }
            } else if signer.adds_a_copy(&entry) {
                moved.push(entry.name.clone());     // signed with a certificate of another team: the same, back again
            }
            let build = Build::from_key(&entry.build);
            let kept = customize::of_installed(&entry.bundle_id);
            let result = match self.sign_with(&mut signer, &path, build, &opts, &kept).await {
                Ok(prepared) => {
                    if matches!(signer, Signer::Enterprise(_)) && prepared.bundle_id != entry.bundle_id && !moved.contains(&entry.name) {
                        moved.push(entry.name.clone());     // the same team's, under another profile's prefix
                    }
                    let app = self.clone();
                    self.install_or_ask(&mut signer, &path, build, &kept, prepared, opts, &move |stage, pct| {
                        app.progress(format!("{stage} {pct}%"), pct);
                    }).await.map(|(prepared, opts, now)| {
                        session = now;
                        let out = (entry.name.clone(), prepared.expires);
                        let mut entry = entry;
                        keep_choice(&mut entry.options, &opts);
                        resigned(entry, &prepared, signer.team());
                        out
                    })
                }
                Err(e) => Err(format!("{}: {}", entry.name, sign_failure(&e).0)),
            };
            match result {
                Ok(got) => {
                    if !why.is_empty() {
                        again.push((got.0.clone(), why));
                    }
                    done.push(got);
                }
                Err(e) => failed.push(e),
            }
        }
        Ok(())
    }

    pub async fn delete_app(&self, bundle_id: &str) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        self.status("Deleting the app");
        services::uninstall(&s, bundle_id).await?;
        let mut kept = install::installed();
        kept.retain(|e| e.bundle_id != bundle_id);
        install::save(&kept);
        customize::of_installed(bundle_id).forget();
        {
            let mut i = lock(&self.inner);
            i.apps = None;
            i.profiles = None;
            i.app_ids = None;
        }
        Ok("Deleted.".into())
    }

    /// Tools › Certificates.
    pub async fn load_certs(&self) -> Result<String, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.status("Reading the certificates");
        let list = portal::Portal { gs: &apple.0, account: &apple.1 }.certificate_list(&team.id).await.map_err(|e| e.to_string())?;
        let mut i = lock(&self.inner);
        i.certs = Some(list.certs);
        i.certs_xcode = list.apple_development;
        Ok(String::new())
    }

    /// Tools › Certificates › Use SideStore's certificate: SideStore's
    /// answer (the .p12 it keeps) checked against the team's certificates,
    /// then signed with from now on once the user says yes, so on a free
    /// Apple ID siboot X and SideStore stop revoking each other's.
    pub async fn use_certificate(&self, p12: Vec<u8>, password: String) -> Result<String, String> {
        // The password SideStore sent, then the empty one (siboot 2.1.1).
        let opened = crate::sign::p12::key_trying(&p12, &[password.as_str(), ""]);
        if let Err(e) = &opened {
            if e != crate::sign::p12::WRONG_PASSWORD {
                return Err(e.clone());
            }
        }
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let portal = portal::Portal { gs: &apple.0, account: &apple.1 };
        let key = match opened {
            Ok((key, _)) => key,
            Err(_) => self.sidestore_key(&p12, &portal, &team.id, &password).await?,
        };
        self.status("Checking the certificate");
        let Some(cert) = portal.certificate_with_key(&team.id, &key).await.map_err(|e| e.to_string())? else {
            return Err("That certificate isn't on this Apple ID. It may be revoked, or SideStore may use another \
                        Apple ID.".into());
        };
        if portal::signs_with(&key) {
            return Ok(format!("siboot X already uses “{}”.", cert.name));
        }
        let message = format!("siboot X will sign with “{}” (…{}). Nothing is revoked.",
            cert.name, &cert.serial[cert.serial.len().saturating_sub(6)..]);
        if !self.confirm("Use SideStore's certificate?", &message, "Use it").await {
            return Err("Nothing changed.".into());
        }
        portal::use_key(&key)?;
        logf!("certs: signing with {} ({}) from now on", cert.name, cert.serial);
        let _ = self.load_certs().await;
        Ok(format!("siboot X now signs with “{}”.", cert.name))
    }

    /// The key in SideStore's .p12 when neither the password SideStore sent
    /// nor the empty one opens it: SideStore 0.6.4 sends a certificate kept
    /// from 0.5.x with its machine identifier, while AltSign wrote it with
    /// the empty password, and other builds used the certificate's machine
    /// identifier or serial number. So each of the team's certificates' is
    /// tried, as SideStore does with its own archive (siboot 2.1.1,
    /// SideInstaller #130). The passwords never reach the log.
    async fn sidestore_key(&self, p12: &[u8], portal: &portal::Portal<'_>, team: &str, sent: &str)
                           -> Result<rsa::RsaPrivateKey, String> {
        self.status("Opening SideStore's certificate");
        let mut tried: Vec<String> = vec![sent.to_string(), String::new()];
        let mut more = Vec::new();
        for c in portal.certificates(team).await.map_err(|e| e.to_string())? {
            for k in ["machineId", "serialNumber", "serialNum"] {
                if let Some(v) = c.get(k).and_then(|v| v.as_string()) {
                    if !v.is_empty() && !tried.iter().any(|t| t == v) {
                        tried.push(v.to_string());
                        more.push(v.to_string());
                    }
                }
            }
        }
        let refs: Vec<&str> = more.iter().map(|s| s.as_str()).collect();
        match crate::sign::p12::key_trying(p12, &refs) {
            Ok((key, _)) => {
                logf!("certs: SideStore's .p12 opened with one of the team's certificate IDs");
                Ok(key)
            }
            Err(e) if e == crate::sign::p12::WRONG_PASSWORD => {
                logf!("certs: SideStore's .p12 opened with none of {} passwords", tried.len());
                Err("SideStore's certificate didn't open: neither the password SideStore sent, nor the empty \
                     one, nor any of this Apple ID's certificate IDs is its password.".into())
            }
            Err(e) => Err(e),
        }
    }

    /// Tools › Certificates › Import a certificate (BariStore's Options ›
    /// Apple ID › Certificates › Import): a .p12 exported where it signs
    /// (siboot X or BariStore on another iPhone or iPad with this Apple ID,
    /// iLoader X, SideStore…), checked against the team's certificates, then
    /// signed with from now on once the user says yes: both sign with one
    /// certificate, and on a free Apple ID neither revokes the other's.
    pub async fn import_certificate(&self, data_b64: &str, password: &str) -> Result<String, String> {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.decode(data_b64.trim())
            .map_err(|_| "That file isn't a .p12.".to_string())?;
        let key = crate::sign::p12::key(&data, password)?;
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.status("Checking the certificate with Apple");
        let portal = portal::Portal { gs: &apple.0, account: &apple.1 };
        let Some(cert) = portal.certificate_with_key(&team.id, &key).await.map_err(|e| e.to_string())? else {
            return Err("This Apple ID doesn't list that certificate: it belongs to another Apple ID, or it was \
                        revoked. Export it again where it signs.".into());
        };
        if portal::signs_with(&key) {
            return Ok(format!("siboot X already signs with “{}”.", cert.name));
        }
        let message = format!("siboot X will sign with “{}” (…{}), as the app it came from does, so neither revokes \
                               the other's. Nothing is revoked.", cert.name, &cert.serial[cert.serial.len().saturating_sub(6)..]);
        if !self.confirm("Sign with this certificate?", &message, "Use it").await {
            return Err("Nothing changed.".into());
        }
        portal::use_key(&key)?;
        logf!("certs: imported {}; signing with it from now on", cert.serial);
        let _ = self.load_certs().await;
        Ok(format!("siboot X signs with “{}” now. Apps installed here with another certificate are signed again at \
                    their next refresh.", cert.name))
    }

    pub async fn revoke(&self, serial: &str) -> Result<String, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.status("Revoking");
        portal::Portal { gs: &apple.0, account: &apple.1 }.revoke(&team.id, serial).await.map_err(|e| e.to_string())?;
        self.load_certs().await?;
        Ok("Revoked.".into())
    }

    /// The certificate siboot X signs with, as a .p12 for another signer.
    pub async fn export_certificate(&self, password: &str) -> Result<Json, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let cert = portal::Portal { gs: &apple.0, account: &apple.1 }.own_certificate(&team.id).await
            .map_err(|e| e.to_string())?
            .ok_or("siboot X has no certificate on this Apple ID yet: install an app first, which makes it.")?;
        let p12 = crate::sign::p12::pkcs12(&cert.der, &cert.key, password, "siboot X")?;
        use base64::Engine;
        Ok(json!({"name": format!("siboot X {}.p12", team.id),
                  "data": base64::engine::general_purpose::STANDARD.encode(p12), "type": "application/x-pkcs12"}))
    }

    /// Tools › Pairing: the installed apps that read a pairing file.
    pub async fn load_targets(&self) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        self.status("Scanning the apps");
        let apps = services::installed_apps(&s).await?;
        let list: Vec<Json> = handoff::match_targets(&apps).into_iter()
            .map(|(t, id, shown)| json!({"target": t.name, "bundle_id": id, "name": shown})).collect();
        lock(&self.inner).targets = Some(list);
        Ok(String::new())
    }

    pub async fn write_pairing(&self, bundle_id: Option<String>) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        let record = self.with_remote_record(&s, flow::load_record().ok_or_else(not_paired)?).await;
        let apps = services::installed_apps(&s).await?;
        let targets = handoff::match_targets(&apps);
        let mut written = Vec::new();
        for (target, id, shown) in targets.iter().filter(|(_, id, _)| bundle_id.as_ref().is_none_or(|b| b == id)) {
            self.status(format!("Writing the pairing into {shown}"));
            handoff::write_into(&s, target, id, &record).await.map_err(|e| format!("{shown}: {e}"))?;
            written.push(shown.clone());
        }
        if written.is_empty() {
            return Err("None of your apps uses a pairing file.".into());
        }
        Ok(format!("Written to {}. Reopen it to use it.", written.join(", ")))
    }

    /// The pairing file as apps get it: siboot X's own RemotePairing record,
    /// or the file imported, under its own name (as a .plist, which Files
    /// opens and siboot X takes back).
    pub fn export_pairing(&self) -> Result<Json, String> {
        let udid = lock(&self.inner).device.udid.clone();
        App::pairing_file(&udid)
    }

    /// It touches nothing: a command asks for it while siboot X runs.
    pub fn pairing_file(udid: &str) -> Result<Json, String> {
        let record = flow::load_record().ok_or_else(not_paired)?;
        use base64::Engine;
        let name = match &record.imported {
            Some(n) => {
                let stem = n.rsplit_once('.').map_or(n.as_str(), |(stem, _)| stem);
                format!("{}.plist", if stem.is_empty() { "pairing_file" } else { stem })
            }
            None => "rp_pairing_file.plist".into(),
        };
        let udid = if udid.is_empty() { device_at_rest().udid } else { udid.to_string() };
        Ok(json!({"name": name, "type": "application/x-plist",
                  "data": base64::engine::general_purpose::STANDARD.encode(record.handed_over(&udid))}))
    }

    /// A pairing file picked in Files (the page sends it whole, in base64,
    /// with its name), as iLoader X's Import pairing file: the pairing siboot X
    /// connects with from now on to the iPhone in use, in place of the one
    /// before; its PairingRecord and the page's words.
    ///
    /// For this iPhone it may hold a RemotePairing record, a lockdown record
    /// or both (pairing/imported.rs: idevice_pair, jitterbugpair, LL Pair,
    /// SideStore, StikDebug, siboot X), kept as it came. Another iPhone (Tools
    /// › Devices) is reached over Wi-Fi by RemotePairing only: its file needs
    /// that record, kept as its pairing.plist.
    pub fn import_pairing(&self, data_b64: &str, name: &str) -> Result<(PairingRecord, String), String> {
        self.import_file(data_b64, name, false)
    }

    /// `import_pairing`; `for_direct`: Direct Connection's own (import_lockdown).
    fn import_file(&self, data_b64: &str, name: &str, for_direct: bool) -> Result<(PairingRecord, String), String> {
        use base64::Engine;
        // As the page picks it: 1 MB at most; line breaks a copy added don't count.
        let data: String = data_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if data.is_empty() || data.len() > PAIRING_FILE_B64 {
            return Err("That file couldn't be read.".into());
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(data)
            .map_err(|_| "That file couldn't be read.".to_string())?;
        let filename = imported::shown_name(name);
        let k = imported::kind_of(&bytes);
        if !k.usable() {
            logf!("pairing: {filename} isn't a pairing file ({} bytes)", bytes.len());
            return Err(imported::not_a_pairing_file(&filename));
        }
        let other = session::remote();
        if for_direct {
            if other.is_some() {
                return Err(direct::THIS_IPHONE.into());
            }
            if !k.lockdown && flow::load_record_for("").is_some_and(|r| r.host.is_some()) {
                logf!("direct: {filename} holds no lockdown record");
                return Err(direct::not_lockdown(&filename));
            }
        }
        let mut direct_too = false;
        let record = match &other {
            Some(_) => {
                if !k.remote {
                    return Err(lockdown_this_iphone(&filename));
                }
                let record = PairingRecord::from_bytes(&bytes).ok_or_else(|| imported::not_a_pairing_file(&filename))?;
                state::write_private(&flow::record_path(), &record.to_xml())
                    .map_err(|e| format!("The pairing file couldn't be saved: {e}"))?;
                record
            }
            None => {
                direct_too = keep_for_direct(&bytes, &filename, &k, for_direct)?;
                let refused = !k.remote && crate::ios::version().is_some() && !flow::lockdown_works();
                if direct_too && (for_direct || refused) {
                    if let Some(now) = flow::load_record_for("").filter(|r| r.host.is_some()) {
                        // Picked for Direct Connection, or refused by iOS through Loopback: the pairing in use
                        // stays, for Loopback and the apps.
                        logf!("pairing: imported {filename} ({} bytes, {}), for Direct Connection alone", bytes.len(), k.records());
                        if let Ok(mut s) = self.session.try_lock() {
                            *s = None;
                        }
                        self.note_direct(None, "");
                        return Ok((now, format!("Imported {filename} for Direct Connection: siboot X reaches this iPhone without \
                                                 a VPN with it, on Wi-Fi or Personal Hotspot. The pairing it had stays, for \
                                                 Loopback and for your apps.")));
                    }
                }
                flow::import_file(&bytes, &filename)?;
                flow::load_record_for("").ok_or_else(|| imported::not_a_pairing_file(&filename))?
            }
        };
        // The port stays: it's the iPhone's, not the file's (a file for another
        // iPhone finds its own once this one refuses).
        logf!("pairing: imported {filename} ({} bytes, {} record{}{}){}", bytes.len(), k.records(),
              if k.remote && k.lockdown { "s" } else { "" },
              if k.udid.is_empty() { String::new() } else { format!(", UDID {}", k.udid) },
              other.as_ref().map(|o| format!(" for {}", o.udid)).unwrap_or_default());
        if let Ok(mut s) = self.session.try_lock() {
            *s = None;
        }
        let udid = if record.peer.udid.is_empty() { k.udid.clone() } else { record.peer.udid.clone() };
        {
            let mut i = lock(&self.inner);
            if i.device.udid != udid {
                // Another iPhone's file: what's read of it comes with the next connection.
                i.device.ios.clear();
                i.device.devmode = None;
            }
            i.device.paired = true;
            i.device.udid = udid;
            i.device.name = record.peer.name.clone();
            i.device.model = record.peer.model.clone();
            i.device.imported = record.imported.clone().unwrap_or_default();
            i.targets = None;
            i.apps = None;
            i.jit_apps = None;
            i.lc_apps = None;
        }
        let mut said = format!("Imported {filename}{}. siboot X connects with it from now on.",
                               if record.peer.name.is_empty() { String::new() } else { format!(" ({})", record.peer.name) });
        if other.is_none() && !k.remote && crate::ios::version().is_some() && !flow::lockdown_works() {
            // Nothing stops the import: the connection says it again, with the way out.
            said += &if direct_too {
                format!(" It holds only a lockdown record, which iOS {} refuses through Loopback: it works without a VPN, \
                         through Direct Connection. For Loopback, and for apps like SideStore, import a remote pairing file \
                         too (idevice_pair › Remote pairing).", crate::ios::text())
            } else {
                format!(" It holds only a lockdown record, which iOS {} refuses through Loopback: make a remote \
                         pairing file instead (idevice_pair › Remote pairing).", crate::ios::text())
            };
        } else if other.is_none() && direct_too {
            said += " Its lockdown record opens Direct Connection, without a VPN.";
        } else if let Some(kept) = direct::record().filter(|_| other.is_none()) {
            said += &format!(" Direct Connection keeps its Lockdown file, {}.", kept.imported.unwrap_or_default());
        }
        Ok((record, said))
    }

    pub async fn pair_again(&self) -> Result<String, String> {
        // A pairing file needs no route to the iPhone: this iPhone's popup
        // offers it before any network is checked. Another iPhone's has none.
        let record = match session::remote() {
            Some(other) => {
                if !cfg!(feature = "ish") {
                    self.check_route().await.map_err(str::to_string)?;
                }
                self.pair_with(true, &other.ip, false, "").await?
            }
            None => self.pair_with(false, "", true, "").await?,
        };
        Ok(if record.raw.is_some() || record.peer.name.is_empty() {
            "Pairing file imported: siboot X uses it from now on.".into()
        } else {
            format!("Paired with {}.", record.peer.name)
        })
    }

    /// Tools › Entitlements: the team's App IDs.
    /// The team's App IDs, for Tools › Entitlements and My Apps › App IDs
    /// (BariStore's): each labelled with the app that holds it (the iPhone's
    /// apps when My Apps has read them, else siboot X's own list), and how
    /// many a free team has left (`app_ids_info`).
    pub async fn load_app_ids(&self) -> Result<String, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.status("Reading the App IDs");
        let ids = portal::Portal { gs: &apple.0, account: &apple.1 }.app_ids(&team.id).await.map_err(|e| e.to_string())?;
        let entries = install::installed();
        let read = lock(&self.inner).apps.clone();
        let apps: Vec<(String, String)> = match read {
            Some(list) if !list.is_empty() => list.iter().filter_map(|a| {
                let name = a["name"].as_str().filter(|n| !n.is_empty())?;
                Some((a["bundle_id"].as_str()?.to_string(), name.to_string()))
            }).collect(),
            _ => entries.iter().map(|e| (e.bundle_id.clone(), e.name.clone())).collect(),
        };
        let labels = label_app_ids(&ids, &apps, &entries);
        let list: Vec<Json> = ids.iter().zip(labels).map(|(a, (title, note, app))| json!({"id": a.id,
            "identifier": a.identifier, "name": a.name, "expires": a.expires, "title": title, "note": note,
            "app": app})).collect();
        let mut i = lock(&self.inner);
        i.app_ids = Some(list);
        i.app_ids_info = Some(json!({"free": team.free, "max": portal::FREE_APP_IDS,
                                     "left": portal::FREE_APP_IDS.saturating_sub(ids.len())}));
        Ok(String::new())
    }

    // --- Tools › Developer portal (iLoader X's portal.rs): the team's devices, App IDs and app groups ---

    pub async fn load_portal(&self) -> Result<String, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.read_portal(&portal::Portal { gs: &apple.0, account: &apple.1 }, &team).await
    }

    async fn read_portal(&self, p: &portal::Portal<'_>, team: &portal::Team) -> Result<String, String> {
        self.status("Reading the developer portal");
        let devices = p.devices(&team.id).await.map_err(|e| e.to_string())?;
        let ids = p.app_ids(&team.id).await.map_err(|e| e.to_string())?;
        // A team Apple refuses app groups to still has devices and App IDs to show.
        let groups = p.groups(&team.id).await.map_err(|e| e.to_string());
        lock(&self.inner).portal = Some(portal_view(team, &devices, &ids, groups));
        Ok(String::new())
    }

    /// `kind`: device, app_id or group; `value`: its UDID or identifier,
    /// checked before the sign-in.
    pub async fn portal_add(&self, kind: &str, name: &str, value: &str) -> Result<String, String> {
        let value = match kind {
            "device" => portal::clean_udid(value)?,
            "app_id" => portal::clean_identifier(value)?,
            _ => portal::clean_group(value)?,
        };
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let p = portal::Portal { gs: &apple.0, account: &apple.1 };
        let name = Some(name.trim()).filter(|n| !n.is_empty()).unwrap_or(&value);
        let said = match kind {
            "device" => {
                self.status("Registering the device");
                let name = portal::clean_device_name(if name == value { "" } else { name });
                if !p.ensure_device(&team.id, &value, &name).await.map_err(|e| e.to_string())? {
                    return Err("This device is registered with the team already.".into());
                }
                format!("{name} is registered.")
            }
            "app_id" => {
                self.status("Creating the App ID");
                p.add_app_id(&team.id, &value, name).await.map_err(|e| e.to_string())?;
                format!("{value} is on the team.")
            }
            _ => {
                self.status("Creating the app group");
                p.add_group(&team.id, &value, name).await.map_err(|e| e.to_string())?;
                format!("{value} is on the team.")
            }
        };
        self.read_portal(&p, &team).await?;
        self.forget_app_ids();
        Ok(said)
    }

    /// `kind`: app_id or group; `id`: Apple's.
    pub async fn portal_delete(&self, kind: &str, id: &str) -> Result<String, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let p = portal::Portal { gs: &apple.0, account: &apple.1 };
        self.status("Deleting it from the team");
        match kind {
            "group" => p.delete_group(&team.id, id).await,
            _ => p.delete_app_id(&team.id, id).await,
        }.map_err(|e| e.to_string())?;
        self.read_portal(&p, &team).await?;
        self.forget_app_ids();
        Ok("Deleted.".into())
    }

    /// My Apps › App IDs and Tools › Entitlements read them again.
    fn forget_app_ids(&self) {
        lock(&self.inner).app_ids = None;
    }

    /// The team's profile for one App ID, which Apple makes when it has none,
    /// as a file.
    pub async fn portal_profile(&self, id: &str) -> Result<Json, String> {
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let p = portal::Portal { gs: &apple.0, account: &apple.1 };
        let ids = p.app_ids(&team.id).await.map_err(|e| e.to_string())?;
        let app = ids.iter().find(|a| a.id == id).ok_or("That App ID is no longer on the team.")?;
        let data = p.profile(&team.id, app).await.map_err(|e| e.to_string())?;
        logf!("portal: got the profile of {}", app.identifier);
        use base64::Engine;
        // A wildcard App ID's name has a *, which no file name should.
        Ok(json!({"name": format!("{}.mobileprovision", app.identifier.replace('*', "_")), "type": "application/octet-stream",
                  "data": base64::engine::general_purpose::STANDARD.encode(data)}))
    }

    /// My apps › Expiry in Calendar: the dates as a calendar file.
    pub fn expiry_calendar(&self) -> Result<Json, String> {
        let entries = expiry::listed(install::installed());
        if entries.is_empty() {
            return Err("siboot X has installed no app with an expiry date.".into());
        }
        use base64::Engine;
        Ok(json!({"name": "App expiry.ics", "type": "text/calendar",
                  "data": base64::engine::general_purpose::STANDARD.encode(expiry::calendar(&entries, install::now()))}))
    }

    /// Tools › Entitlements: capabilities (Apple's ids, INCREASED_MEMORY_LIMIT
    /// and the others the page lists) turned on for an App ID, as GetMoreRam
    /// does. The app takes them when it's signed and installed again.
    pub async fn add_capabilities(&self, app_id: &str, capabilities: Vec<String>) -> Result<String, String> {
        let capabilities = wanted_capabilities(capabilities);
        if capabilities.is_empty() {
            return Err("Choose the capabilities to add.".into());
        }
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        let p = portal::Portal { gs: &apple.0, account: &apple.1 };
        let ids = p.app_ids(&team.id).await.map_err(|e| e.to_string())?;
        let app = ids.iter().find(|a| a.id == app_id).ok_or("That App ID is gone.")?;
        let (mut ok, mut refused) = (Vec::new(), Vec::new());
        // All in one request, as GetMoreRam can; one by one only when Apple
        // refuses them together, to say which it refuses.
        if capabilities.len() > 1 {
            self.status(format!("Asking Apple for {} capabilities", capabilities.len()));
            match p.add_capabilities(&team.id, app, &capabilities).await {
                Ok(()) => ok = capabilities.clone(),
                Err(e) => logf!("entitlements: together refused ({e}), one by one"),
            }
        }
        if ok.is_empty() {
            for cap in &capabilities {
                self.status(format!("Asking Apple for {cap}"));
                match p.add_capability(&team.id, app, cap).await {
                    Ok(()) => ok.push(cap.clone()),
                    Err(e) => refused.push(e.to_string()),
                }
            }
        }
        let mut msg = if ok.is_empty() { String::new() } else {
            format!("{} on for {}. The app gets it once it's signed and installed again (My apps › Refresh, or \
                     install it again).", ok.join(", "), app.identifier)
        };
        if !refused.is_empty() {
            msg.push(' ');
            msg.push_str(&refused.join(" "));
        }
        if ok.is_empty() { Err(msg.trim().to_string()) } else { Ok(msg) }
    }

    /// Tools › JIT: the apps that can be debugged (get-task-allow), each
    /// with the script Auto would pick.
    pub async fn load_jit_apps(&self) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        self.status("Reading the apps");
        let apps = services::installed_apps(&s).await?;
        let facts = facts_of(&s);
        let mut list: Vec<Json> = apps.iter().filter(|a| a.get("Entitlements").and_then(Value::as_dictionary)
            .and_then(|e| e.get("get-task-allow")).and_then(Value::as_boolean) == Some(true))
            .map(|a| {
                let (id, name) = (text(a, "CFBundleIdentifier"), display_name(a));
                let auto = jit::choose(&name, &id, &jit_requests_of(&id), Some((&facts.0, &facts.1)), None);
                json!({"bundle_id": id, "name": name, "jit_auto": auto})
            }).collect();
        list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        let mut i = lock(&self.inner);
        i.jit_apps = Some(list);
        i.jit_txm = jit::has_txm(&facts.0, &facts.1);
        Ok(String::new())
    }

    /// JIT for an app: the developer disk image (once), then the app started
    /// under the debugger. `script`: the user's choice (`sibootx openjit APP
    /// script`), else the one saved for the app (Tools › JIT), else from
    /// StikDebug's lists (BariStore's).
    pub async fn enable_jit(&self, bundle_id: &str, name: &str, script: Option<String>) -> Result<String, String> {
        let chosen = script.filter(|s| !s.is_empty())
            .or_else(|| state::settings()["jit_scripts"][bundle_id].as_str().map(str::to_string));
        let s = self.jit_device().await?;
        let entry = install::installed().into_iter().find(|e| e.bundle_id == bundle_id);
        if let Some(e) = entry.filter(|e| !e.jit_read && chosen.is_none() && std::path::Path::new(&e.ipa).is_file()) {
            // Signed before siboot X looked (1.1.2 and older): its code is read once now.
            self.status(format!("Reading {name}"));
            let path = std::path::PathBuf::from(&e.ipa);
            match rt::block_in_place(|| crate::sign::bundle::jit_requests(&path)) {
                Ok(found) => {
                    logf!("jit: {name} asks for JIT as {}", if found.is_empty() { "no script".into() } else { found.join(" and ") });
                    let mut saved = install::installed();
                    for x in saved.iter_mut().filter(|x| x.bundle_id == bundle_id) {
                        x.jit_requests = found.clone();
                        x.jit_read = true;
                    }
                    install::save(&saved);
                }
                Err(err) => logf!("jit: {name}'s code not read: {err}"),
            }
        }
        let facts = facts_of(&s);
        let script = jit::choose(name, bundle_id, &jit_requests_of(bundle_id), Some((&facts.0, &facts.1)),
                                 chosen.as_deref());
        match self.start_jit(&s, bundle_id, name, script, &[]).await {
            Err(e) => Err(self.jit_refused(&s, bundle_id, name).await.unwrap_or(e)),
            started => started,
        }
    }

    /// Why an app can't have JIT, when it's the app's signing (or it isn't
    /// there), in place of debugserver's refusal.
    async fn jit_refused(&self, s: &Session, bundle_id: &str, name: &str) -> Option<String> {
        let listed = services::installed_apps(s).await.map_err(|e| logf!("jit: the iPhone's apps weren't listed ({e})")).ok()?;
        let Some(a) = listed.iter().find(|a| text(a, "CFBundleIdentifier") == bundle_id) else {
            return Some(format!("{name} isn't on this iPhone."));
        };
        let entitlements = a.get("Entitlements").and_then(Value::as_dictionary)?;
        (entitlements.get("get-task-allow").and_then(Value::as_boolean) != Some(true)).then(|| {
            format!("{name} can't have JIT: it wasn't signed for development \
                     (an ad hoc or enterprise profile doesn't allow it).")
        })
    }

    /// The app started under the debugger with `script` and `arguments`. A
    /// served app gets a tunnel of its own, as StikDebug's debug sessions
    /// have. On mobile data alone it goes through Mobile Data Mode too:
    /// Airplane Mode is asked for again before it opens.
    async fn start_jit(&self, s: &Session, bundle_id: &str, name: &str, script: &'static str, arguments: &[String])
                       -> Result<String, String> {
        if script != jit::DETACH && jit::bring_back(s, bundle_id, name, script).await {
            return Ok(format!("{name} is open again, with JIT still on."));
        }
        let own = if script != jit::DETACH {
            self.status(format!("Connecting for {name}"));
            let record = flow::load_record().ok_or_else(not_paired)?;
            Some(Arc::new(self.dial(&record, false, &|_| {}).await.map_err(|e| e.to_string())?))
        } else {
            None
        };
        let app = self.clone();
        let progress = move |t: String| app.status(t);
        jit::enable(s, own, bundle_id, name, script, arguments, &progress).await
    }

    async fn jit_device(&self) -> Result<Arc<Session>, String> {
        self.developer_device("JIT").await
    }

    /// `s` is kept by another from here on (a location that's held): the
    /// next task opens a tunnel of its own.
    pub async fn hand_over(&self, s: &Arc<Session>) {
        let mut mine = self.session.lock().await;
        if mine.as_ref().is_some_and(|m| Arc::ptr_eq(m, s)) {
            *mine = None;
        }
    }

    pub async fn needs_internet_for_route(&self) -> Result<(), String> {
        self.require_internet(Need::Route).await
    }

    /// The iPhone's services with the developer disk image on it, which
    /// `what` needs (downloaded once, asked first).
    pub async fn developer_device(&self, what: &str) -> Result<Arc<Session>, String> {
        let s = self.device_for_tool().await?;
        // iOS 26.4 and later take a cryptex; iOS 17 to 26.3 (an imported
        // pairing file) the personalized image (jit::uses_cryptex).
        if !jit::ddi_installed(&s).await.unwrap_or(false) && !jit::ddi_kept(&s) {
            let size = jit::ddi_download_size(&s).await.unwrap_or(0);
            let mb = if size > 0 { format!(" ({} MB)", size / 1_000_000) } else { String::new() };
            if !self.confirm("Download the Developer Disk Image?", &format!("{what} needs it on this iPhone. siboot X \
                downloads it once{mb}."), "Download").await {
                return Err(format!("{what} cancelled."));
            }
        }
        if !jit::ddi_installed(&s).await.unwrap_or(false) {
            // Downloaded or not, Apple signs it for this iPhone (siboot 2.2.0).
            self.require_internet(Need::DiskImage).await?;
        }
        let app = self.clone();
        let progress = move |t: String| app.status(t);
        if jit::ensure_ddi(&s, &progress).await? {
            // debugserver appears with the image: RSD is asked again.
            return self.services_again(s).await;
        }
        Ok(s)
    }

    /// LiveContainer's identifier on the iPhone (the first one: its copies
    /// share its apps), else the one siboot X installed.
    async fn lc_id(&self, s: &Session) -> Result<String, String> {
        let ids: Vec<String> = services::installed_apps(s).await?.iter().map(|a| text(a, "CFBundleIdentifier")).collect();
        ids.iter().find(|i| i.starts_with("com.kdt.livecontainer")).cloned().or_else(|| {
            install::installed().into_iter().find(|e| e.build == Build::LiveContainer.key()
                || e.original_id.starts_with("com.kdt.livecontainer")).map(|e| e.bundle_id)
        }).ok_or_else(|| "LiveContainer isn't on this iPhone: install it from the Install tab first.".into())
    }

    /// Tools › JIT › In LiveContainer: LiveContainer's apps, read in its own
    /// Documents (lcapps.rs), kept for `sibootx openjit lc`.
    pub async fn load_lc_apps(&self) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        let lc = self.lc_id(&s).await?;
        self.status("Reading LiveContainer");
        let mut afc = services::app_container(&s, &lc, false).await?;
        let apps = lcapps::read(&mut afc).await;
        lcapps::save(&lc, &apps);
        logf!("livecontainer: {} app(s) in {lc}", apps.len());
        let facts = facts_of(&s);
        let mut i = lock(&self.inner);
        i.lc_apps = Some(apps);
        i.jit_txm = jit::has_txm(&facts.0, &facts.1);
        Ok(String::new())
    }

    /// JIT for an app inside LiveContainer, in one tap: LiveContainer
    /// started under the debugger with the app as its `selected` one, as its
    /// own JIT launch does (lcapps.rs), served as StikDebug serves it.
    /// `script`: the user's choice (`sibootx openjit lc APP script`), else
    /// the one saved for the app (Tools › JIT: "lc:" and its identifier),
    /// else LiveContainer's (Universal: its apps ask through its process).
    pub async fn enable_jit_lc(&self, bundle_id: &str, script: Option<String>) -> Result<String, String> {
        let s = self.jit_device().await?;
        let lc = self.lc_id(&s).await?;
        let before = lcapps::saved().map(|(_, apps)| apps).unwrap_or_default();
        self.status("Reading LiveContainer");
        let mut afc = services::app_container(&s, &lc, false).await?;
        let a = lcapps::find(&mut afc, bundle_id, &before).await.ok_or_else(|| {
            format!("LiveContainer doesn't have {}, or hides or locks it.", bundle_id.trim())
        })?;
        lcapps::give_container(&mut afc, &a.folder, &a.bundle_id).await?;
        drop(afc);
        let chosen = script.filter(|s| !s.is_empty()).or_else(|| {
            state::settings()["jit_scripts"][format!("{}{}", lcapps::PREFIX, a.bundle_id)].as_str().map(str::to_string)
        });
        let facts = facts_of(&s);
        let script = jit::choose(&a.name, &lc, &[], Some((&facts.0, &facts.1)), chosen.as_deref());
        self.start_jit(&s, &lc, &a.name, script, &["-selected".to_string(), a.folder.clone()]).await
    }

    /// The device's services once the disk image is on. In Mobile Data Mode
    /// RSD is asked through the tunnel open, since a new tunnel needs
    /// Airplane Mode again; otherwise, or when that doesn't list
    /// debugserver, a new session is opened (siboot 2.2.0).
    async fn services_again(&self, s: Arc<Session>) -> Result<Arc<Session>, String> {
        if self.mobile_on() {
            match s.discover_again().await {
                Ok(again) if again.services.contains_key(jit::DEBUG_PROXY) => {
                    logf!("jit: RSD asked again through the open tunnel");
                    let again = Arc::new(again);
                    *self.session.lock().await = Some(again.clone());
                    return Ok(again);
                }
                Ok(_) => logf!("jit: RSD asked again lists no debugserver; opening a new tunnel"),
                Err(e) => logf!("jit: RSD asked again through the open tunnel: {e}; opening a new tunnel"),
            }
        }
        *self.session.lock().await = None;
        self.device_for_tool().await
    }

    /// Tools › Sources.
    pub fn refresh_catalog(&self) {
        if std::mem::replace(&mut lock(&self.inner).refreshing, true) {
            return;
        }
        let app = self.clone();
        rt::spawn(async move {
            let (catalog, list) = sources::refresh().await;
            let mut i = lock(&app.inner);
            i.catalog = catalog; CATALOG_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            i.sources = list;
            i.refreshing = false;
        });
    }

    pub fn add_source(&self, url: &str) -> Result<(), String> {
        let url = url.trim().trim_end_matches('/');
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err("Paste the source's full https:// link.".into());
        }
        let mut list = sources::sources();
        if let Some(have) = sources::listed_as(&list, url) {
            return Err(format!("You have this source already: {}.", have.name));
        }
        list.push(sources::Source { url: url.into(), name: catalog::host_of(url), ..Default::default() });
        sources::save_sources(&list);
        lock(&self.inner).sources = sources::sources();
        self.refresh_catalog();
        Ok(())
    }

    pub fn remove_source(&self, url: &str) {
        let mut list = sources::sources();
        list.retain(|s| s.url != url);
        sources::save_sources(&list);
        lock(&self.inner).sources = sources::sources();
        self.refresh_catalog();
    }

    /// Downloads a source's version, then sets it up as Custom for the
    /// Install tab, as iLoader X installs a source's app.
    pub async fn source_download(&self, key: &str, index: usize) -> Result<String, String> {
        let (app, v) = {
            let i = lock(&self.inner);
            let app = i.catalog.iter().find(|a| a.key == key).cloned().ok_or("That app is no longer listed.")?;
            let v = app.versions.get(index).cloned().ok_or("That version is no longer listed.")?;
            (app, v)
        };
        self.require_internet(Need::Download).await?;
        crate::rootshell::files::make_dirs(&catalog::downloads_dir()).map_err(|e| e.to_string())?;
        let part = catalog::downloads_dir().join(CUSTOM_PART);
        let (_, sha) = catalog::fetch(&v.url, &part, &self.downloading("")).await?;
        if !v.sha256.is_empty() && v.sha256.to_lowercase() != sha {
            let _ = std::fs::remove_file(&part);
            return Err(format!("The download doesn't match {}'s checksum.", v.source));
        }
        if !catalog::is_zip(&part) {
            let _ = std::fs::remove_file(&part);
            return Err("That download isn't an IPA.".into());
        }
        self.set_custom(&part)?;
        // Where it came from: its updates follow this source and track (My Apps › Updates).
        lock(&self.inner).custom_source = Some(json!({"key": key, "url": v.url, "origin": v.source_url, "channel": v.channel}));
        Ok(format!("{} {} is ready to install.", app.name, v.version))
    }

    // ------------------------------------------------------------ Settings

    /// The account as the saved sign-in has it, and nothing read with another.
    fn show_saved_account(&self) {
        self.show_account();
        let mut i = lock(&self.inner);
        i.certs = None;
        i.certs_xcode = 0;
        i.app_ids = None;
        i.app_ids_info = None;
        i.portal = None;
    }

    pub fn forget_team(&self) {
        let _ = std::fs::remove_file(state::path("team"));
        self.show_account();
    }

    pub async fn forget_pairing(&self) {
        *self.session.lock().await = None;
        let udid = devices::current();
        if !udid.is_empty() {
            // Another iPhone: it leaves the list with its files; this iPhone is selected again.
            devices::forget(&udid);
            self.device_changed().await;
            return;
        }
        // This iPhone: its own pairing and a file imported for it.
        flow::forget();
        let _ = std::fs::remove_file(state::path(crate::device::session::PORTS_FILE));
        let _ = std::fs::remove_file(state::path(lcapps::SAVED));
        let mut i = lock(&self.inner);
        i.device = DeviceInfo::default();
        i.targets = None;
        i.apps = None;
        i.profiles = None;
        i.jit_apps = None;
        i.lc_apps = None;
    }

    // --- Install options and an app's own (BariStore's) ---

    /// The Install tab's Install options for the next install: remove
    /// extensions, Increased Memory Limit, every device, an App ID to reuse,
    /// a LiveContainer copy. An icon, a name, a minimum iOS and Documents in
    /// Files are Customize's.
    pub fn set_install_options(&self, patch: &Json) -> Result<(), String> {
        let Some(patch) = patch.as_object() else { return Ok(()) };
        let mut i = lock(&self.inner);
        let mut o = i.options.as_object().cloned().unwrap_or_default();
        for k in ["remove_extensions", "increased_memory", "main_profile", "any_device"] {
            if let Some(v) = patch.get(k).filter(|v| v.is_boolean()) {
                o.insert(k.into(), v.clone());
            }
        }
        for k in ["app_id", "copy"] {
            if let Some(v) = patch.get(k).filter(|v| v.is_string()) {
                o.insert(k.into(), v.clone());
            }
        }
        if let Some(id) = o.get("app_id").and_then(Json::as_str).filter(|id| !id.is_empty()) {
            if !i.account.team.is_empty() {
                install::custom_identifier(id, &i.account.team)?;
            }
        }
        i.options = Json::Object(o);
        Ok(())
    }

    /// My Apps › an app › Increased Memory Limit or Change icon, kept in its
    /// options (every later signing applies them). Whether siboot X still
    /// has its IPA to sign it again now; nothing is downloaded for this.
    pub fn set_app_options(&self, bundle_id: &str, memory: Option<bool>, icon: Option<String>) -> Result<bool, String> {
        let mut entries = install::installed();
        let e = entries.iter_mut().find(|x| x.bundle_id == bundle_id).ok_or("siboot X didn't install this app.")?;
        if let Some(icon) = icon {
            if !icon.is_empty() && install::custom_icon(&icon).is_none() {
                return Err("The icon you chose is gone: choose it again.".into());
            }
            let its = customize::of_installed(bundle_id);
            if icon.is_empty() && its.has_icon() {
                its.set_icon(&HashMap::new())?;        // the one picked in Customize
            }
            e.options.icon = icon;
        }
        if let Some(memory) = memory {
            e.options.increased_memory = memory;
        }
        let has_ipa = std::path::Path::new(&e.ipa).is_file();
        install::save(&entries);
        Ok(has_ipa)
    }

    /// My Apps › an app › Sign again: signed from the IPA siboot X still
    /// has, with its options, and installed over itself: its data and App
    /// ID stay.
    pub async fn sign_again(&self, bundle_id: &str) -> Result<String, String> {
        let e = install::installed().into_iter().find(|x| x.bundle_id == bundle_id)
            .ok_or("siboot X didn't install this app.")?;
        let path = std::path::PathBuf::from(&e.ipa);
        if !path.is_file() {
            return Err("siboot X no longer has this app's IPA. The change is kept for its next update.".into());
        }
        let _session = self.device_for_tool().await?;
        let _as = self.signed_in_for(bundle_id).await?;
        let mut signer = self.signer().await?;
        // Over itself: under the App ID it has, whatever it was installed under; with an enterprise
        // certificate, an app another team signed is installed anew beside it (BariStore 1.3.3).
        let moved = signer.adds_a_copy(&e);
        let mut opts = e.options.clone();
        opts.app_id = if moved { String::new() } else { e.bundle_id.clone() };
        let build = Build::from_key(&e.build);
        let kept = customize::of_installed(&e.bundle_id);
        let prepared = self.sign_with(&mut signer, &path, build, &opts, &kept).await
            .map_err(|err| sign_failure(&err).0)?;
        let app = self.clone();
        let (prepared, opts, _) = self.install_or_ask(&mut signer, &path, build, &kept, prepared, opts,
            &move |stage, pct| app.progress(format!("{stage} {pct}%"), pct)).await?;
        let moved = moved || (matches!(signer, Signer::Enterprise(_)) && prepared.bundle_id != e.bundle_id);
        let mut e = e;
        keep_choice(&mut e.options, &opts);
        let (name, memory_wanted) = (e.name.clone(), e.options.increased_memory);
        resigned(e, &prepared, signer.team());
        if self.load_apps().await.is_err() {
            self.forget_apps();
        }
        let memory = if memory_wanted && !prepared.increased_memory && !prepared.store && prepared.build != Some(Build::Madeira) {
            format!(" {}", install::memory_note(&prepared.memory_refused))
        } else {
            String::new()
        };
        Ok(format!("{name} is signed again.{}{memory}", if moved { " Delete its old copy." } else { "" }))
    }

    /// A picture the page sent as an app's icon (square PNG, 512 px): its
    /// name in app-icons/.
    pub fn save_icon(&self, data_b64: &str) -> Result<String, String> {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.decode(data_b64.trim())
            .map_err(|_| "The picture wasn't received whole.".to_string())?;
        install::save_custom_icon(&data)
    }

    // --- Settings › Anisette server (BariStore's Options › Anisette server) ---

    /// "" for Auto, else one of siboot X's servers or one the user added,
    /// which must answer as an anisette v3 server (asked first). Used from
    /// the next sign-in.
    pub async fn set_anisette(&self, url: &str) -> Result<String, String> {
        let url = url.trim().trim_end_matches('/');
        if url.is_empty() {
            self.choose_engine("").await?;
            return Ok("Auto: siboot X tries the servers in turn, the ones most likely to work first.".into());
        }
        if anisette::name_of(url).is_none() && !anisette::added().iter().any(|s| s == url) {
            return Err("Add the server first.".into());
        }
        self.choose_anisette(url).await
    }

    /// Settings and Tools › Developer portal › Make anisette on this iPhone;
    /// off, the server chosen before (or Auto) is again.
    pub async fn anisette_on_device(&self, on: bool) -> Result<String, String> {
        if on == anisette::on_device() {
            return Ok(String::new());
        }
        if on {
            let before = anisette::chosen().unwrap_or_default();
            self.choose_engine(anisette::ON_DEVICE).await?;
            state::save_settings(&json!({"anisette_before": before}));
            return Ok("Anisette is made on this iPhone from the next sign-in.".into());
        }
        self.choose_engine(&state::setting_text("anisette_before")).await?;
        Ok("Anisette comes from the servers again.".into())
    }

    /// Saves the choice. A sign-in belongs to the identity it was made with,
    /// so the one made with the servers waits aside while this iPhone makes
    /// the anisette, and the other way round.
    async fn choose_engine(&self, url: &str) -> Result<(), String> {
        if (url == anisette::ON_DEVICE) == anisette::on_device() {
            return anisette::choose(url);
        }
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        let mut apple = self.apple.lock().await;
        *apple = None;
        accounts::swap_engine()?;
        anisette::choose(url)?;
        self.show_saved_account();
        logf!("anisette: made {} from now on", if url == anisette::ON_DEVICE { "on this iPhone" } else { "by a server" });
        Ok(())
    }

    // --- Developer portal › Anisette on this iPhone › Client configuration (SideStore's) ---

    /// `values` in place of the configuration. Which Mac this iPhone says it is
    /// belongs to its identity and its sign-in: with another, both are made
    /// again, and those of before wait for the values to come back.
    pub async fn set_anisette_client(&self, values: clientconfig::Config) -> Result<String, String> {
        let before = clientconfig::current();
        if values == before {
            return Ok("Nothing changed.".into());
        }
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        let mut apple = self.apple.lock().await;
        clientconfig::save(&values);
        let names: Vec<&str> = values.keys().copied().collect();
        logf!("anisette: client configuration: {}", if names.is_empty() { "siboot X's own".into() } else { names.join(", ") });
        if !anisette::on_device() {
            return Ok("Saved. Used when this iPhone makes the anisette.".into());
        }
        *apple = None; // opened again with the new values
        Ok(if clientconfig::identity(&values) != clientconfig::identity(&before) {
            "Saved. Apple sees another Mac now: the next sign-in on this iPhone’s anisette may ask for the password and a \
             verification code."
        } else {
            "Saved. Used from the next request on."
        }.into())
    }

    /// A configuration as JSON: typed, a file's, or with `add` a server's
    /// answer put over the values set.
    pub async fn set_anisette_client_json(&self, text: &str, add: bool) -> Result<String, String> {
        let values = if add { clientconfig::parse_over(text, clientconfig::current())? } else { clientconfig::parse(text)? };
        self.set_anisette_client(values).await
    }

    /// What the user's anisette server says it is (/v3/client_info), or the
    /// first of Auto's that answers.
    pub async fn fetch_anisette_client(&self) -> Result<(String, String), String> {
        let own = if anisette::on_device() { state::setting_text("anisette_before") } else { anisette::chosen().unwrap_or_default() };
        let servers = if own.is_empty() { anisette::SERVERS.iter().take(4).map(|s| s.to_string()).collect() } else { vec![own] };
        let (server, text) = clientconfig::fetch(&gsa::http_client(), &servers).await?;
        let name = anisette::name_of(&server).unwrap_or_else(|| server.split("://").last().unwrap_or(&server));
        Ok((name.to_string(), text))
    }

    pub fn export_anisette_client(&self) -> Json {
        use base64::Engine;
        json!({"name": "anisette-config.json", "type": "application/json",
               "data": base64::engine::general_purpose::STANDARD.encode(clientconfig::as_json(&clientconfig::current()))})
    }

    /// SideStore's Reset adi.pb: the identities made on this iPhone go, and the
    /// sign-in made with one. The signing certificate stays. Without `keep`
    /// the client configuration goes too.
    pub async fn reset_anisette_identity(&self, keep: bool) -> Result<String, String> {
        let _busy = self.busy.try_lock().map_err(|_| BUSY)?;
        let mut apple = self.apple.lock().await;
        let (here, email) = (anisette::on_device(), accounts::in_use());
        for name in accounts::SIGN_IN {
            let _ = std::fs::remove_file(state::path(name));
        }
        for name in storelogin::FILES.iter().filter(|_| !here) {
            let _ = std::fs::remove_file(state::path(name));        // the servers' too
        }
        *apple = None;
        *lock(&self.typed) = None;
        anisette::forget_identities(here).map_err(|e| format!("The identity couldn't be deleted: {e}"))?;
        accounts::park(&email)?;        // the copy in its folder had both too
        state::save_settings(&json!({"keep_anisette_client": keep}));
        if !keep {
            clientconfig::save(&clientconfig::Config::new());
        }
        self.show_saved_account();
        logf!("anisette: {} adi.pb was reset{}", if here { "this iPhone's" } else { "the servers'" },
              if keep { "" } else { ", and the client configuration" });
        Ok(format!("Cleared adi.pb! Signed out of your Apple ID: the next sign-in starts fresh{}.",
                   if keep { "" } else { ", and the client configuration is back to its defaults" }))
    }

    /// A server of the user's own (http:// too, after the page's warning):
    /// checked, kept in the list and chosen.
    pub async fn add_anisette(&self, url: &str) -> Result<String, String> {
        let url = url.trim().trim_end_matches('/');
        let host = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or("");
        if host.is_empty() || host.contains(char::is_whitespace) {
            return Err("Enter the server's address, starting with https://".into());
        }
        let message = self.choose_anisette(url).await?;
        // The saved list, not added(): that one counts the chosen server
        // already (BariStore 1.3.2 kept only the choice then, and the server
        // was gone once Auto was picked).
        let mut list = anisette::listed();
        if anisette::name_of(url).is_none() && !list.iter().any(|s| s == url) {
            list.push(url.to_string());
            state::save_settings(&json!({"anisette_servers": list}));
        }
        Ok(message)
    }

    /// Takes a server the user added off the list; Auto again when it was
    /// the chosen one.
    pub fn remove_anisette(&self, url: &str) {
        let list: Vec<String> = anisette::added().into_iter().filter(|s| s != url).collect();
        state::save_settings(&json!({"anisette_servers": list}));
        if anisette::chosen().as_deref() == Some(url) {
            let _ = anisette::choose("");
        }
    }

    async fn choose_anisette(&self, url: &str) -> Result<String, String> {
        let info = anisette::Anisette::advertised(&gsa::http_client(), url).await?;
        self.choose_engine(url).await?;
        logf!("anisette: chosen {url} ({})", info.client_info);
        Ok(format!("Saved. {} answers as {}.", anisette::name_of(url).unwrap_or_else(|| url.split("://").nth(1).unwrap_or(url)),
                   info.client_info.split('>').next().unwrap_or("").trim_start_matches('<')))
    }

    // --- Settings › Storage, Reset (BariStore's Options) ---

    /// (cache, stored IPAs) in bytes: the IPAs installed apps are signed
    /// from are stored; every other download and the sources' copy are
    /// cache.
    pub fn cache_sizes(&self) -> (u64, u64) {
        let stored = stored_ipas();
        let (mut cache, mut ipas) = (0, 0);
        for p in ipa_files() {
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if stored.contains(&p) { ipas += size } else { cache += size }
        }
        for name in ["catalog.json", "signed.ipa"] {
            cache += std::fs::metadata(state::path(name)).map(|m| m.len()).unwrap_or(0);
        }
        (cache, ipas)
    }

    /// Settings › Clear cache: the sources' copy and every download no
    /// installed app is signed from. The stored IPAs have a button of their
    /// own (BariStore's).
    pub fn clear_cache(&self) -> String {
        let stored = stored_ipas();
        let mut freed = remove_ipas(|p| !stored.iter().any(|s| s == p), self.busy());
        if let Ok(meta) = std::fs::metadata(state::path("catalog.json")) {
            if std::fs::remove_file(state::path("catalog.json")).is_ok() {
                freed += meta.len();
            }
        }
        lock(&self.inner).catalog.clear();
        logf!("cache: cleared {} MB", freed / 1_000_000);
        format!("Freed {} MB.", (freed + 500_000) / 1_000_000)
    }

    /// Settings › Clear stored IPAs: the IPA each installed app was signed
    /// from. The apps stay; a refresh that has to sign one again downloads
    /// it again, and a custom IPA must be picked again.
    pub fn clear_ipas(&self) -> String {
        let stored = stored_ipas();
        let freed = remove_ipas(|p| stored.iter().any(|s| s == p), self.busy());
        logf!("cache: stored IPAs cleared, {} MB", freed / 1_000_000);
        format!("Freed {} MB.", (freed + 500_000) / 1_000_000)
    }

    /// Settings › Reset siboot X: forgets the Apple ID session, the
    /// pairing, sources, settings, downloads and its app list. Apps stay on
    /// the iPhone.
    pub async fn reset(&self) {
        *self.apple.lock().await = None;
        *lock(&self.typed) = None;
        lock(&self.crash_logs).clear();
        *self.session.lock().await = None;
        for name in RESET {
            let _ = std::fs::remove_file(state::path(name));
        }
        flow::forget(); // a file imported for it too, and Direct Connection's
        // Other iPhones too (Tools › Devices): their pairings, lists and the selection.
        for name in [devices::TARGET, devices::REGISTRY] {
            let _ = std::fs::remove_file(state::path(name));
        }
        state::remove_tree(&state::path(devices::DIR));
        for folder in [catalog::downloads_dir(), state::path("customize"), state::path("map")] {
            state::remove_tree(&folder);
        }
        self.location.forget().await;
        forget_extra_files();
        {
            let mut i = lock(&self.inner);
            *i = Inner::default();
            i.catalog = sources::cached_catalog(); CATALOG_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            i.sources = sources::sources();
            i.run.steps = steps_for(Build::ILoaderX);
        }
        logf!("reset: siboot X forgot everything; apps stay on the iPhone");
    }

    /// Settings › Switching from another version? (BariStore's): the file
    /// another siboot X or BariStore made (switch.rs), opened with its
    /// password and put in place of what siboot X keeps: no pairing, no
    /// sign-in. A file taken from where siboot X looks is deleted once it
    /// worked.
    pub async fn switch_in(&self, text: &str, password: &str, path: &str) -> Result<Json, String> {
        let text = if path.is_empty() { text.to_string() } else { crate::switch::read_found(path)? };
        let (payload, kind) = crate::switch::open_file(&text, password)?;
        let files = crate::switch::checked(&payload, kind)?;
        let Ok(_guard) = self.busy.try_lock() else {
            return Err("siboot X is busy. Try again when it’s done.".into());
        };
        if lock(&self.inner).run.running {
            return Err("siboot X is busy. Try again when it’s done.".into());
        }
        *self.apple.lock().await = None;
        *self.session.lock().await = None;
        crate::switch::forget_current();
        crate::switch::put_in_place(&files)?;
        {
            let mut i = lock(&self.inner);
            *i = fresh_inner();
        }
        let (origin, what, when) = crate::switch::summary(&payload, kind, &files);
        logf!("switch: took over {} files from {origin} {}{when}: {what}", files.len(), payload["version"].as_str().unwrap_or(""));
        let deleted = !path.is_empty() && std::fs::remove_file(path).is_ok();
        Ok(json!({"origin": origin, "what": what, "deleted": deleted}))
    }

    pub async fn developer_mode(&self, turn_on: bool) -> Result<String, String> {
        let s = self.device_for_tool().await?;
        if services::developer_mode(&s).await.ok().flatten() == Some(true) {
            return Ok("Developer Mode is already on.".into());
        }
        let request = if turn_on { services::DeveloperMode::TurnOn } else { services::DeveloperMode::Show };
        match services::developer_mode_request(&s, request).await {
            Ok(()) if turn_on => Ok("The iPhone is restarting. Unlock it and tap Turn On.".into()),
            Ok(()) => Ok("Developer Mode is now in Settings › Privacy & Security.".into()),
            Err(e) if turn_on => Err(format!("iOS only allows this without a passcode ({e}). Show it in Settings \
                                              instead.")),
            Err(e) => Err(e),
        }
    }
}

/// What Reset (and a switch) forgets, besides the pairing, the downloads
/// and the anisette identities.
const RESET: [&str; 21] = ["account.plist", "team", "places.json", "installed.json", "catalog.json", "sources.json", "settings.json",
                           "signing-key.der", "signing-key.previous.der", "anisette-server", "anisette-choice",
                           "host-uuid", "device-port", "device-ports", "welcomed", "task-running", "signed.ipa", "host.plist",
                           "pairing.plist", "enterprise.json", lcapps::SAVED];

/// The anisette identities, the user's icons and the enterprise
/// certificate: gone with a reset or a switch.
fn forget_extra_files() {
    accounts::forget_all();
    if let Ok(dir) = std::fs::read_dir(state::home()) {
        for e in dir.flatten() {
            if ["anisette-", "store-sign-in-"].iter().any(|p| e.file_name().to_string_lossy().starts_with(p)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    state::remove_tree(&state::path("app-icons"));
    state::remove_tree(&state::path("enterprise"));
}

/// The running install or task, kept in a file while it runs (BariStore's
/// mark_task): one that stops during it (iSH was closed, iOS ended it in
/// the background) leaves the file, and the next start says so.
fn mark_task(running: Option<(&str, &str, &str)>) {
    let path = state::path("task-running");
    match running {
        Some((title, tool, build)) => {
            let _ = state::write_private(&path, json!({"title": title, "tool": tool, "build": build}).to_string().as_bytes());
        }
        None => { let _ = std::fs::remove_file(&path); }
    }
}

/// What the last run stopped during, as a failed task (its card says why).
fn stopped_task() -> Option<Json> {
    let path = state::path("task-running");
    let saved: Json = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
    let _ = std::fs::remove_file(&path);
    let title = saved["title"].as_str()?.to_string();
    logf!("task: {title} did not finish: siboot X stopped during it");
    Some(json!({"title": title, "tool": saved["tool"].as_str().unwrap_or(""), "build": saved["build"].as_str().unwrap_or(""),
                "error": format!("siboot X stopped before this was done: {} was closed, or iOS ended it in the \
                                  background. Keep {} in front while siboot X works, and try again.",
                                 crate::rootshell::HOST, crate::rootshell::HOST)}))
}

/// Every IPA siboot X keeps (downloads/).
fn ipa_files() -> Vec<std::path::PathBuf> {
    std::fs::read_dir(catalog::downloads_dir()).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "ipa")).collect()
}

/// The IPAs installed apps are signed from.
fn stored_ipas() -> Vec<std::path::PathBuf> {
    install::installed().into_iter().filter(|e| !e.ipa.is_empty()).map(|e| e.ipa.into()).collect()
}

/// Deletes the kept IPAs `which` picks (with what's kept beside each);
/// while a task runs, those of the last hour stay (it may be using one).
/// The bytes freed.
fn remove_ipas(which: impl Fn(&std::path::Path) -> bool, busy: bool) -> u64 {
    let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    let mut freed = 0;
    for p in ipa_files() {
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if !which(&p) || (busy && meta.modified().map_or(true, |m| m > hour_ago)) {
            continue;
        }
        if std::fs::remove_file(&p).is_ok() {
            freed += meta.len();
            let _ = std::fs::remove_file(p.with_extension("json"));
        }
    }
    freed
}

/// What the Install tab's Install options say for the next install, over
/// Settings › Install options (the defaults).
fn install_options(chosen: &Json) -> install::Options {
    install::Options::of(chosen, &state::settings())
}

/// The device's model and iOS, as RSD names them (JIT's TXM rule).
fn facts_of(s: &Session) -> (String, String) {
    let get = |k: &str| s.properties.get(k).and_then(Value::as_string).unwrap_or("").to_string();
    (get("ProductType"), get("OSVersion"))
}

/// The kinds of JIT request found in the code of an app siboot X signed
/// (codesign::jit_requests), else none known.
pub fn jit_requests_of(bundle_id: &str) -> Vec<String> {
    install::installed().into_iter().find(|e| e.bundle_id == bundle_id).map(|e| e.jit_requests).unwrap_or_default()
}

/// `sibootx openjit APP`: the app named by its bundle id as installed (with
/// the team) or as published, in any case, among the apps siboot X
/// installed; else the id as typed (an app another tool installed).
/// (bundle id, name to show).
pub fn jit_target(name: &str) -> (String, String) {
    let entries = install::installed();
    let want = name.trim().to_lowercase();
    entries.iter().find(|e| e.bundle_id.to_lowercase() == want)
        .or_else(|| entries.iter().find(|e| e.original_id.to_lowercase() == want))
        .map(|e| (e.bundle_id.clone(), e.name.clone()))
        .unwrap_or_else(|| (name.trim().to_string(), name.trim().to_string()))
}

fn steps_for(build: Build) -> Vec<StepView> {
    let name = build.short();
    STEPS.iter().map(|k| StepView {
        key: k,
        title: match *k {
            "network" => "Check the connection".into(),
            "pair" => "Get pairing file".into(),
            "connect" => "Open the device link".into(),
            "signin" => "Sign in to Apple ID".into(),
            "download" if build == Build::Custom => "Use your imported IPA".into(),
            "download" => format!("Download {name}"),
            "sign" => "Sign the app".into(),
            "install" if build == Build::Custom => "Install it".into(),
            "install" => format!("Install {name}"),
            _ => "Finish setup".into(),
        },
        state: StepState::Pending,
    }).collect()
}

/// The certificate alone, as a sign-in to hand over: what iLoader X reads.
fn certificate_only(team: &str, cert: &portal::DevCert) -> Option<SignIn> {
    let p12 = crate::sign::p12::pkcs12(&cert.der, &cert.key, &cert.machine_id, "siboot X").ok()?;
    Some(SignIn {
        team: team.to_string(), p12, p12_password: cert.machine_id.clone(), ..Default::default()
    })
}

/// A signing failure, with iLoader X's guide for it when there's one.
fn sign_failure(e: &str) -> (String, Option<Guide>) {
    let m = e.to_lowercase();
    let guide = if ["developer services: ", "gsa.apple.com: "].iter().any(|w| m.contains(w)) {
        // The request didn't get through: not Apple refusing it.
        Some(Guide { title: "The connection was lost".into(), action: None, steps: vec![
            "The connection to Apple was lost while signing. Your Apple ID and the app are fine.".into(),
            "Check Wi-Fi or mobile data, and any VPN, then install again.".into()] })
    } else if m.contains("app id") && (m.contains("all 10") || m.contains("no app id left")) {
        Some(Guide { title: "Out of App IDs".into(), action: None, steps: vec![
            "A free Apple ID gets 10 App IDs a week, one per app.".into(),
            "Wait for one to expire, or use another Apple ID.".into()] })
    } else if m.contains("1102") {
        Some(Guide { title: "Apple won't sign for this Apple ID".into(), action: None, steps: vec![
            "Apple's developer services aren't available to this Apple Account: its owner is too young for them.".into(),
            "Use another Apple ID.".into()] })
    } else if m.contains("2160") {
        Some(Guide { title: "Verify the Apple ID's email".into(), action: None, steps: vec![
            "Verify your email at account.apple.com.".into(),
            "Then install again.".into()] })
    } else if m.contains("register this iphone") || m.contains("8220") {
        Some(Guide { title: "Apple wouldn't register this iPhone".into(), action: None, steps: vec![
            "A team can register 100 devices a year.".into(),
            "Try again later, or use another Apple ID.".into()] })
    } else {
        None
    };
    (e.to_string(), guide)
}

/// A refresh's answer in one line: the apps refreshed, the ones signed
/// again and why (BariStore's issue 56), the old copies to delete, and the
/// day the apps it refreshed last until.
pub fn refresh_line(done: &[(String, u64)], again: &[(String, &str)], moved: &[String]) -> String {
    if done.is_empty() {
        return String::new();
    }
    let mut parts = vec![format!("Refreshed {}.", done.iter().map(|d| d.0.as_str()).collect::<Vec<_>>().join(", "))];
    let mut whys: Vec<(&str, Vec<&str>)> = Vec::new();
    for (name, why) in again {
        match whys.iter_mut().find(|w| w.0 == *why) {
            Some(w) => w.1.push(name),
            None => whys.push((why, vec![name])),
        }
    }
    for (why, names) in whys {
        parts.push(format!("{} {} signed again: {why}.", names.join(", "), if names.len() == 1 { "was" } else { "were" }));
    }
    match moved.len() {
        0 => {}
        1 => parts.push(format!("Delete the old copy of {}.", moved[0])),
        _ => parts.push(format!("Delete the old copies of {}.", moved.join(", "))),
    }
    if let Some(until) = done.iter().map(|d| d.1).filter(|t| *t > 0).min() {
        parts.push(format!("{} until {}.", if done.len() == 1 { "It lasts" } else { "They last" }, day(until)));
    }
    parts.join(" ")
}

pub fn day(unix: u64) -> String {
    let (y, m, d) = crate::der::civil_from_days((unix / 86400) as i64);
    format!("{y}-{m:02}-{d:02}")
}

/// How apps are signed now: the Apple ID, with what Apple has for it read
/// once for every app a task signs, or the enterprise certificate, which
/// asks Apple nothing (BariStore's).
enum Signer {
    Apple { apple: Arc<Apple>, team: portal::Team, udid: String, device_name: String, ask: Box<install::Asker>,
            shared: install::Shared,
            /// What an install may do to a store it signs (courier.rs).
            courier: Option<courier::Choice> },
    Enterprise(crate::enterprise::Enterprise),
}

impl Signer {
    fn team(&self) -> &str {
        match self {
            Signer::Apple { team, .. } => &team.id,
            Signer::Enterprise(e) => &e.team,
        }
    }

    /// Whether another team signed `entry` (a certificate's, or an Apple
    /// ID's): iOS won't have it replaced by this one's, installed beside it.
    fn adds_a_copy(&self, entry: &Installed) -> bool {
        entry.team != self.team() && (matches!(self, Signer::Enterprise(_)) || !entry.team.is_empty())
    }

    /// The certificate it signs with, as a .p12, and its password (for
    /// LiveContainer).
    fn p12(&self) -> Result<(Vec<u8>, String), String> {
        match self {
            Signer::Apple { shared, .. } => {
                let c = &shared.cert;
                Ok((crate::sign::p12::pkcs12(&c.der, &c.key, &c.machine_id, "siboot X")?, c.machine_id.clone()))
            }
            Signer::Enterprise(e) => {
                let password = hex::encode(rand::random::<[u8; 8]>());
                Ok((crate::sign::p12::pkcs12(&e.cert_der, &e.key, &password, "siboot X")?, password))
            }
        }
    }
}

/// Keeps what signing `entry` again gave: its certificate, its end, and
/// (with an enterprise certificate, whose profile can give it another) its
/// identifier and team, in place of the record it had.
/// What iOS refuses an app for when its extensions' signing is at fault.
const SIGNING_WORDS: [&str; 8] = ["verif", "entitlement", "identifier", "profile", "signature", "plugin", "extension", "appex"];

fn refused_for_signing(why: &str) -> bool {
    let why = why.to_lowercase();
    SIGNING_WORDS.iter().any(|w| why.contains(w))
}

/// The choice made when iOS refused the main profile, kept for the app's
/// next signings.
fn keep_choice(kept: &mut install::Options, used: &install::Options) {
    kept.main_profile = used.main_profile;
    kept.remove_extensions = used.remove_extensions;
}

fn resigned(mut entry: Installed, prepared: &install::Prepared, team: &str) {
    let old = entry.bundle_id.clone();
    entry.cert_serial = prepared.cert_serial.clone();
    entry.expires = prepared.expires;
    entry.bundle_id = prepared.bundle_id.clone();
    entry.team = team.to_string();
    entry.jit_requests = prepared.requests.clone();
    entry.jit_read = true;
    entry.ext_ids = prepared.ext_ids.clone();
    entry.path = String::new();
    entry.shown_version = prepared.shown_version.clone();
    if entry.bundle_id != old {
        if let Err(e) = customize::of_installed(&old).copy_to(&customize::of_installed(&entry.bundle_id)) {
            logf!("install: what was customized isn't kept for a refresh: {e}");
        }
    }
    let mut list = install::installed();
    list.retain(|e| e.bundle_id != old && e.bundle_id != entry.bundle_id);
    list.push(entry);
    install::save(&list);
}

impl App {
    /// The Apple ID's signer: the certificate, this iPhone registered and
    /// the team's App IDs, asked once.
    async fn apple_signer(&self, apple: Arc<Apple>, team: portal::Team) -> Result<Signer, String> {
        let (udid, device_name) = {
            let i = lock(&self.inner);
            (i.device.udid.clone(), if i.device.name.is_empty() { "iPhone".to_string() } else { i.device.name.clone() })
        };
        let ask = self.asker();
        let (app1, app2) = (self.clone(), self.clone());
        let status = move |t: String| app1.status(t);
        let progress = move |t: String, p: u32| app2.progress(t, p);
        let shared = {
            let ctx = install::Context { portal: portal::Portal { gs: &apple.0, account: &apple.1 }, team: &team, udid: &udid,
                                         device_name: &device_name, ask: ask.as_ref(), status: &status, progress: &progress,
                                         courier: None };
            install::shared(&ctx).await?
        };
        Ok(Signer::Apple { apple, team, udid, device_name, ask, shared, courier: None })
    }

    /// How apps are signed now: with the enterprise certificate when one is
    /// in use, else the Apple ID signs in.
    async fn signer(&self) -> Result<Signer, String> {
        if let Some(ent) = crate::enterprise::load() {
            return Ok(Signer::Enterprise(ent));
        }
        let apple = self.apple().await?;
        let team = self.team(&apple).await?;
        self.apple_signer(apple, team).await.map_err(|e| sign_failure(&e).0)
    }

    /// Signs an IPA for this iPhone with `signer`.
    async fn sign_with(&self, signer: &mut Signer, path: &std::path::Path, build: Option<Build>, opts: &install::Options,
                       kept: &Kept) -> Result<install::Prepared, String> {
        let (app1, app2) = (self.clone(), self.clone());
        let status = move |t: String| app1.status(t);
        let progress = move |t: String, p: u32| app2.progress(t, p);
        let ios = ios_of(&lock(&self.inner).device);
        match signer {
            Signer::Enterprise(ent) => {
                rt::block_in_place(|| install::sign_enterprise(ent, path, build, opts, &ios, &status, &progress, Some(kept)))
            }
            Signer::Apple { apple, team, udid, device_name, ask, shared, courier } => {
                let ctx = install::Context { portal: portal::Portal { gs: &apple.0, account: &apple.1 }, team, udid,
                                             device_name, ask: ask.as_ref(), status: &status, progress: &progress,
                                             courier: courier.as_ref() };
                install::sign(&ctx, shared, path, build, flow::load_record().as_ref(), opts, &ios, Some(kept)).await
            }
        }
    }

    /// Settings › Signing › Use an enterprise certificate (BariStore's): a
    /// .p12 and the profile made for it, checked and kept; installs,
    /// refreshes and updates sign with them from now on, without the Apple ID.
    pub fn use_enterprise(&self, p12_b64: &str, password: &str, profile_b64: &str) -> Result<String, String> {
        use base64::Engine;
        let udid = lock(&self.inner).device.udid.clone();
        if udid.is_empty() {
            return Err("Pair this iPhone first: the profile has to include it.".into());
        }
        let decode = |t: &str| base64::engine::general_purpose::STANDARD.decode(t.trim());
        let (Ok(p12), Ok(profile)) = (decode(p12_b64), decode(profile_b64)) else {
            return Err("The files weren't received whole.".into());
        };
        let ent = crate::enterprise::save(&p12, password, &profile, &udid)?;
        self.list_enterprise();
        let until = if ent.until() > 0 { day(ent.until()) } else { "its profile ends".into() };
        Ok(format!("{} signs your apps until {until}.", ent.team_name))
    }

    fn list_enterprise(&self) {
        let listed = crate::enterprise::kept().iter().map(|e| e.json()).collect();
        lock(&self.inner).enterprise = listed;
    }

    /// Signs with the kept certificate `id`, or with the Apple ID ("") while
    /// the certificates stay for later (iLoader X's Signing).
    pub fn switch_enterprise(&self, id: &str) -> Result<(), String> {
        if !id.is_empty() {
            let ent = crate::enterprise::kept().into_iter().find(|e| e.id == id)
                .ok_or("That certificate isn't here any more.")?;
            if ent.expired() {
                return Err("The certificate or its profile has expired: use another.".into());
            }
        }
        crate::enterprise::switch(id)?;
        self.list_enterprise();
        Ok(())
    }

    /// Deletes the kept certificate `id`: apps signed with it keep working
    /// until it ends. When it was in use the Apple ID signs from now on, those
    /// apps too at their next refresh.
    pub fn stop_enterprise(&self, id: &str) -> Result<(), String> {
        crate::enterprise::remove(id)?;
        self.list_enterprise();
        logf!("enterprise: {id} removed");
        Ok(())
    }
}

// --- Updates (BariStore's My Apps › Updates) and LiveContainer ------------------------------------------

/// What a refresh did: the apps done and until when, what failed, the ones
/// installed beside an old copy, and the ones signed again, and why.
#[derive(Default)]
struct Refreshed {
    done: Vec<(String, u64)>,
    failed: Vec<String>,
    moved: Vec<String>,
    again: Vec<(String, &'static str)>,
}

impl App {
    /// Installs the version its source offers over the app, keeping its App
    /// ID, its data and its options.
    pub async fn update_app(&self, bundle_id: &str) -> Result<String, String> {
        self.update_many(vec![bundle_id.to_string()]).await
    }

    /// Every update in one task: the iPhone, the Apple ID and what Apple
    /// says for all of them are asked for once.
    pub async fn update_all(&self) -> Result<String, String> {
        let listed: Vec<String> = {
            let i = lock(&self.inner);
            sources_updates(&i.catalog, &install::installed(), &ios_of(&i.device)).iter()
                .filter_map(|u| u["bundle_id"].as_str().map(str::to_string)).collect()
        };
        if listed.is_empty() {
            return Ok("No updates.".into());
        }
        self.update_many(listed).await
    }

    async fn update_many(&self, ids: Vec<String>) -> Result<String, String> {
        // Checked before the iPhone and Apple are asked.
        if ids.len() == 1 {
            let e = install::installed().into_iter().find(|x| x.bundle_id == ids[0])
                .ok_or("siboot X didn't install this app.")?;
            if self.offers(&e).is_none() {
                return Err(format!("Its source no longer offers {}.", e.name));
            }
        }
        let session = self.device_for_tool().await?;
        let (total, mut done, mut failed, mut last) = (ids.len(), 0, Vec::new(), String::new());
        let mut n = 0;
        for (email, group) in self.by_account(install::installed().into_iter().filter(|e| ids.contains(&e.bundle_id)).collect()) {
        let _as = self.signed_in_as(&email).await?;
        let mut signer = self.signer().await?;
        for id in group.iter().map(|e| &e.bundle_id) {
            if total > 1 {
                if let Some(t) = lock(&self.inner).task.as_mut() {
                    t.title = format!("Updating {} of {total}", n + 1);
                }
            }
            n += 1;
            match self.update_one(&mut signer, &session, id).await {
                Ok(msg) => {
                    done += 1;
                    last = msg;
                }
                Err(e) if total == 1 => return Err(e),
                Err(e) => {
                    logf!("update: {id}: {e}");
                    let name = install::installed().into_iter().find(|x| x.bundle_id == *id).map(|x| x.name).unwrap_or(id.clone());
                    failed.push(format!("{name}: {e}"));
                }
            }
        }
        }
        self.forget_apps();
        if !failed.is_empty() {
            return Err(format!("Updated {done} of {total}. {}", failed.join(" ")));
        }
        Ok(if total == 1 { last } else { format!("{total} apps updated.") })
    }

    /// Whether its source still offers `e` a version for this iPhone.
    fn offers(&self, e: &Installed) -> Option<usize> {
        let i = lock(&self.inner);
        offer(&i.catalog, e, &ios_of(&i.device)).map(|(_, at)| at)
    }

    async fn update_one(&self, signer: &mut Signer, _session: &Session, bundle_id: &str) -> Result<String, String> {
        let mut e = install::installed().into_iter().find(|x| x.bundle_id == bundle_id)
            .ok_or("siboot X didn't install this app.")?;
        let (a, v) = {
            let i = lock(&self.inner);
            let (a, at) = offer(&i.catalog, &e, &ios_of(&i.device)).ok_or_else(|| format!("Its source no longer offers {}.", e.name))?;
            (a.clone(), a.versions[at].clone())
        };
        self.require_internet(Need::Download).await?;
        let dir = catalog::downloads_dir();
        crate::rootshell::files::make_dirs(&dir).map_err(|err| err.to_string())?;
        let part = dir.join("Update.part");
        self.status(format!("Downloading {} {}", e.name, v.version));
        let (_, sha) = catalog::fetch(&v.url, &part, &self.downloading("")).await?;
        if !v.sha256.is_empty() && v.sha256.to_lowercase() != sha {
            let _ = std::fs::remove_file(&part);
            return Err(format!("The download of {} doesn't match its source's checksum.", e.name));
        }
        if !catalog::is_zip(&part) {
            let _ = std::fs::remove_file(&part);
            return Err(format!("What {}'s source sent isn't an IPA.", e.name));
        }
        let old = e.ipa.clone();
        let dest = catalog::keep_custom(&part, &e.original_id, &v.version);
        // Over itself: its App ID and data stay (with an enterprise certificate, beside the copy another team signed).
        let moved = signer.adds_a_copy(&e);
        let mut opts = e.options.clone();
        opts.app_id = if moved { String::new() } else { e.bundle_id.clone() };
        let build = Build::from_key(&e.build);
        let kept = customize::of_installed(&e.bundle_id);
        let prepared = self.sign_with(signer, &dest, build, &opts, &kept).await
            .map_err(|err| sign_failure(&err).0)?;
        let app = self.clone();
        let (prepared, opts, _) = self.install_or_ask(signer, &dest, build, &kept, prepared, opts,
            &move |stage, pct| app.progress(format!("{stage} {pct}%"), pct)).await?;
        let moved = moved || (matches!(signer, Signer::Enterprise(_)) && prepared.bundle_id != e.bundle_id);
        keep_choice(&mut e.options, &opts);
        e.ipa = dest.to_string_lossy().into_owned();
        e.version = if prepared.version.is_empty() { v.version.clone() } else { prepared.version.clone() };
        e.source_url = v.url.clone();
        if e.origin.is_empty() {
            e.origin = v.source_url.clone();
        }
        if e.store_key.is_empty() {
            e.store_key = a.key.clone();
        }
        let name = e.name.clone();
        let kept_ipa = e.ipa.clone();
        resigned(e, &prepared, signer.team());
        if !old.is_empty() && old != kept_ipa && !install::installed().iter().any(|x| x.ipa == old) {
            let old = std::path::PathBuf::from(old);
            let _ = std::fs::remove_file(old.with_extension("json"));
            let _ = std::fs::remove_file(old);
        }
        Ok(format!("{name} is updated to {}.{}", v.version, if moved { " Delete its old copy." } else { "" }))
    }

    /// My Apps › an app › Updates: which of its source's tracks it follows
    /// ("" is the stable one).
    pub fn set_channel(&self, bundle_id: &str, channel: &str) -> Result<(), String> {
        let mut entries = install::installed();
        let catalog = lock(&self.inner).catalog.clone();
        let e = entries.iter_mut().find(|x| x.bundle_id == bundle_id).ok_or("siboot X didn't install this app.")?;
        if !tracks(&catalog, e).iter().any(|t| t == channel) {
            return Err("Its source doesn't offer that track.".into());
        }
        e.channel = channel.to_string();
        if e.origin.is_empty() {
            let found = catalog.iter().find(|a| a.bundle_id == e.original_id)
                .and_then(|a| a.versions.iter().find(|v| v.channel == channel).map(|v| (v.source_url.clone(), a.key.clone())));
            if let Some((origin, key)) = found {
                e.origin = origin;
                e.store_key = key;
            }
        }
        install::save(&entries);
        Ok(())
    }

    /// Whether the branch siboot X is published on holds a newer build (My
    /// Apps › Updates lists siboot X then, BariStore's).
    pub async fn check_self_update(&self) -> Option<String> {
        let newer = crate::update::newer_available().await;
        lock(&self.inner).self_update = newer.clone();
        newer
    }

    /// My Apps › Updates › Check for updates: every source again, and
    /// whether a newer siboot X is published.
    pub async fn check_updates(&self) -> Result<String, String> {
        self.status("Reading your sources");
        let (catalog, list) = sources::refresh().await;
        {
            let mut i = lock(&self.inner);
            i.catalog = catalog; CATALOG_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            i.sources = list;
        }
        self.status("Checking for a newer siboot X");
        let newer = self.check_self_update().await;
        let n = {
            let i = lock(&self.inner);
            sources_updates(&i.catalog, &install::installed(), &ios_of(&i.device)).len() + usize::from(newer.is_some())
        };
        Ok(if n == 0 { "Everything is up to date.".into() } else { format!("{n} update{}.", if n == 1 { "" } else { "s" }) })
    }

    /// Hands the page an app's link to open: iSH can't open another app,
    /// Safari can (it asks first). Kept on the running task.
    fn open_link(&self, url: &str) {
        logf!("open: {}", url.split('?').next().unwrap_or(""));
        if let Some(t) = lock(&self.inner).task.as_mut() {
            t.open = url.to_string();
        }
    }

    /// My Apps › LiveContainer › Give it the certificate (BariStore's):
    /// LiveContainer keeps the certificate siboot X signs with, for its
    /// JIT-less mode, from its livecontainer://certificate link, the way
    /// SideStore hands it over.
    pub async fn lc_certificate(&self) -> Result<String, String> {
        let (p12, password) = self.signer().await?.p12()?;
        self.status("Opening LiveContainer");
        self.open_link(&livecontainer_certificate_url(&p12, &password));
        logf!("livecontainer: given the certificate");
        Ok("Sent to LiveContainer: its Settings tab shows the certificate.".into())
    }

    /// The AltSources LiveContainer lists (LCAltStoreSourceURLs in its
    /// preferences, read through house_arrest: a development-signed app's
    /// container).
    async fn lc_sources(&self) -> Result<Vec<String>, String> {
        if session::remote().is_some() {
            // This iPhone's LiveContainer takes the app; the selected iPhone's isn't the one to read.
            return Err("another iPhone is selected".into());
        }
        let s = self.device_for_tool().await?;
        let lc = self.lc_id(&s).await?;
        let mut afc = services::app_container(&s, &lc, false).await?;
        let prefs = afc.read_file(&format!("/Library/Preferences/{lc}.plist"), 4 << 20).await.unwrap_or_default();
        if prefs.is_empty() {
            return Ok(Vec::new());
        }
        let d: Value = plist::from_bytes(&prefs).map_err(|e| e.to_string())?;
        Ok(d.as_dictionary().and_then(|d| d.get("LCAltStoreSourceURLs")).and_then(Value::as_array)
            .map(|l| l.iter().filter_map(Value::as_string).map(str::to_string).collect()).unwrap_or_default())
    }

    /// Install to LiveContainer, for an app from a source (BariStore's): an
    /// app from one of the user's sources goes through LiveContainer's own
    /// Sources, which get that source when they don't list it yet
    /// (livecontainer://source?url=) and show its apps, this one installed
    /// from there with a tap. Otherwise LiveContainer downloads the IPA
    /// itself (livecontainer://install?url=). iOS lets an app open only one
    /// other app at a time, so both can't be sent.
    pub async fn lc_install(&self, key: &str, index: usize) -> Result<String, String> {
        let (app, v) = {
            let i = lock(&self.inner);
            let app = i.catalog.iter().find(|a| a.key == key).cloned().ok_or("That app is no longer listed.")?;
            let v = app.versions.get(index).cloned().ok_or("That version is no longer listed.")?;
            (app, v)
        };
        if let Some(source) = sources::sources().into_iter().find(|x| x.url == v.source_url) {
            self.status("Checking LiveContainer's sources");
            match self.lc_sources().await {
                Ok(listed) => if !listed.iter().any(|u| u.trim_end_matches('/') == source.url.trim_end_matches('/')) {
                    self.status("Opening LiveContainer");
                    self.open_link(&format!("livecontainer://source?url={}", percent_encode(&source.url)));
                    return Ok(format!("LiveContainer has {} in its Sources now and shows its apps: tap {} there to install it.",
                                      source.name, app.name));
                },
                Err(e) if e.contains("isn't on this iPhone") || e == NO_DEVICE || e == not_paired() => return Err(e),
                Err(e) => logf!("livecontainer: its sources can't be read ({e}); installing {} directly", app.name),
            }
        }
        self.status("Opening LiveContainer");
        self.open_link(&format!("livecontainer://install?url={}", percent_encode(&v.url)));
        Ok(format!("LiveContainer downloads and installs {}.", app.name))
    }

    /// `sibootx install URL --lc`: LiveContainer downloads the IPA itself
    /// (livecontainer://install?url=), as for an app from a source.
    pub async fn lc_install_link(&self, url: &str) -> Result<String, String> {
        let lower = url.to_ascii_lowercase();
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err("Give the IPA's full https:// link.".into());
        }
        self.status("Opening LiveContainer");
        self.open_link(&format!("livecontainer://install?url={}", percent_encode(url)));
        Ok("LiveContainer downloads and installs the app.".into())
    }

    /// Install to LiveContainer, for the IPA picked on the Install tab
    /// (BariStore's): siboot X hands the file to LiveContainer from its own
    /// address (one made for this one file) and stays until it was all
    /// sent; iSH keeps running behind LiveContainer with its location.
    pub async fn lc_install_local(&self) -> Result<String, String> {
        let custom = lock(&self.inner).custom.clone().filter(|c| std::path::Path::new(&c.path).is_file())
            .ok_or("Choose an IPA first.")?;
        let share = crate::web::Share::new(std::path::Path::new(&custom.path))?;
        let name = if custom.name.is_empty() { "the app".to_string() } else { custom.name.clone() };
        self.status("Opening LiveContainer");
        self.open_link(&format!("livecontainer://install?url={}", percent_encode(&share.url())));
        self.status(format!("Waiting for LiveContainer to ask for {name}"));
        let (mut last_sent, mut last_at) = (0u64, std::time::Instant::now());
        while !share.done() {
            rt::time::sleep(std::time::Duration::from_millis(500)).await;
            let (sent, size) = (share.sent(), share.size);
            if sent != last_sent {
                (last_sent, last_at) = (sent, std::time::Instant::now());
                self.progress(format!("LiveContainer is receiving {name}: {} of {} MB", sent / 1_000_000, size / 1_000_000),
                              (sent * 100 / size.max(1)) as u32);
            } else if last_at.elapsed().as_secs() > if sent == 0 { 120 } else { 60 } {
                return Err(if sent == 0 { "LiveContainer didn't ask for the app. Open LiveContainer, then try again.".into() }
                           else { "LiveContainer stopped receiving the app. Try again.".into() });
            }
        }
        logf!("livecontainer: {name} sent ({} MB)", share.size / 1_000_000);
        Ok(format!("LiveContainer received {name} and installs it now."))
    }
}

/// What the page shows at the start (and after a switch), from what's kept.
fn fresh_inner() -> Inner {
    let mut i = Inner { device: device_at_rest(), ..Inner::default() };
    i.account = account_at_rest();
    i.accounts = accounts::saved();
    i.catalog = sources::cached_catalog(); CATALOG_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    i.sources = sources::sources();
    i.enterprise = crate::enterprise::kept().iter().map(|e| e.json()).collect();
    i.run.steps = steps_for(Build::ILoaderX);
    i
}

/// What the saved sign-in says of itself.
fn account_at_rest() -> AccountInfo {
    let (team, team_name, free) = accounts::team_of("").unwrap_or_default();
    AccountInfo { email: gsa::Account::load().map(|a| a.email).unwrap_or_default(), team, team_name, free }
}

/// Tools › Developer portal, as the page shows it.
fn portal_view(team: &portal::Team, devices: &[portal::Device], ids: &[portal::AppId],
               groups: Result<Vec<portal::Group>, String>) -> Json {
    let (groups, refused) = match groups {
        Ok(g) => (g, String::new()),
        Err(e) => (Vec::new(), e),
    };
    json!({
        "team": team.id, "team_name": team.name, "free": team.free, "devices": devices,
        "app_ids": ids.iter().map(|a| json!({"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires}))
            .collect::<Vec<_>>(),
        "groups": groups, "groups_error": refused, "max": portal::FREE_APP_IDS,
        "left": team.free.then(|| portal::FREE_APP_IDS.saturating_sub(ids.len())),
    })
}

/// What's known of the selected iPhone before a tunnel says more: its
/// pairing file's, and for another iPhone what Tools › Devices noted.
fn device_at_rest() -> DeviceInfo {
    let mut d = DeviceInfo::default();
    if let Some(r) = flow::load_record() {
        d.paired = true;
        d.udid = r.peer.udid.clone();
        d.name = r.peer.name.clone();
        d.model = r.peer.model.clone();
        d.imported = r.imported.clone().unwrap_or_default();
    }
    if let Some(other) = session::remote() {
        let or = |a: &mut String, b: &str| if a.is_empty() { *a = b.to_string() };
        or(&mut d.udid, &other.udid);
        or(&mut d.name, &other.name);
        or(&mut d.model, &other.model);
        d.ios = other.ios;
    }
    d
}

/// Tools › Devices: this iPhone and the others paired, each with its
/// pairing, address and the apps siboot X installed on it (days left).
/// The capabilities Tools › Entitlements may ask for: as Apple names them
/// (INCREASED_MEMORY_LIMIT), each once, in the order chosen.
fn wanted_capabilities(capabilities: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in capabilities {
        let named = (1..=64).contains(&c.len()) && c.starts_with(|ch: char| ch.is_ascii_uppercase())
            && c.chars().all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
        if named && !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

fn devices_view() -> Json {
    let now = install::now();
    let apps = |udid: &str| {
        let mut list: Vec<(u64, String, Json)> = install::installed_for(udid).into_iter().map(|e| {
            let days = (e.expires > 0).then(|| e.expires.saturating_sub(now) / 86400);
            (e.expires, e.name.clone(), json!({"bundle_id": e.bundle_id, "name": e.name, "expires": e.expires, "days": days}))
        }).collect();
        list.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        list.into_iter().map(|(_, _, j)| j).collect::<Vec<Json>>()
    };
    let this = flow::load_record_for("");
    let others: Vec<Json> = devices::listed().into_iter().map(|d| {
        let mut j = json!(d);
        j["paired"] = json!(devices::has_pairing(&d.udid));
        j["apps"] = json!(apps(&d.udid));
        j
    }).collect();
    json!({
        "target": devices::current(),
        "this": {
            "udid": this.as_ref().map(|r| r.peer.udid.clone()).unwrap_or_default(),
            "name": this.as_ref().map(|r| r.peer.name.clone()).unwrap_or_default(),
            "model": this.as_ref().map(|r| r.peer.model.clone()).unwrap_or_default(),
            "paired": this.is_some(), "apps": apps(""),
        },
        "others": others,
    })
}

/// What Look on this Wi-Fi found, for the page, and the iPhones it found at
/// a new address (kept): each service with the paired iPhone it is (the
/// authTag its altIRK makes: devices::which), and whether it's this iPhone
/// (one of its own addresses, or the authTag this iPhone's altIRK makes).
fn discovered(found: &[crate::mdns::Service], known: &[devices::Device], own: &[String], this_irk: &[u8])
              -> (Vec<Json>, Vec<String>) {
    let (mut listed, mut moved) = (Vec::new(), Vec::new());
    for svc in found {
        let mine = own.contains(&svc.ip) || crate::siphash::auth_tag_matches(this_irk, &svc.identifier, &svc.auth_tag);
        let d = if mine { None } else { devices::which(svc, known) };
        if let Some(d) = d.filter(|d| d.ip != svc.ip && devices::valid_ipv4(&svc.ip)) {
            let _ = devices::note_ip(&d.udid, &svc.ip, "network");
            moved.push(if d.name.is_empty() { d.udid.clone() } else { d.name.clone() });
        }
        listed.push(json!({"identifier": svc.identifier, "ip": svc.ip, "port": svc.port,
                           "udid": d.map(|d| d.udid.clone()).unwrap_or_default(),
                           "name": d.map(|d| d.name.clone()).unwrap_or_default(), "this": mine}));
    }
    (listed, moved)
}

/// Where another iPhone's pairing is kept (flow::run_with's `place`): this
/// iPhone's own place when it was this iPhone that paired (it connected
/// from one of its own addresses), else devices/<UDID>/, with the iPhone
/// noted in the list (name, model, identifier, altIRK, address). The path and the
/// UDID it's kept under ("" for this iPhone).
fn place_pairing(record: &PairingRecord, from: Option<std::net::Ipv4Addr>) -> Result<(std::path::PathBuf, String), String> {
    let own: Vec<std::net::Ipv4Addr> = crate::mdns::own_addresses().0.into_iter().map(std::net::Ipv4Addr::from).collect();
    place_pairing_among(record, from, &own)
}

fn place_pairing_among(record: &PairingRecord, from: Option<std::net::Ipv4Addr>, own: &[std::net::Ipv4Addr])
                       -> Result<(std::path::PathBuf, String), String> {
    let Some(ip) = from.filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !own.contains(ip)) else {
        logf!("devices: this iPhone paired; kept as this iPhone's pairing");
        return Ok((flow::record_path_for(""), String::new()));
    };
    let key = if devices::valid_udid(&record.peer.udid) { record.peer.udid.clone() } else { record.peer.identifier.clone() };
    if !devices::valid_udid(&key) {
        return Err("The other iPhone didn't say who it is: pair it again.".into());
    }
    // The altIRK is how it's recognized on the network (devices::is_advert_of).
    let irk = if record.peer.alt_irk.len() == 16 { hex::encode(&record.peer.alt_irk) } else { String::new() };
    devices::remember(&key, devices::Fields {
        name: Some(&record.peer.name), model: Some(&record.peer.model), identifier: Some(&record.peer.identifier),
        alt_irk: Some(&irk), paired_at: Some(devices::unix_now()), ..Default::default() })?;
    let ip = ip.to_string();
    if devices::valid_ipv4(&ip) {
        devices::note_ip(&key, &ip, "pairing")?;
    }
    logf!("devices: paired {} ({key}) at {ip}", record.peer.name);
    Ok((flow::record_path_for(&key), key))
}

/// The selected iPhone's iOS as its tunnel said it, else this one's; "" when
/// neither can be told.
fn ios_of(device: &DeviceInfo) -> String {
    if device.ios.is_empty() && session::remote().is_none() { crate::ios::text() } else { device.ios.clone() }
}

/// The sources' offer for an app siboot X installed (BariStore's): the
/// same app from the same source and track; for an app installed before
/// siboot X kept those, or from Files, the same app's stable version from
/// any source. Of versions that say the iOS they need, only one `ios` runs.
/// (catalog app, version index).
fn offer<'a>(catalog: &'a [sources::App], e: &Installed, ios: &str) -> Option<(&'a sources::App, usize)> {
    for a in catalog {
        if a.bundle_id != e.original_id && (e.store_key.is_empty() || a.key != e.store_key) {
            continue;
        }
        let at = if e.origin.is_empty() {
            a.versions.iter().position(|v| install::runs_on(&v.min_os, ios) && v.channel.is_empty())
        } else {
            a.versions.iter().position(|v| install::runs_on(&v.min_os, ios) && v.source_url == e.origin && v.channel == e.channel)
        };
        if let Some(at) = at {
            return Some((a, at));
        }
    }
    None
}

/// The tracks the app's source offers it on ("" is the stable one), for My
/// Apps › an app › Updates (BariStore's beta updates).
fn tracks(catalog: &[sources::App], e: &Installed) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in catalog.iter().filter(|a| a.bundle_id == e.original_id || (!e.store_key.is_empty() && a.key == e.store_key)) {
        for v in &a.versions {
            if (e.origin.is_empty() || v.source_url == e.origin) && !out.contains(&v.channel) {
                out.push(v.channel.clone());
            }
        }
    }
    out
}

/// The bundle IDs and keys `offer` and `tracks` look for in the catalog.
fn wanted(installed: &[Installed]) -> Vec<String> {
    installed.iter().flat_map(|e| [&e.original_id, &e.store_key]).filter(|id| !id.is_empty()).cloned().collect()
}

/// The apps of the catalog that are `wanted`: a big source lists thousands,
/// and the page asks every second.
fn about(catalog: &[sources::App], wanted: &[String]) -> Vec<sources::App> {
    let wanted: std::collections::HashSet<&str> = wanted.iter().map(String::as_str).collect();
    catalog.iter().filter(|a| wanted.contains(a.bundle_id.as_str()) || wanted.contains(a.key.as_str())).cloned().collect()
}

/// Apps siboot X installed whose source offers another version (on the
/// app's track). iLoader X's builds update from the Install tab.
fn sources_updates(catalog: &[sources::App], installed: &[Installed], ios: &str) -> Vec<Json> {
    installed.iter().filter(|e| e.build.is_empty() || e.build == Build::Custom.key()).filter_map(|e| {
        let (a, index) = offer(catalog, e, ios)?;
        let v = &a.versions[index];
        if v.version.is_empty() || v.version == e.version {
            return None;
        }
        let (have, offered) = (catalog::version_numbers(&e.version), catalog::version_numbers(&v.version));
        if e.origin.is_empty() && !offered.is_empty() && !have.is_empty() && offered <= have {
            return None;        // no source kept: only a newer one counts
        }
        Some(json!({"bundle_id": e.bundle_id, "key": a.key, "index": index, "name": a.name, "from": e.version,
                    "version": v.version, "channel": v.channel, "icon": a.icon}))
    }).collect()
}

/// Apps deleted on the Home Screen are forgotten when the iPhone's list is
/// read (BariStore's, as AltStore does): no refresh installs them again. An
/// empty list is no answer (the iPhone always lists some apps).
/// An app on the iPhone, as `profile_rows` matches profiles to it.
struct ProfileApp {
    bundle_id: String,
    name: String,
    /// Its application-identifier entitlement.
    app_id: String,
}

const PROFILE_REMOVABLE: [&str; 3] = ["expired", "unused", "replaced"];

/// A plist date as Unix time (0 when there is none).
fn unix_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Date(d)) => match std::time::SystemTime::from(*d).duration_since(std::time::UNIX_EPOCH) {
            Ok(t) => t.as_secs() as i64,
            Err(e) => -(e.duration().as_secs_f64().ceil() as i64),
        },
        _ => 0,
    }
}

/// The iPhone's provisioning profiles as Tools lists them (profile_rows in
/// app.py): `plists` are the profiles' plists, `apps` the apps on the iPhone.
/// A profile covers an app when its application-identifier is the app's or
/// one of its extensions', names the app or one of its extensions, or is a
/// wildcard the app's bundle identifier starts with. Its state: expired (it
/// has ended), unused (no app on the iPhone uses it), replaced (another
/// profile for the same identifier ends later and lists every certificate
/// this one lists), wildcard (kept while valid), in use. The first three can
/// go (`removable`). Removable ones come first, then by the day they end.
fn profile_rows(plists: &[Dictionary], apps: &[ProfileApp], now: i64) -> Vec<Json> {
    struct Row {
        uuid: String,
        name: String,
        app_id: String,
        full: String,
        team: String,
        expires: i64,
        created: i64,
        certs: std::collections::BTreeSet<Vec<u8>>,
    }
    let mut rows = Vec::new();
    for p in plists {
        let uuid = text(p, "UUID");
        if uuid.is_empty() {
            continue;
        }
        let full = p.get("Entitlements").and_then(Value::as_dictionary)
            .map(|e| text(e, "application-identifier")).unwrap_or_default();
        let team = p.get("TeamIdentifier").and_then(Value::as_array).and_then(|t| t.first())
            .and_then(Value::as_string).unwrap_or("").to_string();
        let ident = match full.strip_prefix(&format!("{team}.")) {
            Some(rest) if !team.is_empty() => rest.to_string(),
            _ => full.split_once('.').map(|(_, rest)| rest.to_string()).unwrap_or_else(|| full.clone()),
        };
        let certs = p.get("DeveloperCertificates").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|c| c.as_data().map(<[u8]>::to_vec)).collect();
        rows.push(Row { uuid, name: text(p, "Name"), app_id: ident, full, team,
            expires: unix_of(p.get("ExpirationDate")), created: unix_of(p.get("CreationDate")), certs });
    }
    let covers = |r: &Row, a: &ProfileApp| {
        if r.full.is_empty() {
            return false;
        }
        if !a.app_id.is_empty() && (r.full == a.app_id || r.full.starts_with(&format!("{}.", a.app_id))) {
            return true;
        }
        if a.bundle_id.is_empty() {
            return false;
        }
        match r.app_id.strip_suffix('*') {
            Some(w) => a.bundle_id.starts_with(w),
            None => r.app_id == a.bundle_id || r.app_id.starts_with(&format!("{}.", a.bundle_id)),
        }
    };
    let mut out: Vec<(bool, i64, String, String, Json)> = Vec::new();
    for (k, r) in rows.iter().enumerate() {
        let users: Vec<&ProfileApp> = apps.iter().filter(|a| covers(r, a)).collect();
        let state = if r.expires <= now {
            "expired"
        } else if r.app_id.ends_with('*') {
            "wildcard"
        } else if users.is_empty() {
            "unused"
        } else if rows.iter().enumerate().any(|(j, q)| j != k && q.full == r.full && q.expires > now
            && r.certs.is_subset(&q.certs)
            && (q.expires, q.created, q.uuid.as_str()) > (r.expires, r.created, r.uuid.as_str())) {
            "replaced"
        } else {
            "in use"
        };
        let mut names: Vec<String> = Vec::new();
        for a in users {
            if !names.contains(&a.name) {
                names.push(a.name.clone());
            }
        }
        let removable = PROFILE_REMOVABLE.contains(&state);
        out.push((!removable, r.expires, r.name.clone(), r.uuid.clone(), json!({
            "uuid": r.uuid, "name": r.name, "app_id": r.app_id, "team": r.team, "expires": r.expires,
            "created": r.created, "apps": names, "state": state, "removable": removable,
        })));
    }
    out.sort_by(|a, b| (a.0, a.1, &a.2, &a.3).cmp(&(b.0, b.1, &b.2, &b.3)));
    out.into_iter().map(|x| x.4).collect()
}

/// What siboot X noted of each app's profile, made what the iPhone has now
/// (load_apps): an app refreshed elsewhere (by iLoader X, SideStore or
/// another siboot X), or whose profile siboot X noted before a later one,
/// lasts as its newest profile says. Tools › Devices (its days left), the
/// refresh and its reminders go by it, as My apps does. True when it
/// changed anything.
fn sync_expiry(kept: &mut [Installed], listed: &[Json]) -> bool {
    let mut changed = false;
    for e in kept.iter_mut() {
        let now_until = listed.iter().find(|a| a["bundle_id"].as_str() == Some(e.bundle_id.as_str()))
            .and_then(|a| a["expires"].as_u64()).unwrap_or(0);
        if now_until != 0 && now_until != e.expires {
            logf!("apps: {}'s profile lasts until {} (noted {})", e.bundle_id, install::date(now_until),
                  if e.expires > 0 { install::date(e.expires) } else { "none".into() });
            e.expires = now_until;
            changed = true;
        }
    }
    if changed {
        install::save(kept);
    }
    changed
}

fn forget_missing(entries: Vec<Installed>, on_device: &[String]) -> Vec<Installed> {
    if on_device.is_empty() {
        return entries;
    }
    let (kept, gone): (Vec<Installed>, Vec<Installed>) = entries.into_iter().partition(|e| on_device.contains(&e.bundle_id));
    if !gone.is_empty() {
        for e in &gone {
            logf!("apps: {} ({}) is no longer on the iPhone; siboot X forgets it", e.name, e.bundle_id);
            customize::of_installed(&e.bundle_id).forget();
        }
        install::save(&kept);
    }
    kept
}

/// The terminal siboot X runs in, for the page's words: its name, and in iSH
/// whether siboot X keeps running in the background (iSH's location).
fn host_info() -> Json {
    #[cfg(feature = "ish")]
    {
        use crate::rootshell::keepalive;
        // iOS stopped iSH in the last ten minutes: the page says so.
        let stopped = keepalive::last_hold().filter(|h| h.at.elapsed().is_ok_and(|d| d.as_secs() < 600))
            .filter(|h| h.secs >= 30 || !keepalive::working()) // short, and over: the log has it
            .map(|h| json!({"number": h.number, "secs": h.secs}));
        json!({"name": crate::rootshell::HOST, "ish": true, "background": keepalive::working(),
               "missing": keepalive::missing(), "stopped": stopped})
    }
    #[cfg(not(feature = "ish"))]
    json!({"name": crate::rootshell::HOST, "ish": false, "background": true})
}

/// `error` of a job that began at `started`, and that iOS stopped iSH
/// meanwhile, when it did.
fn with_hold(error: String, started: std::time::SystemTime) -> String {
    #[cfg(feature = "ish")]
    if !error.ends_with("cancelled.") {
        if let Some(why) = crate::rootshell::keepalive::cut_short(started) {
            return format!("{error} {why}");
        }
    }
    let _ = started;
    error
}

/// The pairing popup. In rootshell, Settings pairs with siboot X's mDNS
/// announcement. iOS refuses iSH's: iSH has neither Apple's multicast
/// entitlement nor the Bonjour type in its Info.plist, and Settings looks
/// for pairable hosts on the local link only (it never browsed the DNS
/// search domain siboot X served on an iPhone, 2026-12-01). So in iSH the one
/// way is a pairing file made by an app that may announce, imported here.
/// Tools › Devices › Pair another iPhone: the other iPhone's Settings
/// pairs, this one shows the code.
fn other_pairing_question() -> Question {
    Question {
        kind: "pairing".into(), title: "Pair another iPhone".into(), button: "Start pairing".into(),
        steps: vec![
            "Keep both iPhones on the same Wi-Fi, and this one in front.".into(),
            "Tap Start pairing, then on the other iPhone open Settings › Privacy & Security › Developer Mode.".into(),
            "Tap Pair with siboot X at the bottom, and enter its passcode.".into(),
            "Enter the code this page shows.".into(),
        ],
        notes: vec![
            "Developer Mode already open on the other iPhone? Go back and open it again: it lists siboot X as it \
             opens.".into(),
            "Not listed there? Type the other iPhone's address (Settings › Wi-Fi › ⓘ) in Tools › Devices and pair \
             from there: some networks drop what siboot X announces to all.".into(),
            "siboot X keeps its address and finds it again when it changes.".into(),
            "Below iOS 27 an iPhone has no Pair with siboot X: import a remote pairing file made for it on a \
             computer in Tools › Pairing instead, with it selected.".into(),
        ],
        ..Default::default()
    }
}

/// Below iOS 27, this iPhone's popup: a pairing file only (`why`: what it
/// says first, else that iOS can't pair with itself).
fn import_question(why: &str) -> Question {
    let message = if why.is_empty() {
        format!("iOS {} can't pair with itself: that needs iOS 27. siboot X connects with a pairing file made on a \
                 computer instead.", crate::ios::text())
    } else {
        why.to_string()
    };
    Question {
        kind: "pairing".into(), title: "Import a pairing file".into(), message, import: true,
        steps: IMPORT_STEPS[..3].iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

/// A pairing file's size at most (imported::MOST, as the page picks it), in base64.
pub const PAIRING_FILE_B64: usize = 4 * (imported::MOST + 2) / 3;

fn pairing_question() -> Question {
    // In iSH as in a-Shell (siboot 2.0.0): "Pair with siboot X" reaches
    // Settings by unicast and broadcast (mdns.rs `ways`), and a pairing file
    // stays a way in, for a network that lets neither through.
    #[cfg(feature = "ish")]
    {
        #[allow(clippy::needless_return)]
        return Question {
            kind: "pairing".into(), title: "Pair this iPhone".into(), button: "Start pairing".into(), import: true,
            steps: vec![
                "Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.".into(),
                "Tap Pair with siboot X at the bottom.".into(),
                "Enter your passcode, then the code siboot X shows (it isn't your passcode).".into(),
                "Come back here.".into(),
            ],
            notes: vec![
                "No Developer Mode in Settings? It appears once pairing starts.".into(),
                "Keep Location for iSH on Always, or siboot X stops while you're in Settings.".into(),
                "No Pair with siboot X after a minute? Import a pairing file instead (from LL Pair: Developer \
                 Mode, SideStore or StikDebug, or one a computer made).".into(),
            ],
            ..Default::default()
        };
    }
    #[allow(unreachable_code)]
    Question {
        kind: "pairing".into(), title: "Pair this iPhone".into(), button: "Start pairing".into(), import: true,
        steps: vec![
            "Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.".into(),
            "Tap Pair with siboot X at the bottom.".into(),
            "Enter your passcode, then the code siboot X shows (it isn't your passcode).".into(),
            "Come back here.".into(),
        ],
        notes: vec![
            "No Developer Mode in Settings? It appears once pairing starts.".into(),
            "Keep rootshell's Location Diary Mode on, or siboot X stops while you're in Settings.".into(),
            "No Pair with siboot X after a minute? Import a pairing file instead (from LL Pair: Developer \
             Mode, SideStore or StikDebug, or one a computer made).".into(),
        ],
        ..Default::default()
    }
}

/// LiveContainer's certificate import (its `livecontainer://certificate`
/// link, SideStore's export callback): the .p12 and its password, which it
/// keeps for its JIT-less mode.
pub fn livecontainer_certificate_url(p12: &[u8], password: &str) -> String {
    use base64::Engine;
    let cert = base64::engine::general_purpose::STANDARD.encode(p12);
    format!("livecontainer://certificate?cert={}&password={}", percent_encode(&cert), percent_encode(password))
}

pub fn percent_encode(text: &str) -> String {
    text.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// This run's id: the page reloads when it changes (a new siboot X).
pub fn boot_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| hex::encode(rand::random::<[u8; 6]>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each anisette engine keeps its own sign-in, the server chosen before
    /// comes back, and signing out forgets both.
    #[test]
    fn each_engine_keeps_its_own_sign_in() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        let app = App::new();
        let team = || std::fs::read_to_string(state::path("team")).ok();
        std::fs::write(state::path("team"), "SERVERS123\nA\nfree").unwrap();
        anisette::choose("https://ani.example").unwrap();
        assert!(rt::block_on(app.anisette_on_device(true)).unwrap().contains("this iPhone"));
        assert!(anisette::on_device() && team().is_none());
        assert_eq!(app.snapshot()["account"]["team"], "");
        std::fs::write(state::path("team"), "IPHONE1234\nB\npaid").unwrap();
        rt::block_on(app.anisette_on_device(false)).unwrap();
        assert_eq!(anisette::chosen().as_deref(), Some("https://ani.example"));
        assert_eq!(app.snapshot()["account"]["team"], "SERVERS123");
        {
            let _task = app.busy.try_lock().unwrap();
            assert_eq!(rt::block_on(app.anisette_on_device(true)), Err(BUSY.to_string()));
        }
        assert!(!anisette::on_device());
        rt::block_on(app.anisette_on_device(true)).unwrap();
        assert!(team().unwrap().starts_with("IPHONE1234"));
        rt::block_on(app.sign_out("")).unwrap();
        rt::block_on(app.anisette_on_device(false)).unwrap();
        assert!(team().is_none());
        let _ = std::fs::remove_file(state::path("settings.json"));
    }

    /// Another client configuration asks for a sign-in of its own without
    /// ending the one of before, and a reset forgets this iPhone's alone.
    #[test]
    fn a_client_configuration_and_a_reset() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        let app = App::new();
        let team = || std::fs::read_to_string(state::path("team")).ok();
        std::fs::write(state::path("team"), "SERVERS123\nA\nfree").unwrap();
        rt::block_on(app.anisette_on_device(true)).unwrap();
        std::fs::write(state::path("team"), "IPHONE1234\nB\npaid").unwrap();
        let set = |v: Json| rt::block_on(app.set_anisette_client(clientconfig::clean(&v).unwrap())).unwrap();
        assert!(set(json!({"customLocalUserID": "7"})).contains("another Mac"));
        assert!(set(json!({"customLocalUserID": "7", "customTimeZone": "UTC"})).contains("next request"));
        assert_eq!(set(json!({"customLocalUserID": "7", "customTimeZone": "UTC"})), "Nothing changed.");
        assert_eq!(app.snapshot()["anisette_client"]["values"], json!({"customLocalUserID": "7", "customTimeZone": "UTC"}));
        {
            let _task = app.busy.try_lock().unwrap();
            assert_eq!(rt::block_on(app.set_anisette_client(Default::default())), Err(BUSY.to_string()));
            assert_eq!(rt::block_on(app.reset_anisette_identity(false)), Err(BUSY.to_string()));
        }
        assert!(team().is_some());
        rt::block_on(app.reset_anisette_identity(true)).unwrap();
        assert!(team().is_none() && !clientconfig::current().is_empty());
        rt::block_on(app.anisette_on_device(false)).unwrap();
        assert!(team().unwrap().starts_with("SERVERS123"));
        // On the servers, theirs go and this iPhone's stay.
        let (server, phone) = (state::path("anisette-ani.example-0123abcd.plist"), state::path("anisette-on-this-device.plist"));
        for f in [&server, &phone] {
            std::fs::write(f, "x").unwrap();
        }
        std::fs::write(state::path("anisette-away-team"), "IPHONE1234\nB\npaid").unwrap();
        rt::block_on(app.reset_anisette_identity(false)).unwrap();
        assert!(team().is_none() && clientconfig::current().is_empty());
        assert!(!server.exists() && phone.exists() && state::path("anisette-away-team").exists());
        assert_eq!(app.snapshot()["anisette_client"]["keep"], json!(false));
        let _ = std::fs::remove_file(phone);
        rt::block_on(app.sign_out("")).unwrap();
        let _ = std::fs::remove_file(state::path("settings.json"));
    }

    #[test]
    fn the_password_goes_nowhere_unless_asked() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        let app = App::new();
        *lock(&app.typed) = Some(("a@b.c".into(), "hunter2-secret".into()));
        assert_eq!(app.store_password("a@b.c"), "");
        state::save_settings(&json!({"store_password": true}));
        assert_eq!((app.store_password("a@b.c").as_str(), app.store_password("x@y.z").as_str()), ("hunter2-secret", ""));
        assert!(!app.snapshot().to_string().contains("hunter2"));
        rt::block_on(app.sign_out("")).unwrap();
        assert_eq!(app.store_password("a@b.c"), "");
        let _ = std::fs::remove_file(state::path("settings.json"));
    }

    #[test]
    fn the_portal_as_the_page_shows_it() {
        let _home = crate::state::test_home(); // the catalog's count is every App's
        let team = |free| portal::Team { id: "T".into(), name: "Ann".into(), free, kind: String::new() };
        let ids = [portal::AppId { id: "A1".into(), identifier: "com.x".into(), name: "X".into(), features: Dictionary::new(), expires: 5 }];
        let device = portal::Device { name: "Mine".into(), udid: "U".into(), status: "c".into() };
        let group = portal::Group { id: "G".into(), identifier: "group.x".into(), name: "x".into() };
        let v = portal_view(&team(true), &[device], &ids, Ok(vec![group]));
        assert_eq!((&v["left"], &v["app_ids"][0]["id"], &v["devices"][0]["udid"]), (&json!(9), &json!("A1"), &json!("U")));
        assert_eq!(v["groups"][0], json!({"id": "G", "identifier": "group.x", "name": "x"}));
        // A team without groups still shows the rest.
        let v = portal_view(&team(false), &[], &ids, Err("Not for this team.".into()));
        assert_eq!((&v["left"], &v["groups"], &v["groups_error"]), (&Json::Null, &json!([]), &json!("Not for this team.")));
        let app = App::new();
        for (kind, bad) in [("device", "12"), ("app_id", "app"), ("group", "com.a b")] {
            assert!(rt::block_on(app.portal_add(kind, "x", bad)).is_err(), "asked before Apple is");
        }
    }

    #[test]
    fn a_refresh_answers_in_one_line() {
        assert_eq!(refresh_line(&[], &[], &[]), "");
        let done = vec![("Quick".to_string(), 1893553445u64), ("Slow".to_string(), 1900000000u64)];
        assert_eq!(refresh_line(&done, &[("Slow".to_string(), crate::install::ANOTHER_CERTIFICATE)], &[]),
                   "Refreshed Quick, Slow. Slow was signed again: it was signed with another certificate. \
                    They last until 2030-01-02.");
        assert_eq!(refresh_line(&done[..1], &[], &["Quick".to_string()]),
                   "Refreshed Quick. Delete the old copy of Quick. It lasts until 2030-01-02.");
    }

    /// ashell/tests/test_siboot.py, Capabilities: only capabilities as Apple
    /// names them, each once.
    #[test]
    fn capabilities_as_apple_names_them() {
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(wanted_capabilities(v(&["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING", "INCREASED_MEMORY_LIMIT"])),
                   v(&["INCREASED_MEMORY_LIMIT", "EXTENDED_VIRTUAL_ADDRESSING"]));
        assert!(wanted_capabilities(v(&["", "lower", "A B", "_X", &"X".repeat(65)])).is_empty());
        assert_eq!(wanted_capabilities(v(&["APP_GROUPS", "X"])), v(&["APP_GROUPS", "X"]));
    }

    /// ashell/tests/test_devices.py: another iPhone's pairing kept apart,
    /// this one's in its place; what Look on this Wi-Fi found; the page's view.
    #[test]
    fn other_iphones_pairing_view_and_the_wifi() {
        use crate::devices::tests::{clean, paired, UDID};
        let _home = state::test_home();
        clean();
        let r = crate::pairing::record::tests::record_for(UDID, "5F2C1A4E-BEEF", "Other");
        let own = ["192.168.1.127".parse().unwrap()];
        let (path, udid) = place_pairing_among(&r, Some("192.168.1.50".parse().unwrap()), &own).unwrap();
        assert_eq!((path, udid.as_str()), (flow::record_path_for(UDID), UDID));
        let d = devices::find(UDID).unwrap();
        assert_eq!((d.name.as_str(), d.model.as_str(), d.identifier.as_str(), d.ip.as_str(), d.how.as_str()),
                   ("Other", "iPhone15,2", "5F2C1A4E-BEEF", "192.168.1.50", "pairing"));
        assert_eq!(d.alt_irk, "6b".repeat(16));
        assert!(d.paired_at > 0);
        // This iPhone pairing itself connects from its own address: kept as this iPhone's.
        for from in [Some("192.168.1.127".parse().unwrap()), Some("127.0.0.1".parse().unwrap()), None] {
            assert_eq!(place_pairing_among(&r, from, &own).unwrap(), (state::path(devices::PAIRING), String::new()));
        }
        let nameless = crate::pairing::record::tests::record_for("", "", "");
        assert!(place_pairing_among(&nameless, Some("192.168.1.51".parse().unwrap()), &own).is_err());
        clean();

        paired(UDID, "192.168.1.50", "ID-11111111", "Kid's iPhone");
        let _ = devices::remember(UDID, devices::Fields { ios: Some("27.1"), ..Default::default() });
        devices::select(UDID).unwrap();
        install::save(&[Installed { bundle_id: "com.kid.app".into(), name: "Kid app".into(),
                                    expires: install::now() + 5 * 86400 + 60, ..Default::default() }]);
        let v = devices_view();
        assert_eq!(v["target"], UDID);
        assert_eq!(v["others"][0]["name"], "Kid's iPhone");
        assert_eq!(v["others"][0]["ios"], "27.1");
        assert_eq!(v["others"][0]["paired"], true);
        assert_eq!(v["others"][0]["apps"][0]["days"], 5);
        assert_eq!(v["this"]["paired"], false);
        let d = device_at_rest();
        assert_eq!((d.udid.as_str(), d.name.as_str(), d.ios.as_str(), d.paired), (UDID, "Kid's iPhone", "27.1", true));
        assert_eq!(route_guide("x").title, "Reach the other iPhone");

        // The paired one by its authTag at a new address, this one by its own address and by its own
        // altIRK's authTag, and one with the identifier pairing gave but another's authTag.
        let svc = |identifier: &str, irk: u8, ip: &str| {
            let tag = base64::Engine::encode(&base64::engine::general_purpose::STANDARD,
                                             crate::siphash::auth_tag(&[irk; 16], identifier));
            crate::mdns::Service { identifier: identifier.into(), auth_tag: tag, ip: ip.into(), port: 49152,
                                   instance: identifier.into() }
        };
        let found = vec![svc("OPAQUE-K", 0x6b, "192.168.1.70"), svc("ME", 9, "192.168.1.127"),
                         svc("OPAQUE-T", 7, "192.168.1.80"), svc("ID-11111111", 3, "192.168.1.90")];
        let (listed, moved) = discovered(&found, &devices::listed(), &["192.168.1.127".into()], &[7; 16]);
        assert_eq!(moved, ["Kid's iPhone"]);
        assert_eq!(listed.iter().map(|x| (x["ip"].as_str().unwrap(), x["udid"].as_str().unwrap(), x["this"] == true))
                   .collect::<Vec<_>>(),
                   [("192.168.1.70", UDID, false), ("192.168.1.127", "", true), ("192.168.1.80", "", true),
                    ("192.168.1.90", "", false)]);
        let d = devices::find(UDID).unwrap();
        assert_eq!((d.ip.as_str(), d.how.as_str()), ("192.168.1.70", "network"));
        devices::select("").unwrap();
        assert_eq!(route_guide(session::NO_VPN).title, if cfg!(target_arch = "wasm32") { "Connect LocalDevVPN" } else { "Turn on Loopback" });
        clean();
    }

    /// ashell/tests/test_siboot.py: Profiles.
    #[test]
    fn profile_states_and_order() {
        const NOW: i64 = 1_000_000;
        let at = |t: i64| Value::Date(plist::Date::from(std::time::UNIX_EPOCH + Duration::from_secs(t as u64)));
        let p = |uuid: &str, name: &str, aid: &str, expires: i64, created: i64, certs: &[&[u8]]| {
            let mut d = Dictionary::new();
            if !uuid.is_empty() {
                d.insert("UUID".into(), Value::String(uuid.into()));
            }
            d.insert("Name".into(), Value::String(name.into()));
            d.insert("TeamIdentifier".into(), Value::Array(vec![Value::String("T1".into())]));
            let mut e = Dictionary::new();
            e.insert("application-identifier".into(), Value::String(aid.into()));
            d.insert("Entitlements".into(), Value::Dictionary(e));
            d.insert("ExpirationDate".into(), at(NOW + expires));
            d.insert("CreationDate".into(), at(created));
            d.insert("DeveloperCertificates".into(), Value::Array(certs.iter().map(|c| Value::Data(c.to_vec())).collect()));
            d
        };
        let c1: &[&[u8]] = &[b"c1"];
        let plists = vec![p("A", "Old app", "T1.com.gone.app", 100, 0, c1), p("B", "Live ended", "T1.com.live.app", -1, 0, c1),
            p("C", "Live old", "T1.com.live.app", 100, 10, c1), p("D", "Live", "T1.com.live.app", 500, 20, &[b"c1", b"c2"]),
            p("E", "Widget", "T1.com.live.app.widget", 50, 0, c1), p("F", "Wild", "T1.*", 100, 0, c1),
            p("G", "Live other", "T1.com.live.app", 400, 30, &[b"c3"]), p("H", "Ent", "T1.com.ent.one", 100, 0, c1),
            p("", "No id", "T1.com.x", 100, 0, c1)];
        let app = |b: &str, n: &str, a: &str| ProfileApp { bundle_id: b.into(), name: n.into(), app_id: a.into() };
        let apps = [app("com.live.app", "Live", "T1.com.live.app"), app("com.other.bid", "Other", "T1.com.ent.one")];
        let rows = profile_rows(&plists, &apps, NOW);
        let got: Vec<(String, String, bool)> = rows.iter().map(|r| (r["uuid"].as_str().unwrap().into(),
            r["state"].as_str().unwrap().into(), r["removable"].as_bool().unwrap())).collect();
        let want: Vec<(String, String, bool)> = [("B", "expired", true), ("C", "replaced", true), ("A", "unused", true),
            ("E", "in use", false), ("H", "in use", false), ("F", "wildcard", false), ("G", "in use", false),
            ("D", "in use", false)].iter().map(|(u, s, r)| (u.to_string(), s.to_string(), *r)).collect();
        assert_eq!(got, want);
        let by = |u: &str| rows.iter().find(|r| r["uuid"] == u).unwrap().clone();
        assert_eq!(by("F")["apps"], json!(["Live", "Other"]));
        assert_eq!(by("H")["apps"], json!(["Other"]));
        assert_eq!(by("E")["apps"], json!(["Live"]));
        assert_eq!(by("A")["apps"], json!([]));
        assert_eq!(by("D"), json!({"uuid": "D", "name": "Live", "app_id": "com.live.app", "team": "T1",
            "expires": NOW + 500, "created": 20, "apps": ["Live"], "state": "in use", "removable": false}));
    }

    fn listed(id: &str, versions: &[(&str, &str, &str)]) -> sources::App {
        serde_json::from_value(json!({
            "key": id, "bundle_id": id, "name": "Delta", "developer": "", "subtitle": "", "description": "", "icon": "i.png",
            "tint": "", "category": "", "screenshots": [],
            "versions": versions.iter().map(|(src, channel, v)| json!({
                "source": src, "source_url": format!("https://{src}"), "channel": channel, "version": v, "date": "",
                "url": format!("https://{src}/{v}.ipa"), "size": 1, "sha256": "", "min_os": "", "notes": "", "warning": ""})).collect::<Vec<_>>(),
        })).unwrap()
    }

    /// The page's poll gets the catalog only when it doesn't have this one.
    #[test]
    fn app_ids_say_which_app_holds_them() {
        let id = |identifier: &str, name: &str| portal::AppId { id: String::new(), identifier: identifier.into(),
            name: name.into(), features: Default::default(), expires: 0 };
        let ids = [id("com.a.app.T", "App"), id("com.a.app.T.Widget", "Widget"), id("com.old.thing.T", "Old Thing"),
                   id("com.old.thing.T.Share", "Share"), id("com.gone.T", "Gone"), id("com.gone.T.Ext", "Gone Ext")];
        let apps = [("com.a.app.T".to_string(), "App".to_string()), ("com.old.thing.T".to_string(), "Delta".to_string())];
        let entries = [install::Installed { bundle_id: "com.old.thing.T".into(), original_id: "com.delta".into(),
                                            ..Default::default() }];
        let l = label_app_ids(&ids, &apps, &entries);
        let t = |n: usize| (l[n].0.as_str(), l[n].1.as_str(), l[n].2.as_str());
        assert_eq!(t(0), ("App", "", "App"));
        assert_eq!(t(1), ("App", "extension", "App"));
        assert_eq!(t(2), ("Old Thing", "used by Delta", "Delta"));
        assert_eq!(t(3), ("Delta", "created under the Old Thing App ID", "Delta"));
        assert_eq!(t(4), ("Gone", "", ""));
        assert_eq!(t(5), ("Gone Ext", "under Gone", ""));
    }

    #[test]
    fn the_state_the_page_asks_for_has_no_catalog() {
        // Not while another test makes an App (each new one counts a new catalog).
        let _home = crate::state::test_home();
        let app = App::new();
        lock(&app.inner).catalog = vec![listed("com.delta", &[("a", "", "1.6")])];
        assert_eq!(app.snapshot()["catalog"].as_array().map(Vec::len), Some(1));
        let light = app.snapshot_with(false);
        assert!(light["catalog"].is_null());
        // It's asked for by itself, whenever its number changed.
        let whole: Json = serde_json::from_slice(&app.sources_catalog()).unwrap();
        // (Other tests count catalogs too, meanwhile.)
        assert!(whole["rev"].as_u64() >= light["catalog_rev"].as_u64());
        assert_eq!(whole["catalog"], app.snapshot()["catalog"]);
        CATALOG_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(app.snapshot_with(false)["catalog_rev"], light["catalog_rev"]);
    }

    /// BariStore's My Apps › Updates: the same source and track the app came
    /// from; an app from Files only when a source has a newer one.
    #[test]
    fn updates_follow_the_source_and_track() {
        let catalog = vec![listed("com.delta", &[("a", "", "1.6"), ("a", "beta", "1.7b2"), ("b", "", "1.5")])];
        let mut e = Installed { bundle_id: "com.delta.T".into(), original_id: "com.delta".into(), version: "1.5".into(),
                                ..Default::default() };
        // From Files: the first stable version, newer only.
        assert_eq!(offer(&catalog, &e, "").map(|(_, i)| i), Some(0));
        assert_eq!(sources_updates(&catalog, std::slice::from_ref(&e), "")[0]["version"], "1.6");
        e.version = "1.9".into();
        assert!(sources_updates(&catalog, std::slice::from_ref(&e), "").is_empty());
        // From source b: its own version, which it has.
        (e.origin, e.version) = ("https://b".into(), "1.5".into());
        assert!(sources_updates(&catalog, std::slice::from_ref(&e), "").is_empty());
        assert_eq!(tracks(&catalog, &e), vec![""]);
        // From source a, on beta: a different version is an update, even an older-looking one.
        (e.origin, e.channel, e.version) = ("https://a".into(), "beta".into(), "1.8".into());
        let u = sources_updates(&catalog, std::slice::from_ref(&e), "");
        assert_eq!((u[0]["version"].as_str(), u[0]["channel"].as_str(), u[0]["index"].as_u64()), (Some("1.7b2"), Some("beta"), Some(1)));
        assert_eq!(tracks(&catalog, &e), vec!["", "beta"]);
        // Of versions that name their iOS, only one this iPhone runs.
        let mut newer = catalog.clone();
        for a in &mut newer {
            a.versions[0].min_os = "28.0".into();
        }
        let plain = Installed { bundle_id: e.bundle_id.clone(), original_id: e.original_id.clone(), ..Default::default() };
        let (old, new) = (offer(&newer, &plain, "27.0").map(|(_, i)| i), offer(&newer, &plain, "28.1").map(|(_, i)| i));
        assert_eq!(new, Some(0));
        assert_ne!(old, Some(0));
        // iLoader X's own builds update from the Install tab.
        e.build = "sidestore".into();
        assert!(sources_updates(&catalog, std::slice::from_ref(&e), "").is_empty());
    }

    #[test]
    fn deleted_apps_are_forgotten() {
        let _home = crate::state::test_home();
        let list = vec![Installed { bundle_id: "a".into(), ..Default::default() }, Installed { bundle_id: "b".into(), ..Default::default() }];
        install::save(&list);
        assert_eq!(forget_missing(list.clone(), &[]).len(), 2);
        let kept = forget_missing(list, &["b".to_string(), "c".to_string()]);
        assert_eq!(kept.iter().map(|e| e.bundle_id.as_str()).collect::<Vec<_>>(), vec!["b"]);
        assert_eq!(install::installed().len(), 1);
        install::save(&[]);
    }

    #[test]
    fn the_iphones_profiles_win() {
        // Tools › Devices said "expired" of apps My apps gave 5 days: an
        // app refreshed elsewhere lasts as the iPhone's newest profile says.
        let _home = crate::state::test_home();
        let now = install::now();
        let entry = |id: &str, expires: u64| Installed { bundle_id: id.into(), name: id.into(), expires, ..Default::default() };
        install::save(&[entry("com.a.TEAM", now - 3 * 86400), entry("com.b.TEAM", now + 86400), entry("com.c.TEAM", now - 60)]);
        let listed = vec![json!({"bundle_id": "com.a.TEAM", "expires": now + 5 * 86400 + 60}),
                          json!({"bundle_id": "com.b.TEAM", "expires": now + 86400}),
                          json!({"bundle_id": "com.c.TEAM", "expires": 0})];
        let mut kept = install::installed();
        assert!(sync_expiry(&mut kept, &listed));
        let got: Vec<(String, u64)> = install::installed().into_iter().map(|e| (e.bundle_id, e.expires)).collect();
        assert_eq!(got, vec![("com.a.TEAM".into(), now + 5 * 86400 + 60), ("com.b.TEAM".into(), now + 86400),
                             ("com.c.TEAM".into(), now - 60)]);
        assert!(!sync_expiry(&mut kept, &listed));
        let days: Vec<(String, Json)> = devices_view()["this"]["apps"].as_array().unwrap().iter()
            .map(|a| (a["bundle_id"].as_str().unwrap().to_string(), a["days"].clone())).collect();
        assert_eq!(days, vec![("com.c.TEAM".into(), json!(0)), ("com.b.TEAM".into(), json!(1)), ("com.a.TEAM".into(), json!(5))]);
        install::save(&[]);
    }

    #[test]
    fn pairing_files_are_imported() {
        let _home = crate::state::test_home();
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let app = App::new();
        lock(&app.inner).device.ios = "18.5".into();
        let host = crate::pairing::record::HostIdentity::generate();
        let id = host.identifier.clone();
        let xml = String::from_utf8(PairingRecord::new(host, Default::default()).to_xml()).unwrap();
        // Line breaks a copy added don't count.
        let wrapped: String = b64(xml.as_bytes()).as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap().to_string() + "\n").collect();
        let (record, said) = app.import_pairing(&wrapped, "/private/var/rp.plist").unwrap();
        assert_eq!(record.remote().unwrap().identifier, id);
        assert_eq!(said, "Imported rp.plist. siboot X connects with it from now on.");
        assert_eq!(flow::load_record().unwrap().remote().unwrap().identifier, id);
        assert_eq!(lock(&app.inner).device.imported, "rp.plist");
        assert!(lock(&app.inner).device.paired);
        lock(&app.inner).device.udid.clear();
        assert_eq!(lock(&app.inner).device.ios, "18.5", "the same iPhone's (no UDID in a bare file): kept");
        lock(&app.inner).device.udid = "00008120-OLD".into();
        app.import_pairing(&wrapped, "").unwrap();
        assert_eq!(lock(&app.inner).device.ios, "", "another iPhone's: read at the next connection");
        for (data, words) in [("not base64!".to_string(), "couldn't be read"), (b64(b"hello"), "isn't a pairing file"),
                              ("A".repeat(PAIRING_FILE_B64 + 4), "couldn't be read"), (String::new(), "couldn't be read")] {
            assert!(app.import_pairing(&data, "").err().unwrap_or_default().contains(words), "{data:.20}");
        }
        assert_eq!(flow::load_record().unwrap().remote().unwrap().identifier, id, "kept as it was");
        imported::clear();
        // Both builds' popups offer it.
        assert!(pairing_question().import);
    }

    /// siboot 2.4.0 with Tools › Devices: an imported file is this iPhone's
    /// (lockdownd answers through its loopback only); another iPhone takes a
    /// RemotePairing file as its own pairing and refuses a lockdown-only one.
    #[test]
    fn imported_files_and_other_iphones() {
        use crate::devices::tests::{clean, UDID};
        use crate::pairing::imported::tests::lockdown_dict;
        use crate::pairing::record::{plist_xml, HostIdentity};
        use base64::Engine;
        let _home = crate::state::test_home();
        clean();
        flow::forget();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let lockdown_only = plist_xml(&lockdown_dict(Some("00008101-MINE")));
        let host = HostIdentity::generate();
        let mut both = lockdown_dict(None);
        for (k, v) in host.base_dict() {
            both.insert(k, v);
        }
        let both = plist_xml(&both);

        // This iPhone's file is never another iPhone's.
        flow::import_file(&lockdown_only, "mine.plist").unwrap();
        assert!(flow::load_record_for("").is_some());
        assert!(flow::load_record_for(UDID).is_none(), "another iPhone never falls back to this one's file");
        flow::forget();

        // Another iPhone selected: a lockdown-only file is refused, nothing imported.
        devices::tests::paired(UDID, "192.168.1.50", "ID-OTHER", "Other");
        devices::select(UDID).unwrap();
        let app = App::new();
        let e = app.import_pairing(&b64(&lockdown_only), "old.mobiledevicepairing").err().unwrap_or_default();
        assert!(e.contains("works for this iPhone alone"), "{e}");
        assert!(!imported::path().exists(), "nothing imported for this iPhone either");
        // A file with both: its RemotePairing record kept as the other iPhone's pairing.
        let (record, said) = app.import_pairing(&b64(&both), "both.plist").unwrap();
        assert!(said.starts_with("Imported both.plist"), "{said}");
        assert!(!said.contains("refuses through Loopback"));
        let kept = flow::load_record_for(UDID).unwrap();
        assert_eq!(kept.remote().unwrap().identifier, host.identifier);
        assert!(kept.lockdown.is_none(), "only the RemotePairing record reaches it, over Wi-Fi");
        assert!(kept.imported.is_none() && record.imported.is_none());
        assert!(!imported::path().exists());
        devices::select("").unwrap();
        clean();
        flow::forget();
    }

    /// Below iOS 27 this iPhone's popup asks for a pairing file only, says
    /// why a refused one is asked again, and keeps the picked file's name.
    #[test]
    fn below_ios_27_this_iphone_takes_a_file() {
        use crate::pairing::imported::tests::lockdown_dict;
        use crate::pairing::record::plist_xml;
        use base64::Engine;
        let _home = crate::state::test_home();
        crate::devices::tests::clean();
        flow::forget();
        std::env::set_var("SIBOOTX_IOS", "18.5");
        let mut mine = lockdown_dict(Some("00008101-MINE"));
        if let Some(c) = crate::device::lockdown::tests::certs() {
            mine.extend(crate::device::lockdown::tests::record(&c, "HOST-1")); // Direct Connection keeps no file it can't use
        } else {
            std::env::remove_var("SIBOOTX_IOS");
            return;
        }
        let file = base64::engine::general_purpose::STANDARD.encode(plist_xml(&mine));
        assert!(!flow::can_self_pair() && flow::lockdown_works());
        assert_eq!(not_paired(), needs_pairing_file());
        crate::rt::block_on(async {
            let app = App::new();
            let me = app.clone();
            let paired = crate::rt::spawn(async move { me.pair_now(&imported_refused("old.plist")).await });
            let q = loop {
                if let Some(q) = lock(&app.inner).question.clone() {
                    break q;
                }
                crate::rt::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!((q.title.as_str(), q.import, q.button.as_str()), ("Import a pairing file", true, ""));
            assert!(q.message.contains("doesn't take the pairing file you imported (old.plist)"), "{}", q.message);
            app.answer(q.id, Some(json!({"import": file, "name": "jb.mobiledevicepairing"})));
            let record = paired.await.unwrap().unwrap();
            assert_eq!(record.imported.as_deref(), Some("jb.mobiledevicepairing"));
            assert_eq!(lock(&app.inner).device.imported, "jb.mobiledevicepairing");
            assert_eq!(lock(&app.inner).device.udid, "00008101-MINE");
        });
        // Closed: cancelled, nothing kept.
        flow::forget();
        crate::rt::block_on(async {
            let app = App::new();
            let me = app.clone();
            let paired = crate::rt::spawn(async move { me.pair_now("").await });
            let q = loop {
                if let Some(q) = lock(&app.inner).question.clone() {
                    break q;
                }
                crate::rt::time::sleep(Duration::from_millis(5)).await;
            };
            assert!(q.message.starts_with("iOS 18.5 can't pair with itself"), "{}", q.message);
            app.answer(q.id, None);
            assert_eq!(paired.await.unwrap().err().as_deref(), Some("Pairing cancelled."));
        });
        assert!(flow::load_record_for("").is_none());
        std::env::set_var("SIBOOTX_IOS", "27.0");
        assert!(flow::can_self_pair());
        assert_eq!(not_paired(), NO_DEVICE);
        std::env::remove_var("SIBOOTX_IOS");
    }

    #[test]
    fn steps_name_the_build() {
        let steps = steps_for(Build::SideStore);
        assert_eq!(steps.len(), 8);
        assert_eq!(steps[4].title, "Download SideStore");
        assert_eq!(steps[6].title, "Install SideStore");
        assert_eq!(steps_for(Build::Custom)[4].title, "Use your imported IPA");
        assert_eq!(steps_for(Build::LiveContainer)[4].title, "Download SS + LiveContainer");
    }

    #[test]
    fn guides_for_apples_refusals() {
        assert_eq!(sign_failure("Your Apple ID has used all 10 App IDs").1.map(|g| g.title).as_deref(), Some("Out of App IDs"));
        assert!(sign_failure("Apple refused: developer error 2160").1.is_some());
        assert!(sign_failure("something else").1.is_none());
        let lost = sign_failure("developer services: the connection was reset (app id 1102)").1.unwrap();
        assert_eq!(lost.title, "The connection was lost");
        let young = portal::PortalError { code: 1102, message: "x".into() }.to_string();
        assert!(young.contains("too young"));
        assert_eq!(sign_failure(&young).1.unwrap().title, "Apple won't sign for this Apple ID");
        assert_eq!(livecontainer_certificate_url(&[0xFB, 0xFF], "a b"), "livecontainer://certificate?cert=%2B%2F8%3D&password=a%20b");
    }
}

/// What My Apps › App IDs says about each App ID, (title, note, app),
/// BariStore's way: an app installed under the App ID of another (a reused
/// one) is named as the App ID, "used by" the app; its extensions' App IDs,
/// made under that App ID, are named as the app, "created under" the App ID.
/// A free App ID under another says which. `apps`: (bundle id, name) of the
/// apps on the iPhone.
fn label_app_ids(ids: &[portal::AppId], apps: &[(String, String)], entries: &[install::Installed])
    -> Vec<(String, String, String)>
{
    let holder = |i: &str| apps.iter().filter(|(b, _)| i == b || i.starts_with(&format!("{b}.")))
        .max_by_key(|(b, _)| b.len());
    let app_id_name = |i: &str| ids.iter().find(|a| a.identifier == i).map(|a| a.name.clone());
    let reused = |b: &str, app_name: &str| match entries.iter().find(|e| e.bundle_id == b) {
        Some(e) => !e.original_id.is_empty() && !b.starts_with(&e.original_id),
        None => app_id_name(b).is_some_and(|n| n.to_lowercase() != portal::clean_name(app_name).to_lowercase()),
    };
    ids.iter().map(|a| match holder(&a.identifier) {
        Some((b, n)) if *b == a.identifier => if reused(b, n) {
            (a.name.clone(), format!("used by {n}"), n.clone())
        } else {
            (n.clone(), String::new(), n.clone())
        },
        Some((b, n)) => {
            let note = match reused(b, n).then(|| app_id_name(b)).flatten() {
                Some(parent) => format!("created under the {parent} App ID"),
                None => "extension".into(),
            };
            (n.clone(), note, n.clone())
        }
        None => {
            let parent = ids.iter().filter(|p| a.identifier.starts_with(&format!("{}.", p.identifier)))
                .max_by_key(|p| p.identifier.len());
            (a.name.clone(), parent.map(|p| format!("under {}", p.name)).unwrap_or_default(), String::new())
        }
    }).collect()
}
