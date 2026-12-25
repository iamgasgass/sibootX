//! Direct Connection as the app uses it (device/direct.rs): before Loopback,
//! for this iPhone, wherever a session is opened; its check and its Lockdown
//! file in Tools › Pairing. As the a-Shell build's app.py.

use super::*;
use crate::device::direct;
use crate::pairing::imported::Kind;

const NO_DIRECT: &str = "This build has no Direct Connection.";
/// What to try first where Direct Connection is set up and this iPhone
/// doesn't answer.
const OTHER_NETWORK: &str = "Try the other network first: join Wi-Fi, or turn on Personal Hotspot. Loopback, below, is the backup.";
/// Between two looks for it under a popup.
const LOOK_EVERY: Duration = Duration::from_secs(3);

/// How the Turn on Loopback popup ended.
#[derive(Debug, PartialEq)]
pub(super) enum Loopback {
    /// Its Continue.
    On,
    /// This iPhone answers without a VPN after all.
    Direct,
    Cancelled,
}

impl App {
    /// Whether Direct Connection may be used at all now: for this iPhone
    /// alone, not turned off.
    fn direct_allowed() -> bool {
        direct::enabled() && session::remote().is_none() && (session::override_endpoint().is_none() || direct::mocked())
    }

    /// Notes what Direct Connection said for the page; whether the address
    /// changed.
    pub(super) fn note_direct(&self, at: Option<&str>, why: &str) -> bool {
        let mut i = lock(&self.inner);
        let changed = i.device.direct.as_deref().unwrap_or("") != at.unwrap_or("");
        i.device.direct = at.map(str::to_string);
        i.device.direct_why = why.into();
        changed
    }

    /// This iPhone's address where lockdownd answers without a VPN, for the
    /// page's header and Install tab; "" when it doesn't.
    pub(super) async fn look_direct(&self) -> String {
        if !App::direct_allowed() || direct::record().is_none() {
            self.note_direct(None, "");
            return String::new();
        }
        if let Some(why) = direct::held() {
            self.note_direct(Some(""), &why);
            return String::new();
        }
        let (mut found, mut why) = (String::new(), direct::NO_ADDRESS.to_string());
        let mut silent = None;
        for host in direct::hosts() {
            match direct::look(&host).await {
                Ok(()) => {
                    (found, why) = (host, String::new());
                    break;
                }
                Err(e) => why = direct::no_answer(silent.get_or_insert(e)),
            }
        }
        if self.note_direct(Some(&found), &why) {
            if found.is_empty() {
                logf!("direct: this iPhone doesn't answer at its own address any more");
            } else {
                logf!("direct: this iPhone answers at {found}, without a VPN");
            }
        }
        found
    }

    /// A session through Direct Connection, or None when it isn't there or
    /// doesn't open and Loopback may. `main`: the pairing Loopback would go
    /// with: one that goes nowhere through it (`closed_to_loopback`) gets why
    /// Direct Connection didn't open.
    pub(super) async fn open_direct(&self, main: &PairingRecord) -> Result<Option<Session>, OpenError> {
        if !App::direct_allowed() {
            return Ok(None);
        }
        let alone = closed_to_loopback(main);
        let Some(record) = direct::record() else {
            return if alone && direct::is_refused(main) { Err(OpenError::NotPaired) } else { Ok(None) };
        };
        // Left out for a while only where Loopback can go instead.
        let why = match direct::held().filter(|_| !alone) {
            Some(why) => why,
            None => match self.dial_direct(&record).await {
                Ok(s) => return Ok(Some(s)),
                Err(why) => why,
            },
        };
        match alone {
            true if direct::record().is_none() => Err(OpenError::NotPaired),
            true => Err(OpenError::Failed(why)),
            false => Ok(None),
        }
    }

    /// A session at the first of this iPhone's addresses that opens one, or
    /// why none did.
    async fn dial_direct(&self, record: &PairingRecord) -> Result<Session, String> {
        let at = direct::hosts();
        let name = record.imported.clone().unwrap_or_default();
        if at.is_empty() {
            logf!("direct: no Wi-Fi or Personal Hotspot address");
            self.note_direct(Some(""), direct::NO_ADDRESS);
            return Err(direct::NO_ADDRESS.into());
        }
        let (mut silent, mut failed) = (None, None);
        for host in &at {
            if let Err(why) = direct::look(host).await {
                logf!("direct: {host}: {why}");
                silent.get_or_insert(why);
                continue;
            }
            let way = session::Where::Direct(host.clone(), direct::port());
            let opened = rt::time::timeout(Duration::from_secs(45), Session::open_where(record, &way)).await
                .unwrap_or_else(|_| Err(OpenError::Failed("it stopped answering".into())));
            match opened {
                Ok(s) => {
                    logf!("direct: tunnel open at {host} with the lockdown record of {name}, without a VPN");
                    direct::go_ahead();
                    self.note_direct(Some(host), "");
                    return Ok(s);
                }
                Err(OpenError::NotPaired) => {
                    // Another of its addresses would say the same.
                    logf!("direct: this iPhone doesn't know the lockdown record of {name}; it isn't tried again");
                    direct::refuse(record);
                    let why = direct::unknown_file(&name);
                    self.note_direct(Some(""), &why);
                    return Err(why);
                }
                Err(e) => {
                    logf!("direct: {host} answered, but the tunnel didn't open ({e})");
                    failed.get_or_insert(e.to_string());
                }
            }
        }
        let why = match &failed {
            Some(e) => direct::advice(e),
            None => direct::no_answer(silent.as_deref().unwrap_or("no answer")),
        };
        self.note_direct(Some(""), &why);
        if failed.is_some_and(|e| !direct::is_locked(&e)) {
            direct::hold_off(at, why.clone());
            logf!("direct: left out for {} min at these addresses; Loopback is used meanwhile", direct::HOLD.as_secs() / 60);
        }
        Err(why)
    }

    /// An install's first step: whether this iPhone is reached without a VPN
    /// (its session is kept), so nothing asks for Loopback. Why not when
    /// Loopback couldn't either.
    pub(super) async fn direct_opens(&self) -> Result<bool, OpenError> {
        if !App::direct_allowed() || flow::load_record().is_none() || (direct::record().is_none() && !record_alone()) {
            return Ok(false);
        }
        Ok(self.device_by(true).await?.is_some())
    }

    /// Why this iPhone doesn't answer without a VPN, where it's set up to.
    pub(super) fn direct_silent(&self) -> Option<String> {
        let i = lock(&self.inner);
        (i.device.direct.as_deref() == Some("") && !i.device.direct_why.is_empty()).then(|| i.device.direct_why.clone())
    }

    /// Turn on Loopback, as the install's first step asks for it: WireGuard,
    /// Loopback.conf and siboot X's own server (siboot 2.3.0's popup). Where
    /// Direct Connection is set up, Loopback is the backup (SideInstaller
    /// 2.7.0): the other network is suggested first, and the popup closes
    /// once this iPhone answers there.
    pub(super) async fn loopback_guide(&self) -> Loopback {
        let silent = self.direct_silent();
        let q = if cfg!(target_arch = "wasm32") {
            Question { kind: "guide".into(), title: "Connect LocalDevVPN".into(), button: "Continue".into(),
                       steps: vec!["Open LocalDevVPN and tap Connect.".into(), "Come back and tap Continue.".into()],
                       ..Default::default() }
        } else {
            Question { kind: "guide".into(), button: "Continue".into(), loopback: true,
                       title: if silent.is_some() { "Couldn't connect to this iPhone" } else { "Turn on Loopback" }.into(),
                       message: match &silent {
                           Some(why) => format!("{why} {OTHER_NETWORK}"),
                           None => LOOPBACK_WHY.into(),
                       },
                       steps: LOOPBACK_STEPS.iter().map(|s| s.to_string()).collect(),
                       notes: LOOPBACK_NOTES.iter().map(|s| s.to_string()).collect(), ..Default::default() }
        };
        logf!("device: {}", if silent.is_some() { "this iPhone doesn't answer without a VPN, and Loopback isn't on" }
                            else { "Loopback isn't on; showing how to turn it on" });
        let mut asked = std::pin::pin!(self.ask(q));
        loop {
            if let Ok(answer) = rt::time::timeout(LOOK_EVERY, asked.as_mut()).await {
                return if answer == Some(json!(true)) { Loopback::On } else { Loopback::Cancelled };
            }
            if silent.is_some() && !self.look_direct().await.is_empty() {
                let mut i = lock(&self.inner);
                if let Some(q) = i.question.take() {
                    i.answers.remove(&q.id);
                }
                return Loopback::Direct;
            }
        }
    }

    /// Whether to wait for this iPhone to answer, when only Direct Connection
    /// reaches it: not without a page, nor when it answered and didn't open.
    async fn worth_waiting(&self) -> bool {
        self.can_ask() && self.look_direct().await.is_empty() && direct::held().is_none()
    }

    /// `direct_opens` for an install: where only Direct Connection reaches
    /// this iPhone and it has no address that answers, how to give it one
    /// comes first, once.
    pub(super) async fn direct_first(&self) -> Result<bool, (String, Option<Guide>)> {
        let mut waited = false;
        loop {
            match self.direct_opens().await {
                Ok(up) => return Ok(up),
                Err(OpenError::NotPaired) => return Ok(true), // another pairing file is asked for at step 2
                Err(e) if waited || !self.worth_waiting().await => return Err((e.to_string(), Some(direct_guide()))),
                Err(e) => {
                    waited = true;
                    self.set_step("network", StepState::Waiting);
                    self.wait_for_direct(&e.to_string()).await.map_err(|e| (e, None))?;
                    self.set_step("network", StepState::Active);
                }
            }
        }
    }

    /// How to give this iPhone an address that answers, until it does.
    async fn wait_for_direct(&self, why: &str) -> Result<(), String> {
        logf!("device: {why}");
        let q = Question { title: "Couldn't connect to this iPhone".into(), message: why.into(),
                           steps: direct_guide().steps.into_iter().take(2).collect(), ..Default::default() };
        self.hold(q, || async {
            rt::time::sleep(Duration::from_millis(600)).await;
            self.look_direct().await.is_empty().then(|| "Waiting for this iPhone to answer…".to_string())
        }).await
    }

    /// The connection went away (Wi-Fi left, the VPN turned off): what to
    /// turn on, until this iPhone answers again.
    async fn wait_for_route(&self, why: &str) -> Result<(), String> {
        logf!("device: waiting for the connection: {why}");
        let mut guide = route_guide(why);
        guide.steps.pop(); // "Tap Install again."
        let q = Question { title: guide.title, steps: guide.steps, waiting: Some(why.into()), ..Default::default() };
        let looked = std::cell::Cell::new(None::<std::time::Instant>);
        let said = std::cell::RefCell::new(why.to_string());
        self.hold(q, || async {
            if looked.get().is_none_or(|at| at.elapsed() >= LOOK_EVERY) {
                if !self.look_direct().await.is_empty() {
                    return None;
                }
                let route = session::route_selected(false).await;
                self.note_route(&route);
                looked.set(Some(std::time::Instant::now()));
                match route {
                    Ok(()) | Err(session::MOBILE_DATA) => return None,
                    Err(now) => *said.borrow_mut() = now.to_string(),
                }
            }
            Some(said.borrow().clone())
        }).await
    }

    /// Settings › Backup connection › Pause to switch VPNs (SideInstaller
    /// 2.7.0): iOS runs one VPN at a time, so where Apple is only reached
    /// through another, the install waits here while the user turns it on in
    /// Loopback's place. Nothing to switch with Direct Connection, for
    /// another iPhone, or when nothing comes from the internet (`online`).
    /// Whether it paused.
    pub(super) async fn switch_vpn(&self, session: &Session, online: bool) -> Result<bool, String> {
        if !online || !self.can_ask() || state::settings()["pause_vpn"] != json!(true) || session::remote().is_some()
            || !session.direct.is_empty() {
            return Ok(false);
        }
        self.pause_for_vpn().await.map(|()| true)
    }

    async fn pause_for_vpn(&self) -> Result<(), String> {
        self.set_step("signin", StepState::Waiting);
        logf!("install: paused to switch VPNs");
        let q = Question { kind: "guide".into(), title: "Switch to your VPN".into(), button: "Continue".into(),
                           steps: vec!["Turn on the VPN that reaches Apple. iOS turns Loopback off by itself.".into(),
                                       "Come back here and tap Continue.".into()],
                           notes: vec!["siboot X signs in, downloads and signs, then asks for Loopback again.".into()],
                           ..Default::default() };
        if self.ask(q).await == Some(json!(true)) { Ok(()) } else { Err("Install cancelled.".into()) }
    }

    /// Before the app goes over, once it's signed: the session kept while it
    /// answers, else a new one. A connection that went away meanwhile is
    /// waited for, not the end of the install. `away`: the VPN was switched,
    /// so its tunnel is gone.
    pub(super) async fn still_there(&self, away: bool) -> Result<(), String> {
        if away {
            *self.session.lock().await = None;
        }
        let mut waited = false;
        loop {
            let e = match self.device().await {
                Ok(_) => return Ok(()),
                Err(OpenError::NotPaired) => return Err(not_paired()),
                Err(e) => e,
            };
            let alone = record_alone();
            let worth = if alone { self.worth_waiting().await } else { self.can_ask() && matches!(e, OpenError::NoVpn(_)) };
            if waited || !worth {
                return Err(format!("The connection to this iPhone was lost ({e}). Try again."));
            }
            waited = true;
            self.set_step("install", StepState::Waiting);
            if alone {
                self.wait_for_direct(&e.to_string()).await?;
            } else {
                self.wait_for_route(&e.to_string()).await?;
            }
            self.set_step("install", StepState::Active);
        }
    }

    /// Tools › Pairing › Direct Connection › Check: a tunnel of its own with
    /// the Lockdown file, closed again.
    pub async fn check_direct(&self) -> Result<String, String> {
        if !direct::SUPPORTED {
            return Err(NO_DIRECT.into());
        }
        if session::remote().is_some() {
            return Err(direct::THIS_IPHONE.into());
        }
        let Some(record) = direct::record() else {
            let mut said = Vec::new();
            for host in direct::hosts() {
                let why = direct::look(&host).await.err();
                logf!("direct: check: {host} {}", why.as_deref().unwrap_or("answers"));
                said.push(why);
            }
            return Err(match said.first() {
                None => direct::NO_ADDRESS.into(),
                Some(_) if said.contains(&None) => direct::NEEDS_FILE.into(),
                Some(why) => direct::no_answer(why.as_deref().unwrap_or_default()),
            });
        };
        direct::go_ahead();
        self.status("Opening Direct Connection");
        let s = self.dial_direct(&record).await?;
        Ok(direct::works(record.imported.as_deref().unwrap_or_default(), &s.direct))
    }

    /// Tools › Pairing › Direct Connection › Import Lockdown pairing file: the
    /// file must hold a lockdown record, and the pairing in use stays whatever
    /// the iOS; without one, the file is this iPhone's pairing too.
    pub fn import_lockdown(&self, data_b64: &str, name: &str) -> Result<(PairingRecord, String), String> {
        if !direct::SUPPORTED {
            return Err(NO_DIRECT.into());
        }
        self.import_file(data_b64, name, true)
    }

    /// Tools › Pairing › Remove Lockdown file: Direct Connection has no file
    /// until another one is imported. The pairing in use stays, unless that
    /// file is all there is of it.
    pub async fn forget_direct(&self) {
        let main = flow::load_record_for("");
        if main.as_ref().is_some_and(|m| m.host.is_none()) {
            if session::remote().is_none() {
                self.forget_pairing().await;
            } else {
                flow::forget();
            }
            return;
        }
        direct::clear();
        if let Some(m) = main.filter(|m| m.lockdown.is_some()) {
            direct::refuse(&m); // the imported file holds one too
        }
        {
            let mut kept = self.session.lock().await;
            if kept.as_ref().is_some_and(|s| !s.direct.is_empty()) {
                *kept = None;
            }
        }
        self.note_direct(None, "");
        logf!("direct: its Lockdown file is removed");
    }
}

/// Keeps an imported file's lockdown record for Direct Connection; whether it
/// did. One that can't be used is refused, unless the file holds a
/// RemotePairing record too and it isn't `needed`.
pub(super) fn keep_for_direct(data: &[u8], name: &str, k: &Kind, needed: bool) -> Result<bool, String> {
    match direct::keep(data, name) {
        Ok(kept) => Ok(kept),
        Err(direct::KeepError::Unusable(e)) => {
            logf!("direct: the lockdown record of {name} can't be used ({e})");
            if k.remote && !needed { Ok(false) } else { Err(format!("{name} can't be used: {e}. Save it again with idevice_pair.")) }
        }
        Err(direct::KeepError::Disk(e)) => Err(format!("The pairing file couldn't be saved: {e}")),
    }
}

/// What `direct_view` reads from the files, as they were (`stamp`): the page
/// asks every 0.6 s while a task runs, and iSH is slow at reading keys.
struct Seen {
    stamp: Vec<Option<(std::time::SystemTime, u64)>>,
    file: String,
    /// The pairing in use holds a lockdown record alone.
    bare: bool,
}

/// Direct Connection as the page shows it; Null in a build without it.
/// `alone`: the pairing in use goes nowhere through Loopback.
pub(super) fn direct_view() -> Json {
    if !direct::SUPPORTED {
        return Json::Null;
    }
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let stamp: Vec<_> = direct::FILES.into_iter().map(state::path)
        .chain([imported::path(), imported::name_path(), flow::record_path_for("")])
        .map(|p| std::fs::metadata(p).ok().and_then(|m| Some((m.modified().ok()?, m.len())))).collect();
    let mut seen = lock(&SEEN);
    if seen.as_ref().is_none_or(|s| s.stamp != stamp) {
        *seen = Some(Seen { stamp, file: direct::record().and_then(|r| r.imported).unwrap_or_default(),
                            bare: flow::load_record_for("").is_some_and(|r| r.host.is_none()) });
    }
    let (file, bare) = seen.as_ref().map(|s| (s.file.clone(), s.bare)).unwrap_or_default();
    drop(seen);
    json!({"on": direct::enabled(), "held": !file.is_empty() && direct::held().is_some(), "file": file,
           "alone": bare && crate::ios::version().is_some() && !flow::lockdown_works()})
}

#[cfg(all(test, feature = "ish"))]
mod tests {
    use super::*;
    use crate::device::lockdown::tests::{certs, record as lock_record, start, Behaviour, Certs};
    use crate::pairing::record::{plist_xml, HostIdentity};
    use base64::Engine;

    const UDID: &str = "00008101-000A1B2C3D4E5F60";

    fn b64(d: &Dictionary) -> String {
        base64::engine::general_purpose::STANDARD.encode(plist_xml(d))
    }

    fn lockdown_file(c: &Certs) -> Dictionary {
        let mut d = lock_record(c, "HOST-1");
        d.insert("UDID".into(), Value::String(UDID.into()));
        d
    }

    fn remote_file() -> Dictionary {
        HostIdentity::generate().base_dict()
    }

    /// An iPhone on iOS 27.0 (and the home, which serializes these tests);
    /// everything back as it was once dropped.
    struct Home(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>, #[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Home {
        fn new() -> Home {
            let home = state::test_home();
            crate::devices::tests::clean();
            flow::forget();
            std::env::set_var("SIBOOTX_IOS", "27.0");
            // lockdown.rs' tests count the heartbeats running.
            Home(home, crate::device::lockdown::tests::HEARTBEATS.lock().unwrap_or_else(|e| e.into_inner()))
        }

        /// A stand-in lockdownd at this iPhone's own address, which knows `host_id`.
        fn answers(&self, c: &Certs, host_id: &str, opens: bool) {
            let (port, _) = start(c, Behaviour { host_id: host_id.into(), hang_up: false, cdtunnel: opens.then(|| json!({
                "clientParameters": {"address": "fd00::2", "mtu": 1280}, "serverAddress": "fd00::1", "serverRSDPort": 58783,
                "type": "serverHandshakeResponse"})) });
            std::env::set_var("SIBOOTX_DIRECT", format!("127.0.0.1:{port}"));
        }

        /// Paired with itself in Settings.
        fn own_pairing(&self) -> String {
            let host = HostIdentity::generate();
            let id = host.identifier.clone();
            let peer = crate::pairing::record::Peer { udid: UDID.into(), name: "Mine".into(), ..Default::default() };
            state::write_private(&flow::record_path_for(""), &PairingRecord::new(host, peer).to_xml()).unwrap();
            id
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            flow::forget();
            std::env::remove_var("SIBOOTX_IOS");
            std::env::remove_var("SIBOOTX_DIRECT");
            *direct::FAKE_HOSTS.lock().unwrap_or_else(|e| e.into_inner()) = None;
            state::save_settings(&json!({"direct_connection": true}));
        }
    }

    fn main_id() -> String {
        flow::load_record_for("").and_then(|r| r.host).map(|h| h.identifier).unwrap_or_default()
    }

    #[test]
    fn the_lockdown_file_is_kept_next_to_the_pairing_in_use() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        let own = home.own_pairing();
        let app = App::new();
        let (_, said) = app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
        assert!(said.contains("for Direct Connection"), "{said}");
        assert_eq!(main_id(), own, "the pairing in use stays");
        let r = direct::record().unwrap();
        assert!(r.host.is_none() && r.lockdown.is_some() && r.imported.as_deref() == Some("lock.plist") && r.peer.udid == UDID);
        assert_eq!(app.snapshot()["direct"], json!({"on": true, "file": "lock.plist", "held": false, "alone": false}));
        rt::block_on(app.forget_direct());
        assert!(direct::record().is_none());
        assert_eq!(app.snapshot()["direct"]["file"], "");
        assert_eq!(main_id(), own);
        // A file that holds both: its lockdown record isn't used any more once removed.
        let mut both = lockdown_file(&c);
        both.extend(remote_file());
        let (_, said) = app.import_pairing(&b64(&both), "both.plist").unwrap();
        assert!(said.contains("Its lockdown record opens Direct Connection"), "{said}");
        assert_eq!(direct::record().unwrap().imported.as_deref(), Some("both.plist"));
        assert!(!direct::record().unwrap().lockdown.unwrap().contains_key("private_key"));
        rt::block_on(app.forget_direct());
        assert!(direct::record().is_none() && imported::name().as_deref() == Some("both.plist"));
    }

    /// Import Lockdown pairing file: a lockdown record or nothing, and the
    /// pairing in use stays, whatever the iOS.
    #[test]
    fn its_own_import() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        let own = home.own_pairing();
        let app = App::new();
        assert_eq!(app.import_lockdown(&b64(&remote_file()), "rp.plist").err(), Some(direct::not_lockdown("rp.plist")));
        assert!(app.import_lockdown(&b64(&Dictionary::new()), "x.plist").err().unwrap().contains("isn't a pairing file"));
        assert!(direct::record().is_none());
        let mut both = lockdown_file(&c);
        both.extend(remote_file());
        for ios in ["18.5", "27.0"] {
            std::env::set_var("SIBOOTX_IOS", ios);
            for d in [&lockdown_file(&c), &both] {
                let (_, said) = app.import_lockdown(&b64(d), "lock.plist").unwrap();
                assert!(said.contains("for Direct Connection"), "{said}");
                assert_eq!(main_id(), own, "the pairing in use stays");
                assert_eq!(direct::record().unwrap().imported.as_deref(), Some("lock.plist"));
                direct::clear();
            }
        }
        // Keys that can't be used: refused, with a RemotePairing record beside them too.
        both.insert("HostPrivateKey".into(), Value::Data(b"nope".to_vec()));
        assert!(app.import_lockdown(&b64(&both), "bad.plist").err().unwrap().contains("bad.plist can't be used"));
        assert_eq!(main_id(), own);
        crate::devices::tests::paired("00008110-OTHER", "192.168.1.9", "ID-O", "Other");
        devices::select("00008110-OTHER").unwrap();
        assert_eq!(app.import_lockdown(&b64(&lockdown_file(&c)), "lock.plist").err().as_deref(), Some(direct::THIS_IPHONE));
        crate::devices::tests::clean();
        // Without a pairing, it's this iPhone's pairing too.
        flow::forget();
        app.import_lockdown(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
        assert_eq!((imported::name().as_deref(), direct::record().is_some()), (Some("lock.plist"), true));
    }

    #[test]
    fn the_only_pairing_is_both_until_a_remote_file_comes() {
        let Some(c) = certs() else { return };
        let _home = Home::new();
        let app = App::new();
        let (_, said) = app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
        assert!(said.contains("without a VPN"), "{said}");
        assert_eq!((imported::name().as_deref(), record_alone()), (Some("lock.plist"), true));
        assert_eq!(app.snapshot()["direct"]["alone"], true);
        let (_, said) = app.import_pairing(&b64(&remote_file()), "rp.plist").unwrap();
        assert!(said.contains("keeps its Lockdown file, lock.plist"), "{said}");
        assert_eq!((imported::name().as_deref(), record_alone()), (Some("rp.plist"), false));
        assert_eq!(app.snapshot()["direct"], json!({"on": true, "file": "lock.plist", "held": false, "alone": false}));
        // A file imported before there was a Direct Connection is kept when it's replaced.
        flow::forget();
        assert!(direct::record().is_none());
        flow::import_file(&plist_xml(&lockdown_file(&c)), "old.plist").unwrap();
        flow::import_file(&plist_xml(&remote_file()), "rp.plist").unwrap();
        assert_eq!(direct::record().unwrap().imported.as_deref(), Some("old.plist"));
        // Keys that can't be used are refused at the import.
        let mut bad = lockdown_file(&c);
        bad.insert("HostPrivateKey".into(), Value::Data(b"nope".to_vec()));
        assert!(app.import_pairing(&b64(&bad), "bad.plist").err().unwrap().contains("bad.plist can't be used"));
    }

    #[test]
    fn a_session_opens_at_this_iphones_own_address() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", true);
        home.own_pairing();
        let app = App::new();
        rt::block_on(async {
            assert_eq!(app.check_direct().await.err().as_deref(), Some(direct::NEEDS_FILE));
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert_eq!(app.look_direct().await, "127.0.0.1");
            assert_eq!(lock(&app.inner).device.direct.as_deref(), Some("127.0.0.1"));
            assert!(app.direct_opens().await.unwrap(), "an install doesn't ask for Loopback");
            let s = app.session.lock().await.clone().unwrap();
            assert_eq!((s.direct.as_str(), s.on_lockdown), ("127.0.0.1", true));
            drop(s);
            assert_eq!(app.check_direct().await.unwrap(), direct::works("lock.plist", "127.0.0.1"));
            // Turned off: not tried.
            state::save_settings(&json!({"direct_connection": false}));
            assert!(!app.direct_opens().await.unwrap());
            assert_eq!(app.look_direct().await, "");
            assert_eq!(lock(&app.inner).device.direct, None);
            state::save_settings(&json!({"direct_connection": true}));
            // Another iPhone: never.
            crate::devices::tests::paired("00008110-OTHER", "192.168.1.9", "ID-O", "Other");
            devices::select("00008110-OTHER").unwrap();
            let main = flow::load_record_for("").unwrap();
            assert!(app.open_direct(&main).await.unwrap().is_none());
            assert!(app.check_direct().await.is_err());
            crate::devices::tests::clean();
        });
    }

    #[test]
    fn one_that_does_not_open_is_left_out_for_a_while() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", false); // CoreDeviceProxy hangs up
        home.own_pairing();
        let app = App::new();
        rt::block_on(async {
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert!(!app.device_by(true).await.unwrap().is_some());
            assert!(direct::held().unwrap().contains("the connection didn't open"), "{:?}", direct::held());
            assert_eq!(app.snapshot()["direct"]["held"], true);
            assert_eq!(app.look_direct().await, "");
            assert!(!lock(&app.inner).device.direct_why.is_empty());
            // A check tries it again, and another network.
            home.answers(&c, "HOST-1", true);
            assert!(app.check_direct().await.is_ok());
            assert!(direct::held().is_none());
        });
    }

    #[test]
    fn alone_it_says_why_rather_than_ask_for_loopback() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "ANOTHER", true);
        let app = App::new();
        rt::block_on(async {
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            *direct::FAKE_HOSTS.lock().unwrap() = Some(Vec::new());
            assert!(matches!(app.direct_opens().await, Err(OpenError::Failed(w)) if w == direct::NO_ADDRESS));
            *direct::FAKE_HOSTS.lock().unwrap() = None;
            assert!(matches!(app.direct_opens().await, Err(OpenError::NotPaired)), "a file this iPhone doesn't know");
            assert!(lock(&app.inner).device.direct_why.contains("doesn't know the Lockdown file lock.plist"));
            assert!(direct::record().is_none(), "not tried again");
            assert!(matches!(app.direct_opens().await, Err(OpenError::NotPaired)));
            // Picked again: tried again.
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert!(direct::record().is_some());
            // Where iOS allows lockdown through Loopback, Loopback is next.
            std::env::set_var("SIBOOTX_IOS", "18.5");
            assert!(!app.direct_opens().await.unwrap());
        });
    }

    #[test]
    fn alone_it_is_tried_every_time() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", false); // CoreDeviceProxy hangs up
        let app = App::new();
        rt::block_on(async {
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert!(matches!(app.direct_opens().await, Err(OpenError::Failed(_))));
            assert!(direct::held().is_some());
            home.answers(&c, "HOST-1", true);
            assert!(app.direct_opens().await.unwrap(), "nothing else could open: no wait");
        });
    }

    #[test]
    fn nobody_there_leaves_it_to_loopback() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.own_pairing();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::env::set_var("SIBOOTX_DIRECT", format!("127.0.0.1:{free}"));
        let app = App::new();
        rt::block_on(async {
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert!(!app.direct_opens().await.unwrap());
            assert!(direct::held().is_none(), "looked for again the next time");
            let why = lock(&app.inner).device.direct_why.clone();
            assert!(why.contains("refused the connection") && !why.contains("ffff"), "{why}");
        });
    }

    /// Waits (up to 5 s) for the popup titled `title`.
    async fn shown(app: &App, title: &str) -> Question {
        for _ in 0..250 {
            if let Some(q) = lock(&app.inner).question.clone().filter(|q| q.title == title) {
                return q;
            }
            rt::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no popup {title:?}, but {:?}", lock(&app.inner).question.as_ref().map(|q| q.title.clone()));
    }

    const LOST: &str = "Couldn't connect to this iPhone";

    #[test]
    fn loopback_is_the_backup_and_its_popup_closes_once_this_iphone_answers() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", true);
        home.own_pairing();
        let app = App::new();
        rt::block_on(async {
            // Not set up: Loopback alone.
            let me = app.clone();
            let popup = rt::spawn(async move { me.loopback_guide().await });
            let q = shown(&app, "Turn on Loopback").await;
            assert!(q.loopback && q.message == LOOPBACK_WHY);
            app.answer(q.id, Some(json!(true)));
            assert_eq!(popup.await.unwrap(), Loopback::On);
            // Set up, with no address: the other network first.
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            *direct::FAKE_HOSTS.lock().unwrap() = Some(Vec::new());
            assert_eq!(app.look_direct().await, "");
            let me = app.clone();
            let popup = rt::spawn(async move { me.loopback_guide().await });
            let q = shown(&app, LOST).await;
            assert!(q.message.starts_with(&format!("{} Try the other network first", direct::NO_ADDRESS)), "{}", q.message);
            *direct::FAKE_HOSTS.lock().unwrap() = None;
            assert_eq!(popup.await.unwrap(), Loopback::Direct);
            assert!(lock(&app.inner).question.is_none() && lock(&app.inner).answers.is_empty());
        });
    }

    #[test]
    fn alone_without_an_address_it_waits_for_one_once() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", true);
        let app = App::new();
        rt::block_on(async {
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            *direct::FAKE_HOSTS.lock().unwrap() = Some(Vec::new());
            app.mobile_begin("Install", false, "Install cancelled.");
            let me = app.clone();
            let first = rt::spawn(async move { me.direct_first().await.map_err(|(e, _)| e) });
            let q = shown(&app, LOST).await;
            assert_eq!((q.message.as_str(), q.steps.len()), (direct::NO_ADDRESS, 2));
            *direct::FAKE_HOSTS.lock().unwrap() = None;
            assert_eq!(first.await.unwrap(), Ok(true));
            assert!(lock(&app.inner).question.is_none());
            // The app is signed, and the connection went meanwhile.
            *app.session.lock().await = None;
            *direct::FAKE_HOSTS.lock().unwrap() = Some(Vec::new());
            let me = app.clone();
            let again = rt::spawn(async move { me.still_there(false).await });
            shown(&app, LOST).await;
            *direct::FAKE_HOSTS.lock().unwrap() = None;
            assert_eq!(again.await.unwrap(), Ok(()));
            // It answers and doesn't open: said at once.
            *app.session.lock().await = None;
            home.answers(&c, "HOST-1", false);
            let (why, guide) = app.direct_first().await.unwrap_err();
            assert!(why.contains("the connection didn't open") && guide.is_some(), "{why}");
            assert!(app.still_there(false).await.unwrap_err().starts_with("The connection to this iPhone was lost ("));
            // No page to show a popup on.
            *direct::FAKE_HOSTS.lock().unwrap() = Some(Vec::new());
            app.set_headless();
            assert_eq!(app.direct_first().await.unwrap_err().0, direct::NO_ADDRESS);
        });
    }

    #[test]
    fn an_install_pauses_to_switch_vpns() {
        let _home = Home::new();
        let app = App::new();
        rt::block_on(async {
            for go in [true, false] {
                let me = app.clone();
                let paused = rt::spawn(async move { me.pause_for_vpn().await });
                let q = shown(&app, "Switch to your VPN").await;
                app.answer(q.id, go.then(|| json!(true)));
                assert_eq!(paused.await.unwrap(), if go { Ok(()) } else { Err("Install cancelled.".to_string()) });
            }
        });
    }
}
