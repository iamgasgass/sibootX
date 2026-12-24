//! Direct Connection as the app uses it (device/direct.rs): before Loopback,
//! for this iPhone, wherever a session is opened; its check and its Lockdown
//! file in Tools › Pairing. As the a-Shell build's app.py.

use super::*;
use crate::device::direct;
use crate::pairing::imported::Kind;

const NO_DIRECT: &str = "This build has no Direct Connection.";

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
    struct Home(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Home {
        fn new() -> Home {
            let home = state::test_home();
            crate::devices::tests::clean();
            flow::forget();
            std::env::set_var("SIBOOTX_IOS", "27.0");
            Home(home)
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
}
