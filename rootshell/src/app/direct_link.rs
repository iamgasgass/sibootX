//! Direct Connection as the app uses it (device/direct.rs): before Loopback,
//! for this iPhone, wherever a session is opened; its check and its Lockdown
//! file in Tools › Pairing. As the a-Shell build's app.py.

use super::*;
use crate::device::{direct, direct_remote::{self, Outcome}, remote_record};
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

    /// Whether a file opens Direct Connection: a lockdown record, or the
    /// RemotePairing one in use once a check opened it (direct_remote.rs).
    fn direct_set_up() -> bool {
        direct::record().is_some() || App::pairing_opens()
    }

    fn pairing_opens() -> bool {
        flow::load_record_for("").is_some_and(|r| direct_remote::opens(&r))
    }

    /// This iPhone's address where it answers without a VPN (lockdownd, or its
    /// pairing service), for the page's header and Install tab; "" when it
    /// doesn't.
    pub(super) async fn look_direct(&self) -> String {
        if !App::direct_allowed() || !App::direct_set_up() {
            self.note_direct(None, "");
            return String::new();
        }
        if let Some(why) = direct::held() {
            self.note_direct(Some(""), &why);
            return String::new();
        }
        let (mut found, mut why) = (String::new(), direct::NO_ADDRESS.to_string());
        let mut silent = None;
        let (pairing, lockdownd) = (App::pairing_opens(), direct::record().is_some());
        for host in direct::hosts() {
            let answers = if pairing && direct_remote::find(&host, Default::default()).await.is_ok() {
                Ok(())
            } else if lockdownd {
                direct::look(&host).await
            } else {
                Err("no answer".into())
            };
            match answers {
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
        let mut stopped = None;
        if direct_remote::opens(main) && direct::held().is_none() {
            match self.dial_pairing(main, &direct::hosts(), None).await {
                Ok(s) => return Ok(Some(s)),
                Err(outcome) => stopped = Some(outcome).filter(Outcome::stopped),
            }
        }
        let opened = self.open_lockdown(main).await;
        if let Some(outcome) = stopped {
            // Its service answered, and a tunnel a check had opened didn't open.
            if matches!(opened, Ok(Some(_))) {
                logf!("direct: the Remote pairing file is left out until a check opens with it again");
                direct_remote::forget();
            } else if direct::held().is_none() {
                // Nor anything else: no action stops at it again for a while.
                if direct::record().is_none() {
                    self.note_direct(Some(""), &outcome.note());
                }
                direct::hold_off(direct::hosts(), outcome.note());
            }
        }
        opened
    }

    /// A session with the RemotePairing record, at the first of this iPhone's
    /// addresses `at` that opens one; without one, how far the one that got
    /// furthest went (direct_remote.rs). `search`: a check's, which looks for
    /// the service's port too.
    async fn dial_pairing(&self, record: &PairingRecord, at: &[String], search: Option<&dyn Fn(u32)>) -> Result<Session, Outcome> {
        let mut best = Outcome::NotReached;
        for (n, host) in at.iter().enumerate() {
            let outcome = match direct_remote::find(host, direct_remote::Look { search, searched: n > 0, follow: true }).await {
                Err(session::Said::HungUp) => Outcome::TurnedAway,
                Err(_) => Outcome::NotReached,
                Ok(port) => {
                    let way = session::Where::DirectPairing(host.clone(), port);
                    let opened = rt::time::timeout(Duration::from_secs(45), Session::open_where(record, &way)).await
                        .unwrap_or_else(|_| Err(OpenError::Failed("no answer in 45 s".into())));
                    match opened {
                        Ok(s) => {
                            logf!("direct: tunnel open at {host} with the Remote pairing file, without a VPN");
                            direct::go_ahead();
                            self.note_direct(Some(host), "");
                            return Ok(s);
                        }
                        Err(e) => Outcome::of(&e),
                    }
                }
            };
            logf!("direct: the Remote pairing file at {host}: {outcome}");
            if outcome.further(&best) {
                best = outcome;
            }
        }
        Err(best)
    }

    /// `open_direct` with the Lockdown file.
    async fn open_lockdown(&self, main: &PairingRecord) -> Result<Option<Session>, OpenError> {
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
        if !App::direct_allowed() || flow::load_record().is_none() || (!App::direct_set_up() && !record_alone()) {
            return Ok(false);
        }
        Ok(self.device_by(true).await?.is_some())
    }

    /// Why this iPhone doesn't answer without a VPN, where it's set up to.
    pub(super) fn direct_silent(&self) -> Option<String> {
        let i = lock(&self.inner);
        (i.device.direct.as_deref() == Some("") && !i.device.direct_why.is_empty()).then(|| i.device.direct_why.clone())
    }

    /// `e`, where Loopback isn't on and Direct Connection is set up: what
    /// brings that back comes first, Loopback is only the backup.
    pub(super) fn name_other_network(&self, e: OpenError) -> OpenError {
        match (&e, self.direct_silent()) {
            (OpenError::NoVpn(why), Some(silent)) if why == session::NO_VPN && silent == direct::NO_ADDRESS =>
                OpenError::NoVpn(format!("{silent} Or turn on Loopback, the backup.")),
            (OpenError::NoVpn(why), Some(silent)) if why == session::NO_VPN =>
                OpenError::NoVpn(format!("{silent} Join Wi-Fi, or, on mobile data, turn on Personal Hotspot with Wi-Fi left on. \
                                          Or turn on Loopback, the backup.")),
            _ => e,
        }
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
    /// each file there is, closed again: the RemotePairing one siboot X made
    /// with Settings, and the Lockdown file. The first is used from then on if
    /// it opened, and left out if it didn't; how far it got is said whatever
    /// the other did.
    pub async fn check_direct(&self) -> Result<String, String> {
        if !direct::SUPPORTED {
            return Err(NO_DIRECT.into());
        }
        if session::remote().is_some() {
            return Err(direct::THIS_IPHONE.into());
        }
        let (mut opened, mut note) = (None, None);
        if let Some(main) = flow::load_record_for("").filter(|r| r.host.is_some()) {
            let at = direct::hosts();
            if at.is_empty() {
                return Err(direct::NO_ADDRESS.into());
            }
            self.status("Trying the Remote pairing file");
            let search = |pct| self.progress(format!("Looking for this iPhone's pairing service ({pct}%)."), pct);
            match self.dial_pairing(&main, &at, Some(&search)).await {
                Ok(s) => {
                    direct_remote::remember(&main);
                    (opened, note) = (Some(s.direct.clone()), Some(direct_remote::OPENED.to_string()));
                }
                Err(outcome) => {
                    if outcome.stopped() {
                        direct_remote::forget();
                    }
                    note = Some(outcome.note());
                }
            }
        }
        let file = direct::record().is_some();
        let said = self.check_lockdown().await;
        let with_note = |said: String| match &note {
            Some(note) => format!("{said} {note}"),
            None => said,
        };
        match (said, opened) {
            (Ok(said), _) => Ok(with_note(said)),
            (Err(why), None) => Err(with_note(why)),
            (Err(why), Some(host)) => {
                // The Lockdown file's trouble doesn't keep the other one out.
                direct::go_ahead();
                self.note_direct(Some(&host), "");
                let works = direct_remote::works(&host);
                Ok(if file { format!("{works} The Lockdown file didn't: {why}") } else { works })
            }
        }
    }

    /// `check_direct` with the Lockdown file.
    async fn check_lockdown(&self) -> Result<String, String> {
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

    /// The pairing handed to apps. One that holds a lockdown record alone gets
    /// a RemotePairing one beside it where it can be made: from iOS 26.4 on
    /// apps connect with that kind only.
    pub(super) async fn with_remote_record(&self, session: &Session, record: PairingRecord) -> PairingRecord {
        if !direct::SUPPORTED || !closed_to_loopback(&record) || !session.on_lockdown || session::remote().is_some() {
            return record;
        }
        match self.add_remote_record(session).await {
            Ok(Some(both)) => both,
            Ok(None) => record,
            Err(why) => {
                logf!("direct: no Remote pairing record could be made ({why})");
                self.status("Handing over the pairing");
                record
            }
        }
    }

    /// This iPhone's pairing file, which holds a lockdown record alone, with a
    /// RemotePairing record made beside it over `session` (remote_record.rs):
    /// it's the pairing siboot X uses from then on, through Loopback too. A
    /// RemotePairing record there already, siboot X's own pairing first of all,
    /// is never replaced.
    async fn add_remote_record(&self, session: &Session) -> Result<Option<PairingRecord>, String> {
        self.status("Asking this iPhone for a Remote pairing record");
        let made = rt::time::timeout(Duration::from_secs(60), remote_record::make(session)).await
            .map_err(|_| "this iPhone didn't answer".to_string())??;
        self.keep_beside(made)
    }

    fn keep_beside(&self, made: PairingRecord) -> Result<Option<PairingRecord>, String> {
        let Some(main) = flow::load_record_for("") else { return Ok(None) }; // forgotten meanwhile
        let (None, Some(mut both), Some(host)) = (&main.host, main.raw.as_deref().and_then(imported::parse), &made.host) else {
            return Ok(Some(main)); // paired meanwhile
        };
        both.extend(host.base_dict());
        if !made.peer.udid.is_empty() && both.get("UDID").and_then(Value::as_string).is_none_or(str::is_empty) {
            both.insert("UDID".into(), Value::String(made.peer.udid.clone()));
        }
        imported::save(&crate::pairing::record::plist_xml(&both), main.imported.as_deref().unwrap_or_default())?;
        logf!("direct: the pairing file holds both records now");
        Ok(flow::load_record_for(""))
    }

    /// Tools › Pairing › Direct Connection › Make a Remote pairing record:
    /// `add_remote_record` by hand.
    pub async fn make_remote(&self) -> Result<String, String> {
        if !direct::SUPPORTED {
            return Err(NO_DIRECT.into());
        }
        if session::remote().is_some() {
            return Err(direct::THIS_IPHONE.into());
        }
        let main = flow::load_record_for("").ok_or(direct::NEEDS_FILE)?;
        if main.host.is_some() {
            return Err(direct_remote::HAS_ONE.into());
        }
        let s = self.device_for_tool().await?;
        match self.add_remote_record(&s).await {
            Ok(Some(r)) if r.host.is_some() => Ok(direct_remote::MADE.into()),
            Ok(_) => Err("The pairing file was removed meanwhile.".into()),
            Err(why) => Err(format!("This iPhone made no Remote pairing record ({why}). The Lockdown file works as before.")),
        }
    }

    /// Tools › Pairing › Direct Connection › Import Lockdown pairing file: the
    /// file must hold a lockdown record, and the pairing in use stays whatever
    /// the iOS; without one, the file is this iPhone's pairing too. A remote
    /// pairing file is taken there only where there's none yet.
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
    /// It has a RemotePairing record, which a check tries too; and one opened
    /// with it.
    pairing: (bool, bool),
}

/// Direct Connection as the page shows it; Null in a build without it.
/// `alone`: the pairing in use goes nowhere through Loopback.
pub(super) fn direct_view() -> Json {
    if !direct::SUPPORTED {
        return Json::Null;
    }
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let stamp: Vec<_> = direct::FILES.into_iter().chain([direct_remote::FILES[0]]).map(state::path)
        .chain([imported::path(), imported::name_path(), flow::record_path_for("")])
        .map(|p| std::fs::metadata(p).ok().and_then(|m| Some((m.modified().ok()?, m.len())))).collect();
    let mut seen = lock(&SEEN);
    if seen.as_ref().is_none_or(|s| s.stamp != stamp) {
        let main = flow::load_record_for("");
        *seen = Some(Seen { stamp, file: direct::record().and_then(|r| r.imported).unwrap_or_default(),
                            bare: main.as_ref().is_some_and(|r| r.host.is_none()),
                            pairing: (main.as_ref().is_some_and(|r| r.host.is_some()),
                                      main.as_ref().is_some_and(direct_remote::opens)) });
    }
    let (file, bare, (pairing, opens)) = seen.as_ref().map(|s| (s.file.clone(), s.bare, s.pairing)).unwrap_or_default();
    drop(seen);
    json!({"on": direct::enabled(), "held": (!file.is_empty() || opens) && direct::held().is_some(), "file": file,
           "pairing": pairing, "pairing_opens": opens,
           "alone": bare && crate::ios::version().is_some() && !flow::lockdown_works()})
}

#[cfg(all(test, feature = "ish"))]
mod tests {
    use super::*;
    use crate::device::direct_remote::tests::{at as pairing_at, nobody, stand_in};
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
            // Nothing of this machine's own is asked for a pairing service.
            pairing_at(&[nobody()], &[1]);
            std::env::set_var("SIBOOTX_DIRECT", format!("127.0.0.1:{}", nobody()));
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
            *direct_remote::FAKE.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *session::FAKE_SERVICE.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        assert_eq!(app.snapshot()["direct"], json!({"on": true, "file": "lock.plist", "pairing": true, "pairing_opens": false,
                                                      "held": false, "alone": false}));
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
        assert_eq!(app.snapshot()["direct"], json!({"on": true, "file": "lock.plist", "pairing": true, "pairing_opens": false,
                                                      "held": false, "alone": false}));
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
            let untried = Outcome::NotReached.note();
            assert_eq!(app.check_direct().await.err(), Some(format!("{} {untried}", direct::NEEDS_FILE)));
            app.import_pairing(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert_eq!(app.look_direct().await, "127.0.0.1");
            assert_eq!(lock(&app.inner).device.direct.as_deref(), Some("127.0.0.1"));
            assert!(app.direct_opens().await.unwrap(), "an install doesn't ask for Loopback");
            let s = app.session.lock().await.clone().unwrap();
            assert_eq!((s.direct.as_str(), s.on_lockdown), ("127.0.0.1", true));
            drop(s);
            assert_eq!(app.check_direct().await.unwrap(), format!("{} {untried}", direct::works("lock.plist", "127.0.0.1")));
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
            // A task says what brings this iPhone back, not only Loopback.
            let said = app.name_other_network(OpenError::NoVpn(session::NO_VPN.into())).to_string();
            assert!(said.starts_with(&why) && said.contains("Personal Hotspot") && said.ends_with("Loopback, the backup."), "{said}");
            let other = app.name_other_network(OpenError::NoVpn(session::NO_ROUTE.into())).to_string();
            assert_eq!(other, session::NO_ROUTE);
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

    // --- with the RemotePairing record (device/direct_remote.rs) ---

    /// A stand-in of nodelab/test/peers/direct_remote.py, and its port.
    struct Peer(std::process::Child, std::io::BufReader<std::process::ChildStdout>, u16);

    impl Peer {
        /// None on a machine whose Python has no PSK in TLS, or no cryptography.
        fn start(args: &[&str]) -> Option<Peer> {
            use std::process::{Command, Stdio};
            let able = "import cryptography,ssl,sys; sys.exit(0 if hasattr(ssl.SSLContext,'set_psk_server_callback') else 1)";
            if !Command::new("python3").args(["-c", able]).status().is_ok_and(|s| s.success()) {
                eprintln!("skipped: Python can't stand in for the iPhone here");
                return None;
            }
            let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../nodelab/test/peers/direct_remote.py");
            let mut child = Command::new("python3").arg(script).args(args).stdin(Stdio::piped()).stdout(Stdio::piped())
                .spawn().unwrap();
            let said = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut peer = Peer(child, said, 0);
            peer.2 = peer.line().parse().unwrap();
            Some(peer)
        }

        fn line(&mut self) -> String {
            use std::io::BufRead;
            let mut line = String::new();
            self.1.read_line(&mut line).unwrap();
            line.trim().to_string()
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The iPhone's pairing service, which knows the pairing in use (or
    /// `known`).
    fn service(known: Option<&HostIdentity>) -> Option<Peer> {
        let key = known.cloned().or_else(|| flow::load_record_for("").and_then(|r| r.host)).unwrap().public_key();
        let peer = Peer::start(&["pairing", &hex::encode(key)])?;
        pairing_at(&[peer.2], &[1]);
        Some(peer)
    }

    fn pairing_in_use() -> PairingRecord {
        flow::load_record_for("").unwrap()
    }

    #[test]
    fn the_remote_file_is_used_only_once_a_check_opened_it() {
        let home = Home::new();
        let own = home.own_pairing();
        let Some(peer) = service(None) else { return };
        let before = std::fs::read(flow::record_path_for("")).unwrap();
        let app = App::new();
        rt::block_on(async {
            assert!(!app.direct_opens().await.unwrap(), "as before the check");
            assert_eq!(app.look_direct().await, "");
            assert_eq!(app.check_direct().await.unwrap(), direct_remote::works("127.0.0.1"));
            assert_eq!(app.snapshot()["direct"]["pairing_opens"], true);
            assert!(app.direct_opens().await.unwrap());
            let s = app.session.lock().await.clone().unwrap();
            assert_eq!((s.direct.as_str(), s.on_lockdown), ("127.0.0.1", false));
            drop(s);
            assert_eq!(app.look_direct().await, "127.0.0.1");
            assert_eq!(std::fs::read(flow::record_path_for("")).unwrap(), before, "the pairing file isn't touched");
            // It stops opening, with Loopback behind: tried once, then left out for a while.
            drop(peer);
            let (port, taken) = stand_in(None);
            pairing_at(&[port], &[1]);
            for _ in 0..2 {
                *app.session.lock().await = None;
                assert!(!app.direct_opens().await.unwrap());
            }
            assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(lock(&app.inner).device.direct_why, Outcome::TurnedAway.note());
            assert_eq!(app.snapshot()["direct"]["held"], true);
            assert_eq!(main_id(), own, "Loopback goes on with it");
        });
        // Another pairing is checked anew, and no pairing leaves nothing behind.
        home.own_pairing();
        assert!(!direct_remote::opens(&pairing_in_use()));
        flow::forget();
        assert!(direct_remote::FILES.iter().all(|f| !state::path(f).exists()));
    }

    #[test]
    fn ios_hangs_up_on_the_remote_file_and_nothing_changes() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.own_pairing();
        let (port, taken) = stand_in(None);
        pairing_at(&[port], &[1]);
        let (app, hung) = (App::new(), Outcome::TurnedAway.note());
        rt::block_on(async {
            assert!(app.check_direct().await.unwrap_err().ends_with(&hung));
            assert_eq!(app.snapshot()["direct"]["pairing_opens"], false);
            home.answers(&c, "HOST-1", true);
            app.import_lockdown(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert_eq!(app.check_direct().await.unwrap(), format!("{} {hung}", direct::works("lock.plist", "127.0.0.1")), "both are said");
            assert!(direct::held().is_none());
            let knocked = taken.load(std::sync::atomic::Ordering::SeqCst);
            assert!(app.direct_opens().await.unwrap());
            assert!(app.session.lock().await.as_ref().unwrap().on_lockdown);
            assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), knocked, "not knocked on outside a check");
        });
    }

    #[test]
    fn the_remote_file_goes_before_the_lockdown_one() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.own_pairing();
        let Some(_peer) = service(None) else { return };
        home.answers(&c, "HOST-1", true);
        let app = App::new();
        rt::block_on(async {
            app.import_lockdown(&b64(&lockdown_file(&c)), "lock.plist").unwrap();
            assert_eq!(app.check_direct().await.unwrap(),
                       format!("{} {}", direct::works("lock.plist", "127.0.0.1"), direct_remote::OPENED));
            assert!(app.direct_opens().await.unwrap());
            assert!(!app.session.lock().await.as_ref().unwrap().on_lockdown, "it goes first");
            // A Lockdown file that fails doesn't keep it out.
            *app.session.lock().await = None;
            home.answers(&c, "HOST-1", false);
            let said = app.check_direct().await.unwrap();
            assert!(said.starts_with(&format!("{} The Lockdown file didn't: ", direct_remote::works("127.0.0.1"))), "{said}");
            assert!(direct::held().is_none() && app.direct_opens().await.unwrap());
            // Once it stops opening, the Lockdown one goes on alone.
            *app.session.lock().await = None;
            home.answers(&c, "HOST-1", true);
            pairing_at(&[stand_in(None).0], &[1]);
            assert!(app.direct_opens().await.unwrap());
            assert!(app.session.lock().await.as_ref().unwrap().on_lockdown);
            assert!(!direct_remote::opens(&pairing_in_use()));
            direct_remote::remember(&pairing_in_use());
            app.forget_direct().await;
            assert!(direct_remote::opens(&pairing_in_use()), "the Lockdown file's removal leaves it");
        });
    }

    #[test]
    fn a_remote_file_this_iphone_does_not_know_stays_the_pairing() {
        let home = Home::new();
        let own = home.own_pairing();
        let Some(_peer) = service(Some(&HostIdentity::generate())) else { return };
        let app = App::new();
        rt::block_on(async {
            assert!(app.check_direct().await.unwrap_err().contains(&Outcome::NotAccepted.note()));
            assert_eq!(main_id(), own);
            // Nobody listens: looked for again the next time.
            direct_remote::remember(&pairing_in_use());
            pairing_at(&[nobody()], &[1]);
            assert!(!app.direct_opens().await.unwrap());
            assert!(direct::held().is_none() && direct_remote::opens(&pairing_in_use()));
            state::save_settings(&json!({"direct_connection": false}));
            assert!(app.open_direct(&pairing_in_use()).await.unwrap().is_none());
        });
    }

    #[test]
    fn a_remote_record_is_made_over_the_lockdown_file() {
        let Some(c) = certs() else { return };
        let home = Home::new();
        home.answers(&c, "HOST-1", true);
        let app = App::new();
        let file = || { let mut d = lockdown_file(&c); d.remove("UDID"); b64(&d) };
        let tunnel = |args: &[&str]| {
            let peer = Peer::start(&[&["tunnel"], args].concat())?;
            *session::FAKE_SERVICE.lock().unwrap() = Some(peer.2);
            Some(peer)
        };
        rt::block_on(async {
            // An iPhone without the service for it.
            app.import_pairing(&file(), "lock.plist").unwrap();
            assert!(app.make_remote().await.unwrap_err().contains("does not offer"));
            // Refused, or a code asked for: the file stays as it was, and apps get it so.
            for (how, why) in [("refuse", "Not now"), ("code", "M3")] {
                let before = pairing_in_use().raw;
                let Some(_peer) = tunnel(&[how]) else { return };
                let said = app.make_remote().await.unwrap_err();
                assert!(said.contains(why), "{said}");
                assert_eq!(pairing_in_use().raw, before);
            }
            let Some(peer) = tunnel(&["refuse"]) else { return };
            let s = app.device_by(true).await.unwrap().unwrap();
            assert!(app.with_remote_record(&s, pairing_in_use()).await.host.is_none());
            drop(peer);
            for args in [&[][..], &["noconsent"]] {
                *app.session.lock().await = None;
                flow::forget();
                app.import_pairing(&file(), "lock.plist").unwrap();
                let Some(mut peer) = tunnel(args) else { return };
                assert_eq!(app.make_remote().await.as_deref(), Ok(direct_remote::MADE));
                let told: Json = serde_json::from_str(&peer.line()).unwrap();
                assert_eq!(told["error"], Json::Null);
                let (r, sequence) = (pairing_in_use(), told["sequence"].as_array().unwrap());
                let host = r.host.as_ref().unwrap();
                assert_eq!((told["host"]["1"].as_str().unwrap(), told["host"]["3"].as_str().unwrap(), told["irk"].as_str().unwrap()),
                           (&*hex::encode(&host.identifier), &*hex::encode(host.public_key()), &*hex::encode(host.alt_irk)),
                           "the one this iPhone was given");
                assert!(sequence.len() > 5 && sequence.iter().enumerate().all(|(n, s)| *s == json!(n)), "{sequence:?}");
                assert_eq!((r.peer.udid.as_str(), r.imported.as_deref()), ("00008120-TEST", Some("lock.plist")));
                let k = imported::kind_of(&r.handed_over(""));
                assert!(k.remote && k.lockdown && direct::record().is_some());
                assert_eq!(app.snapshot()["direct"]["alone"], false, "Loopback works now");
            }
            // Never where there's one already.
            assert_eq!(app.make_remote().await.unwrap_err(), direct_remote::HAS_ONE);
            let (s, id) = (app.device_by(true).await.unwrap().unwrap(), main_id());
            assert_eq!(app.with_remote_record(&s, pairing_in_use()).await.host.unwrap().identifier, id);
            // Paired with Settings while it was made: that one stays.
            flow::forget();
            app.import_pairing(&file(), "lock.plist").unwrap();
            let own = home.own_pairing();
            let made = PairingRecord::new(HostIdentity::generate(), Default::default());
            assert_eq!(app.keep_beside(made).unwrap().unwrap().host.unwrap().identifier, own);
            assert_eq!(main_id(), own);
        });
    }
}
