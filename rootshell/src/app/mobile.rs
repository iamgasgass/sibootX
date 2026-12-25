//! Mobile Data Mode (beta): SideInstaller 2.3.0's (its MobileDataMode.swift),
//! as siboot 2.2.0 has it (FrizzleM/siboot c4c475c) and siboot X 2.7.0 for
//! a-Shell (../../../ashell/sibootx/mobiledata.py), in siboot X for iSH.
//!
//! While this iPhone is on mobile data and not on Wi-Fi, iOS keeps its remote
//! pairing listener closed, so every new tunnel the loopback would carry to it
//! is refused, on every port. In Airplane Mode the listener is open, and a
//! tunnel opened then keeps working once mobile data is back (SideInstaller's
//! notes: iPhone 16, iOS 27.2.1, 2026-11-26).
//!
//! So, once the user agrees, what they started has them turn Airplane Mode on
//! before each new tunnel, opens it, and has them turn Airplane Mode off again
//! before a step that needs the internet. siboot X keeps its tunnel while it
//! answers (`App::device`), and every service goes through that one tunnel on
//! siboot X's own TCP stack, so the tunnel opened in Airplane Mode carries the
//! rest. While the mode is on, JIT asks RSD again through it once the disk
//! image is on, instead of opening another; a served app's own tunnel is
//! opened through Airplane Mode as well.
//!
//! iSH can't list interfaces (../../netlinks.rs): Airplane Mode it tells for
//! certain, Wi-Fi from mobile data only by the address, often not. Where it
//! can't, the offer comes after the iPhone's pairing port refused, and says
//! so, with "This iPhone Is on Wi-Fi" to search the other ports as before.
//! The answer is kept for that address while siboot X runs.
//!
//! Only what the user starts asks: an install, or a task the page asked for
//! with a tap. A tool's list read as its page opens (`quiet`) never does, nor
//! does `sibootx refresh` or `sibootx openjit` with no page to answer on
//! (`headless`). Pairing still needs Wi-Fi: siboot X announces itself to
//! Settings at the Wi-Fi address. The loopback has to keep running in
//! Airplane Mode: LocalDevVPN's and Clash Mi's do, WireGuard doesn't (it
//! pauses without a network), so through WireGuard it isn't offered. Its
//! words are a-Shell's and Node.js Lab's, whatever app carries Loopback. Every step is
//! logged under "Mobile Data Mode:". Not in rootshell's WebAssembly build.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;

use super::{lock, App, Question};
use crate::device::session::{self, OpenError, Session};
use crate::netlinks::{self, Links};
use crate::pairing::{flow, record::PairingRecord};
use crate::{logf, rt};

/// What the page shows of it: `on` from the first yes until Wi-Fi is back,
/// the "connecting" popup while a tunnel opens in Airplane Mode, and the
/// "you can turn off Airplane Mode" note.
#[derive(Clone, Copy, Default, Serialize)]
pub struct View {
    pub on: bool,
    pub connecting: bool,
    pub note: bool,
}

/// One thing the user started, from its first step to its last. It asks
/// at most once whether to use Mobile Data Mode.
pub struct Action {
    name: String,
    /// The page's own load as a tool's page opens: it never asks.
    quiet: bool,
    /// What a Cancel ends it with.
    cancelled: String,
    started: Instant,
    /// The answer to the offer; None until it's been asked.
    accepted: Option<bool>,
    /// Quiet, on mobile data alone: it ends without a word.
    pub skipped: bool,
    /// Tunnels opened in Airplane Mode for it.
    tunnels: u32,
    /// Times Airplane Mode was asked for, on and off.
    airplane: u32,
}

/// Why Airplane Mode has to go off before the next step: the popup's
/// sentence, and the log's words.
#[derive(Clone, Copy)]
pub enum Need {
    Install,
    Refresh,
    Apple,
    Download,
    DiskImage,
}

impl Need {
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Need::Install => ("Next, siboot X signs in to Apple, downloads the app and has Apple sign it, which needs the \
                               internet.", "sign-in, download and signing"),
            Need::Refresh => ("Next, siboot X signs in to Apple and has Apple sign the apps again, which needs the \
                               internet.", "sign-in and signing"),
            Need::Apple => ("Next, siboot X signs in to Apple, which needs the internet.", "sign-in"),
            Need::Download => ("Next, siboot X downloads the app, which needs the internet.", "the download"),
            Need::DiskImage => ("Next, siboot X downloads the developer disk image and has Apple sign it for this \
                                 iPhone, which needs the internet.", "the disk image"),
        }
    }
}

pub const WAIT_AIRPLANE: &str = "Waiting for Airplane Mode…";
pub const WAIT_MOBILE: &str = "Waiting for mobile data…";
pub const PAIRING_NEEDS_WIFI: &str = "Pairing needs Wi-Fi: siboot X shows itself to Settings over Wi-Fi. Join Wi-Fi \
                                      and pair once; after that, Mobile Data Mode (beta) works on mobile data.";

/// What the Airplane Mode popup waits for when the loopback stopped
/// (`via`: the app it went through, `netlinks::loopback_kind`). The same
/// words as a-Shell's and Node.js Lab's.
fn wait_vpn(via: &str) -> String {
    if via == netlinks::LOCALDEVVPN {
        return "Airplane Mode is on, but LocalDevVPN isn't connected. Open it and connect it again.".into();
    }
    "Airplane Mode is on, but Loopback isn't. Turn it on again.".into()
}

fn keep_on(via: &str) -> &'static str {
    if via == netlinks::LOCALDEVVPN { "LocalDevVPN connected" } else { "Loopback on" }
}

/// How the offer ended.
enum Offer {
    Accepted,
    /// "This iPhone Is on Wi-Fi": the usual way.
    Wifi,
}

/// Clears a popup `hold` showed, however it ends (a cancelled task drops it).
struct Shown(App, u64);

impl Drop for Shown {
    fn drop(&mut self) {
        let mut i = lock(&self.0.inner);
        i.answers.remove(&self.1);
        if i.question.as_ref().is_some_and(|q| q.id == self.1) {
            i.question = None;
        }
    }
}

impl App {
    fn mobile_log(&self, text: &str) {
        logf!("Mobile Data Mode: {text}");
    }

    fn set_mobile(&self, f: impl FnOnce(&mut View)) {
        f(&mut lock(&self.inner).mobile);
    }

    pub fn mobile_on(&self) -> bool {
        lock(&self.inner).mobile.on
    }

    /// No page to answer on (`sibootx refresh`, `sibootx openjit`).
    pub fn set_headless(&self) {
        self.headless.store(true, Ordering::SeqCst);
    }

    /// The next task is the page's own load, not a tap (web.rs, `auto`).
    pub fn quiet_next(&self, quiet: bool) {
        self.quiet_next.store(quiet, Ordering::SeqCst);
    }

    pub(super) fn take_quiet(&self) -> bool {
        self.quiet_next.swap(false, Ordering::SeqCst)
    }

    // ------------------------------------------------------------ actions

    /// What the user started (an install or a task), as it starts.
    pub(super) fn mobile_begin(&self, name: &str, quiet: bool, cancelled: &str) {
        lock(&self.inner).action = Some(Action {
            name: name.into(), quiet, cancelled: cancelled.into(), started: Instant::now(), accepted: None,
            skipped: false, tunnels: 0, airplane: 0,
        });
    }

    /// Whether what runs may ask: something the user tapped, with the page
    /// there to answer.
    pub(super) fn can_ask(&self) -> bool {
        !cfg!(target_arch = "wasm32") && !self.headless.load(Ordering::SeqCst)
            && lock(&self.inner).action.as_ref().is_some_and(|a| !a.quiet)
    }

    fn cancelled_words(&self) -> String {
        lock(&self.inner).action.as_ref().map_or_else(|| "Cancelled.".into(), |a| a.cancelled.clone())
    }

    /// At the end of what `mobile_begin` started, whichever way it went.
    /// Whether it was skipped (quiet, on mobile data alone).
    pub(super) fn mobile_finish(&self) -> bool {
        let (action, on) = {
            let mut i = lock(&self.inner);
            i.mobile.connecting = false;
            (i.action.take(), i.mobile.on)
        };
        self.dialing.store(false, Ordering::SeqCst);
        netlinks::forget_tunnel();
        let Some(a) = action else { return false };
        if a.accepted == Some(true) || a.airplane > 0 {
            self.mobile_log(&format!("{} ended after {:.0} s: {} tunnel(s) opened in Airplane Mode, Airplane Mode asked \
                                      for {} time(s).", a.name, a.started.elapsed().as_secs_f64(), a.tunnels, a.airplane));
            // Through a full-tunnel VPN `links` can't see Airplane Mode: the
            // note goes by itself once the internet answers.
            if on && (netlinks::links().offline() || netlinks::full_tunnel()) {
                self.mobile_note();
            }
        }
        a.skipped
    }

    // ------------------------------------------------------------ tunnels

    /// Before a new tunnel is opened. On mobile data alone, in something the
    /// user started, it asks whether to use Mobile Data Mode (once per
    /// action), then has Airplane Mode turned on and waits for it. Err (the
    /// action's Cancelled) when the user cancels. Otherwise nothing is
    /// asked, and the route check after it says why the tunnel can't open,
    /// if it can't. `again`: the tunnel kept from Airplane Mode has closed.
    pub(super) async fn mobile_prepare(&self, again: bool, unknown: bool) -> Result<(), String> {
        if cfg!(target_arch = "wasm32") || session::override_endpoint().is_some() {
            return Ok(());
        }
        // Looked at closer only where it matters: an address said to be mobile
        // data, or Mobile Data Mode on already. `unknown`: the port just refused.
        let mut links = netlinks::links();
        if !unknown && (links.mobile_only() || self.mobile_on()) {
            links = netlinks::links_to_dial().await;
        }
        if links.wifi == Some(true) {
            self.leave_for_wifi();
            return Ok(());
        }
        let has_action = lock(&self.inner).action.is_some();
        if !links.mobile_only() && !unknown {
            // Airplane Mode is on already (or it can't tell): the tunnel opens as it is.
            if self.mobile_on() && links.offline() && has_action {
                self.dialing.store(true, Ordering::SeqCst);
                self.set_mobile(|m| {
                    m.connecting = true;
                    m.note = false;
                });
            }
            return Ok(());
        }
        if !self.can_ask() {
            let skipped = lock(&self.inner).action.as_mut().filter(|a| a.quiet).map(|a| {
                a.skipped = true;
                a.name.clone()
            });
            if let Some(name) = skipped {
                self.mobile_log(&format!("{name} not started on mobile data ({}): it wasn't a tap.", links.summary()));
            }
            return Ok(());
        }
        if !unknown && !session::vpn_up(2, true).await {
            return Ok(()); // the route check says to turn on Loopback
        }
        let via = netlinks::loopback_kind();
        let name = lock(&self.inner).action.as_ref().map(|a| a.name.clone()).unwrap_or_default();
        if via == netlinks::WIREGUARD {
            self.mobile_log(&format!("not offered for {name}: WireGuard stops in Airplane Mode."));
            return Ok(()); // the route check says to join Wi-Fi
        }
        if let Offer::Wifi = self.mobile_accept(&links, unknown).await? {
            return Ok(());
        }
        if let Some(a) = lock(&self.inner).action.as_mut() {
            a.airplane += 1;
        }
        let started = Instant::now();
        self.mobile_log(&if again {
            format!("the tunnel kept for {name} has closed; asking for Airplane Mode again.")
        } else {
            format!("asking for Airplane Mode, for a new tunnel ({name}).")
        });
        let q = Question {
            stage: "airplane_on".into(), title: "Turn on Airplane Mode".into(),
            message: if again { "The connection siboot X kept has closed, so it needs a new one.".into() } else { String::new() },
            steps: vec!["Open Control Center: swipe down from the top-right corner of the screen.".into(),
                        format!("Tap Airplane Mode to turn it on. Leave Wi-Fi off and {}.", keep_on(via)),
                        format!("Come back to {}. siboot X carries on by itself.", crate::rootshell::HOST)],
            ..Default::default()
        };
        let me = self.clone();
        let silent = Arc::new(AtomicU32::new(0));
        self.hold(q, move || {
            let (me, silent) = (me.clone(), silent.clone());
            async move {
                let now = netlinks::links();
                if now.wifi == Some(true) {
                    me.mobile_log("Wi-Fi came on instead, so the tunnel opens the usual way.");
                    return None;
                }
                let on = |how: &str| {
                    me.mobile_log(&format!("Airplane Mode is on after {:.1} s ({how}).", started.elapsed().as_secs_f64()));
                    None
                };
                if !netlinks::full_tunnel() {
                    if now.online {
                        return Some(WAIT_AIRPLANE.to_string());
                    }
                    return if session::vpn_up(1, false).await { on(&now.summary()) } else { Some(wait_vpn(via)) };
                }
                // Through a full-tunnel VPN the address is the same in Airplane
                // Mode: the pairing port opening is what shows it.
                match netlinks::sign().await {
                    netlinks::Sign::Port => on("the pairing port answers"),
                    netlinks::Sign::Online => {
                        silent.store(0, Ordering::SeqCst);
                        Some(WAIT_AIRPLANE.to_string())
                    }
                    netlinks::Sign::Silent if !session::vpn_up(1, false).await => Some(wait_vpn(via)),
                    // The port may be one never seen: the dial looks for it. Silent
                    // twice, as mobile data can be slow once.
                    netlinks::Sign::Silent if silent.fetch_add(1, Ordering::SeqCst) > 0 => on("the internet doesn't answer"),
                    netlinks::Sign::Silent => Some(WAIT_AIRPLANE.to_string()),
                }
            }
        }).await?;
        let dialing = netlinks::links().wifi != Some(true);
        self.dialing.store(dialing, Ordering::SeqCst);
        if dialing {
            self.set_mobile(|m| m.connecting = true);
        }
        Ok(())
    }

    /// After the dial `mobile_prepare` was for, whichever way it went.
    pub(super) fn mobile_dial_ended(&self, opened: bool) {
        if self.dialing.swap(false, Ordering::SeqCst) && opened {
            if let Some(a) = lock(&self.inner).action.as_mut() {
                a.tunnels += 1;
            }
            self.mobile_log(&format!("tunnel opened in Airplane Mode{}.", if netlinks::full_tunnel() {
                String::new() // the address says nothing there
            } else {
                format!(" ({})", netlinks::links().summary())
            }));
        }
        if opened {
            lock(&self.inner).device.mobile = Some(false); // iOS took it: not on mobile data alone
        }
        self.set_mobile(|m| m.connecting = false);
    }

    /// A new tunnel, through Mobile Data Mode on mobile data alone: it asks
    /// for Airplane Mode first (`mobile_prepare`), and once more when the
    /// pairing port refused (mobile data came back between the check and the
    /// dial, or siboot X couldn't tell mobile data from Wi-Fi). `kept`: the
    /// tunnel kept from Airplane Mode has closed. Searching the other ports
    /// shows how far (`progress`).
    pub(super) async fn dial(&self, record: &PairingRecord, kept: bool, progress: &dyn Fn(u32))
                             -> Result<Session, OpenError> {
        if let Some(other) = session::remote() {
            // Another iPhone, over Wi-Fi: no loopback, and Mobile Data Mode is this iPhone's.
            self.check_route().await.map_err(|e| OpenError::NoVpn(e.into()))?;
            let (host, port) = session::endpoint_dial(progress, false, false).await?;
            let open = |host: String, port: u16| async move {
                rt::time::timeout(Duration::from_secs(45), Session::open_at(record, &host, port)).await
                    .unwrap_or_else(|_| Err(OpenError::NoVpn(session::NO_ROUTE.into())))
            };
            return match open(host.clone(), port).await {
                // What answered at the address kept for it may be another device
                // now (the Wi-Fi gave the address to it): the iPhone is looked for
                // by its authTag once, and opened where it is.
                Err(e @ (OpenError::Failed(_) | OpenError::NotPaired)) if session::override_endpoint().is_none() => {
                    match session::on_network(&other, &mut vec![(host.clone(), port)]).await {
                        Some((at, p)) => {
                            logf!("device: {} didn't open at {host}:{port} ({e}); it's at {at}:{p} now", other.udid);
                            open(at, p).await
                        }
                        None => Err(e),
                    }
                }
                opened => opened,
            };
        }
        let mut unknown = false;
        for attempt in 1..=3 {
            let again = kept && attempt == 1 && self.mobile_on();
            self.mobile_prepare(again, unknown).await.map_err(OpenError::NoVpn)?;
            unknown = false;
            let opened = async {
                self.check_route().await.map_err(|e| OpenError::NoVpn(e.into()))?;
                // Stopped at a refusal unless it's surely Wi-Fi (endpoint_progress): on
                // mobile data every one of 16 000 ports refuses, and the search would
                // take minutes to say so. Not through WireGuard, which Mobile Data Mode
                // can't use: the search is all there is then.
                let stop = netlinks::loopback_kind() != netlinks::WIREGUARD;
                // Just after Airplane Mode came on (Mobile Data Mode): the ports seen
                // before are knocked on again while iOS reopens its listener.
                let airplane = self.dialing.load(Ordering::SeqCst);
                open_routes(record, progress, stop, airplane).await
            }.await;
            match opened {
                // Mobile data came back between the check and the dial (siboot 2.2.0).
                Err(OpenError::RefusedOnMobileData(why)) => {
                    self.mobile_dial_ended(false);
                    if attempt >= 2 || !self.mobile_on() || !self.can_ask() {
                        return Err(OpenError::RefusedOnMobileData(why));
                    }
                    logf!("Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again");
                }
                Err(OpenError::MaybeMobile) if !self.can_ask() => {
                    // A page's own load, or a command without the page: nothing to ask, so
                    // nothing searched either. A load is let go as on mobile data alone; a
                    // tap asks, and "This iPhone Is on Wi-Fi" searches.
                    self.mobile_dial_ended(false);
                    let skipped = lock(&self.inner).action.as_mut().filter(|a| a.quiet).map(|a| {
                        a.skipped = true;
                        a.name.clone()
                    });
                    let links = netlinks::links();
                    if let Some(name) = skipped {
                        self.mobile_log(&format!("{name} not started: the pairing port refused ({}), and it wasn't \
                                                  a tap.", links.summary()));
                    }
                    return Err(OpenError::NoVpn(session::REFUSED_MAYBE_MOBILE.into()));
                }
                Err(OpenError::MaybeMobile) if attempt < 3 => {
                    self.mobile_dial_ended(false);
                    let accepted = lock(&self.inner).action.as_ref().and_then(|a| a.accepted);
                    if accepted == Some(true) {
                        // Mobile data came back between the check and the dial, at a new address.
                        netlinks::tell(netlinks::links().addr, false);
                        logf!("Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again");
                    } else {
                        unknown = true;
                    }
                }
                Err(e) => {
                    self.mobile_dial_ended(false);
                    return Err(e);
                }
                Ok(s) => {
                    self.mobile_dial_ended(true);
                    return Ok(s);
                }
            }
        }
        Err(OpenError::NoVpn(session::REFUSED_MAYBE_MOBILE.into()))
    }

}

/// A tunnel to this iPhone by the ways its pairing opens one (flow::routes):
/// the likeliest first, then the other. What the first said is what's
/// reported, unless the loopback itself doesn't carry it, or mobile data is
/// in the way, which the other route wouldn't change (siboot 2.4.0).
async fn open_routes(record: &PairingRecord, progress: &dyn Fn(u32), stop: bool, airplane: bool)
                     -> Result<Session, OpenError> {
    let ways = flow::routes(record);
    let mut first: Option<OpenError> = None;
    for (at, way) in ways.iter().enumerate() {
        let opened = match way {
            flow::Route::Lockdown => {
                let (host, port) = session::lockdown_endpoint();
                let at = session::Where::Lockdown(host, port);
                rt::time::timeout(Duration::from_secs(45), Session::open_where(record, &at)).await
                    .unwrap_or_else(|_| Err(OpenError::NoVpn(session::NO_ROUTE.into())))
            }
            flow::Route::RemotePairing => match session::endpoint_dial(progress, stop, airplane).await {
                Ok((host, port)) => rt::time::timeout(Duration::from_secs(45), Session::open_at(record, &host, port)).await
                    .unwrap_or_else(|_| Err(OpenError::NoVpn(session::NO_ROUTE.into()))),
                Err(e) => Err(e),
            },
        };
        match opened {
            Ok(s) => return Ok(s),
            Err(e @ (OpenError::NoVpn(_) | OpenError::MaybeMobile | OpenError::RefusedOnMobileData(_))) => return Err(e),
            Err(e) => {
                if *way == flow::Route::Lockdown && matches!(e, OpenError::NotPaired) {
                    crate::device::direct::refuse(record); // lockdownd wouldn't take it without a VPN either
                }
                if let Some(next) = ways.get(at + 1) {
                    logf!("device: the {way} route didn't open ({e}); trying {next}");
                }
                first.get_or_insert(e);
            }
        }
    }
    Err(first.unwrap_or_else(|| OpenError::Failed("this pairing file holds no record siboot X can use".into())))
}

impl App {
    /// Before a step that needs the internet, while Mobile Data Mode is on,
    /// in something the user started: if Airplane Mode is still on, has it
    /// turned off and waits until the iPhone is online again. The tunnel
    /// stays open meanwhile. Nothing otherwise.
    pub(super) async fn require_internet(&self, need: Need) -> Result<(), String> {
        if !self.mobile_on() || !self.can_ask() || !netlinks::links_now().await.offline() {
            return Ok(());
        }
        if let Some(a) = lock(&self.inner).action.as_mut() {
            a.airplane += 1;
        }
        let (sentence, words) = need.words();
        let started = Instant::now();
        self.mobile_log(&format!("asking for Airplane Mode off, for {words}."));
        let q = Question {
            stage: "airplane_off".into(), title: "Turn off Airplane Mode".into(),
            message: "siboot X is connected, and keeps its connection once mobile data is back.".into(),
            notes: vec![sentence.into()],
            steps: vec!["Open Control Center again.".into(), "Tap Airplane Mode to turn it off.".into(),
                        format!("Come back to {}. siboot X carries on once mobile data is back.", crate::rootshell::HOST)],
            ..Default::default()
        };
        let me = self.clone();
        self.hold(q, move || {
            let me = me.clone();
            async move {
                let now = netlinks::links_now().await;
                if now.online {
                    me.mobile_log(&format!("online again after {:.1} s ({}).", started.elapsed().as_secs_f64(), now.summary()));
                    return None;
                }
                Some(WAIT_MOBILE.to_string())
            }
        }).await?;
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if netlinks::internet(Duration::from_secs(2)).await {
                return Ok(());
            }
            rt::time::sleep(Duration::from_millis(500)).await;
        }
        self.mobile_log(&format!("still no answer from {}; going on anyway.", netlinks::INTERNET.0));
        Ok(())
    }

    /// Back to the usual way: Wi-Fi is on.
    pub(super) fn leave_for_wifi(&self) {
        let was = std::mem::replace(&mut lock(&self.inner).mobile.on, false);
        if was {
            self.mobile_log("Wi-Fi is on, so tunnels open the usual way again.");
        }
    }

    /// Pairing needs Wi-Fi, mobile data or not: siboot X announces itself to
    /// Settings at the Wi-Fi address. Said where siboot X can tell.
    pub(super) async fn pairing_network(&self) -> Result<(), String> {
        if cfg!(target_arch = "wasm32") || session::override_endpoint().is_some() {
            return Ok(());
        }
        let links = netlinks::links_now().await;
        if links.offline() || links.mobile_only() {
            logf!("pairing: not on Wi-Fi ({})", links.summary());
            return Err(PAIRING_NEEDS_WIFI.into());
        }
        Ok(())
    }

    // ------------------------------------------------------------ asking

    /// The offer, once per action. `unknown`: the pairing port refused where
    /// siboot X can't tell Wi-Fi from mobile data.
    async fn mobile_accept(&self, links: &Links, unknown: bool) -> Result<Offer, String> {
        let (accepted, name, cancelled) = {
            let i = lock(&self.inner);
            let a = i.action.as_ref();
            (a.and_then(|a| a.accepted), a.map(|a| a.name.clone()).unwrap_or_default(), self_cancelled(a))
        };
        match accepted {
            Some(true) => {
                if unknown {
                    netlinks::tell(links.addr, false);
                }
                return Ok(Offer::Accepted);
            }
            Some(false) => return Err(cancelled),
            None => {}
        }
        self.mobile_log(&format!("offered for {name} ({}{}).", links.summary(),
                                 if unknown { "; the pairing port refused" } else { "" }));
        self.set_mobile(|m| m.note = false);
        let message = if unknown {
            "The iPhone's pairing port refused siboot X. iOS does that on mobile data without Wi-Fi, and in iSH siboot X \
             can't always tell Wi-Fi from mobile data."
        } else {
            "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the loopback then."
        };
        let answer = self.ask(Question {
            kind: "mobile".into(), stage: "offer".into(), title: "Try Mobile Data Mode?".into(), message: message.into(),
            notes: vec!["Mobile Data Mode works around that with Airplane Mode: you turn it on while siboot X connects, and \
                         off again when siboot X needs the internet. siboot X tells you when.".into()],
            button: "Try Mobile Data Mode".into(), wifi: true,
            tip: "Wi-Fi is the stable way, and the safer one. To use it, turn on Wi-Fi and try again.".into(),
            ..Default::default()
        }).await;
        if answer == Some(json!("wifi")) {
            // Searched as before, and not asked again at this address while siboot X runs.
            netlinks::tell(links.addr, true);
            self.mobile_log(&format!("not used for {name}: the user says this iPhone is on Wi-Fi ({}).", links.summary()));
            return Ok(Offer::Wifi);
        }
        let yes = answer == Some(json!(true));
        if let Some(a) = lock(&self.inner).action.as_mut() {
            a.accepted = Some(yes);
        }
        if !yes {
            // "Cancel" ends it: the offer already said how to use Wi-Fi.
            self.mobile_log(&if answer.is_some() { format!("declined for {name}.") } else { "stopped from its popup.".into() });
            return Err(cancelled);
        }
        netlinks::tell(links.addr, false);
        self.mobile_log(&format!("accepted for {name}."));
        self.set_mobile(|m| m.on = true);
        Ok(Offer::Accepted)
    }

    /// Shows Mobile Data Mode's popup `q` (or one like it, direct_link.rs) until `poll()` says None: it closes
    /// by itself, as the user does what it says. What `poll()` says otherwise
    /// is what it still waits for, shown under it. Its Cancel (or the run's or
    /// the task's) ends it with the action's Cancelled.
    pub(super) async fn hold<F, Fut>(&self, mut q: Question, mut poll: F) -> Result<(), String>
    where F: FnMut() -> Fut, Fut: std::future::Future<Output = Option<String>> {
        let cancelled = self.cancelled_words();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let id = {
            let mut i = lock(&self.inner);
            i.next_id += 1;
            q.id = i.next_id;
            q.kind = "mobile".into();
            i.answers.insert(q.id, tx);
            i.question = Some(q);
            i.next_id
        };
        let _shown = Shown(self.clone(), id);
        loop {
            match poll().await {
                None => return Ok(()),
                Some(waiting) => {
                    if let Some(q) = lock(&self.inner).question.as_mut().filter(|q| q.id == id) {
                        q.waiting = Some(waiting);
                    }
                }
            }
            if rt::time::timeout(Duration::from_millis(400), &mut rx).await.is_ok() {
                return Err(cancelled);
            }
        }
    }

    /// "You can turn off Airplane Mode", until the iPhone is online.
    fn mobile_note(&self) {
        self.set_mobile(|m| m.note = true);
        if self.watching.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = self.clone();
        rt::spawn(async move {
            loop {
                rt::time::sleep(Duration::from_secs(1)).await;
                if !lock(&me.inner).mobile.note {
                    break;
                }
                if netlinks::links_now().await.online {
                    me.set_mobile(|m| m.note = false);
                    break;
                }
            }
            me.watching.store(false, Ordering::SeqCst);
        });
    }

    pub fn close_mobile_note(&self) {
        self.set_mobile(|m| m.note = false);
    }

    /// The header's words: the loopback answers on mobile data too, where
    /// only Mobile Data Mode opens a tunnel.
    pub(super) fn note_route(&self, route: &Result<(), &'static str>) {
        let mobile = *route == Err(session::MOBILE_DATA);
        let up = route.is_ok() || mobile || *route == Err(session::MOBILE_DATA_WIREGUARD);
        let mut i = lock(&self.inner);
        i.device.vpn = Some(up);
        i.device.mobile = Some(mobile);
    }
}

fn self_cancelled(a: Option<&Action>) -> String {
    a.map_or_else(|| "Cancelled.".into(), |a| a.cancelled.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const MOBILE: Links = Links { online: true, wifi: Some(false), addr: None };
    const UNKNOWN: Links = Links { online: true, wifi: None, addr: None };
    const AIRPLANE: Links = Links { online: false, wifi: None, addr: None };

    /// Fakes the network for one test (and the home, which serializes them).
    struct Net(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Net {
        fn new(links: Links, kind: &'static str) -> Net {
            let home = crate::state::test_home();
            netlinks::fake(Some(links));
            netlinks::fake_kind(Some(kind));
            *session::FAKE_VPN.lock().unwrap() = Some(true);
            *session::FAKE_PORT.lock().unwrap() = Some(false);
            Net(home)
        }
        fn set(&self, links: Links) {
            netlinks::fake(Some(links));
        }
    }

    impl Drop for Net {
        fn drop(&mut self) {
            netlinks::fake(None);
            netlinks::fake_tunnel(None);
            netlinks::fake_kind(None);
            *session::FAKE_VPN.lock().unwrap() = None;
            *session::FAKE_PORT.lock().unwrap() = None;
        }
    }

    fn question(app: &App) -> Option<Question> {
        lock(&app.inner).question.clone()
    }

    /// Waits (up to 5 s) for a popup at `stage`.
    async fn shown(app: &App, stage: &str) -> Question {
        for _ in 0..250 {
            if let Some(q) = question(app).filter(|q| q.kind == "mobile" && q.stage == stage) {
                return q;
            }
            rt::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no {stage} popup; shown: {:?}", question(app).map(|q| (q.kind, q.stage)));
    }

    /// Offered on mobile data, accepted: Airplane Mode is asked for, and the
    /// popup closes once there's no route out and the loopback answers.
    #[test]
    fn the_offer_then_airplane_mode() {
        let net = Net::new(MOBILE, "Loopback");
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Install", false, "Install cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, false).await });
            let offer = shown(&app, "offer").await;
            assert!(offer.wifi);
            assert!(offer.message.contains("on mobile data"));
            app.answer(offer.id, Some(json!(true)));
            let on = shown(&app, "airplane_on").await;
            assert!(on.steps[1].contains("Loopback on"), "{:?}", on.steps);
            rt::time::sleep(Duration::from_millis(600)).await;
            assert_eq!(question(&app).and_then(|q| q.waiting).as_deref(), Some(WAIT_AIRPLANE));
            net.set(AIRPLANE);
            assert_eq!(prepared.await.unwrap(), Ok(()));
            assert!(question(&app).is_none());
            let m = lock(&app.inner).mobile;
            assert!(m.on && m.connecting);
            app.mobile_dial_ended(true);
            assert!(!lock(&app.inner).mobile.connecting);
            assert_eq!(lock(&app.inner).action.as_ref().map(|a| (a.tunnels, a.airplane)), Some((1, 1)));
            // A second tunnel in the same action, in Airplane Mode: nothing asked.
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
            // Done in Airplane Mode: "you can turn off Airplane Mode".
            app.mobile_finish();
            assert!(lock(&app.inner).mobile.note);
            app.close_mobile_note();
        });
    }

    /// Through a full-tunnel VPN (a mihomo app at 198.18.0.1, on every
    /// network): the user says mobile data, turns Airplane Mode on, and the
    /// route check lets the dial through; off again for the internet.
    #[test]
    fn airplane_mode_through_a_full_tunnel() {
        let _net = Net::new(UNKNOWN, "Loopback");
        netlinks::fake_tunnel(Some(true));
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Reading the iPhone", false, "Cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, true).await });
            let offer = shown(&app, "offer").await;
            app.answer(offer.id, Some(json!(true)));
            shown(&app, "airplane_on").await;
            rt::time::sleep(Duration::from_millis(600)).await;
            assert_eq!(question(&app).and_then(|q| q.waiting).as_deref(), Some(WAIT_AIRPLANE));
            assert_eq!(session::route().await, Err(session::MOBILE_DATA));
            // Airplane Mode: the internet falls silent, the port opens. From
            // here to the dial nothing waits for the internet.
            netlinks::fake_tunnel(Some(false));
            *session::FAKE_PORT.lock().unwrap() = Some(true);
            let at = Instant::now();
            assert_eq!(prepared.await.unwrap(), Ok(()));
            assert_eq!(session::route().await, Ok(()), "Airplane Mode, though the address was said to be mobile data");
            app.mobile_dial_ended(true);
            // Another tunnel in Airplane Mode: nothing asked.
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
            app.mobile_dial_ended(true);
            assert!(at.elapsed() < Duration::from_millis(1500), "{:?}", at.elapsed());
            // The internet: Airplane Mode off, asked for within a second or so.
            let at = Instant::now();
            let me = app.clone();
            let ready = rt::spawn(async move { me.require_internet(Need::Install).await });
            shown(&app, "airplane_off").await;
            assert!(at.elapsed() < Duration::from_millis(2000), "{:?}", at.elapsed());
            netlinks::fake_tunnel(Some(true));
            *session::FAKE_PORT.lock().unwrap() = Some(false);
            let at = Instant::now();
            assert_eq!(ready.await.unwrap(), Ok(()));
            assert!(at.elapsed() < Duration::from_millis(1500), "{:?}", at.elapsed());
            app.mobile_finish();
            assert_eq!(netlinks::links().wifi, None, "said of the tunnel's address for that action only");
            app.close_mobile_note();
        });
    }

    /// The header through a full-tunnel VPN: "On mobile data" with nothing
    /// accepted yet, as a-Shell says it, and not in Airplane Mode or on Wi-Fi.
    /// A dial's route check goes on as ever.
    #[test]
    fn the_header_through_a_full_tunnel() {
        let _net = Net::new(UNKNOWN, "Loopback");
        netlinks::fake_tunnel(Some(true));
        rt::block_on(async {
            let app = App::new();
            let says = |app: &App| { let i = lock(&app.inner); (i.device.vpn, i.device.mobile) };
            let checked = |app: App, mobile: bool| async move {
                app.check_network();
                for _ in 0..250 {
                    if says(&app) == (Some(true), Some(mobile)) {
                        return;
                    }
                    rt::time::sleep(Duration::from_millis(20)).await;
                }
                panic!("mobile {mobile} expected: {:?}", says(&app));
            };
            checked(app.clone(), true).await;
            // Something started: its route check passes, the words stay.
            assert_eq!(app.check_route().await, Ok(()));
            assert_eq!(says(&app), (Some(true), Some(true)));
            // A tunnel opened: not on mobile data alone.
            app.mobile_dial_ended(true);
            assert_eq!(says(&app), (Some(true), Some(false)));
            checked(app.clone(), true).await;
            // Wi-Fi: the internet and the pairing port both answer.
            *session::FAKE_PORT.lock().unwrap() = Some(true);
            checked(app.clone(), false).await;
            *session::FAKE_PORT.lock().unwrap() = Some(false);
            checked(app.clone(), true).await;
            // Airplane Mode.
            netlinks::fake_tunnel(Some(false));
            checked(app.clone(), false).await;
        });
    }

    /// The same where the pairing service is on a port never seen: no port
    /// opens, and the internet silent twice is Airplane Mode.
    #[test]
    fn airplane_mode_through_a_full_tunnel_with_no_port_known() {
        let _net = Net::new(UNKNOWN, "Loopback");
        netlinks::fake_tunnel(Some(true));
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Reading the iPhone", false, "Cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, true).await });
            let offer = shown(&app, "offer").await;
            app.answer(offer.id, Some(json!(true)));
            shown(&app, "airplane_on").await;
            netlinks::fake_tunnel(Some(false));
            let at = Instant::now();
            assert_eq!(prepared.await.unwrap(), Ok(()));
            assert!((Duration::from_secs(5)..Duration::from_secs(9)).contains(&at.elapsed()), "{:?}", at.elapsed());
            app.mobile_finish();
            app.close_mobile_note();
        });
    }

    /// Where siboot X can't tell (the pairing port refused), "This iPhone Is
    /// on Wi-Fi" carries on the usual way and is kept for that address.
    #[test]
    fn on_wifi_after_all() {
        let addr: IpAddr = "10.200.3.4".parse().unwrap();
        let net = Net::new(Links { addr: Some(addr), ..UNKNOWN }, "Loopback");
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Refreshing", false, "Cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, true).await });
            let offer = shown(&app, "offer").await;
            assert!(offer.message.contains("refused"), "{}", offer.message);
            app.answer(offer.id, Some(json!("wifi")));
            assert_eq!(prepared.await.unwrap(), Ok(()));
            assert!(!app.mobile_on());
            assert!(question(&app).is_none());
            assert_eq!(netlinks::guess(Some("10.200.3.4".parse().unwrap()), None), Some(true));
            net.set(Links { addr: Some(addr), wifi: Some(true), online: true });
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
        });
    }

    /// Cancel ends what was started with its own words; asked once, it isn't
    /// asked again in that action.
    #[test]
    fn cancel_ends_it() {
        let _net = Net::new(MOBILE, netlinks::LOCALDEVVPN);
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Install", false, "Install cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, false).await });
            let offer = shown(&app, "offer").await;
            app.answer(offer.id, Some(json!(false)));
            assert_eq!(prepared.await.unwrap(), Err("Install cancelled.".to_string()));
            assert_eq!(app.mobile_prepare(false, false).await, Err("Install cancelled.".to_string()));
            assert!(question(&app).is_none());
            // The Airplane Mode popup's Cancel too.
            app.mobile_begin("JIT for Delta", false, "JIT cancelled.");
            let me = app.clone();
            let prepared = rt::spawn(async move { me.mobile_prepare(false, false).await });
            let offer = shown(&app, "offer").await;
            app.answer(offer.id, Some(json!(true)));
            let on = shown(&app, "airplane_on").await;
            assert!(on.steps[1].contains("LocalDevVPN connected"));
            app.answer(on.id, None);
            assert_eq!(prepared.await.unwrap(), Err("JIT cancelled.".to_string()));
            assert!(question(&app).is_none());
        });
    }

    /// A page's own load, a command with no page and WireGuard never ask.
    #[test]
    fn not_asked() {
        let _net = Net::new(MOBILE, "Loopback");
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Reading the iPhone", true, "Cancelled.");
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
            assert!(app.mobile_finish(), "a quiet load on mobile data is skipped");

            netlinks::fake_kind(Some(netlinks::WIREGUARD));
            app.mobile_begin("Install", false, "Install cancelled.");
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
            assert!(!app.mobile_finish());

            netlinks::fake_kind(Some("Loopback"));
            app.set_headless();
            app.mobile_begin("Refreshing", false, "Cancelled.");
            assert!(!app.can_ask());
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(question(&app).is_none());
        });
    }

    /// The page's own load where siboot X can't tell Wi-Fi from mobile data,
    /// and the pairing port refuses (iOS on mobile data): no search of 16 000
    /// ports, an answer in seconds, the load let go. A tap asks instead. Run
    /// with mihomo up (Clash Mi's Loopback profile): `--ignored`.
    #[test]
    #[ignore]
    fn a_load_does_not_search_on_maybe_mobile_data() {
        use crate::pairing::record::{HostIdentity, Peer};
        let _net = Net::new(Links { online: true, wifi: None, addr: Some("10.143.2.7".parse().unwrap()) }, "Loopback");
        let _ = std::fs::remove_file(crate::state::path("device-port"));
        let record = PairingRecord::new(HostIdentity::generate(), Peer::default());
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Reading the iPhone", true, "Cancelled.");
            let started = Instant::now();
            let r = app.dial(&record, false, &|p| panic!("searched ({p}%)")).await;
            assert!(matches!(&r, Err(OpenError::NoVpn(why)) if why == session::REFUSED_MAYBE_MOBILE), "{:?}", r.err());
            assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
            assert!(question(&app).is_none());
            assert!(app.mobile_finish(), "the load is let go");

            // Headless (sibootx refresh): the same, with its words.
            app.set_headless();
            app.mobile_begin("Refreshing", false, "Cancelled.");
            let r = app.dial(&record, false, &|p| panic!("searched ({p}%)")).await;
            assert!(matches!(&r, Err(OpenError::NoVpn(why)) if why == session::REFUSED_MAYBE_MOBILE), "{:?}", r.err());
            assert!(!app.mobile_finish());
        });
    }

    /// Before a step that needs the internet, Airplane Mode off, waited for.
    #[test]
    fn airplane_mode_off_for_the_internet() {
        let net = Net::new(AIRPLANE, "Loopback");
        rt::block_on(async {
            let app = App::new();
            app.mobile_begin("Install", false, "Install cancelled.");
            // Not on: nothing.
            assert_eq!(app.require_internet(Need::Install).await, Ok(()));
            assert!(question(&app).is_none());
            lock(&app.inner).mobile.on = true;
            let me = app.clone();
            let needed = rt::spawn(async move { me.require_internet(Need::Install).await });
            let off = shown(&app, "airplane_off").await;
            assert!(off.notes[0].contains("signs in to Apple"));
            rt::time::sleep(Duration::from_millis(600)).await;
            assert_eq!(question(&app).and_then(|q| q.waiting).as_deref(), Some(WAIT_MOBILE));
            net.set(MOBILE);
            assert_eq!(needed.await.unwrap(), Ok(()));
            assert!(question(&app).is_none());
            // Online already: nothing.
            assert_eq!(app.require_internet(Need::Download).await, Ok(()));
            // Wi-Fi back: the usual way again.
            net.set(Links { online: true, wifi: Some(true), addr: None });
            assert_eq!(app.mobile_prepare(false, false).await, Ok(()));
            assert!(!app.mobile_on());
        });
    }

    /// Pairing needs Wi-Fi; the header says "On mobile data".
    #[test]
    fn pairing_and_the_header() {
        let net = Net::new(MOBILE, "Loopback");
        let app = App::new();
        assert_eq!(rt::block_on(app.pairing_network()), Err(PAIRING_NEEDS_WIFI.to_string()));
        net.set(AIRPLANE);
        assert!(rt::block_on(app.pairing_network()).is_err());
        net.set(UNKNOWN);
        assert_eq!(rt::block_on(app.pairing_network()), Ok(()));
        app.note_route(&Err(session::MOBILE_DATA));
        let d = lock(&app.inner).device.clone();
        assert_eq!((d.vpn, d.mobile), (Some(true), Some(true)));
        app.note_route(&Err(session::NO_VPN));
        let d = lock(&app.inner).device.clone();
        assert_eq!((d.vpn, d.mobile), (Some(false), Some(false)));
        assert_eq!(app.snapshot()["mobile"], json!({"on": false, "connecting": false, "note": false}));
    }
}
