//! One pairing run in rootshell: announce the pairable host over mDNS
//! (`crate::mdns`) and wait for Settings to connect. The code is made when
//! the device asks for it (after "Pair with siboot X" and the passcode), as
//! Open Minis did: it goes out as a notification, which the user sees over
//! Settings (rootshell posts it in the background too, with its Terminal
//! Notifications on), and shows on the page. Up to five tries, each with a
//! new code.
//! rootshell keeps running in the background while its Location Diary Mode
//! is on.

use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::host::{self, PairError, PairableHost};
use super::imported;
use super::record::{HostIdentity, PairingRecord};
use crate::device::{direct, direct_remote};
use crate::net::TcpListener;
use crate::rootshell::osc;
use crate::{logf, mdns, rt, state};

/// What Settings › Developer Mode lists: "Pair with siboot X".
pub const DISPLAY_NAME: &str = "siboot X";
const TRIES: u32 = 5;
const WAIT_FOR_DEVICE: Duration = Duration::from_secs(10 * 60);
const WAIT_FOR_CODE: Duration = Duration::from_secs(5 * 60);
/// How often the announcement goes out again while pairing waits. In iSH
/// every second, for as long as it waits: a datagram that didn't come by
/// multicast is taken by the iPhone's mDNSResponder only within 2 s of the
/// first query of a question it has just opened (Settings' Developer Mode
/// page opening: mDNSResponder's ExpectingUnicastResponseForRecord and
/// SET_QU_IN_FIRST_QUERY), so the announcement has to come within that
/// window, however long after the start the page opens (every 3 s after the
/// first 30, as before, could miss it). rootshell's multicast is taken
/// whenever it comes.
#[cfg(not(feature = "ish"))]
const ANNOUNCE_EVERY: Duration = Duration::from_secs(20);
#[cfg(feature = "ish")]
const ANNOUNCE_EVERY: Duration = Duration::from_secs(1);


#[derive(Clone, Debug)]
pub enum Event {
    /// Announced; the user can go to Settings now.
    Waiting,
    /// Settings asks for this code now.
    Code { code: String, attempt: u32 },
    /// A wrong code: the next try gets a new one.
    WrongCode { attempts_left: u32 },
    Paired { name: String },
    /// iOS stopped siboot X this many seconds (in iSH, without Location for
    /// iSH: Always): Settings found nothing meanwhile. Announced again since
    /// (siboot 2.1.0).
    Suspended { seconds: u64 },
}

/// The pairing: idevice's RemotePairing file (what iLoader X reads),
/// plus what siboot X keeps about the iPhone it paired with. The selected
/// iPhone's (Tools › Devices: crate::devices).
pub fn record_path() -> std::path::PathBuf {
    crate::devices::path(crate::devices::PAIRING)
}

/// `udid`'s pairing file ("" is this iPhone's).
pub fn record_path_for(udid: &str) -> std::path::PathBuf {
    crate::devices::path_for(crate::devices::PAIRING, udid)
}

/// The pairing siboot X connects with to the selected iPhone: its own
/// pairing.plist; for this iPhone, without one, a pairing file imported from
/// Files (`super::imported`). None without either.
pub fn load_record() -> Option<PairingRecord> {
    load_record_for(&crate::devices::current())
}

/// `load_record` for `udid` ("" is this iPhone). Another iPhone never falls
/// back to this one's imported file.
pub fn load_record_for(udid: &str) -> Option<PairingRecord> {
    let own = std::fs::read(record_path_for(udid)).ok().and_then(|b| PairingRecord::from_bytes(&b));
    if own.is_some() || !udid.is_empty() {
        return own;
    }
    imported::load_record()
}

/// iOS 27 is the first to list a pairable host (Pair with siboot X) in
/// Settings; below it a pairing file made on a computer is imported, for
/// this iPhone. Another iPhone (Tools › Devices) pairs as ever, or takes a
/// RemotePairing file.
pub const SELF_PAIRING_IOS: (u32, u32) = (27, 0);
/// From iOS 26.4 on lockdownd hangs up on the loopback (device/lockdown.rs).
pub const LOCKDOWN_CLOSED_IOS: (u32, u32) = (26, 4);

/// The two ways a pairing opens a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    RemotePairing,
    Lockdown,
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self { Route::RemotePairing => "RemotePairing", Route::Lockdown => "lockdown" })
    }
}

/// Whether Settings lists Pair with siboot X on this iPhone: iOS 27 and
/// later. When iOS can't be told, yes, as before there was an import.
pub fn can_self_pair() -> bool {
    crate::ios::version().is_none_or(|v| v >= SELF_PAIRING_IOS)
}

/// Whether lockdownd still takes a connection through the loopback: below
/// iOS 26.4 (iLoader X's lockdownWorksOverLoopback). No when iOS can't be
/// told.
pub fn lockdown_works() -> bool {
    crate::ios::version().is_some_and(|v| v < LOCKDOWN_CLOSED_IOS)
}

/// The ways `record` opens a tunnel, the likeliest first: RemotePairing with
/// its RemotePairing keys, lockdown with a lockdown record (an imported file,
/// this iPhone's); with both, lockdown first below iOS 26.4, where lockdownd
/// still takes the loopback (iLoader X's DeviceConnection.connect).
pub fn routes(record: &PairingRecord) -> Vec<Route> {
    let mut out = Vec::new();
    if record.host.is_some() {
        out.push(Route::RemotePairing);
    }
    if record.lockdown.is_some() {
        out.insert(if lockdown_works() { 0 } else { out.len() }, Route::Lockdown);
    }
    out
}

/// Makes a pairing file from Files the pairing siboot X connects with to
/// this iPhone, in place of the one before (its own too); its Kind. The
/// page's message when it isn't a pairing file.
pub fn import_file(data: &[u8], name: &str) -> Result<imported::Kind, String> {
    direct::keep_imported();
    let k = imported::save(data, name)?;
    let _ = std::fs::remove_file(record_path_for(""));
    Ok(k)
}

/// No pairing left for this iPhone: siboot X's own, an imported file and
/// Direct Connection's.
pub fn forget() {
    direct::clear();
    direct_remote::clear();
    let _ = std::fs::remove_file(record_path_for(""));
    let _ = std::fs::remove_file(state::path("device-port"));
    imported::clear();
}

pub fn new_code() -> String {
    format!("{:06}", rand::random::<u32>() % 1_000_000)
}

/// Where a pairing is kept, told the record and the address the iPhone
/// connected from (None when that can't be told).
pub type Place<'a> = &'a dyn Fn(&PairingRecord, Option<std::net::Ipv4Addr>) -> Result<std::path::PathBuf, String>;

/// Pairs, announced to `target` as well (another iPhone's address: Tools ›
/// Devices) and, pairing another iPhone (`other`), to every address of the
/// subnet in iSH (mdns::Advert), the record kept where `place` says
/// (`record_path` for the selected iPhone); the record and where the iPhone
/// connected from.
pub async fn run_with(events: mpsc::UnboundedSender<Event>, target: Option<[u8; 4]>, other: bool, place: Place<'_>)
                      -> Result<(PairingRecord, Option<std::net::Ipv4Addr>), String> {
    // A fresh host identity for every pairing, as siboot 2.0.0 makes one:
    // the iPhone doesn't list again a host whose identity it already holds
    // (an earlier try, or an imported pairing file), and tapping an entry it
    // knows opens pair-verify, which a pairable host doesn't answer.
    let identity = HostIdentity::generate();
    state::write_private(&state::path("host.plist"), &crate::pairing::record::plist_xml(&identity.base_dict()))
        .map_err(|e| format!("cannot save the host identity: {e}"))?;
    let (addresses, from) = mdns::own_addresses();
    if addresses.is_empty() {
        return Err("siboot X can't find this iPhone's Wi-Fi address. Join Wi-Fi, then quit siboot X and open it \
                    again.".into());
    }
    let shown: Vec<String> = addresses.iter().map(|a| std::net::Ipv4Addr::from(*a).to_string()).collect();
    logf!("pair: this device's address {} (from {from})", shown.join(", "));
    let port = loop {
        let p = 49200 + rand::random::<u16>() % 12000;
        if p != 62078 && !crate::net::in_use(p) {
            break p;
        }
    };
    let listener = TcpListener::bind_network(port).map_err(|e| format!("cannot listen for the device: {e}"))?;
    let label = format!("sibootx-{}", &identity.identifier.to_lowercase().replace('-', "")[..8]);
    let mut advert = mdns::Advert::start(mdns::Announcement {
        service: format!("{}.local", host::SERVICE_TYPE), instance: identity.identifier.clone(),
        host: format!("{label}.local"), addresses, port, txt: host::txt_records(&identity, DISPLAY_NAME),
    }, target, other).map_err(|e| if cfg!(feature = "ish") {
        format!("Couldn't announce \"Pair with siboot X\" to Settings from iSH ({e}). Check Wi-Fi, or import a \
                 pairing file instead: Tools › Pairing › Import pairing file.")
    } else {
        format!("cannot announce the pairing host on the network: {e}")
    })?;
    logf!("pair: announced {} on port {port}", identity.identifier);
    let _ = events.send(Event::Waiting);

    let started = Instant::now();
    let (mut attempt, mut wrong) = (0, 0);
    let mut announced = Instant::now();
    let mut woke = Instant::now();
    loop {
        let left = WAIT_FOR_DEVICE.checked_sub(started.elapsed())
            .ok_or("Settings did not connect within 10 minutes")?;
        let accepted = rt::time::timeout(ANNOUNCE_EVERY.min(left), listener.accept()).await;
        // Nothing goes out while iOS holds the program: in iSH, without
        // Location for iSH: Always, that is the whole time Settings is in
        // front.
        if woke.elapsed() > ANNOUNCE_EVERY + Duration::from_millis(2500) {
            let gone = woke.elapsed().as_secs();
            logf!("pair: suspended for {gone} s: nothing was announced meanwhile; announcing again");
            let _ = events.send(Event::Suspended { seconds: gone });
            // As siboot 2.1.0 does: the address read again (Wi-Fi may have
            // changed meanwhile), announced at once and every second again.
            // The listener makes itself again when iOS took it (rt::io's
            // knock), and every announcement goes out from a new socket.
            let (now_addresses, _) = mdns::own_addresses();
            if !now_addresses.is_empty() && now_addresses != advert.addresses() {
                logf!("pair: this device's address is {} now", now_addresses.iter()
                    .map(|a| std::net::Ipv4Addr::from(*a).to_string()).collect::<Vec<_>>().join(", "));
                advert.readdress(now_addresses);
            }
            announced = Instant::now() - Duration::from_secs(60);
        }
        woke = Instant::now();
        if announced.elapsed() >= ANNOUNCE_EVERY {
            if let Err(e) = advert.announce() {
                logf!("pair: announcing again failed: {e}");
            }
            announced = Instant::now();
        }
        let Ok(accepted) = accepted else { continue };
        let stream = accepted.map_err(|e| e.to_string())?;
        let from = stream.peer_ip();
        attempt += 1;
        logf!("pair: connection {attempt}{}", from.map(|ip| format!(" from {ip}")).unwrap_or_default());
        let log = |line: String| logf!("pair: {line}");
        let events_for_code = events.clone();
        let issue = move || async move {
            let code = new_code();
            let spaced = format!("{} {}", &code[..3], &code[3..]);
            osc::notify(&format!("Pairing code {spaced}"), &format!("Type {spaced} in Settings to pair with {DISPLAY_NAME}."));
            let _ = events_for_code.send(Event::Code { code: code.clone(), attempt });
            code
        };
        let conversation = PairableHost::new(stream, &identity, DISPLAY_NAME, &log).accept(issue);
        match rt::time::timeout(WAIT_FOR_CODE, conversation).await {
            Ok(Ok(peer)) => {
                let record = PairingRecord::new(identity.clone(), peer);
                let kept = place(&record, from)?;
                state::write_private(&kept, &record.to_xml())
                    .map_err(|e| format!("paired, but the record could not be saved: {e}"))?;
                if kept == record_path_for("") {
                    // This iPhone paired with itself: that replaces a file imported before
                    // (its lockdown record stays, for Direct Connection).
                    direct::keep_imported();
                    imported::clear();
                }
                logf!("pair: paired with {} ({})", record.peer.name, record.peer.model);
                let _ = events.send(Event::Paired { name: record.peer.name.clone() });
                osc::notify("Paired", "Go back to Safari: siboot X goes on.");
                drop(advert);
                return Ok((record, from));
            }
            Ok(Err(PairError::WrongCode)) => {
                logf!("pair: wrong code on try {attempt}");
                wrong += 1;
                let _ = events.send(Event::WrongCode { attempts_left: TRIES.saturating_sub(wrong) });
            }
            Ok(Err(e)) => logf!("pair: try {attempt} ended: {e}"),
            Err(_) => logf!("pair: try {attempt}: no code typed within 5 minutes"),
        }
        if wrong >= TRIES {
            return Err("Pairing failed: the code didn't match five times. It's the code siboot X shows, not this iPhone's \
                        passcode.".into());
        }
        if attempt >= 2 * TRIES {
            return Err("Pairing failed: Settings' connection ended every time. Try again.".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::imported::tests::lockdown_dict;
    use crate::pairing::record::{plist_xml, HostIdentity, REMOTE_KEYS};
    use plist::Value;

    /// The ways a file opens a tunnel, the likeliest first for this iOS; an
    /// import replaces siboot X's own pairing, pairing itself the import.
    #[test]
    fn routes_and_replacements() {
        let _home = state::test_home();
        forget();
        let own = crate::pairing::record::tests::record_for("U", "I", "Mine");
        state::write_private(&record_path_for(""), &own.to_xml()).unwrap();
        assert!(load_record_for("").unwrap().imported.is_none());
        let host = HostIdentity::generate();
        let mut both = lockdown_dict(None);
        for (k, v) in host.base_dict() {
            both.insert(k, v);
        }
        import_file(&plist_xml(&both), "both.plist").unwrap();
        assert!(!record_path_for("").exists(), "the import replaces siboot X's own pairing");
        let r = load_record_for("").unwrap();
        assert_eq!((r.imported.as_deref(), r.remote().unwrap().identifier.as_str()), (Some("both.plist"), host.identifier.as_str()));
        assert!(r.lockdown.as_ref().is_some_and(|l| !l.contains_key("public_key")));
        std::env::set_var("SIBOOTX_IOS", "18.5");
        assert_eq!(routes(&r), [Route::Lockdown, Route::RemotePairing]);
        std::env::set_var("SIBOOTX_IOS", "26.4");
        assert_eq!(routes(&r), [Route::RemotePairing, Route::Lockdown]);
        std::env::remove_var("SIBOOTX_IOS");

        // What apps are given: the UDID stamped in when the file has none; each record alone for SideStore.
        let handed = plist::from_bytes::<Value>(&r.handed_over("00008101-STAMPED")).unwrap().into_dictionary().unwrap();
        assert_eq!(handed.get("UDID").and_then(Value::as_string), Some("00008101-STAMPED"), "minimuxer needs the UDID");
        assert_eq!(handed.get("identifier").and_then(Value::as_string), Some(host.identifier.as_str()));
        let (lockdown, remote) = r.split("00008101-STAMPED");
        let remote = plist::from_bytes::<Value>(&remote.unwrap()).unwrap().into_dictionary().unwrap();
        let mut keys: Vec<&str> = remote.keys().map(String::as_str).collect();
        keys.sort();
        let mut want: Vec<&str> = REMOTE_KEYS.iter().copied().filter(|k| both.contains_key(*k)).collect();
        want.sort();
        assert_eq!(keys, want);
        let lockdown = plist::from_bytes::<Value>(&lockdown.unwrap()).unwrap().into_dictionary().unwrap();
        assert!(!lockdown.contains_key("public_key"));
        assert_eq!(lockdown.get("UDID").and_then(Value::as_string), Some("00008101-STAMPED"));

        // One record each; a file naming its UDID goes as it came.
        let named = plist_xml(&lockdown_dict(Some("00008101-NAMED")));
        import_file(&named, "lockdown.plist").unwrap();
        let r = load_record_for("").unwrap();
        assert_eq!(routes(&r), [Route::Lockdown]);
        assert_eq!(r.handed_over("other"), named);
        assert_eq!(r.split("other").1, None);
        import_file(&plist_xml(&host.base_dict()), "remote.plist").unwrap();
        assert_eq!(routes(&load_record_for("").unwrap()), [Route::RemotePairing]);
        assert!(import_file(b"hello", "notes.txt").unwrap_err().contains("notes.txt isn't a pairing file"));

        forget();
        assert!(load_record_for("").is_none());
        assert!(imported::name().is_none());
    }
}
