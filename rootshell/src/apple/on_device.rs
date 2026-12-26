//! Anisette made on this iPhone, by the daemon macOS makes it with
//! (../mac-adi): downloaded once from Apple, checked, and run by siboot X's own
//! interpreter. Only Apple is talked to. Its identity works in no other app.

use std::sync::Arc;

use mac_adi::protocol::{Error, Passwords, NOT_PROVISIONED};
use mac_adi::source::{Source, BLOCK, SOURCES};
use mac_adi::Adi;

use super::*;

/// What stands for this engine where a server's address goes: an identity of
/// its own, used only when chosen, never by Auto.
pub const ON_DEVICE: &str = "adi://macos";
const STATE: &str = "anisette-on-this-device.plist";

/// Whether anisette is made on this iPhone rather than by a server.
pub fn on_device() -> bool {
    chosen().as_deref() == Some(ON_DEVICE)
}

/// What it signs in as: the current Mac, and nothing else.
pub(super) fn current_mac() -> ClientInfo {
    ClientInfo { client_info: CURRENT_MAC_CLIENT_INFO.into(), user_agent: CURRENT_MAC_USER_AGENT.into() }
}

pub(super) fn state_path() -> std::path::PathBuf {
    state::path(STATE)
}

fn now() -> (u64, u32) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (t.as_secs(), t.subsec_micros())
}

fn failed(why: impl std::fmt::Display) -> String {
    format!("anisette on this iPhone: {why}")
}

/// The base64 blob `key` of an answer to a provisioning request.
fn blob(reply: &Dictionary, key: &str) -> Result<Vec<u8>, String> {
    reply.get(key).and_then(Value::as_string).and_then(|t| B64.decode(t).ok()).filter(|b| !b.is_empty())
        .ok_or_else(|| failed(format!("Apple's provisioning answer has no {key}")))
}

impl Anisette {
    /// The engine on this iPhone, with the identity it kept.
    pub(super) fn of_this_iphone() -> Anisette {
        let info = current_mac();
        let mut a = Anisette { server: ON_DEVICE.into(), via: ON_DEVICE.into(), keychain_id: rand::random(),
                               host: rand::random(), routing: String::new(), adi_pb: None, info };
        let Ok(Value::Dictionary(d)) = plist::from_file::<_, Value>(state_path()) else { return a };
        let data = |k: &str| d.get(k).and_then(Value::as_data);
        let text = |k: &str| d.get(k).and_then(Value::as_string).unwrap_or("");
        let sixteen = |k: &str| data(k).and_then(|b| <[u8; 16]>::try_from(b).ok());
        if let (Some(id), Some(host), Some(pb)) = (sixteen("identifier"), sixteen("host"), data("adi_pb")) {
            if !pb.is_empty() && text("provisioned_as") == a.info.client_info {
                (a.keychain_id, a.host, a.adi_pb) = (id, host, Some(pb.to_vec()));
                a.routing = text("routing").into();
            }
        }
        a
    }

    pub(super) fn save_on_device(&self) {
        let mut d = Dictionary::new();
        d.insert("identifier".into(), Value::Data(self.keychain_id.to_vec()));
        d.insert("host".into(), Value::Data(self.host.to_vec()));
        d.insert("adi_pb".into(), Value::Data(self.adi_pb.clone().unwrap_or_default()));
        d.insert("routing".into(), Value::String(self.routing.clone()));
        d.insert("provisioned_as".into(), Value::String(self.info.client_info.clone()));
        if let Err(e) = state::write_private(&state_path(), &crate::pairing::record::plist_xml(&d)) {
            logf!("anisette: the identity couldn't be kept: {e}");
        }
    }

    /// Fresh headers, provisioning first when needed; with `sim`, after the
    /// resync GrandSlam asked for with an hsc 434. The daemon runs beside the
    /// page (`off_thread`).
    pub(super) async fn headers_on_device(&mut self, gs: &GrandSlam, sim: Option<&str>) -> Result<Headers, String> {
        let daemon = daemon().await?;
        let mut sim = sim.map(|s| B64.decode(s)).transpose().map_err(failed)?;
        let mut again = true;
        let (passwords, kept) = loop {
            if self.adi_pb.is_none() {
                self.provision_on_device(&daemon, gs).await?;
            }
            let (daemon, host, pb, resync) = (daemon.clone(), self.host, self.adi_pb.clone(), sim.clone());
            let made = crate::rt::off_thread(move || -> Result<(Passwords, Option<Vec<u8>>), Error> {
                let mut adi = Adi::open(&daemon, host, pb.as_deref(), &rand::random(), now()).map_err(Error::Engine)?;
                if let Some(resync) = resync {
                    adi.synchronize(&resync)?;
                }
                let passwords = adi.passwords()?;
                Ok((passwords, adi.state().map(<[u8]>::to_vec)))
            }).await;
            match made {
                Err(Error::Status(NOT_PROVISIONED)) if again => {
                    logf!("anisette: this iPhone's identity is no longer provisioned; making another");
                    self.forget();
                    (sim, again) = (None, false);
                }
                made => break made.map_err(failed)?,
            }
        };
        if kept.as_ref().is_some_and(|k| !k.is_empty()) && kept != self.adi_pb {
            self.adi_pb = kept;
            self.save_on_device();
        }
        Ok(Headers {
            machine_id: B64.encode(passwords.machine),
            otp: B64.encode(passwords.one_time),
            routing_info: if self.routing.is_empty() { "17106176".into() } else { self.routing.clone() },
            device_id: self.device_id(),
        })
    }

    /// Has Apple provision a new identity: the two requests a new Mac makes,
    /// with no Apple Account in them.
    async fn provision_on_device(&mut self, daemon: &Arc<Vec<u8>>, gs: &GrandSlam) -> Result<(), String> {
        let (start, finish) = (gs.url("midStartProvisioning")?, gs.url("midFinishProvisioning")?);
        let mut extra = crate::http::HeaderMap::new();
        extra.insert("X-Apple-I-MD-LU", self.local_user());
        extra.insert("X-Mme-Device-Id", self.device_id());
        let asking = |request: Dictionary| {
            let mut body = Dictionary::new();
            body.insert("Header".into(), Value::Dictionary(Dictionary::new()));
            body.insert("Request".into(), Value::Dictionary(request));
            body
        };
        logf!("anisette: provisioning this iPhone's identity with Apple");
        let reply = gs.plist_post(&start, &asking(Dictionary::new()), Some(extra.clone())).await?;
        let spim = blob(&reply, "spim")?;
        let (binary, host) = (daemon.clone(), self.host);
        let (mut adi, cpim, session) = crate::rt::off_thread(move || -> Result<_, Error> {
            let mut adi = Adi::open(&binary, host, None, &rand::random(), now()).map_err(Error::Engine)?;
            let (cpim, session) = adi.start_provisioning(&spim)?;
            Ok((adi, cpim, session))
        }).await.map_err(failed)?;
        let mut request = Dictionary::new();
        request.insert("cpim".into(), Value::String(B64.encode(cpim)));
        let reply = gs.plist_post(&finish, &asking(request), Some(extra)).await?;
        let (ptm, tk) = (blob(&reply, "ptm")?, blob(&reply, "tk")?);
        let routing = reply.get("X-Apple-I-MD-RINFO").and_then(Value::as_string)
            .and_then(|t| t.parse::<u64>().ok());
        let kept = crate::rt::off_thread(move || -> Result<_, Error> {
            adi.set_now(now());
            adi.finish_provisioning(session, &ptm, &tk)?;
            if let Some(routing) = routing {
                adi.set_routing(routing)?;
            }
            adi.passwords()?; // checked before it's kept
            Ok(adi.state().map(<[u8]>::to_vec))
        }).await.map_err(failed)?;
        self.adi_pb = Some(kept.filter(|k| !k.is_empty()).ok_or_else(|| failed("the daemon kept no identity"))?);
        self.routing = routing.map(|r| r.to_string()).unwrap_or_default();
        self.save_on_device();
        logf!("anisette: provisioned on this iPhone");
        Ok(())
    }
}

fn is_source(source: &Source, data: &[u8]) -> bool {
    hex::encode(Sha256::digest(data)) == source.sha256
}

fn kept_at(source: &Source) -> std::path::PathBuf {
    state::path(&format!("anisette-adid-{}", &source.sha256[..16]))
}

/// The daemon kept from before, if it's still Apple's.
fn kept_daemon() -> Option<Vec<u8>> {
    SOURCES.iter().find_map(|s| std::fs::read(kept_at(s)).ok().filter(|data| is_source(s, data)))
}

/// macOS's ADI daemon: the one kept from before, else downloaded from Apple
/// (2 MB, once).
async fn daemon() -> Result<Arc<Vec<u8>>, String> {
    static DAEMON: tokio::sync::Mutex<Option<Arc<Vec<u8>>>> = tokio::sync::Mutex::const_new(None);
    let mut have = DAEMON.lock().await;
    if let Some(d) = have.as_ref() {
        return Ok(d.clone());
    }
    let mut found = kept_daemon();
    let mut last = String::new();
    for source in SOURCES.iter() {
        if found.is_some() {
            break;
        }
        logf!("anisette: downloading {}'s ADI from Apple ({} KB)", source.system, source.length / 1024);
        match download(source).await {
            Ok(data) => {
                if let Err(e) = state::write_private(&kept_at(source), &data) {
                    logf!("anisette: Apple's ADI couldn't be kept for next time: {e}");
                }
                found = Some(data);
            }
            Err(e) => {
                logf!("anisette: {}: {e}", source.system);
                last = e;
            }
        }
    }
    let d = Arc::new(found.ok_or_else(|| failed(format!("couldn't download macOS's ADI from Apple ({last})")))?);
    *have = Some(d.clone());
    Ok(d)
}

async fn download(source: &'static Source) -> Result<Vec<u8>, String> {
    let mut r = crate::http::Client::builder().build().get(source.url).header("Range", source.range())
        .header("Accept-Encoding", "identity").timeout(Duration::from_secs(120)).send().await.map_err(|e| e.to_string())?;
    // A server that ignored the range would send the whole image.
    if r.status() != 206 {
        return Err(format!("Apple's server didn't send the part asked for (HTTP {})", r.status()));
    }
    let mut block = Vec::with_capacity(source.length as usize);
    while let Some(piece) = r.chunk().await.map_err(|e| e.to_string())? {
        block.extend_from_slice(&piece);
        if block.len() as u64 > source.length {
            break;
        }
    }
    if block.len() as u64 != source.length {
        return Err(format!("Apple's server sent {} bytes of {}", block.len(), source.length));
    }
    crate::rt::off_thread(move || cut(source, &block)).await
}

/// The daemon in the block downloaded, checked.
fn cut(source: &Source, block: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut inflated = Vec::new();
    flate2::read::ZlibDecoder::new(block).take(BLOCK as u64).read_to_end(&mut inflated).map_err(|e| e.to_string())?;
    let daemon = source.cut(&inflated).ok_or("the download is incomplete")?;
    if !is_source(source, daemon) {
        return Err("the download isn't the file expected (its SHA-256 differs)".into());
    }
    Ok(daemon.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_when_chosen_and_only_as_the_current_mac() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state::path("settings.json"));
        assert!(!on_device() && !candidates(None, &[]).iter().any(|s| s == ON_DEVICE));
        choose(ON_DEVICE).unwrap();
        assert!(on_device() && added().is_empty());
        assert_eq!((library(ON_DEVICE).key(), same_library(ON_DEVICE)), ("device", vec![ON_DEVICE.to_string()]));
        assert_eq!(candidates(Some(ON_DEVICE), &[]), SERVERS, "Auto never picks it");
        choose("").unwrap();
        let info = current_mac();
        assert!(Anisette::new(ON_DEVICE, &info, Claim::CurrentMac).is_some());
        assert!(Anisette::new(ON_DEVICE, &info, Claim::Advertised).is_none());
    }

    #[test]
    fn its_identity_is_kept_until_forgotten() {
        let _home = crate::state::test_home();
        let _ = std::fs::remove_file(state_path());
        let mut a = Anisette::of_this_iphone();
        assert!(a.identity().is_none());
        (a.adi_pb, a.routing) = (Some(b"state".to_vec()), "17106176".into());
        a.save_on_device();
        let again = Anisette::of_this_iphone();
        assert_eq!((again.device_id(), again.host, &again.adi_pb, &again.routing),
                   (a.device_id(), a.host, &a.adi_pb, &a.routing));
        // One made as another Mac isn't used.
        a.info.client_info = "<Mac14,2> <Mac OS X;13.1;22C65> <x>".into();
        a.save_on_device();
        assert!(Anisette::of_this_iphone().identity().is_none());
        a.forget();
        assert!(!state_path().exists());
    }

    #[test]
    fn a_daemon_that_changed_isnt_used() {
        let _home = crate::state::test_home();
        for s in &SOURCES {
            std::fs::write(kept_at(s), b"not Apple's").unwrap();
        }
        assert!(kept_daemon().is_none());
        for s in &SOURCES {
            std::fs::remove_file(kept_at(s)).unwrap();
        }
        assert!(cut(&SOURCES[0], b"nonsense").is_err());
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&vec![0; SOURCES[0].start + SOURCES[0].size]).unwrap();
        assert!(cut(&SOURCES[0], &z.finish().unwrap()).unwrap_err().contains("SHA-256"));
    }

    /// Against Apple: downloads the daemon, provisions an identity (no Apple
    /// Account involved) and makes headers with it, then again from what was
    /// kept. `cargo test … -- --ignored on_this_iphone`.
    #[test]
    #[ignore = "talks to Apple"]
    fn on_this_iphone_against_apple() {
        let _home = crate::state::test_home();
        let run = || crate::rt::block_on(async {
            let gs = GrandSlam::connect(ON_DEVICE, &current_mac(), Claim::CurrentMac).await.unwrap();
            let started = std::time::Instant::now();
            let h = gs.headers().await.unwrap();
            eprintln!("{:.2} s", started.elapsed().as_secs_f64());
            h
        });
        let (first, second) = (run(), run());
        assert_eq!(B64.decode(&first.machine_id).unwrap().len(), 60);
        assert_eq!(B64.decode(&first.otp).unwrap().len(), 28);
        assert_eq!((&first.machine_id, &first.device_id), (&second.machine_id, &second.device_id));
    }
}
