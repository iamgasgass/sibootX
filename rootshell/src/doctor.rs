//! Settings › Log: one block of plain text to share when something fails,
//! with the recent log; Run checks adds network, tunnel and sign-in checks
//! (BariStore's doctor). Never holds the password, tokens, keys or the
//! pairing record; the email and UDID are shortened.

use std::fmt::Write;
use std::time::Duration;

use crate::{apple, device::{services, session}, install, pairing::flow, rt, state};

fn short(s: &str, keep: usize) -> String {
    match s.char_indices().nth(keep) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_string(),
    }
}

async fn reach(url: &str) -> String {
    let started = std::time::Instant::now();
    match rt::time::timeout(Duration::from_secs(12), crate::http::shared().get(url).send()).await {
        Ok(Ok(r)) => format!("HTTP {} in {} ms", r.status().as_u16(), started.elapsed().as_millis()),
        Ok(Err(e)) => format!("failed: {e}"),
        Err(_) => "timed out".into(),
    }
}

/// The report; `checks` tries the network, the tunnel and a sign-in too.
pub async fn report(checks: bool) -> String {
    let mut out = String::new();
    macro_rules! add {
        ($k:expr, $v:expr) => {{ let v: String = $v; let _ = writeln!(out, "{:<11} {v}", $k); }};
    }
    add!(&format!("siboot X {}", env!("CARGO_PKG_VERSION")), if checks { "checks".into() } else { "log".into() });
    add!("host", if cfg!(feature = "ish") { "iSH (i586)".to_string() } else { crate::rootshell::HOST.to_string() });
    add!("home", state::home().display().to_string());
    let route = session::route().await;
    add!("connection", match route { Ok(()) => "Wi-Fi and LocalDevVPN".into(), Err(e) => e.to_string() });
    let port = std::fs::read_to_string(state::path("device-port")).ok().map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    add!("device port", port.unwrap_or_else(|| format!("{} (none saved)", session::PAIRING_PORT)));
    let vpn = route.is_ok();
    if checks && vpn {
        add!("pairing svc", match session::searching() {
            Some(pct) => format!("searching the dynamic ports ({pct}%)"),
            None => match session::endpoint().await {
                Ok((host, port)) => format!("{host}:{port}"),
                Err(e) => e.to_string(),
            },
        });
    }
    match flow::load_record() {
        Some(r) => {
            add!("pairing", format!("yes, {} ({}), udid {}", r.peer.name, r.peer.model, short(&r.peer.udid, 8)));
            if checks && vpn {
                add!("tunnel", match rt::time::timeout(Duration::from_secs(40), session::Session::open(&r)).await {
                    Ok(Ok(s)) => {
                        let dm = services::developer_mode(&s).await;
                        let ios = s.properties.get("OSVersion").and_then(plist::Value::as_string).unwrap_or("?").to_string();
                        format!("ok, {} services, Developer Mode {dm:?}, iOS {ios}", s.services.len())
                    }
                    Ok(Err(e)) => format!("FAILED: {e}"),
                    Err(_) => "timed out".into(),
                });
            }
        }
        None => add!("pairing", "none yet".into()),
    }
    add!("Apple ID", match apple::gsa::Account::load() {
        Some(a) => format!("{} (token fresh: {})", short(&a.email, 3), a.token_fresh()),
        None => "not signed in".into(),
    });
    let team = std::fs::read_to_string(state::path("team")).unwrap_or_default();
    let mut lines = team.lines();
    add!("team", format!("{}{}", lines.next().unwrap_or("-"), lines.nth(1).map(|k| format!(" ({k})")).unwrap_or_default()));
    if let Some(e) = crate::enterprise::load() {
        add!("signing", format!("enterprise certificate {} (team {}, App ID {}, {} h left)", e.name, e.team, e.app_id,
                                e.until().saturating_sub(install::now()) / 3600));
    }
    let chosen = apple::anisette::chosen();
    add!("anisette", chosen.clone().unwrap_or_else(|| "Auto".into()));
    if checks {
        let servers: Vec<String> = match &chosen {
            Some(server) => vec![server.clone()],
            None => apple::anisette::SERVERS.iter().map(|s| s.to_string()).collect(),
        };
        for server in &servers {
            add!("anisette", format!("{server:<32} {}", reach(&format!("{server}/v3/client_info")).await));
        }
        // A made-up account through the first (or the chosen) server: tells
        // which client Apple takes from this network today.
        for claim in apple::anisette::Claim::ALL {
            add!("sign-in", format!("as {:<12} {}", claim.name(), apple::gsa::probe(&servers[0], claim).await));
        }
        add!("github", reach("https://api.github.com/repos/iamgasgass/iLoaderX/releases?per_page=1").await);
    }
    let apps = install::installed();
    add!("installed", format!("{} app(s)", apps.len()));
    let now = install::now();
    for a in apps {
        let _ = writeln!(out, "  {} {} ({} h left)", a.name, a.version, a.expires.saturating_sub(now) / 3600);
    }
    let _ = writeln!(out, "--- last log lines ---");
    let log = std::fs::read_to_string(state::path("sibootx.log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    for line in &lines[lines.len().saturating_sub(200)..] {
        let _ = writeln!(out, "{line}");
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn shortened_on_a_character() {
        assert_eq!(super::short("ab@é.com", 3), "ab@…");
        assert_eq!(super::short("ab", 3), "ab");
        assert_eq!(super::short("abé", 2), "ab…");
    }
}
