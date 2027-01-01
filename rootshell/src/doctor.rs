//! Settings › Log: one block of plain text to share when something fails,
//! with the recent log; Run checks adds network, tunnel and sign-in checks
//! (BariStore's doctor). Never holds the password, tokens, keys or the
//! pairing record; the email and UDID are shortened.

use std::fmt::Write;
use std::time::Duration;

use crate::crashes::Report;
#[cfg(feature = "ish")]
use crate::device::{direct, direct_remote};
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
    // iSH's Direct Connection needs neither Loopback nor a VPN: it's looked at first.
    #[cfg(feature = "ish")]
    let direct: Vec<(String, Result<(), String>)> = {
        let mut said = Vec::new();
        if direct::record().is_some() && direct::enabled() {
            for host in direct::hosts() {
                let answer = direct::look(&host).await.map(|_| ()).map_err(|e| e.to_string());
                said.push((host, answer));
            }
        }
        said
    };
    #[cfg(feature = "ish")]
    let paired = flow::load_record_for("").filter(|r| r.host.is_some()).map(|r| direct_remote::opens(&r));
    #[cfg(feature = "ish")]
    let pairing: Vec<(String, Result<u16, session::Said>)> = {
        let mut said = Vec::new();
        if checks && paired.is_some() {
            for host in direct::hosts() {
                let answer = direct_remote::find(&host, Default::default()).await;
                said.push((host, answer));
            }
        }
        said
    };
    #[cfg(feature = "ish")]
    let straight = direct.iter().any(|(_, said)| said.is_ok())
        || (paired == Some(true) && direct::enabled() && pairing.iter().any(|(_, said)| said.is_ok()));
    #[cfg(not(feature = "ish"))]
    let straight = false;
    let route = session::route().await;
    add!("connection", match route {
        Ok(()) => "Wi-Fi and Loopback".into(),
        Err(_) if straight => "Direct Connection (Loopback isn't on, nor needed)".into(),
        Err(e) => e.to_string(),
    });
    let port = std::fs::read_to_string(state::path("device-port")).ok().map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    add!("device port", port.unwrap_or_else(|| format!("{} (none saved)", session::PAIRING_PORT)));
    #[allow(unused_mut)] // iSH's alone
    let mut vpn = route.is_ok();
    #[cfg(feature = "ish")]
    if let Some(opens) = paired {
        vpn |= straight;
        add!("direct", format!("Remote pairing file: {}", if opens { "opened it at the last check" }
                                                          else { "not opened by a check (Tools › Pairing)" }));
        for (host, said) in pairing {
            add!("direct", format!("{host}: pairing service {}",
                                   said.map_or_else(|said| said.to_string(), |port| format!("answers on {port}"))));
        }
    }
    #[cfg(feature = "ish")]
    match direct::record() {
        None => add!("direct", "no Lockdown file".into()),
        Some(r) if !direct::enabled() => add!("direct", format!("off (Lockdown file {})", r.imported.unwrap_or_default())),
        Some(_) => {
            if direct.is_empty() {
                add!("direct", "no Wi-Fi or Personal Hotspot address".into());
            }
            for (host, said) in direct {
                vpn |= said.is_ok(); // without the loopback
                add!("direct", format!("{host}: {}", said.err().unwrap_or_else(|| "answers".into())));
            }
            if let Some(why) = direct::held() {
                add!("direct", format!("left out for now: {why}"));
            }
        }
    }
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
            None => apple::anisette::candidates(apple::gsa::Route::saved().map(|r| r.server).as_deref(),
                                                 &apple::anisette::failing()),
        };
        for server in &servers {
            if server == apple::anisette::ON_DEVICE {
                add!("anisette", "made on this iPhone".into());
                continue;
            }
            add!("anisette", format!("{server:<32} {}", reach(&format!("{server}/v3/client_info")).await));
        }
        // A made-up account through the first (or the chosen) server: tells
        // which client Apple takes from this network today.
        for claim in apple::anisette::Claim::ALL {
            if apple::anisette::on_device() && claim != apple::anisette::Claim::CurrentMac {
                continue;
            }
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
    let log = crate::log::scrub(&std::fs::read_to_string(state::path("sibootx.log")).unwrap_or_default());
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

/// Settings › Help › Report a problem and Request or suggestion (BariStore
/// 1.3.4): a new GitHub issue, its address made here and opened by the page.
const ISSUES: &str = "https://github.com/iamgasgass/sibootX/issues/new";
/// GitHub answers 414 to a longer address (about 8 KB): the log's oldest
/// lines are left out to fit.
const URL_LIMIT: usize = 7800;
const PASTE: &str = "Paste the report siboot X copied here.";

/// siboot X and where it runs, in one line.
fn environment() -> String {
    format!("siboot X {} (iSH) · {}", env!("CARGO_PKG_VERSION"),
            if cfg!(feature = "ish") { "iSH (i586)" } else { crate::rootshell::HOST })
}

/// The log's first line: siboot X's version, where it runs and this iPhone's
/// iOS (SideInstaller 2.7.0).
pub fn device_line() -> String {
    let ios = crate::ios::text();
    if ios.is_empty() { environment() } else { format!("{} · iOS {ios}", environment()) }
}

/// What an issue must not show: the Apple ID, its owner's name and its
/// team's, the device's name (unless it's only its kind).
fn private_words() -> Vec<String> {
    let mut words = Vec::new();
    if let Some(a) = apple::gsa::Account::load() {
        words.push(a.email.clone());
        if !a.first_name.is_empty() && !a.last_name.is_empty() {
            words.push(format!("{} {}", a.first_name, a.last_name));
        }
    }
    let team = std::fs::read_to_string(state::path("team")).unwrap_or_default();
    if let Some(name) = team.lines().nth(1) {
        words.push(name.to_string());
    }
    if let Some(r) = flow::load_record() {
        if !["iphone", "ipad", "ipod touch"].contains(&r.peer.name.trim().to_lowercase().as_str()) {
            words.push(r.peer.name.clone());
        }
    }
    let mut words: Vec<String> = words.into_iter().map(|w| w.trim().to_string()).filter(|w| w.chars().count() >= 3).collect();
    words.sort_by_key(|w| std::cmp::Reverse(w.len()));
    words.dedup();
    words
}

/// `words` taken out where they stand as words ("Dev" stays in "Developer"),
/// and what no log line shows (log.rs `scrub`).
pub fn redact(text: &str, words: &[String]) -> String {
    let wordy = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut text = text.to_string();
    for w in words {
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        while let Some(at) = rest.find(w.as_str()) {
            let before = out.chars().last().or_else(|| rest[..at].chars().last());
            let before = if at > 0 { rest[..at].chars().last() } else { before };
            let after = rest[at + w.len()..].chars().next();
            out.push_str(&rest[..at]);
            if wordy(before) || wordy(after) {
                out.push_str(w);
            } else {
                out.push_str("[hidden]");
            }
            rest = &rest[at + w.len()..];
        }
        out.push_str(rest);
        text = out;
    }
    crate::log::scrub(&text)
}

/// A GitHub issue to open (`bug`: Report a problem, else Request or
/// suggestion): (its address, the whole report, whether the address holds
/// less: the log's oldest lines, or all of it when the text alone is too
/// long, are then left for the clipboard).
pub fn issue(bug: bool, title: &str, text: &str, log: Option<&str>, crashes: &[Report], words: &[String])
             -> (String, String, bool) {
    let squeeze = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let title = if squeeze(title).is_empty() { squeeze(text).chars().take(80).collect() } else { squeeze(title) };
    let title = format!("{}{}", if bug { "[Bug] " } else { "[Feature Request] " }, redact(&title, words));
    let mut head = format!("{}\n\n{}", redact(text.trim(), words), environment());
    // Each in a few lines (crashes::brief).
    for c in crashes.iter().filter(|_| bug) {
        head.push_str(&format!("\n\n<details><summary>{} crash, {}</summary>\n\n```\n{}\n```\n</details>", c.app, c.when(),
                               redact(&c.brief, words)));
    }
    let log: Vec<String> = match log {
        Some(l) if bug => redact(l, words).lines().map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let body = |lines: &[String]| if lines.is_empty() { head.clone() } else {
        format!("{head}\n\n<details><summary>Log</summary>\n\n```\n{}\n```\n</details>", lines.join("\n"))
    };
    let url = |b: &str| format!("{ISSUES}?title={}&body={}&labels={}", crate::app::percent_encode(&title),
                                crate::app::percent_encode(b), if bug { "bug" } else { "enhancement" });
    // The environment and the newest lines stay; the oldest go first.
    let first = log.iter().position(|l| l == "--- last log lines ---").map_or(log.len(), |i| i + 1);
    let mut cut = log.clone();
    while url(&body(&cut)).len() > URL_LIMIT && cut.len() > first {
        let n = ((cut.len() - first) / 8).max(1);
        cut.drain(first..first + n);
    }
    let whole = format!("{title}\n\n{}", body(&log));
    if url(&body(&cut)).len() > URL_LIMIT {
        return (url(PASTE), whole, true);
    }
    let shorter = cut.len() != log.len();
    (url(&body(&cut)), whole, shorter)
}

/// `issue` with this run's private words and log.
pub async fn report_issue(bug: bool, title: &str, text: &str, logs: bool, crashes: &[Report])
                          -> Result<(String, String, bool), String> {
    if title.trim().is_empty() && text.trim().is_empty() {
        return Err(if bug { "Write what happened first." } else { "Write your request first." }.into());
    }
    let log = if bug && logs { Some(report(false).await) } else { None };
    Ok(issue(bug, title, text, log.as_deref(), crashes, &private_words()))
}

#[cfg(test)]
mod issue_tests {
    use super::*;

    /// The Apple ID and names never reach GitHub; a long log is cut from its
    /// oldest lines, and the whole report is kept for the clipboard.
    #[test]
    fn an_issue_hides_what_is_private() {
        let words = vec!["me@example.com".to_string(), "Dev".to_string()];
        assert_eq!(redact("Dev of me@example.com, Developer", &words), "[hidden] of [hidden], Developer");
        let mut log = "siboot X log\n--- last log lines ---\n".to_string();
        for n in 0..2000 {
            log.push_str(&format!("line {n} by me@example.com\n"));
        }
        let (url, whole, cut) = issue(true, "", "It broke  badly", Some(&log), &[], &words);
        assert!(url.starts_with("https://github.com/iamgasgass/sibootX/issues/new?title=%5BBug%5D%20It%20broke%20badly"));
        assert!(url.len() <= URL_LIMIT && cut);
        assert!(url.contains("line%201999") && !url.contains("line%200%20"));
        assert!(!whole.contains("me@example.com") && whole.contains("line 0 by [hidden]"));
        let crash = Report { app: "SideStore".into(), brief: "Exception by me@example.com".into(), ..Default::default() };
        let (_, whole, _) = issue(true, "", "It broke", None, std::slice::from_ref(&crash), &words);
        assert!(whole.contains("<summary>SideStore crash, ") && whole.contains("Exception by [hidden]\n```\n</details>"));
        assert!(!issue(false, "More", "Please", None, &[crash], &words).1.contains("crash"));
        let (url, _, cut) = issue(false, "More", "Please", Some(&log), &[], &words);
        assert!(url.contains("Feature%20Request") && url.ends_with("labels=enhancement") && !url.contains("line") && !cut);
    }
}
