//! One log for everything: timestamped lines in ~/.sibootx/sibootx.log (its
//! newest part only, see `trim`).

use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// A log file longer than this is cut to its last TRIMMED bytes.
const MAX_FILE: u64 = 2 << 20;
const TRIMMED: u64 = 512 << 10;
static WRITTEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Cuts sibootx.log once it grew past MAX_FILE to its last lines: it is
/// only ever appended to.
pub fn trim(path: &std::path::Path) {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else { return };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len <= MAX_FILE || file.seek(SeekFrom::Start(len - TRIMMED)).is_err() {
        return;
    }
    let mut tail = Vec::new();
    if file.read_to_end(&mut tail).is_err() {
        return;
    }
    let start = tail.iter().position(|b| *b == b'\n').map_or(0, |p| p + 1);
    let _ = crate::state::write_private(path, &tail[start..]);
}

pub fn stamp() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = now.as_secs();
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}.{:03}Z", now.subsec_millis())
}

/// What no line shows, though the page may: the names of imported pairing
/// files (people name them after themselves), and what a link carries besides
/// its host and path (SideInstaller 2.7.0).
const PAIRING_FILE: &str = "the pairing file";
static HIDDEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Keeps an imported pairing file's `name` out of every line from now on.
pub fn hide(name: &str) {
    let name = name.rsplit('/').next().unwrap_or("").trim();
    if name.chars().count() < 3 || name == "pairing file" {
        return;
    }
    let mut hidden = HIDDEN.lock().unwrap_or_else(|e| e.into_inner());
    if !hidden.iter().any(|h| h == name) {
        hidden.push(name.to_string());
        hidden.sort_by_key(|h| std::cmp::Reverse(h.len()));
    }
}

/// `text` without what no log line shows.
pub fn scrub(text: &str) -> String {
    let mut text = text.to_string();
    for name in HIDDEN.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|n| *n != PAIRING_FILE) {
        if text.contains(name.as_str()) {
            text = text.replace(name.as_str(), PAIRING_FILE);
        }
    }
    if text.contains("://") {
        text = without_link_secrets(&text);
    }
    if text.contains('?') { without_queries(&text) } else { text }
}

/// How much of `s` is before the first character `stop` says.
fn until(s: &str, stop: impl Fn(char) -> bool) -> usize {
    s.find(stop).unwrap_or(s.len())
}

/// Where a link's query or fragment ends in a sentence.
fn ends(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ')')
}

/// Links without `user:password@` and `#…`.
fn without_link_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (scheme, after) = rest.split_at(at + 3);
        out.push_str(scheme);
        rest = after;
        if !scheme[..at].ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let user = until(rest, |c| c.is_whitespace() || matches!(c, '/' | '@' | '"' | '\''));
        if user > 0 && rest[user..].starts_with('@') {
            rest = &rest[user + 1..];
        }
        if scheme[..at].ends_with("http") || scheme[..at].ends_with("https") {
            let link = until(rest, |c| c.is_whitespace() || c == '#');
            // Another link inside this one is looked at by itself.
            let link = rest[..link].find("://").unwrap_or(link);
            out.push_str(&rest[..link]);
            rest = &rest[link..];
            if link > 0 && rest.starts_with('#') {
                rest = &rest[1 + until(&rest[1..], ends)..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Without every `?name=…`.
fn without_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('?') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let name = until(after, |c| c.is_whitespace() || matches!(c, '?' | '=' | '"' | '\''));
        if after[name..].starts_with('=') {
            rest = &after[name..];
            rest = &rest[until(rest, ends)..];
        } else {
            out.push('?');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The log file, kept open: each opening is a call to rootshell.
static FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

pub fn line(text: impl AsRef<str>) {
    let entry = format!("{} {}", stamp(), scrub(text.as_ref()));
    if std::env::var_os("SIBOOTX_ECHO").is_some() {
        eprintln!("{entry}");
    }
    // One write per line (writeln! made two, and lines ran into each other).
    let mut file = FILE.lock().unwrap_or_else(|e| e.into_inner());
    let path = crate::state::path("sibootx.log");
    if WRITTEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 1000 == 0 {
        *file = None;
        trim(&path);
    }
    if file.is_none() {
        *file = std::fs::OpenOptions::new().create(true).append(true).open(&path).ok();
    }
    if let Some(f) = file.as_mut() {
        if f.write_all(format!("{entry}\n").as_bytes()).is_err() {
            *file = None;
        }
    }
}

#[macro_export]
macro_rules! logf {
    ($($arg:tt)*) => { $crate::log::line(format!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn links_lose_their_secrets_and_an_imported_file_its_name() {
        for (text, shown) in [
            ("got https://u:p@h.example/a.ipa?token=x&sig=y#z done", "got https://h.example/a.ipa done"),
            ("h.example/a b.ipa?rlkey=1 failed", "h.example/a b.ipa failed"),
            ("open: sidestore://install?url=https://h/a.ipa?a=b", "open: sidestore://install"),
            ("why? because a=b", "why? because a=b"),
            ("(https://h.example/a#frag) x", "(https://h.example/a) x"),
            ("mail a@b.c é://x", "mail a@b.c é://x"),
            ("https://h.example/a.ipa: HTTP 404", "https://h.example/a.ipa: HTTP 404")] {
            assert_eq!(super::scrub(text), shown);
        }
        super::hide("/x/Jane Appleseed's iPhone.plist");
        super::hide("pairing file");
        assert_eq!(super::scrub("pairing: imported Jane Appleseed's iPhone.plist (12 bytes)"),
                   "pairing: imported the pairing file (12 bytes)");
        assert_eq!(super::scrub("a pairing file"), "a pairing file");
    }

    #[test]
    fn long_logs_keep_their_last_lines() {
        let path = crate::state::scratch("log");
        let text: String = (0..300_000).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, &text).unwrap();
        super::trim(&path);
        let kept = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(kept.len() as u64 <= super::TRIMMED && kept.len() > 400_000);
        assert!(kept.starts_with("line ") && kept.ends_with("line 299999\n") && text.ends_with(&kept));
    }
}
