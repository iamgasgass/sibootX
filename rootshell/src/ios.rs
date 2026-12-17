//! This iPhone's iOS version, for what depends on it (siboot 2.4.0): below
//! iOS 27 Settings has no Pair with siboot X, so this iPhone takes a pairing
//! file made on a computer (pairing/imported.rs), and from iOS 26.4 lockdownd
//! hangs up on the loopback (device/lockdown.rs).
//!
//! a-Shell reads it from the Darwin kernel it runs on; siboot X in iSH and
//! rootshell has none to read (iSH says Linux 4.20.69-ish, rootshell's
//! WebAssembly no kernel at all). So it's what was seen last, kept in
//! `this-ios`: what this iPhone said over its tunnel (ProductVersion), or
//! what Safari says opening siboot X's page (its `Version/26.3`, which is
//! iOS's, Safari being part of it). `$SIBOOTX_IOS` ("26.3") stands in for
//! both, in tests and where neither has been seen yet.

use std::sync::Mutex;

/// The version last seen, as read from `this-ios` (None: not read yet).
static SEEN: Mutex<Option<Option<(u32, u32)>>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// "26.3", "18", "17.4.1" as (major, minor); None when it isn't one.
pub fn parse(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().split('.');
    let major: u32 = parts.next()?.trim().parse().ok()?;
    let minor: u32 = match parts.next() {
        Some(p) => p.trim().parse().ok()?,
        None => 0,
    };
    (major > 0).then_some((major, minor))
}

/// This iPhone's iOS as (major, minor), or None when it can't be told.
pub fn version() -> Option<(u32, u32)> {
    if let Some(v) = std::env::var("SIBOOTX_IOS").ok().as_deref().and_then(parse) {
        return Some(v);
    }
    let mut seen = lock(&SEEN);
    if seen.is_none() {
        let kept = std::fs::read_to_string(crate::state::path("this-ios")).unwrap_or_default();
        *seen = Some(parse(&kept));
    }
    seen.flatten()
}

/// This iPhone's iOS for the page and messages ("26.3"), or "".
pub fn text() -> String {
    version().map(|(a, b)| format!("{a}.{b}")).unwrap_or_default()
}

/// Notes the iOS this iPhone runs, as `from` (its tunnel, the page) saw it.
pub fn note(v: (u32, u32), from: &str) {
    let mut seen = lock(&SEEN);
    if *seen == Some(Some(v)) {
        return;
    }
    *seen = Some(Some(v));
    drop(seen);
    let _ = crate::state::write_private(&crate::state::path("this-ios"), format!("{}.{}", v.0, v.1).as_bytes());
    crate::logf!("ios: this iPhone runs iOS {}.{} (as {from} says)", v.0, v.1);
}

/// What this iPhone said over its tunnel (ProductVersion, "18.5.1").
pub fn note_device(product_version: &str) {
    if let Some(v) = parse(product_version) {
        note(v, "its tunnel");
    }
}

/// What a request's User-Agent says of iOS, when it does for sure: Safari's
/// `Version/18.5` (Safari is iOS's: its version is iOS's); without it, the
/// system's `OS 17_4 like Mac OS X`, except iOS 26's frozen `18_6`, which
/// every later iOS says too.
pub fn from_user_agent(ua: &str) -> Option<(u32, u32)> {
    let apple = ua.contains("iPhone") || ua.contains("iPad") || ua.contains("Macintosh");
    if !apple || !ua.contains("AppleWebKit") {
        return None;
    }
    if ua.contains("Safari/") && !["CriOS/", "FxiOS/", "EdgiOS/", "OPiOS/"].iter().any(|b| ua.contains(b)) {
        if let Some(rest) = ua.split("Version/").nth(1) {
            let v: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            if let Some(v) = parse(&v) {
                return Some(v);
            }
        }
    }
    // "CPU iPhone OS 17_2 like Mac OS X": the word before " like Mac OS X".
    let (before, _) = ua.split_once(" like Mac OS X")?;
    let os = before.rsplit(' ').next()?;
    if !os.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return None;
    }
    let v = parse(&os.replace('_', "."))?;
    (v != (18, 6)).then_some(v)
}

/// What the page's User-Agent says (web.rs), noted when it says it for sure.
pub fn note_page(ua: &str) {
    if let Some(v) = from_user_agent(ua) {
        note(v, "Safari");
    }
}

#[cfg(test)]
pub fn forget_seen() {
    *lock(&SEEN) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_user_agents() {
        assert_eq!(parse("26.3"), Some((26, 3)));
        assert_eq!(parse("18"), Some((18, 0)));
        assert_eq!(parse("17.4.1"), Some((17, 4)));
        assert_eq!(parse(""), None);
        assert_eq!(parse("x.1"), None);
        let safari = |os: &str, version: &str| format!("Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) \
            AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Mobile/15E148 Safari/604.1");
        assert_eq!(from_user_agent(&safari("18_5", "18.5")), Some((18, 5)));
        assert_eq!(from_user_agent(&safari("18_6", "26.3")), Some((26, 3)), "iOS 26's frozen OS: Safari's version");
        assert_eq!(from_user_agent(&safari("17_4_1", "17.4.1")), Some((17, 4)));
        // A web view says no Version: its OS, unless it's the frozen one.
        let view = |os: &str| format!("Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) AppleWebKit/605.1.15 \
            (KHTML, like Gecko) Mobile/15E148");
        assert_eq!(from_user_agent(&view("17_2")), Some((17, 2)));
        assert_eq!(from_user_agent(&view("18_6")), None);
        // Chrome says its own version: the OS only.
        let chrome = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                      CriOS/140.0.0.0 Mobile/15E148 Safari/604.1";
        assert_eq!(from_user_agent(chrome), None);
        assert_eq!(from_user_agent("curl/8.0"), None);
    }

    #[test]
    fn kept_and_overridden() {
        let _home = crate::state::test_home();
        std::env::remove_var("SIBOOTX_IOS");
        let _ = std::fs::remove_file(crate::state::path("this-ios"));
        forget_seen();
        assert_eq!(version(), None);
        note_device("18.5.1");
        assert_eq!(text(), "18.5");
        forget_seen();
        assert_eq!(version(), Some((18, 5)), "kept between runs");
        std::env::set_var("SIBOOTX_IOS", "26.4");
        assert_eq!(version(), Some((26, 4)));
        std::env::remove_var("SIBOOTX_IOS");
        let _ = std::fs::remove_file(crate::state::path("this-ios"));
        forget_seen();
    }
}
