//! Where siboot X keeps its files, and how secrets are written.

use std::io::Write;
use std::path::{Path, PathBuf};

/// `$SIBOOTX_HOME`, else `~/.sibootx` (rootshell gives a program `HOME=/`,
/// its Documents folder; the Files app doesn't show a folder that starts
/// with a dot).
pub fn home() -> PathBuf {
    if let Some(dir) = std::env::var_os("SIBOOTX_HOME") {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join(".sibootx")
}

pub fn path(name: &str) -> PathBuf {
    home().join(name)
}

/// There while a run goes on (and after one was stopped by Ctrl-C): the
/// `sibootx` command then asks it first (main.rs `join`).
pub fn live_path() -> PathBuf {
    path("live")
}

/// Ends siboot X: no longer running.
pub fn end(code: i32) -> ! {
    let _ = std::fs::remove_file(live_path());
    // The WireGuard port, let go before the next build (an update's) binds it.
    #[cfg(not(target_arch = "wasm32"))]
    crate::device::wireguard::stop();
    std::process::exit(code)
}

/// Writes `data` whole or not at all (pairing records, sessions, keys): to
/// a file beside it, then in its place. They stay in rootshell's own folder
/// (~ is rootshell's Documents), in .sibootx.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        crate::rootshell::files::make_dirs(dir)?;
    }
    // Its own file beside it for each write: two threads writing the same
    // file (the device search noting an iPhone while a task does) each
    // replace it whole, and two files of one name with other extensions
    // (pairing.plist, pairing.json) never share one.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{nanos:x}-{n}.tmp"));
    let tmp = path.with_file_name(name);
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    crate::rootshell::files::replace(&tmp, path).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); })
}

/// Options (BariStore's settings): the theme, the black background, the
/// install defaults, the anisette server and the user's own, the JIT
/// scripts picked per app. The same file and keys as siboot X's other
/// builds, so a switch file carries them.
pub fn defaults() -> serde_json::Value {
    serde_json::json!({"theme": "system", "oled": false, "increased_memory": true, "remove_extensions": false, "main_profile": true,
                       "anisette": "",
                       // The server to go back to from this iPhone's own engine.
                       "anisette_before": "", "anisette_servers": [], "jit_scripts": {},
                       // A refresh renews profiles only where it can (AltStore's, SideStore's, BariStore 1.5.3's).
                       "quick_refresh": true,
                       // This iPhone reached without a VPN first (device/direct.rs, iSH).
                       "direct_connection": true,
                       // An install through the backup connection waits before the sign-in and before installing, for a
                       // VPN Apple is only reached through.
                       "pause_vpn": false,
                       // SideStore and AltStore open signed in; with the password where a token isn't enough (courier.rs).
                       "store_sign_in": true, "store_password": false,
                       // What this iPhone's own anisette engine says it is (apple/clientconfig.rs);
                       // a reset of adi.pb leaves it when kept.
                       "anisette_client": {}, "keep_anisette_client": true,
                       // The page's main and secondary color, six hex digits ("" is garnet).
                       "color": "", "color2": ""})
}

static SETTINGS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn same_kind(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// Known keys of `patch` with the same kind of value replace the saved ones.
fn merge(into: &mut serde_json::Value, patch: &serde_json::Value) {
    if let (Some(into), Some(patch)) = (into.as_object_mut(), patch.as_object()) {
        for (k, v) in patch {
            if let Some(old) = into.get_mut(k) {
                if same_kind(old, v) {
                    *old = v.clone();
                }
            }
        }
    }
}

pub fn settings() -> serde_json::Value {
    let mut s = defaults();
    if let Some(saved) = std::fs::read(path("settings.json")).ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        merge(&mut s, &saved);
    }
    if !matches!(s["theme"].as_str(), Some("system" | "light" | "dark")) {
        s["theme"] = "system".into();
    }
    for key in ["color", "color2"] {
        if !s[key].as_str().is_some_and(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_hexdigit())) {
            s[key] = "".into();
        }
    }
    s
}

/// One setting, as text ("" when unset).
pub fn setting_text(key: &str) -> String {
    settings()[key].as_str().unwrap_or("").to_string()
}

pub fn save_settings(patch: &serde_json::Value) -> serde_json::Value {
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = settings();
    merge(&mut s, patch);
    let _ = write_private(&path("settings.json"), s.to_string().as_bytes());
    s
}

/// Removes a folder and everything in it, quietly.
pub fn remove_tree(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// A new path for a test's files: the system's temporary folder, or
/// rootshell's /tmp (WASI has no `temp_dir` and no process id).
#[cfg(test)]
pub fn scratch(name: &str) -> PathBuf {
    let base = if cfg!(target_os = "wasi") { PathBuf::from("/tmp") } else { std::env::temp_dir() };
    base.join(format!("sibootx-{:08x}-{name}", rand::random::<u32>()))
}

/// Tests that use siboot X's folder: one scratch folder for the whole run,
/// and one such test at a time.
#[cfg(test)]
pub fn test_home() -> std::sync::MutexGuard<'static, ()> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONCE.call_once(|| std::env::set_var("SIBOOTX_HOME", scratch("home")));
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::create_dir_all(home());
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_keep_only_known_keys_of_their_kind() {
        let _home = test_home();
        let _ = std::fs::remove_file(path("settings.json"));
        assert_eq!(settings(), defaults());
        save_settings(&serde_json::json!({"theme": "dark", "oled": "yes", "other": 1, "anisette_servers": ["https://a"]}));
        let s = settings();
        assert_eq!(s["theme"], "dark");
        assert_eq!(s["oled"], false);
        assert!(s.get("other").is_none());
        assert_eq!(s["anisette_servers"][0], "https://a");
        std::fs::write(path("settings.json"), br#"{"theme": "purple"}"#).unwrap();
        assert_eq!(settings()["theme"], "system");
        save_settings(&serde_json::json!({"color": "2669ED", "color2": "red;}<", "pause_vpn": true}));
        let s = settings();
        assert_eq!((s["color"].as_str(), s["color2"].as_str(), s["pause_vpn"].as_bool()), (Some("2669ED"), Some(""), Some(true)));
        let _ = std::fs::remove_file(path("settings.json"));
    }
}
