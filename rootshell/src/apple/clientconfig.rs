//! Developer portal › Anisette on this iPhone › Client configuration, with the
//! fields of SideStore's page of that name: what this iPhone's own anisette
//! engine tells Apple it is. A value left out is siboot X's own. Servers keep
//! what they say themselves: none of this reaches a sign-in made through one.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::anisette::{CURRENT_MAC_CLIENT_INFO, CURRENT_MAC_USER_AGENT};
use crate::{logf, state};

/// siboot X's own Xcode version and language (GrandSlam and the developer services).
pub const XCODE: &str = "14.2 (14C18)";
pub const LOCALE: &str = "en_US";

/// The values set, by their key in SideStore's file.
pub type Config = BTreeMap<&'static str, String>;

struct Field {
    key: &'static str,
    /// The other names it goes by in a file: an older SideStore's, a server's, the header's.
    others: &'static [&'static str],
    title: &'static str,
    fits: fn(&str) -> bool,
    /// How to say what it has to look like.
    looks: &'static str,
}

fn len(v: &str, max: usize) -> bool {
    (1..=max).contains(&v.len())
}

fn all(v: &str, max: usize, ok: fn(u8) -> bool) -> bool {
    len(v, max) && v.bytes().all(ok)
}

/// `<model> <system;version;build> <app>`
fn is_client_info(v: &str) -> bool {
    let Some(parts) = v.strip_prefix('<').and_then(|v| v.strip_suffix('>')) else { return false };
    let parts: Vec<&str> = parts.split("> <").collect();
    let [model, system, app] = parts[..] else { return false };
    let system: Vec<&str> = system.split(';').collect();
    v.bytes().all(|b| (b' '..=b'~').contains(&b)) && !parts.concat().contains(['<', '>'])
        && len(model, 64) && !model.contains(';') && len(app, 256)
        && system.len() == 3 && system.iter().all(|s| len(s, 32))
}

fn is_uuid(v: &str) -> bool {
    v.len() == 36 && v.bytes().enumerate().all(|(n, b)| if matches!(n, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

fn is_locale(v: &str) -> bool {
    let mut parts = v.split(['_', '-']);
    parts.next().is_some_and(|l| (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphabetic()))
        && parts.clone().count() <= 3 && parts.all(|p| p.len() >= 2 && all(p, 8, |b| b.is_ascii_alphanumeric()))
}

const FIELDS: [Field; 9] = [
    Field { key: "clientInfo", others: &["client_info", "X-Mme-Client-Info", "X-MMe-Client-Info"], title: "Client Info",
            fits: is_client_info,
            looks: "looks like <MacBookPro18,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>" },
    Field { key: "userAgent", others: &["user_agent", "User-Agent"], title: "User Agent",
            fits: |v| all(v, 256, |b| (b' '..=b'~').contains(&b)), looks: "is one line of plain letters" },
    Field { key: "customDeviceID", others: &["custom_device_id", "deviceUniqueIdentifier", "X-Mme-Device-Id"],
            title: "Device Identifier", fits: is_uuid, looks: "is a UUID" },
    Field { key: "customLocalUserID", others: &["custom_local_user_id", "localUserID", "X-Apple-I-MD-LU"],
            title: "Local User ID", fits: |v| all(v, 128, |b| b.is_ascii_graphic()), looks: "is letters and digits, with no space" },
    Field { key: "customSerialNumber", others: &["custom_serial_number", "serialNumber", "X-Apple-I-SRL-NO"],
            title: "Serial Number", fits: |v| all(v, 32, |b| b.is_ascii_alphanumeric()), looks: "is letters and digits" },
    Field { key: "customRoutingInfo", others: &["custom_routing_info", "routingInfo", "X-Apple-I-MD-RINFO"],
            title: "Routing Info", fits: |v| all(v, 19, |b| b.is_ascii_digit()), looks: "is a number" },
    Field { key: "customLocale", others: &["custom_locale", "locale", "X-Apple-Locale"], title: "Locale",
            fits: is_locale, looks: "looks like en_US" },
    Field { key: "customTimeZone", others: &["custom_time_zone", "timeZone", "X-Apple-I-TimeZone"], title: "Time Zone",
            fits: |v| all(v, 64, |b| b.is_ascii_alphanumeric() || b"_+:/ -".contains(&b)), looks: "looks like UTC or EDT" },
    Field { key: "customXcodeVersion", others: &["custom_xcode_version", "xcodeVersion", "X-Xcode-Version"],
            title: "Xcode Version", fits: |v| all(v, 64, |b| b.is_ascii_alphanumeric() || b".() ".contains(&b)),
            looks: "looks like 26.0 (26A242)" },
];
/// What Apple is told when an identity is made: with another of these it's
/// another Mac, with an identity of its own.
const IDENTITY: [&str; 3] = ["clientInfo", "customDeviceID", "customLocalUserID"];

/// siboot X's own value; empty where it's the identity's or Apple's, or not sent at all.
fn own(key: &str) -> &'static str {
    match key {
        "clientInfo" => CURRENT_MAC_CLIENT_INFO,
        "userAgent" => CURRENT_MAC_USER_AGENT,
        "customLocale" => LOCALE,
        "customXcodeVersion" => XCODE,
        _ => "",
    }
}

pub fn defaults() -> Value {
    FIELDS.iter().map(|f| (f.key.to_string(), Value::from(own(f.key)))).collect::<serde_json::Map<_, _>>().into()
}

fn clean_one(f: &Field, v: Option<&Value>) -> Result<Option<String>, String> {
    let v = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(v)) => v.trim(),
        Some(_) => return Err(format!("{} isn't text.", f.title)),
    };
    // Apple refuses the newer spelling since November 2026 (Claim::info does the same for a server's).
    let v = if f.key == "clientInfo" {
        v.split_whitespace().collect::<Vec<_>>().join(" ").replacen("<macOS;", "<Mac OS X;", 1)
    } else {
        v.to_string()
    };
    if v.is_empty() || v == own(f.key) {
        return Ok(None);
    }
    if !(f.fits)(&v) {
        return Err(format!("{} {}.", f.title, f.looks));
    }
    Ok(Some(v))
}

/// The values that differ from siboot X's own, checked; the error says which
/// one can't be sent.
pub fn clean(values: &Value) -> Result<Config, String> {
    let mut out = Config::new();
    for f in &FIELDS {
        if let Some(v) = clean_one(f, values.get(f.key))? {
            out.insert(f.key, v);
        }
    }
    Ok(out)
}

/// What's saved. A value that couldn't be sent (settings.json edited by hand)
/// counts as left out.
pub fn current() -> Config {
    let saved = &state::settings()["anisette_client"];
    FIELDS.iter().filter_map(|f| Some((f.key, clean_one(f, saved.get(f.key)).ok()??))).collect()
}

pub fn save(values: &Config) {
    state::save_settings(&json!({"anisette_client": values}));
}

fn found(text: &str) -> Result<Value, String> {
    let d: Value = serde_json::from_str(text).map_err(|_| "That isn't JSON.")?;
    let d = d.as_object().ok_or("That isn't a client configuration.")?;
    let mut out = serde_json::Map::new();
    for f in &FIELDS {
        if let Some(v) = std::iter::once(&f.key).chain(f.others).find_map(|n| d.get(*n).filter(|v| !v.is_null())) {
            out.insert(f.key.into(), v.clone());
        }
    }
    if !d.is_empty() && out.is_empty() {
        return Err("That isn't a client configuration.".into());
    }
    Ok(out.into())
}

/// The values in a configuration file, SideStore's or one siboot X or iLoader X
/// exported, or in a server's answer.
pub fn parse(text: &str) -> Result<Config, String> {
    clean(&found(text)?)
}

/// `parse`, over the values set: those the text names, siboot X's own or not,
/// take their place, and the others stay.
pub fn parse_over(text: &str, mut set: Config) -> Result<Config, String> {
    let named = found(text)?;
    set.retain(|k, _| named.get(*k).is_none());
    set.extend(clean(&named)?);
    Ok(set)
}

/// As SideStore exports it: the client info and user agent always, the others
/// only when set.
pub fn as_json(values: &Config) -> String {
    let mut full = values.clone();
    for key in ["clientInfo", "userAgent"] {
        full.entry(key).or_insert_with(|| own(key).into());
    }
    serde_json::to_string_pretty(&full).unwrap_or_default()
}

/// What tells the identities apart: "" for siboot X's own Mac.
pub fn identity(values: &Config) -> String {
    if !IDENTITY.iter().any(|k| values.contains_key(k)) {
        return String::new();
    }
    let told: Vec<&str> = IDENTITY.iter().map(|k| values.get(k).map_or("", String::as_str)).collect();
    hex::encode(&Sha256::digest(told.join("\n").as_bytes())[..4])
}

/// A server and its /v3/client_info as text: the first of `servers` that answers.
pub async fn fetch(http: &crate::http::Client, servers: &[String]) -> Result<(String, String), String> {
    let mut why = "no server to ask".to_string();
    for server in servers {
        let asked = async {
            let text = http.get(format!("{server}/v3/client_info")).timeout(Duration::from_secs(15)).send().await
                .map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?
                .text().await.map_err(|e| e.to_string())?;
            shown(&text)
        }.await;
        match asked {
            Ok(text) => return Ok((server.clone(), text)),
            Err(e) => {
                why = format!("{}: {e}", server.split("://").last().unwrap_or(server));
                logf!("anisette: client info: {why}");
            }
        }
    }
    Err(format!("No anisette server answered ({why})"))
}

/// A server's answer as the page shows it, once it's one.
fn shown(text: &str) -> Result<String, String> {
    if text.len() > 16384 {
        return Err("its answer is too long".into());
    }
    parse(text)?;
    serde_json::from_str::<Value>(text).and_then(|v| serde_json::to_string_pretty(&v)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: &str = "<Mac15,3> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>";

    #[test]
    fn what_couldnt_be_sent_is_refused() {
        for bad in [json!({"clientInfo": "a Mac"}), json!({"clientInfo": "<a> <b;1> <c>"}), json!({"clientInfo": "<a> <b;1;2> <c<d>"}),
                    json!({"userAgent": "akd\r\nX: y"}), json!({"customDeviceID": "123"}), json!({"customRoutingInfo": "abc"}),
                    json!({"customLocale": "it IT"}), json!({"customLocale": "_IT"}), json!({"customSerialNumber": "é"}),
                    json!({"customTimeZone": "UTC\nX: y"}), json!({"customXcodeVersion": 26})] {
            assert!(clean(&bad).is_err(), "{bad}");
        }
        assert!(clean(&defaults()).unwrap().is_empty(), "siboot X's own values count as left out");
        let good = clean(&json!({"clientInfo": MAC.replace("Mac OS X", "macOS"), "customLocale": "zh-Hans_CN", "other": "x",
                                 "customDeviceID": "01234567-89AB-CDEF-0123-456789ABCDEF", "userAgent": " "})).unwrap();
        assert_eq!((good["clientInfo"].as_str(), good.len()), (MAC, 3));
        let _home = state::test_home();
        // The settings' file is read leniently: the rest of it still counts.
        state::save_settings(&json!({"anisette_client": {"customLocale": "it\nIT", "customTimeZone": "UTC"}}));
        assert_eq!(current(), Config::from([("customTimeZone", "UTC".into())]));
        let _ = std::fs::remove_file(state::path("settings.json"));
    }

    #[test]
    fn files_and_servers() {
        let set = parse(&json!({"clientInfo": MAC, "userAgent": "akd/9", "customLocale": "it_IT"}).to_string()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&as_json(&set)).unwrap(),
                   json!({"clientInfo": MAC, "userAgent": "akd/9", "customLocale": "it_IT"}));
        // A server's answer goes over what it names, and leaves the rest.
        let set = parse_over(&json!({"client_info": MAC.replace("15,3", "16,1"), "user_agent": "akd/8"}).to_string(), set).unwrap();
        assert_eq!((set["clientInfo"].contains("16,1"), set["userAgent"].as_str(), set["customLocale"].as_str()),
                   (true, "akd/8", "it_IT"));
        let set = parse_over(&json!({"client_info": CURRENT_MAC_CLIENT_INFO}).to_string(), set).unwrap();
        assert!(!set.contains_key("clientInfo"), "siboot X's own value takes the place of one set");
        let set = parse(r#"{"serialNumber": "0", "X-Apple-I-MD-LU": "7"}"#).unwrap();
        assert_eq!(set, Config::from([("customSerialNumber", "0".into()), ("customLocalUserID", "7".into())]));
        for text in ["nonsense", "[]", r#"{"some": "file"}"#, r#"{"locale": 3}"#] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse("{}").unwrap().is_empty());
        assert!(shown("<html>").is_err() && shown(r#"{"client_info": "<a> <b;1;2> <c>", "user_agent": null}"#).is_ok());
    }

    #[test]
    fn the_three_builds_name_an_identity_the_same() {
        assert_eq!(identity(&Config::from([("customTimeZone", "UTC".into())])), "");
        // hashlib.sha256(b"\n\n7").hexdigest()[:8]
        assert_eq!(identity(&Config::from([("customLocalUserID", "7".into())])), IDENTITY_OF_7);
    }
    const IDENTITY_OF_7: &str = "5c7923d1";
}
