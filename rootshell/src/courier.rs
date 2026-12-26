//! SideStore and AltStore opening signed in, with the Apple ID that signs
//! them.
//!
//! Neither has a way to be told an account that doesn't end in a question, so
//! siboot X does as iLoader X does (`StoreSignIn.swift`): it adds a small
//! library, SignInCourier (iLoader X's signin-courier/,
//! assets/SignInCourier.bin here), to the store it signs, and leaves a note in
//! the store's container once it's installed. The first time the store opens,
//! the library moves the note into the store's Keychain, marks the account
//! active in its database and deletes it.
//!
//! SideStore takes the developer-portal token of this sign-in in place of the
//! password. AltStore, and SideStore builds from before it kept tokens, sign
//! in with the password only: they get it when the user turned that on and
//! signed in while siboot X was open, since siboot X never saves it.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use plist::{Dictionary, Value};

use crate::catalog::{version_numbers, Build};
use crate::handoff::SignIn;

pub const LIBRARY: &str = "SignInCourier.dylib";
pub const LOAD_PATH: &str = "@executable_path/Frameworks/SignInCourier.dylib";
/// The library, as iLoader X builds it.
pub const BINARY: &[u8] = include_bytes!("../assets/SignInCourier.bin");
/// In every SideStore build that signs in with a token: the Keychain name it
/// keeps it under.
pub const TOKEN_MARKER: &[u8] = b"appleIDXcodeToken";
/// How long a store that isn't opened keeps its note: the library throws away
/// an older one unread.
const LIFETIME: u64 = 7 * 86400;

/// The Keychain services `build` may keep its sign-in under: SideStore uses
/// LiveContainer's bundle ID inside it, and its own in older builds. Empty for
/// an app that isn't one of these stores.
pub fn services(build: Build) -> &'static [&'static str] {
    match build {
        Build::SideStore => &["com.SideStore.SideStore"],
        Build::LiveContainer => &["com.kdt.livecontainer", "com.SideStore.SideStore"],
        Build::AltStore => &["com.rileytestut.AltStore"],
        _ => &[],
    }
}

/// Where the note goes in the container: the store's own Library, which the
/// Files app doesn't show (in LiveContainer it's inside Documents, which it
/// does).
pub fn note_path(build: Build) -> &'static str {
    if build == Build::LiveContainer { "Documents/SideStore/Library/Preferences/signin-courier.plist" }
    else { "Library/Preferences/signin-courier.plist" }
}

/// Whether SideStore keeps to iOS's 3 apps for a free Apple ID on `ios`: it
/// doesn't where the limit could be lifted, before 18.7.2 and on 26.0 and
/// 26.0.1.
fn limits_active_apps(ios: &str) -> bool {
    let v: Vec<u64> = version_numbers(ios).into_iter().take(3).collect();
    match v.first() {
        None => false,
        Some(18) => v >= vec![18, 7, 2],
        Some(_) => v >= vec![26, 0, 2],
    }
}

fn text(v: &str) -> Value {
    Value::String(v.into())
}

fn dictionary<const N: usize>(pairs: [(&str, Value); N]) -> Dictionary {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// The note for `build`, just installed (its format is in iLoader X's
/// SignInCourier.m); None when the sign-in lacks what that store needs.
pub fn note(build: Build, takes_token: bool, s: &SignIn, udid: &str, ios: &str, now: u64) -> Option<Dictionary> {
    if s.email.is_empty() || s.team.is_empty() {
        return None;
    }
    let mut until = now + LIFETIME;
    let mut keychain = dictionary([("appleIDEmailAddress", text(&s.email))]);
    let mut defaults = Dictionary::new();
    if takes_token {
        if s.adsid.is_empty() || s.token.is_empty() || s.anisette_adi_pb.is_empty() {
            return None;
        }
        // The token goes with the identity it was issued to.
        keychain.extend(dictionary([("appleIDAdsid", text(&s.adsid)), ("appleIDXcodeToken", text(&s.token)),
                                    ("identifier", text(&B64.encode(s.anisette_identifier))),
                                    ("adiPb", text(&B64.encode(&s.anisette_adi_pb)))]));
        if !udid.is_empty() {
            keychain.insert("deviceUDID".into(), text(udid));
        }
        if s.token_expires > 0 {
            until = until.min(s.token_expires);
        }
        // Signing has just registered the device with this team.
        defaults.insert("isDeviceRegistered".into(), Value::Boolean(true));
    } else if !s.password.is_empty() {
        keychain.insert("appleIDPassword".into(), text(&s.password));
    } else {
        return None;
    }
    if !s.p12.is_empty() {
        keychain.insert("signingCertificate".into(), Value::Data(s.p12.clone()));
        keychain.insert("signingCertificatePassword".into(), text(&s.p12_password));
    }
    if s.team_type == 1 && (build == Build::AltStore || limits_active_apps(ios)) {
        defaults.insert("activeAppsLimit".into(), Value::Integer(3.into()));
    }
    let (identifier, first, last) = &s.developer;
    let or = |a: &str, b: &str| text(if a.is_empty() { b } else { a });
    Some(dictionary([
        ("format", Value::Integer(1.into())),
        ("services", Value::Array(services(build).iter().map(|n| text(n)).collect())),
        ("keychain", Value::Dictionary(keychain)),
        ("defaults", Value::Dictionary(defaults)),
        ("until", Value::Date((std::time::UNIX_EPOCH + std::time::Duration::from_secs(until)).into())),
        ("account", Value::Dictionary(dictionary([
            ("identifier", or(identifier, &s.team)), ("appleID", text(&s.email)),
            ("firstName", text(first)), ("lastName", text(last))]))),
        ("team", Value::Dictionary(dictionary([
            ("identifier", text(&s.team)), ("name", or(&s.team_name, &s.email)),
            ("type", Value::Integer(s.team_type.into()))]))),
    ]))
}

/// What an install may do to a store: add the library (`on`), rely on a token
/// (`token`: not one made with this iPhone's own anisette, which no other app
/// can use) or on the password (`password`: it may be handed over and is at
/// hand).
#[derive(Clone, Copy, Debug)]
pub struct Choice {
    pub on: bool,
    pub token: bool,
    pub password: bool,
}

impl Choice {
    /// (Add the library, the store takes the token.)
    pub fn takes(self, build: Build, binary_has_token: bool) -> (bool, bool) {
        let takes_token = self.token && build != Build::AltStore && binary_has_token;
        (self.on && (takes_token || self.password), takes_token)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    pub fn sign_in(password: &str) -> SignIn {
        SignIn { email: "a@b.c".into(), adsid: "000123".into(), team: "ABCDE12345".into(), token: "tok".into(),
                 token_expires: 1_900_000_000, p12: vec![1, 2], p12_password: "MACHINE-ID".into(),
                 anisette_identifier: [7; 16], anisette_adi_pb: vec![9; 40],
                 anisette_servers: vec!["https://ani.example".into()], password: password.into(), team_name: "Ann".into(),
                 team_type: 1, developer: ("42".into(), "Ann".into(), "Bee".into()) }
    }

    fn part<'a>(d: &'a Dictionary, k: &str) -> &'a Dictionary {
        d[k].as_dictionary().unwrap()
    }

    #[test]
    fn the_note_for_a_store_that_takes_the_token() {
        let n = note(Build::SideStore, true, &sign_in("secret"), "UDID", "26.1", NOW).unwrap();
        let k = part(&n, "keychain");
        for (key, want) in [("appleIDEmailAddress", "a@b.c"), ("appleIDAdsid", "000123"), ("appleIDXcodeToken", "tok"),
                            ("identifier", "BwcHBwcHBwcHBwcHBwcHBw=="), ("deviceUDID", "UDID"),
                            ("signingCertificatePassword", "MACHINE-ID")] {
            assert_eq!(k[key].as_string(), Some(want), "{key}");
        }
        assert_eq!(k["adiPb"].as_string().map(|t| B64.decode(t).unwrap()), Some(vec![9; 40]));
        assert_eq!(k["signingCertificate"].as_data(), Some(&[1u8, 2][..]));
        let whole = String::from_utf8(crate::pairing::record::plist_xml(&n)).unwrap();
        assert!(!whole.contains("secret"), "the password isn't needed, so it isn't there");
        assert!(whole.contains("<date>2027-01-22T08:00:00Z</date>"), "{whole}");
        let d = part(&n, "defaults");
        assert_eq!((d["isDeviceRegistered"].as_boolean(), d["activeAppsLimit"].as_signed_integer()), (Some(true), Some(3)));
        assert_eq!(part(&n, "account")["identifier"].as_string(), Some("42"));
        assert_eq!((part(&n, "team")["name"].as_string(), part(&n, "team")["type"].as_signed_integer()), (Some("Ann"), Some(1)));
        let mut lacking = sign_in("secret");
        lacking.anisette_adi_pb.clear();
        assert!(note(Build::SideStore, true, &lacking, "", "", NOW).is_none());
    }

    #[test]
    fn the_note_for_altstore() {
        assert!(note(Build::AltStore, false, &sign_in(""), "U", "26.1", NOW).is_none());
        let n = note(Build::AltStore, false, &sign_in("secret"), "U", "17.0", NOW).unwrap();
        let k = part(&n, "keychain");
        assert_eq!(k["appleIDPassword"].as_string(), Some("secret"));
        assert!(k.get("appleIDXcodeToken").is_none() && part(&n, "defaults").get("isDeviceRegistered").is_none());
        assert_eq!(part(&n, "defaults")["activeAppsLimit"].as_signed_integer(), Some(3));
    }

    #[test]
    fn ios_that_limits_a_free_apple_id() {
        for (ios, limited) in [("17.7", false), ("18.7.1", false), ("18.7.2", true), ("26.0", false), ("26.0.1", false),
                               ("26.0.2", true), ("27.0", true), ("", false)] {
            assert_eq!(limits_active_apps(ios), limited, "{ios}");
        }
    }

    #[test]
    fn what_an_install_may_do() {
        let choice = |on, token, password| Choice { on, token, password };
        assert_eq!(choice(true, true, false).takes(Build::SideStore, true), (true, true));
        assert_eq!(choice(true, true, false).takes(Build::SideStore, false), (false, false));
        assert_eq!(choice(true, false, false).takes(Build::SideStore, true), (false, false));
        assert_eq!(choice(true, true, true).takes(Build::AltStore, true), (true, false));
        assert!(!choice(false, true, true).takes(Build::SideStore, true).0);
        assert_eq!(note_path(Build::LiveContainer), "Documents/SideStore/Library/Preferences/signin-courier.plist");
        assert!(crate::sign::codesign::is_macho(BINARY) && services(Build::Madeira).is_empty());
    }
}
