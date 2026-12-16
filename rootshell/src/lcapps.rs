//! LiveContainer's apps (Tools › JIT › In LiveContainer, `sibootx openjit lc
//! APP`), read on the iPhone through house_arrest as LiveContainer lists them
//! (LiveContainerSwiftUIApp.swift, LCAppInfo.m; LiveContainer/LiveContainer):
//! each folder Documents/Applications/*.app, its Info.plist and
//! LCAppInfo.plist. Its hidden and locked apps are left out (LiveContainer
//! asks for Face ID before it shows or opens them), and so are the apps it
//! shares with LiveContainer2 and 3: they are in its app group, which
//! house_arrest doesn't open.
//!
//! An app runs with JIT as LiveContainer's own JIT launch does: LiveContainer
//! started under the debugger with the app's folder as its `selected`
//! setting, which LiveContainerMain (LCBootstrap.m) reads before anything
//! else; here the launch argument `-selected FOLDER` (NSUserDefaults reads its
//! arguments first), so the app opens at once, with no LiveContainer screen in
//! between. An app LiveContainer never ran gets its data container first, as
//! LiveContainer's own run does (`give_container`).

use crate::device::services::Afc;
use crate::logf;
use crate::state;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};

pub const APPS: &str = "/Documents/Applications";
pub const DATA: &str = "/Documents/Data/Application";
/// LiveContainer's SharedModel.keychainAccessGroupCount.
pub const KEYCHAIN_GROUPS: u64 = 128;
const MOST: usize = 4 << 20;
pub const SAVED: &str = "lc-apps.json";
/// An app inside LiveContainer in Tools › JIT's saved scripts: "lc:" and its identifier.
pub const PREFIX: &str = "lc:";

/// An app as the page gets it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LcApp {
    pub folder: String,
    pub bundle_id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub jit: bool,
}

async fn read_plist(afc: &mut Afc, path: &str) -> Option<Dictionary> {
    let data = afc.read_file(path, MOST).await.ok()?;
    match plist::from_bytes::<Value>(&data) {
        Ok(Value::Dictionary(d)) => Some(d),
        Ok(_) => None,
        Err(e) => {
            logf!("livecontainer: {path} not read: {e}");
            None
        }
    }
}

fn text<'a>(d: &'a Dictionary, key: &str) -> &'a str {
    d.get(key).and_then(Value::as_string).unwrap_or("")
}

fn yes(d: &Dictionary, key: &str) -> bool {
    d.get(key).and_then(Value::as_boolean) == Some(true)
}

/// An app from its Info.plist and LCAppInfo.plist (LCAppInfo.m's
/// bundleIdentifier, displayName, version).
pub fn entry(folder: &str, info: &Dictionary, lc: &Dictionary) -> LcApp {
    let original = if yes(lc, "doUseLCBundleId") { text(lc, "LCOrignalBundleIdentifier") } else { "" };
    let bundle_id = if original.is_empty() { text(info, "CFBundleIdentifier") } else { original };
    let name = [text(info, "CFBundleDisplayName"), text(info, "CFBundleName"), text(info, "CFBundleExecutable"), folder]
        .into_iter().find(|n| !n.is_empty()).unwrap_or(folder);
    let version = [text(info, "CFBundleShortVersionString"), text(info, "CFBundleVersion")]
        .into_iter().find(|v| !v.is_empty()).unwrap_or("");
    LcApp { folder: folder.into(), bundle_id: bundle_id.into(), name: name.into(), version: version.into(),
            jit: yes(lc, "isJITNeeded") }
}

/// Not hidden or locked: LiveContainer asks for Face ID before it shows those.
pub fn shown(lc: &Dictionary) -> bool {
    !yes(lc, "isHidden") && !yes(lc, "isLocked")
}

/// The apps in LiveContainer's own Documents (`afc` rooted in its
/// container), by name.
pub async fn read(afc: &mut Afc) -> Vec<LcApp> {
    let Ok(mut folders) = afc.read_dir(APPS).await else { return Vec::new() };
    folders.sort_by_key(|f| f.to_lowercase());
    let mut out = Vec::new();
    for folder in folders.iter().filter(|f| f.ends_with(".app")) {
        if let Some(a) = one(afc, folder, None).await {
            out.push(a);
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// The app in `folder`, when it's shown, has an identifier and (with
/// `want`) is that one.
async fn one(afc: &mut Afc, folder: &str, want: Option<&str>) -> Option<LcApp> {
    let base = format!("{APPS}/{folder}");
    let info = read_plist(afc, &format!("{base}/Info.plist")).await?;
    let lc = read_plist(afc, &format!("{base}/LCAppInfo.plist")).await.unwrap_or_default();
    if !shown(&lc) {
        return None;
    }
    let a = entry(folder, &info, &lc);
    (!a.bundle_id.is_empty() && want.map_or(true, |w| a.bundle_id.to_lowercase() == w)).then_some(a)
}

/// The app with `bundle_id` (as LiveContainer names it, in any case), read
/// anew: its folder as last seen first, else every folder; None when
/// LiveContainer doesn't have it (or hides or locks it).
pub async fn find(afc: &mut Afc, bundle_id: &str, before: &[LcApp]) -> Option<LcApp> {
    let want = bundle_id.trim().to_lowercase();
    for a in before.iter().filter(|a| a.bundle_id.to_lowercase() == want) {
        if let Some(found) = one(afc, &a.folder, Some(&want)).await {
            return Some(found);
        }
    }
    read(afc).await.into_iter().find(|a| a.bundle_id.to_lowercase() == want)
}

/// What `give_container` writes: the app's LCAppInfo.plist as it becomes,
/// and a new container's folder name and LCContainerInfo.plist; None when
/// the app has its default container already. An app with containers but
/// no default one gets its first as the default.
pub fn container_plan(mut lc: Dictionary, bundle_id: &str, fresh: &str, group: u64)
                      -> Option<(Dictionary, Option<(String, Dictionary)>)> {
    if !text(&lc, "LCDataUUID").is_empty() {
        return None;
    }
    let first = lc.get("LCContainers").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_dictionary).map(|c| text(c, "folderName")).find(|n| !n.is_empty()).map(str::to_string);
    if let Some(name) = first {
        lc.insert("LCDataUUID".into(), Value::String(name));
        return Some((lc, None));
    }
    let mut info = Dictionary::new();
    info.insert("appIdentifier".into(), Value::String(bundle_id.into()));
    info.insert("name".into(), Value::String(fresh.into()));
    info.insert("keychainGroupId".into(), Value::Integer(group.into()));
    info.insert("isolateAppGroup".into(), Value::Boolean(false));
    info.insert("spoofIdentifierForVendor".into(), Value::Boolean(false));
    let mut c = Dictionary::new();
    c.insert("folderName".into(), Value::String(fresh.into()));
    c.insert("name".into(), Value::String(fresh.into()));
    lc.insert("LCContainers".into(), Value::Array(vec![Value::Dictionary(c)]));
    lc.insert("LCDataUUID".into(), Value::String(fresh.into()));
    Some((lc, Some((fresh.to_string(), info))))
}

/// A data container for an app LiveContainer never ran, made as its runApp
/// makes one before the first run (LCAppModel.swift, LCContainer.swift):
/// Data/Application/<UUID> with LCContainerInfo.plist, named in the app's
/// LCAppInfo.plist (LCContainers, LCDataUUID). Launched without one,
/// LiveContainer stops at "Container not found!" (LCBootstrap.m). Whether
/// one was made.
pub async fn give_container(afc: &mut Afc, folder: &str, bundle_id: &str) -> Result<bool, String> {
    let path = format!("{APPS}/{folder}/LCAppInfo.plist");
    let lc = read_plist(afc, &path).await.unwrap_or_default();
    let fresh = uuid::Uuid::new_v4().to_string().to_uppercase();
    let Some((lc, made)) = container_plan(lc, bundle_id, &fresh, rand::random::<u64>() % KEYCHAIN_GROUPS) else {
        return Ok(false);
    };
    if let Some((name, info)) = made {
        for d in ["/Documents/Data".to_string(), DATA.to_string(), format!("{DATA}/{name}")] {
            let _ = afc.mkdir(&d).await;
        }
        write(afc, &format!("{DATA}/{name}/LCContainerInfo.plist"), &info).await?;
    }
    write(afc, &path, &lc).await?;
    logf!("livecontainer: {bundle_id} had no data container: {}", text(&lc, "LCDataUUID"));
    Ok(true)
}

async fn write(afc: &mut Afc, path: &str, d: &Dictionary) -> Result<(), String> {
    let mut data = Vec::new();
    plist::to_writer_binary(&mut data, &Value::Dictionary(d.clone())).map_err(|e| e.to_string())?;
    afc.write_file(path, &mut &data[..], data.len() as u64, &mut |_, _| {}).await
}

// --- kept between runs ---------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct Saved {
    lc: String,
    apps: Vec<serde_json::Value>,
    at: u64,
}

/// LiveContainer's apps as last read (the ones still whole), with its
/// identifier; None when they never were.
pub fn saved() -> Option<(String, Vec<LcApp>)> {
    let d: Saved = serde_json::from_slice(&std::fs::read(crate::devices::path(SAVED)).ok()?).ok()?;
    Some((d.lc, d.apps.into_iter().filter_map(|a| serde_json::from_value(a).ok()).collect()))
}

pub fn save(lc: &str, apps: &[LcApp]) {
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let d = Saved { lc: lc.into(), apps: apps.iter().filter_map(|a| serde_json::to_value(a).ok()).collect(), at };
    if let Ok(data) = serde_json::to_vec(&d) {
        let _ = state::write_private(&crate::devices::path(SAVED), &data);
    }
}

/// An app's name as LiveContainer's apps were last read, else its id.
pub fn name_of(bundle_id: &str) -> String {
    let want = bundle_id.trim().to_lowercase();
    saved().and_then(|(_, apps)| apps.into_iter().find(|a| a.bundle_id.to_lowercase() == want).map(|a| a.name))
        .unwrap_or_else(|| bundle_id.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::services::fake_afc::{afc, Fake};
    use std::cell::RefCell;
    use std::rc::Rc;

    fn dict(pairs: &[(&str, Value)]) -> Dictionary {
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
    }

    fn s(v: &str) -> Value {
        Value::String(v.into())
    }

    fn xml(d: &Dictionary) -> Vec<u8> {
        let mut out = Vec::new();
        plist::to_writer_xml(&mut out, &Value::Dictionary(d.clone())).unwrap();
        out
    }

    /// LiveContainer's container: the apps as LiveContainer keeps them.
    fn container() -> Fake {
        let mut f = Fake::default();
        let mut put = |folder: &str, info: Dictionary, lc: Option<Dictionary>| {
            f.files.insert(format!("{APPS}/{folder}/Info.plist"), xml(&info));
            if let Some(lc) = lc {
                f.files.insert(format!("{APPS}/{folder}/LCAppInfo.plist"), xml(&lc));
            }
        };
        put("Emu.app", dict(&[("CFBundleIdentifier", s("com.example.emu")), ("CFBundleDisplayName", s("Emu")),
                              ("CFBundleShortVersionString", s("2.1"))]),
            Some(dict(&[("isJITNeeded", Value::Boolean(true))])));
        put("Renamed.app", dict(&[("CFBundleIdentifier", s("com.example.game.lc1234")), ("CFBundleName", s("Game")),
                                  ("CFBundleVersion", s("7"))]),
            Some(dict(&[("doUseLCBundleId", Value::Boolean(true)), ("LCOrignalBundleIdentifier", s("com.example.game")),
                        ("LCDataUUID", s("AAAA"))])));
        put("Hidden.app", dict(&[("CFBundleIdentifier", s("com.example.hidden"))]),
            Some(dict(&[("isHidden", Value::Boolean(true))])));
        put("Locked.app", dict(&[("CFBundleIdentifier", s("com.example.locked"))]),
            Some(dict(&[("isLocked", Value::Boolean(true))])));
        put("NoId.app", dict(&[("CFBundleName", s("No id"))]), None);
        f.files.insert(format!("{APPS}/Broken.app/Info.plist"), b"not a plist".to_vec());
        f.files.insert(format!("{APPS}/notes.txt"), Vec::new());
        f
    }

    #[test]
    fn the_apps_as_livecontainer_lists_them() {
        crate::rt::block_on(async {
            let mut a = afc(Rc::new(RefCell::new(container()))).await;
            let apps = read(&mut a).await;
            let seen: Vec<_> = apps.iter().map(|x| (x.name.as_str(), x.bundle_id.as_str(), x.folder.as_str(),
                                                     x.version.as_str(), x.jit)).collect();
            assert_eq!(seen, [("Emu", "com.example.emu", "Emu.app", "2.1", true),
                              ("Game", "com.example.game", "Renamed.app", "7", false)]);
            let mut empty = afc(Rc::new(RefCell::new(Fake::default()))).await;
            assert!(read(&mut empty).await.is_empty(), "no Applications folder: no apps");
        });
    }

    #[test]
    fn found_by_its_identifier_in_any_case_hidden_and_locked_left_out() {
        crate::rt::block_on(async {
            let mut a = afc(Rc::new(RefCell::new(container()))).await;
            assert_eq!(find(&mut a, " COM.EXAMPLE.GAME ", &[]).await.unwrap().folder, "Renamed.app");
            let moved = LcApp { folder: "Old.app".into(), bundle_id: "com.example.emu".into(), name: "Emu".into(),
                                version: String::new(), jit: false };
            assert_eq!(find(&mut a, "com.example.emu", &[moved]).await.unwrap().folder, "Emu.app", "read anew");
            for gone in ["com.example.hidden", "com.example.locked", "com.example.none"] {
                assert!(find(&mut a, gone, &[]).await.is_none(), "{gone}");
            }
        });
    }

    #[test]
    fn an_app_never_run_gets_its_data_container() {
        crate::rt::block_on(async {
            let fake = Rc::new(RefCell::new(container()));
            let mut a = afc(fake.clone()).await;
            assert!(give_container(&mut a, "Emu.app", "com.example.emu").await.unwrap());
            let lc: Dictionary = plist::from_bytes(&fake.borrow().files[&format!("{APPS}/Emu.app/LCAppInfo.plist")]).unwrap();
            let name = text(&lc, "LCDataUUID").to_string();
            assert_eq!(name.len(), 36);
            assert_eq!(lc["isJITNeeded"].as_boolean(), Some(true), "the rest kept");
            let c = lc["LCContainers"].as_array().unwrap()[0].as_dictionary().unwrap();
            assert_eq!((text(c, "folderName"), text(c, "name")), (name.as_str(), name.as_str()));
            let info: Dictionary = plist::from_bytes(
                &fake.borrow().files[&format!("{DATA}/{name}/LCContainerInfo.plist")]).unwrap();
            assert_eq!((text(&info, "appIdentifier"), text(&info, "name")), ("com.example.emu", name.as_str()));
            assert!(info["keychainGroupId"].as_unsigned_integer().unwrap() < KEYCHAIN_GROUPS);
            assert!(fake.borrow().dirs.contains(&format!("{DATA}/{name}")));
            assert!(!give_container(&mut a, "Emu.app", "com.example.emu").await.unwrap(), "once");
            assert!(!give_container(&mut a, "Renamed.app", "com.example.game").await.unwrap(), "it has one");
        });
        let two = dict(&[("LCContainers", Value::Array(vec![
            Value::Dictionary(dict(&[("folderName", s("BBBB")), ("name", s("Work"))])),
            Value::Dictionary(dict(&[("folderName", s("CCCC")), ("name", s("Home"))]))]))]);
        let (lc, made) = container_plan(two, "com.example.two", "NEW", 3).unwrap();
        assert_eq!((text(&lc, "LCDataUUID"), made.is_none()), ("BBBB", true), "its first as the default");
        assert_eq!(lc["LCContainers"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn kept_between_runs() {
        let _home = state::test_home();
        let _ = std::fs::remove_file(state::path(SAVED));
        assert!(saved().is_none());
        assert_eq!(name_of("com.example.emu "), "com.example.emu");
        let emu = LcApp { folder: "Emu.app".into(), bundle_id: "com.example.emu".into(), name: "Emu".into(),
                          version: "1".into(), jit: true };
        save("com.kdt.livecontainer", &[emu.clone()]);
        assert_eq!(saved(), Some(("com.kdt.livecontainer".into(), vec![emu])));
        assert_eq!(name_of("COM.EXAMPLE.EMU"), "Emu");
        std::fs::write(state::path(SAVED), br#"{"lc":"x","apps":[{"folder":3},{"folder":"A.app","bundle_id":"a","name":"A"}],"at":1}"#).unwrap();
        assert_eq!(saved().unwrap().1.len(), 1, "a broken entry left out");
        let _ = std::fs::remove_file(state::path(SAVED));
    }
}
