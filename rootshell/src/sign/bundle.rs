//! An IPA: find the bundles, rewrite identifiers, embed profiles, sign
//! deepest-first, seal CodeResources, check the result, write the IPA. The
//! archive stays in its file: only what signing changes is in memory.

use plist::{Dictionary, Value};
use sha2::Digest;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use super::codesign::{self, Identity, Target};
use sha1::Sha1;
use sha2::Sha256;

#[derive(Clone)]
pub struct Entry {
    pub data: Vec<u8>,
    pub mode: u32,
    pub symlink: bool,
    /// Index in the original archive while the bytes are unchanged: the
    /// entry is then copied over compressed as it was, not compressed again.
    raw: Option<usize>,
    /// SHA-1 and SHA-256 of `data`, computed once (when it was signed, if it
    /// is new): a parent bundle seals the files of its nested bundles too.
    digests: OnceLock<(Vec<u8>, Vec<u8>)>,
}

impl Entry {
    fn new(data: Vec<u8>, mode: u32, symlink: bool, raw: Option<usize>) -> Entry {
        Entry { data, mode, symlink, raw, digests: OnceLock::new() }
    }

    /// New bytes, hashed now.
    fn hashed_now(data: Vec<u8>, mode: u32) -> Entry {
        let entry = Entry::new(data, mode, false, None);
        entry.digests();
        entry
    }

    /// An unchanged file whose bytes are not kept: only its digests (for
    /// CodeResources) and its place in the original archive.
    fn hashed(mode: u32, raw: usize, digests: (Vec<u8>, Vec<u8>)) -> Entry {
        Entry { data: Vec::new(), mode, symlink: false, raw: Some(raw), digests: OnceLock::from(digests) }
    }

    fn digests(&self) -> &(Vec<u8>, Vec<u8>) {
        self.digests.get_or_init(|| (Sha1::digest(&self.data).to_vec(), Sha256::digest(&self.data).to_vec()))
    }
}

pub struct Ipa {
    pub files: BTreeMap<String, Entry>,
    order: Vec<String>,
    /// The Apple Watch apps left out (siboot 2.1.0: `watch_app`).
    pub watch_apps: Vec<String>,
    /// How many files macOS added to the archive were left out
    /// (`macos_leftover`).
    pub leftovers: usize,
    /// The symbolic links left out (`leads_out`).
    pub links_out: Vec<String>,
    /// The archive as read, for copying unchanged entries.
    source: zip::ZipArchive<Source>,
}

/// An IPA file read where it lies. Clones read the same file through a
/// handle and buffer of their own (opened at their first read), so they
/// never move one another's position. Before 1.1.2 the whole IPA was read
/// into memory and the signed one built there too: about 2.5 times the IPA's
/// size, which a big game took past the memory iOS left the app.
struct Source {
    path: Arc<PathBuf>,
    len: u64,
    pos: u64,
    file: Option<std::fs::File>,
    /// Where `file`'s own position is, and `buf` from `at` on.
    file_pos: u64,
    buf: Vec<u8>,
    at: u64,
}

/// One read of rootshell's brings this much at most.
const SOURCE_BUFFER: usize = crate::rootshell::MOST_RECEIVED;

impl Source {
    fn open(path: &Path) -> Result<Source, String> {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        Ok(Source { path: Arc::new(path.to_path_buf()), len, pos: 0, file: Some(file), file_pos: 0, buf: Vec::new(), at: 0 })
    }

    /// Reads at `self.pos` straight from the file.
    fn read_file(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let file = match &mut self.file {
            Some(f) => f,
            None => {
                self.file_pos = 0;
                self.file.insert(std::fs::File::open(self.path.as_path())?)
            }
        };
        if self.file_pos != self.pos {
            file.seek(SeekFrom::Start(self.pos))?;
        }
        let n = file.read(out)?;
        self.file_pos = self.pos + n as u64;
        Ok(n)
    }
}

impl Clone for Source {
    fn clone(&self) -> Source {
        Source { path: self.path.clone(), len: self.len, pos: self.pos, file: None, file_pos: 0, buf: Vec::new(), at: 0 }
    }
}

impl Read for Source {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let buffered = self.pos >= self.at && self.pos < self.at + self.buf.len() as u64;
        if !buffered {
            if out.len() >= SOURCE_BUFFER {
                let n = self.read_file(out)?;
                self.pos += n as u64;
                return Ok(n);
            }
            let mut buf = std::mem::take(&mut self.buf);
            buf.resize(SOURCE_BUFFER, 0);
            let n = self.read_file(&mut buf);
            buf.truncate(*n.as_ref().unwrap_or(&0));
            self.buf = buf;
            self.at = self.pos;
            if n? == 0 {
                return Ok(0);
            }
        }
        let start = (self.pos - self.at) as usize;
        let n = out.len().min(self.buf.len() - start);
        out[..n].copy_from_slice(&self.buf[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Source {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.pos)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    App,
    Extension,
    Framework,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub dir: String,          // "Payload/X.app/PlugIns/W.appex"
    pub kind: Kind,
    pub id: String,
    pub name: String,
    pub version: String,
    pub executable: String,
    pub info: Dictionary,
}

impl Bundle {
    pub fn depth(&self) -> usize {
        self.dir.matches('/').count()
    }
}

/// What the portal produced for one app or extension bundle.
pub struct Signing {
    pub new_id: String,
    pub profile: Vec<u8>,
    pub entitlements: Dictionary,
}

pub struct Plan {
    pub identity: Identity,
    /// keyed by bundle dir; frameworks need no entry
    pub bundles: HashMap<String, Signing>,
    /// extra Info.plist keys per bundle dir (ALTAppGroups, ALTCertificateID…)
    pub info_edits: HashMap<String, Dictionary>,
    /// files to add or replace (path -> bytes)
    pub add_files: Vec<(String, Vec<u8>)>,
    /// a library its executable is made to load, by bundle dir
    pub loads: HashMap<String, String>,
}

fn is_bundle_dir(name: &str) -> Option<Kind> {
    if name.ends_with(".app") {
        Some(Kind::App)
    } else if name.ends_with(".appex") {
        Some(Kind::Extension)
    } else if name.ends_with(".framework") {
        Some(Kind::Framework)
    } else {
        None
    }
}

/// The app an IPA file holds, read without unpacking it.
pub struct Peek {
    pub name: String,
    pub id: String,
    pub version: String,
}

/// An IPA file for reading its zip directory: buffered, since the directory
/// is read a few bytes at a time and each read is a call to rootshell (a big
/// app has thousands of entries).
fn open(path: &std::path::Path) -> Result<BufReader<std::fs::File>, String> {
    Ok(BufReader::with_capacity(crate::rootshell::MOST_RECEIVED, std::fs::File::open(path).map_err(|e| e.to_string())?))
}

/// An entry's name. Some archivers leave out the flag that says a name is
/// UTF-8: read as UTF-8 when it is.
fn entry_name<R: Read>(f: &zip::read::ZipFile<R>) -> String {
    std::str::from_utf8(f.name_raw()).unwrap_or_else(|_| f.name()).to_string()
}

/// `entry_name` of the entry at `i`, from the directory alone when it's plain.
fn name_at<R: Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, i: usize) -> Option<String> {
    match zip.name_for_index(i) {
        Some(n) if n.is_ascii() => Some(n.to_string()),
        _ => zip.by_index_raw(i).ok().map(|f| entry_name(&f)),
    }
}

/// An entry's mode; a plain file's when it was packed without Unix modes (a
/// Windows tool), or nobody could read it.
fn entry_mode<R: Read>(f: &zip::read::ZipFile<R>) -> u32 {
    f.unix_mode().filter(|m| *m != 0).unwrap_or(0o644)
}

/// The file names inside an IPA (its zip directory only).
pub fn names(path: &std::path::Path) -> Result<Vec<String>, String> {
    let mut zip = zip::ZipArchive::new(open(path)?).map_err(|_| "This file is not an IPA.".to_string())?;
    Ok((0..zip.len()).filter_map(|i| name_at(&mut zip, i)).collect())
}

/// An AppleDouble file's first bytes.
const APPLE_DOUBLE: [u8; 4] = [0x00, 0x05, 0x16, 0x07];

/// The Apple Watch app a path in an IPA is in
/// (`Payload/<App>.app/Watch/<Watch>.app/…`), else None.
pub fn watch_app(name: &str) -> Option<&str> {
    let parts: Vec<&str> = name.split('/').collect();
    (parts.len() > 3 && parts[0] == "Payload" && parts[1].ends_with(".app") && parts[2] == "Watch").then(|| parts[3])
}

/// Whether an archive entry is something macOS put beside the app's own
/// files: anything under __MACOSX/, or an AppleDouble file (`._<name>`, a
/// file's extended attributes, written beside it on a volume that has none)
/// that starts as one. Nightflix's newest IPA has a Payload/._Nightflix.app
/// file beside its app, and failed to install (siboot 2.1.0).
pub fn macos_leftover(name: &str, head: impl FnOnce() -> Option<[u8; 4]>) -> bool {
    name.starts_with("__MACOSX/") || (name.rsplit('/').next().unwrap_or("").starts_with("._") && head() == Some(APPLE_DOUBLE))
}

/// From an IPA's file names: how many bundles besides the app need an App
/// ID of their own (its extensions; a Watch app is left out when it's
/// signed), and how many of them Remove extensions takes out (the app's
/// PlugIns/ and Extensions/).
pub fn extension_counts(names: &[String]) -> (usize, usize) {
    let mut dirs: Vec<&str> = names.iter().filter(|n| n.starts_with("Payload/") && n.ends_with("/Info.plist"))
        .filter(|n| watch_app(n).is_none())
        .map(|n| &n[..n.len() - "/Info.plist".len()])
        .filter(|d| matches!(is_bundle_dir(d.rsplit('/').next().unwrap_or("")), Some(Kind::App | Kind::Extension)))
        .collect();
    dirs.sort();
    dirs.dedup();
    let Some(main) = dirs.iter().find(|d| d.matches('/').count() == 1).copied() else { return (0, 0) };
    let removable = dirs.iter().filter(|d| d.starts_with(&format!("{main}/PlugIns/")) || d.starts_with(&format!("{main}/Extensions/"))).count();
    (dirs.len() - 1, removable)
}

pub fn peek(path: &std::path::Path) -> Result<Peek, String> {
    let mut zip = zip::ZipArchive::new(open(path)?).map_err(|_| "This file is not an IPA.".to_string())?;
    let name = (0..zip.len()).filter_map(|i| zip.name_for_index(i).map(str::to_string))
        .find(|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2)
        .ok_or("This IPA has no app in Payload/.")?;
    let mut data = Vec::new();
    zip.by_name(&name).map_err(|e| e.to_string())?.read_to_end(&mut data).map_err(|e| e.to_string())?;
    let info = plist::from_bytes::<Value>(&data).ok().and_then(Value::into_dictionary)
        .ok_or("The app's Info.plist cannot be read.")?;
    let text = |k: &str| info.get(k).and_then(Value::as_string).unwrap_or("").to_string();
    let id = text("CFBundleIdentifier");
    if id.is_empty() {
        return Err("The app has no bundle identifier.".into());
    }
    let name = [text("CFBundleDisplayName"), text("CFBundleName"), text("CFBundleExecutable")]
        .into_iter().find(|s| !s.is_empty()).unwrap_or_default();
    Ok(Peek { name, id, version: text("CFBundleShortVersionString") })
}

/// The kinds of JIT request in the code of the app an IPA holds
/// (codesign::jit_requests over its executable), for an app signed before
/// siboot X looked (1.1.2 and older).
pub fn jit_requests(path: &std::path::Path) -> Result<Vec<String>, String> {
    let mut zip = zip::ZipArchive::new(open(path)?).map_err(|_| "This file is not an IPA.".to_string())?;
    let names: Vec<String> = (0..zip.len()).map(|i| name_at(&mut zip, i).unwrap_or_default()).collect();
    let at = |name: &str| names.iter().position(|n| n == name).unwrap_or(usize::MAX);
    let info_name = names.iter()
        .find(|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2)
        .ok_or("This IPA has no app in Payload/.")?;
    let mut data = Vec::new();
    zip.by_index(at(info_name)).map_err(|e| e.to_string())?.read_to_end(&mut data).map_err(|e| e.to_string())?;
    let info = plist::from_bytes::<Value>(&data).ok().and_then(Value::into_dictionary)
        .ok_or("The app's Info.plist cannot be read.")?;
    let exe = info.get("CFBundleExecutable").and_then(Value::as_string).ok_or("The app has no executable.")?;
    let exe_name = format!("{}{exe}", &info_name[..info_name.len() - "Info.plist".len()]);
    let mut code = Vec::new();
    zip.by_index(at(&exe_name)).map_err(|_| "The app's executable is missing.".to_string())?
        .read_to_end(&mut code).map_err(|e| e.to_string())?;
    Ok(codesign::jit_requests(&code))
}

/// The icon files a picture of the user's becomes, at the sizes iOS shows
/// an app's icon on an iPhone (60 pt @2x, @3x) and an iPad (76 pt, 83.5 pt).
const ICON_FILES: [(&str, u32); 4] = [("SibootXIcon60x60@2x.png", 120), ("SibootXIcon60x60@3x.png", 180),
                                       ("SibootXIcon76x76@2x~ipad.png", 152), ("SibootXIcon83.5x83.5@2x~ipad.png", 167)];

/// What LiveContainer leaves out of its own copies (LCUtils.m,
/// archiveIPAWithBundleName, read 2026-12-01).
const COPY_LEAVES_OUT: [&str; 8] = ["PlugIns/", "Frameworks/SideStoreSupport.framework/", "Frameworks/SideStore.framework/",
    "Frameworks/SideStoreApp.framework/", "Intents.intentdefinition", "ViewApp.intentdefinition",
    "Metadata.appintents/", "Metadata.appintents"];

/// The Mach-O with a new LC_UUID in each architecture (as LiveContainer's
/// LCChangeMachOUUID: two copies of one app must not share it).
pub fn new_uuid(macho: &[u8]) -> Vec<u8> {
    let mut data = macho.to_vec();
    let le = |d: &[u8], o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let thin = |data: &mut Vec<u8>, at: usize| {
        if data.get(at..at + 4) != Some(&[0xCF, 0xFA, 0xED, 0xFE]) {
            return;
        }
        let Some(ncmds) = le(data, at + 16) else { return };
        let mut off = at + 32;
        for _ in 0..ncmds {
            let (Some(cmd), Some(size)) = (le(data, off), le(data, off + 4)) else { return };
            if cmd == 0x1B && size >= 24 && off + 24 <= data.len() {
                let fresh: [u8; 16] = rand::random();
                data[off + 8..off + 24].copy_from_slice(&fresh);
            }
            if size < 8 {
                return;
            }
            off += size;
        }
    };
    if data.get(..4) == Some(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let count = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
        for i in 0..count.min(16) {
            let b = 8 + i * 20 + 8;
            if let Some(at) = data.get(b..b + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()) as usize) {
                thin(&mut data, at);
            }
        }
    } else {
        thin(&mut data, 0);
    }
    data
}

impl Ipa {
    /// Reads the IPA at `path`. Only what signing changes or reads is kept in
    /// memory (Mach-O files, plists, profiles, symlinks); every other file is
    /// hashed as it is read and later copied from the file as it was, so a
    /// big app needs neither its size nor its unpacked size in memory.
    /// `progress` gets the compressed bytes done and their total. The file
    /// must stay as it is until the IPA is written.
    ///
    /// Left out, so neither signed nor written: what macOS added to the
    /// archive (`macos_leftover`; counted in `leftovers`), and the app's
    /// Apple Watch app (named in `watch_apps`). A sideloaded app can't put
    /// its Watch app on the Watch (the profile lists only this iPhone), and
    /// the Watch app still names the app's old identifier
    /// (WKCompanionAppBundleIdentifier), which installd checks: IPAs with
    /// one failed until it was deleted by hand (siboot 2.1.0).
    pub fn read(path: &Path, progress: &dyn Fn(u64, u64)) -> Result<Ipa, String> {
        let mut files = BTreeMap::new();
        let mut order = Vec::new();
        let (mut watch_apps, mut leftovers) = (Vec::<String>::new(), 0);
        let mut links_out = Vec::new();
        let source = zip::ZipArchive::new(Source::open(path)?).map_err(|e| format!("not an IPA (zip): {e}"))?;
        {
            let mut zip = source.clone();
            let mut entries = Vec::new();
            for i in 0..zip.len() {
                let f = zip.by_index_raw(i).map_err(|e| e.to_string())?;
                if f.is_dir() {
                    continue;
                }
                let name = entry_name(&f);
                let size = f.compressed_size();
                drop(f);
                if name.split('/').any(|p| p == "..") || name.starts_with('/') {
                    return Err(format!("unsafe path in IPA: {name}"));
                }
                let head = || {
                    let mut b = [0u8; 4];
                    zip.by_index(i).ok()?.read_exact(&mut b).ok()?;
                    Some(b)
                };
                if macos_leftover(&name, head) {
                    leftovers += 1;
                    continue;
                }
                if let Some(w) = watch_app(&name) {
                    if !watch_apps.iter().any(|x| x == w) {
                        watch_apps.push(w.to_string());
                    }
                    continue;
                }
                entries.push((i, size));
                order.push(name);
            }
            let total: u64 = entries.iter().map(|(_, size)| size).sum();
            let mut done = 0;
            for (i, size) in entries {
                crate::rt::check_in();
                let (name, entry) = read_entry(&mut zip, i)?;
                if entry.symlink && leads_out(&name, &entry.data) {
                    links_out.push(name);
                } else {
                    files.insert(name, entry);
                }
                done += size;
                progress(done, total);
            }
        }
        order.retain(|p| !links_out.contains(p));
        Ok(Ipa { files, order, watch_apps, leftovers, links_out, source })
    }

    pub fn bundles(&self) -> Result<Vec<Bundle>, String> {
        let mut dirs: Vec<String> = Vec::new();
        for path in self.files.keys() {
            let parts: Vec<&str> = path.split('/').collect();
            let mut prefix = String::new();
            for p in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(p);
                if is_bundle_dir(p).is_some() && !dirs.contains(&prefix) {
                    dirs.push(prefix.clone());
                }
            }
        }
        let mut out = Vec::new();
        for dir in dirs {
            let Some(info_entry) = self.files.get(&format!("{dir}/Info.plist")) else { continue };
            let Ok(Value::Dictionary(info)) = plist::from_bytes::<Value>(&info_entry.data) else { continue };
            let text = |k: &str| info.get(k).and_then(Value::as_string).unwrap_or("").to_string();
            let executable = text("CFBundleExecutable");
            if executable.is_empty() || !self.files.contains_key(&format!("{dir}/{executable}")) {
                continue;
            }
            let leaf = dir.rsplit('/').next().unwrap_or("");
            out.push(Bundle {
                kind: is_bundle_dir(leaf).unwrap(),
                id: text("CFBundleIdentifier"),
                name: [text("CFBundleDisplayName"), text("CFBundleName"), executable.clone()]
                    .into_iter().find(|s| !s.is_empty()).unwrap_or_default(),
                version: text("CFBundleShortVersionString"),
                executable,
                dir,
                info,
            });
        }
        if !out.iter().any(|b| b.kind == Kind::App && b.dir.starts_with("Payload/") && b.depth() == 1) {
            return Err("no app found in Payload/".into());
        }
        Ok(out)
    }

    pub fn main_app(&self) -> Result<Bundle, String> {
        self.bundles()?.into_iter().find(|b| b.kind == Kind::App && b.depth() == 1)
            .ok_or_else(|| "no app found in Payload/".into())
    }

    /// Removes app extensions (PlugIns/ and Extensions/) of the main app.
    pub fn drop_extensions(&mut self) -> Result<usize, String> {
        let app = self.main_app()?;
        let before = self.files.len();
        let plugins = format!("{}/PlugIns/", app.dir);
        let extensions = format!("{}/Extensions/", app.dir);
        self.files.retain(|p, _| !p.starts_with(&plugins) && !p.starts_with(&extensions));
        self.order.retain(|p| !p.starts_with(&plugins) && !p.starts_with(&extensions));
        Ok(before - self.files.len())
    }

    /// LiveContainer2 or LiveContainer3 made from LiveContainer as
    /// LiveContainer makes them (LCUtils.m, archiveIPAWithBundleName), for a
    /// store it does not know: it offers its own copies only when SideStore
    /// or AltStore installed it, and hands them to their URL schemes, which
    /// iSH cannot answer. The copies find each other by their URL schemes
    /// (livecontainer2, …) and share LiveContainer's app group (the same
    /// team).
    pub fn livecontainer_copy(&mut self, name: &str, team: &str) -> Result<(), String> {
        let app = self.main_app()?;
        let mut info = app.info.clone();
        let text = |v: &str| Value::String(v.to_string());
        info.insert("CFBundleDisplayName".into(), text(name));
        info.insert("CFBundleName".into(), text(name));
        info.insert("CFBundleIdentifier".into(), text(&format!("com.kdt.{name}")));
        let mut first = info.get("CFBundleURLTypes").and_then(Value::as_array).and_then(|t| t.first())
            .and_then(Value::as_dictionary).cloned().unwrap_or_default();
        first.insert("CFBundleURLSchemes".into(), Value::Array(vec![text(&name.to_lowercase())]));
        info.insert("CFBundleURLTypes".into(), Value::Array(vec![Value::Dictionary(first)]));
        for key in ["UTExportedTypeDeclarations", "INIntentsSupported", "NSUserActivityTypes"] {
            info.remove(key);
        }
        info.insert("CFBundleIconName".into(), text("AppIconGrey"));
        for (key, files) in [("CFBundleIcons", vec!["AppIconGrey60x60"]),
                             ("CFBundleIcons~ipad", vec!["AppIconGrey60x60", "AppIconGrey76x76"])] {
            let mut icons = info.get(key).and_then(Value::as_dictionary).cloned().unwrap_or_default();
            let mut primary = Dictionary::new();
            primary.insert("CFBundleIconFiles".into(), Value::Array(files.into_iter().map(text).collect()));
            primary.insert("CFBundleIconName".into(), text("AppIconGrey"));
            icons.insert("CFBundlePrimaryIcon".into(), Value::Dictionary(primary));
            info.insert(key.into(), Value::Dictionary(icons));
        }
        info.insert("PrimaryLiveContainerTeamId".into(), text(team));
        let gone: Vec<String> = COPY_LEAVES_OUT.iter().map(|p| format!("{}/{p}", app.dir)).collect();
        self.files.retain(|p, _| !gone.iter().any(|g| p.starts_with(g.as_str())));
        self.order.retain(|p| !gone.iter().any(|g| p.starts_with(g.as_str())));
        // The executable takes the copy's name and a new UUID.
        let (old, new) = (format!("{}/{}", app.dir, app.executable), format!("{}/{name}", app.dir));
        let entry = self.files.remove(&old).ok_or("LiveContainer's executable is missing")?;
        for p in self.order.iter_mut().filter(|p| **p == old) {
            *p = new.clone();
        }
        self.files.insert(new, Entry::new(new_uuid(&entry.data), entry.mode, false, None));
        info.insert("CFBundleExecutable".into(), text(name));
        self.write_info(&app.dir, &info)
    }

    /// Replaces the app's icon with `picture` (the square PNG the page
    /// made): icon files at each size in the app, named in Info.plist
    /// (CFBundleIcons and ~ipad). The asset catalog's icon
    /// (CFBundleIconName) is no longer named, so iOS takes these files;
    /// alternate icons stay.
    pub fn replace_icon(&mut self, app: &Bundle, picture: &[u8]) -> Result<(), String> {
        let sizes: Vec<u32> = ICON_FILES.iter().map(|(_, px)| *px).collect();
        for ((name, _), data) in ICON_FILES.iter().zip(crate::png::icon_files(picture, &sizes)?) {
            self.put(&format!("{}/{name}", app.dir), data, 0o644);
        }
        let names = |list: &[&str]| Value::Array(list.iter().map(|n| Value::String(n.to_string())).collect());
        let mut info = self.files.get(&format!("{}/Info.plist", app.dir))
            .and_then(|e| plist::from_bytes::<Value>(&e.data).ok()).and_then(Value::into_dictionary)
            .ok_or("the app's Info.plist cannot be read")?;
        for (key, files) in [("CFBundleIcons", names(&["SibootXIcon60x60"])),
                             ("CFBundleIcons~ipad", names(&["SibootXIcon60x60", "SibootXIcon76x76", "SibootXIcon83.5x83.5"]))] {
            let mut icons = info.get(key).and_then(Value::as_dictionary).cloned().unwrap_or_default();
            let mut primary = Dictionary::new();
            primary.insert("CFBundleIconFiles".into(), files);
            icons.insert("CFBundlePrimaryIcon".into(), Value::Dictionary(primary));
            info.insert(key.into(), Value::Dictionary(icons));
        }
        for key in ["CFBundleIconFiles", "CFBundleIconFile", "CFBundleIconName"] {
            info.remove(key);
        }
        self.write_info(&app.dir, &info)
    }

    /// The install options that change Info.plist, before signing (every
    /// later signing applies them again, being kept with the app): `name`,
    /// the app's display name (its localized ones in InfoPlist.strings too,
    /// which iOS would show first); `any_device`, UISupportedDevices left out
    /// of the app and its extensions; `file_sharing`, the app's Documents in
    /// Files (UIFileSharingEnabled, LSSupportsOpeningDocumentsInPlace);
    /// `min_ios`, the app's MinimumOSVersion (its extensions' too where
    /// theirs is higher). Returns what was changed, for the log. As the
    /// a-Shell build's `apply_info_options`.
    pub fn apply_info_options(&mut self, name: &str, any_device: bool, file_sharing: bool, min_ios: &str)
        -> Result<Vec<String>, String> {
        let app = self.main_app()?;
        let mut done = Vec::new();
        for b in self.bundles()? {
            if b.kind == Kind::Framework {
                continue;
            }
            let mut info = b.info.clone();
            let mut changed = false;
            let main = b.dir == app.dir;
            if main && !name.is_empty() && info.get("CFBundleDisplayName").and_then(Value::as_string) != Some(name) {
                info.insert("CFBundleDisplayName".into(), Value::String(name.to_string()));
                changed = true;
            }
            if main && file_sharing {
                for key in ["UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace"] {
                    if info.get(key).and_then(Value::as_boolean) != Some(true) {
                        info.insert(key.into(), Value::Boolean(true));
                        changed = true;
                    }
                }
            }
            if any_device && info.remove("UISupportedDevices").is_some() {
                changed = true;
                done.push(format!("UISupportedDevices out of {}", b.name));
            }
            if !min_ios.is_empty() {
                let current = info.get("MinimumOSVersion");
                let set = if main {
                    current.and_then(Value::as_string) != Some(min_ios)
                } else {
                    current.and_then(Value::as_string).is_some_and(|c| version_key(c) > version_key(min_ios))
                };
                if set {
                    info.insert("MinimumOSVersion".into(), Value::String(min_ios.to_string()));
                    changed = true;
                    done.push(format!("{} needs iOS {min_ios}", b.name));
                }
            }
            if changed {
                self.write_info(&b.dir, &info)?;
            }
        }
        if !name.is_empty() {
            let prefix = format!("{}/", app.dir);
            let paths: Vec<String> = self.files.keys()
                .filter(|p| p.starts_with(&prefix) && p.ends_with(INFO_STRINGS) && p[prefix.len()..].matches('/').count() == 1)
                .cloned().collect();
            for path in paths {
                let entry = &self.files[&path];
                if entry.symlink {
                    continue;
                }
                let mode = entry.mode;
                if let Some(data) = renamed_strings(&entry.data, name) {
                    self.put(&path, data, mode);
                    done.push(format!("named in {}", &path[prefix.len()..]));
                }
            }
            done.insert(0, format!("named {name}"));
        }
        if file_sharing {
            done.push("Documents in Files".into());
        }
        Ok(done)
    }

    fn put(&mut self, path: &str, data: Vec<u8>, mode: u32) {
        self.set(path, Entry::new(data, mode, false, None));
    }

    fn set(&mut self, path: &str, entry: Entry) {
        if !self.files.contains_key(path) {
            self.order.push(path.to_string());
        }
        self.files.insert(path.to_string(), entry);
    }

    /// The mode of a file (an executable's when it is new).
    fn mode(&self, path: &str) -> u32 {
        self.files.get(path).map(|e| e.mode).unwrap_or(0o755)
    }

    fn write_info(&mut self, dir: &str, info: &Dictionary) -> Result<(), String> {
        let path = format!("{dir}/Info.plist");
        let binary = self.files.get(&path).map(|e| e.data.starts_with(b"bplist00")).unwrap_or(false);
        let mut out = Vec::new();
        let value = Value::Dictionary(info.clone());
        if binary {
            plist::to_writer_binary(&mut out, &value).map_err(|e| e.to_string())?;
        } else {
            plist::to_writer_xml(&mut out, &value).map_err(|e| e.to_string())?;
        }
        let mode = self.files.get(&path).map(|e| e.mode).unwrap_or(0o644);
        self.put(&path, out, mode);
        Ok(())
    }

    fn code_resources(&self, dir: &str, executable: &str) -> Vec<u8> {
        let prefix = format!("{dir}/");
        let mut files = Dictionary::new();
        let mut files2 = Dictionary::new();
        for (path, entry) in self.files.range(prefix.clone()..) {
            let Some(rel) = path.strip_prefix(&prefix) else { break };
            if rel.starts_with("_CodeSignature/") || rel == executable {
                continue;
            }
            let name = rel.rsplit('/').next().unwrap_or(rel);
            let omit_both = name == ".DS_Store" || rel.ends_with(".lproj/locversion.plist");
            let omit_v2 = rel == "Info.plist" || rel == "PkgInfo";
            if entry.symlink {
                if !omit_v2 && !omit_both {
                    let mut d = Dictionary::new();
                    d.insert("symlink".into(), Value::String(String::from_utf8_lossy(&entry.data).into_owned()));
                    files2.insert(rel.to_string(), Value::Dictionary(d));
                }
                continue;
            }
            let (sha1, sha256) = entry.digests();
            if !omit_both {
                files.insert(rel.to_string(), Value::Data(sha1.clone()));
            }
            if !omit_v2 && !omit_both {
                let mut d = Dictionary::new();
                d.insert("hash2".into(), Value::Data(sha256.clone()));
                files2.insert(rel.to_string(), Value::Dictionary(d));
            }
        }
        let rule = |pairs: &[(&str, Value)]| {
            let mut d = Dictionary::new();
            for (k, v) in pairs {
                d.insert((*k).into(), v.clone());
            }
            Value::Dictionary(d)
        };
        let t = Value::Boolean(true);
        let w = |n: f64| ("weight", Value::Real(n));
        let mut rules = Dictionary::new();
        rules.insert("^.*".into(), t.clone());
        rules.insert("^.*\\.lproj/".into(), rule(&[("optional", t.clone()), w(1000.0)]));
        rules.insert("^.*\\.lproj/locversion.plist$".into(), rule(&[("omit", t.clone()), w(1100.0)]));
        rules.insert("^Base\\.lproj/".into(), rule(&[w(1010.0)]));
        rules.insert("^version.plist$".into(), t.clone());
        let mut rules2 = Dictionary::new();
        rules2.insert(".*\\.dSYM($|/)".into(), rule(&[w(11.0)]));
        rules2.insert("^(.*/)?\\.DS_Store$".into(), rule(&[("omit", t.clone()), w(2000.0)]));
        rules2.insert("^.*".into(), t.clone());
        rules2.insert("^.*\\.lproj/".into(), rule(&[("optional", t.clone()), w(1000.0)]));
        rules2.insert("^.*\\.lproj/locversion.plist$".into(), rule(&[("omit", t.clone()), w(1100.0)]));
        rules2.insert("^Base\\.lproj/".into(), rule(&[w(1010.0)]));
        rules2.insert("^Info\\.plist$".into(), rule(&[("omit", t.clone()), w(20.0)]));
        rules2.insert("^PkgInfo$".into(), rule(&[("omit", t.clone()), w(20.0)]));
        rules2.insert("^embedded\\.provisionprofile$".into(), rule(&[w(20.0)]));
        rules2.insert("^version\\.plist$".into(), rule(&[w(20.0)]));
        let mut top = Dictionary::new();
        top.insert("files".into(), Value::Dictionary(files));
        top.insert("files2".into(), Value::Dictionary(files2));
        top.insert("rules".into(), Value::Dictionary(rules));
        top.insert("rules2".into(), Value::Dictionary(rules2));
        codesign::plist_xml(&Value::Dictionary(codesign::sorted(&top)))
    }

    /// Writes the signed IPA to `out`; its size. Unchanged entries are copied
    /// over compressed as they were; the new ones are compressed side by
    /// side, each into a zip of its own, and copied in from there.
    pub fn write(&self, out: &Path) -> Result<u64, String> {
        let mut new: Vec<(&String, &Entry)> = self.order.iter()
            .filter_map(|p| self.files.get(p).map(|e| (p, e)))
            .filter(|(_, e)| e.raw.is_none() && !e.symlink).collect();
        new.sort_by_key(|(_, e)| std::cmp::Reverse(e.data.len()));
        let packed: HashMap<&String, Vec<u8>> = new.iter().map(|(p, _)| *p)
            .zip(each(&new, |(path, entry)| pack(path, entry))?).collect();
        let mut source = self.source.clone();
        let file = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
        let mut out = zip::ZipWriter::new(std::io::BufWriter::with_capacity(1 << 20, file));
        for path in &self.order {
            let Some(entry) = self.files.get(path) else { continue };
            if let Some(index) = entry.raw {
                let file = source.by_index_raw(index).map_err(|e| e.to_string())?;
                if file.unix_mode() == Some(0) {
                    let at = file.last_modified().filter(|t| t.is_valid()).unwrap_or_default();
                    out.raw_copy_file_touch(file, at, Some(0o644)).map_err(|e| e.to_string())?;
                } else {
                    out.raw_copy_file_rename(file, path).map_err(|e| e.to_string())?;
                }
            } else if entry.symlink {
                let target = String::from_utf8_lossy(&entry.data).into_owned();
                out.add_symlink(path, target, zip::write::SimpleFileOptions::default())
                    .map_err(|e| e.to_string())?;
            } else {
                let mut one = zip::ZipArchive::new(Cursor::new(&packed[path][..])).map_err(|e| e.to_string())?;
                out.raw_copy_file(one.by_index_raw(0).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            }
        }
        let file = out.finish().map_err(|e| e.to_string())?.into_inner().map_err(|e| e.error().to_string())?;
        file.metadata().map(|m| m.len()).map_err(|e| e.to_string())
    }
}

/// One new entry as a zip of its own (deflated, level 1).
fn pack(path: &str, entry: &Entry) -> Result<Vec<u8>, String> {
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1))
        .unix_permissions(entry.mode & 0o7777);
    let mut one = zip::ZipWriter::new(Cursor::new(Vec::with_capacity(entry.data.len() / 2 + 512)));
    one.start_file(path, options).map_err(|e| e.to_string())?;
    one.write_all(&entry.data).map_err(|e| e.to_string())?;
    Ok(one.finish().map_err(|e| e.to_string())?.into_inner())
}

/// `f` over `items` in turn, the page answering in between; the first
/// error ends it.
fn each<T, R>(items: &[T], f: impl Fn(&T) -> Result<R, String>) -> Result<Vec<R>, String> {
    items.iter().map(|item| {
        crate::rt::check_in();
        f(item)
    }).collect()
}

/// Whether the symbolic link at `path` could point outside the app: only a
/// relative target with any `..` at its start, no more of them than the link
/// is deep in the app, is kept (SideInstaller 2.7.0). The ones frameworks
/// carry (`Versions/Current`, `X -> Versions/Current/X`) are.
fn leads_out(path: &str, target: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(target) else { return true };
    if text.is_empty() || text.starts_with('/') || text.contains('\0') {
        return true;
    }
    let parts: Vec<&str> = text.split('/').filter(|p| *p != ".").collect();
    let up = parts.iter().take_while(|p| **p == "..").count();
    // Payload/App.app/X is in the app's own folder: no way up from there.
    parts[up..].contains(&"..") || up > path.split('/').count().saturating_sub(3)
}

/// One entry of the archive: kept whole when signing needs its bytes, else
/// only hashed.
fn read_entry(zip: &mut zip::ZipArchive<Source>, i: usize) -> Result<(String, Entry), String> {
    let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
    let name = entry_name(&f);
    let mode = entry_mode(&f);
    let symlink = mode & 0o170000 == 0o120000;
    let mut head = [0u8; 16];
    let mut got = 0;
    while got < head.len() {
        let n = f.read(&mut head[got..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let keep = symlink || codesign::is_macho(&head[..got]) || name.ends_with(".plist") || name.ends_with(".mobileprovision")
        || name.ends_with(INFO_STRINGS);
    // The raw copy sets a mode or a name, not both: an entry that needs both is packed anew.
    let anew = f.unix_mode() == Some(0) && f.name() != name;
    if keep || anew {
        let mut data = Vec::with_capacity(f.size() as usize);
        data.extend_from_slice(&head[..got]);
        f.read_to_end(&mut data).map_err(|e| e.to_string())?;
        return Ok((name, Entry::new(data, mode, symlink, (!anew).then_some(i))));
    }
    let (mut sha1, mut sha256) = (Sha1::new(), Sha256::new());
    sha1.update(&head[..got]);
    sha256.update(&head[..got]);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        sha1.update(&buf[..n]);
        sha256.update(&buf[..n]);
    }
    Ok((name, Entry::hashed(mode, i, (sha1.finalize().to_vec(), sha256.finalize().to_vec()))))
}

/// The plist inside a .mobileprovision (CMS-wrapped).
pub fn profile_plist(profile: &[u8]) -> Result<Dictionary, String> {
    let start = profile.windows(5).position(|w| w == b"<?xml").ok_or("profile has no plist")?;
    let end = profile.windows(8).rposition(|w| w == b"</plist>").ok_or("profile has no plist end")? + 8;
    plist::from_bytes::<Value>(&profile[start..end]).map_err(|e| e.to_string())?
        .into_dictionary().ok_or_else(|| "profile plist is not a dictionary".into())
}

/// Signs every bundle in `ipa` according to `plan`, then self-checks.
pub fn sign(ipa: &mut Ipa, plan: &Plan, progress: &mut dyn FnMut(usize, usize)) -> Result<(), String> {
    for (path, data) in &plan.add_files {
        ipa.put(path, data.clone(), 0o644);
    }
    let mut bundles = ipa.bundles()?;
    // Identifier rewrites and Info.plist edits first: parents seal children.
    for b in bundles.iter_mut() {
        let mut info = b.info.clone();
        let mut changed = false;
        if let Some(s) = plan.bundles.get(&b.dir) {
            if b.id != s.new_id {
                info.insert("CFBundleIdentifier".into(), Value::String(s.new_id.clone()));
                if let Some(Value::Array(tasks)) = info.get("BGTaskSchedulerPermittedIdentifiers").cloned() {
                    // An app names its tasks by a fixed text or by its identifier now: both are permitted, the
                    // new ones first, for an app that takes the first of a kind (as iLoader X's).
                    let mut both: Vec<Value> = tasks.iter().filter_map(Value::as_string)
                        .filter(|t| !b.id.is_empty() && t.contains(&b.id))
                        .map(|t| Value::String(t.replacen(&b.id, &s.new_id, 1)))
                        .filter(|t| !tasks.contains(t)).collect();
                    both.extend(tasks);
                    info.insert("BGTaskSchedulerPermittedIdentifiers".into(), Value::Array(both));
                }
                b.id = s.new_id.clone();
                changed = true;
            }
        }
        if let Some(edits) = plan.info_edits.get(&b.dir) {
            for (k, v) in edits {
                info.insert(k.clone(), v.clone());
            }
            changed = true;
        }
        if changed {
            ipa.write_info(&b.dir, &info)?;
            b.info = info;
        }
    }
    if let Some(b) = bundles.iter().find(|b| b.kind != Kind::Framework && !plan.bundles.contains_key(&b.dir)) {
        return Err(format!("no profile was prepared for {} ({})", b.name, b.id));
    }
    let dirs: Vec<String> = bundles.iter().map(|b| b.dir.clone()).collect();
    let mut depths: Vec<usize> = bundles.iter().map(Bundle::depth).collect();
    depths.sort_unstable();
    depths.dedup();
    let (total, mut done) = (bundles.len(), 0);
    // Deepest first (parents seal their children), a depth at a time: the
    // bundles of one depth never contain one another, so their binaries are
    // signed side by side, and hashed for their parents' seal right there.
    for depth in depths.into_iter().rev() {
        let level: Vec<&Bundle> = bundles.iter().filter(|b| b.depth() == depth).collect();
        for b in &level {
            if let Some(s) = plan.bundles.get(&b.dir) {
                ipa.put(&format!("{}/embedded.mobileprovision", b.dir), s.profile.clone(), 0o644);
            }
        }
        // Loose Mach-O files (dylibs, helpers) of these bundles, biggest first.
        let mut loose: Vec<(&String, &Entry)> = level.iter().flat_map(|b| {
            let prefix = format!("{}/", b.dir);
            let main = format!("{}/{}", b.dir, b.executable);
            let nested: Vec<String> = dirs.iter().filter(|d| d.starts_with(&prefix)).map(|d| format!("{d}/")).collect();
            ipa.files.range(prefix.clone()..).take_while(move |(p, _)| p.starts_with(&prefix))
                .filter(move |(p, e)| **p != main && !e.symlink && !nested.iter().any(|d| p.starts_with(d))
                        && codesign::is_macho(&e.data))
                .collect::<Vec<_>>()
        }).collect();
        loose.sort_by_key(|(_, e)| std::cmp::Reverse(e.data.len()));
        let signed = each(&loose, |(path, entry)| {
            let name = path.rsplit('/').next().unwrap_or("");
            let identifier = match codesign::macho_uuid(&entry.data) {
                Some(u) => format!("{name}-{u}"),
                None => name.to_string(),
            };
            let target = Target { identifier: &identifier, entitlements: None, info_plist: None, code_resources: None, load: None };
            let signed = codesign::sign_macho(&entry.data, &target, &plan.identity).map_err(|e| format!("{path}: {e}"))?;
            Ok(((*path).clone(), Entry::hashed_now(signed, entry.mode)))
        })?;
        for (path, entry) in signed {
            ipa.set(&path, entry);
        }
        // Each bundle's seal, then its executable.
        let sealed = each(&level, |b| {
            let resources = ipa.code_resources(&b.dir, &b.executable);
            let info = ipa.files.get(&format!("{}/Info.plist", b.dir)).map(|e| e.data.as_slice());
            let target = Target { identifier: &b.id, entitlements: plan.bundles.get(&b.dir).map(|s| &s.entitlements),
                                  info_plist: info, code_resources: Some(&resources),
                                  load: plan.loads.get(&b.dir).map(String::as_str) };
            let main = format!("{}/{}", b.dir, b.executable);
            let signed = codesign::sign_macho(&ipa.files[&main].data, &target, &plan.identity)
                .map_err(|e| format!("{main}: {e}"))?;
            Ok((b.dir.clone(), resources, main, signed))
        })?;
        for (dir, resources, main, signed) in sealed {
            let path = format!("{dir}/_CodeSignature/CodeResources");
            let mode = ipa.files.get(&path).map(|e| e.mode).unwrap_or(0o644);
            ipa.set(&path, Entry::hashed_now(resources, mode));
            // The app's own executable is sealed by no one: not hashed.
            let mode = ipa.mode(&main);
            ipa.set(&main, if depth > 1 { Entry::hashed_now(signed, mode) } else { Entry::new(signed, mode, false, None) });
        }
        done += level.len();
        progress(done, total);
    }
    verify(ipa)
}

/// Checks the Info.plist and CodeResources slots of each main executable
/// against the final bytes: a bundle edited after it was signed fails here,
/// before an install. (Page hashes are not hashed a second time: on a big
/// app that doubled the signing time.)
pub fn verify(ipa: &Ipa) -> Result<(), String> {
    for b in ipa.bundles()? {
        let main = format!("{}/{}", b.dir, b.executable);
        let data = &ipa.files[&main].data;
        let slice = thin_arm64(data).ok_or_else(|| format!("{main}: no arm64 slice"))?;
        let cd = code_directory_of(slice).ok_or_else(|| format!("{main}: no CodeDirectory"))?;
        let be = |o: usize| u32::from_be_bytes(cd[o..o + 4].try_into().unwrap()) as usize;
        let (hash_off, special) = (be(16), be(24));
        let slot = |n: usize| (n <= special).then(|| &cd[hash_off - n * 32..hash_off - n * 32 + 32]);
        if let (Some(want), Some(info)) = (slot(1), ipa.files.get(&format!("{}/Info.plist", b.dir))) {
            if Sha256::digest(&info.data).as_slice() != want {
                return Err(format!("{main}: Info.plist slot mismatch"));
            }
        }
        if let (Some(want), Some(res)) = (slot(3), ipa.files.get(&format!("{}/_CodeSignature/CodeResources", b.dir))) {
            if Sha256::digest(&res.data).as_slice() != want {
                return Err(format!("{main}: CodeResources slot mismatch"));
            }
        }
    }
    Ok(())
}

fn thin_arm64(data: &[u8]) -> Option<&[u8]> {
    if data.get(..4)? == [0xCF, 0xFA, 0xED, 0xFE] {
        return Some(data);
    }
    if data.get(..4)? != [0xCA, 0xFE, 0xBA, 0xBE] {
        return None;
    }
    let be = |o: usize| u32::from_be_bytes(data[o..o + 4].try_into().unwrap());
    for i in 0..be(4) as usize {
        let b = 8 + i * 20;
        if be(b) == 0x0100000C {
            return data.get(be(b + 8) as usize..(be(b + 8) + be(b + 12)) as usize);
        }
    }
    None
}

fn code_directory_of(m: &[u8]) -> Option<&[u8]> {
    let le = |o: usize| u32::from_le_bytes(m[o..o + 4].try_into().unwrap());
    let ncmds = le(16) as usize;
    let mut off = 32;
    for _ in 0..ncmds {
        if le(off) == 0x1D {
            let (dataoff, size) = (le(off + 8) as usize, le(off + 12) as usize);
            let sb = m.get(dataoff..dataoff + size)?;
            let be = |o: usize| u32::from_be_bytes(sb[o..o + 4].try_into().unwrap());
            for i in 0..be(8) as usize {
                if be(12 + i * 8) == 0 {
                    let at = be(16 + i * 8) as usize;
                    let len = u32::from_be_bytes(sb[at + 4..at + 8].try_into().unwrap()) as usize;
                    return sb.get(at..at + len);
                }
            }
        }
        off += le(off + 4) as usize;
    }
    None
}

/// A bundle's localized Info.plist values (its display name among them),
/// kept whole as Info.plist is: the install options can rename the app there.
pub const INFO_STRINGS: &str = ".lproj/InfoPlist.strings";

/// The longest display name the install options take, in characters.
pub const NAME_LIMIT: usize = 64;

/// What a typed option is trimmed of (ASCII whitespace, as in the other builds).
fn trimmed(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// The display name typed, trimmed: "" keeps the app's own. An error for one
/// iOS can't show (too long, or with control characters).
pub fn valid_name(name: &str) -> Result<String, String> {
    let n = trimmed(name);
    if n.chars().count() > NAME_LIMIT {
        return Err(format!("A name has {NAME_LIMIT} characters at most."));
    }
    if n.chars().any(|c| c < ' ' || c == '\x7f') {
        return Err("A name can't have line breaks or tabs.".into());
    }
    Ok(n.to_string())
}

/// The MinimumOSVersion typed, trimmed: "" keeps the app's own. An error
/// when it isn't a version such as 15.0 or 16.4.1. A comma (the decimal
/// keypad's in many languages) is taken as a dot.
pub fn valid_min_ios(version: &str) -> Result<String, String> {
    let v = trimmed(version).replace(',', ".");
    let v = v.as_str();
    let parts: Vec<&str> = v.split('.').collect();
    let ok = v.is_empty() || (parts.len() <= 3 && parts.iter().all(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())));
    if !ok {
        return Err("A minimum iOS version looks like 15.0 or 16.4.1.".into());
    }
    Ok(v.to_string())
}

/// A version as numbers for comparing (16.4 < 16.10); [] when unreadable
/// (each part 1 to 9 ASCII digits).
pub fn version_key(v: &str) -> Vec<u64> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.iter().all(|p| (1..=9).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())) {
        parts.iter().map(|p| p.parse().unwrap_or(0)).collect()
    } else {
        Vec::new()
    }
}

/// How a text .strings file was written: its encoding and byte order mark.
#[derive(Clone, Copy)]
enum StringsEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// [text, encoding, bom] of a text .strings file, or None.
fn decode_strings(data: &[u8]) -> Option<(String, StringsEncoding, &'static [u8])> {
    let utf16 = |body: &[u8], le: bool| -> Option<String> {
        if body.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = body.chunks(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16(&units).ok()
    };
    if let Some(body) = data.strip_prefix(b"\xef\xbb\xbf".as_slice()) {
        return String::from_utf8(body.to_vec()).ok().map(|t| (t, StringsEncoding::Utf8, b"\xef\xbb\xbf".as_slice()));
    }
    if let Some(body) = data.strip_prefix(b"\xff\xfe".as_slice()) {
        return utf16(body, true).map(|t| (t, StringsEncoding::Utf16Le, b"\xff\xfe".as_slice()));
    }
    if let Some(body) = data.strip_prefix(b"\xfe\xff".as_slice()) {
        return utf16(body, false).map(|t| (t, StringsEncoding::Utf16Be, b"\xfe\xff".as_slice()));
    }
    String::from_utf8(data.to_vec()).ok().map(|t| (t, StringsEncoding::Utf8, b"".as_slice()))
}

fn encode_strings(text: &str, encoding: StringsEncoding) -> Vec<u8> {
    match encoding {
        StringsEncoding::Utf8 => text.as_bytes().to_vec(),
        StringsEncoding::Utf16Le => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        StringsEncoding::Utf16Be => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
    }
}

const BLANK: [char; 6] = [' ', '\t', '\r', '\n', '\x0c', '\x0b'];
const KEY: &str = "CFBundleDisplayName";

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The end of a `CFBundleDisplayName = value;` starting at `at`, as the
/// a-Shell and Node.js Lab builds' expression matches one: the key quoted,
/// or bare between non-word characters; the value quoted (with \-escapes)
/// or a bare run without ';' or whitespace; blanks between.
fn display_name_at(t: &[char], at: usize) -> Option<usize> {
    let key: Vec<char> = KEY.chars().collect();
    let starts = |i: usize, s: &[char]| t.len() >= i + s.len() && t[i..i + s.len()] == *s;
    let mut i = if t.get(at) == Some(&'"') && starts(at + 1, &key) && t.get(at + 1 + key.len()) == Some(&'"') {
        at + key.len() + 2
    } else if starts(at, &key) && (at == 0 || !is_word(t[at - 1])) && t.get(at + key.len()).map_or(true, |c| !is_word(*c)) {
        at + key.len()
    } else {
        return None;
    };
    let blanks = |mut i: usize| { while i < t.len() && BLANK.contains(&t[i]) { i += 1; } i };
    i = blanks(i);
    if t.get(i) != Some(&'=') {
        return None;
    }
    i = blanks(i + 1);
    let end_after = |j: usize| { let j = blanks(j); (t.get(j) == Some(&';')).then_some(j + 1) };
    if t.get(i) == Some(&'"') {
        let mut j = i + 1;
        while j < t.len() && t[j] != '"' {
            j += if t[j] == '\\' { 2 } else { 1 };
        }
        if j < t.len() {
            if let Some(end) = end_after(j + 1) {
                return Some(end);
            }
        }
    }
    let mut j = i;
    while j < t.len() && t[j] != ';' && !BLANK.contains(&t[j]) {
        j += 1;
    }
    if j == i {
        return None;
    }
    end_after(j)
}

/// `data`, an InfoPlist.strings (a binary or XML plist, or the text form in
/// UTF-8 or UTF-16), with its CFBundleDisplayName set to `name`; None when
/// it names no display name (nothing to change) or can't be read.
pub fn renamed_strings(data: &[u8], name: &str) -> Option<Vec<u8>> {
    let lead = data.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)).count();
    let head = &data[lead..];
    let binary = data.starts_with(b"bplist00");
    if binary || head.starts_with(b"<?xml") || head.starts_with(b"<!DOCTYPE") || head.starts_with(b"<plist") {
        let mut d = plist::from_bytes::<Value>(data).ok()?.into_dictionary()?;
        d.get(KEY)?;
        d.insert(KEY.into(), Value::String(name.to_string()));
        let mut out = Vec::new();
        let value = Value::Dictionary(d);
        if binary { plist::to_writer_binary(&mut out, &value).ok()? } else { plist::to_writer_xml(&mut out, &value).ok()? }
        return Some(out);
    }
    let (text, encoding, bom) = decode_strings(data)?;
    let t: Vec<char> = text.chars().collect();
    let quoted = format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""));
    let (mut out, mut i, mut n) = (String::new(), 0, 0);
    while i < t.len() {
        match display_name_at(&t, i) {
            Some(end) => {
                out.push_str(&format!("\"{KEY}\" = {quoted};"));
                i = end;
                n += 1;
            }
            None => {
                out.push(t[i]);
                i += 1;
            }
        }
    }
    if n == 0 {
        return None;
    }
    let mut bytes = bom.to_vec();
    bytes.extend(encode_strings(&out, encoding));
    Some(bytes)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::courier;
    use crate::sign::codesign::tests::{blob_at, identity, macho};

    /// An IPA from an unusual archiver: a name in UTF-8 without the flag, an
    /// entry without a Unix mode, a Java class and an object file (sealed,
    /// not signed); and its background tasks under both names.
    #[test]
    fn an_unusual_ipa() {
        assert!(codesign::is_macho(&macho(0x4000)));
        assert!(codesign::is_macho(&[&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1][..], &[0; 8]].concat()));
        assert!(!codesign::is_macho(&[&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34][..], &[0; 8]].concat()));
        let mut object = macho(0x4000);
        object[12] = 1;
        assert!(!codesign::is_macho(&object));

        let song = "Payload/A.app/\u{15e}ark\u{131}.txt";
        let tasks = Value::Array(vec![Value::String("com.a.refresh".into()), Value::String("fixed".into())]);
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, mode) in [("Payload/A.app/Info.plist", info("com.a", "A", &[("BGTaskSchedulerPermittedIdentifiers", tasks)]), 0o644),
                                   ("Payload/A.app/A", macho(0x4000), 0o755), ("Payload/A.app/x.o", object, 0o644),
                                   (song, b"song".to_vec(), 0o644)] {
            zip.start_file(name, zip::write::SimpleFileOptions::default().unix_permissions(mode)).unwrap();
            zip.write_all(&data).unwrap();
        }
        let mut data = zip.finish().unwrap().into_inner();
        let at: Vec<usize> = data.windows(song.len()).enumerate().filter(|(_, w)| *w == song.as_bytes()).map(|(i, _)| i).collect();
        let (local, central) = (at[0] - 30, at[1] - 46);
        assert_eq!((&data[local..local + 4], &data[central..central + 4]), (&b"PK\x03\x04"[..], &b"PK\x01\x02"[..]));
        data[local + 7] &= !8;
        data[central + 9] &= !8;
        data[central + 38..central + 42].copy_from_slice(&[0x20, 0, 0, 0]);
        let dir = crate::state::scratch("unusual");
        std::fs::create_dir_all(&dir).unwrap();
        let (input, output) = (dir.join("in.ipa"), dir.join("out.ipa"));
        std::fs::write(&input, data).unwrap();
        assert!(names(&input).unwrap().iter().any(|n| n == song));
        jit_requests(&input).unwrap();
        let mut ipa = Ipa::read(&input, &|_, _| {}).unwrap();
        let plan = Plan { identity: identity(), info_edits: HashMap::new(), add_files: vec![], loads: HashMap::new(), bundles: HashMap::from([
            ("Payload/A.app".to_string(), Signing { new_id: "com.a.T".into(), profile: b"p".to_vec(), entitlements: Dictionary::new() })]) };
        sign(&mut ipa, &plan, &mut |_, _| {}).unwrap();
        ipa.write(&output).unwrap();
        let mut back = zip::ZipArchive::new(std::fs::File::open(&output).unwrap()).unwrap();
        let mut f = back.by_name(song).unwrap();
        let mut text = String::new();
        f.read_to_string(&mut text).unwrap();
        assert_eq!((text.as_str(), f.unix_mode().unwrap() & 0o777), ("song", 0o644));
        drop(f);
        let mut plist_data = Vec::new();
        back.by_name("Payload/A.app/Info.plist").unwrap().read_to_end(&mut plist_data).unwrap();
        let signed: Dictionary = plist::from_bytes(&plist_data).unwrap();
        let tasks: Vec<&str> = signed["BGTaskSchedulerPermittedIdentifiers"].as_array().unwrap().iter()
            .filter_map(Value::as_string).collect();
        assert_eq!(tasks, ["com.a.T.refresh", "com.a.refresh", "fixed"]);
        let mut seal = String::new();
        back.by_name("Payload/A.app/_CodeSignature/CodeResources").unwrap().read_to_string(&mut seal).unwrap();
        assert!(seal.contains(&song["Payload/A.app/".len()..]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    pub fn info(id: &str, exe: &str, extra: &[(&str, Value)]) -> Vec<u8> {
        let mut d = Dictionary::new();
        d.insert("CFBundleIdentifier".into(), Value::String(id.into()));
        d.insert("CFBundleExecutable".into(), Value::String(exe.into()));
        for (k, v) in extra {
            d.insert((*k).into(), v.clone());
        }
        codesign::plist_xml(&Value::Dictionary(d))
    }

    /// The file reader the IPA is read through: reads of every size, seeks
    /// from the start, the end and the current place, and clones that keep
    /// places of their own, all give the file's bytes.
    #[test]
    fn source_reads_like_the_file() {
        let path = crate::state::scratch("source");
        let bytes: Vec<u8> = (0..SOURCE_BUFFER * 3 + 1234).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let mut a = Source::open(&path).unwrap();
        let mut got = vec![0u8; 10];
        a.read_exact(&mut got).unwrap();
        assert_eq!(got, bytes[..10]);
        let mut b = a.clone();
        assert_eq!(a.seek(SeekFrom::End(-5)).unwrap(), bytes.len() as u64 - 5);
        let mut tail = Vec::new();
        a.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, bytes[bytes.len() - 5..]);
        // The clone carries on where `a` was when it was made.
        let mut big = vec![0u8; SOURCE_BUFFER + 100];
        b.read_exact(&mut big).unwrap();
        assert_eq!(big, bytes[10..10 + SOURCE_BUFFER + 100]);
        assert_eq!(b.seek(SeekFrom::Current(-50)).unwrap(), (SOURCE_BUFFER + 60) as u64);
        b.read_exact(&mut got).unwrap();
        assert_eq!(got, bytes[SOURCE_BUFFER + 60..SOURCE_BUFFER + 70]);
        assert!(b.seek(SeekFrom::Current(-(bytes.len() as i64))).is_err());
        b.seek(SeekFrom::Start(3)).unwrap();
        let mut all = Vec::new();
        b.read_to_end(&mut all).unwrap();
        assert_eq!(all, bytes[3..]);
        let _ = std::fs::remove_file(&path);
    }

    /// Text InfoPlist.strings renamed as the a-Shell and Node.js Lab builds
    /// rename them (vectors from the a-Shell build's).
    #[test]
    fn renamed_strings_vectors() {
        let vectors: [(&str, Option<&str>); 13] = [
            ("\"CFBundleDisplayName\" = \"Old\";", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName = Old;", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName=\"a\\\"b\";\nX = \"y\";", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";\nX = \"y\";")),
            ("/* c */ \"CFBundleDisplayName\"\t =\n \"x\" ;", Some("/* c */ \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("MyCFBundleDisplayName = \"x\"; CFBundleDisplayName = \"y\";", Some("MyCFBundleDisplayName = \"x\"; \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("\"CFBundleDisplayName\" = \"unterminated;", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName = \"a\" \"b\";", None),
            ("CFBundleDisplayName = ;", None),
            ("\"CFBundleDisplayName\" = \"é✓\"; \"CFBundleDisplayName\" = z;", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\"; \"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName_x = \"a\";", None),
            ("\"CFBundleDisplayName = \"x\";", Some("\"\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName = \"a\\\\\";", Some("\"CFBundleDisplayName\" = \"N \\\"q\\\" \\\\ ✓\";")),
            ("CFBundleDisplayName = \"tail\\", None),
        ];
        for (given, wanted) in vectors {
            let got = renamed_strings(given.as_bytes(), "N \"q\" \\ ✓");
            assert_eq!(got.as_deref().map(|b| std::str::from_utf8(b).unwrap()), wanted, "{given}");
        }
    }

    /// The install options that change Info.plist: a display name (in
    /// Info.plist and in each InfoPlist.strings that names one, binary or
    /// UTF-16 text), UISupportedDevices left out of the app and its
    /// extension, Documents in Files, a minimum iOS (the extension's lowered
    /// where it was higher, kept where lower); then signed, the strings
    /// sealed as they now are.
    #[test]
    fn info_plist_options() {
        let s = |v: &str| Value::String(v.into());
        let mut utf16 = vec![0xff, 0xfe];
        utf16.extend("/* x */\n\"CFBundleDisplayName\" = \"Vecchio\";\n\"CFBundleName\" = \"N\";\n".encode_utf16().flat_map(u16::to_le_bytes));
        let mut de = Vec::new();
        let mut alt = Dictionary::new();
        alt.insert("CFBundleDisplayName".into(), s("Alt"));
        plist::to_writer_binary(&mut de, &Value::Dictionary(alt)).unwrap();
        let files: Vec<(&str, Vec<u8>, u32)> = vec![
            ("Payload/A.app/Info.plist", info("com.a", "A", &[("CFBundleDisplayName", s("Old")), ("MinimumOSVersion", s("18.0")),
                                                              ("UISupportedDevices", Value::Array(vec![s("iPhone17,1")]))]), 0o644),
            ("Payload/A.app/A", macho(0x8000), 0o755),
            ("Payload/A.app/it.lproj/InfoPlist.strings", utf16.clone(), 0o644),
            ("Payload/A.app/de.lproj/InfoPlist.strings", de, 0o644),
            ("Payload/A.app/fr.lproj/InfoPlist.strings", b"\"NSCameraUsageDescription\" = \"x\";".to_vec(), 0o644),
            ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.a.w", "W", &[("MinimumOSVersion", s("18.2")),
                                                                              ("UISupportedDevices", Value::Array(vec![s("x")]))]), 0o644),
            ("Payload/A.app/PlugIns/W.appex/W", macho(0x8000), 0o755),
            ("Payload/A.app/PlugIns/V.appex/Info.plist", info("com.a.v", "V", &[("MinimumOSVersion", s("15.0"))]), 0o644),
            ("Payload/A.app/PlugIns/V.appex/V", macho(0x8000), 0o755),
        ];
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, mode) in &files {
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(*mode);
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        let dir = crate::state::scratch("infoplist");
        std::fs::create_dir_all(&dir).unwrap();
        let (input, output) = (dir.join("in.ipa"), dir.join("out.ipa"));
        std::fs::write(&input, zip.finish().unwrap().into_inner()).unwrap();
        let mut ipa = Ipa::read(&input, &|_, _| {}).unwrap();
        let done = ipa.apply_info_options("Nuovo \"nome\"", true, true, "17.0").unwrap();
        assert_eq!(done[0], "named Nuovo \"nome\"");
        assert_eq!(ipa.main_app().unwrap().name, "Nuovo \"nome\"");
        let signing = |i: &str| {
            let mut ent = Dictionary::new();
            ent.insert("application-identifier".into(), Value::String(format!("T.{i}")));
            Signing { new_id: i.into(), profile: b"profile".to_vec(), entitlements: ent }
        };
        let plan = Plan {
            identity: identity(),
            bundles: HashMap::from([("Payload/A.app".to_string(), signing("com.a.T")),
                                    ("Payload/A.app/PlugIns/W.appex".to_string(), signing("com.a.T.w")),
                                    ("Payload/A.app/PlugIns/V.appex".to_string(), signing("com.a.T.v"))]),
            info_edits: HashMap::new(),
            add_files: vec![],
            loads: HashMap::new(),
        };
        sign(&mut ipa, &plan, &mut |_, _| {}).unwrap();
        ipa.write(&output).unwrap();
        let out = std::fs::read(&output).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let mut back = zip::ZipArchive::new(Cursor::new(&out[..])).unwrap();
        let mut read = |name: &str| {
            let mut data = Vec::new();
            back.by_name(name).unwrap_or_else(|_| panic!("{name} missing")).read_to_end(&mut data).unwrap();
            data
        };
        let dict = |b: Vec<u8>| plist::from_bytes::<Value>(&b).unwrap().into_dictionary().unwrap();
        let main = dict(read("Payload/A.app/Info.plist"));
        assert_eq!(main.get("CFBundleDisplayName").and_then(Value::as_string), Some("Nuovo \"nome\""));
        assert!(main.get("UISupportedDevices").is_none());
        assert_eq!(main.get("UIFileSharingEnabled").and_then(Value::as_boolean), Some(true));
        assert_eq!(main.get("LSSupportsOpeningDocumentsInPlace").and_then(Value::as_boolean), Some(true));
        assert_eq!(main.get("MinimumOSVersion").and_then(Value::as_string), Some("17.0"));
        let w = dict(read("Payload/A.app/PlugIns/W.appex/Info.plist"));
        assert_eq!(w.get("MinimumOSVersion").and_then(Value::as_string), Some("17.0"));
        assert!(w.get("UISupportedDevices").is_none() && w.get("UIFileSharingEnabled").is_none());
        let v = dict(read("Payload/A.app/PlugIns/V.appex/Info.plist"));
        assert_eq!(v.get("MinimumOSVersion").and_then(Value::as_string), Some("15.0"));
        let it = read("Payload/A.app/it.lproj/InfoPlist.strings");
        assert_eq!(&it[..2], &[0xff, 0xfe]);
        let units: Vec<u16> = it[2..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text = String::from_utf16(&units).unwrap();
        assert!(text.contains("\"CFBundleDisplayName\" = \"Nuovo \\\"nome\\\"\";"), "{text}");
        assert!(text.contains("\"CFBundleName\" = \"N\";"));
        assert_eq!(dict(read("Payload/A.app/de.lproj/InfoPlist.strings")).get("CFBundleDisplayName").and_then(Value::as_string),
                   Some("Nuovo \"nome\""));
        assert_eq!(read("Payload/A.app/fr.lproj/InfoPlist.strings"), b"\"NSCameraUsageDescription\" = \"x\";");
        let res = dict(read("Payload/A.app/_CodeSignature/CodeResources"));
        let hash2 = res.get("files2").and_then(Value::as_dictionary).and_then(|f| f.get("it.lproj/InfoPlist.strings"))
            .and_then(Value::as_dictionary).and_then(|d| d.get("hash2")).and_then(Value::as_data).unwrap().to_vec();
        assert_eq!(hash2, Sha256::digest(&it).to_vec());
    }

    /// What the page may type: a name of 64 characters at most, without
    /// control characters; a minimum iOS such as 15.0 or 16.4.1.
    #[test]
    fn info_plist_option_checks() {
        assert_eq!(valid_name("  Mia app ").unwrap(), "Mia app");
        assert_eq!(valid_name(&"✓".repeat(64)).unwrap(), "✓".repeat(64));
        for bad in ["x".repeat(65), "a\nb".into(), "a\tb".into()] {
            assert!(valid_name(&bad).is_err(), "{bad}");
        }
        for good in ["", "15", "15.0", "16.4.1", " 17.0 "] {
            assert!(valid_min_ios(good).is_ok(), "{good}");
        }
        for bad in ["15.", "v15", "15.0.0.1", "1.2.3a", "150"] {
            assert!(valid_min_ios(bad).is_err(), "{bad}");
        }
        assert_eq!(valid_min_ios("17,0").unwrap(), "17.0");      // the decimal keypad's comma
        assert!(version_key("16.4") < version_key("16.10"));
        assert!(version_key("x").is_empty() && version_key("1234567890").is_empty());
        assert_eq!(renamed_strings(b"\"CFBundleName\" = \"x\";", "N"), None);
    }

    /// An app with a framework, a loose dylib and a resource, signed (the
    /// binaries of a depth side by side), packed (new entries compressed
    /// side by side) and read back.
    #[test]
    fn signs_and_packs_an_app() {
        let files: Vec<(&str, Vec<u8>, u32)> = vec![
            ("Payload/A.app/Info.plist", info("com.a", "A", &[]), 0o644),
            ("Payload/A.app/A", macho(0x8000), 0o755),
            ("Payload/A.app/res.txt", b"resource".repeat(5000), 0o644),
            ("Payload/A.app/Frameworks/libx.dylib", macho(0xC000), 0o755),
            ("Payload/A.app/Frameworks/F.framework/Info.plist", info("com.f", "F", &[]), 0o644),
            ("Payload/A.app/Frameworks/F.framework/F", macho(0x8000), 0o755),
        ];
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, mode) in &files {
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(*mode);
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        let dir = crate::state::scratch("ipa");
        std::fs::create_dir_all(&dir).unwrap();
        let (input, output) = (dir.join("in.ipa"), dir.join("out.ipa"));
        std::fs::write(&input, zip.finish().unwrap().into_inner()).unwrap();
        let reported = std::sync::Mutex::new(0);
        let mut ipa = Ipa::read(&input, &|done, total| *reported.lock().unwrap() = done * 100 / total).unwrap();
        assert_eq!(*reported.lock().unwrap(), 100);
        let mut ent = Dictionary::new();
        ent.insert("application-identifier".into(), Value::String("T.com.a.T".into()));
        let plan = Plan {
            identity: identity(),
            bundles: HashMap::from([("Payload/A.app".to_string(),
                                     Signing { new_id: "com.a.T".into(), profile: b"profile".to_vec(), entitlements: ent })]),
            info_edits: HashMap::new(),
            add_files: vec![(format!("Payload/A.app/Frameworks/{}", courier::LIBRARY), courier::BINARY.to_vec())],
            loads: HashMap::from([("Payload/A.app".to_string(), courier::LOAD_PATH.to_string())]),
        };
        let mut steps = Vec::new();
        sign(&mut ipa, &plan, &mut |n, t| steps.push((n, t))).unwrap();
        verify(&ipa).unwrap();
        assert_eq!(steps.last(), Some(&(2, 2)));
        let size = ipa.write(&output).unwrap();
        let out = std::fs::read(&output).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(size, out.len() as u64);
        let mut back = zip::ZipArchive::new(Cursor::new(&out[..])).unwrap();
        let mut read = |name: &str| {
            let mut f = back.by_name(name).unwrap_or_else(|_| panic!("{name} missing"));
            let mode = f.unix_mode().unwrap_or(0) & 0o777;
            let mut data = Vec::new();
            f.read_to_end(&mut data).unwrap();
            (data, mode)
        };
        let (exe, mode) = read("Payload/A.app/A");
        assert_eq!(mode, 0o755);
        let info: Dictionary = plist::from_bytes(&read("Payload/A.app/Info.plist").0).unwrap();
        assert_eq!(info["CFBundleIdentifier"].as_string(), Some("com.a.T"));
        let resources: Dictionary = plist::from_bytes(&read("Payload/A.app/_CodeSignature/CodeResources").0).unwrap();
        let files2 = resources["files2"].as_dictionary().unwrap();
        let hash = |name: &str| files2[name].as_dictionary().unwrap()["hash2"].as_data().unwrap().to_vec();
        assert_eq!(hash("res.txt"), Sha256::digest(b"resource".repeat(5000)).to_vec());
        assert_eq!(hash("Frameworks/libx.dylib"), Sha256::digest(read("Payload/A.app/Frameworks/libx.dylib").0).to_vec());
        assert_eq!(hash("Frameworks/F.framework/F"), Sha256::digest(read("Payload/A.app/Frameworks/F.framework/F").0).to_vec());
        // SignInCourier: loaded by the app alone, signed and sealed as its other libraries.
        let loads = |b: &[u8]| b.windows(courier::LOAD_PATH.len()).any(|w| w == courier::LOAD_PATH.as_bytes());
        let (library, name) = (read("Payload/A.app/Frameworks/SignInCourier.dylib").0, "Frameworks/SignInCourier.dylib");
        assert!(loads(&exe) && !loads(&read("Payload/A.app/Frameworks/F.framework/F").0) && library != courier::BINARY);
        assert_eq!(hash(name), Sha256::digest(&library).to_vec());
        assert!(blob_at(&exe, 0x10000).is_some());
        assert_eq!(read("Payload/A.app/res.txt").0, b"resource".repeat(5000));
    }

    fn zipped(files: &[(&str, Vec<u8>, u32)]) -> std::path::PathBuf {
        zipped_as("opts.ipa", files)
    }

    pub fn zipped_as(name: &str, files: &[(&str, Vec<u8>, u32)]) -> std::path::PathBuf {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, mode) in files {
            if mode & 0o170000 == 0o120000 {
                let target = String::from_utf8(data.clone()).unwrap();
                zip.add_symlink(*name, target, zip::write::SimpleFileOptions::default()).unwrap();
                continue;
            }
            zip.start_file(*name, zip::write::SimpleFileOptions::default().unix_permissions(*mode)).unwrap();
            zip.write_all(data).unwrap();
        }
        let path = crate::state::scratch(name);
        std::fs::write(&path, zip.finish().unwrap().into_inner()).unwrap();
        path
    }

    /// An IPA's Apple Watch app and what macOS added to it (__MACOSX/, an
    /// AppleDouble `._` file) are left out of signing; a `._` file that isn't
    /// AppleDouble stays (siboot 2.1.0).
    #[test]
    fn the_watch_app_and_macos_leftovers_are_left_out() {
        let mut double = APPLE_DOUBLE.to_vec();
        double.extend_from_slice(b"Mac OS X        ");
        let path = zipped_as("watch.ipa", &[
            ("Payload/N.app/Info.plist", info("com.n", "N", &[]), 0o644),
            ("Payload/N.app/N", b"exe".to_vec(), 0o755),
            ("Payload/N.app/Watch/NW.app/Info.plist", info("com.n.watchkitapp", "NW", &[]), 0o644),
            ("Payload/N.app/Watch/NW.app/NW", b"exe".to_vec(), 0o755),
            ("Payload/._N.app", double.clone(), 0o644),
            ("__MACOSX/Payload/N.app/._N", double, 0o644),
            ("Payload/N.app/._keep", b"not one".to_vec(), 0o644),
        ]);
        let ipa = Ipa::read(&path, &|_, _| {}).unwrap();
        assert_eq!(ipa.watch_apps, vec!["NW.app".to_string()]);
        assert_eq!(ipa.leftovers, 2);
        let mut kept: Vec<&str> = ipa.files.keys().map(String::as_str).collect();
        kept.sort();
        assert_eq!(kept, ["Payload/N.app/._keep", "Payload/N.app/Info.plist", "Payload/N.app/N"]);
        assert!(ipa.bundles().unwrap().iter().all(|b| b.id != "com.n.watchkitapp"));
        assert_eq!(watch_app("Payload/N.app/Watch/NW.app/NW"), Some("NW.app"));
        assert_eq!(watch_app("Payload/N.app/Watchful/x"), None);
        let _ = std::fs::remove_file(path);
    }

    /// Links that could lead out of the app are left out, the ones frameworks
    /// carry kept (SideInstaller 2.7.0).
    #[test]
    fn links_out_of_the_app_are_left_out() {
        for (at, target, out) in [
            ("Frameworks/X.framework/X", "Versions/Current/X", false), ("Frameworks/X.framework/Versions/Current", "A", false),
            ("Frameworks/X.framework/Y", "../Z.framework/Y", false), ("embedded.mobileprovision", "../../../Library/x", true),
            ("a", "../b", true), ("d/a", "../b", false), ("d/a", "../../b", true), ("a", "/etc/hosts", true),
            ("a", "Versions/Current/../A", true), ("a", "", true)] {
            assert_eq!(leads_out(&format!("Payload/A.app/{at}"), target.as_bytes()), out, "{at} -> {target}");
        }
        assert!(leads_out("Payload/A.app/a", &[0xff, 0xfe]));
        let path = zipped_as("links.ipa", &[
            ("Payload/N.app/Info.plist", info("com.n", "N", &[]), 0o644),
            ("Payload/N.app/N", b"exe".to_vec(), 0o755),
            ("Payload/N.app/bad", b"/etc/hosts".to_vec(), 0o120777),
            ("Payload/N.app/good", b"N".to_vec(), 0o120777),
        ]);
        let ipa = Ipa::read(&path, &|_, _| {}).unwrap();
        assert_eq!(ipa.links_out, ["Payload/N.app/bad"]);
        assert!(!ipa.files.contains_key("Payload/N.app/bad") && !ipa.order.iter().any(|p| p == "Payload/N.app/bad"));
        assert!(ipa.files["Payload/N.app/good"].symlink);
        let _ = std::fs::remove_file(path);
    }

    /// Install options in the IPA: extensions out, the user's icon at every
    /// size, LiveContainer made into LiveContainer2.
    #[test]
    fn install_options_change_the_app() {
        let url_types = Value::Array(vec![Value::Dictionary(Dictionary::from_iter([
            ("CFBundleURLSchemes".to_string(), Value::Array(vec![Value::String("livecontainer".into())]))]))]);
        let names: Vec<String> = ["Payload/L.app/Info.plist", "Payload/L.app/PlugIns/W.appex/Info.plist",
                                  "Payload/L.app/Watch/X.app/Info.plist", "Payload/L.app/Frameworks/F.framework/Info.plist"]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(extension_counts(&names), (1, 1), "the Watch app is left out, so it needs no App ID");
        let path = zipped(&[
            ("Payload/L.app/Info.plist", info("com.kdt.livecontainer", "LiveContainer",
                                              &[("CFBundleURLTypes", url_types), ("CFBundleIconName", Value::String("AppIcon".into()))]), 0o644),
            ("Payload/L.app/LiveContainer", macho(0x8000), 0o755),
            ("Payload/L.app/PlugIns/W.appex/Info.plist", info("com.kdt.livecontainer.W", "W", &[]), 0o644),
            ("Payload/L.app/PlugIns/W.appex/W", macho(0x8000), 0o755),
            ("Payload/L.app/Frameworks/SideStore.framework/SideStore", macho(0x8000), 0o755),
        ]);
        let mut ipa = Ipa::read(&path, &|_, _| {}).unwrap();
        assert_eq!(ipa.drop_extensions().unwrap(), 2);
        ipa.livecontainer_copy("LiveContainer2", "TEAM").unwrap();
        let app = ipa.main_app().unwrap();
        assert_eq!(app.id, "com.kdt.LiveContainer2");
        assert_eq!(app.executable, "LiveContainer2");
        assert!(ipa.files.contains_key("Payload/L.app/LiveContainer2") && !ipa.files.contains_key("Payload/L.app/LiveContainer"));
        assert!(!ipa.files.keys().any(|p| p.contains("SideStore.framework")));
        assert_eq!(app.info["PrimaryLiveContainerTeamId"].as_string(), Some("TEAM"));
        let schemes = app.info["CFBundleURLTypes"].as_array().unwrap()[0].as_dictionary().unwrap()["CFBundleURLSchemes"].clone();
        assert_eq!(schemes, Value::Array(vec![Value::String("livecontainer2".into())]));
        let picture = crate::png::encode(64, 40, &vec![200u8; 64 * 40 * 3]);
        ipa.replace_icon(&app, &picture).unwrap();
        let (w, h, _) = crate::png::decode(&ipa.files["Payload/L.app/SibootXIcon60x60@3x.png"].data).unwrap();
        assert_eq!((w, h), (180, 180));
        let app = ipa.main_app().unwrap();
        assert!(app.info.get("CFBundleIconName").is_none());
        let primary = app.info["CFBundleIcons"].as_dictionary().unwrap()["CFBundlePrimaryIcon"].as_dictionary().unwrap().clone();
        assert_eq!(primary["CFBundleIconFiles"], Value::Array(vec![Value::String("SibootXIcon60x60".into())]));
        assert!(ipa.replace_icon(&app, b"not a picture").is_err());
        let _ = std::fs::remove_file(&path);
    }
}
