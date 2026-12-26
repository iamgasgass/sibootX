//! The daemon's disk: a few small files in memory, nothing of the device's.

use std::collections::{BTreeMap, BTreeSet};

pub const ENOENT: i32 = 2;
pub const EBADF: i32 = 9;
pub const EEXIST: i32 = 17;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENOSPC: i32 = 28;

const O_CREAT: u64 = 0x200;
const O_TRUNC: u64 = 0x400;
const O_EXCL: u64 = 0x800;
const LARGEST: usize = 1 << 20;
const MOST: usize = 64;

struct Open {
    path: String,
    offset: usize,
    flags: u64,
}

#[derive(Default)]
pub struct Files {
    pub files: BTreeMap<String, Vec<u8>>,
    folders: BTreeSet<String>,
    open: BTreeMap<u64, Open>,
    next: u64,
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// `path` without doubled or trailing slashes; None when it isn't absolute or goes up.
fn clean(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 1024 || path.split('/').any(|p| p == "..") {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    Some(format!("/{}", parts.join("/")))
}

impl Files {
    pub fn new() -> Self {
        let mut f = Files { next: 3, ..Default::default() };
        for d in ["/", "/Users", "/Users/Shared", "/tmp", "/var", "/var/db", "/var/db/fpsd", "/private", "/private/var",
            "/private/var/db", "/private/var/db/fpsd"]
        {
            f.folders.insert(d.into());
        }
        f
    }

    /// Puts a saved file back, with the folders above it.
    pub fn restore(&mut self, path: &str, data: Vec<u8>) -> bool {
        let Some(path) = clean(path).filter(|_| data.len() <= LARGEST && self.files.len() < MOST) else { return false };
        let mut up = parent(&path).to_string();
        while up != "/" {
            self.folders.insert(up.clone());
            up = parent(&up).to_string();
        }
        self.files.insert(path, data);
        true
    }

    pub fn open(&mut self, path: &str, flags: u64) -> Result<u64, i32> {
        let path = clean(path).ok_or(EINVAL)?;
        if self.folders.contains(&path) {
            return if flags & 3 == 0 { self.descriptor(path, flags) } else { Err(EISDIR) };
        }
        match self.files.get_mut(&path) {
            Some(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => return Err(EEXIST),
            Some(data) => {
                if flags & O_TRUNC != 0 {
                    data.clear();
                }
            }
            None => {
                if flags & O_CREAT == 0 || !self.folders.contains(parent(&path)) {
                    return Err(ENOENT);
                }
                if self.files.len() >= MOST {
                    return Err(ENOSPC);
                }
                self.files.insert(path.clone(), Vec::new());
            }
        }
        self.descriptor(path, flags)
    }

    fn descriptor(&mut self, path: String, flags: u64) -> Result<u64, i32> {
        if self.open.len() >= MOST {
            return Err(24);
        }
        let fd = self.next;
        self.next += 1;
        self.open.insert(fd, Open { path, offset: 0, flags });
        Ok(fd)
    }

    pub fn close(&mut self, fd: u64) -> Result<(), i32> {
        self.open.remove(&fd).map(|_| ()).ok_or(EBADF)
    }

    pub fn read(&mut self, fd: u64, n: usize) -> Result<Vec<u8>, i32> {
        let o = self.open.get_mut(&fd).filter(|o| o.flags & 3 != 1).ok_or(EBADF)?;
        let data = self.files.get(&o.path).ok_or(EISDIR)?;
        let from = o.offset.min(data.len());
        let to = from.saturating_add(n).min(data.len());
        o.offset = to;
        Ok(data[from..to].to_vec())
    }

    pub fn write(&mut self, fd: u64, bytes: &[u8]) -> Result<(), i32> {
        let o = self.open.get_mut(&fd).filter(|o| o.flags & 3 != 0).ok_or(EBADF)?;
        let data = self.files.get_mut(&o.path).ok_or(EBADF)?;
        let end = o.offset.checked_add(bytes.len()).filter(|&e| e <= LARGEST).ok_or(ENOSPC)?;
        if data.len() < end {
            data.resize(end, 0);
        }
        data[o.offset..end].copy_from_slice(bytes);
        o.offset = end;
        Ok(())
    }

    pub fn truncate(&mut self, fd: u64, n: u64) -> Result<(), i32> {
        let o = self.open.get(&fd).filter(|o| o.flags & 3 != 0).ok_or(EBADF)?;
        if n > LARGEST as u64 {
            return Err(ENOSPC);
        }
        self.files.get_mut(&o.path).ok_or(EBADF)?.resize(n as usize, 0);
        Ok(())
    }

    pub fn make_folder(&mut self, path: &str) -> Result<(), i32> {
        let path = clean(path).ok_or(EINVAL)?;
        if self.exists(&path) {
            return Err(EEXIST);
        }
        if !self.folders.contains(parent(&path)) {
            return Err(ENOENT);
        }
        if self.folders.len() >= MOST {
            return Err(ENOSPC);
        }
        self.folders.insert(path);
        Ok(())
    }

    pub fn remove(&mut self, path: &str) -> Result<(), i32> {
        let path = clean(path).ok_or(EINVAL)?;
        self.files.remove(&path).map(|_| ()).ok_or(ENOENT)
    }

    pub fn exists(&self, path: &str) -> bool {
        clean(path).is_some_and(|p| self.files.contains_key(&p) || self.folders.contains(&p))
    }

    pub fn is_folder(&self, path: &str) -> bool {
        clean(path).is_some_and(|p| self.folders.contains(&p))
    }

    /// macOS's `struct stat` (64-bit inodes).
    pub fn stat(&self, path: &str) -> Result<[u8; 144], i32> {
        let path = clean(path).ok_or(EINVAL)?;
        let folder = self.folders.contains(&path);
        let size = if folder { 0 } else { self.files.get(&path).ok_or(ENOENT)?.len() as u64 };
        // A number of its own for each path, the same one every time.
        let inode = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        let mut s = [0u8; 144];
        let mut put = |at: usize, v: &[u8]| s[at..at + v.len()].copy_from_slice(v);
        put(0, &0x0100_0004u32.to_le_bytes());
        put(4, &(if folder { 0o040755u16 } else { 0o100644 }).to_le_bytes());
        put(6, &(if folder { 2u16 } else { 1 }).to_le_bytes());
        put(8, &(inode & 0xff_ffff | 0x100_0000).to_le_bytes());
        put(16, &crate::system::UID.to_le_bytes());
        put(20, &crate::system::GID.to_le_bytes());
        put(96, &size.to_le_bytes());
        put(104, &size.div_ceil(512).to_le_bytes());
        put(112, &4096u32.to_le_bytes());
        Ok(s)
    }

    pub fn stat_open(&self, fd: u64) -> Result<[u8; 144], i32> {
        self.stat(&self.open.get(&fd).ok_or(EBADF)?.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_made_written_and_read() {
        let mut f = Files::new();
        assert_eq!(f.open("/var/db/fpsd/adi/x", 0x202), Err(ENOENT));
        f.make_folder("/var/db/fpsd/adi").unwrap();
        assert_eq!(f.make_folder("/var/db/fpsd/adi/"), Err(EEXIST));
        let fd = f.open("/var/db/fpsd/adi/x", 0x202).unwrap();
        f.write(fd, b"hello").unwrap();
        f.truncate(fd, 4).unwrap();
        f.close(fd).unwrap();
        assert_eq!(f.close(fd), Err(EBADF));
        let fd = f.open("/var//db/fpsd/adi/x", 0).unwrap();
        assert_eq!(f.read(fd, 100).unwrap(), b"hell");
        assert_eq!(f.write(fd, b"no"), Err(EBADF));
        assert_eq!(f.open("/var/db/fpsd/adi/x", 0xa02), Err(EEXIST));
        assert_eq!(f.stat("/var/db/fpsd/adi/x").unwrap()[96], 4);
        assert_eq!(f.open("/var/../etc/passwd", 0), Err(EINVAL));
        f.remove("/var/db/fpsd/adi/x").unwrap();
        assert!(!f.exists("/var/db/fpsd/adi/x"));
    }
}
