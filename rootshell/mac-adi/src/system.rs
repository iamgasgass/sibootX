//! What the daemon's imports answer: the little of macOS it needs to start,
//! take a request and keep its files. Anything else stops it with a message.

use crate::files::Files;
use crate::random::Random;
use crate::x86::{Cpu, Fault, Memory, R9, RAX, RCX, RDI, RDX, RSI, RSP, R8};
use std::collections::BTreeMap;

/// The user the daemon is asked to run for, and as.
pub const UID: u32 = 501;
pub const GID: u32 = 20;
const PID: u32 = 1234;

/// Where the guest's calls to its imports lead: outside its memory, which ends
/// a run, sixteen bytes apart.
pub const IMPORTS: u64 = 0x7f00_0000_0000;
/// Where a call the host starts returns to.
pub const RETURN: u64 = 0x7eff_0000_0000;

/// The guest's own values, by symbol. Each is a cell that points to 32 bytes.
const VALUES: [&str; 18] = [
    "stack_chk_guard",
    "kCFAllocatorDefault",
    "kCFAllocatorNull",
    "kCFBooleanFalse",
    "kCFBooleanTrue",
    "kCFErrorDomainOSStatus",
    "kCFRunLoopCommonModes",
    "kCFURLFileSecurityKey",
    "kCFURLIsDirectoryKey",
    "kCFURLIsHiddenKey",
    "kCFURLTypeIdentifierKey",
    "kUTTypePlainText",
    "CFConstantStringClassReference",
    "mach_task_self_",
    "bootstrap_port",
    "NDR_record",
    "NSConcreteStackBlock",
    "NSConcreteGlobalBlock",
];

enum Object {
    Data(Vec<u8>),
    Url(String),
    /// One the daemon only passes back.
    Opaque,
}

pub struct System {
    names: Vec<String>,
    cells: BTreeMap<String, u64>,
    objects: BTreeMap<u64, Object>,
    pub files: Files,
    pub random: Random,
    pub host: [u8; 16],
    /// Seconds and microseconds since 1970.
    pub now: (u64, u32),
    errno: u64,
    heap: Heap,
    values: (u64, u64),
    /// The Mach port's callback, once the daemon listens.
    pub listener: Option<(u64, u64)>,
    /// The run loop started: the daemon is ready.
    pub waiting: bool,
    pub reply: Option<Vec<u8>>,
    pub trace: Option<Vec<String>>,
}

/// First fit over a sorted list of the free ranges.
pub struct Heap {
    free: Vec<(u64, u64)>,
    used: BTreeMap<u64, u64>,
}

impl Heap {
    pub fn new(from: u64, size: u64) -> Self {
        Heap { free: vec![(from, size)], used: BTreeMap::new() }
    }

    pub fn allocate(&mut self, size: u64, align: u64) -> Option<u64> {
        let size = size.max(1).checked_add(15)? & !15;
        for i in 0..self.free.len() {
            let (at, room) = self.free[i];
            let start = at.next_multiple_of(align);
            let lost = start - at;
            if room < lost || room - lost < size {
                continue;
            }
            self.free.remove(i);
            if room - lost > size {
                self.free.insert(i, (start + size, room - lost - size));
            }
            if lost > 0 {
                self.free.insert(i, (at, lost));
            }
            self.used.insert(start, size);
            return Some(start);
        }
        None
    }

    pub fn release(&mut self, at: u64) -> bool {
        let Some(size) = self.used.remove(&at) else { return false };
        let i = self.free.partition_point(|f| f.0 < at);
        self.free.insert(i, (at, size));
        if i + 1 < self.free.len() && self.free[i].0 + self.free[i].1 == self.free[i + 1].0 {
            self.free[i].1 += self.free.remove(i + 1).1;
        }
        if i > 0 && self.free[i - 1].0 + self.free[i - 1].1 == self.free[i].0 {
            self.free[i - 1].1 += self.free.remove(i).1;
        }
        true
    }
}

fn fault(what: impl Into<String>) -> Fault {
    Fault::Import(what.into())
}

impl System {
    pub fn new(heap: Heap, values: (u64, u64), random: Random, host: [u8; 16], now: (u64, u32)) -> Self {
        System {
            names: Vec::new(),
            cells: BTreeMap::new(),
            objects: BTreeMap::new(),
            files: Files::new(),
            random,
            host,
            now,
            errno: 0,
            heap,
            values,
            listener: None,
            waiting: false,
            reply: None,
            trace: None,
        }
    }

    /// `n` bytes of the values' area.
    fn value(&mut self, n: u64) -> Result<u64, Fault> {
        let at = self.values.0;
        if self.values.1 - at < n {
            return Err(fault("no room for the daemon's values"));
        }
        self.values.0 += n.next_multiple_of(16);
        Ok(at)
    }

    /// What a bind to `symbol` points to.
    pub fn address(&mut self, symbol: &str, m: &mut Memory) -> Result<u64, Fault> {
        let name = symbol.trim_start_matches('_');
        if VALUES.contains(&name) {
            if let Some(&at) = self.cells.get(name) {
                return Ok(at);
            }
            let cell = self.value(16)?;
            let object = self.value(32)?;
            let first = match name {
                // The canary, a port, and the data representation MIG compares.
                "stack_chk_guard" => self.random.u64() & !0xff,
                "mach_task_self_" => 0x103,
                "bootstrap_port" => 0x707,
                "NDR_record" => 0x0000_0001_0000_0000,
                _ => object,
            };
            m.w64(cell, first).ok_or_else(|| fault("no room for the daemon's values"))?;
            self.cells.insert(name.into(), cell);
            return Ok(cell);
        }
        let i = match self.names.iter().position(|n| n == name) {
            Some(i) => i,
            None => {
                self.names.push(name.into());
                self.names.len() - 1
            }
        };
        Ok(IMPORTS + i as u64 * 16)
    }

    /// The constant a guest compares by its address.
    fn constant(&self, m: &Memory, name: &str) -> u64 {
        self.cells.get(name).and_then(|&c| m.r64(c)).unwrap_or(0)
    }

    pub fn allocate(&mut self, m: &mut Memory, size: u64, align: u64) -> Option<u64> {
        let at = self.heap.allocate(size, align)?;
        // Cleared, whatever it held: the guest's runs are the same for the same input.
        m.slice_mut(at, size as usize)?.fill(0);
        Some(at)
    }

    pub fn release(&mut self, at: u64) -> bool {
        self.heap.release(at)
    }

    fn object(&mut self, m: &mut Memory, o: Object) -> Result<u64, Fault> {
        let at = self.allocate(m, 32, 16).ok_or_else(|| fault("the daemon is out of memory"))?;
        self.objects.insert(at, o);
        Ok(at)
    }

    /// Answers the import `cpu.rip` is at, and returns to its caller.
    pub fn import(&mut self, cpu: &mut Cpu, m: &mut Memory) -> Result<(), Fault> {
        let index = cpu.rip.wrapping_sub(IMPORTS);
        let name = match self.names.get((index / 16) as usize) {
            Some(n) if index.is_multiple_of(16) => n.clone(),
            _ => return Err(fault(format!("the daemon jumped to {:#x}", cpu.rip))),
        };
        let a = [cpu.r[RDI], cpu.r[RSI], cpu.r[RDX], cpu.r[RCX], cpu.r[R8], cpu.r[R9]];
        let answer = self.answer(&name, a, cpu, m)?;
        if let Some(trace) = &mut self.trace {
            trace.push(format!("{name}({:x?}) = {answer:x}", a));
        }
        if name == "CFRunLoopRun" {
            self.waiting = true;
            cpu.rip = RETURN;
            return Ok(());
        }
        cpu.r[RAX] = answer;
        cpu.rip = cpu.pop(m)?;
        Ok(())
    }

    fn failed(&self, m: &mut Memory, code: i32) -> u64 {
        if self.errno != 0 {
            m.w32(self.errno, code as u32);
        }
        u64::MAX
    }

    fn answer(&mut self, name: &str, a: [u64; 6], cpu: &Cpu, m: &mut Memory) -> Result<u64, Fault> {
        let bad = || fault(format!("a bad pointer to {name}"));
        let path = |m: &Memory, at: u64| -> Result<String, Fault> {
            m.c_string(at, 1025).map(|s| String::from_utf8_lossy(s).into_owned()).ok_or_else(bad)
        };
        macro_rules! done {
            ($r:expr) => {
                match $r {
                    Ok(_) => 0,
                    Err(e) => self.failed(m, e),
                }
            };
        }
        Ok(match name {
            // ---- Memory
            "malloc" => self.allocate(m, a[0], 16).unwrap_or(0),
            "CFAllocatorAllocate" => self.allocate(m, a[1], 16).unwrap_or(0),
            "free" | "mig_deallocate" => {
                self.release(a[0]);
                0
            }
            "CFAllocatorDeallocate" => {
                self.release(a[1]);
                0
            }
            "vm_allocate" => match self.allocate(m, a[2].next_multiple_of(4096), 4096) {
                Some(at) => {
                    m.w64(a[1], at).ok_or_else(bad)?;
                    0
                }
                None => 3,
            },
            "mmap" => match self.allocate(m, a[1].next_multiple_of(4096), 4096) {
                Some(at) => at,
                None => self.failed(m, 12),
            },
            "vm_deallocate" => {
                self.release(a[1]);
                0
            }
            "munmap" => {
                self.release(a[0]);
                0
            }

            // ---- Files
            "error" => {
                if self.errno == 0 {
                    self.errno = self.value(16)?;
                }
                self.errno
            }
            "open" => {
                let p = path(m, a[0])?;
                match self.files.open(&p, a[1]) {
                    Ok(fd) => fd,
                    Err(e) => self.failed(m, e),
                }
            }
            "close" => done!(self.files.close(a[0])),
            "read" => match self.files.read(a[0], a[2].min(1 << 22) as usize) {
                Ok(data) => {
                    m.slice_mut(a[1], data.len()).ok_or_else(bad)?.copy_from_slice(&data);
                    data.len() as u64
                }
                Err(e) => self.failed(m, e),
            },
            "write" => {
                let data = m.slice(a[1], a[2].min(1 << 22) as usize).ok_or_else(bad)?.to_vec();
                match self.files.write(a[0], &data) {
                    Ok(()) => data.len() as u64,
                    Err(e) => self.failed(m, e),
                }
            }
            "ftruncate" => done!(self.files.truncate(a[0], a[1])),
            "mkdir" => {
                let p = path(m, a[0])?;
                done!(self.files.make_folder(&p))
            }
            "unlink" => {
                let p = path(m, a[0])?;
                done!(self.files.remove(&p))
            }
            "chmod" => {
                let p = path(m, a[0])?;
                if self.files.exists(&p) {
                    0
                } else {
                    self.failed(m, crate::files::ENOENT)
                }
            }
            "lstat$INODE64" | "stat$INODE64" | "fstat$INODE64" => {
                let found = if name == "fstat$INODE64" {
                    self.files.stat_open(a[0])
                } else {
                    let p = path(m, a[0])?;
                    self.files.stat(&p)
                };
                match found {
                    Ok(s) => {
                        m.slice_mut(a[1], s.len()).ok_or_else(bad)?.copy_from_slice(&s);
                        0
                    }
                    Err(e) => self.failed(m, e),
                }
            }
            "statfs$INODE64" => {
                let s = m.slice_mut(a[1], 2168).ok_or_else(bad)?;
                s.fill(0);
                // 4096-byte blocks, on the disk `stat` names, and hfs.
                s[..4].copy_from_slice(&4096u32.to_le_bytes());
                s[48..52].copy_from_slice(&0x0100_0004u32.to_le_bytes());
                s[72..75].copy_from_slice(b"hfs");
                0
            }
            "fchmod" | "fcntl" | "lockf" => 0,
            "umask" => 0o22,

            // ---- The process and the machine
            "getuid" | "audit_token_to_euid" => UID as u64,
            "getpid" => PID as u64,
            "getenv" => 0,
            "arc4random" => self.random.u64() & 0xffff_ffff,
            "gettimeofday" => {
                if a[0] != 0 {
                    m.w64(a[0], self.now.0).ok_or_else(bad)?;
                    m.w64(a[0] + 8, self.now.1 as u64).ok_or_else(bad)?;
                }
                0
            }
            "gethostuuid" => {
                let host = self.host;
                m.slice_mut(a[0], 16).ok_or_else(bad)?.copy_from_slice(&host);
                0
            }
            "audit_token_to_au32" => {
                // The last two outputs are on the stack, after the return address and the token.
                let sp = cpu.r[RSP];
                let on_stack = |i: u64| m.r64(sp + 8 + 32 + i * 8);
                let out = [a[0], a[1], a[2], a[3], a[4], a[5], on_stack(0).ok_or_else(bad)?, on_stack(1).ok_or_else(bad)?];
                for (to, v) in out.into_iter().zip(audit_token()) {
                    if to != 0 {
                        m.w32(to, v).ok_or_else(bad)?;
                    }
                }
                0
            }
            "ptrace" | "signal" | "notify_post" | "sched_yield" | "pthread_set_qos_class_self_np" => 0,
            "pthread_rwlock_init" | "pthread_rwlock_rdlock" | "pthread_rwlock_wrlock" | "pthread_rwlock_unlock"
            | "pthread_rwlock_destroy" => 0,
            "kqueue" => 0x40,
            "kevent" => 0,
            "xpc_transaction_begin" | "xpc_transaction_end" => 0,
            "stack_chk_fail" => return Err(fault("the daemon's stack was overwritten")),

            // ---- Its Mach service
            "bootstrap_check_in" => {
                m.w32(a[2], 0x1103).ok_or_else(bad)?;
                0
            }
            "CFMachPortCreateWithPort" => {
                let info = if a[3] == 0 { 0 } else { m.r64(a[3] + 8).ok_or_else(bad)? };
                self.listener = Some((a[2], info));
                self.object(m, Object::Opaque)?
            }
            "mach_msg" => {
                // MIG's reply: a descriptor of the data, outside the message.
                if a[1] & 1 == 0 {
                    return Err(fault("the daemon asked for a message"));
                }
                if m.r32(a[0]).ok_or_else(bad)? >> 31 == 1 {
                    let at = m.r64(a[0] + 0x1c).ok_or_else(bad)?;
                    let size = m.r32(a[0] + 0x28).ok_or_else(bad)?;
                    self.reply = Some(m.slice(at, size as usize).ok_or_else(bad)?.to_vec());
                    if m.r8(a[0] + 0x24).ok_or_else(bad)? != 0 {
                        self.release(at);
                    }
                } else {
                    let code = m.r32(a[0] + 0x20).ok_or_else(bad)? as i32;
                    return Err(fault(format!("the daemon refused the request ({code})")));
                }
                0
            }
            "mach_msg_destroy" | "CFMachPortInvalidate" => 0,

            // ---- CoreFoundation
            "CFMachPortCreateRunLoopSource" | "CFFileDescriptorCreate" | "CFFileDescriptorCreateRunLoopSource"
            | "CFRunLoopGetMain" | "CFRunLoopGetCurrent" => self.object(m, Object::Opaque)?,
            "CFRunLoopAddSource" | "CFRunLoopRun" | "CFRunLoopStop" | "CFFileDescriptorEnableCallBacks"
            | "CFFileDescriptorInvalidate" | "CFErrorGetCode" | "CFErrorGetDomain" => 0,
            "CFFileDescriptorGetNativeDescriptor" => 0x40,
            "CFRelease" => {
                if self.objects.remove(&a[0]).is_some() {
                    self.release(a[0]);
                }
                0
            }
            "CFDataCreateWithBytesNoCopy" => {
                let data = m.slice(a[1], a[2] as usize).ok_or_else(bad)?.to_vec();
                self.object(m, Object::Data(data))?
            }
            "CFPropertyListCreateWithData" => match self.objects.get(&a[1]) {
                Some(Object::Data(d)) if d.is_empty() => 0,
                _ => return Err(fault("the daemon has a property list to read")),
            },
            "CFNumberGetTypeID" => 22,
            "CFStringGetTypeID" => 7,
            "CFDictionaryGetTypeID" => 18,
            "CFGetTypeID" => 1,
            "CFDictionaryGetValue" | "CFNumberGetValue" => 0,
            "CFURLCreateFromFileSystemRepresentation" => {
                let p = m.slice(a[1], a[2].min(1024) as usize).ok_or_else(bad)?;
                let p = String::from_utf8_lossy(p).into_owned();
                self.object(m, Object::Url(p))?
            }
            "CFURLCopyResourcePropertyForKey" => {
                let folder = match self.objects.get(&a[0]) {
                    Some(Object::Url(p)) => self.files.is_folder(p),
                    _ => return Err(bad()),
                };
                let value = if a[1] == self.constant(m, "kCFURLIsDirectoryKey") {
                    self.constant(m, if folder { "kCFBooleanTrue" } else { "kCFBooleanFalse" })
                } else if a[1] == self.constant(m, "kCFURLIsHiddenKey") {
                    self.constant(m, "kCFBooleanFalse")
                } else {
                    self.object(m, Object::Opaque)?
                };
                m.w64(a[2], value).ok_or_else(bad)?;
                1
            }
            "CFFileSecuritySetMode" | "CFURLSetResourcePropertyForKey" | "CSBackupSetItemExcluded" => 1,
            "CSBackupIsItemExcluded" => 0,
            _ => return Err(fault(format!("the daemon needs {name}"))),
        })
    }
}

/// The caller the daemon is told of: a process of the user's.
pub fn audit_token() -> [u32; 8] {
    [UID, UID, GID, UID, GID, PID, 100_000, 1]
}

#[cfg(test)]
mod tests {
    use super::Heap;

    #[test]
    fn freed_memory_is_joined_and_used_again() {
        let mut h = Heap::new(0x1000, 0x1000);
        let a = h.allocate(100, 16).unwrap();
        let b = h.allocate(100, 16).unwrap();
        let page = h.allocate(16, 0x800).unwrap();
        assert_eq!((a, b, page), (0x1000, 0x1070, 0x1800));
        assert!(h.release(a) && h.release(page) && h.release(b));
        assert!(!h.release(b));
        assert_eq!(h.allocate(0x1000, 16), Some(0x1000));
        assert_eq!(h.allocate(1, 16), None);
        assert_eq!(h.allocate(u64::MAX, 16), None);
    }
}
