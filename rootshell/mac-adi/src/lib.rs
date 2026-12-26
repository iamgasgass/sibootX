//! Anisette data made on the device, by Apple's own macOS code.
//!
//! `adid` is the macOS daemon that keeps a Mac's ADI identity. [`Adi`] loads
//! it into the interpreter in [`x86`], answers the few system calls it makes
//! ([`system`]) and talks to it as AuthKit does. Nothing of Apple's is in this
//! crate: the host downloads the daemon from Apple and gives it here.
//!
//! No clock, network, disk or generator is used: the host passes the time and
//! a seed, so the same crate runs in an app, in iSH and as WebAssembly.

pub mod files;
pub mod macho;
pub mod protocol;
pub mod random;
pub mod source;
pub mod system;
pub mod x86;

use macho::Image;
use random::Random;
use system::{Heap, System, RETURN};
use x86::{Cpu, Fault, Memory, RAX, RCX, RDI, RDX, RSI, RSP};

/// The guest's memory, from where executables are linked.
const BASE: u64 = 0x1_0000_0000;
const IMAGE_ROOM: u64 = 0x40_0000;
const VALUES: u64 = BASE + IMAGE_ROOM;
const VALUES_SIZE: u64 = 0x1_0000;
const HEAP: u64 = VALUES + VALUES_SIZE;
const HEAP_SIZE: u64 = 0x40_0000;
const STACK: u64 = HEAP + HEAP_SIZE;
const STACK_SIZE: u64 = 0x10_0000;
const END: u64 = STACK + STACK_SIZE;

/// Where the daemon keeps the identity.
const STATE: &str = "/var/db/fpsd/adi/adi.pb";

/// More than any call takes, so that one that goes wrong ends.
const BUDGET: u64 = 3_000_000_000;

pub struct Adi {
    cpu: Cpu,
    memory: Memory,
    pub system: System,
}

fn words(e: Fault) -> String {
    e.to_string()
}

impl Adi {
    /// Starts the daemon in `binary`. `host`: the machine's UUID, which its
    /// state is tied to; `state`: what [`Adi::state`] gave last time; `seed`:
    /// 32 random bytes; `now`: seconds and microseconds since 1970.
    pub fn open(
        binary: &[u8],
        host: [u8; 16],
        state: Option<&[u8]>,
        seed: &[u8; 32],
        now: (u64, u32),
    ) -> Result<Adi, String> {
        let files = state.map(|s| (STATE.to_string(), s.to_vec())).into_iter().collect();
        Self::start(binary, host, seed, now, files, false)
    }

    /// The identity as the daemon keeps it (some 650 bytes), to be saved after
    /// every request: only this and the host's UUID are needed to go on.
    pub fn state(&self) -> Option<&[u8]> {
        self.system.files.files.get(STATE).map(|v| &v[..]).filter(|v| !v.is_empty())
    }

    /// The time the daemon sees, to be set before a request.
    pub fn set_now(&mut self, now: (u64, u32)) {
        self.system.now = now;
    }

    /// [`Adi::open`] with a whole disk, and a trace of the imports.
    pub fn start(
        binary: &[u8],
        host: [u8; 16],
        seed: &[u8; 32],
        now: (u64, u32),
        files: Vec<(String, Vec<u8>)>,
        trace: bool,
    ) -> Result<Adi, String> {
        let image = Image::parse(binary)?;
        let mut memory = Memory::new(BASE, (END - BASE) as usize);
        for s in &image.segments {
            if s.name == "__PAGEZERO" || s.size == 0 {
                continue;
            }
            if s.address < BASE || s.address.checked_add(s.size).is_none_or(|end| end > VALUES) {
                return Err("the daemon is linked elsewhere".into());
            }
            memory.slice_mut(s.address, s.file_size).ok_or("segment outside memory")?
                .copy_from_slice(&binary[s.offset..s.offset + s.file_size]);
        }
        let mut system =
            System::new(Heap::new(HEAP, HEAP_SIZE), (VALUES, VALUES + VALUES_SIZE), Random::new(seed), host, now);
        if trace {
            system.trace = Some(Vec::new());
        }
        for (path, data) in files {
            if !system.files.restore(&path, data) {
                return Err("the saved identity is damaged".into());
            }
        }
        for b in &image.binds {
            let to = system.address(&b.symbol, &mut memory).map_err(words)?;
            memory.w64(b.address, to.wrapping_add(b.addend as u64)).ok_or("bind outside memory")?;
        }
        let mut adi = Adi { cpu: Cpu::new(), memory, system };
        // argv: the daemon's path, and the end.
        let path = b"/System/Library/PrivateFrameworks/CoreADI.framework/adid\0";
        let name = adi.system.allocate(&mut adi.memory, path.len() as u64, 16).ok_or("no memory")?;
        adi.memory.slice_mut(name, path.len()).ok_or("no memory")?.copy_from_slice(path);
        let argv = adi.system.allocate(&mut adi.memory, 32, 16).ok_or("no memory")?;
        adi.memory.w64(argv, name).ok_or("no memory")?;
        adi.run(image.entry, [1, argv, argv + 8, argv + 8]).map_err(|e| format!("the ADI daemon didn't start: {e}"))?;
        if !adi.system.waiting || adi.system.listener.is_none() {
            return Err("the ADI daemon ended before it listened".into());
        }
        Ok(adi)
    }

    /// Calls the guest's function at `at`, on a stack of its own.
    fn run(&mut self, at: u64, args: [u64; 4]) -> Result<u64, String> {
        self.cpu.r[RSP] = STACK + STACK_SIZE - 64;
        self.cpu.push(&mut self.memory, RETURN).map_err(words)?;
        for (r, v) in [RDI, RSI, RDX, RCX].into_iter().zip(args) {
            self.cpu.r[r] = v;
        }
        self.cpu.rip = at;
        let end = self.cpu.count + BUDGET;
        loop {
            self.cpu.run(&mut self.memory, end.saturating_sub(self.cpu.count)).map_err(words)?;
            if self.cpu.rip == RETURN {
                return Ok(self.cpu.r[RAX]);
            }
            self.system.import(&mut self.cpu, &mut self.memory).map_err(words)?;
        }
    }

    /// Instructions run so far.
    pub fn count(&self) -> u64 {
        self.cpu.count
    }

    /// One MIG request (routine 1200): `data` in, the daemon's bytes out.
    pub fn request(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let (callback, info) = self.system.listener.ok_or("the ADI daemon isn't listening")?;
        let no_room = || "no memory".to_string();
        let body = self.system.allocate(&mut self.memory, data.len() as u64, 4096).ok_or_else(no_room)?;
        self.memory.slice_mut(body, data.len()).ok_or_else(no_room)?.copy_from_slice(data);
        let message = self.system.allocate(&mut self.memory, 256, 16).ok_or_else(no_room)?;
        let m = self.memory.slice_mut(message, 256).ok_or_else(no_room)?;
        let mut put = |at: usize, v: u32| m[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(0x00, 0x8000_1112);
        put(0x04, 0x38);
        put(0x08, 0x1203); // where the reply goes
        put(0x0c, 0x1103);
        put(0x14, 1200);
        put(0x18, 1);
        put(0x1c, body as u32);
        put(0x20, (body >> 32) as u32);
        put(0x24, 0x0100_0101); // out-of-line memory, the receiver's to free
        put(0x28, data.len() as u32);
        put(0x30, 1); // NDR: little-endian
        put(0x34, data.len() as u32);
        // The trailer, with who sent it.
        put(0x3c, 0x34);
        put(0x44, system::UID);
        put(0x48, system::GID);
        for (i, v) in system::audit_token().into_iter().enumerate() {
            put(0x4c + i * 4, v);
        }
        self.system.reply = None;
        let ran = self.run(callback, [0x1103, message, 0x38, info]);
        self.system.release(message);
        ran?;
        self.system.reply.take().ok_or_else(|| "the ADI daemon didn't answer".into())
    }
}
