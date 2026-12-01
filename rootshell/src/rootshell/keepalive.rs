//! Keeping siboot X running behind Safari and Settings in iSH: iOS lets iSH
//! run in the background while a program reads iSH's `/dev/location` (iSH's
//! one background mode is location). rootshell has its Location Diary Mode
//! for the same.
//!
//! A thread reads it line by line for as long as siboot X runs. The first
//! open asks iOS for iSH's Location permission; when it's refused, or iSH
//! has no such file, siboot X says so: it then runs only while iSH is in
//! front.

use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicU8, Ordering};

/// 0: not started, 1: reading, 2: not available.
static STATE: AtomicU8 = AtomicU8::new(0);

pub fn start() {
    if STATE.swap(1, Ordering::SeqCst) != 0 {
        return;
    }
    let spawned = std::thread::Builder::new().name("location".into()).stack_size(64 * 1024).spawn(|| {
        let file = match std::fs::File::open("/dev/location") {
            Ok(f) => f,
            Err(e) => {
                crate::logf!("keepalive: /dev/location: {e}");
                STATE.store(2, Ordering::SeqCst);
                return;
            }
        };
        let mut lines = BufReader::new(file).lines();
        let mut first = true;
        loop {
            match lines.next() {
                Some(Ok(_)) if first => {
                    first = false;
                    crate::logf!("keepalive: iSH's location is on: siboot X keeps running in the background");
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    crate::logf!("keepalive: /dev/location stopped: {e}");
                    STATE.store(2, Ordering::SeqCst);
                    return;
                }
                None => {
                    crate::logf!("keepalive: /dev/location ended (Location for iSH not allowed?)");
                    STATE.store(2, Ordering::SeqCst);
                    return;
                }
            }
        }
    });
    if spawned.is_err() {
        STATE.store(2, Ordering::SeqCst);
    }
}

/// Whether siboot X can keep running in the background (as far as is known).
pub fn working() -> bool {
    STATE.load(Ordering::SeqCst) == 1
}
