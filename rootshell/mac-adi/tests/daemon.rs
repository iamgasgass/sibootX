//! With Apple's daemon, which isn't in the repository: `MAC_ADI_BINARY` names
//! the file, and without it these pass without running (they say so).

use mac_adi::{protocol::Error, Adi};

fn daemon() -> Option<Vec<u8>> {
    let Some(path) = std::env::var_os("MAC_ADI_BINARY") else {
        eprintln!("skipped: MAC_ADI_BINARY isn't set");
        return None;
    };
    Some(std::fs::read(path).unwrap())
}

const NOW: (u64, u32) = (1_798_243_200, 0);

#[test]
fn a_new_identity_isnt_provisioned() {
    let Some(d) = daemon() else { return };
    let mut adi = Adi::open(&d, [7; 16], None, &[9; 32], NOW).unwrap();
    assert!(!adi.is_provisioned().unwrap());
    assert_eq!(adi.passwords(), Err(Error::Status(-45061)));
    assert_eq!(adi.routing(), Err(Error::Status(-45061)));
    // Broken data from the server, and a session nobody started.
    assert!(matches!(adi.start_provisioning(&[1; 40]), Err(Error::Status(n)) if n < 0));
    assert!(matches!(adi.finish_provisioning(1, &[2; 40], &[3; 16]), Err(Error::Status(n)) if n < 0));
    assert_eq!(adi.synchronize(&[]), Err(Error::Status(-45061)));
    // And it still answers.
    assert!(!adi.is_provisioned().unwrap());
}

#[test]
fn the_same_input_gives_the_same_run() {
    let Some(d) = daemon() else { return };
    let run = || {
        let mut adi = Adi::open(&d, [7; 16], None, &[9; 32], NOW).unwrap();
        adi.is_provisioned().unwrap();
        adi.count()
    };
    assert_eq!(run(), run());
}

#[test]
fn a_damaged_daemon_is_an_error() {
    let Some(d) = daemon() else { return };
    assert!(Adi::open(&d[..5000], [7; 16], None, &[9; 32], NOW).is_err());
    let mut broken = d.clone();
    broken[0x1000..0x10_0000].fill(0xcc);
    assert!(Adi::open(&broken, [7; 16], None, &[9; 32], NOW).is_err());
}

#[test]
fn not_an_executable_is_an_error() {
    for d in [&b""[..], &[0; 100], &[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1], b"<!DOCTYPE html><html></html>"] {
        assert!(Adi::open(d, [7; 16], None, &[9; 32], NOW).is_err());
    }
}
