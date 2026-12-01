//! The whole of pairing in iSH, end to end, against a running siboot (in
//! iSH's emulator, or anywhere): what Settings › Developer Mode does, played
//! from outside it. `cargo test --features ish -- --ignored settings_` with
//! `SIBOOT_E2E_URL` (the page's address, `http://127.0.0.1:<port>/<key>/`)
//! and `SIBOOT_E2E_DNS` (where siboot's DNS answers, `<ip>:53`).
//!
//! It taps Pair again on the page and Start pairing on the popup, then, as
//! Settings and mDNSResponder would: finds the pairing host only through
//! siboot's DNS (`lb._dns-sd._udp` in the search domain, the service's PTR,
//! SRV, TXT and A), connects to the address and port that gives, and pairs
//! as the fake iPhone, typing the code the page shows once siboot shows it.
//! Then the popup to set DNS back, and the page saying it's paired.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{dnssd, fake_iphone};

fn http(url: &str, path: &str, body: Option<&Value>) -> Value {
    let rest = url.strip_prefix("http://").expect("http URL");
    let (host, base) = rest.split_once('/').expect("a path");
    let mut conn = TcpStream::connect(host).expect("siboot answers");
    conn.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let request = match body {
        Some(b) => {
            let b = b.to_string();
            format!("POST /{base}{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
        }
        None => format!("GET /{base}{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    };
    conn.write_all(request.as_bytes()).unwrap();
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    let text = String::from_utf8_lossy(&reply);
    let (_, body) = text.split_once("\r\n\r\n").expect("an HTTP answer");
    serde_json::from_str(body).unwrap_or(Value::Null)
}

fn wait_for<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(t) = f() {
            return t;
        }
        assert!(Instant::now() < until, "gave up waiting for {what}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
#[ignore = "needs a running siboot: SIBOOT_E2E_URL and SIBOOT_E2E_DNS"]
fn settings_finds_siboot_through_dns_and_pairs() {
    let url = std::env::var("SIBOOT_E2E_URL").expect("SIBOOT_E2E_URL");
    let dns: SocketAddr = std::env::var("SIBOOT_E2E_DNS").expect("SIBOOT_E2E_DNS").parse().unwrap();
    let state = || http(&url, "api/state", None);

    let tapped = http(&url, "api/action", Some(&json!({"action": "pair_again"})));
    assert_eq!(tapped["ok"], json!(true), "{tapped}");
    let question = wait_for("the pairing popup", 60, || {
        let q = state()["question"].clone();
        (q["kind"] == "pairing").then_some(q)
    });
    eprintln!("popup: {}", question["steps"]);
    assert!(question["steps"].to_string().contains(dnssd::DOMAIN), "the popup names the search domain");
    http(&url, "api/action", Some(&json!({"action": "answer", "id": question["id"], "value": true})));

    // Settings, through siboot's DNS only.
    let (host, txt) = wait_for("the pairing host in DNS", 60, || dnssd::browse_like_settings(dns, dnssd::DOMAIN).ok());
    eprintln!("found {host} {txt:?}");
    assert!(txt.iter().any(|t| t == "name=siboot"), "{txt:?}");

    let outcome = crate::rt::block_on(async {
        let stream = crate::net::TcpStream::connect(&host.ip().to_string(), host.port()).await
            .expect("Settings connects to the advertised address");
        fake_iphone::pair_typing(stream, || {
            wait_for("the code on the page", 120, || state()["pairing"]["code"].as_str().map(str::to_string))
        }).await
    }).expect("paired");
    eprintln!("paired with host {}", outcome.host_identifier);

    let back = wait_for("the popup to set DNS back", 60, || {
        let q = state()["question"].clone();
        (q["kind"] == "guide").then_some(q)
    });
    assert!(back["title"].as_str().unwrap_or("").contains("Automatic"), "{back}");
    http(&url, "api/action", Some(&json!({"action": "answer", "id": back["id"], "value": true})));
    let device = wait_for("paired on the page", 60, || {
        let d = state()["device"].clone();
        (d["paired"] == json!(true)).then_some(d)
    });
    assert_eq!(device["name"], fake_iphone::NAME);
    // Withdrawn once paired.
    wait_for("the host withdrawn from DNS", 30, || dnssd::browse_like_settings(dns, dnssd::DOMAIN).is_err().then_some(()));
}
