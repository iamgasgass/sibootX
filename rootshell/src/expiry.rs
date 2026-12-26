//! When the apps siboot X installed expire, for outside its page.
//!
//! A terminal can't put a widget on the Home Screen or the Lock Screen. iOS's
//! own Calendar can: `calendar` is a file of the apps' expiry dates, each with
//! an alert, that opens in Calendar, whose widgets then show them. And
//! `sibootx expiry` prints them, for a Shortcut.

use crate::der::civil_from_days;
use crate::install::Installed;

/// How long before an app expires Calendar says so.
const ALERT_DAYS: u32 = 1;

/// How long an app has left, in words.
pub fn left(expires: u64, now: u64) -> String {
    let s = expires.saturating_sub(now);
    let (days, hours) = (s / 86400, s % 86400 / 3600);
    let count = |n: u64, unit: &str| format!("{n} {unit}{} left", if n == 1 { "" } else { "s" });
    match (expires, s, days, hours) {
        (0, ..) => "no date".into(),
        (_, 0, ..) => "expired".into(),
        (_, _, 0, 0) => "under an hour left".into(),
        (_, _, 0, h) => count(h, "hour"),
        (_, _, d, _) => count(d, "day"),
    }
}

/// The apps with a date, soonest first.
pub fn listed(entries: Vec<Installed>) -> Vec<Installed> {
    let mut out: Vec<Installed> = entries.into_iter().filter(|e| e.expires > 0).collect();
    out.sort_by(|a, b| (a.expires, &a.name).cmp(&(b.expires, &b.name)));
    out
}

pub fn as_json(entries: &[Installed], now: u64) -> String {
    serde_json::Value::Array(entries.iter().map(|e| serde_json::json!({
        "name": e.name, "bundle_id": e.bundle_id, "expires": e.expires, "days": e.expires.saturating_sub(now) / 86400,
    })).collect()).to_string()
}

fn text(s: &str) -> String {
    s.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace('\r', "").replace('\n', "\\n")
}

/// A line in pieces of 75 bytes at most, as RFC 5545 asks, no character cut.
fn folded(line: &str) -> String {
    let (mut out, mut length) = (String::new(), 0);
    for c in line.chars() {
        if length + c.len_utf8() > 74 {
            out.push_str("\r\n ");
            length = 0;
        }
        out.push(c);
        length += c.len_utf8();
    }
    out + "\r\n"
}

fn stamp(unix: u64) -> String {
    let (y, m, d) = civil_from_days((unix / 86400) as i64);
    let s = unix % 86400;
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// The dates as an iCalendar file. An app keeps its event's UID, so a calendar
/// that already has it takes the new date in place of the old.
pub fn calendar(entries: &[Installed], now: u64) -> String {
    let mut lines: Vec<String> = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//siboot X//App expiry//EN",
        "CALSCALE:GREGORIAN", "METHOD:PUBLISH", "X-WR-CALNAME:App expiry"].map(String::from).to_vec();
    for e in entries {
        let title = format!("{} expires", text(&e.name));
        lines.extend([
            "BEGIN:VEVENT".into(), format!("UID:{}@sibootx", text(&e.bundle_id)), format!("DTSTAMP:{}", stamp(now)),
            format!("SEQUENCE:{}", now / 60), format!("DTSTART:{}", stamp(e.expires)),
            format!("DTEND:{}", stamp(e.expires + 900)), format!("SUMMARY:{title}"),
            "DESCRIPTION:Refresh it with siboot X before then.".into(), "TRANSP:TRANSPARENT".into(),
            "BEGIN:VALARM".into(), "ACTION:DISPLAY".into(), format!("DESCRIPTION:{title}"),
            format!("TRIGGER:-P{ALERT_DAYS}D"), "END:VALARM".into(), "END:VEVENT".into(),
        ]);
    }
    lines.push("END:VCALENDAR".into());
    lines.iter().map(|l| folded(l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn entry(name: &str, expires: u64) -> Installed {
        Installed { name: name.into(), bundle_id: format!("com.x.{}", name.split(' ').next().unwrap()), expires,
                    ..Default::default() }
    }

    #[test]
    fn words() {
        for (s, words) in [(0, "expired"), (60, "under an hour left"), (3700, "1 hour left"), (7300, "2 hours left"),
                           (86400, "1 day left"), (561_600, "6 days left")] {
            assert_eq!(left(NOW + s, NOW), words);
        }
        assert_eq!((left(NOW - 1, NOW).as_str(), left(0, NOW).as_str()), ("expired", "no date"));
    }

    #[test]
    fn the_calendar_file() {
        let name = format!("Però; a, b\\c {}", "è".repeat(60));
        let entries = listed(vec![entry("Late", NOW + 9), entry(&name, NOW), entry("No", 0)]);
        let file = calendar(&entries, NOW);
        assert!(file.split("\r\n").all(|l| l.len() <= 75));
        let whole = file.replace("\r\n ", "");
        assert_eq!(whole.matches("BEGIN:VEVENT").count(), 2);
        assert!(whole.find("Però").unwrap() < whole.find("Late").unwrap());
        assert!(whole.contains(&format!("SUMMARY:Però\\; a\\, b\\\\c {} expires\r\n", "è".repeat(60))));
        assert!(whole.contains("DTSTART:20270115T080000Z\r\n") && file.ends_with("END:VCALENDAR\r\n"));
        let json: serde_json::Value = serde_json::from_str(&as_json(&entries, NOW)).unwrap();
        assert_eq!((json[0]["days"].as_u64(), json[1]["name"].as_str()), (Some(0), Some("Late")));
    }
}
