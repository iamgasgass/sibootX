"""When the apps siboot X installed expire, for outside its page.

A terminal can't put a widget on the Home Screen or the Lock Screen. iOS's
own Calendar can: `calendar` is a file of the apps' expiry dates, each with an
alert, that opens in Calendar, whose widgets then show them. And `sibootx
expiry` prints them, for a Shortcut."""

import json
import time

ALERT_DAYS = 1      # how long before an app expires Calendar says so


def left(expires, now):
    """How long an app has left, in words."""
    if not expires:
        return "no date"
    s = expires - now
    if s <= 0:
        return "expired"
    days, hours = s // 86400, s % 86400 // 3600
    if days:
        return "%d day%s left" % (days, "" if days == 1 else "s")
    return "%d hour%s left" % (hours, "" if hours == 1 else "s") if hours else "under an hour left"


def listed(entries):
    """The apps with a date, soonest first."""
    return sorted((e for e in entries if e.expires), key=lambda e: (e.expires, e.name))


def as_json(entries, now):
    return json.dumps([{"name": e.name, "bundle_id": e.bundle_id, "expires": e.expires,
                        "days": max(0, (e.expires - now) // 86400)} for e in listed(entries)], ensure_ascii=False)


def _text(s):
    for a, b in (("\\", "\\\\"), (";", "\\;"), (",", "\\,"), ("\r", ""), ("\n", "\\n")):
        s = s.replace(a, b)
    return s


def _folded(line):
    """A line in pieces of 75 bytes at most, as RFC 5545 asks, no character cut."""
    out, now = [], ""
    for c in line:
        if len((now + c).encode()) > 74:
            out.append(now)
            now = ""
        now += c
    return "\r\n ".join(out + [now])


def calendar(entries, now):
    """The dates as an iCalendar file. An app keeps its event's UID, so a
    calendar that already has it takes the new date in place of the old."""
    stamp = lambda t: time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t))
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//siboot X//App expiry//EN", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", "X-WR-CALNAME:App expiry"]
    for e in listed(entries):
        title = "%s expires" % _text(e.name)
        lines += ["BEGIN:VEVENT", "UID:%s@sibootx" % _text(e.bundle_id), "DTSTAMP:" + stamp(now),
                  "SEQUENCE:%d" % (now // 60), "DTSTART:" + stamp(e.expires), "DTEND:" + stamp(e.expires + 900),
                  "SUMMARY:" + title, "DESCRIPTION:Refresh it with siboot X before then.", "TRANSP:TRANSPARENT",
                  "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:" + title, "TRIGGER:-P%dD" % ALERT_DAYS, "END:VALARM",
                  "END:VEVENT"]
    return ("\r\n".join(_folded(l) for l in lines + ["END:VCALENDAR"]) + "\r\n").encode()
