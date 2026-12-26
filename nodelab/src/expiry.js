'use strict';
// When the apps siboot X installed expire, for outside its page. A terminal
// can't put a widget on the Home Screen or the Lock Screen. iOS's own Calendar
// can: `calendar` is a file of the apps' expiry dates, each with an alert,
// that opens in Calendar, whose widgets then show them. And `node sibootx.js
// expiry` prints them. Port of ashell/sibootx/expiry.py.

const ALERT_DAYS = 1;       // how long before an app expires Calendar says so

/** How long an app has left, in words. */
function left(expires, now) {
  if (!expires) return 'no date';
  const s = expires - now;
  if (s <= 0) return 'expired';
  const days = Math.floor(s / 86400), hours = Math.floor(s % 86400 / 3600);
  if (days) return `${days} day${days === 1 ? '' : 's'} left`;
  return hours ? `${hours} hour${hours === 1 ? '' : 's'} left` : 'under an hour left';
}

/** The apps with a date, soonest first. */
const listed = entries => entries.filter(e => e.expires)
  .sort((a, b) => a.expires - b.expires || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

const asJson = (entries, now) => JSON.stringify(listed(entries).map(e => ({ name: e.name, bundle_id: e.bundle_id, expires: e.expires,
  days: Math.max(0, Math.floor((e.expires - now) / 86400)) })));

const text = s => s.replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r/g, '').replace(/\n/g, '\\n');

/** A line in pieces of 75 bytes at most, as RFC 5545 asks, no character cut. */
function folded(line) {
  const out = [];
  let now = '';
  for (const c of line) {
    if (Buffer.byteLength(now + c) > 74) { out.push(now); now = ''; }
    now += c;
  }
  return out.concat(now).join('\r\n ');
}

/** The dates as an iCalendar file. An app keeps its event's UID, so a calendar that already has it takes the new date
 *  in place of the old. */
function calendar(entries, now) {
  const stamp = t => new Date(t * 1000).toISOString().slice(0, 19).replace(/[-:]/g, '') + 'Z';
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//siboot X//App expiry//EN', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH',
    'X-WR-CALNAME:App expiry'];
  for (const e of listed(entries)) {
    const title = text(e.name) + ' expires';
    lines.push('BEGIN:VEVENT', `UID:${text(e.bundle_id)}@sibootx`, 'DTSTAMP:' + stamp(now), 'SEQUENCE:' + Math.floor(now / 60),
      'DTSTART:' + stamp(e.expires), 'DTEND:' + stamp(e.expires + 900), 'SUMMARY:' + title,
      'DESCRIPTION:Refresh it with siboot X before then.', 'TRANSP:TRANSPARENT', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:' + title,
      `TRIGGER:-P${ALERT_DAYS}D`, 'END:VALARM', 'END:VEVENT');
  }
  return Buffer.from(lines.concat('END:VCALENDAR').map(folded).join('\r\n') + '\r\n');
}

module.exports = { ALERT_DAYS, left, listed, asJson, calendar };
