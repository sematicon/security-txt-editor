// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// iCalendar (RFC 5545) reminder to renew security.txt before it expires.
// The file is generated locally and downloaded; no calendar service is
// contacted.

const DAY_MS = 86400000;

/** Escape TEXT values (RFC 5545 §3.3.11). */
function esc(s) {
  return String(s).replace(/\\/g, "\\\\").replace(/;/g, "\\;").replace(/,/g, "\\,").replace(/\r?\n/g, "\\n");
}

/** YYYYMMDD for an all-day DATE value. */
function dateValue(d) {
  return d.toISOString().slice(0, 10).replace(/-/g, "");
}

/** UTC DATE-TIME value, e.g. 20271210T230000Z. */
function stamp(d) {
  return d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

/**
 * Fold lines longer than 75 octets (RFC 5545 §3.1). Counting characters
 * instead of octets folds non-ASCII text a little late, which calendar
 * clients accept.
 */
function fold(line) {
  const out = [];
  for (let i = 0; i < line.length; i += 73) out.push((i ? " " : "") + line.slice(i, i + 73));
  return out.join("\r\n");
}

/**
 * Create the calendar file.
 * @param {Date} expires the Expires value of the security.txt
 * @param {string} summary event title, e.g. "Renew security.txt"
 * @param {string} description event body
 * @param {number} [daysBefore] how many days before expiry the event is set
 * @returns {string} iCalendar text with CRLF line endings
 */
export function renewalReminder(expires, summary, description, daysBefore = 30) {
  const start = new Date(expires.getTime() - daysBefore * DAY_MS);
  const uid = `${crypto.randomUUID()}@security-txt-editor`;
  return [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//security-txt-editor//security.txt Studio//EN",
    "CALSCALE:GREGORIAN",
    "BEGIN:VEVENT",
    `UID:${uid}`,
    `DTSTAMP:${stamp(new Date())}`,
    `DTSTART;VALUE=DATE:${dateValue(start)}`,
    `DTEND;VALUE=DATE:${dateValue(new Date(start.getTime() + DAY_MS))}`,
    fold(`SUMMARY:${esc(summary)}`),
    fold(`DESCRIPTION:${esc(description)}`),
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    "TRIGGER:-PT0M",
    fold(`DESCRIPTION:${esc(summary)}`),
    "END:VALARM",
    "END:VEVENT",
    "END:VCALENDAR",
    "",
  ].join("\r\n");
}
