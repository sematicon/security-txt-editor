// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Starter documents and value helpers for new fields.
//
// Templates use example.com (RFC 2606) and the 555 numbering range so they
// can never be mistaken for real contact data. Comments are written in the
// active UI language.

import { has, t } from "./i18n.js";
import { specFor } from "./state.js";

/** Default validity of a new file in days; RFC 9116 §2.5.5 recommends less than a year. */
export const DEFAULT_VALIDITY_DAYS = 364;

/** Format a Date as RFC 3339 in UTC, the style of RFC 9116's examples: 2027-12-31T23:00:00.000Z */
export function toRFC3339(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, ".000Z");
}

/** Expires value `days` from now, rounded to 23:00 UTC for readability. */
export function expiresIn(days) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + days);
  d.setUTCHours(23, 0, 0, 0);
  return toRFC3339(d);
}

/**
 * Suggested comment for a field in the current language, with the
 * specification section it is defined in, e.g.
 *   "How to contact our security team (RFC 9116 §2.5.3, required)"
 */
export function suggestedComment(name) {
  const key = `fields.${name}.comment`;
  if (!has(key)) return "";
  const comment = t(key);
  const spec = specFor(name);
  if (!spec?.reference) return comment;
  // "CSAF 2.0 §7.1.8 (IANA …)" → "CSAF 2.0 §7.1.8"
  const ref = spec.reference.replace(/\s*\(.*\)$/, "");
  return spec.required ? `${comment} (${ref}, ${t("common.required").toLowerCase()})` : `${comment} (${ref})`;
}

/**
 * Descriptive file header: what the file is, which standard it follows,
 * where it lives and how to report. Lines become "# " comments.
 * @param {"short"|"full"} kind
 */
export function fileHeader(kind = "full", domain = "example.com") {
  const lines = [
    t("editor.header.title", { domain }),
    t("editor.header.standard"),
    t("editor.header.location", { domain }),
  ];
  if (kind === "full") lines.push(t("editor.header.report"), t("editor.header.signed"));
  return lines;
}

/** A new field, by default with its suggested comment. */
export function newField(name, value, withComment = true) {
  return { name, value, comments: withComment ? [suggestedComment(name)].filter(Boolean) : [] };
}

/** Available templates, in menu order. Each build() returns a fresh document. */
export const TEMPLATES = [
  {
    id: "minimal",
    build: () => ({
      header: fileHeader("short"),
      fields: [
        newField("Contact", "mailto:security@example.com"),
        newField("Expires", expiresIn(DEFAULT_VALIDITY_DAYS)),
      ],
      footer: [],
    }),
  },
  {
    id: "recommended",
    build: () => ({
      header: fileHeader("full"),
      fields: [
        newField("Contact", "mailto:security@example.com"),
        newField("Contact", "https://example.com/security/report", false),
        newField("Expires", expiresIn(DEFAULT_VALIDITY_DAYS)),
        newField("Encryption", "https://example.com/.well-known/pgp-key.asc"),
        newField("Preferred-Languages", "en, de"),
        newField("Canonical", "https://example.com/.well-known/security.txt"),
        newField("Policy", "https://example.com/security/policy"),
        newField("Acknowledgments", "https://example.com/security/hall-of-fame"),
      ],
      footer: [],
    }),
  },
  {
    id: "complete",
    build: () => ({
      header: fileHeader("full"),
      fields: [
        newField("Contact", "mailto:security@example.com"),
        newField("Contact", "https://example.com/security/report", false),
        newField("Contact", "tel:+1-201-555-0123", false),
        newField("Expires", expiresIn(DEFAULT_VALIDITY_DAYS)),
        newField("Encryption", "https://example.com/.well-known/pgp-key.asc"),
        newField("Acknowledgments", "https://example.com/security/hall-of-fame"),
        newField("Preferred-Languages", "en, de"),
        newField("Canonical", "https://example.com/.well-known/security.txt"),
        newField("Canonical", "https://www.example.com/.well-known/security.txt", false),
        newField("Policy", "https://example.com/security/policy"),
        newField("Hiring", "https://example.com/careers/security"),
        newField("CSAF", "https://example.com/.well-known/csaf/provider-metadata.json"),
      ],
      footer: [],
    }),
  },
  {
    id: "empty",
    build: () => ({
      header: fileHeader("short"),
      fields: [newField("Contact", ""), newField("Expires", expiresIn(DEFAULT_VALIDITY_DAYS))],
      footer: [],
    }),
  },
];

/** Default value for a newly added field of the given spec. */
export function defaultValue(spec) {
  return spec?.kind === "datetime" ? expiresIn(DEFAULT_VALIDITY_DAYS) : "";
}

/** Common language tags offered as suggestions (RFC 5646). */
export const LANGUAGE_SUGGESTIONS = ["en", "de", "fr", "es", "it", "nl", "pl", "pt", "cs", "da", "sv", "fi", "nb", "ja", "zh", "ko", "ru", "tr", "ar", "he"];
