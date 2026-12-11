// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// German and English translations.
//
// Catalogs live in i18n/<lang>/<namespace>.json and keys are addressed as
// "<namespace>.<path>", e.g. t("sign.panel.sign"). Placeholders use {name}.
// A missing key falls back to English and then to the key itself, so a gap
// is visible but never breaks the UI.

export const LANGUAGES = ["de", "en"];
export const NAMESPACES = ["common", "fields", "issues", "editor", "help", "sign", "verify", "online", "publish", "links", "guide"];

const LANG_KEY = "stx-lang";

const catalogs = {}; // lang → namespace → object
let current = "en";
const listeners = new Set();

async function loadCatalog(lang) {
  if (catalogs[lang]) return;
  const entries = await Promise.all(NAMESPACES.map(async (ns) => {
    try {
      const res = await fetch(`i18n/${lang}/${ns}.json`, { cache: "no-cache" });
      return [ns, res.ok ? await res.json() : {}];
    } catch {
      return [ns, {}];
    }
  }));
  catalogs[lang] = Object.fromEntries(entries);
}

/** Pick the initial language: saved choice, then browser language, then English. */
export function detectLanguage() {
  const saved = localStorage.getItem(LANG_KEY);
  if (LANGUAGES.includes(saved)) return saved;
  const nav = (navigator.language || "en").slice(0, 2).toLowerCase();
  return LANGUAGES.includes(nav) ? nav : "en";
}

/** Load and activate a language, then notify listeners. */
export async function setLanguage(lang) {
  const next = LANGUAGES.includes(lang) ? lang : "en";
  await Promise.all([loadCatalog("en"), loadCatalog(next)]);
  current = next;
  localStorage.setItem(LANG_KEY, next);
  document.documentElement.lang = next;
  translateDOM(document);
  for (const fn of listeners) fn(next);
}

export const getLanguage = () => current;

/** Register a callback that runs after every language change. */
export function onLanguageChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function lookup(lang, key) {
  const [ns, ...path] = key.split(".");
  let node = catalogs[lang]?.[ns];
  for (const part of path) {
    if (node == null) return undefined;
    node = node[part];
  }
  return node;
}

/**
 * Translate key and substitute {placeholders}. Keys that name an object or
 * array (lists, structured help texts) return that value unchanged.
 */
export function t(key, params) {
  const value = lookup(current, key) ?? lookup("en", key);
  if (value === undefined) return key;
  if (typeof value !== "string" || !params) return value;
  return value.replace(/\{(\w+)\}/g, (match, name) => (params[name] != null ? String(params[name]) : match));
}

/** True if key exists in the active or the English catalog. */
export function has(key) {
  return lookup(current, key) !== undefined || lookup("en", key) !== undefined;
}

/**
 * Apply translations to markup below root:
 *   data-i18n="key"             → textContent
 *   data-i18n-placeholder="key" → placeholder
 *   data-i18n-title="key"       → title
 *   data-i18n-aria-label="key"  → aria-label
 */
export function translateDOM(root) {
  for (const el of root.querySelectorAll("[data-i18n]")) el.textContent = t(el.dataset.i18n);
  for (const el of root.querySelectorAll("[data-i18n-placeholder]")) el.placeholder = t(el.dataset.i18nPlaceholder);
  for (const el of root.querySelectorAll("[data-i18n-title]")) el.title = t(el.dataset.i18nTitle);
  for (const el of root.querySelectorAll("[data-i18n-aria-label]")) el.setAttribute("aria-label", t(el.dataset.i18nAriaLabel));
}

/** Translate a validation issue from the server (code and params). */
export function issueText(issue) {
  const key = `issues.${issue.code}`;
  return has(key) ? t(key, issue.params) : issue.message;
}

/** Translate an online check result; "online.expires.ok" maps to "online.results.expires_ok". */
export function onlineText(result) {
  const key = `online.results.${result.code.replace(/^online\./, "").replace(/\./g, "_")}`;
  return has(key) ? t(key, result.params) : result.code;
}

/** Translate a link check result; "links.key.ok" maps to "links.codes.key.ok". */
export function linkText(result) {
  const key = `links.codes.${result.code.replace(/^links\./, "")}`;
  return has(key) ? t(key, result.params) : result.code;
}

/** Format a date (and optionally the time) for the active language. */
export function formatDate(value, withTime = false) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const opts = withTime ? { dateStyle: "medium", timeStyle: "short" } : { dateStyle: "medium" };
  return new Intl.DateTimeFormat(current === "de" ? "de-DE" : "en-GB", opts).format(date);
}
