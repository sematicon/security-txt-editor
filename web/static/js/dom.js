// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Small DOM helpers shared by every module of the UI.
//
// Security rule for the whole UI: user or server supplied data is only ever
// inserted as text (textContent, text nodes, attribute values). innerHTML is
// never used, which rules out DOM based XSS by construction.

import { t } from "./i18n.js";

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Create an element.
 * @param {string} tag tag name, optionally with classes: "button.btn.primary"
 * @param {object} [props] class, text, attrs, dataset, on, and the element
 *   properties value, checked, hidden, disabled, type, id, title, placeholder
 * @param {...(Node|string|number|null|false|Array)} children
 * @returns {HTMLElement}
 */
export function h(tag, props = {}, ...children) {
  const [name, ...classes] = tag.split(".");
  const el = document.createElement(name || "div");
  if (classes.length) el.classList.add(...classes);
  if (props.class) el.classList.add(...String(props.class).split(/\s+/).filter(Boolean));
  if (props.text != null) el.textContent = String(props.text);
  for (const [key, value] of Object.entries(props.attrs || {})) {
    if (value === false || value == null) continue;
    el.setAttribute(key, value === true ? "" : String(value));
  }
  if (props.dataset) Object.assign(el.dataset, props.dataset);
  for (const [event, fn] of Object.entries(props.on || {})) el.addEventListener(event, fn);
  for (const key of ["value", "checked", "hidden", "disabled", "type", "id", "title", "placeholder"]) {
    if (props[key] !== undefined) el[key] = props[key];
  }
  append(el, children);
  return el;
}

/**
 * Create an element whose text is the translation of key. The key is kept
 * in data-i18n so that translateDOM() updates it after a language switch.
 * @param {string} tag element spec for h()
 * @param {string} key translation key
 * @param {object} [props] further h() props
 */
export function tx(tag, key, props = {}) {
  return h(tag, { ...props, text: t(key), dataset: { ...props.dataset, i18n: key } });
}

/** Append children; strings become text nodes, null and false are skipped. */
export function append(parent, children) {
  for (const child of [children].flat(Infinity)) {
    if (child == null || child === false) continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return parent;
}

/** Replace all children of el. */
export function mount(el, ...children) {
  el.replaceChildren();
  return append(el, children);
}

/** Reference an icon from the sprite in index.html. */
export function icon(name, cls = "") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `icon ${cls}`.trim());
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const STATUS_ICONS = {
  pass: "check", ok: "check", success: "check",
  info: "info",
  warn: "alert", warning: "alert",
  fail: "error", error: "error",
};

/** Sprite icon for a check status (pass, warn, …) or an issue severity. */
export function statusIcon(status, cls = "") {
  return icon(STATUS_ICONS[status] || "info", cls);
}

/**
 * A callout box with an icon.
 * @param {string} kind "", ok, warn, error or info
 * @param {string} iconName sprite icon
 * @param {Node|string} body message text or content node
 */
export function callout(kind, iconName, body) {
  return h(`div.callout${kind ? `.${kind}` : ""}`, {}, icon(iconName),
    typeof body === "string" ? h("span", { text: body }) : body);
}

/** Link that opens in a new tab without giving the target access to this page. */
export function externalLink(tag, href, ...children) {
  return h(tag, { attrs: { href, target: "_blank", rel: "noopener noreferrer" } }, ...children);
}

/** Show a <dialog> as modal; it removes itself from the page once closed. */
export function openModal(dialog) {
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

/** Debounce fn by ms milliseconds. */
export function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

/**
 * Show a transient notification.
 * @param {string} message
 * @param {"info"|"success"|"warn"|"error"} [kind]
 * @param {number} [ms] display time
 */
export function toast(message, kind = "info", ms = 3800) {
  const el = h("div.toast", { class: kind }, statusIcon(kind), h("span", { text: message }));
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), ms);
}

/** Copy text to the clipboard and confirm with a toast. */
export async function copyText(text, okMessage) {
  try {
    await navigator.clipboard.writeText(text);
    toast(okMessage, "success", 2200);
  } catch {
    toast(t("common.copyFailed"), "error");
  }
}

/** Offer a Blob as a file download. */
export function downloadBlob(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { attrs: { href: url, download: filename } });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Offer text as a file download; line endings are kept as they are. */
export function downloadText(filename, text, mime = "text/plain;charset=utf-8") {
  // Browsers append ".txt" to text downloads without an extension, which
  // would turn "Caddyfile" into "Caddyfile.txt".
  const type = filename.includes(".") ? mime : "application/octet-stream";
  downloadBlob(filename, new Blob([text], { type }));
}

/** Read a user selected File as text, refusing files larger than maxBytes. */
export function readFileText(file, maxBytes = 1024 * 1024) {
  if (file.size > maxBytes) {
    return Promise.reject(new Error(t("common.fileTooLarge", { size: Math.round(maxBytes / 1024) })));
  }
  return file.text();
}

/**
 * Open a file picker and resolve with the chosen file's text, or with null
 * when the user cancels.
 */
export function pickTextFile(accept = ".txt,.asc,text/plain") {
  return new Promise((resolve, reject) => {
    const input = h("input", { type: "file", attrs: { accept } });
    input.addEventListener("cancel", () => resolve(null));
    input.addEventListener("change", () => {
      const file = input.files?.[0];
      if (!file) {
        resolve(null);
        return;
      }
      readFileText(file).then(resolve, reject);
    });
    input.click();
  });
}

/** Group an OpenPGP fingerprint in blocks of four: "ABCD 1234 …". */
export function formatFingerprint(fp = "") {
  return fp.replace(/\s+/g, "").toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}

/** Disable a button and show a spinner in it while the async fn runs. */
export async function withBusy(button, fn) {
  if (!button) return fn();
  const original = [...button.childNodes];
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.prepend(h("span.spinner", { attrs: { "aria-hidden": "true" } }));
  try {
    return await fn();
  } finally {
    button.replaceChildren(...original);
    button.removeAttribute("aria-busy");
    button.disabled = false;
  }
}

let idCounter = 0;

/** Generate a page-unique id for DOM elements and list keys. */
export function uid(prefix = "id") {
  idCounter += 1;
  return `${prefix}-${idCounter}`;
}
