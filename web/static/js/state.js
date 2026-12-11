// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// The single application store and its event bus.
//
// Holds the document being edited, the latest validation result, the
// signing key and the last signed output. Views subscribe to events instead
// of talking to each other directly. Only the document draft is persisted
// (localStorage), so work survives a reload; keys, passphrases and signed
// output live in memory only.

import { api } from "./api.js";
import { debounce, uid } from "./dom.js";

const DRAFT_KEY = "stx-draft-v1";
const HISTORY_LIMIT = 100;
const TYPING_PAUSE_MS = 800;

const EMPTY_KEY = Object.freeze({ privateKey: "", publicKey: "", info: null, source: "" });

/**
 * @typedef {{id:string, name:string, value:string, comments:string[]}} Field
 * @typedef {{header:string[], fields:Field[], footer:string[]}} Doc
 */
export const store = {
  /** @type {Doc} */
  doc: { header: [], fields: [], footer: [] },
  /** Rendered security.txt for the current doc, as returned by the server. */
  text: "",
  /** Validation issues for the current doc. */
  issues: [],
  /** Server metadata: version, field specs, minPassphrase, … */
  meta: null,
  /** Active signing key. */
  key: { ...EMPTY_KEY },
  /** Last signing result { text, sourceText, verification, signer, publicKey, at }, or null. */
  signed: null,
  /** Last online check report, or null. */
  online: null,
  /** Last link check results for the edited document (see /api/links). */
  links: [],
};

const listeners = new Map();

/** Subscribe to an event; returns an unsubscribe function. */
export function on(event, fn) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event).add(fn);
  return () => listeners.get(event).delete(fn);
}

/** Emit an event to all subscribers; a failing listener does not stop the others. */
export function emit(event, payload) {
  for (const fn of listeners.get(event) || []) {
    try {
      fn(payload);
    } catch (err) {
      console.error(`listener for "${event}" failed`, err);
    }
  }
}

const history = { past: [], future: [] };

/** Deep copy a document and make sure every field has a stable id. */
export function cloneDoc(doc) {
  return {
    header: [...(doc.header || [])],
    footer: [...(doc.footer || [])],
    fields: (doc.fields || []).map((f) => ({
      id: f.id || uid("f"),
      name: f.name || "",
      value: f.value || "",
      comments: [...(f.comments || [])],
    })),
  };
}

/** Strip UI-only properties before sending a document to the server. */
export function toWire(doc) {
  return {
    // A trailing empty line only exists while the user is typing a new line.
    header: doc.header.filter((line, i, all) => line !== "" || i < all.length - 1),
    fields: doc.fields.map(({ name, value, comments }) => ({ name, value, comments })),
    footer: doc.footer,
  };
}

/** Make doc current and tell everyone about it. */
function commit(doc, source) {
  store.doc = doc;
  emit("doc", { source });
  scheduleValidate();
  saveDraft();
}

/**
 * Replace the document.
 * @param {Doc} doc
 * @param {{record?: boolean, source?: string}} [opts] record=false skips the
 *   undo history; source tells listeners who made the change
 */
export function setDoc(doc, { record = true, source = "" } = {}) {
  if (record) {
    history.past.push(cloneDoc(store.doc));
    if (history.past.length > HISTORY_LIMIT) history.past.shift();
    history.future = [];
  }
  commit(cloneDoc(doc), source);
}

/** Apply mutator to a copy of the document and commit the copy. */
export function updateDoc(mutator, opts) {
  const next = cloneDoc(store.doc);
  mutator(next);
  setDoc(next, opts);
}

let typingTimer = null;

/**
 * Like updateDoc, but coalesces a burst of keystrokes into one undo step:
 * only the first change after a pause is recorded.
 */
export function updateDocTyping(mutator, source) {
  const record = typingTimer === null;
  clearTimeout(typingTimer);
  typingTimer = setTimeout(() => { typingTimer = null; }, TYPING_PAUSE_MS);
  updateDoc(mutator, { record, source });
}

export const canUndo = () => history.past.length > 0;
export const canRedo = () => history.future.length > 0;

export function undo() {
  if (!canUndo()) return;
  history.future.push(cloneDoc(store.doc));
  commit(history.past.pop(), "history");
}

export function redo() {
  if (!canRedo()) return;
  history.past.push(cloneDoc(store.doc));
  commit(history.future.pop(), "history");
}

let validateSeq = 0;

/** Ask the server to render and validate the current document now. */
export async function validateNow() {
  const seq = ++validateSeq;
  try {
    const res = await api.post("/api/document/validate", { document: toWire(store.doc), signed: false });
    if (seq !== validateSeq) return; // superseded by a newer request
    store.text = res.text;
    store.issues = res.issues;
    emit("validated", res);
  } catch (err) {
    if (seq === validateSeq) emit("error", err);
  }
}

const scheduleValidate = debounce(validateNow, 180);

/** True if a signed output exists and still matches the current text. */
export function signedIsCurrent() {
  return Boolean(store.signed && store.signed.sourceText === store.text);
}

/** Store a fresh signing result. */
export function setSigned(result) {
  store.signed = result;
  emit("signed", result);
}

/** Set the active key, or clear it with null. */
export function setKey(key) {
  store.key = { ...(key || EMPTY_KEY) };
  emit("key", store.key);
}

function writeDraft() {
  try {
    localStorage.setItem(DRAFT_KEY, JSON.stringify(toWire(store.doc)));
  } catch { /* storage full or disabled: drafts are a convenience only */ }
}

const saveDraft = debounce(writeDraft, 400);

// Keystrokes from the last 400 ms must survive closing or reloading the tab.
addEventListener("pagehide", () => { if (store.doc) writeDraft(); });

/** Load the saved draft, or null. */
export function loadDraft() {
  try {
    const doc = JSON.parse(localStorage.getItem(DRAFT_KEY));
    return Array.isArray(doc?.fields) ? doc : null;
  } catch {
    return null;
  }
}

/** Field spec from the server metadata (name is case-insensitive), or undefined. */
export function specFor(name) {
  const lower = String(name).toLowerCase();
  return (store.meta?.fields || []).find((s) => s.name.toLowerCase() === lower);
}

/** True if field has the given name; field names are case-insensitive. */
export function isField(field, name) {
  return field.name.toLowerCase() === name.toLowerCase();
}

/** First field of the current document with that name and an optional extra condition. */
export function findField(name, test = () => true) {
  return store.doc.fields.find((f) => isField(f, name) && test(f));
}

/** Number of fields with the given name in the current document. */
export function countField(name) {
  return store.doc.fields.filter((f) => isField(f, name)).length;
}

/** Issue counts by severity: { error, warning, info }. */
export function issueCounts(issues = store.issues) {
  const counts = { error: 0, warning: 0, info: 0 };
  for (const issue of issues) counts[issue.severity] = (counts[issue.severity] || 0) + 1;
  return counts;
}

/** Navigate to a view ("editor", "sign", …). */
export function go(view) {
  location.hash = `#/${view}`;
}
