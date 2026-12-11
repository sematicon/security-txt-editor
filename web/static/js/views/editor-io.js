// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/editor-io.js — getting documents in and checking what they link to.
//
//   openFile()      pick a local security.txt (plain or signed)
//   loadFromUrl()   fetch a published security.txt by domain or URL
//   enableDrop(el)  drag & drop a file onto the editor
//   checkLinks()    verify all URIs of the current document
//
// Loading never trusts the content: files are parsed by the server and
// inserted into the form as data; signatures are stripped for editing.

import { api } from "../api.js";
import { h, icon, pickTextFile, readFileText, toast, withBusy } from "../dom.js";
import { t } from "../i18n.js";
import { emit, setDoc, store, toWire } from "../state.js";

const URL_KEY = "stx-load-url";

/** Parse text on the server and replace the document (undoable). */
async function loadText(text, source) {
  const res = await api.post("/api/document/parse", { text });
  setDoc(res.document, { source });
  toast(t(res.signed ? "editor.toast.openedSigned" : "editor.toast.opened"), res.signed ? "warn" : "success", 6000);
}

/** Open a security.txt from disk. */
export async function openFile() {
  try {
    const text = await pickTextFile(".txt,text/plain");
    if (text !== null) await loadText(text, "file");
  } catch (err) {
    toast(err.message, "error");
  }
}

/** Accept files dropped anywhere on el. */
export function enableDrop(el) {
  let depth = 0;
  const hasFile = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
  el.addEventListener("dragenter", (e) => {
    if (!hasFile(e)) return;
    depth += 1;
    el.classList.add("drop-active");
  });
  el.addEventListener("dragleave", () => {
    depth = Math.max(0, depth - 1);
    if (!depth) el.classList.remove("drop-active");
  });
  el.addEventListener("dragover", (e) => { if (hasFile(e)) e.preventDefault(); });
  el.addEventListener("drop", async (e) => {
    if (!hasFile(e)) return;
    e.preventDefault();
    depth = 0;
    el.classList.remove("drop-active");
    const file = e.dataTransfer.files[0];
    if (!file) return;
    try {
      await loadText(await readFileText(file, 64 * 1024), "file");
    } catch (err) {
      toast(err.message, "error");
    }
  });
}

/** Ask for a domain/URL in a modal and load the published file. */
export function loadFromUrl() {
  const input = h("input.input.mono", {
    id: "load-url-input", type: "text",
    value: localStorage.getItem(URL_KEY) || "",
    placeholder: "example.com",
    attrs: { autocomplete: "url", spellcheck: "false" },
  });
  const error = h("p.form-error", { attrs: { role: "alert" } });
  const loadBtn = h("button.btn.primary", { type: "submit" }, icon("download"), t("editor.loadUrl.load"));
  const dialog = h("dialog.modal", { attrs: { "aria-labelledby": "load-url-title" } });
  const form = h("form", { attrs: { method: "dialog" } },
    h("div.modal-head", {},
      h("h2", { id: "load-url-title", text: t("editor.loadUrl.title") }),
      h("button.icon-btn", { type: "button", title: t("common.close"), on: { click: () => dialog.close() } }, icon("x"))),
    h("div.modal-body", {},
      h("p", { text: t("editor.loadUrl.intro") }),
      h("div.field", {},
        h("label.label", { attrs: { for: "load-url-input" }, text: t("editor.loadUrl.label") }),
        input,
        h("p.hint", { text: t("editor.loadUrl.hint") })),
      error),
    h("div.modal-foot", {},
      h("button.btn.ghost", { type: "button", on: { click: () => dialog.close() } }, t("common.cancel")),
      loadBtn));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = input.value.trim();
    if (!target) { input.focus(); return; }
    error.textContent = "";
    await withBusy(loadBtn, async () => {
      try {
        const res = await api.post("/api/fetch", { target });
        localStorage.setItem(URL_KEY, target);
        setDoc(res.document, { source: "url" });
        dialog.close();
        toast(t("editor.loadUrl.loaded", { url: res.url }), res.signed ? "warn" : "success", 6000);
      } catch (err) {
        error.textContent = err.message;
      }
    });
  });
  dialog.append(form);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  input.select();
}

/**
 * Check every link of the current document and publish the results via
 * store.links and the "links" event.
 * @param {HTMLButtonElement} button shows a busy state while running
 * @param {number} [index] check only this field (default: all fields)
 */
export async function checkLinks(button, index) {
  await withBusy(button, async () => {
    try {
      const single = Number.isInteger(index);
      const results = await api.post("/api/links", { document: toWire(store.doc), index: single ? index : -1 });
      // A single-field check replaces only that field's earlier result.
      store.links = single ? [...(store.links || []).filter((r) => r.index !== index), ...results] : results;
      emit("links", store.links);
      const bad = results.filter((r) => r.status === "fail").length;
      const warn = results.filter((r) => r.status === "warn").length;
      if (!results.length) toast(t("links.none"), "info");
      else if (bad) toast(t("editor.links.failed", { count: bad, total: results.length }), "error", 6000);
      else if (warn) toast(t("editor.links.warn", { count: warn, total: results.length }), "warn", 6000);
      else toast(t("editor.links.ok", { total: results.length }), "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });
}
