// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/preview.js — the live document panel of the editor.
//
// Shows the rendered security.txt as a document sheet with line numbers
// and syntax highlighting, a compliance summary, and the list of findings.
// A "Source" mode lets power users edit the raw text; it is parsed back
// into the form on the fly.

import { api } from "../api.js";
import { copyText, debounce, downloadText, h, icon, mount, toast } from "../dom.js";
import { issueText, onLanguageChange, t } from "../i18n.js";
import { go, issueCounts, on, setDoc, signedIsCurrent, specFor, store } from "../state.js";
import { focusField } from "./editor.js";

let panel;
let mode = "preview"; // "preview" | "source"
let sheet;
let sourceInput;
let summaryEl;
let issuesEl;
let seal;
let modeSwitch;

/** Build the panel into container. */
export function initPreview(container) {
  panel = container;
  render();
  on("validated", update);
  on("signed", updateSeal);
  on("doc", ({ source }) => { if (source !== "source" && mode === "source") sourceInput.value = store.text; });
  onLanguageChange(render);
}

/** (Re)build the static structure, then fill it. */
function render() {
  sheet = h("div.doc-sheet", { attrs: { role: "region", "aria-label": "security.txt" } });
  sourceInput = h("textarea.doc-source", {
    hidden: mode !== "source",
    attrs: { spellcheck: "false", "aria-label": t("editor.preview.sourceLabel"), wrap: "off" },
  });
  sourceInput.addEventListener("input", debounce(parseSource, 450));

  modeSwitch = h("div.segmented.small", { attrs: { role: "group", "aria-label": t("editor.preview.mode") } },
    modeButton("preview", "eye"), modeButton("source", "code"));

  summaryEl = h("div.doc-summary");
  issuesEl = h("div.doc-issues");
  seal = h("div.doc-seal", { hidden: true });

  mount(panel,
    h("div.doc-panel.card", {},
      h("div.doc-tabbar", {},
        h("div.doc-tab", {}, icon("file"), h("span", { text: "security.txt" })),
        modeSwitch),
      summaryEl,
      h("div.doc-body", {}, seal, sheet, sourceInput),
      h("div.doc-actions", {},
        h("button.btn.sm", { type: "button", on: { click: () => copyText(store.text, t("common.copied")) } }, icon("copy"), t("common.copy")),
        h("button.btn.sm", { type: "button", on: { click: () => downloadText("security.txt", store.text) } }, icon("download"), t("editor.preview.downloadUnsigned")),
        h("button.btn.primary.sm.doc-next", { type: "button", on: { click: () => go("sign") } }, icon("seal"), t("editor.preview.toSign")))),
    issuesEl);
  update();
  updateSeal();
}

/** A button of the preview/source switch. */
function modeButton(id, iconName) {
  return h("button", {
    type: "button",
    attrs: { "aria-pressed": String(mode === id) },
    on: {
      click: () => {
        mode = id;
        for (const b of modeSwitch.children) b.setAttribute("aria-pressed", String(b === modeSwitch.children[id === "preview" ? 0 : 1]));
        sheet.hidden = mode !== "preview";
        sourceInput.hidden = mode !== "source";
        if (mode === "source") { sourceInput.value = store.text; sourceInput.focus(); }
      },
    },
  }, icon(iconName), t(`editor.preview.${id}`));
}

/** Parse the raw source text back into the form. */
async function parseSource() {
  try {
    const res = await api.post("/api/document/parse", { text: sourceInput.value });
    setDoc(res.document, { source: "source" });
    if (res.signed) toast(t("editor.toast.openedSigned"), "warn", 6000);
  } catch (err) {
    toast(err.message, "error");
  }
}

/** Refresh sheet, summary and issue list after validation. */
function update() {
  if (!sheet) return;
  renderSheet();
  renderSummary();
  renderIssueList();
  updateSeal();
}

/** Render the highlighted lines with gutter markers for problems. */
function renderSheet() {
  const byLine = new Map();
  for (const i of store.issues) {
    if (i.line > 0 && i.severity !== "info") {
      const prev = byLine.get(i.line);
      if (!prev || prev === "warning") byLine.set(i.line, i.severity);
    }
  }
  const lines = store.text.replace(/\n$/, "").split("\n");
  let fieldIndex = -1;
  mount(sheet, h("ol.doc-lines", {}, lines.map((line, n) => {
    const isField = line !== "" && !line.startsWith("#");
    if (isField) fieldIndex += 1;
    const sev = byLine.get(n + 1);
    const li = h("li.doc-line", { class: sev ? `mark-${sev}` : "" }, highlight(line));
    if (isField) {
      const idx = fieldIndex;
      li.classList.add("clickable");
      li.addEventListener("click", () => focusField(idx));
    }
    return li;
  })));
  if (!store.text) mount(sheet, h("div.empty", {}, icon("file"), h("p", { text: t("editor.preview.empty") })));
}

/** Split a line into highlighted spans (text only, never HTML). */
function highlight(line) {
  if (line === "") return h("span", { text: "​" });
  if (line.startsWith("#")) return h("span.tok-comment", { text: line });
  const i = line.indexOf(":");
  if (i < 0) return h("span.tok-bad", { text: line });
  const name = line.slice(0, i);
  return [
    h(specFor(name) ? "span.tok-name" : "span.tok-ext", { text: name }),
    h("span.tok-punct", { text: ":" }),
    h("span.tok-value", { text: line.slice(i + 1) }),
  ];
}

/** Compliance summary: big status plus counters. */
function renderSummary() {
  const c = issueCounts();
  const state = c.error ? "error" : c.warning ? "warn" : "ok";
  const title = t(`editor.summary.${state}`);
  mount(summaryEl,
    h(`div.doc-status.${state}`, {},
      icon(state === "ok" ? "seal" : state === "warn" ? "alert" : "error", "lg"),
      h("div", {},
        h("strong", { text: title }),
        h("span", { text: t("editor.summary.detail", { fields: store.doc.fields.length }) }))),
    h("div.doc-counts", {},
      counter("error", c.error), counter("warning", c.warning), counter("info", c.info)));
}

function counter(sev, n) {
  const cls = sev === "warning" ? "warn" : sev;
  return h(`span.badge.${n ? cls : "muted"}`, { title: t(`common.status.${sev}`) },
    icon(sev === "error" ? "error" : sev === "warning" ? "alert" : "info"), String(n));
}

/** The list of findings below the document. */
function renderIssueList() {
  if (!store.issues.length) {
    mount(issuesEl, h("div.callout.ok", {}, icon("check"), h("span", { text: t("editor.issues.none") })));
    return;
  }
  mount(issuesEl,
    h("h3.issues-title", { text: t("editor.issues.title") }),
    h("ul.issue-list", {}, store.issues.map((issue) => {
      const kind = issue.severity === "warning" ? "warn" : issue.severity;
      const item = h(`li.issue.${kind}`, {},
        icon(issue.severity === "error" ? "error" : issue.severity === "warning" ? "alert" : "info"),
        h("div.issue-text", {},
          h("span", { text: issueText(issue) }),
          h("span.issue-meta", {},
            issue.field ? h("code", { text: issue.field }) : null,
            issue.line ? h("span", { text: t("editor.issues.line", { line: issue.line }) }) : null,
            issue.reference ? h("span", { text: issue.reference }) : null)));
      if (issue.index >= 0) {
        item.classList.add("clickable");
        item.tabIndex = 0;
        item.addEventListener("click", () => focusField(issue.index));
        item.addEventListener("keydown", (e) => { if (e.key === "Enter") focusField(issue.index); });
      }
      return item;
    })));
}

/** Show the red seal when a current signature exists. */
function updateSeal() {
  if (!seal) return;
  const current = signedIsCurrent();
  seal.hidden = !store.signed;
  seal.className = `doc-seal ${current ? "valid" : "stale"}`;
  mount(seal, icon(current ? "seal" : "alert"), h("span", { text: t(current ? "editor.seal.signed" : "editor.seal.stale") }));
}
