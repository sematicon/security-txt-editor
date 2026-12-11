// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/publish.js — "Publish": downloads and web server integration.
//
// Offers the final security.txt (signed if the signature is current), the
// public key and a ZIP bundle (POST /api/export), then explains how to
// deploy the file on the common web servers. The configuration snippets
// are rendered by the backend (POST /api/guides, Go package internal/export)
// so domain and key paths are sanitised server-side.
//
// Also owns the global Ctrl+S shortcut: it downloads the current file.

import { api } from "../api.js";
import { copyText, debounce, downloadBlob, downloadText, h, icon, mount, toast, withBusy } from "../dom.js";
import { getLanguage, onLanguageChange, t, translateDOM } from "../i18n.js";
import { go, on, signedIsCurrent, store, toWire } from "../state.js";

/** localStorage key remembering the selected server tab. */
const GUIDE_KEY = "stx-publish-guide";

/** DOM references and the last /api/guides response. */
const ui = {};
let guides = null;
let guideSeq = 0;

/**
 * Build the view once.
 * @param {HTMLElement} root the <section id="view-publish">
 */
export function init(root) {
  ui.root = root;
  ui.location = h("div.publish-location");
  ui.downloads = h("div.publish-downloads");
  ui.guides = h("div.card.publish-guides");
  ui.checklist = h("div.card.publish-checklist");

  mount(root,
    h("div.view-head", {},
      h("div.view-head-text", {},
        h("h1", { attrs: { "data-i18n": "publish.title" } }),
        h("p.view-lead", { attrs: { "data-i18n": "publish.lead" } }))),
    ui.location,
    ui.downloads,
    ui.guides,
    ui.checklist);

  translateDOM(root);
  renderAll();

  const refresh = debounce(() => { if (!root.hidden) fetchGuides(); }, 400);
  on("validated", () => { renderDownloads(); refresh(); });
  on("signed", () => { renderDownloads(); refresh(); });
  on("key", renderDownloads);
  on("shortcut:save", downloadSecurityTxt);
  onLanguageChange(() => {
    translateDOM(root);
    renderAll();
    if (!root.hidden) fetchGuides();
  });
}

/** Called each time the view becomes visible. */
export function onShow() {
  renderDownloads();
  fetchGuides();
}

/** Render all dynamic parts from the current state. */
function renderAll() {
  renderLocation();
  renderDownloads();
  renderGuides();
  renderChecklist();
}

/* Data helpers */

/**
 * The text to publish: the signed file if it matches the document,
 * otherwise the unsigned rendering.
 * @returns {{text:string, signed:boolean}}
 */
function currentFile() {
  if (signedIsCurrent()) return { text: store.signed.text, signed: true };
  return { text: store.text || "", signed: false };
}

/** The public key to publish, or "" if none is known. */
function currentPublicKey() {
  return store.key?.publicKey || store.signed?.publicKey || "";
}

/** File name for the public key (from the Encryption URL when known). */
function keyFileName() {
  const path = guides?.keyFile || "";
  return path ? path.split("/").pop() : "pgp-key.asc";
}

/** Download the current security.txt (also used for Ctrl+S). */
function downloadSecurityTxt() {
  const { text, signed } = currentFile();
  if (!text.trim()) {
    toast(t("publish.downloads.empty"), "warn");
    return;
  }
  downloadText("security.txt", text);
  toast(t(signed ? "publish.downloads.savedSigned" : "publish.downloads.savedUnsigned"),
    signed ? "success" : "warn");
}

/** Fetch rendered server snippets for the current document. */
async function fetchGuides() {
  const seq = ++guideSeq;
  try {
    const res = await api.post("/api/guides", {
      document: toWire(store.doc),
      signed: signedIsCurrent(),
      lang: getLanguage(),
    });
    if (seq !== guideSeq) return; // superseded by a newer request
    guides = res;
    renderLocation();
    renderGuides();
    renderDownloads();
  } catch (err) {
    if (seq === guideSeq) toast(err.message, "error");
  }
}

/* Rendering */

/** "Publish at https://<domain>/.well-known/security.txt" strip. */
function renderLocation() {
  const domain = guides?.domain || "example.com";
  const url = `https://${domain}/.well-known/security.txt`;
  mount(ui.location,
    h("div.publish-location-icon", {}, icon("globe", "lg")),
    h("div.publish-location-text", {},
      h("span.hint", { text: t("publish.location.label") }),
      h("code.publish-location-url", { text: url })),
    h("button.btn.sm", { type: "button", on: { click: () => copyText(url, t("common.copied")) } },
      icon("copy"), t("common.copy")));
}

/** The three download cards. */
function renderDownloads() {
  const file = currentFile();
  const pub = currentPublicKey();
  const hasText = Boolean(file.text.trim());

  // 1) security.txt
  const fileNote = !hasText
    ? h("div.callout.warn", {}, icon("alert"), h("span", { text: t("publish.downloads.empty") }))
    : file.signed
      ? h("div.callout.ok", {}, icon("seal"), h("span", { text: t("publish.downloads.signedNote") }))
      : h("div.callout.warn", {}, icon("alert"),
        h("div", {},
          h("span", { text: store.signed ? t("publish.downloads.staleNote") : t("publish.downloads.unsignedNote") }),
          h("button.btn.sm.publish-inline-btn", { type: "button", on: { click: () => go("sign") } },
            icon("key"), t("publish.downloads.goSign"))));

  const txtCard = card("file", t("publish.downloads.txt.title"), t("publish.downloads.txt.text"), fileNote,
    h("button.btn.primary.block", { type: "button", disabled: !hasText, on: { click: downloadSecurityTxt } },
      icon("download"), t(file.signed ? "publish.downloads.txt.buttonSigned" : "publish.downloads.txt.button")));

  // 2) public key
  const keyNote = pub
    ? h("div.callout.info", {}, icon("info"), h("span", { text: t("publish.downloads.key.where", { file: keyFileName() }) }))
    : h("div.callout", {}, icon("info"), h("span", { text: t("publish.downloads.key.none") }));
  const keyCard = card("key", t("publish.downloads.key.title"), t("publish.downloads.key.text"), keyNote,
    h("button.btn.block", {
      type: "button",
      disabled: !pub,
      on: { click: () => downloadText(keyFileName(), pub, "application/pgp-keys") },
    }, icon("download"), t("publish.downloads.key.button")));

  // 3) ZIP bundle
  const zipButton = h("button.btn.dark.block", { type: "button", disabled: !hasText }, icon("zip"),
    t("publish.downloads.zip.button"));
  zipButton.addEventListener("click", () => withBusy(zipButton, downloadZip));
  const contents = t("publish.downloads.zip.contents");
  const zipCard = card("zip", t("publish.downloads.zip.title"), t("publish.downloads.zip.text"),
    h("ul.publish-zip-list", {}, (Array.isArray(contents) ? contents : []).map((item) => h("li", { text: item }))),
    zipButton);

  mount(ui.downloads, txtCard, keyCard, zipCard);
}

/**
 * One download card.
 * @returns {HTMLElement}
 */
function card(iconName, title, text, note, button) {
  return h("div.card.publish-card", {},
    h("div.publish-card-head", {},
      h("span.publish-card-icon", {}, icon(iconName, "lg")),
      h("h2", { text: title })),
    h("p.publish-card-text", { text: text }),
    h("div.publish-card-note", {}, note),
    h("div.publish-card-action", {}, button));
}

/** Request the ZIP bundle and offer it for download. */
async function downloadZip() {
  const { text } = currentFile();
  try {
    const blob = await api.postBlob("/api/export", { text, publicKey: currentPublicKey() });
    downloadBlob("security-txt-bundle.zip", blob);
    toast(t("publish.downloads.zip.done"), "success");
  } catch (err) {
    toast(err.message, "error");
  }
}

/** Server integration tabs. */
function renderGuides() {
  const head = h("div.card-head", {},
    h("h2", {}, icon("server"), t("publish.guidesTitle")),
    guides?.domain ? h("span.badge", { text: guides.domain }) : null);

  if (!guides?.guides?.length) {
    mount(ui.guides, head, h("div.card-body", {}, h("div.empty", {}, h("span.spinner"), t("common.loading"))));
    return;
  }

  const list = guides.guides;
  let selected = localStorage.getItem(GUIDE_KEY);
  if (!list.some((g) => g.id === selected)) selected = list[0].id;

  const panel = h("div.publish-panel", { attrs: { role: "tabpanel" } });
  const tabs = list.map((g) => h("button.tab", {
    type: "button",
    id: `guide-tab-${g.id}`,
    attrs: { role: "tab", "aria-selected": String(g.id === selected), "aria-controls": "guide-panel" },
    on: { click: () => select(g.id), keydown: (e) => moveFocus(e, g.id) },
  }, g.title));
  panel.id = "guide-panel";

  /** Activate a tab and render its panel. */
  function select(id) {
    selected = id;
    localStorage.setItem(GUIDE_KEY, id);
    tabs.forEach((tab, i) => {
      const active = list[i].id === id;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
    });
    panel.setAttribute("aria-labelledby", `guide-tab-${id}`);
    mount(panel, guidePanel(list.find((g) => g.id === id)));
  }

  /** Arrow key navigation between tabs (WAI-ARIA tabs pattern). */
  function moveFocus(e, id) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const i = list.findIndex((g) => g.id === id);
    const next = (i + (e.key === "ArrowRight" ? 1 : -1) + list.length) % list.length;
    select(list[next].id);
    tabs[next].focus();
  }

  mount(ui.guides, head, h("div.tabs.publish-tabs", { attrs: { role: "tablist" } }, tabs), panel);
  select(selected);
}

/**
 * Explanation, steps and the configuration snippet of one server.
 * @param {{id:string,title:string,filename:string,content:string}} g
 * @returns {HTMLElement}
 */
function guidePanel(g) {
  const steps = t(`publish.guides.${g.id}.steps`);
  return h("div.publish-guide", {},
    h("div.publish-guide-text", {},
      h("p", { text: t(`publish.guides.${g.id}.intro`) }),
      Array.isArray(steps) ? h("ol.publish-steps", {}, steps.map((s) => h("li", { text: s }))) : null),
    h("div.codeblock.publish-code", {},
      h("div.codeblock-bar", {},
        h("span", {}, icon("file"), h("span", { text: g.filename })),
        h("div.row", {},
          h("button.btn.sm.ghost", { type: "button", on: { click: () => copyText(g.content, t("common.copied")) } },
            icon("copy"), t("common.copy")),
          h("button.btn.sm.ghost", { type: "button", on: { click: () => downloadText(g.filename, g.content) } },
            icon("download"), t("common.download")))),
      h("pre", { text: g.content })));
}

/** RFC 9116 deployment checklist. */
function renderChecklist() {
  const items = t("publish.checklist.items");
  mount(ui.checklist,
    h("div.card-head", {},
      h("h2", {}, icon("shield"), t("publish.checklist.title")),
      h("button.btn.sm.primary", { type: "button", on: { click: () => go("online") } },
        icon("play"), t("publish.testDeployment"))),
    h("ol.publish-check", {}, (Array.isArray(items) ? items : []).map((item) => h("li", {},
      h("span.publish-check-icon", {}, icon("check")),
      h("div", {}, h("strong", { text: item.title }), h("p", { text: item.text }))))));
}
