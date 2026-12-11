// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// main.js — application bootstrap: language, theme, routing, shortcuts.
//
// View modules live in js/views/<name>.js and export:
//   init(root)  — build the view once into its <section>
//   onShow()    — optional, called every time the view becomes visible

import { api, hasToken } from "./api.js";
import { $, $$, h, icon, mount, toast } from "./dom.js";
import { detectLanguage, onLanguageChange, setLanguage, t } from "./i18n.js";
import { closeHelp, initHelp, openTopic } from "./help.js";
import { maybeShowWelcome } from "./welcome.js";
import { openAbout } from "./about.js";
import { emit, issueCounts, on, redo, signedIsCurrent, store, undo } from "./state.js";

// "guide" is the built-in handbook; it has no step in the workflow bar.
const VIEWS = ["editor", "sign", "verify", "online", "publish", "guide"];
const modules = {};
let currentView = "";

/* Theme */

function applyTheme(theme) {
  if (theme === "light" || theme === "dark") {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
  const dark = theme === "dark" || (!theme && matchMedia("(prefers-color-scheme: dark)").matches);
  const btn = $("#theme-toggle");
  btn.replaceChildren(icon(dark ? "sun" : "moon"));
}

function initTheme() {
  applyTheme(localStorage.getItem("stx-theme"));
  $("#theme-toggle").addEventListener("click", () => {
    const isDark = document.documentElement.dataset.theme === "dark" ||
      (!document.documentElement.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);
    const next = isDark ? "light" : "dark";
    localStorage.setItem("stx-theme", next);
    applyTheme(next);
  });
}

/* Language */

function initLanguageSwitch() {
  for (const btn of $$(".lang-btn")) {
    btn.addEventListener("click", () => setLanguage(btn.dataset.lang));
  }
  onLanguageChange((lang) => {
    for (const btn of $$(".lang-btn")) btn.setAttribute("aria-pressed", String(btn.dataset.lang === lang));
    document.title = t("common.title");
  });
}

/* Routing */

function viewFromHash() {
  const name = location.hash.replace(/^#\/?/, "").split(/[?&]/)[0];
  return VIEWS.includes(name) ? name : "editor";
}

async function show(view) {
  if (!modules[view]) return;
  currentView = view;
  for (const v of VIEWS) {
    $(`#view-${v}`).hidden = v !== view;
    const link = $(`[data-view="${v}"]`);
    if (!link) continue;
    if (v === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  closeHelp();
  modules[view].onShow?.();
  window.scrollTo({ top: 0 });
}

/* Step status dots */

function setDot(view, state) {
  const dot = $(`[data-step-status="${view}"]`);
  if (!dot) return;
  if (state) dot.dataset.state = state;
  else delete dot.dataset.state;
}

function updateDots() {
  const c = issueCounts();
  setDot("editor", c.error ? "error" : c.warning ? "warn" : store.text ? "ok" : "");
  setDot("sign", signedIsCurrent() ? "ok" : store.signed ? "warn" : "");
  const v = store.signed?.verification;
  setDot("verify", v ? (v.valid ? "ok" : "error") : "");
  const o = store.online?.overall;
  setDot("online", o === "pass" ? "ok" : o === "warn" ? "warn" : o === "fail" ? "error" : "");
}

/* Keyboard shortcuts */

function initShortcuts() {
  document.addEventListener("keydown", (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (e.key === "Escape") closeHelp();
    if (!mod) return;
    const inText = e.target.closest?.("input, textarea, [contenteditable]");
    const key = e.key.toLowerCase();
    // Let native undo work inside text controls except our form editor,
    // which keeps its own document level history.
    if (key === "z" && !e.shiftKey && (!inText || e.target.closest(".editor-form"))) {
      e.preventDefault();
      undo();
    } else if ((key === "y" || (key === "z" && e.shiftKey)) && (!inText || e.target.closest(".editor-form"))) {
      e.preventDefault();
      redo();
    } else if (key === "s") {
      e.preventDefault();
      emit("shortcut:save");
    }
  });
}

/* Boot */

function fatal(message) {
  mount($("#main"), h("div.card.card-pad.fatal", {},
    h("div.callout.error", {}, icon("error"), h("div", {}, h("strong", { text: "security.txt Studio" }), h("p", { text: message })))));
  for (const v of VIEWS) $(`#view-${v}`)?.remove();
}

async function boot() {
  initTheme();
  initLanguageSwitch();
  await setLanguage(detectLanguage());

  if (!hasToken()) {
    fatal(t("common.errors.noToken"));
    return;
  }
  try {
    store.meta = await api.get("/api/meta");
  } catch (err) {
    fatal(err.message);
    return;
  }
  $("#app-version").textContent = `v${store.meta.version}`;

  initHelp();
  const runAssistant = async () => (await import("./assistant.js")).openAssistant();
  $("#appbar-assistant").addEventListener("click", runAssistant);
  $("#footer-assistant").addEventListener("click", runAssistant);
  $("#footer-about").addEventListener("click", openAbout);
  $("#copyright-year").textContent = String(new Date().getFullYear());
  $("#help-toggle").addEventListener("click", () => openTopic(currentView || "editor"));

  for (const view of VIEWS) {
    try {
      modules[view] = await import(`./views/${view}.js`);
      modules[view].init($(`#view-${view}`));
    } catch (err) {
      console.error(`view ${view} failed to load`, err);
      mount($(`#view-${view}`), h("div.callout.error", {}, icon("error"), h("span", { text: `${view}: ${err.message}` })));
      modules[view] = {};
    }
  }

  for (const ev of ["validated", "signed", "online", "doc"]) on(ev, updateDots);
  on("error", (err) => toast(err.message, "error"));
  window.addEventListener("hashchange", () => show(viewFromHash()));
  initShortcuts();
  show(viewFromHash());
  maybeShowWelcome();
}

boot();
