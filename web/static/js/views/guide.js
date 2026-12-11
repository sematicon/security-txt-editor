// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/guide.js — the built-in handbook: everything a first-time user
// needs, inside the product, in German and English.
//
// Chapters are assembled from the same i18n catalogs that drive the rest
// of the UI (guide.*, help.topics.*, fields.*), so the handbook can never
// drift from the explanations shown next to the controls. A search box
// filters all chapters live. Every string is inserted as text.

import { api } from "../api.js";
import { debounce, h, icon, mount } from "../dom.js";
import { getLanguage, onLanguageChange, t } from "../i18n.js";
import { go, store } from "../state.js";
import { openWelcome } from "../welcome.js";
import { openAssistant } from "../assistant.js";

const STEPS = ["editor", "sign", "verify", "online", "publish"];
const CHAPTERS = ["start", "quickstart", "steps", "fields", "servers", "glossary", "faq", "privacy", "about"];

const ui = {};
let servers = null; // cached /api/guides result for the example domain

export function init(root) {
  ui.root = root;
  render();
  onLanguageChange(() => {
    servers = null;
    render();
    // The snippets are language dependent: reload them at once when the
    // handbook is on screen, otherwise when it is shown next.
    if (!ui.root.hidden) loadServers();
  });
}

export function onShow() {
  if (!servers) loadServers();
  ui.search?.focus({ preventScroll: true });
}

/* Layout */

function render() {
  ui.search = h("input.input.hb-search", {
    type: "search", id: "hb-search",
    placeholder: t("guide.handbook.search"),
    attrs: { "aria-label": t("guide.handbook.search"), autocomplete: "off" },
  });
  ui.search.addEventListener("input", debounce(filter, 120));
  ui.empty = h("p.hb-empty", { hidden: true, text: t("guide.handbook.noResults") });
  ui.content = h("div.hb-content", {}, CHAPTERS.map(chapter), ui.empty);

  mount(ui.root,
    h("header.view-head", {},
      h("div", {},
        h("h1", { text: t("guide.handbook.title") }),
        h("p.view-lead", { text: t("guide.handbook.lead") }))),
    h("div.hb-layout", {},
      h("nav.hb-toc.card", { attrs: { "aria-label": t("guide.handbook.toc") } },
        h("div.hb-search-wrap", {}, icon("search"), ui.search),
        h("ol", {}, CHAPTERS.map((id) => h("li", {},
          h("a", { attrs: { href: `#hb-${id}` }, on: { click: (e) => jump(e, id) }, text: t(`guide.handbook.chapters.${id}`) }))))),
      ui.content));
}

/** Smooth-scroll to a chapter without changing the route hash. */
function jump(e, id) {
  e.preventDefault();
  document.getElementById(`hb-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
}

/** One chapter section with heading and blocks. */
function chapter(id) {
  const blocks = BUILDERS[id]();
  return h("section.hb-chapter.card", { id: `hb-${id}` },
    h("h2.hb-chapter-title", {}, icon(CHAPTER_ICONS[id]), t(`guide.handbook.chapters.${id}`)),
    ...blocks);
}

const CHAPTER_ICONS = {
  start: "play", quickstart: "check", steps: "right", fields: "file", servers: "server",
  glossary: "language", faq: "help", privacy: "lock", about: "info",
};

/** A searchable block: heading plus paragraphs/lists. */
function block(title, ...children) {
  return h("article.hb-block", {}, title ? h("h3", { text: title }) : null, ...children);
}

const para = (text) => (text ? h("p", { text }) : null);
const list = (items) => (Array.isArray(items) && items.length ? h("ul", {}, items.map((i) => h("li", { text: i }))) : null);

/** Render [{h, p, list}] sections from a catalog as blocks. */
function sectionBlocks(sections) {
  return (Array.isArray(sections) ? sections : []).map((s) => block(s.h, para(s.p), list(s.list)));
}

/* Chapters */

const BUILDERS = {
  start: () => {
    const steps = t("guide.welcome.steps");
    return [
      block(null, para(t("guide.welcome.lead"))),
      block(t("guide.welcome.needTitle"), list(t("guide.welcome.need"))),
      block(t("guide.welcome.stepsTitle"), h("ol", {}, (Array.isArray(steps) ? steps : []).map((s) => h("li", {}, h("strong", { text: s.t }), " — ", s.d)))),
      h("div.row", {},
        h("button.btn.primary", { type: "button", on: { click: openAssistant } }, icon("play"), t("guide.assistant.open")),
        h("button.btn", { type: "button", on: { click: openWelcome } }, icon("info"), t("guide.nav.welcome")),
        h("button.btn", { type: "button", on: { click: () => go("editor") } }, icon("right"), t("guide.handbook.toEditor"))),
    ];
  },

  quickstart: () => sectionBlocks(t("guide.quickstart.sections")),

  steps: () => STEPS.map((v, i) => {
    const topic = t(`help.topics.${v}`);
    return block(`${i + 1}. ${topic?.title || v}`,
      ...sectionBlocks(topic?.sections).flatMap((b) => [...b.childNodes]),
      h("button.btn.sm", { type: "button", on: { click: () => go(v) } }, icon("right"), t("guide.handbook.openStep")));
  }),

  fields: () => (store.meta?.fields || []).map((spec) => {
    const info = t(`fields.${spec.name}`);
    const data = typeof info === "object" ? info : {};
    return block(null,
      h("h3.hb-field-title", {},
        h("code", { text: spec.name }),
        h(`span.badge.${spec.required ? "required" : "optional"}`, { text: t(spec.required ? "common.required" : "common.optional") }),
        h("span.badge", { text: t(spec.repeatable ? "editor.repeatable" : "editor.once") }),
        h("span.hb-ref", { text: spec.reference })),
      para(data.summary),
      ...(Array.isArray(data.details) ? data.details.map(para) : []),
      spec.examples?.length ? h("pre.hb-code", { text: spec.examples.map((e) => `${spec.name}: ${e}`).join("\n") }) : null,
      list(data.tips));
  }),

  servers: () => [
    block(null, para(t("guide.handbook.serversIntro"))),
    ui.servers = h("div.hb-servers", {}, h("p.hint", { text: t("common.loading") })),
  ],

  glossary: () => {
    const terms = t("guide.glossary.terms");
    return (Array.isArray(terms) ? terms : []).map((x) => block(x.term, para(x.def)));
  },

  faq: () => sectionBlocks(t("guide.faq.sections")),

  privacy: () => sectionBlocks(t("guide.handbook.privacy")),

  about: () => [
    block(t("common.promo.title"),
      para(t("common.promo.text")),
      h("a.btn.primary", { attrs: { href: "https://www.sematicon.com", target: "_blank", rel: "noopener noreferrer" } }, t("common.promo.cta"), icon("external"))),
    block(null,
      para(t("guide.handbook.about", { version: store.meta?.version || "dev" })),
      h("div.row", {},
        extLink("https://www.rfc-editor.org/rfc/rfc9116", "RFC 9116"),
        extLink("https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html", "CSAF 2.0"),
        extLink("https://www.sematicon.com", "sematicon AG"))),
    block(t("help.shortcuts.title"), h("dl.kv", {},
      ...[["Ctrl Z", "undo"], ["Ctrl Y", "redo"], ["Ctrl S", "save"], ["Esc", "close"]].flatMap(([k, n]) => [
        h("dt", {}, h("kbd", { text: k })), h("dd", { text: t(`help.shortcuts.${n}`) })]))),
  ],
};

function extLink(href, text) {
  return h("a.btn.sm", { attrs: { href, target: "_blank", rel: "noopener noreferrer" } }, icon("external"), text);
}

/** Fill the server chapter from the cached snippets. */
function showServers() {
  if (!ui.servers || !servers) return;
  mount(ui.servers, (servers.guides || []).map((g) => h("details.hb-server", {},
    h("summary", {}, icon("server"), h("strong", { text: g.title }), h("span.hint", { text: g.filename })),
    h("pre.hb-code", { text: g.content }))));
  filter();
}

/** Web server snippets rendered for example.com (same as the bundle). */
async function loadServers() {
  try {
    servers = await api.post("/api/guides", { document: { header: [], fields: [], footer: [] }, signed: true, lang: getLanguage() });
    showServers();
  } catch (err) {
    if (ui.servers) mount(ui.servers, h("p.hint", { text: err.message }));
  }
}

/* Search */

/** Show only blocks containing every search word; hide empty chapters. */
function filter() {
  const words = (ui.search?.value || "").toLowerCase().split(/\s+/).filter(Boolean);
  let any = false;
  for (const ch of ui.content.querySelectorAll(".hb-chapter")) {
    let visible = 0;
    for (const b of ch.querySelectorAll(".hb-block, .hb-server")) {
      const text = b.textContent.toLowerCase();
      const hit = words.every((w) => text.includes(w));
      b.hidden = !hit;
      if (hit) visible += 1;
      if (hit && words.length && b.tagName === "DETAILS") b.open = true;
    }
    ch.hidden = words.length > 0 && visible === 0;
    any ||= !ch.hidden;
  }
  ui.empty.hidden = any;
}
