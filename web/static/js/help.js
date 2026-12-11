// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// help.js — the contextual help drawer.
//
// Content comes from the i18n catalogs:
//   help.topics.<id> = { title, sections: [{ h, p, list }] }   (per view)
//   fields.<FieldName> = { title, summary, details[], tips[] }  (per field)
// Every string is inserted as text, never as HTML.

import { $, h, icon, mount } from "./dom.js";
import { onLanguageChange, t } from "./i18n.js";
import { go, specFor } from "./state.js";

const RFC_BASE = "https://www.rfc-editor.org/rfc/rfc9116";

let lastOpen = null; // () => void, re-renders after a language switch
let returnFocus = null;

/** Wire up close button, scrim and language re-rendering. */
export function initHelp() {
  $("#help-close").addEventListener("click", closeHelp);
  $("#help-scrim").addEventListener("click", closeHelp);
  onLanguageChange(() => {
    if (lastOpen && $("#help-drawer").getAttribute("aria-hidden") === "false") lastOpen();
  });
}

let pageTopic = "editor"; // help topic of the current view

/** Tabs at the top of the drawer: this page, quick start, glossary, FAQ. */
function helpNav(active) {
  const tab = (id, run) => h("button.help-tab", {
    type: "button", attrs: { "aria-pressed": String(id === active) },
    on: { click: run }, text: t(`guide.nav.${id}`),
  });
  return h("div.help-nav", {},
    h("div.help-tabs", { attrs: { role: "group" } },
      tab("page", () => openTopic(pageTopic)),
      tab("quickstart", () => openGuide("quickstart")),
      tab("glossary", () => openGuide("glossary")),
      tab("faq", () => openGuide("faq"))),
    h("div.row", {},
      h("button.btn.sm.primary", { type: "button", on: { click: async () => { closeHelp(); (await import("./assistant.js")).openAssistant(); } } }, icon("play"), t("guide.assistant.open")),
      h("button.btn.sm", { type: "button", on: { click: async () => { closeHelp(); (await import("./welcome.js")).openWelcome(); } } }, icon("info"), t("guide.nav.welcome")),
      h("button.btn.sm", { type: "button", on: { click: () => { closeHelp(); go("guide"); } } }, icon("file"), t("guide.handbook.open"))));
}

/** Open a handbook chapter (quickstart, glossary, faq) in the drawer. */
export function openGuide(id) {
  lastOpen = () => {
    const data = t(`guide.${id}`);
    const body = id === "glossary"
      ? [h("dl.glossary", {}, (data.terms || []).flatMap((x) => [h("dt", { text: x.term }), h("dd", { text: x.def })]))]
      : renderSections(data.sections);
    open(data.title, body, id);
  };
  lastOpen();
}

/** Open the drawer and fill it with title and body nodes. */
function open(title, nodes, active = "page") {
  if (!returnFocus || $("#help-drawer").getAttribute("aria-hidden") !== "false") returnFocus = document.activeElement;
  $("#help-title").textContent = title;
  mount($("#help-body"), helpNav(active), ...nodes);
  $("#help-drawer").setAttribute("aria-hidden", "false");
  $("#help-drawer").inert = false;
  $("#help-scrim").hidden = false;
  $("#help-close").focus();
}

/** Close the drawer and restore focus. */
export function closeHelp() {
  const drawer = $("#help-drawer");
  if (!drawer || drawer.getAttribute("aria-hidden") === "true") return;
  drawer.setAttribute("aria-hidden", "true");
  // A closed drawer must not be reachable with the keyboard.
  drawer.inert = true;
  $("#help-scrim").hidden = true;
  returnFocus?.focus?.();
}

/** Render [{h, p, list}] sections. */
function renderSections(sections) {
  if (!Array.isArray(sections)) return [];
  return sections.map((s) => h("section", {},
    s.h ? h("h3", { text: s.h }) : null,
    s.p ? h("p", { text: s.p }) : null,
    Array.isArray(s.list) ? h("ul", {}, s.list.map((li) => h("li", { text: li }))) : null));
}

/** Open the general help for a view ("editor", "sign", …). */
export function openTopic(id) {
  pageTopic = id === "guide" ? "editor" : id;
  id = pageTopic;
  lastOpen = () => {
    const topic = t(`help.topics.${id}`);
    const title = typeof topic === "object" ? topic.title : t("common.help");
    const sections = typeof topic === "object" ? renderSections(topic.sections) : [];
    open(title, [
      ...sections,
      h("section", {},
        h("h3", { text: t("help.shortcuts.title") }),
        h("dl.kv", {},
          h("dt", {}, h("kbd", { text: "Ctrl Z" })), h("dd", { text: t("help.shortcuts.undo") }),
          h("dt", {}, h("kbd", { text: "Ctrl Y" })), h("dd", { text: t("help.shortcuts.redo") }),
          h("dt", {}, h("kbd", { text: "Ctrl S" })), h("dd", { text: t("help.shortcuts.save") }),
          h("dt", {}, h("kbd", { text: "Esc" })), h("dd", { text: t("help.shortcuts.close") }))),
      h("a.btn.sm", { attrs: { href: RFC_BASE, target: "_blank", rel: "noopener noreferrer" } },
        icon("external"), t("help.readRfc")),
    ]);
  };
  lastOpen();
}

/** Open the detailed explanation of one security.txt field. */
export function openFieldHelp(name) {
  lastOpen = () => {
    const spec = specFor(name);
    const info = t(`fields.${spec ? spec.name : "_custom"}`);
    const data = typeof info === "object" ? info : {};
    const nodes = [];

    const badges = h("div.row", {});
    if (spec) {
      badges.append(h(`span.badge.${spec.required ? "required" : "optional"}`,
        { text: t(spec.required ? "common.required" : "common.optional") }));
      badges.append(h("span.badge", { text: t(spec.repeatable ? "editor.repeatable" : "editor.once") }));
      badges.append(rfcLink(spec.reference));
    }
    nodes.push(badges);
    if (data.summary) nodes.push(h("p.help-lead", { text: data.summary }));
    if (Array.isArray(data.details)) {
      nodes.push(h("section", {}, h("h3", { text: t("help.field.details") }),
        ...data.details.map((p) => h("p", { text: p }))));
    }
    if (spec?.examples?.length) {
      nodes.push(h("section", {}, h("h3", { text: t("help.field.examples") }),
        h("div.codeblock", {}, h("pre", { text: spec.examples.map((e) => `${spec.name}: ${e}`).join("\n") }))));
    }
    if (Array.isArray(data.tips)) {
      nodes.push(h("section", {}, h("h3", { text: t("help.field.tips") }),
        h("ul", {}, data.tips.map((tip) => h("li", { text: tip })))));
    }
    open(data.title || name, nodes);
  };
  lastOpen();
}

/** Link "RFC 9116 §2.5.3" to the matching section anchor. */
export function rfcLink(reference) {
  const m = /RFC 9116 §([\d.]+)/.exec(reference || "");
  if (!m) return h("span.ref", { text: reference || "" });
  return h("a.ref", {
    text: reference,
    attrs: { href: `${RFC_BASE}#section-${m[1]}`, target: "_blank", rel: "noopener noreferrer" },
  });
}
