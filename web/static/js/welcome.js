// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// welcome.js — the first-run welcome tour for people who have never heard
// of security.txt. It explains the idea in one sentence and offers three obvious
// ways to start; the details live in the handbook. Shown once automatically;
// reachable later from the help drawer and the handbook.

import { h, icon } from "./dom.js";
import { t } from "./i18n.js";
import { go } from "./state.js";

const SEEN_KEY = "stx-welcome-v1";

/** Show the tour if this browser has not dismissed it yet. */
export function maybeShowWelcome() {
  if (!localStorage.getItem(SEEN_KEY)) openWelcome();
}

/** Run one of the start actions after closing the dialog. */
async function start(kind) {
  if (kind === "new") {
    (await import("./assistant.js")).openAssistant();
    return;
  }
  go("editor");
  const io = await import("./views/editor-io.js");
  if (kind === "file") await io.openFile();
  else io.loadFromUrl();
}

/** Big start button with icon, title and one-line explanation. */
function startButton(kind, iconName, titleKey, hintKey, dialog, primary = false) {
  return h(`button.welcome-start${primary ? ".primary" : ""}`, {
    type: "button",
    on: { click: () => { dialog.close(); start(kind); } },
  },
  icon(iconName, "lg"),
  h("span.welcome-start-text", {},
    h("strong", { text: t(titleKey) }),
    h("span", { text: t(hintKey) })));
}

/** Open the welcome dialog. */
export function openWelcome() {
  const dialog = h("dialog.modal.welcome", { attrs: { "aria-labelledby": "welcome-title" } });
  const dontShow = h("input", { type: "checkbox", id: "welcome-dont-show", checked: true });

  dialog.append(
    h("div.welcome-hero", {},
      h("img.welcome-emblem", { attrs: { src: "brand/emblem.svg", alt: "", width: "56", height: "56" } }),
      h("div", {},
        h("p.eyebrow", { text: t("guide.welcome.eyebrow") }),
        h("h2", { id: "welcome-title", text: t("guide.welcome.title") }))),
    h("div.modal-body.welcome-body", {},
      h("p.welcome-lead", { text: t("guide.welcome.lead") }),
      h("h3.welcome-start-title", { text: t("guide.welcome.startTitle") }),
      h("div.welcome-starts", {},
        startButton("new", "plus", "guide.welcome.startNew", "guide.welcome.startNewHint", dialog, true),
        startButton("file", "upload", "guide.welcome.startFile", "guide.welcome.startFileHint", dialog),
        startButton("url", "globe", "guide.welcome.startUrl", "guide.welcome.startUrlHint", dialog)),
      h("p.welcome-privacy", {}, icon("lock"), h("span", { text: t("guide.welcome.privacy") })),
      h("p.welcome-more", {},
        h("a", { attrs: { href: "#/guide" }, on: { click: () => dialog.close() }, text: t("guide.welcome.more") }))),
    h("div.modal-foot", {},
      h("label.check", { attrs: { for: "welcome-dont-show" } }, dontShow, h("span", { text: t("guide.welcome.dontShow") })),
      h("button.btn.ghost", { type: "button", on: { click: () => dialog.close() } }, t("guide.welcome.close"))));

  dialog.addEventListener("close", () => {
    if (dontShow.checked) localStorage.setItem(SEEN_KEY, "1");
    else localStorage.removeItem(SEEN_KEY);
    dialog.remove();
  });
  document.body.append(dialog);
  dialog.showModal();
}
