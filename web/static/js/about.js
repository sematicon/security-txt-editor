// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// about.js — the "About" dialog in three tabs:
//   Program      version, open-source status, privacy, vulnerability reports
//   sematicon AG who publishes and maintains the program
//   License      GPL-2.0 notice, warranty disclaimer, the full license text
//                and the third-party components compiled into the binary.

import { externalLink, h, icon, openModal } from "./dom.js";
import { t } from "./i18n.js";
import { store } from "./state.js";

const repo = "https://github.com/sematicon/security-txt-editor";
const website = "https://www.sematicon.com";

// Components linked into the binary or shipped with the UI, with their
// SPDX license identifiers. Keep in sync with go.mod and web/static/fonts.
const components = [
  ["Go standard library", "BSD-3-Clause", "https://go.dev/LICENSE"],
  ["github.com/ProtonMail/go-crypto", "BSD-3-Clause", "https://github.com/ProtonMail/go-crypto/blob/main/LICENSE"],
  ["github.com/cloudflare/circl", "BSD-3-Clause", "https://github.com/cloudflare/circl/blob/main/LICENSE"],
  ["golang.org/x/crypto", "BSD-3-Clause", "https://cs.opensource.google/go/x/crypto/+/master:LICENSE"],
  ["golang.org/x/term", "BSD-3-Clause", "https://cs.opensource.google/go/x/term/+/master:LICENSE"],
  ["Manrope font", "OFL-1.1", "https://github.com/sharanda/manrope/blob/master/OFL.txt"],
];

/** One titled paragraph; extra nodes follow the text. */
function section(key, ...extra) {
  return h("section.about-section", {},
    h("h3", { text: t(`common.about.${key}.title`) }),
    h("p", { text: t(`common.about.${key}.text`) }),
    ...extra);
}

function programPanel() {
  return [
    h("p.about-lead", { text: t("common.about.lead") }),
    section("oss"),
    section("privacy"),
    section("security", h("p", {}, externalLink("a", `${repo}/security/advisories/new`, t("common.about.security.link")))),
  ];
}

function companyPanel() {
  return [
    h("div.about-company", {},
      h("img", { attrs: { src: "brand/emblem.svg", alt: "", width: "44", height: "52" } }),
      h("div", {},
        h("h3", { text: "sematicon AG" }),
        h("p.about-claim", { text: t("common.promo.claim") }))),
    section("company"),
    section("maintainer"),
    h("ul.about-links", {},
      h("li", {}, icon("globe", "sm"), externalLink("a", website, "www.sematicon.com")),
      h("li", {}, icon("code", "sm"), externalLink("a", repo, "github.com/sematicon/security-txt-editor"))),
    h("p.about-legal", { text: t("common.about.trademark") }),
  ];
}

function licensePanel() {
  const text = h("pre.about-license", { attrs: { tabindex: "0" } });
  const full = h("details.about-full", {},
    h("summary", { text: t("common.about.license.full") }), text);
  full.addEventListener("toggle", async () => {
    if (!full.open || text.textContent) return;
    try {
      text.textContent = await (await fetch("legal/LICENSE.txt")).text();
    } catch {
      text.textContent = "https://www.gnu.org/licenses/old-licenses/gpl-2.0.html";
    }
  });
  return [
    h("p.about-notice", { text: "security.txt Studio · Copyright (C) 2026 sematicon AG" }),
    section("license"),
    section("warranty"),
    full,
    h("section.about-section", {},
      h("h3", { text: t("common.about.components") }),
      h("ul.about-components", {}, components.map(([name, spdx, url]) => h("li", {},
        externalLink("a", url, name), h("span.badge", { text: spdx }))))),
  ];
}

/** Open the About dialog. */
export function openAbout() {
  const dialog = h("dialog.modal.about", { attrs: { "aria-labelledby": "about-title" } });
  const close = () => dialog.close();
  const panes = [
    ["program", programPanel],
    ["company", companyPanel],
    ["gpl", licensePanel],
  ];
  const body = h("div.modal-body.about-body", { attrs: { role: "tabpanel" } });
  const tabs = panes.map(([key, build], i) => {
    const tab = h("button.tab", {
      type: "button",
      attrs: { role: "tab", "aria-selected": String(i === 0) },
      text: t(`common.about.tabs.${key}`),
      on: {
        click: () => {
          for (const other of tabs) other.setAttribute("aria-selected", String(other === tab));
          body.replaceChildren(...build());
          body.scrollTop = 0;
        },
      },
    });
    return tab;
  });
  body.replaceChildren(...programPanel());

  dialog.append(
    h("div.modal-head", {},
      h("div.about-brand", {},
        h("img", { attrs: { src: "brand/emblem.svg", alt: "", width: "36", height: "40" } }),
        h("div", {},
          h("h2", { id: "about-title", text: "security.txt Studio" }),
          h("p.about-version", { text: `${t("common.about.version")} ${store.meta?.version || "dev"} · GPL-2.0-only` }))),
      h("button.icon-btn", { type: "button", attrs: { "aria-label": t("common.close") }, on: { click: close } }, icon("x"))),
    h("div.tabs.about-tabs", { attrs: { role: "tablist" } }, tabs),
    body,
    h("div.modal-foot", {},
      externalLink("a.btn", repo, icon("code"), t("common.about.source")),
      h("button.btn.primary", { type: "button", on: { click: close } }, t("common.close"))));
  openModal(dialog);
}
