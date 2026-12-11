// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Rendering of link availability results from /api/links or report.links,
// shared by the editor and the online check.

import { h, statusIcon } from "./dom.js";
import { linkText, t } from "./i18n.js";

/** One compact status line, shown under a field card. */
export function linkBadge(result) {
  return h(`div.link-result.${result.status}`, {}, statusIcon(result.status), h("span", { text: linkText(result) }));
}

/** All link results with field name and URL, as shown in the online report. */
export function linkList(results) {
  if (!results?.length) return h("p.hint", { text: t("links.none") });
  const ok = results.filter((r) => r.status === "pass").length;
  return h("div.link-list", {},
    h("p.link-summary", { text: t("links.summary", { ok, total: results.length }) }),
    h("ul.link-items", {}, results.map((r) => h(`li.link-item.${r.status}`, {},
      statusIcon(r.status),
      h("div.link-body", {},
        h("div.link-head", {},
          h("code.link-field", { text: r.field }),
          h("span.link-url", { text: r.url })),
        h("span.link-text", { text: linkText(r) }))))));
}
