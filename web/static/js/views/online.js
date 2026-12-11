// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/online.js — "Check online": test a deployed security.txt.
//
// The user enters a domain ("example.com"), a site URL or the exact URL of
// a custom location ("https://host/custom/security.txt", also plain
// http://localhost:8080 for staging servers). The backend (POST /api/check,
// Go package internal/online) fetches the file and returns a report; this
// module renders it as a status banner, fact tiles, a translated checklist,
// the RFC findings and the raw file as served.
//
// Security: every value from the report is inserted as text via h(); links
// are only created for http(s) URLs.

import { api } from "../api.js";
import { linkList } from "../links.js";
import { copyText, formatFingerprint, h, icon, mount, toast, withBusy } from "../dom.js";
import { formatDate, issueText, onLanguageChange, onlineText, t, translateDOM } from "../i18n.js";
import { emit, go, on, setDoc, store } from "../state.js";

/** localStorage key of the last checked target (not sensitive). */
const TARGET_KEY = "stx-online-target";

/** Icon and CSS modifier per result status. */
const STATUS_ICON = { pass: "check", info: "info", warn: "alert", fail: "error" };

/** Icon and badge class per issue severity. */
const SEVERITY = {
  error: { icon: "error", cls: "error" },
  warning: { icon: "alert", cls: "warn" },
  info: { icon: "info", cls: "info" },
};

/** DOM references created once in init(). */
const ui = {};

/**
 * Build the view once.
 * @param {HTMLElement} root the <section id="view-online">
 */
export function init(root) {
  ui.root = root;
  ui.input = h("input.input.online-input", {
    id: "online-target",
    type: "text",
    attrs: {
      "data-i18n-placeholder": "online.target.placeholder",
      autocomplete: "url",
      spellcheck: "false",
      autocapitalize: "off",
      inputmode: "url",
    },
    value: localStorage.getItem(TARGET_KEY) || "",
    on: { keydown: (e) => { if (e.key === "Enter") runCheck(); } },
  });
  ui.button = h("button.btn.primary.lg.online-go", { type: "button", on: { click: runCheck } },
    icon("play"), h("span", { attrs: { "data-i18n": "online.target.button" } }));
  ui.fetchKey = h("input", { type: "checkbox", id: "online-fetch-key", checked: true });
  ui.keyArea = h("textarea.textarea.mono", {
    id: "online-public-key",
    attrs: { rows: "6", spellcheck: "false", "data-i18n-placeholder": "online.options.keyPlaceholder" },
  });
  ui.chips = h("div.online-chips");
  ui.results = h("div.online-results", { attrs: { "aria-live": "polite" } });

  mount(root,
    h("div.view-head", {},
      h("div.view-head-text", {},
        h("h1", { attrs: { "data-i18n": "online.title" } }),
        h("p.view-lead", { attrs: { "data-i18n": "online.lead" } }))),
    buildTargetCard(),
    ui.results);

  translateDOM(root);
  renderChips();
  renderReport();

  on("doc", renderChips);
  onLanguageChange(() => {
    translateDOM(root);
    renderChips();
    renderReport();
  });
}

/** Called each time the view becomes visible. */
export function onShow() {
  // Offer the key the user is working with, without overwriting a pasted one.
  const pub = store.key?.publicKey || store.signed?.publicKey || "";
  if (!ui.keyArea.value.trim() && pub) ui.keyArea.value = pub;
  renderChips();
  if (!ui.input.value) ui.input.focus();
}

/**
 * The target card: big input, explanation of the three input modes,
 * Canonical quick chips and the options.
 * @returns {HTMLElement}
 */
function buildTargetCard() {
  const mode = (key, example) => h("li.online-mode", {},
    h("code", { text: example }),
    h("span", { attrs: { "data-i18n": `online.modes.${key}` } }));

  return h("div.card.online-target", {},
    h("div.card-body.stack", {},
      h("label.label", { attrs: { for: "online-target", "data-i18n": "online.target.label" } }),
      h("div.online-bar", {},
        h("div.input-group.online-input-group", {},
          h("span.addon", {}, icon("globe")),
          ui.input),
        ui.button),
      h("ul.online-modes", {},
        mode("domain", "example.com"),
        mode("site", "https://www.example.com"),
        mode("custom", "https://example.com/custom/security.txt"),
        mode("local", "http://localhost:8080")),
      ui.chips,
      h("div.online-options", {},
        h("label.check", { attrs: { for: "online-fetch-key" } },
          ui.fetchKey,
          h("span", {},
            h("strong", { attrs: { "data-i18n": "online.options.fetchKey" } }),
            h("span.hint.block", { attrs: { "data-i18n": "online.options.fetchKeyHint" } }))),
        h("details.online-key", {},
          h("summary", {}, icon("key"), h("span", { attrs: { "data-i18n": "online.options.customKey" } })),
          h("div.field", {},
            h("label.label", { attrs: { for: "online-public-key", "data-i18n": "online.options.keyLabel" } }),
            ui.keyArea,
            h("p.hint", { attrs: { "data-i18n": "online.options.keyHint" } }))))));
}

/**
 * Show one chip per https Canonical URI of the current document. Clicking
 * a chip fills the exact URL, so custom locations are tested precisely.
 */
function renderChips() {
  const urls = [...new Set(store.doc.fields
    .filter((f) => f.name.toLowerCase() === "canonical")
    .map((f) => f.value.trim())
    .filter((v) => /^https?:\/\/[^/\s]+/i.test(v)))];

  if (!urls.length) {
    mount(ui.chips);
    ui.chips.hidden = true;
    return;
  }
  ui.chips.hidden = false;
  mount(ui.chips,
    h("span.hint", { text: t("online.target.fromCanonical") }),
    urls.map((url) => h("button.chip", {
      type: "button",
      title: url,
      on: { click: () => { ui.input.value = url; ui.input.focus(); } },
    }, icon("link"), shortUrl(url))));
}

/**
 * Shorten a URL for display: "host/…/last-segment".
 * @param {string} url
 * @returns {string}
 */
function shortUrl(url) {
  try {
    const u = new URL(url);
    const parts = u.pathname.split("/").filter(Boolean);
    const tail = parts.length > 2 ? `/…/${parts[parts.length - 1]}` : u.pathname;
    return `${u.host}${tail === "/" ? "" : tail}`;
  } catch {
    return url;
  }
}

/** Run the online check for the entered target and render the report. */
async function runCheck() {
  const target = ui.input.value.trim();
  if (!target) {
    toast(t("online.target.empty"), "warn");
    ui.input.focus();
    return;
  }
  localStorage.setItem(TARGET_KEY, target);
  await withBusy(ui.button, async () => {
    mount(ui.results, h("div.card.card-pad.online-pending", {},
      h("span.spinner"), h("span", { text: t("online.pending", { target }) })));
    try {
      const report = await api.post("/api/check", {
        target,
        publicKey: ui.keyArea.value.trim(),
        fetchKey: ui.fetchKey.checked,
        checkLinks: true,
      });
      store.online = report;
      emit("online", report);
    } catch (err) {
      toast(err.message, "error");
    }
    renderReport();
  });
}

/** Render the last report (or the empty state) into the results area. */
function renderReport() {
  const rep = store.online;
  if (!rep) {
    mount(ui.results, h("div.card.empty.online-empty", {},
      icon("globe"),
      h("h3", { text: t("online.empty.title") }),
      h("p", { text: t("online.empty.text") })));
    return;
  }
  mount(ui.results,
    renderBanner(rep),
    renderFacts(rep),
    h("div.online-grid", {},
      renderChecklist(rep),
      h("div.stack", {}, renderFindings(rep), renderDetails(rep))),
    renderLinks(rep),
    renderRaw(rep));
}

/**
 * Overall result banner with the URL that was finally fetched.
 * @param {object} rep online report
 * @returns {HTMLElement}
 */
function renderBanner(rep) {
  const overall = rep.overall || "fail";
  const url = rep.finalUrl || rep.url || rep.target;
  return h(`div.online-banner.${overall}`, { attrs: { role: "status" } },
    h("div.online-banner-icon", {}, icon(STATUS_ICON[overall] || "error", "xl")),
    h("div.online-banner-text", {},
      h("h2", { text: t(`online.overall.${overall}.title`) }),
      h("p", { text: t(`online.overall.${overall}.text`) }),
      h("p.online-banner-url", {},
        safeLink(url),
        h("span.online-banner-time", {
          text: t("online.checkedAt", { date: formatDate(rep.checkedAt, true) }),
        }))));
}

/**
 * A link for http(s) URLs; anything else is shown as plain text.
 * @param {string} url
 * @returns {HTMLElement}
 */
function safeLink(url) {
  if (/^https?:\/\//i.test(url || "")) {
    return h("a.online-url", { attrs: { href: url, target: "_blank", rel: "noopener noreferrer" } },
      h("span", { text: url }), icon("external"));
  }
  return h("span.online-url", { text: url || "—" });
}

/**
 * Four fact tiles: HTTP status, TLS, expiry and signature.
 * @param {object} rep online report
 * @returns {HTMLElement}
 */
function renderFacts(rep) {
  const httpState = !rep.httpStatus ? "fail" : rep.httpStatus === 200 ? "pass" : "fail";
  const tlsState = rep.tls ? "pass" : rep.httpStatus ? "fail" : "info";

  let expValue = "—";
  let expSub = t("online.facts.noExpires");
  let expState = "info";
  if (rep.expiresAt && rep.daysLeft != null) {
    expValue = rep.daysLeft < 0
      ? t("online.facts.expired")
      : t("online.facts.days", { days: rep.daysLeft });
    expSub = formatDate(rep.expiresAt);
    expState = rep.daysLeft < 0 ? "fail" : rep.daysLeft < 30 ? "warn" : "pass";
  }

  const sig = signatureState(rep);
  return h("div.online-facts", {},
    tile("server", t("online.facts.http"), rep.httpStatus ? String(rep.httpStatus) : "—",
      rep.httpStatus === 200 ? "OK" : t("online.facts.noResponse"), httpState),
    tile("lock", t("online.facts.tls"), rep.tls || t("online.facts.noTls"),
      rep.tls ? t("online.facts.encrypted") : t("online.facts.unencrypted"), tlsState),
    tile("calendar", t("online.facts.expires"), expValue, expSub, expState),
    tile("seal", t("online.facts.signature"), t(`online.signature.${sig.key}`), sig.sub, sig.state));
}

/**
 * Derive the signature tile from the result codes.
 * @param {object} rep online report
 * @returns {{key:string, sub:string, state:string}}
 */
function signatureState(rep) {
  const has = (code) => (rep.results || []).some((r) => r.code === code);
  const v = rep.verification;
  if (has("online.signature.valid")) {
    return { key: "valid", sub: formatFingerprint(v?.signer?.fingerprint || "").slice(-19), state: "pass" };
  }
  if (has("online.signature.invalid")) return { key: "invalid", sub: v?.error || "", state: "fail" };
  if (has("online.signature.unverified")) {
    return { key: "unverified", sub: v?.signerKeyId ? `0x${v.signerKeyId}` : "", state: "warn" };
  }
  if (rep.signed) return { key: "unverified", sub: "", state: "warn" };
  return { key: "none", sub: t("online.signature.noneHint"), state: rep.document ? "warn" : "info" };
}

/**
 * One fact tile.
 * @returns {HTMLElement}
 */
function tile(iconName, label, value, sub, state) {
  return h(`div.online-fact.${state}`, {},
    h("div.online-fact-head", {}, icon(iconName), h("span", { text: label })),
    h("div.online-fact-value", { text: value }),
    h("div.online-fact-sub", { text: sub || " " }));
}

/**
 * The translated list of all check results.
 * @param {object} rep online report
 * @returns {HTMLElement}
 */
function renderChecklist(rep) {
  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  const results = [...(rep.results || [])].sort((a, b) => order[a.status] - order[b.status]);
  return h("div.card", {},
    h("div.card-head", {}, h("h2", {}, icon("check"), t("online.checklist.title")),
      h("span.badge", { text: t("online.checklist.count", { count: results.length }) })),
    h("ul.online-checks", {}, results.map((r) => h(`li.online-check.${r.status}`, {},
      h("span.online-check-icon", { attrs: { "aria-label": t(`common.status.${r.status}`) } },
        icon(STATUS_ICON[r.status] || "info")),
      h("span.online-check-text", { text: onlineText(r) })))));
}

/**
 * RFC 9116 findings from validating the served content.
 * @param {object} rep online report
 * @returns {HTMLElement}
 */
function renderFindings(rep) {
  const issues = rep.issues || [];
  const body = !rep.document
    ? h("p.hint", { text: t("online.findings.noContent") })
    : !issues.length
      ? h("div.callout.ok", {}, icon("check"), h("span", { text: t("online.findings.none") }))
      : h("ul.online-issues", {}, issues.map((issue) => {
        const sev = SEVERITY[issue.severity] || SEVERITY.info;
        return h("li.online-issue", {},
          h(`span.badge.${sev.cls}`, {}, icon(sev.icon), t(`common.status.${issue.severity}`)),
          h("div", {},
            h("p", { text: issueText(issue) }),
            h("p.hint", {
              text: [issue.line ? t("online.findings.line", { line: issue.line }) : "", issue.reference || ""]
                .filter(Boolean).join(" · "),
            })));
      }));
  return h("div.card", {},
    h("div.card-head", {}, h("h2", {}, icon("shield"), t("online.findings.title"))),
    h("div.card-body", {}, body));
}

/**
 * Request details: tried URLs, redirect chain and the key source.
 * @param {object} rep online report
 * @returns {HTMLElement}
 */
function renderDetails(rep) {
  const list = (items) => h("ol.online-urls", {}, items.map((u) => h("li", { text: u })));
  return h("div.card", {},
    h("div.card-head", {}, h("h2", {}, icon("info"), t("online.details.title"))),
    h("div.card-body", {},
      h("dl.kv", {},
        h("dt", { text: t("online.details.target") }), h("dd.mono", { text: rep.target }),
        h("dt", { text: t("online.details.tried") }), h("dd", {}, list(rep.tried || [])),
        h("dt", { text: t("online.details.redirects") }),
        h("dd", {}, rep.redirects?.length ? list(rep.redirects) : t("online.details.noRedirects")),
        rep.keyUrl ? [h("dt", { text: t("online.details.key") }), h("dd.mono", { text: rep.keyUrl })] : null)));
}

/**
 * Availability of every resource the file links to (key, CSAF, pages).
 * @param {object} rep online report
 * @returns {HTMLElement|null}
 */
function renderLinks(rep) {
  if (!rep.document) return null;
  return h("div.card", {},
    h("div.card-head", {}, h("h2", {}, icon("link"), t("links.title"))),
    h("div.card-body.stack", {},
      h("p.hint", { text: t("links.intro") }),
      linkList(rep.links || [])));
}

/**
 * The raw file exactly as served, with copy and "open in editor".
 * @param {object} rep online report
 * @returns {HTMLElement|null}
 */
function renderRaw(rep) {
  if (!rep.text) return null;
  const openInEditor = () => {
    setDoc(rep.document, { source: "online" });
    toast(t("online.raw.opened"), "success");
    go("editor");
  };
  return h("div.card.online-raw", {},
    h("div.card-head", {},
      h("h2", {}, icon("file"), t("online.raw.title")),
      h("div.row", {},
        h("button.btn.sm", { type: "button", on: { click: () => copyText(rep.text, t("common.copied")) } },
          icon("copy"), t("common.copy")),
        rep.document
          ? h("button.btn.sm.dark", { type: "button", on: { click: openInEditor } },
            icon("code"), t("common.openInEditor"))
          : null)),
    h("div.card-body", {},
      h("p.hint", { text: t("online.raw.hint") }),
      h("div.codeblock", {}, h("pre", { text: rep.text }))));
}
