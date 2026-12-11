// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// assistant.js — step-by-step assistant that builds a complete security.txt
// by asking simple questions. Meant for people without any background:
// every page explains why the question matters, offers a sensible default
// and validates the answer in plain language before going on. The result
// is an ordinary document that can be refined in the editor afterwards.

import { h, icon, toast } from "./dom.js";
import { getLanguage, t } from "./i18n.js";
import { go, setDoc } from "./state.js";
import { expiresIn, fileHeader, suggestedComment } from "./templates.js";

const LANGS = ["en", "de", "fr", "es", "it", "nl", "pl", "pt", "ja", "zh"];
const PAGES = ["domain", "contact", "languages", "links", "validity", "sign", "summary"];
/** Optional link fields and the conventional path offered as suggestion. */
const LINK_PATHS = {
  policy: "/security/policy",
  acknowledgments: "/security/hall-of-fame",
  hiring: "/careers",
  csaf: "/.well-known/csaf/provider-metadata.json",
};

/** Answers collected so far, with defaults. */
function defaults() {
  const ui = getLanguage();
  return {
    domain: "", email: "", form: "", phone: "",
    languages: ui === "en" ? ["en"] : [ui, "en"],
    policy: "", acknowledgments: "", hiring: "", csaf: "",
    validity: 364, sign: true,
  };
}

const MAIL_RE = /^[^\s@<>()]+@[^\s@<>()]+\.[a-z]{2,}$/i;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

/** "https://www.Example.com/path" → "www.example.com". */
function cleanDomain(v) {
  return v.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "");
}

/** Accept "example.com/x" or "https://…"; empty stays empty. */
function cleanUrl(v) {
  const s = v.trim();
  if (!s) return "";
  return /^https?:\/\//i.test(s) ? s.replace(/^http:/i, "https:") : `https://${s}`;
}

/** Build the document from the answers. */
function buildDoc(a) {
  const f = (name, value, comment = true) => ({ name, value, comments: comment ? [suggestedComment(name)].filter(Boolean) : [] });
  const fields = [f("Contact", `mailto:${a.email.trim()}`)];
  if (a.form) fields.push(f("Contact", cleanUrl(a.form), false));
  if (a.phone) fields.push(f("Contact", `tel:${a.phone.replace(/[^\d+]/g, "")}`, false));
  fields.push(f("Expires", expiresIn(a.validity)));
  if (a.sign) fields.push(f("Encryption", `https://${a.domain}/.well-known/pgp-key.asc`));
  if (a.acknowledgments) fields.push(f("Acknowledgments", cleanUrl(a.acknowledgments)));
  if (a.languages.length) fields.push(f("Preferred-Languages", a.languages.join(", ")));
  fields.push(f("Canonical", `https://${a.domain}/.well-known/security.txt`));
  if (a.policy) fields.push(f("Policy", cleanUrl(a.policy)));
  if (a.hiring) fields.push(f("Hiring", cleanUrl(a.hiring)));
  if (a.csaf) fields.push(f("CSAF", cleanUrl(a.csaf)));
  return { header: fileHeader("full", a.domain), fields, footer: [] };
}

/** Open the assistant dialog. */
export function openAssistant() {
  const a = defaults();
  let page = 0;
  const dialog = h("dialog.modal.assistant", { attrs: { "aria-labelledby": "as-title" } });
  const progress = h("ol.as-progress", {});
  const body = h("div.modal-body.as-body", {});
  const error = h("p.form-error", { attrs: { role: "alert" } });
  const back = h("button.btn.ghost", { type: "button" }, icon("up"), t("guide.assistant.back"));
  const next = h("button.btn.primary", { type: "submit" });
  const form = h("form.as-form", {},
    h("div.modal-head", {},
      h("h2", { id: "as-title" }, icon("play"), t("guide.assistant.title")),
      h("button.icon-btn", { type: "button", title: t("common.close"), on: { click: () => dialog.close() } }, icon("x"))),
    progress, body, error,
    h("div.modal-foot", {}, back, next));

  const input = (key, attrs = {}) => {
    const el = h("input.input", { id: `as-${key}`, value: a[key], ...attrs });
    el.addEventListener("input", () => { a[key] = el.value; error.textContent = ""; });
    return el;
  };
  const labelled = (key, field, opts = {}) => h("div.field", {},
    h("label.label", { attrs: { for: `as-${key}` } }, t(`guide.assistant.${opts.label || key}`),
      opts.optional ? h("span.opt", { text: t("common.optional") }) : null),
    field,
    opts.hint !== false ? h("p.hint", { text: t(`guide.assistant.${opts.label || key}Hint`) }) : null);
  const suggest = (key, path) => h("button.chip", {
    type: "button",
    on: { click: (e) => { a[key] = `https://${a.domain}${path}`; e.currentTarget.closest(".field").querySelector("input").value = a[key]; } },
  }, icon("plus"), `https://${a.domain}${path}`);

  /** Page renderers: return the nodes of the page. */
  const PAGE = {
    domain: () => [labelled("domain", input("domain", { placeholder: "your-company.com", attrs: { autocomplete: "url", spellcheck: "false" } }))],
    contact: () => [
      labelled("email", input("email", { type: "email", placeholder: `security@${a.domain || "your-company.com"}`, attrs: { autocomplete: "email" } })),
      labelled("form", input("form", { placeholder: `https://${a.domain}/security/report` }), { optional: true }),
      labelled("phone", input("phone", { type: "tel", placeholder: "+49 89 1234567" }), { optional: true }),
    ],
    languages: () => [h("div.as-chips", { attrs: { role: "group" } }, LANGS.map((l) => {
      const b = h("button.chip.as-toggle", { type: "button", attrs: { "aria-pressed": String(a.languages.includes(l)) }, text: `${l} — ${t(`guide.assistant.lang.${l}`)}` });
      b.addEventListener("click", () => {
        a.languages = a.languages.includes(l) ? a.languages.filter((x) => x !== l) : [...a.languages, l];
        b.setAttribute("aria-pressed", String(a.languages.includes(l)));
      });
      return b;
    }))],
    links: () => Object.entries(LINK_PATHS).map(([k, path]) => {
      const node = labelled(k, input(k, { placeholder: t("guide.assistant.none") }), { optional: true });
      node.insertBefore(h("div.row", {}, suggest(k, path)), node.lastChild);
      return node;
    }),
    validity: () => [h("div.as-options", { attrs: { role: "radiogroup" } }, [[182, "half"], [364, "year"], [90, "quarter"]].map(([days, key]) =>
      option("validity", days, `guide.assistant.validity.${key}`, a, () => render())))],
    sign: () => [h("div.as-options", { attrs: { role: "radiogroup" } },
      option("sign", true, "guide.assistant.signYes", a, () => render()),
      option("sign", false, "guide.assistant.signNo", a, () => render()))],
    summary: () => {
      const doc = buildDoc(a);
      return [
        h("p", { text: t("guide.assistant.summaryLead") }),
        h("pre.hb-code.as-preview", { text: [...doc.header.map((l) => `# ${l}`), "", ...doc.fields.flatMap((f) => [...f.comments.map((c) => `# ${c}`), `${f.name}: ${f.value}`])].join("\n") }),
        h("p.hint", { text: t(a.sign ? "guide.assistant.nextSign" : "guide.assistant.nextPublish") }),
      ];
    },
  };

  /** Validate the current page; returns an error message or "". */
  function validate() {
    switch (PAGES[page]) {
      case "domain":
        a.domain = cleanDomain(a.domain);
        return DOMAIN_RE.test(a.domain) ? "" : t("guide.assistant.errDomain");
      case "contact":
        if (!MAIL_RE.test(a.email.trim())) return t("guide.assistant.errEmail");
        if (a.phone && a.phone.replace(/[^\d]/g, "").length < 6) return t("guide.assistant.errPhone");
        return "";
      case "languages":
        return a.languages.length ? "" : t("guide.assistant.errLanguages");
      default:
        return "";
    }
  }

  function render() {
    const id = PAGES[page];
    progress.replaceChildren(...PAGES.map((p, i) => h(`li${i < page ? ".done" : i === page ? ".current" : ""}`, {},
      h("span.as-dot", { text: i < page ? "✓" : String(i + 1) }), h("span.as-step", { text: t(`guide.assistant.pages.${p}`) }))));
    body.replaceChildren(
      h("h3.as-question", { text: t(`guide.assistant.q.${id}`) }),
      h("p.as-why", {}, icon("info"), h("span", { text: t(`guide.assistant.why.${id}`) })),
      ...PAGE[id]());
    back.disabled = page === 0;
    next.replaceChildren(...(page === PAGES.length - 1
      ? [icon("check"), t("guide.assistant.create")]
      : [t("guide.assistant.next"), icon("right")]));
    error.textContent = "";
    body.querySelector("input:not([hidden])")?.focus();
  }

  back.addEventListener("click", () => { if (page > 0) { page -= 1; render(); } });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const msg = validate();
    if (msg) { error.textContent = msg; return; }
    if (page < PAGES.length - 1) { page += 1; render(); return; }
    setDoc(buildDoc(a), { source: "template" });
    dialog.close();
    go(a.sign ? "sign" : "publish");
    toast(t(a.sign ? "guide.assistant.doneSign" : "guide.assistant.donePublish"), "success", 8000);
  });

  dialog.append(form);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  render();
}

/** One large radio option card. */
function option(key, value, labelKey, a, onChange) {
  const checked = a[key] === value;
  return h(`button.as-option${checked ? ".checked" : ""}`, {
    type: "button", attrs: { role: "radio", "aria-checked": String(checked) },
    on: { click: () => { a[key] = value; onChange(); } },
  },
  h("span.as-radio", { attrs: { "aria-hidden": "true" } }),
  h("span.as-option-text", {}, h("strong", { text: t(`${labelKey}.title`) }), h("span", { text: t(`${labelKey}.text`) })));
}
