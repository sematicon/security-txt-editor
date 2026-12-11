// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// widgets.js — specialised value editors for security.txt fields.
//
// Every widget receives the field, its spec (or undefined for extension
// fields) and a `set(value, typing)` callback, and returns a DOM element.
// Widgets keep their own inputs in sync and always produce a complete,
// RFC-shaped value (e.g. "mailto:…", "tel:…", RFC 3339 dates), so users
// never have to know the URI syntax.

import { downloadText, h, icon, uid } from "./dom.js";
import { renewalReminder } from "./ics.js";
import { formatDate, t } from "./i18n.js";
import { store } from "./state.js";
import { LANGUAGE_SUGGESTIONS, expiresIn, toRFC3339 } from "./templates.js";

/** Pick the widget for a field. */
export function valueEditor(field, spec, set) {
  if (!spec) return textEditor(field, set);
  switch (spec.name) {
    case "Contact": return contactEditor(field, set);
    case "Expires": return expiresEditor(field, set);
    case "Preferred-Languages": return languagesEditor(field, set);
    case "Encryption": return encryptionEditor(field, set);
    default: return httpsEditor(field, spec, set);
  }
}

/** A segmented control; options: [{id, label, icon}]. */
function segmented(options, active, onSelect, label) {
  const group = h("div.segmented", { attrs: { role: "group", "aria-label": label } });
  for (const o of options) {
    group.append(h("button", {
      type: "button",
      attrs: { "aria-pressed": String(o.id === active) },
      on: {
        click: () => {
          for (const b of group.children) b.setAttribute("aria-pressed", "false");
          group.children[options.indexOf(o)].setAttribute("aria-pressed", "true");
          onSelect(o.id);
        },
      },
    }, o.icon ? icon(o.icon) : null, o.label));
  }
  return group;
}

/** Input with a leading addon (scheme prefix or icon). */
function prefixedInput(addon, props) {
  const input = h("input.input", props);
  return { input, el: h("div.input-group", {}, h("span.addon", {}, addon), input) };
}

/* Contact: e-mail / web / phone */

const CONTACT_KINDS = {
  mail: { prefix: "mailto:", type: "email", icon: "mail", placeholder: "security@example.com" },
  web: { prefix: "", type: "url", icon: "globe", placeholder: "https://example.com/security/report" },
  phone: { prefix: "tel:", type: "tel", icon: "phone", placeholder: "+1-201-555-0123" },
};

/** Detect the contact kind from an existing value. */
function contactKind(value) {
  const v = value.toLowerCase();
  if (v.startsWith("tel:")) return "phone";
  if (v.startsWith("http")) return "web";
  return "mail";
}

/** Contact editor with a type switch that builds mailto:/https:/tel: URIs. */
function contactEditor(field, set) {
  let kind = field.value ? contactKind(field.value) : "mail";
  const id = uid("contact");
  const wrap = h("div.value-editor.contact-editor");
  const { input, el } = prefixedInput(icon(CONTACT_KINDS[kind].icon), { id, attrs: { autocomplete: "off", spellcheck: "false" } });

  /** Show the part of the value the user edits (without scheme). */
  function display() {
    const k = CONTACT_KINDS[kind];
    input.type = k.type;
    input.placeholder = k.placeholder;
    el.querySelector(".addon").replaceChildren(icon(k.icon));
    input.value = k.prefix && field.value.toLowerCase().startsWith(k.prefix) ? field.value.slice(k.prefix.length) : field.value;
  }

  /** Build the full URI from the input. */
  function build(raw) {
    const v = raw.trim();
    if (!v) return "";
    if (kind === "mail") return `mailto:${v.replace(/^mailto:/i, "")}`;
    if (kind === "phone") return `tel:${v.replace(/^tel:/i, "").replace(/\s+/g, "-")}`;
    return v;
  }

  input.addEventListener("input", () => {
    field.value = build(input.value);
    set(field.value, true);
  });
  input.addEventListener("blur", () => {
    if (kind === "web" && input.value && !/^https?:\/\//i.test(input.value)) {
      input.value = `https://${input.value.trim()}`;
      field.value = build(input.value);
      set(field.value, false);
    }
  });

  const switcher = segmented(
    Object.entries(CONTACT_KINDS).map(([k, v]) => ({ id: k, icon: v.icon, label: t(`editor.contact.${k}`) })),
    kind,
    (k) => {
      const typed = input.value.trim();
      kind = k;
      field.value = typed ? build(typed.replace(/^(mailto:|tel:)/i, "")) : "";
      display();
      set(field.value, false);
      input.focus();
    },
    t("editor.contact.type"),
  );

  wrap.append(h("div.row.contact-row", {}, switcher), el);
  display();
  return wrap;
}

/* Expires: date + time (UTC) with quick ranges */

/** Expires editor: date/time pickers in UTC plus quick validity chips. */
function expiresEditor(field, set) {
  const wrap = h("div.value-editor.expires-editor");
  const dateId = uid("exp-date");
  const date = h("input.input", { type: "date", id: dateId });
  const time = h("input.input", { type: "time", attrs: { step: "60", "aria-label": t("editor.expires.time") } });
  const status = h("div.expires-status");

  function parse() {
    const d = new Date(field.value);
    return Number.isNaN(d.getTime()) ? null : d;
  }

  function display() {
    const d = parse();
    date.value = d ? d.toISOString().slice(0, 10) : "";
    time.value = d ? d.toISOString().slice(11, 16) : "23:00";
    renderStatus(d);
  }

  function renderStatus(d) {
    if (!d) {
      status.replaceChildren(h("span.badge.error", { text: t("editor.expires.invalid") }));
      return;
    }
    const days = Math.round((d.getTime() - Date.now()) / 86400000);
    let cls = "ok";
    let text = t("editor.expires.validFor", { days, date: formatDate(d) });
    if (days <= 0) { cls = "error"; text = t("editor.expires.expired", { date: formatDate(d) }); }
    else if (days > 366) { cls = "warn"; text = t("editor.expires.tooFar", { days }); }
    else if (days < 30) { cls = "warn"; text = t("editor.expires.soon", { days }); }
    status.replaceChildren(h(`span.badge.${cls}`, {}, icon("calendar"), text));
  }

  function commit() {
    if (!date.value) return;
    const [hh, mm] = (time.value || "23:00").split(":");
    const d = new Date(`${date.value}T${hh.padStart(2, "0")}:${mm.padStart(2, "0")}:00.000Z`);
    if (Number.isNaN(d.getTime())) return;
    field.value = toRFC3339(d);
    renderStatus(d);
    set(field.value, false);
  }
  date.addEventListener("change", commit);
  time.addEventListener("change", commit);

  const quick = h("div.row.quick-chips", {},
    ...[[90, "3m"], [182, "6m"], [364, "1y"]].map(([days, key]) => h("button.chip", {
      type: "button",
      text: t(`editor.expires.q${key}`),
      on: { click: () => { field.value = expiresIn(days); display(); set(field.value, false); } },
    })));

  const reminder = h("button.icon-btn", {
    type: "button",
    title: t("editor.expires.reminderHint"),
    attrs: { "aria-label": t("editor.expires.reminderHint") },
    on: {
      click: () => {
        const d = parse();
        if (!d) return;
        const domain = (store.doc.fields.find((f) => /^canonical$/i.test(f.name))?.value.match(/^https:\/\/([^/]+)/) || [])[1] || "";
        const ics = renewalReminder(d,
          t("editor.expires.reminderSummary", { domain }),
          t("editor.expires.reminderDescription", { date: formatDate(d), domain }));
        downloadText("security-txt-renewal.ics", ics, "text/calendar;charset=utf-8");
      },
    },
  }, icon("calendar"));
  quick.append(reminder);

  wrap.append(
    h("div.expires-inputs", {},
      h("div.input-group", {}, h("span.addon", {}, icon("calendar")), date),
      h("div.input-group", {}, time, h("span.addon.end", { text: "UTC" }))),
    h("div.expires-meta", {}, status, quick));
  display();
  return wrap;
}

/* Preferred-Languages: tag list */

/** Language tag editor: chips with remove buttons plus an add input. */
function languagesEditor(field, set) {
  const wrap = h("div.value-editor.lang-editor");
  const list = h("div.lang-tags");
  const listId = uid("langs");
  const input = h("input.input.lang-input", {
    placeholder: t("editor.languages.add"),
    attrs: { list: listId, autocomplete: "off", spellcheck: "false", "aria-label": t("editor.languages.add") },
  });
  const datalist = h("datalist", { id: listId }, LANGUAGE_SUGGESTIONS.map((l) => h("option", { value: l })));

  const tags = () => field.value.split(",").map((s) => s.trim()).filter(Boolean);

  function commitTags(next) {
    field.value = [...new Set(next)].join(", ");
    render();
    set(field.value, false);
  }

  function render() {
    list.replaceChildren(...tags().map((tag, i) => h("span.lang-tag", {},
      h("span", { text: tag }),
      h("button", {
        type: "button",
        attrs: { "aria-label": `${t("common.remove")} ${tag}` },
        on: { click: () => commitTags(tags().filter((_, j) => j !== i)) },
      }, icon("x")))));
  }

  function addFromInput() {
    const parts = input.value.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return;
    input.value = "";
    commitTags([...tags(), ...parts]);
  }
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === ",") { e.preventDefault(); addFromInput(); }
    if (e.key === "Backspace" && !input.value && tags().length) commitTags(tags().slice(0, -1));
  });
  input.addEventListener("change", addFromInput);

  wrap.append(h("div.lang-box", {}, list, input), datalist);
  render();
  return wrap;
}

/* Encryption: URL / fingerprint / DNS */

const ENC_KINDS = {
  url: { prefix: "", icon: "link", placeholder: "https://example.com/.well-known/pgp-key.asc" },
  fpr: { prefix: "openpgp4fpr:", icon: "key", placeholder: "5f2de5521c63a801ab59ccb603d49de44b29100f" },
  dns: { prefix: "dns:", icon: "server", placeholder: "5d2d37ab76d47d36._openpgpkey.example.com?type=OPENPGPKEY" },
};

/** Encryption editor with a switch between key URL, fingerprint and DNS. */
function encryptionEditor(field, set) {
  const v = field.value.toLowerCase();
  let kind = v.startsWith("openpgp4fpr:") ? "fpr" : v.startsWith("dns:") ? "dns" : "url";
  const wrap = h("div.value-editor.enc-editor");
  const { input, el } = prefixedInput("", { attrs: { autocomplete: "off", spellcheck: "false" } });
  const addon = el.querySelector(".addon");
  input.classList.add("mono");

  function display() {
    const k = ENC_KINDS[kind];
    addon.replaceChildren(k.prefix ? k.prefix : icon(k.icon));
    input.placeholder = k.placeholder;
    input.value = k.prefix && field.value.toLowerCase().startsWith(k.prefix) ? field.value.slice(k.prefix.length) : field.value;
  }
  function build(raw) {
    const s = raw.trim().replace(/^(openpgp4fpr:|dns:)/i, "");
    if (!s) return "";
    if (kind === "fpr") return `openpgp4fpr:${s.replace(/\s+/g, "").toLowerCase()}`;
    return ENC_KINDS[kind].prefix + s;
  }
  input.addEventListener("input", () => { field.value = build(input.value); set(field.value, true); });

  const switcher = segmented(
    Object.entries(ENC_KINDS).map(([k, o]) => ({ id: k, icon: o.icon, label: t(`editor.encryption.${k}`) })),
    kind,
    (k) => { kind = k; field.value = build(input.value); display(); set(field.value, false); input.focus(); },
    t("editor.encryption.type"),
  );

  const fromKey = h("button.chip", {
    type: "button",
    hidden: !store.key.info,
    on: {
      click: () => {
        kind = "fpr";
        field.value = `openpgp4fpr:${store.key.info.fingerprint.toLowerCase()}`;
        switcher.querySelectorAll("button").forEach((b, i) => b.setAttribute("aria-pressed", String(i === 1)));
        display();
        set(field.value, false);
      },
    },
  }, icon("key"), t("editor.encryption.fromKey"));

  wrap.append(h("div.row", {}, switcher, fromKey), el);
  display();
  return wrap;
}

/* Https URI fields */

/** Generic https URI editor with auto "https://" completion. */
function httpsEditor(field, spec, set) {
  const { input, el } = prefixedInput(icon("link"), {
    type: "url", value: field.value, placeholder: spec.placeholder,
    attrs: { autocomplete: "off", spellcheck: "false" },
  });
  input.addEventListener("input", () => { field.value = input.value.trim(); set(field.value, true); });
  input.addEventListener("blur", () => {
    const v = input.value.trim();
    if (v && !/^[a-z][a-z0-9+.-]*:/i.test(v)) {
      input.value = `https://${v}`;
      field.value = input.value;
      set(field.value, false);
    }
  });
  return h("div.value-editor", {}, el);
}

/* Extension fields */

/** Free text editor for unregistered extension fields. */
function textEditor(field, set) {
  const input = h("input.input", {
    value: field.value, placeholder: t("editor.custom.valuePlaceholder"),
    attrs: { autocomplete: "off", spellcheck: "false" },
  });
  input.addEventListener("input", () => { field.value = input.value; set(field.value, true); });
  return h("div.value-editor", {}, input);
}
