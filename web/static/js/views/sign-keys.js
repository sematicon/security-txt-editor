// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// sign-keys.js — the key panel of the Sign view.
//
// Lets the user either generate a new passphrase-protected OpenPGP key pair
// or load an existing armored key (private key → can sign, public key only →
// can verify). The active key is kept exclusively in memory via setKey();
// nothing here is ever written to localStorage or sessionStorage.

import { api } from "../api.js";
import {
  copyText, downloadText, formatFingerprint, h, icon, mount, pickTextFile, toast, uid, withBusy,
} from "../dom.js";
import { formatDate, onLanguageChange, t, translateDOM } from "../i18n.js";
import { on, setKey, store, updateDoc } from "../state.js";
import { suggestedComment } from "../templates.js";

/** Passphrase used for the most recent key generation (memory only). */
let sessionPassphrase = "";

/** Return and clear the remembered generation passphrase. */
export function takeSessionPassphrase() {
  const p = sessionPassphrase;
  sessionPassphrase = "";
  return p;
}

/**
 * Create an element whose text is a translation key, so translateDOM()
 * can update it after a language switch.
 * @param {string} tag element spec for h()
 * @param {string} key i18n key
 * @param {object} [props] extra h() props
 */
export function tx(tag, key, props = {}) {
  return h(tag, { ...props, text: t(key), dataset: { ...(props.dataset || {}), i18n: key } });
}

/**
 * Build a labelled form row.
 * @param {string} id control id
 * @param {string} labelKey i18n key of the label
 * @param {HTMLElement} control the input element
 * @param {{hintKey?: string, optional?: boolean}} [opts]
 */
function row(id, labelKey, control, opts = {}) {
  control.id = id;
  return h("div.field", {},
    h("label.label", { attrs: { for: id } }, tx("span", labelKey),
      opts.optional ? tx("span.opt", "common.optional") : null),
    control,
    opts.hintKey ? tx("p.hint", opts.hintKey) : null);
}

/**
 * Input with a show/hide toggle for passphrases.
 * @param {string} id input id
 * @param {string} autocomplete autocomplete token ("new-password" / "current-password")
 * @returns {{group: HTMLElement, input: HTMLInputElement}}
 */
export function passwordInput(id, autocomplete) {
  const input = h("input.input", { type: "password", id, attrs: { autocomplete, spellcheck: "false" } });
  const toggle = h("button.icon-btn", {
    type: "button",
    attrs: { "aria-label": t("sign.create.show"), "aria-controls": id },
    on: {
      click: () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        toggle.replaceChildren(icon(show ? "eye-off" : "eye"));
        toggle.setAttribute("aria-label", t(show ? "sign.create.hide" : "sign.create.show"));
      },
    },
  }, icon("eye"));
  return { group: h("div.input-group", {}, input, toggle), input };
}

/**
 * Score a passphrase from 0 (too short) to 4 (strong).
 * @param {string} p passphrase
 * @param {number} min minimum length required by the backend
 */
export function strengthScore(p, min) {
  if (p.length < min) return 0;
  let score = 1;
  if (p.length >= min + 4) score++;
  if (p.length >= min + 10) score++;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(p)).length;
  if (classes >= 3 || /\s/.test(p.trim())) score++;
  return Math.min(score, 4);
}

/** Find a mailto Contact in the document to prefill the identity. */
function contactEmail() {
  const f = store.doc.fields.find((x) => x.name.toLowerCase() === "contact" && /^mailto:/i.test(x.value));
  return f ? f.value.replace(/^mailto:/i, "").split("?")[0] : "";
}

/** Derive a friendly default name from the e-mail domain. */
function defaultName(email) {
  const domain = email.split("@")[1] || "";
  return domain ? `${domain} Security Team` : "";
}

/**
 * Build the complete key panel.
 * @returns {{el: HTMLElement}}
 */
export function buildKeyPanel() {
  const mode = { value: "create" };
  const createPane = buildCreatePane();
  const importPane = buildImportPane();
  const keyCard = h("div.key-card-slot");

  const tabCreate = h("button", { type: "button", attrs: { "aria-pressed": "true" } }, icon("plus"), tx("span", "sign.tabs.create"));
  const tabImport = h("button", { type: "button", attrs: { "aria-pressed": "false" } }, icon("upload"), tx("span", "sign.tabs.existing"));

  /** Switch between "create" and "existing". */
  function select(m) {
    mode.value = m;
    tabCreate.setAttribute("aria-pressed", String(m === "create"));
    tabImport.setAttribute("aria-pressed", String(m === "existing"));
    createPane.hidden = m !== "create";
    importPane.hidden = m !== "existing";
  }
  tabCreate.addEventListener("click", () => select("create"));
  tabImport.addEventListener("click", () => select("existing"));
  select("create");

  const el = h("section.card.key-panel", { attrs: { "aria-labelledby": "key-panel-title" } },
    h("div.card-head", {},
      h("h2", { id: "key-panel-title" }, icon("key"), tx("span", "sign.keyPanel.title")),
      h("div.segmented", { attrs: { role: "group" } }, tabCreate, tabImport)),
    h("div.card-body.stack", {}, keyCard, createPane, importPane));

  /** Re-render the key card from store.key. */
  function renderKey() {
    mount(keyCard, store.key.info ? keyInfoCard() : null);
  }
  on("key", renderKey);
  onLanguageChange(() => { translateDOM(el); renderKey(); });
  renderKey();
  return { el };
}

/** The "create new key" form. */
function buildCreatePane() {
  const min = store.meta?.minPassphrase || 12;
  const name = h("input.input", { type: "text", attrs: { autocomplete: "organization", maxlength: "120" } });
  const email = h("input.input", { type: "email", attrs: { autocomplete: "email", maxlength: "200" } });
  const comment = h("input.input", { type: "text", attrs: { maxlength: "120" } });
  name.dataset.i18nPlaceholder = "sign.create.namePh";
  email.dataset.i18nPlaceholder = "sign.create.emailPh";
  comment.dataset.i18nPlaceholder = "sign.create.commentPh";

  const algo = { value: "ed25519" };
  const algoCards = ["ed25519", "rsa4096"].map((id) => {
    const key = id === "ed25519" ? "ed25519" : "rsa";
    const card = h("button.algo-card", { type: "button", attrs: { "aria-pressed": String(id === algo.value) } },
      h("span.algo-card-title", {}, tx("span", `sign.create.${key}.title`),
        id === "ed25519" ? tx("span.badge.ok", "sign.create.ed25519.badge") : null),
      tx("span.algo-card-desc", `sign.create.${key}.desc`));
    card.addEventListener("click", () => {
      algo.value = id;
      for (const c of algoCards) c.setAttribute("aria-pressed", String(c === card));
    });
    return card;
  });

  const validity = h("select.select", {},
    ["365", "730", "1095", "0"].map((d) => h("option", {
      value: d, text: t(`sign.create.validityOptions.d${d}`), dataset: { i18n: `sign.create.validityOptions.d${d}` },
    })));
  validity.value = "730";

  const pass = passwordInput("sk-pass", "new-password");
  const pass2 = passwordInput("sk-pass2", "new-password");
  const meterBar = h("div.strength-bar", {}, h("span"), h("span"), h("span"), h("span"));
  const meterLabel = h("span.strength-label");
  const meter = h("div.strength", { attrs: { "aria-live": "polite" } }, meterBar, meterLabel);
  const error = h("p.form-error", { attrs: { role: "alert" }, hidden: true });

  /** Update the strength meter. */
  function updateMeter() {
    const score = strengthScore(pass.input.value, min);
    meter.dataset.score = String(score);
    const levels = t("sign.strength.levels");
    meterLabel.textContent = pass.input.value ? (Array.isArray(levels) ? levels[score] : "") : t("sign.strength.hint", { min });
  }
  pass.input.addEventListener("input", updateMeter);
  onLanguageChange(updateMeter);
  updateMeter();

  const button = h("button.btn.primary.lg.block", { type: "button" }, icon("key"), tx("span", "sign.create.generate"));
  button.addEventListener("click", () => generate());

  /** Show an inline error message. */
  function fail(msg) {
    error.textContent = msg;
    error.hidden = false;
  }

  /** Validate the form and ask the backend for a new key pair. */
  async function generate() {
    error.hidden = true;
    if (!name.value.trim() && !email.value.trim()) return fail(t("sign.errors.noIdentity"));
    if (pass.input.value.length < min) return fail(t("sign.errors.tooShort", { min }));
    if (pass.input.value !== pass2.input.value) return fail(t("sign.errors.mismatch"));
    await withBusy(button, async () => {
      try {
        const kp = await api.post("/api/keys/generate", {
          name: name.value.trim(),
          email: email.value.trim(),
          comment: comment.value.trim(),
          algorithm: algo.value,
          lifetimeDays: Number(validity.value),
          passphrase: pass.input.value,
        });
        sessionPassphrase = pass.input.value;
        pass.input.value = "";
        pass2.input.value = "";
        updateMeter();
        setKey({ privateKey: kp.privateKey, publicKey: kp.publicKey, info: kp.info, source: "generated" });
        toast(t("sign.create.done"), "success");
      } catch (err) {
        fail(err.message);
      }
    });
  }

  const pane = h("div.stack.create-pane", {},
    tx("p.hint", "sign.create.intro"),
    h("div.grid-2", {},
      row("sk-name", "sign.create.name", name),
      row("sk-email", "sign.create.email", email)),
    row("sk-comment", "sign.create.comment", comment, { optional: true }),
    h("fieldset.algo", {}, tx("legend.label", "sign.create.algorithm"), h("div.algo-cards", {}, algoCards)),
    row("sk-validity", "sign.create.validity", validity, { hintKey: "sign.create.validityHint" }),
    h("div.grid-2", {},
      h("div.field", {}, h("label.label", { attrs: { for: "sk-pass" } }, tx("span", "sign.create.passphrase")), pass.group, meter),
      h("div.field", {}, h("label.label", { attrs: { for: "sk-pass2" } }, tx("span", "sign.create.repeat")), pass2.group)),
    tx("p.hint", "sign.create.passphraseHint"),
    error,
    button);

  // Prefill identity from the document the first time the pane is shown.
  const prefill = () => {
    if (!email.value) email.value = contactEmail();
    if (!name.value) name.value = defaultName(email.value);
  };
  prefill();
  on("doc", prefill);
  translateDOM(pane);
  return pane;
}

/** The "use existing key" form. */
function buildImportPane() {
  const area = h("textarea.textarea.mono", { id: "sk-import", attrs: { rows: "8", spellcheck: "false", autocomplete: "off" } });
  area.dataset.i18nPlaceholder = "sign.existing.placeholder";
  const error = h("p.form-error", { attrs: { role: "alert" }, hidden: true });

  const loadBtn = h("button.btn", { type: "button" }, icon("upload"), tx("span", "sign.existing.load"));
  loadBtn.addEventListener("click", async () => {
    try {
      const text = await pickTextFile(".asc,.gpg,.pgp,.key,.txt,text/plain");
      if (text !== null) area.value = text;
    } catch (err) {
      toast(err.message, "error");
    }
  });

  const inspectBtn = h("button.btn.dark", { type: "button" }, icon("check"), tx("span", "sign.existing.inspect"));
  inspectBtn.addEventListener("click", () => withBusy(inspectBtn, async () => {
    error.hidden = true;
    const text = area.value.trim();
    if (!text) {
      error.textContent = t("sign.existing.none");
      error.hidden = false;
      return;
    }
    try {
      const infos = await api.post("/api/keys/inspect", { key: text });
      const info = infos.find((i) => i.hasPrivate) || infos[0];
      if (info.hasPrivate) {
        setKey({ privateKey: text, publicKey: "", info, source: "imported" });
        toast(t("sign.existing.privateOk"), "success");
      } else {
        setKey({ privateKey: "", publicKey: text, info, source: "imported" });
        toast(t("sign.existing.publicOnly"), "warn", 6000);
      }
      area.value = "";
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
  }));

  const pane = h("div.stack.import-pane", {},
    tx("p.hint", "sign.existing.intro"),
    h("div.field", {}, h("label.label", { attrs: { for: "sk-import" } }, tx("span", "sign.existing.label")), area),
    h("div.callout.info", {}, icon("lock"), tx("p", "sign.existing.privacy")),
    error,
    h("div.row", {}, loadBtn, inspectBtn));
  translateDOM(pane);
  return pane;
}

/** Card describing the active key with its actions. */
function keyInfoCard() {
  const { info, publicKey, privateKey, source } = store.key;
  const kv = h("dl.kv", {});
  const add = (key, value, mono = false) => kv.append(h("dt", { text: t(key) }), h(mono ? "dd.mono" : "dd", { text: value }));
  add("sign.key.userIds", (info.userIds || []).join(", ") || "—");
  add("sign.key.fingerprint", formatFingerprint(info.fingerprint), true);
  add("sign.key.keyId", info.keyId, true);
  add("sign.key.algorithm", info.algorithm);
  add("sign.key.created", formatDate(info.created));
  add("sign.key.expires", info.expires ? formatDate(info.expires) : t("sign.key.never"));
  if (info.hasPrivate) add("sign.key.protection", t(info.protected ? "sign.key.protected" : "sign.key.unprotected"));

  const badge = privateKey
    ? h("span.badge.ok", {}, icon("key"), t("sign.key.privateBadge"))
    : h("span.badge.warn", {}, icon("eye"), t("sign.key.publicOnlyBadge"));

  const actions = h("div.row", {});
  if (publicKey) {
    actions.append(h("button.btn.sm", { type: "button", on: { click: () => downloadText(keyFileName(info, "public"), publicKey, "application/pgp-keys") } },
      icon("download"), t("sign.key.downloadPublic")));
    actions.append(h("button.btn.sm.ghost", { type: "button", on: { click: () => copyText(publicKey, t("common.copied")) } },
      icon("copy"), t("sign.key.copyPublic")));
  }
  if (privateKey && source === "generated") {
    actions.append(h("button.btn.sm", { type: "button", on: { click: () => downloadText(keyFileName(info, "private"), privateKey, "application/pgp-keys") } },
      icon("lock"), t("sign.key.downloadPrivate")));
  }
  actions.append(h("button.btn.sm", { type: "button", on: { click: () => useAsEncryption(info) } }, icon("plus"), t("sign.key.useEncryption")));
  actions.append(h("button.btn.sm.ghost.danger", { type: "button", on: { click: forgetKey } }, icon("trash"), t("sign.key.forget")));

  return h("div.key-card", {},
    h("div.key-card-head", {},
      h("span.key-card-icon", {}, icon("key", "lg")),
      h("div", {}, h("h3", { text: t(source === "generated" ? "sign.key.titleGenerated" : "sign.key.titleImported") }),
        h("p.hint", { text: (info.userIds || [])[0] || info.keyId })),
      badge),
    kv,
    privateKey && source === "generated"
      ? h("div.callout.warn", {}, icon("alert"), h("p", { text: t("sign.key.privateWarning") }))
      : null,
    privateKey && !publicKey ? h("p.hint", { text: t("sign.key.publicAfterSign") }) : null,
    actions);
}

/** File name for a key download, e.g. "security-ABCD1234-public.asc". */
function keyFileName(info, kind) {
  return `security-txt-${String(info.keyId || "key").slice(-8).toLowerCase()}-${kind}.asc`;
}

/** Remove the key from memory after confirmation. */
function forgetKey() {
  confirmDialog(t("sign.key.forgetTitle"), t("sign.key.forgetText"), t("sign.key.forget"), () => {
    setKey(null);
    toast(t("sign.key.forgotten"), "info");
  });
}

/** Add or replace the Encryption field with the key's fingerprint URI. */
function useAsEncryption(info) {
  const value = `openpgp4fpr:${info.fingerprint.toLowerCase()}`;
  const idx = store.doc.fields.findIndex((f) => f.name.toLowerCase() === "encryption");
  if (idx < 0) {
    updateDoc((d) => {
      // Place it right after the last Contact/Expires field for a natural order.
      let pos = 0;
      d.fields.forEach((f, i) => { if (/^(contact|expires)$/i.test(f.name)) pos = i + 1; });
      d.fields.splice(pos, 0, { id: uid("f"), name: "Encryption", value, comments: [suggestedComment("Encryption")].filter(Boolean) });
    });
    toast(t("sign.key.encryptionAdded"), "success");
    return;
  }
  if (store.doc.fields[idx].value === value) {
    toast(t("sign.key.encryptionSame"), "info");
    return;
  }
  confirmDialog(t("sign.key.encryptionExistsTitle"),
    t("sign.key.encryptionExists", { value: store.doc.fields[idx].value }), t("sign.key.replace"), () => {
      updateDoc((d) => { d.fields[idx].value = value; });
      toast(t("sign.key.encryptionReplaced"), "success");
    });
}

/**
 * Small confirmation dialog built on <dialog>.
 * @param {string} title heading
 * @param {string} text explanation
 * @param {string} confirmLabel label of the confirming button
 * @param {() => void} onConfirm callback
 */
export function confirmDialog(title, text, confirmLabel, onConfirm) {
  const titleId = uid("confirm-title");
  const textId = uid("confirm-text");
  const dlg = h("dialog.modal", { attrs: { "aria-labelledby": titleId, "aria-describedby": textId } },
    h("div.modal-head", {}, h("h2", { id: titleId, text: title })),
    h("div.modal-body", {}, h("p", { id: textId, text })),
    h("div.modal-foot", {},
      h("button.btn", { type: "button", text: t("common.cancel"), on: { click: () => dlg.close() } }),
      h("button.btn.primary", { type: "button", text: confirmLabel, on: { click: () => { dlg.close(); onConfirm(); } } })));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}
