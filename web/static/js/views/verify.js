// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// verify.js — the "Verify" view.
//
// Checks an OpenPGP signed security.txt against a public key, exactly as a
// security researcher would: the signature must be cryptographically valid,
// made by the expected key, and nothing may sit outside the signed block.
// The content is validated against RFC 9116 at the same time.

import { api } from "../api.js";
import { formatFingerprint, h, icon, mount, pickTextFile, toast, withBusy } from "../dom.js";
import { formatDate, issueText, onLanguageChange, t, translateDOM } from "../i18n.js";
import { go, on, setDoc, setSigned, store } from "../state.js";
import { codeLines } from "./sign.js";
import { tx } from "./sign-keys.js";

/** Elements and the last result. */
const ui = {};
let lastResult = null;

/**
 * Build the view once.
 * @param {HTMLElement} root the view's <section>
 */
export function init(root) {
  ui.text = h("textarea.textarea.mono.verify-text", { id: "verify-text", attrs: { rows: "14", spellcheck: "false", autocomplete: "off" } });
  ui.text.dataset.i18nPlaceholder = "verify.input.textPh";
  ui.key = h("textarea.textarea.mono.verify-key", { id: "verify-key", attrs: { rows: "14", spellcheck: "false", autocomplete: "off" } });
  ui.key.dataset.i18nPlaceholder = "verify.input.keyPh";

  ui.useSigned = h("button.btn.sm.ghost", { type: "button" }, icon("seal"), tx("span", "verify.input.useSigned"));
  ui.useSigned.addEventListener("click", () => { ui.text.value = store.signed?.text || ""; });
  ui.useKey = h("button.btn.sm.ghost", { type: "button" }, icon("key"), tx("span", "verify.input.useKey"));
  ui.useKey.addEventListener("click", () => { ui.key.value = store.key.publicKey || ""; });

  ui.button = h("button.btn.primary.lg.verify-btn", { type: "button" }, icon("seal", "lg"), tx("span", "verify.run"));
  ui.button.addEventListener("click", () => verify());
  ui.result = h("div.verify-result", { attrs: { "aria-live": "polite" } });

  mount(root,
    h("div.view-head", {},
      h("div.view-head-text", {}, tx("h1", "verify.title"), tx("p.view-lead", "verify.lead"))),
    h("div.verify-inputs", {},
      inputCard("verify-text", "verify.input.text", "verify.input.textHint", "file", ui.text, [ui.useSigned, loadButton(ui.text)]),
      inputCard("verify-key", "verify.input.key", "verify.input.keyHint", "key", ui.key, [ui.useKey, loadButton(ui.key)])),
    h("div.verify-actions", {}, ui.button, tx("p.hint", "verify.privacy")),
    ui.result);

  on("signed", updateButtons);
  on("key", updateButtons);
  onLanguageChange(() => { translateDOM(root); if (lastResult) renderResult(lastResult); });
  translateDOM(root);
  updateButtons();
}

/** Prefill empty inputs with the latest signed file and key. */
export function onShow() {
  if (!ui.text.value && store.signed?.text) ui.text.value = store.signed.text;
  if (!ui.key.value && store.key.publicKey) ui.key.value = store.key.publicKey;
  updateButtons();
}

/** Show the shortcut buttons only when there is something to insert. */
function updateButtons() {
  ui.useSigned.hidden = !store.signed?.text;
  ui.useKey.hidden = !store.key.publicKey;
}

/**
 * A card with a labelled textarea and helper buttons.
 * @param {string} id textarea id
 * @param {string} labelKey i18n label key
 * @param {string} hintKey i18n hint key
 * @param {string} iconName sprite icon
 * @param {HTMLTextAreaElement} area the textarea
 * @param {HTMLElement[]} buttons helper buttons
 */
function inputCard(id, labelKey, hintKey, iconName, area, buttons) {
  return h("section.card.card-pad.stack.verify-card", {},
    h("div.verify-card-head", {},
      h("label.label", { attrs: { for: id } }, icon(iconName), tx("span", labelKey)),
      h("div.row", {}, buttons)),
    area,
    tx("p.hint", hintKey));
}

/** Button that loads a text file into area. */
function loadButton(area) {
  const btn = h("button.btn.sm", { type: "button" }, icon("upload"), tx("span", "verify.input.load"));
  btn.addEventListener("click", async () => {
    try {
      const text = await pickTextFile(".txt,.asc,.gpg,.pgp,.key,text/plain");
      if (text !== null) area.value = text;
    } catch (err) {
      toast(err.message, "error");
    }
  });
  return btn;
}

/** Send both inputs to the backend and show the outcome. */
async function verify() {
  const text = ui.text.value.trim();
  const key = ui.key.value.trim();
  if (!text) return toast(t("verify.errors.noText"), "error");
  if (!key) return toast(t("verify.errors.noKey"), "error");
  await withBusy(ui.button, async () => {
    try {
      const res = await api.post("/api/verify", { text: ui.text.value, publicKey: ui.key.value });
      lastResult = res;
      renderResult(res);
      // Keep the step indicator in sync when the verified text is our own output.
      if (store.signed && store.signed.text.trim() === text) {
        setSigned({ ...store.signed, verification: res.signature });
      }
    } catch (err) {
      lastResult = null;
      mount(ui.result, h("div.callout.error", {}, icon("error"), h("p", { text: err.message })));
    }
  });
}

/** Translate known backend warnings (English) into the active language. */
function warningText(w) {
  if (/after the signature/i.test(w)) return t("verify.warnings.trailing");
  if (/before the signed/i.test(w)) return t("verify.warnings.leading");
  return w;
}

/**
 * Render the verification banner, warnings, RFC findings and actions.
 * @param {object} res parseResponse from /api/verify
 */
function renderResult(res) {
  const sig = res.signature || {};
  const signer = sig.signer || {};
  const ok = Boolean(sig.valid);

  const kv = h("dl.kv", {});
  const add = (key, value, mono = false) => { if (value) kv.append(h("dt", { text: t(key) }), h(mono ? "dd.mono" : "dd", { text: value })); };
  add("verify.result.signer", (signer.userIds || []).join(", "));
  add("verify.result.fingerprint", signer.fingerprint ? formatFingerprint(signer.fingerprint) : "", true);
  add("verify.result.keyId", sig.signerKeyId, true);
  add("verify.result.signedAt", sig.signedAt ? formatDate(sig.signedAt, true) : "");
  add("verify.result.hash", sig.hash);

  const banner = h(`div.verify-banner.${ok ? "ok" : "error"}`, {},
    h("div.verify-banner-icon", { attrs: { "aria-hidden": "true" } }, icon(ok ? "seal" : "error", "xl")),
    h("div.stack.verify-banner-body", {},
      h("h2", { text: t(ok ? "verify.result.valid" : "verify.result.invalid") }),
      h("p", { text: ok ? t("verify.result.validText") : explain(sig) }),
      kv));

  const warnings = (sig.warnings || []).map((w) => h("div.callout.error", {}, icon("alert"), h("p", { text: warningText(w) })));

  const issues = res.issues || [];
  const findings = h("section.card.card-pad.stack", {},
    h("div.verify-findings-head", {},
      h("h2", { text: t("verify.findings.title") }),
      h("button.btn.sm", { type: "button", on: { click: () => openInEditor(res) } }, icon("code"), t("common.openInEditor"))),
    issues.length === 0
      ? h("div.callout.ok", {}, icon("check"), h("p", { text: t("verify.findings.none") }))
      : h("ul.findings", {}, issues.map(findingItem)),
    h("details.verify-content", {},
      h("summary", { text: t("verify.findings.content") }),
      h("div.signed-doc", {}, codeLines(ui.text.value))));

  mount(ui.result, h("div.stack", {}, banner, ...warnings, findings));
}

/** Explain a failed verification in plain words. */
function explain(sig) {
  if (!sig.error) return t("verify.result.invalidText");
  if (/not in the supplied key ring/i.test(sig.error)) return t("verify.reasons.unknownKey", { keyId: sig.signerKeyId || "?" });
  if (/modified after signing/i.test(sig.error)) return t("verify.reasons.modified");
  if (/expired/i.test(sig.error)) return t("verify.reasons.expired");
  return sig.error;
}

/** One RFC finding as a list item. */
function findingItem(issue) {
  const sevIcon = { error: "error", warning: "alert", info: "info" }[issue.severity] || "info";
  return h(`li.finding.${issue.severity}`, {},
    h(`span.badge.${issue.severity === "warning" ? "warn" : issue.severity}`, {}, icon(sevIcon), t(`verify.severity.${issue.severity}`)),
    h("span.finding-text", {},
      issue.line ? h("span.finding-line", { text: t("verify.findings.line", { line: issue.line }) }) : null,
      issueText(issue)),
    issue.reference ? h("span.ref", { text: issue.reference }) : null);
}

/** Replace the editor document with the verified content. */
function openInEditor(res) {
  setDoc(res.document, { source: "verify" });
  toast(t("verify.loaded"), "success");
  go("editor");
}
