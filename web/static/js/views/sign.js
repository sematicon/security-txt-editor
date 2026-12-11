// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// sign.js — the "Sign" view.
//
// Layout: key panel (create / import a key, see sign-keys.js) on the left,
// signing panel on the right. The signing panel shows whether the document
// is ready, asks for the key passphrase and produces an OpenPGP cleartext
// signature (RFC 9116 §2.3) via the local API. The signed result is shown
// as a sealed document that can be copied, downloaded or verified.
//
// Security: the passphrase lives only in the input element and in the
// request body; it is cleared after every signing attempt and never stored.

import { ApiError, api } from "../api.js";
import { copyText, downloadText, formatFingerprint, h, icon, mount, toast, withBusy } from "../dom.js";
import { formatDate, onLanguageChange, t, translateDOM } from "../i18n.js";
import {
  countField, go, issueCounts, on, setKey, setSigned, signedIsCurrent, store, toWire, validateNow,
} from "../state.js";
import { buildKeyPanel, passwordInput, takeSessionPassphrase, tx } from "./sign-keys.js";

/** Elements that are re-rendered when state changes. */
const ui = {};

/**
 * Build the view once.
 * @param {HTMLElement} root the view's <section>
 */
export function init(root) {
  const keyPanel = buildKeyPanel();

  ui.status = h("div.stack.sign-status");
  ui.keyState = h("div.sign-keystate");
  ui.output = h("div.sign-output");
  ui.passError = h("p.form-error", { attrs: { role: "alert" }, hidden: true });

  const pass = passwordInput("sign-pass", "current-password");
  ui.pass = pass.input;
  ui.pass.addEventListener("keydown", (e) => { if (e.key === "Enter") sign(); });

  ui.signBtn = h("button.btn.primary.lg.block.sign-btn", { type: "button" }, icon("seal", "lg"), tx("span", "sign.panel.sign"));
  ui.signBtn.addEventListener("click", () => sign());

  ui.passRow = h("div.field", {},
    h("label.label", { attrs: { for: "sign-pass" } }, tx("span", "sign.panel.passphrase")),
    pass.group,
    tx("p.hint", "sign.panel.passphraseHint"),
    ui.passError);

  const panel = h("section.card.sign-panel", { attrs: { "aria-labelledby": "sign-panel-title" } },
    h("div.card-head", {}, h("h2", { id: "sign-panel-title" }, icon("seal"), tx("span", "sign.panel.title"))),
    h("div.card-body.stack", {},
      tx("p.hint", "sign.panel.intro"),
      ui.status,
      ui.keyState,
      ui.passRow,
      ui.signBtn));

  mount(root,
    h("div.view-head", {},
      h("div.view-head-text", {}, tx("h1", "sign.title"), tx("p.view-lead", "sign.lead"))),
    h("div.sign-layout", {}, keyPanel.el, h("div.stack.sign-right", {}, panel, ui.output)));

  on("key", renderAll);
  on("signed", renderAll);
  on("validated", renderAll);
  onLanguageChange(() => { translateDOM(root); renderAll(); });
  translateDOM(root);
  renderAll();
}

/** Called each time the view becomes visible. */
export function onShow() {
  const p = takeSessionPassphrase();
  if (p && !ui.pass.value) ui.pass.value = p;
  renderAll();
}

/** Re-render all dynamic parts. */
function renderAll() {
  renderStatus();
  renderKeyState();
  renderOutput();
  const c = issueCounts();
  ui.signBtn.disabled = !store.key.privateKey || !store.text || c.error > 0;
  ui.passRow.hidden = !store.key.privateKey;
}

/** Document readiness: errors block signing, warnings are shown. */
function renderStatus() {
  const c = issueCounts();
  const nodes = [];
  const toEditor = () => h("button.btn.sm", { type: "button", on: { click: () => go("editor") } }, icon("right"), t("sign.status.toEditor"));
  if (!store.text) {
    nodes.push(callout("info", "info", t("sign.status.empty"), toEditor()));
  } else if (c.error > 0) {
    nodes.push(callout("error", "error", t("sign.status.errors", { count: c.error }), toEditor()));
  } else if (c.warning > 0) {
    nodes.push(callout("ok", "check", t("sign.status.readyWarnings", { count: c.warning })));
  } else {
    nodes.push(callout("ok", "check", t("sign.status.ready")));
  }
  if (store.text && countField("Canonical") === 0) {
    nodes.push(callout("warn", "alert", t("sign.status.canonical"), toEditor()));
  }
  mount(ui.status, nodes);
}

/** Which key will be used, or what is missing. */
function renderKeyState() {
  const { info, privateKey } = store.key;
  if (!info) {
    mount(ui.keyState, callout("info", "key", t("sign.panel.noKey")));
  } else if (!privateKey) {
    mount(ui.keyState, callout("warn", "eye", t("sign.panel.publicOnly")));
  } else {
    mount(ui.keyState, h("div.sign-using", {},
      icon("key"),
      h("div", {},
        h("strong", { text: t("sign.panel.usingKey") }),
        h("p", { text: (info.userIds || [])[0] || info.keyId }),
        h("p.mono-sm", { text: formatFingerprint(info.fingerprint) }))));
  }
}

/**
 * A callout box.
 * @param {string} kind ok | warn | error | info
 * @param {string} iconName sprite icon
 * @param {string} text message
 * @param {HTMLElement} [action] optional button
 */
function callout(kind, iconName, text, action) {
  return h(`div.callout.${kind}`, {}, icon(iconName), h("div.callout-text", {}, h("p", { text }), action || null));
}

/** Validate, then sign the current document with the active key. */
async function sign() {
  if (ui.signBtn.disabled) return;
  ui.passError.hidden = true;
  const passphrase = ui.pass.value;
  if (!passphrase) {
    ui.passError.textContent = t("sign.errors.noPassphrase");
    ui.passError.hidden = false;
    ui.pass.focus();
    return;
  }
  await withBusy(ui.signBtn, async () => {
    await validateNow();
    if (issueCounts().error > 0) {
      toast(t("sign.status.errors", { count: issueCounts().error }), "error");
      return;
    }
    try {
      const res = await api.post("/api/sign", {
        document: toWire(store.doc),
        privateKey: store.key.privateKey,
        passphrase,
      });
      ui.pass.value = "";
      if (!store.key.publicKey && res.publicKey) setKey({ ...store.key, publicKey: res.publicKey });
      setSigned({
        text: res.signed,
        sourceText: store.text,
        verification: res.verification,
        signer: res.signer,
        publicKey: res.publicKey,
        at: new Date().toISOString(),
      });
      toast(t("sign.output.signedToast"), "success");
      ui.output.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      const wrong = err instanceof ApiError && err.status === 401;
      ui.passError.textContent = wrong ? t("sign.errors.passphrase") : err.message;
      ui.passError.hidden = false;
      if (wrong) {
        ui.pass.select();
        ui.pass.focus();
      }
    }
  });
}

/** Render the signed document (or an empty state). */
function renderOutput() {
  const s = store.signed;
  if (!s) {
    mount(ui.output, h("div.card.empty.sign-empty", {},
      icon("seal"), h("strong", { text: t("sign.output.empty") }), h("p", { text: t("sign.output.emptyHint") })));
    return;
  }
  const v = s.verification || {};
  const signer = v.signer || s.signer || {};
  const current = signedIsCurrent();

  const seal = h(`div.seal-banner${v.valid ? "" : ".invalid"}`, {},
    h("div.seal-mark", { attrs: { "aria-hidden": "true" } }, icon(v.valid ? "seal" : "error", "xl")),
    h("div.seal-text", {},
      h("strong.seal-title", { text: t(v.valid ? "sign.output.sealValid" : "sign.output.sealInvalid") }),
      h("dl.kv.seal-kv", {},
        h("dt", { text: t("sign.output.signedBy") }), h("dd", { text: (signer.userIds || [])[0] || "—" }),
        h("dt", { text: t("sign.key.fingerprint") }), h("dd.mono", { text: formatFingerprint(signer.fingerprint || "") }),
        h("dt", { text: t("sign.output.signedAt") }), h("dd", { text: formatDate(v.signedAt || s.at, true) }),
        h("dt", { text: t("sign.output.hash") }), h("dd", { text: v.hash || "SHA512" }))));

  const outdated = current ? null : h("div.callout.warn", {}, icon("alert"),
    h("div.callout-text", {}, h("p", { text: t("sign.output.outdated") }),
      h("button.btn.sm.primary", { type: "button", on: { click: () => { ui.pass.focus(); ui.pass.scrollIntoView({ block: "center" }); } } },
        icon("refresh"), t("sign.output.resign"))));

  const doc = h("div.signed-doc", {},
    h("div.signed-doc-bar", {},
      h("span.signed-doc-name", {}, icon("file"), "security.txt"),
      h("div.row", {},
        h("button.btn.sm.ghost", { type: "button", on: { click: () => copyText(s.text, t("common.copied")) } }, icon("copy"), t("sign.output.copy")),
        h("button.btn.sm", { type: "button", on: { click: () => downloadText("security.txt", s.text) } }, icon("download"), t("sign.output.download")))),
    codeLines(s.text));

  mount(ui.output, h("section.card.card-pad.stack.sign-result", { attrs: { "aria-label": t("sign.output.title") } },
    h("h2", { text: t("sign.output.title") }),
    seal,
    outdated,
    doc,
    h("div.row.sign-next", {},
      h("button.btn", { type: "button", on: { click: () => go("verify") } }, icon("check"), t("sign.output.toVerify")),
      h("button.btn.dark", { type: "button", on: { click: () => go("publish") } }, icon("server"), t("sign.output.toPublish")))));
}

/**
 * Render text as numbered, highlighted lines. PGP armour lines get the
 * "pgp" style, comments the "comment" style and fields name/value styles.
 * @param {string} text signed security.txt
 * @returns {HTMLElement}
 */
export function codeLines(text) {
  const box = h("div.code-lines", { attrs: { role: "region", tabindex: "0" } });
  let inSig = false;
  text.replace(/\n$/, "").split("\n").forEach((line, i) => {
    const content = h("span.code-text");
    if (line.startsWith("-----BEGIN PGP SIGNATURE")) inSig = true;
    if (inSig || line.startsWith("-----") || /^Hash:/.test(line)) {
      content.append(h("span.tok-pgp", { text: line }));
    } else if (line.startsWith("#")) {
      content.append(h("span.tok-comment", { text: line }));
    } else if (/^[^\s:#][^:]*:/.test(line)) {
      const at = line.indexOf(":");
      content.append(h("span.tok-name", { text: line.slice(0, at + 1) }), h("span.tok-value", { text: line.slice(at + 1) }));
    } else {
      content.append(line || "​");
    }
    if (line.startsWith("-----END PGP SIGNATURE")) inSig = false;
    box.append(h("div.code-line", {}, h("span.code-ln", { text: String(i + 1), attrs: { "aria-hidden": "true" } }), content));
  });
  return box;
}
