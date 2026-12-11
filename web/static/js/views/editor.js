// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// views/editor.js: the form based security.txt editor (step 1).
//
// The form shows one compact card per field: name, a one-line explanation
// and the input. Everything else (reordering, comments, availability
// checks) sits in a per-card menu so the default view stays calm. The live
// document panel (preview.js) is on the right. Every change goes through
// state.updateDoc so that undo/redo, validation and draft saving work
// uniformly.

import { $, $$, append, h, icon, mount, toast } from "../dom.js";
import { issueText, onLanguageChange, t, translateDOM } from "../i18n.js";
import { openFieldHelp } from "../help.js";
import { canRedo, canUndo, countField, loadDraft, on, redo, setDoc, specFor, store, undo, updateDoc, updateDocTyping } from "../state.js";
import { TEMPLATES, defaultValue, fileHeader, suggestedComment } from "../templates.js";
import { valueEditor } from "../widgets.js";
import { initPreview } from "./preview.js";
import { checkLinks, enableDrop, loadFromUrl, openFile } from "./editor-io.js";
import { linkBadge } from "../links.js";

/** Fields whose values point at resources that can be checked online. */
const LINKABLE = new Set(["Contact", "Encryption", "Acknowledgments", "Canonical", "Policy", "Hiring", "CSAF"]);

let root;
let cardList;
let addMenu;
let headerBlock;
let footerBlock;
let undoBtn;
let redoBtn;

/** Build the view once. */
export function init(el) {
  root = el;
  headerBlock = commentBlock("header");
  footerBlock = commentBlock("footer");
  mount(root,
    h("div.view-head", {},
      h("div.view-head-text", {},
        h("h1", { dataset: { i18n: "editor.title" } }),
        h("p.view-lead", { dataset: { i18n: "editor.lead" } })),
      toolbar()),
    h("div.editor-layout", {},
      h("div.editor-form", {},
        headerBlock.el,
        (cardList = h("div.field-list", { attrs: { "aria-live": "off" } })),
        (addMenu = h("div.add-field")),
        footerBlock.el),
      h("div.editor-doc", {})));

  initPreview($(".editor-doc", root));
  translateDOM(root);
  closeMenusOnOutsideClick();

  on("doc", ({ source }) => {
    // While typing, the inputs are already up to date and a re-render would
    // steal the focus.
    if (source !== "form") renderCards();
    renderAddMenu();
    headerBlock.sync(source);
    footerBlock.sync(source);
    updateHistoryButtons();
  });
  on("validated", renderIssues);
  on("links", renderIssues);
  on("key", () => { if (store.doc.fields.some((f) => /^encryption$/i.test(f.name))) renderCards(); });
  enableDrop(root);
  root.dataset.dropHint = t("editor.drop");
  onLanguageChange(() => {
    root.dataset.dropHint = t("editor.drop");
    translateDOM(root);
    renderCards();
    renderAddMenu();
    headerBlock.sync();
    footerBlock.sync();
  });

  // Subscribe first, so the initial "doc" event renders the form.
  const draft = loadDraft();
  setDoc(draft && draft.fields.length ? draft : TEMPLATES[1].build(), { record: false, source: "init" });
}

/** Called whenever the view becomes visible. */
export function onShow() {
  updateHistoryButtons();
}

/* Toolbar */

/**
 * A dropdown built on <details>. Items are [{ icon, label, hint?, run }]
 * or null for a separator.
 */
function menu(summary, items, cls = "") {
  const details = h(`details.menu${cls}`, {});
  const close = () => { details.open = false; };
  details.append(summary, h("div.menu-list", { attrs: { role: "menu" } },
    items.map((it) => (it
      ? h("button.menu-item", {
        type: "button", disabled: Boolean(it.disabled), attrs: { role: "menuitem" },
        on: { click: (e) => { close(); it.run(e); } },
      },
      it.icon ? icon(it.icon) : null,
      h("span.menu-text", {}, h("strong", { text: it.label }), it.hint ? h("span", { text: it.hint }) : null))
      : h("hr.menu-sep")))));
  return details;
}

/** Close open menus when clicking elsewhere or pressing Escape. */
function closeMenusOnOutsideClick() {
  const closeAll = (except) => {
    for (const d of $$("details.menu[open]")) if (d !== except) d.open = false;
  };
  document.addEventListener("click", (e) => closeAll(e.target.closest?.("details.menu")));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAll(null); });
}

function toolbar() {
  undoBtn = h("button.icon-btn", { type: "button", on: { click: undo }, dataset: { i18nTitle: "editor.toolbar.undo", i18nAriaLabel: "editor.toolbar.undo" } }, icon("undo"));
  redoBtn = h("button.icon-btn", { type: "button", on: { click: redo }, dataset: { i18nTitle: "editor.toolbar.redo", i18nAriaLabel: "editor.toolbar.redo" } }, icon("redo"));
  const bar = h("div.view-actions");

  const render = () => {
    const openMenu = menu(
      h("summary.btn", {}, icon("upload"), t("editor.toolbar.openMenu"), icon("down", "sm")),
      [
        { icon: "file", label: t("editor.toolbar.open"), run: openFile },
        { icon: "globe", label: t("editor.toolbar.loadUrl"), run: loadFromUrl },
        null,
        ...TEMPLATES.map((tpl) => ({
          icon: "template",
          label: t(`editor.templates.${tpl.id}.title`),
          hint: t(`editor.templates.${tpl.id}.desc`),
          run: () => { setDoc(tpl.build(), { source: "template" }); toast(t("editor.toast.template"), "success"); },
        })),
      ]);
    const moreMenu = menu(
      h("summary.icon-btn", { title: t("editor.toolbar.more"), attrs: { "aria-label": t("editor.toolbar.more") } }, icon("more")),
      [
        { icon: "link", label: t("editor.toolbar.checkLinks"), hint: t("editor.toolbar.checkLinksHint"), run: () => checkLinks(null) },
        { icon: "file", label: t("editor.header.insert"), hint: t("editor.header.insertHint"), run: insertHeader },
        { icon: "comment", label: t("editor.header.commentAll"), hint: t("editor.header.commentAllHint"), run: commentAllFields },
      ], ".align-end");
    mount(bar,
      h("div.history-btns", {}, undoBtn, redoBtn),
      openMenu,
      moreMenu);
  };
  render();
  onLanguageChange(render);
  return bar;
}

function updateHistoryButtons() {
  undoBtn.disabled = !canUndo();
  redoBtn.disabled = !canRedo();
}

/* Header and footer comments */

/**
 * A collapsed block for the header or footer comment. The summary line
 * shows how many lines there are; the textarea appears when opened.
 */
function commentBlock(which) {
  const id = `comment-${which}`;
  const input = h("textarea.textarea.comment-input", {
    id, attrs: { rows: 2, spellcheck: "true" },
    dataset: { i18nPlaceholder: `editor.${which}.placeholder` },
  });
  const count = h("span.comment-count");
  const el = h(`details.comment-block.${which}`, {},
    h("summary", {},
      icon("comment"),
      h("span.comment-title", { dataset: { i18n: `editor.${which}.label` } }),
      count,
      icon("down", "sm")),
    h("div.comment-body", {},
      h("div.comment-box", {}, h("span.hash", { text: "#", attrs: { "aria-hidden": "true" } }), input),
      h("p.hint", { dataset: { i18n: `editor.${which}.hint` } })));

  input.addEventListener("input", () => {
    const lines = input.value === "" ? [] : input.value.split("\n").map((l) => l.replace(/^#\s?/, ""));
    updateDocTyping((doc) => { doc[which] = lines; }, id);
    autoGrow(input);
  });
  el.addEventListener("toggle", () => { if (el.open) autoGrow(input); });

  const sync = (source) => {
    const lines = store.doc[which];
    if (source !== id) input.value = lines.join("\n");
    count.textContent = lines.length ? t("editor.comments.lines", { count: lines.length }) : t("editor.comments.none");
    if (el.open) autoGrow(input);
  };
  return { el, sync };
}

/** Size a textarea to its content. */
function autoGrow(el) {
  el.style.height = "auto";
  el.style.height = `${el.scrollHeight + 2}px`;
}

/** Best guess of the site's domain: Canonical host, else the mail domain. */
function guessDomain() {
  const fields = store.doc.fields;
  const canon = fields.find((f) => /^canonical$/i.test(f.name))?.value.match(/^https?:\/\/([^/:]+)/i);
  if (canon) return canon[1];
  const mail = fields.find((f) => /^contact$/i.test(f.name) && /^mailto:/i.test(f.value))?.value.match(/@([^?>\s]+)/);
  return mail ? mail[1] : "example.com";
}

/** Replace the header with the descriptive standard header (undoable). */
function insertHeader() {
  updateDoc((doc) => { doc.header = fileHeader("full", guessDomain()); }, { source: "template" });
  headerBlock.el.open = true;
  toast(t("editor.header.inserted"), "success");
}

/** Give every field without a comment its suggested RFC comment (undoable). */
function commentAllFields() {
  let n = 0;
  updateDoc((doc) => {
    doc.fields.forEach((f, i) => {
      const prev = doc.fields[i - 1];
      const sameAsPrev = prev && prev.name.toLowerCase() === f.name.toLowerCase();
      const c = suggestedComment(specFor(f.name)?.name || f.name);
      if (!f.comments.length && c && !sameAsPrev) { f.comments = [c]; n += 1; }
    });
  }, { source: "template" });
  toast(t("editor.header.commented", { count: n }), "success");
}

/* Field cards */

/** Re-render all field cards from the store. */
function renderCards() {
  const focusedId = document.activeElement?.closest?.(".field-card")?.dataset.fieldId;
  mount(cardList, store.doc.fields.map((f, i) => fieldCard(f, i)));
  if (!store.doc.fields.length) {
    cardList.append(h("div.empty", {}, icon("file"), h("p", { text: t("editor.emptyFields") })));
  }
  renderIssues();
  if (focusedId) $(`.field-card[data-field-id="${CSS.escape(focusedId)}"] .field-tools summary`, cardList)?.focus();
}

/** Commit a new value for the field with id (typing coalesces undo steps). */
function setValue(id, value, typing) {
  const mutate = (doc) => { const f = doc.fields.find((x) => x.id === id); if (f) f.value = value; };
  if (typing) updateDocTyping(mutate, "form");
  else updateDoc(mutate, { source: "form" });
}

/** Mutate the field with id (undoable). */
function updateField(id, fn, source) {
  updateDoc((doc) => { const f = doc.fields.find((x) => x.id === id); if (f) fn(f); }, { source });
}

/** Build one field card. */
function fieldCard(field, index) {
  const spec = specFor(field.name);
  const total = store.doc.fields.length;
  const card = h("article.card.field-card", { dataset: { fieldId: field.id, index: String(index) } });
  const hasComment = field.comments.length > 0;

  const tools = menu(
    h("summary.icon-btn", { title: t("editor.card.more"), attrs: { "aria-label": t("editor.card.more") } }, icon("more")),
    [
      { icon: "comment", label: t(hasComment ? "editor.card.removeComment" : "editor.card.addComment"), run: () => toggleComment(field) },
      LINKABLE.has(spec?.name) ? { icon: "globe", label: t("editor.card.checkLink"), run: () => checkLinks(null, index) } : false,
      spec?.repeatable !== false ? { icon: "copy", label: t("editor.card.duplicate"), run: () => duplicate(index) } : false,
      { icon: "up", label: t("editor.card.up"), disabled: index === 0, run: () => move(index, -1) },
      { icon: "down", label: t("editor.card.down"), disabled: index === total - 1, run: () => move(index, 1) },
      null,
      { icon: "trash", label: t("editor.card.remove"), run: () => remove(index) },
    ].filter((it) => it !== false),
    ".align-end.field-tools");

  append(card, [
    h("header.field-head", {},
      h("div.field-title", {},
        spec ? h("h3.field-name", { text: spec.name }) : customName(field),
        spec?.required ? h("span.badge.required", { text: t("common.required") }) : null),
      h("div.card-actions", {},
        h("button.icon-btn", {
          type: "button", title: t("editor.card.help"), attrs: { "aria-label": t("editor.card.help") },
          on: { click: () => openFieldHelp(field.name) },
        }, icon("help")),
        tools)),
    repeatsPrevious(index) ? null : h("p.field-summary", { text: spec ? t(`fields.${spec.name}.summary`) : t("editor.custom.summary") }),
    // The widget edits its own copy; the document changes only through
    // setValue, so the undo history records the state before each edit.
    valueEditor({ ...field }, spec, (value, typing) => setValue(field.id, value, typing)),
    hasComment ? commentEditor(field) : null,
    h("ul.field-issues", { attrs: { "aria-live": "polite" } }),
  ]);
  return card;
}

/** True when the field directly follows another one of the same name. */
function repeatsPrevious(index) {
  const prev = store.doc.fields[index - 1];
  return Boolean(prev && prev.name.toLowerCase() === store.doc.fields[index].name.toLowerCase());
}

/** Name input for an extension (unregistered) field. */
function customName(field) {
  const input = h("input.input.custom-name", {
    value: field.name,
    placeholder: t("editor.custom.namePlaceholder"),
    attrs: { "aria-label": t("editor.custom.nameLabel"), spellcheck: "false" },
  });
  input.addEventListener("input", () => {
    const name = input.value.replace(/[:\s]/g, "");
    updateDocTyping((doc) => { const f = doc.fields.find((x) => x.id === field.id); if (f) f.name = name; }, "form");
  });
  // Turning a custom field into a registered one switches to its widget.
  input.addEventListener("change", () => { if (specFor(input.value)) renderCards(); });
  return input;
}

/** Add the suggested comment, or remove the existing one. */
function toggleComment(field) {
  if (field.comments.length) {
    updateField(field.id, (f) => { f.comments = []; }, "comment");
    return;
  }
  const suggestion = suggestedComment(specFor(field.name)?.name || field.name);
  updateField(field.id, (f) => { f.comments = [suggestion || ""]; }, "comment");
  $(`.field-card[data-field-id="${CSS.escape(field.id)}"] .field-comment textarea`, cardList)?.focus();
}

/** Comment lines written as "# …" above the field in the file. */
function commentEditor(field) {
  const id = `c-${field.id}`;
  const input = h("textarea.textarea.comment-input", {
    id, value: field.comments.join("\n"),
    placeholder: t("editor.card.commentPlaceholder"),
    attrs: { rows: Math.max(1, field.comments.length), "aria-label": t("editor.card.comment") },
  });
  input.addEventListener("input", () => {
    input.rows = Math.max(1, input.value.split("\n").length);
    const lines = input.value === "" ? [] : input.value.split("\n").map((l) => l.replace(/^#\s?/, ""));
    updateDocTyping((doc) => { const f = doc.fields.find((x) => x.id === field.id); if (f) f.comments = lines; }, "form");
  });
  return h("div.field-comment", {},
    h("div.comment-box", {}, h("span.hash", { text: "#", attrs: { "aria-hidden": "true" } }), input));
}

/* Card actions */

function move(index, delta) {
  const target = index + delta;
  updateDoc((doc) => {
    const [f] = doc.fields.splice(index, 1);
    doc.fields.splice(target, 0, f);
  }, { source: "move" });
  $$(".field-card", cardList)[target]?.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function duplicate(index) {
  updateDoc((doc) => {
    const f = doc.fields[index];
    doc.fields.splice(index + 1, 0, { name: f.name, value: "", comments: [] });
  }, { source: "duplicate" });
  focusField(index + 1);
}

function remove(index) {
  const name = store.doc.fields[index].name || t("editor.custom.badge");
  updateDoc((doc) => { doc.fields.splice(index, 1); }, { source: "remove" });
  toast(t("editor.toast.removed", { name }), "info");
}

/** Add a field; registered fields are inserted after the last of their kind. */
function addField(spec) {
  const name = spec ? spec.name : "";
  let newIndex = 0;
  updateDoc((doc) => {
    const field = { name, value: defaultValue(spec), comments: [] };
    let at = doc.fields.length;
    for (let i = doc.fields.length - 1; i >= 0; i--) {
      if (spec && doc.fields[i].name.toLowerCase() === name.toLowerCase()) { at = i + 1; break; }
    }
    doc.fields.splice(at, 0, field);
    newIndex = at;
  }, { source: "add" });
  focusField(newIndex);
}

/* Add-field menu */

/** One "Add field" button listing the fields that can still be added. */
function renderAddMenu() {
  const chip = (label, title, required, run) => h("button.chip.add-chip", {
    type: "button",
    class: required ? "required" : "",
    attrs: { title },
    on: { click: run },
  }, icon("plus", "sm"), label);
  const chips = (store.meta?.fields || [])
    .filter((spec) => spec.repeatable || countField(spec.name) === 0)
    .map((spec) => chip(spec.name, t(`fields.${spec.name}.short`), spec.required && countField(spec.name) === 0, () => addField(spec)));
  chips.push(chip(t("editor.custom.badge"), t("editor.custom.short"), false, () => addField(null)));
  mount(addMenu,
    h("span.add-label", { text: t("editor.palette.button") }),
    h("div.add-chips", {}, chips));
}

/* Issues */

/** Show each issue under the card it belongs to. */
function renderIssues() {
  const cards = $$(".field-card", cardList);
  for (const card of cards) {
    card.classList.remove("has-error", "has-warning");
    card.querySelector(".field-issues").replaceChildren();
  }
  // Link check results stay visible while the field keeps the checked URL.
  for (const link of store.links || []) {
    const card = cards[link.index];
    const field = store.doc.fields[link.index];
    if (!card || !field || field.value.trim() !== link.url) continue;
    card.querySelector(".field-issues").append(h("li.link", {}, linkBadge(link)));
  }
  for (const issue of store.issues) {
    if (issue.index < 0 || issue.severity === "info") continue;
    const card = cards[issue.index];
    if (!card) continue;
    card.classList.add(issue.severity === "error" ? "has-error" : "has-warning");
    card.querySelector(".field-issues").append(h(`li.${issue.severity}`, {},
      icon(issue.severity === "error" ? "error" : "alert"), h("span", { text: issueText(issue) })));
  }
}

/** Scroll to and focus the card of field index i. */
export function focusField(i) {
  const card = $$(".field-card", cardList)[i];
  if (!card) return;
  card.scrollIntoView({ block: "center", behavior: "smooth" });
  card.classList.remove("flash");
  void card.offsetWidth; // restart the CSS animation
  card.classList.add("flash");
  card.querySelector("input:not([type=date]):not([type=time]), textarea")?.focus({ preventScroll: true });
}
