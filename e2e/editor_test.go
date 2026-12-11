// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// cardJS returns JavaScript selecting the nth card of the named field.
func cardJS(name string, nth int) string {
	return fmt.Sprintf(`[...document.querySelectorAll(".field-card")].filter(c => c.querySelector(".field-name")?.textContent === %s)[%d]`, q(name), nth)
}

// doc returns the generated security.txt as shown in the source view.
func (p *Page) doc() string {
	p.t.Helper()
	return p.str(`document.querySelector(".doc-sheet").innerText`)
}

// waitDoc waits until the rendered document contains want.
func (p *Page) waitDoc(want string) {
	p.t.Helper()
	p.wait(fmt.Sprintf(`document.querySelector(".doc-sheet").innerText.includes(%s)`, q(want)), "document containing "+want)
}

// waitNoDoc waits until the rendered document no longer contains s.
func (p *Page) waitNoDoc(s string) {
	p.t.Helper()
	p.wait(fmt.Sprintf(`!document.querySelector(".doc-sheet").innerText.includes(%s)`, q(s)), "document without "+s)
}

// count returns how many cards of a field exist.
func (p *Page) count(name string) int {
	p.t.Helper()
	var n int
	p.js(fmt.Sprintf(`[...document.querySelectorAll(".field-card")].filter(c => c.querySelector(".field-name")?.textContent === %s).length`, q(name)), &n)
	return n
}

// cardAction opens the ⋯ menu of a field card and picks an item.
func (p *Page) cardAction(name string, nth int, item string) {
	p.t.Helper()
	p.js(fmt.Sprintf(`(() => { const c = %s; c.setAttribute("data-e2e", "card"); return true })()`, cardJS(name, nth)), nil)
	defer p.js(`document.querySelector("[data-e2e=card]")?.removeAttribute("data-e2e"); true`, nil)
	p.click(`[data-e2e=card] .field-tools > summary`)
	p.press(`[data-e2e=card] .field-tools[open]`, item)
}

// setCard types into the main input of a field card.
func (p *Page) setCard(name string, nth int, value string) {
	p.t.Helper()
	p.js(fmt.Sprintf(`(() => { const c = %s; c.setAttribute("data-e2e", "card"); return true })()`, cardJS(name, nth)), nil)
	p.set(`[data-e2e=card] .value-editor input:not([type=date]):not([type=time]), [data-e2e=card] .value-editor textarea`, value)
	p.js(`document.querySelector("[data-e2e=card]")?.removeAttribute("data-e2e"); true`, nil)
}

func TestEditorTemplates(t *testing.T) {
	p := open(t, Options{})
	for _, tc := range []struct{ name, want, absent string }{
		{"Start blank", "Contact:", "Policy:"},
		{"Minimal", "Contact:", "Policy:"},
		{"Complete", "Hiring:", ""},
		{"Recommended", "Policy:", ""},
	} {
		p.menu("#view-editor", "Open", tc.name)
		if tc.absent != "" {
			p.waitNoDoc(tc.absent)
		}
		if tc.want != "" {
			p.waitDoc(tc.want)
		}
		got := p.doc()
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("template %s: document lacks %q:\n%s", tc.name, tc.want, got)
		}
		if tc.absent != "" && strings.Contains(got, tc.absent) {
			t.Errorf("template %s: document unexpectedly has %q", tc.name, tc.absent)
		}
	}
}

func TestEditorUndoRedo(t *testing.T) {
	p := open(t, Options{})
	if !p.bool(`document.querySelector(".history-btns button").disabled`) {
		t.Error("undo is enabled before any change")
	}
	p.setCard("Contact", 0, "mailto:undo@example.org")
	p.waitDoc("undo@example.org")
	p.press("#view-editor .history-btns", "Undo (Ctrl+Z)")
	p.waitNoDoc("undo@example.org")
	p.waitDoc("security@example.com")
	p.press("#view-editor .history-btns", "Redo (Ctrl+Y)")
	p.waitDoc("undo@example.org")

	// Keyboard shortcuts outside text fields.
	p.js(`document.activeElement?.blur(); true`, nil)
	p.key("z", true)
	p.waitNoDoc("undo@example.org")
	p.key("y", true)
	p.waitDoc("undo@example.org")

	// Removing a field is undoable as well.
	p.cardAction("Policy", 0, "Remove field")
	p.waitNoDoc("Policy:")
	p.press("#view-editor .history-btns", "Undo (Ctrl+Z)")
	p.waitDoc("Policy:")
}

func TestEditorCardMenu(t *testing.T) {
	p := open(t, Options{})
	policies := p.count("Policy")

	p.cardAction("Policy", 0, "Add another field of this type")
	if p.count("Policy") != policies+1 {
		t.Fatalf("duplicate: want %d Policy cards, have %d", policies+1, p.count("Policy"))
	}
	p.setCard("Policy", policies, "https://example.com/second-policy")

	p.cardAction("Policy", policies, "Move up")
	p.cardAction("Policy", policies-1, "Move down")

	p.cardAction("Policy", 0, "Remove comment")
	p.waitNoDoc("Our security policy")
	p.cardAction("Policy", 0, "Add comment")
	p.wait(`document.activeElement?.classList.contains("comment-input")`, "comment field focused")
	p.set(`.field-comment textarea:focus`, "Our disclosure rules")
	p.waitDoc("# Our disclosure rules")

	p.waitDoc("second-policy")
	p.cardAction("Policy", policies, "Remove field")
	p.expectToast("removed")
	p.waitNoDoc("second-policy")
	if p.count("Policy") != policies {
		t.Errorf("remove field: have %d Policy cards, want %d", p.count("Policy"), policies)
	}

	// The help button opens the help drawer on this field.
	p.js(fmt.Sprintf(`(() => { %s.querySelector("[aria-label='Explain this field']").click(); return true })()`, cardJS("Policy", 0)), nil)
	p.wait(`document.querySelector("#help-drawer").getAttribute("aria-hidden") === "false"`, "help drawer")
	if !strings.Contains(p.text("#help-drawer"), "Policy") {
		t.Errorf("help drawer does not explain Policy: %s", p.text("#help-drawer"))
	}
	p.click("#help-close")
}

func TestEditorAddFields(t *testing.T) {
	p := open(t, Options{})
	p.menu("#view-editor", "Open", "Start blank")
	p.waitNoDoc("Policy:")

	// A missing required field is offered in red.
	p.cardAction("Expires", 0, "Remove field")
	if !p.bool(`[...document.querySelectorAll(".add-chip.required")].some(c => c.textContent.includes("Expires"))`) {
		t.Error("missing required field Expires is not highlighted")
	}
	for _, f := range []string{"Expires", "Contact", "Encryption", "Acknowledgments", "Preferred-Languages", "Canonical", "Policy", "Hiring", "CSAF"} {
		before := p.count(f)
		p.press("#view-editor .add-chips", f)
		if p.count(f) != before+1 {
			t.Errorf("chip %s: %d cards, want %d", f, p.count(f), before+1)
		}
	}
	// Fields allowed only once are no longer offered.
	for _, f := range []string{"Expires", "Preferred-Languages"} {
		if p.bool(fmt.Sprintf(`[...document.querySelectorAll(".add-chip")].some(c => c.textContent.trim() === %s)`, q(f))) {
			t.Errorf("chip %s still offered after adding it", f)
		}
	}

	// Custom extension field.
	p.press("#view-editor .add-chips", "Custom field")
	p.set(".field-card:last-child .custom-name", "X-Bug-Bounty")
	p.set(".field-card:last-child .value-editor input", "https://example.com/bounty")
	p.waitDoc("X-Bug-Bounty: https://example.com/bounty")
}

func TestEditorWidgets(t *testing.T) {
	p := open(t, Options{})

	// Contact types prefix the value with the right scheme.
	p.js(fmt.Sprintf(`(() => { %s.setAttribute("data-e2e", "contact"); return true })()`, cardJS("Contact", 0)), nil)
	p.press("[data-e2e=contact] .segmented", "Phone")
	p.set("[data-e2e=contact] .value-editor input", "+49 89 1234567")
	// RFC 3966 writes visual separators as hyphens.
	p.waitDoc("Contact: tel:+49-89-1234567")
	p.press("[data-e2e=contact] .segmented", "Web / form")
	p.set("[data-e2e=contact] .value-editor input", "https://example.com/report")
	p.press("[data-e2e=contact] .segmented", "Email")
	p.set("[data-e2e=contact] .value-editor input", "psirt@example.com")
	p.waitDoc("Contact: mailto:psirt@example.com")

	// Expires quick ranges and the calendar reminder.
	for _, chip := range []string{"3 months", "6 months", "1 year"} {
		p.press(".expires-meta", chip)
		if !strings.Contains(p.text(".expires-status"), "Valid for") {
			t.Errorf("%s: status %q", chip, p.text(".expires-status"))
		}
	}
	p.click(".expires-meta .icon-btn")
	ics := p.downloadAny(".ics")
	if !strings.Contains(ics, "BEGIN:VCALENDAR") || !strings.Contains(ics, "Renew security.txt") {
		t.Errorf("calendar reminder is not a valid iCalendar file:\n%.300s", ics)
	}

	// Language tags: add with Enter, remove with the × button.
	p.set(".lang-input", "fr")
	p.js(`document.querySelector(".lang-input").dispatchEvent(new KeyboardEvent("keydown", {key: "Enter", bubbles: true})); true`, nil)
	p.waitDoc("Preferred-Languages: en, de, fr")
	p.click(`.lang-tag:last-of-type button`)
	p.waitDoc("Preferred-Languages: en, de\n")

	// Encryption reference types.
	p.js(fmt.Sprintf(`(() => { %s.setAttribute("data-e2e", "enc"); return true })()`, cardJS("Encryption", 0)), nil)
	p.press("[data-e2e=enc] .segmented", "Fingerprint")
	p.press("[data-e2e=enc] .segmented", "DNS")
	p.press("[data-e2e=enc] .segmented", "Key URL")

	// Header and closing comments.
	p.click("details.comment-block.header > summary")
	if !strings.Contains(p.str(`document.querySelector("#comment-header").value`), "security.txt for") {
		t.Errorf("standard header missing")
	}
	p.click("details.comment-block.footer > summary")
	p.set("#comment-footer", "End of file")
	p.waitDoc("# End of file")
}

func TestEditorMoreMenu(t *testing.T) {
	p := open(t, Options{})
	p.click("details.comment-block.header > summary")
	p.set("#comment-header", "")
	p.menu("#view-editor", "More actions", "Insert standard header")
	if !strings.Contains(p.str(`document.querySelector("#comment-header").value`), "RFC 9116") {
		t.Errorf("standard header not inserted")
	}
	p.menu("#view-editor", "Open", "Minimal")
	p.waitNoDoc("Policy:")
	p.menu("#view-editor", "More actions", "Add RFC comments to all fields")
	p.waitDoc("(RFC 9116 §2.5.3, required)")
}

func TestEditorPreview(t *testing.T) {
	p := open(t, Options{})
	p.press("#view-editor .editor-doc", "Source")
	src := p.str(`document.querySelector(".doc-source").value`)
	if !strings.HasPrefix(strings.TrimSpace(src), "#") || !strings.Contains(src, "Contact:") {
		t.Fatalf("source view: %.200s", src)
	}
	// Editing the source updates the form.
	p.set(".doc-source", strings.Replace(src, "security@example.com", "source@example.com", 1))
	p.press("#view-editor .editor-doc", "Preview")
	p.waitDoc("source@example.com")
	if p.str(`document.querySelector(".field-card input").value`) != "source@example.com" {
		t.Errorf("source edit not applied to the form")
	}

	p.press("#view-editor .editor-doc", "Copy")
	if !strings.Contains(p.clipboard(), "source@example.com") {
		t.Errorf("copy: clipboard has %.100q", p.clipboard())
	}
	p.press("#view-editor .editor-doc", "Download (unsigned)")
	if txt := p.download("security.txt"); !strings.Contains(txt, "source@example.com") {
		t.Errorf("download: %.200s", txt)
	}
	p.press("#view-editor .editor-doc", "Continue to signing")
	p.wait(`!document.querySelector("#view-sign").hidden`, "sign view")
}

func TestEditorOpenFile(t *testing.T) {
	p := open(t, Options{})
	p.pickFile("security.txt", "Contact: mailto:file@example.net\nExpires: 2030-01-01T00:00:00.000Z\n")
	p.press("#view-editor", "Open")
	p.realClick("#view-editor details.menu[open]", "Open file")
	p.expectToast("File loaded")
	p.waitDoc("file@example.net")
}

func TestEditorLoadFromURL(t *testing.T) {
	site.serve("/.well-known/security.txt", "Contact: mailto:web@example.net\nExpires: 2030-01-01T00:00:00.000Z\n")
	p := open(t, Options{})
	p.menu("#view-editor", "Open", "Load from URL")
	p.wait(`!!document.querySelector("#load-url-input")`, "load dialog")
	p.set("#load-url-input", site.URL)
	p.js(`document.querySelector("dialog.modal form").requestSubmit(); true`, nil)
	p.wait(`!document.querySelector("dialog.modal[open]")`, "dialog closed")
	p.expectToast("Loaded from")
	p.waitDoc("web@example.net")

	// A wrong address shows an error in the dialog and keeps it open.
	p.menu("#view-editor", "Open", "Load from URL")
	p.set("#load-url-input", site.URL+"/missing/security.txt")
	p.js(`document.querySelector("dialog.modal form").requestSubmit(); true`, nil)
	p.wait(`!!document.querySelector("dialog.modal[open] .form-error:not(:empty)")`, "error message")
	p.press("dialog.modal[open]", "Cancel")
}

func TestEditorCheckLinks(t *testing.T) {
	site.serve("/policy", "Our policy")
	p := open(t, Options{})
	p.menu("#view-editor", "Open", "Minimal")
	p.press("#view-editor .add-chips", "Policy")
	p.setCard("Policy", 0, site.URL+"/policy")
	p.menu("#view-editor", "More actions", "Check links")
	p.wait(`document.querySelectorAll(".field-issues li.link").length > 0`, "link results")
	// Single-field check from the card menu.
	p.cardAction("Policy", 0, "Check availability")
	p.wait(`!!document.querySelector(".field-issues li.link")`, "single link result")
}

// downloadAny waits for any downloaded file with the given extension.
func (p *Page) downloadAny(ext string) string {
	p.t.Helper()
	name := p.waitFile(ext)
	return p.download(name)
}
