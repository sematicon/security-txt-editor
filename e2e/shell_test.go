// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"strconv"
	"strings"
	"testing"
)

var views = []string{"editor", "sign", "verify", "online", "publish", "guide"}

// rawKeys finds untranslated i18n keys such as "editor.toolbar.open" in the
// visible text of the page.
const rawKeys = `(document.body.innerText.match(/(?<![\w./-])(common|editor|sign|verify|online|publish|guide|fields|links|issues)\.[a-z][A-Za-z]+(\.[A-Za-z0-9]+)*\b/g) || []).join(", ")`

func TestNavigation(t *testing.T) {
	p := open(t, Options{})
	for _, v := range []string{"sign", "verify", "online", "publish", "editor"} {
		p.goTo(v)
		if !strings.HasSuffix(p.str(`location.hash`), v) {
			t.Errorf("%s: hash %s", v, p.str(`location.hash`))
		}
		if p.str(`document.querySelector(".appbar [aria-current=page]")?.dataset.view`) != v {
			t.Errorf("%s: navigation does not mark the current step", v)
		}
	}
	// Browser history works with the views.
	p.js(`history.back(); true`, nil)
	p.wait(`!document.querySelector("#view-publish").hidden`, "back to publish")
}

func TestLanguages(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		t.Run(lang, func(t *testing.T) {
			p := open(t, Options{Lang: lang})
			if got := p.str(`document.documentElement.lang`); got != lang {
				t.Errorf("html lang = %s", got)
			}
			for _, v := range views {
				p.js(`location.hash = "#/`+v+`"; true`, nil)
				p.wait(`!document.querySelector("#view-`+v+`").hidden`, v)
				p.settle()
				if raw := p.str(rawKeys); raw != "" {
					t.Errorf("%s/%s shows untranslated keys: %s", lang, v, raw)
				}
			}
		})
	}

	// Switching the language translates the open view immediately.
	p := open(t, Options{})
	p.click(`.lang-btn[data-lang="de"]`)
	p.wait(`document.querySelector("#view-editor h1").textContent.includes("bearbeiten")`, "German heading")
	if !p.has(".appbar", "Bearbeiten") {
		t.Error("navigation not translated")
	}
	p.goTo("guide")
	p.wait(`!document.querySelector("#view-guide").innerText.includes("Loading")`, "handbook loaded")
	p.click(`.lang-btn[data-lang="en"]`)
	p.wait(`document.querySelector("#view-guide").innerText.includes("Handbook")`, "English handbook")
	p.wait(`!document.querySelector("#view-guide").innerText.includes("Loading")`, "handbook reloaded after language switch")
	if raw := p.str(rawKeys); raw != "" {
		t.Errorf("untranslated keys after switching: %s", raw)
	}
}

func TestTheme(t *testing.T) {
	p := open(t, Options{})
	before := p.str(`document.documentElement.dataset.theme`)
	p.click("#theme-toggle")
	after := p.str(`document.documentElement.dataset.theme`)
	if after == before {
		t.Fatalf("theme did not change (%s)", before)
	}
	p.js(`location.reload(); true`, nil)
	p.wait(`document.querySelectorAll(".field-card").length > 0`, "reload")
	if got := p.str(`document.documentElement.dataset.theme`); got != after {
		t.Errorf("theme not kept after reload: %s, want %s", got, after)
	}
}

func TestDraftSurvivesReload(t *testing.T) {
	p := open(t, Options{})
	p.setCard("Contact", 0, "mailto:draft@example.org")
	p.waitDoc("draft@example.org")
	p.js(`location.reload(); true`, nil)
	p.wait(`document.querySelectorAll(".field-card").length > 0`, "reload")
	p.waitDoc("draft@example.org")
}

func TestHelpDrawer(t *testing.T) {
	p := open(t, Options{})
	p.click("#help-toggle")
	p.wait(`document.querySelector("#help-drawer").getAttribute("aria-hidden") === "false"`, "help drawer")
	tabs := 0
	p.js(`document.querySelectorAll(".help-tab").length`, &tabs)
	if tabs < 4 {
		t.Fatalf("help has %d tabs", tabs)
	}
	for i := 0; i < tabs; i++ {
		p.js(`document.querySelectorAll(".help-tab")[`+strconv.Itoa(i)+`].click(); true`, nil)
		p.settle()
		if len(p.text("#help-drawer")) < 200 {
			t.Errorf("help tab %d is nearly empty: %s", i, p.text("#help-drawer"))
		}
	}
	p.key("Escape", false)
	p.wait(`document.querySelector("#help-drawer").getAttribute("aria-hidden") === "true" && document.querySelector("#help-drawer").inert`, "Escape closes help")

	// Help on another view explains that view.
	p.goTo("sign")
	p.click("#help-toggle")
	if !strings.Contains(p.text("#help-drawer"), "sign") {
		t.Errorf("sign help: %.200s", p.text("#help-drawer"))
	}
	p.press("#help-drawer", "Open the full handbook")
	p.wait(`!document.querySelector("#view-guide").hidden`, "handbook")
}

func TestHandbook(t *testing.T) {
	p := open(t, Options{})
	p.goTo("guide")
	chapters := 0
	p.js(`document.querySelectorAll(".hb-toc a").length`, &chapters)
	if chapters < 5 {
		t.Fatalf("handbook has %d chapters", chapters)
	}
	for i := 0; i < chapters; i++ {
		p.js(`document.querySelectorAll(".hb-toc a")[`+strconv.Itoa(i)+`].click(); true`, nil)
	}
	p.set("#hb-search", "passphrase")
	p.wait(`[...document.querySelectorAll(".hb-block")].some(b => !b.hidden && b.offsetParent)`, "search results")
	p.set("#hb-search", "qqqxxyyzz")
	p.wait(`document.querySelector(".hb-empty") && !document.querySelector(".hb-empty").hidden`, "no results message")
	p.set("#hb-search", "")
	p.js(`document.querySelectorAll("details.hb-server").forEach(d => d.open = true); true`, nil)
	if !strings.Contains(p.text("#view-guide"), "nginx") {
		t.Error("server chapter lacks nginx")
	}
}

func TestWelcome(t *testing.T) {
	p := open(t, Options{ShowWelcome: true})
	p.wait(`!!document.querySelector("dialog.welcome[open]")`, "welcome dialog")
	p.press("dialog.welcome", "Load it from my website")
	p.wait(`!!document.querySelector("#load-url-input")`, "load dialog")
	p.closeDialogs()

	p = open(t, Options{ShowWelcome: true})
	p.pickFile("security.txt", "Contact: mailto:welcome@example.net\nExpires: 2030-01-01T00:00:00.000Z\n")
	p.realClick("dialog.welcome", "Open a file from my computer")
	p.waitDoc("welcome@example.net")

	p = open(t, Options{ShowWelcome: true})
	p.click("dialog.welcome .welcome-start.primary")
	p.wait(`!!document.querySelector("dialog.assistant[open]")`, "assistant from welcome")
	p.closeDialogs()

	// "Do not show again" is remembered.
	p.js(`location.reload(); true`, nil)
	p.wait(`document.querySelectorAll(".field-card").length > 0`, "reload")
	p.settle()
	if p.bool(`!!document.querySelector("dialog.welcome[open]")`) {
		t.Error("welcome shown again after it was dismissed")
	}
}

func TestAssistant(t *testing.T) {
	p := open(t, Options{})
	p.click("#appbar-assistant")
	p.wait(`!!document.querySelector("dialog.assistant[open] #as-domain")`, "assistant")
	next := func() { p.js(`document.querySelector(".as-form").requestSubmit(); true`, nil); p.settle() }

	next() // empty domain is rejected
	p.wait(`!!document.querySelector(".assistant .form-error:not([hidden])")`, "domain error")
	p.set("#as-domain", "https://www.Example.org/some/page")
	next()
	p.wait(`!!document.querySelector("#as-email")`, "contact page")
	p.set("#as-email", "psirt@example.org")
	p.set("#as-phone", "+49 89 1234567")
	next()
	next()
	p.click(".as-body .chip") // suggested policy URL
	for i := 0; i < 3; i++ {
		next()
	}
	preview := p.text(".as-preview")
	for _, want := range []string{"Contact: mailto:psirt@example.org", "Contact: tel:", "Canonical: https://www.example.org/.well-known/security.txt"} {
		if !strings.Contains(preview, want) {
			t.Errorf("assistant summary lacks %q:\n%s", want, preview)
		}
	}
	// Back goes to the previous page.
	p.press("dialog.assistant", "Back")
	p.wait(`!document.querySelector(".as-preview")`, "previous page")
	next()
	next()
	p.wait(`!document.querySelector("dialog.assistant") && location.hash.includes("sign")`, "assistant finished")
	p.goTo("editor")
	p.waitDoc("psirt@example.org")

	// The footer link opens the assistant too; closing keeps the document.
	p.click("#footer-assistant")
	p.wait(`!!document.querySelector("dialog.assistant[open]")`, "assistant from footer")
	p.click("dialog.assistant .modal-head .icon-btn")
	p.wait(`!document.querySelector("dialog.assistant[open]")`, "assistant closed")
	p.waitDoc("psirt@example.org")
}

func TestAbout(t *testing.T) {
	p := open(t, Options{})
	p.click("#footer-about")
	p.wait(`!!document.querySelector("dialog.about[open]")`, "about dialog")
	if !strings.Contains(p.text("dialog.about"), "free and open-source") {
		t.Errorf("program tab: %.200s", p.text("dialog.about"))
	}
	p.press("dialog.about .about-tabs", "sematicon AG")
	if !strings.Contains(p.text("dialog.about"), "About us") {
		t.Error("company tab not shown")
	}
	p.press("dialog.about .about-tabs", "License (GPL)")
	p.click("dialog.about .about-full > summary")
	p.wait(`document.querySelector(".about-license").textContent.includes("GNU GENERAL PUBLIC LICENSE")`, "license text")
	if !p.bool(`[...document.querySelectorAll("dialog.about a[target=_blank]")].every(a => a.rel.includes("noopener") && a.href.startsWith("https://"))`) {
		t.Error("external links must open safely over https")
	}
	p.press("dialog.about", "Close")
	p.wait(`!document.querySelector("dialog.about")`, "about closed")
}

func TestDragAndDrop(t *testing.T) {
	p := open(t, Options{})
	p.js(`(() => {
		const dt = new DataTransfer();
		dt.items.add(new File(["Contact: mailto:drop@example.net\nExpires: 2030-01-01T00:00:00.000Z\n"], "security.txt", {type: "text/plain"}));
		const target = document.querySelector("#view-editor");
		for (const type of ["dragenter", "dragover", "drop"]) {
			target.dispatchEvent(new DragEvent(type, {dataTransfer: dt, bubbles: true, cancelable: true}));
		}
		return true })()`, nil)
	p.waitDoc("drop@example.net")
}
