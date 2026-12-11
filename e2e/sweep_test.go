// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// controlsJS lists the visible, enabled controls inside the elements
// matched by scope, in document order. Dialogs are excluded: they are
// covered by their own tests and would cover the page.
const controlsJS = `((scope) => [...document.querySelectorAll(scope)].flatMap((root) =>
  [...root.querySelectorAll('button, summary, [role=tab], a[href^="#"], input[type=checkbox], input[type=radio]')])
  .filter((e) => e.getClientRects().length > 0 && !e.disabled && !e.closest("[hidden], [inert], dialog")))`

// sweep clicks every control in scope once and returns their labels. After
// each click it closes dialogs, menus and the help drawer and returns to
// view, so the next control is reachable again.
func (p *Page) sweep(scope, view string) []string {
	p.t.Helper()
	// Clicks may add controls (another field card, for example). Only the
	// controls present at the start are swept, so the sweep terminates.
	var n int
	p.js(fmt.Sprintf(`%s(%s).length`, controlsJS, q(scope)), &n)
	var labels []string
	for i := 0; i < n; i++ {
		var label string
		p.js(fmt.Sprintf(`(() => {
			const list = %s(%s);
			const e = list[%d];
			if (!e) return "\u0000";
			const name = (e.getAttribute("aria-label") || e.title || e.textContent || e.value || e.tagName).replace(/\s+/g, " ").trim();
			e.scrollIntoView({block: "center"});
			e.click();
			return name || e.tagName;
		})()`, controlsJS, q(scope), i), &label)
		if label == "\x00" {
			return labels
		}
		labels = append(labels, label)
		p.settle()
		p.reset(view)
	}
	return labels
}

// reset closes everything a click may have opened and returns to view.
func (p *Page) reset(view string) {
	p.t.Helper()
	p.js(`document.querySelectorAll("dialog[open]").forEach((d) => d.close());
		document.querySelectorAll("details.menu[open]").forEach((d) => d.open = false); true`, nil)
	if p.str(`document.querySelector("#help-drawer").getAttribute("aria-hidden")`) == "false" {
		p.click("#help-close")
	}
	if view != "" && !strings.HasSuffix(p.str(`location.hash`), "/"+view) {
		p.goTo(view)
	}
}

// sweepMenus opens every dropdown menu in scope and clicks each item.
func (p *Page) sweepMenus(scope, view string) []string {
	p.t.Helper()
	var menus int
	p.js(fmt.Sprintf(`[...document.querySelectorAll(%s)].flatMap(r => [...r.querySelectorAll("details.menu")]).filter(m => m.getClientRects().length).length`, q(scope)), &menus)
	var labels []string
	for m := 0; m < menus; m++ {
		for i := 0; ; i++ {
			var label string
			p.js(fmt.Sprintf(`(() => {
				const menu = [...document.querySelectorAll(%s)].flatMap(r => [...r.querySelectorAll("details.menu")]).filter(m => m.getClientRects().length)[%d];
				if (!menu) return "\u0000";
				menu.open = true;
				const item = [...menu.querySelectorAll(".menu-item")].filter(e => !e.disabled)[%d];
				if (!item) { menu.open = false; return "\u0000"; }
				const name = item.textContent.replace(/\s+/g, " ").trim();
				item.click();
				return name;
			})()`, q(scope), m, i), &label)
			if label == "\x00" {
				break
			}
			labels = append(labels, label)
			p.settle()
			p.reset(view)
		}
	}
	return labels
}

// TestEveryControl clicks every button, tab, link, checkbox and menu item of
// every view, with a signed document and a loaded key so that all controls
// are enabled. Any script error fails the test.
func TestEveryControl(t *testing.T) {
	p, signed, _ := signedSetup(t)
	site.serve("/.well-known/security.txt", signed)

	total := 0
	for _, v := range views {
		p.goTo(v)
		if v == "online" {
			p.set("#online-target", site.URL)
			p.press("#view-online", "Check now")
			p.wait(`!!document.querySelector("#view-online .online-raw")`, "report")
		}
		if v == "verify" {
			p.press("#view-verify", "Verify signature")
			p.wait(`!!document.querySelector(".verify-result .verify-banner")`, "verify result")
		}
		menuItems := p.sweepMenus("#view-"+v, v)
		controls := p.sweep("#view-"+v, v)
		t.Logf("%-8s %3d controls, %2d menu items", v, len(controls), len(menuItems))
		if len(controls) < 5 {
			t.Errorf("%s: only %d controls found: %v", v, len(controls), controls)
		}
		total += len(controls) + len(menuItems)
	}
	frame := p.sweep(".appbar, .appfooter, #help-drawer", "editor")
	t.Logf("app frame %d controls", len(frame))
	t.Logf("%d controls clicked in total", total+len(frame))
}
