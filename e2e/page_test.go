// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/dom"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// timeout bounds every wait. Key generation with RSA 4096 is the slowest
// operation and stays well below it.
const timeout = 45 * time.Second

// clipboardStub replaces the asynchronous clipboard with a recorder, so copy
// buttons can be checked without clipboard permissions in headless mode.
const clipboardStub = `
window.__clip = [];
Object.defineProperty(navigator, "clipboard", { configurable: true, value: {
  writeText: (t) => { window.__clip.push(String(t)); return Promise.resolve(); },
  readText: () => Promise.resolve(window.__clip.at(-1) || ""),
} });`

// Page is one browser tab showing the editor.
type Page struct {
	t         *testing.T
	ctx       context.Context
	downloads string

	mu     sync.Mutex
	errs   []string
	upload string // file handed to the next file chooser
}

// Options for opening a page.
type Options struct {
	Lang        string // "en" (default) or "de"
	Theme       string // "light" (default) or "dark"
	ShowWelcome bool   // keep the first-run welcome dialog
}

// open starts a fresh tab with empty browser storage and shows the editor.
func open(t *testing.T, o Options) *Page {
	t.Helper()
	if o.Lang == "" {
		o.Lang = "en"
	}
	if o.Theme == "" {
		o.Theme = "light"
	}
	ctx, cancel := chromedp.NewContext(browserCtx)
	t.Cleanup(cancel)
	p := &Page{t: t, ctx: ctx, downloads: t.TempDir()}

	if err := chromedp.Run(ctx); err != nil { // creates the tab
		t.Fatalf("open tab: %v", err)
	}
	chromedp.ListenTarget(ctx, p.onEvent)
	welcome := `localStorage.setItem("stx-welcome-v1", "1");`
	if o.ShowWelcome {
		welcome = ""
	}
	p.run(page.SetInterceptFileChooserDialog(true))
	p.run(
		browser.SetDownloadBehavior(browser.SetDownloadBehaviorBehaviorAllow).
			WithDownloadPath(p.downloads).WithEventsEnabled(true))
	p.run(
		chromedp.ActionFunc(func(ctx context.Context) error {
			_, err := page.AddScriptToEvaluateOnNewDocument(clipboardStub).Do(ctx)
			return err
		}),
		// Prepare storage on a static page of the same origin, before the
		// application runs and persists its own settings.
		chromedp.Navigate(origin()+"/brand/emblem.svg"),
		chromedp.Evaluate(fmt.Sprintf(`localStorage.clear(); sessionStorage.clear();
			localStorage.setItem("stx-lang", %q); localStorage.setItem("stx-theme", %q); %s true`,
			o.Lang, o.Theme, welcome), nil),
		chromedp.Navigate(appURL),
	)
	p.wait(`document.querySelectorAll(".field-card").length > 0 && document.querySelector(".doc-sheet")?.innerText.includes(":")
		&& document.documentElement.lang === `+q(o.Lang), "editor rendered")
	t.Cleanup(p.assertNoErrors)
	return p
}

// origin returns scheme and host of the application.
func origin() string {
	u, _ := url.Parse(appURL)
	return u.Scheme + "://" + u.Host
}

// onEvent records script errors and answers file chooser dialogs.
func (p *Page) onEvent(ev any) {
	switch e := ev.(type) {
	case *runtime.EventExceptionThrown:
		msg := e.ExceptionDetails.Text
		if e.ExceptionDetails.Exception != nil {
			msg += " " + e.ExceptionDetails.Exception.Description
		}
		p.addErr("exception: " + msg)
	case *runtime.EventConsoleAPICalled:
		if e.Type == runtime.APITypeError {
			var parts []string
			for _, a := range e.Args {
				parts = append(parts, strings.Trim(string(a.Value), `"`)+a.Description)
			}
			p.addErr("console.error: " + strings.Join(parts, " "))
		}
	case *page.EventFileChooserOpened:
		p.mu.Lock()
		file := p.upload
		p.mu.Unlock()
		go func() {
			_ = chromedp.Run(p.ctx, dom.SetFileInputFiles([]string{file}).WithBackendNodeID(e.BackendNodeID))
		}()
	}
}

func (p *Page) addErr(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.errs = append(p.errs, s)
}

// assertNoErrors fails the test if the page logged any script error.
func (p *Page) assertNoErrors() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.errs {
		p.t.Errorf("JavaScript %s", e)
	}
}

// run executes browser actions and stops the test on failure.
func (p *Page) run(actions ...chromedp.Action) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(p.ctx, timeout)
	defer cancel()
	if err := chromedp.Run(ctx, actions...); err != nil {
		p.t.Fatalf("browser: %v", err)
	}
}

// js evaluates expr and stores the result in out (may be nil). Promises
// are awaited.
func (p *Page) js(expr string, out any) {
	p.t.Helper()
	p.run(chromedp.Evaluate(expr, out, func(e *runtime.EvaluateParams) *runtime.EvaluateParams {
		return e.WithAwaitPromise(true)
	}))
}

// bool evaluates a boolean expression.
func (p *Page) bool(expr string) bool {
	p.t.Helper()
	var ok bool
	p.js("Boolean("+expr+")", &ok)
	return ok
}

// str evaluates an expression to a string.
func (p *Page) str(expr string) string {
	p.t.Helper()
	var s string
	p.js("String("+expr+")", &s)
	return s
}

// wait polls cond until it is true.
func (p *Page) wait(cond, what string) {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var ok bool
		err := chromedp.Run(p.ctx, chromedp.Evaluate("Boolean("+cond+")", &ok))
		if err == nil && ok {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("timed out waiting for %s (%s)\nvisible text: %.600s", what, cond, p.visibleText())
		}
		time.Sleep(80 * time.Millisecond)
	}
}

// reload reloads the page and waits until the new page has replaced the old
// one and shows the editor. location.reload() returns before navigation
// starts, so waiting for the editor alone could still see the old page.
func (p *Page) reload() {
	p.t.Helper()
	p.js(`window.__stxBeforeReload = true; location.reload(); true`, nil)
	p.wait(`!window.__stxBeforeReload && document.querySelectorAll(".field-card").length > 0`, "reload")
}

func (p *Page) visibleText() string {
	var s string
	_ = chromedp.Run(p.ctx, chromedp.Evaluate(`document.querySelector("main")?.innerText || ""`, &s))
	return strings.Join(strings.Fields(s), " ")
}

// settle gives animations and debounced handlers time to finish.
func (p *Page) settle() { time.Sleep(350 * time.Millisecond) }

// q quotes a Go string as a JavaScript string literal.
func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// findControl is the JavaScript that locates a visible control by its text
// or accessible name inside scope.
const findControl = `((scope, label) => {
  const root = document.querySelector(scope);
  if (!root) return null;
  const norm = (s) => (s || "").replace(/\s+/g, " ").trim();
  const items = [...root.querySelectorAll("button, a, summary, [role=tab], label, .chip")]
    .filter((e) => e.getClientRects().length > 0 && !e.closest("[hidden]"));
  return items.find((e) => norm(e.textContent) === label || e.getAttribute("aria-label") === label || e.title === label)
      || items.find((e) => norm(e.textContent).includes(label));
})`

// click clicks the element matched by a CSS selector.
func (p *Page) click(sel string) {
	p.t.Helper()
	if !p.bool(fmt.Sprintf(`(() => { const e = document.querySelector(%s); if (!e) return false;
		e.scrollIntoView({block: "center"}); e.click(); return true })()`, q(sel))) {
		p.t.Fatalf("no element %s\nvisible text: %.600s", sel, p.visibleText())
	}
	p.settle()
}

// press clicks the visible control in scope whose text or label is label.
// It waits for the control to appear, since slow CI runners may still be
// rendering when the test gets there.
func (p *Page) press(scope, label string) {
	p.t.Helper()
	click := fmt.Sprintf(`(() => { const e = %s(%s, %s); if (!e) return false;
		e.scrollIntoView({block: "center"}); e.click(); return true })()`, findControl, q(scope), q(label))
	deadline := time.Now().Add(timeout)
	for !p.bool(click) {
		if time.Now().After(deadline) {
			p.t.Fatalf("no control %q in %s\nvisible text: %.600s", label, scope, p.visibleText())
		}
		time.Sleep(80 * time.Millisecond)
	}
	p.settle()
}

// has reports whether a visible control with that label exists in scope.
func (p *Page) has(scope, label string) bool {
	p.t.Helper()
	return p.bool(fmt.Sprintf(`%s(%s, %s)`, findControl, q(scope), q(label)))
}

// menu opens the dropdown whose summary has the given label and picks item.
func (p *Page) menu(scope, summary, item string) {
	p.t.Helper()
	p.press(scope, summary)
	p.press(scope+" details.menu[open]", item)
}

// set types value into the input or textarea matched by sel.
func (p *Page) set(sel, value string) {
	p.t.Helper()
	if !p.bool(fmt.Sprintf(`(() => { const e = document.querySelector(%s); if (!e) return false;
		e.focus(); e.value = %s;
		e.dispatchEvent(new Event("input", {bubbles: true}));
		e.dispatchEvent(new Event("change", {bubbles: true})); return true })()`, q(sel), q(value))) {
		p.t.Fatalf("no input %s", sel)
	}
	p.settle()
}

// key presses a key with real keyboard events, optionally with Ctrl.
func (p *Page) key(k string, ctrl bool) {
	p.t.Helper()
	var opts []chromedp.KeyOption
	if ctrl {
		opts = append(opts, chromedp.KeyModifiers(input.ModifierCtrl))
	}
	if k == "Escape" {
		k = kb.Escape
	}
	p.run(chromedp.KeyEvent(k, opts...))
	p.settle()
}

// goTo switches to a view through its navigation link, or through the
// address for views without one (the handbook).
func (p *Page) goTo(view string) {
	p.t.Helper()
	if p.bool(fmt.Sprintf(`!!document.querySelector(".appbar [data-view='%s']")`, view)) {
		p.click(fmt.Sprintf(`.appbar [data-view=%q]`, view))
	} else {
		p.js(fmt.Sprintf(`location.hash = "#/%s"; true`, view), nil)
	}
	p.wait(fmt.Sprintf(`!document.querySelector("#view-%s").hidden`, view), view+" view")
}

// text returns the normalized visible text of the element matched by sel.
func (p *Page) text(sel string) string {
	p.t.Helper()
	return strings.Join(strings.Fields(p.str(fmt.Sprintf(`document.querySelector(%s)?.innerText || ""`, q(sel)))), " ")
}

// clipboard returns the text most recently copied.
func (p *Page) clipboard() string {
	p.t.Helper()
	return p.str(`window.__clip.at(-1) || ""`)
}

// download waits for a downloaded file and returns its content.
func (p *Page) download(name string) string {
	p.t.Helper()
	path := filepath.Join(p.downloads, name)
	deadline := time.Now().Add(timeout)
	for {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			_ = os.Remove(path)
			return string(b)
		}
		if time.Now().After(deadline) {
			entries, _ := os.ReadDir(p.downloads)
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			p.t.Fatalf("download %s did not arrive; have %v", name, names)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// pickFile writes content to a temporary file that the next file chooser
// receives.
func (p *Page) pickFile(name, content string) {
	p.t.Helper()
	path := filepath.Join(p.t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		p.t.Fatal(err)
	}
	p.mu.Lock()
	p.upload = path
	p.mu.Unlock()
}

// expectToast waits for a notification containing want.
func (p *Page) expectToast(want string) {
	p.t.Helper()
	p.wait(fmt.Sprintf(`[...document.querySelectorAll("#toasts .toast")].some(t => t.innerText.includes(%s))`, q(want)), "toast "+want)
}

// closeDialogs closes any open modal dialog.
func (p *Page) closeDialogs() {
	p.js(`document.querySelectorAll("dialog[open]").forEach(d => d.close()); true`, nil)
	p.settle()
}

// waitFile waits for a completed download with the given extension and
// returns its name.
func (p *Page) waitFile(ext string) string {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(p.downloads)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ext) {
				return e.Name()
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.t.Fatalf("no %s download arrived", ext)
	return ""
}

// realClick clicks the visible control labeled label in scope with real
// mouse events. Browsers open file choosers only for such trusted clicks.
func (p *Page) realClick(scope, label string) {
	p.t.Helper()
	if !p.bool(fmt.Sprintf(`(() => { const e = %s(%s, %s); if (!e) return false;
		e.scrollIntoView({block: "center"}); e.setAttribute("data-e2e-click", ""); return true })()`, findControl, q(scope), q(label))) {
		p.t.Fatalf("no control %q in %s", label, scope)
	}
	p.run(chromedp.Click("[data-e2e-click]", chromedp.ByQuery))
	p.js(`document.querySelector("[data-e2e-click]")?.removeAttribute("data-e2e-click"); true`, nil)
	p.settle()
}
