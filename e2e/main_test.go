// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// Shared state for all tests: one application process, one browser and
// one fixture web server that plays a company's website.
var (
	appURL     string          // editor URL including the session token
	browserCtx context.Context // every test opens its own tab in it
	site       *fixtureSite
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	tmp, err := os.MkdirTemp("", "stx-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(tmp)

	stop, err := startApp(tmp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "start application:", err)
		return 1
	}
	defer stop()

	site = newFixtureSite()
	defer site.Close()

	ctx, cancel, err := startBrowser()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start browser:", err)
		return 1
	}
	defer cancel()
	browserCtx = ctx
	return m.Run()
}

// startApp builds the editor from the parent module and runs its UI server
// on a free loopback port. It returns a function that stops the process.
func startApp(dir string) (func(), error) {
	bin := filepath.Join(dir, "security-txt-editor")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "./cmd/security-txt-editor")
	build.Dir = ".."
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		return nil, fmt.Errorf("build: %w", err)
	}

	cmd := exec.Command(bin, "ui", "--no-browser", "--addr", "127.0.0.1:0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}

	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		re := regexp.MustCompile(`http://\S+`)
		for sc.Scan() {
			if u := re.FindString(sc.Text()); u != "" {
				found <- u
				break
			}
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	select {
	case appURL = <-found:
		return stop, nil
	case <-time.After(30 * time.Second):
		stop()
		return nil, fmt.Errorf("no editor URL printed within 30s")
	}
}

// startBrowser launches one headless Chromium-based browser.
func startBrowser() (context.Context, context.CancelFunc, error) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.WindowSize(1440, 1000),
		chromedp.Flag("lang", "en"),
	)
	if p := browserPath(); p != "" {
		opts = append(opts, chromedp.ExecPath(p))
	}
	actx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	// The browser speaks a newer protocol than chromedp knows; unknown
	// event fields are harmless, so their decode errors are not logged.
	quiet := func(string, ...any) {}
	ctx, cancelBrowser := chromedp.NewContext(actx, chromedp.WithErrorf(quiet))
	if err := chromedp.Run(ctx); err != nil {
		cancelBrowser()
		cancelAlloc()
		return nil, nil, err
	}
	return ctx, func() { cancelBrowser(); cancelAlloc() }, nil
}

// browserPath returns E2E_BROWSER, or Microsoft Edge on Windows systems
// without Chrome. An empty result lets chromedp search for Chrome.
func browserPath() string {
	if p := os.Getenv("E2E_BROWSER"); p != "" {
		return p
	}
	if runtime.GOOS != "windows" {
		return ""
	}
	for _, p := range []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// fixtureSite serves a security.txt and a public key like a company's web
// server would, so online checks and "load from URL" have a real target.
type fixtureSite struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string]string
}

func newFixtureSite() *fixtureSite {
	s := &fixtureSite{files: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		body, ok := s.files[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		ct := "text/plain; charset=utf-8"
		if strings.HasSuffix(r.URL.Path, ".asc") {
			ct = "application/pgp-keys"
		}
		w.Header().Set("Content-Type", ct)
		_, _ = io.WriteString(w, body)
	}))
	return s
}

// serve publishes body at path on the fixture site.
func (s *fixtureSite) serve(path, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = body
}
