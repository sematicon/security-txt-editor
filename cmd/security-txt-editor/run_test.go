// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sematicon/security-txt-editor/internal/server"
)

func TestMainCallsRunAndExit(t *testing.T) {
	oldArgs, oldExit, oldStdout := os.Args, exit, os.Stdout
	t.Cleanup(func() { os.Args, exit, os.Stdout = oldArgs, oldExit, oldStdout })

	outFile := filepath.Join(t.TempDir(), "stdout")
	f, err := os.Create(outFile)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = f
	os.Args = []string{"security-txt-editor", "version"}
	code := -1
	exit = func(c int) { code = c }
	main()
	os.Stdout = oldStdout
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || !strings.Contains(string(out), "security-txt-editor "+version) {
		t.Errorf("exit code %d, output %q", code, out)
	}
}

func TestRun(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-v"}, strings.NewReader(""), &out, &errOut); code != 0 || !strings.Contains(out.String(), version) {
		t.Errorf("code %d, output %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errOut); code != 0 || !strings.Contains(out.String(), "Commands:") {
		t.Errorf("help: code %d, output %q", code, out.String())
	}
}

// stubUI makes the ui command testable: the server stops immediately, the
// browser is not launched and serveErr (if set) replaces the real Serve.
// It returns a pointer to the URL passed to the browser.
func stubUI(t *testing.T, browserErr, serveErr error) *string {
	t.Helper()
	oldOpen, oldServe, oldNotify := openBrowser, serveUI, notifyContext
	t.Cleanup(func() { openBrowser, serveUI, notifyContext = oldOpen, oldServe, oldNotify })
	opened := new(string)
	openBrowser = func(u string) error {
		*opened = u
		return browserErr
	}
	notifyContext = func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // as if Ctrl+C was pressed right away
		return ctx, cancel
	}
	if serveErr != nil {
		serveUI = func(*server.Server, context.Context) error { return serveErr }
	}
	return opened
}

func TestUIStartsAndStops(t *testing.T) {
	opened := stubUI(t, nil, nil)
	env, out, errOut := newEnv("")
	if code := dispatch(nil, env); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if !strings.HasPrefix(*opened, "http://127.0.0.1:") || !strings.Contains(*opened, "#token=") {
		t.Errorf("browser opened %q", *opened)
	}
	if !strings.Contains(out.String(), *opened) || !strings.Contains(out.String(), "Stopped.") {
		t.Errorf("output: %s", out)
	}
}

func TestUINoBrowserVerbose(t *testing.T) {
	opened := stubUI(t, nil, nil)
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"--no-browser", "--verbose"}, env); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if *opened != "" {
		t.Errorf("browser opened despite --no-browser: %q", *opened)
	}
	if !strings.Contains(out.String(), "Editor:") {
		t.Errorf("output: %s", out)
	}
}

func TestUIBrowserFailure(t *testing.T) {
	stubUI(t, errors.New("no browser"), nil)
	env, _, errOut := newEnv("")
	if code := dispatch([]string{"ui"}, env); code != 0 || !strings.Contains(errOut.String(), "could not open the browser") {
		t.Errorf("code %d: %s", code, errOut)
	}
}

// TestUIStaticDir covers the development mode that serves the UI from disk.
func TestUIStaticDir(t *testing.T) {
	stubUI(t, nil, nil)
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"ui", "--no-browser", "--static-dir", "../../web/static"}, env); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if !strings.Contains(out.String(), "Development mode") {
		t.Errorf("output: %s", out)
	}
	env, _, errOut = newEnv("")
	if code := dispatch([]string{"ui", "--no-browser", "--static-dir", t.TempDir()}, env); code != 2 || !strings.Contains(errOut.String(), "index.html") {
		t.Errorf("missing index.html: code %d: %s", code, errOut)
	}
}

func TestUIErrors(t *testing.T) {
	stubUI(t, nil, nil)
	env, _, _ := newEnv("")
	if code := dispatch([]string{"ui", "--bogus"}, env); code != 2 {
		t.Errorf("bad flag: code %d", code)
	}
	env, _, errOut := newEnv("")
	if code := dispatch([]string{"ui", "--no-browser", "--addr", "0.0.0.0:0"}, env); code != 1 || !strings.Contains(errOut.String(), "non-loopback") {
		t.Errorf("remote address: code %d: %s", code, errOut)
	}

	stubUI(t, nil, errors.New("serve failed"))
	env, _, errOut = newEnv("")
	if code := dispatch([]string{"ui", "--no-browser"}, env); code != 1 || !strings.Contains(errOut.String(), "serve failed") {
		t.Errorf("serve error: code %d: %s", code, errOut)
	}
}

func TestNotifyContextStop(t *testing.T) {
	ctx, stop := notifyContext()
	stop()
	if ctx.Err() == nil {
		t.Error("context not canceled by stop")
	}
}

// stubTerminal pretends stdin is a terminal on which the user types the
// given answers (or errors).
func stubTerminal(t *testing.T, answers ...any) *[][]byte {
	t.Helper()
	oldIs, oldRead := isTerminal, readPassword
	t.Cleanup(func() { isTerminal, readPassword = oldIs, oldRead })
	isTerminal = func(int) bool { return true }
	returned := new([][]byte)
	readPassword = func(int) ([]byte, error) {
		a := answers[0]
		answers = answers[1:]
		if err, ok := a.(error); ok {
			return nil, err
		}
		b := []byte(a.(string))
		*returned = append(*returned, b)
		return b, nil
	}
	return returned
}

// terminalEnv returns an environment without the passphrase variable whose
// stdin is the process stdin (the interactive case).
func terminalEnv() (*environment, *bytes.Buffer) {
	env, _, errOut := newEnv("")
	env.stdin = os.Stdin
	env.getenv = func(string) string { return "" }
	return env, errOut
}

func TestReadPassphraseInteractive(t *testing.T) {
	stubTerminal(t, "secret")
	env, errOut := terminalEnv()
	if p, err := readPassphrase(env, "Pass: ", false); err != nil || string(p) != "secret" {
		t.Errorf("got %q, %v", p, err)
	}
	if !strings.Contains(errOut.String(), "Pass: ") {
		t.Errorf("prompt missing: %q", errOut)
	}

	stubTerminal(t, "secret", "secret")
	env, errOut = terminalEnv()
	if p, err := readPassphrase(env, "Pass: ", true); err != nil || string(p) != "secret" {
		t.Errorf("confirm: got %q, %v", p, err)
	}
	if !strings.Contains(errOut.String(), "Repeat passphrase") {
		t.Errorf("repeat prompt missing: %q", errOut)
	}
}

func TestReadPassphraseInteractiveErrors(t *testing.T) {
	returned := stubTerminal(t, "secret", "other")
	env, _ := terminalEnv()
	if _, err := readPassphrase(env, "Pass: ", true); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Errorf("mismatch: %v", err)
	}
	for _, b := range *returned {
		if strings.Trim(string(b), "\x00") != "" {
			t.Errorf("passphrase not wiped: %q", b)
		}
	}

	stubTerminal(t, errors.New("tty gone"))
	env, _ = terminalEnv()
	if _, err := readPassphrase(env, "Pass: ", false); err == nil {
		t.Error("first read error not returned")
	}

	returned = stubTerminal(t, "secret", errors.New("tty gone"))
	env, _ = terminalEnv()
	if _, err := readPassphrase(env, "Pass: ", true); err == nil {
		t.Error("second read error not returned")
	}
	if string((*returned)[0]) == "secret" {
		t.Error("first passphrase not wiped after the second read failed")
	}
}

func TestReadPassphrasePipe(t *testing.T) {
	env, _, _ := newEnv("from pipe\r\nignored\n")
	env.getenv = func(string) string { return "" }
	if p, err := readPassphrase(env, "Pass: ", true); err != nil || string(p) != "from pipe" {
		t.Errorf("got %q, %v", p, err)
	}
	env, _, _ = newEnv("no newline")
	env.getenv = func(string) string { return "" }
	if p, err := readPassphrase(env, "Pass: ", false); err != nil || string(p) != "no newline" {
		t.Errorf("got %q, %v", p, err)
	}
	env, _, _ = newEnv("")
	env.getenv = func(string) string { return "" }
	if _, err := readPassphrase(env, "Pass: ", false); err == nil || !strings.Contains(err.Error(), passphraseEnv) {
		t.Errorf("empty stdin: %v", err)
	}
}
