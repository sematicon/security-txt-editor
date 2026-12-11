// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package browser

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// stub replaces the platform and the process launcher for one test and
// records the launched command line.
func stub(t *testing.T, platform string, err error) *[]string {
	t.Helper()
	oldGOOS, oldStart := goos, start
	t.Cleanup(func() { goos, start = oldGOOS, oldStart })
	var got []string
	goos = platform
	start = func(name string, args ...string) error {
		got = append([]string{name}, args...)
		return err
	}
	return &got
}

func TestOpenRejectsNonHTTP(t *testing.T) {
	got := stub(t, "linux", nil)
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", `C:\Windows\calc.exe`, "::"} {
		if err := Open(u); err == nil {
			t.Errorf("Open(%q) should fail", u)
		}
	}
	if *got != nil {
		t.Errorf("a command was launched: %q", *got)
	}
}

func TestOpenLaunchesPlatformCommand(t *testing.T) {
	got := stub(t, "windows", nil)
	if err := Open("http://127.0.0.1:8080/#token=abc"); err != nil {
		t.Fatal(err)
	}
	want := []string{"rundll32", "url.dll,FileProtocolHandler", "http://127.0.0.1:8080/#token=abc"}
	if !slices.Equal(*got, want) {
		t.Errorf("got %q want %q", *got, want)
	}
}

func TestOpenPropagatesErrors(t *testing.T) {
	launchErr := errors.New("boom")
	stub(t, "darwin", launchErr)
	if err := Open("https://example.com/"); !errors.Is(err, launchErr) {
		t.Errorf("launch error: %v", err)
	}
	got := stub(t, "plan9", nil)
	if err := Open("https://example.com/"); err == nil || *got != nil {
		t.Errorf("unsupported platform: err %v, launched %q", err, *got)
	}
}

func TestCommandForPlatform(t *testing.T) {
	const u = "https://example.com/"
	for goos, want := range map[string][]string{
		"windows": {"rundll32", "url.dll,FileProtocolHandler", u},
		"darwin":  {"open", u},
		"linux":   {"xdg-open", u},
		"freebsd": {"xdg-open", u},
		"openbsd": {"xdg-open", u},
		"netbsd":  {"xdg-open", u},
	} {
		name, args, err := commandFor(goos, u)
		if err != nil || !slices.Equal(append([]string{name}, args...), want) {
			t.Errorf("%s: got %q %q %v, want %q", goos, name, args, err, want)
		}
	}
	if name, args, err := commandFor("plan9", u); err == nil || name != "" || args != nil {
		t.Errorf("plan9: got %q %q %v", name, args, err)
	}
}

// TestStart runs the real launcher with the test binary itself (which
// exits immediately without running tests) and with a missing program,
// and checks that the started child is reaped.
func TestStart(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reaped := make(chan struct{})
	origReap := reap
	t.Cleanup(func() { reap = origReap })
	reap = func(c *exec.Cmd) { origReap(c); close(reaped) }
	if err := start(exe, "-test.run=^$"); err != nil {
		t.Fatalf("start: %v", err)
	}
	select {
	case <-reaped:
	case <-time.After(30 * time.Second):
		t.Fatal("the started process was not reaped")
	}
	if err := start(exe + ".does-not-exist"); err == nil {
		t.Error("starting a missing program should fail")
	}
}
