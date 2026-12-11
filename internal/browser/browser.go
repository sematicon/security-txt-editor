// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package browser opens a URL in the user's default web browser on Linux,
// macOS and Windows.
package browser

import (
	"errors"
	"net/url"
	"os/exec"
	"runtime"
)

// Platform and process launching; replaced in tests.
var (
	goos = runtime.GOOS
	// start launches name with args without a shell and reaps the child
	// in the background, so no zombie process is left behind on Unix.
	start = func(name string, args ...string) error {
		c := exec.Command(name, args...) //nolint:gosec // G204: fixed launcher, URL validated by Open, no shell
		if err := c.Start(); err != nil {
			return err
		}
		go reap(c)
		return nil
	}
	// reap waits for a launched child to exit.
	reap = func(c *exec.Cmd) { _ = c.Wait() }
)

// Open launches the default browser for rawURL. Only http and https URLs
// are accepted, so the function can never be abused to execute local files
// or other protocol handlers. The URL is passed as a single argument
// without shell interpretation.
func Open(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("browser: only http(s) URLs can be opened")
	}
	name, args, err := commandFor(goos, u.String())
	if err != nil {
		return err
	}
	return start(name, args...)
}

// commandFor returns the launcher and its arguments that open target on
// goos.
func commandFor(goos, target string) (string, []string, error) {
	switch goos {
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", target}, nil
	case "darwin":
		return "open", []string{target}, nil
	case "linux", "freebsd", "openbsd", "netbsd":
		return "xdg-open", []string{target}, nil
	default:
		return "", nil, errors.New("browser: unsupported platform " + goos)
	}
}
