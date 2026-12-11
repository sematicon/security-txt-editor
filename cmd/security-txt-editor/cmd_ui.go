// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/sematicon/security-txt-editor/internal/browser"
	"github.com/sematicon/security-txt-editor/internal/server"
	"github.com/sematicon/security-txt-editor/web"
)

// Side effects of the ui command; replaced in tests.
var (
	openBrowser = browser.Open
	serveUI     = (*server.Server).Serve
	// notifyContext returns a context canceled by Ctrl+C or SIGTERM.
	notifyContext = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
)

// runUI starts the local web server and opens the editor in the browser.
func runUI(args []string, env *environment) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	addr := fs.String("addr", "127.0.0.1:0", "listen address; port 0 picks a random free port")
	noBrowser := fs.Bool("no-browser", false, "do not open the browser automatically")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address (NOT recommended)")
	verbose := fs.Bool("verbose", false, "log every API request")
	staticDir := fs.String("static-dir", "", "development: serve the web UI from this directory (e.g. web/static) instead of the embedded copy; changes take effect on browser reload")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(env.stderr, &slog.HandlerOptions{Level: level}))

	static := web.Static()
	if *staticDir != "" {
		if _, err := os.Stat(filepath.Join(*staticDir, "index.html")); err != nil {
			fmt.Fprintf(env.stderr, "error: --static-dir %q does not contain index.html\n", *staticDir)
			return 2
		}
		static = os.DirFS(*staticDir)
		fmt.Fprintf(env.stdout, "  Development mode: serving the UI from %s\n", *staticDir)
	}

	srv, err := server.New(server.Config{
		Addr:        *addr,
		AllowRemote: *allowRemote,
		Static:      static,
		Version:     version,
		Logger:      logger,
	})
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}

	url := srv.URL()
	fmt.Fprintf(env.stdout, "security-txt-editor %s\n\n", version)
	fmt.Fprintf(env.stdout, "  Editor:  %s\n\n", url)
	fmt.Fprintln(env.stdout, "  The link contains a secret session token. Do not share it.")
	fmt.Fprintln(env.stdout, "  Press Ctrl+C to stop.")

	if !*noBrowser {
		if err := openBrowser(url); err != nil {
			fmt.Fprintln(env.stderr, "could not open the browser automatically; open the link above manually")
		}
	}

	ctx, stop := notifyContext()
	defer stop()
	if err := serveUI(srv, ctx); err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(env.stdout, "\nStopped.")
	return 0
}
