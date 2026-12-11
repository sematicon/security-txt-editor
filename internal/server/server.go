// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package server hosts the editor's web UI and JSON API on the loopback
// interface.
//
// Threat model: the editor runs on the user's workstation and handles
// private OpenPGP keys. The main risks are (1) other web sites in the same
// browser talking to the local API (CSRF, DNS rebinding) and (2) other local
// users or processes reaching the port. Defenses:
//
//   - The listener binds to 127.0.0.1 by default; binding to a non-loopback
//     address requires an explicit opt-in (Config.AllowRemote).
//   - Every API request must carry a 256-bit random session token
//     ("Authorization: Bearer …"), compared in constant time. The token is
//     handed to the browser in the URL fragment, which is never sent over
//     the network or written to logs.
//   - The Host header must name the loopback listener (anti DNS rebinding),
//     and state-changing requests must be same-origin JSON.
//   - Strict security headers (CSP without inline script, no framing, no
//     referrer, no caching of API responses).
//   - Request bodies are size limited; the server keeps no key material and
//     no state between requests.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Config configures a Server.
type Config struct {
	// Addr is the listen address; default "127.0.0.1:0" (random port).
	Addr string
	// AllowRemote permits a non-loopback Addr. Never enable this on an
	// untrusted network: the API can sign with the keys users upload.
	AllowRemote bool
	// Static holds the web UI (index.html at its root).
	Static fs.FS
	// Version is reported by /api/meta and sent as the online User-Agent.
	Version string
	// Logger receives request logs; nil means slog.Default().
	Logger *slog.Logger

	token      string       // fixed session token instead of a random one; set by tests
	httpClient *http.Client // client for outbound requests; set by tests
	keyserver  string       // keys.openpgp.org lookup URL override; set by tests
}

// shutdownTimeout bounds the graceful shutdown in Serve; tests shorten it.
var shutdownTimeout = 5 * time.Second

// Server is the editor's HTTP server.
type Server struct {
	cfg      Config
	token    string
	listener net.Listener
	http     *http.Server
	log      *slog.Logger
}

// New validates cfg, opens the listener and prepares the handler. Call
// Serve to start accepting connections.
func New(cfg Config) (*Server, error) {
	if cfg.Static == nil {
		return nil, errors.New("server: Static file system is required")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if err := checkAddr(cfg.Addr, cfg.AllowRemote); err != nil {
		return nil, err
	}
	token := cfg.token
	if token == "" {
		token = newToken()
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", cfg.Addr, err)
	}

	s := &Server{cfg: cfg, token: token, listener: ln, log: cfg.Logger}
	s.http = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Generous: RSA 4096 key generation and online checks take time.
		WriteTimeout:   2 * time.Minute,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 32 << 10,
		ErrorLog:       slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}
	return s, nil
}

// checkAddr refuses non-loopback addresses unless explicitly allowed.
func checkAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if !allowRemote {
		return fmt.Errorf("refusing to listen on non-loopback address %q (use --allow-remote if you really need this)", addr)
	}
	return nil
}

// newToken returns 32 random bytes, hex encoded. crypto/rand.Read never
// returns an error (it aborts the program if the OS source fails).
func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Port returns the TCP port the server listens on.
func (s *Server) Port() int {
	if a, ok := s.listener.Addr().(*net.TCPAddr); ok {
		return a.Port
	}
	return 0
}

// URL returns the address to open in a browser, including the session
// token in the fragment.
func (s *Server) URL() string {
	host, _, _ := net.SplitHostPort(s.listener.Addr().String())
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	return "http://" + host + ":" + strconv.Itoa(s.Port()) + "/#token=" + s.token
}

// Serve accepts connections until ctx is canceled, then shuts down
// gracefully (waiting up to five seconds for in-flight requests).
func (s *Server) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() { errCh <- s.http.Serve(s.listener) }()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.http.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	}
}

// routes wires all handlers and middleware.
func (s *Server) routes() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/meta", s.handleMeta)
	api.HandleFunc("POST /api/document/validate", s.handleValidate)
	api.HandleFunc("POST /api/document/parse", s.handleParse)
	api.HandleFunc("POST /api/keys/generate", s.handleKeyGenerate)
	api.HandleFunc("POST /api/keys/inspect", s.handleKeyInspect)
	api.HandleFunc("POST /api/sign", s.handleSign)
	api.HandleFunc("POST /api/verify", s.handleVerify)
	api.HandleFunc("POST /api/guides", s.handleGuides)
	api.HandleFunc("POST /api/export", s.handleExport)
	api.HandleFunc("POST /api/check", s.handleCheck)
	api.HandleFunc("POST /api/fetch", s.handleFetch)
	api.HandleFunc("POST /api/links", s.handleLinks)

	mux := http.NewServeMux()
	mux.Handle("/api/", s.requireToken(s.requireSameOrigin(api)))
	mux.Handle("/", staticHandler(s.cfg.Static))

	return s.recoverPanics(s.securityHeaders(s.checkHost(s.logRequests(mux))))
}
