// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// fakeListener is a net.Listener that only reports an address; it lets
// tests exercise address dependent code without binding real sockets.
type fakeListener struct{ addr net.Addr }

func (l fakeListener) Accept() (net.Conn, error) { return nil, errors.New("fake listener") }
func (l fakeListener) Close() error              { return nil }
func (l fakeListener) Addr() net.Addr            { return l.addr }

// discardLogger drops all log output.
func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNewRequiresStatic(t *testing.T) {
	if _, err := New(Config{}); err == nil || !strings.Contains(err.Error(), "Static") {
		t.Errorf("err = %v", err)
	}
}

func TestNewInvalidAddr(t *testing.T) {
	if _, err := New(Config{Addr: "no-port", Static: fstest.MapFS{}}); err == nil || !strings.Contains(err.Error(), "invalid listen address") {
		t.Errorf("err = %v", err)
	}
}

func TestNewListenError(t *testing.T) {
	_, err := New(Config{Addr: "127.0.0.1:99999", Static: fstest.MapFS{}, Logger: discardLogger()})
	if err == nil || !strings.Contains(err.Error(), "listen on") {
		t.Errorf("err = %v", err)
	}
}

func TestNewDefaults(t *testing.T) {
	s, err := New(Config{Static: fstest.MapFS{}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	if len(s.token) != 64 {
		t.Errorf("token %q is not 32 hex encoded bytes", s.token)
	}
	if s.log == nil || s.cfg.Addr != "127.0.0.1:0" || s.Port() == 0 {
		t.Errorf("defaults not applied: addr %q port %d", s.cfg.Addr, s.Port())
	}
	if a, b := newToken(), newToken(); a == b {
		t.Error("tokens are not random")
	}
}

func TestCheckAddr(t *testing.T) {
	for _, tc := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"localhost:0", false, true},
		{"127.0.0.1:8080", false, true},
		{"[::1]:0", false, true},
		{"0.0.0.0:0", false, false},
		{"10.0.0.1:80", false, false},
		{"example.com:80", false, false},
		{"0.0.0.0:0", true, true},
		{"example.com:80", true, true},
		{"missing-port", true, false},
	} {
		err := checkAddr(tc.addr, tc.remote)
		if (err == nil) != tc.ok {
			t.Errorf("checkAddr(%q, %v) = %v", tc.addr, tc.remote, err)
		}
	}
}

func TestPortAndURLWithOtherAddresses(t *testing.T) {
	s := &Server{token: "tok", listener: fakeListener{&net.TCPAddr{IP: net.IPv6loopback, Port: 8080}}}
	if got, want := s.URL(), "http://[::1]:8080/#token=tok"; got != want {
		t.Errorf("URL = %q, want %q", got, want)
	}
	s.listener = fakeListener{&net.UnixAddr{Name: "sock", Net: "unix"}}
	if s.Port() != 0 {
		t.Errorf("Port of non-TCP listener = %d", s.Port())
	}
}

// waitServing blocks until Serve answers a request. The listener is open
// before Serve runs, so the request waits in the accept queue and no
// polling is needed.
func waitServing(t *testing.T, s *Server) {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", s.Port()))
	if err != nil {
		t.Fatalf("server did not answer: %v", err)
	}
	_ = resp.Body.Close()
}

// serveAsync runs Serve in the background and returns its result channel.
func serveAsync(ctx context.Context, s *Server) <-chan error {
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	return done
}

// result waits for Serve to return.
func result(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
		return nil
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	s := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := serveAsync(ctx, s)
	waitServing(t, s)
	cancel()
	if err := result(t, done); err != nil {
		t.Errorf("Serve = %v", err)
	}
}

func TestServeReturnsNilWhenClosed(t *testing.T) {
	s := newTestServer(t)
	done := serveAsync(context.Background(), s)
	waitServing(t, s)
	_ = s.http.Close()
	if err := result(t, done); err != nil {
		t.Errorf("Serve = %v", err)
	}
}

func TestServeListenerError(t *testing.T) {
	s := newTestServer(t)
	_ = s.listener.Close()
	if err := result(t, serveAsync(context.Background(), s)); err == nil {
		t.Error("Serve on a closed listener returned nil")
	}
}

func TestServeShutdownTimeout(t *testing.T) {
	old := shutdownTimeout
	shutdownTimeout = 20 * time.Millisecond
	t.Cleanup(func() { shutdownTimeout = old })

	s := newTestServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s.http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := serveAsync(ctx, s)

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", s.Port())); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-entered
	cancel()
	err := result(t, done)
	close(release)
	<-reqDone
	if err == nil || !strings.Contains(err.Error(), "shutdown") {
		t.Errorf("Serve = %v, want shutdown timeout", err)
	}
}
