// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestAllowedHost(t *testing.T) {
	ip := func(s string) *net.TCPAddr { return &net.TCPAddr{IP: net.ParseIP(s), Port: 1} }
	for _, tc := range []struct {
		name   string
		addr   net.Addr
		remote bool
		host   string
		want   bool
	}{
		{"localhost", ip("127.0.0.1"), false, "localhost", true},
		{"loopback v4", ip("127.0.0.1"), false, "127.0.0.1", true},
		{"loopback v6", ip("127.0.0.1"), false, "[::1]", true},
		{"name", ip("127.0.0.1"), true, "evil.example", false},
		{"remote ip without opt-in", ip("0.0.0.0"), false, "192.0.2.1", false},
		{"any address", ip("0.0.0.0"), true, "192.0.2.1", true},
		{"own address", ip("192.0.2.5"), true, "192.0.2.5", true},
		{"other address", ip("192.0.2.5"), true, "192.0.2.6", false},
		{"non-TCP listener", &net.UnixAddr{Name: "x", Net: "unix"}, true, "192.0.2.1", false},
	} {
		s := &Server{cfg: Config{AllowRemote: tc.remote}, listener: fakeListener{tc.addr}}
		if got := s.allowedHost(tc.host); got != tc.want {
			t.Errorf("%s: allowedHost(%q) = %v", tc.name, tc.host, got)
		}
	}
}

func TestRecoverPanics(t *testing.T) {
	s := &Server{log: discardLogger()}
	h := s.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("secret value")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/x", nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") ||
		!strings.Contains(rec.Body.String(), "internal error") {
		t.Errorf("panic response %d: %s", rec.Code, rec.Body)
	}
}

func TestRecoverPanicsRepanicsAbort(t *testing.T) {
	s := &Server{log: discardLogger()}
	h := s.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer func() {
		if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want ErrAbortHandler", err)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	t.Error("ErrAbortHandler was swallowed")
}

func TestSameOriginAccepted(t *testing.T) {
	s := newTestServer(t)
	origin := "http://127.0.0.1:" + strconv.Itoa(s.Port())
	rec := do(t, s, "POST", "/api/document/parse", `{"text":""}`, func(r *http.Request) {
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
	})
	if rec.Code != http.StatusOK {
		t.Errorf("same origin: %d %s", rec.Code, rec.Body)
	}
}

func TestOriginAndContentTypeVariants(t *testing.T) {
	s := newTestServer(t)
	for _, tc := range []struct {
		origin, ctype string
		want          int
	}{
		{"http://[::1", "application/json", http.StatusForbidden},
		{"", "", http.StatusUnsupportedMediaType},
		{"", "application/json; =broken", http.StatusUnsupportedMediaType},
	} {
		rec := do(t, s, "POST", "/api/document/parse", `{"text":""}`, func(r *http.Request) {
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			r.Header.Set("Content-Type", tc.ctype)
		})
		if rec.Code != tc.want {
			t.Errorf("origin %q type %q: %d, want %d", tc.origin, tc.ctype, rec.Code, tc.want)
		}
	}
}

func TestStaticMethodsAndCaching(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "POST", "/", "", nil)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST /: %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(t, s, "HEAD", "/js/app.js", "", nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Errorf("HEAD js: %d len %d cache %q", rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
	}
	rec = do(t, s, "GET", "/", "", nil)
	if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-cache" ||
		!strings.Contains(rec.Body.String(), "<title>") {
		t.Errorf("index: %v %s", rec.Header(), rec.Body)
	}
	if rec := do(t, s, "GET", "/missing.js", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("missing file: %d", rec.Code)
	}
	if rec := do(t, s, "GET", "/js/", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("directory: %d", rec.Code)
	}
}
