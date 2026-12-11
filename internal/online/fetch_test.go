// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingClient returns a client whose every request fails at transport level.
func failingClient() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("simulated network failure")
	})}
}

// plainServer starts a plain-http test server for the given handler.
func plainServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// TestPublicOnlyControl covers every branch of the guarded dial hook.
func TestPublicOnlyControl(t *testing.T) {
	tests := []struct {
		address string
		wantErr bool
		private bool
	}{
		{"8.8.8.8:443", false, false},
		{"[2001:4860:4860::8888]:443", false, false},
		{"127.0.0.1:443", true, true},
		{"example.com:443", true, true}, // not an IP: refused
		{"no-port", true, false},
	}
	for _, tt := range tests {
		err := publicOnlyControl("tcp", tt.address, nil)
		if (err != nil) != tt.wantErr || errors.Is(err, ErrPrivateAddress) != tt.private {
			t.Errorf("publicOnlyControl(%q) = %v", tt.address, err)
		}
	}
}

// TestFetchErrors covers request construction, redirect limit and body
// read failures.
func TestFetchErrors(t *testing.T) {
	loop := plainServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
	})
	short := plainServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	})
	tests := []struct {
		name, url, want string
	}{
		{"bad url", "http://exa mple.com/", "invalid"},
		{"redirect loop", loop.URL + "/a", "stopped after 5 redirects"},
		{"short body", short.URL, "read body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fetch(context.Background(), http.DefaultClient, tt.url, "test")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestFetchTruncates checks that oversized bodies are cut at maxBodySize.
func TestFetchTruncates(t *testing.T) {
	srv := plainServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxBodySize+10))
	})
	resp, err := fetch(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil || !resp.Truncated || len(resp.Body) != maxBodySize || resp.TLSVersion != "" {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
}

// TestShortError checks that long messages are shortened.
func TestShortError(t *testing.T) {
	if got := shortError(errors.New("x")); got != "x" {
		t.Errorf("short message changed: %q", got)
	}
	got := shortError(errors.New(strings.Repeat("a", 300)))
	if !strings.HasPrefix(got, strings.Repeat("a", 200)) || !strings.HasSuffix(got, "…") || len(got) != 200+len("…") {
		t.Errorf("long message not trimmed: %q", got)
	}
}

// TestFinishEmptyReport checks that a report without results fails.
func TestFinishEmptyReport(t *testing.T) {
	var rep Report
	rep.finish()
	if rep.Overall != StatusFail {
		t.Errorf("overall = %s", rep.Overall)
	}
}

// TestRunInvalidTarget checks that a bad target is an error, not a report.
func TestRunInvalidTarget(t *testing.T) {
	if rep, err := Run(context.Background(), " ", Options{}); err == nil || rep != nil {
		t.Errorf("Run = %v, %v", rep, err)
	}
}

// TestRunUnreachable reports every failed candidate.
func TestRunUnreachable(t *testing.T) {
	rep, err := Run(context.Background(), "example.com", Options{Client: failingClient()})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Tried) != 2 || len(rep.Results) != 2 || rep.Overall != StatusFail ||
		status(rep, "online.unreachable") != StatusFail || rep.URL != "" {
		t.Errorf("report = %+v", rep)
	}
}

// TestRunDefaults uses the built-in clients and clock against a plain-http
// server: the default client may reach loopback, and http is flagged.
func TestRunDefaults(t *testing.T) {
	srv := plainServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(goodBody))
	})
	rep, err := Run(context.Background(), srv.URL, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if status(rep, "online.http") != StatusFail || rep.CheckedAt.IsZero() || rep.TLS != "" {
		t.Errorf("results: %+v", rep.Results)
	}
}

// TestFetch covers the download used by the editor's import.
func TestFetch(t *testing.T) {
	srv := plainServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(goodBody))
		case "/big.txt":
			_, _ = w.Write(make([]byte, securitytxt.MaxFileSize+1))
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()

	// Falls back to the legacy location with the default client.
	got, err := Fetch(ctx, srv.URL, nil, "test")
	if err != nil || got.Text != goodBody || got.URL != srv.URL+"/security.txt" || got.ContentType != "text/plain" {
		t.Fatalf("Fetch = %+v, %v", got, err)
	}

	tests := []struct {
		name   string
		target string
		client *http.Client
		want   string
	}{
		{"invalid target", "", nil, "enter a domain"},
		{"http status", srv.URL + "/missing.txt", nil, "HTTP 404"},
		{"too large", srv.URL + "/big.txt", nil, securitytxt.ErrTooLarge.Error()},
		{"transport", "example.com", failingClient(), "simulated network failure"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Fetch(ctx, tt.target, tt.client, "test")
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Fetch = %+v, %v; want error %q", got, err, tt.want)
			}
		})
	}
}
