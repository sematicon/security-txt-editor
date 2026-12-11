// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

const goodBody = "Contact: mailto:security@example.com\nExpires: 2026-12-01T00:00:00Z\n" +
	"Policy: https://example.com/policy\n"

// serve starts a TLS test server whose handler table maps paths to
// (content type, body). Unknown paths return 404.
func serve(t *testing.T, routes map[string][2]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/.well-known/security.txt", http.StatusMovedPermanently)
			return
		}
		route, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", route[0])
		_, _ = w.Write([]byte(route[1]))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// run executes Run against srv with the test server's trusted client.
func run(t *testing.T, srv *httptest.Server, target string, opts Options) *Report {
	t.Helper()
	opts.Client, opts.KeyClient, opts.Now = srv.Client(), srv.Client(), now
	rep, err := Run(context.Background(), target, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

// status returns the status of the result with code, or "" if absent.
func status(rep *Report, code string) Status {
	for _, r := range rep.Results {
		if r.Code == code {
			return r.Status
		}
	}
	return ""
}

func TestRunWellKnownPass(t *testing.T) {
	srv := serve(t, map[string][2]string{
		"/.well-known/security.txt": {"text/plain; charset=utf-8", goodBody},
	})
	rep := run(t, srv, srv.URL, Options{})
	for code, want := range map[string]Status{
		"online.https":               StatusPass,
		"online.location.well-known": StatusPass,
		"online.content-type.ok":     StatusPass,
		"online.expires.ok":          StatusPass,
		"online.signature.none":      StatusWarn,
	} {
		if got := status(rep, code); got != want {
			t.Errorf("%s = %q, want %q (results %+v)", code, got, want, rep.Results)
		}
	}
	if rep.DaysLeft == nil || *rep.DaysLeft != 183 {
		t.Errorf("days left = %v", rep.DaysLeft)
	}
	if rep.Overall != StatusWarn {
		t.Errorf("overall = %s", rep.Overall)
	}
}

func TestRunFallsBackToLegacyLocation(t *testing.T) {
	srv := serve(t, map[string][2]string{"/security.txt": {"text/plain; charset=utf-8", goodBody}})
	rep := run(t, srv, srv.URL, Options{})
	if status(rep, "online.location.legacy") != StatusWarn {
		t.Errorf("results: %+v", rep.Results)
	}
	if len(rep.Tried) != 2 {
		t.Errorf("tried = %v", rep.Tried)
	}
}

func TestRunCustomURL(t *testing.T) {
	srv := serve(t, map[string][2]string{"/custom/sec.txt": {"text/plain; charset=utf-8", goodBody}})
	rep := run(t, srv, srv.URL+"/custom/sec.txt", Options{})
	if status(rep, "online.location.custom") != StatusInfo || len(rep.Tried) != 1 {
		t.Errorf("results: %+v tried %v", rep.Results, rep.Tried)
	}
}

func TestRunDetectsDeliveryProblems(t *testing.T) {
	srv := serve(t, map[string][2]string{
		"/.well-known/security.txt": {"text/html", goodBody},
	})
	rep := run(t, srv, srv.URL, Options{})
	if status(rep, "online.content-type") != StatusFail || rep.Overall != StatusFail {
		t.Errorf("wrong content type not detected: %+v", rep.Results)
	}

	srv = serve(t, map[string][2]string{
		"/.well-known/security.txt": {"text/plain", "Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n"},
	})
	rep = run(t, srv, srv.URL, Options{})
	for _, code := range []string{"online.charset", "online.expires.past", "online.rfc.errors"} {
		if status(rep, code) == "" {
			t.Errorf("missing %s in %+v", code, rep.Results)
		}
	}
}

func TestRunNotFound(t *testing.T) {
	srv := serve(t, nil)
	rep := run(t, srv, srv.URL, Options{})
	if status(rep, "online.status") != StatusFail || rep.Overall != StatusFail {
		t.Errorf("results: %+v", rep.Results)
	}
}

func TestRunRedirect(t *testing.T) {
	srv := serve(t, map[string][2]string{
		"/.well-known/security.txt": {"text/plain; charset=utf-8", goodBody},
	})
	rep := run(t, srv, srv.URL+"/old", Options{})
	if status(rep, "online.redirect") != StatusInfo || len(rep.Redirects) != 1 {
		t.Errorf("redirect not recorded: %+v", rep)
	}
}

func TestRunVerifiesSignature(t *testing.T) {
	pass := "a very long test passphrase"
	kp, err := pgpsign.GenerateKey(pgpsign.KeyOptions{Name: "T", Passphrase: []byte(pass)})
	if err != nil {
		t.Fatal(err)
	}
	signed, _, err := pgpsign.SignWithArmoredKey([]byte(goodBody), []byte(kp.PrivateKey), []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(t, map[string][2]string{
		"/.well-known/security.txt": {"text/plain; charset=utf-8", string(signed)},
	})

	rep := run(t, srv, srv.URL, Options{PublicKey: []byte(kp.PublicKey)})
	if status(rep, "online.signature.valid") != StatusPass {
		t.Errorf("signature not verified: %+v", rep.Results)
	}
	// The served file lacks a Canonical matching the test server URL.
	if status(rep, "online.canonical.none") != StatusInfo {
		t.Errorf("canonical result missing: %+v", rep.Results)
	}

	rep = run(t, srv, srv.URL, Options{})
	if status(rep, "online.signature.unverified") != StatusWarn {
		t.Errorf("expected unverified warning: %+v", rep.Results)
	}
}

func TestCandidates(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"example.com", []string{"https://example.com/.well-known/security.txt", "https://example.com/security.txt"}},
		{"https://example.com/", []string{"https://example.com/.well-known/security.txt", "https://example.com/security.txt"}},
		{"http://localhost:8080", []string{"http://localhost:8080/.well-known/security.txt", "http://localhost:8080/security.txt"}},
		{"https://u:p@example.com/x/sec.txt#f", []string{"https://example.com/x/sec.txt"}},
	}
	for _, tt := range tests {
		got, err := candidates(tt.in)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("candidates(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "ftp://example.com", "https://"} {
		if _, err := candidates(bad); err == nil {
			t.Errorf("candidates(%q) should fail", bad)
		}
	}
}

func TestGuardedClientRefusesPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	_, err := fetch(context.Background(), newClient(true), srv.URL, "test")
	if !errors.Is(err, ErrPrivateAddress) {
		t.Errorf("loopback request not blocked: %v", err)
	}
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true,
		"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false,
		"169.254.169.254": false, "::1": false, "fd00::1": false, "0.0.0.0": false,
		"224.0.0.1": false, "ff02::1": false, "255.255.255.255": false,
	} {
		if got := isPublicIP(net.ParseIP(ip)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestSameURL(t *testing.T) {
	if !sameURL("https://Example.com/.well-known/security.txt", "https://example.com/.well-known/security.txt") {
		t.Error("host comparison must be case-insensitive")
	}
	if sameURL("https://a.example/security.txt", "https://b.example/security.txt") {
		t.Error("different hosts must not match")
	}
}
