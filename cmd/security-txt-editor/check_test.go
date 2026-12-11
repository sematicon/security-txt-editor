// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sematicon/security-txt-editor/internal/online"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// newSecurityTxtServer serves body as /.well-known/security.txt over plain
// HTTP on the loopback interface.
func newSecurityTxtServer(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/security.txt" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/.well-known/security.txt"
}

func TestCheckOnlineText(t *testing.T) {
	target := newSecurityTxtServer(t, "Contact: mailto:security@example.com\n")
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"check", "--no-fetch-key", target}, env); code != 1 {
		t.Fatalf("plain HTTP must fail, got %d: %s", code, errOut)
	}
	for _, want := range []string{"Checked " + target, "plain HTTP", "RFC 9116 findings:", "Result: fail"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckOnlineJSONWithKey(t *testing.T) {
	target := newSecurityTxtServer(t, "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n")
	key := filepath.Join(t.TempDir(), "public.asc")
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"check", "--json", "--key", key, target}, env); code != 1 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	var rep online.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Overall != online.StatusFail || len(rep.Results) == 0 {
		t.Errorf("report: %+v", rep)
	}
}

func TestCheckErrors(t *testing.T) {
	env, _, errOut := newEnv("")
	if code := dispatch([]string{"check"}, env); code != 2 || !strings.Contains(errOut.String(), "usage:") {
		t.Errorf("no target: code %d", code)
	}
	env, _, _ = newEnv("")
	if code := dispatch([]string{"check", "--bogus", "example.com"}, env); code != 2 {
		t.Errorf("bad flag: code %d", code)
	}
	env, _, errOut = newEnv("")
	missing := filepath.Join(t.TempDir(), "missing.asc")
	if code := dispatch([]string{"check", "--key", missing, "example.com"}, env); code != 1 || !strings.Contains(errOut.String(), "error:") {
		t.Errorf("missing key: code %d: %s", code, errOut)
	}
	env, _, errOut = newEnv("")
	if code := dispatch([]string{"check", "ftp://example.com"}, env); code != 2 || !strings.Contains(errOut.String(), "unsupported scheme") {
		t.Errorf("bad target: code %d: %s", code, errOut)
	}
}

// TestCheckPass covers a passing report, which needs HTTPS and is
// therefore produced by a stub instead of a real server.
func TestCheckPass(t *testing.T) {
	old := onlineRun
	t.Cleanup(func() { onlineRun = old })
	var gotOpts online.Options
	onlineRun = func(_ context.Context, target string, opts online.Options) (*online.Report, error) {
		gotOpts = opts
		return &online.Report{
			Target:  target,
			Overall: online.StatusPass,
			Results: []online.Result{
				{Code: "online.https", Status: online.StatusPass, Params: securitytxt.Params{"tls": "TLS 1.3"}},
				{Code: "custom.code", Status: online.StatusInfo},
			},
		}, nil
	}
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"check", "example.com"}, env); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	for _, want := range []string{"Checked example.com", "✓ served over HTTPS (TLS 1.3)", "i custom.code", "Result: pass"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "findings") {
		t.Errorf("unexpected findings section:\n%s", out)
	}
	if !gotOpts.FetchKey || gotOpts.UserAgent != "security-txt-editor/"+version {
		t.Errorf("options: %+v", gotOpts)
	}
}
