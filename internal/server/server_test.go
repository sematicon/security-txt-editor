// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const testToken = "test-token"

// newTestServer creates a server on a random loopback port with a fixed
// token and an in-memory UI.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{
		Static: fstest.MapFS{
			"index.html": {Data: []byte("<!doctype html><title>t</title>")},
			"js/app.js":  {Data: []byte("console.log(1)")},
			"secret.go":  {Data: []byte("package x")},
		},
		Version: "test",
		token:   testToken,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.listener.Close() })
	return s
}

// do sends a request through the full middleware chain.
func do(t *testing.T, s *Server, method, path, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:" + strconv.Itoa(s.Port())
	req.Header.Set("Authorization", "Bearer "+testToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(rec, req)
	return rec
}

func TestRefusesNonLoopbackWithoutOptIn(t *testing.T) {
	_, err := New(Config{Addr: "0.0.0.0:0", Static: fstest.MapFS{}})
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Errorf("err = %v", err)
	}
}

func TestURLContainsTokenInFragment(t *testing.T) {
	s := newTestServer(t)
	if !strings.Contains(s.URL(), "/#token="+testToken) {
		t.Errorf("URL = %s", s.URL())
	}
}

func TestAPIRequiresToken(t *testing.T) {
	s := newTestServer(t)
	for _, auth := range []string{"", "Bearer wrong", testToken} {
		rec := do(t, s, "GET", "/api/meta", "", func(r *http.Request) { r.Header.Set("Authorization", auth) })
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("auth %q: status %d", auth, rec.Code)
		}
	}
	if rec := do(t, s, "GET", "/api/meta", "", nil); rec.Code != http.StatusOK {
		t.Errorf("valid token: status %d", rec.Code)
	}
}

func TestRejectsForeignHost(t *testing.T) {
	s := newTestServer(t)
	for _, host := range []string{"evil.example:" + strconv.Itoa(s.Port()), "127.0.0.1:1", "127.0.0.1"} {
		rec := do(t, s, "GET", "/api/meta", "", func(r *http.Request) { r.Host = host })
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %q: status %d", host, rec.Code)
		}
	}
	rec := do(t, s, "GET", "/", "", func(r *http.Request) { r.Host = "localhost:" + strconv.Itoa(s.Port()) })
	if rec.Code != http.StatusOK {
		t.Errorf("localhost rejected: %d", rec.Code)
	}
}

func TestRejectsCrossOriginAndNonJSON(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "POST", "/api/document/parse", `{"text":""}`, func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example")
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d", rec.Code)
	}
	rec = do(t, s, "POST", "/api/document/parse", `{"text":""}`, func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain body: %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "GET", "/", "", nil)
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q", header, got)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("weak CSP: %s", csp)
	}
	if got := do(t, s, "GET", "/api/meta", "", nil).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("API Cache-Control = %q", got)
	}
}

func TestStaticFiles(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "GET", "/js/app.js", "", nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Errorf("js: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, path := range []string{"/secret.go", "/nope.css"} {
		if rec := do(t, s, "GET", path, "", nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", path, rec.Code)
		}
	}
	// Path traversal straight into the static handler (bypassing the mux,
	// which would redirect to the cleaned path first).
	h := staticHandler(fstest.MapFS{"index.html": {Data: []byte("x")}})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "/../../etc/passwd.txt"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("traversal: status %d", rec.Code)
	}
}

func TestValidateEndpoint(t *testing.T) {
	s := newTestServer(t)
	body := `{"document":{"fields":[{"name":"contact","value":"mailto:a@example.com","comments":["Hi"]}]},"signed":false}`
	rec := do(t, s, "POST", "/api/document/validate", body, nil)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var res validateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Text != "# Hi\nContact: mailto:a@example.com\n" {
		t.Errorf("text = %q", res.Text)
	}
	found := false
	for _, i := range res.Issues {
		found = found || (i.Code == "field.missing" && i.Field == "Expires")
	}
	if !found {
		t.Errorf("missing Expires not reported: %+v", res.Issues)
	}
}

func TestDecodeRejectsUnknownFieldsAndLargeBodies(t *testing.T) {
	s := newTestServer(t)
	if rec := do(t, s, "POST", "/api/document/parse", `{"text":"","evil":1}`, nil); rec.Code != 400 {
		t.Errorf("unknown field: %d", rec.Code)
	}
	big := `{"text":"` + strings.Repeat("a", maxRequestBody) + `"}`
	if rec := do(t, s, "POST", "/api/document/parse", big, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("large body: %d", rec.Code)
	}
}

// TestKeygenSignVerifyFlow exercises the whole signing workflow via HTTP.
func TestKeygenSignVerifyFlow(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "POST", "/api/keys/generate",
		`{"name":"Sec","email":"sec@example.com","algorithm":"ed25519","lifetimeDays":365,"passphrase":"a long enough passphrase"}`, nil)
	if rec.Code != 200 {
		t.Fatalf("keygen %d: %s", rec.Code, rec.Body)
	}
	var kp struct{ PublicKey, PrivateKey string }
	_ = json.Unmarshal(rec.Body.Bytes(), &kp)

	signReq, _ := json.Marshal(map[string]any{
		"text":       "Contact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\n",
		"privateKey": kp.PrivateKey, "passphrase": "a long enough passphrase",
	})
	rec = do(t, s, "POST", "/api/sign", string(signReq), nil)
	if rec.Code != 200 {
		t.Fatalf("sign %d: %s", rec.Code, rec.Body)
	}
	var sr signResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sr)
	if !sr.Verification.Valid || !strings.HasPrefix(sr.Signed, "-----BEGIN PGP SIGNED MESSAGE-----") {
		t.Fatalf("bad sign response %+v", sr)
	}

	wrong, _ := json.Marshal(map[string]any{"text": "Contact: x\n", "privateKey": kp.PrivateKey, "passphrase": "nope nope nope"})
	if rec := do(t, s, "POST", "/api/sign", string(wrong), nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong passphrase: %d", rec.Code)
	}

	verifyReq, _ := json.Marshal(map[string]any{"text": sr.Signed, "publicKey": kp.PublicKey})
	rec = do(t, s, "POST", "/api/verify", string(verifyReq), nil)
	var vr parseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &vr)
	if rec.Code != 200 || vr.Signature == nil || !vr.Signature.Valid || len(vr.Document.Fields) != 2 {
		t.Errorf("verify %d: %s", rec.Code, rec.Body)
	}

	exportReq, _ := json.Marshal(map[string]any{"text": sr.Signed, "publicKey": kp.PublicKey})
	rec = do(t, s, "POST", "/api/export", string(exportReq), nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("export %d: %s", rec.Code, rec.Body)
	}
	if _, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len())); err != nil {
		t.Errorf("invalid zip: %v", err)
	}

	leak, _ := json.Marshal(map[string]any{"text": sr.Signed, "publicKey": kp.PrivateKey})
	if rec := do(t, s, "POST", "/api/export", string(leak), nil); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("private key export not refused: %d", rec.Code)
	}
}
