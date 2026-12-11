// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// site is a TLS test server whose routes can be set after it started
// (bodies often need to contain the server's own URL).
type site struct {
	*httptest.Server
	mu     sync.Mutex
	routes map[string][2]string
}

// newSite starts an empty site; unknown paths return 404.
func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{routes: map[string][2]string{}}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		route, ok := s.routes[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", route[0])
		_, _ = w.Write([]byte(route[1]))
	}))
	// Parallel link checks may leave half-open handshakes at shutdown;
	// keep their harmless errors out of the test log.
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// set registers a route.
func (s *site) set(path, contentType, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[path] = [2]string{contentType, body}
}

// fingerprint returns the fingerprint of an armored public key.
func fingerprint(t *testing.T, key string) string {
	t.Helper()
	infos, err := pgpsign.Inspect([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return infos[0].Fingerprint
}

// csafMeta builds a provider-metadata.json document.
func csafMeta(version, canonical string) string {
	return `{"canonical_url":"` + canonical + `","last_updated":"2026-01-01T00:00:00Z",` +
		`"list_on_CSAF_aggregators":true,"metadata_version":"` + version + `",` +
		`"mirror_on_CSAF_aggregators":true,"publisher":{"name":"ACME"},"role":"csaf_trusted_provider"}`
}

// TestCheckKeyBody covers every verdict on a downloaded key.
func TestCheckKeyBody(t *testing.T) {
	k := fixtures(t)
	realNow := time.Now()
	tests := []struct {
		name, key string
		now       time.Time
		status    Status
		code      string
	}{
		{"garbage", "not a key", realNow, StatusFail, "links.key.invalid"},
		{"private", k.private, realNow, StatusFail, "links.key.private"},
		{"expired", k.expiring, k.expiresAt.Add(time.Hour), StatusFail, "links.key.expired"},
		{"no encryption", k.noEncrypt, realNow, StatusWarn, "links.key.no-encryption"},
		{"expiring", k.expiring, k.expiresAt.Add(-10 * 24 * time.Hour), StatusWarn, "links.key.expiring"},
		{"ok without expiry", k.public, realNow, StatusPass, "links.key.ok"},
		{"ok with expiry", k.expiring, realNow, StatusPass, "links.key.ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := checkKeyBody([]byte(tt.key), tt.now)
			if r.Status != tt.status || r.Code != tt.code {
				t.Errorf("got %s/%s, want %s/%s", r.Status, r.Code, tt.status, tt.code)
			}
		})
	}
	if r := checkKeyBody([]byte(k.public), realNow); r.Params["expires"] != "—" || r.Key == nil {
		t.Errorf("no-expiry params: %+v", r)
	}
	if r := checkKeyBody([]byte(k.expiring), realNow); r.Params["expires"] != k.expiresAt.Format(time.DateOnly) {
		t.Errorf("expiry params: %+v", r.Params)
	}
}

// TestCheckKeyserver covers the openpgp4fpr: lookup.
func TestCheckKeyserver(t *testing.T) {
	k := fixtures(t)
	fpr := fingerprint(t, k.public)
	s := newSite(t)
	s.set("/vks/"+fpr, "application/pgp-keys", k.public)
	s.set("/vks/"+strings.Repeat("B", 40), "application/pgp-keys", "garbage")
	s.set("/vks/"+strings.Repeat("C", 64), "text/plain", "")
	srvErr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvErr.Close()

	spaced := strings.ToLower(fpr[:20] + " " + fpr[20:])
	tests := []struct {
		name, keyserver, fpr string
		status               Status
		code                 string
		http                 int
	}{
		{"malformed", s.URL + "/vks/", "1234", StatusFail, "links.key.invalid", 0},
		{"found", s.URL + "/vks/", spaced, StatusPass, "links.key.keyserver", 200},
		{"invalid key", s.URL + "/vks/", strings.Repeat("b", 40), StatusFail, "links.key.invalid", 200},
		{"not found", s.URL + "/vks/", strings.Repeat("a", 40), StatusWarn, "links.key.not-found", 404},
		{"server error", srvErr.URL + "/", strings.Repeat("c", 64), StatusWarn, "links.http", 500},
		{"unreachable", "http://exa mple.com/", strings.Repeat("c", 64), StatusWarn, "links.unreachable", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := LinkOptions{Client: s.Client(), Keyserver: tt.keyserver, Now: time.Now(), UserAgent: "test"}
			r := checkKeyserver(context.Background(), tt.fpr, opts)
			if r.Status != tt.status || r.Code != tt.code || r.HTTPStatus != tt.http {
				t.Errorf("got %+v, want %s/%s/%d", r, tt.status, tt.code, tt.http)
			}
		})
	}
}

// TestCheckCSAF covers the provider-metadata validation.
func TestCheckCSAF(t *testing.T) {
	const req = "https://example.com/.well-known/csaf/provider-metadata.json"
	const final = "https://cdn.example.com/provider-metadata.json"
	tests := []struct {
		name, body, ctype string
		status            Status
		code              string
	}{
		{"not json", "<html>", "application/json", StatusFail, "links.csaf.json"},
		{"missing fields", `{"role":"csaf_publisher"}`, "application/json", StatusFail, "links.csaf.missing"},
		{"old version", csafMeta("1.0", req), "application/json", StatusWarn, "links.csaf.version"},
		{"foreign canonical", csafMeta("2.0", "https://other.example/pm.json"), "application/json", StatusWarn, "links.csaf.canonical"},
		{"content type", csafMeta("2.0", ""), "text/plain", StatusWarn, "links.csaf.content-type"},
		{"ok via requested", csafMeta("2.0", req), "application/json; charset=utf-8", StatusPass, "links.csaf.ok"},
		{"ok via final", csafMeta("2.0", final), "application/json", StatusPass, "links.csaf.ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &response{URL: final, Status: 200, ContentType: tt.ctype, Body: []byte(tt.body)}
			r := checkCSAF(resp, req)
			if r.Status != tt.status || r.Code != tt.code {
				t.Errorf("got %+v, want %s/%s", r, tt.status, tt.code)
			}
		})
	}
	r := checkCSAF(&response{URL: req, ContentType: "application/json", Body: []byte(csafMeta("2.0", req))}, req)
	if r.Params["role"] != "trusted_provider" || r.Params["publisher"] != "ACME" {
		t.Errorf("params = %v", r.Params)
	}
	if r := checkCSAF(&response{Body: []byte(`{}`)}, req); r.Params["fields"] != strings.Join(csafRequired, ", ") {
		t.Errorf("missing = %v", r.Params)
	}
}

// TestCheckCanonicalBody covers the comparison of Canonical locations.
func TestCheckCanonicalBody(t *testing.T) {
	k := fixtures(t)
	rendered := renderText(t, goodBody)
	crlf := strings.ReplaceAll(rendered, "\n", "\r\n") + "\r\n\r\n"
	tests := []struct {
		name, body, rendered string
		status               Status
		code                 string
	}{
		{"malformed signature", "-----BEGIN PGP SIGNED MESSAGE-----\ngarbage", "", StatusFail, "links.canonical.not-securitytxt"},
		{"not utf-8", "\xff\xfe", "", StatusFail, "links.canonical.not-securitytxt"},
		{"no contact", "<html>hello</html>", "", StatusFail, "links.canonical.not-securitytxt"},
		{"signed", string(k.sign([]byte(goodBody))), "", StatusPass, "links.canonical.ok"},
		{"differs", goodBody, "Contact: mailto:other@example.com\n", StatusWarn, "links.canonical.differs"},
		{"same modulo line endings", goodBody, crlf, StatusPass, "links.canonical.ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := checkCanonicalBody([]byte(tt.body), tt.rendered)
			if r.Status != tt.status || r.Code != tt.code {
				t.Errorf("got %+v, want %s/%s", r, tt.status, tt.code)
			}
		})
	}
}

// TestCheckLinks runs the full link check against a test site.
func TestCheckLinks(t *testing.T) {
	k := fixtures(t)
	s := newSite(t)
	s.set("/policy", "text/html", "policy")
	s.set("/key.asc", "application/pgp-keys", k.public)
	s.set("/vks/"+fingerprint(t, k.public), "application/pgp-keys", k.public)
	s.set("/csaf.json", "application/json", csafMeta("2.0", s.URL+"/csaf.json"))
	s.set("/.well-known/security.txt", "text/plain", goodBody)

	doc := &securitytxt.Document{Fields: []securitytxt.Field{
		{Name: "contact", Value: "mailto:security@example.com"}, // skipped scheme
		{Name: "Expires", Value: "2027-01-01T00:00:00Z"},        // not a link
		{Name: "Preferred-Languages", Value: "en"},              // not a link
		{Name: "X-Custom", Value: s.URL + "/policy"},            // unknown field
		{Name: "Policy", Value: "  "},                           // empty
		{Name: "Policy", Value: s.URL + "/policy"},
		{Name: "Hiring", Value: s.URL + "/missing"},
		{Name: "Encryption", Value: s.URL + "/key.asc"},
		{Name: "Encryption", Value: "openpgp4fpr:" + fingerprint(t, k.public)},
		{Name: "CSAF", Value: s.URL + "/csaf.json"},
		{Name: "Canonical", Value: s.URL + "/.well-known/security.txt"},
		{Name: "Acknowledgments", Value: "http://exa mple.com/"},
	}}
	got := CheckLinks(context.Background(), doc, LinkOptions{
		Client: s.Client(), UserAgent: "test", Now: time.Now(), Keyserver: s.URL + "/vks/",
		RenderedText: renderText(t, goodBody),
	})
	want := []struct {
		index  int
		field  string
		code   string
		status Status
		http   int
	}{
		{5, "Policy", "links.ok", StatusPass, 200},
		{6, "Hiring", "links.http", StatusFail, 404},
		{7, "Encryption", "links.key.ok", StatusPass, 200},
		{8, "Encryption", "links.key.keyserver", StatusPass, 200},
		{9, "CSAF", "links.csaf.ok", StatusPass, 200},
		{10, "Canonical", "links.canonical.ok", StatusPass, 200},
		{11, "Acknowledgments", "links.unreachable", StatusFail, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results: %+v", len(got), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Index != w.index || g.Field != w.field || g.Code != w.code || g.Status != w.status ||
			g.HTTPStatus != w.http || g.URL != doc.Fields[w.index].Value {
			t.Errorf("result %d = %+v, want %+v", i, g, w)
		}
	}
}

// renderText parses text and renders it the way the editor does.
func renderText(t *testing.T, text string) string {
	t.Helper()
	doc, _, err := securitytxt.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return securitytxt.Render(&doc)
}

// TestCheckLinksDefaults uses the default client, keyserver and clock and
// enforces the maxLinks limit.
func TestCheckLinksDefaults(t *testing.T) {
	var mu sync.Mutex
	var agents []string
	srv := plainServer(t, func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		agents = append(agents, r.UserAgent())
		mu.Unlock()
	})
	doc := &securitytxt.Document{}
	for range maxLinks + 6 {
		doc.Fields = append(doc.Fields, securitytxt.Field{Name: "Policy", Value: srv.URL + "/p"})
	}
	// A malformed fingerprint is rejected before any keyserver request.
	doc.Fields[0] = securitytxt.Field{Name: "Encryption", Value: "OPENPGP4FPR:xyz"}
	got := CheckLinks(context.Background(), doc, LinkOptions{})
	if len(got) != maxLinks || got[0].Code != "links.key.invalid" || got[1].Code != "links.ok" {
		t.Fatalf("got %d results, first %+v", len(got), got[0])
	}
	if len(agents) != maxLinks-1 || agents[0] != "security-txt-editor" {
		t.Errorf("requests = %d, agent %q", len(agents), agents)
	}
}

// TestCheckLinksText covers parsing before the link check.
func TestCheckLinksText(t *testing.T) {
	k := fixtures(t)
	s := newSite(t)
	s.set("/policy", "text/html", "ok")
	body := "Contact: mailto:a@example.com\nPolicy: " + s.URL + "/policy\n"
	opts := LinkOptions{Client: s.Client()}
	ctx := context.Background()

	for name, text := range map[string]string{"plain": body, "signed": string(k.sign([]byte(body)))} {
		got, err := CheckLinksText(ctx, []byte(text), opts)
		if err != nil || len(got) != 1 || got[0].Code != "links.ok" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := CheckLinksText(ctx, []byte("-----BEGIN PGP SIGNED MESSAGE-----\nx"), opts); err == nil {
		t.Error("malformed signature accepted")
	}
	if _, err := CheckLinksText(ctx, []byte("\xff"), opts); !errors.Is(err, errNoDocument) {
		t.Errorf("err = %v, want errNoDocument", err)
	}
}

// TestSummarizeLinks covers the aggregated report line.
func TestSummarizeLinks(t *testing.T) {
	tests := []struct {
		name     string
		statuses []Status
		code     string
		params   securitytxt.Params
	}{
		{"none", nil, "", nil},
		{"ok", []Status{StatusPass, StatusInfo}, "online.links.ok", p{"total": "2"}},
		{"warn", []Status{StatusPass, StatusWarn}, "online.links.warn", p{"count": "1", "total": "2"}},
		{"fail", []Status{StatusFail, StatusWarn, StatusFail}, "online.links.failed", p{"count": "2", "total": "3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var links []LinkResult
			for _, st := range tt.statuses {
				links = append(links, LinkResult{Status: st})
			}
			var rep Report
			summarizeLinks(&rep, links)
			if tt.code == "" {
				if len(rep.Results) != 0 {
					t.Errorf("unexpected results %+v", rep.Results)
				}
				return
			}
			if len(rep.Results) != 1 || rep.Results[0].Code != tt.code || !maps.Equal(rep.Results[0].Params, tt.params) {
				t.Errorf("got %+v, want %s %v", rep.Results, tt.code, tt.params)
			}
		})
	}
}
