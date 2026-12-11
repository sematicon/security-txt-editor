// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sematicon/security-txt-editor/internal/online"
)

// remoteSite is a local stand-in for a web site hosting a security.txt.
// Every outbound request of the online handlers goes to it.
func remoteSite(t *testing.T) *httptest.Server {
	t.Helper()
	var ts *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua != "security-txt-editor/test" {
			t.Errorf("User-Agent = %q", ua)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(validText() + "Canonical: " + ts.URL + "/.well-known/security.txt\n"))
	})
	mux.HandleFunc("GET /bad/security.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(malformedSigned))
	})
	mux.HandleFunc("GET /policy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<p>policy</p>"))
	})
	ts = httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// newOnlineServer returns an editor server whose outbound requests use
// the test site's client.
func newOnlineServer(t *testing.T, site *httptest.Server) *Server {
	t.Helper()
	s, err := New(Config{
		Static:     fstest.MapFS{},
		Version:    "test",
		token:      testToken,
		Logger:     discardLogger(),
		httpClient: site.Client(),
		keyserver:  site.URL + "/vks/",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.listener.Close() })
	return s
}

func TestCheckEndpoint(t *testing.T) {
	site := remoteSite(t)
	s := newOnlineServer(t, site)

	rec := do(t, s, "POST", "/api/check", `{"target":"ftp://example.com"}`, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(errorOf(t, rec.Body.Bytes()), "scheme") {
		t.Errorf("bad target: %d %s", rec.Code, rec.Body)
	}

	rec = do(t, s, "POST", "/api/check", jsonBody(t, checkRequest{Target: site.URL}), nil)
	var rep online.Report
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	if rec.Code != http.StatusOK || rep.URL != site.URL+"/.well-known/security.txt" || rep.Document == nil ||
		len(rep.Results) == 0 {
		t.Errorf("check: %d %s", rec.Code, rec.Body)
	}
}

func TestFetchEndpoint(t *testing.T) {
	site := remoteSite(t)
	s := newOnlineServer(t, site)

	rec := do(t, s, "POST", "/api/fetch", jsonBody(t, fetchRequest{Target: site.URL}), nil)
	var res struct {
		URL      string `json:"url"`
		Text     string `json:"text"`
		Signed   bool   `json:"signed"`
		Document struct {
			Fields []struct{ Name, Value string }
		} `json:"document"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || res.URL != site.URL+"/.well-known/security.txt" || res.Signed ||
		!strings.HasPrefix(res.Text, "Contact:") || len(res.Document.Fields) != 3 {
		t.Errorf("fetch: %d %s", rec.Code, rec.Body)
	}

	for _, tc := range []struct {
		name, target string
		want         int
	}{
		{"empty target", "", http.StatusBadRequest},
		{"not found", site.URL + "/missing.txt", http.StatusBadGateway},
		{"malformed signed file", site.URL + "/bad/security.txt", http.StatusUnprocessableEntity},
	} {
		rec := do(t, s, "POST", "/api/fetch", jsonBody(t, fetchRequest{Target: tc.target}), nil)
		if rec.Code != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestLinksEndpoint(t *testing.T) {
	site := remoteSite(t)
	s := newOnlineServer(t, site)
	doc := map[string]any{"fields": []map[string]any{
		{"name": "Contact", "value": "mailto:sec@example.com"},
		{"name": "Policy", "value": site.URL + "/policy"},
		{"name": "Hiring", "value": site.URL + "/missing"},
	}}
	links := func(body string) []online.LinkResult {
		t.Helper()
		rec := do(t, s, "POST", "/api/links", body, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("links: %d %s", rec.Code, rec.Body)
		}
		var out []online.LinkResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out == nil {
			t.Fatalf("links body %s: %v", rec.Body, err)
		}
		return out
	}

	all := links(jsonBody(t, map[string]any{"document": doc, "index": -1}))
	if len(all) != 2 || all[0].Index != 1 || all[0].Status != online.StatusPass || all[1].Index != 2 || all[1].Status == online.StatusPass {
		t.Errorf("all links: %+v", all)
	}
	one := links(jsonBody(t, map[string]any{"document": doc, "index": 2}))
	if len(one) != 1 || one[0].Index != 2 || one[0].HTTPStatus != http.StatusNotFound {
		t.Errorf("single link: %+v", one)
	}
	// An out-of-range index checks every field.
	if got := links(jsonBody(t, map[string]any{"document": doc, "index": 99})); len(got) != 2 {
		t.Errorf("out-of-range index: %+v", got)
	}
	if got := links(`{"document":{},"index":-1}`); len(got) != 0 {
		t.Errorf("empty document: %+v", got)
	}
}
