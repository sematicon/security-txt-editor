// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"net/url"
	"strings"
	"testing"
)

// TestRunContentChecks drives Run through the content, expiry, Canonical,
// signature and key download rules. Bodies may contain $BASE, replaced by
// the test server URL; sign wraps the body in a signature first.
func TestRunContentChecks(t *testing.T) {
	k := fixtures(t)
	const contact = "Contact: mailto:security@example.com\n"
	const expires = "Expires: 2026-12-01T00:00:00Z\n"
	tests := []struct {
		name    string
		body    string
		sign    bool
		suffix  string // appended after signing
		opts    Options
		want    map[string]Status
		absent  []string
		keyURL  string
		hasDoc  bool
		hasLink bool
	}{
		{name: "truncated", body: strings.Repeat("#", maxBodySize+1),
			want: map[string]Status{"online.truncated": StatusFail}},
		{name: "malformed signature", body: "-----BEGIN PGP SIGNED MESSAGE-----\ngarbage",
			want: map[string]Status{"online.parse": StatusFail}},
		{name: "not utf-8", body: "\xff\xfe",
			want: map[string]Status{"online.parse": StatusFail}},
		{name: "no expires", body: contact, hasDoc: true,
			want:   map[string]Status{"online.rfc.errors": StatusFail},
			absent: []string{"online.expires.ok", "online.expires.soon", "online.expires.past"}},
		{name: "expires soon", body: contact + "Expires: 2026-06-11T00:00:00Z\n", hasDoc: true,
			want: map[string]Status{"online.expires.soon": StatusWarn}},
		{name: "canonical match", body: contact + expires + "Canonical: $BASE/.well-known/security.txt/\n", hasDoc: true,
			want: map[string]Status{"online.canonical.match": StatusPass}},
		{name: "canonical mismatch", body: contact + expires + "Canonical: https://other.example/.well-known/security.txt\n",
			hasDoc: true, want: map[string]Status{"online.canonical.mismatch": StatusWarn}},
		{name: "trailing data", body: contact + expires, sign: true, suffix: "Contact: mailto:evil@example.com\n",
			hasDoc: true, want: map[string]Status{"online.signature.extra-data": StatusFail}},
		{name: "unusable public key", body: contact + expires, sign: true, opts: Options{PublicKey: []byte("junk")},
			hasDoc: true, want: map[string]Status{"online.signature.invalid": StatusFail}},
		{name: "wrong public key", body: contact + expires, sign: true, opts: Options{PublicKey: []byte(k.other)},
			hasDoc: true, want: map[string]Status{"online.signature.invalid": StatusFail}},
		{name: "fetched key", body: contact + expires + "Encryption: http://insecure.example/key\nEncryption: $BASE/key.asc\n",
			sign: true, opts: Options{FetchKey: true}, keyURL: "$BASE/key.asc", hasDoc: true,
			want: map[string]Status{"online.signature.valid": StatusPass}},
		{name: "key not found", body: contact + expires + "Encryption: $BASE/missing.asc\n",
			sign: true, opts: Options{FetchKey: true}, keyURL: "$BASE/missing.asc", hasDoc: true,
			want: map[string]Status{"online.key.fetch-failed": StatusWarn, "online.signature.unverified": StatusWarn}},
		{name: "key unreachable", body: contact + expires + "Encryption: https://exa mple.com/key\n",
			sign: true, opts: Options{FetchKey: true}, keyURL: "https://exa mple.com/key", hasDoc: true,
			want: map[string]Status{"online.key.fetch-failed": StatusWarn, "online.signature.unverified": StatusWarn}},
		{name: "no https key", body: contact + expires + "Encryption: openpgp4fpr:abc\n",
			sign: true, opts: Options{FetchKey: true}, hasDoc: true,
			want:   map[string]Status{"online.signature.unverified": StatusWarn},
			absent: []string{"online.key.fetch-failed"}},
		{name: "links", body: contact + expires + "Policy: $BASE/missing\n", opts: Options{CheckLinks: true},
			hasDoc: true, hasLink: true, want: map[string]Status{"online.links.failed": StatusFail}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSite(t)
			s.set("/key.asc", "application/pgp-keys", k.public)
			body := strings.ReplaceAll(tt.body, "$BASE", s.URL)
			if tt.sign {
				body = string(k.sign([]byte(body)))
			}
			s.set("/.well-known/security.txt", "text/plain; charset=utf-8", body+tt.suffix)

			rep := run(t, s.Server, s.URL, tt.opts)
			for code, want := range tt.want {
				if got := status(rep, code); got != want {
					t.Errorf("%s = %q, want %q", code, got, want)
				}
			}
			for _, code := range tt.absent {
				if status(rep, code) != "" {
					t.Errorf("unexpected %s", code)
				}
			}
			if want := strings.ReplaceAll(tt.keyURL, "$BASE", s.URL); rep.KeyURL != want {
				t.Errorf("KeyURL = %q, want %q", rep.KeyURL, want)
			}
			if (rep.Document != nil) != tt.hasDoc || (len(rep.Links) > 0) != tt.hasLink {
				t.Errorf("document %v, links %+v", rep.Document != nil, rep.Links)
			}
			if t.Failed() {
				t.Logf("results: %+v", rep.Results)
			}
		})
	}
}

// TestCheckRedirects covers the redirect rules in isolation.
func TestCheckRedirects(t *testing.T) {
	final, _ := url.Parse("https://b.example/.well-known/security.txt")
	tests := []struct {
		name      string
		redirects []string
		final     *url.URL
		want      []string
	}{
		{"none", nil, final, nil},
		{"no final url", []string{"https://a.example/"}, nil, nil},
		{"same host", []string{"https://B.example/old"}, final, []string{"online.redirect"}},
		{"cross host", []string{"https://a.example/", "https://b.example/x"}, final,
			[]string{"online.redirect", "online.redirect.cross-host"}},
		{"unparsable", []string{"https://a.example/%zz"}, final, []string{"online.redirect"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &checker{rep: &Report{}, resp: &response{Redirects: tt.redirects}}
			c.checkRedirects(tt.final)
			var got []string
			for _, r := range c.rep.Results {
				got = append(got, r.Code)
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("codes = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestCheckLocationNil checks that an unknown final URL adds no result.
func TestCheckLocationNil(t *testing.T) {
	c := &checker{rep: &Report{}}
	c.checkLocation(nil)
	if len(c.rep.Results) != 0 {
		t.Errorf("results: %+v", c.rep.Results)
	}
}

// TestSameURLInvalid checks that unparsable URLs never match.
func TestSameURLInvalid(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://a.example/%zz", "https://a.example/%zz"},
		{"https://a.example/", "https://a.example/%zz"},
	} {
		if sameURL(pair[0], pair[1]) {
			t.Errorf("sameURL(%q, %q) = true", pair[0], pair[1])
		}
	}
	if !sameURL("https://a.example/x/", " https://A.EXAMPLE/x") {
		t.Error("trailing slash and case must be ignored")
	}
}
