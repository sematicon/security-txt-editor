// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sematicon/security-txt-editor/internal/online"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

var languages = []string{"en", "de"}

// catalog loads i18n/<lang>/<ns>.json from the embedded UI.
func catalog(t *testing.T, lang, ns string) map[string]any {
	t.Helper()
	data, err := fs.ReadFile(Static(), "i18n/"+lang+"/"+ns+".json")
	if err != nil {
		t.Fatalf("missing catalog %s/%s: %v", lang, ns, err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s/%s.json is not valid JSON: %v", lang, ns, err)
	}
	return m
}

// lookup resolves a dotted path inside a catalog.
func lookup(m map[string]any, path string) (string, bool) {
	var node any = m
	for _, part := range strings.Split(path, ".") {
		obj, ok := node.(map[string]any)
		if !ok {
			return "", false
		}
		if node, ok = obj[part]; !ok {
			return "", false
		}
	}
	s, ok := node.(string)
	return s, ok
}

var placeholderRE = regexp.MustCompile(`\{(\w+)\}`)

// placeholders returns the sorted set of {name} placeholders in s.
func placeholders(s string) string {
	var out []string
	for _, m := range placeholderRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, ",")
}

// TestIssueCodesTranslated ensures every validator code has a German and an
// English UI message using the same placeholders as the Go catalog.
func TestIssueCodesTranslated(t *testing.T) {
	for _, lang := range languages {
		cat := catalog(t, lang, "issues")
		for _, code := range securitytxt.IssueCodes() {
			msg, ok := lookup(cat, code)
			if !ok {
				t.Errorf("%s: issue %q has no translation", lang, code)
				continue
			}
			goMsg := securitytxt.Message(code, nil)
			if got, want := sortedSet(placeholders(msg)), sortedSet(placeholders(goMsg)); got != want {
				t.Errorf("%s: issue %q placeholders %q, Go catalog uses %q", lang, code, got, want)
			}
		}
	}
}

// TestOnlineCodesTranslated ensures every online check code is translated.
// Code "online.expires.ok" maps to key "online.results.expires_ok".
func TestOnlineCodesTranslated(t *testing.T) {
	for _, lang := range languages {
		cat := catalog(t, lang, "online")
		for _, code := range online.Codes {
			key := "results." + strings.ReplaceAll(strings.TrimPrefix(code, "online."), ".", "_")
			if _, ok := lookup(cat, key); !ok {
				t.Errorf("%s: online code %q (key %s) has no translation", lang, code, key)
			}
		}
	}
}

// TestLinkCodesTranslated ensures every link check code is translated.
// Code "links.key.ok" maps to key "codes.key.ok" in links.json.
func TestLinkCodesTranslated(t *testing.T) {
	for _, lang := range languages {
		cat := catalog(t, lang, "links")
		for _, code := range online.LinkCodes {
			key := "codes." + strings.TrimPrefix(code, "links.")
			if _, ok := lookup(cat, key); !ok {
				t.Errorf("%s: link code %q (key %s) has no translation", lang, code, key)
			}
		}
	}
}

// TestFieldsDocumented ensures every registered field has help texts.
func TestFieldsDocumented(t *testing.T) {
	for _, lang := range languages {
		cat := catalog(t, lang, "fields")
		for _, spec := range securitytxt.Specs() {
			for _, key := range []string{"title", "short", "summary", "comment"} {
				if _, ok := lookup(cat, spec.Name+"."+key); !ok {
					t.Errorf("%s: field %s lacks %q", lang, spec.Name, key)
				}
			}
		}
	}
}

// TestIndexReferencesExist checks that every local asset referenced by
// index.html is embedded.
func TestIndexReferencesExist(t *testing.T) {
	html, err := fs.ReadFile(Static(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?:href|src)="([^"#:]+)"`)
	for _, m := range re.FindAllStringSubmatch(string(html), -1) {
		if _, err := fs.Stat(Static(), m[1]); err != nil {
			t.Errorf("index.html references missing file %q", m[1])
		}
	}
}

// TestNoInnerHTML enforces the UI's XSS rule: no innerHTML/outerHTML/
// insertAdjacentHTML/document.write anywhere in the JavaScript.
func TestNoInnerHTML(t *testing.T) {
	banned := regexp.MustCompile(`\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write|\beval\(|new Function\(`)
	err := fs.WalkDir(Static(), "js", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		src, err := fs.ReadFile(Static(), path)
		if err != nil {
			return err
		}
		if loc := banned.FindIndex(src); loc != nil {
			t.Errorf("%s uses a banned DOM/eval API near byte %d", path, loc[0])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestFileSizeLimit enforces the project rule of at most 600 lines per
// source file for the UI.
func TestFileSizeLimit(t *testing.T) {
	err := fs.WalkDir(Static(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") && !strings.HasSuffix(path, ".css") {
			return err
		}
		src, _ := fs.ReadFile(Static(), path)
		if n := strings.Count(string(src), "\n"); n > 600 {
			t.Errorf("%s has %d lines (limit 600)", path, n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sortedSet normalizes a comma separated list into sorted unique order.
func sortedSet(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, ",")
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), ",")
}

// The UI shows the license text from its own copy; GPL-2.0 §1 requires it to
// match the license the program is distributed under.
func TestLicenseCopy(t *testing.T) {
	root, err := os.ReadFile("../LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := fs.ReadFile(Static(), "legal/LICENSE.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, embedded) {
		t.Error("web/static/legal/LICENSE.txt differs from LICENSE; copy LICENSE over it")
	}
}
