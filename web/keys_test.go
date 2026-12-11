// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package web

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Literal translation keys used by the UI code. Keys built at runtime
// (template literals such as `fields.${name}.summary`) are covered by the
// catalog parity tests instead.
var keyUsageRE = []*regexp.Regexp{
	// t("ns.key"), t("ns.key", params), has("ns.key")
	regexp.MustCompile(`\b(?:t|has)\("([a-z]+\.[A-Za-z0-9_.-]+)"`),
	// dataset: { i18n: "ns.key" }, i18nTitle, i18nPlaceholder, i18nAriaLabel
	regexp.MustCompile(`\bi18n(?:Title|Placeholder|AriaLabel)?: "([a-z]+\.[A-Za-z0-9_.-]+)"`),
	// data-i18n="ns.key" and data-i18n-*="ns.key" in HTML
	regexp.MustCompile(`data-i18n(?:-[a-z-]+)?="([a-z]+\.[A-Za-z0-9_.-]+)"`),
}

// nodeExists reports whether a dotted path names any value (string,
// object or array) in the catalogs of one language.
func nodeExists(cats map[string]map[string]any, key string) bool {
	ns, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	var node any = cats[ns]
	for _, part := range strings.Split(rest, ".") {
		obj, ok := node.(map[string]any)
		if !ok {
			return false
		}
		if node, ok = obj[part]; !ok {
			return false
		}
	}
	return node != nil
}

// usedKeys collects every literal translation key from JS and HTML files.
func usedKeys(t *testing.T) map[string][]string {
	t.Helper()
	used := map[string][]string{}
	err := fs.WalkDir(Static(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if ext := path.Ext(p); ext != ".js" && ext != ".html" {
			return nil
		}
		data, err := fs.ReadFile(Static(), p)
		if err != nil {
			return err
		}
		for _, re := range keyUsageRE {
			for _, m := range re.FindAllStringSubmatch(string(data), -1) {
				if !slices.Contains(used[m[1]], p) {
					used[m[1]] = append(used[m[1]], p)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return used
}

// TestUsedKeysTranslated fails when the UI references a translation key
// that is missing in any language, which would show raw keys such as
// "editor.header.label" to users.
func TestUsedKeysTranslated(t *testing.T) {
	used := usedKeys(t)
	if len(used) < 100 {
		t.Fatalf("only %d keys found; is the key pattern still right?", len(used))
	}
	namespaces := map[string]bool{}
	entries, err := fs.ReadDir(Static(), "i18n/en")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		namespaces[strings.TrimSuffix(e.Name(), ".json")] = true
	}
	for _, lang := range languages {
		cats := map[string]map[string]any{}
		for ns := range namespaces {
			cats[ns] = catalog(t, lang, ns)
		}
		for key, files := range used {
			if ns, _, _ := strings.Cut(key, "."); !namespaces[ns] {
				continue // not a translation key (e.g. a CSS class name)
			}
			if !nodeExists(cats, key) {
				t.Errorf("%s: key %q used in %s is missing", lang, key, strings.Join(files, ", "))
			}
		}
	}
}

// TestNodeExists covers the helper's edge cases.
func TestNodeExists(t *testing.T) {
	cats := map[string]map[string]any{"a": {"b": map[string]any{"c": "x"}, "n": nil}}
	for key, want := range map[string]bool{"a.b.c": true, "a.b": true, "a.x": false, "a.b.c.d": false, "a": false, "a.n": false} {
		if got := nodeExists(cats, key); got != want {
			t.Errorf("nodeExists(%q) = %v, want %v", key, got, want)
		}
	}
}
