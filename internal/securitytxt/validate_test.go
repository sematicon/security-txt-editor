// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// refNow is a fixed reference time so expiry tests are deterministic.
var refNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// minimal returns a valid document with the two required fields.
func minimal(extra ...Field) Document {
	fields := []Field{
		{Name: FieldContact, Value: "mailto:security@example.com"},
		{Name: FieldExpires, Value: "2027-01-01T00:00:00Z"},
	}
	return Document{Fields: append(fields, extra...)}
}

func TestValidateMinimalHasNoErrors(t *testing.T) {
	doc := minimal()
	issues := Validate(&doc, Options{Now: refNow})
	if HasErrors(issues) {
		t.Fatalf("minimal document has errors: %+v", issues)
	}
}

func TestValidateRealWorldFile(t *testing.T) {
	doc, _, err := Parse(loadFixture(t, "sematicon.txt"))
	if err != nil {
		t.Fatal(err)
	}
	issues := Validate(&doc, Options{Now: refNow, Signed: true})
	if HasErrors(issues) {
		t.Fatalf("unexpected errors: %+v", issues)
	}
	// Expires 2033 is more than a year ahead: RFC 9116 recommends less.
	if !hasCode(issues, "expires.too-far") {
		t.Errorf("expected expires.too-far warning, got %+v", issues)
	}
}

func TestValidateRules(t *testing.T) {
	tests := []struct {
		name string
		doc  Document
		code string
		sev  Severity
	}{
		{"missing contact", Document{Fields: []Field{{Name: FieldExpires, Value: "2027-01-01T00:00:00Z"}}}, "field.missing", SeverityError},
		{"missing expires", Document{Fields: []Field{{Name: FieldContact, Value: "mailto:a@b.c"}}}, "field.missing", SeverityError},
		{"two expires", minimal(Field{Name: FieldExpires, Value: "2027-01-01T00:00:00Z"}), "field.duplicate", SeverityError},
		{"two languages", minimal(Field{Name: FieldPreferredLanguages, Value: "en"}, Field{Name: FieldPreferredLanguages, Value: "de"}), "field.duplicate", SeverityError},
		{"expired", Document{Fields: []Field{{Name: FieldContact, Value: "mailto:a@b.c"}, {Name: FieldExpires, Value: "2020-01-01T00:00:00Z"}}}, "expires.past", SeverityError},
		{"bad date", Document{Fields: []Field{{Name: FieldContact, Value: "mailto:a@b.c"}, {Name: FieldExpires, Value: "31.12.2027"}}}, "expires.format", SeverityError},
		{"expires soon", Document{Fields: []Field{{Name: FieldContact, Value: "mailto:a@b.c"}, {Name: FieldExpires, Value: "2026-06-10T00:00:00Z"}}}, "expires.soon", SeverityInfo},
		{"http contact", Document{Fields: []Field{{Name: FieldContact, Value: "http://example.com"}}}, "uri.http", SeverityError},
		{"ftp policy", minimal(Field{Name: FieldPolicy, Value: "ftp://example.com/p"}), "uri.scheme", SeverityError},
		{"relative uri", minimal(Field{Name: FieldPolicy, Value: "/policy"}), "uri.invalid", SeverityError},
		{"bad mailto", minimal(Field{Name: FieldContact, Value: "mailto:nobody"}), "uri.mailto", SeverityError},
		{"bad tel", minimal(Field{Name: FieldContact, Value: "tel:0800-123"}), "uri.tel", SeverityError},
		{"bad fingerprint", minimal(Field{Name: FieldEncryption, Value: "openpgp4fpr:abc"}), "uri.openpgp4fpr", SeverityError},
		{"embedded key", minimal(Field{Name: FieldEncryption, Value: "https://x.example/-----BEGIN PGP"}), "encryption.embedded", SeverityError},
		{"bad language", minimal(Field{Name: FieldPreferredLanguages, Value: "en, 12"}), "languages.tag", SeverityError},
		{"empty value", minimal(Field{Name: FieldPolicy, Value: ""}), "field.empty", SeverityError},
		{"unknown field", minimal(Field{Name: "X-Custom", Value: "1"}), "field.unknown", SeverityInfo},
		{"csaf path", minimal(Field{Name: FieldCSAF, Value: "https://example.com/csaf.json"}), "csaf.path", SeverityWarning},
		{"canonical path", minimal(Field{Name: FieldCanonical, Value: "https://example.com/sec"}), "canonical.path", SeverityWarning},
		{"credentials", minimal(Field{Name: FieldPolicy, Value: "https://u:p@example.com/"}), "uri.userinfo", SeverityWarning},
		{"no host", minimal(Field{Name: FieldPolicy, Value: "https:///path"}), "uri.host", SeverityError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := Validate(&tt.doc, Options{Now: refNow})
			for _, i := range issues {
				if i.Code == tt.code {
					if i.Severity != tt.sev {
						t.Errorf("severity = %s, want %s", i.Severity, tt.sev)
					}
					return
				}
			}
			t.Errorf("issue %s not reported; got %+v", tt.code, issues)
		})
	}
}

func TestValidateAcceptsAllContactKinds(t *testing.T) {
	for _, v := range []string{
		"mailto:security@example.com",
		"https://example.com/report",
		"tel:+1-201-555-0123",
		"tel:+49 (0)89 1234567",
	} {
		doc := minimal(Field{Name: FieldContact, Value: v})
		if issues := Validate(&doc, Options{Now: refNow}); HasErrors(issues) {
			t.Errorf("%q rejected: %+v", v, issues)
		}
	}
}

func TestValidateSignedNeedsCanonical(t *testing.T) {
	doc := minimal()
	if !hasCode(Validate(&doc, Options{Now: refNow, Signed: true}), "canonical.missing-signed") {
		t.Error("signed document without Canonical should warn")
	}
	if hasCode(Validate(&doc, Options{Now: refNow, Signed: true}), "signature.missing") {
		t.Error("signed document must not get the signature.missing hint")
	}
}

func TestIssuesAreSortedBySeverity(t *testing.T) {
	doc := Document{Fields: []Field{{Name: FieldContact, Value: "http://x"}, {Name: "X", Value: "y"}}}
	issues := Validate(&doc, Options{Now: refNow})
	for i := 1; i < len(issues); i++ {
		if severityRank(issues[i-1].Severity) > severityRank(issues[i].Severity) {
			t.Fatalf("issues not sorted: %+v", issues)
		}
	}
}

func TestDuplicatePointsAtSecondOccurrence(t *testing.T) {
	doc := minimal(Field{Name: FieldExpires, Value: "2027-01-01T00:00:00Z"})
	for _, i := range Validate(&doc, Options{Now: refNow}) {
		if i.Code == "field.duplicate" && i.Index != 2 {
			t.Errorf("duplicate index = %d, want 2", i.Index)
		}
	}
}

func TestCheckCombinesSyntaxAndSemantics(t *testing.T) {
	_, issues, err := Check([]byte("garbage\nContact:mailto:a@example.com\n"), Options{Now: refNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"syntax.no-colon", "syntax.no-space", "field.missing"} {
		if !hasCode(issues, code) {
			t.Errorf("missing %s in %+v", code, issues)
		}
	}
}

func TestExpiresAt(t *testing.T) {
	doc := minimal()
	got, ok := ExpiresAt(&doc)
	if !ok || got.Year() != 2027 {
		t.Errorf("ExpiresAt = %v, %v", got, ok)
	}
	if _, ok := ExpiresAt(&Document{}); ok {
		t.Error("ExpiresAt on empty document should fail")
	}
}

// TestEveryEmittedCodeHasMessage scans the package sources for issue codes
// and makes sure each one has an English catalog entry.
func TestEveryEmittedCodeHasMessage(t *testing.T) {
	re := regexp.MustCompile(`"([a-z0-9]+\.[a-z0-9-]+)"`)
	for _, file := range []string{"parse.go", "validate.go", "validate_values.go"} {
		src := string(loadSource(t, file))
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			code := m[1]
			if strings.HasSuffix(code, ".go") || strings.HasSuffix(code, ".json") || strings.HasSuffix(code, ".txt") {
				continue
			}
			if Message(code, nil) == code {
				t.Errorf("%s: code %q has no message", file, code)
			}
		}
	}
}

func TestMessageSubstitution(t *testing.T) {
	got := Message("field.missing", Params{"field": "Contact"})
	if got != "The Contact field is required." {
		t.Errorf("got %q", got)
	}
	if Message("does.not-exist", nil) != "does.not-exist" {
		t.Error("unknown code should be returned verbatim")
	}
}

func TestSpecsReturnsCopy(t *testing.T) {
	s := Specs()
	s[0].Examples[0] = "mutated"
	if Specs()[0].Examples[0] == "mutated" {
		t.Error("Specs must return a deep copy")
	}
}

// loadSource reads a Go source file of this package.
func loadSource(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
