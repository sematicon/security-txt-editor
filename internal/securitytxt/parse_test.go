// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// loadFixture reads a file from testdata or fails the test.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func TestParseRealWorldFile(t *testing.T) {
	doc, issues, err := Parse(loadFixture(t, "sematicon.txt"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(issues) != 0 {
		t.Fatalf("unexpected syntax issues: %+v", issues)
	}
	if want := []string{"sematicon AG - security.txt"}; !slices.Equal(doc.Header, want) {
		t.Errorf("header = %q, want %q", doc.Header, want)
	}
	if got := len(doc.Fields); got != 11 {
		t.Fatalf("got %d fields, want 11", got)
	}
	if got := doc.Count(FieldCanonical); got != 3 {
		t.Errorf("Canonical count = %d, want 3", got)
	}
	first := doc.Fields[0]
	if first.Name != FieldContact || first.Line != 4 {
		t.Errorf("first field = %+v, want Contact on line 4", first)
	}
	if want := []string{"How to contact our security experts"}; !slices.Equal(first.Comments, want) {
		t.Errorf("contact comments = %q, want %q", first.Comments, want)
	}
	// Comments without a space after "#" must be preserved verbatim.
	ack := doc.Fields[3]
	if ack.Comments[0] != "Our security acknowledgments page" {
		t.Errorf("ack comment = %q", ack.Comments[0])
	}
	// Second and third Canonical lines carry no comment of their own.
	if len(doc.Fields[6].Comments) != 0 {
		t.Errorf("second Canonical should have no comments, got %q", doc.Fields[6].Comments)
	}
}

func TestParseCaseInsensitiveNames(t *testing.T) {
	doc, _, err := Parse([]byte("contact: mailto:a@example.com\nPREFERRED-LANGUAGES: en\n"))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Fields[0].Name != FieldContact || doc.Fields[1].Name != FieldPreferredLanguages {
		t.Errorf("names not canonicalised: %+v", doc.Fields)
	}
}

func TestParseCRLFAndBOM(t *testing.T) {
	in := "\xef\xbb\xbf# Title\r\n\r\nContact: mailto:a@example.com\r\n"
	doc, issues, err := Parse([]byte(in))
	if err != nil || len(issues) != 0 {
		t.Fatalf("err=%v issues=%+v", err, issues)
	}
	if doc.Fields[0].Value != "mailto:a@example.com" || doc.Header[0] != "Title" {
		t.Errorf("unexpected document %+v", doc)
	}
}

func TestParseSyntaxIssues(t *testing.T) {
	tests := []struct {
		name string
		in   string
		code string
	}{
		{"no colon", "this is garbage\n", "syntax.no-colon"},
		{"missing space", "Contact:mailto:a@example.com\n", "syntax.no-space"},
		{"bad name", "Con tact: x\n", "syntax.field-name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, issues, err := Parse([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if !hasCode(issues, tt.code) {
				t.Errorf("want issue %s, got %+v", tt.code, issues)
			}
		})
	}
}

func TestParseFooter(t *testing.T) {
	doc, _, err := Parse([]byte("Contact: mailto:a@example.com\n\n# end of file\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Footer, []string{"end of file"}) {
		t.Errorf("footer = %q", doc.Footer)
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"too large", []byte(strings.Repeat("#", MaxFileSize+1)), ErrTooLarge},
		{"signed", []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"), ErrSigned},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := Parse(tt.in); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
	if _, _, err := Parse([]byte{0xff, 0xfe, 0x00}); err == nil {
		t.Error("invalid UTF-8 must be rejected")
	}
}

func TestIsSigned(t *testing.T) {
	if !IsSigned([]byte("\n  -----BEGIN PGP SIGNED MESSAGE-----\n")) {
		t.Error("leading whitespace should be ignored")
	}
	if IsSigned([]byte("Contact: mailto:a@example.com")) {
		t.Error("plain file reported as signed")
	}
	if !IsSigned([]byte("\xef\xbb\xbf-----BEGIN PGP SIGNED MESSAGE-----\n")) {
		t.Error("a leading byte order mark should be ignored")
	}
	// Regression: the cutset once contained the letters "FEFF" instead of
	// U+FEFF, which stripped leading 'E' and 'F' characters.
	if IsSigned([]byte("EF-----BEGIN PGP SIGNED MESSAGE-----\n")) {
		t.Error("leading letters must not be trimmed")
	}
}

// FuzzParse ensures the parser never panics and that rendering its output
// is stable (render → parse → render is idempotent).
func FuzzParse(f *testing.F) {
	f.Add([]byte("Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\n"))
	f.Add([]byte("# c\n\n#x\nFoo:bar\n:\n#"))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, _, err := Parse(data)
		if err != nil {
			return
		}
		once := Render(&doc)
		doc2, _, err := Parse([]byte(once))
		if err != nil {
			t.Fatalf("re-parse of rendered output failed: %v", err)
		}
		if twice := Render(&doc2); once != twice {
			t.Fatalf("render not idempotent:\n%q\n%q", once, twice)
		}
	})
}

// hasCode reports whether issues contains an issue with the given code.
func hasCode(issues []Issue, code string) bool {
	return slices.ContainsFunc(issues, func(i Issue) bool { return i.Code == code })
}
