// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"strings"
	"testing"
)

func TestRenderRoundTripPreservesStructure(t *testing.T) {
	doc, _, err := Parse(loadFixture(t, "sematicon.txt"))
	if err != nil {
		t.Fatal(err)
	}
	out := Render(&doc)

	// Comments are normalized to "# text", everything else is preserved.
	for _, want := range []string{
		"# sematicon AG - security.txt\n\n# How to contact our security experts\nContact: https://",
		"Canonical: https://security.sematicon.com/.well-known/security.txt\nCanonical: https://www.sematicon.com/.well-known/security.txt\n",
		"# Our security acknowledgments page\nAcknowledgments: ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q\n---\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "provider-metadata.json\n") {
		t.Error("output must end with exactly one newline")
	}

	doc2, _, err := Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if Render(&doc2) != out {
		t.Error("render → parse → render is not stable")
	}
}

func TestRenderPreventsLineInjection(t *testing.T) {
	doc := Document{Fields: []Field{{
		Name:  "Contact",
		Value: "mailto:a@example.com\nExpires: 1999-01-01T00:00:00Z",
	}}}
	out := Render(&doc)
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("value with newline produced extra lines: %q", out)
	}
	parsed, _, _ := Parse([]byte(out))
	if parsed.Count(FieldExpires) != 0 {
		t.Error("injected Expires field survived rendering")
	}
}

func TestRenderGrouping(t *testing.T) {
	doc := Document{Fields: []Field{
		{Name: "contact", Value: "mailto:a@example.com", Comments: []string{"Reach us"}},
		{Name: "Contact", Value: "tel:+49-1"},
		{Name: "Expires", Value: "2030-01-01T00:00:00Z"},
	}, Footer: []string{"", "bye"}}
	want := "# Reach us\nContact: mailto:a@example.com\nContact: tel:+49-1\n\n" +
		"Expires: 2030-01-01T00:00:00Z\n\n#\n# bye\n"
	if got := Render(&doc); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

func TestRenderEmpty(t *testing.T) {
	if got := Render(&Document{}); got != "" {
		t.Errorf("empty document rendered as %q", got)
	}
}

func TestNormalizeDoesNotMutate(t *testing.T) {
	doc := Document{Fields: []Field{{Name: " contact ", Value: " x "}}}
	_ = doc.Normalize()
	if doc.Fields[0].Name != " contact " {
		t.Error("Normalize mutated its receiver")
	}
}
