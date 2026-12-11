// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestValidateDefaultsToCurrentTime(t *testing.T) {
	expired := Document{Fields: []Field{
		{Name: FieldContact, Value: "mailto:security@example.com"},
		{Name: FieldExpires, Value: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
	}}
	if !HasErrors(Validate(&expired, Options{})) {
		t.Error("a file that expired an hour ago passed validation")
	}
	valid := minimal()
	valid.Fields[1].Value = time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if issues := Validate(&valid, Options{}); HasErrors(issues) {
		t.Errorf("valid file has errors: %+v", issues)
	}
}

func TestHasErrors(t *testing.T) {
	if HasErrors(nil) || HasErrors([]Issue{{Severity: SeverityWarning}, {Severity: SeverityInfo}}) {
		t.Error("issues without errors reported as errors")
	}
	if !HasErrors([]Issue{{Severity: SeverityInfo}, {Severity: SeverityError}}) {
		t.Error("error not detected")
	}
}

func TestCheckReturnsParseErrors(t *testing.T) {
	_, issues, err := Check([]byte("-----BEGIN PGP SIGNED MESSAGE-----\n"), Options{Now: refNow})
	if !errors.Is(err, ErrSigned) || issues != nil {
		t.Errorf("Check = %v, %v", issues, err)
	}
}

func TestIssueCodes(t *testing.T) {
	codes := IssueCodes()
	if len(codes) != len(englishMessages) || !slices.IsSorted(codes) {
		t.Errorf("IssueCodes = %v", codes)
	}
	for _, c := range codes {
		if Message(c, nil) == c {
			t.Errorf("code %q has no message", c)
		}
	}
}

func TestNthIndexNotFound(t *testing.T) {
	d := minimal()
	v := &validator{doc: &d}
	if got := v.nthIndex(FieldContact, 2); got != -1 {
		t.Errorf("nthIndex = %d, want -1", got)
	}
	if got := v.nthIndex(FieldExpires, 1); got != 1 {
		t.Errorf("nthIndex = %d, want 1", got)
	}
}

func TestUnknownEmptyField(t *testing.T) {
	d := minimal(Field{Name: "X-Custom", Value: ""})
	issues := Validate(&d, Options{Now: refNow})
	var unknown, empty bool
	for _, i := range issues {
		switch {
		case i.Code == "field.unknown" && i.Severity == SeverityInfo:
			unknown = true
		case i.Code == "field.empty" && i.Severity == SeverityWarning:
			empty = true
		}
	}
	if !unknown || !empty {
		t.Errorf("issues = %+v", issues)
	}
}

func TestValidTel(t *testing.T) {
	tests := map[string]bool{
		"+49 (89) 123-45.67": true,
		"+12":                false,
		"+1-2-":              false,
		"+123x":              false,
		"0049123":            false,
	}
	for in, want := range tests {
		if got := validTel(in); got != want {
			t.Errorf("validTel(%q) = %v, want %v", in, got, want)
		}
	}
}
