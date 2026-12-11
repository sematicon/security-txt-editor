// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"strconv"
	"strings"
	"time"
)

// maxRecommendedValidity is the upper bound RFC 9116 §2.5.5 recommends for
// the distance between "now" and the Expires value ("less than a year").
const maxRecommendedValidity = 366 * 24 * time.Hour

// expiresSoon is the threshold below which an informational hint reminds
// the maintainer to renew the file.
const expiresSoon = 30 * 24 * time.Hour

// Options tunes Validate.
type Options struct {
	// Now is the reference time for expiry checks. Zero means time.Now().
	Now time.Time
	// Signed must be true when the document is (or will be) wrapped in an
	// OpenPGP cleartext signature; it enables signature related advice.
	Signed bool
}

// Validate checks d against RFC 9116 and returns all findings, sorted by
// severity. Syntax issues found by Parse are not repeated here; callers that
// parsed text should concatenate both slices (see Check).
func Validate(d *Document, opts Options) []Issue {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	n := d.Normalize()
	v := &validator{doc: &n, opts: opts}

	v.checkCardinality()
	for i := range n.Fields {
		v.checkField(i)
	}
	v.checkDocument()

	SortIssues(v.issues)
	return v.issues
}

// Check parses text and validates the result in one step. It returns the
// parsed document and the combined, sorted list of syntax and semantic
// issues. The error semantics are those of Parse.
func Check(text []byte, opts Options) (Document, []Issue, error) {
	doc, issues, err := Parse(text)
	if err != nil {
		return doc, nil, err
	}
	issues = append(issues, Validate(&doc, opts)...)
	SortIssues(issues)
	return doc, issues, nil
}

// validator accumulates issues while walking a normalized document.
type validator struct {
	doc    *Document
	opts   Options
	issues []Issue
}

// add records an issue. index -1 marks a document-level issue.
func (v *validator) add(sev Severity, code, field string, index int, ref string, p Params) {
	line := 0
	if index >= 0 && index < len(v.doc.Fields) {
		line = v.doc.Fields[index].Line
	}
	v.issues = append(v.issues, newIssue(sev, code, field, index, line, ref, p))
}

// checkCardinality enforces required fields and "at most once" rules.
func (v *validator) checkCardinality() {
	for _, s := range specs {
		count := v.doc.Count(s.Name)
		if s.Required && count == 0 {
			v.add(SeverityError, "field.missing", s.Name, -1, s.Reference, Params{"field": s.Name})
		}
		if !s.Repeatable && count > 1 {
			// Point at the second occurrence: that is the one to remove.
			v.add(SeverityError, "field.duplicate", s.Name, v.nthIndex(s.Name, 2), s.Reference,
				Params{"field": s.Name, "count": strconv.Itoa(count)})
		}
	}
}

// nthIndex returns the index of the n-th (1-based) field with name.
func (v *validator) nthIndex(name string, n int) int {
	for i, f := range v.doc.Fields {
		if strings.EqualFold(f.Name, name) {
			n--
			if n == 0 {
				return i
			}
		}
	}
	return -1
}

// checkField runs the per-value checks for the field at index i.
func (v *validator) checkField(i int) {
	f := v.doc.Fields[i]
	spec, known := LookupSpec(f.Name)
	if !known {
		v.add(SeverityInfo, "field.unknown", f.Name, i, "RFC 9116 §2.4", Params{"field": f.Name})
		if f.Value == "" {
			v.add(SeverityWarning, "field.empty", f.Name, i, "RFC 9116 §4", Params{"field": f.Name})
		}
		return
	}
	if f.Value == "" {
		v.add(SeverityError, "field.empty", f.Name, i, spec.Reference, Params{"field": f.Name})
		return
	}
	switch spec.Kind {
	case KindURI:
		v.checkURI(i, spec)
	case KindDateTime:
		v.checkExpires(i, spec)
	case KindLanguages:
		v.checkLanguages(i, spec)
	}
}

// checkExpires validates the Expires value (RFC 9116 §2.5.5).
func (v *validator) checkExpires(i int, spec FieldSpec) {
	f := v.doc.Fields[i]
	t, err := time.Parse(time.RFC3339, f.Value)
	if err != nil {
		v.add(SeverityError, "expires.format", f.Name, i, spec.Reference, nil)
		return
	}
	remaining := t.Sub(v.opts.Now)
	days := strconv.Itoa(int(remaining.Hours() / 24))
	switch {
	case remaining <= 0:
		v.add(SeverityError, "expires.past", f.Name, i, spec.Reference,
			Params{"date": t.UTC().Format(time.RFC3339)})
	case remaining > maxRecommendedValidity:
		v.add(SeverityWarning, "expires.too-far", f.Name, i, spec.Reference, Params{"days": days})
	case remaining < expiresSoon:
		v.add(SeverityInfo, "expires.soon", f.Name, i, spec.Reference,
			Params{"days": strconv.Itoa(int(remaining.Hours()/24) + 1)})
	}
}

// ExpiresAt returns the parsed Expires value of d, if present and valid.
func ExpiresAt(d *Document) (time.Time, bool) {
	vals := d.Values(FieldExpires)
	if len(vals) == 0 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(vals[0]))
	return t, err == nil
}

// checkLanguages validates Preferred-Languages (RFC 9116 §2.5.8).
func (v *validator) checkLanguages(i int, spec FieldSpec) {
	f := v.doc.Fields[i]
	for _, tag := range strings.Split(f.Value, ",") {
		tag = strings.TrimSpace(tag)
		if !validLanguageTag(tag) {
			v.add(SeverityError, "languages.tag", f.Name, i, spec.Reference, Params{"tag": tag})
		}
	}
}

// checkDocument runs rules that look at the document as a whole.
func (v *validator) checkDocument() {
	if v.opts.Signed && v.doc.Count(FieldCanonical) == 0 {
		v.add(SeverityWarning, "canonical.missing-signed", FieldCanonical, -1, "RFC 9116 §2.5.2", nil)
	}
	if !v.opts.Signed {
		v.add(SeverityInfo, "signature.missing", "", -1, "RFC 9116 §2.3", nil)
	}
	if v.doc.Count(FieldEncryption) == 0 && v.hasEmailContact() {
		v.add(SeverityInfo, "encryption.missing", FieldEncryption, -1, "RFC 9116 §2.5.4", nil)
	}
	if v.doc.Count(FieldPolicy) == 0 {
		v.add(SeverityInfo, "policy.missing", FieldPolicy, -1, "RFC 9116 §2.5.7", nil)
	}
	v.checkCanonicalPaths()
}

// hasEmailContact reports whether any Contact uses the mailto scheme.
func (v *validator) hasEmailContact() bool {
	for _, c := range v.doc.Values(FieldContact) {
		if strings.HasPrefix(strings.ToLower(c), "mailto:") {
			return true
		}
	}
	return false
}

// checkCanonicalPaths warns when a Canonical URI does not point at one of
// the locations clients probe (RFC 9116 §3).
func (v *validator) checkCanonicalPaths() {
	for i, f := range v.doc.Fields {
		if !strings.EqualFold(f.Name, FieldCanonical) || f.Value == "" {
			continue
		}
		lower := strings.ToLower(f.Value)
		if !strings.HasSuffix(lower, "/.well-known/security.txt") && !strings.HasSuffix(lower, "/security.txt") {
			v.add(SeverityWarning, "canonical.path", f.Name, i, "RFC 9116 §3", nil)
		}
	}
}
