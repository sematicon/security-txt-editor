// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import "strings"

// MaxFileSize is the largest security.txt body (in bytes) the parser
// accepts. RFC 9116 defines no limit; real-world files are a few hundred
// bytes, so 64 KiB is generous while protecting against resource abuse.
const MaxFileSize = 64 * 1024

// Field is a single "Name: value" line together with the comment lines
// that directly precede it.
type Field struct {
	// Name is the field name in canonical spelling if it is registered.
	Name string `json:"name"`
	// Value is the trimmed field value.
	Value string `json:"value"`
	// Comments holds comment text without the leading "#" and without one
	// optional following space. Each element is rendered as its own line.
	Comments []string `json:"comments,omitempty"`
	// Line is the 1-based source line of the field, or 0 when the field
	// was not produced by the parser (for example created in the editor).
	Line int `json:"line,omitempty"`
}

// Document is the in-memory representation of a security.txt file.
// Order is preserved: RFC 9116 §2.5.3 gives the order of Contact fields
// semantic meaning (preference), and users expect their layout to survive
// a parse/render round trip.
type Document struct {
	// Header contains comment lines at the very top of the file that are
	// separated from the first field by a blank line (e.g. a title).
	Header []string `json:"header,omitempty"`
	// Fields holds all fields in file order.
	Fields []Field `json:"fields"`
	// Footer contains comment lines after the last field.
	Footer []string `json:"footer,omitempty"`
}

// Values returns the values of all fields named name (case-insensitive),
// in file order.
func (d *Document) Values(name string) []string {
	var out []string
	for _, f := range d.Fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

// Count returns how many fields named name (case-insensitive) exist.
func (d *Document) Count(name string) int {
	return len(d.Values(name))
}

// Normalize returns a copy of d with canonical field names, trimmed values
// and comment text split on embedded newlines. It never mutates d.
//
// Normalization also neutralizes line breaks inside names and values, so a
// value supplied by the editor can never smuggle an additional field into
// the rendered file (header injection).
func (d *Document) Normalize() Document {
	out := Document{
		Header: splitComments(d.Header),
		Footer: splitComments(d.Footer),
		Fields: make([]Field, 0, len(d.Fields)),
	}
	for _, f := range d.Fields {
		out.Fields = append(out.Fields, Field{
			Name:     CanonicalName(stripBreaks(f.Name)),
			Value:    strings.TrimSpace(stripBreaks(f.Value)),
			Comments: splitComments(f.Comments),
			Line:     f.Line,
		})
	}
	return out
}

// stripBreaks replaces CR and LF characters with a single space.
func stripBreaks(s string) string {
	return strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
}

// splitComments flattens comment entries that contain line breaks into
// separate lines and removes trailing whitespace from each line.
func splitComments(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	var out []string
	for _, c := range in {
		c = strings.ReplaceAll(c, "\r\n", "\n")
		for _, line := range strings.Split(c, "\n") {
			out = append(out, strings.TrimRight(line, " \t\r"))
		}
	}
	return out
}
