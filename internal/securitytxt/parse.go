// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrTooLarge is returned by Parse when the input exceeds MaxFileSize.
var ErrTooLarge = fmt.Errorf("security.txt exceeds %d bytes", MaxFileSize)

// ErrSigned is returned by Parse when the input is still wrapped in an
// OpenPGP cleartext signature. Unwrap it with pgpsign.Unwrap first.
var ErrSigned = errors.New("input is an OpenPGP signed message; unwrap it before parsing")

// bom is the UTF-8 byte order mark (U+FEFF), tolerated at the start of a
// file. It is written as a byte escape because Go source must not contain
// a literal BOM.
const bom = "\xef\xbb\xbf"

// signedPrefix starts every OpenPGP cleartext signed message (RFC 4880 §7).
const signedPrefix = "-----BEGIN PGP SIGNED MESSAGE-----"

// IsSigned reports whether data looks like an OpenPGP cleartext signed
// message. Leading whitespace and a UTF-8 byte order mark are ignored.
func IsSigned(data []byte) bool {
	s := strings.TrimLeft(strings.TrimPrefix(string(data), bom), " \t\r\n")
	return strings.HasPrefix(s, signedPrefix)
}

// Parse reads an unsigned security.txt body and returns the document plus
// syntax issues. Parsing is lenient: a malformed line produces an Issue but
// never aborts, so the editor can show the user everything that is wrong at
// once. A non-nil error is returned only for inputs that cannot be handled
// at all (oversized, not UTF-8, or still signed).
//
// Comment handling (RFC 9116 §2.4 allows "#" comment lines anywhere):
//   - comments followed directly by a field are attached to that field;
//   - comments before the first field and followed by a blank line become
//     the document header;
//   - comments after the last field become the footer.
func Parse(data []byte) (Document, []Issue, error) {
	var doc Document
	if len(data) > MaxFileSize {
		return doc, nil, ErrTooLarge
	}
	if !utf8.Valid(data) {
		return doc, nil, errors.New("security.txt must be UTF-8 encoded (RFC 9116 §2.3)")
	}
	if IsSigned(data) {
		return doc, nil, ErrSigned
	}

	text := strings.TrimPrefix(string(data), bom)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")

	var issues []Issue
	var pending []string // comment lines waiting for an owner

	for i, raw := range lines {
		lineNo := i + 1
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimLeft(line, " \t")

		switch {
		case trimmed == "":
			// A blank line before any field turns pending comments into
			// the document header.
			if len(doc.Fields) == 0 && len(pending) > 0 {
				doc.Header = append(doc.Header, pending...)
				pending = nil
			}
		case strings.HasPrefix(trimmed, "#"):
			pending = append(pending, commentText(trimmed))
		default:
			f, lineIssues := parseFieldLine(trimmed, lineNo, len(doc.Fields))
			issues = append(issues, lineIssues...)
			if f == nil {
				continue
			}
			f.Comments = pending
			pending = nil
			doc.Fields = append(doc.Fields, *f)
		}
	}
	doc.Footer = pending
	return doc, issues, nil
}

// commentText strips the leading "#" and at most one following space.
func commentText(line string) string {
	c := strings.TrimPrefix(line, "#")
	return strings.TrimPrefix(c, " ")
}

// parseFieldLine parses "Name: value". It returns nil if the line cannot be
// interpreted as a field at all. index is the position the field will take
// in Document.Fields and is recorded in returned issues.
func parseFieldLine(line string, lineNo, index int) (*Field, []Issue) {
	name, value, ok := strings.Cut(line, ":")
	if !ok {
		return nil, []Issue{newIssue(SeverityError, "syntax.no-colon", "", -1, lineNo,
			"RFC 9116 §4", Params{"line": strconv.Itoa(lineNo)})}
	}

	var issues []Issue
	name = strings.TrimSpace(name)
	canonical := CanonicalName(name)

	if !validFieldName(name) {
		issues = append(issues, newIssue(SeverityError, "syntax.field-name", canonical, index, lineNo,
			"RFC 5322 §3.6.8", Params{"name": name}))
	}
	// The ABNF requires exactly ": " (colon followed by a space).
	if value != "" && !strings.HasPrefix(value, " ") {
		issues = append(issues, newIssue(SeverityWarning, "syntax.no-space", canonical, index, lineNo,
			"RFC 9116 §4", nil))
	}
	return &Field{Name: canonical, Value: strings.TrimSpace(value), Line: lineNo}, issues
}

// validFieldName implements the RFC 5322 field-name grammar referenced by
// RFC 9116: one or more printable US-ASCII characters except colon.
func validFieldName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r < 33 || r > 126 || r == ':' {
			return false
		}
	}
	return true
}
