// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import "strings"

// Render serializes d into the textual security.txt format using LF line
// endings and UTF-8. The output always ends with exactly one newline, which
// is what OpenPGP cleartext signing expects.
//
// Layout rules, chosen to reproduce the style most organizations use:
//   - the header is followed by one blank line;
//   - every field that carries comments starts a new block (blank line,
//     comment lines, field);
//   - a field without comments directly follows a preceding field of the
//     same name (e.g. several Canonical lines), otherwise it starts a new
//     block;
//   - the footer is separated from the last field by a blank line.
//
// Render normalizes its input first (see Document.Normalize), so values
// containing line breaks can never inject extra lines.
func Render(d *Document) string {
	n := d.Normalize()
	var b strings.Builder

	writeComments(&b, n.Header)
	prevName := ""
	for i, f := range n.Fields {
		startsBlock := len(f.Comments) > 0 || !strings.EqualFold(f.Name, prevName)
		if startsBlock && (i > 0 || len(n.Header) > 0) {
			b.WriteByte('\n')
		}
		writeComments(&b, f.Comments)
		b.WriteString(f.Name)
		b.WriteString(": ")
		b.WriteString(f.Value)
		b.WriteByte('\n')
		prevName = f.Name
	}
	if len(n.Footer) > 0 {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		writeComments(&b, n.Footer)
	}
	return b.String()
}

// writeComments writes each line prefixed with "# ". An empty line becomes
// a bare "#" to avoid trailing whitespace.
func writeComments(b *strings.Builder, lines []string) {
	for _, c := range lines {
		if c == "" {
			b.WriteString("#\n")
			continue
		}
		b.WriteString("# ")
		b.WriteString(c)
		b.WriteByte('\n')
	}
}
