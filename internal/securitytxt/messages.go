// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"maps"
	"slices"
	"strings"
)

// Params carries the named values substituted into an issue message
// template, e.g. {"field": "Contact"}. The same parameters are sent to the
// web UI so it can render the message in the user's language (the UI ships
// its own German and English catalogs keyed by Issue.Code).
type Params map[string]string

// englishMessages is the authoritative catalog of issue codes. Every code
// emitted by Parse or Validate MUST have an entry here; a unit test enforces
// this, and another test enforces that the UI translations cover the same
// set of codes. Placeholders use the form {name}.
var englishMessages = map[string]string{
	"syntax.no-colon":   `Line {line} is neither a comment nor a "Name: value" field.`,
	"syntax.field-name": `Invalid field name "{name}".`,
	"syntax.no-space":   `A single space is expected after the colon.`,

	"field.missing":   `The {field} field is required.`,
	"field.duplicate": `The {field} field must not appear more than once (found {count}).`,
	"field.unknown":   `"{field}" is not a registered field; consumers will ignore it.`,
	"field.empty":     `The {field} field has no value.`,

	"expires.format":  `Expires must be an RFC 3339 date-time such as 2027-12-31T23:00:00.000Z.`,
	"expires.past":    `The file expired on {date}; consumers must treat it as stale.`,
	"expires.too-far": `Expires is {days} days away; it is recommended to be less than a year in the future.`,
	"expires.soon":    `The file expires in {days} day(s); plan its renewal.`,

	"languages.tag": `"{tag}" is not a valid RFC 5646 language tag.`,

	"uri.invalid":     `"{value}" is not an absolute URI (expected e.g. {example}).`,
	"uri.http":        `Web URIs must use https://, not http://.`,
	"uri.scheme":      `Scheme "{scheme}" is not allowed for {field} (allowed: {allowed}).`,
	"uri.host":        `The https URI has no host.`,
	"uri.userinfo":    `URIs should not contain credentials.`,
	"uri.mailto":      `A mailto URI must contain an email address, e.g. mailto:security@example.com.`,
	"uri.tel":         `A tel URI must be a global number such as tel:+1-201-555-0123.`,
	"uri.openpgp4fpr": `openpgp4fpr must be followed by a 40 or 64 character hexadecimal fingerprint.`,

	"csaf.path":                `CSAF must point to a provider-metadata.json file.`,
	"encryption.embedded":      `The key itself must not be embedded; link to it instead.`,
	"encryption.missing":       `An Encryption key lets researchers send confidential reports by email.`,
	"policy.missing":           `A Policy link tells researchers what to expect and what is allowed.`,
	"canonical.path":           `Canonical usually ends with /.well-known/security.txt.`,
	"canonical.missing-signed": `Signed files should contain a Canonical field so the signature cannot be reused on another site.`,
	"signature.missing":        `Consider signing the file with OpenPGP so readers can verify its authenticity.`,
}

// IssueCodes returns every issue code known to the package, sorted.
func IssueCodes() []string {
	return slices.Sorted(maps.Keys(englishMessages))
}

// Message renders the English text for code with p substituted. Unknown
// codes return the code itself so a missing catalog entry is visible but
// never fatal.
func Message(code string, p Params) string {
	tmpl, ok := englishMessages[code]
	if !ok {
		return code
	}
	if len(p) == 0 {
		return tmpl
	}
	pairs := make([]string, 0, len(p)*2)
	for k, v := range p {
		pairs = append(pairs, "{"+k+"}", v)
	}
	return strings.NewReplacer(pairs...).Replace(tmpl)
}

// newIssue builds an Issue with its English message pre-rendered.
func newIssue(sev Severity, code, field string, index, line int, ref string, p Params) Issue {
	return Issue{
		Severity: sev, Code: code, Field: field, Index: index, Line: line,
		Params: p, Message: Message(code, p), Reference: ref,
	}
}
