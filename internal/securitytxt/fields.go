// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import "strings"

// ValueKind describes the syntactic class of a field value. The validator
// uses it to select the correct checks and the UI uses it to pick an input
// widget.
type ValueKind string

const (
	// KindURI is a URI whose scheme is restricted by FieldSpec.Schemes.
	KindURI ValueKind = "uri"
	// KindDateTime is an RFC 3339 "date-time" value (used by Expires).
	KindDateTime ValueKind = "datetime"
	// KindLanguages is a comma separated list of RFC 5646 language tags.
	KindLanguages ValueKind = "languages"
	// KindText is free text (used for unknown extension fields).
	KindText ValueKind = "text"
)

// FieldSpec documents one field registered in the IANA "security.txt Fields"
// registry. The same metadata drives validation, the editor's field palette
// and the inline help shown next to every input.
type FieldSpec struct {
	// Name is the canonical spelling of the field name.
	Name string `json:"name"`
	// Kind selects validation rules and the editor widget.
	Kind ValueKind `json:"kind"`
	// Required is true if the RFC demands at least one instance.
	Required bool `json:"required"`
	// Repeatable is true if the field may appear more than once.
	Repeatable bool `json:"repeatable"`
	// Schemes lists the URI schemes permitted for KindURI fields.
	Schemes []string `json:"schemes,omitempty"`
	// Reference points to the normative text, e.g. "RFC 9116 §2.5.3".
	Reference string `json:"reference"`
	// Summary is a one-sentence, human friendly explanation.
	Summary string `json:"summary"`
	// Placeholder is shown in empty inputs.
	Placeholder string `json:"placeholder"`
	// Examples are realistic sample values offered as one-click inserts.
	Examples []string `json:"examples"`
	// Comment is a suggested "#" comment placed above the field.
	Comment string `json:"comment"`
}

// Canonical field names. Field names are case-insensitive (RFC 9116 §2.4)
// but are always rendered using these spellings.
const (
	FieldAcknowledgments    = "Acknowledgments"
	FieldCanonical          = "Canonical"
	FieldContact            = "Contact"
	FieldCSAF               = "CSAF"
	FieldEncryption         = "Encryption"
	FieldExpires            = "Expires"
	FieldHiring             = "Hiring"
	FieldPolicy             = "Policy"
	FieldPreferredLanguages = "Preferred-Languages"
)

// specs is the ordered list of registered fields. The order is the
// recommended order in which the editor lays out a new document.
var specs = []FieldSpec{
	{
		Name: FieldContact, Kind: KindURI, Required: true, Repeatable: true,
		Schemes:     []string{"https", "mailto", "tel"},
		Reference:   "RFC 9116 §2.5.3",
		Summary:     "Where researchers should report vulnerabilities. The order of multiple Contact fields expresses preference.",
		Placeholder: "mailto:security@example.com",
		Examples: []string{
			"mailto:security@example.com",
			"https://example.com/security/report",
			"tel:+1-201-555-0123",
		},
		Comment: "How to contact our security team",
	},
	{
		Name: FieldExpires, Kind: KindDateTime, Required: true,
		Reference:   "RFC 9116 §2.5.5",
		Summary:     "Date and time after which the file is considered stale. It is recommended to be less than one year in the future.",
		Placeholder: "2027-12-31T23:00:00.000Z",
		Examples:    []string{"2027-12-31T23:00:00.000Z"},
		Comment:     "How long the information in this file is valid",
	},
	{
		Name: FieldEncryption, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https", "openpgp4fpr", "dns"},
		Reference:   "RFC 9116 §2.5.4",
		Summary:     "Link to a key that researchers should use to encrypt reports. The key itself must not be embedded.",
		Placeholder: "https://example.com/pgp-key.asc",
		Examples: []string{
			"https://example.com/pgp-key.asc",
			"openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f",
			"dns:5d2d37ab76d47d36._openpgpkey.example.com?type=OPENPGPKEY",
		},
		Comment: "Our OpenPGP key",
	},
	{
		Name: FieldAcknowledgments, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https"},
		Reference:   "RFC 9116 §2.5.1",
		Summary:     "Link to a page recognizing researchers who reported vulnerabilities (hall of fame).",
		Placeholder: "https://example.com/hall-of-fame",
		Examples:    []string{"https://example.com/hall-of-fame"},
		Comment:     "Our security acknowledgments page",
	},
	{
		Name: FieldPreferredLanguages, Kind: KindLanguages,
		Reference:   "RFC 9116 §2.5.8",
		Summary:     "Comma separated list of RFC 5646 language tags the security team understands. At most one instance.",
		Placeholder: "en, de",
		Examples:    []string{"en", "en, de", "en, fr, es"},
		Comment:     "Languages our security team speaks",
	},
	{
		Name: FieldCanonical, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https"},
		Reference:   "RFC 9116 §2.5.2",
		Summary:     "The URI(s) where this file is located. Strongly recommended for signed files so the signature cannot be replayed elsewhere.",
		Placeholder: "https://example.com/.well-known/security.txt",
		Examples:    []string{"https://example.com/.well-known/security.txt"},
		Comment:     "Canonical URI",
	},
	{
		Name: FieldPolicy, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https"},
		Reference:   "RFC 9116 §2.5.7",
		Summary:     "Link to the vulnerability disclosure policy.",
		Placeholder: "https://example.com/security-policy",
		Examples:    []string{"https://example.com/security-policy"},
		Comment:     "Our security policy",
	},
	{
		Name: FieldHiring, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https"},
		Reference:   "RFC 9116 §2.5.6",
		Summary:     "Link to security-related job openings.",
		Placeholder: "https://example.com/jobs",
		Examples:    []string{"https://example.com/jobs"},
		Comment:     "Security jobs we offer",
	},
	{
		Name: FieldCSAF, Kind: KindURI, Repeatable: true,
		Schemes:     []string{"https"},
		Reference:   "CSAF 2.0 §7.1.8 (IANA security.txt registry)",
		Summary:     "Location of the CSAF provider-metadata.json for machine readable security advisories.",
		Placeholder: "https://example.com/.well-known/csaf/provider-metadata.json",
		Examples:    []string{"https://example.com/.well-known/csaf/provider-metadata.json"},
		Comment:     "Common Security Advisory Framework (CSAF 2.0) provider metadata",
	},
}

// Specs returns a deep copy of all registered field specifications in
// recommended display order. Callers may modify the result freely.
func Specs() []FieldSpec {
	out := make([]FieldSpec, len(specs))
	for i, s := range specs {
		s.Schemes = append([]string(nil), s.Schemes...)
		s.Examples = append([]string(nil), s.Examples...)
		out[i] = s
	}
	return out
}

// LookupSpec finds a registered field by name, ignoring case as required by
// RFC 9116 §2.4. The boolean is false for unknown (extension) fields.
func LookupSpec(name string) (FieldSpec, bool) {
	for _, s := range specs {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return FieldSpec{}, false
}

// CanonicalName returns the registered spelling of name, or name unchanged
// (trimmed) if the field is not registered.
func CanonicalName(name string) string {
	name = strings.TrimSpace(name)
	if s, ok := LookupSpec(name); ok {
		return s.Name
	}
	return name
}
