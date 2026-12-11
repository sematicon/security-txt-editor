// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// languageTagRE is a pragmatic approximation of the RFC 5646 "Language-Tag"
// production: a primary subtag of 2 to 8 letters followed by alphanumeric
// subtags of 1 to 8 characters. It accepts all tags in common use (en,
// de-CH, zh-Hant-TW, sr-Latn) and rejects deprecated grandfathered tags
// such as i-klingon.
var languageTagRE = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)

// validLanguageTag reports whether tag is a syntactically valid language tag.
func validLanguageTag(tag string) bool {
	return languageTagRE.MatchString(tag)
}

// openpgp4fprRE matches an OpenPGP v4 (40 hex) or v5/v6 (64 hex) fingerprint.
var openpgp4fprRE = regexp.MustCompile(`^(?i)([0-9a-f]{40}|[0-9a-f]{64})$`)

// checkURI validates URI valued fields against the scheme rules of their
// FieldSpec. RFC 9116 requires that web URIs use https (e.g. §2.5.1,
// §2.5.3) and forbids embedding key material in Encryption (§2.5.4).
func (v *validator) checkURI(i int, spec FieldSpec) {
	f := v.doc.Fields[i]
	u, err := url.Parse(f.Value)
	if err != nil || u.Scheme == "" {
		v.add(SeverityError, "uri.invalid", f.Name, i, spec.Reference,
			Params{"value": f.Value, "example": spec.Placeholder})
		return
	}
	scheme := strings.ToLower(u.Scheme)

	if scheme == "http" {
		v.add(SeverityError, "uri.http", f.Name, i, spec.Reference, nil)
		return
	}
	if !slices.Contains(spec.Schemes, scheme) {
		v.add(SeverityError, "uri.scheme", f.Name, i, spec.Reference, Params{
			"scheme": scheme, "field": f.Name, "allowed": strings.Join(spec.Schemes, ", "),
		})
		return
	}

	switch scheme {
	case "https":
		if u.Host == "" {
			v.add(SeverityError, "uri.host", f.Name, i, spec.Reference, nil)
		}
		if u.User != nil {
			v.add(SeverityWarning, "uri.userinfo", f.Name, i, "RFC 3986 §3.2.1", nil)
		}
	case "mailto":
		addr := u.Opaque
		if at := strings.IndexByte(addr, '@'); at <= 0 || at == len(addr)-1 {
			v.add(SeverityError, "uri.mailto", f.Name, i, spec.Reference, nil)
		}
	case "tel":
		if !validTel(u.Opaque) {
			v.add(SeverityError, "uri.tel", f.Name, i, "RFC 3966", nil)
		}
	case "openpgp4fpr":
		if !openpgp4fprRE.MatchString(u.Opaque) {
			v.add(SeverityError, "uri.openpgp4fpr", f.Name, i, spec.Reference, nil)
		}
	}

	if strings.EqualFold(f.Name, FieldCSAF) && !strings.HasSuffix(strings.ToLower(u.Path), "/provider-metadata.json") {
		v.add(SeverityWarning, "csaf.path", f.Name, i, spec.Reference, nil)
	}
	if strings.EqualFold(f.Name, FieldEncryption) && strings.Contains(f.Value, "BEGIN PGP") {
		v.add(SeverityError, "encryption.embedded", f.Name, i, spec.Reference, nil)
	}
}

// validTel accepts RFC 3966 global numbers: "+" followed by digits and the
// visual separators "-", ".", "(", ")".
func validTel(s string) bool {
	if !strings.HasPrefix(s, "+") || len(s) < 4 {
		return false
	}
	digits := 0
	for _, r := range s[1:] {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case strings.ContainsRune("-.() ", r):
		default:
			return false
		}
	}
	return digits >= 3
}
