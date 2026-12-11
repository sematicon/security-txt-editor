// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package securitytxt implements the data model, parser, renderer and
// validator for "security.txt" files as specified in RFC 9116
// ("A File Format to Aid in Security Vulnerability Disclosure").
//
// The package is intentionally free of any cryptographic or network code.
// OpenPGP cleartext signatures (RFC 9116 §2.3) are handled by the sibling
// package internal/pgpsign; callers unwrap a signed file first and hand the
// plaintext body to Parse.
//
// Reference: https://www.rfc-editor.org/rfc/rfc9116
package securitytxt
