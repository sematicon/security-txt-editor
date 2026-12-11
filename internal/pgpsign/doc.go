// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package pgpsign generates OpenPGP keys and creates and verifies OpenPGP
// cleartext signatures for security.txt files (RFC 9116 §2.3, RFC 4880 §7).
//
// Security properties:
//   - The package is stateless. Private keys are passed in as armored text
//     protected by a passphrase and are unlocked only for the duration of a
//     single call. Nothing is cached or written to disk.
//   - Generated private keys are always passphrase-protected (iterated and
//     salted S2K with SHA-256 and AES-256, readable by GnuPG and every other
//     mainstream implementation).
//   - Functions that take a passphrase wipe the byte slice with Wipe
//     before returning; callers must not reuse it.
//   - Errors never include key material or passphrases.
//
// The implementation uses github.com/ProtonMail/go-crypto, the maintained
// fork of golang.org/x/crypto/openpgp.
package pgpsign
