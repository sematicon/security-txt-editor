// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Sign wraps plaintext in an OpenPGP cleartext signature (RFC 4880 §7) using
// SHA-512, producing the format RFC 9116 §2.3 expects:
//
//	-----BEGIN PGP SIGNED MESSAGE-----
//	Hash: SHA512
//
//	Contact: ...
//	-----BEGIN PGP SIGNATURE-----
//	...
//	-----END PGP SIGNATURE-----
//
// The entity must have been unlocked with UnlockPrivateKey. Line endings are
// normalized to LF and trailing whitespace is removed from every line,
// because the cleartext framework ignores it during hashing and leaving it
// in would only confuse readers.
func Sign(plaintext []byte, signer *openpgp.Entity) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("no signing key")
	}
	key, ok := signer.SigningKey(time.Now())
	if !ok || key.PrivateKey == nil {
		return nil, ErrNoSigningKey
	}
	if key.PrivateKey.Encrypted {
		return nil, errors.New("the signing key is still locked")
	}

	body := normalizeForSigning(plaintext)
	cfg := &packet.Config{DefaultHash: crypto.SHA512}

	var out bytes.Buffer
	w, err := clearsign.Encode(&out, key.PrivateKey, cfg)
	if err == nil {
		// The plaintext only goes to a hash and an in-memory buffer, so
		// writing it cannot fail; the signature is made in Close.
		_, _ = w.Write(body)
		err = w.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// SignWithArmoredKey unlocks armoredKey with passphrase, signs plaintext and
// returns the signed message plus a description of the signing key. The
// passphrase is wiped and the decrypted key is dropped before returning.
func SignWithArmoredKey(plaintext, armoredKey, passphrase []byte) ([]byte, KeyInfo, error) {
	entity, err := UnlockPrivateKey(armoredKey, passphrase)
	var signed []byte
	if err == nil {
		signed, err = Sign(plaintext, entity)
	}
	if err != nil {
		return nil, KeyInfo{}, err
	}
	return signed, Describe(entity), nil
}

// normalizeForSigning converts CRLF to LF, strips trailing whitespace and
// removes the final newline. clearsign appends the line break that
// separates the text from the signature block itself; keeping ours would
// add an empty last line to the signed content.
func normalizeForSigning(in []byte) []byte {
	text := strings.ReplaceAll(string(in), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t\r")
	}
	return []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n"))
}
