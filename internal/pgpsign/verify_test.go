// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"errors"
	"strings"
	"testing"
)

const signedHeader = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: mailto:a@example.com\n"

func signFast(t *testing.T) (fastKey, []byte) {
	t.Helper()
	k := makeFastKey(t, "Signer", 0, 0)
	out, err := Sign([]byte(body), k.entity)
	if err != nil {
		t.Fatal(err)
	}
	return k, out
}

func TestUnwrapMalformed(t *testing.T) {
	inputs := map[string]string{
		"no signature block": signedHeader,
		"unterminated":       signedHeader + "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			cs, err := Unwrap([]byte(in))
			if cs != nil || err == nil || errors.Is(err, ErrNotSigned) {
				t.Errorf("Unwrap = %+v, %v", cs, err)
			}
		})
	}
}

func TestUnwrapBadBase64(t *testing.T) {
	in := signedHeader + "-----BEGIN PGP SIGNATURE-----\n\n!!!!not base64!!!!\n-----END PGP SIGNATURE-----\n"
	cs, err := Unwrap([]byte(in))
	if cs != nil || err == nil || !strings.Contains(err.Error(), "base64") {
		t.Errorf("Unwrap = %+v, %v", cs, err)
	}
}

func TestVerifyMissingSignature(t *testing.T) {
	in := "Leading text\n" + signedHeader + "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"
	cs, err := Unwrap([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if cs.IsSigned() || cs.SignaturePacket() != nil || !cs.LeadingData || cs.TrailingData {
		t.Errorf("unexpected parts %+v", cs)
	}
	res := cs.Verify(nil)
	if res.Valid || res.Error != "the signature block is missing" || len(res.Warnings) != 1 ||
		!strings.Contains(res.Warnings[0], "before the signed message") {
		t.Errorf("Verify = %+v", res)
	}
}

func TestVerifyInputErrors(t *testing.T) {
	k, signed := signFast(t)
	if _, err := Verify([]byte("plain text"), []byte(k.public)); !errors.Is(err, ErrNotSigned) {
		t.Errorf("unsigned input: err = %v", err)
	}
	if _, err := Verify(signed, []byte("not a key")); !errors.Is(err, ErrNoKey) {
		t.Errorf("bad key: err = %v", err)
	}
}

func TestVerifyWarnsAboutUnsignedContent(t *testing.T) {
	k, signed := signFast(t)
	data := "Contact: mailto:evil@example.org\n" + string(signed) + "Contact: mailto:evil@example.org\n"
	res, err := Verify([]byte(data), []byte(k.public))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || len(res.Warnings) != 2 {
		t.Errorf("Verify = %+v", res)
	}
}

func TestVerifyWithoutKeyring(t *testing.T) {
	k, signed := signFast(t)
	cs, err := Unwrap(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !cs.IsSigned() {
		t.Error("IsSigned = false")
	}
	res := cs.Verify(nil)
	if res.Valid || res.Signer != nil || res.SignerKeyID != k.entity.PrimaryKey.KeyIdString() ||
		!strings.Contains(res.Error, "not in the supplied key ring") {
		t.Errorf("Verify = %+v", res)
	}
}

func TestVerifyUndecodableSignature(t *testing.T) {
	// Valid base64, but not an OpenPGP signature packet.
	in := signedHeader + "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"
	cs, err := Unwrap([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if cs.SignaturePacket() != nil {
		t.Error("garbage decoded as a signature packet")
	}
	res := cs.Verify(nil)
	if res.Valid || res.SignedAt != nil || !strings.HasPrefix(res.Error, "signature verification failed: ") {
		t.Errorf("Verify = %+v", res)
	}
}

func TestFriendlyVerifyError(t *testing.T) {
	tests := map[string]string{
		"openpgp: signature made by unknown entity":          "not in the supplied key ring",
		"openpgp: invalid signature: hash tag doesn't match": "modified after signing",
		"openpgp: signature expired":                         "has expired",
		"something else":                                     "signature verification failed: something else",
	}
	for msg, want := range tests {
		if got := friendlyVerifyError(errors.New(msg)); !strings.Contains(got, want) {
			t.Errorf("friendlyVerifyError(%q) = %q, want %q", msg, got, want)
		}
	}
}
