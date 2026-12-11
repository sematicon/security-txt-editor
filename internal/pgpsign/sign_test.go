// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestSignRejectsUnusableSigners(t *testing.T) {
	fresh := makeFastKey(t, "Fresh", 0, 0)
	expired := makeFastKey(t, "Expired", 48*time.Hour, time.Hour)

	public, err := ReadKeys([]byte(fresh.public))
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ReadKeys([]byte(fresh.private))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		signer *openpgp.Entity
		want   string
	}{
		{"nil", nil, "no signing key"},
		{"expired", expired.entity, ErrNoSigningKey.Error()},
		{"public only", public[0], ErrNoSigningKey.Error()},
		{"locked", locked[0], "the signing key is still locked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Sign([]byte(body), tt.signer)
			if out != nil || err == nil || err.Error() != tt.want {
				t.Errorf("Sign = %q, %v; want %q", out, err, tt.want)
			}
		})
	}
}

func TestSignReportsSignatureFailure(t *testing.T) {
	k := makeFastKey(t, "Odd", 0, 0)
	// SLH-DSA claims signing capability but cannot make the v4 signatures
	// this key produces, so the signature itself fails.
	k.entity.PrivateKey.PubKeyAlgo = packet.PubKeyAlgoSlhdsaShake128s
	out, err := Sign([]byte(body), k.entity)
	if out != nil || err == nil || !strings.HasPrefix(err.Error(), "sign: ") {
		t.Errorf("Sign = %q, %v", out, err)
	}
}

func TestSignAddsFinalNewline(t *testing.T) {
	k := makeFastKey(t, "Signer", 0, 0)
	out, err := Sign([]byte("Contact: mailto:a@example.com\r\n\r\n"), k.entity)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(out), "-----END PGP SIGNATURE-----\n") {
		t.Errorf("signed output ends with %q", out[len(out)-40:])
	}
	res, err := Verify(out, []byte(k.public))
	if err != nil || !res.Valid {
		t.Fatalf("Verify = %+v, %v", res, err)
	}
}

func TestSignWithArmoredKeyErrors(t *testing.T) {
	k := makeFastKey(t, "Signer", 0, 0)
	expired := makeFastKey(t, "Expired", 48*time.Hour, time.Hour)
	tests := []struct {
		name      string
		key, pass string
		want      error
	}{
		{"wrong passphrase", k.private, "not the passphrase", ErrBadPassphrase},
		{"unencrypted public key", k.public, testPassphrase, ErrNotPrivate},
		{"malformed armor", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n%%%\n", testPassphrase, ErrNoKey},
		{"expired key", expired.private, testPassphrase, ErrNoSigningKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pass := []byte(tt.pass)
			out, info, err := SignWithArmoredKey([]byte(body), []byte(tt.key), pass)
			if !errors.Is(err, tt.want) || out != nil || info.Fingerprint != "" {
				t.Errorf("SignWithArmoredKey = %q, %+v, %v; want %v", out, info, err, tt.want)
			}
			if string(pass) != string(make([]byte, len(pass))) {
				t.Error("passphrase was not wiped")
			}
		})
	}
}

func TestSignWithUnprotectedKey(t *testing.T) {
	// A private key exported without a passphrase can be used as well; the
	// passphrase is then ignored.
	k := makeFastKey(t, "Plain", 0, 0)
	plain, err := armorBlock(openpgp.PrivateKeyType, func(w io.Writer) error {
		return k.entity.SerializePrivateWithoutSigning(w, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	out, info, err := SignWithArmoredKey([]byte(body), []byte(plain), nil)
	if err != nil || info.Protected {
		t.Fatalf("SignWithArmoredKey = %+v, %v", info, err)
	}
	if res, err := Verify(out, []byte(k.public)); err != nil || !res.Valid {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}
