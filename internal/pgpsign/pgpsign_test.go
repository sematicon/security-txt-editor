// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPassphrase = "correct horse battery staple"

var (
	keyOnce sync.Once
	testKey *KeyPair
	keyErr  error
)

// sharedKey generates one Ed25519 key per test run; key generation with a
// strong S2K is deliberately slow, so tests share it.
func sharedKey(t *testing.T) *KeyPair {
	t.Helper()
	keyOnce.Do(func() {
		testKey, keyErr = GenerateKey(KeyOptions{
			Name:       "Example Security Team",
			Email:      "security@example.com",
			Lifetime:   365 * 24 * time.Hour,
			Passphrase: []byte(testPassphrase),
		})
	})
	if keyErr != nil {
		t.Fatalf("GenerateKey: %v", keyErr)
	}
	return testKey
}

const body = "# Example\n\nContact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00.000Z\n" +
	"- a line starting with a dash\n"

func TestGenerateKeyEd25519(t *testing.T) {
	kp := sharedKey(t)
	if !strings.HasPrefix(kp.PublicKey, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Error("public key is not armored")
	}
	if !strings.HasPrefix(kp.PrivateKey, "-----BEGIN PGP PRIVATE KEY BLOCK-----") {
		t.Error("private key is not armored")
	}
	if kp.Info.Algorithm != "Ed25519" || len(kp.Info.Fingerprint) != 40 {
		t.Errorf("unexpected info %+v", kp.Info)
	}
	if kp.Info.Expires == nil {
		t.Error("expiry not recorded")
	}
	if kp.Info.UserIDs[0] != "Example Security Team <security@example.com>" {
		t.Errorf("user id = %q", kp.Info.UserIDs)
	}

	// The exported private key must be protected.
	infos, err := Inspect([]byte(kp.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	if !infos[0].HasPrivate || !infos[0].Protected {
		t.Errorf("private key not protected: %+v", infos[0])
	}
	// The public export must not contain private material.
	infos, _ = Inspect([]byte(kp.PublicKey))
	if infos[0].HasPrivate {
		t.Error("public key export contains private key material")
	}
}

func TestGenerateKeyRejectsBadOptions(t *testing.T) {
	tests := []struct {
		name string
		opts KeyOptions
	}{
		{"short passphrase", KeyOptions{Name: "x", Passphrase: []byte("short")}},
		{"no identity", KeyOptions{Passphrase: []byte(testPassphrase)}},
		{"bad characters", KeyOptions{Name: "evil <x>", Passphrase: []byte(testPassphrase)}},
		{"bad email", KeyOptions{Email: "nope", Passphrase: []byte(testPassphrase)}},
		{"bad algorithm", KeyOptions{Name: "x", Algorithm: "dsa", Passphrase: []byte(testPassphrase)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := GenerateKey(tt.opts); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestGenerateKeyWipesPassphrase(t *testing.T) {
	pass := []byte("too short")
	_, _ = GenerateKey(KeyOptions{Name: "x", Passphrase: pass})
	if !bytes.Equal(pass, make([]byte, len(pass))) {
		t.Error("passphrase was not wiped")
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	kp := sharedKey(t)
	signed, info, err := SignWithArmoredKey([]byte(body), []byte(kp.PrivateKey), []byte(testPassphrase))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if info.Fingerprint != kp.Info.Fingerprint {
		t.Error("signer fingerprint mismatch")
	}
	s := string(signed)
	if !strings.HasPrefix(s, "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n# Example\n") {
		t.Errorf("unexpected header:\n%s", s)
	}
	if !strings.Contains(s, "- - a line starting with a dash") {
		t.Error("dash escaping missing")
	}
	if !strings.Contains(s, "dash\n-----BEGIN PGP SIGNATURE-----") {
		t.Error("signature block must follow the last line directly")
	}

	res, err := Verify(signed, []byte(kp.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Hash != "SHA512" || res.Signer == nil || res.SignedAt == nil {
		t.Fatalf("verification failed: %+v", res)
	}

	cs, err := Unwrap(signed)
	if err != nil {
		t.Fatal(err)
	}
	if string(cs.Plaintext) != strings.TrimSuffix(body, "\n") {
		t.Errorf("plaintext round trip mismatch:\n%q", cs.Plaintext)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	kp := sharedKey(t)
	signed, _, err := SignWithArmoredKey([]byte(body), []byte(kp.PrivateKey), []byte(testPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(signed, []byte("security@example.com"), []byte("attacker@example.org"), 1)
	res, err := Verify(tampered, []byte(kp.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || res.Error == "" {
		t.Errorf("tampered message verified: %+v", res)
	}

	appended := append(append([]byte{}, signed...), []byte("Contact: mailto:evil@example.org\n")...)
	res, _ = Verify(appended, []byte(kp.PublicKey))
	if len(res.Warnings) == 0 {
		t.Error("trailing unsigned data must produce a warning")
	}
}

func TestUnlockErrors(t *testing.T) {
	kp := sharedKey(t)
	if _, err := UnlockPrivateKey([]byte(kp.PrivateKey), []byte("wrong passphrase!")); !errors.Is(err, ErrBadPassphrase) {
		t.Errorf("wrong passphrase: err = %v", err)
	}
	if _, err := UnlockPrivateKey([]byte(kp.PublicKey), []byte(testPassphrase)); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("public key: err = %v", err)
	}
	if _, err := UnlockPrivateKey([]byte("garbage"), nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("garbage: err = %v", err)
	}
	if _, err := ReadKeys(make([]byte, MaxKeySize+1)); !errors.Is(err, ErrKeyTooLarge) {
		t.Errorf("oversized: err = %v", err)
	}
}

func TestVerifyWithWrongKey(t *testing.T) {
	kp := sharedKey(t)
	signed, _, err := SignWithArmoredKey([]byte(body), []byte(kp.PrivateKey), []byte(testPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey(KeyOptions{Name: "Other", Passphrase: []byte(testPassphrase)})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(signed, []byte(other.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || res.SignerKeyID != kp.Info.KeyID {
		t.Errorf("unexpected result %+v (want key id %s)", res, kp.Info.KeyID)
	}
}

func TestUnwrapRealWorldFile(t *testing.T) {
	data, err := os.ReadFile("testdata/sematicon-signed.txt")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Unwrap(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.HashHeaders) != 1 || cs.HashHeaders[0] != "SHA512" {
		t.Errorf("hash headers = %v", cs.HashHeaders)
	}
	if !bytes.HasPrefix(cs.Plaintext, []byte("#sematicon AG - security.txt\n")) {
		t.Errorf("plaintext starts with %q", cs.Plaintext[:40])
	}
	if cs.TrailingData || cs.LeadingData {
		t.Error("clean file reported extra data")
	}
}

func TestUnwrapNotSigned(t *testing.T) {
	if _, err := Unwrap([]byte("Contact: mailto:a@example.com\n")); !errors.Is(err, ErrNotSigned) {
		t.Errorf("err = %v", err)
	}
}

func TestNormalizeForSigning(t *testing.T) {
	got := string(normalizeForSigning([]byte("a  \r\nb\t\n\n")))
	if got != "a\nb" {
		t.Errorf("got %q", got)
	}
}
