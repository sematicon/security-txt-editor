// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"sync"
	"testing"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
)

// testKeys holds OpenPGP fixtures generated once per test binary with the
// project's own key generator (generation and unlocking are slow).
type testKeys struct {
	public    string              // Ed25519 + encryption subkey, no expiry
	private   string              // passphrase protected private part of public
	noEncrypt string              // primary key only: cannot encrypt
	expiring  string              // like public, but valid for one year
	expiresAt time.Time           // expiry of expiring
	other     string              // unrelated public key
	sign      func([]byte) []byte // clearsigns with the private key of public
}

var (
	keysOnce sync.Once
	keysVal  testKeys
	keysErr  error
)

const testPassphrase = "a very long test passphrase"

// fixtures returns the shared key fixtures, failing t on error.
func fixtures(t *testing.T) *testKeys {
	t.Helper()
	keysOnce.Do(func() { keysErr = buildKeys(&keysVal) })
	if keysErr != nil {
		t.Fatalf("key fixtures: %v", keysErr)
	}
	return &keysVal
}

// buildKeys generates all key fixtures.
func buildKeys(k *testKeys) error {
	gen := func(name string, life time.Duration) (*pgpsign.KeyPair, error) {
		return pgpsign.GenerateKey(pgpsign.KeyOptions{Name: name, Lifetime: life, Passphrase: []byte(testPassphrase)})
	}
	main, err := gen("Main", 0)
	if err != nil {
		return err
	}
	year, err := gen("Year", 365*24*time.Hour)
	if err != nil {
		return err
	}
	k.public, k.private, k.expiring = main.PublicKey, main.PrivateKey, year.PublicKey
	k.expiresAt = *year.Info.Expires
	k.other = year.PublicKey

	// Strip the encryption subkey to get a sign-only public key.
	list, err := pgpsign.ReadKeys([]byte(main.PublicKey))
	if err != nil {
		return err
	}
	list[0].Subkeys = nil
	if k.noEncrypt, err = pgpsign.ArmorPublicKey(list[0]); err != nil {
		return err
	}

	signer, err := pgpsign.UnlockPrivateKey([]byte(main.PrivateKey), []byte(testPassphrase))
	if err != nil {
		return err
	}
	var mu sync.Mutex
	k.sign = func(text []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		out, err := pgpsign.Sign(text, signer)
		if err != nil {
			panic(err)
		}
		return out
	}
	return nil
}
