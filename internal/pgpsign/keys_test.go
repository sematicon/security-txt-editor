// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"crypto"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
)

// fastKey is a test key created without the deliberately slow S2K settings
// of GenerateKey, so error paths can be exercised with many keys quickly.
type fastKey struct {
	entity  *openpgp.Entity // unlocked
	public  string          // armored public key
	private string          // armored private key, protected by testPassphrase
}

// fastConfig returns a key generation config whose clock is created ago in
// the past and whose keys expire after lifetime (zero: never).
func fastConfig(created time.Duration, lifetime time.Duration) *packet.Config {
	now := time.Now().Add(-created)
	return &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		DefaultHash:     crypto.SHA256,
		Time:            func() time.Time { return now },
		KeyLifetimeSecs: uint32(lifetime / time.Second),
		S2KConfig:       &s2k.Config{S2KMode: s2k.IteratedSaltedS2K, Hash: crypto.SHA256, S2KCount: 1024},
	}
}

// newFastEntity creates an unlocked Ed25519 entity with cfg.
func newFastEntity(t *testing.T, name string, cfg *packet.Config) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", "", cfg)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}
	return e
}

// exportFastKey armors e. The private export is protected with
// testPassphrase; the returned entity stays unlocked.
func exportFastKey(t *testing.T, e *openpgp.Entity, cfg *packet.Config) fastKey {
	t.Helper()
	pub, err := ArmorPublicKey(e)
	if err != nil {
		t.Fatal(err)
	}
	locked := *e
	locked.PrivateKey = new(packet.PrivateKey)
	*locked.PrivateKey = *e.PrivateKey
	locked.Subkeys = nil
	for _, sk := range e.Subkeys {
		priv := *sk.PrivateKey
		sk.PrivateKey = &priv
		locked.Subkeys = append(locked.Subkeys, sk)
	}
	if err := locked.EncryptPrivateKeys([]byte(testPassphrase), cfg); err != nil {
		t.Fatal(err)
	}
	priv, err := armorBlock(openpgp.PrivateKeyType, func(w io.Writer) error {
		return locked.SerializePrivateWithoutSigning(w, cfg)
	})
	if err != nil {
		t.Fatal(err)
	}
	return fastKey{entity: e, public: pub, private: priv}
}

func makeFastKey(t *testing.T, name string, created, lifetime time.Duration) fastKey {
	t.Helper()
	cfg := fastConfig(created, lifetime)
	return exportFastKey(t, newFastEntity(t, name, cfg), cfg)
}

// unsignedSignature cannot be serialized: it was never signed.
func unsignedSignature() *packet.Signature {
	return &packet.Signature{SigType: packet.SigTypeDirectSignature, PubKeyAlgo: packet.PubKeyAlgoEdDSA}
}

func TestGenerateKeyRejectsInvalidLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{-time.Hour, maxLifetime + time.Second} {
		_, err := GenerateKey(KeyOptions{Name: "x", Lifetime: lifetime, Passphrase: []byte(testPassphrase)})
		if err == nil || !strings.Contains(err.Error(), "lifetime") {
			t.Errorf("lifetime %v: err = %v, want a lifetime error", lifetime, err)
		}
	}
}

// withNewEntity replaces the entity constructor for the duration of a test.
func withNewEntity(t *testing.T, fn func(name, comment, email string, cfg *packet.Config) (*openpgp.Entity, error)) {
	t.Helper()
	orig := newEntity
	newEntity = fn
	t.Cleanup(func() { newEntity = orig })
}

func TestGenerateKeyFailures(t *testing.T) {
	opts := func() KeyOptions { return KeyOptions{Name: "x", Passphrase: []byte(testPassphrase)} }
	tests := []struct {
		name   string
		mutate func(e *openpgp.Entity) error // nil entity → constructor fails
		want   string
	}{
		{"constructor", func(*openpgp.Entity) error { return errors.New("no entropy") }, "generate key: no entropy"},
		{"public export", func(e *openpgp.Entity) error {
			e.Signatures = append(e.Signatures, unsignedSignature())
			return nil
		}, "export public key:"},
		{"protect", func(e *openpgp.Entity) error {
			e.PrivateKey.PrivateKey = "not a key"
			return nil
		}, "protect private key:"},
		{"private export", func(e *openpgp.Entity) error {
			e.PrivateKey = nil
			return nil
		}, "export private key:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withNewEntity(t, func(name, comment, email string, _ *packet.Config) (*openpgp.Entity, error) {
				e := newFastEntity(t, name, fastConfig(0, 0))
				if err := tt.mutate(e); err != nil {
					return nil, err
				}
				return e, nil
			})
			kp, err := GenerateKey(opts())
			if kp != nil || err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("GenerateKey = %v, %v; want error %q", kp, err, tt.want)
			}
		})
	}
}

func TestGenerateKeyRSA(t *testing.T) {
	// The only RSA generation of the test suite: it covers the RSA
	// branches of config and algorithmName.
	kp, err := GenerateKey(KeyOptions{Name: "RSA", Algorithm: AlgorithmRSA4096, Passphrase: []byte(testPassphrase)})
	if err != nil {
		t.Fatal(err)
	}
	if kp.Info.Algorithm != "RSA 4096" {
		t.Errorf("algorithm = %s", kp.Info.Algorithm)
	}
	if kp.Info.Expires != nil {
		t.Error("a key without lifetime must not expire")
	}
}

func TestReadKeysErrors(t *testing.T) {
	inputs := map[string]string{
		"blank":        " \n\t ",
		"empty armor":  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n",
		"broken armor": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n",
		"binary junk":  "\x99\x00\x01junk",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			if list, err := ReadKeys([]byte(in)); !errors.Is(err, ErrNoKey) || list != nil {
				t.Errorf("ReadKeys = %v, %v", list, err)
			}
		})
	}
}

func TestReadKeysBinary(t *testing.T) {
	// Regression test: binary input used to be trimmed like armored text,
	// which cut off final packet bytes that happen to equal white space.
	cfg := fastConfig(0, 0)
	for range 5000 {
		e := newFastEntity(t, "Binary", cfg)
		var buf strings.Builder
		if err := e.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		data := []byte(buf.String())
		if last := data[len(data)-1]; last >= utf8.RuneSelf || !unicode.IsSpace(rune(last)) {
			continue
		}
		list, err := ReadKeys(data)
		if err != nil || len(list) != 1 || list[0].PrimaryKey.KeyId != e.PrimaryKey.KeyId {
			t.Fatalf("ReadKeys = %v, %v", list, err)
		}
		return
	}
	t.Fatal("no key ending in a white space byte was generated")
}

func TestInspectErrors(t *testing.T) {
	if infos, err := Inspect(nil); !errors.Is(err, ErrNoKey) || infos != nil {
		t.Errorf("Inspect = %v, %v", infos, err)
	}
}

func TestInspectKeyring(t *testing.T) {
	a := makeFastKey(t, "A", 0, 0)
	b := makeFastKey(t, "B", 0, 0)
	infos, err := Inspect([]byte(a.public + b.private))
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 || infos[0].HasPrivate || !infos[1].HasPrivate || !infos[1].Protected {
		t.Errorf("infos = %+v", infos)
	}
	if infos[0].Expires != nil || !infos[0].CanSign || !infos[0].CanEncrypt {
		t.Errorf("capabilities = %+v", infos[0])
	}
}

func TestUnlockPrivateKeyKeyrings(t *testing.T) {
	a := makeFastKey(t, "A", 0, 0)
	b := makeFastKey(t, "B", 0, 0)

	// A public key next to the private key is skipped.
	e, err := UnlockPrivateKey([]byte(a.public+b.private), []byte(testPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	if e.PrimaryKey.KeyId != b.entity.PrimaryKey.KeyId || e.PrivateKey.Encrypted {
		t.Error("wrong or still locked key returned")
	}

	_, err = UnlockPrivateKey([]byte(a.private+b.private), []byte(testPassphrase))
	if !errors.Is(err, ErrMultipleSecret) {
		t.Errorf("two private keys: err = %v", err)
	}
}

func TestUnlockPrivateKeyWithoutSigningCapability(t *testing.T) {
	expired := makeFastKey(t, "Expired", 48*time.Hour, time.Hour)

	cfg := fastConfig(0, 0)
	e := newFastEntity(t, "Revoked", cfg)
	if err := e.RevokeKey(packet.KeyCompromised, "test", cfg); err != nil {
		t.Fatal(err)
	}
	revoked := exportFastKey(t, e, cfg)

	for name, k := range map[string]fastKey{"expired": expired, "revoked": revoked} {
		t.Run(name, func(t *testing.T) {
			pass := []byte(testPassphrase)
			if _, err := UnlockPrivateKey([]byte(k.private), pass); !errors.Is(err, ErrNoSigningKey) {
				t.Errorf("err = %v", err)
			}
			if string(pass) != string(make([]byte, len(pass))) {
				t.Error("passphrase was not wiped")
			}
			infos, err := Inspect([]byte(k.public))
			if err != nil {
				t.Fatal(err)
			}
			if infos[0].CanSign {
				t.Errorf("unusable key reported as signing capable: %+v", infos[0])
			}
		})
	}
	infos, _ := Inspect([]byte(expired.public))
	if infos[0].Expires == nil || infos[0].Expires.After(time.Now()) {
		t.Errorf("expiry = %v", infos[0].Expires)
	}
}

func TestAlgorithmName(t *testing.T) {
	tests := map[packet.PublicKeyAlgorithm]string{
		packet.PubKeyAlgoEdDSA:   "Ed25519",
		packet.PubKeyAlgoEd25519: "Ed25519",
		packet.PubKeyAlgoEd448:   "Ed448",
		packet.PubKeyAlgoECDSA:   "ECDSA",
		packet.PubKeyAlgoDSA:     "algorithm 17",
	}
	for algo, want := range tests {
		if got := algorithmName(&packet.PublicKey{PubKeyAlgo: algo}); got != want {
			t.Errorf("algorithmName(%d) = %q, want %q", algo, got, want)
		}
	}
}

func TestArmorPublicKeyError(t *testing.T) {
	e := newFastEntity(t, "Broken", fastConfig(0, 0))
	e.Signatures = append(e.Signatures, unsignedSignature())
	if s, err := ArmorPublicKey(e); err == nil || s != "" {
		t.Errorf("ArmorPublicKey = %q, %v", s, err)
	}
}

func TestWipe(t *testing.T) {
	b := []byte("secret")
	Wipe(b)
	Wipe(nil)
	if string(b) != "\x00\x00\x00\x00\x00\x00" {
		t.Errorf("b = %q", b)
	}
}
