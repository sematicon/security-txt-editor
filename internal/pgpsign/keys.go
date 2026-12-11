// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// MaxKeySize limits the size of armored key input to avoid resource abuse.
// Even a large RSA key with many signatures stays far below this.
const MaxKeySize = 256 * 1024

// Sentinel errors that callers can test with errors.Is.
var (
	ErrNoKey          = errors.New("no OpenPGP key found in input")
	ErrNotPrivate     = errors.New("the key does not contain private key material")
	ErrBadPassphrase  = errors.New("wrong passphrase or damaged key")
	ErrNoSigningKey   = errors.New("the key has no valid signing capability (expired or revoked?)")
	ErrKeyTooLarge    = fmt.Errorf("key exceeds %d bytes", MaxKeySize)
	ErrMultipleSecret = errors.New("input contains more than one private key; provide exactly one")
)

// KeyInfo is a JSON friendly, non-sensitive description of a key.
type KeyInfo struct {
	// Fingerprint is the uppercase hex fingerprint of the primary key.
	Fingerprint string `json:"fingerprint"`
	// KeyID is the 16 hex digit long key id.
	KeyID string `json:"keyId"`
	// UserIDs lists all identities, e.g. "Security Team <security@example.com>".
	UserIDs []string `json:"userIds"`
	// Algorithm is a readable algorithm name such as "Ed25519" or "RSA 4096".
	Algorithm string `json:"algorithm"`
	// Created is the creation time of the primary key.
	Created time.Time `json:"created"`
	// Expires is the expiry time, nil if the key does not expire.
	Expires *time.Time `json:"expires,omitempty"`
	// HasPrivate reports whether private key material is present.
	HasPrivate bool `json:"hasPrivate"`
	// Protected reports whether the private key is passphrase protected.
	Protected bool `json:"protected"`
	// CanSign reports whether a currently valid signing key exists.
	CanSign bool `json:"canSign"`
	// CanEncrypt reports whether a currently valid encryption key exists
	// (required for a key referenced by the Encryption field).
	CanEncrypt bool `json:"canEncrypt"`
}

// ReadKeys parses one or more armored (or binary) OpenPGP keys.
func ReadKeys(data []byte) (openpgp.EntityList, error) {
	if len(data) > MaxKeySize {
		return nil, ErrKeyTooLarge
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrNoKey
	}
	var (
		list openpgp.EntityList
		err  error
	)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP")) {
		list, err = readArmoredKeys(trimmed)
	} else {
		// Binary packets must not be trimmed: their last bytes may well
		// have the values of white space characters.
		list, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoKey, err)
	}
	if len(list) == 0 {
		return nil, ErrNoKey
	}
	return list, nil
}

// readArmoredKeys parses every armored key block in data.
// openpgp.ReadArmoredKeyRing only reads the first block, which silently
// dropped all further keys when several blocks were pasted together.
func readArmoredKeys(data []byte) (openpgp.EntityList, error) {
	var list openpgp.EntityList
	for len(data) > 0 {
		block := data
		data = nil
		if next := bytes.Index(block, []byte("\n-----BEGIN PGP")); next >= 0 {
			block, data = block[:next], block[next+1:]
		}
		l, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(block))
		if err != nil {
			return nil, err
		}
		list = append(list, l...)
	}
	return list, nil
}

// Inspect parses armored key data and describes every key it contains.
// It never needs or unlocks a passphrase.
func Inspect(data []byte) ([]KeyInfo, error) {
	list, err := ReadKeys(data)
	if err != nil {
		return nil, err
	}
	out := make([]KeyInfo, 0, len(list))
	for _, e := range list {
		out = append(out, Describe(e))
	}
	return out, nil
}

// UnlockPrivateKey parses an armored private key and decrypts it with
// passphrase. The passphrase slice is wiped before returning. The returned
// entity holds decrypted key material: keep its lifetime short.
func UnlockPrivateKey(data, passphrase []byte) (*openpgp.Entity, error) {
	defer Wipe(passphrase)

	list, err := ReadKeys(data)
	if err != nil {
		return nil, err
	}
	var entity *openpgp.Entity
	for _, e := range list {
		if e.PrivateKey == nil {
			continue
		}
		if entity != nil {
			return nil, ErrMultipleSecret
		}
		entity = e
	}
	if entity == nil {
		return nil, ErrNotPrivate
	}
	if err := entity.DecryptPrivateKeys(passphrase); err != nil {
		return nil, ErrBadPassphrase
	}
	if _, ok := entity.SigningKey(time.Now()); !ok {
		return nil, ErrNoSigningKey
	}
	return entity, nil
}

// Describe returns the non-sensitive KeyInfo for e.
func Describe(e *openpgp.Entity) KeyInfo {
	pk := e.PrimaryKey
	info := KeyInfo{
		Fingerprint: strings.ToUpper(hex.EncodeToString(pk.Fingerprint)),
		KeyID:       pk.KeyIdString(),
		Algorithm:   algorithmName(pk),
		Created:     pk.CreationTime.UTC(),
		HasPrivate:  e.PrivateKey != nil,
	}
	if e.PrivateKey != nil {
		info.Protected = e.PrivateKey.Encrypted
	}
	for name := range e.Identities {
		info.UserIDs = append(info.UserIDs, name)
	}
	if sig, _ := e.PrimarySelfSignature(); sig != nil && sig.KeyLifetimeSecs != nil && *sig.KeyLifetimeSecs > 0 {
		exp := pk.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second).UTC()
		info.Expires = &exp
	}
	_, info.CanSign = e.SigningKey(time.Now())
	_, info.CanEncrypt = e.EncryptionKey(time.Now())
	return info
}

// algorithmName maps a public key to a short human-readable description.
func algorithmName(pk *packet.PublicKey) string {
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
		// BitLength only fails for algorithms other than RSA, DSA,
		// ElGamal and ECC.
		bits, _ := pk.BitLength()
		return fmt.Sprintf("RSA %d", bits)
	case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	case packet.PubKeyAlgoECDSA:
		return "ECDSA"
	default:
		return fmt.Sprintf("algorithm %d", pk.PubKeyAlgo)
	}
}

// ArmorPublicKey serializes the public part of e as an armored block.
func ArmorPublicKey(e *openpgp.Entity) (string, error) {
	return armorBlock(openpgp.PublicKeyType, e.Serialize)
}

// armorBlock returns the output of serialize as an ASCII armored block of
// blockType, followed by a line break.
func armorBlock(blockType string, serialize func(io.Writer) error) (string, error) {
	var buf bytes.Buffer
	// The armor encoder only fails if the underlying writer fails, and
	// writes to a bytes.Buffer never do, so its errors can be ignored.
	w, _ := armor.Encode(&buf, blockType, nil)
	if err := serialize(w); err != nil {
		return "", err
	}
	_ = w.Close()
	buf.WriteByte('\n')
	return buf.String(), nil
}

// Wipe overwrites b with zeros. It is a best-effort measure: the Go runtime
// may have copied the data elsewhere, but wiping shortens its lifetime.
func Wipe(b []byte) { clear(b) }
