// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package pgpsign

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// ErrNotSigned is returned when the input carries no cleartext signature.
var ErrNotSigned = errors.New("the input is not an OpenPGP signed message")

// Clearsigned holds the parts of an OpenPGP cleartext signed message.
type Clearsigned struct {
	// Plaintext is the signed text with dash-escaping removed and LF line
	// endings. It is what the security.txt parser consumes.
	Plaintext []byte
	// HashHeaders lists the algorithms announced in the "Hash:" header.
	HashHeaders []string
	// TrailingData reports whether there was content after the signature
	// block. Such content is not covered by the signature and is a common
	// attack vector, so callers must surface it.
	TrailingData bool
	// LeadingData reports whether content precedes the signed message.
	LeadingData bool

	signed    []byte // canonical bytes covered by the signature
	signature []byte // binary signature packet(s), nil if absent
}

// Unwrap splits a cleartext signed message. It returns ErrNotSigned if data
// does not contain one.
func Unwrap(data []byte) (*Clearsigned, error) {
	start := bytes.Index(data, []byte("-----BEGIN PGP SIGNED MESSAGE-----"))
	if start < 0 {
		return nil, ErrNotSigned
	}
	block, rest := clearsign.Decode(data)
	if block == nil {
		return nil, errors.New("the OpenPGP signed message is malformed")
	}
	cs := &Clearsigned{
		Plaintext:    bytes.ReplaceAll(block.Plaintext, []byte("\r\n"), []byte("\n")),
		HashHeaders:  block.Headers.Values("Hash"),
		TrailingData: len(bytes.TrimSpace(rest)) > 0,
		LeadingData:  len(bytes.TrimSpace(data[:start])) > 0,
		signed:       block.Bytes,
	}
	if block.ArmoredSignature != nil {
		// Buffer the signature so it can be inspected and verified
		// independently (the armor body is a one-shot reader).
		sig, err := io.ReadAll(io.LimitReader(block.ArmoredSignature.Body, MaxKeySize))
		if err != nil {
			return nil, errors.New("the signature block is not valid base64")
		}
		cs.signature = sig
	}
	return cs, nil
}

// Verification is the outcome of Verify.
type Verification struct {
	// Valid is true only if the signature is cryptographically correct and
	// was made by one of the supplied keys.
	Valid bool `json:"valid"`
	// Signer describes the key that made the signature (if it is known).
	Signer *KeyInfo `json:"signer,omitempty"`
	// SignerKeyID is the issuer key id stated in the signature packet; it
	// is set even when the key is unknown, to help the user find it.
	SignerKeyID string `json:"signerKeyId,omitempty"`
	// SignedAt is the signature creation time.
	SignedAt *time.Time `json:"signedAt,omitempty"`
	// Hash names the digest algorithm, e.g. "SHA512".
	Hash string `json:"hash,omitempty"`
	// Error explains why verification failed.
	Error string `json:"error,omitempty"`
	// Warnings lists non-fatal problems such as unsigned trailing data.
	Warnings []string `json:"warnings,omitempty"`
}

// Verify checks the cleartext signature in data against the armored public
// key(s) in publicKeys. A failed verification is reported in the result, not
// as an error; err is reserved for unusable input.
func Verify(data, publicKeys []byte) (*Verification, error) {
	cs, err := Unwrap(data)
	if err != nil {
		return nil, err
	}
	keys, err := ReadKeys(publicKeys)
	if err != nil {
		return nil, err
	}
	return cs.Verify(keys), nil
}

// Verify checks the signature against keyring.
func (c *Clearsigned) Verify(keyring openpgp.KeyRing) *Verification {
	res := &Verification{}
	if c.TrailingData {
		res.Warnings = append(res.Warnings, "content after the signature block is NOT covered by the signature")
	}
	if c.LeadingData {
		res.Warnings = append(res.Warnings, "content before the signed message is NOT covered by the signature")
	}
	if len(c.signature) == 0 {
		res.Error = "the signature block is missing"
		return res
	}
	// Describe the signature packet first, so the issuer and date are shown
	// even when the signing key is unknown.
	if sig := c.SignaturePacket(); sig != nil {
		t := sig.CreationTime.UTC()
		res.SignedAt = &t
		res.Hash = strings.ToUpper(strings.ReplaceAll(sig.Hash.String(), "-", ""))
		if sig.IssuerKeyId != nil {
			res.SignerKeyID = fmt.Sprintf("%016X", *sig.IssuerKeyId)
		}
	}

	if keyring == nil {
		keyring = openpgp.EntityList{} // describe-only: no key available
	}
	_, signer, err := openpgp.VerifyDetachedSignature(keyring,
		bytes.NewReader(c.signed), bytes.NewReader(c.signature), &packet.Config{})
	if signer != nil {
		info := Describe(signer)
		res.Signer = &info
	}
	if err != nil {
		res.Error = friendlyVerifyError(err)
		return res
	}
	res.Valid = true
	return res
}

// friendlyVerifyError turns go-crypto errors into short explanations.
func friendlyVerifyError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown issuer"), strings.Contains(msg, "signature made by unknown entity"):
		return "the signature was made by a key that is not in the supplied key ring"
	case strings.Contains(msg, "hash tag doesn't match"), strings.Contains(msg, "verification failure"):
		return "the signature does not match the content: the file was modified after signing"
	case strings.Contains(msg, "expired"):
		return "the signing key or the signature has expired"
	default:
		return "signature verification failed: " + msg
	}
}

// SignaturePacket parses and returns the first signature packet, or nil if
// it cannot be decoded. It performs no verification.
func (c *Clearsigned) SignaturePacket() *packet.Signature {
	if len(c.signature) == 0 {
		return nil
	}
	p, err := packet.NewReader(bytes.NewReader(c.signature)).Next()
	if err != nil {
		return nil
	}
	sig, _ := p.(*packet.Signature)
	return sig
}

// IsSigned reports whether the signed message contains a signature block.
func (c *Clearsigned) IsSigned() bool { return len(c.signature) > 0 }
