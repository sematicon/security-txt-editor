// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// Seams for failures that cannot be provoked with a successfully unlocked
// key (signing, export and self-verification); tests replace them.
var (
	signText       = pgpsign.Sign
	armorPublicKey = pgpsign.ArmorPublicKey
	verifySigned   = pgpsign.Verify
)

// keyGenerateRequest mirrors pgpsign.KeyOptions with JSON friendly types.
type keyGenerateRequest struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Comment      string `json:"comment"`
	Algorithm    string `json:"algorithm"`
	LifetimeDays int    `json:"lifetimeDays"`
	Passphrase   string `json:"passphrase"`
}

// handleKeyGenerate creates a new passphrase protected key pair. The keys
// are returned to the browser and not stored anywhere on the server.
func (s *Server) handleKeyGenerate(w http.ResponseWriter, r *http.Request) {
	var req keyGenerateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.LifetimeDays < 0 || req.LifetimeDays > 3650 {
		writeError(w, http.StatusBadRequest, "lifetime must be between 0 (no expiry) and 3650 days")
		return
	}
	kp, err := pgpsign.GenerateKey(pgpsign.KeyOptions{
		Name:       req.Name,
		Email:      req.Email,
		Comment:    req.Comment,
		Algorithm:  pgpsign.Algorithm(req.Algorithm),
		Lifetime:   time.Duration(req.LifetimeDays) * 24 * time.Hour,
		Passphrase: []byte(req.Passphrase),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, kp)
}

// keyInspectRequest carries an armored key of any kind.
type keyInspectRequest struct {
	Key string `json:"key"`
}

// handleKeyInspect describes a key without unlocking it.
func (s *Server) handleKeyInspect(w http.ResponseWriter, r *http.Request) {
	var req keyInspectRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	infos, err := pgpsign.Inspect([]byte(req.Key))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, infos)
}

// signRequest signs either a structured document or raw text.
type signRequest struct {
	Document   *securitytxt.Document `json:"document,omitempty"`
	Text       string                `json:"text,omitempty"`
	PrivateKey string                `json:"privateKey"`
	Passphrase string                `json:"passphrase"`
}

// signResponse returns the signed file and proof that it verifies.
type signResponse struct {
	Signed       string                `json:"signed"`
	Signer       pgpsign.KeyInfo       `json:"signer"`
	PublicKey    string                `json:"publicKey"`
	Verification *pgpsign.Verification `json:"verification"`
	Issues       []securitytxt.Issue   `json:"issues"`
}

// handleSign unlocks the supplied private key, signs, and immediately
// verifies the result with the matching public key as a self-test.
func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	text := []byte(req.Text)
	if req.Document != nil {
		text = []byte(securitytxt.Render(req.Document))
	}
	if securitytxt.IsSigned(text) {
		writeError(w, http.StatusBadRequest, "the text is already signed; sign the plain document instead")
		return
	}
	_, issues, err := securitytxt.Check(text, securitytxt.Options{Signed: true})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	entity, err := pgpsign.UnlockPrivateKey([]byte(req.PrivateKey), []byte(req.Passphrase))
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, pgpsign.ErrBadPassphrase) {
			status = http.StatusUnauthorized
		}
		writeError(w, status, err.Error())
		return
	}
	signed, err := signText(text, entity)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pub, err := armorPublicKey(entity)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not export public key")
		return
	}
	verification, err := verifySigned(signed, []byte(pub))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "self-verification failed")
		return
	}
	writeJSON(w, http.StatusOK, signResponse{
		Signed: string(signed), Signer: pgpsign.Describe(entity), PublicKey: pub,
		Verification: verification, Issues: nonNil(issues),
	})
}

// verifyRequest checks a signed file against a public key.
type verifyRequest struct {
	Text      string `json:"text"`
	PublicKey string `json:"publicKey"`
}

// handleVerify parses and verifies a signed security.txt.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !securitytxt.IsSigned([]byte(req.Text)) {
		writeError(w, http.StatusUnprocessableEntity, pgpsign.ErrNotSigned.Error())
		return
	}
	res, err := parseText([]byte(req.Text), []byte(req.PublicKey))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
