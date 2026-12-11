// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
)

const testPassphrase = "a long enough passphrase"

var (
	keyOnce sync.Once
	keyPair *pgpsign.KeyPair
	keyErr  error
)

// testKey returns a passphrase protected Ed25519 key pair, generated once.
func testKey(t *testing.T) *pgpsign.KeyPair {
	t.Helper()
	keyOnce.Do(func() {
		keyPair, keyErr = pgpsign.GenerateKey(pgpsign.KeyOptions{
			Name: "Sec", Email: "sec@example.com", Algorithm: pgpsign.AlgorithmEd25519,
			Passphrase: []byte(testPassphrase),
		})
	})
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	return keyPair
}

// validText is a minimal unsigned security.txt.
func validText() string {
	return "Contact: mailto:sec@example.com\nExpires: " +
		time.Now().AddDate(0, 6, 0).UTC().Format(time.RFC3339) + "\n"
}

func TestKeyGenerateErrors(t *testing.T) {
	s := newTestServer(t)
	for name, body := range map[string]string{
		"negative lifetime": `{"name":"a","algorithm":"ed25519","lifetimeDays":-1,"passphrase":"a long enough passphrase"}`,
		"lifetime too long": `{"name":"a","algorithm":"ed25519","lifetimeDays":3651,"passphrase":"a long enough passphrase"}`,
		"bad algorithm":     `{"name":"a","algorithm":"dsa","passphrase":"a long enough passphrase"}`,
		"short passphrase":  `{"name":"a","algorithm":"ed25519","passphrase":"short"}`,
	} {
		if rec := do(t, s, "POST", "/api/keys/generate", body, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestKeyInspect(t *testing.T) {
	s := newTestServer(t)
	kp := testKey(t)
	rec := do(t, s, "POST", "/api/keys/inspect", jsonBody(t, keyInspectRequest{Key: kp.PrivateKey}), nil)
	var infos []pgpsign.KeyInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &infos)
	if rec.Code != http.StatusOK || len(infos) != 1 || !infos[0].HasPrivate || !infos[0].Protected {
		t.Errorf("inspect: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Error("inspect leaked key material")
	}
	if rec := do(t, s, "POST", "/api/keys/inspect", `{"key":"garbage"}`, nil); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("garbage key: %d", rec.Code)
	}
}

func TestSignDocument(t *testing.T) {
	s := newTestServer(t)
	kp := testKey(t)
	body := jsonBody(t, map[string]any{
		"document": map[string]any{"fields": []map[string]any{
			{"name": "Contact", "value": "mailto:sec@example.com"},
			{"name": "Expires", "value": time.Now().AddDate(0, 6, 0).UTC().Format(time.RFC3339)},
		}},
		"text":       "ignored when a document is given",
		"privateKey": kp.PrivateKey, "passphrase": testPassphrase,
	})
	rec := do(t, s, "POST", "/api/sign", body, nil)
	var sr signResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sr)
	if rec.Code != http.StatusOK || !sr.Verification.Valid || !strings.Contains(sr.Signed, "Contact: mailto:sec@example.com") ||
		strings.Contains(sr.Signed, "ignored") || sr.Issues == nil || !strings.Contains(sr.PublicKey, "PUBLIC KEY") {
		t.Errorf("sign document: %d %s", rec.Code, rec.Body)
	}
}

func TestSignErrors(t *testing.T) {
	s := newTestServer(t)
	kp := testKey(t)
	for _, tc := range []struct {
		name, text, key string
		want            int
	}{
		{"already signed", signedSample(t), kp.PrivateKey, http.StatusBadRequest},
		{"oversized", oversized(), kp.PrivateKey, http.StatusUnprocessableEntity},
		{"garbage key", validText(), "garbage", http.StatusBadRequest},
		{"public key", validText(), kp.PublicKey, http.StatusBadRequest},
	} {
		body := jsonBody(t, signRequest{Text: tc.text, PrivateKey: tc.key, Passphrase: testPassphrase})
		if rec := do(t, s, "POST", "/api/sign", body, nil); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestSignInternalFailures(t *testing.T) {
	s := newTestServer(t)
	kp := testKey(t)
	body := jsonBody(t, signRequest{Text: validText(), PrivateKey: kp.PrivateKey, Passphrase: testPassphrase})
	boom := errors.New("boom")
	oldS, oldA, oldV := signText, armorPublicKey, verifySigned
	restore := func() { signText, armorPublicKey, verifySigned = oldS, oldA, oldV }
	t.Cleanup(restore)

	for _, tc := range []struct {
		name    string
		breakIt func()
		want    string
	}{
		{"sign", func() { signText = func([]byte, *openpgp.Entity) ([]byte, error) { return nil, boom } }, "boom"},
		{"armor", func() { armorPublicKey = func(*openpgp.Entity) (string, error) { return "", boom } }, "could not export public key"},
		{"verify", func() { verifySigned = func(_, _ []byte) (*pgpsign.Verification, error) { return nil, boom } }, "self-verification failed"},
	} {
		restore()
		tc.breakIt()
		rec := do(t, s, "POST", "/api/sign", body, nil)
		if rec.Code != http.StatusInternalServerError || errorOf(t, rec.Body.Bytes()) != tc.want {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
}

func TestVerifyEndpoint(t *testing.T) {
	s := newTestServer(t)
	signed := signedSample(t)
	rec := do(t, s, "POST", "/api/verify", jsonBody(t, verifyRequest{Text: validText()}), nil)
	if rec.Code != http.StatusUnprocessableEntity || errorOf(t, rec.Body.Bytes()) != pgpsign.ErrNotSigned.Error() {
		t.Errorf("unsigned: %d %s", rec.Code, rec.Body)
	}
	rec = do(t, s, "POST", "/api/verify", jsonBody(t, verifyRequest{Text: signed, PublicKey: "garbage"}), nil)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad key: %d %s", rec.Code, rec.Body)
	}
	// Wrong key: a well-formed response that reports the failure.
	rec = do(t, s, "POST", "/api/verify", jsonBody(t, verifyRequest{Text: signed, PublicKey: testKey(t).PublicKey}), nil)
	var res parseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || res.Signature == nil || res.Signature.Valid || res.Signature.Error == "" {
		t.Errorf("wrong key: %d %s", rec.Code, rec.Body)
	}
}
