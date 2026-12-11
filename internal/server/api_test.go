// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/sematicon/security-txt-editor/internal/export"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// readTestdata loads a file from another package's testdata directory.
func readTestdata(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signedSample is a real clearsigned security.txt.
func signedSample(t *testing.T) string {
	t.Helper()
	return readTestdata(t, "../pgpsign/testdata/sematicon-signed.txt")
}

// malformedSigned starts like a signed message but has no signature block.
const malformedSigned = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: mailto:a@example.com\n"

// oversized returns a security.txt larger than securitytxt.MaxFileSize.
func oversized() string {
	return "Contact: mailto:a@example.com\n" +
		strings.Repeat("# "+strings.Repeat("x", 78)+"\n", securitytxt.MaxFileSize/80+10)
}

// jsonBody marshals v for a request.
func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// errorOf decodes an error response.
func errorOf(t *testing.T, body []byte) string {
	t.Helper()
	var e errorBody
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("not an error body: %s", body)
	}
	return e.Error
}

func TestDecodeRejectsMalformedAndTrailingData(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "POST", "/api/document/parse", `{"text":`, nil)
	if rec.Code != http.StatusBadRequest || !strings.HasPrefix(errorOf(t, rec.Body.Bytes()), "invalid JSON request") {
		t.Errorf("malformed: %d %s", rec.Code, rec.Body)
	}
	rec = do(t, s, "POST", "/api/document/parse", `{"text":""} {}`, nil)
	if rec.Code != http.StatusBadRequest || errorOf(t, rec.Body.Bytes()) != "unexpected data after JSON body" {
		t.Errorf("trailing data: %d %s", rec.Code, rec.Body)
	}
	// Every handler shares decodeJSON: each must stop on a bad body.
	for _, path := range []string{
		"/api/document/validate", "/api/document/parse", "/api/keys/generate", "/api/keys/inspect",
		"/api/sign", "/api/verify", "/api/guides", "/api/export", "/api/check", "/api/fetch", "/api/links",
	} {
		if rec := do(t, s, "POST", path, `[]`, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s with bad body: %d", path, rec.Code)
		}
	}
}

func TestValidateRejectsOversizedDocument(t *testing.T) {
	s := newTestServer(t)
	body := jsonBody(t, map[string]any{"document": map[string]any{
		"fields": []map[string]any{{"name": "Contact", "value": strings.Repeat("a", securitytxt.MaxFileSize)}},
	}})
	if rec := do(t, s, "POST", "/api/document/validate", body, nil); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("oversized: %d %s", rec.Code, rec.Body)
	}
}

func TestParseEndpoint(t *testing.T) {
	s := newTestServer(t)
	plain := readTestdata(t, "../securitytxt/testdata/sematicon.txt")
	rec := do(t, s, "POST", "/api/document/parse", jsonBody(t, parseRequest{Text: plain}), nil)
	var res parseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || res.Signed || res.Signature != nil || len(res.Document.Fields) == 0 {
		t.Errorf("plain: %d %s", rec.Code, rec.Body)
	}

	rec = do(t, s, "POST", "/api/document/parse", jsonBody(t, parseRequest{Text: signedSample(t)}), nil)
	res = parseResponse{}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || !res.Signed || res.Signature == nil || res.Signature.Error != "" ||
		res.Signature.Valid || res.Signature.SignerKeyID == "" {
		t.Errorf("signed: %d %s", rec.Code, rec.Body)
	}

	bigSigned := strings.Replace(signedSample(t), "Hash: SHA512\n\n", "Hash: SHA512\n\n"+oversized(), 1)
	for name, text := range map[string]string{
		"malformed signature": malformedSigned,
		"oversized":           oversized(),
		"oversized signed":    bigSigned,
	} {
		if rec := do(t, s, "POST", "/api/document/parse", jsonBody(t, parseRequest{Text: text}), nil); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestGuidesEndpoint(t *testing.T) {
	s := newTestServer(t)
	doc := map[string]any{"fields": []map[string]any{
		{"name": "Contact", "value": "mailto:sec@example.com"},
		{"name": "Canonical", "value": "https://example.com/.well-known/security.txt"},
	}}
	for _, lang := range []string{"en", "de"} {
		rec := do(t, s, "POST", "/api/guides", jsonBody(t, map[string]any{"document": doc, "signed": true, "lang": lang}), nil)
		var res guidesResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		if rec.Code != http.StatusOK || res.Domain != "example.com" || len(res.Guides) == 0 || res.Integration == "" {
			t.Errorf("%s: %d %s", lang, rec.Code, rec.Body)
		}
	}
}

func TestGuidesRenderFailures(t *testing.T) {
	s := newTestServer(t)
	boom := errors.New("boom")
	oldG, oldI := renderGuides, renderIntegration
	t.Cleanup(func() { renderGuides, renderIntegration = oldG, oldI })

	renderGuides = func(export.Data) ([]export.Guide, error) { return nil, boom }
	rec := do(t, s, "POST", "/api/guides", `{"lang":"en"}`, nil)
	if rec.Code != http.StatusInternalServerError || errorOf(t, rec.Body.Bytes()) != "could not render guides" {
		t.Errorf("guides failure: %d %s", rec.Code, rec.Body)
	}

	renderGuides = oldG
	renderIntegration = func(export.Data, string) (string, error) { return "", boom }
	rec = do(t, s, "POST", "/api/guides", `{"lang":"en"}`, nil)
	if rec.Code != http.StatusInternalServerError || errorOf(t, rec.Body.Bytes()) != "could not render guide" {
		t.Errorf("integration failure: %d %s", rec.Code, rec.Body)
	}
}

func TestExportErrors(t *testing.T) {
	s := newTestServer(t)
	for name, text := range map[string]string{"empty": "", "malformed signature": malformedSigned} {
		rec := do(t, s, "POST", "/api/export", jsonBody(t, exportRequest{Text: text}), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestExportPlainWithoutKey(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "POST", "/api/export", jsonBody(t, exportRequest{Text: "Contact: mailto:a@example.com\n"}), nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Disposition") == "" ||
		rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Errorf("export: %d %v", rec.Code, rec.Header())
	}
}

func TestNonNil(t *testing.T) {
	if got := nonNil(nil); got == nil || len(got) != 0 {
		t.Errorf("nonNil(nil) = %#v", got)
	}
	in := []securitytxt.Issue{{Code: "x"}}
	if got := nonNil(in); len(got) != 1 {
		t.Errorf("nonNil changed input: %#v", got)
	}
}

func TestMetaEndpoint(t *testing.T) {
	s := newTestServer(t)
	rec := do(t, s, "GET", "/api/meta", "", nil)
	var m metaResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || m.Version != "test" || len(m.Fields) == 0 || m.MinPass == 0 {
		t.Errorf("meta: %v %s", err, rec.Body)
	}
}
