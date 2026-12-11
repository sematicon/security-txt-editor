// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/sematicon/security-txt-editor/internal/export"
	"github.com/sematicon/security-txt-editor/internal/online"
	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// maxRequestBody bounds every JSON request (document + key + overhead).
const maxRequestBody = 1 << 20

// Seams for failures that cannot be provoked through the API (the
// templates are embedded and known to render); tests replace them.
var (
	renderGuides      = export.Guides
	renderIntegration = export.Integration
)

// errorBody is the JSON shape of every error response.
type errorBody struct {
	Error string `json:"error"`
}

// writeJSON serializes v with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// writeError sends {"error": msg}.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}

// decodeJSON reads a size limited body into dst. Unknown fields and
// trailing data are rejected so that client bugs surface early.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON request: "+err.Error())
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "unexpected data after JSON body")
		return false
	}
	return true
}

// metaResponse describes the server and the RFC field registry.
type metaResponse struct {
	Version     string                  `json:"version"`
	Fields      []securitytxt.FieldSpec `json:"fields"`
	IssueCodes  []string                `json:"issueCodes"`
	OnlineCodes []string                `json:"onlineCodes"`
	LinkCodes   []string                `json:"linkCodes"`
	MinPass     int                     `json:"minPassphrase"`
}

// handleMeta returns static metadata the UI needs at start-up.
func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, metaResponse{
		Version:     s.cfg.Version,
		Fields:      securitytxt.Specs(),
		IssueCodes:  securitytxt.IssueCodes(),
		OnlineCodes: online.Codes,
		LinkCodes:   online.LinkCodes,
		MinPass:     pgpsign.MinPassphraseLength,
	})
}

// validateRequest carries a document from the form editor.
type validateRequest struct {
	Document securitytxt.Document `json:"document"`
	Signed   bool                 `json:"signed"`
}

// validateResponse returns the rendered text and its findings.
type validateResponse struct {
	Text   string              `json:"text"`
	Issues []securitytxt.Issue `json:"issues"`
}

// handleValidate renders and validates a document.
func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req validateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	text := securitytxt.Render(&req.Document)
	// Re-parse the rendered text so issues carry line numbers that match
	// the preview exactly.
	_, issues, err := securitytxt.Check([]byte(text), securitytxt.Options{Signed: req.Signed})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, validateResponse{Text: text, Issues: nonNil(issues)})
}

// parseRequest carries raw text (possibly signed) from the source editor
// or an uploaded file.
type parseRequest struct {
	Text string `json:"text"`
}

// parseResponse is the structured result of parsing text.
type parseResponse struct {
	Document  securitytxt.Document  `json:"document"`
	Issues    []securitytxt.Issue   `json:"issues"`
	Signed    bool                  `json:"signed"`
	Signature *pgpsign.Verification `json:"signature,omitempty"`
}

// handleParse turns text into a document, unwrapping a signature if present.
func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	var req parseRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := parseText([]byte(req.Text), nil)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// parseText parses plain or signed text. When keys is non-empty, the
// signature is verified against it; otherwise it is only described.
func parseText(text, keys []byte) (*parseResponse, error) {
	res := &parseResponse{}
	body := text
	if securitytxt.IsSigned(text) {
		cs, err := pgpsign.Unwrap(text)
		if err != nil {
			return nil, err
		}
		body, res.Signed = cs.Plaintext, true
		if len(keys) > 0 {
			ring, err := pgpsign.ReadKeys(keys)
			if err != nil {
				return nil, err
			}
			res.Signature = cs.Verify(ring)
		} else {
			res.Signature = cs.Verify(nil)
			res.Signature.Error = ""
		}
	}
	doc, issues, err := securitytxt.Check(body, securitytxt.Options{Signed: res.Signed})
	if err != nil {
		return nil, err
	}
	res.Document, res.Issues = doc, nonNil(issues)
	return res, nil
}

// guidesRequest asks for server snippets for a document.
type guidesRequest struct {
	Document securitytxt.Document `json:"document"`
	Signed   bool                 `json:"signed"`
	Lang     string               `json:"lang"`
}

// guidesResponse carries rendered snippets and the README.
type guidesResponse struct {
	Domain      string         `json:"domain"`
	KeyFile     string         `json:"keyFile"`
	Guides      []export.Guide `json:"guides"`
	Integration string         `json:"integration"`
}

// handleGuides renders the integration snippets.
func (s *Server) handleGuides(w http.ResponseWriter, r *http.Request) {
	var req guidesRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	d := export.NewData(&req.Document, req.Signed, time.Now())
	guides, err := renderGuides(d)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not render guides")
		return
	}
	readme, err := renderIntegration(d, req.Lang)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not render guide")
		return
	}
	writeJSON(w, http.StatusOK, guidesResponse{Domain: d.Domain, KeyFile: d.KeyFile, Guides: guides, Integration: readme})
}

// exportRequest asks for a ZIP bundle.
type exportRequest struct {
	Text      string `json:"text"`
	PublicKey string `json:"publicKey"`
}

// handleExport streams a ZIP bundle for download.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	var req exportRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := parseText([]byte(req.Text), nil)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	var buf bytes.Buffer
	err = export.WriteZip(&buf, export.Bundle{
		SecurityTxt: []byte(req.Text),
		PublicKey:   []byte(req.PublicKey),
		Document:    &res.Document,
		Signed:      res.Signed,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="security-txt-bundle.zip"`)
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	_, _ = w.Write(buf.Bytes())
}

// nonNil makes sure JSON encodes an empty list instead of null.
func nonNil(issues []securitytxt.Issue) []securitytxt.Issue {
	if issues == nil {
		return []securitytxt.Issue{}
	}
	return issues
}
