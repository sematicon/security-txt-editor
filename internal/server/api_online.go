// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/sematicon/security-txt-editor/internal/online"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// onlineTimeout bounds every request that contacts other servers.
const onlineTimeout = 60 * time.Second

// userAgent identifies the editor to remote servers.
func (s *Server) userAgent() string { return "security-txt-editor/" + s.cfg.Version }

// checkRequest asks for an online check of a deployed file.
type checkRequest struct {
	Target     string `json:"target"`
	PublicKey  string `json:"publicKey"`
	FetchKey   bool   `json:"fetchKey"`
	CheckLinks bool   `json:"checkLinks"`
}

// handleCheck fetches and evaluates a deployed security.txt.
func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	var req checkRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), onlineTimeout)
	defer cancel()
	rep, err := online.Run(ctx, req.Target, online.Options{
		PublicKey:  []byte(req.PublicKey),
		FetchKey:   req.FetchKey,
		CheckLinks: req.CheckLinks,
		UserAgent:  s.userAgent(),
		Client:     s.cfg.httpClient,
		KeyClient:  s.cfg.httpClient,
		Keyserver:  s.cfg.keyserver,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// fetchRequest asks to download a security.txt for editing.
type fetchRequest struct {
	Target string `json:"target"`
}

// fetchResponse combines the downloaded file with its parsed form.
type fetchResponse struct {
	URL string `json:"url"`
	parseResponse
	Text string `json:"text"`
}

// handleFetch downloads a security.txt from a domain or URL and parses it,
// so it can be opened in the editor.
func (s *Server) handleFetch(w http.ResponseWriter, r *http.Request) {
	var req fetchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), onlineTimeout)
	defer cancel()
	got, err := online.Fetch(ctx, req.Target, s.cfg.httpClient, s.userAgent())
	if err != nil {
		status := http.StatusBadGateway // the remote server failed
		if errors.Is(err, online.ErrInvalidTarget) {
			status = http.StatusBadRequest // the input was unusable
		}
		writeError(w, status, err.Error())
		return
	}
	res, err := parseText([]byte(got.Text), nil)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fetchResponse{URL: got.URL, parseResponse: *res, Text: got.Text})
}

// linksRequest asks to check the links of the document being edited.
type linksRequest struct {
	Document securitytxt.Document `json:"document"`
	// Index selects a single field to check; negative checks all fields.
	Index int `json:"index"`
}

// handleLinks checks every URI in the edited document: web pages respond,
// the Encryption key is a valid public key, CSAF metadata is well formed
// and Canonical URLs serve the (same) security.txt. The document is the
// user's own, so private addresses (intranet, staging) are allowed.
func (s *Server) handleLinks(w http.ResponseWriter, r *http.Request) {
	var req linksRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), onlineTimeout)
	defer cancel()
	target := &req.Document
	if req.Index >= 0 && req.Index < len(req.Document.Fields) {
		// Keep the field at its position so results carry the right index.
		one := securitytxt.Document{Fields: make([]securitytxt.Field, len(req.Document.Fields))}
		one.Fields[req.Index] = req.Document.Fields[req.Index]
		target = &one
	}
	// Copy into a non-nil slice so the response is always a JSON list.
	links := append([]online.LinkResult{}, online.CheckLinks(ctx, target, online.LinkOptions{
		Client:       s.cfg.httpClient,
		UserAgent:    s.userAgent(),
		RenderedText: securitytxt.Render(&req.Document),
		Keyserver:    s.cfg.keyserver,
	})...)
	writeJSON(w, http.StatusOK, links)
}
