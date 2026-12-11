// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// Status is the outcome of a single check.
type Status string

// Check outcomes, from best to worst.
const (
	StatusPass Status = "pass"
	StatusInfo Status = "info"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

// Result is one line of the report. Code identifies the check (the UI
// translates it); Params carries values for the message template.
type Result struct {
	Code   string             `json:"code"`
	Status Status             `json:"status"`
	Params securitytxt.Params `json:"params,omitempty"`
}

// Report is the complete outcome of Run.
type Report struct {
	Target     string    `json:"target"`
	URL        string    `json:"url"`
	FinalURL   string    `json:"finalUrl,omitempty"`
	CheckedAt  time.Time `json:"checkedAt"`
	HTTPStatus int       `json:"httpStatus,omitempty"`
	TLS        string    `json:"tls,omitempty"`
	Redirects  []string  `json:"redirects,omitempty"`
	// Overall is the worst status of all results.
	Overall Status   `json:"overall"`
	Results []Result `json:"results"`
	// Text is the raw file content as served (possibly signed).
	Text string `json:"text,omitempty"`
	// Document and Issues are the parsed content and its RFC findings.
	Document     *securitytxt.Document `json:"document,omitempty"`
	Issues       []securitytxt.Issue   `json:"issues,omitempty"`
	Signed       bool                  `json:"signed"`
	Verification *pgpsign.Verification `json:"verification,omitempty"`
	// KeyURL is the Encryption URL the verification key was fetched from.
	KeyURL string `json:"keyUrl,omitempty"`
	// ExpiresAt and DaysLeft summarize the Expires field.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	DaysLeft  *int       `json:"daysLeft,omitempty"`
	// Tried lists every URL that was requested, in order.
	Tried []string `json:"tried"`
	// Links holds the availability checks of the URIs inside the file
	// (key, CSAF metadata, policy pages, Canonical locations).
	Links []LinkResult `json:"links,omitempty"`
}

// Options configures Run. The zero value is usable.
type Options struct {
	// PublicKey, if set, is used to verify the signature instead of the
	// key referenced by the file's Encryption field.
	PublicKey []byte
	// FetchKey allows downloading the key from an https Encryption URL.
	FetchKey bool
	// CheckLinks enables the availability checks of all URIs in the file.
	// They use the guarded client, because the file is untrusted input.
	CheckLinks bool
	// UserAgent defaults to "security-txt-editor".
	UserAgent string
	// Now is the reference time; zero means time.Now().
	Now time.Time
	// Keyserver overrides the keys.openpgp.org lookup URL (tests).
	Keyserver string
	// Client and KeyClient override the HTTP clients (used in tests).
	Client    *http.Client
	KeyClient *http.Client
}

// Run fetches and checks the security.txt identified by target, which may
// be a bare domain, a site URL or the exact URL of a custom location.
// The returned error is non-nil only if target itself is invalid; network
// failures are reported as failed checks.
func Run(ctx context.Context, target string, opts Options) (*Report, error) {
	urls, err := candidates(target)
	if err != nil {
		return nil, err
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "security-txt-editor"
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.Client == nil {
		opts.Client = newClient(false)
	}
	if opts.KeyClient == nil {
		opts.KeyClient = newClient(true)
	}

	rep := &Report{Target: target, CheckedAt: opts.Now.UTC()}
	resp := fetchFirst(ctx, rep, opts, urls)
	if resp == nil {
		rep.finish()
		return rep, nil
	}
	c := &checker{rep: rep, opts: opts, resp: resp, custom: len(urls) == 1}
	c.checkTransport()
	if resp.Status == http.StatusOK {
		c.checkContent(ctx)
	}
	rep.finish()
	return rep, nil
}

// fetchFirst requests each candidate URL until one answers 200. It records
// failures and returns the last response (or nil if none was received).
func fetchFirst(ctx context.Context, rep *Report, opts Options, urls []string) *response {
	var last *response
	for _, u := range urls {
		rep.Tried = append(rep.Tried, u)
		resp, err := fetch(ctx, opts.Client, u, opts.UserAgent)
		if err != nil {
			rep.add("online.unreachable", StatusFail, securitytxt.Params{"url": u, "error": shortError(err)})
			continue
		}
		last = resp
		rep.URL = u
		if resp.Status == http.StatusOK {
			return resp
		}
	}
	return last
}

// add appends a result.
func (r *Report) add(code string, st Status, p securitytxt.Params) {
	r.Results = append(r.Results, Result{Code: code, Status: st, Params: p})
}

// finish computes the overall status.
func (r *Report) finish() {
	r.Overall = StatusPass
	rank := map[Status]int{StatusPass: 0, StatusInfo: 0, StatusWarn: 1, StatusFail: 2}
	for _, res := range r.Results {
		if rank[res.Status] > rank[r.Overall] {
			r.Overall = res.Status
		}
	}
	if len(r.Results) == 0 {
		r.Overall = StatusFail
	}
}

// shortError trims verbose transport errors for display.
func shortError(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	return msg
}

// Fetched is the result of Fetch: the raw file and where it came from.
type Fetched struct {
	URL         string `json:"url"`
	Text        string `json:"text"`
	ContentType string `json:"contentType"`
}

// ErrNotFound is returned by Fetch when no candidate URL answered 200.
var ErrNotFound = errors.New("no security.txt found at this location")

// Fetch downloads a security.txt for editing. target accepts the same
// forms as Run (domain, site URL or exact URL); the first candidate that
// answers 200 with a body of acceptable size wins.
func Fetch(ctx context.Context, target string, client *http.Client, userAgent string) (*Fetched, error) {
	urls, err := candidates(target)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = newClient(false)
	}
	lastErr := ErrNotFound
	for _, u := range urls {
		resp, err := fetch(ctx, client, u, userAgent)
		if err != nil {
			lastErr = fmt.Errorf("%s: %s", u, shortError(err))
			continue
		}
		if resp.Status != http.StatusOK {
			lastErr = fmt.Errorf("%s: HTTP %d", u, resp.Status)
			continue
		}
		if resp.Truncated || len(resp.Body) > securitytxt.MaxFileSize {
			return nil, securitytxt.ErrTooLarge
		}
		return &Fetched{URL: resp.URL, Text: string(resp.Body), ContentType: resp.ContentType}, nil
	}
	return nil, lastErr
}
