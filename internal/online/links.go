// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// Limits for link checking.
const (
	maxLinks         = 24
	linkConcurrency  = 4
	linkTimeout      = 12 * time.Second
	keyserverLookup  = "https://keys.openpgp.org/vks/v1/by-fingerprint/"
	csafMetaVersion  = "2.0"
	keyExpiryWarning = 30 * 24 * time.Hour
)

// LinkCodes lists every code a LinkResult can carry. The UI translates
// them (i18n namespace "links"); a test keeps the catalogs complete.
var LinkCodes = []string{
	"links.ok", "links.http", "links.unreachable", "links.skipped",
	"links.key.ok", "links.key.invalid", "links.key.expired", "links.key.expiring",
	"links.key.private", "links.key.no-encryption", "links.key.keyserver", "links.key.not-found",
	"links.csaf.ok", "links.csaf.json", "links.csaf.missing", "links.csaf.version",
	"links.csaf.canonical", "links.csaf.content-type",
	"links.canonical.ok", "links.canonical.differs", "links.canonical.not-securitytxt",
}

// LinkResult is the outcome of checking one URI from a document.
type LinkResult struct {
	// Index is the position of the field in Document.Fields.
	Index int    `json:"index"`
	Field string `json:"field"`
	URL   string `json:"url"`
	// Status is pass, info, warn or fail.
	Status Status `json:"status"`
	// Code and Params describe the outcome (translated by the UI).
	Code   string             `json:"code"`
	Params securitytxt.Params `json:"params,omitempty"`
	// HTTPStatus is the response status, 0 if no response was received.
	HTTPStatus int `json:"httpStatus,omitempty"`
	// Key describes the downloaded key for Encryption links.
	Key *pgpsign.KeyInfo `json:"key,omitempty"`
}

// LinkOptions configures CheckLinks.
type LinkOptions struct {
	// Client performs the requests. Use a guarded client (public addresses
	// only) when the document came from an untrusted source.
	Client *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// Now is the reference time for key expiry; zero means time.Now().
	Now time.Time
	// RenderedText, if set, is compared with the file served at Canonical
	// URLs to detect an outdated deployment.
	RenderedText string
	// Keyserver overrides the keys.openpgp.org lookup URL (tests).
	Keyserver string
}

// CheckLinks verifies that the resources a document points to exist and
// are usable: web pages respond, Encryption keys are valid OpenPGP public
// keys, the CSAF provider metadata is well formed and every Canonical URL
// actually serves the security.txt. mailto: and tel: are not checked.
func CheckLinks(ctx context.Context, doc *securitytxt.Document, opts LinkOptions) []LinkResult {
	if opts.Client == nil {
		opts.Client = newClient(false)
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "security-txt-editor"
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.Keyserver == "" {
		opts.Keyserver = keyserverLookup
	}

	type job struct {
		index int
		field string
		value string
	}
	var jobs []job
	for i, f := range doc.Fields {
		name := securitytxt.CanonicalName(f.Name)
		if _, known := securitytxt.LookupSpec(name); !known || name == securitytxt.FieldExpires || name == securitytxt.FieldPreferredLanguages {
			continue
		}
		v := strings.TrimSpace(f.Value)
		if v == "" || len(jobs) >= maxLinks {
			continue
		}
		jobs = append(jobs, job{i, name, v})
	}

	results := make([]LinkResult, len(jobs))
	sem := make(chan struct{}, linkConcurrency)
	var wg sync.WaitGroup
	for n, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, linkTimeout)
			defer cancel()
			r := checkLink(lctx, j.field, j.value, opts)
			r.Index, r.Field, r.URL = j.index, j.field, j.value
			results[n] = r
		}()
	}
	wg.Wait()

	// Drop skipped mailto:/tel: entries: they are not links to check.
	out := results[:0]
	for _, r := range results {
		if r.Code != "links.skipped" {
			out = append(out, r)
		}
	}
	return out
}

// checkLink dispatches on field and URI scheme.
func checkLink(ctx context.Context, field, value string, opts LinkOptions) LinkResult {
	lower := strings.ToLower(value)
	switch {
	case strings.HasPrefix(lower, "openpgp4fpr:"):
		return checkKeyserver(ctx, strings.TrimPrefix(lower, "openpgp4fpr:"), opts)
	case strings.HasPrefix(lower, "https://"), strings.HasPrefix(lower, "http://"):
	default:
		return LinkResult{Status: StatusInfo, Code: "links.skipped"}
	}

	resp, err := fetch(ctx, opts.Client, value, opts.UserAgent)
	if err != nil {
		return LinkResult{Status: StatusFail, Code: "links.unreachable", Params: p{"error": shortError(err)}}
	}
	if resp.Status < 200 || resp.Status > 299 {
		return LinkResult{Status: StatusFail, Code: "links.http", HTTPStatus: resp.Status,
			Params: p{"status": strconv.Itoa(resp.Status)}}
	}
	var r LinkResult
	switch field {
	case securitytxt.FieldEncryption:
		r = checkKeyBody(resp.Body, opts.Now)
	case securitytxt.FieldCSAF:
		r = checkCSAF(resp, value)
	case securitytxt.FieldCanonical:
		r = checkCanonicalBody(resp.Body, opts.RenderedText)
	default:
		r = LinkResult{Status: StatusPass, Code: "links.ok", Params: p{"status": strconv.Itoa(resp.Status)}}
	}
	r.HTTPStatus = resp.Status
	return r
}

// checkKeyBody validates a downloaded OpenPGP key.
func checkKeyBody(body []byte, now time.Time) LinkResult {
	infos, err := pgpsign.Inspect(body)
	if err != nil || len(infos) == 0 {
		return LinkResult{Status: StatusFail, Code: "links.key.invalid", Params: p{"error": "no OpenPGP key found"}}
	}
	info := infos[0]
	r := LinkResult{Key: &info}
	exp := "—"
	if info.Expires != nil {
		exp = info.Expires.Format(time.DateOnly)
	}
	params := p{"fingerprint": info.Fingerprint, "algorithm": info.Algorithm, "expires": exp}
	switch {
	case info.HasPrivate:
		// Publishing a private key is a severe incident.
		r.Status, r.Code = StatusFail, "links.key.private"
	case info.Expires != nil && !info.Expires.After(now):
		r.Status, r.Code = StatusFail, "links.key.expired"
	case !info.CanEncrypt:
		r.Status, r.Code = StatusWarn, "links.key.no-encryption"
	case info.Expires != nil && info.Expires.Sub(now) < keyExpiryWarning:
		r.Status, r.Code = StatusWarn, "links.key.expiring"
	default:
		r.Status, r.Code = StatusPass, "links.key.ok"
	}
	r.Params = params
	return r
}

// fprRE matches a lower case v4 (40 hex digits) or v5/v6 (64 hex digits)
// OpenPGP fingerprint.
var fprRE = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)

// checkKeyserver looks an openpgp4fpr: fingerprint up on keys.openpgp.org.
// Only the (public) fingerprint is transmitted.
func checkKeyserver(ctx context.Context, fpr string, opts LinkOptions) LinkResult {
	fpr = strings.ReplaceAll(fpr, " ", "")
	if !fprRE.MatchString(fpr) {
		return LinkResult{Status: StatusFail, Code: "links.key.invalid", Params: p{"error": "malformed fingerprint"}}
	}
	resp, err := fetch(ctx, opts.Client, opts.Keyserver+strings.ToUpper(fpr), opts.UserAgent)
	if err != nil {
		return LinkResult{Status: StatusWarn, Code: "links.unreachable", Params: p{"error": shortError(err)}}
	}
	if resp.Status == http.StatusNotFound {
		return LinkResult{Status: StatusWarn, Code: "links.key.not-found", HTTPStatus: resp.Status}
	}
	if resp.Status != http.StatusOK {
		return LinkResult{Status: StatusWarn, Code: "links.http", HTTPStatus: resp.Status, Params: p{"status": strconv.Itoa(resp.Status)}}
	}
	r := checkKeyBody(resp.Body, opts.Now)
	if r.Status == StatusPass {
		r.Code = "links.key.keyserver"
	}
	r.HTTPStatus = resp.Status
	return r
}

// csafRequired are the mandatory top-level properties of a CSAF 2.0
// provider-metadata.json (CSAF 2.0 §7.1.7, provider metadata schema).
var csafRequired = []string{"canonical_url", "last_updated", "list_on_CSAF_aggregators",
	"metadata_version", "mirror_on_CSAF_aggregators", "publisher", "role"}

// checkCSAF validates a CSAF provider-metadata.json document.
func checkCSAF(resp *response, requested string) LinkResult {
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(resp.Body), &meta); err != nil {
		return LinkResult{Status: StatusFail, Code: "links.csaf.json"}
	}
	var missing []string
	for _, k := range csafRequired {
		if _, ok := meta[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return LinkResult{Status: StatusFail, Code: "links.csaf.missing", Params: p{"fields": strings.Join(missing, ", ")}}
	}
	var version, role, canonical string
	_ = json.Unmarshal(meta["metadata_version"], &version)
	_ = json.Unmarshal(meta["role"], &role)
	_ = json.Unmarshal(meta["canonical_url"], &canonical)
	var publisher struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(meta["publisher"], &publisher)

	if version != csafMetaVersion {
		return LinkResult{Status: StatusWarn, Code: "links.csaf.version", Params: p{"version": version}}
	}
	if canonical != "" && !sameURL(canonical, requested) && !sameURL(canonical, resp.URL) {
		return LinkResult{Status: StatusWarn, Code: "links.csaf.canonical", Params: p{"canonical": canonical}}
	}
	if mt, _, _ := mime.ParseMediaType(resp.ContentType); mt != "application/json" {
		return LinkResult{Status: StatusWarn, Code: "links.csaf.content-type", Params: p{"type": resp.ContentType}}
	}
	return LinkResult{Status: StatusPass, Code: "links.csaf.ok",
		Params: p{"role": strings.TrimPrefix(role, "csaf_"), "publisher": publisher.Name}}
}

// checkCanonicalBody confirms that a Canonical URL serves a security.txt
// and, when rendered is given, that it matches the editor's version.
func checkCanonicalBody(body []byte, rendered string) LinkResult {
	plain := body
	if securitytxt.IsSigned(body) {
		cs, err := pgpsign.Unwrap(body)
		if err != nil {
			return LinkResult{Status: StatusFail, Code: "links.canonical.not-securitytxt"}
		}
		plain = cs.Plaintext
	}
	doc, _, err := securitytxt.Parse(plain)
	if err != nil || doc.Count(securitytxt.FieldContact) == 0 {
		return LinkResult{Status: StatusFail, Code: "links.canonical.not-securitytxt"}
	}
	if rendered != "" && normalizeText(securitytxt.Render(&doc)) != normalizeText(rendered) {
		return LinkResult{Status: StatusWarn, Code: "links.canonical.differs"}
	}
	return LinkResult{Status: StatusPass, Code: "links.canonical.ok"}
}

// normalizeText trims trailing whitespace for comparisons.
func normalizeText(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }

// summarizeLinks adds one aggregated result line for a report.
func summarizeLinks(rep *Report, links []LinkResult) {
	if len(links) == 0 {
		return
	}
	var failed, warned int
	for _, l := range links {
		switch l.Status {
		case StatusFail:
			failed++
		case StatusWarn:
			warned++
		}
	}
	n := strconv.Itoa(len(links))
	switch {
	case failed > 0:
		rep.add("online.links.failed", StatusFail, p{"count": strconv.Itoa(failed), "total": n})
	case warned > 0:
		rep.add("online.links.warn", StatusWarn, p{"count": strconv.Itoa(warned), "total": n})
	default:
		rep.add("online.links.ok", StatusPass, p{"total": n})
	}
}

// errNoDocument is returned by CheckLinksText for unparsable input.
var errNoDocument = errors.New("no security.txt document to check")

// CheckLinksText parses text (plain or signed) and checks its links.
func CheckLinksText(ctx context.Context, text []byte, opts LinkOptions) ([]LinkResult, error) {
	body := text
	if securitytxt.IsSigned(text) {
		cs, err := pgpsign.Unwrap(text)
		if err != nil {
			return nil, err
		}
		body = cs.Plaintext
	}
	doc, _, err := securitytxt.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoDocument, err)
	}
	return CheckLinks(ctx, &doc, opts), nil
}
