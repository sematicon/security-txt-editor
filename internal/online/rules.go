// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// Codes lists every result code Run can emit. The web UI ships a German and
// an English message for each; a test keeps both catalogs in sync.
var Codes = []string{
	"online.unreachable", "online.status", "online.https", "online.http",
	"online.content-type", "online.content-type.ok", "online.charset",
	"online.redirect", "online.redirect.cross-host",
	"online.location.well-known", "online.location.legacy", "online.location.custom",
	"online.truncated", "online.parse",
	"online.rfc.ok", "online.rfc.errors", "online.rfc.warnings",
	"online.expires.ok", "online.expires.soon", "online.expires.past",
	"online.canonical.match", "online.canonical.mismatch", "online.canonical.none",
	"online.signature.none", "online.signature.valid", "online.signature.invalid",
	"online.signature.unverified", "online.signature.extra-data", "online.key.fetch-failed",
	"online.links.ok", "online.links.warn", "online.links.failed",
}

// checker evaluates one successful (or failed) response.
type checker struct {
	rep    *Report
	opts   Options
	resp   *response
	custom bool // the user asked for an exact URL
	doc    *securitytxt.Document
}

// p is a shorthand for building message parameters.
type p = securitytxt.Params

// checkTransport evaluates status, TLS, redirects, location and headers.
func (c *checker) checkTransport() {
	r, rep := c.resp, c.rep
	rep.FinalURL, rep.HTTPStatus, rep.TLS, rep.Redirects = r.URL, r.Status, r.TLSVersion, r.Redirects

	if r.Status != http.StatusOK {
		rep.add("online.status", StatusFail, p{"status": strconv.Itoa(r.Status), "url": r.URL})
		return
	}
	final, _ := url.Parse(r.URL)
	if final != nil && final.Scheme == "https" {
		rep.add("online.https", StatusPass, p{"tls": r.TLSVersion})
	} else {
		rep.add("online.http", StatusFail, nil)
	}

	c.checkRedirects(final)
	c.checkLocation(final)
	c.checkContentType()
}

// checkRedirects warns when a redirect leaves the original host: RFC 9116
// §3 asks researchers to be careful with such redirects.
func (c *checker) checkRedirects(final *url.URL) {
	if len(c.resp.Redirects) == 0 || final == nil {
		return
	}
	c.rep.add("online.redirect", StatusInfo, p{"count": strconv.Itoa(len(c.resp.Redirects))})
	first, err := url.Parse(c.resp.Redirects[0])
	if err == nil && !strings.EqualFold(first.Hostname(), final.Hostname()) {
		c.rep.add("online.redirect.cross-host", StatusWarn, p{"from": first.Host, "to": final.Host})
	}
}

// checkLocation reports where the file was found.
func (c *checker) checkLocation(final *url.URL) {
	switch {
	case final == nil:
	case final.Path == "/.well-known/security.txt":
		c.rep.add("online.location.well-known", StatusPass, nil)
	case final.Path == "/security.txt" && !c.custom:
		c.rep.add("online.location.legacy", StatusWarn, nil)
	default:
		c.rep.add("online.location.custom", StatusInfo, p{"path": final.Path})
	}
}

// checkContentType enforces "text/plain; charset=utf-8" (RFC 9116 §3).
func (c *checker) checkContentType() {
	mt, params, err := mime.ParseMediaType(c.resp.ContentType)
	if err != nil || mt != "text/plain" {
		c.rep.add("online.content-type", StatusFail, p{"type": c.resp.ContentType})
		return
	}
	c.rep.add("online.content-type.ok", StatusPass, nil)
	if cs := strings.ToLower(params["charset"]); cs != "utf-8" {
		c.rep.add("online.charset", StatusWarn, p{"charset": cs})
	}
}

// checkContent parses, validates and verifies the served file.
func (c *checker) checkContent(ctx context.Context) {
	if c.resp.Truncated {
		c.rep.add("online.truncated", StatusFail, p{"limit": strconv.Itoa(maxBodySize)})
		return
	}
	raw := c.resp.Body
	c.rep.Text = string(raw)

	var cs *pgpsign.Clearsigned
	body := raw
	if securitytxt.IsSigned(raw) {
		var err error
		if cs, err = pgpsign.Unwrap(raw); err != nil {
			c.rep.add("online.parse", StatusFail, p{"error": err.Error()})
			return
		}
		body, c.rep.Signed = cs.Plaintext, true
	}

	doc, issues, err := securitytxt.Check(body, securitytxt.Options{Now: c.opts.Now, Signed: c.rep.Signed})
	if err != nil {
		c.rep.add("online.parse", StatusFail, p{"error": err.Error()})
		return
	}
	c.doc, c.rep.Document, c.rep.Issues = &doc, &doc, issues

	c.summarizeIssues()
	c.checkExpiry()
	c.checkCanonical()
	c.checkSignature(ctx, cs)
	if c.opts.CheckLinks {
		c.rep.Links = CheckLinks(ctx, c.doc, LinkOptions{
			Client: c.opts.KeyClient, UserAgent: c.opts.UserAgent, Now: c.opts.Now, Keyserver: c.opts.Keyserver,
		})
		summarizeLinks(c.rep, c.rep.Links)
	}
}

// summarizeIssues condenses the RFC validation into one result line.
func (c *checker) summarizeIssues() {
	var errs, warns int
	for _, i := range c.rep.Issues {
		switch i.Severity {
		case securitytxt.SeverityError:
			errs++
		case securitytxt.SeverityWarning:
			warns++
		}
	}
	switch {
	case errs > 0:
		c.rep.add("online.rfc.errors", StatusFail, p{"count": strconv.Itoa(errs)})
	case warns > 0:
		c.rep.add("online.rfc.warnings", StatusWarn, p{"count": strconv.Itoa(warns)})
	default:
		c.rep.add("online.rfc.ok", StatusPass, nil)
	}
}

// checkExpiry reports the remaining validity of the file.
func (c *checker) checkExpiry() {
	t, ok := securitytxt.ExpiresAt(c.doc)
	if !ok {
		return // the missing/invalid field is already an RFC error
	}
	days := int(t.Sub(c.opts.Now).Hours() / 24)
	c.rep.ExpiresAt, c.rep.DaysLeft = &t, &days
	date := t.UTC().Format(time.DateOnly)
	switch {
	case !t.After(c.opts.Now):
		c.rep.add("online.expires.past", StatusFail, p{"date": date})
	case days < 30:
		c.rep.add("online.expires.soon", StatusWarn, p{"date": date, "days": strconv.Itoa(days)})
	default:
		c.rep.add("online.expires.ok", StatusPass, p{"date": date, "days": strconv.Itoa(days)})
	}
}

// checkCanonical compares the fetched location with the Canonical fields
// (RFC 9116 §2.5.2): a mismatch suggests a copied or stale file.
func (c *checker) checkCanonical() {
	canon := c.doc.Values(securitytxt.FieldCanonical)
	if len(canon) == 0 {
		c.rep.add("online.canonical.none", StatusInfo, nil)
		return
	}
	if slices.ContainsFunc(canon, func(s string) bool { return sameURL(s, c.resp.URL) }) {
		c.rep.add("online.canonical.match", StatusPass, nil)
		return
	}
	c.rep.add("online.canonical.mismatch", StatusWarn, p{"url": c.resp.URL})
}

// sameURL compares two URLs ignoring scheme/host case and a trailing slash.
func sameURL(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host) &&
		strings.TrimSuffix(ua.Path, "/") == strings.TrimSuffix(ub.Path, "/")
}

// checkSignature verifies the OpenPGP signature with the user supplied key
// or with the key referenced by the first https Encryption field.
func (c *checker) checkSignature(ctx context.Context, cs *pgpsign.Clearsigned) {
	if cs == nil || !cs.IsSigned() {
		c.rep.add("online.signature.none", StatusWarn, nil)
		return
	}
	if cs.TrailingData || cs.LeadingData {
		c.rep.add("online.signature.extra-data", StatusFail, nil)
	}
	key := c.opts.PublicKey
	if len(key) == 0 && c.opts.FetchKey {
		key = c.fetchKey(ctx)
	}
	if len(key) == 0 {
		v := cs.Verify(nil)
		c.rep.Verification = v
		c.rep.add("online.signature.unverified", StatusWarn, p{"keyId": v.SignerKeyID})
		return
	}
	keys, err := pgpsign.ReadKeys(key)
	if err != nil {
		c.rep.add("online.signature.invalid", StatusFail, p{"error": err.Error()})
		return
	}
	v := cs.Verify(keys)
	c.rep.Verification = v
	if !v.Valid {
		c.rep.add("online.signature.invalid", StatusFail, p{"error": v.Error})
		return
	}
	date := ""
	if v.SignedAt != nil {
		date = v.SignedAt.Format(time.DateOnly)
	}
	c.rep.add("online.signature.valid", StatusPass, p{"fingerprint": v.Signer.Fingerprint, "date": date})
}

// fetchKey downloads the public key from the first https Encryption URL
// using the SSRF-guarded client.
func (c *checker) fetchKey(ctx context.Context) []byte {
	for _, enc := range c.doc.Values(securitytxt.FieldEncryption) {
		if !strings.HasPrefix(strings.ToLower(enc), "https://") {
			continue
		}
		c.rep.KeyURL = enc
		resp, err := fetch(ctx, c.opts.KeyClient, enc, c.opts.UserAgent)
		if err != nil {
			c.rep.add("online.key.fetch-failed", StatusWarn, p{"url": enc, "error": shortError(err)})
			return nil
		}
		if resp.Status != http.StatusOK || resp.Truncated {
			c.rep.add("online.key.fetch-failed", StatusWarn, p{"url": enc, "error": "HTTP " + strconv.Itoa(resp.Status)})
			return nil
		}
		return resp.Body
	}
	return nil
}
