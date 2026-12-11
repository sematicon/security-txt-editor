// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package online

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Limits applied to every request.
const (
	requestTimeout = 15 * time.Second
	maxRedirects   = 5
	maxBodySize    = 256 * 1024
)

// ErrPrivateAddress is returned when a guarded request resolves to a
// loopback, private, link-local or otherwise non-public address.
var ErrPrivateAddress = errors.New("refusing to connect to a non-public address")

// response is the subset of an HTTP exchange the checks need.
type response struct {
	URL         string   // final URL after redirects
	Status      int      // HTTP status code
	ContentType string   // raw Content-Type header
	Redirects   []string // every URL that issued a redirect, in order
	TLSVersion  string   // negotiated TLS version, empty for plain http
	Body        []byte   // body, truncated to maxBodySize
	Truncated   bool     // body exceeded maxBodySize
}

// newClient builds an HTTP client. When publicOnly is set, connections to
// non-public IP addresses are refused at dial time (after DNS resolution,
// so DNS rebinding cannot bypass the check).
func newClient(publicOnly bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if publicOnly {
		dialer.Control = publicOnlyControl
	}
	transport := &http.Transport{
		Proxy:                 nil, // never leak requests through an env proxy
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: requestTimeout}
}

// publicOnlyControl is the net.Dialer Control hook of the guarded client.
// It runs after DNS resolution, so address is always "ip:port".
func publicOnlyControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !isPublicIP(ip) {
		return ErrPrivateAddress
	}
	return nil
}

// isPublicIP reports whether ip is a globally routable unicast address.
func isPublicIP(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// fetch performs a GET request and records redirects. It returns an error
// only for transport failures; HTTP error statuses are part of response.
func fetch(ctx context.Context, client *http.Client, rawURL, userAgent string) (*response, error) {
	var redirects []string
	c := *client // shallow copy so CheckRedirect is per request
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		redirects = append(redirects, via[len(via)-1].URL.String())
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/plain, */*;q=0.1")

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	out := &response{
		URL:         resp.Request.URL.String(),
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Redirects:   redirects,
		Body:        body,
	}
	if len(body) > maxBodySize {
		out.Body, out.Truncated = body[:maxBodySize], true
	}
	if resp.TLS != nil {
		out.TLSVersion = tls.VersionName(resp.TLS.Version)
	}
	return out, nil
}

// ErrInvalidTarget marks input that is not a usable domain or URL.
var ErrInvalidTarget = errors.New("invalid target")

// candidates turns user input into the list of URLs to try:
//   - "example.com" or "https://example.com/" → the well-known location,
//     then the legacy top-level location (RFC 9116 §3);
//   - a URL with a path → exactly that URL (custom locations).
//
// A missing scheme defaults to https.
func candidates(target string) ([]string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("%w: enter a domain or URL", ErrInvalidTarget)
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %q is not a valid domain or URL", ErrInvalidTarget, target)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidTarget, u.Scheme)
	}
	u.User, u.Fragment = nil, ""
	if u.Path != "" && u.Path != "/" {
		return []string{u.String()}, nil
	}
	base := u.Scheme + "://" + u.Host
	return []string{base + "/.well-known/security.txt", base + "/security.txt"}, nil
}
