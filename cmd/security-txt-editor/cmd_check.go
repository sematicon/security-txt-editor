// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sematicon/security-txt-editor/internal/online"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// onlineMessages are the English texts for online check codes (the web UI
// has its own German and English catalogs).
var onlineMessages = map[string]string{
	"online.unreachable":          "could not fetch {url}: {error}",
	"online.status":               "HTTP status {status} for {url}",
	"online.https":                "served over HTTPS ({tls})",
	"online.http":                 "served over plain HTTP — RFC 9116 requires HTTPS",
	"online.content-type":         "Content-Type is \"{type}\", expected text/plain",
	"online.content-type.ok":      "Content-Type is text/plain",
	"online.charset":              "charset is \"{charset}\", expected utf-8",
	"online.redirect":             "{count} redirect(s) followed",
	"online.redirect.cross-host":  "redirect leaves the host: {from} → {to}",
	"online.location.well-known":  "found at /.well-known/security.txt",
	"online.location.legacy":      "found only at the legacy location /security.txt",
	"online.location.custom":      "found at custom location {path}",
	"online.truncated":            "file is larger than {limit} bytes",
	"online.parse":                "could not parse the file: {error}",
	"online.rfc.ok":               "content is RFC 9116 compliant",
	"online.rfc.errors":           "{count} RFC 9116 error(s) in the content",
	"online.rfc.warnings":         "{count} RFC 9116 warning(s) in the content",
	"online.expires.ok":           "valid until {date} ({days} days left)",
	"online.expires.soon":         "expires on {date} — only {days} days left",
	"online.expires.past":         "expired on {date}",
	"online.canonical.match":      "fetched URL is listed as Canonical",
	"online.canonical.mismatch":   "fetched URL {url} is not listed in Canonical",
	"online.canonical.none":       "no Canonical field present",
	"online.signature.none":       "file is not signed",
	"online.signature.valid":      "valid signature by {fingerprint} ({date})",
	"online.signature.invalid":    "invalid signature: {error}",
	"online.signature.unverified": "signed by key {keyId}, but no key was available to verify it",
	"online.signature.extra-data": "content outside the signed block is not protected by the signature",
	"online.key.fetch-failed":     "could not fetch the key from {url}: {error}",
}

// onlineRun performs the online check; replaced in tests.
var onlineRun = online.Run

// runCheck fetches and evaluates a deployed security.txt.
func runCheck(args []string, env *environment) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	keyFile := fs.String("key", "", "public key file for verifying the signature (default: the key referenced by the Encryption field)")
	noFetch := fs.Bool("no-fetch-key", false, "do not download the key referenced by the Encryption field")
	asJSON := fs.Bool("json", false, "print the full report as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor check [--key public.asc] [--no-fetch-key] [--json] DOMAIN|URL")
		return 2
	}
	var key []byte
	if *keyFile != "" {
		var err error
		if key, err = readInput(env, *keyFile); err != nil {
			fmt.Fprintln(env.stderr, "error:", err)
			return 1
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep, err := onlineRun(ctx, fs.Arg(0), online.Options{
		PublicKey: key, FetchKey: !*noFetch, UserAgent: "security-txt-editor/" + version,
	})
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(env.stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printReport(env.stdout, rep)
	}
	if rep.Overall == online.StatusFail {
		return 1
	}
	return 0
}

// printReport renders a report for the terminal.
func printReport(w io.Writer, rep *online.Report) {
	url := rep.FinalURL
	if url == "" {
		url = rep.Target
	}
	fmt.Fprintf(w, "Checked %s\n\n", url)
	icons := map[online.Status]string{
		online.StatusPass: "✓", online.StatusInfo: "i", online.StatusWarn: "!", online.StatusFail: "✗",
	}
	for _, r := range rep.Results {
		msg, ok := onlineMessages[r.Code]
		if !ok {
			msg = r.Code
		}
		fmt.Fprintf(w, "  %s %s\n", icons[r.Status], expand(msg, r.Params))
	}
	if len(rep.Issues) > 0 {
		fmt.Fprintln(w, "\nRFC 9116 findings:")
		printIssues(w, rep.Issues)
	}
	fmt.Fprintf(w, "\nResult: %s\n", rep.Overall)
}

// expand substitutes {name} placeholders in msg with values from p.
func expand(msg string, p securitytxt.Params) string {
	pairs := make([]string, 0, len(p)*2)
	for k, v := range p {
		pairs = append(pairs, "{"+k+"}", v)
	}
	return strings.NewReplacer(pairs...).Replace(msg)
}
