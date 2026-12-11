// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sematicon/security-txt-editor/internal/export"
	"github.com/sematicon/security-txt-editor/internal/pgpsign"
	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// maxInput bounds every file the CLI reads.
const maxInput = 1 << 20

// readInput reads a file (or stdin for "-") with a size limit.
func readInput(env *environment, name string) ([]byte, error) {
	var r io.Reader
	if name == "-" {
		r = env.stdin
	} else {
		f, err := os.Open(name) //nolint:gosec // G304: reading user-named files is the purpose of the CLI
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInput {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxInput)
	}
	return data, nil
}

// writeOutput writes data to a file ("-" or empty → stdout). Files are
// created with 0644: security.txt and public keys are public documents.
func writeOutput(env *environment, name string, data []byte) error {
	if name == "" || name == "-" {
		_, err := env.stdout.Write(data)
		return err
	}
	return os.WriteFile(name, data, 0o644) //nolint:gosec // G306, G703: user-chosen path; the content is public
}

// unwrapIfSigned returns the plaintext body and the clearsigned wrapper (or
// nil if the input is not signed).
func unwrapIfSigned(data []byte) ([]byte, *pgpsign.Clearsigned, error) {
	if !securitytxt.IsSigned(data) {
		return data, nil, nil
	}
	cs, err := pgpsign.Unwrap(data)
	if err != nil {
		return nil, nil, err
	}
	return cs.Plaintext, cs, nil
}

// runValidate checks a file and prints its issues. Exit code 1 if errors
// were found (or warnings with --strict).
func runValidate(args []string, env *environment) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "print issues as JSON")
	strict := fs.Bool("strict", false, "treat warnings as errors")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor validate [--json] [--strict] FILE|-")
		return 2
	}
	data, err := readInput(env, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	body, cs, err := unwrapIfSigned(data)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	_, issues, err := securitytxt.Check(body, securitytxt.Options{Signed: cs != nil})
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(env.stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(issues)
	} else {
		printIssues(env.stdout, issues)
	}
	for _, i := range issues {
		if i.Severity == securitytxt.SeverityError || (*strict && i.Severity == securitytxt.SeverityWarning) {
			return 1
		}
	}
	return 0
}

// printIssues prints a human-readable issue list.
func printIssues(w io.Writer, issues []securitytxt.Issue) {
	if len(issues) == 0 {
		fmt.Fprintln(w, "✓ valid — no issues found")
		return
	}
	icons := map[securitytxt.Severity]string{
		securitytxt.SeverityError:   "✗ ERROR",
		securitytxt.SeverityWarning: "! WARN ",
		securitytxt.SeverityInfo:    "i INFO ",
	}
	for _, i := range issues {
		loc := ""
		if i.Line > 0 {
			loc = fmt.Sprintf("line %d: ", i.Line)
		}
		fmt.Fprintf(w, "%s  %s%s", icons[i.Severity], loc, i.Message)
		if i.Reference != "" {
			fmt.Fprintf(w, "  [%s]", i.Reference)
		}
		fmt.Fprintln(w)
	}
}

// runSign signs a file with an armored private key.
func runSign(args []string, env *environment) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	keyFile := fs.String("key", "", "armored private key file (required)")
	out := fs.String("out", "-", "output file, or - for stdout")
	force := fs.Bool("force", false, "sign even if validation finds errors")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *keyFile == "" {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor sign --key private.asc [--out FILE] [--force] FILE|-")
		return 2
	}
	data, err := readInput(env, fs.Arg(0))
	if err == nil && securitytxt.IsSigned(data) {
		err = errors.New("the input is already signed")
	}
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	_, issues, err := securitytxt.Check(data, securitytxt.Options{Signed: true})
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	if securitytxt.HasErrors(issues) && !*force {
		printIssues(env.stderr, issues)
		fmt.Fprintln(env.stderr, "refusing to sign an invalid file (use --force to override)")
		return 1
	}
	key, err := readInput(env, *keyFile)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	pass, err := readPassphrase(env, "Key passphrase: ", false)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	signed, info, err := pgpsign.SignWithArmoredKey(data, key, pass)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	if err := writeOutput(env, *out, signed); err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(env.stderr, "signed with %s (%s)\n", info.Fingerprint, info.Algorithm)
	return 0
}

// runVerify verifies a signed file against a public key.
func runVerify(args []string, env *environment) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	keyFile := fs.String("key", "", "armored public key file (required)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *keyFile == "" {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor verify --key public.asc FILE|-")
		return 2
	}
	data, err := readInput(env, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	key, err := readInput(env, *keyFile)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	res, err := pgpsign.Verify(data, key)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(env.stdout, "! WARN ", w)
	}
	if !res.Valid {
		fmt.Fprintln(env.stdout, "✗ BAD signature:", res.Error)
		return 1
	}
	when := ""
	if res.SignedAt != nil {
		when = " on " + res.SignedAt.Format(time.RFC3339)
	}
	fmt.Fprintf(env.stdout, "✓ good signature from %s%s (%s)\n", res.Signer.Fingerprint, when, res.Hash)
	return 0
}

// runExport writes a ZIP bundle with the file, key and server configs.
func runExport(args []string, env *environment) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	keyFile := fs.String("key", "", "optional armored PUBLIC key to include")
	out := fs.String("out", "security-txt-bundle.zip", "output ZIP file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor export [--key public.asc] [--out bundle.zip] FILE")
		return 2
	}
	data, err := readInput(env, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	var key []byte
	if *keyFile != "" {
		if key, err = readInput(env, *keyFile); err != nil {
			fmt.Fprintln(env.stderr, "error:", err)
			return 1
		}
	}
	body, cs, err := unwrapIfSigned(data)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	doc, _, err := securitytxt.Parse(body)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	err = export.WriteZip(f, export.Bundle{SecurityTxt: data, PublicKey: key, Document: &doc, Signed: cs != nil})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(env.stdout, "wrote", *out)
	return 0
}
