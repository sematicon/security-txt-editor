// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sematicon/security-txt-editor/internal/pgpsign"
)

// writeFile writes the key files; replaced in tests.
var writeFile = os.WriteFile

// runKeygen generates a key pair and writes public.asc / private.asc.
func runKeygen(args []string, env *environment) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	name := fs.String("name", "", "name in the user ID, e.g. \"Example Corp Security Team\"")
	email := fs.String("email", "", "email address in the user ID, e.g. security@example.com")
	comment := fs.String("comment", "", "optional comment in the user ID")
	algo := fs.String("algorithm", "ed25519", "ed25519 (recommended) or rsa4096")
	days := fs.Int("days", 730, "validity in days (0 = never expires)")
	dir := fs.String("out-dir", ".", "directory for public.asc and private.asc")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(env.stderr, "usage: security-txt-editor keygen --name NAME --email EMAIL [--comment TEXT] [--algorithm ed25519|rsa4096] [--days N] [--out-dir DIR]")
		return 2
	}
	if *days < 0 || *days > 3650 {
		fmt.Fprintln(env.stderr, "error: --days must be between 0 and 3650")
		return 2
	}

	pubPath := filepath.Join(*dir, "public.asc")
	privPath := filepath.Join(*dir, "private.asc")
	for _, p := range []string{pubPath, privPath} {
		if _, err := os.Stat(p); err == nil {
			fmt.Fprintf(env.stderr, "error: %s already exists; refusing to overwrite it\n", p)
			return 1
		}
	}

	fmt.Fprintf(env.stderr, "Choose a passphrase (at least %d characters).\n", pgpsign.MinPassphraseLength)
	pass, err := readPassphrase(env, "New passphrase: ", true)
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	kp, err := pgpsign.GenerateKey(pgpsign.KeyOptions{
		Name: *name, Email: *email, Comment: *comment,
		Algorithm:  pgpsign.Algorithm(*algo),
		Lifetime:   time.Duration(*days) * 24 * time.Hour,
		Passphrase: pass,
	})
	if err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}

	// The public key is meant to be published, so it is world-readable.
	if err := writeFile(pubPath, []byte(kp.PublicKey), 0o644); err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	// The private key is encrypted, but still restrict it to the owner.
	if err := writeFile(privPath, []byte(kp.PrivateKey), 0o600); err != nil {
		fmt.Fprintln(env.stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(env.stdout, "Key created: %s (%s)\n", kp.Info.Fingerprint, kp.Info.Algorithm)
	fmt.Fprintf(env.stdout, "  public:  %s  → publish it and reference it in the Encryption field\n", pubPath)
	fmt.Fprintf(env.stdout, "  private: %s  → keep it secret, back it up offline\n", privPath)
	fmt.Fprintf(env.stdout, "  Encryption: openpgp4fpr:%s\n", kp.Info.Fingerprint)
	return 0
}
