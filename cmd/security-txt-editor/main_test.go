// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPass = "integration test passphrase"

// newEnv returns an environment with captured output and the passphrase
// supplied through the environment variable.
func newEnv(stdin string) (*environment, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return &environment{
		stdin:  strings.NewReader(stdin),
		stdout: &out,
		stderr: &errOut,
		getenv: func(k string) string {
			if k == passphraseEnv {
				return testPass
			}
			return ""
		},
	}, &out, &errOut
}

func TestDispatchHelpAndUnknown(t *testing.T) {
	env, out, _ := newEnv("")
	if code := dispatch([]string{"--help"}, env); code != 0 || !strings.Contains(out.String(), "validate") {
		t.Errorf("help: code %d, output %q", code, out)
	}
	env, _, errOut := newEnv("")
	if code := dispatch([]string{"bogus"}, env); code != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Errorf("unknown: code %d", code)
	}
	env, out, _ = newEnv("")
	if dispatch([]string{"version"}, env); !strings.Contains(out.String(), version) {
		t.Errorf("version output %q", out)
	}
}

func TestValidateCommand(t *testing.T) {
	env, out, _ := newEnv("Contact: mailto:a@example.com\nExpires: 2099-01-01T00:00:00Z\n")
	if code := dispatch([]string{"validate", "-"}, env); code != 0 {
		t.Errorf("valid file: code %d\n%s", code, out)
	}
	if !strings.Contains(out.String(), "WARN") { // Expires too far ahead
		t.Errorf("expected a warning:\n%s", out)
	}

	env, _, _ = newEnv("Contact: mailto:a@example.com\nExpires: 2099-01-01T00:00:00Z\n")
	if code := dispatch([]string{"validate", "--strict", "-"}, env); code != 1 {
		t.Errorf("--strict should fail on warnings, got %d", code)
	}

	env, out, _ = newEnv("Contact: http://x\n")
	if code := dispatch([]string{"validate", "--json", "-"}, env); code != 1 || !strings.Contains(out.String(), `"code": "uri.http"`) {
		t.Errorf("invalid file: code %d\n%s", code, out)
	}
}

// TestKeygenSignVerifyExport runs the complete CLI workflow in a temp dir.
func TestKeygenSignVerifyExport(t *testing.T) {
	dir := t.TempDir()
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"keygen", "--name", "CLI Test", "--email", "cli@example.com", "--out-dir", dir}, env); code != 0 {
		t.Fatalf("keygen: %d %s", code, errOut)
	}
	if !strings.Contains(out.String(), "openpgp4fpr:") {
		t.Errorf("keygen output: %s", out)
	}
	// Refuse to overwrite existing keys.
	env, _, _ = newEnv("")
	if code := dispatch([]string{"keygen", "--name", "x", "--out-dir", dir}, env); code != 1 {
		t.Errorf("overwrite not refused: %d", code)
	}

	plain := filepath.Join(dir, "security.txt")
	signed := filepath.Join(dir, "security.signed.txt")
	content := "Contact: mailto:cli@example.com\nExpires: 2099-01-01T00:00:00Z\n" +
		"Canonical: https://example.com/.well-known/security.txt\n"
	if err := os.WriteFile(plain, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	env, _, errOut = newEnv("")
	if code := dispatch([]string{"sign", "--key", filepath.Join(dir, "private.asc"), "--out", signed, plain}, env); code != 0 {
		t.Fatalf("sign: %d %s", code, errOut)
	}
	env, out, _ = newEnv("")
	if code := dispatch([]string{"verify", "--key", filepath.Join(dir, "public.asc"), signed}, env); code != 0 {
		t.Fatalf("verify: %d %s", code, out)
	}
	if !strings.Contains(out.String(), "good signature") {
		t.Errorf("verify output: %s", out)
	}

	zipPath := filepath.Join(dir, "bundle.zip")
	env, _, errOut = newEnv("")
	if code := dispatch([]string{"export", "--key", filepath.Join(dir, "public.asc"), "--out", zipPath, signed}, env); code != 0 {
		t.Fatalf("export: %d %s", code, errOut)
	}
	if st, err := os.Stat(zipPath); err != nil || st.Size() == 0 {
		t.Errorf("zip not written: %v", err)
	}

	// Exporting the private key must be refused and leave no file behind.
	env, _, _ = newEnv("")
	leak := filepath.Join(dir, "leak.zip")
	if code := dispatch([]string{"export", "--key", filepath.Join(dir, "private.asc"), "--out", leak, signed}, env); code != 1 {
		t.Errorf("private key export: %d", code)
	}
	if _, err := os.Stat(leak); !os.IsNotExist(err) {
		t.Error("partial zip left behind")
	}
}

func TestSignRefusesInvalidFile(t *testing.T) {
	env, _, errOut := newEnv("Contact: http://insecure\n")
	if code := dispatch([]string{"sign", "--key", "unused.asc", "-"}, env); code != 1 || !strings.Contains(errOut.String(), "refusing") {
		t.Errorf("code %d: %s", code, errOut)
	}
}

func TestExpand(t *testing.T) {
	if got := expand("a {x} b {x}", map[string]string{"x": "1"}); got != "a 1 b 1" {
		t.Errorf("got %q", got)
	}
}
