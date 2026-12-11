// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	validContent = "Contact: mailto:cli@example.com\nExpires: 2099-01-01T00:00:00Z\n" +
		"Canonical: https://example.com/.well-known/security.txt\n"
	// malformedSigned looks signed but has no signature block.
	malformedSigned = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: mailto:a@example.com\n"
	invalidUTF8     = "Contact: mailto:a@example.com\n\xff\xfe\n"
)

// keyFixture holds a generated key pair and a file signed with it.
type keyFixture struct {
	dir, priv, pub, plain, signed string
}

// newKeyFixture creates a key pair and a signed security.txt in a temp dir.
func newKeyFixture(t *testing.T) keyFixture {
	t.Helper()
	dir := t.TempDir()
	f := keyFixture{
		dir:    dir,
		priv:   filepath.Join(dir, "private.asc"),
		pub:    filepath.Join(dir, "public.asc"),
		plain:  filepath.Join(dir, "security.txt"),
		signed: filepath.Join(dir, "security.signed.txt"),
	}
	env, _, errOut := newEnv("")
	if code := dispatch([]string{"keygen", "--name", "Fixture", "--email", "cli@example.com", "--out-dir", dir}, env); code != 0 {
		t.Fatalf("keygen: %d %s", code, errOut)
	}
	writeTestFile(t, f.plain, validContent)
	env, _, errOut = newEnv("")
	if code := dispatch([]string{"sign", "--key", f.priv, "--out", f.signed, f.plain}, env); code != 0 {
		t.Fatalf("sign: %d %s", code, errOut)
	}
	return f
}

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// expectCode runs args and checks the exit code and that stderr contains
// want.
func expectCode(t *testing.T, stdin string, args []string, code int, want string) {
	t.Helper()
	env, out, errOut := newEnv(stdin)
	if got := dispatch(args, env); got != code || !strings.Contains(errOut.String(), want) {
		t.Errorf("%q: code %d (want %d), stderr %q (want %q), stdout %q", args, got, code, errOut, want, out)
	}
}

func TestReadInput(t *testing.T) {
	env, _, _ := newEnv(strings.Repeat("a", maxInput+1))
	if _, err := readInput(env, "-"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized input: %v", err)
	}
	env.stdin = iotest.ErrReader(errors.New("read failed"))
	if _, err := readInput(env, "-"); err == nil || !strings.Contains(err.Error(), "read failed") {
		t.Errorf("read error: %v", err)
	}
	if _, err := readInput(env, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file accepted")
	}
	env, _, _ = newEnv(strings.Repeat("a", maxInput))
	if data, err := readInput(env, "-"); err != nil || len(data) != maxInput {
		t.Errorf("maximum size: %d bytes, %v", len(data), err)
	}
}

func TestWriteOutput(t *testing.T) {
	env, out, _ := newEnv("")
	if err := writeOutput(env, "", []byte("x")); err != nil || out.String() != "x" {
		t.Errorf("stdout: %q %v", out, err)
	}
	name := filepath.Join(t.TempDir(), "out.txt")
	if err := writeOutput(env, name, []byte("y")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(name); err != nil || string(data) != "y" {
		t.Errorf("file: %q %v", data, err)
	}
}

func TestValidateErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	expectCode(t, "", []string{"validate"}, 2, "usage:")
	expectCode(t, "", []string{"validate", missing}, 1, "error:")
	expectCode(t, malformedSigned, []string{"validate", "-"}, 1, "malformed")
	expectCode(t, invalidUTF8, []string{"validate", "-"}, 1, "UTF-8")
}

func TestValidateSignedFile(t *testing.T) {
	f := newKeyFixture(t)
	env, out, errOut := newEnv("")
	if code := dispatch([]string{"validate", f.signed}, env); code != 0 {
		t.Errorf("code %d: %s %s", code, out, errOut)
	}
}

func TestSignErrors(t *testing.T) {
	f := newKeyFixture(t)
	missing := filepath.Join(f.dir, "missing.asc")
	expectCode(t, "", []string{"sign", "-"}, 2, "usage:")
	expectCode(t, "", []string{"sign", "--key", f.priv, missing}, 1, "error:")
	signed, err := os.ReadFile(f.signed)
	if err != nil {
		t.Fatal(err)
	}
	expectCode(t, string(signed), []string{"sign", "--key", f.priv, "-"}, 1, "already signed")
	expectCode(t, invalidUTF8, []string{"sign", "--key", f.priv, "-"}, 1, "UTF-8")
	expectCode(t, validContent, []string{"sign", "--key", missing, "-"}, 1, "error:")
	expectCode(t, validContent, []string{"sign", "--key", f.pub, "-"}, 1, "error:")
	expectCode(t, validContent, []string{"sign", "--key", f.priv, "--out", filepath.Join(f.dir, "no", "dir.txt"), "-"}, 1, "error:")

	// No passphrase available.
	env, _, errOut := newEnv("")
	env.getenv = func(string) string { return "" }
	if code := dispatch([]string{"sign", "--key", f.priv, f.plain}, env); code != 1 || !strings.Contains(errOut.String(), "no passphrase") {
		t.Errorf("no passphrase: code %d: %s", code, errOut)
	}
	// Wrong passphrase.
	env, _, errOut = newEnv("")
	env.getenv = func(string) string { return "wrong passphrase, long enough" }
	if code := dispatch([]string{"sign", "--key", f.priv, f.plain}, env); code != 1 || !strings.Contains(errOut.String(), "error:") {
		t.Errorf("wrong passphrase: code %d: %s", code, errOut)
	}
}

func TestSignForceToStdout(t *testing.T) {
	f := newKeyFixture(t)
	env, out, errOut := newEnv("Contact: http://insecure\n")
	if code := dispatch([]string{"sign", "--force", "--key", f.priv, "-"}, env); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if !strings.HasPrefix(out.String(), "-----BEGIN PGP SIGNED MESSAGE-----") || !strings.Contains(errOut.String(), "signed with") {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
}

func TestVerifyErrors(t *testing.T) {
	f := newKeyFixture(t)
	missing := filepath.Join(f.dir, "missing")
	expectCode(t, "", []string{"verify", f.signed}, 2, "usage:")
	expectCode(t, "", []string{"verify", "--key", f.pub, missing}, 1, "error:")
	expectCode(t, "", []string{"verify", "--key", missing, f.signed}, 1, "error:")
	expectCode(t, "", []string{"verify", "--key", f.pub, f.plain}, 1, "error:")
	garbage := filepath.Join(f.dir, "garbage.asc")
	writeTestFile(t, garbage, "garbage")
	expectCode(t, "", []string{"verify", "--key", garbage, f.signed}, 1, "error:")
}

func TestVerifyBadSignatureAndWarnings(t *testing.T) {
	f := newKeyFixture(t)
	signed, err := os.ReadFile(f.signed)
	if err != nil {
		t.Fatal(err)
	}

	tampered := bytes.Replace(signed, []byte("cli@example.com"), []byte("evil@example.com"), 1)
	env, out, _ := newEnv(string(tampered))
	if code := dispatch([]string{"verify", "--key", f.pub, "-"}, env); code != 1 || !strings.Contains(out.String(), "BAD signature") {
		t.Errorf("tampered: code %d: %s", code, out)
	}

	trailing := string(signed) + "\nContact: mailto:evil@example.com\n"
	env, out, _ = newEnv(trailing)
	if code := dispatch([]string{"verify", "--key", f.pub, "-"}, env); code != 0 {
		t.Errorf("trailing data: code %d: %s", code, out)
	}
	if !strings.Contains(out.String(), "WARN") || !strings.Contains(out.String(), "good signature") {
		t.Errorf("trailing data output: %s", out)
	}
}

func TestExportErrors(t *testing.T) {
	f := newKeyFixture(t)
	missing := filepath.Join(f.dir, "missing")
	out := filepath.Join(f.dir, "bundle.zip")
	expectCode(t, "", []string{"export"}, 2, "usage:")
	expectCode(t, "", []string{"export", "--out", out, missing}, 1, "error:")
	expectCode(t, "", []string{"export", "--key", missing, "--out", out, f.plain}, 1, "error:")
	expectCode(t, malformedSigned, []string{"export", "--out", out, "-"}, 1, "malformed")
	expectCode(t, invalidUTF8, []string{"export", "--out", out, "-"}, 1, "UTF-8")
	expectCode(t, "", []string{"export", "--out", filepath.Join(f.dir, "no", "dir.zip"), f.plain}, 1, "error:")
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("bundle written despite errors: %v", err)
	}

	env, stdout, errOut := newEnv("")
	if code := dispatch([]string{"export", "--out", out, f.plain}, env); code != 0 || !strings.Contains(stdout.String(), "wrote") {
		t.Errorf("unsigned export: code %d: %s", code, errOut)
	}
}

func TestPrintIssuesEmpty(t *testing.T) {
	var buf bytes.Buffer
	printIssues(&buf, nil)
	if !strings.Contains(buf.String(), "no issues found") {
		t.Errorf("got %q", buf.String())
	}
}
