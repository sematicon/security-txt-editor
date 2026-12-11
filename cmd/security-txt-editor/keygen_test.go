// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeygenUsageErrors(t *testing.T) {
	expectCode(t, "", []string{"keygen", "extra"}, 2, "usage:")
	expectCode(t, "", []string{"keygen", "--bogus"}, 2, "usage:")
	expectCode(t, "", []string{"keygen", "--days", "-1"}, 2, "--days")
	expectCode(t, "", []string{"keygen", "--days", "3651"}, 2, "--days")
}

func TestKeygenFailures(t *testing.T) {
	dir := t.TempDir()

	env, _, errOut := newEnv("")
	env.getenv = func(string) string { return "" }
	if code := dispatch([]string{"keygen", "--name", "x", "--email", "x@example.com", "--out-dir", dir}, env); code != 1 || !strings.Contains(errOut.String(), "no passphrase") {
		t.Errorf("no passphrase: code %d: %s", code, errOut)
	}

	expectCode(t, "", []string{"keygen", "--name", "x", "--email", "x@example.com", "--algorithm", "bogus", "--out-dir", dir}, 1, "error:")
	expectCode(t, "", []string{"keygen", "--name", "x", "--email", "x@example.com", "--out-dir", filepath.Join(dir, "missing")}, 1, "error:")

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("files left behind: %v %v", entries, err)
	}
}

func TestKeygenPrivateKeyWriteFailure(t *testing.T) {
	old := writeFile
	t.Cleanup(func() { writeFile = old })
	writeFile = func(name string, data []byte, perm os.FileMode) error {
		if filepath.Base(name) == "private.asc" {
			return errors.New("disk full")
		}
		return old(name, data, perm)
	}
	dir := t.TempDir()
	expectCode(t, "", []string{"keygen", "--name", "x", "--email", "x@example.com", "--days", "0", "--out-dir", dir}, 1, "disk full")
}
