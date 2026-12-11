// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// passphraseEnv names the environment variable that supplies a passphrase
// for non-interactive use (CI). Prefer a secret store that injects it only
// for the duration of the job.
const passphraseEnv = "SECURITY_TXT_PASSPHRASE" //nolint:gosec // G101: the name of a variable, not a credential

// Terminal access; replaced in tests.
var (
	isTerminal   = term.IsTerminal
	readPassword = term.ReadPassword
)

// readPassphrase returns the passphrase from the environment or prompts on
// the terminal without echo. With confirm set, the user must type it twice.
func readPassphrase(env *environment, prompt string, confirm bool) ([]byte, error) {
	if v := env.getenv(passphraseEnv); v != "" {
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if env.stdin != os.Stdin || !isTerminal(fd) {
		// Non-interactive: read one line from stdin (e.g. a pipe).
		line, err := bufio.NewReader(env.stdin).ReadString('\n')
		if err != nil && line == "" {
			return nil, fmt.Errorf("no passphrase: set %s or run interactively", passphraseEnv)
		}
		return []byte(strings.TrimRight(line, "\r\n")), nil
	}

	fmt.Fprint(env.stderr, prompt)
	first, err := readPassword(fd)
	fmt.Fprintln(env.stderr)
	if err != nil {
		return nil, err
	}
	if !confirm {
		return first, nil
	}
	fmt.Fprint(env.stderr, "Repeat passphrase: ")
	second, err := readPassword(fd)
	fmt.Fprintln(env.stderr)
	if err != nil {
		clear(first)
		return nil, err
	}
	defer clear(second)
	if !bytes.Equal(first, second) {
		clear(first)
		return nil, errors.New("the passphrases do not match")
	}
	return first, nil
}
