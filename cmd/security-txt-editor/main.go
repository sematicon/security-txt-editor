// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Command security-txt-editor creates, signs, validates, checks and exports
// security.txt files (RFC 9116).
//
// Without arguments it starts the graphical editor in the default browser.
// Subcommands provide the core functionality for scripts and CI pipelines:
//
//	security-txt-editor                     start the editor (same as "ui")
//	security-txt-editor validate FILE       check a file against RFC 9116
//	security-txt-editor keygen ...          create an OpenPGP key pair
//	security-txt-editor sign ...            sign a file (cleartext signature)
//	security-txt-editor verify ...          verify a signed file
//	security-txt-editor check TARGET        test a deployed file online
//	security-txt-editor export ...          build a deployment ZIP bundle
//	security-txt-editor version             print the version
//
// Passphrases are read from the SECURITY_TXT_PASSPHRASE environment variable
// or prompted for interactively without echo.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

// command is a subcommand implementation.
type command struct {
	name    string
	summary string
	run     func(args []string, env *environment) int
}

// environment bundles I/O so commands are testable.
type environment struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
}

// commands lists all subcommands in help order.
var commands = []command{
	{"ui", "start the graphical editor (default)", runUI},
	{"validate", "validate a security.txt file against RFC 9116", runValidate},
	{"keygen", "generate a passphrase-protected OpenPGP key pair", runKeygen},
	{"sign", "sign a security.txt file with an OpenPGP key", runSign},
	{"verify", "verify the signature of a signed security.txt", runVerify},
	{"check", "fetch and check a deployed security.txt (domain or URL)", runCheck},
	{"export", "build a ZIP bundle with web server configurations", runExport},
	{"version", "print the version", runVersion},
}

// exit terminates the process; replaced in tests.
var exit = os.Exit

func main() { exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// run executes the command line args with the given standard streams and
// the process environment, and returns the exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := &environment{stdin: stdin, stdout: stdout, stderr: stderr, getenv: os.Getenv}
	return dispatch(args, env)
}

// dispatch selects and runs a subcommand and returns the exit code.
func dispatch(args []string, env *environment) int {
	if len(args) == 0 {
		return runUI(nil, env)
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(env.stdout)
		return 0
	case "-v", "--version":
		return runVersion(nil, env)
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c.run(args[1:], env)
		}
	}
	// Flags without a subcommand belong to "ui" (e.g. --no-browser).
	if len(args[0]) > 0 && args[0][0] == '-' {
		return runUI(args, env)
	}
	fmt.Fprintf(env.stderr, "unknown command %q\n\n", args[0])
	usage(env.stderr)
	return 2
}

// usage prints the command overview.
func usage(w io.Writer) {
	fmt.Fprintf(w, "security-txt-editor %s — create, sign and check security.txt files (RFC 9116)\n\n", version)
	fmt.Fprintln(w, "Usage: security-txt-editor [command] [flags]")
	fmt.Fprintln(w, "\nCommands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-9s %s\n", c.name, c.summary)
	}
	fmt.Fprintln(w, "\nRun 'security-txt-editor <command> -h' for the flags of a command.")
}

// runVersion prints the version.
func runVersion(_ []string, env *environment) int {
	fmt.Fprintf(env.stdout, "security-txt-editor %s\n", version)
	return 0
}
