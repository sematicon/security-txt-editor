// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Command make is the project's cross-platform task runner. make.bat
// (Windows) and the Makefile (Linux, macOS) are thin wrappers around it,
// so every task behaves identically on all systems and needs nothing but
// the Go toolchain.
//
//	make help        list the tasks
//	make test        format check, go vet, all tests, 100% coverage gate
//	make prod        test, then build release binaries for all platforms
//	make release     build the release binaries only (no tests)
//	make build       build bin/security-txt-editor for this machine
//	make run         start the editor (opens the browser)
//	make cover       test and open an HTML coverage report
//	make fmt         format all Go code
//	make clean       remove build output
//
// Environment variables: VERSION (embedded version, default git describe),
// COVER_MIN (coverage gate in percent, default 100), TARGETS (prod only,
// e.g. "linux/amd64,windows/amd64").
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// productPkgs are tested and must meet the coverage gate. tools/ is build
// tooling and not part of the shipped binary.
var productPkgs = []string{"./cmd/...", "./internal/...", "./web/..."}

const (
	pkg          = "./cmd/security-txt-editor"
	coverProfile = "coverage.out"
	coverHTML    = "coverage.html"
	binDir       = "bin"
	distDir      = "dist"
)

// task is one make target.
type task struct {
	name, help string
	run        func(ctx context.Context) error
}

// tasks is filled in init because taskHelp refers to it, which a package
// level initializer would turn into an initialization cycle.
var tasks []task

func init() {
	tasks = []task{
		{"help", "list the tasks", taskHelp},
		{"test", "format check, go vet, all tests, coverage gate (COVER_MIN, default 100)", taskTest},
		{"prod", "run the tests, then build release binaries for all OS/architectures into dist/", taskProd},
		{"release", "build the release binaries without running the tests (TARGETS=all|host|os/arch,...)", taskRelease},
		{"sign", "Windows only: Authenticode-sign the Windows archives in dist/ with the code signing token (RELEASE=v1.2.3 downloads and uploads)", taskSign},
		{"build", "build bin/security-txt-editor for this machine", taskBuild},
		{"run", "start the editor and open it in the browser", taskRun},
		{"e2e", "test every view, button and dialog in a headless Chrome or Edge (E2E_BROWSER=path)", taskE2E},
		{"cover", "run the tests and write coverage.html", taskCover},
		{"fmt", "format all Go code with gofmt", taskFmt},
		{"clean", "remove bin/, dist/ and coverage files", taskClean},
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run executes the named tasks in order and returns the exit code.
func run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	start := time.Now()
	for _, name := range args {
		t, ok := find(name)
		if !ok {
			fmt.Fprintf(os.Stderr, "make: unknown task %q, run \"make help\"\n", name)
			return 2
		}
		fmt.Printf("==> %s\n", t.name)
		if err := t.run(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "\nmake %s: FAILED: %v\n", t.name, err)
			return 1
		}
	}
	fmt.Printf("==> done in %s\n", time.Since(start).Round(100*time.Millisecond))
	return 0
}

// find returns the task called name.
func find(name string) (task, bool) {
	for _, t := range tasks {
		if t.name == name {
			return t, true
		}
	}
	return task{}, false
}

func taskHelp(context.Context) error {
	fmt.Println("Usage: make <task> [<task> ...]")
	fmt.Println()
	for _, t := range tasks {
		fmt.Printf("  %-8s %s\n", t.name, t.help)
	}
	return nil
}

func taskFmt(ctx context.Context) error { return sh(ctx, "gofmt", "-w", ".") }

// taskTest is the quality gate used locally and in CI.
func taskTest(ctx context.Context) error {
	fmt.Println("  checking formatting (gofmt)")
	out, err := output(ctx, "gofmt", "-l", ".")
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(out); s != "" {
		return fmt.Errorf("these files are not gofmt-formatted (run \"make fmt\"):\n%s", s)
	}
	fmt.Println("  checking license headers (SPDX)")
	if err := checkHeaders("."); err != nil {
		return err
	}
	fmt.Println("  go vet")
	if err := sh(ctx, "go", "vet", "./..."); err != nil {
		return err
	}
	args := []string{"test", "-count=1", "-covermode=atomic", "-coverprofile=" + coverProfile}
	if raceAvailable(ctx) {
		args = append(args, "-race")
		fmt.Println("  go test -race (with coverage)")
	} else {
		fmt.Println("  go test (with coverage; race detector needs cgo, skipped on this system)")
	}
	if err := sh(ctx, "go", append(args, productPkgs...)...); err != nil {
		return err
	}
	minPct := 100.0
	if v := os.Getenv("COVER_MIN"); v != "" {
		if minPct, err = strconv.ParseFloat(v, 64); err != nil {
			return fmt.Errorf("COVER_MIN: %w", err)
		}
	}
	return coverGate(coverProfile, minPct)
}

// raceAvailable reports whether -race can be used without extra installs.
// The race detector needs cgo and a C compiler, which Linux and macOS
// usually have; on Windows it is skipped so that MinGW is not required.
func raceAvailable(ctx context.Context) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	if v, err := output(ctx, "go", "env", "CGO_ENABLED"); err != nil || strings.TrimSpace(v) != "1" {
		return false
	}
	cc, _ := output(ctx, "go", "env", "CC")
	_, err := exec.LookPath(strings.Fields(cc + " gcc")[0])
	return err == nil
}

func taskCover(ctx context.Context) error {
	if err := taskTest(ctx); err != nil {
		return err
	}
	if err := sh(ctx, "go", "tool", "cover", "-html="+coverProfile, "-o", coverHTML); err != nil {
		return err
	}
	fmt.Println("  report written to", coverHTML)
	return nil
}

func taskProd(ctx context.Context) error {
	if err := taskTest(ctx); err != nil {
		return err
	}
	return taskRelease(ctx)
}

func taskRelease(ctx context.Context) error {
	fmt.Println("==> release build")
	return release(ctx, os.Getenv("VERSION"), distDir, os.Getenv("TARGETS"))
}

func taskBuild(ctx context.Context) error {
	name := "security-txt-editor"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	version := os.Getenv("VERSION")
	if version == "" {
		version = gitVersion(ctx)
	}
	if err := windowsResources(ctx, version); err != nil {
		return err
	}
	dst := binDir + "/" + name
	if err := sh(ctx, "go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+version, "-o", dst, pkg); err != nil {
		return err
	}
	fmt.Println("  built", dst)
	return nil
}

// taskE2E runs the browser tests in e2e/, a separate module so that the
// browser automation never becomes a dependency of the product.
func taskE2E(ctx context.Context) error {
	return sh(ctx, "go", "-C", "e2e", "test", "-count=1", "-timeout=20m", "./...")
}

func taskRun(ctx context.Context) error { return sh(ctx, "go", "run", pkg) }

func taskClean(context.Context) error {
	paths := []string{binDir, distDir, coverProfile, coverHTML}
	errs := make([]error, 0, len(paths))
	for _, p := range paths {
		errs = append(errs, os.RemoveAll(p))
	}
	return errors.Join(errs...)
}

// sh runs a command with inherited standard streams.
func sh(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	return cmd.Run()
}

// output runs a command and returns its standard output.
func output(ctx context.Context, name string, args ...string) (string, error) {
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return string(b), err
}
