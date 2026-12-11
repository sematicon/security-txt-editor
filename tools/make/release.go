// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// target is one GOOS/GOARCH combination.
type target struct{ goos, goarch string }

// targets are the released platforms: every desktop and server system Go
// supports natively. The editor is pure Go, so all of them are built from
// any machine with CGO disabled, without cross compilers.
// TARGETS=all additionally tries every pair from `go tool dist list`.
var targets = []target{
	{"windows", "amd64"}, {"windows", "arm64"}, {"windows", "386"},
	{"linux", "amd64"}, {"linux", "arm64"}, {"linux", "386"}, {"linux", "arm"},
	{"linux", "riscv64"}, {"linux", "ppc64le"}, {"linux", "s390x"}, {"linux", "loong64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"freebsd", "amd64"}, {"freebsd", "arm64"}, {"freebsd", "386"},
	{"openbsd", "amd64"}, {"openbsd", "arm64"},
	{"netbsd", "amd64"}, {"netbsd", "arm64"},
	{"dragonfly", "amd64"}, {"illumos", "amd64"}, {"solaris", "amd64"},
}

// release cross-compiles the selected targets and writes GitHub release
// assets to out: one archive per platform and a checksums file. The builds are reproducible: cgo is disabled, paths are
// trimmed, VCS stamping is off and the version is injected with -ldflags.
func release(ctx context.Context, version, out, only string) error {
	if version == "" {
		version = gitVersion(ctx)
	}
	if err := windowsResources(ctx, version); err != nil {
		return err
	}
	selected, err := selectTargets(ctx, only)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	build, err := os.MkdirTemp("", "stx-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(build)

	ver := strings.TrimPrefix(version, "v")
	var sums []string
	for _, t := range selected {
		asset, err := releaseTarget(ctx, t, version, ver, build, out)
		if err != nil {
			return err
		}
		sum, err := sha256File(filepath.Join(out, asset))
		if err != nil {
			return err
		}
		sums = append(sums, sum+"  "+asset)
	}
	slices.Sort(sums)
	checksums := fmt.Sprintf("security-txt-editor_%s_checksums.txt", ver)
	if err := os.WriteFile(filepath.Join(out, checksums), []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("  %d archives and %s written to %s (version %s)\n", len(selected), checksums, out, version)
	return nil
}

// releaseTarget builds one platform and packs it as a GitHub release asset:
// security-txt-editor_<version>_<os>_<arch>.zip on Windows, .tar.gz elsewhere.
// It returns the asset's file name.
func releaseTarget(ctx context.Context, t target, version, ver, build, out string) (string, error) {
	base := fmt.Sprintf("security-txt-editor_%s_%s_%s", ver, t.goos, t.goarch)
	bin := "security-txt-editor"
	if t.goos == "windows" {
		bin += ".exe"
	}
	binPath := filepath.Join(build, base, bin)
	fmt.Printf("  building %-16s → %s\n", t.goos+"/"+t.goarch, base)
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -X main.version="+version, "-o", binPath, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.goos, "GOARCH="+t.goarch)
	if t.goarch == "arm" {
		cmd.Env = append(cmd.Env, "GOARM=7") // Raspberry Pi 2+ and most ARM boards
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("build %s/%s: %w", t.goos, t.goarch, err)
	}
	entries := releaseEntries(base, binPath, bin)
	if t.goos == "windows" {
		return base + ".zip", writeZip(filepath.Join(out, base+".zip"), entries)
	}
	return base + ".tar.gz", writeTarGz(filepath.Join(out, base+".tar.gz"), entries)
}

// selectTargets parses the TARGETS variable: empty for the default list,
// "host", "all" or a comma separated list of os/arch pairs.
func selectTargets(ctx context.Context, only string) ([]target, error) {
	if only == "" {
		return targets, nil
	}
	if only == "host" {
		return []target{{runtime.GOOS, runtime.GOARCH}}, nil
	}
	if only == "all" {
		return distList(ctx)
	}
	var res []target
	for _, s := range strings.Split(only, ",") {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(s), "/")
		if !ok || goos == "" || goarch == "" {
			return nil, fmt.Errorf("unsupported target %q", s)
		}
		res = append(res, target{goos, goarch})
	}
	return res, nil
}

// distList returns every GOOS/GOARCH pair the toolchain knows, except
// platforms that cannot run a local web server with a browser UI (mobile,
// WebAssembly, Plan 9).
func distList(ctx context.Context) ([]target, error) {
	out, err := exec.CommandContext(ctx, "go", "tool", "dist", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("go tool dist list: %w", err)
	}
	skip := map[string]bool{"android": true, "ios": true, "js": true, "wasip1": true, "plan9": true}
	var res []target
	for _, l := range strings.Fields(string(out)) {
		goos, goarch, _ := strings.Cut(l, "/")
		if !skip[goos] {
			res = append(res, target{goos, goarch})
		}
	}
	return res, nil
}

// gitVersion returns `git describe --tags --always --dirty` or "dev".
func gitVersion(ctx context.Context) string {
	b, err := exec.CommandContext(ctx, "git", "describe", "--tags", "--always", "--dirty").Output()
	if v := strings.TrimSpace(string(b)); err == nil && v != "" {
		return v
	}
	return "dev"
}

// sha256File returns the hex encoded SHA-256 digest of the file at path.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
