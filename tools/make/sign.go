// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Authenticode signing of the Windows release archives.
//
// The release workflow publishes reproducible, unsigned archives. A
// maintainer with the code signing token then runs `make sign` on Windows:
// every security-txt-editor_<ver>_windows_<arch>.zip in dist/ gets a sibling
// ..._signed.zip whose executable carries an Authenticode signature and an
// RFC 3161 timestamp. The unsigned archives stay untouched, so the builds
// remain verifiable; the checksums file is extended with the signed ones.
//
// Variables:
//
//	RELEASE=v1.2.3      download the Windows archives of this (draft) GitHub
//	                    release first and upload the results afterwards (gh)
//	SIGN_CERT=<sha1>    thumbprint of the certificate; default: let signtool
//	                    pick the best code signing certificate (/a)
//	SIGN_TIMESTAMP=url  RFC 3161 time stamp server
//	SIGNTOOL=path       signtool.exe; default: PATH, then the Windows SDK

const (
	defaultTimestamp = "http://timestamp.globalsign.com/tsa/r6advanced1"
	signedSuffix     = "_signed.zip"
	signDescription  = "security.txt Studio"
	signURL          = "https://github.com/sematicon/security-txt-editor"
)

func taskSign(ctx context.Context) error {
	if runtime.GOOS != "windows" {
		return errors.New("signing needs Windows with signtool and the code signing token")
	}
	tool, err := signtoolPath()
	if err != nil {
		return err
	}
	release := os.Getenv("RELEASE")
	if release != "" {
		if err := os.MkdirAll(distDir, 0o755); err != nil {
			return err
		}
		fmt.Printf("  downloading the Windows archives of %s\n", release)
		if err := sh(ctx, "gh", "release", "download", release, "--dir", distDir, "--clobber",
			"--pattern", "*_windows_*.zip", "--pattern", "*_checksums.txt"); err != nil {
			return err
		}
	}
	archives, err := unsignedArchives(distDir)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "stx-sign-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	// Unpack everything first and sign all executables in one signtool run,
	// so the token asks for its PIN only once.
	unpacked := make([][]archiveEntry, len(archives))
	var exes []string
	for i, a := range archives {
		entries, exe, err := unpackZip(a, filepath.Join(work, strings.TrimSuffix(filepath.Base(a), ".zip")))
		if err != nil {
			return err
		}
		unpacked[i] = entries
		exes = append(exes, exe)
	}
	fmt.Printf("  signing %d executables (enter the token PIN when asked)\n", len(exes))
	if err := sh(ctx, tool, signArgs(exes)...); err != nil {
		return err
	}
	if err := sh(ctx, tool, append([]string{"verify", "/pa", "/q"}, exes...)...); err != nil {
		return fmt.Errorf("signature check failed: %w", err)
	}

	var signed []string
	for i, a := range archives {
		dst := strings.TrimSuffix(a, ".zip") + signedSuffix
		if err := writeZip(dst, unpacked[i]); err != nil {
			return err
		}
		signed = append(signed, dst)
		fmt.Printf("  wrote %s\n", filepath.Base(dst))
	}
	sums, err := updateChecksums(distDir, signed)
	if err != nil {
		return err
	}
	if release != "" {
		fmt.Printf("  uploading to %s\n", release)
		return sh(ctx, "gh", append([]string{"release", "upload", release, "--clobber", sums}, signed...)...)
	}
	return nil
}

// signArgs builds the signtool command line: SHA-256 file digest, RFC 3161
// timestamp with SHA-256, description and URL shown in the UAC prompt.
func signArgs(files []string) []string {
	ts := os.Getenv("SIGN_TIMESTAMP")
	if ts == "" {
		ts = defaultTimestamp
	}
	args := []string{"sign", "/fd", "sha256", "/tr", ts, "/td", "sha256",
		"/d", signDescription, "/du", signURL}
	if cert := os.Getenv("SIGN_CERT"); cert != "" {
		args = append(args, "/sha1", strings.ReplaceAll(cert, " ", ""))
	} else {
		args = append(args, "/a")
	}
	return append(args, files...)
}

// signtoolPath finds signtool.exe: SIGNTOOL, PATH, then the newest x64
// version in the Windows SDK.
func signtoolPath() (string, error) {
	if p := os.Getenv("SIGNTOOL"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("signtool.exe"); err == nil {
		return p, nil
	}
	found, _ := filepath.Glob(filepath.Join(os.Getenv("ProgramFiles(x86)"), "Windows Kits", "10", "bin", "*", "x64", "signtool.exe"))
	if len(found) == 0 {
		return "", errors.New("signtool.exe not found: install the Windows SDK or set SIGNTOOL")
	}
	slices.Sort(found) // SDK versions sort lexically: 10.0.26100.0 > 10.0.22621.0
	return found[len(found)-1], nil
}

// unsignedArchives lists the Windows release archives in dir.
func unsignedArchives(dir string) ([]string, error) {
	all, err := filepath.Glob(filepath.Join(dir, "security-txt-editor_*_windows_*.zip"))
	if err != nil {
		return nil, err
	}
	res := slices.DeleteFunc(all, func(p string) bool { return strings.HasSuffix(p, signedSuffix) })
	if len(res) == 0 {
		return nil, fmt.Errorf("no Windows archives in %s: run `make release` or set RELEASE", dir)
	}
	return res, nil
}

// unpackZip extracts a release archive into dir and returns its entries,
// in the original order, and the path of the executable.
func unpackZip(src, dir string) ([]archiveEntry, string, error) {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return nil, "", err
	}
	defer zr.Close()
	var entries []archiveEntry
	var exe string
	for _, f := range zr.File {
		// Archive names come from our own release, but never trust paths.
		if !filepath.IsLocal(f.Name) {
			return nil, "", fmt.Errorf("%s: unsafe path %q", filepath.Base(src), f.Name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := extract(f, dst); err != nil {
			return nil, "", err
		}
		entries = append(entries, archiveEntry{dst, f.Name, f.Mode()})
		if strings.HasSuffix(f.Name, ".exe") {
			exe = dst
		}
	}
	if exe == "" {
		return nil, "", fmt.Errorf("%s contains no executable", filepath.Base(src))
	}
	return entries, exe, nil
}

// extract writes one archive member to dst.
func extract(f *zip.File, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	return createWith(dst, func(w io.Writer) error {
		_, err := io.Copy(w, r)
		return err
	})
}

// updateChecksums adds the signed archives to the checksums file in dir,
// replacing earlier entries of the same name, and returns its path.
func updateChecksums(dir string, signed []string) (string, error) {
	found, _ := filepath.Glob(filepath.Join(dir, "security-txt-editor_*_checksums.txt"))
	if len(found) != 1 {
		return "", fmt.Errorf("expected one checksums file in %s, found %d", dir, len(found))
	}
	data, err := os.ReadFile(found[0])
	if err != nil {
		return "", err
	}
	names := map[string]bool{}
	for _, s := range signed {
		names[filepath.Base(s)] = true
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if _, name, _ := strings.Cut(l, "  "); !names[name] {
			lines = append(lines, l)
		}
	}
	for _, s := range signed {
		sum, err := sha256File(s)
		if err != nil {
			return "", err
		}
		lines = append(lines, sum+"  "+filepath.Base(s))
	}
	slices.Sort(lines)
	return found[0], os.WriteFile(found[0], []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}
