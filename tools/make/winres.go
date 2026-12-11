// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// winresDir holds the Windows resource definition (icon, manifest and the
// version information shown in Explorer under Properties > Details).
const winresDir = "cmd/security-txt-editor/winres"

// semverRE extracts the numeric part of a version such as "v1.2.3-4-gabc".
var semverRE = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

// fileVersion converts a release version to the four-part numeric form
// Windows requires. Non-release versions such as "dev" become 0.0.0.0.
func fileVersion(version string) string {
	m := semverRE.FindStringSubmatch(version)
	if m == nil {
		return "0.0.0.0"
	}
	return strings.Join(m[1:], ".") + ".0"
}

// windowsResources compiles the icon and version information into .syso
// files next to the main package. The Go linker picks them up for every
// Windows build of that package; other platforms ignore them.
func windowsResources(ctx context.Context, version string) error {
	v := fileVersion(version)
	err := sh(ctx, "go", "tool", "go-winres", "make",
		"--in", winresDir+"/winres.json",
		"--out", "cmd/security-txt-editor/rsrc",
		"--arch", "amd64,386,arm64",
		"--product-version", v,
		"--file-version", v)
	if err != nil {
		return fmt.Errorf("windows resources: %w", err)
	}
	return nil
}
