// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package web embeds the editor's browser UI (HTML, CSS, JavaScript, fonts,
// translations and brand assets) into the binary, so the application is a
// single self-contained executable that works offline.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var files embed.FS

// Static returns the UI file system rooted at the static directory.
func Static() fs.FS {
	// fs.Sub only fails for an invalid directory name, and "static" is a
	// valid constant name whose contents are embedded at compile time.
	sub, _ := fs.Sub(files, "static")
	return sub
}
