// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// spdx is the license identifier every source file must declare.
const spdx = "SPDX-License-Identifier: GPL-2.0-only"

// headerExts are the file types that carry a license header. Export
// templates are deliberately excluded: their output belongs to the user.
var headerExts = map[string]bool{".go": true, ".js": true, ".css": true, ".html": true, ".yml": true}

// skipDirs are never scanned for headers.
var skipDirs = map[string]bool{".git": true, "bin": true, "dist": true, "testdata": true, "node_modules": true}

// checkHeaders reports source files whose first lines lack the SPDX header.
func checkHeaders(root string) error {
	var missing []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] || (strings.HasPrefix(d.Name(), ".") && d.Name() != "." && d.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !headerExts[filepath.Ext(name)] && name != "Makefile" && name != "make.bat" {
			return nil
		}
		ok, err := hasHeader(path)
		if err != nil {
			return err
		}
		if !ok {
			missing = append(missing, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("these files lack the %q header:\n%s", spdx, strings.Join(missing, "\n"))
	}
	return nil
}

// hasHeader reports whether one of the first five lines of path holds the
// SPDX identifier.
func hasHeader(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for i := 0; i < 5 && sc.Scan(); i++ {
		if strings.Contains(sc.Text(), spdx) {
			return true, nil
		}
	}
	return false, sc.Err()
}
