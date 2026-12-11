// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// docFiles are shipped next to the binary in every release archive. The GPL
// requires the license text to accompany each copy of the program.
var docFiles = []string{"LICENSE", "README.md", "CHANGELOG.md"}

// archiveTime is the modification time stored in archive entries. It comes
// from SOURCE_DATE_EPOCH (set by the release workflow to the commit time) so
// that two builds of the same commit produce byte-identical archives.
func archiveTime() time.Time {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
}

// archiveEntry is one file inside a release archive.
type archiveEntry struct {
	src  string // path on disk
	name string // path inside the archive
	mode os.FileMode
}

// releaseEntries lists the binary and the documentation files, all placed
// in a top-level directory named after the archive (the common layout for
// GitHub releases: unpacking never scatters files into the current folder).
func releaseEntries(dir, binPath, binName string) []archiveEntry {
	entries := make([]archiveEntry, 0, 1+len(docFiles))
	entries = append(entries, archiveEntry{binPath, dir + "/" + binName, 0o755})
	for _, f := range docFiles {
		entries = append(entries, archiveEntry{f, dir + "/" + f, 0o644})
	}
	return entries
}

// writeZip writes entries to a .zip archive (used for Windows).
func writeZip(dst string, entries []archiveEntry) error {
	return createWith(dst, func(w io.Writer) error {
		zw := zip.NewWriter(w)
		for _, e := range entries {
			hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: archiveTime()}
			hdr.SetMode(e.mode)
			fw, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			if err := copyFile(fw, e.src); err != nil {
				return err
			}
		}
		return zw.Close()
	})
}

// writeTarGz writes entries to a .tar.gz archive (used for every Unix
// system: tar keeps the executable bit, which a plain download loses).
func writeTarGz(dst string, entries []archiveEntry) error {
	return createWith(dst, func(w io.Writer) error {
		gz := gzip.NewWriter(w)
		gz.ModTime = archiveTime()
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			fi, err := os.Stat(e.src)
			if err != nil {
				return err
			}
			hdr := &tar.Header{
				Name: e.name, Mode: int64(e.mode), Size: fi.Size(),
				ModTime: archiveTime(), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if err := copyFile(tw, e.src); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	})
}

// createWith creates dst, lets write fill it and removes it again on error.
func createWith(dst string, write func(io.Writer) error) (err error) {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(dst)
			err = fmt.Errorf("archive %s: %w", filepath.Base(dst), err)
		}
	}()
	return write(f)
}

// copyFile copies the file at src to w.
func copyFile(w io.Writer, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}
