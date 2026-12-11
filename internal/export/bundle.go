// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package export

import (
	"archive/zip"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// Bundle is the input for WriteZip.
type Bundle struct {
	// SecurityTxt is the final file content (signed or unsigned).
	SecurityTxt []byte
	// PublicKey is an optional armored public key. Private keys are
	// rejected: they must never end up in a deployable bundle.
	PublicKey []byte
	// Document is the parsed content, used to derive domain and paths.
	Document *securitytxt.Document
	// Signed reports whether SecurityTxt carries a signature.
	Signed bool
	// Now is the generation time (zero → time.Now()).
	Now time.Time
}

// ErrPrivateKeyInBundle protects users from publishing their secret key.
var ErrPrivateKeyInBundle = errors.New("refusing to export a PRIVATE key; provide the public key only")

// WriteZip writes a deployable ZIP archive:
//
//	.well-known/security.txt
//	<key file>                  (if a public key was supplied)
//	INTEGRATION.md / INTEGRATION.de.md
//	server-configs/<snippets>
func WriteZip(w io.Writer, b Bundle) error {
	if len(b.SecurityTxt) == 0 {
		return errors.New("security.txt is empty")
	}
	if strings.Contains(string(b.PublicKey), "PRIVATE KEY") {
		return ErrPrivateKeyInBundle
	}
	if b.Now.IsZero() {
		b.Now = time.Now()
	}
	doc := b.Document
	if doc == nil {
		doc = &securitytxt.Document{}
	}
	d := NewData(doc, b.Signed, b.Now)
	switch {
	case len(b.PublicKey) == 0:
		d.KeyFile = ""
	case d.KeyFile == "":
		d.KeyFile = "pgp-key.asc"
	}

	// Render everything first, so a template error never leaves a
	// truncated archive behind.
	type entry struct {
		name    string
		content []byte
	}
	entries := []entry{{".well-known/security.txt", b.SecurityTxt}}
	if d.KeyFile != "" {
		entries = append(entries, entry{d.KeyFile, b.PublicKey})
	}
	for _, lang := range []struct{ code, file string }{{"en", "INTEGRATION.md"}, {"de", "INTEGRATION.de.md"}} {
		text, err := Integration(d, lang.code)
		if err != nil {
			return err
		}
		entries = append(entries, entry{lang.file, []byte(text)})
	}
	guides, err := Guides(d)
	if err != nil {
		return err
	}
	for _, g := range guides {
		entries = append(entries, entry{"server-configs/" + g.Filename, []byte(g.Content)})
	}

	zw := zip.NewWriter(w)
	for _, e := range entries {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: b.Now})
		if err != nil {
			return err
		}
		if _, err := fw.Write(e.content); err != nil {
			return err
		}
	}
	return zw.Close()
}
