// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package export

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

// readZip returns the files of a ZIP archive by name.
func readZip(t *testing.T, data []byte) map[string]*zip.File {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	return files
}

func TestWriteZipDefaults(t *testing.T) {
	var buf bytes.Buffer
	before := time.Now().Add(-time.Second)
	err := WriteZip(&buf, Bundle{
		SecurityTxt: []byte("Contact: mailto:security@example.org\n"),
		PublicKey:   []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	f, ok := files["pgp-key.asc"]
	if !ok {
		t.Fatalf("default key file missing: %v", files)
	}
	if f.Modified.Before(before) {
		t.Errorf("modification time %v is not the current time", f.Modified)
	}
}

func TestWriteZipWithoutKeyOmitsKeyFile(t *testing.T) {
	var buf bytes.Buffer
	err := WriteZip(&buf, Bundle{SecurityTxt: []byte("x"), Document: sampleDoc(), Now: genTime})
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	if _, ok := files["keys/security.asc"]; ok {
		t.Error("key file written although no key was supplied")
	}
	if len(files) != 1+2+len(guideDefs) {
		t.Errorf("unexpected number of files: %d", len(files))
	}
}

// failingWriter accepts limit bytes and fails afterwards.
type failingWriter struct{ limit int }

var errDiskFull = errors.New("disk full")

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		n := w.limit
		w.limit = 0
		return n, errDiskFull
	}
	w.limit -= len(p)
	return len(p), nil
}

// noise returns n bytes that do not compress.
func noise(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestWriteZipWriterErrors(t *testing.T) {
	small := []byte("Contact: mailto:security@example.org\n")
	var ok bytes.Buffer
	if err := WriteZip(&ok, Bundle{SecurityTxt: small, Now: genTime}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		txt   []byte
		limit int
	}{
		// The compressor emits a large incompressible file while it is
		// written, so the archive write fails in Write.
		{"write", noise(1 << 20), 0},
		// A medium file is buffered by the compressor and flushed when the
		// next entry is created, so CreateHeader fails.
		{"create header", noise(8000), 0},
		// Everything but the last byte fits: the final flush in Close fails.
		{"close", small, ok.Len() - 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := WriteZip(&failingWriter{limit: tt.limit}, Bundle{SecurityTxt: tt.txt, Now: genTime})
			if !errors.Is(err, errDiskFull) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// withTemplates replaces the template set for the duration of a test.
func withTemplates(t *testing.T, tmpl *template.Template) {
	t.Helper()
	orig := templates
	templates = tmpl
	t.Cleanup(func() { templates = orig })
}

func TestTemplateErrors(t *testing.T) {
	d := NewData(sampleDoc(), false, genTime)

	t.Run("integration", func(t *testing.T) {
		withTemplates(t, template.New(""))
		if _, err := Integration(d, "en"); err == nil || !strings.HasPrefix(err.Error(), "render INTEGRATION.en.md.tmpl") {
			t.Errorf("Integration: err = %v", err)
		}
		if _, err := Guides(d); err == nil {
			t.Error("Guides: no error")
		}
		if err := WriteZip(io.Discard, Bundle{SecurityTxt: []byte("x")}); err == nil {
			t.Error("WriteZip: no error")
		}
	})

	t.Run("guides", func(t *testing.T) {
		withTemplates(t, template.Must(template.New("").ParseFS(templateFS, "templates/INTEGRATION.*.tmpl")))
		guides, err := Guides(d)
		if err == nil || guides != nil || !strings.Contains(err.Error(), guideDefs[0].tmpl) {
			t.Errorf("Guides = %v, %v", guides, err)
		}
		var buf bytes.Buffer
		if err := WriteZip(&buf, Bundle{SecurityTxt: []byte("x")}); err == nil {
			t.Error("WriteZip: no error")
		}
		if buf.Len() != 0 {
			t.Error("a partial archive was written")
		}
	})

	t.Run("execution", func(t *testing.T) {
		withTemplates(t, template.Must(template.New("INTEGRATION.de.md.tmpl").Parse("{{.Missing}}")))
		if _, err := Integration(d, "de"); err == nil {
			t.Error("executing an invalid field succeeded")
		}
	})
}

func TestNewDataIgnoresForeignKeyLocations(t *testing.T) {
	doc := &securitytxt.Document{Fields: []securitytxt.Field{
		{Name: "Canonical", Value: "https://www.example.org/.well-known/security.txt"},
		{Name: "Encryption", Value: "https://keys.example.net/security.asc"},
		{Name: "Encryption", Value: "http://www.example.org/plain.asc"},
		{Name: "Encryption", Value: "%zz"},
		{Name: "Encryption", Value: "https://www.example.org/key%20file.asc"},
	}}
	d := NewData(doc, false, genTime)
	if d.Domain != "www.example.org" || d.KeyFile != "" {
		t.Errorf("data = %+v", d)
	}
}
