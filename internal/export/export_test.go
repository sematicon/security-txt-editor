// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package export

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

var genTime = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func sampleDoc() *securitytxt.Document {
	return &securitytxt.Document{Fields: []securitytxt.Field{
		{Name: "Contact", Value: "mailto:security@example.org"},
		{Name: "Expires", Value: "2027-01-01T00:00:00Z"},
		{Name: "Encryption", Value: "https://www.example.org/keys/security.asc"},
		{Name: "Canonical", Value: "https://www.example.org/.well-known/security.txt"},
	}}
}

func TestNewData(t *testing.T) {
	d := NewData(sampleDoc(), true, genTime)
	if d.Domain != "www.example.org" || d.KeyFile != "keys/security.asc" || d.Expires != "2027-01-01" {
		t.Errorf("unexpected data %+v", d)
	}
}

func TestNewDataSanitisesHostileInput(t *testing.T) {
	doc := &securitytxt.Document{Fields: []securitytxt.Field{
		{Name: "Canonical", Value: "https://evil.example;\n  root /etc;/x"},
		{Name: "Encryption", Value: "https://example.com/../../etc/passwd"},
	}}
	d := NewData(doc, false, genTime)
	if d.Domain != "example.com" {
		t.Errorf("hostile domain accepted: %q", d.Domain)
	}
	if strings.Contains(d.KeyFile, "..") {
		t.Errorf("path traversal accepted: %q", d.KeyFile)
	}
}

func TestGuidesRenderAllServers(t *testing.T) {
	guides, err := Guides(NewData(sampleDoc(), true, genTime))
	if err != nil {
		t.Fatal(err)
	}
	if len(guides) != len(guideDefs) {
		t.Fatalf("got %d guides", len(guides))
	}
	for _, g := range guides {
		if !strings.Contains(g.Content, "www.example.org") && g.ID != "express" {
			t.Errorf("%s: domain not rendered", g.ID)
		}
		if !strings.Contains(strings.ToLower(g.Content), "text/plain; charset=utf-8") && g.ID != "apache" {
			t.Errorf("%s: content type missing", g.ID)
		}
		if strings.Contains(g.Content, "<no value>") {
			t.Errorf("%s: unresolved template value", g.ID)
		}
	}
}

func TestIntegrationLanguages(t *testing.T) {
	d := NewData(sampleDoc(), true, genTime)
	en, err := Integration(d, "en")
	if err != nil || !strings.Contains(en, "Publishing security.txt for www.example.org") {
		t.Errorf("english guide: %v\n%s", err, en)
	}
	de, err := Integration(d, "de")
	if err != nil || !strings.Contains(de, "veröffentlichen") || !strings.Contains(de, "gpg --verify") {
		t.Errorf("german guide: %v\n%s", err, de)
	}
}

func TestWriteZip(t *testing.T) {
	var buf bytes.Buffer
	err := WriteZip(&buf, Bundle{
		SecurityTxt: []byte("Contact: mailto:security@example.org\n"),
		PublicKey:   []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n"),
		Document:    sampleDoc(),
		Signed:      true,
		Now:         genTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		files[f.Name] = string(data)
	}
	for _, want := range []string{
		".well-known/security.txt", "keys/security.asc", "INTEGRATION.md", "INTEGRATION.de.md",
		"server-configs/nginx.conf", "server-configs/web.config", "server-configs/Caddyfile",
	} {
		if _, ok := files[want]; !ok {
			t.Errorf("zip lacks %s (has %v)", want, keys(files))
		}
	}
	if !strings.Contains(files["server-configs/nginx.conf"], "location = /keys/security.asc") {
		t.Error("nginx config lacks the key location")
	}
}

func TestWriteZipRejectsPrivateKey(t *testing.T) {
	err := WriteZip(io.Discard, Bundle{
		SecurityTxt: []byte("x"),
		PublicKey:   []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
	})
	if !errors.Is(err, ErrPrivateKeyInBundle) {
		t.Errorf("err = %v", err)
	}
}

func TestWriteZipRequiresContent(t *testing.T) {
	if err := WriteZip(io.Discard, Bundle{}); err == nil {
		t.Error("empty bundle accepted")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
