// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestPublishUnsigned(t *testing.T) {
	p := open(t, Options{})
	p.goTo("publish")
	if !strings.Contains(p.text(".publish-location-url"), "https://example.com/.well-known/security.txt") {
		t.Errorf("location: %s", p.text(".publish-location-url"))
	}
	p.press("#view-publish", "Copy")
	if p.clipboard() != "https://example.com/.well-known/security.txt" {
		t.Errorf("copied location: %q", p.clipboard())
	}
	if !p.bool(`[...document.querySelectorAll("#view-publish button")].find(b => b.textContent.includes("Download public key")).disabled`) {
		t.Error("public key download enabled without a key")
	}
	p.press("#view-publish", "Download security.txt")
	if f := p.download("security.txt"); !strings.Contains(f, "Contact:") || strings.Contains(f, "BEGIN PGP") {
		t.Errorf("unsigned download: %.100s", f)
	}
	p.press("#view-publish", "Go to signing")
	p.wait(`!document.querySelector("#view-sign").hidden`, "sign view")
}

func TestPublishSigned(t *testing.T) {
	p, signed, _ := signedSetup(t)
	p.goTo("publish")
	if !strings.Contains(p.text("#view-publish"), "Signed and up to date") {
		t.Error("signed state not shown")
	}
	p.press("#view-publish", "Download signed security.txt")
	if f := p.download("security.txt"); f != signed {
		t.Errorf("signed download differs from the signed file")
	}
	p.press("#view-publish", "Download public key")
	if k := p.downloadAny(".asc"); !strings.Contains(k, "PUBLIC KEY") {
		t.Errorf("public key download: %.80s", k)
	}

	p.press("#view-publish", "Download ZIP bundle")
	data := p.downloadAny(".zip")
	zr, err := zip.NewReader(bytes.NewReader([]byte(data)), int64(len(data)))
	if err != nil {
		t.Fatalf("bundle is not a ZIP archive: %v", err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{".well-known/security.txt", "INTEGRATION.md"} {
		found := false
		for n := range names {
			found = found || strings.HasSuffix(n, want)
		}
		if !found {
			t.Errorf("bundle lacks %s; has %v", want, names)
		}
	}
}

func TestPublishServerGuides(t *testing.T) {
	p := open(t, Options{})
	p.goTo("publish")
	for _, tab := range []string{"nginx", "Apache httpd", "Microsoft IIS", "Caddy", "lighttpd", "HAProxy", "Node.js / Express", "Static hosting"} {
		p.press("#view-publish .publish-tabs", tab)
		code := p.str(`document.querySelector("#view-publish .publish-code pre").textContent`)
		if !strings.Contains(code, "security.txt") {
			t.Errorf("%s: configuration lacks security.txt", tab)
		}
		p.press("#view-publish .publish-code", "Copy")
		if p.clipboard() != code {
			t.Errorf("%s: copy differs from the shown configuration", tab)
		}
		file := p.str(`document.querySelector("#view-publish .codeblock-bar span span").textContent`)
		p.press("#view-publish .publish-code", "Download")
		if got := p.download(file); got != code {
			t.Errorf("%s: downloaded %s differs from the shown configuration", tab, file)
		}
	}
	p.press("#view-publish .publish-checklist", "Test the deployment")
	p.wait(`!document.querySelector("#view-online").hidden`, "online view")
}
