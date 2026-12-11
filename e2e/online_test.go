// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"strings"
	"testing"
)

func TestOnlineCheck(t *testing.T) {
	p, signed, pub := signedSetup(t)
	site.serve("/.well-known/security.txt", signed)
	site.serve("/.well-known/pgp-key.asc", pub)

	p.goTo("online")
	// Suggestions fill the target field.
	p.set("#online-target", "")
	p.press("#view-online", "example.com/.well-known/security.txt")
	if v := p.str(`document.querySelector("#online-target").value`); !strings.Contains(v, "example.com/.well-known/security.txt") {
		t.Errorf("Canonical suggestion filled %q", v)
	}

	p.set("#online-target", "")
	p.press("#view-online", "Check now")
	p.expectToast("Enter a domain")

	// The fixture is a plain-http test server: reachable, signed, but not
	// compliant with the HTTPS requirement.
	p.set("#online-target", site.URL)
	p.press("#view-online", "Check now")
	p.wait(`!!document.querySelector("#view-online .online-raw")`, "report")
	report := p.text("#view-online")
	for _, want := range []string{"HTTP status", "200", "unencrypted (http)", "Signature", "Linked resources"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if !strings.Contains(report, "Problems found") {
		t.Error("plain HTTP not reported as a problem")
	}

	// Verify with a specific public key.
	p.click("#online-fetch-key")
	p.press("#view-online", "Use a specific public key instead")
	p.set("#online-public-key", pub)
	p.press("#view-online", "Check now")
	p.wait(`document.querySelector("#view-online").innerText.includes("Valid OpenPGP signature")`, "signature valid with given key")

	p.press("#view-online .online-raw", "Copy")
	if !strings.Contains(p.clipboard(), "BEGIN PGP SIGNED MESSAGE") {
		t.Error("served file not copied")
	}
	p.press("#view-online .online-raw", "Open in editor")
	p.wait(`!document.querySelector("#view-editor").hidden`, "editor view")
	p.expectToast("Loaded the served file")
}

func TestOnlineUnreachable(t *testing.T) {
	p := open(t, Options{})
	p.goTo("online")
	p.set("#online-target", site.URL+"/nothing/here/security.txt")
	p.press("#view-online", "Check now")
	p.wait(`document.querySelector("#view-online").innerText.includes("Problems found")`, "failure report")
}
