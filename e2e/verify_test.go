// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"strings"
	"testing"
)

// signedSetup creates a key, signs the default document and returns the
// signed text and the public key.
func signedSetup(t *testing.T) (*Page, string, string) {
	t.Helper()
	p := open(t, Options{})
	p.createKey()
	p.signDoc()
	p.press(".key-card", "Copy")
	pub := p.clipboard()
	return p, p.lastSigned(), pub
}

// lastSigned returns the exact signed text by copying it from the result.
func (p *Page) lastSigned() string {
	p.t.Helper()
	p.goTo("sign")
	p.press(".sign-result", "Copy")
	return p.clipboard()
}

func TestVerifyValidAndTampered(t *testing.T) {
	p, signed, pub := signedSetup(t)
	p.goTo("verify")
	p.wait(`document.querySelector("#verify-text").value.includes("BEGIN PGP SIGNED")`, "prefilled text")
	p.wait(`document.querySelector("#verify-key").value.includes("PUBLIC KEY")`, "prefilled key")
	p.press("#view-verify", "Verify signature")
	p.wait(`document.querySelector(".verify-result").innerText.includes("Signature valid")`, "valid")
	result := p.text(".verify-result")
	for _, want := range []string{"Signer", "Fingerprint", "SHA512", "No issues"} {
		if !strings.Contains(result, want) {
			t.Errorf("result lacks %q: %s", want, result)
		}
	}
	p.press(".verify-result", "Show verified content")
	if !strings.Contains(p.text(".verify-result"), "Contact:") {
		t.Error("verified content not shown")
	}

	// A modified file must fail.
	p.set("#verify-text", strings.Replace(signed, "security@example.com", "attacker@example.com", 1))
	p.press("#view-verify", "Verify signature")
	p.wait(`document.querySelector(".verify-result").innerText.includes("Signature invalid")`, "invalid")

	// The shortcut buttons restore the last signed file and key.
	p.set("#verify-text", "")
	p.set("#verify-key", "")
	p.press("#view-verify", "Use last signed file")
	p.press("#view-verify", "Use current key")
	if p.str(`document.querySelector("#verify-text").value`) != signed {
		t.Error("use last signed file did not insert the signed file")
	}
	if !strings.Contains(p.str(`document.querySelector("#verify-key").value`), strings.TrimSpace(pub)[:60]) {
		t.Error("use current key did not insert the public key")
	}

	// Load file buttons.
	p.set("#verify-text", "")
	p.pickFile("security.txt", signed)
	p.realClick("#view-verify .verify-inputs > :first-child", "Load file")
	p.wait(`document.querySelector("#verify-text").value.includes("BEGIN PGP SIGNED")`, "text file loaded")
	p.set("#verify-key", "")
	p.pickFile("key.asc", pub)
	p.realClick("#view-verify .verify-inputs > :last-child", "Load file")
	p.wait(`document.querySelector("#verify-key").value.includes("PUBLIC KEY")`, "key file loaded")
	p.press("#view-verify", "Verify signature")
	p.wait(`document.querySelector(".verify-result").innerText.includes("Signature valid")`, "valid again")

	// Open the verified content in the editor.
	p.press(".verify-result", "Open in editor")
	p.wait(`!document.querySelector("#view-editor").hidden`, "editor view")
	p.waitDoc("security@example.com")
}

func TestVerifyEmptyInputs(t *testing.T) {
	p := open(t, Options{})
	p.goTo("verify")
	p.press("#view-verify", "Verify signature")
	p.expectToast("signed")
	p.set("#verify-text", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: x\n")
	p.press("#view-verify", "Verify signature")
	p.expectToast("public key")
	p.set("#verify-key", "not a key")
	p.press("#view-verify", "Verify signature")
	p.wait(`!!document.querySelector(".verify-result .callout.error")`, "error callout")
}
