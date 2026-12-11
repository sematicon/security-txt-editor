// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package e2e

import (
	"strings"
	"testing"
)

const passphrase = "correct horse battery staple 42"

// createKey generates an Ed25519 key in the sign view.
func (p *Page) createKey() {
	p.t.Helper()
	p.goTo("sign")
	p.set("#sk-pass", passphrase)
	p.set("#sk-pass2", passphrase)
	p.press("#view-sign", "Generate key")
	p.wait(`!!document.querySelector(".key-card")`, "key card")
}

// signDoc signs the current document with the loaded key.
func (p *Page) signDoc() string {
	p.t.Helper()
	p.goTo("sign")
	p.set("#sign-pass", passphrase)
	p.click(".sign-btn")
	p.wait(`document.querySelector("#view-sign").innerText.includes("BEGIN PGP SIGNATURE")`, "signature")
	return p.str(`document.querySelector(".sign-result .code-lines").innerText`)
}

func TestSignCreateKeyAndSign(t *testing.T) {
	p := open(t, Options{})
	p.goTo("sign")
	if !p.bool(`document.querySelector(".sign-btn").disabled`) {
		t.Error("sign button enabled without a key")
	}

	// Validation of the passphrase fields.
	p.set("#sk-pass", "short")
	p.set("#sk-pass2", "short")
	p.press("#view-sign", "Generate key")
	p.wait(`[...document.querySelectorAll("#view-sign .form-error")].some(e => !e.hidden && e.textContent.trim())`, "short passphrase error")
	if p.bool(`!!document.querySelector(".key-card")`) {
		t.Fatal("a key was generated with a too short passphrase")
	}
	p.set("#sk-pass", passphrase)
	p.set("#sk-pass2", passphrase+"x")
	p.press("#view-sign", "Generate key")
	p.wait(`document.querySelector("#view-sign").innerText.includes("do not match")`, "mismatch error")

	// Show / hide passphrase.
	p.click(`#sk-pass + .icon-btn`)
	if p.str(`document.querySelector("#sk-pass").type`) != "text" {
		t.Error("show passphrase did not reveal the text")
	}
	p.click(`#sk-pass + .icon-btn`)

	p.press("#view-sign .algo-cards", "RSA 4096")
	p.press("#view-sign .algo-cards", "Ed25519")
	p.set("#sk-validity", "365")
	p.createKey()
	card := p.text(".key-card")
	// One year validity: the key expires next year.
	nextYear := p.str(`new Date().getUTCFullYear() + 1`)
	for _, want := range []string{"Ed25519", "Can sign", "Passphrase protected", "Expires", nextYear} {
		if !strings.Contains(card, want) {
			t.Errorf("key card lacks %q: %s", want, card)
		}
	}

	// Key card actions.
	p.press(".key-card", "Public key")
	if pub := p.downloadAny(".asc"); !strings.Contains(pub, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Errorf("public key download: %.80s", pub)
	}
	p.press(".key-card", "Copy")
	if !strings.Contains(p.clipboard(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Error("public key not copied")
	}
	p.press(".key-card", "Private key")
	if priv := p.downloadAny(".asc"); !strings.Contains(priv, "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Errorf("private key download: %.80s", priv)
	}

	// Wrong passphrase is rejected, the right one signs.
	p.set("#sign-pass", "wrong passphrase!!")
	p.click(".sign-btn")
	p.wait(`document.querySelector("#view-sign").innerText.includes("Wrong passphrase")`, "wrong passphrase error")
	signed := p.signDoc()
	if !strings.Contains(p.text(".sign-result"), "Signed & verified") || !strings.Contains(signed, "Hash: SHA512") {
		t.Errorf("signed output: %.300s", signed)
	}
	if p.str(`document.querySelector("#sign-pass").value`) != "" {
		t.Error("passphrase not cleared after signing")
	}

	p.press(".sign-result", "Copy")
	if !strings.Contains(p.clipboard(), "BEGIN PGP SIGNED MESSAGE") {
		t.Error("signed file not copied")
	}
	p.press(".sign-result", "Download security.txt")
	if f := p.download("security.txt"); !strings.Contains(f, "BEGIN PGP SIGNATURE") {
		t.Errorf("signed download: %.80s", f)
	}

	// Editing after signing marks the signature as outdated.
	p.goTo("editor")
	p.setCard("Policy", 0, "https://example.com/changed-policy")
	p.wait(`document.querySelector("#view-editor").innerText.includes("Changed since signing")`, "stale seal")
	p.goTo("sign")
	p.press("#view-sign", "Sign again")

	p.press(".sign-next", "Verify")
	p.wait(`!document.querySelector("#view-verify").hidden`, "verify view")
	p.goTo("sign")
	p.press(".sign-next", "Continue to publishing")
	p.wait(`!document.querySelector("#view-publish").hidden`, "publish view")
}

func TestSignKeyManagement(t *testing.T) {
	p := open(t, Options{})
	p.createKey()

	// "Use as Encryption field" replaces the existing reference after a
	// confirmation and points to the key's fingerprint.
	p.press(".key-card", "Use as Encryption field")
	p.wait(`!!document.querySelector("dialog.modal[open]")`, "replace dialog")
	p.press("dialog.modal[open]", "Replace")
	p.expectToast("Encryption field updated")
	p.goTo("editor")
	p.waitDoc("Encryption: openpgp4fpr:")

	// Keep the private key, forget it and import it again.
	p.goTo("sign")
	p.press(".key-card", "Private key")
	private := p.downloadAny(".asc")
	p.press(".key-card", "Forget key")
	p.press("dialog.modal[open]", "Cancel")
	if !p.bool(`!!document.querySelector(".key-card")`) {
		t.Fatal("cancel removed the key")
	}
	p.press(".key-card", "Forget key")
	p.press("dialog.modal[open]", "Forget key")
	p.expectToast("Key removed")
	p.wait(`!document.querySelector(".key-card")`, "key removed")

	p.press("#view-sign", "Use existing key")
	p.press("#view-sign", "Use key")
	p.wait(`document.querySelector("#view-sign").innerText.includes("Paste a key")`, "empty import error")
	p.pickFile("team.asc", private)
	p.realClick("#view-sign", "Load file")
	p.wait(`document.querySelector("#sk-import").value.includes("PRIVATE KEY")`, "key file loaded")
	p.press("#view-sign", "Use key")
	p.wait(`document.querySelector(".key-card")?.innerText.includes("Loaded key")`, "imported key")
	p.signDoc()
}

func TestSignRSA(t *testing.T) {
	if testing.Short() {
		t.Skip("RSA 4096 key generation takes several seconds")
	}
	p := open(t, Options{})
	p.goTo("sign")
	p.press("#view-sign .algo-cards", "RSA 4096")
	p.createKey()
	if !strings.Contains(p.text(".key-card"), "RSA") {
		t.Errorf("key card: %s", p.text(".key-card"))
	}
	p.signDoc()
}

func TestSignBlockedByErrors(t *testing.T) {
	p := open(t, Options{})
	p.setCard("Contact", 0, "")
	p.setCard("Contact", 1, "")
	p.createKey()
	p.wait(`document.querySelector(".sign-btn").disabled`, "sign blocked")
	p.press("#view-sign", "Go to editor")
	p.wait(`!document.querySelector("#view-editor").hidden`, "editor view")
}
