<img src="assets/icon.png" alt="" width="72" align="right">

# security.txt Studio

[![CI](https://github.com/sematicon/security-txt-editor/actions/workflows/ci.yml/badge.svg)](https://github.com/sematicon/security-txt-editor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sematicon/security-txt-editor)](https://github.com/sematicon/security-txt-editor/releases/latest)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/sematicon/security-txt-editor)](go.mod)

Create, sign, verify and check [security.txt](https://www.rfc-editor.org/rfc/rfc9116)
files (RFC 9116). The editor runs locally as a single binary for Windows,
macOS, Linux and BSD and opens its user interface in the browser.

- **Edit**: every field of RFC 9116 and the CSAF extension, live
  validation with references to the RFC, templates, undo/redo, comments.
- **Assist**: a step-by-step assistant, a welcome tour and a built-in
  handbook in English and German for users without a technical background.
- **Sign**: generate an OpenPGP key (Ed25519 or RSA 4096) or use an
  existing one, and produce a cleartext signature with SHA-512.
- **Verify**: check a signed file against a public key.
- **Check online**: test a deployed file over HTTPS, including content
  type, location, redirects, expiry, Canonical, signature and the
  availability of the key, CSAF provider metadata and all linked pages.
  Custom URLs and staging servers are supported.
- **Publish**: download the file, the public key or a bundle with
  configuration snippets for nginx, Apache, IIS, Caddy, lighttpd, HAProxy,
  Node.js and static hosting.

Private keys and passphrases never leave your machine. See [SECURITY.md](SECURITY.md)
for the security model.

![security.txt Studio: editor with live RFC 9116 preview](assets/screenshot-editor.png)

<table>
  <tr>
    <td width="33%"><img src="assets/screenshot-sign.png" alt="Signing with an OpenPGP key"></td>
    <td width="33%"><img src="assets/screenshot-verify.png" alt="Verifying a signed security.txt"></td>
    <td width="33%"><img src="assets/screenshot-publish.png" alt="Publishing with web server guides"></td>
  </tr>
  <tr>
    <td align="center">Sign</td>
    <td align="center">Verify</td>
    <td align="center">Publish</td>
  </tr>
</table>

## Installation

Download version 1.0.0 for your platform, or pick another build from the
[latest release](https://github.com/sematicon/security-txt-editor/releases/latest):

| System | Download |
| --- | --- |
| Windows (64-bit), signed | [`security-txt-editor_1.0.0_windows_amd64_signed.zip`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_windows_amd64_signed.zip) |
| Windows on ARM, signed | [`security-txt-editor_1.0.0_windows_arm64_signed.zip`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_windows_arm64_signed.zip) |
| Windows (32-bit), signed | [`security-txt-editor_1.0.0_windows_386_signed.zip`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_windows_386_signed.zip) |
| macOS (Apple silicon) | [`security-txt-editor_1.0.0_darwin_arm64.tar.gz`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_darwin_arm64.tar.gz) |
| macOS (Intel) | [`security-txt-editor_1.0.0_darwin_amd64.tar.gz`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_darwin_amd64.tar.gz) |
| Linux (64-bit) | [`security-txt-editor_1.0.0_linux_amd64.tar.gz`](https://github.com/sematicon/security-txt-editor/releases/download/v1.0.0/security-txt-editor_1.0.0_linux_amd64.tar.gz) |

The Windows downloads contain an executable signed with sematicon AG's
Authenticode certificate (see [Verifying a download](#verifying-a-download)).

Builds for other platforms (32-bit ARM, RISC-V, BSD and more) are attached as
well. Extract the archive and run `security-txt-editor` (Windows:
`security-txt-editor.exe`). Alternatively, with Go installed:

```sh
go install github.com/sematicon/security-txt-editor/cmd/security-txt-editor@latest
```

### Verifying a download

The release archives are built automatically by
[GitHub Actions](.github/workflows/release.yml) from the tagged source.

**Windows:** the `*_signed.zip` archives contain an executable signed with
sematicon AG's Extended Validation (EV) code signing
certificate
(Authenticode, timestamped). Check it in the file properties under
*Digital Signatures*, or in PowerShell:

```powershell
Get-AuthenticodeSignature .\security-txt-editor.exe | Format-List Status, SignerCertificate
```

The status must be `Valid`, and the signer's subject must start with
`CN=sematicon AG`. The archives
without `_signed` contain the same program unsigned; they exist so that
anyone can reproduce the release byte for byte (see
[Reproducing a release](#reproducing-a-release)).

**macOS and Linux** binaries are not code-signed. Every archive, on every
platform, can be checked in two ways:

1. **Checksum**: compare against `security-txt-editor_<version>_checksums.txt`:

   ```sh
   sha256sum --ignore-missing -c security-txt-editor_<version>_checksums.txt
   ```

   On Windows: `Get-FileHash .\security-txt-editor_<version>_windows_amd64.zip`
   and compare the value with the checksums file.

2. **Build provenance** (releases built by the release workflow): every
   archive except the `_signed` ones carries a signed attestation that the
   release workflow of this repository built it from the tagged commit. With the [GitHub CLI](https://cli.github.com):

   ```sh
   gh attestation verify security-txt-editor_<version>_linux_amd64.tar.gz \
     --repo sematicon/security-txt-editor
   ```

The builds are reproducible: building the same tag as described in
[Reproducing a release](#reproducing-a-release) produces byte-identical archives.

macOS shows a warning on first launch because the binary is not notarized by Apple,
and so does Windows for the unsigned archives:

- **Windows** (SmartScreen, "Windows protected your PC"): prefer the
  `_signed.zip` archive; for the unsigned one choose *More info* →
  *Run anyway*.
- **macOS** (Gatekeeper, "cannot be opened because the developer cannot be
  verified"): remove the quarantine attribute once, then run it normally:

  ```sh
  xattr -d com.apple.quarantine security-txt-editor
  ```

- **Linux**: no warning; make sure the file is executable (`chmod +x`).

If you prefer not to run a downloaded binary at all,
[build it yourself](#building).

## Usage

Run the binary without arguments. The editor opens in your default browser.

```sh
security-txt-editor
```

The command-line interface provides the core functions for scripts and CI
pipelines:

```sh
security-txt-editor validate security.txt
security-txt-editor keygen --name "Example Security Team" --email security@example.com --out-dir keys
security-txt-editor sign --key keys/private.asc --out security.signed.txt security.txt
security-txt-editor verify --key keys/public.asc security.signed.txt
security-txt-editor check example.com
security-txt-editor check https://staging.example.com/custom/security.txt
security-txt-editor export --key keys/public.asc --out bundle.zip security.signed.txt
```

Run `security-txt-editor <command> -h` for all flags. The passphrase is taken from the `SECURITY_TXT_PASSPHRASE` environment
variable if set; otherwise it is prompted for on the terminal or read from
standard input.

## Building

### Requirements

- [Go](https://go.dev/dl/) 1.26 or newer. No C compiler, no
  Node.js, no MinGW: the web interface is plain HTML, CSS and JavaScript
  embedded in the binary.
- Git, to fetch the source.
- For the browser tests (`make e2e`) only: Google Chrome or Microsoft Edge.

### Build for your machine

```sh
git clone https://github.com/sematicon/security-txt-editor.git
cd security-txt-editor
make build                      # Windows: make.bat build
./bin/security-txt-editor       # Windows: bin\security-txt-editor.exe
```

`make` is only a thin wrapper: all tasks are implemented in Go
([tools/make](tools/make)), so `go run ./tools/make build` works the same on
every system, with or without `make`. On Windows, `make.bat` works from
`cmd.exe` and PowerShell.

A plain `go build ./cmd/security-txt-editor` works too, but the Windows
binary then lacks its icon and file properties (company, product, version),
which `make build` compiles in.

### All tasks

| Task | Purpose |
| --- | --- |
| `make test` | gofmt check, `go vet`, SPDX header check, all tests, 100% coverage gate |
| `make e2e` | every view, button, menu and dialog in headless Chrome or Edge |
| `make build` | `bin/security-txt-editor` for this machine |
| `make prod` | `make test`, then release archives for all platforms into `dist/` |
| `make release` | release archives without running the tests |
| `make sign` | maintainers: Authenticode-sign the Windows archives with the code signing token (see [CONTRIBUTING.md](CONTRIBUTING.md#releasing)) |
| `make cover` | `coverage.html` |
| `make help` | list all tasks |

Variables: `VERSION=v1.2.3` (embedded version, default from `git describe`),
`TARGETS=linux/amd64,windows/arm64` (subset of platforms, `all` for every
platform Go supports), `E2E_BROWSER=/path/to/chrome`.

### Reproducing a release

Release builds use `CGO_ENABLED=0`, `-trimpath` and a fixed archive
timestamp (`SOURCE_DATE_EPOCH`, stated in the release notes). To rebuild a
release yourself and compare it with the published checksums:

```sh
git checkout v1.0.0
export SOURCE_DATE_EPOCH=1796947200   # from the release notes
VERSION=v1.0.0 make release
cat dist/security-txt-editor_1.0.0_checksums.txt
```

Use the Go version named in `go.mod` (`toolchain` line): a different
compiler produces different bytes. The unsigned archives must match the
published checksums exactly.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup with Visual
Studio Code.

## Project layout

| Path | Contents |
| --- | --- |
| `cmd/security-txt-editor` | command line interface and entry point |
| `internal/securitytxt` | RFC 9116 parser, renderer and validator |
| `internal/pgpsign` | OpenPGP key handling, signing and verification |
| `internal/online` | online check and link availability checks |
| `internal/export` | web server guides and ZIP bundle |
| `internal/server` | local HTTP API and static file server |
| `web/static` | user interface (HTML, CSS, JavaScript modules, translations) |
| `tools/make` | cross-platform build tasks |

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
and the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 sematicon AG.

security.txt Studio is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License version 2 as published
by the Free Software Foundation (GPL-2.0-only). See [LICENSE](LICENSE).

The sematicon name and logo (`web/static/brand`, `assets/icon.png`) are trademarks of
sematicon AG and are not licensed under the GPL. The bundled Manrope font is
licensed under the SIL Open Font License 1.1 (`web/static/fonts/OFL.txt`).
