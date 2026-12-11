# Contributing

Thank you for helping to improve security.txt Studio. By participating you
agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Requirements: [Go](https://go.dev/dl/) (version in `go.mod`) and
[golangci-lint](https://golangci-lint.run/); Chrome or Edge for `make e2e`.

```sh
git clone https://github.com/sematicon/security-txt-editor.git

cd security-txt-editor
make run        # Windows: make.bat run
```

Open the folder in Visual Studio Code and install the recommended
extensions. The launch configurations start the editor under the debugger;
"Editor (debug Go + JavaScript in Edge)" also attaches the JavaScript
debugger. These configurations pass `--static-dir web/static`, so the UI
is served from disk and changes to HTML, CSS and JavaScript only need a browser reload.

## Tasks

| Task | Purpose |
| --- | --- |
| `make test` | gofmt check, `go vet`, SPDX header check, all tests, 100% statement coverage gate |
| `make e2e` | browser tests: every view, button, menu and dialog in headless Chrome or Edge (`E2E_BROWSER` selects the browser) |
| `make build` | build `bin/security-txt-editor` for this machine |
| `make run` | start the editor from source |
| `make prod` | test, then build release archives for all platforms into `dist/` |
| `make sign` | maintainers: sign the Windows archives with the code signing token, see [Releasing](#releasing) |
| `make cover` | write `coverage.html` |

On Windows use `make.bat` with the same task names. All tasks are
implemented in Go (`tools/make`), so they behave identically everywhere.

## Guidelines

- Keep the dependency footprint minimal. New dependencies need a reason.
- Keep files below 600 lines and functions small.
- Every change must keep statement coverage at 100%. Prefer table-driven tests.
- `golangci-lint run` must report no issues.
- User-visible text lives in `web/static/i18n/{en,de}`. Add every string in
  both languages; `go test ./web` checks this.
- The UI never uses `innerHTML` or `eval`. Build DOM nodes with `h()`.
- Commit messages: imperative mood, first line at most 72 characters.

## License of contributions

security.txt Studio is licensed under the GNU General Public License,
version 2 only. By submitting a contribution you agree that it is licensed
under the same terms. Every source file starts with an SPDX header:

```go
// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG
```

Sign off your commits (`git commit -s`) to certify the
[Developer Certificate of Origin](https://developercertificate.org/).

## Releasing

Maintainers only.

1. In `CHANGELOG.md`, move the entries under `[Unreleased]` to a new
   `[1.2.3] - YYYY-MM-DD` section, then tag and push:

   ```sh
   git tag -s v1.2.3 -m "security.txt Studio 1.2.3"
   git push origin v1.2.3
   ```

   The [release workflow](.github/workflows/release.yml) runs all tests,
   builds the reproducible archives for every platform, attests their
   provenance and creates a **draft** release.

2. Sign the Windows executables on a Windows machine with the sematicon
   code signing token plugged in (SafeNet Authentication Client, Windows
   SDK and the [GitHub CLI](https://cli.github.com) installed, and logged in with `gh auth login`):

   ```bat
   set RELEASE=v1.2.3
   make.bat sign
   ```

   This downloads the Windows archives of the draft, signs all executables
   in one go (the token asks for its PIN once), verifies the signatures,
   writes `*_windows_*_signed.zip` next to the unsigned archives and
   uploads them together with the updated checksums file. The unsigned
   archives stay as they are, so the release remains reproducible.

   Optional variables:

   - `SIGN_CERT=<thumbprint>` selects a certificate when several are installed.
   - `SIGN_TIMESTAMP=<url>` selects another RFC 3161 timestamp server
     (default: GlobalSign).
   - `SIGNTOOL=<path>` selects a specific `signtool.exe`.

3. Review the draft on GitHub and publish it.

### Alternative: build the release locally

A release can also be built and signed entirely on the Windows machine with
the token, then uploaded by hand:

```bat
set VERSION=v1.2.3
set SOURCE_DATE_EPOCH=<Unix time of the release date, 00:00 UTC>
make.bat prod
make.bat sign
```

Create the release on GitHub (*Releases* → *Draft a new release*, new tag
`v1.2.3` on publish), upload everything from `dist/` and state the
`SOURCE_DATE_EPOCH` and the Go version in the release notes, so that others
can reproduce the unsigned archives. The release workflow sees that the
release exists and does nothing; such releases have no build provenance
attestation.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for
vulnerabilities.
