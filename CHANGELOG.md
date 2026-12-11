# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-11

First public release.

### Added

- Graphical editor for RFC 9116 security.txt files with live validation,
  templates, undo/redo and drag and drop.
- Step-by-step assistant, welcome tour and built-in handbook (English and
  German).
- OpenPGP key generation (Ed25519, RSA 4096) and cleartext signing with
  SHA-512; verification of signed files.
- Online check of deployed files, including whether the Encryption key, CSAF
  provider metadata and all linked pages are reachable.
- Opening existing files from disk or from a web server.
- Export bundle with configuration snippets for nginx, Apache, IIS, Caddy,
  lighttpd, HAProxy, Node.js and static hosting.
- Command line interface: `validate`, `keygen`, `sign`, `verify`, `check`,
  `export`.
- About dialog with license, warranty disclaimer, third-party components and
  the full GPL text.
- Release archives for 23 platforms with reproducible builds and a checksums
  file; Windows executables carry version information and an icon.
- Authenticode-signed Windows archives (`*_signed.zip`) next to the
  reproducible unsigned ones; build provenance attestations for all
  archives.

[Unreleased]: https://github.com/sematicon/security-txt-editor/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sematicon/security-txt-editor/releases/tag/v1.0.0
