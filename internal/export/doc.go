// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package export turns a finished security.txt into deployable artifacts:
// ready-to-use web server configuration snippets and a ZIP bundle that also
// contains the public key and a bilingual (English/German) integration
// guide.
//
// All templates are embedded with go:embed and rendered with text/template.
// Values interpolated into configuration files (domain, key file name) are
// strictly sanitized first, so a crafted Canonical URI can never inject
// directives into an nginx/Apache/IIS configuration.
package export
