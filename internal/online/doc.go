// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package online checks a deployed security.txt: it fetches the file from a
// running web server and evaluates both the HTTP delivery (TLS, status,
// Content-Type, redirects, location) and the content (RFC 9116 validation,
// expiry, Canonical consistency and the OpenPGP signature).
//
// Security considerations:
//   - Response bodies are size-limited and requests have strict timeouts.
//   - Only GET requests are issued; no cookies or credentials are sent.
//   - The target URL is chosen by the user and may point to a private
//     address (e.g. a staging server on localhost). URLs found inside a
//     fetched file (the Encryption key, linked resources) are
//     attacker-controlled, so they are requested only from public IP addresses,
//     which prevents server-side request forgery against the user's
//     network.
package online
