// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Package e2e drives the real application in a headless Chrome or Edge and
// exercises every view, button, menu and dialog of the user interface.
//
// It is a separate module so that the browser automation dependencies never
// become part of the product. Run it from the repository root with
//
//	make e2e            (Windows: make.bat e2e)
//
// or directly with "go test ./..." inside this directory. The browser is
// found automatically; set E2E_BROWSER to the path of a Chromium-based
// browser to choose one explicitly.
package e2e
