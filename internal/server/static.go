// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// contentTypes maps file extensions to MIME types. The table is explicit
// because mime.TypeByExtension consults the Windows registry, where ".js"
// is sometimes registered as "text/plain", which together with nosniff
// would stop the UI from loading.
var contentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".woff2":       "font/woff2",
	".txt":         "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json",
}

// staticHandler serves the embedded UI. Unknown paths fall back to a 404;
// directory listings are never produced.
func staticHandler(files fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		ct, ok := contentTypes[path.Ext(name)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ct)
		if name == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(data) //nolint:gosec // G705: embedded UI files served with a fixed Content-Type and nosniff
	})
}
