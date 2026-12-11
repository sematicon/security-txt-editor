// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package export

import (
	"bytes"
	"embed"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/sematicon/security-txt-editor/internal/securitytxt"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// templates holds all parsed templates, keyed by file name.
var templates = template.Must(template.New("").ParseFS(templateFS, "templates/*.tmpl"))

// Guide describes one web server integration.
type Guide struct {
	// ID is a stable identifier used by the UI for translations and tabs.
	ID string `json:"id"`
	// Title is the product name, e.g. "nginx".
	Title string `json:"title"`
	// Filename is the name used inside the ZIP bundle's server-configs/.
	Filename string `json:"filename"`
	// Language is a syntax highlighting hint (nginx, apache, xml, ...).
	Language string `json:"language"`
	// Content is the rendered snippet.
	Content string `json:"content"`
}

// guideDefs lists the supported servers in display order.
var guideDefs = []struct{ id, title, tmpl, file, lang string }{
	{"nginx", "nginx", "nginx.conf.tmpl", "nginx.conf", "nginx"},
	{"apache", "Apache httpd", "apache.conf.tmpl", "apache.conf", "apache"},
	{"iis", "Microsoft IIS", "iis-web.config.tmpl", "web.config", "xml"},
	{"caddy", "Caddy", "Caddyfile.tmpl", "Caddyfile", "caddy"},
	{"lighttpd", "lighttpd", "lighttpd.conf.tmpl", "lighttpd.conf", "lighttpd"},
	{"haproxy", "HAProxy", "haproxy.cfg.tmpl", "haproxy.cfg", "haproxy"},
	{"express", "Node.js / Express", "express.js.tmpl", "express.js", "javascript"},
	{"static", "Static hosting", "static-hosting.md.tmpl", "static-hosting.md", "markdown"},
}

// Data is the input for all templates.
type Data struct {
	Domain         string // sanitized host name, e.g. "www.example.com"
	Webroot        string // Unix document root
	WebrootWindows string // Windows (IIS) document root
	KeyFile        string // sanitized relative path of the public key, or ""
	Signed         bool
	Expires        string // YYYY-MM-DD or ""
	Generated      string // YYYY-MM-DD
}

// hostRE accepts DNS host names and IPv4 literals, optionally with a port.
var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$`)

// keyPathRE accepts a conservative relative URL path for the key file.
var keyPathRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)

// NewData derives template data from a document. The domain is taken from
// the first valid https Canonical URI, then from any other https field
// value; "example.com" is used as a last resort. The key file is derived
// from an https Encryption URI on the same host.
func NewData(doc *securitytxt.Document, signed bool, now time.Time) Data {
	d := Data{
		Domain:         "example.com",
		Webroot:        "/var/www/html",
		WebrootWindows: `C:\inetpub\wwwroot`,
		Signed:         signed,
		Generated:      now.UTC().Format(time.DateOnly),
	}
	if host := firstHost(doc.Values(securitytxt.FieldCanonical)); host != "" {
		d.Domain = host
	} else if host := firstHostOfAll(doc); host != "" {
		d.Domain = host
	}
	for _, enc := range doc.Values(securitytxt.FieldEncryption) {
		u, err := url.Parse(enc)
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, d.Domain) {
			continue
		}
		p := strings.TrimPrefix(path.Clean("/"+u.Path), "/")
		if keyPathRE.MatchString(p) && !strings.Contains(p, "..") {
			d.KeyFile = p
			break
		}
	}
	if t, ok := securitytxt.ExpiresAt(doc); ok {
		d.Expires = t.UTC().Format(time.DateOnly)
	}
	return d
}

// firstHost returns the host of the first https URI in values that passes
// the strict host name check.
func firstHost(values []string) string {
	for _, v := range values {
		u, err := url.Parse(strings.TrimSpace(v))
		if err == nil && u.Scheme == "https" && hostRE.MatchString(u.Host) {
			return strings.ToLower(u.Host)
		}
	}
	return ""
}

// firstHostOfAll applies firstHost to the values of all fields.
func firstHostOfAll(doc *securitytxt.Document) string {
	vals := make([]string, 0, len(doc.Fields))
	for _, f := range doc.Fields {
		vals = append(vals, f.Value)
	}
	return firstHost(vals)
}

// Guides renders all integration snippets for d.
func Guides(d Data) ([]Guide, error) {
	out := make([]Guide, 0, len(guideDefs))
	for _, g := range guideDefs {
		content, err := render(g.tmpl, d)
		if err != nil {
			return nil, err
		}
		out = append(out, Guide{ID: g.id, Title: g.title, Filename: g.file, Language: g.lang, Content: content})
	}
	return out, nil
}

// Integration renders the README for lang ("de" or anything else → "en").
func Integration(d Data, lang string) (string, error) {
	if lang == "de" {
		return render("INTEGRATION.de.md.tmpl", d)
	}
	return render("INTEGRATION.en.md.tmpl", d)
}

// render executes the named template.
func render(name string, d Data) (string, error) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, d); err != nil {
		return "", fmt.Errorf("render %s: %w", name, err)
	}
	return buf.String(), nil
}
