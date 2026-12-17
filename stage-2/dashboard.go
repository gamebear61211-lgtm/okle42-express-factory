package main

import (
	"embed"
	"net/http"
)

//go:embed dashboard
var dashboardFiles embed.FS

var dashboardPaths = map[string]struct{ file, contentType string }{
	"/dashboard":           {"dashboard/index.html", "text/html; charset=utf-8"},
	"/dashboard/style.css": {"dashboard/style.css", "text/css; charset=utf-8"},
	"/dashboard/app.js":    {"dashboard/app.js", "text/javascript; charset=utf-8"},
}

// serveDashboard answers a GET for one of the page's files, and reports whether
// the path is one. The page reads the fleet through the API, as ops.
func serveDashboard(w http.ResponseWriter, path string) bool {
	page, ok := dashboardPaths[path]
	if !ok {
		return false
	}
	body, err := dashboardFiles.ReadFile(page.file)
	if err != nil {
		internalError(w, err)
		return true
	}
	h := w.Header()
	h.Set("Content-Type", page.contentType)
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// The page loads its own files and calls its own service, and nothing else.
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-eval'; style-src 'self'; connect-src 'self'; "+
		"img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Write(body)
	return true
}
