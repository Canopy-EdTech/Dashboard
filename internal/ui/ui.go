// Package ui holds the styles, scripts and images shared by the dashboard and
// the login service.
package ui

import (
	"embed"
	"net/http"
)

//go:embed static
var static embed.FS

// Static serves the files under /static/.
func Static() http.Handler {
	files := http.FileServerFS(static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	})
}
