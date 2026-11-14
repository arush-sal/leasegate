//go:build embedded_ui

// Package webui exposes the embedded SPA, or nothing in headless builds.
package webui

import (
	"embed"
	"io/fs"
)

// Mode names the UI packaging variant compiled into this binary.
const Mode = "embedded"

// Staged by scripts/stage-web-embed.sh; generated, never committed.
//
//go:embed all:dist
var assets embed.FS

// FS returns the staged Vite build rooted at its index.html.
func FS() (fs.FS, bool) {
	sub, err := fs.Sub(assets, "dist")
	if err != nil {
		return nil, false
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil, false
	}
	return sub, true
}
