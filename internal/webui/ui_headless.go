//go:build !embedded_ui

// Package webui exposes the embedded SPA, or nothing in headless builds.
package webui

import "io/fs"

// Mode names the UI packaging variant compiled into this binary.
const Mode = "headless"

// FS returns no assets in headless builds; no generated files are required to compile.
func FS() (fs.FS, bool) { return nil, false }
