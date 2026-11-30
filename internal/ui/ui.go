// Package ui holds the web interface: a few static files and two fonts, no build step,
// nothing fetched from anywhere else.
package ui

import "embed"

//go:embed static
var Files embed.FS
