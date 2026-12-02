// Package web holds the browser files (no build step).
package web

import "embed"

//go:embed static
var Files embed.FS
