package ui

import (
	"embed"
	"io/fs"
)

//go:embed assets/*
var rawAssets embed.FS

// Assets returns the embedded static UI filesystem rooted at assets/.
func Assets() (fs.FS, error) {
	return fs.Sub(rawAssets, "assets")
}
