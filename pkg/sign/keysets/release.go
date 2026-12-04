// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !testkeys

package keysets

import (
	"embed"
	"io/fs"
)

// The ceremony adds an explicit embed directive here when it installs both public files.
// Before provisioning, the zero-value filesystem contains no keys or placeholders.
//
//go:embed feed-root.json feed.dsse.json
var releaseFiles embed.FS

// TestKeys reports whether this build embeds the test key set.
const TestKeys = false

// FeedRoot returns the owner's public root key set, or empty before provisioning.
func FeedRoot() string { return releaseText(releaseFiles, "feed-root.json") }

// FeedKeySet returns the owner's certified feed key set, or empty before provisioning.
func FeedKeySet() string { return releaseText(releaseFiles, "feed.dsse.json") }

func releaseText(files fs.FS, name string) string {
	root, re := fs.ReadFile(files, "feed-root.json")
	cert, ce := fs.ReadFile(files, "feed.dsse.json")
	if re != nil && ce != nil {
		return ""
	}
	data := root
	if name == "feed.dsse.json" {
		data = cert
	}
	// An incomplete or empty pair is invalid, never the unprovisioned fallback.
	if len(data) == 0 {
		return "{}"
	}
	return string(data)
}
