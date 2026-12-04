// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !testkeys

package keysets

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

// SEC-7 must never receive a non-key placeholder from the release embed.
func TestReleaseEmbeddedFiles(t *testing.T) {
	files, err := fs.ReadDir(releaseFiles, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.IsDir() || (file.Name() != "feed-root.json" && file.Name() != "feed.dsse.json") {
			t.Errorf("unexpected release embed: %s", file.Name())
		}
	}
	if FeedRoot() == "" && FeedKeySet() == "" && len(files) != 0 {
		t.Error("unprovisioned release must embed no files")
	}
}

func TestReleaseMaterial(t *testing.T) {
	for _, tc := range []struct {
		files              fstest.MapFS
		wantRoot, wantFeed string
	}{
		{fstest.MapFS{}, "", ""},
		{fstest.MapFS{"feed-root.json": {Data: []byte("root")}}, "root", "{}"},
		{fstest.MapFS{"feed.dsse.json": {Data: []byte("cert")}}, "{}", "cert"},
		{fstest.MapFS{"feed-root.json": {}, "feed.dsse.json": {}}, "{}", "{}"},
		{fstest.MapFS{"feed-root.json": {Data: []byte("root")}, "feed.dsse.json": {Data: []byte("cert")}}, "root", "cert"},
	} {
		if releaseText(tc.files, "feed-root.json") != tc.wantRoot || releaseText(tc.files, "feed.dsse.json") != tc.wantFeed {
			t.Fatal("incorrect optional release material")
		}
	}
}
