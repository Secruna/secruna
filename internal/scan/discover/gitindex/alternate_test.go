// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestLoadFileSplitIndex(t *testing.T) {
	for _, format := range formats {
		t.Run(string(format), func(t *testing.T) {
			fx := splitFixture{
				format: format, version: 2,
				shared: []synthEntry{{path: ".mcp.json"}},
			}
			repo := fx.repo(t)
			want := Load(t.Context(), repo)
			alternate := filepath.Join(t.TempDir(), "alternate index")
			if err := os.Rename(filepath.Join(repo, ".git", "index"), alternate); err != nil {
				t.Fatal(err)
			}
			got := LoadFile(t.Context(), repo, alternate)
			if want.State != StateRead || got.Tracked(".mcp.json") != TrackedTrue {
				t.Fatal("alternate split index did not use the repository's shared index")
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("alternate index (-want +got): %s", diff)
			}
		})
	}
}

func TestLoadFileRefusesInvalidIndex(t *testing.T) {
	files, err := Synthesize(Spec{Tracked: []string{".mcp.json"}})
	if err != nil {
		t.Fatal(err)
	}
	repo := writeRepo(t, files)
	for _, name := range []string{"missing", "checksum", "oversized"} {
		t.Run(name, func(t *testing.T) {
			alternate := filepath.Join(t.TempDir(), "index")
			switch name {
			case "missing":
			case "checksum":
				data := append([]byte(nil), files.Index...)
				data[len(data)-1] ^= 1
				mustWrite(t, alternate, string(data))
			case "oversized":
				mustWrite(t, alternate, "")
				if err := os.Truncate(alternate, MaxIndexBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			got := LoadFile(t.Context(), repo, alternate)
			wantCode := CodeUnreadable
			if name == "oversized" {
				wantCode = CodeUnsupported
			}
			if got.State != StateUnreadable || got.Code != wantCode || got.Tracked(".mcp.json") != TrackedUnknown {
				t.Fatalf("invalid alternate index fell back to the default: %+v", got)
			}
		})
	}
}
