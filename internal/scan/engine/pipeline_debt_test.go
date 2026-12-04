// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
)

// A missing discovery row must fail before a readable or refused candidate
// can turn into a file without the evidence its model producers should emit.
func TestWalkedMissingDiscoveryRow(t *testing.T) {
	for _, unit := range []string{"local/acme", UserUnit} {
		for _, refused := range []string{"", "permission_denied"} {
			t.Run(unit+"/"+refused, func(t *testing.T) {
				file := discover.File{
					Path: "settings.json", Content: []byte(`{}`), Refused: refused,
					Pattern: discover.Pattern{Client: "claude-code", Path: unit + "/settings.json", Format: "json"},
				}
				_, err := withDiscoveryRows([]discover.File{file}, nil)
				if err == nil {
					t.Fatal("missing discovery row silently accepted")
				}
			})
		}
	}
}

// TestResolveErrorClass injects each kind of discover.Resolve failure:
// a PATH that does not exist, is no directory or lies in no git
// work tree is a usage error (exit 2); an I/O or permission failure on a
// valid PATH is an internal error (exit 3, FR-1.10); a cancelled run stays a
// cancellation. No error text carries the PATH.
func TestResolveErrorClass(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cancelled, stop := context.WithCancel(t.Context())
	stop()

	const (
		usage = iota
		internal
		cancelledRun
	)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		path string
		err  error
		want int
	}{
		{"no work tree", t.Context(), dir, discover.ErrNoUnit, usage},
		{"absent", t.Context(), filepath.Join(dir, "absent"), fmt.Errorf("discover: resolve PATH: %w", &fs.PathError{Op: "lstat", Path: dir, Err: syscall.ENOENT}), usage},
		{"not a directory", t.Context(), file, errors.New("discover: PATH is not a directory"), usage},
		{"below a file", t.Context(), filepath.Join(file, "x"), fmt.Errorf("discover: resolve PATH: %w", &fs.PathError{Op: "lstat", Path: file, Err: syscall.ENOTDIR}), usage},
		{"permission on a valid PATH", t.Context(), dir, fmt.Errorf("discover: lstat .git: %w", &fs.PathError{Op: "lstat", Path: dir, Err: fs.ErrPermission}), internal},
		{"I/O failure on a valid PATH", t.Context(), dir, errors.New("discover: .git is neither a directory nor a regular file"), internal},
		{"cancelled", cancelled, dir, context.Canceled, cancelledRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyResolve(tc.ctx, tc.path, tc.err)
			if got == nil {
				t.Fatal("classifyResolve returned nil for a failed resolution (fail open)")
			}

			class := internal
			switch {
			case errors.Is(got, ErrUsage):
				class = usage
			case errors.Is(got, context.Canceled):
				class = cancelledRun
			}

			if class != tc.want {
				t.Errorf("class = %d (%v), want %d", class, got, tc.want)
			}

			if strings.Contains(got.Error(), dir) {
				t.Errorf("error %q carries the PATH", got)
			}
		})
	}
}

// TestBuildKeepsOneFindingPerHitInInputOrder pins the contract of Build that
// runRule relies on when it pairs built[i] with ev.Hits[i]:
// one finding per raw hit, in input order, with no dedupe and no sorting,
// even when two hits have the same identity or arrive out of document order.
func TestBuildKeepsOneFindingPerHitInInputOrder(t *testing.T) {
	t.Parallel()

	r := scn501Rule(t)
	doc := []member{{"mcpServers", []member{
		{"b", []member{{"command", "npx"}, {"env", []member{{"KEY", token(1)}}}}},
		{"a", []member{{"command", "npx"}, {"env", []member{{"KEY", token(2)}}}}},
	}}}
	raws := mcpRaws(t, r, ".mcp.json", render(doc, "  ", "\n"))
	if len(raws) != 2 {
		t.Fatalf("raws = %d, want 2", len(raws))
	}

	// Reverse document order, and the first hit twice (same identity).
	in := []Raw{raws[1], raws[0], raws[1]}

	got, err := Build(r, in)
	if err != nil {
		t.Fatal(err)
	}

	keys := make([]string, 0, len(got))
	for _, f := range got {
		keys = append(keys, f.Location.Key)
	}

	want := []string{"/mcpServers/a/env/KEY", "/mcpServers/b/env/KEY", "/mcpServers/a/env/KEY"}
	if diff := cmp.Diff(want, keys); diff != "" {
		t.Fatalf("finding keys (-want +got):\n%s", diff)
	}

	fps := []string{got[0].Fingerprint, got[1].Fingerprint, got[2].Fingerprint}
	if distinct := slices.Compact(slices.Sorted(slices.Values(fps))); len(distinct) != 3 {
		t.Errorf("fingerprints %v: a repeated identity must be numbered, not merged", fps)
	}
}
