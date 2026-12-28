// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package introspect

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRuntimeOfScannedTreeThroughLinks: a docker inside a scanned root is refused also when
// PATH reaches it through a symbolic link, when the root is given through a link, or when a
// link cannot be resolved. Unix only: creating a link needs a privilege on Windows, and a test
// built for every OS must pass on every OS (the Windows and Linux passed lists are compared).
func TestRuntimeOfScannedTreeThroughLinks(t *testing.T) {
	t.Parallel()

	base, root, outside, inRepo, trusted := runtimeTree(t)
	intoRepo, rootLink, outOfRepo := filepath.Join(outside, "link"), filepath.Join(base, "alias"), filepath.Join(root, "docker")
	loop := filepath.Join(outside, "loop")
	for link, target := range map[string]string{intoRepo: inRepo, rootLink: root, outOfRepo: trusted, loop: loop} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	runRuntimeCases(t, []runtimeCase{
		{"link into the root", intoRepo, root, ErrUntrustedRuntime},
		{"link of the root to a program outside", outOfRepo, root, ErrUntrustedRuntime},
		{"root given through a link", inRepo, rootLink, ErrUntrustedRuntime},
		{"link that cannot be resolved", loop, root, ErrUntrustedRuntime},
		{"root that cannot be resolved", trusted, loop, ErrUntrustedRuntime},
	})
}
