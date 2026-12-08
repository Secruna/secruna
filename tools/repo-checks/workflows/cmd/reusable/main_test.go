// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

func check(root string) (int, string) {
	var out bytes.Buffer

	code := run(context.Background(), []string{"-root", root}, &out, &out)

	return code, out.String()
}

// The hardening check passes on the tree of the reusable signing workflow,
// which has no ci.yml, guard.yml or names.yml. An absent tree and this
// repository, whose workflows start on events, are not checked by this
// command: exit code 2, never 0. Package workflows tests that a signing tree
// which also starts on a tag is not a tree of reusable workflows.
func TestCheckOfTheSigningTree(t *testing.T) {
	t.Parallel()

	if code, out := check("../../../../release-workflows"); code != kit.ExitClean || !strings.Contains(out, "1 workflow files") || !strings.Contains(out, " 0 violations") {
		t.Fatalf("exit code %d, want %d and one workflow without violations\n%s", code, kit.ExitClean, out)
	}

	for name, root := range map[string]string{
		"no tree":         filepath.Join(t.TempDir(), "absent"),
		"this repository": "../../../../..",
	} {
		if code, out := check(root); code != kit.ExitCannotRun {
			t.Errorf("%s: exit code %d, want %d\n%s", name, code, kit.ExitCannotRun, out)
		}
	}
}
