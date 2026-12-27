// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

// callerWorkflow is the shape the rebuild gate requires of a release.yml that
// builds and signs in the reusable signing workflow: the job that calls it
// stands for rebuild, and every publishing job needs it.
const callerWorkflow = `name: release
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  build-sign:
    uses: Secruna/release-workflows/.github/workflows/build-sign.yml@0123456789abcdef0123456789abcdef01234567 # v1
  npm-publish:
    needs: [build-sign]
    runs-on: ubuntu-24.04
    steps:
      - env:
          NPM_SUMS: ${{ needs.build-sign.outputs.rebuild-sums }}
        run: printf '%s\n' "$NPM_SUMS" > "$RUNNER_TEMP/npm.sums"
      - run: make rebuild-compare WANT="$RUNNER_TEMP/npm.sums"
      - run: npm publish --provenance dist/npm/cli
`

func TestRebuildGateOfTheCallingWorkflow(t *testing.T) {
	t.Parallel()

	if got, err := reproduce.CheckWorkflow([]byte(callerWorkflow)); err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow = %v, %v; want no violation", got, err)
	}

	for name, tc := range map[string]struct{ old, replacement, want string }{
		"publishing job without the call": {"    needs: [build-sign]\n", "", "job npm-publish: signs or publishes without needing the job build-sign"},
		"publication before a comparison": {"      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/npm.sums\"\n", "", "job npm-publish: signs or publishes npm packages before"},
		"comparison with its own list":    {"WANT=\"$RUNNER_TEMP/npm.sums\"", "WANT=dist/release/checksums-unsigned.txt", "job npm-publish: signs or publishes npm packages before"},
		"call that is not pinned":         {"@0123456789abcdef0123456789abcdef01234567 # v1", "@main", "has no job rebuild"},
		"call of another workflow":        {"Secruna/release-workflows/", "acme/release-workflows/", "has no job rebuild"},
	} {
		broken := strings.Replace(callerWorkflow, tc.old, tc.replacement, 1)

		got, err := reproduce.CheckWorkflow([]byte(broken))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !slices.ContainsFunc(got, func(violation string) bool { return strings.Contains(violation, tc.want) }) {
			t.Errorf("%s: violations = %v, want one with %q", name, got, tc.want)
		}
	}
}

// The reusable signing workflow of this repository holds the rebuild gate.
func TestSigningWorkflowOfThisRepository(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join("..", "..", "..", "tools", "release-workflows", ".github", "workflows", "build-sign.yml"))
	if err != nil {
		t.Fatalf("read build-sign.yml: %v", err)
	}

	if got, err := reproduce.CheckWorkflow(content); err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow(build-sign.yml) = %v, %v; want no violation", got, err)
	}

	if !strings.Contains(string(content), "\n  rebuild:\n") {
		t.Fatal("build-sign.yml has no job rebuild: the gate was checked against a calling workflow")
	}
}
