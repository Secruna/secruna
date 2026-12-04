// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

// goodWorkflow is the shape the rebuild gate requires of release.yml:
// rebuild on ubuntu-24.04-arm compares with a build on
// ubuntu-24.04 and runs its negative control; every signing or publishing job
// needs rebuild and compares its own binaries before it signs.
const goodWorkflow = `name: release
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  tag:
    runs-on: ubuntu-24.04
    steps:
      - run: echo tag
  build:
    runs-on: ubuntu-24.04
    steps:
      - run: make release-sums
  rebuild:
    needs: build
    runs-on: ubuntu-24.04-arm
    steps:
      - run: make release-sums
      - run: make rebuild-compare WANT="$RUNNER_TEMP/build.sums"
      - run: make rebuild-negctl WANT="$RUNNER_TEMP/build.sums"
  release:
    needs: [tag, rebuild]
    runs-on: ubuntu-24.04
    steps:
      - run: make rebuild-compare WANT="$RUNNER_TEMP/rebuild.sums"
      - run: bin/cosign sign-blob --yes --bundle checksums.txt.sigstore.json checksums.txt
      - run: gh release create "$TAG" --draft dist/*
  npm-publish:
    needs: [release]
    runs-on: ubuntu-24.04
    steps:
      - run: make rebuild-compare WANT="$RUNNER_TEMP/npm.sums"
      - run: npm publish --provenance dist/npm/cli
`

func TestRebuildGateAcceptsTheDesignedWorkflow(t *testing.T) {
	t.Parallel()

	got, err := reproduce.CheckWorkflow([]byte(goodWorkflow))
	if err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow() = %v, %v; want no violation", got, err)
	}
}

// Each case is the designed workflow with one
// defect, and the gate must report it.
func TestRebuildGateReportsEachDefect(t *testing.T) {
	t.Parallel()

	compare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/rebuild.sums\"\n"

	for name, tc := range map[string]struct{ old, replacement string }{
		"no rebuild job":                 {"  rebuild:\n", "  rebuilt:\n"},
		"rebuild on the same arch":       {"runs-on: ubuntu-24.04-arm", "runs-on: ubuntu-24.04"},
		"rebuild without the build":      {"    needs: build\n", ""},
		"rebuild needs no build":         {"    needs: build\n", "    needs: tag\n"},
		"build on the arm runner":        {"  build:\n    runs-on: ubuntu-24.04\n", "  build:\n    runs-on: ubuntu-24.04-arm\n"},
		"rebuild does not compare":       {"      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", ""},
		"comparison only in a comment":   {"      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"", "      - run: |\n          # make rebuild-compare"},
		"rebuild without negative ctl":   {"      - run: make rebuild-negctl WANT=\"$RUNNER_TEMP/build.sums\"\n", ""},
		"signing before rebuild":         {"needs: [tag, rebuild]", "needs: [tag]"},
		"signing that always runs":       {"needs: [tag, rebuild]\n", "needs: [tag, rebuild]\n    if: ${{ always() }}\n"},
		"signing without own comparison": {compare, ""},
		"comparison after the signature": {compare + "      - run: bin/cosign sign-blob", "      - run: bin/cosign sign-blob --yes x\n" + compare + "      - run: bin/cosign sign-blob"},
		"publishing outside the chain":   {"    needs: [release]\n", "    needs: [tag]\n"},
		"needs that is not a list":       {"needs: [tag, rebuild]", "needs: {tag: rebuild}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the designed workflow does not contain %q", tc.old)
			}

			got, err := reproduce.CheckWorkflow([]byte(strings.Replace(goodWorkflow, tc.old, tc.replacement, 1)))
			if err != nil || len(got) == 0 {
				t.Fatalf("CheckWorkflow() = %v, %v; want a violation", got, err)
			}
		})
	}
}

// npm provenance signs freshly built packages, so publication must compare
// the current build even if the release job already compared another build.
func TestNPMPublicationRequiresCurrentBuildComparison(t *testing.T) {
	t.Parallel()

	compare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/npm.sums\"\n"
	publish := "      - run: npm publish --provenance dist/npm/cli\n"
	for name, replacement := range map[string]string{
		"missing comparison":       publish,
		"late comparison":          publish + compare,
		"rebuild after comparison": compare + "      - run: bin/goreleaser release --clean --skip=publish,docker,announce\n" + publish,
		"without provenance":       "      - run: npm publish dist/npm/cli\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			broken := strings.Replace(goodWorkflow, compare+publish, replacement, 1)
			got, err := reproduce.CheckWorkflow([]byte(broken))
			if err != nil || !strings.Contains(strings.Join(got, "\n"), "job npm-publish:") {
				t.Fatalf("CheckWorkflow() = %v, %v; want npm-publish violation", got, err)
			}
		})
	}
}

// A workflow that does not parse, or has no jobs, is not a pass.
func TestRebuildGateFailsClosed(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"not YAML":   "jobs: [\n",
		"no jobs":    "name: release\n",
		"empty file": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := reproduce.CheckWorkflow([]byte(text))
			if err == nil && len(got) == 0 {
				t.Fatalf("CheckWorkflow(%q) = no violation and no error", text)
			}
		})
	}
}

// The release workflow of this repository satisfies the gate.
func TestReleaseWorkflowOfThisRepository(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}

	got, err := reproduce.CheckWorkflow(content)
	if err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow(release.yml) = %v, %v; want no violation", got, err)
	}
}

// Both runners exercise GoReleaser's snapshot layout before the release build.
func TestSnapshotRebuildPath(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Outputs map[string]string
			Steps   []struct {
				ID  string
				Run string
				Env map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(content, &workflow); err != nil {
		t.Fatal(err)
	}
	build, rebuild := workflow.Jobs["build"], workflow.Jobs["rebuild"]
	if build.Outputs["snapshot-sums"] != "${{ steps.snapshot-sums.outputs.sums }}" {
		t.Error("build does not export the snapshot hashes")
	}
	for _, id := range []string{"build", "rebuild"} {
		snapshot := false
		checked := false
		for _, step := range workflow.Jobs[id].Steps {
			if strings.Contains(step.Run, "bin/goreleaser release --snapshot --clean --skip=docker") {
				snapshot = true
			}
			if strings.Contains(step.Run, "bin/goreleaser release --clean") {
				if !checked {
					t.Errorf("%s replaced snapshot before checking it", id)
				}
				break
			}
			if id == "build" && step.ID == "snapshot-sums" && snapshot {
				checked = strings.Contains(step.Run, "make release-sums") && strings.Contains(step.Run, "cat dist/release/checksums-unsigned.txt") && strings.Contains(step.Run, "GITHUB_OUTPUT")
			}
			if id == "rebuild" && snapshot && step.Env["SNAPSHOT_SUMS"] == "${{ needs.build.outputs.snapshot-sums }}" {
				checked = strings.Contains(step.Run, `printf '%s\n' "$SNAPSHOT_SUMS" > "$RUNNER_TEMP/snapshot-sums.txt"`) &&
					strings.Contains(step.Run, `make rebuild-compare WANT="$RUNNER_TEMP/snapshot-sums.txt"`) &&
					strings.Contains(step.Run, `make rebuild-negctl WANT="$RUNNER_TEMP/snapshot-sums.txt"`)
			}
		}
		if !snapshot || !checked {
			t.Errorf("%s has no checked snapshot build", id)
		}
	}
	if len(rebuild.Steps) == 0 {
		t.Fatal("no rebuild steps")
	}
}

// Both build and rebuild assert that go version equals the toolchain line of
// go.mod before building (sdl.md §5.3).
func TestBuildAndRebuildAssertGoToolchain(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}

	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string
			}
		}
	}

	if err := yaml.Unmarshal(content, &workflow); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"build", "rebuild"} {
		asserted := false

		for _, step := range workflow.Jobs[id].Steps {
			if strings.Contains(step.Run, `sed -n 's/^toolchain //p' go.mod`) &&
				strings.Contains(step.Run, `test "$got" = "$want"`) {
				asserted = true
			}

			if strings.Contains(step.Run, "bin/goreleaser") {
				if !asserted {
					t.Errorf("job %s runs goreleaser before asserting go version equals go.mod toolchain", id)
				}

				break
			}
		}

		if !asserted {
			t.Errorf("job %s does not assert go version equals go.mod toolchain", id)
		}
	}
}
