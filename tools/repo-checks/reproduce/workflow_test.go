// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// goodWorkflow is the shape the rebuild gate requires of release.yml:
// rebuild on ubuntu-24.04-arm compares with a build on
// ubuntu-24.04 and runs its negative control; every signing or publishing job
// needs rebuild and compares its own binaries before it signs. Each comparison
// reads the list that the other build handed over as a job output.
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
    outputs:
      sums: ${{ steps.sums.outputs.sums }}
    steps:
      - id: sums
        run: make release-sums
  rebuild:
    needs: build
    runs-on: ubuntu-24.04-arm
    outputs:
      sums: ${{ steps.sums.outputs.sums }}
    steps:
      - id: sums
        run: make release-sums
      - env:
          BUILD_SUMS: ${{ needs.build.outputs.sums }}
        run: printf '%s\n' "$BUILD_SUMS" > "$RUNNER_TEMP/build.sums"
      - run: make rebuild-compare WANT="$RUNNER_TEMP/build.sums"
      - run: make rebuild-negctl WANT="$RUNNER_TEMP/build.sums"
  release:
    needs: [tag, rebuild]
    runs-on: ubuntu-24.04
    steps:
      - env:
          REBUILD_SUMS: ${{ needs.rebuild.outputs.sums }}
        run: printf '%s\n' "$REBUILD_SUMS" > "$RUNNER_TEMP/rebuild.sums"
      - run: make rebuild-compare WANT="$RUNNER_TEMP/rebuild.sums"
      - run: bin/cosign sign-blob --yes --bundle checksums.txt.sigstore.json checksums.txt
      - run: gh release create "$TAG" --draft dist/*
  npm-publish:
    needs: [release, rebuild]
    runs-on: ubuntu-24.04
    steps:
      - env:
          NPM_SUMS: ${{ needs.rebuild.outputs.sums }}
        run: printf '%s\n' "$NPM_SUMS" > "$RUNNER_TEMP/npm.sums"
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

// Each case is the designed workflow with one defect, and the gate must
// report it with the message of its own check (want, a substring of one
// violation), so that a case cannot pass on a side effect of another check.
func TestRebuildGateReportsEachDefect(t *testing.T) {
	t.Parallel()

	compare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/rebuild.sums\"\n"
	buildCompare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n"
	negctl := "      - run: make rebuild-negctl WANT=\"$RUNNER_TEMP/build.sums\"\n"
	releaseNeeds := "    needs: [tag, rebuild]\n"
	rebuildNoCompare := "job rebuild: runs no make rebuild-compare"
	signsEarly := "job release: signs or publishes npm packages before make rebuild-compare"
	rebuildNoNegctl := "job rebuild: runs no make rebuild-negctl"
	buildSums := "          BUILD_SUMS: ${{ needs.build.outputs.sums }}\n"
	ownList := "WANT=dist/release/checksums-unsigned.txt\n"
	ownCopy := "      - run: cp dist/release/checksums-unsigned.txt \"$RUNNER_TEMP/build.sums\"\n"
	otherShell := "defaults:\n  run:\n    shell: bash {0}\n"

	for name, tc := range map[string]struct{ old, replacement, want string }{
		"no rebuild job":                 {"  rebuild:\n", "  rebuilt:\n", "release.yml has no job rebuild"},
		"rebuild on the same arch":       {"runs-on: ubuntu-24.04-arm", "runs-on: ubuntu-24.04", "job rebuild: runs-on must be ubuntu-24.04-arm"},
		"rebuild without the build":      {"    needs: build\n", "", "job rebuild: needs no job that runs make release-sums"},
		"rebuild needs no build":         {"    needs: build\n", "    needs: tag\n", "job rebuild: needs no job that runs make release-sums"},
		"build on the arm runner":        {"  build:\n    runs-on: ubuntu-24.04\n", "  build:\n    runs-on: ubuntu-24.04-arm\n", "job rebuild: needs no job that runs make release-sums"},
		"rebuild does not compare":       {buildCompare, "", rebuildNoCompare},
		"comparison only in a comment":   {buildCompare, "      - run: |\n          # make rebuild-compare\n", rebuildNoCompare},
		"comparison or true":             {buildCompare, "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\" || true\n", rebuildNoCompare},
		"comparison ignoring errors":     {buildCompare, "      - run: make -i rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"comparison with trailing flag":  {buildCompare, "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\" -i\n", rebuildNoCompare},
		"comparison continue-on-error":   {buildCompare, "      - continue-on-error: true\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"comparison continue-on-error x": {buildCompare, "      - continue-on-error: ${{ true }}\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"comparison if false":            {buildCompare, "      - if: false\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"comparison in another shell":    {buildCompare, "      - shell: bash {0}\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"comparison after set +e":        {buildCompare, "      - run: |\n          set +e\n          make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"rebuild job continue-on-error":  {"    runs-on: ubuntu-24.04-arm\n", "    runs-on: ubuntu-24.04-arm\n    continue-on-error: true\n", "job rebuild: continue-on-error"},
		"rebuild without negative ctl":   {negctl, "", "job rebuild: runs no make rebuild-negctl"},
		"negative control or true":       {negctl, "      - run: make rebuild-negctl WANT=\"$RUNNER_TEMP/build.sums\" || true\n", "job rebuild: runs no make rebuild-negctl"},
		"signing before rebuild":         {releaseNeeds, "    needs: [tag]\n", "job release: signs or publishes without needing the job rebuild"},
		"signing that always runs":       {releaseNeeds, releaseNeeds + "    if: ${{ always() }}\n", "job release: signs or publishes and runs on always()"},
		"signing that runs on failure":   {releaseNeeds, releaseNeeds + "    if: ${{ failure() }}\n", "job release: signs or publishes and runs on always()"},
		"signing that runs on cancel":    {releaseNeeds, releaseNeeds + "    if: ${{ cancelled() }}\n", "job release: signs or publishes and runs on always()"},
		"signing continue-on-error":      {releaseNeeds, releaseNeeds + "    continue-on-error: true\n", "job release: signs or publishes with continue-on-error"},
		"signing without own comparison": {compare, "", signsEarly},
		"comparison after the signature": {compare + "      - run: bin/cosign sign-blob", "      - run: bin/cosign sign-blob --yes x\n" + compare + "      - run: bin/cosign sign-blob", signsEarly},
		"signature on a continued line":  {compare + "      - run: bin/cosign sign-blob", "      - run: |\n          bin/cosign \\\n            sign-blob --yes x\n" + compare + "      - run: bin/cosign sign-blob", signsEarly},
		"own comparison or true":         {compare, "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/rebuild.sums\" || true\n", signsEarly},
		"own comparison if false":        {compare, "      - if: false\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/rebuild.sums\"\n", signsEarly},
		"publishing outside the chain":   {"    needs: [release, rebuild]\n", "    needs: [tag]\n", "job npm-publish: signs or publishes without needing the job rebuild"},
		"comparison with its own list":   {buildCompare, "      - run: make rebuild-compare " + ownList, rebuildNoCompare},
		"comparison without a list":      {buildCompare, "      - run: make rebuild-compare\n", rebuildNoCompare},
		"list replaced by its own":       {buildCompare, ownCopy + buildCompare, rebuildNoCompare},
		"list written on a condition":    {"      - env:\n" + buildSums, "      - if: false\n        env:\n" + buildSums, rebuildNoCompare},
		"list that is a literal":         {buildSums, "          BUILD_SUMS: none\n", rebuildNoCompare},
		"list of a job without a build":  {buildSums, "          BUILD_SUMS: ${{ needs.tag.outputs.sums }}\n", rebuildNoCompare},
		"list not from release-sums":     {"      sums: ${{ steps.sums.outputs.sums }}\n", "      sums: ${{ steps.other.outputs.sums }}\n", rebuildNoCompare},
		"list variable set in the step":  {"        run: printf '%s\\n' \"$BUILD_SUMS\"", "        run: |\n          BUILD_SUMS=$(make release-sums)\n          printf '%s\\n' \"$BUILD_SUMS\"", rebuildNoCompare},
		"build after the comparison":     {negctl, negctl + "      - run: bin/goreleaser release --clean --skip=publish,docker,announce\n", rebuildNoCompare},
		"comparison in a shell if":       {buildCompare, "      - run: |\n          if false; then\n            make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n          fi\n", rebuildNoCompare},
		"comparison in a shell group":    {buildCompare, "      - run: |\n          {\n            make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n          } || true\n", rebuildNoCompare},
		"comparison after exit 0":        {buildCompare, "      - run: |\n          exit 0\n          make rebuild-compare WANT=\"$RUNNER_TEMP/build.sums\"\n", rebuildNoCompare},
		"other shell for every job":      {"jobs:\n", otherShell + "jobs:\n", rebuildNoCompare},
		"other shell for the job":        {"    needs: build\n", "    needs: build\n    defaults:\n      run:\n        shell: bash {0}\n", rebuildNoCompare},
		"negative control with own list": {negctl, "      - run: make rebuild-negctl " + ownList, rebuildNoNegctl},
		"own comparison with its own":    {compare, "      - run: make rebuild-compare " + ownList, signsEarly},
		"own comparison with the build":  {"${{ needs.rebuild.outputs.sums }}", "${{ needs.build.outputs.sums }}", signsEarly},
		"needs that is not a list":       {"needs: [tag, rebuild]", "needs: {tag: rebuild}", "job release: needs must be a job id or a list of job ids"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(goodWorkflow, tc.old) {
				t.Fatalf("the designed workflow does not contain %q", tc.old)
			}

			got, err := reproduce.CheckWorkflow([]byte(strings.Replace(goodWorkflow, tc.old, tc.replacement, 1)))
			if err != nil || !slices.ContainsFunc(got, func(v string) bool { return strings.Contains(v, tc.want) }) {
				t.Fatalf("CheckWorkflow() = %q, %v; want a violation containing %q", got, err, tc.want)
			}
		})
	}
}

// A step that must not stop the job is fine when it is not the only
// comparison: the gate counts the binding one.
func TestRebuildGateAcceptsAnExtraConditionalComparison(t *testing.T) {
	t.Parallel()

	compare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/rebuild.sums\"\n"
	extra := "      - if: ${{ vars.RELEASE_MODE == 'public' }}\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/image.sums\" || true\n"

	got, err := reproduce.CheckWorkflow([]byte(strings.Replace(goodWorkflow, compare, extra+compare, 1)))
	if err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow() = %q, %v; want no violation", got, err)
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

// A channels-only dispatch skips the rebuild: npm-publish may run under the
// channel guard and publish after the signed checksums.txt only; any other
// status condition, or a dispatch path without that check, is refused.
func TestNPMChannelsOnlyDispatch(t *testing.T) {
	t.Parallel()

	compare := "      - run: make rebuild-compare WANT=\"$RUNNER_TEMP/npm.sums\"\n"
	pushCompare := "      - if: github.event_name == 'push'\n        run: make rebuild-compare WANT=\"$RUNNER_TEMP/npm.sums\"\n"
	sums := "      - if: github.event_name == 'workflow_dispatch'\n        run: sha256sum --check --strict --ignore-missing checksums.txt\n"
	guard := "    if: " + workflows.ChannelGuard("npm-publish", []string{"release", "rebuild"}) + "\n"
	good := strings.Replace(strings.Replace(goodWorkflow, compare, pushCompare+sums, 1), "    needs: [release, rebuild]\n", "    needs: [release, rebuild]\n"+guard, 1)

	if got, err := reproduce.CheckWorkflow([]byte(good)); err != nil || len(got) != 0 {
		t.Fatalf("CheckWorkflow() = %q, %v; want no violation", got, err)
	}

	for name, tc := range map[string]struct{ old, replacement string }{
		"no signed checksums on dispatch": {sums, ""},
		"checksums that may fail":         {"--ignore-missing checksums.txt\n", "--ignore-missing checksums.txt || true\n"},
		"checksums on push only":          {"github.event_name == 'workflow_dispatch'", "github.event_name == 'push'"},
		"no comparison on push":           {pushCompare, ""},
		"another status condition":        {guard, "    if: ${{ !cancelled() }}\n"},
		"guard of another channel":        {guard, "    if: " + workflows.ChannelGuard("ciwrappers", []string{"release", "rebuild"}) + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := reproduce.CheckWorkflow([]byte(strings.Replace(good, tc.old, tc.replacement, 1)))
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
	content, err := os.ReadFile("../../../tools/release-workflows/.github/workflows/build-sign.yml")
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

	content, err := os.ReadFile("../../../tools/release-workflows/.github/workflows/build-sign.yml")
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
