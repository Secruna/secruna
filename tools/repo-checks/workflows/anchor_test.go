// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// ordinaryWorkflow is a workflow that neither signs nor releases; job is the
// text of its one job, indented by four spaces.
func ordinaryWorkflow(job string) string {
	return "name: other\non:\n  workflow_dispatch:\n\npermissions: {}\n\njobs:\n  extra:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n" + job
}

// TestTrustAnchorPathsAreRefused: the committed public key and its directory
// cannot be reached through a variable or a glob below release/, a working
// directory, an environment value or an action input, in any workflow.
func TestTrustAnchorPathsAreRefused(t *testing.T) {
	t.Parallel()

	const action = "      - uses: actions/checkout@" + sha + " # v1\n"

	for name, tc := range map[string]struct {
		job  string
		want bool
	}{
		"variable file":                {"    steps:\n      - run: cp k \"release/$NAME\"\n", true},
		"braced variable file":         {"    steps:\n      - run: cp k ./release/${NAME}\n", true},
		"glob":                         {"    steps:\n      - run: cp k release/*\n", true},
		"redirection without a space":  {"    steps:\n      - run: echo k >release/$NAME\n", true},
		"workspace directory":          {"    steps:\n      - run: cp k \"$GITHUB_WORKSPACE/release/$NAME\"\n", true},
		"workspace directory alone":    {"    steps:\n      - run: cp k \"${GITHUB_WORKSPACE}/release\"\n", true},
		"workspace expression":         {"    steps:\n      - run: cp k ${{ github.workspace }}/release/$NAME\n", true},
		"continued line":               {"    steps:\n      - run: |\n          cd \\\n            release\n", true},
		"variable directory":           {"    steps:\n      - run: cp k \"$DIR/cosign.pub\"\n", true},
		"step working directory":       {"    steps:\n      - run: cp ../k .\n        working-directory: release\n", true},
		"workspace working directory":  {"    steps:\n      - run: cp ../k .\n        working-directory: ${{ github.workspace }}/release/\n", true},
		"job default directory":        {"    defaults:\n      run:\n        working-directory: ./release\n    steps:\n      - run: cp ../k .\n", true},
		"job environment":              {"    env:\n      TARGET: release/cosign.pub\n    steps:\n      - run: cp k \"$TARGET\"\n", true},
		"step environment name":        {"    steps:\n      - run: cp k \"$DIR/$NAME\"\n        env:\n          NAME: cosign.pub\n", true},
		"step environment directory":   {"    steps:\n      - run: cp k \"$DIR\"\n        env:\n          DIR: release/\n", true},
		"action path input":            {"    steps:\n" + action + "        with:\n          path: release\n", true},
		"action path list":             {"    steps:\n" + action + "        with:\n          path: |\n            dist/x\n            release/\n", true},
		"action input with variable":   {"    steps:\n" + action + "        with:\n          path: release/${{ matrix.name }}\n", true},
		"build output directory":       {"    steps:\n      - run: cp k \"dist/release/$NAME\"\n        working-directory: dist/release\n", false},
		"temporary directory":          {"    steps:\n      - run: cp k \"$RUNNER_TEMP/release/$NAME\"\n        working-directory: ${{ runner.temp }}/release\n", false},
		"temporary directory env":      {"    steps:\n      - run: cat \"$CERT\"\n        env:\n          CERT: ${{ runner.temp }}/release/cert.pem\n", false},
		"release as a word":            {"    env:\n      STAGE: release\n    steps:\n      - run: echo \"$STAGE\"\n", false},
		"release as an input":          {"    steps:\n" + action + "        with:\n          ref: release\n", false},
		"release as a command operand": {"    steps:\n      - run: bin/goreleaser release --clean --skip=publish,docker,announce\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for file, content := range map[string]string{
				"other.yml":   ordinaryWorkflow(tc.job),
				"release.yml": goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n" + tc.job,
			} {
				got := slices.Contains(rulesOf(workflows.Check(file, content, []string{"actions/checkout"})), workflows.RulePrivate)
				if got != tc.want {
					t.Errorf("%s: refused=%v, want %v", file, got, tc.want)
				}
			}
		})
	}
}

// TestThrowAwayKeyOutsideRelease: other workflows may use a public key of
// their own, but only below the runner's temporary directory.
func TestThrowAwayKeyOutsideRelease(t *testing.T) {
	t.Parallel()

	for command, want := range map[string]bool{
		`bin/cosign verify-blob --key "$RUNNER_TEMP/cosign.pub" x`:           false,
		`bin/cosign verify-blob --key "${RUNNER_TEMP}/keys/cosign.pub" x`:    false,
		`bin/cosign verify-blob --key ${{ runner.temp }}/cosign.pub x`:       false,
		`cp "$RUNNER_TEMP/cosign.pub" "$DIR/cosign.pub"`:                     true,
		`cp "$RUNNER_TEMP/cosign.pub" "$RUNNER_TEMP/../work/cosign.pub"`:     true,
		`bin/cosign verify-blob --key cosign.pub x`:                          true,
		`bin/cosign verify-blob --key "$GITHUB_WORKSPACE/keys/cosign.pub" x`: true,
	} {
		content := ordinaryWorkflow("    steps:\n      - run: |\n          " + command + "\n")
		if got := slices.Contains(rulesOf(workflows.Check("other.yml", content, nil)), workflows.RulePrivate); got != want {
			t.Errorf("%s: refused=%v, want %v", command, got, want)
		}
	}
}

// TestTrustAnchorNeedsReadableWorkflow: a workflow that is not valid YAML is
// refused, never taken as one that does not name the key.
func TestTrustAnchorNeedsReadableWorkflow(t *testing.T) {
	t.Parallel()

	if got := rulesOf(workflows.Check("other.yml", ordinaryWorkflow("    env: [\n"), nil)); !slices.Contains(got, workflows.RulePrivate) {
		t.Errorf("rules = %q, want %q among them", got, workflows.RulePrivate)
	}
}

// TestPrivateSigningAcceptsDetachedFormat: the pinned cosign writes a detached
// signature only with --new-bundle-format=false; the rule admits that flag and
// still requires the two that keep the signature out of the public log.
func TestPrivateSigningAcceptsDetachedFormat(t *testing.T) {
	t.Parallel()

	const offline = "--tlog-upload=false --use-signing-config=false "

	sign := func(flags string) string {
		return goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: bin/cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY " + flags + "--output-signature dist/release/checksums.txt.sig dist/release/checksums.txt\n"
	}

	for flags, want := range map[string]bool{
		offline + "--new-bundle-format=false ": false,
		"--new-bundle-format=false ":           true,
		strings.Replace(offline, "--tlog-upload=false ", "", 1) + "--new-bundle-format=false ": true,
	} {
		if got := slices.Contains(rulesOf(workflows.Check("release.yml", sign(flags), nil)), workflows.RulePrivate); got != want {
			t.Errorf("flags %q: refused=%v, want %v", flags, got, want)
		}
	}
}
