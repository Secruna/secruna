// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestReleaseNpmUsesPublishedSignedArchives(t *testing.T) {
	t.Parallel()

	job := npmWorkflowJob(t, "npm-publish")
	for _, need := range []string{"build-sign"} {
		if !slices.Contains(job.Needs, need) {
			t.Errorf("npm-publish must need %s", need)
		}
	}
	// Each input must be checked before either packaging or publication. The
	// unsigned build remains a separate reproducibility check, never the input
	// of the npm generator.
	assertNpmSteps(t, job, []string{
		`draft=$(gh release view "$TAG" --json isDraft --jq .isDraft)`,
		`test "$draft" = false`,
		`gh release download "$TAG" --dir "$RUNNER_TEMP/npm-release"`,
		`bin/cosign verify-blob --bundle "$RUNNER_TEMP/npm-release/checksums.txt.sigstore.json"`,
		`--certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`,
		`--certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "refs/tags/$TAG"`,
		`--certificate-oidc-issuer https://token.actions.githubusercontent.com`,
		`integrations/npm/test/install_test.sh "$RUNNER_TEMP/npm-release" "${TAG#v}"`,
		`tools/go run ./tools/gen/npm -dist "$RUNNER_TEMP/npm-release"`,
		`npm --version`,
		`if [ "$(npm view "@secruna/$pkg@${TAG#v}" version 2>/dev/null)" = "${TAG#v}" ]; then`,
		`npm publish --provenance --access public --ignore-scripts`,
	})
	for _, step := range job.Steps {
		if strings.Contains(step.Run, "install_test.sh -host") || strings.Contains(step.Run, "./tools/gen/npm -dist dist/release") {
			t.Error("npm packaging must exercise the container and use the signed release inputs")
		}
	}
}

func TestNpmPublicationRefusesUnpublishedOrUnknownRelease(t *testing.T) {
	t.Parallel()

	var command string
	for _, step := range npmWorkflowJob(t, "npm-publish").Steps {
		if strings.Contains(step.Run, "gh release view") {
			command = step.Run
		}
	}
	if command == "" {
		t.Fatal("missing published-release check")
	}
	for _, tc := range []struct {
		name, draft, status string
		allowed             bool
	}{
		{"published", "false", "0", true},
		{"draft", "true", "0", false},
		{"absent", "", "0", false},
		{"unparsed", "null", "0", false},
		{"failed request", "false", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			// No network: this function implements only the two gh calls
			// made by the workflow step. A download leaves a local marker.
			stub := `gh() {
case "$1 $2" in
'release view') printf '%s\n' "$TEST_DRAFT"; return "$TEST_STATUS" ;;
'release download') : > downloaded ;;
*) return 2 ;;
esac
}
`
			cmd := exec.CommandContext(t.Context(), "bash", "-euc", stub+command)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"RUNNER_TEMP="+filepath.ToSlash(dir), "TAG=v1.2.3",
				"TEST_DRAFT="+tc.draft, "TEST_STATUS="+tc.status,
			)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.allowed {
				t.Errorf("release check: %v, want allowed=%t; output: %s", err, tc.allowed, out)
			}
			_, err = os.Stat(filepath.Join(dir, "downloaded"))
			if (err == nil) != tc.allowed {
				t.Errorf("download marker: %v, want allowed=%t", err, tc.allowed)
			}
		})
	}
}

func TestNpmPublicationRefusesAnNpmWithoutTrustedPublishing(t *testing.T) {
	t.Parallel()

	var command string
	for _, step := range npmWorkflowJob(t, "npm-publish").Steps {
		if strings.Contains(step.Run, "npm --version") && !strings.Contains(step.Run, "npm publish") {
			command = step.Run
		}
	}
	if command == "" {
		t.Fatal("missing npm version check before publication")
	}
	// Trusted publishing needs npm 11.5.1 or later; anything unreadable refuses.
	for _, tc := range []struct {
		version, status string
		allowed         bool
	}{
		{"11.5.1", "0", true},
		{"11.19.0", "0", true},
		{"12.0.0", "0", true},
		{"11.5.0", "0", false},
		{"11.4.9", "0", false},
		{"10.9.2", "0", false},
		{"", "0", false},
		{"garbage", "0", false},
		{"11.6.0-pre.1", "0", false},
		{"11.6.0", "1", false},
	} {
		t.Run(tc.version+"/"+tc.status, func(t *testing.T) {
			t.Parallel()

			stub := `npm() { [ "$1" = --version ] || return 2; printf '%s\n' "$TEST_NPM"; return "$TEST_STATUS"; }
`
			cmd := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", stub+command)
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "TEST_NPM="+tc.version, "TEST_STATUS="+tc.status)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.allowed {
				t.Errorf("npm version check: %v, want allowed=%t; output: %s", err, tc.allowed, out)
			}
		})
	}
}

// The runner blocks every host that the job does not list, so a missing one
// fails the publication after the release is public.
func TestNpmPublicationReachesItsHosts(t *testing.T) {
	t.Parallel()

	var lists []string
	publishes := false
	for _, step := range npmWorkflowJob(t, "npm-publish").Steps {
		if strings.HasPrefix(step.Uses, "step-security/harden-runner@") {
			if step.With["egress-policy"] != "block" {
				t.Errorf("egress policy %q, want block", step.With["egress-policy"])
			}
			lists = append(lists, step.With["allowed-endpoints"])
		}
		publishes = publishes || strings.Contains(step.Run, "npm publish --provenance")
	}
	if len(lists) != 1 || !publishes {
		t.Fatalf("npm-publish: %d endpoint lists, publishes with provenance: %t; want 1 and true", len(lists), publishes)
	}
	if missing := missingPublishHosts(lists[0]); len(missing) != 0 {
		t.Errorf("npm publish needs hosts that the runner blocks: %q", missing)
	}

	// Negative control: a list without the token host is reported.
	const oidcHost = "*.actions.githubusercontent.com:443"
	if got := missingPublishHosts(strings.ReplaceAll(lists[0], oidcHost, "")); !slices.Equal(got, []string{oidcHost}) {
		t.Errorf("list without the token host: missing = %q, want %q", got, oidcHost)
	}
}

// missingPublishHosts returns the hosts of npm publish --provenance that the
// endpoint list lacks.
func missingPublishHosts(endpoints string) []string {
	allowed := strings.Fields(endpoints)
	var missing []string
	for _, host := range []string{
		"*.actions.githubusercontent.com:443", // the job's OIDC token (ACTIONS_ID_TOKEN_REQUEST_URL)
		"registry.npmjs.org:443",              // the token exchange and the upload
		"fulcio.sigstore.dev:443",             // the certificate of the provenance signature
		"rekor.sigstore.dev:443",              // its transparency log entry
	} {
		if !slices.Contains(allowed, host) {
			missing = append(missing, host)
		}
	}
	return missing
}

func TestReleaseNpmExercisesRealSnapshotInContainer(t *testing.T) {
	t.Parallel()

	t.Run("host fallback rejected", func(t *testing.T) {
		t.Parallel()

		scriptPath, err := filepath.Abs(filepath.Join(repo, "integrations", "npm", "test", "install_test.sh"))
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(t.Context(), "sh", filepath.ToSlash(scriptPath), "-host", "dist/release", testVersion)
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("host fallback: %v, want exit 2; output: %s", err, out)
		}
		// Reject the mode at argument parsing, before generating or packing anything.
		if !strings.Contains(string(out), "usage:") || strings.Contains(string(out), "[-host]") ||
			strings.Contains(string(out), "install_test: PASS") {
			t.Fatalf("host fallback must be unsupported; output: %s", out)
		}
	})

	job := npmWorkflowJob(t, "build")
	for _, name := range []string{"Node.js for npm snapshot packaging", "Pack the real snapshot and install it in a clean container"} {
		found := false
		for i, step := range job.Steps {
			if step.Name == name {
				found = true
				if step.If != "${{ vars.RELEASE_MODE == 'public' }}" {
					t.Errorf("%s must require public release mode", name)
				}
				// Check command order along the public-release execution path.
				job.Steps[i].If = ""
			}
		}
		if !found {
			t.Errorf("missing snapshot step %s", name)
		}
	}
	assertNpmSteps(t, job, []string{
		`bin/goreleaser release --snapshot --clean --skip=docker`,
		`docker pull node:24.22.3-bookworm-slim`,
		`integrations/npm/test/install_test.sh dist/release "$version"`,
		`bin/goreleaser release --clean --skip=publish,docker,announce`,
	})
}

type npmJob struct {
	Needs []string
	Steps []struct {
		Name string
		Uses string
		Run  string
		If   string
		With map[string]string
	}
}

func npmWorkflowJob(t *testing.T, name string) npmJob {
	t.Helper()

	// A job of a release is in release.yml or in the reusable signing workflow that it calls.
	for _, file := range []string{"/.github/workflows/release.yml", "/tools/release-workflows/.github/workflows/build-sign.yml"} {
		data, err := os.ReadFile(repo + file)
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct{ Jobs map[string]npmJob }
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatal(err)
		}
		if job, ok := workflow.Jobs[name]; ok {
			return job
		}
	}
	t.Fatalf("missing job %s", name)
	return npmJob{}
}

func assertNpmSteps(t *testing.T, job npmJob, commands []string) {
	t.Helper()

	var runs []string
	for _, step := range job.Steps {
		if step.If == "" {
			runs = append(runs, step.Run)
		}
	}
	rest := strings.Join(runs, "\n")
	for _, command := range commands {
		_, after, ok := strings.Cut(rest, command)
		if !ok {
			t.Errorf("missing unconditional command in order: %s", command)
			continue
		}
		rest = after
	}
}
