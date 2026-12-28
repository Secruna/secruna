// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

const publicCondition = "${{ vars.RELEASE_MODE == 'public' }}"

func TestPrivateModeRefusesPublicSteps(t *testing.T) {
	for _, operation := range []string{
		"npm publish dist/npm", "gh api repos/acme/homebrew-tap/contents/cask.rb",
		"docker push ghcr.io/acme/app", `docker push "$IMAGE"`, "cosign sign-blob checksums.txt",
		"cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt",
		"gh attestation verify archive", "curl https://rekor.sigstore.dev",
		"go run ./tools/gen/actionmirror", "plugin publish",
	} {
		for _, condition := range []string{"", "${{ vars.RELEASE_MODE != 'private' }}", publicCondition + " || true", strings.TrimSuffix(publicCondition, " }}"), publicCondition} {
			content := goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: operation\n        if: " + condition + "\n        run: " + operation + "\n"
			refused := false
			for _, v := range workflows.Check("release.yml", content, nil) {
				refused = refused || strings.HasPrefix(v.Rule, "W13 ")
			}
			if refused != (condition != publicCondition) {
				t.Errorf("operation %q condition %q: refused=%v", operation, condition, refused)
			}
		}
	}
}

func TestPrivateModeRefusesTrustAnchorWritesAndGeneratedReleaseKeys(t *testing.T) {
	for _, command := range []string{
		"cosign generate-key-pair", "cp /tmp/cosign.pub release/cosign.pub",
		"echo data > release/cosign.pub", "tee release/cosign.pub", "cosign generate-key-pair --output-key-prefix release/cosign",
		"cosign sign-blob --key /tmp/cosign.key --tlog-upload=false checksums.txt",
		"cosign verify-blob --key /tmp/cosign.pub --insecure-ignore-tlog=true checksums.txt",
	} {
		content := goodRelease + "  extra:\n    if: " + publicCondition + "\n    steps:\n      - run: " + command + "\n"
		refused := false
		for _, v := range workflows.Check("release.yml", content, nil) {
			refused = refused || strings.HasPrefix(v.Rule, "W13 ")
		}
		if !refused {
			t.Errorf("accepted %q", command)
		}
	}
}

// TestModeSelectedEgress: one harden-runner step may carry both lists, selected by the
// release mode; public hosts are accepted in its public list only, and any other form of
// a public host in a step without the public condition is still refused.
func TestModeSelectedEgress(t *testing.T) {
	step := func(endpoints string) string {
		return goodRelease + "  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: egress\n" +
			"        uses: step-security/harden-runner@1d88384fd173af6ecb012dfd0264a306b711241a # v2.22.4\n" +
			"        with:\n          egress-policy: block\n          allowed-endpoints: \"" + endpoints + "\"\n"
	}
	for endpoints, want := range map[string]bool{
		"${{ vars.RELEASE_MODE == 'public' && 'github.com:443 ghcr.io:443 fulcio.sigstore.dev:443' || 'github.com:443' }}": false,
		"${{ vars.RELEASE_MODE == 'public' && 'github.com:443' || 'github.com:443 ghcr.io:443' }}":                         true,
		"${{ vars.RELEASE_MODE != 'public' && 'github.com:443' || 'github.com:443 ghcr.io:443' }}":                         true,
		"${{ vars.RELEASE_MODE == 'public' && 'ghcr.io:443' || 'github.com:443' }} rekor.sigstore.dev:443":                 true,
		"github.com:443 ghcr.io:443": true,
		"github.com:443":             false,
	} {
		refused := false
		for _, v := range workflows.Check("release.yml", step(endpoints), nil) {
			refused = refused || strings.HasPrefix(v.Rule, "W13 ")
		}
		if refused != want {
			t.Errorf("allowed-endpoints %q: refused=%v, want %v", endpoints, refused, want)
		}
	}
	if pub, priv, ok := workflows.ModeEgress("${{ vars.RELEASE_MODE == 'public' && 'a:443 b:443' || 'a:443' }}"); !ok || pub != "a:443 b:443" || priv != "a:443" {
		t.Errorf("ModeEgress = %q, %q, %v", pub, priv, ok)
	}
}

type (
	modeWorkflow struct {
		Jobs map[string]modeJob `yaml:"jobs"`
	}
	modeJob struct {
		If          string   `yaml:"if"`
		Needs       []string `yaml:"needs"`
		Environment string   `yaml:"environment"`
		Steps       []struct {
			Name, ID, Run, If, Uses string
			WorkingDirectory        string `yaml:"working-directory"`
			Env                     map[string]string
			With                    map[string]any
		} `yaml:"steps"`
	}
)

// releaseModeWorkflow returns the jobs of a release: those of release.yml and
// those of the reusable signing workflow that it calls. Their ids are distinct.
func releaseModeWorkflow(t *testing.T) modeWorkflow {
	t.Helper()
	w := modeWorkflow{Jobs: map[string]modeJob{}}
	for _, path := range []string{"../../../.github/workflows/release.yml", signingPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var part modeWorkflow
		if err := yaml.Unmarshal(data, &part); err != nil {
			t.Fatal(err)
		}
		for id, job := range part.Jobs {
			if _, twice := w.Jobs[id]; twice {
				t.Fatalf("job %s is in release.yml and in the signing workflow", id)
			}
			w.Jobs[id] = job
		}
	}
	return w
}

func TestPrivateReleasePaths(t *testing.T) {
	w := releaseModeWorkflow(t)
	// A channel job is public-only: by the plain mode condition on a tag-only workflow, or by its
	// channel guard once the workflow also offers the channels-only dispatch.
	for _, id := range []string{"npm-publish", "cask-publish", "action-mirror"} {
		cond := w.Jobs[id].If
		if cond != "${{ vars.RELEASE_MODE == 'public' }}" && cond != workflows.ChannelGuard(id, w.Jobs[id].Needs) {
			t.Errorf("%s is not public-only (mode condition or channel guard)", id)
		}
	}
	dry, ok := w.Jobs["private-self-test"]
	if !ok || dry.Environment != "" {
		t.Fatal("missing isolated private-self-test")
	}
	for _, id := range []string{"private-preflight", "private-sign", "private-verify", "private-draft"} {
		found := false
		for _, step := range w.Jobs["release"].Steps {
			if step.ID == id {
				found = true
				if step.If != "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}" {
					t.Errorf("%s not private-only", id)
				}
			}
		}
		if !found {
			t.Errorf("missing %s", id)
		}
	}
}

func TestReleaseModeRejectsUnknownValues(t *testing.T) {
	w := releaseModeWorkflow(t)
	script := ""
	for _, step := range w.Jobs["tag"].Steps {
		if step.ID == "mode" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing release mode validation")
	}
	for _, mode := range []string{"", "private", "public", "unknown", "PUBLIC"} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
		cmd.Env = []string{"RELEASE_MODE=" + mode, "DRY_RUN=false", "GITHUB_REF=refs/tags/v1.0.0", "GITHUB_EVENT_NAME=push"}
		err := cmd.Run()
		if (err == nil) != (mode == "" || mode == "private" || mode == "public") {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
	// Rule W16: a release runs on a tag push only, a rehearsal on a branch and in public mode only.
	// A channels-only dispatch of release.yml never builds or signs, even on a tag ref.
	for _, tc := range []struct {
		dry, ref, mode, event string
		ok                    bool
	}{
		{"false", "refs/tags/v1.0.0", "public", "push", true},
		{"false", "refs/tags/v1.0.0", "public", "workflow_dispatch", false},
		{"false", "refs/tags/v1.0.0", "public", "", false},
		{"false", "refs/heads/main", "public", "workflow_dispatch", false},
		{"false", "refs/heads/rehearsal/x", "public", "push", false},
		{"false", "refs/pull/1/merge", "public", "push", false},
		{"true", "refs/heads/rehearsal/x", "public", "workflow_dispatch", true},
		{"true", "refs/heads/rehearsal/x", "private", "push", false},
		{"true", "refs/heads/rehearsal/x", "", "push", false},
		{"true", "refs/tags/v1.0.0", "public", "push", false},
		{"", "refs/tags/v1.0.0", "public", "push", false},
	} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
		cmd.Env = []string{"RELEASE_MODE=" + tc.mode, "DRY_RUN=" + tc.dry, "GITHUB_REF=" + tc.ref, "GITHUB_EVENT_NAME=" + tc.event}
		if err := cmd.Run(); (err == nil) != tc.ok {
			t.Errorf("dry-run %q on %s in mode %q on %q: %v, want accepted=%v", tc.dry, tc.ref, tc.mode, tc.event, err, tc.ok)
		}
	}
}

func TestPrivatePrerequisitesFailClosed(t *testing.T) {
	w := releaseModeWorkflow(t)
	for _, step := range w.Jobs["release"].Steps {
		if step.ID != "private-preflight" {
			continue
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-euc", step.Run)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "public key is missing") {
			t.Fatalf("missing public key: err=%v output=%s", err, out)
		}
		// Exercise every missing-secret case without creating any key material.
		script := strings.Replace(step.Run, "if [ ! -s release/cosign.pub ]; then", "if false; then", 1)
		for missing := range step.Env {
			cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			for name := range step.Env {
				if name != missing {
					cmd.Env = append(cmd.Env, name+"={{secret:fixture:1}}")
				}
			}
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "secret "+missing+" ") {
				t.Errorf("missing %s: err=%v output=%s", missing, err, out)
			}
		}
		return
	}
	t.Fatal("missing private preflight")
}

func TestRemovingEveryPublicGuardIsRefused(t *testing.T) {
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	guard := "if: " + publicCondition
	for offset := 0; ; {
		next := strings.Index(text[offset:], guard)
		if next < 0 {
			break
		}
		start := offset + next
		broken := text[:start] + "if: success()" + text[start+len(guard):]
		refused := false
		for _, v := range workflows.CheckSigning(signingFile, broken, nil) {
			refused = refused || strings.HasPrefix(v.Rule, "W13 ")
		}
		// The public preflight and draft are guarded for mode selection, not public egress.
		suffix := text[start:]
		modeOnly := strings.HasPrefix(suffix, guard+"\n        env:\n          MACOS_SIGN_P12:") || strings.HasPrefix(suffix, guard+"\n        env:\n          GH_TOKEN:")
		if !refused && !modeOnly {
			t.Errorf("removed public guard at byte %d was accepted", start)
		}
		offset = start + len(guard)
	}
}

func TestPrivateModeGoReleaserSkips(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, job, command string
		wantRefused        bool
	}{
		{"private-self-test full skips", "private-self-test", "bin/goreleaser release --clean --skip=publish,docker,announce,sign,sbom", false},
		{"private-self-test missing sign", "private-self-test", "bin/goreleaser release --clean --skip=publish,docker,announce,sbom", true},
		{"private-self-test missing sbom", "private-self-test", "bin/goreleaser release --clean --skip=publish,docker,announce,sign", true},
		{"private step missing publish", "extra", "bin/goreleaser release --clean --skip=docker,announce", true},
		{"private step missing announce", "extra", "bin/goreleaser release --clean --skip=publish,docker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			content := goodRelease + "  " + tc.job + ":\n    runs-on: ubuntu-24.04\n    steps:\n      - run: " + tc.command + "\n"
			refused := false
			for _, v := range workflows.Check("release.yml", content, nil) {
				refused = refused || v.Rule == workflows.RulePrivate
			}
			if refused != tc.wantRefused {
				t.Fatalf("command %q in %s: refused=%v, want %v", tc.command, tc.job, refused, tc.wantRefused)
			}
		})
	}
}

func TestGoReleaserConfigHasNoImplicitSigningOrPublishing(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../.goreleaser.yaml")
	if err != nil {
		t.Fatalf("read .goreleaser.yaml: %v", err)
	}
	base := string(data)
	if got := workflows.CheckGoReleaser(base); len(got) != 0 {
		t.Fatalf("CheckGoReleaser violations = %v, want none", got)
	}
	for _, tc := range []struct{ name, mutate string }{
		{"invalid yaml", "version: [unclosed"},
		{"signs section", base + "\nsigns:\n  - cmd: cosign\n"},
		{"binary_signs section", base + "\nbinary_signs:\n  - cmd: cosign\n"},
		{"docker_signs section", base + "\ndocker_signs:\n  - cmd: cosign\n"},
		{"sboms section", base + "\nsboms:\n  - artifacts: archive\n"},
		{"publishers section", base + "\npublishers:\n  - name: custom\n"},
		{"announces section", base + "\nannounces:\n  skip: false\n"},
		{"docker push enabled", strings.Replace(base, `skip_push: "true"`, `skip_push: "false"`, 1)},
		{"cask upload enabled", strings.Replace(base, `skip_upload: "true"`, `skip_upload: "false"`, 1)},
		{"missing release owner", strings.Replace(base, "  github:\n    owner: secruna\n", "  github:\n", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := workflows.CheckGoReleaser(tc.mutate); len(got) == 0 {
				t.Fatalf("accepted unsafe .goreleaser.yaml mutation %q", tc.name)
			}
		})
	}
}

func evalReleaseModeIf(expr, mode string) (bool, error) {
	switch strings.TrimSpace(expr) {
	case "":
		return true, nil
	case "${{ vars.RELEASE_MODE == 'public' }}", "vars.RELEASE_MODE == 'public'":
		return mode == "public", nil
	// A release, not a rehearsal (dry-run false): job tag refuses a rehearsal in private mode.
	case "${{ vars.RELEASE_MODE == 'public' && !inputs.dry-run }}":
		return mode == "public", nil
	case "${{ vars.RELEASE_MODE == 'public' && inputs.dry-run }}", "${{ inputs.dry-run }}":
		return false, nil
	case "${{ !inputs.dry-run }}":
		return true, nil
	// inputs.mode is the repository-level mode that release.yml passes to the signing workflow.
	case "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}", "vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private'",
		"${{ inputs.mode == '' || inputs.mode == 'private' }}":
		return mode == "" || mode == "private", nil
	case "matrix.system == 'azure'", "matrix.system == 'circleci'":
		return false, nil
	case "github.event_name == 'push'", "github.event_name == 'workflow_dispatch'":
		// Either event: the release mode alone decides here.
		return true, nil
	default:
		return false, fmt.Errorf("unrecognised if expression: %q", expr)
	}
}

func TestPrivateModeJobAndStepPlan(t *testing.T) {
	t.Parallel()
	w := releaseModeWorkflow(t)
	forbiddenHosts := []string{"registry.npmjs.org", "ghcr.io", "pkg-containers.githubusercontent.com", "gcr.io", "docker.io", "fulcio.sigstore.dev", "rekor.sigstore.dev", "timestamp.sigstore.dev", "tuf-repo-cdn.sigstore.dev", "tuf-repo.github.com", "blob.core.windows.net"}
	for _, mode := range []string{"", "private"} {
		t.Run("mode="+mode, func(t *testing.T) {
			t.Parallel()
			for _, id := range []string{"npm-publish", "cask-publish", "action-mirror", "ciwrappers"} {
				job := w.Jobs[id]
				expr := job.If
				if expr == workflows.ChannelGuard(id, job.Needs) {
					// The guard requires vars.RELEASE_MODE == 'public' in a conjunction.
					expr = publicCondition
				}
				if runs, err := evalReleaseModeIf(expr, mode); err != nil || runs {
					t.Errorf("public job %s in mode %q: runs=%v err=%v", id, mode, runs, err)
				}
			}
			if dryRuns, err := evalReleaseModeIf(w.Jobs["private-self-test"].If, mode); err != nil || !dryRuns {
				t.Fatalf("private-self-test in mode %q: runs=%v err=%v", mode, dryRuns, err)
			}
			var releaseSteps []string
			sawPrivateEgress := false
			for _, step := range w.Jobs["release"].Steps {
				runs, err := evalReleaseModeIf(step.If, mode)
				if err != nil {
					t.Fatalf("release step %q: %v", step.Name, err)
				}
				if !runs {
					continue
				}
				releaseSteps = append(releaseSteps, step.Name)
				if strings.HasPrefix(step.Uses, "step-security/harden-runner@") {
					sawPrivateEgress = true
					endpoints := fmt.Sprint(step.With["allowed-endpoints"])
					if _, private, ok := workflows.ModeEgress(endpoints); ok {
						endpoints = private
					}
					for _, host := range forbiddenHosts {
						if strings.Contains(endpoints, host) {
							t.Errorf("release private egress allows forbidden host %s", host)
						}
					}
				}
			}
			if !sawPrivateEgress {
				t.Fatal("release job did not run harden-runner in private mode")
			}
			joined := strings.Join(releaseSteps, "\n")
			for _, forbidden := range []string{"Publish images", "Sign checksums.txt (cosign keyless", "Bind wrapper image digest", "Build both images", "Render the public CI installer"} {
				if strings.Contains(joined, forbidden) {
					t.Errorf("public release step %q ran in private mode %q", forbidden, mode)
				}
			}
			for _, required := range []string{"Private prerequisites", "Private checksum signature and immediate verification", "Private archive checksums and SBOMs", "Render the private CI installer", "Private draft with archives, checksums, signature and SBOMs"} {
				if !strings.Contains(joined, required) {
					t.Errorf("private release step %q missing in mode %q", required, mode)
				}
			}
			for _, step := range w.Jobs["build"].Steps {
				runs, err := evalReleaseModeIf(step.If, mode)
				if err != nil {
					t.Fatalf("build step %q: %v", step.Name, err)
				}
				if runs && (strings.Contains(step.Uses, "setup-node") || strings.Contains(step.Run, "integrations/npm")) {
					t.Errorf("public build step %q ran in private mode %q", step.Name, mode)
				}
			}
		})
	}
}

func TestPrivateCloneDetachedTag(t *testing.T) {
	t.Parallel()
	w := releaseModeWorkflow(t)
	script := ""
	for _, step := range w.Jobs["private-self-test"].Steps {
		if step.ID == "private-clone" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing private-clone step in private-self-test")
	}
	repo := t.TempDir()
	gitEnv := []string{
		"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
		"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com",
		"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir, cmd.Env = dir, gitEnv
		// Only stdout is the command result; stderr may contain successful-command warnings.
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("git %v: %v\nstdout:\n%s\nstderr:\n%s", args, err, &stdout, &stderr)
		}
		return strings.TrimSpace(stdout.String())
	}
	runGit(repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repo, "add", "README.md")
	runGit(repo, "commit", "-m", "init")
	sha := runGit(repo, "rev-parse", "HEAD")
	runGit(repo, "tag", "-a", "v0.1.0-rc.1", "-m", "release rc")
	runGit(repo, "checkout", "--detach", "refs/tags/v0.1.0-rc.1")
	runGit(repo, "branch", "-D", "main")

	runnerTemp := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
	cmd.Dir = repo
	cmd.Env = append(gitEnv, "RUNNER_TEMP="+runnerTemp, "GITHUB_REF_NAME=v0.1.0-rc.1", "GITHUB_SHA="+sha)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("private-clone failed on detached tag checkout: %v\n%s", err, out)
	}
	cloned := filepath.Join(runnerTemp, "private-dry-run")
	if data, err := os.ReadFile(filepath.Join(cloned, "README.md")); err != nil || string(data) != "fixture\n" {
		t.Fatalf("cloned worktree missing checked-out file: data=%q err=%v", data, err)
	}
	if got := runGit(cloned, "rev-parse", "HEAD"); got != sha {
		t.Fatalf("cloned HEAD = %s, want %s", got, sha)
	}
	badCmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
	badCmd.Dir = repo
	badCmd.Env = append(gitEnv, "RUNNER_TEMP="+t.TempDir(), "GITHUB_REF_NAME=v0.1.0-rc.1", "GITHUB_SHA="+strings.Repeat("0", 40))
	if out, err := badCmd.CombinedOutput(); err == nil {
		t.Fatalf("private-clone accepted mismatched GITHUB_SHA:\n%s", out)
	}
}

// TestPrivateDryRunToolHelper acts as a deterministic cryptographic cosign and
// sha256sum double when invoked by TestPrivateDryRunScript via os.Executable.
func TestPrivateDryRunToolHelper(t *testing.T) {
	tool := os.Getenv("PRIVATE_DRYRUN_TOOL")
	if tool == "" {
		return
	}
	args := strings.Split(os.Getenv("PRIVATE_DRYRUN_ARGS"), "\x1f")
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	relPath := func(path string) string {
		if !filepath.IsAbs(path) {
			return path
		}
		rel, err := filepath.Rel(cwd, path)
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	mustRead := func(path string) []byte {
		data, err := root.ReadFile(relPath(path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	mustWrite := func(path string, data []byte) {
		if err := root.WriteFile(relPath(path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flagVal := func(name string) string {
		for i := 1; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	hasFlag := func(want string) bool {
		for _, a := range args[1:] {
			if a == want {
				return true
			}
		}
		return false
	}
	switch tool {
	case "sha256sum":
		if len(args) != 3 || args[0] != "--check" || args[1] != "--strict" {
			t.Fatalf("unexpected sha256sum args: %q", args)
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(mustRead(args[2])), "\n"), "\n") {
			parts := strings.Split(line, "  ")
			if len(parts) != 2 {
				t.Fatalf("malformed checksum line: %q", line)
			}
			sum := sha256.Sum256(mustRead(parts[1]))
			if hex.EncodeToString(sum[:]) != parts[0] {
				t.Fatalf("checksum mismatch for %s", parts[1])
			}
		}
		os.Exit(0)
	case "cosign":
		switch args[0] {
		case "generate-key-pair":
			prefix := flagVal("--output-key-prefix")
			if len(args) != 3 || prefix == "" {
				t.Fatalf("unexpected generate-key-pair args: %q", args)
			}
			var seed [ed25519.SeedSize]byte
			copy(seed[:], "secruna-private-dry-run-fixture!")
			priv := ed25519.NewKeyFromSeed(seed[:])
			mustWrite(prefix+".key", priv)
			mustWrite(prefix+".pub", priv.Public().(ed25519.PublicKey))
			os.Exit(0)
		case "sign-blob":
			keyPath, outSig, payload := flagVal("--key"), flagVal("--output-signature"), args[len(args)-1]
			if !hasFlag("--yes") || !hasFlag("--tlog-upload=false") || !hasFlag("--use-signing-config=false") || !hasFlag("--new-bundle-format=false") || keyPath == "" || outSig == "" {
				t.Fatalf("missing required private sign-blob flags: %q", args)
			}
			signed := mustRead(payload)
			if os.Getenv("BAD_SIGNATURE") == "yes" {
				signed = append(signed, "other content"...)
			}
			sig := ed25519.Sign(ed25519.PrivateKey(mustRead(keyPath)), signed)
			mustWrite(outSig, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"))
			os.Exit(0)
		case "verify-blob":
			keyPath, sigPath, payload := flagVal("--key"), flagVal("--signature"), args[len(args)-1]
			if !hasFlag("--insecure-ignore-tlog=true") || keyPath == "" || sigPath == "" {
				t.Fatalf("missing required private verify-blob flags: %q", args)
			}
			if os.Getenv("ACCEPT_TAMPER") == "yes" {
				os.Exit(0)
			}
			sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(mustRead(sigPath))))
			if err != nil {
				t.Fatal(err)
			}
			if !ed25519.Verify(ed25519.PublicKey(mustRead(keyPath)), mustRead(payload), sig) {
				_, _ = fmt.Fprintln(os.Stderr, "signature mismatch")
				os.Exit(1)
			}
			os.Exit(0)
		default:
			t.Fatalf("unexpected cosign subcommand: %q", args[0])
		}
	default:
		t.Fatalf("unexpected helper tool: %q", tool)
	}
}

func TestPrivateDryRunScript(t *testing.T) {
	t.Parallel()
	w := releaseModeWorkflow(t)
	script := ""
	for _, step := range w.Jobs["private-self-test"].Steps {
		if step.ID == "dry-run" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing dry-run step in private-self-test")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	archives := []string{
		"secruna_0.1.0_darwin_amd64.tar.gz", "secruna_0.1.0_darwin_arm64.tar.gz",
		"secruna_0.1.0_linux_amd64.tar.gz", "secruna_0.1.0_linux_arm64.tar.gz",
		"secruna_0.1.0_windows_amd64.zip",
	}
	var sumsBuf bytes.Buffer
	for _, name := range archives {
		sum := sha256.Sum256([]byte("archive:" + name + "\n"))
		_, _ = fmt.Fprintf(&sumsBuf, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	for _, tc := range []struct {
		name, failCompare, failSBOM, acceptTamper, badSignature, wantOutput string
		wantOK                                                              bool
	}{
		{"success", "", "", "", "", "changed checksums refused", true},
		{"rebuild mismatch stops before signing", "yes", "", "", "", "rebuild mismatch", false},
		{"empty SBOM stops before signing", "", "yes", "", "", "", false},
		{"tamper acceptance fails closed", "", "", "yes", "", "changed checksums were accepted", false},
		// Only the verification of the unchanged checksums.txt can notice this one.
		{"signature over other content fails closed", "", "", "", "yes", "signature mismatch", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			work, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			runnerTemp, fakePath := filepath.Join(work, "tmp"), filepath.Join(work, "fakebin")
			for _, sub := range []string{"bin", "tmp", "fakebin"} {
				if err := os.MkdirAll(filepath.Join(work, sub), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			makeShim := "#!/bin/sh\nset -eu\nprintf 'make %s\\n' \"$*\" >> \"$TRACE\"\ncase \"$1\" in\n  tools) ;;\n  release-sums) printf '0000000000000000000000000000000000000000000000000000000000000001  linux/amd64\\n' > dist/release/checksums-unsigned.txt ;;\n  rebuild-compare) [ \"${FAIL_COMPARE:-}\" != yes ] || { echo 'rebuild mismatch' >&2; exit 1; }; cmp -s \"${2#WANT=}\" dist/release/checksums-unsigned.txt ;;\n  *) exit 2 ;;\nesac\n"
			goreleaserShim := fmt.Sprintf("#!/bin/sh\nset -eu\nprintf 'goreleaser %%s\\n' \"$*\" >> \"$TRACE\"\n[ \"$*\" = 'release --clean --skip=publish,docker,announce,sign,sbom' ] || { echo \"unexpected goreleaser args: $*\" >&2; exit 2; }\nrm -rf dist/release && mkdir -p dist/release\nfor name in %s; do printf 'archive:%%s\\n' \"$name\" > \"dist/release/$name\"; done\ncat <<'EOF' > dist/release/checksums.txt\n%sEOF\n", strings.Join(archives, " "), sumsBuf.String())
			syftShim := "#!/bin/sh\nset -eu\nprintf 'syft %s\\n' \"$*\" >> \"$TRACE\"\nout=\"${4#spdx-json=}\"\nif [ \"${FAIL_SBOM:-}\" = yes ]; then : > \"$out\"; exit 0; fi\nprintf '{\"spdxVersion\":\"SPDX-2.3\",\"name\":\"%s\"}\\n' \"$2\" > \"$out\"\n"
			goTool := func(tool string) string {
				return fmt.Sprintf("#!/bin/sh\nset -eu\nprintf '%s %%s\\n' \"$*\" >> \"$TRACE\"\nIFS=$(printf '\\037')\nPRIVATE_DRYRUN_TOOL=%s PRIVATE_DRYRUN_ARGS=\"$*\" exec %q -test.run='^TestPrivateDryRunToolHelper$'\n", tool, tool, exe)
			}
			for path, body := range map[string]string{
				filepath.Join(fakePath, "make"):       makeShim,
				filepath.Join(fakePath, "sha256sum"):  goTool("sha256sum"),
				filepath.Join(work, "bin/goreleaser"): goreleaserShim,
				filepath.Join(work, "bin/syft"):       syftShim,
				filepath.Join(work, "bin/cosign"):     goTool("cosign"),
			} {
				if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			tracePath := filepath.Join(work, "trace.log")
			cmd := exec.CommandContext(t.Context(), "bash", "-euc", script)
			cmd.Dir = work
			cmd.Env = []string{
				"PATH=" + fakePath + ":/usr/bin:/bin", "RUNNER_TEMP=" + runnerTemp, "COSIGN_PASSWORD=",
				"REBUILD_SUMS=0000000000000000000000000000000000000000000000000000000000000001  linux/amd64",
				"TRACE=" + tracePath, "FAIL_COMPARE=" + tc.failCompare, "FAIL_SBOM=" + tc.failSBOM, "ACCEPT_TAMPER=" + tc.acceptTamper,
				"BAD_SIGNATURE=" + tc.badSignature,
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantOK {
				t.Fatalf("err=%v, wantOK=%v\noutput:\n%s", err, tc.wantOK, out)
			}
			if tc.wantOutput != "" && !strings.Contains(string(out), tc.wantOutput) {
				t.Fatalf("output missing %q:\n%s", tc.wantOutput, out)
			}
			traceBytes, err := os.ReadFile(tracePath)
			if err != nil {
				t.Fatal(err)
			}
			trace := string(traceBytes)
			if tc.failCompare == "yes" || tc.failSBOM == "yes" {
				if strings.Contains("\n"+trace, "\ncosign ") {
					t.Fatalf("cosign ran despite earlier gate failure:\n%s", trace)
				}
				if tc.failSBOM == "yes" && !strings.Contains("\n"+trace, "\nsyft ") {
					t.Fatalf("expected syft to run before failing on empty SBOM:\n%s", trace)
				}
				return
			}
			if !tc.wantOK {
				return
			}
			for _, name := range archives {
				if info, err := os.Stat(filepath.Join(work, "dist/release", name+".spdx.json")); err != nil || info.Size() == 0 {
					t.Errorf("missing or empty SBOM for %s: err=%v", name, err)
				}
			}
			if info, err := os.Stat(filepath.Join(work, "dist/release/checksums.txt.sig")); err != nil || info.Size() == 0 {
				t.Fatalf("missing checksums.txt.sig: err=%v", err)
			}
			for _, gone := range []string{filepath.Join(runnerTemp, "private-signing/cosign.key"), filepath.Join(runnerTemp, "private-signing/cosign.pub"), filepath.Join(work, "release/cosign.pub")} {
				if _, err := os.Stat(gone); !os.IsNotExist(err) {
					t.Errorf("key file still exists after dry run: %s", gone)
				}
			}
			if ci, si := strings.Index(trace, "make rebuild-compare "), strings.Index(trace, "cosign sign-blob "); ci < 0 || si < 0 || ci >= si {
				t.Fatalf("rebuild-compare must precede cosign sign-blob:\n%s", trace)
			}
			if got := strings.Count(trace, "syft scan file:dist/release/secruna_"); got != 5 {
				t.Fatalf("syft scanned %d archives, want 5:\n%s", got, trace)
			}
		})
	}
}
