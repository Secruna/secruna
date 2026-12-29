// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	caskCheck    = "../../release/cask-check.sh"
	caskTemplate = "../../release/secruna.rb.tmpl"
)

// caskSums is a checksums.txt of version with one digest per archive.
func caskSums(version string) string {
	return strings.Repeat("a", 64) + "  secruna_" + version + "_darwin_amd64.tar.gz\n" +
		strings.Repeat("b", 64) + "  secruna_" + version + "_darwin_arm64.tar.gz\n" +
		strings.Repeat("c", 64) + "  secruna_" + version + "_linux_amd64.tar.gz\n" +
		strings.Repeat("d", 64) + "  secruna_" + version + "_linux_arm64.tar.gz\n" +
		strings.Repeat("e", 64) + "  secruna_" + version + "_windows_amd64.zip\n"
}

// renderedCask is the cask of version, as GoReleaser renders it from the
// archives of caskSums: it writes the version as #{version} wherever it occurs
// in a URL, so the tag v<version> of a release becomes v#{version} (the cask of
// v0.1.8), while a snapshot version does not occur in the tag.
func renderedCask(t *testing.T, version, tag string) string {
	t.Helper()

	template, err := os.ReadFile(caskTemplate)
	if err != nil {
		t.Fatal(err)
	}

	tagForm := tag
	if tag == "v"+version {
		tagForm = "v#{version}"
	}

	return strings.NewReplacer("@VERSION@", version, "@TAG@", tagForm,
		"@SHA256_darwin_amd64@", strings.Repeat("a", 64), "@SHA256_darwin_arm64@", strings.Repeat("b", 64),
		"@SHA256_linux_amd64@", strings.Repeat("c", 64), "@SHA256_linux_arm64@", strings.Repeat("d", 64),
	).Replace(string(template))
}

// The check accepts exactly the cask that the template and checksums.txt give.
// Every other byte is refused: a cask is Ruby code that Homebrew runs, and
// secruna.rb itself has no signature.
func TestCaskCheckAcceptsOnlyTheRenderedCask(t *testing.T) {
	t.Parallel()

	const version, tag, snapshot = "1.2.3", "v1.2.3", "1.2.3-SNAPSHOT-abc1234"

	cask, sums := renderedCask(t, version, tag), caskSums(version)

	const (
		equal   = "equals the template"
		differs = "the cask is not the one that the template and checksums.txt give"
		listed  = "checksums.txt does not list secruna_1.2.3_darwin_amd64.tar.gz exactly once"
		usage   = "not a version and a tag"
	)

	for _, tc := range []struct{ name, cask, sums, version, tag, says string }{
		{"release", cask, sums, version, tag, equal},
		{"snapshot", renderedCask(t, snapshot, tag), caskSums(snapshot), snapshot, tag, equal},
		{"another digest", strings.Replace(cask, strings.Repeat("a", 64), strings.Repeat("f", 64), 1), sums, version, tag, differs},
		{"digests exchanged", strings.NewReplacer("aaaa", "bbbb", "bbbb", "aaaa").Replace(cask), sums, version, tag, differs},
		{"another host", strings.Replace(cask, "https://github.com/secruna/secruna/releases", "https://example.com/releases", 1), sums, version, tag, differs},
		{"code added", strings.Replace(cask, "  zap ", "  postflight do\n    system \"true\"\n  end\n\n  zap ", 1), sums, version, tag, differs},
		{"text after the end", cask + "system \"true\"\n", sums, version, tag, differs},
		{"another version", renderedCask(t, "1.2.2", "v1.2.2"), sums, version, tag, differs},
		{"release with the tag written out", strings.ReplaceAll(cask, "download/v#{version}/", "download/"+tag+"/"), sums, version, tag, differs},
		{"empty cask", "", sums, version, tag, differs},
		{"empty checksums", cask, "", version, tag, listed},
		{"archive listed twice", cask, sums + sums, version, tag, listed},
		{"archive without a digest", cask, strings.Replace(sums, strings.Repeat("a", 64), "a", 1), version, tag, listed},
		{"empty version", cask, sums, "", tag, usage},
		{"version with a pattern", cask, sums, "1.2.*", tag, usage},
		{"empty tag", cask, sums, version, "", usage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeMode(t, filepath.Join(dir, "secruna.rb"), tc.cask, 0o600)
			writeMode(t, filepath.Join(dir, "checksums.txt"), tc.sums, 0o600)

			cmd := exec.CommandContext(t.Context(), "bash", caskCheck, filepath.Join(dir, "secruna.rb"), filepath.Join(dir, "checksums.txt"), tc.version, tc.tag)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + dir}

			if out, err := cmd.CombinedOutput(); (err == nil) != (tc.says == equal) || !strings.Contains(string(out), tc.says) {
				t.Fatalf("err = %v, want %q; output:\n%s", err, tc.says, out)
			}
		})
	}
}

// The snapshot job compares the cask of GoReleaser with the template, so that
// a change of either is seen before a release needs them to agree.
func TestSnapshotJobComparesTheCaskWithTheTemplate(t *testing.T) {
	t.Parallel()

	step := snapshotStepByID(t, "cask-check")
	if step.If != "" || !strings.Contains(step.Run, "tools/release/cask-check.sh dist/release/homebrew/Casks/secruna.rb dist/release/checksums.txt ") {
		t.Fatalf("cask-check: if = %q, run:\n%s", step.If, step.Run)
	}
}

// Job cask-publish compares the cask only after cosign has accepted the
// signature of checksums.txt, commits it only after the comparison, and hands
// the tap token to the last step alone.
func TestCaskPublishVerifiesBeforeItReadsTheTapToken(t *testing.T) {
	t.Parallel()

	steps := releaseModeWorkflow(t).Jobs["cask-publish"].Steps
	want := []struct{ id, command string }{
		{"cask-signature", `bin/cosign verify-blob --bundle "$RUNNER_TEMP/cask/checksums.txt.sigstore.json"`},
		{"cask-check", `tools/release/cask-check.sh "$RUNNER_TEMP/cask/secruna.rb" "$RUNNER_TEMP/cask/checksums.txt" "${TAG#v}" "$TAG"`},
		{"cask-commit", `gh api --silent --method PUT "$file"`},
	}
	next := 0

	for i, step := range steps {
		if next < len(want) && step.ID == want[next].id {
			if step.If != "" || !strings.Contains(step.Run, want[next].command) {
				t.Errorf("step %s: if = %q, want no condition and the command %s in:\n%s", step.ID, step.If, want[next].command, step.Run)
			}

			next++
		}

		for name, value := range step.Env {
			if strings.Contains(value, "HOMEBREW_TAP_TOKEN") && i != len(steps)-1 {
				t.Errorf("step %d (%s) reads the tap token as %s before the last step", i, step.Name, name)
			}
		}
	}

	if next != len(want) || steps[len(steps)-1].ID != "cask-commit" {
		t.Fatalf("cask-publish runs %d of the steps %v in this order, or cask-commit is not its last step", next, want)
	}
}

// ghDouble answers the two API calls of the commit step. READ is the answer
// to the read: a blob id, or an HTTP status that fails it; WRITE is empty or
// an HTTP status that fails the write.
const ghDouble = `#!/bin/sh
printf '%s\n' "$*" >> "$TRACE"
case " $* " in
  *" --method PUT "*) [ -z "$WRITE" ] || { echo "gh: refused (HTTP $WRITE)" >&2; exit 1; } ;;
  *) case "$READ" in
       [45]??) echo "refused"; echo "gh: refused (HTTP $READ)" >&2; exit 1 ;;
       *) echo "$READ" ;;
     esac ;;
esac
`

// The commit step replaces the cask of the tap by its blob id, creates it only
// when the tap answers 404, and otherwise fails without a write. It names the
// token as the likely cause when the tap refuses it.
func TestCaskCommitStepWritesTheCaskOrFails(t *testing.T) {
	t.Parallel()

	script := ""

	for _, step := range releaseModeWorkflow(t).Jobs["cask-publish"].Steps {
		if step.ID == "cask-commit" {
			script = step.Run
		}
	}

	if script == "" {
		t.Fatal("cask-publish has no step cask-commit")
	}

	blob := strings.Repeat("0", 40)

	for _, tc := range []struct {
		name, token, read, write string
		ok, writes, withBlob     bool
		says                     string
	}{
		{name: "replaced", token: "fixture", read: blob, ok: true, writes: true, withBlob: true},
		{name: "first cask", token: "fixture", read: "404", ok: true, writes: true},
		{name: "expired token", token: "fixture", read: "401", says: "::error::the tap cannot be read: HOMEBREW_TAP_TOKEN"},
		{name: "forbidden", token: "fixture", read: "403", says: "::error::the tap cannot be read: HOMEBREW_TAP_TOKEN"},
		{name: "server error", token: "fixture", read: "502", says: "HTTP 502"},
		{name: "empty blob id", token: "fixture", says: "::error::"},
		{name: "write refused", token: "fixture", read: blob, write: "403", writes: true, withBlob: true},
		{name: "no token", read: blob, says: "::error::the secret HOMEBREW_TAP_TOKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			trace := filepath.Join(dir, "trace")
			writeMode(t, trace, "", 0o600)
			writeMode(t, filepath.Join(dir, "gh"), ghDouble, 0o700)
			writeMode(t, filepath.Join(dir, "secruna.rb"), caskFixture, 0o600)

			cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
			cmd.Dir = dir
			cmd.Env = []string{
				"PATH=" + dir + ":/usr/bin:/bin", "RUNNER_TEMP=" + dir, "TAG=v1.2.3", "TRACE=" + trace,
				"GH_TOKEN=" + tc.token, "READ=" + tc.read, "WRITE=" + tc.write,
			}

			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok || !strings.Contains(string(out), tc.says) {
				t.Fatalf("err = %v, want ok = %v and %q; output:\n%s", err, tc.ok, tc.says, out)
			}

			calls, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}

			write := "--method PUT repos/secruna/homebrew-tap/contents/Casks/secruna.rb -f message=secruna v1.2.3 -f content=" +
				base64.StdEncoding.EncodeToString([]byte(caskFixture))
			if got := strings.Contains(string(calls), write); got != tc.writes {
				t.Errorf("wrote the cask = %v, want %v; calls:\n%s", got, tc.writes, calls)
			}

			if got := strings.Contains(string(calls), "-f sha="+blob); got != tc.withBlob {
				t.Errorf("named the replaced blob = %v, want %v; calls:\n%s", got, tc.withBlob, calls)
			}
		})
	}
}

func writeMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
