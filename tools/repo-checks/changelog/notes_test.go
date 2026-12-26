// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changelog_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

const signingWorkflow = "../../release-workflows/.github/workflows/build-sign.yml"

func TestReleaseNotesEntries(t *testing.T) {
	t.Parallel()
	for _, tc := range entryExamples() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := renderNotes(t, replace(t, "- Fix B.", tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("renderer: %v, %s; want valid=%v", err, out, tc.valid)
			}
			if tc.valid && !strings.Contains(out, tc.body) {
				t.Fatalf("renderer lost section content: %s", out)
			}
		})
	}
}

// A dated section inside an HTML comment is not a section of the release.
func TestReleaseNotesRefuseCommentedSection(t *testing.T) {
	t.Parallel()
	if out, err := renderNotes(t, replace(t, "## [1.2.0]", "<!--\n## [1.2.0]")); err == nil {
		t.Fatalf("the renderer succeeded; want a refusal:\n%s", out)
	}
}

// renderNotes runs the release-notes step for the tag v1.2.0 and returns its output.
func renderNotes(t *testing.T, content string) (string, error) {
	t.Helper()
	var script string
	for _, s := range releaseSteps(t) {
		if s.ID == "release-notes" {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatal("missing release-notes step")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dist", "release"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_REF_NAME=v1.2.0", "RELEASE_MODE=private", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestReleaseRequiresChangelog(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			Needs []string
			If    string
			Steps []step
		}
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	gate, ok := w.Jobs["changelog"]
	if !ok || gate.If != "github.event_name == 'push'" {
		t.Fatal("changelog must run for release pushes")
	}
	if !slices.Contains(w.Jobs["build-sign"].Needs, "changelog") {
		t.Fatal("build-sign must need changelog")
	}
	if !slices.ContainsFunc(gate.Steps, func(s step) bool {
		return s.Run == `go run ./tools/repo-checks changelog -tag "$GITHUB_REF_NAME"`
	}) {
		t.Fatal("changelog must check the release tag")
	}
}

type step struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	If   string `yaml:"if"`
	Run  string `yaml:"run"`
}

// releaseSteps returns the steps of job release of the signing workflow.
func releaseSteps(t *testing.T) []step {
	t.Helper()

	data, err := os.ReadFile(signingWorkflow)
	if err != nil {
		t.Fatal(err)
	}

	var w struct {
		Jobs map[string]struct{ Steps []step }
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}

	return w.Jobs["release"].Steps
}

// The release notes are rendered once, before either draft is created, and
// both drafts take their body from that file; a rehearsal renders nothing.
func TestReleaseNotesFeedBothDrafts(t *testing.T) {
	t.Parallel()

	steps := releaseSteps(t)
	notes := slices.IndexFunc(steps, func(s step) bool { return s.ID == "release-notes" })

	if notes < 0 {
		t.Fatal("job release has no step with id release-notes")
	}

	if steps[notes].If != "${{ !inputs.dry-run }}" {
		t.Errorf("release-notes runs on %q, want every release and no rehearsal", steps[notes].If)
	}

	drafts := 0

	for i, s := range steps {
		if !strings.Contains(s.Run, "gh release create") {
			continue
		}

		drafts++

		if i < notes || !strings.Contains(s.Run, "--notes-file dist/release/release-notes.md") || strings.Contains(s.Run, "--notes ") {
			t.Errorf("step %q does not take its body from the release notes rendered before it", s.Name)
		}
	}

	if drafts != 2 {
		t.Errorf("%d steps create a release, want the private and the public draft", drafts)
	}
}

// Integration test of the release-notes renderer of the signing workflow: the
// script of the step runs as the workflow runs it, in a directory that holds
// the changelog and the image digest list; its output is compared with a
// golden file.
func TestReleaseNotesGolden(t *testing.T) {
	t.Parallel()

	script := ""

	for _, s := range releaseSteps(t) {
		if s.ID == "release-notes" {
			script = s.Run
		}
	}

	if script == "" {
		t.Fatal("job release has no step with id release-notes")
	}

	changelogFixture, err := os.ReadFile("testdata/notes/CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}

	digests, err := os.ReadFile("testdata/notes/image-digests.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, tag, mode, golden string
		digests                 bool
	}{
		{"public release: section above the digest list", "v1.2.0", "public", "public.golden.md", true},
		{"private release candidate: section of the version it precedes", "v1.2.0-rc.1", "", "private.golden.md", false},
		{"no section for the version", "v9.9.9", "public", "", true},
		{"section without an entry", "v1.0.0", "public", "", true},
		{"public release without the digest list", "v1.2.0", "public", "", false},
		{"Unreleased is never a release", "vUnreleased", "public", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "dist", "release"), 0o700); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), changelogFixture, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp directory

				t.Fatal(err)
			}

			if tc.digests {
				if err := os.WriteFile(filepath.Join(dir, "dist", "release", "image-digests.md"), digests, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp directory
					t.Fatal(err)
				}
			}

			cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", script)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_REF_NAME=" + tc.tag, "RELEASE_MODE=" + tc.mode, "LC_ALL=C"}
			out, err := cmd.CombinedOutput()

			if tc.golden == "" {
				if err == nil {
					t.Fatalf("the renderer succeeded; want a refusal:\n%s", out)
				}

				return
			}

			if err != nil {
				t.Fatalf("the renderer failed: %v\n%s", err, out)
			}

			got, err := os.ReadFile(filepath.Join(dir, "dist", "release", "release-notes.md"))
			if err != nil {
				t.Fatal(err)
			}

			want, err := os.ReadFile(filepath.Join("testdata", "notes", tc.golden))
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(string(want), string(got)); diff != "" {
				t.Fatalf("release notes (-want +got):\n%s", diff)
			}
		})
	}
}
