// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path/filepath"
	"testing"
)

// The GitLab CI row names the root .gitlab-ci.yml on every operating system
// and the node kinds its parser produces.
func TestGitLabCIRows(t *testing.T) {
	t.Parallel()
	want := []Row{{
		Client: "gitlab-ci", Scope: FindingProject, Base: BaseRepo, Path: same(".gitlab-ci.yml"),
		Format: "yaml", Parser: "cigitlab", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
	}}
	eq(t, "rows", GitLabCIRows(), want)
}

// The walk opens the root .gitlab-ci.yml only: the local files it includes
// are named by its content and read by the parser through the unit reader,
// and a .gitlab-ci.yml below the root is not a pipeline of the unit.
func TestGitLabCIWalkOpensRootFileOnly(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".gitlab-ci.yml"), "include:\n  - local: ci/build.yml\n")
	writeFile(t, filepath.Join(dir, "ci", "build.yml"), "build:\n  script: [make]\n")
	writeFile(t, filepath.Join(dir, "sub", ".gitlab-ci.yml"), "job:\n  script: [make]\n")

	res, c := walkCounted(t, WalkConfig{Patterns: RepoPatterns(GitLabCIRows())}, dir)
	want := []string{".gitlab-ci.yml"}
	eq(t, "candidates", filePaths(res), want)
	eq(t, "opened files", c.ops("open"), want)
	f := fileByPath(t, res, ".gitlab-ci.yml")
	eq(t, "client", f.Pattern.Client, "gitlab-ci")
	eq(t, "format", f.Pattern.Format, "yaml")
	if f.Content == nil || f.Refused != "" {
		t.Errorf("content read = %v, refused %q; want read", f.Content != nil, f.Refused)
	}
}
