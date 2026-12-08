// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path/filepath"
	"testing"
)

// The Bitbucket Pipelines row names the root bitbucket-pipelines.yml on
// every operating system and the node kinds its parser produces.
func TestBitbucketCIRows(t *testing.T) {
	t.Parallel()
	want := []Row{{
		Client: "bitbucket-pipelines", Scope: FindingProject, Base: BaseRepo, Path: same("bitbucket-pipelines.yml"),
		Format: "yaml", Parser: "cibitbucket", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
	}}
	eq(t, "rows", BitbucketCIRows(), want)
}

// The walk opens the root bitbucket-pipelines.yml only: the row names the
// file of the repository root, so one below the root is not a pipeline of
// the unit, and the .yaml spelling is not a row of the table.
func TestBitbucketCIWalkOpensRootFileOnly(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "bitbucket-pipelines.yml"), "pipelines:\n  default:\n    - step:\n        script: [make]\n")
	writeFile(t, filepath.Join(dir, "bitbucket-pipelines.yaml"), "pipelines: {}\n")
	writeFile(t, filepath.Join(dir, "sub", "bitbucket-pipelines.yml"), "pipelines: {}\n")

	res, c := walkCounted(t, WalkConfig{Patterns: RepoPatterns(BitbucketCIRows())}, dir)
	want := []string{"bitbucket-pipelines.yml"}
	eq(t, "candidates", filePaths(res), want)
	eq(t, "opened files", c.ops("open"), want)
	f := fileByPath(t, res, "bitbucket-pipelines.yml")
	eq(t, "client", f.Pattern.Client, "bitbucket-pipelines")
	eq(t, "format", f.Pattern.Format, "yaml")
	if f.Content == nil || f.Refused != "" {
		t.Errorf("content read = %v, refused %q; want read", f.Content != nil, f.Refused)
	}
}
