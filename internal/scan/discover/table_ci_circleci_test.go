// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path/filepath"
	"testing"
)

// The CircleCI rows name .circleci/config.yml and every YAML file below
// .circleci on every operating system, and the node kinds of their parser.
// The catalogue gives the second row no depth of its own: it spans every
// level the repository walk enters.
func TestCircleCIRows(t *testing.T) {
	t.Parallel()
	row := func(p string, depth int) Row {
		return Row{
			Client: "circleci", Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth,
			Format: "yaml", Parser: "cicircleci", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
		}
	}
	eq(t, "rows", CircleCIRows(), []Row{row(".circleci/config.yml", 0), row(".circleci/**/*.y*ml", MaxWalkDepth)})
}

// The walk opens the YAML files below the .circleci directory of the unit
// root and nothing else: not another file type, not a .circleci directory
// further down, not a YAML file elsewhere.
func TestCircleCIWalkOpensCircleCIFilesOnly(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	const job = "version: 2.1\njobs:\n  build:\n    docker: [{image: cimg/base:2024.06}]\n    steps: [checkout]\n"
	for _, p := range []string{
		".circleci/config.yml", ".circleci/continue_config.yaml", ".circleci/workflows/deploy.yml",
		".circleci/a/b/c/d/e/f/deep.yml", ".circleci/README.md", ".circleci/build.sh", "sub/.circleci/config.yml", "ci/other.yml",
	} {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(p)), job)
	}

	res, c := walkCounted(t, WalkConfig{Patterns: RepoPatterns(CircleCIRows())}, dir)
	want := []string{".circleci/a/b/c/d/e/f/deep.yml", ".circleci/config.yml", ".circleci/continue_config.yaml", ".circleci/workflows/deploy.yml"}
	eq(t, "candidates", filePaths(res), want)
	eq(t, "opened files", c.ops("open"), want)
	for _, p := range want {
		f := fileByPath(t, res, p)
		eq(t, p+": client", f.Pattern.Client, "circleci")
		eq(t, p+": format", f.Pattern.Format, "yaml")
		if f.Content == nil || f.Refused != "" {
			t.Errorf("%s: content read = %v, refused %q; want read", p, f.Content != nil, f.Refused)
		}
	}
}
