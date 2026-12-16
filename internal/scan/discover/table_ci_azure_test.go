// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path/filepath"
	"testing"
)

// The Azure Pipelines rows find the pipeline files at the unit root and
// under .azure-pipelines, and nothing else.
func TestCIAzureRowsFindPipelineFiles(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	for _, p := range []string{
		"azure-pipelines.yml", "azure-pipelines.yaml",
		".azure-pipelines/ci.yml", ".azure-pipelines/release.yaml", ".azure-pipelines/templates/steps/build.yml",
		// Not rows: other names, other directories, other extensions.
		"sub/azure-pipelines.yml", "pipelines/ci.yml", ".azure-pipelines/notes.md", "azure-pipelines.yml.bak",
	} {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(p)), "steps: []\n")
	}
	res, c := walkCounted(t, WalkConfig{Patterns: RepoPatterns(CIAzureRows())}, dir)
	want := []string{
		".azure-pipelines/ci.yml", ".azure-pipelines/release.yaml", ".azure-pipelines/templates/steps/build.yml",
		"azure-pipelines.yaml", "azure-pipelines.yml",
	}
	eq(t, "candidates", filePaths(res), want)
	eq(t, "opened files", c.ops("open"), want)
	for _, f := range res.Files {
		if f.Pattern.Client != ClientAzurePipelines || f.Pattern.Scope != FindingProject || f.Pattern.Format != "yaml" {
			t.Errorf("%s: client %q scope %q format %q", f.Path, f.Pattern.Client, f.Pattern.Scope, f.Pattern.Format)
		}
	}
}

// A local template path stays inside the unit or is refused.
func TestAzureTemplatePath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		includer, ref, want string
		ok                  bool
	}{
		{"azure-pipelines.yml", "templates/build.yml", "templates/build.yml", true},
		{".azure-pipelines/ci.yml", "steps/test.yml", ".azure-pipelines/steps/test.yml", true},
		{".azure-pipelines/ci.yml", "../templates/a.yml", "templates/a.yml", true},
		{".azure-pipelines/jobs/a.yml", "/templates/b.yml", "templates/b.yml", true},
		{"azure-pipelines.yml", "./a/../b.yml", "b.yml", true},
		{"azure-pipelines.yml", "../outside.yml", "", false},
		{".azure-pipelines/ci.yml", "../../outside.yml", "", false},
		{"azure-pipelines.yml", "/../outside.yml", "", false},
		{"azure-pipelines.yml", "", "", false},
		{"azure-pipelines.yml", "/", "", false},
		{"azure-pipelines.yml", "..", "", false},
		{"azure-pipelines.yml", "a\x00b.yml", "", false},
		{"azure-pipelines.yml", `..\outside.yml`, "", false},
		{".azure-pipelines/ci.yml", `..\..\outside.yml`, "", false},
		{"azure-pipelines.yml", `templates/..\..\outside.yml`, "", false},
		{"azure-pipelines.yml", `C:\outside.yml`, "", false},
		{"azure-pipelines.yml", "C:/outside.yml", "", false},
		{"azure-pipelines.yml", "C:outside.yml", "", false},
		{"azure-pipelines.yml", `\\example.test\share\outside.yml`, "", false},
		{"azure-pipelines.yml", `\outside.yml`, "", false},
		{"azure-pipelines.yml", "steps.yml:stream", "", false},
		{"azure-pipelines.yml", `bad\dir/../steps.yml`, "", false},
		{"azure-pipelines.yml", "bad:dir/../steps.yml", "", false},
		{`..\outside/ci.yml`, "steps.yml", "", false},
		{"C:/outside/ci.yml", "steps.yml", "", false},
	} {
		got, ok := AzureTemplatePath(tc.includer, tc.ref)
		if got != tc.want || ok != tc.ok {
			t.Errorf("AzureTemplatePath(%q, %q) = %q, %v; want %q, %v", tc.includer, tc.ref, got, ok, tc.want, tc.ok)
		}
	}
}
