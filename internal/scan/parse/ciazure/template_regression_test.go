// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

func requireIncomplete(t *testing.T, p parse.Produced) {
	t.Helper()
	diff(t, "unparsed job and step kinds", p.Unparsed, []parse.Unparsed{{
		Unit: "unit", Path: rootPath, Kinds: []string{model.KindCIJob, model.KindCIStep},
	}})
}

func TestRemoteTemplatesLeaveKindsUnparsed(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"extends: {template: base.yml@shared}\n",
		"stages: [{template: base.yml@shared}]\n",
		"jobs: [{template: base.yml@shared}]\n",
		"steps: [{template: base.yml@shared}]\n",
	} {
		t.Run(strings.Split(body, ":")[0], func(t *testing.T) {
			files := &memFiles{}
			p := run("resources:\n  repositories:\n  - repository: shared\n    name: acme/templates\n    ref: refs/tags/v2\n"+body, files)
			requireIncomplete(t, p)
			diff(t, "diagnostics", codes(p), []string{})
			diff(t, "references", references(p), []string{`"base.yml@shared" "remote" resolved=false`})
			diff(t, "remote ref", at(first(t, p, model.KindCIPipeline), "external_references", "1", "ref"), `"refs/tags/v2"`)
			diff(t, "opened files", files.opened, []string(nil))
		})
	}
}

func TestExtendsVariablesReachJobs(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"steps: [{script: x}]\n",
		"jobs: [{job: build, steps: [{script: x}]}]\n",
		"stages: [{stage: build, jobs: [{job: build, steps: [{script: x}]}]}]\n",
	} {
		files := &memFiles{files: map[string]string{
			"base.yml":  "variables: [{name: base, value: x}, {group: base-group}, {template: vars.yml}]\nextends: {template: inner.yml}\n",
			"vars.yml":  "variables: {fromfile: x}\n",
			"inner.yml": "variables: [{name: inner, value: x}, {group: inner-group}]\n" + body,
		}}
		p := run("variables: [{name: root, value: x}, {group: root-group}]\nextends: {template: base.yml}\n", files)
		job := first(t, p, model.KindCIJob)
		diff(t, "variables", at(job, "reachable_variables", "vars"), `["base","fromfile","inner","root"]`)
		diff(t, "groups", at(job, "reachable_variables", "groups"), `["base-group","inner-group","root-group"]`)
		diff(t, "diagnostics", codes(p), []string{})
		diff(t, "unparsed", p.Unparsed, []parse.Unparsed(nil))
	}
}

// The values and group declarations at the root of an extended template reach
// its jobs with the file that declares them. Its root-level container belongs
// to the implicit job of root-level steps.
func TestExtendsRootSettingsReachJobs(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ body, image string }{
		"steps":  {"container: ubuntu:22.04\nsteps: [{script: x}]\n", `"ubuntu:22.04"`},
		"jobs":   {"jobs: [{job: build, steps: [{script: x}]}]\n", "null"},
		"stages": {"stages: [{stage: build, jobs: [{job: build, steps: [{script: x}]}]}]\n", "null"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := &memFiles{files: map[string]string{
				"base.yml": "variables: [{name: TITLE, value: $(Build.SourceVersionMessage)}, {group: base-group}]\n" + tc.body,
			}}
			p := run("variables: [{name: MODE, value: fast}]\nextends: {template: base.yml}\n", files)
			job := first(t, p, model.KindCIJob)
			diff(t, "values", at(job, "reachable_variables", "env"), `{"MODE":"fast","TITLE":"$(Build.SourceVersionMessage)"}`)
			diff(t, "group", at(job, "variable_groups", "0", "name"), `"base-group"`)
			diff(t, "group level", at(job, "variable_groups", "0", "level"), `"pipeline"`)
			diff(t, "group file", at(job, "variable_groups", "0", "source_file"), `"base.yml"`)
			diff(t, "image", at(job, "image"), tc.image)
			diff(t, "diagnostics", codes(p), []string{})
			diff(t, "unparsed", p.Unparsed, []parse.Unparsed(nil))
		})
	}
}

func TestMappingInsertionsLeaveKindsUnparsed(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"root":  "${{ if parameters.run }}:\n  jobs: [{job: hidden}]\n",
		"stage": "stages:\n- stage: build\n  ${{ if parameters.run }}:\n    jobs: [{job: hidden}]\n",
		"job":   "jobs:\n- job: build\n  ${{ if parameters.run }}:\n    steps: [{script: hidden}]\n",
		"step":  "steps:\n- ${{ if parameters.run }}:\n    script: hidden\n  name: conditional\n",
		"mixed": "jobs:\n- job: build\n  steps: [{script: visible}]\n  ${{ insert }}:\n    steps: [{script: hidden}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			for _, templated := range []bool{false, true} {
				root := body
				files := &memFiles{files: map[string]string{"base.yml": body}}
				if templated {
					root = "extends: {template: base.yml}\n"
				}
				p := run(root, files)
				requireIncomplete(t, p)
				diff(t, "diagnostics", codes(p), []string{})
				if name == "mixed" {
					diff(t, "literal steps", scripts(p), []string{`"visible"`})
				}
			}
		})
	}
}

// Distinct files must share budgets even when no caller deadline is set.
func TestAggregateTemplateBudgets(t *testing.T) {
	for _, tc := range []struct {
		name, template string
		files, opened  int
	}{
		{"bytes", "steps: []\n#" + strings.Repeat("x", parse.MaxFileBytes-len("steps: []\n#")), 6, 4},
		{"nodes", "steps: []\nunused: [" + strings.Repeat("x,", 60_000) + "]\n", 6, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := &countedFiles{memFiles: memFiles{files: map[string]string{}}}
			var root strings.Builder
			root.WriteString("steps:\n")
			for i := range tc.files {
				name := fmt.Sprintf("part%d.yml", i)
				files.files[name] = tc.template
				fmt.Fprintf(&root, "- template: %s\n", name)
			}
			p := run(root.String(), files)
			requireIncomplete(t, p)
			diff(t, "diagnostics", codes(p), []string{"model_limit_exceeded " + rootPath})
			diff(t, "opened files", len(files.opened), tc.opened)
			if tc.name == "bytes" {
				diff(t, "bytes read including root and overflow sentinel", files.bytes+root.Len(), 20<<20+1)
			}
		})
	}
}

type countedFiles struct {
	memFiles
	bytes int
}

func (f *countedFiles) Open(name string) (io.ReadCloser, error) {
	r, err := f.memFiles.Open(name)
	if err != nil {
		return nil, err
	}
	return &countedReader{ReadCloser: r, bytes: &f.bytes}, nil
}

type countedReader struct {
	io.ReadCloser
	bytes *int
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	*r.bytes += n
	return n, err
}

func TestTemplateBudgetBoundaryAndCache(t *testing.T) {
	large := "steps: []\n#" + strings.Repeat("x", parse.MaxFileBytes-len("steps: []\n#"))
	for _, count := range []int{3, 4} {
		files := &countedFiles{memFiles: memFiles{files: map[string]string{}}}
		var root strings.Builder
		root.WriteString("steps:\n")
		for i := range count {
			name := fmt.Sprintf("part%d.yml", i)
			files.files[name] = large
			fmt.Fprintf(&root, "- template: %s\n", name)
		}
		root.WriteString("#" + strings.Repeat("x", parse.MaxFileBytes-root.Len()-1))
		p := run(root.String(), files)
		diff(t, "only three templates fit", len(files.opened), 3)
		diff(t, "read bytes", files.bytes, 3*parse.MaxFileBytes)
		if count == 3 {
			diff(t, "exactly at byte budget", codes(p), []string{})
			diff(t, "complete", p.Unparsed, []parse.Unparsed(nil))
		} else {
			requireIncomplete(t, p)
			diff(t, "over byte budget", codes(p), []string{"model_limit_exceeded " + rootPath})
		}
	}
	files := &countedFiles{memFiles: memFiles{files: map[string]string{"shared.yml": large}}}
	p := run("steps:\n"+strings.Repeat("- template: shared.yml\n", 6), files)
	diff(t, "cached template diagnostics", codes(p), []string{})
	diff(t, "cached template complete", p.Unparsed, []parse.Unparsed(nil))
	diff(t, "cached read once", files.opened, []string{"shared.yml"})
	diff(t, "cached bytes", files.bytes, parse.MaxFileBytes)
}
