// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestRecipes exercises the documented scripts with the real scanner and helper.
func TestRecipes(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, system := range []string{"gitlab", "azure-pipelines", "bitbucket", "circleci"} {
		document, err := os.ReadFile(filepath.Join(root, "docs/ci", system+".md"))
		if err != nil {
			t.Fatal(err)
		}
		blocks := regexp.MustCompile("(?ms)^```yaml\n(.*?)^```$").FindAllSubmatch(document, -1)
		if len(blocks) != 1 {
			t.Fatalf("%s: expected one YAML snippet", system)
		}
		var pipeline map[string]any
		if err := yaml.Unmarshal(blocks[0][1], &pipeline); err != nil {
			t.Fatalf("%s: invalid YAML: %v", system, err)
		}
		for _, problem := range structureProblems(system, pipeline) {
			t.Errorf("%s: %s", system, problem)
		}
	}
	binary := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), filepath.Join(root, "tools/go"), "build", "-trimpath", "-o", binary, "./cmd/secruna")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "integrations/ci/test/recipes_test.sh"), "local", binary)
	run.Dir = root
	out, err := run.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("recipes: %v", err)
	}
}

// at walks nested YAML maps and lists; a missing step yields nil.
func at(node any, path ...any) any {
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := node.(map[string]any)
			if !ok {
				return nil
			}
			node = m[key]
		case int:
			l, ok := node.([]any)
			if !ok || key >= len(l) {
				return nil
			}
			node = l[key]
		}
	}
	return node
}

// structureProblems checks the platform settings that the shell harness cannot execute: reports are uploaded
// after a failed scan, and no branch pipeline gives a pull request's head commit a plain-scan result.
func structureProblems(system string, pipeline map[string]any) []string {
	var problems []string
	switch system {
	case "gitlab":
		if at(pipeline, "secruna", "artifacts", "when") != "always" {
			problems = append(problems, "artifacts are not kept after a failed scan")
		}
		rules, _ := at(pipeline, "secruna", "rules").([]any)
		guard, branch := -1, -1
		for i, rule := range rules {
			condition, _ := at(rule, "if").(string)
			switch {
			case condition == "$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS" && at(rule, "when") == "never":
				guard = i
			case condition == "$CI_COMMIT_BRANCH":
				branch = i
			}
		}
		if guard < 0 || branch < 0 || guard > branch {
			problems = append(problems, "branch pipelines of merge-request branches are not excluded before the branch rule")
		}
	case "azure-pipelines":
		steps, _ := at(pipeline, "jobs", 0, "steps").([]any)
		published := 0
		for _, step := range steps {
			if at(step, "publish") == nil {
				continue
			}
			published++
			if at(step, "condition") != "always()" {
				problems = append(problems, "a report is not published after a failed scan")
			}
		}
		if published != 3 {
			problems = append(problems, "expected three published reports")
		}
	case "bitbucket":
		if at(pipeline, "definitions", "steps", 0, "step", "artifacts", "upload", 0, "capture-on") != "always" {
			problems = append(problems, "artifacts are not captured after a failed scan")
		}
		pipelines, _ := at(pipeline, "pipelines").(map[string]any)
		branches, _ := at(pipelines, "branches").(map[string]any)
		if len(pipelines) != 2 || at(pipelines, "pull-requests", "**") == nil || len(branches) != 1 || branches["main"] == nil {
			problems = append(problems, "pipelines must be pull-requests plus the main branch only, without default")
		}
	case "circleci":
		steps, _ := at(pipeline, "jobs", "secruna", "steps").([]any)
		stored := 0
		for _, step := range steps {
			if at(step, "store_artifacts") == nil {
				continue
			}
			stored++
			if at(step, "store_artifacts", "when") != "always" {
				problems = append(problems, "a report is not stored after a failed scan")
			}
		}
		if stored != 3 {
			problems = append(problems, "expected three stored reports")
		}
	}
	return problems
}
