// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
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
		for _, problem := range imageProblems(pipeline) {
			t.Errorf("%s: %s", system, problem)
		}
	}
	files, err := os.ReadDir(filepath.Join(root, "docs/ci"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		text, err := os.ReadFile(filepath.Join(root, "docs/ci", file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range proseImageProblems(string(text)) {
			t.Errorf("docs/ci/%s: %s", file.Name(), problem)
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

// TestImageChecksCatchTags is the negative control of the image checks: each mutation must be reported.
func TestImageChecksCatchTags(t *testing.T) {
	for name, document := range map[string]string{
		"circleci extra image": "jobs:\n  a:\n    docker:\n      - image: \"@@CI_IMAGE@@\"\n      - image: alpine:latest\n",
		"gitlab tagged image":  "secruna:\n  image: node:20\n",
		"gitlab image name":    "secruna:\n  image:\n    name: node:20\n",
		"azure container map":  "jobs:\n  - container:\n      image: alpine:3\n",
		"azure floating pool":  "pool:\n  vmImage: ubuntu-latest\n",
	} {
		var pipeline map[string]any
		if err := yaml.Unmarshal([]byte(document), &pipeline); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(imageProblems(pipeline)) == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
	for _, text := range []string{
		"Use `ghcr.io/secruna/secruna-ci:latest` here.",
		"Pull docker.io/library/alpine:3.20 first.",
		"      - image: alpine:latest",
		"  container: mcr.microsoft.com/azurelinux/base/core:3.0",
	} {
		if len(proseImageProblems(text)) == 0 {
			t.Errorf("%q: not reported", text)
		}
	}
	if problems := proseImageProblems("`ghcr.io/secruna/secruna-ci@sha256:<64 lowercase hexadecimal characters>`\n" +
		"  image: \"@@CI_IMAGE@@\""); len(problems) != 0 {
		t.Errorf("pinned references reported: %v", problems)
	}
}

// TestRecipesRefuseStrippedAssertions shows that the harness cannot pass with Python assertions removed.
func TestRecipesRefuseStrippedAssertions(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	// Through the wrapper, PYTHONOPTIMIZE must be ignored, so the usage assertion still fires.
	// t.Setenv sets the variable for this test only; the child processes inherit it.
	t.Setenv("PYTHONOPTIMIZE", "2")
	wrapper := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "integrations/ci/test/recipes_test.sh"), "bogus", "x")
	out, err := wrapper.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "usage: recipes_test.sh") {
		t.Errorf("wrapper with PYTHONOPTIMIZE: err=%v\n%s", err, out)
	}
	// Run directly under -O, the harness must refuse to start.
	direct := exec.CommandContext(t.Context(), "python3", "-O", filepath.Join(root, "integrations/ci/test/fixtures/recipes.py"), "local", "x")
	out, err = direct.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "assertions are disabled") {
		t.Errorf("python3 -O: err=%v\n%s", err, out)
	}
}

var (
	registryReference = regexp.MustCompile(`\b(?:ghcr\.io|docker\.io|quay\.io|gcr\.io|[a-z0-9-]+\.pkg\.dev|mcr\.microsoft\.com|` +
		`registry\.gitlab\.com|public\.ecr\.aws|[a-z0-9-]+\.azurecr\.io)/[^\s` + "`" + `"')]*`)
	poolImage = regexp.MustCompile(`^ubuntu-[0-9]+\.[0-9]+$`)
	imageKey  = regexp.MustCompile(`(?m)^\s*(?:-\s*)?(?:image|container)\s*:\s*([^\s#]+)`)
)

// pinnedImage reports whether a value is the recipe placeholder or an image pinned by digest.
func pinnedImage(value string) bool {
	value = strings.Trim(value, `"'`)
	return value == "@@CI_IMAGE@@" || strings.Contains(value, "@sha256:")
}

// imageProblems walks a parsed pipeline: every container image is the pinned placeholder, and a hosted pool
// image, which cannot carry a digest, names a fixed version rather than a moving label.
func imageProblems(node any) []string {
	var problems []string
	switch n := node.(type) {
	case map[string]any:
		for key, value := range n {
			switch v := value.(type) {
			case string:
				if (key == "image" || key == "container") && !pinnedImage(v) {
					problems = append(problems, key+" "+v+" is not pinned by digest")
				}
				if key == "vmImage" && !poolImage.MatchString(v) {
					problems = append(problems, "pool image "+v+" is not a fixed version")
				}
			case map[string]any:
				if name, ok := v["name"].(string); key == "image" && ok && !pinnedImage(name) {
					problems = append(problems, "image "+name+" is not pinned by digest")
				}
			}
			problems = append(problems, imageProblems(value)...)
		}
	case []any:
		for _, item := range n {
			problems = append(problems, imageProblems(item)...)
		}
	}
	return problems
}

// proseImageProblems checks any text in docs/ci/: registry references and image keys carry a digest.
func proseImageProblems(text string) []string {
	var problems []string
	for _, reference := range registryReference.FindAllString(text, -1) {
		if !strings.Contains(reference, "@sha256:") {
			problems = append(problems, "image reference "+reference+" is not pinned by digest")
		}
	}
	for _, match := range imageKey.FindAllStringSubmatch(text, -1) {
		if !pinnedImage(match[1]) {
			problems = append(problems, "image "+match[1]+" is not pinned by digest")
		}
	}
	return problems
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

// cloneTrust names, per system, where the snippet's script sits and which clone directory it trusts for git.
// CircleCI's CIRCLE_WORKING_DIRECTORY may hold a literal "~/project", so its script trusts the step's directory.
func cloneTrust(system string) (script []any, dir string) {
	switch system {
	case "gitlab":
		return []any{"secruna", "script", 0}, "${CI_PROJECT_DIR:-$PWD}"
	case "azure-pipelines":
		return []any{"jobs", 0, "steps", 1, "script"}, "${BUILD_SOURCESDIRECTORY:-$PWD}"
	case "bitbucket":
		return []any{"definitions", "steps", 0, "step", "script", 0}, "${BITBUCKET_CLONE_DIR:-$PWD}"
	case "circleci":
		return []any{"jobs", "secruna", "steps", 1, "run", "command"}, "$PWD"
	}
	return nil, ""
}

// structureProblems checks the platform settings that the shell harness cannot execute: reports are uploaded
// after a failed scan, and no branch pipeline gives a pull request's head commit a plain-scan result.
func structureProblems(system string, pipeline map[string]any) []string {
	var problems []string
	// The image runs as a non-root user and the runner owns the clone, so git refuses the clone as dubious
	// ownership unless the script trusts it (seen on Bitbucket Cloud; the other runners may do the same).
	path, dir := cloneTrust(system)
	if script, _ := at(pipeline, path...).(string); dir == "" || !strings.Contains(script,
		"export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=\""+dir+"\"") {
		problems = append(problems, "the script does not trust the clone directory for git")
	}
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
		// Webhook-triggered pipelines cannot pass parameters, so pull-request builds rely on the default.
		if base, _ := at(pipeline, "parameters", "base-branch", "default").(string); base == "" {
			problems = append(problems, "base-branch has no default, so webhook pull-request builds cannot run")
		}
		if at(pipeline, "jobs", "secruna", "environment", "SECRUNA_BASE_BRANCH") != "<< pipeline.parameters.base-branch >>" {
			problems = append(problems, "SECRUNA_BASE_BRANCH does not come from the base-branch parameter")
		}
	}
	return problems
}
