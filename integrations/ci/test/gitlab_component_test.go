// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/rules"
)

// python runs the harness interpreter isolated from PYTHON* variables, so
// PYTHONOPTIMIZE on a runner cannot strip the harness's assert statements.
func python(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	return exec.CommandContext(t.Context(), "python3", append([]string{"-I"}, args...)...)
}

func TestGitLabComponentPins(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64) // Synthetic, not a release pin.
	for _, tc := range []struct {
		name, mode, image, first, second string
		flags                            []string
	}{
		{"local", "local", "", "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64), nil},
		{"container", "container", "ghcr.io/secruna/secruna-ci@" + digest, digest, digest, nil},
		{"invalid image", "container", "ghcr.io/secruna/secruna-ci:latest", "", "", nil},
		{"missing image", "container", "", "", "", nil},
		{"invalid mode", "unknown", "", "", "", nil},
		// With asserts stripped every harness check would pass; the harness refuses to run.
		{"assertions disabled", "local", "", "", "", []string{"-O"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := python(t, append(tc.flags, "../../gitlab-component/test/component.py", "--pins")...)
			cmd.Env = []string{"SECRUNA_COMPONENT_MODE=" + tc.mode, "SECRUNA_COMPONENT_IMAGE=" + tc.image}
			out, err := cmd.Output()
			if tc.first == "" {
				if err == nil || len(out) != 0 {
					t.Fatalf("invalid configuration: error=%v, output=%q", err, out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var pins map[string]string
			if err := json.Unmarshal(out, &pins); err != nil {
				t.Fatal(err)
			}
			if len(pins) != 2 || pins["0.2.0"] != tc.first || pins["0.2.1"] != tc.second {
				t.Fatalf("unexpected pins: %v", pins)
			}
		})
	}
}

// TestGitLabComponentSourceTemplate keeps the unrendered source parseable by
// YAML tools, formatters and a self-scan of the component directory.
func TestGitLabComponentSourceTemplate(t *testing.T) {
	source, err := os.ReadFile("../../gitlab-component/templates/scan.yml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(source)))
	var spec struct {
		Spec struct {
			Inputs map[string]any `yaml:"inputs"`
		} `yaml:"spec"`
	}
	var jobs map[string]any
	if err := dec.Decode(&spec); err != nil {
		t.Fatalf("spec document: %v", err)
	}
	if err := dec.Decode(&jobs); err != nil {
		t.Fatalf("job document: %v", err)
	}
	if len(spec.Spec.Inputs) != 8 || jobs["secruna-scan"] == nil {
		t.Fatalf("unexpected source template: %d inputs, jobs %v", len(spec.Spec.Inputs), len(jobs))
	}
}

// gitlabRulesShipped reports whether the built-in catalogue the binary embeds
// holds any GitLab CI rule (catalogue range SCN-621 to SCN-659).
func gitlabRulesShipped(t *testing.T) bool {
	t.Helper()
	names, err := fs.Glob(rules.Files, "*")
	if err != nil {
		t.Fatal(err)
	}
	id := regexp.MustCompile(`^SCN-([0-9]{3})\.yaml$`)
	for _, name := range names {
		if m := id.FindStringSubmatch(name); m != nil {
			if n, _ := strconv.Atoi(m[1]); n >= 621 && n <= 659 {
				return true
			}
		}
	}
	return false
}

func TestGitLabComponent(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The harness owns local/container configuration and fixture pin selection.
	pins := filepath.Join(dir, "pins.json")
	mapping, err := python(t, filepath.Join(root, "integrations/gitlab-component/test/component.py"), "--pins").Output()
	if err != nil {
		t.Fatalf("configure pins: %v", err)
	}
	if err := os.WriteFile(pins, mapping, 0o600); err != nil {
		t.Fatal(err)
	}
	rendered, err := python(t, filepath.Join(root, "integrations/gitlab-component/render.py"), "0.2.0", pins).Output()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(rendered)))
	var spec, jobs map[string]any
	if err := dec.Decode(&spec); err != nil {
		t.Fatal(err)
	}
	if err := dec.Decode(&jobs); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal([]any{spec, jobs})
	if err != nil {
		t.Fatal(err)
	}
	document := filepath.Join(dir, "component.json")
	if err := os.WriteFile(document, data, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "secruna")
	build := exec.CommandContext(t.Context(), filepath.Join(root, "tools/go"), "build", "-trimpath", "-o", binary, "./cmd/secruna")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	t.Run("contract", func(t *testing.T) {
		run := python(t, filepath.Join(root, "integrations/gitlab-component/test/component.py"), document, binary, dir)
		run.Dir = root
		out, err := run.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatalf("component: %v", err)
		}
	})

	// Criterion 4: the source directory and the rendered component report
	// nothing above info. It runs with today's catalogue so it never rots, and
	// is reported as skipped until the GitLab CI rules are built in.
	t.Run("self-scan", func(t *testing.T) {
		renderedDir := filepath.Join(dir, "rendered")
		if err := os.MkdirAll(filepath.Join(renderedDir, "templates"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(renderedDir, "templates/scan.yml"), rendered, 0o600); err != nil {
			t.Fatal(err)
		}
		// The scanner takes one directory inside a git work tree.
		if out, err := exec.CommandContext(t.Context(), "git", "init", "-q", "--template=", renderedDir).CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
		for _, target := range []string{filepath.Join(root, "integrations/gitlab-component"), renderedDir} {
			scan := exec.CommandContext(t.Context(), binary, "scan", "--today", "2026-12-01", "--scope", "repo",
				"--fail-on", "low", "--format", "json", "--", target)
			if out, err := scan.CombinedOutput(); err != nil {
				t.Fatalf("self-scan %s: %v\n%s", target, err, out)
			}
		}
		if !gitlabRulesShipped(t) {
			t.Skip("GitLab CI rules SCN-621 to SCN-659 are not built in yet; criterion 4 is not assessed until they ship") //nolint:forbidigo // named temporary skip the task allows until the GitLab CI rules ship; the final self-scan is a tracked follow-up
		}
	})
}
