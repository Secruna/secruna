// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestCircleCIOrb runs the orb harness with the real scanner and helper. The
// CircleCI CLI is a double that answers with the pinned identity and an offline
// pack of the rendered sources, so this proves the scripts and the wiring, not
// that CircleCI accepts the orb: integrations/circleci-orb/test/validate_test.sh
// asks CircleCI that, online.
func TestCircleCIOrb(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "secruna")
	build := exec.CommandContext(t.Context(), filepath.Join(root, "tools/go"), "build", "-trimpath", "-o", binary, "./cmd/secruna")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	identity, err := exec.CommandContext(t.Context(), binary, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(identity))
	if len(fields) < 2 {
		t.Fatalf("version output %q", identity)
	}
	// The same synthetic pin as the harness in local mode, never a release pin.
	image := fmt.Sprintf("ghcr.io/secruna/secruna-ci@sha256:%x", sha256.Sum256([]byte("orb fixture")))
	source := filepath.Join(dir, "src")
	render := python(t, filepath.Join(root, "integrations/circleci-orb/render.py"), source)
	render.Env = append(render.Environ(), "SECRUNA_CI_IMAGE="+image, "SECRUNA_VERSION="+fields[1])
	if out, err := render.CombinedOutput(); err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "orb.yml"), packOrb(t, source), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	double := "#!/bin/sh\ncase \"$1 ${2:-}\" in\n'version ') echo 'circleci " + pinnedCLI(t, root) + " (0a1b2c3)' ;;\n" +
		"'orb pack') cat '" + filepath.Join(dir, "orb.yml") + "' ;;\n*) exit 2 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "circleci"), []byte(double), 0o700); err != nil {
		t.Fatal(err)
	}
	run := exec.CommandContext(t.Context(), "bash", "-c", `PATH="$1:$PATH" exec bash "$2" local "$3"`, "bash",
		bin, filepath.Join(root, "integrations/ci/test/circleci_orb_test.sh"), binary)
	run.Dir = root
	out, err := run.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("orb: %v", err)
	}
	if !strings.Contains(string(out), "circleci_orb_test: passed (local)") {
		t.Fatal("the harness did not reach its end")
	}
}

// pinnedCLI returns the CLI identity that tool.sh accepts.
func pinnedCLI(t *testing.T, root string) string {
	t.Helper()
	tool, err := os.ReadFile(filepath.Join(root, "integrations/circleci-orb/tool.sh"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^CLI_RELEASE=([0-9a-f.+]+)$`).FindSubmatch(tool)
	if match == nil {
		t.Fatal("tool.sh names no CLI release")
	}
	return string(match[1])
}

// packOrb joins rendered orb sources into one document, as `circleci orb pack`
// does: one section per directory, one entry per file, scripts included.
func packOrb(t *testing.T, source string) []byte {
	t.Helper()
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	include := regexp.MustCompile(`^<<include\(([a-z/.-]+)\)>>$`)
	var resolve func(any) any
	resolve = func(node any) any {
		switch node := node.(type) {
		case map[string]any:
			for key, value := range node {
				node[key] = resolve(value)
			}
		case []any:
			for i, value := range node {
				node[i] = resolve(value)
			}
		case string:
			if match := include.FindStringSubmatch(node); match != nil {
				return string(read(filepath.Join(source, filepath.FromSlash(match[1]))))
			}
		}
		return node
	}
	var orb map[string]any
	if err := yaml.Unmarshal(read(filepath.Join(source, "@orb.yml")), &orb); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"commands", "executors", "jobs"} {
		paths, err := filepath.Glob(filepath.Join(source, kind, "*.yml"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("no orb %s: %v", kind, err)
		}
		section := map[string]any{}
		for _, path := range paths {
			var node map[string]any
			if err := yaml.Unmarshal(read(path), &node); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			section[strings.TrimSuffix(filepath.Base(path), ".yml")] = resolve(node)
		}
		orb[kind] = section
	}
	packed, err := yaml.Marshal(orb)
	if err != nil {
		t.Fatal(err)
	}
	return packed
}
