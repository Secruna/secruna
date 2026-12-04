// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestGitLabComponentPins(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64) // Synthetic, not a release pin.
	for _, tc := range []struct {
		name, mode, image, first, second string
	}{
		{"local", "local", "", "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)},
		{"container", "container", "ghcr.io/secruna/secruna-ci@" + digest, digest, digest},
		{"invalid image", "container", "ghcr.io/secruna/secruna-ci:latest", "", ""},
		{"missing image", "container", "", "", ""},
		{"invalid mode", "unknown", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "python3", "../../gitlab-component/test/component.py", "--pins")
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

func TestGitLabComponent(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The harness owns local/container configuration and fixture pin selection.
	pins := filepath.Join(dir, "pins.json")
	configure := exec.CommandContext(t.Context(), "python3", filepath.Join(root, "integrations/gitlab-component/test/component.py"), "--pins")
	mapping, err := configure.Output()
	if err != nil {
		t.Fatalf("configure pins: %v", err)
	}
	if err := os.WriteFile(pins, mapping, 0o600); err != nil {
		t.Fatal(err)
	}
	render := exec.CommandContext(t.Context(), "python3", filepath.Join(root, "integrations/gitlab-component/render.py"), "0.2.0", pins)
	rendered, err := render.Output()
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
	run := exec.CommandContext(t.Context(), "python3", filepath.Join(root, "integrations/gitlab-component/test/component.py"), document, binary, dir)
	run.Dir = root
	out, err := run.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("component: %v", err)
	}
}
