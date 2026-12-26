// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/policy"
)

// TestGenPolicyIsDeterministic: two runs of the command write the same bytes (acceptance 1).
func TestGenPolicyIsDeterministic(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	var files [2][]byte

	for i := range files {
		out := filepath.Join(dir, []string{"a.json", "b.json"}[i])

		var stdout, stderr bytes.Buffer
		if code := run([]string{"gen-policy", "--rules", "200", "--scopes", "20", "--mcp-servers", "50", "--out", out}, &stdout, &stderr); code != exitOK {
			t.Fatalf("run %d: exit %d, stderr %q", i, code, stderr.String())
		}

		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}

		files[i] = raw
	}

	if len(files[0]) == 0 || !bytes.Equal(files[0], files[1]) {
		t.Fatalf("two runs differ or are empty (%d and %d bytes)", len(files[0]), len(files[1]))
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"gen-policy"}, &stdout, &stderr); code != exitOK || !bytes.Equal(stdout.Bytes(), files[0]) {
		t.Fatalf("default flags to standard output: exit %d, %d bytes, want the 200/20/50 policy", code, stdout.Len())
	}
}

// TestGenPolicyValidates: the generated policy passes every stage of policy validation, the
// engine of guard validate, as the user layer the hook reads.
func TestGenPolicyValidates(t *testing.T) {
	t.Parallel()

	raw, err := genPolicy(200, 20, 50)
	if err != nil {
		t.Fatal(err)
	}

	res := policy.Validate([]policy.Input{{Data: raw, File: "policy.yaml", Layer: policy.LayerUser}}, policy.CheckOptions{})
	if !res.Valid || res.Errors != 0 {
		t.Fatalf("not valid: %d errors, %d failed tests: %v", res.Errors, res.TestsFailed, res.Diagnostics)
	}
}

// TestGenPolicyPassesGuardValidate: the file that gen-policy writes is valid for the command
// line itself, secruna guard validate FILE, which adds the built-in layer.
func TestGenPolicyPassesGuardValidate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	bin := filepath.Join(dir, "secruna")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	// `go test` puts the go command of its own toolchain first on PATH, on every platform.
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}

	validate := func(file string) (string, error) {
		cmd := exec.CommandContext(t.Context(), bin, "guard", "validate", file)
		cmd.Env = append(os.Environ(), "SECRUNA_HOME="+dir)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	good := filepath.Join(dir, "policy.yaml")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"gen-policy", "--rules", "200", "--scopes", "20", "--mcp-servers", "50", "--out", good}, &stdout, &stderr); code != exitOK {
		t.Fatalf("gen-policy: exit %d, stderr %q", code, stderr.String())
	}

	if out, err := validate(good); err != nil {
		t.Errorf("guard validate refuses the generated policy: %v\n%s", err, out)
	}

	// The same command refuses a broken copy, so a pass above means something.
	raw, err := genPolicy(200, 20, 50)
	if err != nil {
		t.Fatal(err)
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, bytes.Replace(raw, []byte(`"then": "blocked"`), []byte(`"then": "perhaps"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := validate(bad); err == nil {
		t.Errorf("guard validate accepts a broken policy:\n%s", out)
	}
}

// TestGenPolicyRuleMix: the rule mix of guard-runtime §20.1 item 1.
func TestGenPolicyRuleMix(t *testing.T) {
	t.Parallel()

	raw, err := genPolicy(200, 20, 50)
	if err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Rules  []struct{ When map[string]any } `json:"rules"`
		Scopes map[string]any                  `json:"scopes"`
		MCP    struct {
			Servers map[string]any `json:"servers"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	got := map[string]int{}

	for _, r := range doc.Rules {
		got[family(r.When)]++
	}

	want := map[string]int{"shell": 80, "path": 40, "mcp": 30, "host": 20, "args_match": 20, "command_regex": 10}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("rule mix (-want +got):\n%s", diff)
	}

	if len(doc.Scopes) != 20 || len(doc.MCP.Servers) != 50 {
		t.Errorf("scopes %d, servers %d; want 20 and 50", len(doc.Scopes), len(doc.MCP.Servers))
	}
}

func family(when map[string]any) string {
	has := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := when[k]; ok {
				return true
			}
		}

		return false
	}

	switch {
	case has("mcp"):
		return "mcp"
	case has("host_in", "host_not_in"):
		return "host"
	case has("args_match"):
		return "args_match"
	case has("command_regex"):
		return "command_regex"
	case has("path_in", "path_any_in", "path_glob", "path_not_in"):
		return "path"
	}

	return "shell"
}

// TestGenPolicyRefusesBadFlags: out-of-range or unknown input writes nothing and does not succeed.
func TestGenPolicyRefusesBadFlags(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--rules", "0"},
		{"--rules", "100001"},
		{"--scopes", "0"},
		{"--mcp-servers", "-1"},
		{"--scopes", "5000"},
		{"--rules", "x"},
		{"extra"},
		{"--unknown"},
	} {
		out := filepath.Join(t.TempDir(), "p.json")

		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"gen-policy", "--out", out}, args...), &stdout, &stderr); code == exitOK {
			t.Errorf("%q: exit 0", args)
		}

		if _, err := os.Stat(out); err == nil || stdout.Len() != 0 {
			t.Errorf("%q: wrote output", args)
		}
	}
}
