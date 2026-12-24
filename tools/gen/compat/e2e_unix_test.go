// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// issueStep returns the script of the issue job of client-compat.yml.
func issueStep(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "client-compat.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	for _, s := range w.Jobs["issue"].Steps {
		if s.Run != "" {
			return s.Run
		}
	}
	t.Fatal("the issue job has no script")
	return ""
}

// TestWorkflowIssueOnce runs the script of the issue job with a stub gh: a run whose title is that
// of an open issue comments on it, any other run opens an issue, and a list that cannot be read
// opens one too (a failed run is never silent).
func TestWorkflowIssueOnce(t *testing.T) {
	const title = "client-compat: failure on Codex 0.172.0"
	script := issueStep(t)
	for _, tc := range []struct {
		name, title, open, listExit, want string
	}{
		{"no open issue", title, "", "0", "create --title " + title},
		{"same title open", title, "12 other\n7 " + title + "\n", "0", "comment 7"},
		{"longer title open", title, "7 " + title + "1\n", "0", "create --title " + title},
		{"list fails", title, "", "1", "create --title " + title},
		{"no client recorded", "", "", "0", "create --title client-compat: the run failed before any client was recorded"},
		{"no client recorded, open", "", "3 client-compat: the run failed before any client was recorded\n", "0", "comment 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			stub := "#!/bin/sh\nif [ \"$2\" = list ]; then printf '%s' \"$OPEN_ISSUES\"; exit \"$LIST_EXIT\"; fi\nshift\necho \"$*\" >> \"$CALLS\"\n"
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "CALLS="+calls,
				"OPEN_ISSUES="+tc.open, "LIST_EXIT="+tc.listExit, "TITLE="+tc.title, "RUN_URL=https://example.com/runs/1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			b, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.TrimSpace(string(b))
			if strings.Contains(got, "\n") || !strings.HasPrefix(got, tc.want+" --body ") || !strings.Contains(got, "https://example.com/runs/1") {
				t.Errorf("gh issue calls:\n%s\nwant one: %s", got, tc.want)
			}
		})
	}
}

// TestGuardStatusUntestedVersion builds secruna with the table generated from a matrix with runs
// and asserts that `guard status` prints untested_version for a client newer than the highest
// passing version and for no client at it.
func TestGuardStatusUntestedVersion(t *testing.T) {
	dir := t.TempDir()
	src, err := goSource(sampleMatrix())
	if err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Abs(filepath.Join("..", "..", "..", goPath))
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{target: filepath.Join(dir, "compat.gen.go")}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"compat.gen.go": src, "overlay.json": overlay} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "secruna")
	build := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-overlay="+filepath.Join(dir, "overlay.json"), "-o", bin, "../../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	for _, tc := range []struct {
		name, claude, codex string
		untested            []string
	}{
		{"at the highest tested versions", "2.1.280", "0.172.0", nil},
		{"newer Claude Code", "2.1.281", "0.172.0", []string{"claude-code"}},
		{"newer Codex", "2.1.280", "0.173.0", []string{"codex"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			var installs []map[string]string
			for client, v := range map[string]string{"claude-code": tc.claude, "codex": tc.codex} {
				installs = append(installs, map[string]string{"client": client, "client_version": v, "scope": "user", "mode": "enforce"})
			}
			applied, err := json.Marshal(map[string]any{"schema": "secruna.applied/v1", "revision": 1, "installs": installs})
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(home, ".secruna", "state")
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "applied.json"), applied, 0o600); err != nil {
				t.Fatal(err)
			}
			// The exit code is not asserted: this home has no policy and no registrations.
			cmd := exec.CommandContext(t.Context(), bin, "guard", "status", "--json")
			cmd.Env = []string{"HOME=" + home, "SECRUNA_HOME=" + filepath.Join(home, ".secruna"), "PATH=" + os.Getenv("PATH")}
			out, _ := cmd.Output()
			var doc struct {
				Clients []struct {
					Client string
					Gaps   []string
				}
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			var untested []string
			for _, c := range doc.Clients {
				if slices.Contains(c.Gaps, "untested_version") {
					untested = append(untested, c.Client)
				}
			}
			if len(doc.Clients) == 0 || !slices.Equal(untested, tc.untested) {
				t.Errorf("untested_version for %v, want %v:\n%s", untested, tc.untested, out)
			}
		})
	}
}
