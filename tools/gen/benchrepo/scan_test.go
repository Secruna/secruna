// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
)

// scanReport is the part of secruna.scan/v1 that assertScan reads.
type scanReport struct {
	Run struct {
		Complete         bool   `json:"complete"`
		FilesExamined    int    `json:"files_examined"`
		IncompleteReason string `json:"incomplete_reason"`
	} `json:"run"`
	Units []struct {
		ID            string `json:"id"`
		FilesExamined int    `json:"files_examined"`
		GitIndex      string `json:"git_index"`
	} `json:"units"`
	Inventory struct {
		Clients []struct {
			Client      string   `json:"client"`
			ConfigFiles []string `json:"config_files"`
		} `json:"clients"`
		Workflows []struct {
			Path      string            `json:"path"`
			AgentJobs []json.RawMessage `json:"agent_jobs"`
		} `json:"workflows"`
	} `json:"inventory"`
	Diagnostics []schema.Diagnostic `json:"diagnostics"`
}

// withoutClock runs f on a fake clock, which stands still while any goroutine
// works, and fails when time passes all the same. The scan bounds each file
// and each detector by wall time; on the real clock a busy machine uses these
// bounds up and small files are reported as parse_timeout.
func withoutClock(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		f(t)
		if d := time.Since(start); d != 0 {
			t.Fatalf("%s of clock time passed: the result depends on the speed of the machine", d)
		}
	})
}

// runScan runs `secruna scan DIR` in process, as the binary's main does.
func runScan(t *testing.T, dir string) scanReport {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := []string{"scan", dir, "--scope", "repo", "--format", "json", "--deterministic", "--fail-on", "none", "--quiet"}
	withoutClock(t, func(t *testing.T) {
		if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{Version: "0.0.0"}); code != cli.ExitOK {
			t.Fatalf("secruna scan: code=%d stderr=%s", code, stderr.String())
		}
	})
	var rep scanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// denied lists the paths of permission_denied diagnostics.
func denied(rep scanReport) []string {
	var out []string
	for _, d := range rep.Diagnostics {
		if d.Code == discover.DiagPermissionDenied {
			out = append(out, d.Path)
		}
	}
	return out
}

// takeTimeouts removes the parse_timeout entries from diags, which is keyed by "path code", and returns their paths in
// order. It does so only with the race detector on: the parse budget is wall time, which an instrumented scan on a busy
// machine can exceed on a sound file. Every other diagnostic, and each one without the race detector, stays.
func takeTimeouts(diags map[string]int, race bool) []string {
	if !race {
		return nil
	}
	var paths []string
	for key := range diags {
		if p, ok := strings.CutSuffix(key, " "+string(parse.CodeParseTimeout)); ok {
			paths = append(paths, p)
			delete(diags, key)
		}
	}
	slices.Sort(paths)
	return paths
}

// TestTakeTimeouts is the control of takeTimeouts: only parse_timeout is taken, and only with the race detector on.
func TestTakeTimeouts(t *testing.T) {
	all := map[string]int{"b.yml parse_timeout": 1, "a b.yml parse_timeout": 2, "c.yml parse_error": 1, "d.md binary_file": 1}
	for _, tc := range []struct {
		race  bool
		paths []string
		left  map[string]int
	}{
		{race: true, paths: []string{"a b.yml", "b.yml"}, left: map[string]int{"c.yml parse_error": 1, "d.md binary_file": 1}},
		{race: false, left: all},
	} {
		got := maps.Clone(all)
		paths := takeTimeouts(got, tc.race)
		if diff := cmp.Diff(tc.paths, paths); diff != "" {
			t.Errorf("race %t: paths (-want +got): %s", tc.race, diff)
		}
		if diff := cmp.Diff(tc.left, got); diff != "" {
			t.Errorf("race %t: diagnostics left (-want +got): %s", tc.race, diff)
		}
	}
}

// plantedAgentWorkflow reports whether the generator gives the workflow file p an agent job: numbers 0 to 19, of which
// 0 and 1 have names of their own.
func plantedAgentWorkflow(p string) bool {
	name := strings.TrimPrefix(p, ".github/workflows/")
	return name == "copilot-setup-steps.yml" || name == "benchmark.lock.yml" ||
		strings.HasPrefix(name, "workflow-00") || strings.HasPrefix(name, "workflow-01")
}

// assertScan checks the whole scan pipeline: every regular
// file the walk does not read (vendor, node_modules and other non-candidates
// included) is made unreadable, so that an open by any stage, including
// followed scripts and composite expansion, surfaces as permission_denied.
func assertScan(t *testing.T, dir string, result discover.WalkResult) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	opens := map[string]bool{}
	for _, p := range expectedOpens(result) {
		opens[p] = true
	}
	sealed := 0
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, ".git/") || opens[p] {
			return err
		}
		sealed++
		return os.Chmod(filepath.Join(dir, filepath.FromSlash(p)), 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := runScan(t, dir)
	if !rep.Run.Complete || rep.Run.FilesExamined != 10000 || len(rep.Units) != 1 || rep.Units[0].FilesExamined != 10000 {
		t.Fatalf("scan run=%+v units=%+v", rep.Run, rep.Units)
	}
	if d := denied(rep); len(d) != 0 {
		t.Fatalf("the scan opened non-candidates: %v", d)
	}
	// Every diagnostic is planted: the binary files and the oversize file.
	wantDiags := map[string]int{".claude/commands/large.md " + discover.DiagFileTooLarge: 1}
	for i := range 20 {
		wantDiags[fmt.Sprintf(".claude/agents/binary-%02d.md %s", i, discover.DiagBinaryFile)] = 1
	}
	gotDiags := map[string]int{}
	for _, d := range rep.Diagnostics {
		gotDiags[d.Path+" "+d.Code]++
	}
	timedOut := takeTimeouts(gotDiags, raceEnabled)
	if len(timedOut) > 0 {
		t.Logf("race detector on: %d files exceeded the parse wall-time budget: %v", len(timedOut), timedOut)
	}
	if diff := cmp.Diff(wantDiags, gotDiags); diff != "" {
		t.Fatalf("scan diagnostics (-want +got): %s", diff)
	}
	var configFiles, agentWorkflows []string
	for _, c := range rep.Inventory.Clients {
		configFiles = append(configFiles, c.ConfigFiles...)
	}
	for _, w := range rep.Inventory.Workflows {
		if len(w.AgentJobs) > 0 {
			agentWorkflows = append(agentWorkflows, w.Path)
		}
	}
	slices.Sort(configFiles)
	configFiles = slices.Compact(configFiles)
	for _, p := range []string{".claude/settings.json", ".mcp.json", ".cursor/mcp.json", ".codex/config.toml", ".vscode/mcp.json", "CLAUDE.md", "AGENTS.md", "instructions/instructions/instructions/CLAUDE.md"} {
		if !slices.Contains(configFiles, p) {
			t.Errorf("planted discovery file %s is not in the inventory", p)
		}
	}
	if slices.Contains(configFiles, "instructions/instructions/instructions/instructions/CLAUDE.md") {
		t.Error("an instruction file below depth 3 was discovered")
	}
	workflowFiles := 0
	for _, p := range configFiles {
		if strings.HasPrefix(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			workflowFiles++
		}
	}
	// The inventory lists workflows with agent jobs only (§5.7), and none whose file timed out.
	wantAgents := 20
	for _, p := range timedOut {
		if plantedAgentWorkflow(p) && !slices.Contains(agentWorkflows, p) {
			wantAgents--
		}
	}
	if workflowFiles != 100 || len(rep.Inventory.Workflows) != wantAgents || len(agentWorkflows) != wantAgents {
		t.Fatalf("workflow files=%d inventory workflows=%d agent workflows=%d", workflowFiles, len(rep.Inventory.Workflows), len(agentWorkflows))
	}
	t.Logf("secruna scan: run.complete=%v run.files_examined=%d unit=%s unit.files_examined=%d git_index=%s config_files=%d workflow_files=%d agent_workflows=%d diagnostics=%d permission_denied=0 sealed_non_candidates=%d",
		rep.Run.Complete, rep.Run.FilesExamined, rep.Units[0].ID, rep.Units[0].FilesExamined, rep.Units[0].GitIndex,
		len(configFiles), workflowFiles, len(agentWorkflows), len(rep.Diagnostics), sealed)
	// Root and some file systems ignore file modes; the sealing then proves
	// nothing, and the walk-level probe of opens_test.go is the evidence.
	if _, err := os.ReadFile(filepath.Join(dir, "src", "file-00000.go")); !errors.Is(err, fs.ErrPermission) {
		t.Log("full-pipeline candidate-only opening not assessed: file modes are not enforced for this account")
		return
	}
	// Negative control: sealing one candidate must surface exactly it.
	if err := os.Chmod(filepath.Join(dir, ".mcp.json"), 0); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{".mcp.json"}, denied(runScan(t, dir))); diff != "" {
		t.Fatalf("sealed candidate not reported (-want +got): %s", diff)
	}
	t.Log("negative control: a sealed candidate (.mcp.json) is reported as permission_denied")
}
