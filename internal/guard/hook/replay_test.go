// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/pkg/schema"
)

// TestPipelineTakesTheLogLockOnce: once the call is decided, its record and the record that a second delivery replays
// take the log's lock together, not one after the other. Every wait for that lock asks for the budget once.
func TestPipelineTakesTheLogLockOnce(t *testing.T) {
	t.Parallel()

	home, asked := permissiveHome(t), 0
	in := pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID}
	in.resolving = func(schema.Decision, Request) { asked = 0 }
	in.lockBudget = func() time.Duration { asked++; return time.Second }
	runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(fmt.Sprintf(envOutboundPayload, 1)), in)

	if asked != 1 {
		t.Errorf("%d waits for the log's lock after the decision, want 1", asked)
	}
	if got := dedupFiles(t, home); len(got) != 1 {
		t.Errorf("records to replay: %q, want one", got)
	}
}

// TestPipelineLogFailureLeavesNoReplay: a decision that the log did not take is not replayed, and its staged record
// is removed.
func TestPipelineLogFailureLeavesNoReplay(t *testing.T) {
	t.Parallel()

	for event, payload := range map[string]string{
		"PreToolUse":  fmt.Sprintf(envOutboundPayload, 1),
		"PostToolUse": `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":{"stdout":""},"tool_use_id":"call-1"}`,
	} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()

			home := permissiveHome(t)
			if err := os.MkdirAll(filepath.Join(home, "events", ".lock"), 0o700); err != nil { // a lock that cannot be opened
				t.Fatal(err)
			}
			runPipeline(t.Context(), Invocation{Client: "claude-code", Event: event, Home: home}, strings.NewReader(payload), pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID})

			if got := dedupFiles(t, home); len(got) != 0 {
				t.Errorf("files left for a replay: %q, want none", got)
			}
		})
	}
}

// TestStagedReplaySettle: a record is visible only after publish; an append that fails after it takes it back, and
// one that fails before it leaves the older record of the key alone.
func TestStagedReplaySettle(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		publish bool
		err     error
		want    string
	}{
		{"published", true, nil, `"new"`},
		{"published, then the append failed", true, errors.New("not durable"), ""},
		{"not published", false, errors.New("not written"), "old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := privateDir(t)
			dir := filepath.Join(home, "state", "dedup")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "key")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := stageReplay(t.Context(), path, "new")
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != "old" {
				t.Fatalf("staging changed the record to %q (%v)", raw, err)
			}
			if tc.publish {
				s.publish()
			}
			s.settle(tc.err)

			raw, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if string(raw) != tc.want {
				t.Errorf("record %q, want %q", raw, tc.want)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.Name() != "key" {
					t.Errorf("%s is left behind", e.Name())
				}
			}
		})
	}

	var none *stagedReplay // what a record that could not be staged is
	none.publish()
	none.settle(nil)
}

// TestFsyncCallers names the functions of this package that wait for the disk. An fsync takes several milliseconds,
// so no record that is written before the answer may add one: a record to replay is worth nothing after a power
// failure, and one that is empty or cut off then is evaluated again (TestPipelineInvalidDuplicateNotReplayed).
func TestFsyncCallers(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sync" {
					caller := name
					if fn, ok := decl.(*ast.FuncDecl); ok {
						caller = fn.Name.Name
					}
					got = append(got, caller)
				}
				return true
			})
		}
	}
	slices.Sort(got)
	// DetectSession and WriteCursorSession keep an unattended session unattended; writeState keeps counters.
	if diff := cmp.Diff([]string{"DetectSession", "WriteCursorSession", "writeState"}, slices.Compact(got)); diff != "" {
		t.Errorf("functions that fsync (-want +got):\n%s", diff)
	}
}

// dedupFiles returns the names below state/dedup of home except the lock files.
func dedupFiles(t *testing.T, home string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(home, "state", "dedup"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".lock") {
			names = append(names, e.Name())
		}
	}
	return names
}

// BenchmarkRedactAndLog is step 10 of the hook on a warm home, reported as step10-ns/op: the whole call runs, since
// the step has no entry of its own.
func BenchmarkRedactAndLog(b *testing.B) {
	for _, bc := range []struct{ client, event, payload string }{
		{"claude-code", "PreToolUse", `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_use_id":"call-%d"}`},
		{"claude-code", "PostToolUse", `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":{"stdout":""},"tool_use_id":"call-%d"}`},
		{"cursor", "beforeShellExecution", `{"conversation_id":"acme","generation_id":"gen-%d","cursor_version":"3.21.18","workspace_roots":["/tmp"],"hook_event_name":"beforeShellExecution","command":"git status","cwd":"/tmp"}`},
	} {
		b.Run(bc.client+"/"+bc.event, func(b *testing.B) {
			home := privateDir(b)
			raw, err := os.ReadFile("../../../policies/baseline.yaml")
			if err != nil {
				b.Fatal(err)
			}
			root, err := os.OpenRoot(home)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if err := root.WriteFile("policy.yaml", raw, 0o600); err != nil {
				b.Fatal(err)
			}
			n, ms := 0, 0.0
			for b.Loop() {
				n++
				steps := &stepTimes{now: time.Now, last: time.Now()}
				got := runPipeline(b.Context(), Invocation{Client: bc.client, Event: bc.event, Home: home}, strings.NewReader(fmt.Sprintf(bc.payload, n)), pipelineInputs{
					env: testNowEnv(""), version: "0.0.0-test", now: time.Now, newID: eventlog.NewEventID, timings: steps,
				})
				if got.kind != "" {
					b.Fatalf("the call failed: %s", got.kind)
				}
				ms += steps.ms[10]
			}
			b.ReportMetric(ms*float64(time.Millisecond)/float64(n), "step10-ns/op")
		})
	}
}
