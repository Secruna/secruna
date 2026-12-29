// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// A command of thousands of words asks the file system once per directory, not once per word and
// step: where one question takes 10 ms (an automounter, a network home), the call otherwise runs into
// its deadline. The words are absent files of a directory that does not exist.
func TestPipelineAsksTheFileSystemOncePerName(t *testing.T) {
	var command strings.Builder
	command.WriteString("printf '%s'")
	for i := range 2000 {
		fmt.Fprintf(&command, " acme-arg-%05d", i)
	}
	input, err := json.Marshal(map[string]any{
		"session_id": "acme", "tool_name": "Bash", "tool_use_id": "call-1",
		"cwd": filepath.Join(t.TempDir(), "gone", "src", "app"), "tool_input": map[string]string{"command": command.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	disk, n := action.NewLookups(), 0
	got := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: pipelineHome(t)}, bytes.NewReader(input), pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test", now: recordTime, lookups: disk,
		newID: func() string { n++; return fmt.Sprintf("evt_%026d", n) },
	})
	if got.kind != "" {
		t.Fatalf("answer %+v", got)
	}
	// The directories of the working directory, the home and the protected files, as written and folded.
	// Fewer questions than words would mean that a step asks the file system beside the memory.
	if all, reached := disk.Asked(); all < 2000 || reached == 0 || reached > 200 {
		t.Errorf("the call asked %d questions about 2000 words, %d of the file system", all, reached)
	}
}

// The subject that the policy evaluates is the same with remembered answers and with a file system
// that is asked every time, for every payload of the corpus.
func TestLookupsSameSubjectOnCorpus(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"src/acme-app/.git", ".ssh", ".secruna"} {
		if err := os.MkdirAll(filepath.Join(home, filepath.FromSlash(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.ToSlash(home)
	root, compared, shells := filepath.FromSlash("../../../testdata/fixtures/hook-payloads"), 0, 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		raw, err := os.ReadFile(p) //nolint:gosec // G304: a fixture below testdata
		if err != nil {
			return err
		}
		raw = bytes.ReplaceAll(raw, []byte("/home/alice"), []byte(work))
		event := filepath.Dir(p)
		inv := Invocation{Client: filepath.Base(filepath.Dir(event)), Event: filepath.Base(event), Home: home}
		subject := func(disk *action.Lookups) (policy.Subject, error) {
			payload, err := decodePayload(t.Context(), inv, bytes.Clone(raw))
			if err != nil {
				return policy.Subject{}, err
			}
			a, err := payload.action(action.Env{
				OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default", Lookups: disk,
				Time: &schema.ActionTime{Local: "2026-11-26T12:00:00", Weekday: "thu"},
			})
			if err != nil {
				return policy.Subject{}, err
			}
			paths := action.PathContext{OS: runtime.GOOS, Home: home, Cwd: a.CWD, Lookups: disk}
			scopes, err := action.NewScopes(paths, a.WorkspaceRoots, []string{"~/.secruna/**", "~/.claude/settings.json"})
			if err != nil {
				return policy.Subject{}, err
			}
			table, err := (&policy.Compiled{}).ClassifyTable()
			if err != nil {
				return policy.Subject{}, err
			}
			s := policy.ClassifyAction(&a, paths, scopes, table, policy.ClassifyScope{})
			selfprotect.MarkOperands(&s, paths, scopes)
			return s, nil
		}
		want, wantErr := subject(nil)
		got, gotErr := subject(action.NewLookups())
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("%s: error %v, want %v", p, gotErr, wantErr)
			return nil
		}
		if wantErr != nil {
			return nil // a payload that is meant to be refused
		}
		if diff := cmp.Diff([]any{want.Action, want.Args, want.Written}, []any{got.Action, got.Args, got.Written}); diff != "" {
			t.Errorf("%s (-asked every time +remembered):\n%s", p, diff)
		}
		if compared++; want.Action.Shell != nil {
			shells++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if compared < 100 || shells < 30 {
		t.Errorf("compared %d subjects, %d of shell commands", compared, shells)
	}
}

// BenchmarkSteps3And7 is the work of steps 3 and 7 on a shell command of 60 KiB in a directory that
// does not exist, with the memory of one call.
func BenchmarkSteps3And7(b *testing.B) {
	raw, err := json.Marshal(map[string]any{
		"session_id": "acme", "tool_name": "Bash", "tool_use_id": "call-1", "cwd": filepath.Join(b.TempDir(), "gone"),
		"tool_input": map[string]string{"command": "printf '%s'" + strings.Repeat(" acme-arg-00001", 4000)},
	})
	if err != nil {
		b.Fatal(err)
	}
	home := b.TempDir()
	table, err := (&policy.Compiled{}).ClassifyTable()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		disk := action.NewLookups()
		payload, err := decodePayload(b.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, raw)
		if err != nil {
			b.Fatal(err)
		}
		a, err := payload.action(action.Env{
			OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default", Lookups: disk,
			Time: &schema.ActionTime{Local: "2026-11-26T12:00:00", Weekday: "thu"},
		})
		if err != nil {
			b.Fatal(err)
		}
		paths := action.PathContext{OS: runtime.GOOS, Home: home, Cwd: a.CWD, Lookups: disk}
		scopes, err := action.NewScopes(paths, a.WorkspaceRoots, []string{"~/.secruna/**"})
		if err != nil {
			b.Fatal(err)
		}
		s := policy.ClassifyAction(&a, paths, scopes, table, policy.ClassifyScope{})
		selfprotect.MarkOperands(&s, paths, scopes)
	}
}
