// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// The Claude Code settings file with Guard's registration, and the two values Guard owns in it.
const (
	guardGroup    = `{"matcher":"*","hooks":[{"type":"command","command":"/opt/secruna/bin/secruna guard hook --client claude-code"}]}`
	guardHooks    = `{"PreToolUse":[` + guardGroup + `]}`
	claudeWritten = "{\n  \"model\": \"opus\",\n  \"hooks\": " + guardHooks + "\n}\n"
	tamperType    = "guard.tamper.detected"
)

// t0 is the injected time of the first check.
func t0() time.Time { return time.Date(2026, 11, 22, 14, 0, 0, 0, time.UTC) }

// fixture is a user home with a Guard home, an applied.json and the files it names.
type fixture struct {
	tb       testing.TB
	home     string // the user's home directory
	guard    string // $SECRUNA_HOME
	now      time.Time
	files    []map[string]any // files[] of the single install per client
	clients  []string
	binary   map[string]any
	events   []schema.Event
	managed  func(context.Context) ([]schema.TamperFinding, error)
	upgraded func(context.Context, string) bool
	append   error
}

func newFixture(tb testing.TB) *fixture {
	tb.Helper()
	home := tb.TempDir()
	f := &fixture{tb: tb, home: home, guard: filepath.Join(home, ".secruna"), now: t0()}
	for _, d := range []string{filepath.Join(f.guard, "state"), filepath.Join(f.guard, "events")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			tb.Fatal(err)
		}
	}
	bin := filepath.Join(home, "bin", "secruna")
	f.write(bin, "binary v1")
	f.binary = map[string]any{"path": bin, "sha256": sha([]byte("binary v1"))}
	return f
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// jcs is the value_sha256 of a JSON value (guard-runtime §11.2).
func jcs(tb testing.TB, raw string) string {
	tb.Helper()
	c, err := canon.Transform([]byte(raw))
	if err != nil {
		tb.Fatal(err)
	}
	return sha(c)
}

func (f *fixture) path(rel string) string { return filepath.Join(f.home, filepath.FromSlash(rel)) }

func (f *fixture) write(path, content string) {
	f.tb.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.tb.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.tb.Fatal(err)
	}
}

// install writes a file as apply would and records it in applied.json for client.
func (f *fixture) install(client, rel, format, strategy, content string, owned ...map[string]any) {
	f.tb.Helper()
	p := f.path(rel)
	f.write(p, content)
	info, err := os.Stat(p)
	if err != nil {
		f.tb.Fatal(err)
	}
	if owned == nil {
		owned = []map[string]any{{"pointer": "", "kind": "file", "value_sha256": sha([]byte(content)), "prior": "absent"}}
	}
	f.clients = append(f.clients, client)
	f.files = append(f.files, map[string]any{
		"path": p, "format": format, "strategy": strategy, "created": true,
		"written_sha256": sha([]byte(content)), "written_size": len(content),
		"written_mtime_ns": info.ModTime().UnixNano(), "owned": owned,
	})
	f.manifest()
}

// installClaude writes ~/.claude/settings.json with Guard's registration.
func (f *fixture) installClaude() {
	f.install("claude-code", ".claude/settings.json", "json", "merge_json", claudeWritten,
		map[string]any{"pointer": "/hooks", "kind": "member", "value_sha256": jcs(f.tb, guardHooks), "prior": "absent"},
		map[string]any{"pointer": "/hooks/PreToolUse", "kind": "array_element", "value_sha256": jcs(f.tb, guardGroup), "prior": "absent"})
}

func (f *fixture) manifest() {
	f.tb.Helper()
	var installs []map[string]any
	for i, file := range f.files {
		installs = append(installs, map[string]any{
			"install_id": "ins_01jd8q0000000000000000000" + string(rune('a'+i)), "client": f.clients[i], "scope": "user",
			"applied_at": "2026-11-22T13:00:00.000Z", "policy_hash": sha(nil), "mode": "enforce", "fail_closed": true,
			"registration_timeout_s": 30, "files": []any{file},
			"verification": map[string]any{"status": "ok", "checked_at": "2026-11-22T13:00:00.000Z"},
		})
	}
	data, err := json.Marshal(map[string]any{
		"schema": "secruna.applied/v1", "revision": 1, "updated_at": "2026-11-22T13:00:00.000Z",
		"secruna_version": "0.1.0", "binary": f.binary, "installs": installs,
	})
	if err != nil {
		f.tb.Fatal(err)
	}
	f.write(filepath.Join(f.guard, "state", "applied.json"), string(data))
}

func (f *fixture) options(trigger string) selfprotect.Options {
	n := 0
	return selfprotect.Options{
		Home: f.guard, UserHome: f.home, Trigger: trigger, Version: "0.1.0",
		ProjectRoot: f.path("p"), Getenv: func(string) string { return "" },
		Now:   func() time.Time { return f.now },
		NewID: func() string { n++; return fmt.Sprintf("evt_01jd8q%020d", n) },
		Append: func(_ context.Context, rec schema.Event) error {
			if f.append != nil {
				return f.append
			}
			f.events = append(f.events, rec)
			return nil
		},
		Managed:  f.managed,
		Upgraded: f.upgraded,
		Settings: apply.TamperSettings(),
	}
}

func (f *fixture) check(trigger string) selfprotect.Result {
	f.tb.Helper()
	res, err := selfprotect.Check(context.Background(), f.options(trigger))
	if err != nil {
		f.tb.Fatalf("Check: %v", err)
	}
	return res
}

func (f *fixture) tamper() state.TamperState {
	f.tb.Helper()
	st, err := state.LoadTamper(context.Background(), f.guard)
	if err != nil {
		f.tb.Fatal(err)
	}
	return st
}

func finding(client, path, key, st string) schema.TamperFinding {
	return schema.TamperFinding{Client: client, Path: path, Key: key, State: st}
}

func wantFindings(t *testing.T, res selfprotect.Result, want ...schema.TamperFinding) {
	t.Helper()
	if !res.Ran {
		t.Fatal("the check did not run")
	}
	if want == nil {
		want = []schema.TamperFinding{}
	}
	got := res.Findings
	if got == nil {
		got = []schema.TamperFinding{}
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("findings (-want +got):\n%s", d)
	}
}

// Acceptance 1 (US-3.11 row 2): the registration removed by hand is "modified" with its pointer,
// one guard.tamper.detected record, and status exits 1 with "tampered or removed".
func TestCheckRegistrationRemovedByHand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	if len(f.events) != 0 {
		t.Fatalf("events after a clean check = %d, want 0", len(f.events))
	}

	f.write(f.path(".claude/settings.json"), "{\n  \"model\": \"opus\",\n  \"hooks\": {\"PreToolUse\": []}\n}\n")
	res := f.check(selfprotect.TriggerStatus)
	wantFindings(t, res, finding("claude-code", "~/.claude/settings.json", "/hooks/PreToolUse", "modified"))
	if len(f.events) != 1 || f.events[0].Type != tamperType || f.events[0].Tamper == nil {
		t.Fatalf("events = %+v, want one %s", f.events, tamperType)
	}
	if d := cmp.Diff(&schema.Tamper{Trigger: "status", Findings: res.Findings}, f.events[0].Tamper); d != "" {
		t.Errorf("record payload (-want +got):\n%s", d)
	}
	if got := res.ExitCode(); got != 1 {
		t.Errorf("ExitCode = %d, want 1", got)
	}
	if got := res.ClientStatus("claude-code"); got != "tampered or removed" {
		t.Errorf("ClientStatus(claude-code) = %q, want %q", got, "tampered or removed")
	}
	if got := res.ClientStatus("cursor"); got != "ok" {
		t.Errorf("ClientStatus(cursor) = %q, want ok", got)
	}
}

// Acceptance 2 (§22 "Tamper detection"): an unrelated edit of the same file is accepted and
// recorded in accepted_changes, and the next check takes the size and mtime shortcut.
func TestCheckUnrelatedEditAccepted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	edited := "{\n  \"model\": \"sonnet\",\n  \"env\": {\"A\": \"1\"},\n  \"hooks\": " + guardHooks + "\n}\n"
	p := f.path(".claude/settings.json")
	f.write(p, edited)

	res := f.check(selfprotect.TriggerHook)
	wantFindings(t, res)
	if len(f.events) != 0 || res.ExitCode() != 0 || res.ClientStatus("claude-code") != "ok" {
		t.Fatalf("events %d, exit %d, status %q; want 0, 0, ok", len(f.events), res.ExitCode(), res.ClientStatus("claude-code"))
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []state.AcceptedChange{{
		Path: p, BaseSHA256: sha([]byte(claudeWritten)), SHA256: sha([]byte(edited)),
		Size: int64(len(edited)), MtimeNS: info.ModTime().UnixNano(),
	}}
	if d := cmp.Diff(want, f.tamper().Accepted); d != "" {
		t.Errorf("accepted_changes (-want +got):\n%s", d)
	}
	// The next check takes the shortcut: the file is neither read through the parser nor reported.
	f.now = f.now.Add(11 * time.Minute)
	o := f.options(selfprotect.TriggerHook)
	o.Settings.JSON = func(context.Context, []byte) (selfprotect.JSONDoc, bool) {
		t.Error("the accepted file was parsed again")
		return nil, false
	}
	res, err = selfprotect.Check(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, res)
}

// An accepted change holds only against the written hash it was accepted for: after apply
// writes a new hash, the same file is parsed again and checked against the new owned entries.
func TestCheckAcceptedChangeBoundToWrittenHash(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.write(f.path(".claude/settings.json"), "{\"model\":\"sonnet\",\"hooks\":"+guardHooks+"}")
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	f.files[0]["written_sha256"] = sha([]byte("rewritten by apply"))
	f.files[0]["owned"] = append(f.files[0]["owned"].([]map[string]any),
		map[string]any{"pointer": "/permissions/deny", "kind": "array_element", "value_sha256": jcs(t, `"Bash(rm:*)"`), "prior": "absent"})
	f.manifest()
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("claude-code", "~/.claude/settings.json", "/permissions/deny", "modified"))
}

// A torn last line (§8.6) may be the head's own record: it counts once, never more.
func TestCheckLogTornLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		head int
		want []schema.TamperFinding
	}{
		{3, nil},
		{4, []schema.TamperFinding{finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated")}},
	} {
		t.Run(fmt.Sprint(tc.head), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.installClaude()
			f.write(filepath.Join(f.guard, "events", "2026-11-22.jsonl"), `{"seq":1}`+"\n"+`{"seq":2}`+"\n"+`{"seq":3,"ty`)
			f.write(filepath.Join(f.guard, "state", "chain-head.json"), fmt.Sprintf(`{"seq":%d,"file":"2026-11-22.jsonl"}`, tc.head))
			wantFindings(t, f.check(selfprotect.TriggerStatus), tc.want...)
		})
	}
}

// chain-head.json removed while the log holds records hides a truncation: a finding, not "no log".
func TestCheckLogHeadRemoved(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.write(filepath.Join(f.guard, "events", "2026-11-22.jsonl"), `{"seq":1}`+"\n")
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("secruna", "~/.secruna/state/chain-head.json", "", "removed"))
}

// hooks_disabled belongs to the client whose setting it is: the same key in another client's
// file is not a finding.
func TestCheckHooksDisabledOtherClient(t *testing.T) {
	t.Parallel()
	t.Run("disableAllHooks in a cursor file", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		body := `{"disableAllHooks":true,"hooks":` + guardHooks + `}`
		f.install("cursor", ".cursor/hooks.json", "json", "merge_json", body,
			map[string]any{"pointer": "/hooks", "kind": "member", "value_sha256": jcs(t, guardHooks), "prior": "absent"})
		f.write(f.path(".cursor/hooks.json"), body+"\n")
		wantFindings(t, f.check(selfprotect.TriggerStatus))
	})
	t.Run("features.hooks in a non-codex TOML file", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		block := "# >>> secruna (managed by secruna guard apply; do not edit) >>>\n[hooks]\nenabled = true\n# <<< secruna <<<\n"
		f.install("claude-code", ".other/config.toml", "toml", "merge_toml", block,
			map[string]any{"pointer": "hooks", "kind": "block", "value_sha256": sha([]byte(block)), "prior": "absent"})
		f.write(f.path(".other/config.toml"), block+"\n[features]\nhooks = false\n")
		wantFindings(t, f.check(selfprotect.TriggerStatus))
	})
}

// §10.4 step 5: the binary is checked only by status, doctor and sync; apply and the hook do
// not hash it and say so in Skipped.
func TestCheckBinaryTriggers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		trigger string
		checked bool
	}{
		{selfprotect.TriggerStatus, true},
		{selfprotect.TriggerDoctor, true},
		{selfprotect.TriggerSync, true},
		{selfprotect.TriggerApply, false},
		{selfprotect.TriggerHook, false},
	} {
		t.Run(tc.trigger, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.installClaude()
			f.write(f.binary["path"].(string), "binary v2")
			res := f.check(tc.trigger)
			if tc.checked {
				wantFindings(t, res, finding("secruna", "~/bin/secruna", "", "modified"))
				if slices.Contains(res.Skipped, selfprotect.StepBinary) {
					t.Errorf("Skipped = %v, want no %q", res.Skipped, selfprotect.StepBinary)
				}
				return
			}
			wantFindings(t, res)
			if !slices.Contains(res.Skipped, selfprotect.StepBinary) {
				t.Errorf("Skipped = %v, want %q", res.Skipped, selfprotect.StepBinary)
			}
		})
	}
}

// A check without a managed-precedence source says that step 3 did not run.
func TestCheckManagedSkippedReported(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	if res := f.check(selfprotect.TriggerStatus); !slices.Contains(res.Skipped, selfprotect.StepManaged) {
		t.Errorf("Managed nil: Skipped = %v, want %q", res.Skipped, selfprotect.StepManaged)
	}
	f.managed = func(context.Context) ([]schema.TamperFinding, error) { return nil, nil }
	if res := f.check(selfprotect.TriggerStatus); slices.Contains(res.Skipped, selfprotect.StepManaged) {
		t.Errorf("Managed set: Skipped = %v, want no %q", res.Skipped, selfprotect.StepManaged)
	}
}

// A hook check that was not due is not a pass.
func TestCheckSkippedIsNotOK(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.check(selfprotect.TriggerHook)
	f.now = f.now.Add(time.Minute)
	res := f.check(selfprotect.TriggerHook)
	if res.Ran || res.ExitCode() != 1 || res.ClientStatus("claude-code") != "not assessed" {
		t.Errorf("skipped check: ran %v, exit %d, status %q; want false, 1, not assessed", res.Ran, res.ExitCode(), res.ClientStatus("claude-code"))
	}
	if (selfprotect.Result{}).ExitCode() != 1 {
		t.Error("the zero Result exits 0")
	}
}

// Every finding kind of §10.4 steps 1 to 5.
func TestCheckFindingKinds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		trigger string
		arrange func(f *fixture)
		want    []schema.TamperFinding
	}{
		{"file removed", "hook", func(f *fixture) {
			f.installClaude()
			if err := os.Remove(f.path(".claude/settings.json")); err != nil {
				f.tb.Fatal(err)
			}
		}, []schema.TamperFinding{finding("claude-code", "~/.claude/settings.json", "", "removed")}},
		{"file unparsable", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"hooks": `)
		}, []schema.TamperFinding{finding("claude-code", "~/.claude/settings.json", "", "unreadable")}},
		{"file too large", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"x":"`+string(make([]byte, 1<<20))+`"}`)
		}, []schema.TamperFinding{finding("claude-code", "~/.claude/settings.json", "", "unreadable")}},
		{"owned value changed", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[]}]}}`)
		}, []schema.TamperFinding{finding("claude-code", "~/.claude/settings.json", "/hooks/PreToolUse", "modified")}},
		{"owned container removed", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"model":"opus"}`)
		}, []schema.TamperFinding{
			finding("claude-code", "~/.claude/settings.json", "/hooks", "modified"),
			finding("claude-code", "~/.claude/settings.json", "/hooks/PreToolUse", "modified"),
		}},
		{"owned file changed", "hook", func(f *fixture) {
			f.install("cursor", ".cursor/hooks.json", "json", "owned_file", `{"version":1,"hooks":{}}`)
			f.write(f.path(".cursor/hooks.json"), `{"version":1,"hooks":{"x":[]}}`)
		}, []schema.TamperFinding{finding("cursor", "~/.cursor/hooks.json", "", "modified")}},
		{"owned file rewritten with the same bytes", "hook", func(f *fixture) {
			f.install("cursor", ".cursor/hooks.json", "json", "owned_file", `{"version":1,"hooks":{}}`)
			p := f.path(".cursor/hooks.json")
			if err := os.Chtimes(p, t0(), t0()); err != nil {
				f.tb.Fatal(err)
			}
		}, nil},
		{"claude hooks disabled", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"disableAllHooks": true, "hooks": `+guardHooks+`}`)
		}, []schema.TamperFinding{finding("claude-code", "~/.claude/settings.json", "disableAllHooks", "hooks_disabled")}},
		{"claude hooks disabled is false", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{"disableAllHooks": false, "hooks": `+guardHooks+`}`)
		}, nil},
		{"codex hooks disabled", "hook", func(f *fixture) {
			block := "# >>> secruna (managed by secruna guard apply; do not edit) >>>\n[hooks]\nenabled = true\n# <<< secruna <<<\n"
			f.install("codex", ".codex/config.toml", "toml", "merge_toml", "model = \"o4\"\n"+block,
				map[string]any{"pointer": "hooks", "kind": "block", "value_sha256": sha([]byte(block)), "prior": "absent"})
			f.write(f.path(".codex/config.toml"), "model = \"o4\"\n"+block+"\n[features]\nhooks = false\n")
		}, []schema.TamperFinding{finding("codex", "~/.codex/config.toml", "features.hooks", "hooks_disabled")}},
		{"codex block removed", "hook", func(f *fixture) {
			block := "# >>> secruna (managed by secruna guard apply; do not edit) >>>\n[hooks]\nenabled = true\n# <<< secruna <<<\n"
			f.install("codex", ".codex/config.toml", "toml", "merge_toml", "model = \"o4\"\n"+block,
				map[string]any{"pointer": "hooks", "kind": "block", "value_sha256": sha([]byte(block)), "prior": "absent"})
			f.write(f.path(".codex/config.toml"), "model = \"o4\"\n")
		}, []schema.TamperFinding{finding("codex", "~/.codex/config.toml", "hooks", "modified")}},
		{"managed precedence discards", "hook", func(f *fixture) {
			f.installClaude()
			f.managed = func(context.Context) ([]schema.TamperFinding, error) {
				return []schema.TamperFinding{finding("claude-code", "/etc/claude-code/managed-settings.json", "", "managed_precedence_discards")}, nil
			}
		}, []schema.TamperFinding{finding("claude-code", "/etc/claude-code/managed-settings.json", "", "managed_precedence_discards")}},
		{"managed precedence unknown fails closed", "hook", func(f *fixture) {
			f.installClaude()
			f.managed = func(context.Context) ([]schema.TamperFinding, error) { return nil, errors.New("plist unreadable") }
		}, []schema.TamperFinding{finding("secruna", "~/.secruna/state/applied.json", "", "managed_precedence_discards")}},
		{"log truncated", "hook", func(f *fixture) {
			f.installClaude()
			f.write(filepath.Join(f.guard, "events", "2026-11-22.jsonl"), `{"seq":1}`+"\n"+`{"seq":2}`+"\n"+`{"seq":3}`+"\n")
			f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":5,"file":"2026-11-22.jsonl"}`)
		}, []schema.TamperFinding{finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated")}},
		{"log intact", "hook", func(f *fixture) {
			f.installClaude()
			f.write(filepath.Join(f.guard, "events", "2026-11-21.jsonl"), `{"seq":1}`+"\n")
			f.write(filepath.Join(f.guard, "events", "2026-11-22.jsonl"), `{"seq":2}`+"\n"+`{"seq":3}`+"\n")
			f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":3,"file":"2026-11-22.jsonl"}`)
		}, nil},
		{"log every file removed", "hook", func(f *fixture) {
			f.installClaude()
			f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":3,"file":"2026-11-22.jsonl"}`)
		}, []schema.TamperFinding{finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated")}},
		{"log head unparsable", "hook", func(f *fixture) {
			f.installClaude()
			f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":`)
		}, []schema.TamperFinding{finding("secruna", "~/.secruna/state/chain-head.json", "", "unreadable")}},
		{"binary missing", "status", func(f *fixture) {
			f.installClaude()
			if err := os.Remove(f.binary["path"].(string)); err != nil {
				f.tb.Fatal(err)
			}
		}, []schema.TamperFinding{finding("secruna", "~/bin/secruna", "", "binary_missing")}},
		{"binary not checked in the hook", "hook", func(f *fixture) {
			f.installClaude()
			f.write(f.binary["path"].(string), "binary v2")
		}, nil},
		{"binary replaced", "doctor", func(f *fixture) {
			f.installClaude()
			f.write(f.binary["path"].(string), "binary v2")
			f.upgraded = func(context.Context, string) bool { return false }
		}, []schema.TamperFinding{finding("secruna", "~/bin/secruna", "", "modified")}},
		{"binary replaced without an upgrade source", "doctor", func(f *fixture) {
			f.installClaude()
			f.write(f.binary["path"].(string), "binary v2")
		}, []schema.TamperFinding{finding("secruna", "~/bin/secruna", "", "modified")}},
		{"binary upgraded through its channel", "doctor", func(f *fixture) {
			f.installClaude()
			f.write(f.binary["path"].(string), "binary v2")
			f.upgraded = func(context.Context, string) bool { return true }
		}, nil},
		{"manifest unparsable", "hook", func(f *fixture) {
			f.write(filepath.Join(f.guard, "state", "applied.json"), `{"schema":`)
		}, []schema.TamperFinding{finding("secruna", "~/.secruna/state/applied.json", "", "unreadable")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			tt.arrange(f)
			res := f.check(tt.trigger)
			wantFindings(t, res, tt.want...)
			wantEvents := 0
			if len(tt.want) > 0 {
				wantEvents = 1
			}
			if len(f.events) != wantEvents {
				t.Errorf("events = %d, want %d", len(f.events), wantEvents)
			}
		})
	}
}

// The binary accepted through an upgrade is not reported on the next check either.
func TestCheckUpgradeRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.write(f.binary["path"].(string), "binary v2")
	f.upgraded = func(context.Context, string) bool { return true }
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	f.upgraded = nil
	wantFindings(t, f.check(selfprotect.TriggerStatus))
}

// §10.4 step 6: one record per new digest, a repeat after 24 hours, "resolved" without a record.
func TestCheckDigestAndDailyRepeat(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	p := f.path(".claude/settings.json")
	f.write(p, `{"disableAllHooks": true, "hooks": `+guardHooks+`}`)

	steps := []struct {
		after  time.Duration
		edit   string
		events int
	}{
		{0, "", 1},
		{time.Hour, "", 1},      // same digest within 24 hours: no record
		{23 * time.Hour, "", 2}, // 24 hours after the last record: repeated
		{time.Hour, "{}", 3},    // a different finding set: new digest
		{time.Minute, "", 3},    // unchanged
		{time.Minute, "del", 3}, // resolved: no record
		{time.Minute, "", 3},    // still clean
		{time.Minute, "{}", 4},  // the same set again after a resolution is new
	}
	for i, s := range steps {
		f.now = f.now.Add(s.after)
		switch s.edit {
		case "{}":
			f.write(p, `{}`)
		case "del":
			f.write(p, claudeWritten)
		}
		res, err := selfprotect.Check(context.Background(), f.options(selfprotect.TriggerStatus))
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if len(f.events) != s.events {
			t.Fatalf("step %d: events = %d, want %d", i, len(f.events), s.events)
		}
		st := f.tamper()
		if len(res.Findings) == 0 {
			if st.LastDigest != "" || st.ResolvedAt.IsZero() {
				t.Errorf("step %d: state %+v, want no digest and a resolution time", i, st)
			}
			if res.Digest != selfprotect.EmptyDigest {
				t.Errorf("step %d: digest %q, want the empty digest", i, res.Digest)
			}
			continue
		}
		if st.LastDigest != res.Digest || !st.ResolvedAt.IsZero() || !st.LastCheckAt.Equal(f.now) {
			t.Errorf("step %d: state %+v, want digest %s, no resolution, last check now", i, st, res.Digest)
		}
	}
}

// The hook runs the check at most every 10 minutes, and at once on a ConfigChange (Force).
func TestCheckHookInterval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	if !f.check(selfprotect.TriggerHook).Ran {
		t.Fatal("first hook check did not run")
	}
	f.write(f.path(".claude/settings.json"), `{}`)
	f.now = f.now.Add(9 * time.Minute)
	if res := f.check(selfprotect.TriggerHook); res.Ran || len(res.Findings) != 0 {
		t.Fatalf("hook check after 9 minutes ran: %+v", res)
	}
	o := f.options(selfprotect.TriggerHook)
	o.Force = true
	res, err := selfprotect.Check(context.Background(), o)
	if err != nil || !res.Ran || len(res.Findings) == 0 {
		t.Fatalf("forced check: %+v, %v; want findings", res, err)
	}
	f.now = f.now.Add(10 * time.Minute)
	if !f.check(selfprotect.TriggerHook).Ran {
		t.Fatal("hook check after 10 minutes did not run")
	}
	if !f.check(selfprotect.TriggerStatus).Ran {
		t.Fatal("status check did not run")
	}
}

// Fail closed: a record that cannot be appended is an error and is retried; an absent manifest
// and a missing clock are errors, never a clean result.
func TestCheckFailsClosed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.write(f.path(".claude/settings.json"), `{}`)
	f.append = errors.New("disk full")
	res, err := selfprotect.Check(context.Background(), f.options(selfprotect.TriggerStatus))
	if err == nil || len(res.Findings) == 0 || res.ExitCode() != 1 {
		t.Fatalf("append failure: %+v, %v; want findings and an error", res, err)
	}
	f.append = nil
	f.check(selfprotect.TriggerStatus)
	if len(f.events) != 1 {
		t.Fatalf("events after the retry = %d, want 1", len(f.events))
	}

	g := newFixture(t)
	if _, err := selfprotect.Check(context.Background(), g.options(selfprotect.TriggerStatus)); !errors.Is(err, selfprotect.ErrNotInstalled) {
		t.Errorf("absent manifest: %v, want ErrNotInstalled", err)
	}
	o := g.options(selfprotect.TriggerStatus)
	o.Now = nil
	if res, err := selfprotect.Check(context.Background(), o); err == nil || res.ExitCode() == 0 {
		t.Errorf("no clock: %+v, %v; want an error and a non-zero exit", res, err)
	}

	// A corrupted tamper.json does not let an edited file through.
	h := newFixture(t)
	h.installClaude()
	h.write(filepath.Join(h.guard, "state", "tamper.json"), `{"accepted_changes":[`)
	h.write(h.path(".claude/settings.json"), `{}`)
	if res := h.check(selfprotect.TriggerHook); len(res.Findings) == 0 {
		t.Error("an unreadable tamper.json hid a modified registration")
	}
}

// TestCheckWithoutSettingsParser (S3, S4): a check whose Options.Settings is left empty cannot
// read a JSON or TOML settings file, so it reports that file "unreadable", never "ok", and
// status exits 1. The same install checked with the parser is clean (the control).
func TestCheckWithoutSettingsParser(t *testing.T) {
	t.Parallel()
	install := func() *fixture {
		f := newFixture(t)
		f.installClaude()
		block := "# >>> secruna (managed by secruna guard apply; do not edit) >>>\n[hooks]\nenabled = true\n# <<< secruna <<<\n"
		f.install("codex", ".codex/config.toml", "toml", "merge_toml", block,
			map[string]any{"pointer": "hooks", "kind": "block", "value_sha256": sha([]byte(block)), "prior": "absent"})
		return f
	}
	wantFindings(t, install().check(selfprotect.TriggerStatus))

	f := install()
	opt := f.options(selfprotect.TriggerStatus)
	opt.Settings = selfprotect.Settings{}
	res, err := selfprotect.Check(t.Context(), opt)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	wantFindings(t, res,
		finding("claude-code", "~/.claude/settings.json", "", "unreadable"),
		finding("codex", "~/.codex/config.toml", "", "unreadable"))
	if got := res.ExitCode(); got != 1 {
		t.Errorf("ExitCode = %d, want 1", got)
	}
	for _, client := range []string{"claude-code", "codex"} {
		if got := res.ClientStatus(client); got == "ok" {
			t.Errorf("ClientStatus(%s) = ok without a settings parser", client)
		}
	}
}

// Each element at a shared pointer must retain its own hash binding.
func TestCheckEveryOwnedArrayElement(t *testing.T) {
	for _, remaining := range []string{`"first"`, `"second"`} {
		t.Run(remaining, func(t *testing.T) {
			f := newFixture(t)
			f.install("claude-code", ".claude/settings.json", "json", "merge_json", `{"permissions":{"deny":["first","second"]}}`,
				map[string]any{"pointer": "/permissions/deny", "kind": "array_element", "value_sha256": jcs(t, `"first"`)},
				map[string]any{"pointer": "/permissions/deny", "kind": "array_element", "value_sha256": jcs(t, `"second"`)})
			f.write(f.path(".claude/settings.json"), `{"permissions":{"deny":[`+remaining+`]}}`)
			wantFindings(t, f.check(selfprotect.TriggerStatus), finding("claude-code", "~/.claude/settings.json", "/permissions/deny", "modified"))
		})
	}
}

func TestCheckGlobalFailureClientStatus(t *testing.T) {
	for _, source := range []string{"manifest", "managed"} {
		t.Run(source, func(t *testing.T) {
			f := newFixture(t)
			f.installClaude()
			if source == "manifest" {
				f.write(filepath.Join(f.guard, "state", "applied.json"), `{`)
			} else {
				f.managed = func(context.Context) ([]schema.TamperFinding, error) { return nil, errors.New("unreadable") }
			}
			r := f.check(selfprotect.TriggerStatus)
			for _, client := range []string{"claude-code", "cursor", "codex"} {
				if got := r.ClientStatus(client); got != "not assessed" || r.ExitCode() != 1 {
					t.Errorf("%s: status %q exit %d, want not assessed and 1", client, got, r.ExitCode())
				}
			}
		})
	}
}

func TestCheckIndependentHookSettings(t *testing.T) {
	for _, tc := range []struct{ client, registration, settings, format, body, key string }{
		{"claude-code", ".claude/settings.json", "p/.claude/settings.json", "json", `{"disableAllHooks":true}`, "disableAllHooks"},
		{"claude-code", ".claude/settings.json", "p/.claude/settings.local.json", "json", `{"disableAllHooks":true}`, "disableAllHooks"},
		{"codex", ".codex/hooks.json", ".codex/config.toml", "json", "[features]\nhooks = false\n", "features.hooks"},
	} {
		t.Run(tc.settings, func(t *testing.T) {
			f := newFixture(t)
			f.install(tc.client, tc.registration, tc.format, "owned_file", `{}`)
			f.write(f.path(tc.settings), tc.body)
			wantFindings(t, f.check(selfprotect.TriggerStatus), finding(tc.client, "~/"+tc.settings, tc.key, "hooks_disabled"))
		})
	}
	t.Run("unchanged since apply", func(t *testing.T) {
		f := newFixture(t)
		f.install("claude-code", ".claude/settings.json", "json", "owned_file", `{"disableAllHooks":true}`)
		wantFindings(t, f.check(selfprotect.TriggerStatus), finding("claude-code", "~/.claude/settings.json", "disableAllHooks", "hooks_disabled"))
	})
}

func TestCheckHookSettingsRedirects(t *testing.T) {
	for _, tc := range []struct{ client, registration, variable, name, body, key string }{
		{"claude-code", ".claude/settings.json", "CLAUDE_CONFIG_DIR", "settings.json", `{"disableAllHooks":true}`, "disableAllHooks"},
		{"codex", ".codex/hooks.json", "CODEX_HOME", "config.toml", "[features]\nhooks = false\n", "features.hooks"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			f := newFixture(t)
			f.install(tc.client, tc.registration, "json", "owned_file", `{}`)
			f.write(f.path("redirect/"+tc.name), tc.body)
			o := f.options(selfprotect.TriggerStatus)
			o.Getenv = func(key string) string {
				if key == tc.variable {
					return f.path("redirect")
				}
				return ""
			}
			r, err := selfprotect.Check(t.Context(), o)
			if err != nil {
				t.Fatal(err)
			}
			wantFindings(t, r, finding(tc.client, "~/redirect/"+tc.name, tc.key, "hooks_disabled"))
		})
	}
}

// Without an environment reader the redirected configuration directory is the one apply wrote
// the registration into: its other settings files are checked too.
func TestCheckHookSettingsManifestDirs(t *testing.T) {
	for _, tc := range []struct{ client, registration, settings, body, key string }{
		{"claude-code", "redirect/settings.json", "redirect/settings.local.json", `{"disableAllHooks":true}`, "disableAllHooks"},
		{"codex", "redirect/hooks.json", "redirect/config.toml", "[features]\nhooks = false\n", "features.hooks"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			f := newFixture(t)
			f.install(tc.client, tc.registration, "json", "owned_file", `{}`)
			f.write(f.path(tc.settings), tc.body)
			o := f.options(selfprotect.TriggerStatus)
			o.Getenv = nil
			r, err := selfprotect.Check(t.Context(), o)
			if err != nil {
				t.Fatal(err)
			}
			wantFindings(t, r, finding(tc.client, "~/"+tc.settings, tc.key, "hooks_disabled"))
		})
	}
}

// The log check's shortcut never hides a truncation made after a clean check.
func TestCheckLogShortcut(t *testing.T) {
	f := newFixture(t)
	f.installClaude()
	log := filepath.Join(f.guard, "events", "2026-11-22.jsonl")
	head := filepath.Join(f.guard, "state", "chain-head.json")
	f.write(log, `{"seq":1}`+"\n"+`{"seq":2}`+"\n")
	f.write(head, `{"seq":2,"file":"2026-11-22.jsonl"}`)
	for i := 0; i < 2; i++ {
		wantFindings(t, f.check(selfprotect.TriggerStatus))
	}
	f.write(log, `{"seq":1}`+"\n")
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated"))
	f.write(log, `{"seq":1}`+"\n"+`{"seq":2}`+"\n")
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	f.write(head, `{"seq":3,"file":"2026-11-22.jsonl"}`)
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated"))
}

// An unchanged check does not read the log again: with both stamps equal, a last record that would
// be a finding is not seen; with a new mtime it is.
func TestCheckLogNotReadWhenUnchanged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	log := filepath.Join(f.guard, "events", "2026-11-22.jsonl")
	f.write(log, `{"seq":2}`+"\n")
	f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":2,"file":"2026-11-22.jsonl"}`)
	stamp := func(at time.Time) {
		if err := os.Chtimes(log, at, at); err != nil {
			t.Fatal(err)
		}
	}
	stamp(t0())
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	f.write(log, `{"seq":1}`+"\n")
	stamp(t0())
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	stamp(t0().Add(time.Second))
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("secruna", "~/.secruna/state/chain-head.json", "", "log_truncated"))
}

func TestCheckHookSettingsCache(t *testing.T) {
	f := newFixture(t)
	f.installClaude()
	path := f.path("p/.claude/settings.local.json")
	f.write(path, `{"disableAllHooks":false}`)
	o := f.options(selfprotect.TriggerHook)
	o.Force = true
	parse, calls := o.Settings.JSON, 0
	o.Settings.JSON = func(ctx context.Context, data []byte) (selfprotect.JSONDoc, bool) { calls++; return parse(ctx, data) }
	for i := 0; i < 2; i++ {
		r, err := selfprotect.Check(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		wantFindings(t, r)
		if calls != 2 {
			t.Fatalf("parse calls = %d, want 2 even after a repeated check", calls)
		}
	}
	f.write(path, `{"disableAllHooks":true}`)
	for i := 0; i < 2; i++ {
		r, err := selfprotect.Check(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		wantFindings(t, r, finding("claude-code", "~/p/.claude/settings.local.json", "disableAllHooks", "hooks_disabled"))
	}
	if len(f.events) != 1 {
		t.Fatalf("events = %d, want 1", len(f.events))
	}
}

func TestCheckHookSettingsUnreadable(t *testing.T) {
	for _, body := range []string{`{`, `{"x":"` + string(make([]byte, 1<<20)) + `"}`} {
		f := newFixture(t)
		f.installClaude()
		f.write(f.path("p/.claude/settings.local.json"), body)
		wantFindings(t, f.check(selfprotect.TriggerStatus), finding("claude-code", "~/p/.claude/settings.local.json", "", "unreadable"))
	}
}

func TestCheckHookSettingsProjectRoots(t *testing.T) {
	for _, source := range []string{"manifest", "working directory"} {
		t.Run(source, func(t *testing.T) {
			f := newFixture(t)
			f.installClaude()
			f.write(f.path("other/.claude/settings.local.json"), `{"disableAllHooks":true}`)
			o := f.options(selfprotect.TriggerStatus)
			if source == "working directory" {
				t.Chdir(f.path("other"))
				o.ProjectRoot = ""
			} else {
				p := filepath.Join(f.guard, "state", "applied.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				in := m["installs"].([]any)[0].(map[string]any)
				in["project_root"], in["scope"] = f.path("other"), "project"
				raw, err = json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				f.write(p, string(raw))
			}
			r, err := selfprotect.Check(t.Context(), o)
			if err != nil {
				t.Fatal(err)
			}
			wantFindings(t, r, finding("claude-code", "~/other/.claude/settings.local.json", "disableAllHooks", "hooks_disabled"))
		})
	}
}

// A check that ends between another check's read of tamper.json and its record: the same findings
// are recorded once, and the time of that record is kept.
func TestCheckConcurrentRecordsOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		before int // records before the two concurrent checks
	}{
		{"new digest", 0},
		{"daily repeat", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.installClaude()
			f.write(f.path(".claude/settings.json"), `{}`)
			if tc.before > 0 {
				f.check(selfprotect.TriggerStatus)
				f.now = f.now.Add(25 * time.Hour)
			}
			start := f.now
			var other selfprotect.Result
			o := f.options(selfprotect.TriggerSync)
			o.Managed = func(ctx context.Context) ([]schema.TamperFinding, error) { // after the read, before the record
				f.now = start.Add(time.Second)
				var err error
				other, err = selfprotect.Check(ctx, f.options(selfprotect.TriggerStatus))
				return nil, err
			}
			res, err := selfprotect.Check(t.Context(), o)
			if err != nil {
				t.Fatal(err)
			}
			if !other.Recorded || res.Recorded || len(f.events) != tc.before+1 {
				t.Errorf("recorded %v and %v, events %d; want true, false, %d", other.Recorded, res.Recorded, len(f.events), tc.before+1)
			}
			if len(res.Findings) == 0 || res.ExitCode() != 1 {
				t.Errorf("the check that did not record: %+v, want its findings and exit 1", res)
			}
			if st := f.tamper(); st.LastDigest != res.Digest || !st.LastEventAt.Equal(start.Add(time.Second)) {
				t.Errorf("state %+v, want digest %s recorded at %s", st, res.Digest, start.Add(time.Second))
			}
		})
	}
}

// Checks that run at once and all read tamper.json before any of them records: one record.
func TestCheckParallelRecordsOnce(t *testing.T) {
	t.Parallel()
	const checks = 8
	f := newFixture(t)
	f.installClaude()
	f.write(f.path(".claude/settings.json"), `{}`)
	var (
		mu           sync.Mutex
		events       int
		loaded, done sync.WaitGroup
		results      [checks]selfprotect.Result
		errs         [checks]error
	)
	loaded.Add(checks)
	overlap := make(chan struct{}) // closed when a second check waits for the lock or records too
	second := sync.OnceFunc(func() { close(overlap) })
	for i := range checks {
		o := f.options(selfprotect.TriggerStatus)
		o.Managed = func(context.Context) ([]schema.TamperFinding, error) { // after the read of tamper.json
			loaded.Done()
			loaded.Wait()
			return nil, nil
		}
		o.Append = func(context.Context, schema.Event) error {
			mu.Lock()
			events++
			n := events
			mu.Unlock()
			if n > 1 {
				second()
			}
			<-overlap // tamper.json is saved only after another check has got this far
			return nil
		}
		// A clock that stands still: a check waits for the lock as long as it takes.
		o.LockOptions = fslock.Options{Now: t0, Sleep: func(time.Duration) { second(); runtime.Gosched() }}
		done.Go(func() { results[i], errs[i] = selfprotect.Check(t.Context(), o) })
	}
	done.Wait()
	recorded := 0
	for i, res := range results {
		if errs[i] != nil || len(res.Findings) == 0 || res.ExitCode() != 1 {
			t.Errorf("check %d: %+v, %v; want findings and exit 1", i, res, errs[i])
		}
		if res.Recorded {
			recorded++
		}
	}
	if events != 1 || recorded != 1 {
		t.Errorf("events %d, checks that recorded %d; want 1 and 1", events, recorded)
	}
}

// Holding the lock must not hide tampering: the check records without it.
func TestCheckLockHeldStillRecords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.installClaude()
	f.write(f.path(".claude/settings.json"), `{}`)
	lock, err := fslock.Acquire(t.Context(), filepath.Join(f.guard, "state", "tamper.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	o, waited := f.options(selfprotect.TriggerStatus), time.Duration(0)
	o.LockOptions = fslock.Options{
		Sleep: func(d time.Duration) { waited += d },
		Now:   func() time.Time { return t0().Add(waited) },
	}
	res, err := selfprotect.Check(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Recorded || len(f.events) != 1 || waited == 0 || waited > 100*time.Millisecond {
		t.Errorf("recorded %v, events %d, waited %s; want true, 1, at most 100ms", res.Recorded, len(f.events), waited)
	}
}

// A container that Guard created is not compared as a whole: the user's own entry in it is an
// unrelated edit, and Guard's entry beside it is still checked.
func TestCheckSiblingInOwnedContainer(t *testing.T) {
	t.Parallel()
	const sibling = `"PostToolUse":[{"matcher":"Bash","hooks":[]}]`
	f := newFixture(t)
	f.installClaude()
	f.write(f.path(".claude/settings.json"), `{"hooks":{`+sibling+`,"PreToolUse":[`+guardGroup+`]}}`)
	wantFindings(t, f.check(selfprotect.TriggerStatus))
	f.write(f.path(".claude/settings.json"), `{"hooks":{`+sibling+`,"PreToolUse":[]}}`)
	wantFindings(t, f.check(selfprotect.TriggerStatus), finding("claude-code", "~/.claude/settings.json", "/hooks/PreToolUse", "modified"))
}

// An applied.json that is not a manifest is never clean.
func TestCheckManifestInputs(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		`{"schema":"secruna.applied/v1","revision":1,"installs":[]}`,
		`{"schema":"secruna.applied/v1","revision":1,"installs":[{"client":"claude-code","files":[{"path":"","format":"json"}]}]}`,
		`{"schema":"secruna.applied/v1","revision":0}`,
		`{"schema":`,
	} {
		t.Run(data, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			fx.write(filepath.Join(fx.guard, "state", "applied.json"), data)
			res, err := selfprotect.Check(t.Context(), fx.options(selfprotect.TriggerHook)) // the hook does not hash binary.path
			if err != nil {
				return // a record that the event schema refuses is an error, never a clean result
			}
			var m struct {
				Schema   string `json:"schema"`
				Revision int    `json:"revision"`
			}
			if (json.Unmarshal([]byte(data), &m) != nil || m.Schema != "secruna.applied/v1" || m.Revision < 1) && res.ExitCode() == 0 {
				t.Fatalf("not a manifest, but clean: %q", data)
			}
		})
	}
}

// Only a chain-head.json whose seq the log reaches is clean.
func TestCheckChainHeadInputs(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		`{"seq":2,"file":"2026-11-22.jsonl"}`,
		`{"seq":3,"file":"2026-11-22.jsonl"}`,
		`{"seq":3,"file":"../state/chain-head.json"}`,
		`{"file":"2026-11-22.jsonl"}`,
		`{"seq":`,
	} {
		t.Run(data, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			fx.installClaude()
			fx.write(filepath.Join(fx.guard, "events", "2026-11-22.jsonl"), `{"seq":1}`+"\n"+`{"seq":2}`+"\n")
			fx.write(filepath.Join(fx.guard, "state", "chain-head.json"), data)
			res := fx.check(selfprotect.TriggerHook)
			var h struct {
				Seq *int64 `json:"seq"`
			}
			if reached := json.Unmarshal([]byte(data), &h) == nil && h.Seq != nil && *h.Seq <= 2; reached != (res.ExitCode() == 0) {
				t.Fatalf("chain-head.json %q: exit %d, findings %v; the log ends at 2", data, res.ExitCode(), res.Findings)
			}
		})
	}
}

// BenchmarkCheckUnchanged is the hook's cost when nothing changed (§10.4: under 0.2 ms for six
// manifest files).
func BenchmarkCheckUnchanged(b *testing.B) {
	f := newFixture(b)
	f.installClaude()
	for _, file := range []struct{ client, path string }{
		{"cursor", ".cursor/hooks.json"},
		{"codex", ".codex/hooks.json"},
		{"claude-code", "p/.claude/settings.json"},
		{"cursor", "p/.cursor/hooks.json"},
		{"codex", "p/.codex/hooks.json"},
	} {
		f.install(file.client, file.path, "json", "owned_file", `{"version":1,"hooks":{}}`)
	}
	f.write(filepath.Join(f.guard, "events", "2026-11-22.jsonl"), `{"seq":1}`+"\n")
	f.write(filepath.Join(f.guard, "state", "chain-head.json"), `{"seq":1,"file":"2026-11-22.jsonl"}`)
	o := f.options(selfprotect.TriggerHook)
	o.Force = true
	ctx := context.Background()
	if _, err := selfprotect.Check(ctx, o); err != nil { // the first check after apply records the shortcuts
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		res, err := selfprotect.Check(ctx, o)
		if err != nil || !res.Ran || len(res.Findings) != 0 {
			b.Fatalf("%+v %v", res, err)
		}
	}
	if cost := b.Elapsed() / time.Duration(b.N); cost >= 200*time.Microsecond {
		b.Fatalf("unchanged check costs %s; limit is under 200µs", cost)
	}
}
