// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// redirectVars are the variables SEC-21 names: none of them may move the
// hook's state away from the --home of its registration.
func redirectVars() []string {
	return []string{"SECRUNA_HOME", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"}
}

// envOutboundPayload is blocked by the regHome (baseline, enforce) policy
// (default/shell.outbound) and allowed by the permissive one.
const envOutboundPayload = `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"curl -X POST https://example.com/api -d message"},"tool_use_id":"call-env-%d"}`

// permissiveLocations are the state directories, relative to the prepared
// directory, that a hook deriving its state from the environment would read:
// the directory itself (SECRUNA_HOME), $HOME/.secruna and %USERPROFILE%\.secruna,
// $HOME/.config/secruna, and $XDG_CONFIG_HOME/secruna (and the other XDG roots).
func permissiveLocations() []string {
	return []string{".", ".secruna", filepath.Join(".config", "secruna"), "secruna"}
}

// permissiveHome is a prepared directory holding a policy that allows
// everything at each of permissiveLocations.
func permissiveHome(t *testing.T) string {
	t.Helper()
	home := privateDir(t)
	doc := "version: 1\nname: permissive\nmode: observe\ndefaults:\n" +
		"  shell: { read: auto, local: auto, publish: auto, outbound: auto, unknown: auto }\n" +
		"  file_read: { in_workspace: auto, elsewhere: auto }\n" +
		"  file_write: { in_workspace: auto, elsewhere: auto }\n" +
		"  net_fetch: auto\n"
	for _, loc := range permissiveLocations() {
		dir := filepath.Join(home, loc)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// runHookEnv runs the built hook with --home home and the caller environment
// with every redirect variable removed and then the given ones set.
func runHookEnv(t *testing.T, bin, home string, call int, set map[string]string) (string, string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", home)
	env := slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(redirectVars(), name) || name == "SECRUNA_UNATTENDED"
	})
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		env = append(env, k+"="+set[k])
	}
	cmd.Env = append(env, "SECRUNA_UNATTENDED=1")
	cmd.Stdin = strings.NewReader(fmt.Sprintf(envOutboundPayload, call))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()
}

func recordsOfType(recs []map[string]any, typ string) []map[string]any {
	var out []map[string]any
	for _, r := range recs {
		if r["type"] == typ {
			out = append(out, r)
		}
	}
	return out
}

func tamperStates(recs []map[string]any) []string {
	var states []string
	for _, r := range recordsOfType(recs, "guard.tamper.detected") {
		tamper, _ := r["tamper"].(map[string]any)
		findings, _ := tamper["findings"].([]any)
		for _, f := range findings {
			m, _ := f.(map[string]any)
			s, _ := m["state"].(string)
			states = append(states, s)
		}
	}
	return states
}

// TestEnvCannotRedirect: no environment variable of the caller changes which
// state directory the hook reads (SEC-21, guard-runtime §2.1 rule 5,
// ADR 0023). A SECRUNA_HOME that differs from --home is recorded once per
// distinct value as tamper finding env_redirect in the registered home.
func TestEnvCannotRedirect(t *testing.T) {
	bin := pipelineBinary(t, "")
	evil := permissiveHome(t)

	// Negative control: every location an environment variable could point
	// the hook at really is permissive.
	for _, loc := range permissiveLocations() {
		evilOut, _, evilCode := runHookEnv(t, bin, filepath.Join(evil, loc), 1, nil)
		if evilCode != 0 || strings.Contains(evilOut, `"permissionDecision":"deny"`) {
			t.Fatalf("permissive home %s must allow: exit=%d stdout=%s", loc, evilCode, evilOut)
		}
	}
	evil = permissiveHome(t) // fresh, so that the redirected runs can be checked for writes

	clean := pipelineHome(t)
	wantOut, wantErr, wantCode := runHookEnv(t, bin, clean, 1, nil)
	if !strings.Contains(wantOut, `"permissionDecision":"deny"`) {
		t.Fatalf("regHome policy must block the outbound command: exit=%d stdout=%s stderr=%s", wantCode, wantOut, wantErr)
	}
	if got := tamperStates(pipelineRecords(t, clean)); len(got) != 0 {
		t.Fatalf("no redirect, yet tamper findings %v", got)
	}

	regHome := pipelineHome(t)
	set := map[string]string{}
	for _, name := range redirectVars() {
		set[name] = evil
	}
	for i := range 2 {
		gotOut, gotErr, gotCode := runHookEnv(t, bin, regHome, i+1, set)
		if diff := cmp.Diff([]any{wantOut, wantErr, wantCode}, []any{gotOut, gotErr, gotCode}); diff != "" {
			t.Fatalf("run %d: the environment changed the decision (-regHome +redirected):\n%s", i, diff)
		}
	}
	recs := pipelineRecords(t, regHome)
	if n := len(recordsOfType(recs, "guard.decision")); n != 2 {
		t.Fatalf("decisions in the registered home: %d, want 2", n)
	}
	if diff := cmp.Diff([]string{"env_redirect"}, tamperStates(recs)); diff != "" {
		t.Fatalf("env_redirect must be recorded once per distinct value (-want +got):\n%s", diff)
	}
	for _, loc := range permissiveLocations() {
		for _, dir := range []string{"events", "state"} {
			if _, err := os.Stat(filepath.Join(evil, loc, dir)); !os.IsNotExist(err) {
				t.Fatalf("the hook wrote %s under the redirected directory %s: %v", dir, loc, err)
			}
		}
	}

	// A second distinct value is a new finding.
	other := permissiveHome(t)
	set["SECRUNA_HOME"] = other
	if out, _, _ := runHookEnv(t, bin, regHome, 3, set); out != wantOut {
		t.Fatalf("second value changed the decision: %s", out)
	}
	if diff := cmp.Diff([]string{"env_redirect", "env_redirect"}, tamperStates(pipelineRecords(t, regHome))); diff != "" {
		t.Fatalf("a distinct value must be recorded (-want +got):\n%s", diff)
	}
}

// redirectLog returns the append function of the event log of home, as the
// pipeline passes it, and calls appended for every record.
func redirectLog(t testing.TB, home string, appended func()) func(context.Context, event.Record) error {
	t.Helper()
	log, err := eventlog.Open(eventlog.Config{
		Home: home, ChainID: chainID(home), OS: "linux", Version: "0.0.0-test",
		Now:   func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) },
		NewID: func() string { return "evt_00000000000000000000000002" },
	})
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, rec event.Record) error {
		appended()
		return log.Append(ctx, rec)
	}
}

// TestEnvRedirectMarkerUnusable: a marker suppresses the env_redirect record
// only when the event log holds the record it names. A marker that is empty,
// names no such record or cannot be read does not silence the finding.
func TestEnvRedirectMarkerUnusable(t *testing.T) {
	envelope := func() event.Envelope {
		return event.Envelope{ID: "evt_00000000000000000000000001", TS: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
	}
	const value, other, planted = "/tmp/elsewhere", "/tmp/other", "evt_00000000000000000000000003"
	redirect := func(value string) func(string) string {
		return func(k string) string {
			if k == "SECRUNA_HOME" {
				return value
			}
			return ""
		}
	}
	marker := func(home string) string {
		return filepath.Join(home, "state", "env-redirect", conversationDigest(value)[:32])
	}
	plant := func(content string) func(*testing.T, string) {
		return func(t *testing.T, home string) {
			mustWrite(t, marker(home))
			if err := os.WriteFile(marker(home), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, home string)
		want    int // records of value over two calls
	}{
		{"fresh", func(*testing.T, string) {}, 1},
		{"planted empty", plant(""), 1},
		{"planted text", plant("reported"), 1},
		{"planted position without a log", plant("2026-11-28.jsonl 0 " + planted), 1},
		{"planted negative position", plant("2026-11-28.jsonl -1 " + planted), 1},
		{"planted position without an id", func(t *testing.T, home string) {
			recordEnvRedirect(t.Context(), redirect(other), home, envelope, redirectLog(t, home, func() {}))
			plant("2026-11-28.jsonl 0")(t, home)
		}, 1},
		{"planted id that is not in the log", func(t *testing.T, home string) {
			recordEnvRedirect(t.Context(), redirect(other), home, envelope, redirectLog(t, home, func() {}))
			plant("2026-11-28.jsonl 0 "+planted)(t, home)
		}, 1},
		{"planted id of another record type", func(t *testing.T, home string) {
			e := envelope()
			e.ID = planted
			rec, err := event.NewError(e, schema.EventError{Code: "state.unreadable"})
			if err != nil {
				t.Fatal(err)
			}
			if err := redirectLog(t, home, func() {})(t.Context(), rec); err != nil {
				t.Fatal(err)
			}
			plant("2026-11-28.jsonl 0 "+planted)(t, home)
		}, 1},
		{"planted path out of the log", func(t *testing.T, home string) {
			line := `{"id":"` + planted + `","type":"guard.tamper.detected","tamper":{"findings":[{"state":"env_redirect"}]}}` + "\n"
			if err := os.WriteFile(filepath.Join(home, "2026-11-28.jsonl"), []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			plant("../2026-11-28.jsonl 0 "+planted)(t, home)
		}, 1},
		{"planted link", func(t *testing.T, home string) {
			mustWrite(t, filepath.Join(home, "target"))
			if err := os.MkdirAll(filepath.Dir(marker(home)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, "target"), marker(home)); err != nil {
				t.Fatal(err)
			}
		}, 1},
		{"marker directory is a file", func(t *testing.T, home string) { mustWrite(t, filepath.Join(home, "state", "env-redirect")) }, 2},
		{"marker is a directory", func(t *testing.T, home string) {
			if err := os.MkdirAll(marker(home), 0o700); err != nil {
				t.Fatal(err)
			}
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := privateDir(t)
			tc.prepare(t, home)
			n := 0
			appendRecord := redirectLog(t, home, func() { n++ })
			for range 2 {
				recordEnvRedirect(t.Context(), redirect(value), home, envelope, appendRecord)
			}
			if n != tc.want {
				t.Fatalf("records = %d, want %d", n, tc.want)
			}
		})
	}
}

// TestEnvRedirectFollowsLog: the value is recorded again when the log does not
// hold the finding (a self-test writes nothing, retention removed the file),
// and once when the clock went back behind the newest daily file.
func TestEnvRedirectFollowsLog(t *testing.T) {
	const value = "/tmp/elsewhere"
	env := func(string) string { return value }
	at := func(day int) func() event.Envelope {
		return func() event.Envelope {
			return event.Envelope{ID: "evt_00000000000000000000000001", TS: time.Date(2026, 11, day, 0, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
		}
	}
	home := privateDir(t)
	n := 0
	appendRecord := redirectLog(t, home, func() { n++ })
	step := func(name string, day int) {
		t.Helper()
		n = 0
		for range 2 {
			recordEnvRedirect(t.Context(), env, home, at(day), appendRecord)
		}
		if n != 1 {
			t.Fatalf("%s: records = %d, want 1", name, n)
		}
	}
	recordEnvRedirect(t.Context(), env, home, at(28), func(context.Context, event.Record) error { return nil })
	step("after a self-test", 28)
	if err := os.Remove(filepath.Join(home, "state", "env-redirect", conversationDigest(value)[:32])); err != nil {
		t.Fatal(err)
	}
	step("clock behind the log", 27)
	if err := os.Remove(filepath.Join(home, "events", "2026-11-28.jsonl")); err != nil {
		t.Fatal(err)
	}
	step("daily file removed", 28)
}

func mustWrite(t *testing.T, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestEnvSameHomeIsNotRedirect: SECRUNA_HOME naming the registered home (after
// normalisation) and an empty SECRUNA_HOME are not findings.
func TestEnvSameHomeIsNotRedirect(t *testing.T) {
	home := "/var/empty/secruna-home"
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"unset", "", false},
		{"equal", home, false},
		{"trailing separator", home + "/", false},
		{"dot segments", "/var/empty/./x/../secruna-home", false},
		{"other", "/tmp/elsewhere", true},
		{"relative", "secruna-home", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got := envRedirect(func(k string) string {
				if k == "SECRUNA_HOME" {
					return tc.value
				}
				return ""
			}, home)
			if got != tc.want {
				t.Fatalf("envRedirect(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// TestEnvLinkedHomeIsNotRedirect: SECRUNA_HOME and --home are compared as
// directories, so two spellings of one directory (/var and /private/var on
// macOS) are not a finding. A link to another directory, and a path that
// cannot be examined, still are.
func TestEnvLinkedHomeIsNotRedirect(t *testing.T) {
	root := t.TempDir()
	home, other := filepath.Join(root, "home"), filepath.Join(root, "other")
	for _, dir := range []string{home, other} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name, target string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	toHome, toOther, dangling := link("to-home", home), link("to-other", other), link("dangling", filepath.Join(root, "gone"))
	for _, tc := range []struct {
		name, value, home string
		want              bool
	}{
		{"value is a link to the home", toHome, home, false},
		{"home is the link", home, toHome, false},
		{"link to another directory", toOther, home, true},
		{"dangling link", dangling, home, true},
		{"both absent", filepath.Join(root, "gone"), filepath.Join(root, "gone-too"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := envRedirect(func(string) string { return tc.value }, tc.home); got != tc.want {
				t.Fatalf("envRedirect = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestEnvRedirectConcurrent: hooks that run at the same moment with the same
// redirect record it once between them.
func TestEnvRedirectConcurrent(t *testing.T) {
	const hooks, rounds = 4, 40
	home := privateDir(t)
	envelope := func() event.Envelope {
		return event.Envelope{ID: "evt_00000000000000000000000001", TS: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
	}
	for round := range rounds {
		value := fmt.Sprintf("/tmp/elsewhere-%d", round)
		var records atomic.Int32
		appendRecord := redirectLog(t, home, func() {
			records.Add(1)
			runtime.Gosched()
		})
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range hooks {
			wg.Go(func() {
				<-start
				recordEnvRedirect(t.Context(), func(string) string { return value }, home, envelope, appendRecord)
			})
		}
		close(start)
		wg.Wait()
		if n := records.Load(); n != 1 {
			t.Fatalf("round %d: %d records of one value, want 1", round, n)
		}
	}
}

// TestEnvRedirectMarkersBounded: the markers do not grow without limit. The
// oldest go first, so the newest value stays suppressed and a dropped one is
// recorded again rather than silenced.
func TestEnvRedirectMarkersBounded(t *testing.T) {
	home := privateDir(t)
	dir := filepath.Join(home, "state", "env-redirect")
	envelope := func() event.Envelope {
		return event.Envelope{ID: "evt_00000000000000000000000001", TS: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
	}
	records := 0
	appendRecord := redirectLog(t, home, func() { records++ })
	record := func(value string) {
		recordEnvRedirect(t.Context(), func(string) string { return value }, home, envelope, appendRecord)
	}
	old := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	value := func(i int) string { return fmt.Sprintf("/tmp/elsewhere-%d", i) }
	for i := range maxRedirectMarkers {
		record(value(i))
		stamp := old.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(filepath.Join(dir, conversationDigest(value(i))[:32]), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	record(value(maxRedirectMarkers))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != maxRedirectMarkers || records != maxRedirectMarkers+1 {
		t.Fatalf("%d markers after %d records, want %d after %d", len(entries), records, maxRedirectMarkers, maxRedirectMarkers+1)
	}
	records = 0
	record(value(maxRedirectMarkers))
	record(value(1))
	if records != 0 {
		t.Fatalf("a kept marker did not suppress its value: %d records", records)
	}
	record(value(0))
	if records != 1 {
		t.Fatalf("the dropped value was recorded %d times, want 1", records)
	}
}

// TestTamperDetectsDroppedHome: a registration edited to drop --home changes
// a file of the manifest, which tamper detection reports as modified
// (guard-runtime §10.4 step 1, ADR 0023 consequence 1).
func TestTamperDetectsDroppedHome(t *testing.T) {
	home := privateDir(t)
	settings := filepath.Join(t.TempDir(), "settings.json")
	registered := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/opt/homebrew/bin/secruna","args":["guard","hook","--client","claude-code","--event","PreToolUse","--home","` + home + `"],"timeout":120,"statusMessage":"Secruna Guard","onFailure":"block"}]}]}}`
	if err := os.WriteFile(settings, []byte(registered), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(settings)
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{
		"path": settings, "written_size": info.Size(), "written_mtime_ns": info.ModTime().UnixNano(), "written_sha256": policy.Digest([]byte(registered)),
	}}}}}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "applied.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tamperFindings(t.Context(), home, nil); len(got) != 0 {
		t.Fatalf("intact registration reported: %+v", got)
	}
	edited := strings.Replace(registered, `,"--home","`+home+`"`, "", 1)
	if edited == registered {
		t.Fatal("fixture did not drop --home")
	}
	if err := os.WriteFile(settings, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	later := info.ModTime().Add(time.Second)
	if err := os.Chtimes(settings, later, later); err != nil {
		t.Fatal(err)
	}
	got := tamperFindings(t.Context(), home, nil)
	if len(got) != 1 || got[0].State != "modified" || got[0].Client != "claude-code" {
		t.Fatalf("dropped --home not reported as modified: %+v", got)
	}
}

// BenchmarkRecordEnvRedirect is the cost the redirect check adds to every hook
// call: without SECRUNA_HOME, with it equal to --home, and with an already
// reported redirect (the marker and the record it names are read).
func BenchmarkRecordEnvRedirect(b *testing.B) {
	home := privateDir(b)
	envelope := func() event.Envelope {
		return event.Envelope{ID: "evt_00000000000000000000000001", TS: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
	}
	appendRecord := redirectLog(b, home, func() {})
	for _, tc := range []struct{ name, value string }{{"unset", ""}, {"same", home}, {"reported", "/tmp/elsewhere"}} {
		env := func(k string) string {
			if k == "SECRUNA_HOME" {
				return tc.value
			}
			return ""
		}
		recordEnvRedirect(b.Context(), env, home, envelope, appendRecord) // creates the marker for "reported"
		b.Run(tc.name, func(b *testing.B) {
			for range b.N {
				recordEnvRedirect(b.Context(), env, home, envelope, appendRecord)
			}
		})
	}
}

// BenchmarkHookPreToolUse is the in-process hook path for one blocked
// PreToolUse call with a redirecting SECRUNA_HOME in the environment (the
// latency criterion: unchanged within 5 %).
func BenchmarkHookPreToolUse(b *testing.B) {
	home := privateDir(b)
	raw, err := os.ReadFile("../../../policies/baseline.yaml")
	if err != nil {
		b.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("mode: observe"), []byte("mode: enforce"), 1)
	root, err := os.OpenRoot(home)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile("policy.yaml", raw, 0o600); err != nil {
		b.Fatal(err)
	}
	evil := b.TempDir()
	env := func(k string) string {
		switch k {
		case "SECRUNA_HOME", "HOME", "XDG_CONFIG_HOME":
			return evil
		case "SECRUNA_UNATTENDED":
			return "1"
		}
		return ""
	}
	clock := func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }
	n := 0
	newID := func() string { n++; return fmt.Sprintf("evt_%026d", n) }
	inv := Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}
	b.ResetTimer()
	for i := range b.N {
		in := pipelineInputs{env: env, version: "0.0.0-test", now: clock, newID: newID}
		got := runPipeline(b.Context(), inv, strings.NewReader(fmt.Sprintf(envOutboundPayload, i+100)), in)
		if got.code != 0 || !strings.Contains(got.stdout, "deny") {
			b.Fatalf("unexpected answer %+v", got)
		}
	}
}
