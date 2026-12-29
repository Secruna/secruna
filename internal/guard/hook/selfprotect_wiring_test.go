// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
)

// SelfProtectionRow is one row of testdata/selfprotect-rows.json: a shell command, with @HOME@
// standing for the Guard home, and the built-in rule that blocks it. The hook
// (TestSelfProtectionWired) and guard explain (internal/cli TestExplainBuiltinIsTheHooks)
// assert the same rows, so the two cannot build the built-in layer, the protected set or the
// operand pass differently without one of them failing. The "@HOME@/bin/acme-tool" row is
// decided only through the operand pass (selfprotect.MarkOperands, builtin/guard-state).
type SelfProtectionRow struct {
	Command string `json:"command"`
	Rule    string `json:"rule"`
}

// selfProtectionRows reads testdata/selfprotect-rows.json with @HOME@ replaced by home.
func selfProtectionRows(t *testing.T, home string) []SelfProtectionRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "selfprotect-rows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []SelfProtectionRow
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) == 0 {
		t.Fatalf("testdata/selfprotect-rows.json: %v, %d rows", err, len(rows))
	}
	for i := range rows {
		rows[i].Command = strings.ReplaceAll(rows[i].Command, "@HOME@", home)
	}
	return rows
}

// TestSelfProtectionWired (FR-3.18, guard-runtime §10.1-§10.2): the hook's built-in
// layer is internal/guard/selfprotect's, with the protected set of the host. With a Guard home
// named through a symbolic link (as /tmp is on macOS), every row of
// testdata/selfprotect-rows.json and a write to a manifest file of applied.json are each
// blocked by their built-in rule, in enforce and in an interactive session.
func TestSelfProtectionWired(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	link := filepath.Join(t.TempDir(), "home-link")
	if err := os.Symlink(f.home, link); err != nil {
		t.Fatal(err)
	}
	registration := filepath.Join(f.repo, "acme-registration.json")
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"enforce","files":[{"path":"`+registration+`"}]}]}`))
	f.home = link
	rows := append(selfProtectionRows(t, link), SelfProtectionRow{"echo x > " + registration, "builtin/guard-files-write"})
	for _, tc := range rows {
		tc := struct{ command, rule string }{tc.Command, tc.Rule}
		before := len(f.records("guard.decision"))
		denyReason(t, f.run("", f.payload(tc.command)))
		recs := f.records("guard.decision")
		if len(recs) != before+1 || recs[before]["decision"] != "blocked" || recs[before]["rule_id"] != tc.rule {
			t.Errorf("%s: want one Blocked decision by %s, got %v", tc.command, tc.rule, recs[before:])
		}
	}
}

// TestSelfProtectionManifestChangeRecompiles (FR-3.18, guard-runtime §2.3): the built-in layer
// depends on applied.json (binary.path feeds builtin/guard-commands-binary), so a compiled
// policy cached before the manifest named the binary is not served after it does. The first
// call compiles and caches the policy without the binary; once apply records it, signing in
// through that binary is Blocked and builtin/guard-commands-binary is among the matched rules,
// although no policy file changed. (The call is Blocked either way, by builtin/guard-state
// through the protected set computed on every call; the matched rule shows which layer ran.)
func TestSelfProtectionManifestChangeRecompiles(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	binary := filepath.Join(f.repo, "tools", "acme-cli")
	command := binary + " login"
	want := "builtin/" + selfprotect.RuleCommandsBinary
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","installs":[]}`))
	f.run("", f.payload(command))
	recs := f.records("guard.decision")
	if len(recs) != 1 || matched(recs[0], want) {
		t.Fatalf("before the manifest names the binary: want one decision without %s, got %v", want, recs)
	}
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","binary":{"path":"`+binary+`"},"installs":[]}`))
	denyReason(t, f.run("", f.payload(command)))
	recs = f.records("guard.decision")
	if len(recs) != 2 || recs[1]["decision"] != "blocked" || !matched(recs[1], want) {
		t.Fatalf("after the manifest names the binary: want Blocked with %s matched (a stale cached built-in layer lacks it), got %v", want, recs[1:])
	}
	// The entry compiled for the older protected set is replaced, not kept beside the new one, and
	// the same manifest again is a cache hit: a warm hit leaves index.json alone, while a compile
	// replaces the file.
	index := func() (os.FileInfo, int) {
		path := filepath.Join(f.home, "state", "compiled", "index.json")
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		var idx struct{ Entries []json.RawMessage }
		if err != nil || json.Unmarshal(raw, &idx) != nil {
			t.Fatalf("state/compiled/index.json: %v", err)
		}
		return info, len(idx.Entries)
	}
	before, entries := index()
	if entries != 1 {
		t.Errorf("compiled cache entries after the manifest change: %d, want 1", entries)
	}
	f.run("", f.payload(command))
	if after, _ := index(); !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Error("a repeat with the same manifest wrote state/compiled/index.json again: want a cache hit")
	}
}

// matched reports whether a guard.decision record lists rule among its matched rules.
func matched(rec map[string]any, rule string) bool {
	list, _ := rec["matched_rules"].([]any)
	for _, m := range list {
		if entry, _ := m.(map[string]any); entry["rule_id"] == rule {
			return true
		}
	}
	return false
}

// TestSelfProtectionEmptyManifestPaths: empty binary and file paths in applied.json widen no
// protection. A write into the repository is not decided by a built-in Guard rule, while a
// write to the manifest's one real file still is (the control).
func TestSelfProtectionEmptyManifestPaths(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	registration := filepath.Join(f.repo, "acme-registration.json")
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","binary":{"path":"","resolved_path":""},"installs":[{"client":"claude-code","mode":"enforce","files":[{"path":"`+registration+`","backup_path":""},{"path":"","backup_path":""}]}]}`))
	f.run("", f.payload("echo x > notes.txt"))
	recs := f.records("guard.decision")
	if len(recs) != 1 {
		t.Fatalf("want one decision, got %v", recs)
	}
	if rule, _ := recs[0]["rule_id"].(string); strings.HasPrefix(rule, "builtin/guard-") {
		t.Errorf("a write into the repository was decided by %s: an empty manifest path widened the protected set", rule)
	}
	denyReason(t, f.run("", f.payload("echo x > "+registration)))
	recs = f.records("guard.decision")
	if len(recs) != 2 || recs[1]["rule_id"] != "builtin/guard-files-write" {
		t.Errorf("the registration write: want Blocked by builtin/guard-files-write, got %v", recs[1:])
	}
}

// TestSelfProtectionUnreadableManifest: an applied.json that is not a manifest leaves the hook
// without a protected set, and it fails closed instead of deciding without one.
func TestSelfProtectionUnreadableManifest(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	f.write("state/applied.json", []byte("{not json"))
	if got := f.run("", f.payload("git status")); got != wantClosed() {
		t.Fatalf("want fail_closed, got %+v", got)
	}
}

// failureHome is a Guard home and a trusted repository whose policies are in policyMode, with
// an install manifest in installMode, after one call that recorded the last good policy.
type failureHome struct {
	*hookIOHome
	repo, repoPolicy string
	calls            int
}

func newFailureHome(t *testing.T, policyMode, installMode string) *failureHome {
	t.Helper()
	f := &failureHome{hookIOHome: &hookIOHome{t: t, home: privateDir(t)}, repo: observeRepo(t)}
	f.write(f.home, "policy.yaml", "version: 1\nname: acme\nmode: "+policyMode+"\n")
	f.write(f.home, "state/applied.json", string(appliedManifest(installMode)))
	f.repoPolicy = "version: 1\nname: acme-repo\nmode: " + policyMode + "\n"
	f.write(f.repo, ".secruna/policy.yaml", f.repoPolicy)
	store := state.TrustStore{Home: f.home, Now: failureClock, Log: func(context.Context, string, string, string) error { return nil }}
	if _, err := store.Trust(t.Context(), f.repo, "", []byte(f.repoPolicy), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	if out := f.call(&failures{}, func() {}); out.kind != "" || out.code != 0 {
		t.Fatalf("the warming call failed: %+v", out)
	}
	return f
}

func failureClock() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) }

// call runs the pipeline once in this process; onID runs whenever it creates an event id.
func (f *failureHome) call(known *failures, onID func()) answer {
	f.t.Helper()
	f.calls++
	call, ids := f.calls, 0
	raw := fmt.Sprintf(`{"session_id":"acme","cwd":%q,"tool_name":"WebFetch","tool_input":{"url":"https://example.com/","prompt":"Read"},"tool_use_id":"call-%d"}`, f.repo, call)
	return runPipeline(f.t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: f.home}, strings.NewReader(raw), pipelineInputs{
		failures: known, env: func(string) string { return "" }, version: "0.0.0-test", now: failureClock,
		newID: func() string { ids++; onID(); return fmt.Sprintf("evt_%013d%013d", call, ids) },
	})
}

// TestWatchdogRuleWhilePolicyLoads (guard-runtime §9.1 rule 1): while the policy is being
// loaded, the rule published for the watchdog comes from the last good policy, not from the
// install manifest, which says the opposite here. The changed repository policy makes the trust
// check log an event inside the cache lookup; the rule is read at that moment.
func TestWatchdogRuleWhilePolicyLoads(t *testing.T) {
	for _, tc := range []struct {
		policy, install string
		observe         bool
	}{{"enforce", "observe", false}, {"observe", "enforce", true}} {
		t.Run("last_good_"+tc.policy+"/install_"+tc.install, func(t *testing.T) {
			f := newFailureHome(t, tc.policy, tc.install)
			f.write(f.repo, ".secruna/policy.yaml", f.repoPolicy+"# changed\n")
			known := &failures{}
			var seen []bool
			f.call(known, func() {
				known.mu.Lock()
				defer known.mu.Unlock()
				if known.repo != nil && known.policy == nil {
					seen = append(seen, known.snapshot.Load().rule.observe)
				}
			})
			if len(seen) != 1 || seen[0] != tc.observe {
				t.Fatalf("observe published during the lookup: %v, want one %v", seen, tc.observe)
			}
		})
	}
}

// TestHostFailureIgnoresInstallMode: without a protected set the last good policy cannot be
// identified, so an observe install does not open the failure under an enforce policy. The
// manifest is readable and says observe; its relative path is what Protected refuses.
func TestHostFailureIgnoresInstallMode(t *testing.T) {
	f := newFailureHome(t, "enforce", "observe")
	f.write(f.home, "state/applied.json", `{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"observe","files":[{"path":"relative.json"}]}]}`)
	known := &failures{}
	out := f.call(known, func() {})
	if out.kind != FailurePolicyInvalid {
		t.Fatalf("failure kind %q, want %q", out.kind, FailurePolicyInvalid)
	}
	if got := known.render(out.kind); got.code != exitFailClosed {
		t.Fatalf("answer %+v, want fail closed", got)
	}
}
