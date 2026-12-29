// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/eventlog"
	gevent "github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// The guard status tests (guard-runtime §22 row "status --json validates against its schema;
// exit code reflects gaps and tamper"): fixture installs of the three clients, the JSON form
// validated against secruna.guard-status/v1, the hook states of a hand-removed registration and
// of tamper findings, and the text form against the golden files of testdata/status.

// validateGuardStatus validates doc against the embedded secruna.guard-status/v1.
func validateGuardStatus(doc []byte) error { return schema.Validate(schema.GuardStatusV1, doc) }

// statusNow is the injected clock of every status test.
func statusNow() time.Time { return time.Date(2026, 11, 22, 14, 40, 2, 118_000_000, time.UTC) }

// statusFixture is one state directory with installs of the three clients.
type statusFixture struct {
	home, bin string
	files     map[string]string // client → hook file
}

// statusInstalls writes healthy enforce installs of Claude Code, Cursor and Codex: a registered
// binary, the client files, applied.json and an event log with one decision per client.
func statusInstalls(t *testing.T, codexVerification string) statusFixture {
	t.Helper()
	home, cfg := privateDir(t), t.TempDir()
	f := statusFixture{home: home, bin: filepath.Join(cfg, "secruna"), files: map[string]string{}}
	write(t, f.bin, []byte("\x7fELF fixture"))
	if err := os.Chmod(f.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	type inst struct{ client, version, verification string }
	var installs []string
	for _, in := range []inst{{"claude-code", "2.1.327", "ok"}, {"cursor", "3.21.18", "ok"}, {"codex", "0.171.0", codexVerification}} {
		file := filepath.Join(cfg, in.client, "hooks.json")
		f.files[in.client] = file
		write(t, file, clientFile(t, in.client, f.bin, home, true, false))
		installs = append(installs, fmt.Sprintf(`{"client":%q,"scope":"user","mode":"enforce","client_version":%q,"fail_closed":%t,"files":[{"path":%q,"format":"json"}],"verification":{"status":%q}}`,
			in.client, in.version, in.client != "codex", file, in.verification))
	}
	manifest := fmt.Sprintf(`{"schema":"secruna.applied/v1","revision":1,"secruna_version":"0.1.0","binary":{"path":%q,"sha256":"sha256:%s","install_channel":"release"},"installs":[%s]}`,
		f.bin, strings.Repeat("a6", 32), strings.Join(installs, ","))
	write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))

	n := 0
	newID := func() string { n++; return fmt.Sprintf("evt_%026d", n) }
	log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: "linux", Version: "0.1.0", Now: statusNow, NewID: newID})
	if err != nil {
		t.Fatal(err)
	}
	hash := "sha256:" + strings.Repeat("ab", 32)
	for _, d := range []struct {
		client string
		ago    time.Duration
	}{{"codex", 2 * time.Hour}, {"cursor", 4 * time.Minute}, {"claude-code", 12 * time.Second}} {
		if codexVerification != "ok" && d.client == "codex" {
			continue // trust pending: no decision observed yet
		}
		rec, err := gevent.NewDecision(gevent.Envelope{ID: newID(), TS: statusNow().Add(-d.ago), Version: "0.1.0"},
			gevent.Call{Client: d.client, NativeEvent: "PreToolUse", Kind: "shell", SessionModeSource: "default"},
			schema.Decision{Decision: "auto", Enforced: true, Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state.", PolicyHash: hash, SessionMode: "interactive", ActionFingerprint: hash},
			gevent.Resolved{Resolution: "none"})
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Append(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// capabilityGaps is the B.8 gap source that guard status uses: the compiler's capability matrix.
func capabilityGaps(target, version string) []string {
	c, err := compile.Capabilities(target, version)
	if err != nil {
		return []string{"below_minimum_version"}
	}
	return c.Gaps
}

func (f statusFixture) options(findings []TamperFinding) StatusOptions {
	return StatusOptions{
		Home: f.home, Version: "0.1.0", Now: statusNow,
		Policy: func(context.Context) PolicyStatus {
			return PolicyStatus{
				Name: "acme-org", PolicyHash: "sha256:77c1" + strings.Repeat("0", 60), Mode: "enforce", Source: "local",
				Layers: []LayerStatus{{Layer: "user", State: "active"}, {Layer: "repo", State: "present_not_trusted"}},
			}
		},
		Gaps:   capabilityGaps,
		Tested: map[string]string{"claude-code": "2.1.400", "cursor": "3.21.18", "codex": "0.170.0"},
		Tamper: func(context.Context) ([]TamperFinding, error) { return findings, nil },
	}
}

func client(t *testing.T, s Status, name string) ClientStatus {
	t.Helper()
	i := slices.IndexFunc(s.Clients, func(c ClientStatus) bool { return c.Client == name })
	if i < 0 {
		t.Fatalf("no client %s in %+v", name, s.Clients)
	}
	return s.Clients[i]
}

// TestStatusJSONValidatesAndListsGaps is acceptance criterion 1 (US-3.14 row 1): the JSON form of
// fixture installs of the three clients validates against secruna.guard-status/v1 and lists the
// capability gaps of Cursor and Codex; Copilot is scan_only; healthy installs exit 0.
func TestStatusJSONValidatesAndListsGaps(t *testing.T) {
	f := statusInstalls(t, "ok")
	s := BuildStatus(t.Context(), f.options(nil))
	raw, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateGuardStatus(raw); err != nil {
		t.Fatalf("status --json does not validate: %v\n%s", err, raw)
	}
	for name, want := range map[string][]string{
		"claude-code": {},
		"cursor":      {"ask_not_enforced_on_preToolUse", "ask_not_available_on_beforeReadFile", "no_session_mode_field"},
		"codex":       {"no_native_ask", "hook_failure_does_not_block", "hosted_tools_not_covered", "untested_version"},
		"copilot":     {"scan_only"},
	} {
		c := client(t, s, name)
		if diff := cmp.Diff(want, c.Gaps); diff != "" {
			t.Errorf("%s gaps (-want +got):\n%s", name, diff)
		}
		wantHook := map[bool]string{true: "not_supported", false: "ok"}[name == "copilot"]
		if c.Hook != wantHook {
			t.Errorf("%s hook = %q, want %q", name, c.Hook, wantHook)
		}
	}
	if s.Failed() {
		t.Fatalf("healthy installs exit 1: %s", raw)
	}
	var doc struct {
		Log struct {
			Chain       string `json:"chain"`
			EventsToday int    `json:"events_today"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Log.Chain != "intact" || doc.Log.EventsToday == 0 {
		t.Errorf("log = %+v, want an intact chain with today's events", doc.Log)
	}
	if got := client(t, s, "claude-code").LastDecisionAt; got == nil || *got != "2026-11-22T14:39:50.118Z" {
		t.Errorf("claude-code last_decision_at = %v", got)
	}
}

// TestStatusHookStates is acceptance criterion 2 (US-3.11 row 2) and the exit-code half of the
// §22 row: a hand-removed registration, a tamper finding, a removed binary, a pending Codex trust
// and every state that cannot be assessed give exit 1 and never "ok".
func TestStatusHookStates(t *testing.T) {
	cases := []struct {
		name     string
		codex    string // verification of the Codex install
		breakIt  func(t *testing.T, f statusFixture, o *StatusOptions)
		client   string
		wantHook []string
	}{
		{"hand-removed registration", "ok", func(t *testing.T, f statusFixture, _ *StatusOptions) {
			var doc struct {
				Hooks map[string]json.RawMessage `json:"hooks"`
			}
			raw, _ := os.ReadFile(f.files["cursor"])
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			delete(doc.Hooks, "beforeShellExecution")
			out, _ := json.Marshal(doc)
			write(t, f.files["cursor"], out)
		}, "cursor", []string{"missing", "modified"}},
		{"every registration removed", "ok", func(t *testing.T, f statusFixture, _ *StatusOptions) {
			write(t, f.files["claude-code"], []byte(`{"hooks":{}}`))
		}, "claude-code", []string{"missing"}},
		{"client file deleted", "ok", func(t *testing.T, f statusFixture, _ *StatusOptions) {
			if err := os.Remove(f.files["codex"]); err != nil {
				t.Fatal(err)
			}
		}, "codex", []string{"missing", "modified"}},
		{"tamper finding modified", "ok", func(_ *testing.T, _ statusFixture, o *StatusOptions) {
			o.Tamper = func(context.Context) ([]TamperFinding, error) {
				return []TamperFinding{{Client: "claude-code", Path: "~/.claude/settings.json", Key: "/hooks/PreToolUse", State: "modified"}}, nil
			}
		}, "claude-code", []string{"modified"}},
		{"binary removed", "ok", func(t *testing.T, f statusFixture, _ *StatusOptions) {
			if err := os.Remove(f.bin); err != nil {
				t.Fatal(err)
			}
		}, "claude-code", []string{"binary_missing"}},
		{"managed hooks only", "ok", func(_ *testing.T, _ statusFixture, o *StatusOptions) {
			o.Managed = func(_ context.Context, in Install) (string, error) {
				return map[bool]string{true: "blocked_by_managed_hooks_only"}[in.Client == "claude-code"], nil
			}
		}, "claude-code", []string{"blocked_by_managed_hooks_only"}},
		{"codex trust pending", "trust_pending", func(*testing.T, statusFixture, *StatusOptions) {}, "codex", []string{"trust_pending"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := statusInstalls(t, tc.codex)
			o := f.options(nil)
			tc.breakIt(t, f, &o)
			s := BuildStatus(t.Context(), o)
			c := client(t, s, tc.client)
			if !slices.Contains(tc.wantHook, c.Hook) {
				t.Errorf("hook = %q, want one of %q", c.Hook, tc.wantHook)
			}
			if !s.Failed() {
				t.Errorf("exit 0 with hook %q", c.Hook)
			}
			raw, err := s.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateGuardStatus(raw); err != nil {
				t.Errorf("does not validate: %v\n%s", err, raw)
			}
		})
	}
}

// TestStatusCodexTrustNeedsDecisionAfterApply: a pending Codex trust ends with the first decision at or after
// applied_at (policy-language B.10 V10). An older decision came from another registration, and an install without a
// readable applied_at stays pending; last_decision_at is shown either way.
func TestStatusCodexTrustNeedsDecisionAfterApply(t *testing.T) {
	for _, tc := range []struct{ name, appliedAt, want string }{
		{"decision after apply", "2026-11-22T12:00:00.000Z", HookOK},
		{"decision at apply", "2026-11-22T12:40:02.118Z", HookOK},
		{"decision before apply", "2026-11-22T12:40:02.119Z", HookTrustPending},
		{"no apply time", "", HookTrustPending},
		{"malformed apply time", "yesterday", HookTrustPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := statusInstalls(t, "ok") // the codex decision is at 12:40:02.118
			path := filepath.Join(f.home, "state", "applied.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.appliedAt != "" {
				raw = bytes.Replace(raw, []byte(`"client":"codex",`), fmt.Appendf(nil, `"client":"codex","applied_at":%q,`, tc.appliedAt), 1)
			}
			write(t, path, raw)
			o := f.options(nil)
			o.Managed = func(_ context.Context, in Install) (string, error) {
				return map[bool]string{true: "trust_pending"}[in.Client == "codex"], nil
			}
			s := BuildStatus(t.Context(), o)
			c := client(t, s, "codex")
			if pending := tc.want == HookTrustPending; c.Hook != tc.want || slices.Contains(c.Gaps, "trust_pending") != pending || s.Failed() != pending {
				t.Errorf("hook %q, gaps %v, failed %t; want hook %q", c.Hook, c.Gaps, s.Failed(), tc.want)
			}
			if c.LastDecisionAt == nil || *c.LastDecisionAt != "2026-11-22T12:40:02.118Z" {
				t.Errorf("last_decision_at = %v", c.LastDecisionAt)
			}
		})
	}
}

// TestStatusBinaryRecord: a manifest without a known install channel keeps the recorded hash, and one without a
// readable hash shows the zero digest, never the hash of another binary.
func TestStatusBinaryRecord(t *testing.T) {
	recorded := "sha256:" + strings.Repeat("a6", 32)
	for _, tc := range []struct{ name, old, new, wantSHA, wantChannel string }{
		{"recorded", "", "", recorded, "release"},
		{"no channel", `,"install_channel":"release"`, "", recorded, "unknown"},
		{"unknown channel", `"release"`, `"acme"`, recorded, "unknown"},
		{"malformed hash", recorded, "sha256:acme", zeroDigest, "release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := statusInstalls(t, "ok")
			path := filepath.Join(f.home, "state", "applied.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			write(t, path, bytes.Replace(raw, []byte(tc.old), []byte(tc.new), 1))
			s := BuildStatus(t.Context(), f.options(nil))
			if diff := cmp.Diff(BinaryStatus{Path: f.bin, SHA256: tc.wantSHA, InstallChannel: tc.wantChannel}, s.Binary); diff != "" {
				t.Errorf("binary (-want +got):\n%s", diff)
			}
			if out, err := s.JSON(); err != nil || validateGuardStatus(out) != nil {
				t.Errorf("does not validate: %v\n%s", err, out)
			}
		})
	}
}

// TestStatusFailsClosed: no manifest, a tamper check that cannot run, an unknown policy and an
// open tamper finding each exit 1; no client is reported ok without an install.
func TestStatusFailsClosed(t *testing.T) {
	t.Run("no install", func(t *testing.T) {
		o := statusFixture{home: t.TempDir()}.options(nil)
		o.Tamper = func(context.Context) ([]TamperFinding, error) { return nil, errors.New("no applied.json") }
		s := BuildStatus(t.Context(), o)
		for _, c := range s.Clients {
			if c.Hook == "ok" || c.Installed {
				t.Errorf("%s: hook %q installed %t without a manifest", c.Client, c.Hook, c.Installed)
			}
		}
		if !s.Failed() || s.Tamper.Status != "not_checked" {
			t.Errorf("failed %t, tamper %q", s.Failed(), s.Tamper.Status)
		}
		raw, _ := s.JSON()
		if err := validateGuardStatus(raw); err != nil {
			t.Errorf("does not validate: %v\n%s", err, raw)
		}
	})
	t.Run("unknown policy", func(t *testing.T) {
		f := statusInstalls(t, "ok")
		o := f.options(nil)
		o.Policy = nil
		s := BuildStatus(t.Context(), o)
		if !s.Failed() || s.Policy.LastError == nil {
			t.Errorf("failed %t, last_error %v", s.Failed(), s.Policy.LastError)
		}
		raw, _ := s.JSON()
		if err := validateGuardStatus(raw); err != nil {
			t.Errorf("does not validate: %v\n%s", err, raw)
		}
	})
	t.Run("open tamper finding of the binary", func(t *testing.T) {
		f := statusInstalls(t, "ok")
		s := BuildStatus(t.Context(), f.options([]TamperFinding{{Client: "secruna", Path: "/opt/secruna", State: "modified"}}))
		if !s.Failed() || s.Tamper.Status != "findings" || len(s.Tamper.Findings) != 1 || s.Tamper.Findings[0].Client != "" {
			t.Errorf("failed %t, tamper %+v", s.Failed(), s.Tamper)
		}
	})
	t.Run("unreadable exceptions or pause", func(t *testing.T) {
		f := statusInstalls(t, "ok")
		for _, tc := range []struct {
			label                string
			exceptions, pauseErr error
		}{
			{label: ""}, {label: "exceptions", exceptions: errors.New("unreadable")}, {label: "pause", pauseErr: errors.New("unreadable")},
		} {
			o := f.options(nil)
			o.Exceptions = func(context.Context) (ExceptionCounts, error) { return ExceptionCounts{}, tc.exceptions }
			o.Pause = func(context.Context) (*PauseStatus, error) { return nil, tc.pauseErr }
			s := BuildStatus(t.Context(), o)
			out := RenderStatus(s)
			if want := tc.label != ""; s.Failed() != want || strings.Contains(out, "not assessed") != want ||
				want && !strings.Contains(out, fmt.Sprintf("%-14snot assessed\n", tc.label)) {
				t.Errorf("unreadable %q: failed %t:\n%s", tc.label, s.Failed(), out)
			}
		}
	})
	t.Run("no tested versions", func(t *testing.T) {
		f := statusInstalls(t, "ok")
		o := f.options(nil)
		o.Tested = nil
		s := BuildStatus(t.Context(), o)
		for _, name := range []string{"claude-code", "cursor", "codex"} {
			if !slices.Contains(client(t, s, name).Gaps, "untested_version") {
				t.Errorf("%s: no untested_version without tested-version data", name)
			}
		}
	})
}

// TestStatusLayerOrder: the layers come out in the order of the ux §2.5 sample (organisation,
// team, repository, user) whatever order the policy reader gives them in.
func TestStatusLayerOrder(t *testing.T) {
	f := statusInstalls(t, "ok")
	o := f.options(nil)
	o.Policy = func(context.Context) PolicyStatus {
		return PolicyStatus{
			Name: "acme-org", PolicyHash: "sha256:77c1" + strings.Repeat("0", 60), Mode: "enforce", Source: "local",
			Layers: []LayerStatus{{Layer: "user", State: "absent"}, {Layer: "repo", State: "present_not_trusted"}, {Layer: "team", Name: "payments", State: "active"}, {Layer: "org", State: "active"}},
		}
	}
	s := BuildStatus(t.Context(), o)
	var got []string
	for _, l := range s.Policy.Layers {
		got = append(got, l.Layer)
	}
	if diff := cmp.Diff([]string{"org", "team", "repo", "user"}, got); diff != "" {
		t.Errorf("layer order (-want +got):\n%s", diff)
	}
	if want := "layers        organisation ✓   team payments ✓   repository (present, not trusted)   user —\n"; !strings.Contains(RenderStatus(s), want) {
		t.Errorf("text form lacks %q:\n%s", want, RenderStatus(s))
	}
}

// TestStatusVerification: each verification status of secruna.applied/v1 maps to its guard-status
// value. A recorded failure and an absent or unknown value exit 1; not_verifiable, which apply
// records when no round trip ran, is shown as not run and never as ok.
func TestStatusVerification(t *testing.T) {
	for _, tc := range []struct {
		recorded, want, text string
		failed               bool
	}{
		{"ok", "ok", "", false},
		{"not_verifiable", "not_run", "verification not run", false},
		{"round_trip_failed", "failed", "verification failed", true},
		{"managed_precedence_discards", "failed", "verification failed", true},
		{"managed_hooks_only_blocks", "failed", "verification failed", true},
		{"unknown-value", "not_run", "verification not run", true},
		{"", "not_run", "verification not run", true},
	} {
		t.Run(tc.recorded, func(t *testing.T) {
			f := statusInstalls(t, tc.recorded) // the verification of the codex install
			s := BuildStatus(t.Context(), f.options(nil))
			if c := client(t, s, "codex"); c.Verification != tc.want || c.Hook != HookOK {
				t.Errorf("verification %q, hook %q; want %q, %q", c.Verification, c.Hook, tc.want, HookOK)
			}
			if s.Failed() != tc.failed {
				t.Errorf("Failed() = %t, want %t", s.Failed(), tc.failed)
			}
			text := RenderStatus(s)
			if tc.text == "" && strings.Contains(text, "verification") || !strings.Contains(text, tc.text) {
				t.Errorf("text form, want %q:\n%s", tc.text, text)
			}
			out, err := s.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateGuardStatus(out); err != nil {
				t.Errorf("does not validate: %v\n%s", err, out)
			}
		})
	}
}

// TestStatusInstallWithoutJSONFile: an install whose manifest names only non-JSON client files
// has no registration status can read, so its hook is missing and status exits 1.
func TestStatusInstallWithoutJSONFile(t *testing.T) {
	f := statusInstalls(t, "ok")
	path := filepath.Join(f.home, "state", "applied.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, in := range m["installs"].([]any) {
		if in := in.(map[string]any); in["client"] == "codex" {
			in["files"] = []any{map[string]any{"path": filepath.Join(filepath.Dir(f.files["codex"]), "config.toml"), "format": "toml"}}
		}
	}
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, raw)
	s := BuildStatus(t.Context(), f.options(nil))
	if c := client(t, s, "codex"); c.Hook != HookMissing {
		t.Errorf("codex hook = %q without a JSON client file, want %q", c.Hook, HookMissing)
	}
	if !s.Failed() {
		t.Error("exit 0 for an install without a readable registration")
	}
}

// TestStatusText is acceptance criterion 3: the text form follows the structure of the ux
// §2.5 sample (golden files of testdata/status).
func TestStatusText(t *testing.T) {
	for _, tc := range []struct {
		golden   string
		findings []TamperFinding
	}{
		{"healthy.txt", nil},
		{"tampered.txt", []TamperFinding{{Client: "claude-code", Path: "~/.claude/settings.json", Key: "/hooks/PreToolUse", State: "modified"}}},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			f := statusInstalls(t, "ok")
			got := RenderStatus(BuildStatus(t.Context(), f.options(tc.findings)))
			path := filepath.Join("testdata", "status", tc.golden)
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("text form (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStatusDeviceLines renders the device and Control lines from the enrolment, not from the policy: an enrolled
// device without a readable bundle says so, keeps the sync error, and its unreadable policy is not assessed.
func TestStatusDeviceLines(t *testing.T) {
	version, fetched := int64(13), "2026-11-22T14:30:02.118Z"
	unreadable := "the Control bundle cannot be read or compiled"
	for _, tc := range []struct {
		name     string
		enrolled bool
		policy   func(PolicyStatus) PolicyStatus
		want     []string
		failed   bool
	}{
		{"not enrolled", false, func(p PolicyStatus) PolicyStatus { return p }, []string{"device        not enrolled\n"}, false},
		{
			"enrolled without a bundle", true, func(p PolicyStatus) PolicyStatus { p.SyncError = "sync.network"; return p },
			[]string{"device        enrolled\n", "control       no verified bundle held\n", "last sync error: sync.network\n"},
			false,
		},
		{"enrolled, bundle unreadable", true, func(PolicyStatus) PolicyStatus {
			return PolicyStatus{LastError: &unreadable, SyncError: "bundle rejected: rollback"}
		}, []string{"policy        not assessed (" + unreadable + ")\n", "device        enrolled\n", "control       no verified bundle held\n", "last sync error: bundle rejected: rollback\n"}, true},
		{"enrolled with a bundle", true, func(p PolicyStatus) PolicyStatus {
			p.Source, p.BundleVersion, p.BundleFetchedAt, p.HookEnforced = "control", &version, &fetched, true
			return p
		}, []string{"device        enrolled\n", "control       bundle 13, fetched 10 min ago · membership valid until —\n"}, false},
		{"enrolled, bundle not staged", true, func(p PolicyStatus) PolicyStatus {
			p.Source, p.BundleVersion, p.BundleFetchedAt = "control", &version, &fetched
			return p
		}, []string{"control       bundle 13, fetched 10 min ago", "not confirmed as the bundle the hook uses; run secruna sync\n"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := statusInstalls(t, "ok")
			o := f.options(nil)
			local := o.Policy
			o.Policy = func(ctx context.Context) PolicyStatus { return tc.policy(local(ctx)) }
			o.Enrolled = tc.enrolled
			s := BuildStatus(t.Context(), o)
			text := RenderStatus(s)
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("text form lacks %q:\n%s", w, text)
				}
			}
			if s.Device.Enrolled != tc.enrolled || s.Failed() != tc.failed {
				t.Errorf("enrolled %t, failed %t", s.Device.Enrolled, s.Failed())
			}
			raw, _ := s.JSON()
			if err := validateGuardStatus(raw); err != nil {
				t.Errorf("does not validate: %v\n%s", err, raw)
			}
		})
	}
}

func TestIsDigest(t *testing.T) {
	good := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	for in, want := range map[string]bool{
		good:                              true,
		zeroDigest:                        true,
		"":                                false,
		"sha256:":                         false,
		good[:len(good)-1]:                false,
		good + "0":                        false,
		strings.ToUpper(good):             false,
		"sha512:" + good[len("sha256:"):]: false,
		good[:len(good)-1] + "g":          false,
		" " + good:                        false,
	} {
		if got := isDigest(in); got != want {
			t.Errorf("isDigest(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestStatusEnrolmentMembers: the revocation, the policy age and the sync error reach both forms, also while the
// policy itself is not assessed, and a sync error alone does not fail status.
func TestStatusEnrolmentMembers(t *testing.T) {
	yes, no, hours := true, false, 24
	unreadable := "the Control bundle cannot be read or compiled"
	long := strings.Repeat("é", 600)
	age := func(d time.Duration) *time.Duration { return &d }
	for _, tc := range []struct {
		name      string
		device    DeviceStatus
		policy    func(PolicyStatus) PolicyStatus
		want      []string
		lastError string
		failed    bool
	}{
		{"revoked", DeviceStatus{DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", Revoked: &yes}, func(p PolicyStatus) PolicyStatus {
			p.SyncError = "sync.revoked"
			return p
		}, []string{"device        enrolment revoked — run secruna logout, then secruna login\n"}, "sync.revoked", false},
		{"within the limit", DeviceStatus{Revoked: &no}, func(p PolicyStatus) PolicyStatus {
			p.MaxAgeHours, p.Stale, p.Age = &hours, &no, age(90*time.Minute)
			return p
		}, []string{"device        enrolled\n", "policy age 1 h, maximum 24 h\n"}, "", false},
		{"stale, policy not assessed", DeviceStatus{Revoked: &no}, func(PolicyStatus) PolicyStatus {
			return PolicyStatus{LastError: &unreadable, SyncError: "sync.network", MaxAgeHours: &hours, Stale: &yes, Age: age(25 * time.Hour)}
		}, []string{"policy age 25 h exceeds the maximum of 24 h\n"}, unreadable, true},
		{"age unknown", DeviceStatus{Revoked: &no}, func(p PolicyStatus) PolicyStatus {
			p.MaxAgeHours, p.Stale = &hours, &yes
			return p
		}, []string{"policy age not assessed: treated as over the maximum age\n"}, "", false},
		{"revocation not assessed", DeviceStatus{}, func(p PolicyStatus) PolicyStatus { return p }, []string{"device        enrolled (revocation not assessed)\n"}, "", true},
		{"long sync error", DeviceStatus{Revoked: &no}, func(p PolicyStatus) PolicyStatus {
			p.SyncError = long
			return p
		}, []string{"device        enrolled\n"}, strings.Repeat("é", 500), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := statusInstalls(t, "ok").options(nil)
			local := o.Policy
			o.Policy = func(ctx context.Context) PolicyStatus { return tc.policy(local(ctx)) }
			o.Enrolled = true
			o.Device = func(context.Context) DeviceStatus { return tc.device }
			s := BuildStatus(t.Context(), o)
			text := RenderStatus(s)
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("text form lacks %q:\n%s", w, text)
				}
			}
			raw, err := s.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateGuardStatus(raw); err != nil {
				t.Errorf("does not validate: %v\n%s", err, raw)
			}
			var got struct {
				Policy struct {
					MaxAgeHours *int    `json:"max_age_hours"`
					Stale       *bool   `json:"stale"`
					LastError   *string `json:"last_error"`
				} `json:"policy"`
				Device DeviceStatus `json:"device"`
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			want := tc.device
			want.Enrolled = true
			if !reflect.DeepEqual(got.Device, want) {
				t.Errorf("device = %+v, want %+v", got.Device, want)
			}
			if !reflect.DeepEqual(got.Policy.MaxAgeHours, s.Policy.MaxAgeHours) || !reflect.DeepEqual(got.Policy.Stale, s.Policy.Stale) {
				t.Errorf("policy = %+v", got.Policy)
			}
			if e := got.Policy.LastError; (e == nil) != (tc.lastError == "") || (e != nil && *e != tc.lastError) {
				t.Errorf("last_error = %v, want %q", e, tc.lastError)
			}
			if s.Failed() != tc.failed {
				t.Errorf("failed = %t, want %t", s.Failed(), tc.failed)
			}
		})
	}
}

// TestStatusWriteFailures: the failed appends that the hook counts in state/log-failures.json reach the log line
// while the last one is within 24 hours. A counter that cannot be read is not zero failures: status exits 1.
func TestStatusWriteFailures(t *testing.T) {
	const unread = "log state not fully read"
	for _, tc := range []struct {
		name, counter string
		want          int
		text          string
		failed        bool
	}{
		{"absent", "", 0, "· 0 write failures in 24 h\n", false},
		{"recent", `{"count":3,"last_at":"2026-11-22T10:00:00Z"}`, 3, "· up to 3 write failures in 24 h\n", false},
		{"last failure before the window", `{"count":3,"last_at":"2026-11-21T14:40:02Z"}`, 0, "· 0 write failures in 24 h\n", false},
		{"malformed", `{"count":`, 0, unread, true},
		{"null", `null`, 0, unread, true},
		{"no time", `{"count":3}`, 0, unread, true},
		{"negative count", `{"count":-1,"last_at":"2026-11-22T10:00:00Z"}`, 0, unread, true},
		{"oversized", strings.Repeat(" ", maxManifest+1), 0, unread, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := statusInstalls(t, "ok")
			if tc.counter != "" {
				write(t, filepath.Join(f.home, "state", "log-failures.json"), []byte(tc.counter))
			}
			s := BuildStatus(t.Context(), f.options(nil))
			if s.Log.WriteFailures24h != tc.want || s.Failed() != tc.failed {
				t.Errorf("write failures %d, failed %t; want %d, %t", s.Log.WriteFailures24h, s.Failed(), tc.want, tc.failed)
			}
			if text := RenderStatus(s); !strings.Contains(text, tc.text) {
				t.Errorf("text form lacks %q:\n%s", tc.text, text)
			}
			raw, _ := s.JSON()
			if err := validateGuardStatus(raw); err != nil {
				t.Errorf("does not validate: %v\n%s", err, raw)
			}
		})
	}
}

// logRecord is one unchained line of a daily file, for the tests of readLog alone.
func logRecord(typ, client, ts string) string {
	return fmt.Sprintf(`{"type":%q,"client":%q,"ts":%q,"error":{"code":"log.torn_tail"}}`+"\n", typ, client, ts)
}

// TestStatusLogReadStopsEarly: status reads the daily files newest first and opens none before the 24-hour window
// once every installed client has its last decision. The oldest file holds a record with a later time, so that
// reading it shows.
func TestStatusLogReadStopsEarly(t *testing.T) {
	home := privateDir(t)
	day := func(name, content string) { write(t, filepath.Join(home, "events", name+".jsonl"), []byte(content)) }
	day("2026-11-22", logRecord("guard.decision", "cursor", "2026-11-22T10:00:00Z"))
	day("2026-11-21", logRecord("guard.error", "", "2026-11-21T20:00:00Z")+logRecord("guard.error", "", "2026-11-21T01:00:00Z"))
	day("2026-11-20", logRecord("guard.decision", "codex", "2026-11-20T10:00:00Z"))
	day("2026-11-19", logRecord("guard.decision", "cursor", "2026-11-22T14:00:00Z"))
	for _, tc := range []struct {
		name       string
		clients    []string
		wantCursor string
		wantCodex  bool
	}{
		{"decisions inside the window", []string{"cursor"}, "10:00", false},
		{"one decision before the window", []string{"cursor", "codex"}, "10:00", true},
		{"a client without a decision reads every file", []string{"cursor", "claude-code"}, "14:00", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, last, complete := readLog(t.Context(), home, statusNow(), tc.clients)
			if got := last["cursor"].Format("15:04"); got != tc.wantCursor || last["codex"].IsZero() == tc.wantCodex {
				t.Errorf("last decisions %v; want cursor at %s, codex found %t", last, tc.wantCursor, tc.wantCodex)
			}
			if !complete || st.WriteFailures24h != 1 || st.EventsToday != 1 {
				t.Errorf("complete %t, log %+v; want the one failure of the window and one event today", complete, st)
			}
		})
	}
}

// TestStatusLogReadIncomplete: a daily file that status cannot read to its end is not a count of the records before
// the failure.
func TestStatusLogReadIncomplete(t *testing.T) {
	line := logRecord("guard.decision", "cursor", "2026-11-22T10:00:00Z")
	for name, content := range map[string]string{
		"line over the bound": line + strings.Repeat("x", maxLogLine+1) + "\n" + line,
		"file over the bound": strings.Repeat(strings.Repeat(" ", maxLogLine/2)+"\n", 2*maxLogFile/maxLogLine) + line,
	} {
		t.Run(name, func(t *testing.T) {
			home := privateDir(t)
			write(t, filepath.Join(home, "events", "2026-11-22.jsonl"), []byte(content))
			if _, _, complete := readLog(t.Context(), home, statusNow(), []string{"cursor"}); complete {
				t.Error("a truncated read counts as complete")
			}
		})
	}
}

// TestStatusCursorSurface: an install of the Cursor CLI has the gaps of the CLI column of policy-language B.8; the
// IDE and an install for any surface have those of the IDE; an unknown surface is not a healthy install.
func TestStatusCursorSurface(t *testing.T) {
	for _, tc := range []struct {
		surface        string
		wantCLI, wantF bool
	}{{"", false, false}, {"any", false, false}, {"ide", false, false}, {"cli", true, false}, {"web", true, true}} {
		t.Run(tc.surface, func(t *testing.T) {
			f := statusInstalls(t, "ok")
			path := filepath.Join(f.home, "state", "applied.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.surface != "" {
				raw = bytes.Replace(raw, []byte(`"client":"cursor",`), fmt.Appendf(nil, `"client":"cursor","surface":%q,`, tc.surface), 1)
			}
			write(t, path, raw)
			s := BuildStatus(t.Context(), f.options(nil))
			if got := slices.Contains(client(t, s, "cursor").Gaps, "cli_hooks_unverified"); got != tc.wantCLI || s.Failed() != tc.wantF {
				t.Errorf("cli_hooks_unverified %t, failed %t; want %t, %t", got, s.Failed(), tc.wantCLI, tc.wantF)
			}
		})
	}
}

// TestStatusNamesActiveExceptions: the text form names each active exception with its last day (ux §2.5); the JSON
// form keeps the counts only.
func TestStatusNamesActiveExceptions(t *testing.T) {
	f := statusInstalls(t, "ok")
	o := f.options(nil)
	o.Exceptions = func(context.Context) (ExceptionCounts, error) {
		return ExceptionCounts{Active: 2, ActiveList: []ActiveException{{ID: "exc-0a1b2c3d", Expires: "2026-12-05"}, {ID: "ex-\x1b[31m", Expires: "2026-12-09"}}}, nil
	}
	s := BuildStatus(t.Context(), o)
	want := "exceptions    2 active (exc-0a1b2c3d, expires 2026-12-05; ex-?[31m, expires 2026-12-09) · 0 expired\n"
	if text := RenderStatus(s); !strings.Contains(text, want) {
		t.Errorf("text form lacks %q:\n%s", want, text)
	}
	raw, _ := s.JSON()
	if err := validateGuardStatus(raw); err != nil {
		t.Errorf("does not validate: %v\n%s", err, raw)
	}
}

// TestStatusMalformedState feeds status malformed bytes as the manifest, today's daily file and the failure counter:
// it must not panic, the JSON form must validate, and bytes that are no chained log never exit 0.
func TestStatusMalformedState(t *testing.T) {
	const (
		manifest = `{"binary":{"path":"/opt/secruna","sha256":"x"},"installs":[{"client":"cursor","surface":"cli","scope":"user","mode":"enforce","client_version":"3.21.18","files":[{"path":"/nonexistent/hooks.json","format":"json"}]}]}`
		counter  = `{"count":3,"last_at":"2026-11-22T10:00:00Z"}`
	)
	record := logRecord("guard.decision", "cursor", "2026-11-22T10:00:00Z")
	for _, tc := range []struct{ name, manifest, log, counter string }{
		{"unchained record", manifest, record, counter},
		{"null manifest, torn log", `null`, "{\n", `{"count":1e9}`},
		{"empty files", "", "", ""},
		{"wrong types", `{"installs":{}}`, "[]\n", `[]`},
		{"install without members", `{"installs":[{}]}`, "null\n", `{}`},
		{"truncated", manifest[:len(manifest)/2], record[:len(record)/2], counter[:len(counter)/2]},
		{"not UTF-8", "\xff\xfe", "\x00\xff\n", "\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := privateDir(t)
			write(t, filepath.Join(home, "state", "applied.json"), []byte(tc.manifest))
			write(t, filepath.Join(home, "events", "2026-11-22.jsonl"), []byte(tc.log))
			write(t, filepath.Join(home, "state", "log-failures.json"), []byte(tc.counter))
			s := BuildStatus(t.Context(), statusFixture{home: home}.options(nil))
			_ = RenderStatus(s)
			raw, err := s.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateGuardStatus(raw); err != nil {
				t.Fatalf("does not validate: %v\n%s", err, raw)
			}
			if !s.Failed() && s.Log.Chain != "intact" {
				t.Fatalf("exit 0 without an intact chain:\n%s", raw)
			}
		})
	}
}
