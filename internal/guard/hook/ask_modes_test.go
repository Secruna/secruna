// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/guard/grants"
)

func TestAskModesReplay(t *testing.T) {
	raw, err := os.ReadFile("testdata/ask-modes.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Client, Version, Surface string
		Native                   bool
		Provenance               string `json:"_provenance"`
		Stdin                    json.RawMessage
		ProcessArgs              []string `json:"process_args"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty replay corpus")
	}
	for _, c := range cases {
		var stdin struct {
			PermissionMode string `json:"permission_mode"`
			Event          string `json:"hook_event_name"`
			Tool           string `json:"tool_name"`
		}
		if err := json.Unmarshal(c.Stdin, &stdin); err != nil {
			t.Fatal(err)
		}
		t.Run(strings.Join([]string{c.Client, c.Version, c.Surface, stdin.Event, stdin.PermissionMode, stdin.Tool}, "/"), func(t *testing.T) {
			if err := provenanceCites(c.Client, c.Version, c.Provenance); err != "" {
				t.Fatalf("provenance %q: %s", c.Provenance, err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(c.Stdin, &fields); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(c.Provenance, "permission mode absent") && fields["permission_mode"] != nil {
				t.Fatal("absent-mode fixture still sends permission_mode")
			}
			if c.Surface == "print" && len(c.ProcessArgs) == 0 {
				t.Fatal("print fixture needs process arguments, not an environment override")
			}
			// The client's own adapter reads the payload and writes the answer, as in the pipeline.
			home := t.TempDir()
			p, err := decodePayload(t.Context(), Invocation{Client: c.Client, Event: stdin.Event, Home: home}, c.Stdin)
			if err != nil || p.handling != handleEvaluate || p.permissionMode != stdin.PermissionMode {
				t.Fatalf("decode: handling %v, permission mode %q, %v", p.handling, p.permissionMode, err)
			}
			in := SessionInputs{Client: c.Client, SessionID: p.sessionID, ConversationID: p.conversationID, Env: env(nil), Home: home, PermissionMode: p.permissionMode}
			if c.Surface == "print" {
				in.ParentPID, in.Processes = hookParent, chain(c.ProcessArgs)
			}
			session := DetectSession(t.Context(), in)
			wantMode := ModeInteractive
			if c.Surface == "print" || stdin.PermissionMode == "bypassPermissions" || stdin.PermissionMode == "dontAsk" {
				wantMode = ModeUnattended
			}
			if diff := cmp.Diff(wantMode, session.Mode); diff != "" {
				t.Fatalf("session mode (-want +got):\n%s", diff)
			}
			req := Request{
				Decision: "ask", Mode: "enforce", Route: "self", RuleID: testRule, Reason: testReason, ActionFingerprint: testFP, EventID: testEvent,
				Client: p.resolveClient, ClientVersion: c.Version, Surface: c.Surface, Event: p.resolveEvent, PermissionMode: p.permissionMode, SessionMode: string(session.Mode),
			}
			grants := &fakeGrants{dID: testDID}
			r := Resolver{NativePrompt: DefaultNativePrompt(), Grants: grants}
			want := DenyGrantNeeded
			if c.Native {
				want = AskNative
			}
			if session.Mode == ModeUnattended {
				want = Deny
			}
			got := r.Resolve(t.Context(), req)
			if got.Outcome != want {
				t.Fatalf("without a person: outcome %s, want %s", got.Outcome, want)
			}
			permission := "deny"
			if want == AskNative {
				permission = "ask"
			}
			if out := renderedPermission(t, renderResult(c.Client, stdin.Event, got)); out != permission {
				t.Fatalf("without a person: the client is told %q, want %q", out, permission)
			}
			t.Run("pipeline", func(t *testing.T) {
				assertAskModePipeline(t, c.Client, c.Version, stdin.Event, c.Stdin, c.ProcessArgs, permission, wantMode)
			})
			r.Grants = withGrant() // A person's single-use grant is the only automatic execution path.
			want = AllowByGrant
			if session.Mode == ModeUnattended {
				want = Deny
			}
			if got := r.Resolve(t.Context(), req); got.Outcome != want {
				t.Fatalf("with grant: %s, want %s", got.Outcome, want)
			}
			if got := r.Resolve(t.Context(), req); got.Outcome == AllowByGrant {
				t.Fatal("grant reused")
			}
			req.Mode = "observe"
			grants = &fakeGrants{dID: testDID}
			r.Grants = grants
			if got := r.Resolve(t.Context(), req); got.Outcome != NoObjection || got.Message != "" || len(grants.consumed)+len(grants.created) != 0 {
				t.Fatalf("observe changed client behaviour: %+v", got)
			}
		})
	}
}

// assertAskModePipeline delivers the payload through decoding, evaluation, resolution,
// rendering and logging. The installed version comes from the manifest, as in production.
func assertAskModePipeline(t *testing.T, client, version, nativeEvent string, raw json.RawMessage, args []string, permission string, mode Mode) {
	t.Helper()
	policy := hookIOPolicy("enforce",
		`{id: confirm, when: {kind: [shell, file_read, mcp_call]}, then: ask, reason: "Confirm this action."}`,
		`{id: confirm-write, when: {kind: file_write, path_not_in: guard}, then: ask, reason: "Confirm this write."}`,
	)
	manifest := fmt.Sprintf(`{"schema":"secruna.applied/v1","installs":[{"client":%q,"mode":"enforce","client_version":%q,"files":[]}]}`, client, version)
	h := newHookIOHome(t, "", hookIOCase{policy: policy, manifest: manifest})
	raw = h.payload(raw, []string{"/work/acme", "{repo}"})
	ids := 0
	in := pipelineInputs{
		env: env(nil), version: "0.0.0-test", now: goldenStart,
		newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	if len(args) != 0 {
		in.parentPID, in.processes = hookParent, chain(args)
	}
	run := func() {
		t.Helper()
		out := runPipeline(t.Context(), Invocation{Client: client, Event: nativeEvent, Home: h.home}, bytes.NewReader(raw), in)
		if out.kind != "" || out.code != 0 || out.stderr != "" || renderedPermission(t, out) != permission {
			t.Fatalf("pipeline answer = %+v, want permission %s", out, permission)
		}
		if out.after != nil {
			out.after()
		}
	}
	run()
	if mode == ModeUnattended {
		// A later tool in the same session carries no unattended signal.
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		payload["permission_mode"], payload["tool_use_id"] = "default", "tool-2"
		var err error
		raw, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		in.processes = nil
		run()
	}
	records := recordsOfType(pipelineRecords(t, h.home), "guard.decision")
	wantCount := 1
	if mode == ModeUnattended {
		wantCount = 2
	}
	if len(records) != wantCount {
		t.Fatalf("got %d decisions, want %d", len(records), wantCount)
	}
	for _, record := range records {
		rule := "user/confirm"
		if record["kind"] == "file_write" {
			rule = "user/confirm-write"
		}
		tool, _ := record["native_tool"].(string)
		if record["session_mode"] != string(mode) || record["rule_id"] != rule || tool == "" || record["client_version"] != version {
			t.Fatalf("unexpected decision metadata: %v", record)
		}
	}
}

// renderedPermission is the permission word of an answer in the format of any client; "" when the
// answer leaves the call to the client.
func renderedPermission(t *testing.T, a answer) string {
	t.Helper()
	if a.stdout == "" {
		return ""
	}
	var out struct {
		Permission string `json:"permission"`
		Hook       struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(a.stdout), &out); err != nil {
		t.Fatalf("answer %q: %v", a.stdout, err)
	}
	return out.Permission + out.Hook.Decision
}

// TestAskGrantLifecycle resolves an Ask over the grant files of the hook, in a mode that has no
// native prompt: a pending decision allows nothing, a grant allows one call before its expiry,
// and an expired grant or one of another action allows none.
func TestAskGrantLifecycle(t *testing.T) {
	start := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	otherFP := "sha256:" + strings.Repeat("b", 64)
	for _, c := range []struct {
		name        string
		key         string
		fingerprint string
		after       time.Duration
		want        Outcome
	}{
		{"before the expiry", grantKey(testFP, testRule), testFP, 5*time.Minute - time.Nanosecond, AllowByGrant},
		{"at the expiry", grantKey(testFP, testRule), testFP, 5 * time.Minute, DenyGrantNeeded},
		{"after the expiry", grantKey(testFP, testRule), testFP, time.Hour, DenyGrantNeeded},
		{"another action", grantKey(otherFP, testRule), otherFP, 0, DenyGrantNeeded},
		{"another rule", grantKey(testFP, "org/other"), testFP, 0, DenyGrantNeeded},
		{"another action under this key", grantKey(testFP, testRule), otherFP, 0, DenyGrantNeeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, stamp := t.TempDir(), start
			r := Resolver{NativePrompt: DefaultNativePrompt(), Grants: localGrants{store: grants.Store{
				Home: home, Now: func() time.Time { return stamp }, Rand: strings.NewReader("0123456789abcdef"),
			}}}
			req := request(decision("ask", "self", "enforce", "interactive"))
			req.EventID = "evt_1"
			req.PermissionMode = "acceptEdits"
			for range 2 { // the pending decision of the first call does not allow the second
				if got := r.Resolve(t.Context(), req); got.Outcome != DenyGrantNeeded || got.DecisionID == "" {
					t.Fatalf("without a grant: %+v", got)
				}
			}
			grant := grants.Record{GrantKey: c.key, ActionFingerprint: c.fingerprint, RuleID: testRule, CreatedAt: start, GrantExpiresAt: start.Add(5 * time.Minute)}
			if err := writeState(t.Context(), filepath.Join(home, "state", "grants", "granted", c.key+".json"), grant); err != nil {
				t.Fatal(err)
			}
			stamp = start.Add(c.after)
			if got := r.Resolve(t.Context(), req); got.Outcome != c.want {
				t.Fatalf("with the grant: %s, want %s", got.Outcome, c.want)
			}
			if got := r.Resolve(t.Context(), req); got.Outcome != DenyGrantNeeded {
				t.Fatalf("second call: %s, want %s", got.Outcome, DenyGrantNeeded)
			}
		})
	}
}

func TestSessionWithoutIdentityBlocksAsk(t *testing.T) {
	for _, client := range []string{"claude-code", "codex"} {
		for _, signal := range []string{"none", "ci", "bypassPermissions"} {
			t.Run(client+"/"+signal, func(t *testing.T) {
				in := SessionInputs{Home: t.TempDir(), Env: env(nil)}
				switch signal {
				case "ci":
					in.Env = env(map[string]string{"CI": "true"})
				case "bypassPermissions":
					in.PermissionMode = signal
				}
				for _, invocation := range []string{"initial", "signal removed"} {
					session := DetectSession(t.Context(), in)
					if diff := cmp.Diff(ModeUnattended, session.Mode); diff != "" {
						t.Errorf("%s mode (-want +got):\n%s", invocation, diff)
					}
					req := request(decision("ask", "self", "enforce", string(session.Mode)))
					req.Client = client
					// Neither a verified native prompt nor a grant can resolve an unidentified Ask(self).
					for _, grants := range []*fakeGrants{{dID: testDID}, withGrant()} {
						r := Resolver{NativePrompt: DefaultNativePrompt(), Grants: grants}
						if got := r.Resolve(t.Context(), req); got.Outcome != Deny {
							t.Errorf("%s outcome = %s, want deny", invocation, got.Outcome)
						}
						if len(grants.consumed)+len(grants.created) != 0 {
							t.Errorf("%s accessed local grants", invocation)
						}
					}
					in.Env, in.PermissionMode = env(nil), "default"
				}
			})
		}
	}
}

func TestSessionUnattendedPersists(t *testing.T) {
	for _, source := range []string{"explicit", "ci", "permission", "process", "record"} {
		t.Run(source, func(t *testing.T) {
			in := SessionInputs{Env: env(nil), Home: t.TempDir(), ConversationID: "conversation-1"}
			switch source {
			case "explicit":
				in.Env = env(map[string]string{"SECRUNA_UNATTENDED": "1"})
			case "ci":
				in.Env = env(map[string]string{"CI": "true"})
			case "permission":
				in.PermissionMode = "bypassPermissions"
			case "process":
				in.ParentPID = hookParent
				in.Processes = chain([]string{"codex", "exec"})
			case "record":
				in.Home = cursorHome(t, true)
				in.ConversationID = "conv-1"
			}
			first := DetectSession(t.Context(), in)
			if first.Mode != ModeUnattended {
				t.Fatal(first)
			}
			in.Env = env(nil)
			in.PermissionMode = "default"
			in.Processes = nil
			if source == "record" {
				if err := os.Remove(cursorSessionPath(in.Home, in.ConversationID)); err != nil {
					t.Fatal(err)
				}
			}
			if got := DetectSession(t.Context(), in); cmp.Diff(first, got) != "" {
				t.Fatalf("later invocation (-want +got):\n%s", cmp.Diff(first, got))
			}
			in.ConversationID = "different-session"
			if got := DetectSession(t.Context(), in); got.Mode != ModeInteractive {
				t.Fatalf("leaked to another session: %+v", got)
			}
		})
	}
}

func TestSessionPersistenceIdentityAndFaults(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		t.Run(client, func(t *testing.T) {
			in := SessionInputs{Client: client, SessionID: "session-1", Home: t.TempDir(), Env: env(map[string]string{"CI": "true"})}
			first := DetectSession(t.Context(), in)
			in.Env = env(nil)
			if got := DetectSession(t.Context(), in); cmp.Diff(first, got) != "" {
				t.Fatalf("lost unattended state: %s", cmp.Diff(first, got))
			}
			in.Client = "unknown"
			if got := DetectSession(t.Context(), in); got.Mode != ModeUnattended {
				t.Fatal("unknown client became interactive")
			}
		})
	}
	for _, fault := range []string{"corrupt", "oversize", "unwritable", "cancelled", "missing-identity"} {
		t.Run(fault, func(t *testing.T) {
			in := SessionInputs{Client: "codex", SessionID: "session-1", Home: t.TempDir(), Env: env(nil)}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := filepath.Join(in.Home, "state", "sessions")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dir, "unattended-"+conversationDigest(in.Client+"\x00"+in.SessionID))
			switch fault {
			case "corrupt", "oversize":
				data := "default"
				if fault == "oversize" {
					data = strings.Repeat("x", 4097)
				}
				if err := os.WriteFile(marker, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			case "unwritable":
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
				in.Env = env(map[string]string{"CI": "true"})
			case "cancelled":
				cancel()
			case "missing-identity":
				in.SessionID = ""
			}
			if got := DetectSession(ctx, in); got.Mode != ModeUnattended {
				t.Fatalf("fault became interactive: %+v", got)
			}
		})
	}
}

func TestOutsideHoursNeverAsksSelf(t *testing.T) {
	r := Resolver{Approvals: func(context.Context, ApprovalQuery) ApprovalAnswer { return ApprovalAnswer{State: "outside_hours"} }}
	got := r.Resolve(t.Context(), Request{Decision: "ask", Mode: "enforce", Route: "approvers:acme", Enrolled: true, SessionMode: "interactive", OnUnreachable: "ask_self", RuleID: testRule, ActionFingerprint: testFP})
	if got.Outcome != Deny || !strings.Contains(got.Message, "outside working hours") {
		t.Fatalf("%+v", got)
	}
}

// provenanceCites checks the provenance note of one replay case: it says synthetic,
// names the client and version, cites the observed-behaviour.md section of that
// client's observations and either names the recorded run it follows or says that
// the case is an invented boundary case.
func provenanceCites(client, version, provenance string) string {
	section := map[string]string{
		"claude-code": "observed-behaviour.md §3.3",
		"codex":       "observed-behaviour.md §2.",
		"cursor":      "observed-behaviour.md Question 1",
	}[client]
	switch {
	case !strings.Contains(provenance, "synthetic"):
		return "not marked synthetic"
	case !strings.Contains(provenance, client+" "+version):
		return "client and version not named"
	case section == "" || !strings.Contains(provenance, section):
		return "section of the client's observations not cited"
	case !strings.Contains(provenance, "run ") && !strings.Contains(provenance, "runs ") && !strings.Contains(provenance, "invented boundary case"):
		return "neither a recorded run id nor an invented boundary case"
	}
	return ""
}
