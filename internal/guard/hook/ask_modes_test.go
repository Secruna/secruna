// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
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
		Stdin                    struct {
			SessionID      string `json:"session_id"`
			ConversationID string `json:"conversation_id"`
			PermissionMode string `json:"permission_mode"`
			Event          string `json:"hook_event_name"`
			Tool           string `json:"tool_name"`
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty replay corpus")
	}
	for _, c := range cases {
		t.Run(strings.Join([]string{c.Client, c.Version, c.Surface, c.Stdin.Event, c.Stdin.PermissionMode, c.Stdin.Tool}, "/"), func(t *testing.T) {
			if !strings.Contains(c.Provenance, "synthetic") {
				t.Fatal("missing provenance")
			}
			in := SessionInputs{Client: c.Client, SessionID: c.Stdin.SessionID, ConversationID: c.Stdin.ConversationID, Env: env(nil), Home: t.TempDir(), PermissionMode: c.Stdin.PermissionMode}
			if c.Surface == "print" {
				in.Env = env(map[string]string{"SECRUNA_UNATTENDED": "1"})
			}
			session := DetectSession(t.Context(), in)
			wantMode := ModeInteractive
			if c.Surface == "print" || c.Stdin.PermissionMode == "bypassPermissions" || c.Stdin.PermissionMode == "dontAsk" {
				wantMode = ModeUnattended
			}
			if diff := cmp.Diff(wantMode, session.Mode); diff != "" {
				t.Fatalf("session mode (-want +got):\n%s", diff)
			}
			req := Request{
				Decision: "ask", Mode: "enforce", Route: "self", RuleID: testRule, Reason: testReason, ActionFingerprint: testFP, EventID: testEvent,
				Client: c.Client, ClientVersion: c.Version, Surface: c.Surface, Event: c.Stdin.Event, PermissionMode: c.Stdin.PermissionMode, SessionMode: string(session.Mode),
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
			if got := r.Resolve(t.Context(), req); got.Outcome != want {
				t.Fatalf("without a person: outcome %s, want %s", got.Outcome, want)
			}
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
