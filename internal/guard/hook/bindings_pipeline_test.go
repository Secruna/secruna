// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	bindScriptOne = "#!/bin/sh\necho deploy\n"
	bindScriptTwo = "#!/bin/sh\necho other\n"
)

// bindingHome is the home of an enrolled device whose policy routes every shell command and MCP
// call to approvers with the given ask options, and a repository with a commit and a script.
func bindingHome(t *testing.T, options string) *hookIOHome {
	t.Helper()
	then := "{ask: {approvers: payments-leads" + options + "}}"
	h := newHookIOHome(t, "", hookIOCase{policy: hookIOPolicy("enforce",
		`{id: shell-needs-lead, when: {kind: shell}, then: `+then+`, reason: "Commands need a lead."}`,
		`{id: mcp-needs-lead, when: {kind: mcp_call}, then: `+then+`, reason: "Calls to this tool need a lead."}`)})
	h.write(h.home, "control/device.json", `{"device_id":"dev_00000000000000000000000001"}`)
	h.write(h.repo, ".git/HEAD", "ref: refs/heads/main\n")
	h.write(h.repo, ".git/refs/heads/main", bindHeadOne+"\n")
	h.write(h.repo, "deploy.sh", bindScriptOne)
	return h
}

func bindingEnv(name string) string { return map[string]string{"AWS_PROFILE": "payments-prod"}[name] }

// bindingRun runs the payload of a hook-io file through the pipeline with the approvals client
// client, and returns what the hook writes.
func bindingRun(t *testing.T, h *hookIOHome, file string, pairs []string, client ApprovalFunc) hookIOAnswer {
	t.Helper()
	f, ids := readHookIO(t, file), 0
	in := pipelineInputs{
		env: bindingEnv, version: "0.1.0", now: goldenStart,
		newID:     func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
		approvals: func(context.Context, string, string) (ApprovalFunc, error) { return client, nil },
	}
	out := runPipeline(t.Context(), Invocation{Client: f.Client, Event: f.Event, Home: h.home}, bytes.NewReader(h.payload(f.Stdin, pairs)), in)
	return hookIOAnswer{Stdout: out.stdout, Stderr: out.stderr, Code: out.code}
}

// TestPipelineBindsEveryClient: for each client, and for a push, a script and a local MCP call,
// the binder that reaches the approvals client answers exactly the bindings of that call
// (guard-runtime §4.6), and after a change of the bound state it answers another fingerprint
// that differs in that one member. The Cursor events take the first-event path.
func TestPipelineBindsEveryClient(t *testing.T) {
	env, _, err := action.EnvSHA256(bindingEnv)
	if err != nil {
		t.Fatal(err)
	}
	server, err := mcpid.LaunchID(mcpid.Entry{Command: "npx", Args: []string{"-y", "tool-server@2.0.0"}}, mcpid.Context{})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(bindScriptOne))
	push := schema.Bindings{EnvSHA256: env, GitHead: bindHeadOne, GitRemoteURL: "https://example.com/acme/repo.git"}
	script := schema.Bindings{EnvSHA256: env, FileSHA256: []schema.FileBinding{{Path: "deploy.sh", SHA256: "sha256:" + hex.EncodeToString(sum[:])}}}
	commit := func(h *hookIOHome) { h.write(h.repo, ".git/refs/heads/main", bindHeadTwo+"\n") }
	edit := func(h *hookIOHome) { h.write(h.repo, "deploy.sh", bindScriptTwo) }

	for _, tc := range []struct {
		name, file string
		stdin      []string
		want       schema.Bindings
		change     func(*hookIOHome)
		changed    []string
	}{
		{"claude-code script", "claude-code-PreToolUse-allow_by_grant.json", []string{"git push origin main", "./deploy.sh"}, script, edit, []string{"file.sha256"}},
		{"codex push", "codex-PreToolUse-unattended.json", nil, push, commit, []string{"git.head"}},
		{"codex script", "codex-PreToolUse-unattended.json", []string{"git push origin feature/x", "sh deploy.sh"}, script, edit, []string{"file.sha256"}},
		{"cursor preToolUse push", "cursor-preToolUse-deny_grant_needed-shell.json", nil, push, commit, []string{"git.head"}},
		{"cursor beforeShellExecution push", "cursor-beforeShellExecution-ask_native.json", nil, push, commit, []string{"git.head"}},
		{"cursor beforeShellExecution script", "cursor-beforeShellExecution-ask_native.json", []string{"git push origin feature/x", "./deploy.sh"}, script, edit, []string{"file.sha256"}},
		{"cursor local MCP server", "cursor-beforeMCPExecution-ask_native.json", []string{
			`"mcp_server_url":"https://mcp.linear.app/mcp"`, `"command":"npx -y tool-server@2.0.0"`,
			`"url":"https://mcp.linear.app/mcp"`, `"url":""`,
		}, schema.Bindings{EnvSHA256: env, MCPLaunchID: server.ID}, commit, nil}, // no git binding: a commit changes nothing
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bindingHome(t, "")
			var queries []ApprovalQuery
			bindingRun(t, h, tc.file, tc.stdin, func(_ context.Context, q ApprovalQuery) ApprovalAnswer {
				queries = append(queries, q)
				return ApprovalAnswer{State: ApprovalDenied, RequestID: "r_9QX4KM"}
			})
			if len(queries) != 1 || queries[0].Bind == nil {
				t.Fatalf("queries = %+v; want one with a binder", queries)
			}
			f2, digest, got, names, err := queries[0].Bind()
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("bindings (-want +got):\n%s", diff)
			}
			if !strings.HasPrefix(f2, "sha256:") || f2 == queries[0].Fingerprint || !slices.Equal(names, []string{"AWS_PROFILE"}) {
				t.Errorf("fingerprint %q (version 1 %q), variables %q; want a version-2 fingerprint and AWS_PROFILE", f2, queries[0].Fingerprint, names)
			}

			tc.change(h)
			later, laterDigest, now, _, err := queries[0].Bind()
			if err != nil {
				t.Fatal(err)
			}
			if changed := action.ChangedBindings(got, now); !slices.Equal(changed, tc.changed) {
				t.Errorf("changed bindings %q, want %q", changed, tc.changed)
			}
			if same := later == f2 && laterDigest == digest; same != (tc.changed == nil) {
				t.Errorf("fingerprint and digest unchanged = %v with changed bindings %q", same, tc.changed)
			}
		})
	}
}

// TestPipelineBinderError: when the bindings of an approver-routed Ask cannot be computed, the
// binder says so through the pipeline and the call is denied for every client, also in an
// interactive session whose rule has on_unreachable: ask_self. No local decision is offered:
// the agent can cause the failure, so the requester must not get to approve the call. The client
// answers as internal/controlclient does for a failed binder.
func TestPipelineBinderError(t *testing.T) {
	for _, file := range []string{
		"claude-code-PreToolUse-allow_by_grant.json",
		"codex-PreToolUse-unattended.json",
		"cursor-preToolUse-deny_grant_needed-shell.json",
		"cursor-beforeShellExecution-ask_native.json",
	} {
		t.Run(file, func(t *testing.T) {
			h := bindingHome(t, ", on_unreachable: ask_self")
			h.write(h.repo, ".git/refs/heads/main", "") // the commit of HEAD cannot be read
			asked := 0
			got := bindingRun(t, h, file, nil, func(_ context.Context, q ApprovalQuery) ApprovalAnswer {
				asked++
				if q.Bind == nil {
					t.Fatal("no binder")
				}
				f2, digest, b, _, err := q.Bind()
				if err == nil || f2 != "" || digest != "" || b.EnvSHA256 != "" {
					t.Errorf("Bind = %q, %q, %+v, %v; want nothing and an error", f2, digest, b, err)
					return ApprovalAnswer{State: ApprovalAllowed}
				}
				return ApprovalAnswer{State: ApprovalRefused}
			})
			if asked != 1 {
				t.Fatalf("the client was asked %d times, want 1", asked)
			}
			if !strings.Contains(got.Stdout, `"deny"`) || decisionIDs.MatchString(got.Stdout) || got.Code != 0 {
				t.Errorf("answer %+v; want a deny without a decision id", got)
			}
			if pending, _ := filepath.Glob(filepath.Join(h.home, "state", "grants", "pending", "*.json")); len(pending) != 0 {
				t.Errorf("a local decision was created: %v", pending)
			}
			var resolutions []any
			for _, rec := range pipelineRecords(t, h.home) {
				if rec["type"] == "guard.decision" {
					resolutions = append(resolutions, rec["resolution"])
				}
			}
			if diff := cmp.Diff([]any{string(ResolutionUnreachableDenied)}, resolutions); diff != "" {
				t.Errorf("recorded resolutions (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCursorFirstEventBindsOnce: Cursor fires preToolUse and beforeShellExecution for one shell
// call. The first event asks the approvals client with a binder; the second replays its answer
// and asks nothing, so one approval is not consumed twice for one call.
func TestCursorFirstEventBindsOnce(t *testing.T) {
	h := bindingHome(t, "")
	var bound []string
	client := func(_ context.Context, q ApprovalQuery) ApprovalAnswer {
		f2, _, _, _, err := q.Bind()
		if err != nil {
			t.Errorf("Bind: %v", err)
			return ApprovalAnswer{State: ApprovalRefused}
		}
		bound = append(bound, f2)
		return ApprovalAnswer{State: ApprovalAllowed, RequestID: "r_9QX4KM"}
	}
	for _, file := range []string{"cursor-preToolUse-deny_grant_needed-shell.json", "cursor-beforeShellExecution-replay_recorded.json"} {
		got := bindingRun(t, h, file, nil, client)
		var out struct {
			Permission string `json:"permission"`
		}
		if err := json.Unmarshal([]byte(got.Stdout), &out); err != nil || out.Permission != "allow" || got.Code != 0 {
			t.Errorf("%s: answer %+v (%v), want allow", file, got, err)
		}
		if len(bound) != 1 {
			t.Fatalf("after %s: the client was asked %d times, want 1", file, len(bound))
		}
	}
}
