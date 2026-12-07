// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	bindHeadOne = "1111111111111111111111111111111111111111"
	bindHeadTwo = "2222222222222222222222222222222222222222"
)

// bindScene is a work tree on disk and the environment of the hook process.
type bindScene struct {
	t    *testing.T
	root string
	env  map[string]string
}

func newBindScene(t *testing.T) *bindScene {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	s := &bindScene{t: t, root: root, env: map[string]string{"AWS_PROFILE": "payments-prod", "HOME": "/home/alice"}}
	s.write(".git/HEAD", "ref: refs/heads/main\n")
	s.write(".git/refs/heads/main", bindHeadOne+"\n")
	s.write(".git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n")
	s.write("deploy.sh", "#!/bin/sh\necho deploy\n")

	return s
}

func (s *bindScene) write(name, content string) {
	s.t.Helper()

	path := filepath.Join(s.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *bindScene) getenv(name string) string { return s.env[name] }

// action returns the action of a Bash call of command in the root of the tree.
func (s *bindScene) action(command string) schema.Action {
	s.t.Helper()

	payload, err := json.Marshal(map[string]any{
		"session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37", "hook_event_name": "PreToolUse", "cwd": s.root,
		"tool_name": "Bash", "tool_input": map[string]string{"command": command},
	})
	if err != nil {
		s.t.Fatal(err)
	}

	a, err := action.Normalise("claude-code", "PreToolUse", payload, action.Env{
		OS: runtime.GOOS, Home: filepath.Dir(s.root), Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	})
	if err != nil {
		s.t.Fatal(err)
	}

	return a
}

// TestApproverBindingMismatch is steps 3.3 and 3.5 of the approver route on the device: the
// bindings and the version-2 fingerprint are computed when the request is created and again
// when the grant is consumed. Unchanged state gives the same fingerprint; a commit, an edited
// script, another remote or another cloud profile gives another one and names what changed.
func TestApproverBindingMismatch(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name    string
		command string
		change  func(*bindScene)
		changed []string
	}{
		{"unchanged push", "git push origin main", func(*bindScene) {}, nil},
		{"unchanged script", "./deploy.sh", func(*bindScene) {}, nil},
		{"commit added", "git push origin main", func(s *bindScene) { s.write(".git/refs/heads/main", bindHeadTwo+"\n") }, []string{"git.head"}},
		{"script edited", "./deploy.sh", func(s *bindScene) { s.write("deploy.sh", "#!/bin/sh\necho other\n") }, []string{"file.sha256"}},
		{"remote changed", "git push origin main", func(s *bindScene) {
			s.write(".git/config", "[remote \"origin\"]\n\turl = git@git.example.com:mallory/app.git\n")
		}, []string{"git.remote_url"}},
		{"profile changed", "git push origin main", func(s *bindScene) { s.env["AWS_PROFILE"] = "payments-dev" }, []string{"env.sha256"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			s := newBindScene(t)
			a := s.action(c.command)

			created, err := BindApprover(a, s.getenv)
			if err != nil || !strings.HasPrefix(created.Fingerprint, "sha256:") || !strings.HasPrefix(created.Digest, "sha256:") {
				t.Fatalf("BindApprover = %+v, %v", created, err)
			}

			if created.Fingerprint == a.Fingerprint {
				t.Errorf("the approver fingerprint equals the version-1 fingerprint %s", a.Fingerprint)
			}

			c.change(s)

			now, changed, err := created.Recheck(a, s.getenv)
			if err != nil || !slices.Equal(changed, c.changed) {
				t.Fatalf("Recheck: changed %q, %v; want %q", changed, err, c.changed)
			}

			if same := now.Fingerprint == created.Fingerprint && now.Digest == created.Digest; same != (c.changed == nil) {
				t.Errorf("fingerprint and digest unchanged = %v with changed bindings %q", same, changed)
			}
		})
	}
}

// TestApproverBindingDisplay: the card material carries the short commit, the remote, the
// file names and the names of the set variables, and never a variable value.
func TestApproverBindingDisplay(t *testing.T) {
	t.Parallel()

	s := newBindScene(t)

	got, err := BindApprover(s.action("git push origin main && ./deploy.sh"), s.getenv)
	if err != nil {
		t.Fatal(err)
	}

	if got.Commit != bindHeadOne[:7] || got.Remote != "ssh://git@github.com/acme/app.git" ||
		!slices.Equal(got.Files, []string{"deploy.sh"}) || !slices.Equal(got.EnvNames, []string{"AWS_PROFILE"}) || got.FileUnbound {
		t.Errorf("display = %+v", got)
	}

	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "payments-prod") || strings.Contains(string(raw), "echo deploy") {
		t.Errorf("the binding carries a variable value or file content: %s (%v)", raw, err)
	}

	plain, err := BindApprover(s.action("ls"), func(string) string { return "" })
	if err != nil || plain.Files == nil || plain.EnvNames == nil || len(plain.Files)+len(plain.EnvNames) != 0 || plain.Commit != "" {
		t.Errorf("a command with no binding but the environment: %+v, %v; want empty, non-nil name lists", plain, err)
	}
}

// TestApproverBindingFailsClosed: bindings that cannot be computed give no fingerprint at
// creation, and at consumption an error with every member named as changed.
func TestApproverBindingFailsClosed(t *testing.T) {
	t.Parallel()

	s := newBindScene(t)
	a := s.action("git push origin main")

	created, err := BindApprover(a, s.getenv)
	if err != nil {
		t.Fatal(err)
	}

	s.write(".git/refs/heads/main", "") // the commit of HEAD cannot be read

	if got, err := BindApprover(a, s.getenv); err == nil || got.Fingerprint != "" || got.Digest != "" {
		t.Errorf("BindApprover = %+v, %v; want no fingerprint and an error", got, err)
	}

	now, changed, err := created.Recheck(a, s.getenv)
	if err == nil || now.Fingerprint != "" || len(changed) == 0 {
		t.Errorf("Recheck = %+v, %q, %v; want no fingerprint, changed members and an error", now, changed, err)
	}
}

// TestApproverRouteBinds: the approver route hands the binder of the request to the approvals
// client and computes nothing itself (§4.6: the bindings are computed at steps 3.3 and 3.5,
// by the client that creates and consumes); a self-routed Ask never calls it. The binder
// answers what BindApprover computes at the moment of the call, and nothing on an error.
func TestApproverRouteBinds(t *testing.T) {
	t.Parallel()

	s := newBindScene(t)
	a := s.action("git push origin main")

	want, err := BindApprover(a, s.getenv)
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	bind := Binder(a, s.getenv)
	req := approverRequest("interactive", "deny")
	req.Bind = func() (string, string, schema.Bindings, []string, error) {
		calls++
		return bind()
	}

	var q ApprovalQuery

	r := Resolver{Grants: &fakeGrants{dID: testDID}, Approvals: answering(ApprovalAnswer{State: ApprovalDenied}, &q)}
	r.Resolve(t.Context(), req)

	if q.Bind == nil || calls != 0 {
		t.Fatalf("query binder set = %v, calls before the client asked = %d; want set and 0", q.Bind != nil, calls)
	}

	if q.Fingerprint != req.ActionFingerprint || q.Key != grantKeyOf(req.ActionFingerprint, req.RuleID) {
		t.Errorf("the query is keyed by %q and %q, want the version-1 fingerprint and K", q.Fingerprint, q.Key)
	}

	f2, digest, b, names, err := q.Bind()
	if err != nil || calls != 1 || f2 != want.Fingerprint || digest != want.Digest || b.GitHead != bindHeadOne ||
		b.GitRemoteURL != want.Remote || b.EnvSHA256 == "" || !slices.Equal(names, []string{"AWS_PROFILE"}) {
		t.Errorf("Bind = %q, %q, %+v, %q, %v (calls %d); want %+v", f2, digest, b, names, err, calls, want)
	}

	s.write(".git/refs/heads/main", bindHeadTwo+"\n")

	if later, _, lb, _, err := q.Bind(); err != nil || later == f2 || lb.GitHead != bindHeadTwo {
		t.Errorf("after a commit: Bind = %q, %+v, %v; want another fingerprint for %s", later, lb, err, bindHeadTwo)
	}

	s.write(".git/refs/heads/main", "") // the commit of HEAD cannot be read

	if f, d, eb, _, err := q.Bind(); err == nil || f != "" || d != "" || eb.GitHead != "" || eb.EnvSHA256 != "" {
		t.Errorf("unreadable commit: Bind = %q, %q, %+v, %v; want nothing and an error", f, d, eb, err)
	}

	calls = 0
	req.Route = "self"
	r.Resolve(t.Context(), req)

	if calls != 0 {
		t.Errorf("a self-routed Ask computed bindings %d times", calls)
	}
}
