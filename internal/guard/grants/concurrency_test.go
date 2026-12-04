// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package grants_test

import (
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/hook"
)

// hooks is the number of hook processes of TestConcurrentConsume.
const hooks = 100

// hookGrants adapts a Store to the hook's GrantStore, as the hook wiring does.
type hookGrants struct{ s grants.Store }

func (h hookGrants) Consume(ctx context.Context, g hook.GrantRef) (bool, error) {
	return h.s.Consume(ctx, g.Fingerprint, g.RuleID, g.EventID)
}

func (h hookGrants) CreatePending(ctx context.Context, g hook.GrantRef) (string, error) {
	return h.s.CreatePending(ctx, grants.Record{ActionFingerprint: g.Fingerprint, RuleID: g.RuleID, EventID: g.EventID})
}

// codexAsk is the decision of the hook for the Codex shell action of baseAction: Ask, route
// self, in an interactive session; Codex has no native prompt, so the local grant decides.
func codexAsk(fingerprint, eventID string) hook.Request {
	return hook.Request{
		Decision: "ask", Mode: "enforce", Route: "self", RuleID: rule, Reason: "Production deploys need a person.",
		ActionFingerprint: fingerprint, SessionMode: "interactive", Client: "codex", Surface: "cli",
		ClientVersion: "0.80.0", Event: "PreToolUse", EventID: eventID,
	}
}

// TestConcurrentConsume is acceptance criterion 1 (guard-runtime §22 row "Grants", SEC-29):
// 100 hook processes race for one grant and exactly one yields allow_by_grant.
func TestConcurrentConsume(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newStore(t)
	approved(t, s, fingerprint(t, baseAction()))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmds := make([]*exec.Cmd, hooks)
	outs := make([]*bytes.Buffer, hooks)
	gates := make([]io.WriteCloser, hooks)
	for i := range hooks {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHookProcess$", "-test.count=1", "--", s.Home, "evt_"+strconv.Itoa(i))
		outs[i] = &bytes.Buffer{}
		cmd.Stdout, cmd.Stderr = outs[i], outs[i]
		if gates[i], err = cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	for _, g := range gates { // every process is running: release them together
		_ = g.Close()
	}
	counts := map[string]int{}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("hook process %d: %v\n%s", i, err, outs[i])
		}
		_, outcome, found := strings.Cut(outs[i].String(), "outcome=")
		if !found {
			t.Fatalf("hook process %d gave no outcome:\n%s", i, outs[i])
		}
		counts[strings.Fields(outcome)[0]]++
	}
	t.Logf("outcomes of %d hook processes: %v", hooks, counts)
	if counts[string(hook.AllowByGrant)] != 1 || counts[string(hook.DenyGrantNeeded)] != hooks-1 {
		t.Fatalf("outcomes %v: want exactly one %s and %d %s", counts, hook.AllowByGrant, hooks-1, hook.DenyGrantNeeded)
	}
	consumed, err := os.ReadDir(filepath.Join(s.Home, "state", "grants", "consumed"))
	if err != nil || len(consumed) != 1 {
		t.Fatalf("consumed grants: %v, %v; want one", consumed, err)
	}
	pending, err := os.ReadDir(filepath.Join(s.Home, "state", "grants", "pending"))
	if err != nil || len(pending) != hooks-1 {
		t.Fatalf("pending decisions: %d, %v; want %d distinct ids", len(pending), err, hooks-1)
	}
}

// TestHookProcess is one hook process of TestConcurrentConsume, which passes the home and the
// event id as arguments after "--"; run without them, it has nothing to do and passes.
func TestHookProcess(t *testing.T) {
	args := flag.Args()
	if len(args) != 2 {
		return
	}
	_, _ = io.ReadAll(os.Stdin) // wait for the release
	s := grants.Store{Home: args[0], Now: func() time.Time { return t0().Add(10 * time.Second) }}
	res := hook.Resolver{Grants: hookGrants{s}}.Resolve(t.Context(), codexAsk(fingerprint(t, baseAction()), args[1]))
	_, _ = io.WriteString(os.Stdout, "outcome="+string(res.Outcome)+"\n") // the parent reads the outcome
}
