// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	approveRefusal = "secruna guard approve must be run by a person in an interactive terminal, not by an agent.\n"
	approveDone    = "Approved once. Ask the agent to retry the same action within 5 minutes.\n"
	approveRule    = "org/prod-deploy"
)

// approveClock is the injected clock of the approve tests.
type approveClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *approveClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *approveClock) Add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }

// typed is a controlling terminal on which the person types input.
type typed struct {
	io.Reader
	bytes.Buffer
}

func (f *typed) Read(p []byte) (int, error) { return f.Reader.Read(p) }
func (f *typed) Close() error               { return nil }

// approveTree is a process tree of one parent, pid 100, whose parent is pid 0.
type approveTree struct{ parent []string }

func (f approveTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid != 100 {
		return nil, 0, errors.New("no such process")
	}
	return f.parent, 0, nil
}

// person is a person at an interactive terminal who types input.
func person(input string) tty.Inputs {
	return tty.Inputs{
		StdinTerminal: true, StdoutTerminal: true,
		Open:      func() (io.ReadWriteCloser, error) { return &typed{Reader: strings.NewReader(input)}, nil },
		Getenv:    func(string) string { return "" },
		Processes: approveTree{parent: []string{"-zsh"}},
		Parent:    100,
	}
}

// approverTerm is a controlling terminal on which the person types the decision id, one line
// per read as a terminal in canonical mode delivers it, and then what codeTerm types: the code
// shown on the terminal, or its fixed input.
type approverTerm struct {
	codeTerm
	id     string
	idSent bool
}

func (a *approverTerm) Read(p []byte) (int, error) {
	if !a.idSent {
		a.idSent = true
		return copy(p, a.id+"\n"), nil
	}
	return a.codeTerm.Read(p)
}

// approver is a person at an interactive terminal who types the decision id and then the code;
// blind, when not empty, is typed in place of the code.
func approver(did, blind string) (tty.Inputs, *approverTerm) {
	term := &approverTerm{id: did}
	if blind != "" {
		term.in = strings.NewReader(blind)
	}
	in := person("")
	in.Open = func() (io.ReadWriteCloser, error) { return term, nil }
	return in, term
}

// TestGuardApproveNeedsCode is acceptance criterion 2 at the command (SEC-26 (c)): a
// caller who knows the decision id from the hook's message and types it, but
// answers the code with "y" without reading the terminal, is refused and no grant is written.
func TestGuardApproveNeedsCode(t *testing.T) {
	t.Parallel()
	s, _ := approveStore(t)
	did := pending(t, s)
	for _, blind := range []string{"y\n", "yes\n", "\n", did + "\n"} {
		in, term := approver(did, blind)
		var stdout, stderr bytes.Buffer
		if code := cli.GuardApprove(t.Context(), did, in, s, &stdout, &stderr); code != cli.ExitUsage {
			t.Fatalf("typed the id and %q: exit %d, want 2 (stderr %q)", blind, code, stderr.String())
		}
		if !strings.Contains(term.out.String(), "type this code") || strings.Contains(stdout.String(), "type this code") {
			t.Fatalf("the code is not shown on the terminal only: terminal %q, stdout %q", term.out.String(), stdout.String())
		}
		if ok, _ := s.Consume(t.Context(), "sha256:aa", approveRule, "evt_x"); ok {
			t.Fatalf("typed the id and %q: grant written", blind)
		}
	}
}

func approveStore(t *testing.T) (grants.Store, *approveClock) {
	t.Helper()
	c := &approveClock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}
	home := t.TempDir()
	return grants.Store{Home: home, Now: c.Now, Log: cli.GrantEvents(home, "0.0.0-test", c.Now)}, c
}

// events returns the event log of home.
func events(t *testing.T, home string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(raw)
	}
	return all.String()
}

func pending(t *testing.T, s grants.Store) string {
	t.Helper()
	did, err := s.CreatePending(t.Context(), grants.Record{
		ActionFingerprint: "sha256:aa", RuleID: approveRule, Reason: "Production deploys need a person.",
		Client: "codex", Kind: "shell", Summary: "kubectl apply -f deploy.yaml", CWD: "/home/alice/src/billing",
		RepoRemote: "example.com/acme/billing", SessionMode: "interactive",
	})
	if err != nil {
		t.Fatal(err)
	}
	return did
}

// TestGuardApproveRefuses is acceptance criterion 3 (guard-runtime §22 row "guard approve
// refuses"): exit 2 with the §12.2 text, and no grant.
func TestGuardApproveRefuses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*tty.Inputs)
	}{
		{name: "standard input not a terminal", mutate: func(in *tty.Inputs) { in.StdinTerminal = false }},
		{name: "CLAUDE_CODE_CHILD_SESSION=1", mutate: func(in *tty.Inputs) {
			in.Getenv = func(k string) string {
				if k == "CLAUDE_CODE_CHILD_SESSION" {
					return "1"
				}
				return ""
			}
		}},
		{name: "ancestor claude", mutate: func(in *tty.Inputs) { in.Processes = approveTree{parent: []string{"claude"}} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, _ := approveStore(t)
			did := pending(t, s)
			in := person(did + "\n")
			c.mutate(&in)
			var stdout, stderr bytes.Buffer
			if code := cli.GuardApprove(t.Context(), did, in, s, &stdout, &stderr); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if diff := cmp.Diff(approveRefusal, stderr.String()); diff != "" || stdout.Len() != 0 {
				t.Fatalf("stderr (-want +got):\n%s\nstdout: %q", diff, stdout.String())
			}
			if _, err := s.Pending(t.Context(), did); err != nil {
				t.Fatalf("pending decision changed by a refused call: %v", err)
			}
			if ok, _ := s.Consume(t.Context(), "sha256:aa", approveRule, "evt_x"); ok {
				t.Fatal("a refused call wrote a grant")
			}
		})
	}
}

// TestGuardApproveCommandRefusesRedirectedStdin runs the command as the binary builds it, with
// its standard input from a pipe, and checks the refusal text. Its standard output is a buffer,
// not a terminal, so this alone does not show which descriptor refused: the mapping of the real
// stdin descriptor is TestSystemMapsDescriptors and TestSystemPipeStdinTerminalStdout in tty.
func TestGuardApproveCommandRefusesRedirectedStdin(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_, _ = io.WriteString(w, "d_abc123\n")
	_ = w.Close()
	var stdout, stderr bytes.Buffer
	if code := cli.RunGuardApprove(t.Context(), r, []string{"d_abc123"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2 (stderr %q)", code, stderr.String())
	}
	if diff := cmp.Diff(approveRefusal, stderr.String()); diff != "" {
		t.Fatalf("stderr (-want +got):\n%s", diff)
	}
}

// TestGuardApproveExpired is acceptance criterion 4: a pending decision older than 300 s is
// refused with exit 1 and logged as guard.grant.expired.
func TestGuardApproveExpired(t *testing.T) {
	t.Parallel()
	s, c := approveStore(t)
	did := pending(t, s)
	c.Add(301 * time.Second)
	var stdout, stderr bytes.Buffer
	if code := cli.GuardApprove(t.Context(), did, person(did+"\n"), s, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), did) || strings.Contains(stdout.String(), "Approved") {
		t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
	log := events(t, s.Home)
	if !strings.Contains(log, `"type":"guard.grant.expired"`) || !strings.Contains(log, `"decision_ref":"`+did+`"`) {
		t.Fatalf("event log lacks guard.grant.expired for %s:\n%s", did, log)
	}
	if ok, _ := s.Consume(t.Context(), "sha256:aa", approveRule, "evt_x"); ok {
		t.Fatal("an expired decision was granted")
	}
}

// TestGuardApproveExpiredUnknownClient: a pending decision whose file names a client that does
// not exist is still refused and logged when it expires; the event carries no client, because
// the event schema refuses any other name.
func TestGuardApproveExpiredUnknownClient(t *testing.T) {
	t.Parallel()
	for _, client := range []string{"evil\nclient", "Codex", "secruna"} {
		s, c := approveStore(t)
		did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: approveRule, Client: client})
		if err != nil {
			t.Fatal(err)
		}
		c.Add(301 * time.Second)
		var stdout, stderr bytes.Buffer
		if code := cli.GuardApprove(t.Context(), did, person(did+"\n"), s, &stdout, &stderr); code != 1 {
			t.Fatalf("client %q: exit %d, want 1 (stderr %q)", client, code, stderr.String())
		}
		log := events(t, s.Home)
		if !strings.Contains(log, `"type":"guard.grant.expired"`) || strings.Contains(log, `"client":`) {
			t.Fatalf("client %q: want guard.grant.expired without a client:\n%s", client, log)
		}
	}
}

func TestGuardApproveAbsentAndMistyped(t *testing.T) {
	t.Parallel()
	s, _ := approveStore(t)
	var stdout, stderr bytes.Buffer
	if code := cli.GuardApprove(t.Context(), "d_abc123", person("d_abc123\n"), s, &stdout, &stderr); code != 1 {
		t.Fatalf("absent: exit %d, want 1", code)
	}
	if diff := cmp.Diff("No pending decision d_abc123 (it may have expired or been approved)\n", stderr.String()); diff != "" {
		t.Fatalf("absent: stderr (-want +got):\n%s", diff)
	}

	did := pending(t, s)
	for _, input := range []string{"y\n", "", "d_zzzzzz\n"} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.GuardApprove(t.Context(), did, person(input), s, &stdout, &stderr); code != 1 {
			t.Fatalf("typed %q: exit %d, want 1", input, code)
		}
		if ok, _ := s.Consume(t.Context(), "sha256:aa", approveRule, "evt_x"); ok {
			t.Fatalf("typed %q: grant written", input)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.GuardApprove(t.Context(), "../../x", person(did+"\n"), s, &stdout, &stderr); code != 2 {
		t.Fatalf("malformed id: exit %d, want 2", code)
	}
	if strings.Contains(stderr.String(), "../") {
		t.Fatalf("the argument was echoed: %q", stderr.String())
	}
}

// TestGuardApproveShowsCleanFields: a pending decision is a file an agent may have written. A
// secret split by an invisible character is redacted, no invisible character reaches the
// terminal, and a line break stays visible as a space.
func TestGuardApproveShowsCleanFields(t *testing.T) {
	t.Parallel()
	raw, _, err := ruletest.Expand([]byte("{{secret:github_token:1}}"), "guard-approve")
	if err != nil {
		t.Fatal(err)
	}
	token := string(raw)
	split := func(sep string) string { return "echo " + token[:4] + sep + token[4:] }
	const redacted = "echo [REDACTED"
	cases := []struct{ name, summary, want string }{
		{"secret split by a control character", split("\x01"), redacted},
		{"secret split by a zero-width space", split("\u200b"), redacted},
		{"secret split by a word joiner", split("\u2060"), redacted},
		{"secret split by a tag character", split("\U000e0041"), redacted},
		{"secret after a removed character", "echo\x01" + token, "[REDACTED"},
		{"secret after a line break", "echo\n" + token, redacted},
		{"escape sequence", "rm\x1b[2K -rf build", "rm[2K -rf build\n"},
		{"zero-width characters", "rm\u200b\u200c\u200d\u2060\ufeff -rf build", "rm -rf build\n"},
		{"tag characters", "rm\U000e0000\U000e0001\U000e0020\U000e007f -rf build", "rm -rf build\n"},
		{"bidirectional and other format characters", "rm\u202e\u2066\u00ad\u061c -rf build", "rm -rf build\n"},
		{"variation selector and blank filler", "rm\ufe0f\u3164 -rf build", "rm -rf build\n"},
		{"line breaks", "true\nrm\t-rf\u2028build", "true rm -rf build\n"},
		{"only invisible characters", "\u200b\x01", "(not recorded)\n"},
		{"visible text", "echo 日本 é ✓", "echo 日本 é ✓\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, _ := approveStore(t)
			did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: approveRule, Summary: c.summary})
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := cli.GuardApprove(t.Context(), did, person("no\n"), s, &stdout, &stderr); code != cli.ExitFindings {
				t.Fatalf("exit %d, want 1 (stderr %q)", code, stderr.String())
			}
			out := stdout.String()
			if !strings.Contains(out, "\nAction:     "+c.want) {
				t.Errorf("output lacks the action %q:\n%q", c.want, out)
			}
			if strings.Contains(out, token) {
				t.Error("the secret is printed whole")
			}
			if i := strings.IndexFunc(out, func(r rune) bool {
				return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r))
			}); i >= 0 {
				t.Errorf("an invisible character reaches the terminal at byte %d: %q", i, out)
			}
		})
	}
}

// TestGuardApproveRedactsAroundInvisible: for each kind of secret, neither a character inside it
// nor one that alone sets it apart from the text before it brings it to the terminal.
func TestGuardApproveRedactsAroundInvisible(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"aws_access_key_id", "github_token", "gitlab_token", "jwt", "private_key_pem", "slack_token"} {
		raw, _, err := ruletest.Expand([]byte("{{secret:"+name+":1}}"), "guard-approve")
		if err != nil {
			t.Fatal(err)
		}
		secret := string(raw)
		half := len(secret) / 2
		for _, sep := range []string{"\x01", "\u200b", "\U000e0041"} {
			for where, summary := range map[string]string{
				"inside": "echo " + secret[:half] + sep + secret[half:],
				"before": "echo" + sep + secret,
			} {
				t.Run(fmt.Sprintf("%s %s %+q", name, where, sep), func(t *testing.T) {
					t.Parallel()
					s, _ := approveStore(t)
					did, err := s.CreatePending(t.Context(), grants.Record{ActionFingerprint: "sha256:aa", RuleID: approveRule, Summary: summary})
					if err != nil {
						t.Fatal(err)
					}
					var stdout, stderr bytes.Buffer
					if code := cli.GuardApprove(t.Context(), did, person("no\n"), s, &stdout, &stderr); code != cli.ExitFindings {
						t.Fatalf("exit %d, want 1 (stderr %q)", code, stderr.String())
					}
					out := stdout.String()
					flat := strings.ReplaceAll(secret, "\n", " ")
					if !strings.Contains(out, "[REDACTED") || strings.Contains(out, flat[:half]) || strings.Contains(out, flat[half:]) {
						t.Errorf("half of the secret or more is printed: %q", out)
					}
				})
			}
		}
	}
}

// codexHook adapts a Store to the hook's GrantStore, as the hook wiring does; hook.GrantRef
// carries no description of the action, so the adapter adds the one of the deploy command.
type codexHook struct{ s grants.Store }

func (h codexHook) Consume(ctx context.Context, g hook.GrantRef) (bool, error) {
	return h.s.Consume(ctx, g.Fingerprint, g.RuleID, g.EventID)
}

func (h codexHook) CreatePending(ctx context.Context, g hook.GrantRef) (string, error) {
	return h.s.CreatePending(ctx, grants.Record{
		ActionFingerprint: g.Fingerprint, RuleID: g.RuleID, EventID: g.EventID, Client: "codex", Kind: "shell",
		Summary: "kubectl apply -f deploy.yaml", CWD: "/home/alice/src/billing", RepoRemote: "example.com/acme/billing",
		Reason: "Production deploys need a person.", SessionMode: "interactive",
	})
}

// TestCodexGrantFlow is acceptance criterion 5, the Codex flow of US-3.4 row 3: refused with a
// decision id, approved at a fake terminal, the identical retry proceeds once and a different
// command is refused.
func TestCodexGrantFlow(t *testing.T) {
	t.Parallel()
	s, c := approveStore(t)
	resolver := hook.Resolver{Grants: codexHook{s}, NativePrompt: hook.DefaultNativePrompt()}
	shell := func(input string) string {
		sum, err := action.InputSHA256([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		f, err := action.Fingerprint(action.Action{
			Client: "codex", Kind: "shell", NativeTool: "shell", InputSHA256: sum, CWD: "/home/alice/src/billing",
			Repo: action.Repo{Remote: "example.com/acme/billing"}, Session: schema.Session{Mode: "interactive"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	n := 0
	ask := func(f string) hook.Result {
		n++
		return resolver.Resolve(t.Context(), hook.Request{
			Decision: "ask", Mode: "enforce", Route: "self", RuleID: approveRule, Reason: "Production deploys need a person.",
			ActionFingerprint: f, SessionMode: "interactive", Client: "codex", Surface: "cli", ClientVersion: "0.80.0",
			Event: "PreToolUse", EventID: "evt_" + strings.Repeat("0", 24) + strconv.Itoa(10+n),
		})
	}
	deploy := shell(`{"command":["kubectl","apply","-f","deploy.yaml"]}`)

	first := ask(deploy)
	if first.Outcome != hook.DenyGrantNeeded || !grants.ValidDecisionID(first.DecisionID) ||
		!strings.Contains(first.Message, `"secruna guard approve `+first.DecisionID+`"`) {
		t.Fatalf("first call: %+v; want a refusal that names a decision id", first)
	}

	c.Add(40 * time.Second)
	var stdout, stderr bytes.Buffer
	if code := cli.GuardApprove(t.Context(), strings.ToUpper(first.DecisionID[2:]), person(strings.ToUpper(first.DecisionID)+"\n"), s, &stdout, &stderr); code != 2 {
		t.Fatalf("id without the d_ prefix: exit %d, want 2", code)
	}
	stdout.Reset()
	stderr.Reset()
	in, _ := approver(strings.ToUpper(first.DecisionID), "")
	if code := cli.GuardApprove(t.Context(), first.DecisionID, in, s, &stdout, &stderr); code != 0 {
		t.Fatalf("approve: exit %d, stderr %q", code, stderr.String())
	}
	for _, want := range []string{"codex", "shell", "kubectl apply", "/home/alice/src/billing", "example.com/acme/billing", approveRule, "Production deploys need a person.", "4m20s", "Type the decision id to confirm"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("approve output lacks %q:\n%s", want, stdout.String())
		}
	}
	if !strings.HasSuffix(stdout.String(), approveDone) {
		t.Fatalf("approve output does not end with the §12.2 text:\n%s", stdout.String())
	}

	c.Add(60 * time.Second)
	if got := ask(shell(`{"command":["kubectl","apply","-f","other.yaml"]}`)); got.Outcome != hook.DenyGrantNeeded {
		t.Fatalf("different command: %s, want %s", got.Outcome, hook.DenyGrantNeeded)
	}
	if got := ask(deploy); got.Outcome != hook.AllowByGrant {
		t.Fatalf("identical retry: %s, want %s", got.Outcome, hook.AllowByGrant)
	}
	if got := ask(deploy); got.Outcome != hook.DenyGrantNeeded {
		t.Fatalf("second retry: %s, want %s (single use)", got.Outcome, hook.DenyGrantNeeded)
	}
	log := events(t, s.Home)
	for _, typ := range []string{"guard.grant.created", "guard.grant.consumed"} {
		if !strings.Contains(log, `"type":"`+typ+`"`) {
			t.Errorf("event log lacks %s", typ)
		}
	}
}
