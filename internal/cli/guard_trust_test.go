// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
)

const (
	trustRefusal = "secruna guard trust must be run by a person in an interactive terminal, not by an agent.\n"
	trustV1      = "version: 1\nname: acme-repo\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches here.}\n"
	trustV2      = trustV1 + "  - {id: ask-shell, when: {kind: shell}, then: ask, reason: Shell needs a look.}\n"
	trustSystem  = "version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: no-push, when: {kind: shell}, then: blocked, reason: Org rule.%s}\n"
	trustRelax   = "version: 1\nname: acme-repo\nrules:\n  - {id: open, relaxes: no-push, when: {kind: shell}, then: ask, reason: Relax.}\n"
)

type trustEvent struct{ Type, Root, SHA string }

type trustFixture struct {
	store  state.TrustStore
	events *[]trustEvent
	root   string
	opts   cli.GuardTrustOptions
}

func newTrustFixture(t *testing.T, policyText string) *trustFixture {
	t.Helper()
	events := &[]trustEvent{}
	root, err := state.NormaliseRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &trustFixture{
		store: state.TrustStore{
			Home: t.TempDir(),
			Now:  func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) },
			Log: func(_ context.Context, typ, r, sum string) error {
				*events = append(*events, trustEvent{typ, r, sum})
				return nil
			},
		},
		events: events,
		root:   root,
		opts:   cli.GuardTrustOptions{Path: root},
	}
	f.write(t, policyText)
	return f
}

func (f *trustFixture) write(t *testing.T, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(f.root, ".secruna"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state.PolicyPath(f.root), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// system writes the system policy, a layer above the repository layer.
func (f *trustFixture) system(t *testing.T, text string) {
	t.Helper()
	f.opts.SystemPath = filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(f.opts.SystemPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// user writes the user policy under the Guard home, a layer below the repository layer.
func (f *trustFixture) user(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.store.Home, "policy.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *trustFixture) run(t *testing.T, in tty.Inputs) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = cli.GuardTrust(t.Context(), f.opts, in, f.store, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (f *trustFixture) entries(t *testing.T) []state.TrustEntry {
	t.Helper()
	tf, err := f.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return tf.Entries
}

// confirms is a person at an interactive terminal who types answer at the [y/N] prompt and then
// the code shown on the terminal.
func confirms(answer string) tty.Inputs {
	in, _ := approver(answer, "")
	return in
}

func prompt(text string) string {
	return "Trust this policy (" + state.Digest([]byte(text)) + ")? [y/N] "
}

// TestGuardTrustPrompt: only a typed yes trusts; the entry binds the root and the hash and
// guard.trusted is logged.
func TestGuardTrustPrompt(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"", "n\n", "no\n", "yes please\n", "\x00y\n"} {
		f := newTrustFixture(t, trustV1)
		code, stdout, _ := f.run(t, person(answer))
		if code != 1 || !strings.Contains(stdout, prompt(trustV1)) || !strings.Contains(stdout, "Not trusted.") {
			t.Fatalf("answer %q: exit %d, stdout:\n%s", answer, code, stdout)
		}
		if len(f.entries(t)) != 0 || len(*f.events) != 0 {
			t.Fatalf("answer %q wrote an entry or an event", answer)
		}
	}
	for _, answer := range []string{"y", "Y", "yes", " YES "} {
		f := newTrustFixture(t, trustV1)
		code, stdout, stderr := f.run(t, confirms(answer))
		if code != 0 {
			t.Fatalf("answer %q: exit %d, stdout:\n%s\nstderr:\n%s", answer, code, stdout, stderr)
		}
		for _, want := range []string{"Lint: 0 errors, 0 warnings", "Rules added:\n  repo/no-fetch: blocked\n", "Relaxations:\n  (none)\n", prompt(trustV1), "Trusted."} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("stdout lacks %q:\n%s", want, stdout)
			}
		}
		sum := state.Digest([]byte(trustV1))
		if e := f.entries(t); len(e) != 1 || e[0].RepoRoot != f.root || e[0].PolicySHA256 != sum {
			t.Fatalf("entries = %+v", e)
		}
		if diff := cmp.Diff([]trustEvent{{state.EventTrusted, f.root, sum}}, *f.events); diff != "" {
			t.Fatalf("events (-want +got):\n%s", diff)
		}
		if code, stdout, _ := f.run(t, person("")); code != 0 || !strings.Contains(stdout, "already trusted") || strings.Contains(stdout, "[y/N]") {
			t.Fatalf("re-run of a trusted policy: exit %d\n%s", code, stdout)
		}
	}
}

// TestGuardTrustDiff: re-trusting shows the diff against the last trusted version.
func TestGuardTrustDiff(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	if code, stdout, _ := f.run(t, confirms("y")); code != 0 || strings.Contains(stdout, "Changes since") {
		t.Fatalf("first trust: exit %d\n%s", code, stdout)
	}
	f.write(t, strings.Replace(trustV2, "No fetches here.", "No fetches.", 1))
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	want := "Changes since the trusted version " + state.Digest([]byte(trustV1)) + ":\n" +
		"    version: 1\n    name: acme-repo\n    rules:\n" +
		"  - " + strings.Split(trustV1, "\n")[3] + "\n" +
		"  + " + strings.Replace(strings.Split(trustV1, "\n")[3], "No fetches here.", "No fetches.", 1) + "\n" +
		"  + " + strings.Split(trustV2, "\n")[4] + "\n"
	if !strings.Contains(stdout, want) {
		t.Fatalf("stdout lacks the diff\n%s\nwant:\n%s", stdout, want)
	}
	if !strings.Contains(stdout, "repo/ask-shell: ask") {
		t.Fatalf("added rule not listed:\n%s", stdout)
	}
}

// TestGuardTrustNeedsCode: "y" alone, written without reading the terminal, neither trusts nor
// revokes; the code is shown on the controlling terminal only and typing it completes both.
func TestGuardTrustNeedsCode(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	for _, blind := range []string{"y\n", "yes\n", "\n"} {
		in, term := approver("y", blind)
		code, stdout, stderr := f.run(t, in)
		if code != cli.ExitUsage || !strings.Contains(stderr, "Not trusted: the typed code does not match.") {
			t.Fatalf("trust answered %q: exit %d, stderr %q; want 2", blind, code, stderr)
		}
		if !strings.Contains(term.out.String(), "type this code") || strings.Contains(stdout+stderr, "type this code") {
			t.Fatalf("the code is not shown on the terminal only: terminal %q, stdout %q", term.out.String(), stdout)
		}
	}
	if len(f.entries(t)) != 0 || len(*f.events) != 0 {
		t.Fatal("trusted without the typed code")
	}
	if code, _, stderr := f.run(t, confirms("y")); code != cli.ExitOK {
		t.Fatalf("trust with the code: exit %d, stderr %q", code, stderr)
	}

	f.opts.Revoke = true
	for _, blind := range []string{"", "y\n"} {
		code, stdout, stderr := f.run(t, person(blind))
		if code != cli.ExitUsage || stdout != "" || !strings.Contains(stderr, "Not revoked: the typed code does not match.") {
			t.Fatalf("revoke answered %q: exit %d, stdout %q, stderr %q; want 2", blind, code, stdout, stderr)
		}
	}
	if len(f.entries(t)) != 1 || len(*f.events) != 1 {
		t.Fatal("revoked without the typed code")
	}
	term := &codeTerm{}
	if code, stdout, stderr := f.run(t, typist(term)); code != cli.ExitOK || strings.Contains(stdout, "type this code") || len(f.entries(t)) != 0 {
		t.Fatalf("revoke with the code: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestGuardTrustDiffLongPolicy: a small change in a policy of more than 1000 lines is shown,
// each part with the lines around it; only a change that spans more than 1000 lines is not.
func TestGuardTrustDiffLongPolicy(t *testing.T) {
	t.Parallel()
	lines := make([]string, 1500)
	for i := range lines {
		lines[i] = fmt.Sprintf("# line %d", i)
	}
	long := func(edit map[int]string) string {
		l := slices.Clone(lines)
		for i, text := range edit {
			l[i] = text
		}
		return trustV1 + strings.Join(l, "\n") + "\n"
	}
	for _, tc := range []struct {
		name string
		edit map[int]string
		want string
	}{
		{
			"two places",
			map[int]string{700: "# first", 720: "# second"},
			"    # line 697\n    # line 698\n    # line 699\n  - # line 700\n  + # first\n    # line 701\n    # line 702\n    # line 703\n  ...\n" +
				"    # line 717\n    # line 718\n    # line 719\n  - # line 720\n  + # second\n    # line 721\n    # line 722\n    # line 723\n",
		},
		{"too far apart", map[int]string{10: "# first", 1400: "# second"}, "  (the diff is not shown: the changes span more than 1000 lines)\n"},
	} {
		f := newTrustFixture(t, long(nil))
		if code, stdout, stderr := f.run(t, confirms("y")); code != cli.ExitOK {
			t.Fatalf("%s: first trust: exit %d, stderr %q\n%s", tc.name, code, stderr, stdout)
		}
		f.write(t, long(tc.edit))
		_, stdout, _ := f.run(t, person("n\n"))
		want := "Changes since the trusted version " + state.Digest([]byte(long(nil))) + ":\n" + tc.want + "Trust this policy ("
		if !strings.Contains(stdout, want) {
			t.Fatalf("%s: stdout lacks the diff\n%s\nwant:\n%s", tc.name, stdout, want)
		}
	}
}

// TestGuardTrustDiffCutOff: a diff that is cut off names the number of changed lines it leaves out.
func TestGuardTrustDiffCutOff(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	if code, _, stderr := f.run(t, confirms("y")); code != cli.ExitOK {
		t.Fatalf("first trust: exit %d, stderr %q", code, stderr)
	}
	f.write(t, trustV1+strings.Repeat("# more\n", 250))
	_, stdout, _ := f.run(t, person("n\n"))
	if n := strings.Count(stdout, "  + # more\n"); n != 200 || !strings.Contains(stdout, "  + # more\n  (50 more changed lines)\nTrust this policy (") {
		t.Fatalf("%d of 250 added lines shown, want 200 and a count of the rest:\n%s", n, stdout)
	}
}

// TestGuardTrustCallerCheck is acceptance criterion 4: without a person at a terminal, exit 2
// with the §12.2-style refusal, nothing read and nothing written.
func TestGuardTrustCallerCheck(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*tty.Inputs){
		"standard input not a terminal":  func(in *tty.Inputs) { in.StdinTerminal = false },
		"standard output not a terminal": func(in *tty.Inputs) { in.StdoutTerminal = false },
		"CLAUDE_CODE_CHILD_SESSION": func(in *tty.Inputs) {
			in.Getenv = func(k string) string { return map[string]string{"CLAUDE_CODE_CHILD_SESSION": "1"}[k] }
		},
		"ancestor claude": func(in *tty.Inputs) { in.Processes = approveTree{parent: []string{"claude"}} },
	} {
		for _, revoke := range []bool{false, true} {
			f := newTrustFixture(t, trustV1)
			f.opts.Revoke = revoke
			in := person("y\n")
			mutate(&in)
			code, stdout, stderr := f.run(t, in)
			if code != 2 || stdout != "" || stderr != trustRefusal {
				t.Fatalf("%s (revoke %v): exit %d, stdout %q, stderr %q", name, revoke, code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(f.store.Home, "state", "trust.json")); !os.IsNotExist(err) {
				t.Fatalf("%s: trust store written", name)
			}
		}
	}
	// The command as the binary builds it, with a standard input that is not a terminal.
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	var stdout, stderr bytes.Buffer
	if code := cli.RunGuardTrust(t.Context(), null, []string{t.TempDir()}, &stdout, &stderr); code != 2 || stderr.String() != trustRefusal || stdout.Len() != 0 {
		t.Fatalf("binary command: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// TestGuardTrustRelaxation is acceptance criterion 3 at the command: every attempted relaxation
// is printed with its verdict; a rejected one fails validation and the policy is not trusted.
func TestGuardTrustRelaxation(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustRelax)
	f.system(t, strings.Replace(trustSystem, "%s", "", 1))
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 1 || !strings.Contains(stdout, "Relaxations:\n  repo/open relaxes no-push: rejected (POL-E032") ||
		strings.Contains(stdout, "[y/N]") || !strings.Contains(stdout, "Not trusted: the policy does not validate") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if len(f.entries(t)) != 0 {
		t.Fatal("a policy with a rejected relaxation was trusted")
	}

	g := newTrustFixture(t, trustRelax)
	g.system(t, strings.Replace(trustSystem, "%s", ", relaxable_by: [repo]", 1))
	if code, stdout, _ := g.run(t, confirms("y")); code != 0 || !strings.Contains(stdout, "repo/open relaxes no-push: accepted") {
		t.Fatalf("permitted relaxation: exit %d\n%s", code, stdout)
	}
}

func TestGuardTrustUnattendedRelaxation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, permission, target, verdict string
		code                              int
	}{
		{"permitted", ", relaxable_by: [repo]", "no-push", "accepted", 0},
		{"not permitted", "", "no-push", "rejected (POL-E032", 1},
		{"final", ", final: true", "no-push", "rejected (POL-E031", 1},
		{"unknown", "", "missing", "rejected (POL-E030", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(trustV1, "name: acme-repo\n", "name: acme-repo\nmode: enforce\n", 1) +
				"unattended:\n  rules:\n    - {id: unattended-open, relaxes: " + tc.target +
				", when: {kind: shell}, then: ask, reason: Relax.}\n"
			f := newTrustFixture(t, text)
			f.system(t, strings.Replace(trustSystem, "%s", tc.permission, 1))
			code, stdout, stderr := f.run(t, confirms("y"))
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stdout:\n%s\nstderr:\n%s", code, tc.code, stdout, stderr)
			}
			for _, want := range []string{
				"Rules added:\n  repo/no-fetch: blocked\n  repo/unattended-open: ask\n",
				"Relaxations:\n  repo/unattended-open relaxes " + tc.target + ": " + tc.verdict,
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout lacks %q:\n%s", want, stdout)
				}
			}
			if tc.code == 0 {
				if !strings.Contains(stdout, prompt(text)) || len(f.entries(t)) != 1 || len(*f.events) != 1 {
					t.Fatalf("permitted relaxation was not prompted and trusted:\n%s", stdout)
				}
			} else if strings.Contains(stdout, "[y/N]") || len(f.entries(t)) != 0 || len(*f.events) != 0 {
				t.Fatalf("rejected relaxation was prompted or trusted:\n%s", stdout)
			}
		})
	}
}

func TestGuardTrustEventChain(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	f.store.Log = cli.TrustEvents(f.store.Home, f.store.Now)
	if code, stdout, stderr := f.run(t, confirms("y")); code != 0 {
		t.Fatalf("trust: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	f.opts.Revoke = true
	if code, stdout, stderr := f.run(t, typist(&codeTerm{})); code != 0 {
		t.Fatalf("revoke: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	report, err := eventlog.Verify(t.Context(), f.store.Home)
	if err != nil || !report.Intact() || report.Records != 2 {
		t.Fatalf("event chain: %+v, %v", report, err)
	}
	data, err := os.ReadFile(filepath.Join(f.store.Home, "state", "chain-head.json"))
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		ChainID string `json:"chain_id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		t.Fatal(err)
	}
	// The hook derives a UUID version 7 layout from the same home digest.
	sum := sha256.Sum256([]byte(f.store.Home))
	sum[6], sum[8] = (sum[6]&0x0f)|0x70, (sum[8]&0x3f)|0x80
	want := fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	if head.ChainID != want {
		t.Fatalf("chain id %q, want %q", head.ChainID, want)
	}
}

// TestGuardTrustFailingTest: a document with a failing embedded test cannot be trusted (A.8).
func TestGuardTrustFailingTest(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1+"tests:\n  - {action: {fetch: \"https://example.com/\"}, expect: auto}\n")
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 1 || !strings.Contains(stdout, "tests: 0 passed, 1 failed") || strings.Contains(stdout, "[y/N]") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if len(f.entries(t)) != 0 {
		t.Fatal("a policy with a failing test was trusted")
	}
}

// TestGuardTrustRevokeAndAbsent: --revoke removes the entry; a missing policy is not trusted.
func TestGuardTrustRevokeAndAbsent(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	if code, _, _ := f.run(t, confirms("y")); code != 0 {
		t.Fatal("trust failed")
	}
	f.opts.Revoke = true
	if code, stdout, _ := f.run(t, typist(&codeTerm{})); code != 0 || !strings.Contains(stdout, "Trust revoked") || len(f.entries(t)) != 0 {
		t.Fatalf("revoke: exit %d\n%s", code, stdout)
	}
	if code, _, stderr := f.run(t, person("")); code != 1 || !strings.Contains(stderr, "No trust entry") {
		t.Fatalf("second revoke: exit %d %q", code, stderr)
	}
	if (*f.events)[len(*f.events)-1].Type != state.EventUntrusted {
		t.Fatal("revoke did not log guard.untrusted")
	}
	g := newTrustFixture(t, trustV1)
	if err := os.Remove(state.PolicyPath(g.root)); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := g.run(t, confirms("y")); code != 1 || !strings.Contains(stderr, "No repository policy") {
		t.Fatalf("absent policy: exit %d %q", code, stderr)
	}
}

// gitDir makes dir a directory that holds .git, the root of a repository.
func gitDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestGuardTrustRepositoryRoot: from a directory below the repository root, trust and --revoke
// act on the root that the hook uses for an action there, not on the directory itself.
func TestGuardTrustRepositoryRoot(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	gitDir(t, f.root)
	f.opts.Path = filepath.Join(f.root, "src", "app")
	if err := os.MkdirAll(f.opts.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := f.run(t, confirms("y"))
	if code != cli.ExitOK || !strings.Contains(stdout, prompt(trustV1)) {
		t.Fatalf("trust below the root: exit %d\n%s%s", code, stdout, stderr)
	}
	if got := f.entries(t); len(got) != 1 || got[0].RepoRoot != f.root {
		t.Fatalf("entries = %+v, want one for %s", got, f.root)
	}
	hookRoot := filepath.FromSlash(action.RepoIdentity(f.opts.Path).Root)
	if ok, err := f.store.Trusted(t.Context(), hookRoot, state.Digest([]byte(trustV1))); err != nil || !ok {
		t.Fatalf("the hook's root %s is not trusted: %v, %v", hookRoot, ok, err)
	}
	f.opts.Revoke = true
	if code, _, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK || len(f.entries(t)) != 0 {
		t.Fatalf("revoke below the root: exit %d %q", code, stderr)
	}
}

// TestGuardTrustRecordsRemote: the entry records the normalised remote of the repository without
// userinfo; a repository without a usable remote and a directory outside a repository give <local>.
func TestGuardTrustRecordsRemote(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, config, want string }{
		{"https with userinfo", "[remote \"origin\"]\n\turl = https://alice@GitHub.com/Acme/Billing.git\n", "github.com/acme/billing"},
		{"scp-like", "[remote \"origin\"]\n\turl = git@example.com:acme/billing.git\n", "example.com/acme/billing"},
		{"local path", "[remote \"origin\"]\n\turl = /srv/git/billing.git\n", action.RemoteLocal},
		{"no remote", "[core]\n\tbare = false\n", action.RemoteLocal},
		{"not a repository", "", action.RemoteLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newTrustFixture(t, trustV1)
			if tc.config != "" {
				gitDir(t, f.root)
				if err := os.WriteFile(filepath.Join(f.root, ".git", "config"), []byte(tc.config), 0o600); err != nil {
					t.Fatal(err)
				}
				f.opts.Path = filepath.Join(f.root, ".secruna")
			}
			if code, stdout, stderr := f.run(t, confirms("y")); code != cli.ExitOK {
				t.Fatalf("trust: exit %d\n%s%s", code, stdout, stderr)
			}
			if got := f.entries(t); len(got) != 1 || got[0].RepoRoot != f.root || got[0].RepoRemote != tc.want {
				t.Fatalf("entries = %+v, want one for %s with the remote %s", got, f.root, tc.want)
			}
		})
	}
}

// TestGuardTrustOtherRoots: a repository inside another one and a path that does not exist never
// lead to the policy of the enclosing repository.
func TestGuardTrustOtherRoots(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	gitDir(t, f.root)
	nested := filepath.Join(f.root, "vendor", "nested")
	gitDir(t, nested)
	for _, path := range []string{nested, filepath.Join(f.root, "absent")} {
		f.opts.Path = path
		if code, stdout, stderr := f.run(t, confirms("y")); code != cli.ExitFindings || stdout != "" || !strings.Contains(stderr, "No repository policy") {
			t.Fatalf("trust %s: exit %d, stdout %q, stderr %q", path, code, stdout, stderr)
		}
	}
	if len(f.entries(t)) != 0 {
		t.Fatal("the enclosing repository was trusted")
	}
}

// TestGuardTrustRevokeExactPath: an entry recorded for the path itself is the one --revoke
// removes, also when the path is inside a repository or no longer exists.
func TestGuardTrustRevokeExactPath(t *testing.T) {
	t.Parallel()
	for _, removed := range []bool{false, true} {
		f := newTrustFixture(t, trustV1)
		gitDir(t, f.root)
		sub := filepath.Join(f.root, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, root := range []string{f.root, sub} {
			if _, err := f.store.Trust(t.Context(), root, "", []byte(trustV1), state.TrustLint{}); err != nil {
				t.Fatal(err)
			}
		}
		if removed {
			if err := os.Remove(sub); err != nil {
				t.Fatal(err)
			}
		}
		f.opts.Path, f.opts.Revoke = sub, true
		if code, _, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK {
			t.Fatalf("revoke (removed %v): exit %d %q", removed, code, stderr)
		}
		if got := f.entries(t); len(got) != 1 || got[0].RepoRoot != f.root {
			t.Fatalf("revoke (removed %v) left %+v, want the entry of %s", removed, got, f.root)
		}
	}
}

// TestGuardTrustUserPolicy: in a home directory that is itself a repository, the file at the
// repository path is the user policy, which is not offered as a repository policy.
func TestGuardTrustUserPolicy(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	gitDir(t, f.root)
	f.store.Home = filepath.Join(f.root, ".secruna")
	f.opts.Path = filepath.Join(f.root, "src")
	if err := os.Mkdir(f.opts.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := f.run(t, confirms("y"))
	if code != cli.ExitFindings || stdout != "" || !strings.Contains(stderr, "is the user policy") || len(f.entries(t)) != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q, entries %d", code, stdout, stderr, len(f.entries(t)))
	}
}

// TestGuardTrustLogFailure: when the event cannot be logged, the person is told the store was
// changed and the event is missing, not that the update failed.
func TestGuardTrustLogFailure(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, trustV1)
	f.store.Log = func(context.Context, string, string, string) error { return errors.New("disk full") }
	code, stdout, stderr := f.run(t, confirms("y"))
	if code != 3 || !strings.Contains(stdout, "Trusted.") || len(f.entries(t)) != 1 ||
		!strings.Contains(stderr, "the policy is trusted, but the guard.trusted event could not be written to the event log") ||
		strings.Contains(stderr, "could not be updated") {
		t.Fatalf("trust: exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	f.opts.Revoke = true
	code, stdout, stderr = f.run(t, typist(&codeTerm{}))
	if code != 3 || !strings.Contains(stdout, "Trust revoked") || len(f.entries(t)) != 0 ||
		!strings.Contains(stderr, "the trust is revoked, but the guard.untrusted event could not be written to the event log") {
		t.Fatalf("revoke: exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

// TestGuardTrustDeviceLayers: the check runs with the layers the hook merges: a relaxation of
// a built-in rule is rejected as final, and an invalid user document is reported, because the
// hook would not apply the effective policy either.
func TestGuardTrustDeviceLayers(t *testing.T) {
	t.Parallel()
	f := newTrustFixture(t, "version: 1\nname: acme-repo\nrules:\n  - {id: open, relaxes: secrets-in-args, when: {kind: shell}, then: auto, reason: Relax.}\n")
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 1 || !strings.Contains(stdout, "repo/open relaxes secrets-in-args: rejected (POL-E031") || len(f.entries(t)) != 0 {
		t.Fatalf("built-in layer: exit %d\n%s", code, stdout)
	}
	g := newTrustFixture(t, trustV1)
	g.user(t, "version: 1\nname: alice\nrules:\n  - {id: mine, relaxes: nothing, when: {kind: shell}, then: auto, reason: Mine.}\n")
	code, stdout, _ = g.run(t, confirms("y"))
	if code != 1 || !strings.Contains(stdout, "user-0-policy:4:") || strings.Contains(stdout, "[y/N]") || len(g.entries(t)) != 0 {
		t.Fatalf("user layer: exit %d\n%s", code, stdout)
	}
}

// TestGuardTrustBlockStyleRelaxation:the verdict is found for a block-style document too.
func TestGuardTrustBlockStyleRelaxation(t *testing.T) {
	t.Parallel()
	block := "version: 1\nname: acme-repo\nrules:\n  - id: open\n    relaxes: no-push\n    when:\n      kind: shell\n    then: ask\n    reason: Relax.\n"
	f := newTrustFixture(t, block)
	f.system(t, strings.Replace(trustSystem, "%s", "", 1))
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 1 || !strings.Contains(stdout, "repo/open relaxes no-push: rejected (POL-E032") || len(f.entries(t)) != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

// TestGuardTrustVerdictFailsClosed: a relaxation is shown as accepted only when the document
// validates; otherwise it is never shown as accepted.
func TestGuardTrustVerdictFailsClosed(t *testing.T) {
	t.Parallel()
	text := trustV1 + "  - {id: open, relaxes: no-push, when: {kind: shell}, then: ask, reason: Relax.}\n" +
		"tests:\n  - {action: {fetch: \"https://example.com/\"}, expect: auto}\n"
	f := newTrustFixture(t, text)
	f.system(t, strings.Replace(trustSystem, "%s", ", relaxable_by: [repo]", 1))
	code, stdout, _ := f.run(t, confirms("y"))
	if code != 1 || strings.Contains(stdout, ": accepted") ||
		!strings.Contains(stdout, "repo/open relaxes no-push: not accepted (the document does not validate)") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

// heldTrustFixture is a trust fixture on a device enrolled with the shared conformance
// organisation that holds the signed bundle vector bundleID.
func heldTrustFixture(t *testing.T, bundleID, policyText string) *trustFixture {
	t.Helper()
	f := newTrustFixture(t, policyText)
	f.store.Home, f.opts.Version = cli.HeldDevice(t, bundleID)
	return f
}

// TestGuardTrustHeldBundle: on an enrolled device the organisation and team layers of the held
// bundle are base layers of the check, as in the hook. A relaxation of an organisation rule is
// judged against that rule and rejected; a policy that only tightens is trusted.
func TestGuardTrustHeldBundle(t *testing.T) {
	t.Parallel()
	f := heldTrustFixture(t, "BV-01", strings.ReplaceAll(trustRelax, "no-push", "push-protected-branch"))
	code, stdout, stderr := f.run(t, confirms("y"))
	if code != cli.ExitFindings || !strings.Contains(stdout, "repo/open relaxes push-protected-branch: rejected (POL-E032") || len(f.entries(t)) != 0 {
		t.Fatalf("relaxation: exit %d, stderr %q\n%s", code, stderr, stdout)
	}
	g := heldTrustFixture(t, "BV-01", trustV1)
	code, stdout, stderr = g.run(t, confirms("y"))
	// The user policy of the device expects a question for a fetch, which this policy blocks.
	if code != cli.ExitOK || len(g.entries(t)) != 1 || !strings.Contains(stdout, "they do not prevent trust") {
		t.Fatalf("tightening: exit %d, stderr %q\n%s", code, stderr, stdout)
	}
}

// TestGuardTrustHeldBundleUnverified: when the held bundle does not verify, the organisation
// layer is unknown, so nothing is shown as acceptable and nothing is trusted. Revoking still works.
func TestGuardTrustHeldBundleUnverified(t *testing.T) {
	t.Parallel()
	f := heldTrustFixture(t, "BV-13", trustV1)
	code, stdout, stderr := f.run(t, confirms("y"))
	if code != cli.ExitInternal || stdout != "" || !strings.Contains(stderr, "held Control bundle cannot be verified") || len(f.entries(t)) != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := f.store.Trust(t.Context(), f.root, "", []byte(trustV1), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	f.opts.Revoke = true
	if code, _, stderr := f.run(t, typist(&codeTerm{})); code != cli.ExitOK || len(f.entries(t)) != 0 {
		t.Fatalf("revoke: exit %d, stderr %q", code, stderr)
	}
}
