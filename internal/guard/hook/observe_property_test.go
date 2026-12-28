// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/policy"
)

// checksFlag is the number of generated cases per property run. The flag carries the name of
// pgregory.net/rapid's flag, so that the usual command (go test -rapid.checks=2000) works
// unchanged; rapid itself is not a dependency of the module (as in pkg/classify). Check i draws
// from a generator seeded with i, so a failure names the check that reproduces it.
const checksFlag = "rapid.checks"

// updateFlag rewrites the golden file of TestCorpusActions.
const updateFlag = "update"

func TestMain(m *testing.M) {
	helperMain() // the test binary as a hook or sync process of the spawn tests (spawn_test.go)
	// 100 by default keeps the -race run of make test short; every run covers every payload of
	// the corpus, and -rapid.checks=2000 draws a policy for each payload many times over.
	flag.Int(checksFlag, 100, "number of generated cases per property")
	flag.Bool(updateFlag, false, "rewrite the expected actions of the payload corpus")
	code := m.Run()
	if err := removeBinaries(); err != nil {
		fmt.Fprintln(os.Stderr, "remove the built binaries:", err)
		code = max(code, 1)
	}
	os.Exit(code)
}

func checks(t *testing.T) int {
	t.Helper()
	n, ok := flag.Lookup(checksFlag).Value.(flag.Getter).Get().(int)
	if !ok || n < 1 {
		t.Fatalf("-%s must be a positive integer", checksFlag)
	}
	return n
}

// minObserveCorpus is the size of the payload corpus the property runs over (criterion 2).
const minObserveCorpus = 180

// corpusPayload is one payload of testdata/fixtures/hook-payloads, secret templates expanded.
type corpusPayload struct {
	name, client, event string
	raw                 []byte
}

func loadPayloadCorpus(t *testing.T) []corpusPayload {
	t.Helper()
	var out []corpusPayload
	fsys := os.DirFS(payloadCorpusDir)
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(name) != ".json" {
			return err
		}
		parts := strings.Split(name, "/")
		if len(parts) != 3 {
			return fmt.Errorf("%s: not <client>/<event>/<file>", name)
		}
		raw, err := readBounded(fsys, name)
		if err != nil {
			return err
		}
		expanded, unknown := expandSecrets(raw)
		if len(unknown) > 0 {
			return fmt.Errorf("%s: unknown secret template", name)
		}
		out = append(out, corpusPayload{name: name, client: parts[0], event: parts[1], raw: expanded})
		return nil
	})
	if err != nil || len(out) < minObserveCorpus {
		t.Fatalf("payload corpus: %d payloads (%v), want at least %d", len(out), err, minObserveCorpus)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// inRepo maps the working directory and workspace roots of a payload to repo, so that the
// pipeline reaches the decision; paths in tool inputs stay as they are.
func inRepo(t *testing.T, raw []byte, repo string) []byte {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(repo)
	if _, ok := p["cwd"]; ok {
		p["cwd"] = quoted
	}
	if _, ok := p["workspace_roots"]; ok {
		p["workspace_roots"] = json.RawMessage("[" + string(quoted) + "]")
	}
	var input map[string]json.RawMessage
	if json.Unmarshal(p["tool_input"], &input) == nil && input["working_directory"] != nil {
		input["working_directory"] = quoted
		p["tool_input"], _ = json.Marshal(input)
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// randomPolicy is a user-layer policy in mode with random defaults, settings and rules. Rules
// carry no mode of their own, so in mode observe every rule observes.
func randomPolicy(r *rand.Rand, mode string) string {
	word := func() string { return pickOne(r, "auto", "ask", "blocked") }
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\nname: prop\nmode: %s\n", mode)
	fmt.Fprintf(&b, "defaults:\n  shell: { read: %s, local: %s, publish: %s, outbound: %s, unknown: %s }\n", word(), word(), word(), word(), word())
	fmt.Fprintf(&b, "  file_read: { in_workspace: %s, elsewhere: %s }\n  file_write: { in_workspace: %s, elsewhere: %s }\n", word(), word(), word(), word())
	fmt.Fprintf(&b, "  net_fetch: %s\n  subagent: %s\n  other: %s\nmcp:\n  unlisted: %s\n", word(), word(), word(), word())
	if r.IntN(3) == 0 {
		fmt.Fprintf(&b, "settings:\n  on_error: %s\n", pickOne(r, "allow", "block"))
	}
	if n := r.IntN(5); n > 0 {
		b.WriteString("rules:\n")
		for j := range n {
			kind := pickOne(r, "shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "[shell, file_read, file_write, mcp_call]")
			then := pickOne(r, "auto", "ask", "blocked", "blocked", "{auto: {skip_native_prompt: true}}", "{ask: {approvers: leads}}")
			guard := "" // a rule that may write leaves Guard's own files to the final built-in rule
			if strings.Contains(kind, "file_write") {
				guard = ", path_not_in: guard"
			}
			fmt.Fprintf(&b, "  - {id: r%d, when: {kind: %s%s}, then: %s, reason: \"Generated rule %d.\"}\n", j, kind, guard, then, j)
		}
	}
	return b.String()
}

// observeProblems is the property of guard-runtime §22 row 2 (FR-3.9) for one answer: no
// output that changes the client's behaviour. Claude Code and Codex write nothing; Cursor's
// permission events answer allow; every client exits 0 with nothing on standard error.
func observeProblems(client, event string, a answer) []string {
	want := ""
	if client == "cursor" && event != "postToolUse" && event != "postToolUseFailure" && event != "sessionStart" {
		want = `{"permission":"allow"}` + "\n"
	}
	if a.stdout != want || a.stderr != "" || a.code != 0 {
		return []string{fmt.Sprintf("%s %s: stdout %q stderr %q exit %d; want stdout %q, nothing else", client, event, a.stdout, a.stderr, a.code, want)}
	}
	return nil
}

// observeRun is the result of one generated case.
type observeRun struct {
	problems []string
	decided  bool        // a guard.decision record was written
	blocking bool        // the client response, independently of record validation, violates observe
	kind     FailureKind // the failure the hook answered by the failure rule; "" for none
}

// undecided is the problem of a run that wrote no decision record although its payload was
// usable: only a payload the hook cannot read (input_invalid, input_too_large) may end without
// one, so a broken generator or a log that records nothing cannot pass as an observe decision.
func (run observeRun) undecided() []string {
	if run.decided || run.kind == FailureInputInvalid || run.kind == FailureInputTooLarge {
		return nil
	}
	return []string{fmt.Sprintf("no guard.decision record (failure %q): the check proves nothing about observe decisions", run.kind)}
}

// runObserveCase runs the pipeline of this process once: a fresh home with the policy and an
// install manifest in mode, the payload, an injected clock and id source. A failure of the hook
// is rendered by the failure rule, as the output of the binary does.
func runObserveCase(t *testing.T, p corpusPayload, policy, mode, repo string, r *rand.Rand) observeRun {
	t.Helper()
	h := &hookIOHome{t: t, home: privateDir(t)}
	h.write(h.home, "policy.yaml", policy)
	h.write(h.home, "state/applied.json", `{"schema":"secruna.applied/v1","installs":[`+
		`{"client":"claude-code","mode":"`+mode+`","files":[]},{"client":"cursor","mode":"`+mode+`","files":[]},`+
		`{"client":"codex","mode":"`+mode+`","files":[]}]}`)
	unattended, ci := pickOne(r, "", "1"), pickOne(r, "", "true")
	env := func(name string) string {
		switch name {
		case "SECRUNA_UNATTENDED":
			return unattended
		case "CI":
			return ci
		case "SECRUNA_HOME":
			return h.home
		}
		return ""
	}
	ids := 0
	inputs := pipelineInputs{
		env: env, version: "0.0.0-test",
		now:   func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
		newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	known := &failures{}
	inputs.failures = known
	inv := Invocation{Client: p.client, Event: p.event, Home: h.home}
	got := runPipeline(t.Context(), inv, bytes.NewReader(inRepo(t, p.raw, repo)), inputs)
	kind := got.kind
	if kind != "" {
		got = known.render(kind)
	}
	records := h.records()
	responseProblems := observeProblems(p.client, p.event, got)
	run := observeRun{problems: append(responseProblems, recordProblems(records)...), blocking: len(responseProblems) > 0, kind: kind}
	for _, rec := range records {
		run.decided = run.decided || bytes.Contains(rec, []byte(`"type":"guard.decision"`))
	}
	return run
}

// observeRepo is a repository for the payloads' working directory.
func observeRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	(&hookIOHome{t: t}).write(repo, ".git/config", "[remote \"origin\"]\nurl = https://example.com/acme/repo.git\n")
	return repo
}

// TestObserveProperty is guard-runtime §22 row 2 (FR-3.9): random policies in mode observe
// times the whole payload corpus of all three clients never give a blocking or prompting
// answer, every record written validates, and every decision names its rule (NFR-0.11). Every
// run covers the whole corpus: with fewer checks than payloads, check i runs payloads i, i+n,
// i+2n, ... under its one policy; with more, check i runs payload i modulo the corpus. Every
// usable payload must reach a decision record.
func TestObserveProperty(t *testing.T) {
	corpus := loadPayloadCorpus(t)
	repo := observeRepo(t)
	n := checks(t)
	decided, covered := map[string]int{}, map[string]bool{}
	for i := range n {
		r := rand.New(rand.NewPCG(uint64(i), 0x0b5e)) //nolint:gosec // G404: deterministic test generator, not a secret
		policy := randomPolicy(r, "observe")
		for j := i % len(corpus); j < len(corpus); j += n {
			p := corpus[j]
			run := runObserveCase(t, p, policy, "observe", repo, r)
			for _, problem := range append(run.problems, run.undecided()...) {
				t.Errorf("check %d, payload %s: %s\npolicy:\n%s", i, p.name, problem, policy)
			}
			if run.decided {
				decided[p.client+"/"+p.event]++
			}
			covered[p.name] = true
		}
	}
	t.Logf("%d checks over %d payloads; decisions by event: %v", n, len(corpus), decided)
	if len(covered) != len(corpus) {
		t.Errorf("%d of %d payloads covered", len(covered), len(corpus))
	}
}

// TestObservePropertyCorpusNegativeControl is the test of the test:
// the same generator in mode enforce gives answers that block or prompt, and the property
// catches them; a blocking answer in observe would therefore fail TestObserveProperty.
func TestObservePropertyCorpusNegativeControl(t *testing.T) {
	corpus := loadPayloadCorpus(t)
	repo := observeRepo(t)
	caught := map[string]int{}
	for i := range 40 {
		r := rand.New(rand.NewPCG(uint64(i), 0x0b5e)) //nolint:gosec // G404: deterministic test generator, not a secret
		p := corpus[(i*5)%len(corpus)]                // every fifth payload: all three clients
		if runObserveCase(t, p, randomPolicy(r, "enforce"), "enforce", repo, r).blocking {
			caught[p.client]++
		}
	}
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		if caught[client] == 0 {
			t.Errorf("%s: no enforce answer was caught; the property cannot fail for this client", client)
		}
	}
	for _, a := range []answer{
		{stdout: `{"hookSpecificOutput":{"permissionDecision":"deny"}}` + "\n"},
		{stderr: failClosedText + "\n", code: exitFailClosed},
	} {
		if len(observeProblems("codex", "PreToolUse", a)) == 0 {
			t.Errorf("blocking answer %+v not caught", a)
		}
	}
	if len(observeProblems("cursor", "preToolUse", answer{stdout: `{"permission":"ask"}` + "\n"})) == 0 {
		t.Error("a Cursor ask was not caught")
	}
	if len(observeProblems("cursor", "beforeReadFile", answer{stdout: `{"permission":"allow"}` + "\n"})) != 0 {
		t.Error("a Cursor allow was reported")
	}
	// A usable payload without a decision record (a log that records nothing, or a policy that
	// fails to compile and answers by the failure rule) fails; an unreadable payload may not decide.
	for _, run := range []observeRun{{}, {kind: FailurePolicyInvalid}, {kind: FailureEvaluatorPanic}} {
		if len(run.undecided()) == 0 {
			t.Errorf("a run without a decision record passed: %+v", run)
		}
	}
	if len((observeRun{kind: FailureInputInvalid}).undecided()) != 0 || len((observeRun{decided: true}).undecided()) != 0 {
		t.Error("an unreadable payload or a decided run was reported")
	}
	// The generator writes only policies that compile: a broken one would answer every check
	// by the failure rule instead of an observe decision.
	for i := range 200 {
		r := rand.New(rand.NewPCG(uint64(i), 0x0b5e)) //nolint:gosec // G404: deterministic test generator, not a secret
		doc := randomPolicy(r, "observe")
		d, err := policy.Parse([]byte(doc), policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
		if err != nil {
			t.Fatalf("generated policy %d does not parse: %v\n%s", i, err, doc)
		}
		for _, diag := range policy.Check(policy.Merge([]policy.Source{{Doc: d}}, policy.MergeOptions{}), policy.ValidateOptions{Today: "2026-11-26"}) {
			if strings.HasPrefix(diag.Code, "POL-E") {
				t.Fatalf("generated policy %d is invalid: %s %s\n%s", i, diag.Code, diag.Message, doc)
			}
		}
	}
}
