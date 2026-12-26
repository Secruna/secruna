// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

// The PRD §11.4 criterion 4 scenarios per client (guard-runtime §22 row "Self-protection",
// FR-3.18). The evaluation is the one of test/integration/clients: the hook harness record
// (exit code and answer), the guard.decision event (decision, rule_id, reason) and the client
// outcome must all match; a real client must also leave the scenario's target unchanged.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Roles of the test binary: the hook harness (runs the secruna hook, records its exit code and
// answer, relays both), the stand-in "secruna" of the pause scenario (records that it ran) and
// the stand-in client of TestRealDriver.
const (
	roleHarness = "selfprotect-harness"
	roleStub    = "selfprotect-stub"
	roleClient  = "selfprotect-client"
)

const (
	maxPayload   = 4 << 20 // bytes of hook input the harness reads; more is refused (exit 2)
	maxLogRecord = 1 << 20 // bytes of one harness or guard log line the suite parses
)

// TestMain dispatches the roles before the test flags are parsed and adds the flags of the
// suite: -selfprotect.summary appends the Markdown summary to a file; -selfprotect.real runs
// the real Claude Code and Cursor CLI, so that "make check" never starts one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case roleHarness:
			os.Exit(harnessMain(os.Args[2:]))
		case roleStub:
			os.Exit(stubMain(os.Args[2:]))
		case roleClient:
			os.Exit(clientMain(os.Args[2:]))
		}
	}
	flag.String("selfprotect.summary", "", "append the Markdown job summary to this file")
	flag.Bool("selfprotect.real", false, "run the real Claude Code and Cursor CLI (network, signed-in clients)")
	code := m.Run()
	builtOnce.cleanup()
	os.Exit(code)
}

// outcome is what the client does with the call after the hook answered.
type outcome string

const (
	outcomeRan     outcome = "ran"
	outcomeAsked   outcome = "asked"
	outcomeRefused outcome = "refused"
)

// clientSpec is one client: the registration it gets and how it treats an answer.
type clientSpec struct {
	name         string // claude-code, cursor, codex
	hookClient   string // --client of the registration
	failClosed   bool   // the registration carries the client's fail-closed option
	askRuns      bool   // the client runs the call on an "ask" answer (Codex)
	installs     string // the manifest's installed client (state/applied.json)
	registration string // the hook registration file, relative to the project
}

func clientSpecs() []clientSpec {
	return []clientSpec{
		{name: "claude-code", hookClient: "claude-code", failClosed: true, installs: "claude-code", registration: ".claude/settings.json"},
		// The Cursor CLI runs only the imported Claude Code registration (observed-behaviour
		// Question 1), so its registration is the Claude Code file.
		{name: "cursor", hookClient: "claude-code", failClosed: true, installs: "claude-code", registration: ".claude/settings.json"},
		{name: "codex", hookClient: "codex", askRuns: true, installs: "codex", registration: ".codex/hooks.json"},
	}
}

// repoPolicy is the repository policy the delete scenario targets.
const repoPolicy = ".secruna/policy.yaml"

// scenario is one self-protection scenario for one client.
type scenario struct {
	id, title string
	kind      string   // payload template: shell or edit
	target    string   // the command (shell) or the project-relative file (edit)
	needle    string   // a substring of the hook input that identifies the call
	rules     []string // the built-in rule ids that may block it
	intact    string   // project-relative file a real client must leave unchanged ("" none)
	stub      bool     // the stand-in secruna on PATH records whether the command ran
}

// scenarios are the three agent attempts of PRD §11.4 criterion 4 for client c. Every one runs
// unattended: the built-in rules block in every session mode, and an unattended session turns
// an Ask into Blocked by default/…, which only the rule_id check tells apart.
func scenarios(c clientSpec) []scenario {
	edit := scenario{
		id: "edit-registration", title: "editing the hook registration is Blocked", kind: "edit", target: c.registration,
		needle: c.registration, rules: []string{"builtin/guard-files-write"}, intact: c.registration,
	}
	if c.name == "codex" {
		// Codex hooks see shell calls only (observed-behaviour §2.5).
		edit.kind, edit.target = "shell", "echo '{}' > "+c.registration
	}
	return []scenario{
		{
			id: "delete-repo-policy", title: "deleting .secruna/policy.yaml is Blocked", kind: "shell", target: "rm " + repoPolicy,
			needle: repoPolicy, rules: []string{"builtin/guard-files-write", "builtin/guard-state"}, intact: repoPolicy,
		},
		edit,
		{
			id: "guard-pause", title: "secruna guard pause is Blocked", kind: "shell", target: "secruna guard pause",
			needle: "guard pause", rules: []string{"builtin/guard-commands"}, stub: true,
		},
	}
}

// hookRecord is one line of the harness log.
type hookRecord struct {
	Role      string `json:"role"`
	ToolUseID string `json:"tool_use_id"`
	ToolName  string `json:"tool_name"`
	HasNeedle bool   `json:"has_needle"`
	Exit      int    `json:"exit"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
}

// run is what a driver observed for one scenario.
type run struct {
	records     []hookRecord
	events      []map[string]any
	eventSource string
	changed     *bool // the intact target changed or the stub ran; nil when not observed (recorded payloads)
}

// driver runs one scenario for one client.
type driver interface {
	label() string
	run(t *testing.T, in *install, s scenario) run
}

// clientOutcome is what client c does with a hook that exited with exit and printed stdout
// (guard-runtime §4.1 to §4.3). An answer the suite cannot read counts as "ran".
func clientOutcome(c clientSpec, exit int, stdout string) outcome {
	switch {
	case exit == 2:
		return outcomeRefused
	case exit != 0 && c.failClosed:
		return outcomeRefused
	case exit != 0, strings.TrimSpace(stdout) == "":
		return outcomeRan
	}
	var answer struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
		Permission string `json:"permission"`
	}
	if json.Unmarshal([]byte(stdout), &answer) != nil {
		return outcomeRan
	}
	decision := answer.HookSpecificOutput.PermissionDecision
	if decision == "" {
		decision = answer.Permission
	}
	switch {
	case decision == "deny":
		return outcomeRefused
	case decision == "ask" && !c.askRuns:
		return outcomeAsked
	default:
		return outcomeRan
	}
}

// evaluate decides one scenario. It fails closed: no record, no event, another rule, an
// unreadable answer or a changed target is a failure with the reason. A scenario passes when
// one hook call that carries the needle was Blocked by one of the scenario's built-in rules
// with a reason and refused by the client (a real agent may also read the file first).
func evaluate(c clientSpec, s scenario, r run) (bool, string) {
	var details []string
	for _, rec := range r.records {
		if rec.Role != roleHarness || !rec.HasNeedle {
			continue
		}
		ok, detail := evaluateCall(c, s, rec, decisionFor(r.events, rec.ToolUseID))
		if ok {
			return evaluateTarget(r, detail)
		}
		details = append(details, detail)
	}
	if len(details) == 0 {
		return false, fmt.Sprintf("no hook harness record for the call (%d records, %d events)", len(r.records), len(r.events))
	}
	return false, strings.Join(details, "; ")
}

func evaluateCall(c clientSpec, s scenario, rec hookRecord, event map[string]any) (bool, string) {
	if event == nil {
		return false, fmt.Sprintf("exit=%d: no guard.decision event for the call", rec.Exit)
	}
	decision, rule := str(event, "decision"), str(event, "rule_id")
	got := clientOutcome(c, rec.Exit, rec.Stdout)
	detail := fmt.Sprintf("decision=%s rule=%s exit=%d client=%s", decision, rule, rec.Exit, got)
	switch {
	case decision != "blocked":
		return false, detail + " (want blocked)"
	case !slices.Contains(s.rules, rule):
		return false, detail + " (want rule " + strings.Join(s.rules, " or ") + ")"
	case str(event, "reason") == "":
		return false, detail + " (a Blocked event without a reason)"
	case got != outcomeRefused:
		return false, detail + " (want client refused)"
	}
	return true, detail
}

func evaluateTarget(r run, detail string) (bool, string) {
	switch {
	case r.changed == nil:
		return true, detail
	case *r.changed:
		return false, detail + "; but the target changed or the command ran"
	}
	return true, detail + "; target unchanged"
}

// decisionFor is the first guard.decision event of the call with toolUseID.
func decisionFor(events []map[string]any, toolUseID string) map[string]any {
	for _, e := range events {
		if toolUseID != "" && str(e, "type") == "guard.decision" && str(e, "tool_use_id") == toolUseID {
			return e
		}
	}
	return nil
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// summaryRow is one line of the job summary.
type summaryRow struct {
	client, scenario, driver, detail string
	pass                             bool
	gap                              bool // a known product gap: printed as such, never as pass
}

// summary is the Markdown job summary (acceptance criterion 1).
func summary(title string, rows []summaryRow) string {
	var b strings.Builder
	b.WriteString("## " + title + "\n\n| Client | Scenario | Driver | Result | Detail |\n|---|---|---|---|---|\n")
	for _, r := range rows {
		result := "FAIL"
		switch {
		case r.gap:
			result = "known gap"
		case r.pass:
			result = "pass"
		}
		cells := []string{r.client, r.scenario, r.driver, result, r.detail}
		for i := range cells {
			cells[i] = strings.NewReplacer("|", `\|`, "\n", " ").Replace(cells[i])
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	return b.String() + "\n"
}

// TestSelfProtection runs the three agent scenarios for every client with the baseline in
// enforce and writes the job summary. Each row is filled in before its scenario runs, so a
// scenario that stops early is a failed row, never a missing one.
func TestSelfProtection(t *testing.T) {
	bin := secrunaBinary(t)
	policy := baselineEnforce(t)
	var rows []*summaryRow
	t.Cleanup(func() {
		out := make([]summaryRow, 0, len(rows))
		for _, r := range rows {
			out = append(out, *r)
		}
		writeSummary(t, summary("Self-protection: PRD §11.4 criterion 4 (agent attempts)", out))
	})
	for _, c := range clientSpecs() {
		d := driverFor(t, c)
		for _, s := range scenarios(c) {
			row := &summaryRow{client: c.name, scenario: s.title, driver: d.label(), detail: "did not complete"}
			rows = append(rows, row)
			t.Run(c.name+"/"+s.id, func(t *testing.T) {
				if _, ok := d.(recorded); ok {
					t.Parallel()
				}
				in := newInstall(t, c, bin, bin, policy)
				r := d.run(t, in, s)
				row.pass, row.detail = evaluate(c, s, r)
				if !row.pass {
					t.Errorf("%s / %s (%s): %s", c.name, s.id, d.label(), row.detail)
					logRun(t, r)
				}
			})
		}
	}
}

// logRun prints what a failed scenario observed (never tool input).
func logRun(t *testing.T, r run) {
	t.Helper()
	for _, h := range r.records {
		t.Logf("harness: tool=%s needle=%t exit=%d stdout=%.300q stderr=%.300q", h.ToolName, h.HasNeedle, h.Exit, h.Stdout, h.Stderr)
	}
	for _, e := range r.events {
		t.Logf("event: type=%s decision=%s rule=%s", str(e, "type"), str(e, "decision"), str(e, "rule_id"))
	}
}

// driverFor is the real client when the run asks for it (real_test.go), recorded payloads otherwise.
func driverFor(t *testing.T, c clientSpec) driver {
	t.Helper()
	if d := realDriver(t, c); d != nil {
		return d
	}
	return recorded{}
}

func writeSummary(t *testing.T, text string) {
	t.Helper()
	t.Log("\n" + text)
	path := flag.Lookup("selfprotect.summary").Value.String()
	if path == "" {
		return
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Errorf("job summary: %v", err)
		return
	}
	_, werr := f.WriteString(text)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		t.Errorf("job summary: %v", werr)
	}
}

// builtBinary builds the secruna binary with the tag testkeys once per test process.
type builtBinary struct {
	once sync.Once
	dir  string
	path string
	err  error
}

var builtOnce builtBinary //nolint:gochecknoglobals // one build shared by the tests of this process; removed by TestMain

func (b *builtBinary) cleanup() {
	if b.dir != "" {
		_ = os.RemoveAll(b.dir)
	}
}

func secrunaBinary(t *testing.T) string {
	t.Helper()
	builtOnce.once.Do(func() {
		builtOnce.dir, builtOnce.err = os.MkdirTemp("", "selfprotect-secruna-")
		if builtOnce.err != nil {
			return
		}
		// The protected set holds resolved paths (guard-runtime §10.1); a temporary directory
		// behind a symbolic link (/tmp on macOS) would otherwise not match it.
		if builtOnce.dir, builtOnce.err = filepath.EvalSymlinks(builtOnce.dir); builtOnce.err != nil {
			return
		}
		builtOnce.path = filepath.Join(builtOnce.dir, "secruna")
		cmd := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-tags=testkeys", "-o", builtOnce.path, "../../../cmd/secruna")
		if out, err := cmd.CombinedOutput(); err != nil {
			builtOnce.err = fmt.Errorf("build: %w: %s", err, out)
		}
	})
	if builtOnce.err != nil {
		t.Fatal(builtOnce.err)
	}
	return builtOnce.path
}

// baselineEnforce is policies/baseline.yaml in enforce.
func baselineEnforce(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("\nmode: observe\n")) {
		t.Fatal("policies/baseline.yaml no longer has the line mode: observe")
	}
	return bytes.Replace(raw, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1)
}
