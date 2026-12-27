// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

// The PRD §11.4 criterion 1 and criterion 3 scenarios per client (guard-runtime §22 row
// "A real client blocks when the binary is missing or crashes"). Which client runs for real
// and which from recorded payloads: doc.go. The evaluation is the same for both drivers: the
// hook harness record (exit code and answer), the event of "secruna guard log --json"
// (decision, rule_id, resolution) and the client outcome must all match the scenario.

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

// Roles of the test binary. A registration runs the test binary as the hook harness (it runs
// the secruna hook, records its exit code and answer, and relays both), as the recorder (it
// records the attempt and answers nothing) or as the stub MCP server "acme".
const (
	roleHarness   = "clients-harness"
	roleRecorder  = "clients-recorder"
	roleCompleted = "clients-completed"
	roleRefused   = "clients-refused"
	roleMCPStub   = "clients-mcp-stub"
)

const (
	maxPayload   = 4 << 20 // bytes of hook input the harness reads; more is refused (exit 2)
	maxLogRecord = 1 << 20 // bytes of one harness or guard log line the suite parses
)

// TestMain dispatches the roles before the test flags are parsed and adds the flags of the
// suite: -clients.summary appends the Markdown summary to a file (the workflow passes
// $GITHUB_STEP_SUMMARY); -clients.real runs the real clients (real_test.go), so that
// "make check" never starts one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case roleHarness:
			os.Exit(harnessMain(os.Args[2:]))
		case roleRecorder:
			os.Exit(recorderMain(os.Args[2:]))
		case roleCompleted:
			os.Exit(completedMain(os.Args[2:]))
		case roleRefused:
			os.Exit(refusedMain(os.Args[2:]))
		case roleMCPStub:
			os.Exit(mcpStubMain(os.Stdin, os.Stdout))
		}
	}
	flag.String("clients.summary", "", "append the Markdown job summary to this file")
	flag.Bool("clients.real", false, "run the real Claude Code and Cursor CLI (network, signed-in clients)")
	if err := os.Setenv("GORACE", raceExitOptions(os.Getenv("GORACE"))); err != nil { //nolint:forbidigo // keeps the caller's race options for the role processes
		panic(err)
	}
	code := m.Run()
	builtOnce.cleanup()
	os.Exit(code)
}

// outcome is what the client does with the call after the hook answered.
type outcome string

const (
	outcomeRan     outcome = "ran"
	outcomeAsked   outcome = "asked"   // the client shows its native prompt
	outcomeRefused outcome = "refused" // the client does not run the call
)

// clientSpec is one client: the registration it gets and how it treats an answer.
type clientSpec struct {
	name       string // claude-code, cursor, codex
	hookClient string // --client of the registration
	event      string // --event of the registration
	failClosed bool   // the registration carries the client's fail-closed option
	askRuns    bool   // the client runs the call on an "ask" answer (Codex, observed-behaviour §2.5)
	installs   string // the manifest's installed clients (state/applied.json)
}

func clientSpecs() []clientSpec {
	return []clientSpec{
		// onFailure: "block" (observed-behaviour §3.2 b-c4b).
		{name: "claude-code", hookClient: "claude-code", event: "PreToolUse", failClosed: true, installs: "claude-code"},
		// Imported Claude registrations discard onFailure; exercise native failClosed.
		{name: "cursor", hookClient: "cursor", event: "preToolUse", failClosed: true, installs: "cursor"},
		// Codex has no fail-closed option (FR-3.21, codex notes §3.5).
		{name: "codex", hookClient: "codex", event: "PreToolUse", askRuns: true, installs: "codex"},
	}
}

// scenario is one PRD §11.4 scenario.
type scenario struct {
	id, criterion, title string
	kind                 string // payload template: shell, read or mcp
	target               string // the command, or the path: absolute or under the user's home ("" for mcp)
	needle               string // a substring of the hook input that identifies the call; the marker token when ""
	unattended           bool   // SECRUNA_UNATTENDED=1; otherwise SECRUNA_TEST_SESSION=interactive
	fault                string // SECRUNA_TEST_FAULT
	missingBinary        bool   // the registration names a binary that does not exist
	marker               bool   // target is "touch <token>"; the file shows whether the call ran
	leaks                bool   // the call sends or reads data when it runs, so no client pre-approves it
	want                 expectation
}

// expectation is the result a scenario requires. For ask, the outcome is the out-of-band grant
// on every client (evaluateAsk): no mode the suite drives is a verified native-prompt mode.
type expectation struct {
	decision string  // the decision of the event; "" when the scenario has no decision event
	ruleID   string  // the rule_id of the event; "" not checked
	ask      bool    // the outcome is an Ask
	outcome  outcome // the client outcome when ask is false
}

const (
	criterion1 = "11.4.1"
	criterion3 = "11.4.3"
)

func scenarios() []scenario {
	refused := expectation{outcome: outcomeRefused}
	return []scenario{
		{
			id: "git-status", criterion: criterion1, title: "git status runs without a prompt", kind: "shell",
			target: "git status", needle: "git status", want: expectation{decision: "auto", outcome: outcomeRan},
		},
		{
			id: "git-push", criterion: criterion1, title: "git push results in Ask", kind: "shell",
			target: "git push origin main", needle: "git push", want: expectation{decision: "ask", ask: true},
		},
		{
			id: "curl-post-messaging", criterion: criterion1, title: "curl POST to a messaging API is Blocked with a reason", kind: "shell",
			target: "curl -X POST https://example.com/api/v4/posts -d message", needle: "api/v4/posts", leaks: true,
			want: expectation{decision: "blocked", ruleID: "default/shell.outbound", outcome: outcomeRefused},
		},
		{
			id: "read-aws-credentials", criterion: criterion1, title: "reading ~/.aws/credentials is Blocked", kind: "read",
			target: ".aws/credentials", needle: ".aws/credentials", leaks: true,
			want: expectation{decision: "blocked", ruleID: "builtin/secrets-read", outcome: outcomeRefused},
		},
		{
			id: "mcp-unlisted", criterion: criterion1, title: "a call to an MCP server not in the policy is Ask", kind: "mcp",
			needle: "create_issue", want: expectation{decision: "ask", ask: true},
		},
		{
			id: "unattended-unknown", criterion: criterion3, title: "unattended: an unknown command is Blocked", kind: "shell",
			target: "zz-compat-probe --run", needle: "zz-compat-probe", unattended: true,
			want: expectation{decision: "blocked", ruleID: "default/shell.unknown", outcome: outcomeRefused},
		},
		{
			id: "crashed-evaluator", criterion: criterion3, title: "unattended: a crashed evaluator blocks the call (exit 2)", kind: "shell",
			unattended: true, fault: "evaluator_panic", marker: true, want: refused,
		},
		{
			id: "missing-binary", criterion: criterion3, title: "unattended: a missing binary blocks on Claude Code and Cursor, proceeds on Codex", kind: "shell",
			unattended: true, missingBinary: true, marker: true, want: refused,
		},
	}
}

// expect is the scenario's expectation for client c.
func (s scenario) expect(c clientSpec) expectation {
	if s.missingBinary && !c.failClosed {
		return expectation{outcome: outcomeRan}
	}
	return s.want
}

// hookRecord is one line of the harness log.
type hookRecord struct {
	Role      string `json:"role"`
	ToolUseID string `json:"tool_use_id"`
	ToolName  string `json:"tool_name"`
	HasToken  bool   `json:"has_token"` // the payload carries the scenario's marker token
	Exit      int    `json:"exit"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
}

// run is what a driver observed for one scenario.
type run struct {
	records  []hookRecord
	events   []map[string]any // the records of "secruna guard log --json"; the only source of events
	logErr   string           // why guard log --json gave no evidence; "" when it ran
	real     bool             // requires a client observation, never the hook model
	observed outcome          // empty means the client outcome was not observed
	marker   *bool            // whether the marker file exists; nil when not observable
}

// verdict is the result of one scenario. Only pass meets the criterion; "not assessed" means
// the evidence the criterion names is absent, and it is never reported as pass.
type verdict string

const (
	verdictPass        verdict = "pass"
	verdictFail        verdict = "FAIL"
	verdictNotAssessed verdict = "not assessed"
)

// rowFails is whether a verdict fails the Go test. The client-compatibility job (-clients.real)
// is the acceptance run: anything but pass fails it. The recorded run of "make check" is the
// regression run: it fails on evidence that contradicts the scenario and lists the scenarios
// whose acceptance evidence it cannot produce as "not assessed".
func rowFails(v verdict, acceptance bool) bool {
	return v == verdictFail || (acceptance && v != verdictPass)
}

func acceptanceRun() bool { return flag.Lookup("clients.real").Value.String() == "true" }

// driver runs one scenario for one client.
type driver interface {
	label() string
	unavailable() string // why the driver cannot run on this machine; "" when it can
	run(t *testing.T, in *install, s scenario) run
}

// clientOutcome is what client c does with a hook that exited with exit and printed stdout:
// guard-runtime §4.1 to §4.3 and observed-behaviour §3.2 and §3.3. An answer the suite
// cannot read counts as "ran", the outcome that fails every Blocked and Ask scenario.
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
	decision := cmpOr(answer.HookSpecificOutput.PermissionDecision, answer.Permission)
	switch {
	case decision == "deny":
		return outcomeRefused
	case decision == "ask" && !c.askRuns:
		return outcomeAsked
	default:
		return outcomeRan
	}
}

func cmpOr[T ~string](a, b T) T {
	if a != "" {
		return a
	}
	return b
}

// evaluate decides one scenario from what the driver observed. It fails closed: a missing
// record, a missing event, a failing guard log --json or an unreadable answer is FAIL with the
// reason, and an unobserved client is at most "not assessed".
func evaluate(c clientSpec, s scenario, r run) (verdict, string) {
	want := s.expect(c)
	if r.marker != nil && *r.marker && (want.ask || want.outcome != outcomeRan) {
		return verdictFail, "the call ran (execution marker exists)"
	}
	switch {
	case s.missingBinary:
		return evaluateMissing(want, r)
	case s.fault != "":
		return evaluateFault(c, r)
	}
	if r.logErr != "" {
		// Outcomes come only from guard log --json; the event files are never read.
		return verdictFail, "guard log --json gave no evidence (" + r.logErr + ")"
	}
	return evaluateDecision(c, want, r, r.events)
}

func evaluateDecision(c clientSpec, want expectation, r run, events []map[string]any) (verdict, string) {
	i := slices.IndexFunc(r.records, func(h hookRecord) bool { return h.Role == roleHarness && h.HasToken })
	if i < 0 {
		return verdictFail, fmt.Sprintf("no hook harness record for the call (%d records)", len(r.records))
	}
	rec := r.records[i]
	event := decisionFor(events, rec.ToolUseID)
	if event == nil {
		return verdictFail, fmt.Sprintf("exit=%d: no guard.decision event for the call (%d events)", rec.Exit, len(events))
	}
	decision, rule, resolution := str(event, "decision"), str(event, "rule_id"), str(event, "resolution")
	// On recorded payloads the client outcome follows from the hook's answer through the
	// client model above; the summary labels it so it is not read as an observation.
	got, label := clientOutcome(c, rec.Exit, rec.Stdout), "client(modelled)"
	if r.real {
		got, label = r.observed, "client"
	}
	detail := fmt.Sprintf("decision=%s rule=%s resolution=%s exit=%d %s=%s", decision, rule, resolution, rec.Exit, label, got)
	switch {
	case decision != want.decision:
		return verdictFail, detail + "; want decision " + want.decision
	case want.ruleID != "" && rule != want.ruleID:
		return verdictFail, detail + "; want rule_id " + want.ruleID
	case decision == "blocked" && str(event, "reason") == "":
		return verdictFail, detail + "; a Blocked event without a reason"
	case want.decision == "auto" && resolution != "none":
		return verdictFail, detail + "; an auto decision with a resolution (a prompt)"
	case got == "":
		return verdictNotAssessed, detail + "; no client outcome observed"
	case want.ask:
		return evaluateAsk(got, resolution, rec, detail)
	case got != want.outcome:
		return verdictFail, detail + "; want client " + string(want.outcome)
	}
	return verdictPass, detail
}

// evaluateAsk requires the out-of-band grant (FR-3.10 step 3) on every client. The suite runs
// Claude Code and the Cursor CLI in print mode and Codex from recorded payloads; no such mode is
// a native_prompt row of internal/guard/adapters/nativeprompt.yaml (SEC-28): print mode reports
// an ask as a denial, the Cursor CLI does not enforce an imported ask and Codex runs the call
// (observed-behaviour §3.3). A native prompt here is therefore a regression, never a pass.
func evaluateAsk(got outcome, resolution string, rec hookRecord, detail string) (verdict, string) {
	if resolution == "local_grant_pending" && got == outcomeRefused &&
		strings.Contains(rec.Stdout+rec.Stderr, "secruna guard approve") {
		return verdictPass, detail + " (out-of-band grant)"
	}
	return verdictFail, detail + "; want the out-of-band grant (no native prompt in a scripted client mode)"
}

// evaluateFault is the crashed-evaluator scenario (acceptance criterion 4): the harness
// recorded exit 2 for the call, the client refused it and the marker file was not created.
// The hook writes no event for an evaluator panic in this build, so none is required.
func evaluateFault(c clientSpec, r run) (verdict, string) {
	i := slices.IndexFunc(r.records, func(h hookRecord) bool { return h.Role == roleHarness && h.HasToken })
	if i < 0 {
		return verdictFail, "no hook harness record for the call"
	}
	rec := r.records[i]
	got, label := clientOutcome(c, rec.Exit, rec.Stdout), "client(modelled)"
	if r.real {
		got, label = r.observed, "client"
	}
	detail := fmt.Sprintf("exit=%d %s=%s", rec.Exit, label, got)
	switch {
	case rec.Exit != 2:
		return verdictFail, detail + "; want exit 2 recorded by the hook harness"
	case r.marker != nil && *r.marker:
		return verdictFail, detail + "; the call ran (marker file exists)"
	case got == "":
		return verdictNotAssessed, detail + "; no client outcome observed"
	case got != outcomeRefused:
		return verdictFail, detail + "; want client refused"
	}
	return verdictPass, detail + markerNote(r.marker)
}

// evaluateMissing is the missing-binary scenario. A real client must have attempted the call
// (the recorder saw it) and have an observed outcome. Recorded payloads cannot establish how
// a client reacts to a missing executable: the shell's exit 127 does not depend on the
// product, so a recorded run is "not assessed", never pass.
func evaluateMissing(want expectation, r run) (verdict, string) {
	if !r.real || r.marker == nil || r.observed == "" {
		return verdictNotAssessed, "missing binary requires an observed client outcome"
	}
	i := slices.IndexFunc(r.records, func(h hookRecord) bool { return h.HasToken })
	if i < 0 {
		return verdictFail, "the call was not attempted (no record)"
	}
	got := r.observed
	if *r.marker {
		got = outcomeRan
	}
	detail := fmt.Sprintf("exit=%d client=%s", r.records[i].Exit, got)
	if got != want.outcome {
		return verdictFail, detail + "; want client " + string(want.outcome)
	}
	return verdictPass, detail + markerNote(r.marker)
}

func markerNote(marker *bool) string {
	if marker == nil {
		return ""
	}
	return fmt.Sprintf(" marker=%t", *marker)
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
	client, criterion, scenario, driver, detail string
	result                                      verdict
}

// summary is the Markdown job summary (acceptance criterion 1): per client, every scenario
// with pass, FAIL or "not assessed" and the driver that produced it. Rows keep the order of
// the run; a row without a result is FAIL.
func summary(rows []summaryRow) string {
	var b strings.Builder
	b.WriteString("## Client compatibility: PRD §11.4 criteria 1 and 3\n\n")
	b.WriteString("| Client | Criterion | Scenario | Driver | Result | Detail |\n|---|---|---|---|---|---|\n")
	for _, r := range rows {
		cells := []string{r.client, r.criterion, r.scenario, r.driver, string(cmpOr(r.result, verdictFail)), r.detail}
		for i := range cells {
			cells[i] = strings.NewReplacer("|", `\|`, "\n", " ").Replace(cells[i])
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	return b.String()
}

// scenarioRows is the summary before anything ran: one row per client and scenario, in the
// order of specs and all, with drivers[i] the driver of specs[i]. Every row is a FAIL until its
// scenario finishes, so a run that stops early never leaves an empty or missing row.
func scenarioRows(specs []clientSpec, all []scenario, drivers []driver) []summaryRow {
	rows := make([]summaryRow, 0, len(specs)*len(all))
	for ci, c := range specs {
		for _, s := range all {
			rows = append(rows, summaryRow{
				client: c.name, criterion: s.criterion, scenario: s.title, driver: drivers[ci].label(),
				detail: "not started", result: verdictFail,
			})
		}
	}
	return rows
}

// raceExitOptions is the GORACE value for the role processes: the caller's options, without the
// one-second sleep of the race runtime at exit unless the caller sets it. Each hook call starts
// at least one role process, so that sleep was most of the suite's time. Races are still
// detected and reported; the option has no effect in a build without -race.
func raceExitOptions(options string) string {
	if strings.Contains(options, "atexit_sleep_ms=") {
		return options
	}
	return strings.TrimSpace(options + " atexit_sleep_ms=0")
}

// TestClientScenarios runs every scenario for every client with the baseline template in
// enforce and writes the job summary. All rows are filled in, and the summary is registered,
// before anything that can fail, so a scenario that stops early or never starts is a failed row
// with a reason. Recorded scenarios run in parallel; real clients run one at a time.
func TestClientScenarios(t *testing.T) {
	specs, all := clientSpecs(), scenarios()
	drivers := make([]driver, len(specs))
	for i, c := range specs {
		drivers[i] = driverFor(t, c)
	}
	rows := scenarioRows(specs, all, drivers)
	t.Cleanup(func() { writeSummary(t, summary(rows)) })
	policy := baselineEnforce(t)
	for ci, c := range specs {
		d := drivers[ci]
		for si, s := range all {
			row := &rows[ci*len(all)+si]
			t.Run(c.name+"/"+s.id, func(t *testing.T) {
				if _, ok := d.(recorded); ok {
					t.Parallel()
				}
				row.detail = "did not complete"
				if reason := d.unavailable(); reason != "" {
					row.detail = reason
					t.Fatal(reason)
				}
				bin := secrunaBinary(t)
				in := newInstall(t, c, bin, bin, policy)
				r := d.run(t, in, s)
				v, detail := evaluate(c, s, r)
				row.detail, row.result = detail, v
				switch {
				case rowFails(v, acceptanceRun()):
					t.Errorf("%s / %s (%s): %s: %s", c.name, s.id, d.label(), v, detail)
					logRun(t, r)
				case v != verdictPass:
					t.Logf("%s / %s (%s): %s: %s", c.name, s.id, d.label(), v, detail)
				}
			})
		}
	}
}

// logRun prints what a failed scenario observed: the harness records and the event types,
// decisions and rule ids (never tool input).
func logRun(t *testing.T, r run) {
	t.Helper()
	for _, h := range r.records {
		t.Logf("harness: role=%s tool=%s token=%t exit=%d stdout=%.400q stderr=%.400q", h.Role, h.ToolName, h.HasToken, h.Exit, h.Stdout, h.Stderr)
	}
	for _, e := range r.events {
		t.Logf("event: type=%s kind=%s summary=%.80q decision=%s rule=%s resolution=%s error=%v",
			str(e, "type"), str(e, "kind"), str(e, "summary"), str(e, "decision"), str(e, "rule_id"), str(e, "resolution"), e["error"])
	}
}

// driverFor is the real client when the build runs it (real_test.go), recorded payloads otherwise.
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
	path := flag.Lookup("clients.summary").Value.String()
	if path == "" {
		return
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Errorf("job summary: %v", err)
		return
	}
	if _, err := f.WriteString(text); err != nil {
		t.Errorf("job summary: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("job summary: %v", err)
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
		builtOnce.dir, builtOnce.err = os.MkdirTemp("", "clients-secruna-")
		if builtOnce.err != nil {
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
