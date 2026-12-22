// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// The policies of the hook-io run. Each file gets its own home with one user-layer policy.
const (
	hookIODefaults = "defaults:\n" +
		"  shell: { read: auto, local: auto, publish: ask, outbound: blocked, unknown: ask }\n" +
		"  file_read: { in_workspace: auto, elsewhere: ask }\n" +
		"  file_write: { in_workspace: auto, elsewhere: ask }\n" +
		"  net_fetch: ask\n" +
		"mcp:\n  unlisted: ask\n"

	ruleProtectSecrets = `{id: protect-secrets, when: {kind: file_read}, then: blocked, reason: "Credential files are off limits to agents.", ` +
		`agent_hint: "If the task needs a credential, ask the user to provide it through an environment variable."}`
	rulePublishDefault = `{id: publish-default, when: {kind: shell, class: publish}, then: ask, reason: "This command changes shared or remote state."}`
	ruleNoOutbound     = `{id: no-outbound, when: {kind: shell, class: outbound}, then: blocked, reason: "Agents do not send messages to people.", ` +
		`agent_hint: "Write the message as a draft in your reply and let the user send it."}`
	ruleTestsSkip = `{id: tests-skip-prompt, when: {kind: shell, command_exact: "pnpm test"}, then: {auto: {skip_native_prompt: true}}, reason: "Tests run without a prompt."}`
	ruleCIWrites  = `{id: ci-writes-ask, when: {kind: file_write, path_glob: ["**/.github/workflows/**"], path_not_in: guard}, then: ask, reason: "Writing CI definitions needs confirmation."}`
)

// hookIOPolicy is a user-layer policy in mode with the baseline defaults and rules.
func hookIOPolicy(mode string, rules ...string) string {
	doc := "version: 1\nname: hookio\nmode: " + mode + "\n" + hookIODefaults
	if len(rules) > 0 {
		doc += "rules:\n  - " + strings.Join(rules, "\n  - ") + "\n"
	}
	return doc
}

// The approver route needs an enrolled device and a Control. These cases still exercise the
// binary (not enrolled) and validate its records; approver_golden_test.go compares the golden
// answers in process against a fake Control.
const ownerApprover = "approver-routed outcome: compared byte for byte in process by approver_golden_test.go"

// divergence is a known difference between the binary and one golden file whose source lies
// outside the hook pipeline: the organisation layer and the native-prompt and co-firing
// rows of the capability table. No message text, built-in rule or default is pinned. It does NOT meet criterion 1: the file is logged and counted as not
// compared byte for byte, and each reason is a follow-up. The pin is exact both ways: any other
// difference fails, golden text that no longer occurs fails, and an answer that matches the
// golden file fails until the entry is removed.
type divergence struct {
	reasons []string
	pairs   []string // (golden text, binary text) pairs replaced in the golden stdout
	stdout  string   // the binary's whole stdout (d_ ids as the placeholder) where it differs throughout
}

// The known divergences, one reason each.
const (
	divOrgLayer = "policy layers: the hook loads no organisation layer (system, repository and user only), so a golden org/ rule is a user/ rule here"
	divNative   = "capability table: no native-prompt row matches this payload (guard-runtime §4.4 needs observed evidence), so Ask is refused with a decision id instead of a native prompt"
	divCofiring = "capability table: no Cursor co-firing was observed, so the Ask is not deferred to beforeShellExecution"
)

// pin builds the divergence of reasons and (golden, binary) pairs.
func pin(reasons []string, pairs ...[]string) *divergence {
	d := &divergence{reasons: reasons}
	for _, p := range pairs {
		d.pairs = append(d.pairs, p...)
	}
	return d
}

// hookIOCase is the setup and the expectation of one hook-io file.
type hookIOCase struct {
	policy  string      // the user-layer policy.yaml
	repo    string      // a repository-layer policy, trusted before the run; "" for none
	fault   string      // SECRUNA_TEST_FAULT
	env     []string    // more environment
	before  string      // a hook-io file run first in the same home (the replay of a recorded decision)
	grant   bool        // a granted local grant for this call is in the store before the run
	stdin   []string    // (old, new) pairs replaced in the payload after "~" is mapped; {home} and {repo} expand
	owner   string      // set: owned by the approvals integration, not reproducible here; the reason
	diverge *divergence // set: a pinned known difference from the golden file
}

func hookIOCases() map[string]hookIOCase {
	enforce, observe := hookIOPolicy("enforce"), hookIOPolicy("observe", ruleProtectSecrets)
	// The redacted path of the CI-definition writes is a workflow file of the repository.
	ciFile := []string{`"file_path":"{repo}"`, `"file_path":"{repo}/.github/workflows/ci.yml"`}
	// The only text pin: the org layer. The four native-prompt and co-firing files pin
	// their whole answer until real-client evidence exists.
	orgLayer := []string{"(rule org/", "(rule user/"}

	return map[string]hookIOCase{
		"claude-code-PostToolUse-log_only.json":        {policy: enforce},
		"claude-code-PostToolUseFailure-log_only.json": {policy: enforce},
		"claude-code-PreToolUse-allow_by_grant.json":   {policy: enforce, grant: true},
		"claude-code-PreToolUse-ask_native.json": {
			policy: hookIOPolicy("enforce", rulePublishDefault), diverge: &divergence{reasons: []string{divNative, divOrgLayer}, stdout: askRefusedClaude},
		},
		"claude-code-PreToolUse-deny.json": {
			policy: hookIOPolicy("enforce", ruleProtectSecrets), diverge: pin([]string{divOrgLayer}, orgLayer),
		},
		"claude-code-PreToolUse-deny_approver_denied.json": {policy: enforce, owner: ownerApprover},
		"claude-code-PreToolUse-deny_unattended.json": {
			policy: hookIOPolicy("enforce", rulePublishDefault), diverge: pin([]string{divOrgLayer}, orgLayer),
		},
		"claude-code-PreToolUse-deny_unreachable.json":       {policy: enforce, owner: ownerApprover},
		"claude-code-PreToolUse-deny_waiting.json":           {policy: enforce, owner: ownerApprover},
		"claude-code-PreToolUse-fail_closed.json":            {policy: enforce, fault: string(FailureEvaluatorPanic)},
		"claude-code-PreToolUse-fail_open.json":              {policy: observe, fault: string(FailureEvaluatorPanic)},
		"claude-code-PreToolUse-no_objection.json":           {policy: enforce},
		"claude-code-PreToolUse-observe.json":                {policy: observe},
		"claude-code-PreToolUse-pre_approve.json":            {policy: hookIOPolicy("enforce", ruleTestsSkip)},
		"claude-code-SessionStart-log_only.json":             {policy: enforce},
		"claude-code-imported-cursor-deny_grant_needed.json": {policy: enforce},
		"codex-PostToolUse-log_only.json":                    {policy: enforce},
		"codex-PreToolUse-allow_by_grant.json":               {policy: enforce, grant: true},
		"codex-PreToolUse-deny.json": {
			policy: enforce,
			stdin:  []string{"Update File: ~ enforce", "Update File: {home}/policy.yaml"},
		},
		"codex-PreToolUse-deny_grant_needed.json": {policy: enforce},
		"codex-PreToolUse-deny_waiting.json":      {policy: enforce, owner: ownerApprover},
		"codex-PreToolUse-fail_closed.json":       {policy: enforce, fault: string(FailureEvaluatorPanic)},
		"codex-PreToolUse-no_objection.json":      {policy: enforce},
		"codex-PreToolUse-unattended.json": {
			policy: hookIOPolicy("enforce", rulePublishDefault), env: []string{"CI=true"},
			diverge: pin([]string{divOrgLayer}, orgLayer),
		},
		"cursor-beforeMCPExecution-ask_native.json": {
			policy: enforce, diverge: &divergence{reasons: []string{divNative}, stdout: askRefusedCursorMCP},
		},
		"cursor-beforeReadFile-deny.json": {
			policy: enforce,
			stdin:  []string{`"file_path":"{repo}"`, `"file_path":"{repo}/.env"`},
		},
		"cursor-beforeReadFile-no_objection.json": {policy: enforce},
		"cursor-beforeShellExecution-ask_native.json": {
			policy: hookIOPolicy("enforce", rulePublishDefault), diverge: &divergence{reasons: []string{divNative, divOrgLayer}, stdout: askRefusedCursorShell},
		},
		"cursor-beforeShellExecution-deny.json": {
			policy: hookIOPolicy("enforce", ruleNoOutbound), diverge: pin([]string{divOrgLayer}, orgLayer),
		},
		"cursor-beforeShellExecution-fail_closed.json":     {policy: enforce, fault: string(FailureEvaluatorPanic)},
		"cursor-beforeShellExecution-fail_open.json":       {policy: observe, fault: string(FailureEvaluatorPanic)},
		"cursor-beforeShellExecution-no_objection.json":    {policy: enforce},
		"cursor-beforeShellExecution-replay_recorded.json": {policy: enforce, before: "cursor-preToolUse-deny_grant_needed-shell.json"},
		"cursor-postToolUse-log_only.json":                 {policy: enforce},
		"cursor-preToolUse-allow_by_grant.json":            {policy: hookIOPolicy("enforce", ruleCIWrites), grant: true, stdin: ciFile},
		"cursor-preToolUse-deferred.json": {
			policy: enforce, diverge: &divergence{reasons: []string{divCofiring}, stdout: askRefusedCursorPre},
		},
		"cursor-preToolUse-deny_grant_needed-mcp.json":   {policy: enforce},
		"cursor-preToolUse-deny_grant_needed-shell.json": {policy: enforce},
		"cursor-preToolUse-deny_grant_needed.json":       {policy: enforce, repo: hookIOPolicy("enforce", ruleCIWrites), stdin: ciFile},
		"cursor-sessionStart-log_only.json":              {policy: enforce},
	}
}

// hookIOFile is one golden file of guard-runtime §21.
type hookIOFile struct {
	Client   string          `json:"client"`
	Event    string          `json:"event"`
	Stdin    json.RawMessage `json:"stdin"`
	Expected struct {
		Stdout      string `json:"stdout"`
		Stderr      string `json:"stderr"`
		ExitCode    int    `json:"exit_code"`
		LogAppended *bool  `json:"log_appended"`
	} `json:"expected"`
}

// hookIOAnswer is what one hook process wrote and its exit code.
type hookIOAnswer struct {
	Stdout, Stderr string
	Code           int
}

func readHookIO(t *testing.T, name string) hookIOFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(hookIODir, name))
	if err != nil {
		t.Fatal(err)
	}
	var f hookIOFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

// decisionIDs are the d_ ids of a message: random by design (guard-runtime §4.4), so both
// sides of the comparison carry a placeholder instead.
var decisionIDs = regexp.MustCompile(`\bd_[0-9A-Za-z]{6}\b`)

// Inspect malformed tokens too: the placeholder pattern must not filter out
// invalid lengths or alphabet characters before ValidDecisionID sees them.
var printedDecisionIDs = regexp.MustCompile(`\bd_[0-9A-Za-z_]*`)

const decisionPlaceholder = "d_<id>"

// hookIOHome is the state directory of one file and the repository its payload runs in.
type hookIOHome struct {
	t          *testing.T
	bin        string
	home, repo string
}

func newHookIOHome(t *testing.T, bin string, c hookIOCase) *hookIOHome {
	t.Helper()
	// The repository's name has capitals, so that a trusted repository layer is looked up through
	// the case folding of pkg/action on macOS and Windows.
	h := &hookIOHome{t: t, bin: bin, home: realDir(t), repo: filepath.Join(realDir(t), "Acme-Repo")}
	if err := os.Mkdir(h.repo, 0o700); err != nil {
		t.Fatal(err)
	}
	h.write(h.home, "policy.yaml", c.policy)
	h.write(h.repo, ".git/config", "[remote \"origin\"]\nurl = https://example.com/acme/repo.git\n")
	if c.repo != "" {
		h.write(h.repo, ".secruna/policy.yaml", c.repo)
		store := state.TrustStore{
			Home: h.home, Now: func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
			Log: func(context.Context, string, string, string) error { return nil },
		}
		// The root as "secruna guard trust" stores it, in its own spelling: the hook must find it
		// although pkg/action folds the case of the root on macOS and Windows.
		if _, err := store.Trust(t.Context(), h.repo, "", []byte(c.repo), state.TrustLint{}); err != nil {
			t.Fatalf("trust the repository policy: %v", err)
		}
	}
	return h
}

// realDir is a temporary directory with its symbolic links resolved (macOS links /var to
// /private/var), so that the home and the repository are the paths the hook normalises to.
func realDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func (h *hookIOHome) write(dir, name, data string) {
	h.t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// payload maps the redacted paths of a golden payload ("~") to the test repository and applies
// the case's replacements. Commands, tool inputs and identifiers stay as they are. Paths go into
// the payload with forward slashes on both sides of a replacement: a Windows path spliced into
// encoded JSON or a POSIX command line would otherwise carry its backslashes as escapes, and
// Windows and Git Bash accept C:/... as they accept C:\... (guard-runtime §16).
func (h *hookIOHome) payload(raw json.RawMessage, pairs []string) []byte {
	h.t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		h.t.Fatal(err)
	}
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			if x == "~" {
				return filepath.ToSlash(h.repo)
			}
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k := range x {
				x[k] = walk(x[k])
			}
		}
		return v
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(walk(v)); err != nil {
		h.t.Fatal(err)
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	expand := strings.NewReplacer("{home}", filepath.ToSlash(h.home), "{repo}", filepath.ToSlash(h.repo))
	for i := 0; i+1 < len(pairs); i += 2 {
		old, repl := expand.Replace(pairs[i]), expand.Replace(pairs[i+1])
		if !strings.Contains(out, old) {
			h.t.Fatalf("payload replacement %q matches nothing", pairs[i])
		}
		out = strings.ReplaceAll(out, old, repl)
	}
	return []byte(out)
}

// run invokes the built binary once, as the client would: the client and event of the file,
// its payload on standard input, this home, and no CI or Secruna variable of the test process.
func (h *hookIOHome) run(client, event string, stdin []byte, fault string, env []string) hookIOAnswer {
	h.t.Helper()
	cmd := exec.CommandContext(h.t.Context(), h.bin, "guard", "hook", "--client", client, "--event", event, "--home", h.home)
	ciNames := []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	}
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(ciNames, name) || strings.HasPrefix(name, "SECRUNA_")
	})
	cmd.Env = append(cmd.Env, "SECRUNA_HOME="+h.home)
	if fault != "" {
		cmd.Env = append(cmd.Env, "SECRUNA_TEST_FAULT="+fault)
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		h.t.Fatal(err)
	}
	return hookIOAnswer{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

// seedGrant runs the call once with other identifiers (so that no duplicate or first-event
// record answers the real run), takes the pending decision it created, and stores it as
// granted, as "secruna guard approve" does after the terminal check (guard-runtime §12.2).
func (h *hookIOHome) seedGrant(f hookIOFile, stdin []byte) []string {
	h.t.Helper()
	seed := stdin
	for _, member := range []string{"tool_use_id", "generation_id"} {
		seed = regexp.MustCompile(`"`+member+`":"[^"]*"`).ReplaceAll(seed, []byte(`"`+member+`":"seed-1"`))
	}
	got := h.run(f.Client, f.Event, seed, "", nil)
	if got.Code != 0 || !decisionIDs.MatchString(got.Stdout) {
		h.t.Fatalf("the seeding run created no pending decision: %+v", got)
	}
	pending, err := filepath.Glob(filepath.Join(h.home, "state", "grants", "pending", "*.json"))
	if err != nil || len(pending) != 1 {
		h.t.Fatalf("pending decisions: %d (%v), want 1", len(pending), err)
	}
	raw, err := os.ReadFile(pending[0])
	if err != nil {
		h.t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		h.t.Fatal(err)
	}
	rec["grant_expires_at"] = "2999-01-01T00:00:00Z"
	granted, err := json.Marshal(rec)
	if err != nil {
		h.t.Fatal(err)
	}
	key, _ := rec["grant_key"].(string)
	h.write(h.home, filepath.Join("state", "grants", "granted", key+".json"), string(granted))
	return decisionIDs.FindAllString(got.Stdout, -1)
}

// records returns every record of the event log of the home.
func (h *hookIOHome) records() [][]byte {
	h.t.Helper()
	files, err := filepath.Glob(filepath.Join(h.home, "events", "*.jsonl"))
	if err != nil {
		h.t.Fatal(err)
	}
	var out [][]byte
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			h.t.Fatal(err)
		}
		for line := range bytes.SplitSeq(bytes.TrimSpace(raw), []byte("\n")) {
			if len(line) > 0 {
				out = append(out, line)
			}
		}
	}
	return out
}

// nonDecisionTypes returns the record types the hook writes that guard-runtime §8.3 and §8.4
// define without a deciding rule. Any other type must be a decision or an outcome, which both
// name the rule that decided the call.
func nonDecisionTypes() []string {
	return []string{"guard.error", "guard.tamper.detected", "guard.untrusted", "guard.resumed"}
}

// recordProblems validates the bytes actually written, unchanged, and requires a non-empty
// string rule_id on every guard.decision and guard.outcome (NFR-0.11). A record of a type the
// hook is not known to write fails, so a new record type cannot escape the rule-id check.
func recordProblems(records [][]byte) []string {
	var problems []string
	for i, rec := range records {
		if err := schema.Validate("event-v1", rec); err != nil {
			problems = append(problems, fmt.Sprintf("record %d does not validate against event-v1: %v", i, err))
		}
		var r struct {
			Type   string `json:"type"`
			RuleID any    `json:"rule_id"`
		}
		if err := json.Unmarshal(rec, &r); err != nil {
			problems = append(problems, fmt.Sprintf("record %d: %v", i, err))
			continue
		}
		if slices.Contains(nonDecisionTypes(), r.Type) {
			continue
		}
		if r.Type != "guard.decision" && r.Type != "guard.outcome" {
			problems = append(problems, fmt.Sprintf("record %d: unexpected type %q", i, r.Type))
			continue
		}
		if id, ok := r.RuleID.(string); !ok || strings.TrimSpace(id) == "" {
			problems = append(problems, fmt.Sprintf("record %d: %s without rule_id", i, r.Type))
		}
	}
	return problems
}

// decisionRefProblems requires that the decision_ref of every decision record is a decision
// id the binary printed, its six characters in the canonical upper case.
func decisionRefProblems(records [][]byte, printed []string) []string {
	var problems []string
	for i, rec := range records {
		var r struct {
			Ref string `json:"decision_ref"`
		}
		if json.Unmarshal(rec, &r) != nil || r.Ref == "" {
			continue
		}
		rest, ok := strings.CutPrefix(r.Ref, "d_")
		if !ok || rest != strings.ToUpper(rest) || !slices.Contains(printed, "d_"+strings.ToLower(rest)) {
			problems = append(problems, fmt.Sprintf("record %d: decision_ref %q is not a printed id of %q with upper-case characters", i, r.Ref, printed))
		}
	}
	return problems
}

// countType counts the records of type typ.
func countType(records [][]byte, typ string) int {
	n := 0
	for _, rec := range records {
		var r struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(rec, &r) == nil && r.Type == typ {
			n++
		}
	}
	return n
}

// wantRecords is how many guard.decision and guard.outcome records the run of a hook-io file
// appends: a permission event that is evaluated writes exactly one decision, a post-execution
// event one outcome, and a session start, a replay of a recorded decision and a fault of the
// evaluator in a home without an install manifest (no watchdog snapshot) write neither.
func wantRecords(name string, f hookIOFile) (decisions, outcomes int) {
	switch {
	case strings.Contains(name, "-log_only") && strings.Contains(strings.ToLower(f.Event), "posttooluse"):
		return 0, 1
	case strings.Contains(name, "-log_only"), strings.Contains(name, "-fail_closed"), strings.Contains(name, "-fail_open"),
		f.Expected.LogAppended != nil && !*f.Expected.LogAppended:
		return 0, 0
	}
	return 1, 0
}

// recordCountProblems compares the records a run appended with wantRecords, so that a hook that
// answers but logs nothing cannot pass the record check of criterion 4 vacuously.
func recordCountProblems(name string, f hookIOFile, appended [][]byte) []string {
	decisions, outcomes := wantRecords(name, f)
	var problems []string
	if got := countType(appended, "guard.decision"); got != decisions {
		problems = append(problems, fmt.Sprintf("the run appended %d guard.decision records, want %d", got, decisions))
	}
	if got := countType(appended, "guard.outcome"); got != outcomes {
		problems = append(problems, fmt.Sprintf("the run appended %d guard.outcome records, want %d", got, outcomes))
	}
	return problems
}

// decisionRefOf returns the decision_ref of one record, or "".
func decisionRefOf(rec []byte) string {
	var r struct {
		Ref string `json:"decision_ref"`
	}
	if json.Unmarshal(rec, &r) != nil {
		return ""
	}
	return r.Ref
}

// expected changes only the random decision ids in a golden answer.
func expected(f hookIOFile) hookIOAnswer {
	return hookIOAnswer{decisionIDs.ReplaceAllString(f.Expected.Stdout, decisionPlaceholder), f.Expected.Stderr, f.Expected.ExitCode}
}

// check compares a pinned file: the answer must be the golden one with exactly the pinned
// differences. An answer equal to the golden one fails, so a fixed divergence is removed.
func (d *divergence) check(want, got hookIOAnswer) []string {
	if len(compareAnswer(want, got)) == 0 {
		return []string{"the answer now matches the golden file: remove the pinned divergence"}
	}
	pinned, problems := d.expect(want)
	for _, p := range compareAnswer(pinned, got) {
		problems = append(problems, "beyond the pinned divergence: "+p)
	}
	return problems
}

// expect is the golden answer with exactly the pinned differences applied, and the pairs whose
// golden text does not occur in it.
func (d *divergence) expect(want hookIOAnswer) (hookIOAnswer, []string) {
	var problems []string
	pinned := want
	if d.stdout != "" {
		pinned.Stdout = d.stdout
	}
	for i := 0; i+1 < len(d.pairs); i += 2 {
		if !strings.Contains(pinned.Stdout, d.pairs[i]) {
			problems = append(problems, fmt.Sprintf("pinned golden text %q does not occur in the golden answer", d.pairs[i]))
		}
		pinned.Stdout = strings.ReplaceAll(pinned.Stdout, d.pairs[i], d.pairs[i+1])
	}
	return pinned, problems
}

// compareAnswer is the exact comparison of criterion 1, after the d_ placeholder. It also checks
// that every d_ id the binary printed is valid (grants.ValidDecisionID).
func compareAnswer(want, got hookIOAnswer) []string {
	problems := printedIDProblems(got)
	got.Stdout = decisionIDs.ReplaceAllString(got.Stdout, decisionPlaceholder)
	if diff := cmp.Diff(want, got); diff != "" {
		problems = append(problems, "answer differs (-golden +binary):\n"+diff)
	}
	return problems
}

func printedIDProblems(got hookIOAnswer) []string {
	var problems []string
	for _, id := range printedDecisionIDs.FindAllString(got.Stdout+"\n"+got.Stderr, -1) {
		if !grants.ValidDecisionID(id) {
			problems = append(problems, fmt.Sprintf("decision id %q is not valid", id))
		}
	}
	return problems
}

// strictness orders the answers of a client: 0 lets the call run, 1 prompts, 2 denies, 3 fails
// closed. An answer that is not of the client's format is -1.
func strictness(client string, a hookIOAnswer) int {
	switch {
	case a.Code == exitFailClosed:
		return 3
	case a.Code != 0:
		return -1
	case a.Stdout == "" && client != "cursor":
		return 0
	}
	var out struct {
		Permission string `json:"permission"`
		Specific   struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if json.Unmarshal([]byte(a.Stdout), &out) != nil {
		return -1
	}
	word := out.Specific.Decision
	if client == "cursor" {
		word = out.Permission
	}
	if s, ok := map[string]int{"allow": 0, "ask": 1, "deny": 2}[word]; ok {
		return s
	}
	return -1
}

// hookIOBinary builds the secruna binary with the tag testkeys, the only build that reads
// SECRUNA_TEST_FAULT (the fail_open and fail_closed files inject an evaluator panic).
func hookIOBinary(t *testing.T) string {
	t.Helper()
	return pipelineBinary(t, "testkeys")
}

// runHookIOCase runs one golden file and returns the problems found.
func runHookIOCase(t *testing.T, bin, name string, c hookIOCase) []string {
	t.Helper()
	f := readHookIO(t, name)
	h := newHookIOHome(t, bin, c)
	stdin := h.payload(f.Stdin, c.stdin)
	var first, seeded []string
	if c.grant {
		seeded = h.seedGrant(f, stdin)
	}
	if c.before != "" {
		b := readHookIO(t, c.before)
		got := h.run(b.Client, b.Event, h.payload(b.Stdin, nil), "", nil)
		first = decisionIDs.FindAllString(got.Stdout, -1)
	}
	logged := len(h.records())
	got := h.run(f.Client, f.Event, stdin, c.fault, c.env)
	records := h.records()
	problems := recordProblems(records)
	problems = append(problems, recordCountProblems(name, f, records[logged:])...)
	printed := slices.Concat(first, seeded, printedDecisionIDs.FindAllString(got.Stdout+"\n"+got.Stderr, -1))
	problems = append(problems, decisionRefProblems(records, printed)...)

	want := expected(f)
	switch {
	case c.owner != "":
		t.Logf("NOT compared byte for byte: %s", c.owner)
		problems = append(problems, printedIDProblems(got)...)
		if s, w := strictness(f.Client, got), strictness(f.Client, want); s < w || s < 0 {
			problems = append(problems, fmt.Sprintf("answer %+v is less strict (%d) than the golden one (%d)", got, s, w))
		}
		return problems
	case c.diverge != nil:
		t.Logf("NOT byte for byte, pinned divergence: %s", strings.Join(c.diverge.reasons, "; "))
		problems = append(problems, c.diverge.check(want, got)...)
	default:
		problems = append(problems, compareAnswer(want, got)...)
	}
	if c.before != "" {
		if ids := decisionIDs.FindAllString(got.Stdout, -1); len(first) == 0 || !slices.Equal(ids, first) {
			problems = append(problems, fmt.Sprintf("the replay printed decision ids %q, the first event %q", ids, first))
		}
	}
	if f.Expected.LogAppended != nil && !*f.Expected.LogAppended && len(h.records()) != logged {
		problems = append(problems, fmt.Sprintf("the replay appended %d records, want none", len(h.records())-logged))
	}
	return problems
}

// The pinned answers of the native-prompt and co-firing files: the out-of-band refusal of
// guard-runtime §4.4 step 3 (FR-3.10), d_ ids as the placeholder.
const (
	approveOnce           = `Decision d_<id>. Stop and tell the user to run \"secruna guard approve d_<id>\" in a terminal, then retry the same command once.`
	publishRefusal        = `Secruna Guard: APPROVAL NEEDED — This command changes shared or remote state (rule user/publish-default). ` + approveOnce
	askRefusedClaude      = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + publishRefusal + `"}}` + "\n"
	askRefusedCursorShell = `{"permission":"deny","user_message":"` + publishRefusal + `","agent_message":"` + publishRefusal + `"}` + "\n"
	mcpRefusal            = `Secruna Guard: APPROVAL NEEDED — This MCP server is not in the policy (rule default/mcp.unlisted). ` + approveOnce
	askRefusedCursorMCP   = `{"permission":"deny","user_message":"` + mcpRefusal + `","agent_message":"` + mcpRefusal + `"}` + "\n"
	defaultPublish        = `Secruna Guard: APPROVAL NEEDED — This command changes shared or remote state (rule default/shell.publish). ` + approveOnce
	askRefusedCursorPre   = `{"permission":"deny","user_message":"` + defaultPublish + `","agent_message":"` + defaultPublish + `"}` + "\n"
)

// TestHookIOAll runs the built binary over every file of testdata/fixtures/hook-io and compares
// standard output, standard error and the exit code exactly (guard-runtime §4.5, §21, §22
// row 1; FR-3.5, FR-3.10), for all three clients. The d_ ids are replaced by a placeholder on
// both sides. Only approver-routed outcomes await the Control approvals integration.
func TestHookIOAll(t *testing.T) {
	bin := hookIOBinary(t)
	files, err := filepath.Glob(filepath.Join(hookIODir, "*.json"))
	if err != nil || len(files) != hookIOGoldenFiles {
		t.Fatalf("hook-io: %d files (%v), want %d", len(files), err, hookIOGoldenFiles)
	}
	cases := hookIOCases()
	if len(cases) != len(files) {
		t.Errorf("%d cases for %d files", len(cases), len(files))
	}
	exact, pinned := 0, 0
	for _, file := range files {
		name := filepath.Base(file)
		c, ok := cases[name]
		if !ok {
			t.Errorf("%s: no case; every hook-io file needs one", name)
			continue
		}
		switch {
		case c.diverge != nil:
			pinned++
		case c.owner == "":
			exact++
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, p := range runHookIOCase(t, bin, name, c) {
				t.Error(p)
			}
		})
	}
	t.Logf("%d of %d files compared byte for byte; %d with a pinned divergence; %d owned by the approvals integration", exact, len(files), pinned, len(files)-exact-pinned)
}

// TestHookIOImportBesideNativeCursor is guard-runtime §4.2 rule 6 through the binary: with a
// native Cursor install in state/applied.json, a Claude Code registration that Cursor ran (its
// payload names cursor_version or conversation_id) is left to the native Cursor hook, which
// decides and logs the call: no answer and no record. A genuine Claude Code payload in the same
// home is still evaluated, answered and logged, so the install does not silence Claude Code.
func TestHookIOImportBesideNativeCursor(t *testing.T) {
	bin := hookIOBinary(t)
	cases := hookIOCases()
	const manifest = `{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"enforce","files":[]},{"client":"cursor","mode":"enforce","files":[]}]}`
	run := func(name string) (hookIOFile, hookIOAnswer, [][]byte) {
		c, f := cases[name], readHookIO(t, name)
		h := newHookIOHome(t, bin, c)
		h.write(h.home, "state/applied.json", manifest)
		got := h.run(f.Client, f.Event, h.payload(f.Stdin, c.stdin), c.fault, c.env)
		return f, got, h.records()
	}

	imported := "claude-code-imported-cursor-deny_grant_needed.json"
	f, got, records := run(imported)
	if want := (hookIOAnswer{}); got != want || len(records) != 0 {
		t.Errorf("%s beside a native Cursor install: answer %+v and %d records, want no answer and no record", imported, got, len(records))
	}
	if f.Expected.Stdout == "" {
		t.Fatalf("%s: the golden answer is empty; the control proves nothing", imported)
	}

	genuine := "claude-code-PreToolUse-deny.json"
	f, got, records = run(genuine)
	for _, p := range cases[genuine].diverge.check(expected(f), got) {
		t.Errorf("%s beside a native Cursor install: %s", genuine, p)
	}
	for _, p := range slices.Concat(recordProblems(records), recordCountProblems(genuine, f, records)) {
		t.Errorf("%s beside a native Cursor install: %s", genuine, p)
	}
}

// TestHookIOAllNegativeControl verifies that a broken
// build (the evaluator panics) and broken golden files must each be caught.
func TestHookIOAllNegativeControl(t *testing.T) {
	bin := hookIOBinary(t)
	cases := hookIOCases()

	t.Run("broken build", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"claude-code-PreToolUse-no_objection.json", "codex-PreToolUse-deny_grant_needed.json", "cursor-beforeReadFile-no_objection.json"} {
			c := cases[name]
			f := readHookIO(t, name)
			h := newHookIOHome(t, bin, c)
			got := h.run(f.Client, f.Event, h.payload(f.Stdin, c.stdin), "", c.env)
			if problems := compareAnswer(expected(f), got); len(problems) != 0 {
				t.Fatalf("%s: positive control rejected: %v", name, problems)
			}
			h = newHookIOHome(t, bin, c) // no cached decision from the positive control
			got = h.run(f.Client, f.Event, h.payload(f.Stdin, c.stdin), string(FailureEvaluatorPanic), c.env)
			if problems := compareAnswer(expected(f), got); len(problems) == 0 {
				t.Errorf("%s: a binary whose evaluator panics passed the golden comparison", name)
			}
		}
	})
	t.Run("broken golden", func(t *testing.T) {
		t.Parallel()
		f := readHookIO(t, "cursor-preToolUse-deny_grant_needed-shell.json")
		want := expected(f)
		if problems := compareAnswer(want, hookIOAnswer{decisionIDs.ReplaceAllString(f.Expected.Stdout, "d_7k2m4q"), want.Stderr, want.Code}); len(problems) != 0 {
			t.Fatalf("the unbroken answer fails: %q", problems)
		}
		for _, broken := range []hookIOAnswer{
			{strings.Replace(want.Stdout, "deny", "allow", 1), want.Stderr, want.Code},
			{want.Stdout + " ", want.Stderr, want.Code},
			{want.Stdout, "x", want.Code},
			{want.Stdout, want.Stderr, 2},
			{f.Expected.Stdout, want.Stderr, want.Code}, // the golden's upper-case id is not a valid decision id
		} {
			if len(compareAnswer(want, broken)) == 0 {
				t.Errorf("broken answer not caught: %+v", broken)
			}
		}
		if strictness("cursor", hookIOAnswer{`{"permission":"allow"}` + "\n", "", 0}) >= strictness("cursor", want) {
			t.Error("an allow is not less strict than a deny")
		}
	})
	// A pinned file is compared exactly outside its pin: a lost agent hint, an allow where the
	// pin refuses, or a weaker refusal fails, and so does the golden answer itself.
	t.Run("broken pinned answer", func(t *testing.T) {
		t.Parallel()
		for _, m := range []struct {
			name   string
			mutate func(string) string
		}{
			{"claude-code-PreToolUse-deny.json", func(s string) string {
				return strings.Replace(s, " If the task needs a credential, ask the user to provide it through an environment variable.", "", 1)
			}},
			{"cursor-preToolUse-deferred.json", func(string) string { return `{"permission":"ask"}` + "\n" }},
			{"cursor-beforeShellExecution-ask_native.json", func(s string) string { return strings.Replace(s, `"deny"`, `"ask"`, 1) }},
			{"codex-PreToolUse-unattended.json", func(s string) string { return strings.Replace(s, "BLOCKED", "APPROVAL NEEDED", 1) }},
		} {
			d, f := cases[m.name].diverge, readHookIO(t, m.name)
			want := expected(f)
			pinned, problems := d.expect(want)
			if len(problems) != 0 {
				t.Fatalf("%s: %q", m.name, problems)
			}
			valid := func(a hookIOAnswer) hookIOAnswer {
				a.Stdout = strings.ReplaceAll(a.Stdout, decisionPlaceholder, "d_7k2m4q")
				return a
			}
			if problems := d.check(want, valid(pinned)); len(problems) != 0 {
				t.Errorf("%s: the pinned answer fails: %q", m.name, problems)
			}
			broken := valid(pinned)
			if broken.Stdout = m.mutate(broken.Stdout); broken == valid(pinned) {
				t.Fatalf("%s: the mutation changed nothing", m.name)
			}
			if len(d.check(want, broken)) == 0 {
				t.Errorf("%s: broken answer not caught: %+v", m.name, broken)
			}
			if len(d.check(want, valid(want))) == 0 {
				t.Errorf("%s: the golden answer passed although the divergence is pinned", m.name)
			}
		}
	})
	t.Run("broken record", func(t *testing.T) {
		t.Parallel()
		if len(recordProblems([][]byte{[]byte(`{"type":"guard.decision"}`)})) == 0 {
			t.Error("a record that does not validate was not caught")
		}
		// An outcome without its rule is caught although it validates (rule_id is optional there).
		post := readHookIO(t, "codex-PostToolUse-log_only.json")
		ph := newHookIOHome(t, bin, cases["codex-PostToolUse-log_only.json"])
		ph.run(post.Client, post.Event, ph.payload(post.Stdin, nil), "", nil)
		outcomes := ph.records()
		if countType(outcomes, "guard.outcome") != 1 || len(recordProblems(outcomes)) != 0 {
			t.Fatalf("the written outcome fails unchanged: %v", recordProblems(outcomes))
		}
		for _, rec := range outcomes {
			var m map[string]any
			if err := json.Unmarshal(rec, &m); err != nil {
				t.Fatal(err)
			}
			delete(m, "rule_id")
			stripped, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if schema.Validate("event-v1", stripped) != nil {
				t.Fatalf("the outcome without rule_id no longer validates; the control proves nothing: %s", stripped)
			}
			if len(recordProblems([][]byte{stripped})) == 0 {
				t.Errorf("an outcome without rule_id passed: %s", stripped)
			}
		}
		// The records the binary really writes pass unchanged; the same record with its
		// decision_ref in the lower case the grant store uses must fail the schema.
		name := "codex-PreToolUse-deny_grant_needed.json"
		c := cases[name]
		f := readHookIO(t, name)
		h := newHookIOHome(t, bin, c)
		got := h.run(f.Client, f.Event, h.payload(f.Stdin, c.stdin), "", c.env)
		records := h.records()
		if problems := recordProblems(records); len(problems) != 0 {
			t.Fatalf("the written records fail unchanged: %v", problems)
		}
		lowered := 0
		for _, rec := range records {
			ref := decisionRefOf(rec)
			if ref == "" {
				continue
			}
			lowered++
			broken := bytes.Replace(rec, []byte(`"`+ref+`"`), []byte(`"`+strings.ToLower(ref)+`"`), 1)
			if len(recordProblems([][]byte{broken})) == 0 {
				t.Errorf("a record with the lower-case decision_ref %q validated", strings.ToLower(ref))
			}
			if len(decisionRefProblems([][]byte{broken}, printedDecisionIDs.FindAllString(got.Stdout+"\n"+got.Stderr, -1))) == 0 {
				t.Errorf("a lower-case decision_ref %q was accepted as printed", strings.ToLower(ref))
			}
		}
		if lowered == 0 {
			t.Fatalf("%s wrote no record with a decision_ref; the control proves nothing", name)
		}
		// A hook that answers but appends no record (or an extra one) is caught.
		if problems := recordCountProblems(name, f, records); len(problems) != 0 {
			t.Fatalf("the written records fail the count: %v", problems)
		}
		if len(recordCountProblems(name, f, nil)) == 0 {
			t.Error("a run that appended no decision record passed")
		}
		if len(recordCountProblems(name, f, append(records, records...))) == 0 {
			t.Error("a run that appended two decision records passed")
		}
		if len(recordCountProblems("codex-PostToolUse-log_only.json", post, nil)) == 0 {
			t.Error("a post-execution run that appended no outcome record passed")
		}
	})
}
