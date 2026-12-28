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

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// The policies of the hook-io run. Each file gets its own home and policy layers.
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
// answers in process against a fake Control, the unreachable one with a pinned text difference.
const ownerApprover = "approver-routed outcome: compared in process by approver_golden_test.go"

// Cursor's prompt modes and co-firing events are not observed yet: adapters/nativeprompt.yaml has
// no Cursor native_prompt row and an empty cursor_cofiring list, so the binary must refuse where
// these goldens prompt or defer. Any other answer fails: once the rows are observed, drop this
// owner and compare the files byte for byte. Until then cursor_prompt_golden_test.go compares
// them in process, with the missing row supplied by the test.
const ownerUnobservedCursor = "no Cursor row in adapters/nativeprompt.yaml: compared in process by cursor_prompt_golden_test.go"

// hookIOCase is the setup and the expectation of one hook-io file.
type hookIOCase struct {
	policy string   // the user-layer policy.yaml
	org    string   // an organisation policy staged as a held bundle; "" for none
	repo   string   // a repository-layer policy, trusted before the run; "" for none
	fault  string   // SECRUNA_TEST_FAULT
	env    []string // more environment
	before string   // a hook-io file run first in the same home (the replay of a recorded decision)
	grant  bool     // a granted local grant for this call is in the store before the run
	stdin  []string // (old, new) pairs replaced in the payload after "~" is mapped; {home} and {repo} expand
	owner  string   // set: the binary cannot give the golden answer here; the reason
	// manifest is state/applied.json, the install manifest "secruna guard apply" writes; "" for none.
	// Its client_version is the only source of a Claude Code version: the payload carries none.
	manifest string
}

func hookIOCases() map[string]hookIOCase {
	enforce, observe := hookIOPolicy("enforce"), hookIOPolicy("observe", ruleProtectSecrets)
	// The redacted path of the CI-definition writes is a workflow file of the repository.
	ciFile := []string{`"file_path":"{repo}"`, `"file_path":"{repo}/.github/workflows/ci.yml"`}

	return map[string]hookIOCase{
		"claude-code-PostToolUse-log_only.json":        {policy: enforce},
		"claude-code-PostToolUseFailure-log_only.json": {policy: enforce},
		"claude-code-PreToolUse-allow_by_grant.json":   {policy: enforce, grant: true},
		"claude-code-PreToolUse-ask_native.json": {
			policy: enforce, org: hookIOPolicy("enforce", rulePublishDefault),
			// An observed version of the native_prompt row of adapters/nativeprompt.yaml.
			manifest: `{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"enforce","client_version":"2.1.331","files":[]}]}`,
		},
		"claude-code-PreToolUse-deny.json": {
			policy: enforce, org: hookIOPolicy("enforce", ruleProtectSecrets),
		},
		"claude-code-PreToolUse-deny_approver_denied.json": {policy: enforce, owner: ownerApprover},
		"claude-code-PreToolUse-deny_unattended.json": {
			policy: enforce, org: hookIOPolicy("enforce", rulePublishDefault),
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
			policy: enforce, org: hookIOPolicy("enforce", rulePublishDefault), env: []string{"CI=true"},
		},
		"cursor-beforeMCPExecution-ask_native.json": {
			policy: enforce, owner: ownerUnobservedCursor,
		},
		"cursor-beforeReadFile-deny.json": {
			policy: enforce,
			stdin:  []string{`"file_path":"{repo}"`, `"file_path":"{repo}/.env"`},
		},
		"cursor-beforeReadFile-no_objection.json": {policy: enforce},
		"cursor-beforeShellExecution-ask_native.json": {
			policy: enforce, org: hookIOPolicy("enforce", rulePublishDefault), owner: ownerUnobservedCursor,
		},
		"cursor-beforeShellExecution-deny.json": {
			policy: enforce, org: hookIOPolicy("enforce", ruleNoOutbound),
		},
		"cursor-beforeShellExecution-fail_closed.json":     {policy: enforce, fault: string(FailureEvaluatorPanic)},
		"cursor-beforeShellExecution-fail_open.json":       {policy: observe, fault: string(FailureEvaluatorPanic)},
		"cursor-beforeShellExecution-no_objection.json":    {policy: enforce},
		"cursor-beforeShellExecution-replay_recorded.json": {policy: enforce, before: "cursor-preToolUse-deny_grant_needed-shell.json"},
		"cursor-postToolUse-log_only.json":                 {policy: enforce},
		"cursor-preToolUse-allow_by_grant.json":            {policy: hookIOPolicy("enforce", ruleCIWrites), grant: true, stdin: ciFile},
		"cursor-preToolUse-deferred.json": {
			policy: enforce, owner: ownerUnobservedCursor,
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
	if c.manifest != "" {
		h.write(h.home, "state/applied.json", c.manifest)
	}
	if c.org != "" {
		// Seed the stage normally supplied by sync after bundle verification. The hook
		// loads the organisation layer through its real cache, not a rewritten answer.
		held := &runtimecache.Held{
			Bundle: policy.Digest([]byte(c.org)), Version: 1, Mode: policy.ModeEnforce,
			Docs: []policy.Input{{Data: []byte(c.org), File: "doc-org", Layer: policy.LayerOrg}},
		}
		clock := func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) }
		if err := Precompile(t.Context(), h.home, "0.0.0-test", func(string) string { return "" }, clock, held); err != nil {
			t.Fatalf("stage organisation policy: %v", err)
		}
	}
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

// realDir is a private temporary directory with its symbolic links resolved (macOS links /var to
// /private/var), so that the home and the repository are the paths the hook normalises to.
func realDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(privateDir(t))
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
	return []string{"guard.error", "guard.tamper.detected", "guard.untrusted", "guard.resumed", "guard.input_mismatch", "guard.grant.created", "guard.grant.consumed"}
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

// compareHookIOAnswer uses the golden answer for every case without an owner. The approver
// route, which needs an enrolled device, permits a stricter local refusal; an unobserved Cursor
// prompt or deferral must be a deny, so that a golden allow cannot make every answer pass.
func compareHookIOAnswer(c hookIOCase, f hookIOFile, got hookIOAnswer) []string {
	want := expected(f)
	if c.owner == "" {
		return compareAnswer(want, got)
	}
	problems := printedIDProblems(got)
	if c.owner == ownerUnobservedCursor {
		if s := strictness(f.Client, got); s != strictnessDeny {
			problems = append(problems, fmt.Sprintf("answer %+v has strictness %d, want a deny (%d); if Cursor is now observed, compare the golden exactly", got, s, strictnessDeny))
		}
		return problems
	}
	if s, w := strictness(f.Client, got), strictness(f.Client, want); s < w || s < 0 {
		problems = append(problems, fmt.Sprintf("answer %+v is less strict (%d) than the golden one (%d)", got, s, w))
	}
	return problems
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

// strictnessDeny is the strictness of a well-formed deny.
const strictnessDeny = 2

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
	if s, ok := map[string]int{"allow": 0, "ask": 1, "deny": strictnessDeny}[word]; ok {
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

	if c.owner != "" {
		t.Logf("the binary answer is NOT compared byte for byte: %s", c.owner)
	}
	problems = append(problems, compareHookIOAnswer(c, f, got)...)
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

// TestHookIOAll runs the built binary over every file of testdata/fixtures/hook-io and compares
// standard output, standard error and the exit code exactly (guard-runtime §4.5, §21, §22
// row 1; FR-3.5, FR-3.10), for all three clients. The d_ ids are replaced by a placeholder on
// both sides. The files with an owner are not compared exactly; the owner is the reason.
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
	exact := 0
	for _, file := range files {
		name := filepath.Base(file)
		c, ok := cases[name]
		if !ok {
			t.Errorf("%s: no case; every hook-io file needs one", name)
			continue
		}
		if c.owner == "" {
			exact++
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, p := range runHookIOCase(t, bin, name, c) {
				t.Error(p)
			}
		})
	}
	t.Logf("%d of %d files compared byte for byte; %d have an owner", exact, len(files), len(files)-exact)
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
	for _, p := range compareHookIOAnswer(cases[genuine], f, got) {
		t.Errorf("%s beside a native Cursor install: %s", genuine, p)
	}
	for _, p := range slices.Concat(recordProblems(records), recordCountProblems(genuine, f, records)) {
		t.Errorf("%s beside a native Cursor install: %s", genuine, p)
	}
}

// TestHookIOOrgLayerNegativeControl keeps the decision and message unchanged except
// for rule provenance: a user-layer rule must not satisfy an organisation golden.
func TestHookIOOrgLayerNegativeControl(t *testing.T) {
	bin := hookIOBinary(t)
	cases := hookIOCases()
	for _, name := range []string{
		"claude-code-PreToolUse-deny.json",
		"cursor-beforeShellExecution-deny.json",
	} {
		t.Run(name, func(t *testing.T) {
			c := cases[name]
			if c.org == "" {
				t.Fatal("positive fixture has no organisation policy")
			}
			if problems := runHookIOCase(t, bin, name, c); len(problems) != 0 {
				t.Fatalf("positive control rejected: %v", problems)
			}
			c.policy, c.org = c.org, ""
			problems := runHookIOCase(t, bin, name, c)
			if len(problems) != 1 || !strings.Contains(problems[0], "answer differs") ||
				!strings.Contains(problems[0], "org") || !strings.Contains(problems[0], "user") {
				t.Fatalf("wrong policy layer must fail only the answer comparison: %v", problems)
			}
		})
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
	// A lost hint or changed decision fails even if the answer is more restrictive.
	t.Run("broken local answer", func(t *testing.T) {
		t.Parallel()
		for _, m := range []struct {
			name   string
			mutate func(string) string
		}{
			{"claude-code-PreToolUse-deny.json", func(s string) string {
				return strings.Replace(s, " If the task needs a credential, ask the user to provide it through an environment variable.", "", 1)
			}},
			{"cursor-preToolUse-allow_by_grant.json", func(string) string { return `{"permission":"ask"}` + "\n" }},
			{"cursor-beforeShellExecution-no_objection.json", func(s string) string { return strings.Replace(s, `"allow"`, `"deny"`, 1) }},
			{"codex-PreToolUse-unattended.json", func(s string) string { return strings.Replace(s, "BLOCKED", "APPROVAL NEEDED", 1) }},
		} {
			f := readHookIO(t, m.name)
			got := hookIOAnswer{decisionIDs.ReplaceAllString(f.Expected.Stdout, "d_7k2m4q"), f.Expected.Stderr, f.Expected.ExitCode}
			if problems := compareHookIOAnswer(cases[m.name], f, got); len(problems) != 0 {
				t.Fatalf("%s: the golden answer fails: %q", m.name, problems)
			}
			broken := got
			if broken.Stdout = m.mutate(broken.Stdout); broken == got {
				t.Fatalf("%s: the mutation changed nothing", m.name)
			}
			if len(compareHookIOAnswer(cases[m.name], f, broken)) == 0 {
				t.Errorf("%s: broken answer not caught: %+v", m.name, broken)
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
		// The records the binary really writes pass unchanged; the same record with a
		// decision_ref in the lower case the grant store uses must fail the schema. The id is a
		// fixed one with letters: a random id may be all digits, which has no lower case.
		const upper, lower = "d_7K2M4Q", "d_7k2m4q"
		name := "codex-PreToolUse-deny_grant_needed.json"
		c := cases[name]
		f := readHookIO(t, name)
		h := newHookIOHome(t, bin, c)
		got := h.run(f.Client, f.Event, h.payload(f.Stdin, c.stdin), "", c.env)
		records := h.records()
		printed := printedDecisionIDs.FindAllString(got.Stdout+"\n"+got.Stderr, -1)
		if problems := slices.Concat(recordProblems(records), decisionRefProblems(records, printed)); len(problems) != 0 {
			t.Fatalf("the written records fail unchanged: %v", problems)
		}
		lowered := 0
		for _, rec := range records {
			ref := decisionRefOf(rec)
			if ref == "" {
				continue
			}
			lowered++
			valid := bytes.Replace(rec, []byte(`"`+ref+`"`), []byte(`"`+upper+`"`), 1)
			if problems := slices.Concat(recordProblems([][]byte{valid}), decisionRefProblems([][]byte{valid}, []string{lower})); len(problems) != 0 {
				t.Fatalf("the record with decision_ref %q fails; the control proves nothing: %v", upper, problems)
			}
			broken := bytes.Replace(rec, []byte(`"`+ref+`"`), []byte(`"`+lower+`"`), 1)
			if len(recordProblems([][]byte{broken})) == 0 {
				t.Errorf("a record with the lower-case decision_ref %q validated", lower)
			}
			if len(decisionRefProblems([][]byte{broken}, []string{lower})) == 0 {
				t.Errorf("a lower-case decision_ref %q was accepted as printed", lower)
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
