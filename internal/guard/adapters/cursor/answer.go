// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/action"
)

// Outcome is an outcome of guard-runtime §3.1.
type Outcome string

// The outcomes of guard-runtime §3.1.
const (
	NoObjection     Outcome = "no_objection"
	PreApprove      Outcome = "pre_approve"
	AskNative       Outcome = "ask_native"
	DenyGrantNeeded Outcome = "deny_grant_needed"
	AllowByGrant    Outcome = "allow_by_grant"
	DenyWaiting     Outcome = "deny_waiting"
	Deny            Outcome = "deny"
	FailClosed      Outcome = "fail_closed"
	FailOpen        Outcome = "fail_open"
)

// FailClosedMessage is the text of the fail-closed outcome (guard-runtime §3.2), written to
// standard error with exit code 2.
const FailClosedMessage = `Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".`

// askSuffix ends the agent_message of a native ask (guard-runtime §4.2).
const askSuffix = " The user has been asked to confirm."

// allowAnswer is the answer of every non-blocking outcome on a permission event, in every mode.
const allowAnswer = `{"permission":"allow"}` + "\n"

// Output is what the hook writes and the code it exits with.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// answer is the output of a Cursor permission event (cursor notes §2.3).
type answer struct {
	Permission   string  `json:"permission"`
	UserMessage  string  `json:"user_message"`
	AgentMessage *string `json:"agent_message,omitempty"`
}

// asks reports whether Cursor enforces "ask" on the event.
func asks(event string) bool { return event == EventBeforeShell || event == EventBeforeMCP }

// Render returns the output for an outcome of an event, as the output table of
// guard-runtime §4.2 states it. A permission event always answers one JSON object:
// {"permission":"allow"} for every non-blocking outcome, ask only on beforeShellExecution and
// beforeMCPExecution (ask_native elsewhere is a deny, since Cursor does not enforce it there),
// and no agent_message on beforeReadFile. message is the text of §3.2, built by the hook.
//
// Post-execution and lifecycle events write nothing and exit 0 (§4 general rule 1). fail_closed,
// an unknown outcome, and every outcome but fail_open of an unknown event exit 2 with
// FailClosedMessage on standard error and nothing on standard output.
func Render(event string, outcome Outcome, message string) Output {
	closed := Output{Stderr: []byte(FailClosedMessage + "\n"), ExitCode: 2}
	switch event {
	case EventPostToolUse, EventPostToolUseFailure, EventSessionStart:
		return Output{}
	case EventPreToolUse, EventBeforeShell, EventBeforeMCP, EventBeforeReadFile:
	default:
		if outcome == FailOpen {
			return Output{}
		}
		return closed
	}

	out := answer{Permission: "deny", UserMessage: message}
	agent := message
	switch outcome {
	case NoObjection, PreApprove, AllowByGrant, FailOpen:
		return Output{Stdout: []byte(allowAnswer)}
	case AskNative:
		if asks(event) {
			out.Permission, agent = "ask", message+askSuffix
		}
	case Deny, DenyGrantNeeded, DenyWaiting:
	case FailClosed:
		return closed
	default:
		return closed
	}
	if event != EventBeforeReadFile {
		out.AgentMessage = &agent
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return closed
	}
	return Output{Stdout: buf.Bytes()}
}

// Record is the decision that the first event of a call stores under its key CallKey
// (guard-runtime §4.2 rule 1). The hook keeps it in state/dedup/cursor-<Kc>.json for 10 s.
type Record struct {
	Outcome    Outcome `json:"outcome"`
	RuleID     string  `json:"rule_id,omitempty"`
	DecisionID string  `json:"d_id,omitempty"`
	Deferred   bool    `json:"deferred"`
	Event      string  `json:"event,omitempty"` // the event that decided; absent in older records
}

// Verdict is the policy decision of a call before Ask resolution: auto, ask or blocked, and the
// route of an ask (self or approvers:<group>).
type Verdict struct {
	Decision string
	Route    string
}

// Resolved is the outcome of a decision after Ask resolution (§4.4), with the members the
// record and the answer need.
type Resolved struct {
	Outcome    Outcome
	RuleID     string
	DecisionID string
	Message    string
}

// Call is one permission event of a call, with the hook's steps that Run orders.
type Call struct {
	Event    string
	Found    *Record                // the fresh record under the call's key; nil when none
	CanDefer bool                   // a native install and a co-firing row: see Deferrable
	Followed bool                   // the specific event of the call is registered: see Followed
	Evaluate func() Verdict         // evaluation, step 8 of §2.2
	Resolve  func(Verdict) Resolved // Ask resolution and outcome, step 9; it sees the event
	Replay   func(Record) string    // the message of a recorded outcome; nil gives none
}

// Turn is what one permission event does: the answer, whether the guard.decision record is
// appended, and the record to store under the call's key (nil: none).
type Turn struct {
	Output Output
	Log    bool
	Save   *Record
}

// Run applies the first-event rule of guard-runtime §4.2 (decision W5-39) to one event:
//
//   - A record that is not deferred is replayed in this event's format, without evaluation and
//     without a log record (rule 2). A recorded ask_native, which only a specific event records
//     and which that event enforces, is allow on an event that cannot ask.
//   - Otherwise this event is the first: it evaluates. On preToolUse an Ask with route self is
//     deferred when CanDefer and Followed hold: allow, no log, a deferred record (rule 4). A
//     caller that does not set Followed defers nothing. blocked and auto are never deferred.
//   - Otherwise it resolves, logs and answers, and stores the decision unless it failed closed.
//     Ask on preToolUse resolves to the grant or the approver path, because Resolve sees the
//     event and no native-prompt row names preToolUse (rule 3); Render turns an ask_native on
//     preToolUse or beforeReadFile into a deny all the same, and the record then holds deny, the
//     answer given, so that no later event replays it as allow.
//   - Exception to the replay: preToolUse names no MCP server (guard-classification §3.2), so
//     an allow it decided without a grant (no_objection, pre_approve, fail_open) is decided
//     again by beforeMCPExecution, which knows the server. A grant is replayed: it was consumed.
func Run(c Call) Turn {
	if c.Found != nil && !c.Found.Deferred && !decideAgain(*c.Found, c.Event) {
		if c.Found.Outcome == AskNative && !asks(c.Event) {
			return Turn{Output: Render(c.Event, NoObjection, "")}
		}
		message := ""
		if c.Replay != nil {
			message = c.Replay(*c.Found)
		}
		return Turn{Output: Render(c.Event, c.Found.Outcome, message)}
	}
	v := c.Evaluate()
	if c.CanDefer && c.Followed && c.Event == EventPreToolUse && v.Decision == "ask" && v.Route == "self" {
		return Turn{Output: Render(c.Event, NoObjection, ""), Save: &Record{Deferred: true}}
	}
	r := c.Resolve(v)
	t := Turn{Output: Render(c.Event, r.Outcome, r.Message), Log: true}
	if t.Output.ExitCode == 0 {
		outcome := r.Outcome
		if outcome == AskNative && !asks(c.Event) {
			outcome = Deny
		}
		t.Save = &Record{Outcome: outcome, RuleID: r.RuleID, DecisionID: r.DecisionID, Event: c.Event}
	}
	return t
}

// decideAgain reports whether event decides a call afresh although rec is recorded: an allow
// that preToolUse decided without the MCP server, met by beforeMCPExecution.
func decideAgain(rec Record, event string) bool {
	return event == EventBeforeMCP && rec.Event == EventPreToolUse &&
		(rec.Outcome == NoObjection || rec.Outcome == PreApprove || rec.Outcome == FailOpen)
}

// OrderPreToolUseFirst is the order of a co-firing row: the specific event fires after preToolUse.
const OrderPreToolUseFirst = "pre_tool_use_first"

// CofiringRow is one row of cursor_cofiring in internal/guard/adapters/nativeprompt.yaml
// (guard-runtime §4.4): a Cursor surface and version range that was observed to fire the
// specific event of a tool kind after preToolUse.
type CofiringRow struct {
	Surface       string // ide, cli, or "any"
	Versions      string // "any" or comparisons such as ">=3.21.0, <3.22.0" (comma or space separated)
	ToolKind      string // shell, mcp_call, file_read
	SpecificEvent string
	Order         string
}

// DefaultCofiring returns the rows of cursor_cofiring in nativeprompt.yaml, which this package
// cannot embed; TestCofiringTableMatchesData fails when the two differ. The client runs observed no
// co-firing, so there is none and no Ask is deferred.
func DefaultCofiring() []CofiringRow { return nil }

// specificEvent returns the permission event that Cursor fires for a tool kind beside
// preToolUse, or "" for a kind that has none.
func specificEvent(kind string) string {
	switch kind {
	case "shell":
		return EventBeforeShell
	case "mcp_call":
		return EventBeforeMCP
	case "file_read":
		return EventBeforeReadFile
	}
	return ""
}

// Followed reports the part of rule 4 (a) of guard-runtime §4.2 that depends on the call: among
// registered, the events that the native Cursor install of the manifest registers, is the
// specific event of this preToolUse call. It is false for a call that no specific event can be
// matched with: a tool that fires only preToolUse although its kind has a specific event (Grep),
// a read without a usable path, and a call without a key. A deferral of such a call would be an
// allow that nothing decides.
func Followed(registered []string, p Payload, a action.Action) bool {
	event := specificEvent(a.Kind)
	if p.Event != EventPreToolUse || event == "" || !slices.Contains(registered, event) {
		return false
	}
	return CallKey(p, a) != "" && (a.Kind != "file_read" || !a.PathsUnresolved)
}

// Deferrable reports rule 4 (b) of guard-runtime §4.2 for a preToolUse call of a tool kind, on
// a manifest that has a native Cursor install (an import-only installation has none): a row
// lists the surface and the client version as firing the kind's specific event after
// preToolUse. An unknown surface matches only "any"; an unknown or unparsable version matches
// only "any". Whether that event is registered and follows this call is Followed.
func Deferrable(rows []CofiringRow, nativeInstall bool, surface, version, kind string) bool {
	event := specificEvent(kind)
	if !nativeInstall || event == "" {
		return false
	}
	for _, r := range rows {
		if r.ToolKind == kind && r.SpecificEvent == event && r.Order == OrderPreToolUseFirst &&
			(r.Surface == "any" || (surface != "" && r.Surface == surface)) && inVersions(r.Versions, version) {
			return true
		}
	}
	return false
}

// inVersions reports whether version satisfies every comparison of spec.
func inVersions(spec, version string) bool {
	if spec == "any" {
		return true
	}
	v, ok := parseVersion(version)
	fields := strings.Fields(strings.ReplaceAll(spec, ",", " "))
	if !ok || len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		op := f[:len(f)-len(strings.TrimLeft(f, "<>="))]
		w, ok := parseVersion(f[len(op):])
		if !ok {
			return false
		}
		c := compareVersions(v, w)
		met := map[string]bool{">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c == 0, "": c == 0}
		if !met[op] {
			return false
		}
	}
	return true
}

func parseVersion(s string) ([]int, bool) {
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > 4 {
		return nil, false
	}
	v := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return nil, false
		}
		v[i] = n
	}
	return v, true
}

func compareVersions(a, b []int) int {
	for i := range max(len(a), len(b)) {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
