// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// ErrExplain is the error of Explanation.JSON for an explanation that cannot be printed:
// no action, or an action or a record that its schema refuses after display redaction.
// It never carries the input.
var ErrExplain = errors.New("explain: incomplete explanation")

// ClientNote is the per-client compile note of the trace (guard-runtime §13.5): what the
// compilation of Part B makes of the decision for one client, for example "hook (waits for
// Control)". The caller supplies it from internal/guard/compile. Both fields are
// display-redacted before rendering; callers need not pre-redact them.
type ClientNote struct {
	Client string `json:"client"`
	Note   string `json:"note"`
}

// Explanation is what secruna guard explain prints (FR-3.17): the evaluated subject, the
// --client flag ("" for every client), the decision record and the per-client notes.
type Explanation struct {
	Subject   Subject
	Client    string
	Decision  schema.Decision
	PerClient []ClientNote
	// Redactor is the effective policy's set, including built-in and custom patterns
	// (guard-classification §8.5). Nil selects the built-in defaults.
	Redactor *secrets.Set
}

// label is the width of the label column of the trace.
const label = 11

// Text returns the trace of policy-language A.5.5 and ux §2.4. Values from tool input
// are shown in the display redaction form (guard-classification §8.4, R7) and control
// characters of every shown value are escaped. Like JSON, an explanation that fails
// schema validation after redaction shows no decision trace.
func (e Explanation) Text() string {
	out, err := e.display()
	if err != nil {
		return "action     (none)\ndecision   (invalid record: no decision)\n(no log entry written)\n"
	}
	// display returns a detached copy; rendering must not change the evaluation input.
	e.Subject.Action, e.Decision, e.PerClient = out.Action, out.Decision, out.PerClient
	var b strings.Builder

	line := func(name, value string) {
		b.WriteString(name + strings.Repeat(" ", max(label-len(name), 1)) + value + "\n")
	}

	line("action", e.action())
	line("session", e.session())

	for i, row := range e.matched() {
		line(map[bool]string{true: "matched"}[i == 0], row)
	}

	line("decision", e.decision())

	if w := e.Decision.Would; w != nil {
		line("would", upper(w.Decision, w.Route)+" · "+orNone(ruleLabel(escaped(w.RuleID))))
	}

	line("decided by", orNone(ruleLabel(escaped(e.Decision.RuleID))))
	line("reason", strconv.Quote(e.Decision.Reason))

	notes := make([]string, 0, len(e.PerClient))
	for _, n := range e.PerClient {
		notes = append(notes, escaped(n.Client)+": "+escaped(n.Note))
	}

	line("per client", orNone(strings.Join(notes, "   ")))
	b.WriteString("(no log entry written)\n")

	return b.String()
}

// action is the action line: the kind and the values that decide it.
func (e Explanation) action() string {
	a := e.Subject.Action
	if a == nil {
		return "(none)"
	}

	parts := []string{escaped(a.Kind)}

	switch {
	case a.Shell != nil:
		parts = append(parts, "class "+escaped(a.Shell.Class))
		segs := make([]string, 0, len(a.Shell.Segments))

		for i, s := range a.Shell.Segments {
			seg := "program " + e.shown(s.Program)
			if s.Subcommand != "" {
				seg += " · subcommand " + e.shown(s.Subcommand)
			}

			seg += " · args " + e.args(i, s.Subcommand)
			segs = append(segs, seg)
		}

		if len(segs) == 0 {
			segs = append(segs, "command "+e.shown(a.Shell.Command))
		}

		parts = append(parts, strings.Join(segs, " ; "))
	case a.MCP != nil:
		parts = append(parts, "server "+e.shown(a.MCP.Server), "tool "+e.shown(a.MCP.Tool))
		if len(a.MCP.Args) > 0 {
			args, err := e.redactor().RedactJSON(string(a.MCP.Args), secrets.FormDisplay)
			parts = append(parts, "args "+orNone(escaped(map[bool]string{true: args}[err == nil])))
		}
	case a.Fetch != nil:
		parts = append(parts, "url "+e.shown(a.Fetch.URL))
		if a.Fetch.Query != "" {
			parts = append(parts, "query "+e.shown(a.Fetch.Query))
		}
	case a.Subagent != nil:
		parts = append(parts, "type "+orNone(e.shown(a.Subagent.Type)))
	}

	if a.Shell == nil && len(a.Paths) > 0 {
		paths := make([]string, 0, len(a.Paths))
		for _, p := range a.Paths {
			paths = append(paths, e.item(p.Path))
		}

		parts = append(parts, "paths ["+strings.Join(paths, ", ")+"]")
	}

	return strings.Join(parts, " · ")
}

// args lists the argument words of segment i without the subcommand word; "(unknown)" when
// the caller gave no words parallel to the segments.
func (e Explanation) args(i int, sub string) string {
	if len(e.Subject.Args) != len(e.Subject.Action.Shell.Segments) {
		return "(unknown)"
	}

	words := e.Subject.Args[i]
	if sub != "" && len(words) > 0 && words[0] == sub {
		words = words[1:]
	}

	out := make([]string, 0, len(words))
	for _, w := range words {
		out = append(out, e.item(w))
	}

	return "[" + strings.Join(out, ", ") + "]"
}

// session is the session line: mode, client, repository and teams.
func (e Explanation) session() string {
	client, repo, teams := "(any)", "(none)", "(none)"

	if e.Client != "" {
		client = e.shown(e.Client)
	}

	if a := e.Subject.Action; a != nil {
		repo = orNone(e.shown(a.Repo.Remote))
		if a.Identity != nil && len(a.Identity.Teams) > 0 {
			teams = escaped(strings.Join(a.Identity.Teams, ", "))
		}
	}

	return orNone(escaped(e.Decision.SessionMode)) + " · client " + client + " · repo " + repo + " · team " + teams
}

// matched is the rows of matched_rules in a table: rule id with its layer, decision, status.
func (e Explanation) matched() []string {
	rules := e.Decision.MatchedRules
	if len(rules) == 0 {
		return []string{"(none)"}
	}

	ids, decisions := make([]string, len(rules)), make([]string, len(rules))
	idW, decW := 0, 0

	for i, r := range rules {
		ids[i], decisions[i] = layered(r), spaced(escaped(r.Decision))
		idW, decW = max(idW, len([]rune(ids[i]))), max(decW, len([]rune(decisions[i])))
	}

	rows := make([]string, len(rules))
	for i, r := range rules {
		rows[i] = pad(ids[i], idW+2) + pad(decisions[i], decW+2) + status(r)
	}

	return rows
}

// layered is the rule id of a matched rule. The qualifier of the id is its layer; an id that
// does not start with the layer, such as the default/mcp.<server>.<key> of an organisation's
// registry entry, has the layer after it.
func layered(r schema.MatchedRule) string {
	qualifier, _, _ := strings.Cut(r.RuleID, "/")
	if layer, _, _ := strings.Cut(qualifier, ":"); layer == r.Layer {
		return escaped(r.RuleID)
	}

	return escaped(r.RuleID) + " (" + escaped(r.Layer) + ")"
}

// spaced writes a matched_rules decision as the trace shows it: ask(approvers:g) becomes
// ask (approvers: g).
func spaced(d string) string {
	inner, ok := strings.CutPrefix(d, "ask(")
	if !ok {
		return d
	}

	inner = strings.ReplaceAll(strings.TrimSuffix(inner, ")"), "approvers:", "approvers: ")

	return "ask (" + strings.ReplaceAll(inner, ",", ", ") + ")"
}

// status is the status column of a matched rule. The record says that a relaxation was
// rejected, not which rule or default rejected it, so the text names no layer.
func status(r schema.MatchedRule) string {
	switch r.Status {
	case statusRejected:
		return "REJECTED: not permitted to relax a higher layer"
	case statusObserved:
		return "observe only"
	case statusRelaxed:
		if r.RelaxedBy != "" {
			return "relaxed by " + escaped(r.RelaxedBy)
		}
	}

	return orNone(escaped(r.Status))
}

// decision is the decision line: the word, the route and the resolved ask options. Of
// on_unreachable only a value other than the default deny is shown (A.5.5); display has
// refused a record without a valid value.
func (e Explanation) decision() string {
	d := e.Decision
	out := upper(d.Decision, d.Route)

	if o := d.Ask; o != nil {
		out += " · timeout " + duration(o.TimeoutS) + " · hold " + duration(o.HoldS) + " · deny on timeout"
		if o.TwoPerson {
			out += " · two_person"
		}

		if o.OnUnreachable != "deny" {
			out += " · " + escaped(o.OnUnreachable) + " when Control is unreachable"
		}
	}

	if d.UnattendedTransform != nil && *d.UnattendedTransform {
		out += " · unattended: ask (self) became blocked"
	}

	if !d.Enforced && d.Mode == string(ModeObserve) {
		out += " · observe mode: not enforced"
	}

	return out
}

// upper is a decision word with its route: AUTO, BLOCKED, ASK → self, ASK → approvers: g.
// Any other word is an invalid record and shows no decision.
func upper(decision, route string) string {
	switch Decision(decision) {
	case DecisionAuto, DecisionBlocked:
		return strings.ToUpper(decision)
	case DecisionAsk:
		return "ASK → " + orNone(escaped(strings.Replace(route, "approvers:", "approvers: ", 1)))
	}

	return "(invalid record: no decision)"
}

// duration writes seconds as the policy does: 30m, 90s, 4h.
func duration(s int) string {
	switch {
	case s > 0 && s%3600 == 0:
		return strconv.Itoa(s/3600) + "h"
	case s > 0 && s%60 == 0:
		return strconv.Itoa(s/60) + "m"
	}

	return strconv.Itoa(s) + "s"
}

// shown is a value from tool input as the trace shows it: display-redacted and escaped.
func (e Explanation) shown(s string) string {
	return escaped(e.redactor().Redact(s, secrets.FormDisplay))
}

// item is a list element from tool input: shown, and quoted when it would be ambiguous in
// the list.
func (e Explanation) item(s string) string {
	v := e.redactor().Redact(s, secrets.FormDisplay)
	if v == "" || strings.ContainsAny(v, " ,[]\"") {
		return strconv.Quote(v)
	}

	return escaped(v)
}

// escaped quotes a value that holds a control or other non-printable character.
func escaped(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) && r != ' ' }) >= 0 {
		return strconv.Quote(s)
	}

	return s
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}

	return s
}

// pad pads s with spaces to n runes.
func pad(s string, n int) string { return s + strings.Repeat(" ", max(n-len([]rune(s)), 0)) }

// explainJSON is the JSON form of guard-runtime §13.5.
type explainJSON struct {
	Action    *action.Action  `json:"action"`
	Decision  schema.Decision `json:"decision"`
	PerClient []ClientNote    `json:"per_client"`
}

func (e Explanation) redactor() *secrets.Set {
	if e.Redactor != nil {
		return e.Redactor
	}
	return secrets.Default()
}

// JSON returns { "action", "decision", "per_client" } (guard-runtime §13.5).
// Every string, including decision fields and caller notes, is display-redacted.
// It refuses a missing action or schema-invalid output, including when redaction
// makes a constrained field invalid. No unredacted fallback is returned.
func (e Explanation) JSON() ([]byte, error) {
	out, err := e.display()
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// display is the shared redaction and validation boundary for both output forms.
func (e Explanation) display() (explainJSON, error) {
	out := explainJSON{Action: e.Subject.Action, Decision: e.Decision, PerClient: e.PerClient}
	if out.Action == nil {
		return explainJSON{}, ErrExplain
	}
	if out.PerClient == nil {
		out.PerClient = []ClientNote{}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return explainJSON{}, ErrExplain
	}
	redacted, err := e.redactor().RedactJSON(string(raw), secrets.FormDisplay)
	if err != nil {
		return explainJSON{}, ErrExplain
	}
	// Unmarshal into fresh storage, not into the caller's action pointer or slices.
	out = explainJSON{}
	if json.Unmarshal([]byte(redacted), &out) != nil {
		return explainJSON{}, ErrExplain
	}
	act, err := json.Marshal(out.Action)
	if err != nil {
		return explainJSON{}, ErrExplain
	}
	dec, err := json.Marshal(out.Decision)
	if err != nil {
		return explainJSON{}, ErrExplain
	}
	if schema.Validate("action-v1", act) != nil || schema.Validate("decision-v1", dec) != nil {
		return explainJSON{}, fmt.Errorf("%w: not valid against its schema", ErrExplain)
	}
	return out, nil
}
