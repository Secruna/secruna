// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Codes of the warnings and infos of A.9 that Lint reports; POL-W020 comes from Merge and
// POL-W041 from Check. A.9 defines no POL-W018 and no POL-W019. POL-W014, POL-W015 and POL-W016 compare matcher sets structurally (equal
// keys, list inclusion, scope and host-set names); they never solve glob or regular-expression
// containment, so they are sound but not complete: what they report holds, and some
// unreachable, shadowed or conflicting rules are not reported.
const (
	CodeRegexMatcher = "POL-W010" // command_regex or mcp.arg_matches (PR-11)
	CodeAllInside    = "POL-W011" // blocked or ask rule with path_in or host_in
	CodeNativeTool   = "POL-W012" // native_tool without client (PR-12)
	CodeKindNever    = "POL-W013" // excluded kind or native tool unknown for its client
	CodeUnreachable  = "POL-W014" // the when block is contradictory (structural, incomplete)
	CodeShadowed     = "POL-W015" // another rule always decides (structural, incomplete)
	CodeConflict     = "POL-W016" // identical when, different decisions (structural, incomplete)
	CodeRouteTie     = "POL-W017" // overlapping approver routes of equal strictness
	CodeExpired      = "POL-W021" // expired exception or freeze
	CodeNotEnrolled  = "POL-W022" // approvers on a device without Control enrolment
	// CodeObserveUnattended is the warning of guard-runtime §9.1: an unattended section in
	// observe mode never blocks. A.9 assigns it no code yet; POL-W023 is provisional until A.9
	// lists it.
	CodeObserveUnattended = "POL-W023"
	CodeDuplicateTitle    = "POL-W024" // two rules of one document with the same title (A.3.3)
	CodeSkipPrompt        = "POL-I001" // skip_native_prompt
	CodeCompileNote       = "POL-I002" // compile note of Part B, given by the caller
)

// kindLimit names a matcher key that applies to some kinds only, and those kinds.
type kindLimit struct {
	key   string
	kinds []string
}

// allKinds are the kinds of an action.
func allKinds() []string {
	return []string{"shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "other"}
}

// kindLimits lists the matcher keys of A.3.2 that apply to some kinds only (general rule 2); a
// key absent here applies to every kind.
func kindLimits() []kindLimit {
	var (
		shell = []string{"shell"}
		paths = []string{"shell", "file_read", "file_write"}
		hosts = []string{"shell", "net_fetch", "mcp_call"}
	)

	return []kindLimit{
		{"class", shell},
		{"tags", shell},
		{"tags_any", shell},
		{"tags_none", shell},
		{"program", shell},
		{"subcommand", shell},
		{"args_match", shell},
		{"args_match_none", shell},
		{"command_exact", shell},
		{"command_regex", shell},
		{"path_in", paths},
		{"path_any_in", paths},
		{"path_not_in", paths},
		{"path_glob", paths},
		{"path_op", paths},
		{"file_exists", paths},
		{"host_in", hosts},
		{"host_any_in", hosts},
		{"host_not_in", hosts},
		{"scheme", hosts},
		{"port", hosts},
		{"mcp", []string{"mcp_call"}},
	}
}

// isOrKey reports whether the list of matcher key k is an OR: a shorter list matches less.
func isOrKey(k string) bool {
	switch k {
	case "kind", "client", "native_tool", "class", "tags_any", "program", "subcommand", "args_match", "command_exact",
		"path_in", "path_any_in", "path_glob", "host_in", "host_any_in", "scheme", "port", "repo", "branch":
		return true
	default:
		return false
	}
}

// isAndKey reports whether the list of matcher key k is an AND: a longer list matches less.
func isAndKey(k string) bool {
	switch k {
	case "tags", "tags_none", "args_match_none", "path_not_in", "host_not_in":
		return true
	default:
		return false
	}
}

// linter holds the state of one Lint.
type linter struct {
	e     *Effective
	opt   CheckOptions
	today time.Time
	dated bool // today is known
	out   []Diagnostic
}

// lintRule is a rule or unattended rule with its layer and its matcher set.
type lintRule struct {
	layer      int
	at         string
	rule       *Rule
	unattended bool
	mode       Mode
	set        map[string]json.RawMessage // nil when the when block cannot be compared
}

// Lint reports the warnings and infos of A.9 (POL-W010 to POL-W017, POL-W021, POL-W022,
// POL-I001, POL-I002; A.9 has no POL-W018 or POL-W019, and POL-W020 and POL-W041 come from
// Merge and Check), POL-W024 (two rules of one document with the same title, A.3.3) and the
// warning of guard-runtime §9.1 (POL-W023: an unattended rule whose effective mode is not
// enforce) over the layers of an effective policy, the built-in
// layer excepted. Validate runs it as its third stage.
func Lint(e *Effective, opt CheckOptions) []Diagnostic {
	l := &linter{e: e, opt: opt}
	today, err := time.Parse(time.DateOnly, opt.Checks.Today)
	l.today, l.dated = today, err == nil

	var rules []lintRule

	relaxed := map[string]bool{}

	for i, layer := range e.Layers {
		if layer.Layer == LayerBuiltin {
			continue
		}

		for _, x := range lintEntries(layer.Doc) {
			l.entry(i, x)

			if x.relaxes != "" {
				relaxed[x.relaxes] = true
			}
		}

		own := l.rules(i)
		rules = append(rules, own...)
		l.layer(i)
		l.titles(i, own)
	}

	l.pairs(rules, relaxed)
	l.notes()

	return l.out
}

// report adds a message about the key that pointer names in the document of layer i.
func (l *linter) report(i int, code, pointer, message string) {
	l.out = append(l.out, l.diagnostic(i, code, pointer, message))
}

// diagnostic builds the message about the key that pointer names in the document of layer i,
// without adding it to l.out.
func (l *linter) diagnostic(i int, code, pointer, message string) Diagnostic {
	d := l.e.Layers[i].Doc
	line, column, _ := d.Position(pointer)

	return Diagnostic{File: d.File, Line: line, Column: column, Code: code, Message: message}
}

// entry checks one rule, unattended rule or exception of layer i on its own.
func (l *linter) entry(i int, x lintEntry) {
	w, at, id := x.when, x.at, clean(x.id)

	if w.CommandRegex != "" {
		l.report(i, CodeRegexMatcher, at+"/when/command_regex", "command_regex is easier to bypass than class, program and tool matchers")
	}

	if w.MCP != nil && len(w.MCP.ArgMatches) > 0 {
		l.report(i, CodeRegexMatcher, at+"/when/mcp/arg_matches", "mcp.arg_matches is easier to bypass than class, program and tool matchers")
	}

	if x.then.Decision != DecisionAuto {
		if len(w.PathIn) > 0 {
			l.report(i, CodeAllInside, at+"/when/path_in", id+": use path_any_in so that the rule also matches when only some paths are inside")
		}

		if len(w.HostIn) > 0 {
			l.report(i, CodeAllInside, at+"/when/host_in", id+": use host_any_in so that the rule also matches when only some hosts are inside")
		}
	}

	if len(w.NativeTool) > 0 && len(w.Client) == 0 {
		l.report(i, CodeNativeTool, at+"/when/native_tool", id+": native tool names differ between clients")
	}
	l.nativeTools(i, x)

	if !l.kinds(i, x) || l.contradictory(w) {
		l.report(i, CodeUnreachable, at+"/id", id+" can never match")
	}

	if x.then.Decision == DecisionAsk && x.then.Ask.Approvers != "" && !l.opt.Checks.Control && !l.opt.Enrolled {
		l.report(i, CodeNotEnrolled, at+"/then/ask/approvers", id+": no Control enrolment; falls back to local approval")
	}

	if x.then.SkipNativePrompt {
		l.report(i, CodeSkipPrompt, at+"/then/auto/skip_native_prompt", id+" pre-approves in the client; the client's own prompt is skipped")
	}

	if ex := x.exception; ex != nil && l.dated {
		if d, err := time.Parse(time.DateOnly, ex.Expires); err == nil && d.Before(l.today) {
			l.report(i, CodeExpired, at+"/expires", id+" expired on "+d.Format(time.DateOnly)+" and is ignored")
		}
	}
}

// nativeTools checks literal names against guard-classification §3's documented
// catalog (POL-W013, policy-language A.9). Unknown means absent from that catalog,
// not unreachable: clients may add tools. Globs and dynamic MCP namespaces are not
// enumerated. The message names the rule and client without echoing the tool input.
func (l *linter) nativeTools(i int, x lintEntry) {
	for _, client := range x.when.Client {
		var catalog, dynamic string
		switch client {
		case "claude-code":
			catalog = "Bash PowerShell Read NotebookRead Glob Grep LS Write Edit MultiEdit NotebookEdit WebFetch WebSearch Agent Task " +
				"TodoWrite TodoRead ExitPlanMode EnterPlanMode AskUserQuestion TaskStop TaskOutput BashOutput KillShell " +
				"SubagentHandback EndConversation Skill SlashCommand Monitor"
			dynamic = "mcp__"
		case "cursor":
			catalog = "Shell Read Write Delete Grep Task WebFetch WebSearch"
			dynamic = "MCP:"
		case "codex":
			catalog = "Bash apply_patch Edit Write spawn_agent Agent view_image update_plan write_stdin"
			dynamic = "mcp__"
		default:
			continue // Unknown clients are refused by schema validation.
		}

		known := strings.Fields(catalog)
		for _, tool := range x.when.NativeTool {
			if strings.ContainsAny(tool, "*?[{\\") || strings.HasPrefix(tool, dynamic) || slices.Contains(known, tool) {
				continue
			}

			l.report(i, CodeKindNever, x.at+"/when/native_tool",
				clean(x.id)+": native_tool is unknown in the documented tool catalog for "+client)
		}
	}
}

// kinds reports each listed kind that matchers of x exclude, with every key that excludes it
// (POL-W013), and returns whether some kind remains that the rule can match.
func (l *linter) kinds(i int, x lintEntry) bool {
	set, _ := matcherSet(x.when)
	listed := []string(x.when.Kind)

	if len(listed) == 0 {
		listed = allKinds()
	}

	limits, reachable := kindLimits(), false

	var pending []Diagnostic

	for _, kind := range listed {
		var excluding []string

		for _, m := range limits {
			if _, ok := set[m.key]; ok && !slices.Contains(m.kinds, kind) {
				excluding = append(excluding, m.key+" applies to "+strings.Join(m.kinds, ", ")+" only")
			}
		}

		switch {
		case len(excluding) == 0:
			reachable = true
		case len(x.when.Kind) > 0:
			pending = append(pending, l.diagnostic(i, CodeKindNever, x.at+"/when/kind",
				clean(x.id)+" never matches kind "+kind+": "+strings.Join(excluding, "; ")))
		}
	}

	if !reachable {
		return false
	}

	l.out = append(l.out, pending...)

	return true
}

// contradictory reports a when block that no action can satisfy: a tag both required and
// excluded, only excluded tags among tags_any, a window both required and excluded, or only
// freezes that ended before the validation date.
func (l *linter) contradictory(w *When) bool {
	if slices.ContainsFunc(w.Tags, func(t string) bool { return slices.Contains(w.TagsNone, t) }) {
		return true
	}

	if len(w.TagsAny) > 0 && !slices.ContainsFunc(w.TagsAny, func(t string) bool { return !slices.Contains(w.TagsNone, t) }) {
		return true
	}

	t := w.Time
	if t == nil {
		return false
	}

	if slices.ContainsFunc(t.Within, func(n string) bool { return slices.Contains(t.Outside, n) }) {
		return true
	}

	return len(t.InFreeze) > 0 && !slices.ContainsFunc(t.InFreeze, func(n string) bool {
		k := slices.IndexFunc(l.e.Freezes, func(f Freeze) bool { return f.Name == n })

		return k < 0 || !l.ended(l.e.Freezes[k])
	})
}

// ended reports whether a freeze ended before the validation date.
func (l *linter) ended(f Freeze) bool {
	to, err := time.Parse("2006-01-02T15:04", f.To)

	return l.dated && err == nil && to.Before(l.today)
}

// layer checks what belongs to the document of layer i as a whole: expired freezes (POL-W021)
// and an unattended section with a rule in observe mode, or without rules in an observe
// document (POL-W023).
func (l *linter) layer(i int) {
	layer := l.e.Layers[i]
	d := layer.Doc

	if d.Time != nil {
		for j, f := range d.Time.Freezes {
			if l.ended(f) {
				to, _ := time.Parse("2006-01-02T15:04", f.To)
				l.report(i, CodeExpired, "/time/freezes/"+strconv.Itoa(j)+"/to", clean(f.Name)+" expired on "+to.Format(time.DateOnly)+" and is ignored")
			}
		}
	}

	// A rule takes the mode of its document unless it sets its own; one unattended rule in
	// effect in observe mode is enough, because that rule never blocks. mode: enforce on every
	// unattended rule is the remedy §9.1 names besides mode: enforce on the document.
	observe := func(r Rule) bool { return cmp.Or(r.Mode, layer.Mode) != ModeEnforce }

	if u := d.Unattended; u != nil && (slices.ContainsFunc(u.Rules, observe) || (len(u.Rules) == 0 && layer.Mode != ModeEnforce)) {
		l.report(i, CodeObserveUnattended, "/unattended",
			"the unattended section is in observe mode and never blocks; set mode: enforce so that unattended sessions fail closed")
	}
}

// titles reports each rule of layer i whose title, trimmed and compared case-insensitively,
// an earlier rule of the same document already has (POL-W024, A.3.3).
func (l *linter) titles(i int, rules []lintRule) {
	first := map[string]string{}

	for _, r := range rules {
		key := foldTitle(r.rule.Title)
		if key == "" {
			continue
		}

		if other, ok := first[key]; ok {
			l.report(i, CodeDuplicateTitle, r.at+"/title", clean(r.rule.ID)+" and "+clean(other)+" have the same title; a reader cannot tell them apart")

			continue
		}

		first[key] = r.rule.ID
	}
}

// foldTitle is the form in which two titles are compared: trimmed, and every letter replaced
// by the first of its case forms, so that σ and ς, or s and ſ, are one letter as in
// strings.EqualFold. The lower-case step also joins İ and i. A letter is never compared with
// a sequence of letters: ß and ss differ.
func foldTitle(title string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			least = min(least, next)
		}

		return least
	}, strings.ToLower(strings.TrimSpace(title)))
}

// rules lists the rules and unattended rules of layer i for the structural checks.
func (l *linter) rules(i int) []lintRule {
	layer := l.e.Layers[i]

	var out []lintRule

	add := func(prefix string, rules []Rule, unattended bool) {
		for j := range rules {
			r := &rules[j]
			set, ok := matcherSet(&r.When)

			if !ok {
				set = nil
			}

			mode := r.Mode
			if mode == "" {
				mode = layer.Mode
			}

			out = append(out, lintRule{layer: i, at: prefix + "/" + strconv.Itoa(j), rule: r, unattended: unattended, mode: mode, set: set})
		}
	}

	add("/rules", layer.Doc.Rules, false)

	if u := layer.Doc.Unattended; u != nil {
		add("/unattended/rules", u.Rules, true)
	}

	return out
}

// pairs compares the rules with each other: POL-W015 shadowed, POL-W016 conflicting and
// POL-W017 overlapping approver routes. A rule that relaxes another takes no part, and a rule
// that some rule relaxes shadows nothing.
func (l *linter) pairs(rules []lintRule, relaxed map[string]bool) {
	for j, r := range rules {
		if r.rule.Relaxes != "" {
			continue
		}

		shadowed := false

		for k, o := range rules {
			if k == j || o.rule.Relaxes != "" {
				continue
			}

			id, other := clean(r.rule.ID), clean(o.rule.ID)
			if o.layer != r.layer {
				other = clean(l.e.Layers[o.layer].Qualifier + o.rule.ID)
			}

			rs, os := strictness(r.rule.Then), strictness(o.rule.Then)
			same := o.layer == r.layer && o.unattended == r.unattended && covers(o.set, r.set) && covers(r.set, o.set)

			switch {
			case same && k < j && rs != os:
				stricter := r.rule.Then.Decision
				if rs < os {
					stricter = o.rule.Then.Decision
				}

				l.report(r.layer, CodeConflict, r.at+"/id", id+" and "+other+" match the same actions; the stricter ("+string(stricter)+") applies")
			case same && k > j:
				// Reported at the later rule of the pair.
			// At equal strictness the tie-break picks one rule and its ask options (timeout, hold,
			// grant_validity, …) apply, so r has no effect only when both say exactly the same.
			case !shadowed && (same || l.shadows(o, r, relaxed)) && (os > rs || reflect.DeepEqual(r.rule.Then, o.rule.Then)):
				shadowed = true

				l.report(r.layer, CodeShadowed, r.at+"/id", id+" has no effect: "+other+" always decides")
			}

			ra, oa := r.rule.Then.Ask.Approvers, o.rule.Then.Ask.Approvers
			if k < j && rs == os && r.rule.Then.Decision == DecisionAsk && ra != "" && oa != "" && ra != oa &&
				(covers(o.set, r.set) || covers(r.set, o.set)) {
				l.report(r.layer, CodeRouteTie, r.at+"/id", id+" and "+other+": the group of the rule chosen by the tie-break is used")
			}
		}
	}
}

// shadows reports whether o decides every action that r matches with at least r's strictness:
// o is of the same or a higher layer, applies wherever r does (a team overlay, the only
// document whose applies_to Merge keeps, shadows nothing outside itself), enforces when r
// enforces, is not relaxed by any rule, and its matcher set covers r's.
func (l *linter) shadows(o, r lintRule, relaxed map[string]bool) bool {
	ol, rl := l.e.Layers[o.layer], l.e.Layers[r.layer]

	switch {
	case relaxed[o.rule.ID], rank(ol.Layer) > rank(rl.Layer), ol.Layer == LayerTeam && o.layer != r.layer:
		return false
	case o.unattended && !r.unattended, o.mode != ModeEnforce && r.mode == ModeEnforce:
		return false
	}

	return strictness(o.rule.Then) >= strictness(r.rule.Then) && covers(o.set, r.set)
}

// notes reports the compile notes of the caller (POL-I002) at the rule they name. A note whose
// id names no rule of the documents is reported with its full id at the start of the highest
// document. Only a note for a built-in rule (builtin/…) or a default (default/…) is left out
// when no document has it: neither is a rule of the author, and the compile report lists both.
func (l *linter) notes() {
	for _, n := range l.opt.Notes {
		text, found := ": "+clean(n.Client)+": "+clean(n.Note), false

		for i, layer := range l.e.Layers {
			id, ok := strings.CutPrefix(n.RuleID, layer.Qualifier)
			if !ok {
				continue
			}

			entries := lintEntries(layer.Doc)
			if k := slices.IndexFunc(entries, func(x lintEntry) bool { return x.id == id }); k >= 0 {
				found = true

				l.report(i, CodeCompileNote, entries[k].at+"/id", clean(id)+text)
			}
		}

		if !found && !strings.HasPrefix(n.RuleID, "builtin/") && !strings.HasPrefix(n.RuleID, "default/") {
			l.out = append(l.out, Diagnostic{
				File: l.file(), Line: 1, Column: 1, Code: CodeCompileNote, Message: cmp.Or(clean(n.RuleID), "(no rule)") + text,
			})
		}
	}
}

// file is the file of the highest document that is not the built-in layer; empty without one.
func (l *linter) file() string {
	k := slices.IndexFunc(l.e.Layers, func(x EffectiveLayer) bool { return x.Layer != LayerBuiltin })
	if k < 0 {
		return ""
	}

	return l.e.Layers[k].Doc.File
}

// matcherSet returns the keys of a when block that are set, with their values as JSON. It
// returns false when the block cannot be encoded; such a block is compared with nothing.
func matcherSet(w *When) (map[string]json.RawMessage, bool) {
	b, err := json.Marshal(w)

	var m map[string]json.RawMessage
	if err != nil || json.Unmarshal(b, &m) != nil {
		return nil, false
	}

	for k, v := range m {
		if s := string(v); s == "null" || s == `""` || s == "[]" || s == "{}" {
			delete(m, k)
		}
	}

	return m, true
}

// covers reports whether the when block o matches every action that r matches, decided
// structurally: every key of o is in r, an OR list of r is included in o's, an AND list of o
// is included in r's, and any other value is equal. With path_in or file_exists in o every path
// key must be equal, because they depend on which paths the rule considers. A nil set covers
// nothing and is covered by nothing.
func covers(o, r map[string]json.RawMessage) bool {
	if o == nil || r == nil {
		return false
	}

	_, all := o["path_in"]
	_, exists := o["file_exists"]

	for _, k := range []string{"path_in", "path_any_in", "path_not_in", "path_glob", "path_op", "file_exists"} {
		if (all || exists) && !bytes.Equal(o[k], r[k]) {
			return false
		}
	}

	for k, ov := range o {
		rv, ok := r[k]

		switch {
		case !ok:
			return false
		case isOrKey(k) && !included(rv, ov):
			return false
		case isAndKey(k) && !included(ov, rv):
			return false
		case !isOrKey(k) && !isAndKey(k) && !bytes.Equal(ov, rv):
			return false
		}
	}

	return true
}

// included reports whether every element of the JSON list a is in the JSON list b.
func included(a, b json.RawMessage) bool {
	var as, bs []json.RawMessage
	if json.Unmarshal(a, &as) != nil || json.Unmarshal(b, &bs) != nil {
		return bytes.Equal(a, b)
	}

	return !slices.ContainsFunc(as, func(x json.RawMessage) bool {
		return !slices.ContainsFunc(bs, func(y json.RawMessage) bool { return bytes.Equal(x, y) })
	})
}
