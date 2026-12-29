// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	resyntax "regexp/syntax"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/secrets"
)

// Codes of policy-language A.9 that Check reports; POL-E020 to POL-E026 come from Merge.
const (
	CodeDuplicateID     = "POL-E010" // duplicate rule or exception id in one document
	CodeUnknownName     = "POL-E011" // unknown scope, host set, freeze or window name
	CodeRegex           = "POL-E012" // pattern is not valid RE2
	CodeSecretText      = "POL-E013" // reason or agent_hint matches a secret pattern
	CodeGlob            = "POL-E014" // invalid glob
	CodeRange           = "POL-E015" // duration out of range
	CodeTime            = "POL-E016" // freeze, window or time zone invalid
	CodeDowngrade       = "POL-E027" // classify entry lowers a built-in publish or outbound class
	CodeRelaxUnknown    = "POL-E030" // relaxes names no rule of a higher layer
	CodeRelaxFinal      = "POL-E031" // relaxes a final rule; also self-protection (US-3.11)
	CodeRelaxDenied     = "POL-E032" // not relaxable_by this layer, or not less strict
	CodeException       = "POL-E033" // exception dates
	CodeExceptionLayer  = "POL-E034" // relaxes_layer differs from the resolved layer
	CodeRegistryRelaxed = "POL-E040" // a rule relaxes a tool its own registry blocks
	CodeApprovers       = "POL-E041" // approver group unknown (Control publish)
	CodeApproversCLI    = "POL-W041" // approver group unknown (CLI)
	CodeTwoPerson       = "POL-E042" // two_person with allow_self_approval
	CodeAgentHint       = "POL-E043" // agent_hint suggests disabling Guard or contains a line break
	CodeSecretName      = "POL-E044" // title or description matches a secret pattern (A.3.3)
)

// maxExceptionDays is the longest exception, expires − granted_at (A.5.4 rule 4, FR-3.23).
const maxExceptionDays = 30

// ValidateOptions are what the caller knows beyond the documents, for Check.
type ValidateOptions struct {
	// Control is set when Control validates a document for publishing: an unknown approver
	// group is error POL-E041 there and warning POL-W041 on the CLI.
	Control bool
	// ApproverGroups are the approver groups of the organisation. On the CLI nil means that
	// they are not known and approver groups are not checked; with Control nil means none.
	ApproverGroups []string
	// Today is the validation date as YYYY-MM-DD, the default of an exception's granted_at;
	// lint reads it for POL-W014 and POL-W021.
	Today string
}

// lintEntry is a rule, an unattended rule or an exception of a document, with its JSON pointer.
type lintEntry struct {
	at, id, reason, hint, relaxes string
	title, description            string // of a rule; an exception has neither
	when                          *When
	then                          *Then
	exception                     *Exception
}

// lintEntries lists the rules, the unattended rules and the exceptions of d in document order.
func lintEntries(d *Document) []lintEntry {
	var out []lintEntry

	add := func(prefix string, rules []Rule) {
		for j := range rules {
			r := &rules[j]
			out = append(out, lintEntry{
				at: fmt.Sprintf("%s/%d", prefix, j), id: r.ID, reason: r.Reason, hint: r.AgentHint,
				title: r.Title, description: r.Description, relaxes: r.Relaxes, when: &r.When, then: &r.Then,
			})
		}
	}

	add("/rules", d.Rules)

	if d.Unattended != nil {
		add("/unattended/rules", d.Unattended.Rules)
	}

	for j := range d.Exceptions {
		x := &d.Exceptions[j]
		out = append(out, lintEntry{
			at: fmt.Sprintf("/exceptions/%d", j), id: x.ID, reason: x.Reason, relaxes: x.Relaxes,
			when: &x.When, then: &x.Then, exception: x,
		})
	}

	return out
}

// validator holds the state of one Check.
type validator struct {
	e   *Effective
	opt ValidateOptions
	i   int // the layer being validated
	out []Diagnostic
}

// Check runs the semantic checks of A.9 from POL-E010 to POL-E044 over the documents of an
// effective policy and returns them with the diagnostics of Merge, sorted by file and
// position. Every message carries the file, line and column of the key it is about. Validate
// runs it as its second stage.
func Check(e *Effective, opt ValidateOptions) []Diagnostic {
	v := &validator{e: e, opt: opt}

	for i := range e.Layers {
		v.i = i
		v.layer()
	}

	out := slices.Concat(e.Diagnostics, v.out)
	slices.SortStableFunc(out, func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column),
			cmp.Compare(a.Code, b.Code), cmp.Compare(a.Message, b.Message))
	})

	return out
}

// report adds a message about the key that pointer names in the document being validated.
func (v *validator) report(code, pointer, message string) {
	d := v.e.Layers[v.i].Doc
	line, column, _ := d.Position(pointer)
	v.out = append(v.out, Diagnostic{File: d.File, Line: line, Column: column, Code: code, Message: message})
}

// layer validates the document of layer v.i.
func (v *validator) layer() {
	l := v.e.Layers[v.i]
	d, names, seen := l.Doc, v.defined(), map[string]bool{}
	credentials := v.secrets()

	for _, x := range lintEntries(d) {
		if seen[x.id] {
			v.report(CodeDuplicateID, x.at+"/id", "duplicate id "+clean(x.id))
		}

		seen[x.id] = true

		v.when(x.when, x.at+"/when", names)
		v.then(x.then, x.at+"/then")

		for _, f := range []struct{ code, key, text string }{
			{CodeSecretText, "reason", x.reason},
			{CodeSecretText, "agent_hint", x.hint},
			{CodeSecretName, "title", x.title},
			{CodeSecretName, "description", x.description},
		} {
			if len(credentials.Detect(f.text, "")) > 0 {
				v.report(f.code, x.at+"/"+f.key, f.key+" of "+clean(x.id)+" contains a credential-shaped value")
			}
		}

		hint := strings.ToLower(x.hint)
		if strings.ContainsAny(hint, "\r\n\v\f\u0085\u2028\u2029") || slices.ContainsFunc([]string{"pause", "remove", "except", "trust", "--dangerously"}, func(fragment string) bool {
			return strings.Contains(hint, fragment)
		}) {
			v.report(CodeAgentHint, x.at+"/agent_hint", "agent_hint of "+clean(x.id)+" suggests switching Guard off; agent-facing text must not")
		}

		if x.relaxes != "" {
			v.relax(x)
		}

		if x.exception != nil {
			v.dates(x)
		}

		if (l.Layer == LayerUser || l.Layer == LayerRepo) && x.then.Decision != DecisionBlocked && v.touchesGuard(x.when) {
			v.report(CodeRelaxFinal, x.at+"/then", clean(x.id)+" can allow writes to the guard scope"+v.guardRule()+": self-protection cannot be relaxed")
		}
	}

	v.registry(d)
	v.registryRelaxed(d)
	v.sets(d)
	v.time(d.Time)
	v.classify(l)
}

// visible reports whether the document of layer v.i may use what l defines: l is of a higher
// layer or of the same one. A layer can hold several documents, as the user policy and the
// user's exceptions do; the overlays of two teams are not one layer here, because neither team
// sees the document of the other.
func (v *validator) visible(l EffectiveLayer) bool {
	own := v.e.Layers[v.i]

	return l.Qualifier == own.Qualifier || rank(l.Layer) < rank(own.Layer)
}

// defined returns the scope, host set, freeze and window names of the documents that the
// document of layer v.i can use, keyed by namespace and name, and the built-in scopes.
func (v *validator) defined() map[string]bool {
	m := map[string]bool{}
	for _, s := range []string{action.ScopeWorkspace, action.ScopeHome, action.ScopeTemp, action.ScopeSecrets, action.ScopeGuard} {
		m["scopes\x00"+s] = true
	}

	for _, l := range v.e.Layers {
		if !v.visible(l) {
			continue
		}

		for n := range l.Doc.Scopes {
			m["scopes\x00"+n] = true
		}

		for n := range l.Doc.Hosts {
			m["hosts\x00"+n] = true
		}

		if t := l.Doc.Time; t != nil {
			for _, f := range t.Freezes {
				m["freezes\x00"+f.Name] = true
			}

			for n := range t.Windows {
				m["windows\x00"+n] = true
			}
		}
	}

	return m
}

// secrets returns the built-in secret patterns with the custom patterns of the documents that
// the document of layer v.i can use, for POL-E013 and POL-E044. A custom pattern of the
// document that the detection refuses although it is RE2 is reported (POL-E012), so that a
// pattern without effect is never silent. min_length and entropy_min apply as in detection.
func (v *validator) secrets() *secrets.Set {
	var (
		custom []secrets.Custom
		at     []string // the pointer of an own pattern; empty for one of another document
	)

	others := map[string]bool{} // the names that the documents before this one define

	for i, l := range v.e.Layers {
		if !v.visible(l) || l.Doc.Secrets == nil {
			continue
		}

		for j, c := range l.Doc.Secrets.Custom {
			// POL-E012 by sets, and POL-E024 by Merge.
			if !matcherRegexCompiles(c.Regex) || i == v.i && others[c.Name] {
				continue
			}

			x, pointer := secrets.Custom{Name: c.Name, Regex: c.Regex}, ""
			if c.MinLength != nil {
				x.MinLength = *c.MinLength
			}

			if c.EntropyMin != nil {
				x.EntropyMin = float64(*c.EntropyMin) / 100
			}

			if i == v.i {
				pointer = fmt.Sprintf("/secrets/custom/%d/regex", j)
			} else {
				others[c.Name] = true
			}

			custom, at = append(custom, x), append(at, pointer)
		}
	}

	if len(custom) == 0 {
		return secrets.Default()
	}

	if set, err := secrets.NewSet(secrets.Patterns(), custom, nil, nil); err == nil {
		return set
	}

	// At least one pattern is refused: keep the others.
	set, kept := secrets.Default(), []secrets.Custom(nil)

	for k, c := range custom {
		next, err := secrets.NewSet(secrets.Patterns(), append(slices.Clip(kept), c), nil, nil)

		switch {
		case err == nil:
			set, kept = next, append(kept, c)
		case at[k] != "":
			v.report(CodeRegex, at[k], "secrets.custom.regex: custom:"+clean(c.Name)+
				" is refused: it matches the empty string or a value that is not a secret, or repeats a name")
		}
	}

	return set
}

// when checks the names (POL-E011), regular expressions (POL-E012) and globs (POL-E014) of a
// when block at the pointer at.
func (v *validator) when(w *When, at string, names map[string]bool) {
	for _, ref := range []struct {
		key, space string
		list       []string
	}{
		{"path_in", "scopes", w.PathIn},
		{"path_any_in", "scopes", w.PathAnyIn},
		{"path_not_in", "scopes", w.PathNotIn},
		{"host_in", "hosts", w.HostIn},
		{"host_any_in", "hosts", w.HostAnyIn},
		{"host_not_in", "hosts", w.HostNotIn},
	} {
		v.names(at+"/"+ref.key, ref.space, ref.list, names)
	}

	if t := w.Time; t != nil {
		v.names(at+"/time/in_freeze", "freezes", t.InFreeze, names)
		v.names(at+"/time/within", "windows", t.Within, names)
		v.names(at+"/time/outside", "windows", t.Outside, names)
	}

	if w.CommandRegex != "" {
		v.regex(at+"/command_regex", "command_regex", w.CommandRegex)
	}

	for key, globs := range map[string][]string{
		"native_tool": w.NativeTool, "program": w.Program, "subcommand": w.Subcommand, "args_match": w.ArgsMatch,
		"args_match_none": w.ArgsMatchNone, "repo": w.Repo, "branch": w.Branch, "path_glob": w.PathGlob,
	} {
		v.globs(at+"/"+key, key, globs, key != "path_glob")
	}

	if m := w.MCP; m != nil {
		v.globs(at+"/mcp/server", "mcp.server", m.Server, true)
		v.globs(at+"/mcp/tool", "mcp.tool", m.Tool, true)

		for _, k := range slices.Sorted(maps.Keys(m.ArgMatches)) {
			v.regex(at+"/mcp/arg_matches/"+token(k), "mcp.arg_matches", m.ArgMatches[k])
		}
	}
}

// names reports each name of list that names does not define in space (POL-E011).
func (v *validator) names(at, space string, list []string, names map[string]bool) {
	for k, n := range list {
		if !names[space+"\x00"+n] {
			v.report(CodeUnknownName, fmt.Sprintf("%s/%d", at, k), clean(n)+" is not defined in this or a higher layer")
		}
	}
}

// regex reports a pattern that RE2 refuses (POL-E012). The message names the kind of error,
// never the pattern. A pattern over maxPatternBytes is reported and not compiled.
func (v *validator) regex(at, key, pattern string) {
	if len(pattern) > maxPatternBytes {
		v.report(CodeRegex, at, fmt.Sprintf("%s: longer than %d bytes", key, maxPatternBytes))

		return
	}

	_, err := regexp.Compile(pattern)

	var serr *resyntax.Error

	switch {
	case errors.As(err, &serr):
		v.report(CodeRegex, at, key+": "+string(serr.Code)+"; look-around and back-references are not available")
	case err != nil:
		v.report(CodeRegex, at, key+": cannot be compiled; look-around and back-references are not available")
	}
}

// globs reports each glob of list that cannot be compiled (POL-E014). A word glob is compiled
// word by word, as the argument matchers split it at blanks; any other glob is compiled whole.
func (v *validator) globs(at, key string, list []string, word bool) {
	for k, g := range list {
		words := []string{g}
		if word && strings.HasPrefix(key, "args_match") {
			words = strings.Fields(g)
		}

		detail := ""

		switch {
		case len(g) > maxPatternBytes:
			detail = fmt.Sprintf("longer than %d bytes", maxPatternBytes)
		case len(words) == 0:
			detail = "holds no word"
		case slices.ContainsFunc(words, func(w string) bool { return globRegexp(w, word) == nil }):
			detail = "a brace is not closed"
		case key == "path_glob" || key == "scopes":
			detail = pathGlobError(g)
		}

		if detail != "" {
			v.report(CodeGlob, fmt.Sprintf("%s/%d", at, k), key+": "+detail)
		}
	}
}

// pathGlobError returns why the path matcher refuses a glob on every operating system, or "".
// The device is not known here, so a glob that one system accepts (a Windows path with
// backslashes) is not an error. A leading "~", ${workspace}, ${home} or ${temp} stands for a
// directory, as in Matcher.pathGlobs, so that compiling reads neither the home directory nor
// the file system.
func pathGlobError(glob string) string {
	for _, variable := range []string{"~", "${workspace}", "${home}", "${temp}"} {
		rest, ok := strings.CutPrefix(glob, variable)
		if !ok {
			continue
		}

		if variable == "~" && rest != "" && !strings.ContainsAny(rest[:1], `/\`) {
			return "a tilde that is not the known home directory"
		}

		glob = "/d" + rest

		break
	}

	detail := ""

	for _, system := range []string{"windows", "darwin", "linux"} {
		_, err := action.CompileGlob(glob, action.PathContext{OS: system})
		if err == nil {
			return ""
		}

		detail = strings.TrimPrefix(err.Error(), action.ErrBadGlob.Error()+": ")
	}

	return detail
}

// then checks the ask options of a decision: the ranges (POL-E015), the approver group
// (POL-E041, POL-W041) and two_person with allow_self_approval (POL-E042).
func (v *validator) then(t *Then, at string) {
	if t.Decision != DecisionAsk {
		return
	}

	a, at := t.Ask, at+"/ask"

	for _, r := range []struct {
		key      string
		value    *Duration
		min, max Duration
		text     string
	}{
		{"timeout", a.Timeout, MinTimeout, MaxTimeout, "1m and 240m"},
		{"hold", a.Hold, MinHold, MaxHold, "0s and 110s"},
		{"grant_validity", a.GrantValidity, MinGrantValidity, MaxGrantValidity, "60s and 900s"},
	} {
		if r.value != nil && (*r.value < r.min || *r.value > r.max) {
			v.report(CodeRange, at+"/"+r.key, r.key+" must be between "+r.text)
		}
	}

	if a.Approvers != "" && (v.opt.Control || v.opt.ApproverGroups != nil) && !slices.Contains(v.opt.ApproverGroups, a.Approvers) {
		v.report(map[bool]string{true: CodeApprovers, false: CodeApproversCLI}[v.opt.Control], at+"/approvers",
			"approver group "+clean(a.Approvers)+" does not exist")
	}

	if a.TwoPerson && a.AllowSelfApproval {
		v.report(CodeTwoPerson, at+"/allow_self_approval", "two_person and allow_self_approval exclude each other")
	}
}

// target finds the rule that relaxes names: the rule with that id in the nearest layer above
// layer v.i (A.3), among its rules and unattended rules.
func (v *validator) target(relaxes string) (EffectiveLayer, Rule, bool) {
	own := rank(v.e.Layers[v.i].Layer)

	for _, l := range slices.Backward(v.e.Layers) {
		if rank(l.Layer) >= own {
			continue
		}

		rules := l.Doc.Rules
		if l.Doc.Unattended != nil {
			rules = slices.Concat(rules, l.Doc.Unattended.Rules)
		}

		if j := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == relaxes }); j >= 0 {
			return l, rules[j], true
		}
	}

	return EffectiveLayer{}, Rule{}, false
}

// relax checks what x relaxes (POL-E030, POL-E031, POL-E032) and, for an exception, its
// relaxes_layer (POL-E034).
func (v *validator) relax(x lintEntry) {
	l, t, found := v.target(x.relaxes)
	if !found {
		v.report(CodeRelaxUnknown, x.at+"/relaxes", clean(x.id)+" relaxes unknown rule "+clean(x.relaxes))

		return
	}

	layer, target := strings.TrimSuffix(l.Qualifier, "/"), l.Qualifier+t.ID

	if x.exception != nil && x.exception.RelaxesLayer != "" && x.exception.RelaxesLayer != layer {
		v.report(CodeExceptionLayer, x.at+"/relaxes_layer",
			"exception "+clean(x.id)+": "+clean(t.ID)+" is defined in "+layer+", not "+clean(x.exception.RelaxesLayer))
	}

	switch {
	case t.Final || l.Layer == LayerBuiltin:
		v.report(CodeRelaxFinal, x.at+"/relaxes", clean(x.id)+" relaxes a final rule ("+clean(target)+")")
	case !slices.Contains(t.RelaxableBy, v.e.Layers[v.i].Layer) || strictness(*x.then) >= strictness(t.Then):
		v.report(CodeRelaxDenied, x.at+"/relaxes", clean(x.id)+" is not permitted to relax "+clean(target))
	}
}

// dates checks the validity period of an exception (POL-E033): granted_at, or the validation
// date when it is absent, and expires are dates and at most 30 days apart, and expires is at
// most 30 days after the validation date when that is known (FR-3.23), so that a forward-dated
// granted_at cannot stretch the window.
func (v *validator) dates(x lintEntry) {
	ex := x.exception
	granted, errGranted := time.Parse(time.DateOnly, cmp.Or(ex.GrantedAt, v.opt.Today))
	expires, errExpires := time.Parse(time.DateOnly, ex.Expires)
	today, errToday := time.Parse(time.DateOnly, v.opt.Today)
	ahead := int(expires.Sub(today).Hours() / 24)
	report := func(key, detail string) { v.report(CodeException, x.at+key, "exception "+clean(x.id)+": "+detail) }

	switch days := int(expires.Sub(granted).Hours() / 24); {
	case ex.Reason == "" || ex.Expires == "":
		report("", "reason and expires are required")
	case errGranted != nil && ex.GrantedAt == "":
		report("", "granted_at is absent and the validation date is not known")
	case errGranted != nil:
		report("/granted_at", "granted_at is not a valid date")
	case errExpires != nil:
		report("/expires", "expires is not a valid date")
	case days < 0:
		report("/expires", "expires is before granted_at")
	case days > maxExceptionDays:
		report("/expires", fmt.Sprintf("expires is %d days after granted_at; at most %d are allowed", days, maxExceptionDays))
	case errToday == nil && ahead > maxExceptionDays:
		report("/expires", fmt.Sprintf("expires is %d days after the validation date; at most %d are allowed", ahead, maxExceptionDays))
	}
}

// touchesGuard reports whether a when block can match a write into the protected set of
// guard-runtime §10.1. It fails closed: a rule that can match a file write and has no path
// matcher, a scope that is home, workspace, guard or unknown, and a glob that is not shown to
// stay outside the set are all reported. Only path_not_in: [guard] and path_op: read exclude.
func (v *validator) touchesGuard(w *When) bool {
	writes := len(w.Kind) == 0 || slices.ContainsFunc(w.Kind, func(k string) bool {
		return k == "file_write" || k == "shell" || k == "mcp_call"
	})
	if !writes || w.PathOp == "read" || slices.Contains(w.PathNotIn, action.ScopeGuard) {
		return false
	}

	if len(w.PathIn)+len(w.PathAnyIn)+len(w.PathGlob) == 0 {
		// A matcher on a field that a file write does not have never matches one (A.3.2 rule 2).
		other := len(w.Class)+len(w.Tags)+len(w.TagsAny)+len(w.TagsNone)+len(w.Program)+len(w.Subcommand)+len(w.ArgsMatch)+len(w.ArgsMatchNone)+len(w.CommandExact)+
			len(w.HostIn)+len(w.HostAnyIn)+len(w.HostNotIn)+len(w.Scheme)+len(w.Port) > 0 || w.CommandRegex != "" || w.MCP != nil

		return !other && (len(w.Kind) == 0 || slices.Contains(w.Kind, "file_write"))
	}

	scopes := func(list []string) bool { return len(list) == 0 || slices.ContainsFunc(list, v.scopeReachesGuard) }

	return scopes(w.PathIn) && scopes(w.PathAnyIn) && (len(w.PathGlob) == 0 || slices.ContainsFunc(w.PathGlob, globReachesGuard))
}

// guardRule names, for the self-protection message, the final rule of the built-in layer that
// blocks file writes into the scope guard. It is "" when the documents hold none, as when a
// policy is validated without the built-in layer: the message then names no rule.
func (v *validator) guardRule() string {
	for _, l := range v.e.Layers {
		if l.Layer != LayerBuiltin {
			continue
		}

		for _, r := range l.Doc.Rules {
			if r.Final && r.Then.Decision == DecisionBlocked && r.When.PathOp != "read" &&
				(len(r.When.Kind) == 0 || slices.Contains(r.When.Kind, "file_write")) &&
				slices.Contains(r.When.PathAnyIn, action.ScopeGuard) {
				return ", which " + clean(l.Qualifier+r.ID) + " blocks"
			}
		}
	}

	return ""
}

// scopeReachesGuard reports whether the scope name can hold a member of the protected set: the
// built-in scopes guard, home and workspace do; temp and secrets do not; a custom scope does
// when one of its globs does in any layer; an unknown name does (fail closed).
func (v *validator) scopeReachesGuard(name string) bool {
	switch name {
	case action.ScopeTemp, action.ScopeSecrets:
		return false
	case action.ScopeGuard, action.ScopeHome, action.ScopeWorkspace:
		return true
	}

	found := false

	for _, l := range v.e.Layers {
		globs, ok := l.Doc.Scopes[name]
		if ok && slices.ContainsFunc(globs, globReachesGuard) {
			return true
		}

		found = found || ok
	}

	return !found
}

// guardMembers are the members of the protected set of guard-runtime §10.1 in lower case,
// matched at any depth (a repository or a home directory can lie anywhere). A last segment
// "**" marks a directory. Host-specific manifest paths are unavailable to this lint check.
func guardMembers() []string {
	return []string{
		".secruna/**", "etc/secruna/**", "cellar/secruna/**", "node_modules/@secruna/**",
		"var/db/secruna/**", "var/lib/secruna/**", "programdata/secruna/**", "secruna/sync",
		"tasks/secruna/**", "secruna-guard/**",
		"library/launchagents/com.secruna.sync.plist",
		".config/systemd/user/secruna-sync.service", ".config/systemd/user/secruna-sync.timer",
		".claude/settings.json", ".claude/settings.local.json",
		".cursor/hooks.json", ".cursor/cli.json", ".cursor/cli-config.json",
		".codex/config.toml", ".codex/hooks.json",
		"application support/claudecode/**", "etc/claude-code/**", "etc/codex/**",
		"application support/cursor/hooks.json", "etc/cursor/hooks.json", "programdata/cursor/hooks.json",
		"program files/claudecode/**", "programdata/openai/codex/**",
	}
}

// globReachesGuard reports whether a path glob can match a member of the protected set. The
// glob is compared segment by segment, case-folded and cleaned of "", "." and ".." as the path
// matcher cleans it; a segment with "**" reaches every member. A segment that does not compile
// and a brace that can stand for one of the cleaned segments count as reaching (fail closed).
func globReachesGuard(glob string) bool {
	// Backslashes can be escapes or Windows separators. Negated classes can consume a
	// separator in globRegexp. Neither can be proved disjoint by splitting on slash.
	// A glob over maxPatternBytes is not compiled and counts as reaching.
	if len(glob) > maxPatternBytes || strings.ContainsAny(glob, `\`) || strings.Contains(glob, "[!") || strings.Contains(glob, "[^") {
		return true
	}

	glob = strings.NewReplacer("${home}", "~", "${workspace}", "/ws", "${temp}", "/tmp").Replace(strings.ToLower(glob))

	// Before the glob is cleaned, because a brace over several segments is not a path.
	for s := range strings.SplitSeq(glob, "/") {
		re := globRegexp(s, false)
		if re == nil || strings.Contains(s, "{") && slices.ContainsFunc([]string{"", ".", ".."}, re.MatchString) {
			return true
		}
	}

	segments := strings.Split(path.Clean(glob), "/")
	res := make([]*regexp.Regexp, len(segments))

	for i, s := range segments {
		if res[i] = globRegexp(s, false); res[i] == nil || strings.Contains(s, "**") {
			return true
		}
	}

	reaches := func(res []*regexp.Regexp, member []string) bool {
		for k, name := range member {
			if name == "**" {
				return true
			}

			if k >= len(res) || !res[k].MatchString(name) {
				return false
			}
		}

		return len(res) == len(member)
	}

	for _, m := range guardMembers() {
		for i := range res {
			if reaches(res[i:], strings.Split(m, "/")) {
				return true
			}
		}
	}

	return false
}

// registry checks the decisions of the registry of d (POL-E015, POL-E041, POL-E042).
func (v *validator) registry(d *Document) {
	if d.MCP == nil {
		return
	}

	for _, name := range slices.Sorted(maps.Keys(d.MCP.Servers)) {
		s, at := d.MCP.Servers[name], "/mcp/servers/"+token(name)
		if s.Default != nil {
			v.then(s.Default, at+"/default")
		}

		for _, tool := range slices.Sorted(maps.Keys(s.Tools)) {
			t := s.Tools[tool]
			v.then(&t, at+"/tools/"+token(tool))
		}
	}
}

// registryRelaxed reports the rules of the document of layer v.i that relax a tool that a
// registry of the same layer blocks (POL-E040), in any document of the layer (see visible). A
// tool that two documents block is reported once.
func (v *validator) registryRelaxed(d *Document) {
	var (
		list  = lintEntries(d)
		own   = v.e.Layers[v.i].Qualifier
		start = len(v.out)
	)

	for _, l := range v.e.Layers {
		if l.Qualifier != own || l.Doc.MCP == nil {
			continue
		}

		for _, name := range slices.Sorted(maps.Keys(l.Doc.MCP.Servers)) {
			for _, x := range list {
				v.relaxesBlocked(x, name, l.Doc.MCP.Servers[name])
			}
		}
	}

	found := slices.Clone(v.out[start:])
	v.out = v.out[:start]

	for _, diag := range found {
		if !slices.Contains(v.out[start:], diag) {
			v.out = append(v.out, diag)
		}
	}
}

// relaxesBlocked reports x when it relaxes towards a tool of server that the registry entry s
// blocks (POL-E040): a tools key that is blocked and that a tool of x matches or falls under,
// or, under a blocked server default, a tool of x that no key covers or, when x names no tool,
// every unlisted tool ("<server>.*"). A rule without a server list can match every server. Two
// globs of which neither covers the other ("*_repo", "delete_*") are not compared; the blocked
// entry is final at evaluation in any case.
func (v *validator) relaxesBlocked(x lintEntry, server string, s MCPServer) {
	m := x.when.MCP
	if x.relaxes == "" || m == nil || x.then.Decision == DecisionBlocked || (len(m.Server) > 0 && !anyGlob(m.Server, server, true)) {
		return
	}

	keys := slices.Sorted(maps.Keys(s.Tools))
	blocked := func(key string) bool { return s.Tools[key].Decision == DecisionBlocked }
	byDefault := s.Default != nil && s.Default.Decision == DecisionBlocked

	var tools []string

	for _, key := range keys {
		if blocked(key) && (len(m.Tool) == 0 || anyGlob(m.Tool, key, true)) {
			tools = append(tools, key)
		}
	}

	// The keys that cover a tool, as resolveAt reads them: the key equal to its name, otherwise
	// every glob that matches it, of which the strictest decides, otherwise the server default.
	for _, tool := range m.Tool {
		if _, listed := s.Tools[tool]; listed && !isGlob(tool) {
			continue // decided by the key itself, above
		}

		covering := slices.DeleteFunc(slices.Clone(keys), func(key string) bool {
			return key != tool && !anyGlob([]string{key}, tool, true)
		})
		if len(covering) == 0 && byDefault {
			tools = append(tools, tool)
		}

		tools = append(tools, slices.DeleteFunc(covering, func(key string) bool { return !blocked(key) })...)
	}

	if len(m.Tool) == 0 && byDefault {
		tools = append(tools, "*")
	}

	slices.Sort(tools)

	for _, tool := range slices.Compact(tools) {
		v.report(CodeRegistryRelaxed, x.at+"/relaxes", "registry entry "+clean(server)+"."+clean(tool)+" is blocked and cannot be relaxed")
	}
}

// sets checks the globs of the custom scopes and of applies_to (POL-E014) and the regular
// expressions of the custom secret patterns (POL-E012) of d.
func (v *validator) sets(d *Document) {
	for _, name := range slices.Sorted(maps.Keys(d.Scopes)) {
		v.globs("/scopes/"+token(name), "scopes", d.Scopes[name], false)
	}

	if d.AppliesTo != nil {
		v.globs("/applies_to/repos", "applies_to.repos", d.AppliesTo.Repos, false)
	}

	if d.Secrets != nil {
		for j, c := range d.Secrets.Custom {
			v.regex(fmt.Sprintf("/secrets/custom/%d/regex", j), "secrets.custom.regex", c.Regex)
		}
	}
}

// time checks the zone, the freezes and the windows of a time block (POL-E016), as the matcher
// compiles them: a freeze is compared in the zone, and a window is not empty.
func (v *validator) time(t *Time) {
	if t == nil {
		return
	}

	zone, err := time.LoadLocation(t.Zone) // UTC when absent
	if err != nil || t.Zone == "Local" {
		v.report(CodeTime, "/time/zone", "time.zone is not a known time zone")

		zone = time.UTC
	}

	const layout = "2006-01-02T15:04"

	for j, f := range t.Freezes {
		from, errFrom := time.ParseInLocation(layout, f.From, zone)
		to, errTo := time.ParseInLocation(layout, f.To, zone)

		switch at := fmt.Sprintf("/time/freezes/%d/from", j); {
		case errFrom != nil || errTo != nil:
			v.report(CodeTime, at, "freeze "+clean(f.Name)+": from and to are not YYYY-MM-DDTHH:MM")
		case !from.Before(to):
			v.report(CodeTime, at, "freeze "+clean(f.Name)+": from is not before to")
		}
	}

	for _, name := range slices.Sorted(maps.Keys(t.Windows)) {
		from, to, _ := strings.Cut(t.Windows[name].Hours, "-")
		start, okStart := clock(from)
		end, okEnd := clock(to)

		switch at := "/time/windows/" + token(name) + "/hours"; {
		case !okStart || !okEnd || start == 24*60:
			v.report(CodeTime, at, "window "+clean(name)+": hours are not HH:MM-HH:MM")
		case start == end:
			v.report(CodeTime, at, "window "+clean(name)+": starts and ends at the same time")
		}
	}
}

// classify reports each classify entry of layer l that lowers a built-in publish or outbound
// class that no allow_classify_downgrade of a higher layer permits for l (POL-E027), through
// the overlap check of pkg/classify. An entry that cannot be compared is reported too.
func (v *validator) classify(l EffectiveLayer) {
	if len(l.Doc.Classify) == 0 || l.Layer == LayerBuiltin {
		return
	}

	table, tableErr := classify.Builtin()
	if tableErr == nil {
		table = table.Clone()

		for _, h := range v.e.Layers {
			if (h.Layer != LayerOrg && h.Layer != LayerSystem) || rank(h.Layer) >= rank(l.Layer) {
				continue // A.2.1: only org/system may grant, and only to lower layers
			}

			for _, g := range h.Doc.AllowClassifyDowngrade {
				by := make([]string, len(g.By))
				for k, b := range g.By {
					by[k] = string(b)
				}

				// A grant that AllowDowngrade refuses permits nothing, which is the strict outcome.
				_ = table.AllowDowngrade(string(h.Layer), g.Entry, by...)
			}
		}
	}

	for j, c := range l.Doc.Classify {
		at := fmt.Sprintf("/classify/%d/class", j)

		overlaps, err := []classify.Overlap(nil), tableErr
		if err == nil {
			overlaps, err = table.Overlaps(classify.PolicyEntry{
				Program: c.Program, Subcommand: c.Subcommand, ArgsMatch: c.ArgsMatch, Class: classify.Class(c.Class), Tags: c.Tags,
			})
		}

		if err != nil {
			v.report(CodeDowngrade, at, "classify entry cannot be compared with the built-in classes")

			continue
		}

		if k := slices.IndexFunc(overlaps, func(o classify.Overlap) bool {
			return o.Lowers && !table.DowngradeAllowed(o.Entry, string(l.Layer))
		}); k >= 0 {
			v.report(CodeDowngrade, at, "classify entry lowers built-in class of "+clean(strings.TrimSpace(overlaps[k].Program+" "+overlaps[k].Subcommand)))
		}
	}
}
