// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// The weakening kinds of policy-language C.13 that WeakeningSummary detects. It does not detect
// top_rule_added and top_rule_widened: a new or wider rule of the organisation document that is less strict
// than blocked yields no entry.
const (
	WeakStageModeObserve = "stage_mode_observe"
	WeakRuleModeObserve  = "rule_mode_observe"
	WeakRuleRemoved      = "rule_removed"
	WeakRuleLoosened     = "rule_loosened"
	WeakFinalRemoved     = "final_removed"
	WeakRelaxationAdded  = "relaxation_added"
	WeakSkipNativePrompt = "skip_native_prompt_added"
	WeakDefaultLoosened  = "default_loosened"
	WeakMCPUnlisted      = "mcp_unlisted_loosened"
	WeakAllowPause       = "allow_pause_enabled"
	WeakOnErrorAllow     = "on_error_allow"
	WeakIntrospection    = "introspection_allowed"
	WeakNativeLock       = "native_lock_removed"
	WeakSecretPattern    = "secret_pattern_disabled"

	// The structural kinds: they compare what is written and evaluate nothing, so a change that cannot be
	// ordered is reported.
	WeakRuleNarrowed      = "rule_narrowed"
	WeakScopeNarrowed     = "scope_narrowed"
	WeakFreezeRemoved     = "freeze_removed"
	WeakClassifyDowngrade = "classify_downgrade"
	WeakMCPRegistry       = "mcp_registry_loosened"
)

// Weakening is one entry of a weakening summary (C.13). Old and New are policy text, never action
// data. WeakeningSummary leaves Stage and Teams empty; the caller that pairs the policies sets them.
type Weakening struct {
	Kind    string   `json:"kind"`
	Stage   int      `json:"stage"`
	Teams   []string `json:"teams"`
	Element string   `json:"element"`
	Old     string   `json:"old"`
	New     string   `json:"new"`
	Summary string   `json:"summary"`
}

// WeakeningSide is one side of a comparison: the documents a device of one team merges and the mode
// of the rollout stage it is in (empty without a stage).
type WeakeningSide struct {
	Sources   []Source
	StageMode Mode
}

// weakRule is a rule of an effective policy with its effective mode.
type weakRule struct {
	rule  Rule
	mode  Mode
	layer string // the qualifier of its document
}

// WeakeningSummary compares the effective policy of next with that of prev and returns the entries that
// make next less strict, sorted by element and kind. It is pure and does not evaluate actions; moving
// from observe to enforce, adding rules and tightening yield no entry.
func WeakeningSummary(prev, next WeakeningSide) []Weakening {
	eo := Merge(prev.Sources, MergeOptions{RepoTrusted: true, StageMode: prev.StageMode})
	en := Merge(next.Sources, MergeOptions{RepoTrusted: true, StageMode: next.StageMode})
	var out []Weakening
	add := func(kind, element, from, to, what string) {
		out = append(out, Weakening{
			Kind: kind, Teams: []string{}, Element: element, Old: from, New: to,
			Summary: fmt.Sprintf("%s %s changed from %q to %q.", what, element, from, to),
		})
	}

	stageFlip := prev.StageMode == ModeEnforce && next.StageMode == ModeObserve
	if stageFlip {
		add(WeakStageModeObserve, "stage.mode", string(prev.StageMode), string(next.StageMode), "Rollout stage mode")
	}

	ro, rn := weakRules(eo), weakRules(en)
	renamed := map[string]bool{}
	for _, id := range sortedKeys(ro) {
		o := ro[id]
		n, ok := rn[id]
		if !ok {
			if n, ok = renameOf(o, ro, rn); ok {
				renamed[n.layer+n.rule.ID] = true
			}
		}
		if !ok {
			if o.rule.Then.Decision != DecisionAuto {
				add(WeakRuleRemoved, id, thenText(o.rule.Then), "absent", "Rule")
			}
			continue
		}
		if o.mode == ModeEnforce && n.mode == ModeObserve && (!stageFlip || n.rule.Mode != "") {
			add(WeakRuleModeObserve, id, string(o.mode), string(n.mode), "Rule mode of")
		}
		if what, from, to := loosened(o.rule.Then, n.rule.Then); what != "" {
			add(WeakRuleLoosened, id, from, to, "Rule ("+what+")")
		}
		if !o.rule.Then.SkipNativePrompt && n.rule.Then.SkipNativePrompt {
			add(WeakSkipNativePrompt, id, thenText(o.rule.Then), thenText(n.rule.Then), "Rule")
		}
		if o.rule.Final && !n.rule.Final || slices.ContainsFunc(n.rule.RelaxableBy, func(l Layer) bool { return !slices.Contains(o.rule.RelaxableBy, l) }) {
			add(WeakFinalRemoved, id, fmt.Sprintf("final %v, relaxable_by %v", o.rule.Final, o.rule.RelaxableBy), fmt.Sprintf("final %v, relaxable_by %v", n.rule.Final, n.rule.RelaxableBy), "Rule finality of")
		}
		if o.rule.Then.Decision != DecisionAuto && narrows(o.rule.When, n.rule.When) {
			add(WeakRuleNarrowed, id, whenText(o.rule.When), whenText(n.rule.When), "Condition of rule")
		}
	}
	for _, id := range sortedKeys(rn) {
		n := rn[id]
		if _, ok := ro[id]; ok || renamed[id] {
			continue
		}
		if n.rule.Then.SkipNativePrompt {
			add(WeakSkipNativePrompt, id, "absent", thenText(n.rule.Then), "Rule")
		}
		if n.rule.Relaxes != "" {
			add(WeakRelaxationAdded, id, "absent", "relaxes "+n.rule.Relaxes, "Rule")
		}
	}

	xo, xn := weakExceptions(eo), weakExceptions(en)
	for _, id := range sortedKeys(xn) {
		if o, ok := xo[id]; !ok || xn[id].Expires > o.Expires {
			add(WeakRelaxationAdded, id, xo[id].Expires, xn[id].Expires, "Exception (expiry)")
		}
	}

	addDecision := func(key string, from, to Decision) {
		kind, what := WeakDefaultLoosened, "Default"
		if strings.HasSuffix(key, unlistedKey) {
			kind, what = WeakMCPUnlisted, "Unlisted MCP servers decision"
		}
		add(kind, key, string(from), cmp.Or(string(to), "absent"), what)
	}
	do, dn := weakDecisions(eo), weakDecisions(en)
	reported := map[string]bool{}
	for _, key := range sortedKeys(do) {
		from, to := do[key], dn[key]
		if decisionRank(from) <= 0 || decisionRank(to) >= decisionRank(from) && to != "" {
			continue
		}
		reported[key[strings.Index(key, "/")+1:]] = true
		addDecision(key, from, to)
	}
	// The folded effective decisions (built-in values included) catch a looser value set where none was.
	fo, fn := effectiveDecisions(eo), effectiveDecisions(en)
	for _, key := range sortedKeys(fn) { // interactive keys sort before unattended.*
		from, to := fo[key], fn[key]
		base, unattended := strings.CutPrefix(key, "unattended.")
		inherited := unattended && reported[base] && from == fo[base] && to == fn[base]
		if reported[key] || inherited || decisionRank(to) >= decisionRank(from) {
			continue
		}
		reported[key] = true
		addDecision("effective/"+key, from, to)
	}

	so, sn := eo.Settings, en.Settings
	if so.OnError != "allow" && sn.OnError == "allow" {
		add(WeakOnErrorAllow, "settings.on_error", so.OnError, sn.OnError, "Setting")
	}
	flag := func(kind, element string, from, to, weakTo bool) {
		if from != to && to == weakTo {
			add(kind, element, fmt.Sprint(from), fmt.Sprint(to), "Setting")
		}
	}
	flag(WeakAllowPause, "settings.allow_pause", so.AllowPause, sn.AllowPause, true)
	flag(WeakIntrospection, "settings.allow_agent_introspection", so.AllowAgentIntrospection, sn.AllowAgentIntrospection, true)
	flag(WeakNativeLock, "native.lock_bypass_modes", eo.Native.LockBypassModes, en.Native.LockBypassModes, false)
	flag(WeakNativeLock, "native.managed_hooks_only", eo.Native.ManagedHooksOnly, en.Native.ManagedHooksOnly, false)

	for _, name := range newMembers(eo.Secrets.Disable, en.Secrets.Disable) {
		add(WeakSecretPattern, "secrets.disable."+name, "enabled", "disabled", "Secret pattern")
	}
	for _, name := range newMembers(customNames(en.Secrets.Custom), customNames(eo.Secrets.Custom)) {
		add(WeakSecretPattern, "secrets.custom."+name, "present", "absent", "Custom secret pattern")
	}
	for _, fp := range newMembers(eo.Secrets.Allow, en.Secrets.Allow) {
		add(WeakSecretPattern, "secrets.allow."+fp, "absent", "allowed", "Secret allow entry")
	}

	weakSets(eo, en, ro, add)
	weakClassify(eo, en, add)
	weakRegistry(eo, en, fo[unlistedKey], fn[unlistedKey], add)

	slices.SortFunc(out, func(a, b Weakening) int {
		return cmp.Or(strings.Compare(a.Element, b.Element), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Summary, b.Summary))
	})
	return out
}

// WeakeningDigest is the sha256 of the summary as JSON: the value an acknowledgement names.
func WeakeningDigest(ws []Weakening) string {
	if ws == nil {
		ws = []Weakening{}
	}
	b, err := json.Marshal(ws)
	if err != nil { // the entries are strings and ints only
		return ""
	}
	return Digest(b)
}

// weakRules returns the rules of every document below builtin by qualified id; unattended rules carry
// the prefix unattended/ after the qualifier.
func weakRules(e *Effective) map[string]weakRule {
	out := map[string]weakRule{}
	for _, l := range e.Layers {
		if l.Layer == LayerBuiltin {
			continue
		}
		put := func(prefix string, rules []Rule) {
			for _, r := range rules {
				out[l.Qualifier+prefix+r.ID] = weakRule{rule: r, mode: cmp.Or(r.Mode, l.Mode), layer: l.Qualifier + prefix}
			}
		}
		put("", l.Doc.Rules)
		if l.Doc.Unattended != nil {
			put("unattended/", l.Doc.Unattended.Rules)
		}
	}
	return out
}

// renameOf finds the new rule of the same document with an identical when whose id is not an old id.
func renameOf(o weakRule, ro, rn map[string]weakRule) (weakRule, bool) {
	when, _ := json.Marshal(o.rule.When)
	for _, id := range sortedKeys(rn) {
		n := rn[id]
		if _, taken := ro[id]; taken || n.layer != o.layer {
			continue
		}
		if w, _ := json.Marshal(n.rule.When); string(w) == string(when) {
			return n, true
		}
	}
	return weakRule{}, false
}

// allOf reports whether every member of the named matcher restricts the rule, so that a gained member narrows it. In
// every other list the members are alternatives.
func allOf(matcher string) bool {
	switch matcher {
	case "tags", "tags_none", "args_match_none", "path_not_in", "host_not_in", "arg_present", "outside":
		return true
	}
	return false
}

// narrows reports whether n may match fewer actions than o, by the structure of C.13: a matcher was added, a list
// of alternatives lost a member, a list of restrictions gained one, or a matcher changed in a way that cannot be
// ordered. The members path_any_in and host_any_in of n take the place of path_in and host_in of o, which they widen.
func narrows(o, n When) bool {
	if len(o.PathAnyIn) == 0 && len(n.PathIn) == 0 {
		o.PathIn, o.PathAnyIn = nil, o.PathIn
	}
	if len(o.HostAnyIn) == 0 && len(n.HostIn) == 0 {
		o.HostIn, o.HostAnyIn = nil, o.HostIn
	}
	return narrowsStruct(reflect.ValueOf(o), reflect.ValueOf(n))
}

func narrowsStruct(o, n reflect.Value) bool {
	for i := range n.NumField() {
		name, _, _ := strings.Cut(n.Type().Field(i).Tag.Get("json"), ",")
		of, nf := o.Field(i), n.Field(i)
		switch {
		case nf.Kind() == reflect.Slice && allOf(name):
			if !containsAll(of, nf) {
				return true
			}
		case nf.IsZero(), nf.Kind() == reflect.Slice && nf.Len() == 0: // the matcher is absent
		case nf.Kind() == reflect.Slice:
			if of.Len() == 0 || !containsAll(nf, of) {
				return true
			}
		case nf.Kind() == reflect.Pointer && nf.Elem().Kind() == reflect.Struct && name != "secrets_in_args":
			if of.IsNil() {
				of = reflect.New(nf.Type().Elem())
			}
			if narrowsStruct(of.Elem(), nf.Elem()) {
				return true
			}
		case !reflect.DeepEqual(of.Interface(), nf.Interface()):
			return true
		}
	}
	return false
}

// containsAll reports whether the list a holds every member of the list b.
func containsAll(a, b reflect.Value) bool {
	for i := range b.Len() {
		found := false
		for j := range a.Len() {
			found = found || a.Index(j).Equal(b.Index(i))
		}
		if !found {
			return false
		}
	}
	return true
}

func weakExceptions(e *Effective) map[string]Exception {
	out := map[string]Exception{}
	for _, l := range e.Layers {
		for _, x := range l.Doc.Exceptions {
			out[l.Qualifier+"exceptions/"+x.ID] = x
		}
	}
	return out
}

// weakDecisions flattens the defaults and the unlisted-server decisions of every document below
// builtin into qualified keys; an absent value is not listed.
func weakDecisions(e *Effective) map[string]Decision {
	out := map[string]Decision{}
	for _, l := range e.Layers {
		if l.Layer == LayerBuiltin {
			continue
		}
		put := func(key string, d Decision) {
			if d != "" {
				out[l.Qualifier+key] = d
			}
		}
		defaults := func(prefix string, d *Defaults) {
			if d == nil {
				return
			}
			if s := d.Shell; s != nil {
				for k, v := range map[string]Decision{"read": s.Read, "local": s.Local, "publish": s.Publish, "outbound": s.Outbound, "unknown": s.Unknown} {
					put(prefix+"shell."+k, v)
				}
			}
			for name, p := range map[string]*PathDefaults{"file_read": d.FileRead, "file_write": d.FileWrite} {
				if p != nil {
					put(prefix+name+".in_workspace", p.InWorkspace)
					put(prefix+name+".elsewhere", p.Elsewhere)
				}
			}
			put(prefix+"net_fetch", d.NetFetch)
			put(prefix+"subagent", d.Subagent)
			put(prefix+"other", d.Other)
		}
		defaults("defaults.", l.Doc.Defaults)
		if l.Doc.MCP != nil {
			put("mcp.unlisted", l.Doc.MCP.Unlisted)
		}
		if u := l.Doc.Unattended; u != nil {
			defaults("unattended.defaults.", u.Defaults)
			if u.MCP != nil {
				put("unattended.mcp.unlisted", u.MCP.Unlisted)
			}
		}
	}
	return out
}

// effectiveDecisions returns the defaults and unlisted-server decisions folded over every layer, keyed as
// weakDecisions keys them without the qualifier. An unknown decision ranks -1 and is never reported as looser.
func effectiveDecisions(e *Effective) map[string]Decision {
	out := map[string]Decision{}
	t := e.defaults[len(e.defaults)-1]
	for prefix, m := range map[string]map[string]Decision{"": t.interactive, "unattended.": t.unattended} {
		for k, d := range m {
			if k == unlistedKey {
				out[prefix+k] = d
			} else {
				out[prefix+"defaults."+k] = d
			}
		}
	}
	return out
}

// decisionRank is the order of A.3.1; an absent or unknown decision is -1.
func decisionRank(d Decision) int {
	return slices.Index([]Decision{DecisionAuto, DecisionAsk, DecisionBlocked}, d)
}

// loosened names what makes then n less strict than o, with the text of both sides, or returns "". Between two
// asks of approvers the texts carry every option that became less strict, with its effective value.
func loosened(o, n Then) (what, from, to string) {
	from, to = thenText(o), thenText(n)
	if decisionRank(n.Decision) < decisionRank(o.Decision) {
		return "decision", from, to
	}
	if o.Decision != DecisionAsk || n.Decision != DecisionAsk {
		return "", "", ""
	}
	oa, na := o.Ask, n.Ask
	if oa.Approvers != "" && na.Approvers == "" {
		return "route to self", from, to
	}
	var names []string
	option := func(looser bool, name, ov, nv string) {
		if looser {
			names = append(names, name)
			from += ", " + name + " " + ov
			to += ", " + name + " " + nv
		}
	}
	option(oa.TwoPerson && !na.TwoPerson, "two_person", "true", "false")
	option(!oa.AllowSelfApproval && na.AllowSelfApproval, "allow_self_approval", "false", "true")
	option(cmp.Or(oa.OnUnreachable, "deny") == "deny" && na.OnUnreachable == "ask_self", "on_unreachable", "deny", "ask_self")
	contexts := []string{"minimal", "redacted", "full"}
	oc, nc := cmp.Or(oa.Context, "redacted"), cmp.Or(na.Context, "redacted")
	option(slices.Index(contexts, nc) < slices.Index(contexts, oc), "context", oc, nc)
	longer := func(name string, ov, nv *Duration, def Duration) {
		od, nd := *cmp.Or(ov, &def), *cmp.Or(nv, &def)
		option(nd > od, name, duration(int(od)), duration(int(nd)))
	}
	longer("timeout", oa.Timeout, na.Timeout, DefaultTimeout)
	longer("grant_validity", oa.GrantValidity, na.GrantValidity, DefaultGrantValidity)
	return strings.Join(names, ", "), from, to
}

// weakSets reports the custom scopes, host sets and freezes that a non-auto rule of the old policy uses and that
// now make it match less: a set in a positive matcher lost members, one in a negative matcher gained them, or a
// freeze was removed or shortened.
func weakSets(eo, en *Effective, ro map[string]weakRule, add func(kind, element, from, to, what string)) {
	sets := func(prefix string, o, n map[string][]string, positive, negative []string) {
		for _, name := range sortedKeys(o) {
			if slices.Contains(positive, name) && len(newMembers(n[name], o[name])) > 0 || slices.Contains(negative, name) && len(newMembers(o[name], n[name])) > 0 {
				add(WeakScopeNarrowed, prefix+name, strings.Join(o[name], ", "), cmp.Or(strings.Join(n[name], ", "), "absent"), "Named set")
			}
		}
	}
	var paths, notPaths, hosts, notHosts, freezes []string
	for _, r := range ro {
		if w := r.rule.When; r.rule.Then.Decision != DecisionAuto {
			paths, notPaths = slices.Concat(paths, w.PathIn, w.PathAnyIn), append(notPaths, w.PathNotIn...)
			hosts, notHosts = slices.Concat(hosts, w.HostIn, w.HostAnyIn), append(notHosts, w.HostNotIn...)
			if w.Time != nil {
				freezes = append(freezes, w.Time.InFreeze...)
			}
		}
	}
	sets("scopes.", eo.Scopes, en.Scopes, paths, notPaths)
	sets("hosts.", eo.Hosts, en.Hosts, hosts, notHosts)

	for _, o := range eo.Freezes {
		if !slices.Contains(freezes, o.Name) {
			continue
		}
		i := slices.IndexFunc(en.Freezes, func(n Freeze) bool { return n.Name == o.Name })
		if i < 0 {
			add(WeakFreezeRemoved, "time.freezes."+o.Name, o.From+" to "+o.To, "absent", "Freeze")
		} else if n := en.Freezes[i]; n.From > o.From || n.To < o.To { // wall-clock times of one fixed layout
			add(WeakFreezeRemoved, "time.freezes."+o.Name, o.From+" to "+o.To, n.From+" to "+n.To, "Freeze")
		}
	}
}

// weakClassify reports the classify entries, by layer and pattern, that may lower a class or remove a tag, and the
// downgrades newly allowed. Without evaluating commands an added entry is ordered by its class alone: outbound
// never lowers one, and publish does only over an outbound entry; a removed entry gives way to the built-in class,
// which its class may have raised unless it was read or local.
func weakClassify(eo, en *Effective, add func(kind, element, from, to, what string)) {
	classes := []string{"read", "local", "unknown", "publish", "outbound"}
	entries := func(e *Effective) map[string]LayerClassify {
		out := map[string]LayerClassify{}
		for _, x := range e.Classify {
			key := "classify." + string(x.Layer) + "/" + strings.Join(x.Entry.Program, "|")
			for _, l := range [][]string{x.Entry.Subcommand, x.Entry.ArgsMatch} {
				if len(l) > 0 {
					key += " " + strings.Join(l, "|")
				}
			}
			if _, ok := out[key]; !ok { // the first entry that matches decides
				out[key] = x
			}
		}
		return out
	}
	text := func(x LayerClassify) string {
		return strings.TrimSpace(x.Entry.Class + " " + strings.Join(x.Entry.Tags, " "))
	}

	xo, xn := entries(eo), entries(en)
	outbound := slices.ContainsFunc(eo.Classify, func(x LayerClassify) bool { return x.Entry.Class == "outbound" })
	for _, key := range sortedKeys(xn) {
		o, had := xo[key]
		n := xn[key]
		switch {
		case had:
			if slices.Index(classes, n.Entry.Class) < slices.Index(classes, o.Entry.Class) || len(newMembers(n.Entry.Tags, o.Entry.Tags)) > 0 {
				add(WeakClassifyDowngrade, key, text(o), text(n), "Classification")
			}
		case n.Entry.Class == "publish":
			if ids, err := BuiltinDowngrades(n); err != nil || len(ids) > 0 || outbound {
				add(WeakClassifyDowngrade, key, "absent", text(n), "Classification")
			}
		case n.Entry.Class != "outbound":
			add(WeakClassifyDowngrade, key, "absent", text(n), "Classification")
		}
	}
	for _, key := range sortedKeys(xo) {
		if _, ok := xn[key]; !ok && (len(xo[key].Entry.Tags) > 0 || !slices.Contains(classes[:2], xo[key].Entry.Class)) {
			add(WeakClassifyDowngrade, key, text(xo[key]), "absent", "Classification")
		}
	}

	allowed := func(e *Effective) (out []string) {
		for _, g := range e.AllowClassifyDowngrade {
			for _, l := range g.By {
				out = append(out, g.Entry+"/"+string(l))
			}
		}
		return out
	}
	for _, g := range newMembers(allowed(eo), allowed(en)) {
		add(WeakClassifyDowngrade, "allow_classify_downgrade."+g, "absent", "allowed", "Classification downgrade")
	}
}

// weakRegistry reports the registry entries that are less strict and the pins that were removed. A key that one
// side does not list has there the decision of the server default, and without one that of mcp.unlisted.
func weakRegistry(eo, en *Effective, unlistedOld, unlistedNew Decision, add func(kind, element, from, to, what string)) {
	so, sn := eo.registry[ranks], en.registry[ranks]
	decision := func(s server, key string, unlisted Decision) Then {
		for _, k := range []string{key, "default"} {
			if v, ok := s.values[k]; ok {
				return v.then
			}
		}
		return Then{Decision: unlisted}
	}
	for _, name := range slices.Compact(slices.Sorted(slices.Values(append(sortedKeys(so), sortedKeys(sn)...)))) {
		o, n := so[name], sn[name]
		at := "mcp.servers." + name + "."
		if _, listed := sn[name]; listed && o.identity != "" && n.identity == "" {
			add(WeakMCPRegistry, at+"identity", o.identity, "absent", "MCP server pin")
		}
		for _, key := range slices.Compact(slices.Sorted(slices.Values(append(sortedKeys(o.values), sortedKeys(n.values)...)))) {
			if what, from, to := loosened(decision(o, key, unlistedOld), decision(n, key, unlistedNew)); what != "" {
				add(WeakMCPRegistry, at+key, from, to, "MCP registry entry ("+what+")")
			}
		}
	}
}

// whenText is the condition as JSON, without the matchers that are absent.
func whenText(w When) string {
	b, _ := json.Marshal(w)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k, v := range m {
		if s, list := v.([]any); v == nil || v == "" || list && len(s) == 0 {
			delete(m, k)
		}
	}
	b, _ = json.Marshal(m)
	return string(b)
}

func thenText(t Then) string {
	s := string(t.Decision)
	if t.Decision == DecisionAsk {
		s += " " + cmp.Or(t.Ask.Approvers, "self")
	}
	if t.SkipNativePrompt {
		s += " skip_native_prompt"
	}
	return s
}

// newMembers returns the members of b that a lacks, sorted and distinct.
func newMembers(a, b []string) []string {
	var out []string
	for _, s := range b {
		if !slices.Contains(a, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func customNames(cs []CustomSecret) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
