// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// The weakening kinds of policy-language C.13 that WeakeningSummary detects. The structural kinds
// rule_narrowed, scope_narrowed, freeze_removed, classify_downgrade and mcp_registry_loosened are not
// detected yet.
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
