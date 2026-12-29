// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

// ReportSchema is the schema name of the compile report (policy-language B.12).
const ReportSchema = "secruna.compile-report/v1"

// Report is secruna.compile-report/v1 (B.12, PR-35). Member order is the
// order of the JSON form.
type Report struct {
	Schema         string            `json:"schema"`
	GeneratedAt    string            `json:"generated_at"`
	SecrunaVersion string            `json:"secruna_version"`
	Policy         ReportPolicy      `json:"policy"`
	Host           ReportHost        `json:"host"`
	Targets        []ReportTarget    `json:"targets"`
	Rules          []ReportRule      `json:"rules"`
	Locks          []ReportLock      `json:"locks"`
	Conflicts      []ReportConflict  `json:"conflicts"`
	Summary        PerTarget[Counts] `json:"summary"`
	Warnings       []string          `json:"warnings"`
}

// ReportPolicy names the effective policy.
type ReportPolicy struct {
	Name       string   `json:"name"`
	PolicyHash string   `json:"policy_hash"`
	Mode       string   `json:"mode"`
	Layers     []string `json:"layers"`
}

// ReportHost is the device the report was compiled for.
type ReportHost struct {
	OS        string `json:"os"`
	Home      string `json:"home"`
	Binary    string `json:"binary"`
	StateHome string `json:"state_home,omitempty"`
}

// ReportTarget is one client surface the policy was compiled for. An unknown
// version is omitted.
type ReportTarget struct {
	Client     string   `json:"client"`
	Surface    string   `json:"surface"`
	Version    string   `json:"version,omitempty"`
	Scope      string   `json:"scope"`
	FailClosed bool     `json:"fail_closed"`
	Files      []string `json:"files"`
}

// ReportRule is one rule or non-auto default with its enforcement per target.
type ReportRule struct {
	RuleID    string                 `json:"rule_id"`
	Layer     string                 `json:"layer"`
	Source    string                 `json:"source"`
	Decision  string                 `json:"decision"`
	PerClient PerTarget[Enforcement] `json:"per_client"`
}

// PerTarget holds one value per target key, in the order of B.12; absent
// targets are omitted.
type PerTarget[T any] struct {
	ClaudeCode *T `json:"claude-code,omitempty"`
	CursorIDE  *T `json:"cursor-ide,omitempty"`
	CursorCLI  *T `json:"cursor-cli,omitempty"`
	Codex      *T `json:"codex,omitempty"`
}

func (p *PerTarget[T]) at(target string) **T {
	switch target {
	case TargetClaudeCode:
		return &p.ClaudeCode
	case TargetCursorIDE:
		return &p.CursorIDE
	case TargetCursorCLI:
		return &p.CursorCLI
	default:
		return &p.Codex
	}
}

// Enforcement is how one target enforces one rule: hook, native, hook+native
// or not enforceable, with the native settings written and degradation notes.
type Enforcement struct {
	Enforcement string          `json:"enforcement"`
	Native      []NativeSetting `json:"native,omitempty"`
	Notes       []string        `json:"notes,omitempty"`
}

// NativeSetting counts the native entries written for a rule in one file.
type NativeSetting struct {
	File    string `json:"file"`
	Pointer string `json:"pointer"`
	Mapping string `json:"mapping"`
	Count   int    `json:"count"`
}

// ReportLock is one native lock and whether the policy requested it. A requested lock has its
// outcome per client in the notes; Written is true only when every compiled client has the setting.
type ReportLock struct {
	Lock      string   `json:"lock"`
	Requested bool     `json:"requested"`
	Written   *bool    `json:"written,omitempty"`
	Verified  string   `json:"verified,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// ReportConflict is an existing native value weaker than the required one (B.4 rule 5).
type ReportConflict struct {
	File          string `json:"file"`
	Key           string `json:"key"`
	PresentValue  string `json:"present_value"`
	RequiredValue string `json:"required_value"`
}

// Counts are the number of rules per enforcement value of one target.
type Counts struct {
	Hook           int `json:"hook"`
	Native         int `json:"native"`
	HookNative     int `json:"hook+native"`
	NotEnforceable int `json:"not enforceable"`
}

// ClientVersions are the detected client versions, by target ("" = unknown).
type ClientVersions struct{ ClaudeCode, CursorIDE, CursorCLI, Codex string }

// ReportInput is what BuildReport reads: the compiled policy, the plans of the
// compiled clients (nil = not a target) and the caller's clock and host values.
type ReportInput struct {
	Policy                            *policy.Compiled
	Name, GeneratedAt, SecrunaVersion string
	Scope                             string
	Host                              ReportHost
	Versions                          ClientVersions
	Claude                            *ClaudePlan
	Cursor                            *CursorPlan
	Codex                             *CodexPlan
	Conflicts                         []ReportConflict
}

const grant = "delivered as deny with the out-of-band grant (secruna guard approve)"

// Degradation notes of B.7 per target and event family.
const (
	askClaude      = "native prompt only where nativeprompt.yaml lists this client version and permission mode; otherwise " + grant
	askCursorShell = "native prompt on beforeShellExecution only where nativeprompt.yaml lists this Cursor version; otherwise, and whenever preToolUse is the first event of the call, " + grant
	askCursorMCP   = "native prompt on beforeMCPExecution only where nativeprompt.yaml lists this Cursor version; otherwise, and whenever preToolUse is the first event of the call, " + grant
	askCursorOther = "preToolUse does not enforce ask: " + grant
	askCursorRead  = "beforeReadFile has no ask: " + grant
	askCodex       = "no native prompt on this client and event; " + grant
	noteClassifier = "every operand is resolved by the classifier; no native equivalent (the write denies of builtin/guard-files-write cover direct writes only)"
	noteShellOnly  = "needs shell classification and path scopes; no native equivalent"
	noteHookOnly   = "no native setting is written for this rule; the hook alone enforces it"
	noteStale      = "active only on an enrolled device whose membership sets policy.max_age_hours; not active here"
)

// allTargets are the target keys in report order.
func allTargets() []string {
	return []string{TargetClaudeCode, TargetCursorIDE, TargetCursorCLI, TargetCodex}
}

// builtinRule is a built-in rule of guard-runtime §10.2 and how it compiles
// (B.6): the native mapping per target that writes entries for it, and notes.
type builtinRule struct {
	id, decision string
	mapping      map[string]string
	notes        map[string][]string
}

func every(note string) map[string][]string {
	return map[string][]string{TargetClaudeCode: {note}, TargetCursorIDE: {note}, TargetCursorCLI: {note}, TargetCodex: {note}}
}

// builtinRules is the table of the built-in rules in report order.
func builtinRules() []builtinRule {
	askShell := map[string][]string{TargetClaudeCode: {askClaude}, TargetCursorIDE: {askCursorShell}, TargetCursorCLI: {askCursorShell}, TargetCodex: {askCodex}}
	return []builtinRule{
		{"builtin/secrets-read", "blocked", map[string]string{TargetClaudeCode: "protected-path-deny", TargetCursorCLI: "protected-path-deny"}, map[string][]string{
			TargetCursorIDE: {"the IDE has no deny list in files (cursor.md, permissions.json has no deny list)"},
			TargetCursorCLI: {"Cursor CLI patterns without ~ expansion: home paths written absolute; **/ patterns cover the workspace only"},
			TargetCodex:     {"Codex has no path deny for built-in file tools; hook failure lets the call run (no fail-closed switch)"},
		}},
		{"builtin/guard-files-write", "blocked", map[string]string{TargetClaudeCode: "protected-path-deny", TargetCursorCLI: "protected-path-deny"}, map[string][]string{
			TargetCodex: {"apply_patch targets are checked by the hook only"},
		}},
		{"builtin/guard-files-read-state", "blocked", map[string]string{TargetClaudeCode: "protected-path-deny", TargetCursorCLI: "protected-path-deny"}, nil},
		{"builtin/guard-state", "blocked", nil, every(noteClassifier)},
		{"builtin/guard-commands", "blocked", map[string]string{TargetClaudeCode: "shell-prefix-deny", TargetCursorCLI: "shell-prefix-deny", TargetCodex: "exec-policy-forbidden"}, map[string][]string{
			TargetClaudeCode: {"Bash(...) entries match the plain program name only; renamed binaries, absolute paths and wrappers are matched by the hook (argument shape)"},
			TargetCodex:      {"argv-prefix match: option reordering and renamed binaries escape the native rule; the hook covers the rest"},
		}},
		{"builtin/guard-introspect", "ask", nil, askShell},
		{"builtin/guard-uninstall", "blocked", map[string]string{TargetCodex: "exec-policy-forbidden"}, nil},
		{"builtin/unguarded-agent", "blocked", map[string]string{TargetCodex: "exec-policy-forbidden"}, nil},
		{"builtin/secrets-in-args", "ask", nil, askShell},
		{"builtin/policy-stale", "blocked", nil, every(noteStale)},
	}
}

// defaultKeys are the defaults reported when not auto, in report order.
func defaultKeys() []string {
	return []string{
		"shell.read", "shell.local", "shell.publish", "shell.outbound", "shell.unknown", "file_read.in_workspace",
		"file_read.elsewhere", "file_write.in_workspace", "file_write.elsewhere", "net_fetch", "mcp.unlisted",
	}
}

// BuildReport builds the compile report from compiled client plans. It reads
// no clock and no environment. Absent or unknown input refuses the report.
func BuildReport(in ReportInput) (*Report, error) {
	c := in.Policy
	if c == nil || (c.PolicyMode != policy.ModeEnforce && c.PolicyMode != policy.ModeObserve) || in.GeneratedAt == "" || len(c.Defaults) == 0 {
		return nil, fmt.Errorf("%w: incomplete compile report input", ErrInput)
	}
	enforce := c.PolicyMode == policy.ModeEnforce
	r := &Report{
		Schema: ReportSchema, GeneratedAt: in.GeneratedAt, SecrunaVersion: in.SecrunaVersion, Host: in.Host,
		Policy:    ReportPolicy{Name: in.Name, PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), Layers: []string{"builtin"}},
		Conflicts: append([]ReportConflict{}, in.Conflicts...), Warnings: []string{},
	}
	for _, l := range c.Layers {
		r.Policy.Layers = append(r.Policy.Layers, string(l.Layer))
	}
	// Targets, native files and the native entries per built-in rule.
	files, pointers, counts := map[string]string{}, map[string]string{}, map[string]map[string]int{}
	var targets []string
	failOpen := []string{}
	addTarget := func(key, client, surface, version string, paths ...string) {
		capab, _ := Capabilities(key, version)
		fc := enforce && strings.HasPrefix(capab.FailClosed, "yes") && !hasGap(capab.Gaps, belowMinimum) && !hasGap(capab.Gaps, "fail_open_on_hook_failure")
		r.Targets = append(r.Targets, ReportTarget{Client: client, Surface: surface, Version: version, Scope: in.Scope, FailClosed: fc, Files: paths})
		targets = append(targets, key)
		if enforce && !fc && key != TargetCodex {
			failOpen = append(failOpen, key+": this version cannot fail closed; a failed, crashed or timed-out hook lets the call run")
		}
	}
	if p := in.Claude; p != nil {
		addTarget(TargetClaudeCode, "claude-code", "any", in.Versions.ClaudeCode, p.Path)
		files[TargetClaudeCode], pointers[TargetClaudeCode], counts[TargetClaudeCode] = p.Path, denyPointer, denyCounts(p.Elements, userDeny(in, TargetClaudeCode))
	}
	if p := in.Cursor; p != nil {
		addTarget(TargetCursorIDE, "cursor", "ide", in.Versions.CursorIDE, p.Hooks.Path)
		cli := []string{p.Hooks.Path}
		if p.CLI != nil {
			cli = append(cli, p.CLI.Path)
			files[TargetCursorCLI], pointers[TargetCursorCLI], counts[TargetCursorCLI] = p.CLI.Path, denyPointer, denyCounts(p.CLI.Elements, userDeny(in, TargetCursorCLI))
		}
		addTarget(TargetCursorCLI, "cursor", "cli", in.Versions.CursorCLI, cli...)
	}
	if p := in.Codex; p != nil {
		var paths []string
		for _, f := range p.Files {
			paths = append(paths, f.Path)
			if rules, pointer := codexRulesText(f); pointer != "" {
				files[TargetCodex], pointers[TargetCodex], counts[TargetCodex] = f.Path, pointer, codexCounts(rules, c)
			}
		}
		addTarget(TargetCodex, "codex", "any", in.Versions.Codex, paths...)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: no compiled client", ErrInput)
	}
	for _, b := range builtinRules() {
		row := ReportRule{RuleID: b.id, Layer: "builtin", Source: "rule", Decision: b.decision}
		for _, t := range targets {
			e := &Enforcement{Enforcement: "hook", Notes: append([]string(nil), b.notes[t]...)}
			if n := counts[t][b.id]; n > 0 && b.mapping[t] != "" {
				e.Enforcement, e.Native = "hook+native", []NativeSetting{{files[t], pointers[t], b.mapping[t], n}}
			}
			*row.PerClient.at(t) = e
		}
		r.Rules = append(r.Rules, row)
	}
	for _, l := range c.Layers {
		for _, cr := range l.Rules {
			if strings.HasPrefix(cr.ID, "builtin/") {
				continue
			}
			var w policy.When
			_ = json.Unmarshal(cr.When, &w) // a validated compiled rule; an unreadable matcher reports as every kind
			kinds := ruleKinds(w)
			row := ReportRule{RuleID: cr.ID, Layer: string(l.Layer), Source: "rule", Decision: string(cr.Then.Decision)}
			for _, t := range targets {
				e := &Enforcement{Enforcement: "hook"}
				switch {
				case cr.Then.Decision == policy.DecisionAsk:
					e = askEnforcement(t, kinds...)
				case counts[t][cr.ID] > 0:
					mapping := "protected-path-deny"
					if t == TargetCodex {
						mapping = "exec-policy-forbidden"
					} else if len(w.PathIn) == 0 {
						mapping = "shell-prefix-deny"
					}
					e.Enforcement, e.Native = "hook+native", []NativeSetting{{files[t], pointers[t], mapping, counts[t][cr.ID]}}
				case cr.Then.Decision == policy.DecisionBlocked:
					e = blockedEnforcement(t, kinds)
				}
				*row.PerClient.at(t) = e
			}
			r.Rules = append(r.Rules, row)
		}
	}
	defaults := c.Defaults[len(c.Defaults)-1]
	for _, key := range defaultKeys() {
		d := defaults[key]
		if d == policy.DecisionAuto {
			continue
		}
		kind, _, _ := strings.Cut(key, ".")
		row := ReportRule{RuleID: "default/" + key, Layer: string(c.TopLayer), Source: "default", Decision: string(d)}
		for _, t := range targets {
			e := codexGap(t, kind)
			switch {
			case d != policy.DecisionBlocked:
				e = askEnforcement(t, kind)
				if t == TargetCodex && key == "shell.publish" {
					e.Notes = append(e.Notes, "Guard does not generate exec-policy prompt rules (policy-language.md B.6 N25)")
				}
				if t == TargetCodex && key == "mcp.unlisted" {
					e.Notes = append(e.Notes, "no native allowlist: mcp.unlisted is ask, not blocked")
				}
			case e == nil:
				e = &Enforcement{Enforcement: "hook"}
			}
			*row.PerClient.at(t) = e
		}
		r.Rules = append(r.Rules, row)
	}
	for _, row := range r.Rules {
		for _, t := range targets {
			counts := r.Summary.at(t)
			if *counts == nil {
				*counts = &Counts{}
			}
			switch (*row.PerClient.at(t)).Enforcement {
			case "hook":
				(*counts).Hook++
			case "native":
				(*counts).Native++
			case "hook+native":
				(*counts).HookNative++
			default:
				(*counts).NotEnforceable++
			}
		}
	}
	bypass := ReportLock{Lock: "bypass_mode", Requested: c.Native.LockBypassModes}
	if in.Codex != nil && !bypass.Requested {
		bypass.Notes = []string{"codex: when requested at system scope, written as allowed_sandbox_modes and [allowed_permission_profiles]; not verified on this client version"}
	}
	unlisted := defaults["mcp.unlisted"]
	mcpLock := ReportLock{Lock: "mcp_allowlist", Requested: unlisted == policy.DecisionBlocked}
	if !mcpLock.Requested {
		mcpLock.Notes = []string{"mcp.unlisted is " + string(cmpOr(unlisted, "unset"))}
	}
	// N15-N18 and N20 are written at system scope only, which no real-client test reaches
	// (test/integration/native, B.14 row 7): marked like N13 until a run observes them.
	managed := ReportLock{Lock: "managed_hooks_only", Requested: c.Native.ManagedHooksOnly}
	if in.Claude != nil && in.Scope == "system" {
		if !managed.Requested {
			managed.Notes = append(managed.Notes, "claude-code: when requested at system scope, written as allowManagedHooksOnly (N15); not verified on a real client")
		}
		managed.Notes = append(managed.Notes, "claude-code: at system scope, the version floor requiredMinimumVersion is written in the same drop-in (N18); not verified on a real client")
	}
	if in.Codex != nil && in.Scope == "system" {
		if !managed.Requested {
			managed.Notes = append(managed.Notes, "codex: when requested at system scope, written as allow_managed_hooks_only (N16); not verified on a real client")
		}
		managed.Notes = append(managed.Notes, "codex: at system scope, [features] hooks = true is written (N17); not verified on a real client")
	}
	if in.Codex != nil && in.Scope == "system" && !mcpLock.Requested {
		mcpLock.Notes = append(mcpLock.Notes, "codex: when requested at system scope, written as [mcp_servers.<id>] identity (N20); not verified on a real client")
	}
	bypass.outcome(in, "permissions.disableBypassPermissionsMode", "allowed_approval_policies", "allowed_sandbox_modes", "allowed_permission_profiles")
	managed.outcome(in, "allowManagedHooksOnly", "allow_managed_hooks_only")
	mcpLock.outcome(in, "allowedMcpServers", "mcp_servers")
	r.Locks = []ReportLock{bypass, managed, mcpLock}
	r.Warnings = append(r.Warnings, failOpen...)
	if in.Codex != nil {
		r.Warnings = append(r.Warnings, "codex: hook failures, crashes and timeouts let the call run; no fail-closed switch exists")
		if in.Scope == "user" {
			r.Warnings = append(r.Warnings, "codex: user-scope hooks are inert until trusted in /hooks (status: trust_pending)")
		}
	}
	if in.Cursor != nil {
		r.Warnings = append(r.Warnings, "cursor: ask is delivered by the out-of-band grant on every event until nativeprompt.yaml lists this Cursor version")
	}
	if in.Claude != nil {
		r.Warnings = append(r.Warnings, "claude-code: ask uses the native prompt only where nativeprompt.yaml lists this version and permission mode")
	}
	return r, nil
}

// outcome records per compiled client whether its plan has the settings of the requested lock l:
// the member claude of Claude Code and every top-level key or table of codex. Cursor has no
// setting in files for a lock (B.6 N14). No input says that a client honours a lock on its
// version, so a written lock is never reported as verified.
func (l *ReportLock) outcome(in ReportInput, claude string, codex ...string) {
	if !l.Requested {
		return
	}
	all := true
	add := func(client, settings string, written bool) {
		if written {
			l.Verified = "not verified on this client version"
			l.Notes = append(l.Notes, client+": written as "+settings+"; "+l.Verified)
			return
		}
		all = false
		l.Notes = append(l.Notes, client+": not written at "+in.Scope+" scope: "+settings)
	}
	if in.Claude != nil {
		add(TargetClaudeCode, claude, slices.ContainsFunc(in.Claude.Elements, func(e ClaudeElement) bool { return strings.Join(e.Path, ".") == claude }))
	}
	if in.Cursor != nil {
		all = false
		l.Notes = append(l.Notes, "cursor: not written: no setting in files for this lock")
	}
	if in.Codex != nil {
		written := true
		for _, name := range codex {
			written = written && codexWrites(in.Codex, name)
		}
		add(TargetCodex, strings.Join(codex, ", "), written)
	}
	l.Written = &all
}

// codexWrites reports whether a Codex plan writes the top-level key name, or a table that is name
// or below it.
func codexWrites(p *CodexPlan, name string) bool {
	for _, f := range p.Files {
		for _, t := range f.TOML {
			if t.Name == name || strings.HasPrefix(t.Name, name+".") ||
				t.Name == "" && slices.ContainsFunc(t.Keys, func(k TOMLKey) bool { return k.Key == name }) {
				return true
			}
		}
	}
	return false
}

func cmpOr(d policy.Decision, fallback policy.Decision) policy.Decision {
	if d == "" {
		return fallback
	}
	return d
}

func hasGap(gaps []string, code string) bool {
	for _, g := range gaps {
		if g == code {
			return true
		}
	}
	return false
}

// ruleKinds returns the action kinds the matcher w can match: the kinds it lists,
// or every kind, less those that its other matchers exclude.
func ruleKinds(w policy.When) []string {
	kinds := []string(w.Kind)
	if len(kinds) == 0 {
		kinds = []string{"shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "other"}
	}
	shell := len(w.Class)+len(w.Tags)+len(w.TagsAny)+len(w.TagsNone)+len(w.Program)+len(w.Subcommand)+
		len(w.ArgsMatch)+len(w.ArgsMatchNone)+len(w.CommandExact) > 0 || w.CommandRegex != ""
	path := len(w.PathIn)+len(w.PathAnyIn)+len(w.PathNotIn)+len(w.PathGlob) > 0 || w.PathOp != "" || w.FileExists != nil
	host := len(w.HostIn)+len(w.HostAnyIn)+len(w.HostNotIn)+len(w.Scheme) > 0 || !reflect.ValueOf(w.Port).IsZero()
	var out []string
	for _, k := range kinds {
		if shell && k != "shell" || w.MCP != nil && k != "mcp_call" ||
			path && k != "shell" && k != "file_read" && k != "file_write" ||
			host && k != "shell" && k != "net_fetch" && k != "mcp_call" {
			continue
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return kinds
	}
	return out
}

// codexGap is the enforcement of an action kind for which Codex sends no hook
// event; nil for every other target and kind.
func codexGap(target, kind string) *Enforcement {
	if target == TargetCodex {
		switch kind {
		case "file_read":
			return &Enforcement{Enforcement: "not enforceable", Notes: []string{"Codex reads files through shell commands only; a shell read outside the workspace is decided as shell.read (auto)"}}
		case "net_fetch":
			return &Enforcement{Enforcement: "not enforceable", Notes: []string{"hosted web search is not covered by Codex hooks (codex.md, events and matcher support)"}}
		}
	}
	return nil
}

// blockedEnforcement is a blocked rule without a native entry for a target and
// the action kinds of the rule: not enforceable only when no kind reaches the hook.
func blockedEnforcement(target string, kinds []string) *Enforcement {
	if len(kinds) == 1 && kinds[0] == "shell" {
		return &Enforcement{Enforcement: "hook", Notes: []string{noteShellOnly}}
	}
	out := &Enforcement{Enforcement: "not enforceable"}
	for _, kind := range kinds {
		if gap := codexGap(target, kind); gap != nil {
			out.Notes = append(out.Notes, gap.Notes...)
			continue
		}
		out.Enforcement = "hook"
	}
	if out.Enforcement == "hook" {
		out.Notes = append(out.Notes, noteHookOnly)
	}
	return out
}

// askEnforcement is the B.7 degradation of ask for a target and the action
// kinds of a rule, each note once: not enforceable only when no kind reaches the hook.
func askEnforcement(target string, kinds ...string) *Enforcement {
	out := &Enforcement{Enforcement: "not enforceable"}
	for _, kind := range kinds {
		note := ""
		if gap := codexGap(target, kind); gap != nil {
			note = gap.Notes[0]
		} else {
			out.Enforcement, note = "hook", askNote(target, kind)
		}
		if !slices.Contains(out.Notes, note) {
			out.Notes = append(out.Notes, note)
		}
	}
	return out
}

func askNote(target, kind string) string {
	switch target {
	case TargetClaudeCode:
		return askClaude
	case TargetCodex:
		return askCodex
	}
	switch kind {
	case "shell":
		return askCursorShell
	case "mcp", "mcp_call":
		return askCursorMCP
	case "file_read":
		return askCursorRead
	}
	return askCursorOther
}

// guardMarkers identify a native write deny that protects Guard's own files (B.6 N1-N8).
func guardMarkers() []string {
	return []string{
		".secruna/", "settings.json", "settings.local.json", "hooks.json", "cli-config.json", "cli.json",
		"config.toml", ".codex/rules", "/etc/secruna", "homebrew", "ClaudeCode", "/etc/codex",
	}
}

// denyPointer is the deny list of Claude Code and Cursor CLI settings.
const denyPointer = "/permissions/deny"

// userDeny maps each native deny entry that a user rule writes for target
// (Claude Code or Cursor CLI) to the rule id, in the forms of nativeClaude and
// nativeCursor. Entries of the built-in scopes secrets and guard stay with the
// built-in rules.
func userDeny(in ReportInput, target string) map[string]string {
	c, out := in.Policy, map[string]string{}
	add := func(id string, entries ...string) {
		for _, e := range entries {
			if _, seen := out[e]; !seen {
				out[e] = id
			}
		}
	}
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			var w policy.When
			if strings.HasPrefix(r.ID, "builtin/") || !nativeBlocked(c, r) || json.Unmarshal(r.When, &w) != nil {
				continue
			}
			// Only the two exact forms have a native entry (N6, N11).
			rest := w
			rest.Kind, rest.PathIn = nil, nil
			paths := len(w.PathIn) > 0 && len(w.Kind) > 0 && allKinds(w.Kind, "file_read", "file_write") && reflect.DeepEqual(rest, policy.When{})
			rest = w
			rest.Kind, rest.Program, rest.Subcommand = nil, nil, nil
			if !paths && (len(w.Kind) != 1 || w.Kind[0] != "shell" || !reflect.DeepEqual(rest, policy.When{})) {
				continue
			}
			read, write := slices.Contains(w.Kind, "file_read"), slices.Contains(w.Kind, "file_write")
			for _, scope := range w.PathIn {
				for _, g := range c.Scopes[scope] {
					if target == TargetClaudeCode {
						if native, ok := claudeGlob(g, in.Scope); ok {
							if read {
								add(r.ID, "Read("+native+")")
							}
							if write {
								add(r.ID, "Edit("+native+")")
							}
						}
					} else if native, ok := cursorGlob(g, CursorOptions{OS: in.Host.OS, Scope: in.Scope, UserHome: in.Host.Home}); ok {
						add(r.ID, cursorPathDeny(native, read, write)...)
					}
				}
			}
			subs := w.Subcommand
			if len(subs) == 0 {
				subs = []string{""}
			}
			for _, program := range w.Program {
				for _, sub := range subs {
					switch {
					case target == TargetClaudeCode:
						add(r.ID, bashDeny(strings.TrimSpace(program+" "+sub))...)
					case sub == "":
						add(r.ID, "Shell("+program+")")
					default:
						add(r.ID, "Shell("+program+":"+sub+"*)")
					}
				}
			}
		}
	}
	return out
}

// denyCounts counts the native deny entries of a plan per rule. The compilers
// write the built-in entries first and the deny of "secruna login" last of them:
// up to it an entry is named by its form, after it by user (entry to rule id).
func denyCounts(elements []ClaudeElement, user map[string]string) map[string]int {
	counts := map[string]int{}
	for _, e := range elements {
		var deny []string
		if len(e.Path) != 2 || e.Path[0] != "permissions" || e.Path[1] != "deny" || json.Unmarshal(e.Value, &deny) != nil {
			continue
		}
		builtin := true
		for _, entry := range deny {
			id, ok := user[entry]
			if builtin || !ok {
				id = categorise(entry)
			}
			if id != "" {
				counts[id]++
			}
			if entry == "Bash(secruna login *)" || entry == "Shell(secruna:login*)" {
				builtin = false
			}
		}
	}
	return counts
}

// categorise names the built-in rule a native deny entry belongs to by the
// entry's form; "" for any other entry (MCP tools).
func categorise(entry string) string {
	tool, arg, ok := strings.Cut(entry, "(")
	switch {
	case !ok:
		return ""
	case (tool == "Bash" || tool == "Shell") && strings.HasPrefix(arg, "secruna"):
		return "builtin/guard-commands"
	case tool == "Read" && (strings.Contains(arg, ".secruna/control/") || strings.Contains(arg, ".secruna/state/grants/")):
		return "builtin/guard-files-read-state"
	case tool == "Edit" || tool == "Write":
		for _, m := range guardMarkers() {
			if strings.Contains(arg, m) {
				return "builtin/guard-files-write"
			}
		}
	}
	if tool == "Read" || tool == "Edit" || tool == "Write" {
		return "builtin/secrets-read"
	}
	return ""
}

// codexRulesText returns the exec-policy rules of a Codex file and where they
// are in it: prefix_rule of rules/secruna.rules, or the key rules.prefix_rules of
// requirements.toml (N9, N10); "" and "" for a file without rules.
func codexRulesText(f CodexFile) (rules, pointer string) {
	if f.Strategy == "owned_file" && bytes.Contains(f.Data, []byte("prefix_rule(")) {
		return string(f.Data), "prefix_rule"
	}
	for _, t := range f.TOML {
		for _, k := range t.Keys {
			if t.Name == "rules" && k.Key == "prefix_rules" {
				return k.Value, "rules.prefix_rules"
			}
		}
	}
	return "", ""
}

// codexCounts counts the exec-policy rules per rule by the start of their
// justification; quotes inside a reason are escaped, so its text never counts.
func codexCounts(rules string, c *policy.Compiled) map[string]int {
	counts := map[string]int{}
	count := func(id string) {
		counts[id] = strings.Count(rules, `justification = "Secruna Guard: blocked by rule `+id+".")
	}
	for _, b := range builtinRules() {
		count(b.id)
	}
	for _, l := range c.Layers {
		for _, r := range l.Rules {
			count(r.ID)
		}
	}
	return counts
}

// JSON is the JSON form of the report, indented, with a final newline.
func (r *Report) JSON() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("compile report: %w", err)
	}
	return b.Bytes(), nil
}

// Text is the text form of the report (B.12 worked example).
func (r *Report) Text() string {
	names := map[string]string{TargetClaudeCode: "Claude Code", TargetCursorIDE: "Cursor IDE", TargetCursorCLI: "Cursor CLI", TargetCodex: "Codex"}
	osName := map[string]string{"darwin": "macOS", "linux": "Linux", "windows": "Windows"}[r.Host.OS]
	hash := r.Policy.PolicyHash
	if len(hash) > 19 {
		hash = hash[:19]
	}
	scope := ""
	if len(r.Targets) > 0 {
		scope = r.Targets[0].Scope
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Compile report — policy %s (%s…), mode %s, %s, scope %s\n\n", r.Policy.Name, hash, r.Policy.Mode, cmpOrS(osName, r.Host.OS), scope)
	var targets []string
	for _, t := range allTargets() {
		if r.Summary.at(t) != nil && *r.Summary.at(t) != nil {
			targets = append(targets, t)
		}
	}
	row := func(first string, cells func(t string) string) {
		line := fmt.Sprintf("%-41s", first)
		for _, t := range targets {
			line += fmt.Sprintf("%-15s", cells(t))
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	row("rule", func(t string) string { return names[t] })
	b.WriteString(strings.Repeat("-", 42+15*len(targets)) + "\n")
	for _, rr := range r.Rules {
		row(rr.RuleID, func(t string) string { return (*rr.PerClient.at(t)).Enforcement })
	}
	b.WriteString("\nNotes:\n")
	var order []string
	totals, pointers := map[string]int{}, map[string]string{}
	for _, rr := range r.Rules {
		for _, t := range targets {
			e := *rr.PerClient.at(t)
			for _, n := range e.Notes {
				fmt.Fprintf(&b, "  %-12s %s: %s\n", t, rr.RuleID, n)
			}
			for _, n := range e.Native {
				if _, seen := totals[n.File]; !seen {
					order = append(order, n.File)
				}
				totals[n.File] += n.Count
				pointers[n.File] = n.Pointer
			}
		}
	}
	b.WriteString("\nNative settings written:\n")
	for _, f := range order {
		what := fmt.Sprintf("permissions.deny +%d entries", totals[f])
		if pointers[f] != denyPointer {
			what = fmt.Sprintf("%d prefix_rule (forbidden)", totals[f])
		}
		fmt.Fprintf(&b, "  %-43s %s\n", f, what)
	}
	var locks strings.Builder
	for _, l := range r.Locks {
		for _, n := range l.Notes {
			if l.Requested {
				fmt.Fprintf(&locks, "  %s: %s\n", l.Lock, n)
			}
		}
	}
	if locks.Len() > 0 {
		b.WriteString("\nNative locks requested:\n" + locks.String())
	}
	b.WriteString("\nWarnings:\n")
	for _, w := range r.Warnings {
		b.WriteString("  " + w + "\n")
	}
	return b.String()
}

func cmpOrS(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// WriteReport writes the JSON form to state/compile-report.json below the
// absolute state home (B.12), through a temporary file and a rename.
func WriteReport(stateHome string, r *Report) error {
	if !filepath.IsAbs(stateHome) || r == nil {
		return fmt.Errorf("%w: compile report destination", ErrInput)
	}
	data, err := r.JSON()
	if err != nil {
		return err
	}
	dir := filepath.Join(stateHome, "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("compile report: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".compile-report-*.json")
	if err != nil {
		return fmt.Errorf("compile report: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("compile report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("compile report: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, "compile-report.json")); err != nil {
		return fmt.Errorf("compile report: %w", err)
	}
	return nil
}
