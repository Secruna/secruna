// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy/gen"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// src is one document of a merge test: its layer, the team of an overlay and the text after
// the head. The file name in messages is <team or layer>.yaml.
type src struct {
	layer Layer
	team  string
	body  string
}

func org(body string) src  { return src{layer: LayerOrg, body: body} }
func sys(body string) src  { return src{layer: LayerSystem, body: body} }
func repo(body string) src { return src{layer: LayerRepo, body: body} }
func user(body string) src { return src{layer: LayerUser, body: body} }

func team(name, body string) src { return src{layer: LayerTeam, team: name, body: body} }

// merged parses the documents and merges them; the repository document is trusted.
func merged(t *testing.T, docs ...src) *Effective {
	t.Helper()

	return mergedWith(t, MergeOptions{RepoTrusted: true}, docs...)
}

func mergedWith(t *testing.T, opt MergeOptions, docs ...src) *Effective {
	t.Helper()

	sources := make([]Source, 0, len(docs))

	for _, d := range docs {
		file := string(d.layer) + ".yaml"
		if d.team != "" {
			file = d.team + ".yaml"
		}

		doc, err := Parse([]byte(head+d.body), Options{File: file, Layer: d.layer})
		if err != nil {
			t.Fatalf("Parse %s: %v", file, err)
		}

		sources = append(sources, Source{Doc: doc, Team: d.team})
	}

	e := Merge(sources, opt)
	if e == nil {
		t.Fatal("Merge = nil; want an effective policy")
	}

	return e
}

// codes lists the diagnostics as "<file> <code>", in order.
func codes(e *Effective) []string {
	out := []string{}
	for _, d := range e.Diagnostics {
		out = append(out, d.File+" "+d.Code)
	}

	return out
}

// lines lists the diagnostics in the form of A.9.
func lines(e *Effective) []string {
	out := []string{}
	for _, d := range e.Diagnostics {
		out = append(out, d.String())
	}

	return out
}

// layerAt is layer i of the effective policy; the test stops when there is none.
func layerAt(t *testing.T, e *Effective, i int) EffectiveLayer {
	t.Helper()

	if i >= len(e.Layers) {
		t.Fatalf("the effective policy has %d layers; want more than %d", len(e.Layers), i)
	}

	return e.Layers[i]
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()

	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %+v; want %+v", what, got, want)
	}
}

// act is an action of a kind in a session mode; shell actions get the class.
func act(kind, mode, class string) *action.Action {
	a := &action.Action{Kind: kind, Session: schema.Session{Mode: mode}}
	if kind == "shell" {
		a.Shell = &schema.ActionShell{Class: class}
	}

	return a
}

func fetch() *action.Action { return act("net_fetch", "interactive", "") }

// decided is the decision word and the default key of Default(action, L).
func decided(e *Effective, a *action.Action, l Layer) string {
	d := e.Default(a, l, nil)

	return string(d.Then.Decision) + " by " + d.Rule
}

// TestLooserUserDefault: acceptance criterion 1 (A.5.5, the two further cases).
func TestLooserUserDefault(t *testing.T) {
	const doc = "defaults:\n  net_fetch: auto\n"

	below := merged(t, org(""), user(doc))
	equal(t, "Default below org", decided(below, fetch(), LayerUser), "ask by default/net_fetch")
	equal(t, "diagnostics below org", lines(below),
		[]string{"user.yaml:4:3: POL-E025 defaults.net_fetch: auto is less strict than ask set by the product defaults"})

	alone := merged(t, user(doc))
	equal(t, "top layer", alone.Top, LayerUser)
	equal(t, "Default alone", decided(alone, fetch(), LayerUser), "auto by default/net_fetch")
	equal(t, "diagnostics alone", lines(alone), []string{})
}

// TestSecretsDisableBelowTop: acceptance criterion 4.
func TestSecretsDisableBelowTop(t *testing.T) {
	const doc = "secrets:\n  disable: [high_entropy]\n  allow: [\"sha256:1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1fa2\"]\n"

	below := merged(t, org(""), user(doc))
	equal(t, "disable below org", len(below.Secrets.Disable), 0)
	equal(t, "allow below org", len(below.Secrets.Allow), 0)
	equal(t, "diagnostics", lines(below), []string{
		"user.yaml:4:3: POL-W020 secrets.disable is honoured in the top layer only",
		"user.yaml:5:3: POL-W020 secrets.allow is honoured in the top layer only",
	})

	alone := merged(t, user(doc))
	equal(t, "disable in the top layer", alone.Secrets.Disable, []string{"high_entropy"})
	equal(t, "allow in the top layer", len(alone.Secrets.Allow), 1)
	equal(t, "diagnostics alone", lines(alone), []string{})
}

// TestOnErrorAllowInRepo: acceptance criterion 5 (A.6, SEC-34).
func TestOnErrorAllowInRepo(t *testing.T) {
	const doc = "settings:\n  on_error: allow\n"

	for _, tc := range []struct {
		name    string
		docs    []src
		onError string
		want    string
	}{
		{"repo below org", []src{org(""), repo(doc)}, "block", "repo.yaml:4:3: POL-E020 settings.on_error cannot be set in the repo layer"},
		// The organisation's own value stands; the repository document adds nothing to it.
		{"repo below an org that allows", []src{org("settings:\n  on_error: allow\n"), repo(doc)}, "allow", "repo.yaml:4:3: POL-E020 settings.on_error cannot be set in the repo layer"},
		{"repo as the only layer", []src{repo(doc)}, "block", "repo.yaml:4:3: POL-E020 settings.on_error cannot be set in the repo layer"},
		{"team overlay", []src{org(""), team("payments", doc)}, "block", "payments.yaml:4:3: POL-E020 settings.on_error cannot be set in the team layer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := merged(t, tc.docs...)
			equal(t, "on_error", e.Settings.OnError, tc.onError)
			equal(t, "diagnostics", lines(e), []string{tc.want})
		})
	}
}

// TestRepoNeedsTrust: a repository document takes part only when the caller says it is
// trusted (A.6, FR-3.1).
func TestRepoNeedsTrust(t *testing.T) {
	const doc = "mode: enforce\nsettings:\n  allow_pause: false\nrules:\n  - {id: r, when: {kind: shell}, then: blocked, reason: x}\n"

	e := mergedWith(t, MergeOptions{}, user(""), repo(doc))
	equal(t, "layers", len(e.Layers), 1)
	equal(t, "top", e.Top, LayerUser)
	equal(t, "skipped", e.RepoSkipped, true)
	equal(t, "allow_pause", e.Settings.AllowPause, true)

	e = merged(t, user(""), repo(doc))
	equal(t, "trusted layers", []Layer{layerAt(t, e, 0).Layer, layerAt(t, e, 1).Layer}, []Layer{LayerRepo, LayerUser})
	equal(t, "trusted top", e.Top, LayerRepo)
	equal(t, "trusted skipped", e.RepoSkipped, false)
	equal(t, "trusted allow_pause", e.Settings.AllowPause, false)
}

// TestMergeRows has one case per row of the merge column of A.2.1.
func TestMergeRows(t *testing.T) {
	const scopes = "scopes:\n  docs: [\"${workspace}/docs/**\"]\nhosts:\n  corp: [\"*.example.com\"]\n"

	rule := func(id, then string) string {
		return "rules:\n  - {id: " + id + ", when: {kind: shell}, then: " + then + ", reason: x}\n"
	}

	for _, tc := range []struct {
		name  string
		docs  []src
		opt   MergeOptions
		check func(t *testing.T, e *Effective)
		codes []string
	}{
		{
			name: "layers are ordered by authority and qualified",
			docs: []src{user(""), repo(""), team("docs", ""), team("payments", ""), sys(""), org("")},
			check: func(t *testing.T, e *Effective) {
				var got []string
				for _, l := range e.Layers {
					got = append(got, l.Qualifier)
				}
				equal(t, "qualifiers", got, []string{"org/", "system/", "team:docs/", "team:payments/", "repo/", "user/"})
				equal(t, "top", e.Top, LayerOrg)
			},
		},
		{
			name: "mode: the policy mode is that of the top layer's document",
			docs: []src{sys("mode: enforce\n"), user("mode: observe\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "top", e.Top, LayerSystem)
				equal(t, "policy mode", e.Mode, ModeEnforce)
				equal(t, "user document mode", layerAt(t, e, 1).Mode, ModeObserve)
			},
		},
		{
			name: "mode: observe by default, a lower layer does not change it",
			docs: []src{org(""), user("mode: enforce\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "policy mode", e.Mode, ModeObserve)
				equal(t, "user document mode", layerAt(t, e, 1).Mode, ModeEnforce)
			},
		},
		{
			name: "mode: the stage mode replaces the mode of bundle documents",
			docs: []src{org("mode: observe\n"), team("docs", ""), user("")},
			opt:  MergeOptions{StageMode: ModeEnforce},
			check: func(t *testing.T, e *Effective) {
				equal(t, "modes", []Mode{e.Mode, layerAt(t, e, 0).Mode, layerAt(t, e, 1).Mode, layerAt(t, e, 2).Mode},
					[]Mode{ModeEnforce, ModeEnforce, ModeEnforce, ModeObserve})
			},
		},
		{
			name:  "applies_to and change_comment outside their layers",
			docs:  []src{org("change_comment: c\n"), team("docs", "change_comment: c\napplies_to: {teams: [docs]}\n"), user("change_comment: c\napplies_to: {teams: [docs]}\n")},
			codes: []string{"user.yaml POL-E020", "user.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "overlay selector kept", layerAt(t, e, 1).Doc.AppliesTo != nil, true)
				equal(t, "user selector dropped", layerAt(t, e, 2).Doc.AppliesTo == nil, true)
			},
		},
		{
			name: "settings.on_error: the top layer may set allow",
			docs: []src{user("settings: {on_error: allow}\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "on_error", e.Settings.OnError, "allow")
			},
		},
		{
			name:  "settings.on_error: a lower layer cannot relax the product default",
			docs:  []src{org(""), user("settings: {on_error: allow}\n")},
			codes: []string{"user.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "on_error", e.Settings.OnError, "block")
				equal(t, "message", lines(e), []string{"user.yaml:3:12: POL-E025 settings.on_error: allow is less strict than block set by the product defaults"})
			},
		},
		{
			name: "settings.on_error: a lower layer may change allow to block",
			docs: []src{org("settings: {on_error: allow}\n"), sys("settings: {on_error: block}\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "on_error", e.Settings.OnError, "block")
			},
		},
		{
			name:  "settings.on_error: a lower layer never changes block to allow",
			docs:  []src{org("settings: {on_error: block}\n"), user("settings: {on_error: allow}\n")},
			codes: []string{"user.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "on_error", e.Settings.OnError, "block")
			},
		},
		{
			name: "settings defaults",
			docs: []src{org("")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "settings", e.Settings, EffectiveSettings{OnError: "block", AllowPause: true})
				equal(t, "native", e.Native, EffectiveNative{})
			},
		},
		{
			name:  "settings.allow_pause: logical AND, a lower layer cannot re-allow",
			docs:  []src{org("settings: {allow_pause: false}\n"), user("settings: {allow_pause: true}\n")},
			codes: []string{"user.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "allow_pause", e.Settings.AllowPause, false)
			},
		},
		{
			name: "settings.allow_pause: any layer can forbid",
			docs: []src{org("settings: {allow_pause: true}\n"), repo("settings: {allow_pause: false}\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "allow_pause", e.Settings.AllowPause, false)
			},
		},
		{
			name:  "settings.allow_agent_introspection: the highest layer decides, org and system only",
			docs:  []src{org("settings: {allow_agent_introspection: false}\n"), sys("settings: {allow_agent_introspection: true}\n"), user("settings: {allow_agent_introspection: true}\n")},
			codes: []string{"user.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "allow_agent_introspection", e.Settings.AllowAgentIntrospection, false)
			},
		},
		{
			name:  "settings.allow_agent_introspection: not from the user layer",
			docs:  []src{user("settings: {allow_agent_introspection: true}\n")},
			codes: []string{"user.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "allow_agent_introspection", e.Settings.AllowAgentIntrospection, false)
			},
		},
		{
			name: "settings.pause_cooldown: logical OR",
			docs: []src{org("settings: {pause_cooldown: false}\n"), repo("settings: {pause_cooldown: true}\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "pause_cooldown", e.Settings.PauseCooldown, true)
			},
		},
		{
			name:  "native: logical OR, in the layers that may set it",
			docs:  []src{org("native: {lock_bypass_modes: false}\n"), repo("native: {lock_bypass_modes: true}\n"), user("native: {lock_bypass_modes: true, managed_hooks_only: true}\n")},
			codes: []string{"repo.yaml POL-E020", "user.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "native", e.Native, EffectiveNative{LockBypassModes: true})
			},
		},
		{
			name: "native.managed_hooks_only: logical OR over org and system",
			docs: []src{org(""), sys("native: {managed_hooks_only: true}\n")},
			check: func(t *testing.T, e *Effective) {
				equal(t, "native", e.Native, EffectiveNative{ManagedHooksOnly: true})
			},
		},
		{
			name:  "scopes and hosts: union of names, the higher definition is used",
			docs:  []src{org(scopes), user("scopes:\n  docs: [\"/**\"]\n  mine: [\"~/notes/**\"]\nhosts:\n  corp: [\"*.example.org\"]\n  vcs: [github.com]\n")},
			codes: []string{"user.yaml POL-E024", "user.yaml POL-E024"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "scopes", e.Scopes, map[string][]string{"docs": {"${workspace}/docs/**"}, "mine": {"~/notes/**"}})
				equal(t, "hosts", e.Hosts, map[string][]string{"corp": {"*.example.com"}, "vcs": {"github.com"}})
				equal(t, "redefinition", slices.Contains(lines(e), "user.yaml:4:3: POL-E024 docs is defined by org; choose another name"), true)
			},
		},
		{
			name:  "secrets.custom: union, a name collision keeps the higher definition",
			docs:  []src{org("secrets:\n  custom:\n    - {name: tok, regex: \"a{40}\"}\n"), user("secrets:\n  custom:\n    - {name: tok, regex: \".\"}\n    - {name: other, regex: \"b{40}\"}\n")},
			codes: []string{"user.yaml POL-E024"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "custom", e.Secrets.Custom, []CustomSecret{{Name: "tok", Regex: "a{40}"}, {Name: "other", Regex: "b{40}"}})
			},
		},
		{
			name:  "secrets.disable: the system file below an organisation document is not the top layer",
			docs:  []src{org("secrets:\n  disable: [jwt]\n"), sys("secrets:\n  disable: [high_entropy]\n")},
			codes: []string{"system.yaml POL-W020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "disable", e.Secrets.Disable, []string{"jwt"})
			},
		},
		{
			name:  "classify: concatenated, higher layers first; downgrade permissions from org and system",
			docs:  []src{user("classify:\n  - {program: make, class: local}\n"), org("classify:\n  - {program: ./deploy, class: publish}\nallow_classify_downgrade:\n  - {entry: make, by: [user]}\n"), team("docs", "allow_classify_downgrade:\n  - {entry: npm, by: [user]}\n")},
			codes: []string{"docs.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "classify", e.Classify, []LayerClassify{
					{Layer: LayerOrg, Entry: ClassifyEntry{Program: OneOrMore{"./deploy"}, Class: "publish"}},
					{Layer: LayerUser, Entry: ClassifyEntry{Program: OneOrMore{"make"}, Class: "local"}},
				})
				equal(t, "downgrades", e.AllowClassifyDowngrade, []ClassifyDowngrade{{Entry: "make", By: []Layer{LayerUser}}})
			},
		},
		{
			name:  "classify_scope: read_only is a union, read_roots and writable come from the top layer",
			docs:  []src{org("classify_scope: {read_roots: [/srv], read_only: [/a]}\n"), user("classify_scope: {read_roots: [/], writable: [/], read_only: [/b]}\n")},
			codes: []string{"user.yaml POL-W020", "user.yaml POL-W020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "classify_scope", e.ClassifyScope, ClassifyScope{ReadRoots: []string{"/srv"}, ReadOnly: []string{"/a", "/b"}})
			},
		},
		{
			name:  "mcp.unlisted and defaults fold: the top layer may relax, a lower layer only tightens",
			docs:  []src{org("mcp: {unlisted: auto}\ndefaults: {shell: {publish: auto, read: ask}, other: blocked}\n"), user("mcp: {unlisted: ask}\ndefaults: {shell: {publish: blocked, read: auto}, other: ask}\n")},
			codes: []string{"user.yaml POL-E025", "user.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				call := act("mcp_call", "interactive", "")
				call.MCP = &schema.ActionMCP{Server: "s", Tool: "t"}

				for _, want := range []struct {
					a    *action.Action
					l    Layer
					want string
				}{
					{act("shell", "interactive", "publish"), LayerOrg, "auto by default/shell.publish"},
					{act("shell", "interactive", "publish"), LayerUser, "blocked by default/shell.publish"},
					{act("shell", "interactive", "read"), LayerUser, "ask by default/shell.read"},
					{act("shell", "interactive", "local"), LayerUser, "auto by default/shell.local"},
					{act("shell", "interactive", "outbound"), LayerUser, "blocked by default/shell.outbound"},
					{act("shell", "interactive", "no-such-class"), LayerUser, "ask by default/shell.unknown"},
					{act("other", "interactive", ""), LayerUser, "blocked by default/other"},
					{act("no-such-kind", "interactive", ""), LayerUser, "blocked by default/other"},
					{act("subagent", "interactive", ""), LayerUser, "auto by default/subagent"},
					{act("file_write", "interactive", ""), LayerUser, "ask by default/file_write.elsewhere"},
					{call, LayerOrg, "auto by default/mcp.unlisted"},
					{call, LayerUser, "ask by default/mcp.unlisted"},
				} {
					equal(t, want.want, decided(e, want.a, want.l), want.want)
				}
			},
		},
		{
			name:  "defaults: the system file below an organisation document may only tighten",
			docs:  []src{org(""), sys("defaults: {net_fetch: auto, subagent: ask}\n")},
			codes: []string{"system.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "net_fetch", decided(e, fetch(), LayerUser), "ask by default/net_fetch")
				equal(t, "subagent", decided(e, act("subagent", "interactive", ""), LayerUser), "ask by default/subagent")
				equal(t, "subagent above system", e.DefaultAbove(act("subagent", "interactive", ""), LayerSystem, nil).Then.Decision, DecisionAuto)
			},
		},
		{
			name:  "unattended: folds like the interactive defaults, from the effective interactive value",
			docs:  []src{org("defaults: {net_fetch: ask}\nunattended:\n  defaults: {subagent: blocked}\n  mcp: {unlisted: blocked}\n"), user("defaults: {other: blocked}\nunattended:\n  defaults: {net_fetch: blocked, subagent: auto, other: ask}\n")},
			codes: []string{"user.yaml POL-E025", "user.yaml POL-E025"},
			check: func(t *testing.T, e *Effective) {
				call := act("mcp_call", "unattended", "")
				call.MCP = &schema.ActionMCP{Server: "s", Tool: "t"}

				equal(t, "interactive net_fetch", decided(e, fetch(), LayerUser), "ask by default/net_fetch")
				equal(t, "unattended net_fetch", decided(e, act("net_fetch", "unattended", ""), LayerUser), "blocked by default/net_fetch")
				equal(t, "unattended net_fetch above user", decided(e, act("net_fetch", "unattended", ""), LayerOrg), "ask by default/net_fetch")
				equal(t, "unattended subagent", decided(e, act("subagent", "unattended", ""), LayerUser), "blocked by default/subagent")
				equal(t, "unattended other", decided(e, act("other", "unattended", ""), LayerUser), "blocked by default/other")
				equal(t, "unattended unlisted", decided(e, call, LayerUser), "blocked by default/mcp.unlisted")
				equal(t, "unattended unknown session mode", decided(e, act("subagent", "", ""), LayerUser), "blocked by default/subagent")
			},
		},
		{
			name:  "rules: kept per layer; skip_native_prompt is not for team and repo",
			docs:  []src{org(rule("a", "{auto: {skip_native_prompt: true}}")), team("docs", rule("b", "{auto: {skip_native_prompt: true}}")), repo("unattended:\n  rules:\n    - {id: c, when: {kind: shell}, then: {auto: {skip_native_prompt: true}}, reason: x}\n")},
			codes: []string{"docs.yaml POL-E020", "repo.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "org rule", layerAt(t, e, 0).Doc.Rules[0].Then, Then{Decision: DecisionAuto, SkipNativePrompt: true})
				equal(t, "team rule", layerAt(t, e, 1).Doc.Rules[0].Then, Then{Decision: DecisionAuto})
				equal(t, "repo unattended rule", layerAt(t, e, 2).Doc.Unattended.Rules[0].Then, Then{Decision: DecisionAuto})
				equal(t, "message", e.Diagnostics[0].Message, "skip_native_prompt cannot be set in the team layer")
			},
		},
		{
			name:  "time: freeze and window names as scopes, the zone stays per document",
			docs:  []src{org("time:\n  zone: Europe/London\n  freezes:\n    - {name: release, from: \"2026-12-01T00:00\", to: \"2026-12-03T09:00\"}\n    - {name: release, from: \"2026-12-10T00:00\", to: \"2026-12-11T09:00\"}\n  windows:\n    office: {hours: \"08:00-18:00\"}\n"), user("time:\n  freezes:\n    - {name: release, from: \"2026-01-01T00:00\", to: \"2026-01-02T00:00\"}\n    - {name: mine, from: \"2026-01-01T00:00\", to: \"2026-01-02T00:00\"}\n  windows:\n    office: {hours: \"00:00-24:00\"}\n    night: {hours: \"22:00-06:00\"}\n")},
			codes: []string{"user.yaml POL-E024", "user.yaml POL-E024"},
			check: func(t *testing.T, e *Effective) {
				var names []string
				for _, f := range e.Freezes {
					names = append(names, f.Name+" "+f.From)
				}
				equal(t, "freezes", names, []string{"release 2026-12-01T00:00", "release 2026-12-10T00:00", "mine 2026-01-01T00:00"})
				equal(t, "windows", e.Windows, map[string]Window{"office": {Hours: "08:00-18:00"}, "night": {Hours: "22:00-06:00"}})
				equal(t, "zone", layerAt(t, e, 0).Doc.Time.Zone, "Europe/London")
			},
		},
		{
			name:  "exceptions: kept per layer, not for the system file",
			docs:  []src{sys(exception), user(exception)},
			codes: []string{"system.yaml POL-E020"},
			check: func(t *testing.T, e *Effective) {
				equal(t, "system exceptions", len(layerAt(t, e, 0).Doc.Exceptions), 0)
				equal(t, "user exceptions", len(layerAt(t, e, 1).Doc.Exceptions), 1)
			},
		},
		{
			name: "no document: the product defaults, fail closed",
			check: func(t *testing.T, e *Effective) {
				equal(t, "top", e.Top, Layer(""))
				equal(t, "mode", e.Mode, ModeObserve)
				equal(t, "on_error", e.Settings.OnError, "block")
				equal(t, "net_fetch", decided(e, fetch(), LayerUser), "ask by default/net_fetch")
				equal(t, "no action", decided(e, nil, LayerUser), "blocked by default/other")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := tc.opt
			opt.RepoTrusted = true

			e := mergedWith(t, opt, tc.docs...)
			if want := append([]string{}, tc.codes...); !slices.Equal(codes(e), want) {
				t.Errorf("diagnostics = %q; want %q", lines(e), want)
			}

			tc.check(t, e)
		})
	}
}

const exception = `exceptions:
  - {id: exc-1, relaxes: r, when: {kind: shell}, then: auto, reason: x, expires: "2026-11-29"}
`

// TestLowerLayerTable has one case per row of the table of A.6 that the merge decides, for a
// repository and for a team document: what a lower layer may do is accepted without a
// message, what it may not do is ignored and reported. The row "Rules" (final, relaxes) is decided by the evaluation and the row
// "classify" (class of a built-in entry) by Validate and Compile (TestClassifyDowngrade);
// the merge keeps what they need.
func TestLowerLayerTable(t *testing.T) {
	const higher = `settings: {on_error: allow, allow_pause: false}
rules:
  - {id: h, when: {kind: shell}, then: blocked, final: true, reason: x}
mcp:
  unlisted: ask
  servers:
    github: {default: ask, tools: {"get_*": auto, "delete_*": blocked}}
defaults: {net_fetch: ask}
scopes: {docs: ["/docs/**"]}
hosts: {corp: ["*.example.com"]}
secrets: {disable: [jwt]}
`

	for _, tc := range []struct {
		name  string
		lower string
		codes []string
	}{
		{"rules: add", "rules:\n  - {id: r, when: {kind: shell}, then: blocked, reason: x}\n", nil},
		// Whether an exception may relax a rule (final, relaxable_by) is decided by the evaluation;
		// the merge keeps the exception in its layer and the higher rule unchanged.
		{"rules: an exception is kept for the evaluation", exception, nil},
		{"rules: skip_native_prompt", "rules:\n  - {id: r, when: {kind: shell}, then: {auto: {skip_native_prompt: true}}, reason: x}\n", []string{"POL-E020"}},
		{"defaults: stricter", "defaults: {net_fetch: blocked}\nmcp: {unlisted: blocked}\n", nil},
		{"defaults: less strict", "defaults: {net_fetch: auto}\n", []string{"POL-E025"}},
		{"mcp.unlisted: less strict", "mcp: {unlisted: auto}\n", []string{"POL-E025"}},
		{"registry: add a server, add a pin, tighten a tool", "mcp:\n  servers:\n    files: {default: ask}\n    github: {identity: \"sl1:de4cghcb09mbxbdtw94n8dgr1g\", tools: {\"get_*\": ask}}\n", nil},
		{"registry: loosen a tool decision", "mcp:\n  servers:\n    github: {tools: {\"delete_*\": ask}}\n", []string{"POL-E026"}},
		{"registry: loosen the server default", "mcp:\n  servers:\n    github: {default: auto}\n", []string{"POL-E026"}},
		{"names: add", "scopes: {mine: [\"/m/**\"]}\nhosts: {vcs: [github.com]}\n", nil},
		{"names: redefine", "scopes: {docs: [\"/**\"]}\nhosts: {corp: [\"*.example.org\"]}\n", []string{"POL-E024", "POL-E024"}},
		{"classify: add entries", "classify:\n  - {program: ./deploy, class: publish}\n", nil},
		{"classify: raise a class", "classify:\n  - {program: git, subcommand: push, class: outbound}\n", nil},
		{"classify: lower a built-in publish class (left out by Compile)", "classify:\n  - {program: git, subcommand: push, class: local}\n", nil},
		{"secrets: add a custom pattern", "secrets:\n  custom:\n    - {name: tok, regex: \"a{40}\"}\n", nil},
		{"secrets: disable, allow-list", "secrets:\n  disable: [high_entropy]\n  allow: [\"sha256:1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1fa2\"]\n", []string{"POL-W020", "POL-W020"}},
		{"settings: allow_pause false", "settings: {allow_pause: false}\n", nil},
		{"settings: on_error allow", "settings: {on_error: allow}\n", []string{"POL-E020"}},
		{"settings: on_error block", "settings: {on_error: block}\n", nil},
		{"settings: re-allow pausing", "settings: {allow_pause: true}\n", []string{"POL-E025"}},
		{"mode: of its own rules", "mode: enforce\n", nil},
	} {
		for _, lower := range []src{repo(tc.lower), team("docs", tc.lower)} {
			t.Run(tc.name+" in "+string(lower.layer), func(t *testing.T) {
				getX := DecisionAuto
				if strings.Contains(tc.lower, `"get_*": ask`) {
					getX = DecisionAsk
				}

				lowerLayerRow(t, merged(t, org(higher), lower), tc.codes, getX)
			})
		}
	}
}

// lowerLayerRow checks one row of TestLowerLayerTable: the codes of the lower document, and
// that nothing of the higher document is relaxed. getX is the decision of github.get_x, which
// the higher document sets to auto: only a row that tightens it may change it.
func lowerLayerRow(t *testing.T, e *Effective, codes []string, getX Decision) {
	t.Helper()

	var got []string
	for _, d := range e.Diagnostics {
		if d.File == "org.yaml" {
			t.Errorf("diagnostic for %s; want the lower document only", d.File)
		}

		got = append(got, d.Code)
	}

	if !slices.Equal(got, codes) {
		t.Errorf("diagnostics = %q; want codes %q", lines(e), codes)
	}

	// Whatever the lower layer wrote, nothing of the higher layer is relaxed.
	equal(t, "allow_pause", e.Settings.AllowPause, false)
	equal(t, "policy mode", e.Mode, ModeObserve)
	equal(t, "disable", e.Secrets.Disable, []string{"jwt"})
	equal(t, "docs", e.Scopes["docs"], []string{"/docs/**"})
	equal(t, "corp", e.Hosts["corp"], []string{"*.example.com"})
	equal(t, "final rule", layerAt(t, e, 0).Doc.Rules[0].Final, true)

	for _, c := range compileOf(t, e).Classify {
		if c.Entry.Program[0] == "git" && c.Entry.Class != "outbound" {
			t.Errorf("classify entry %+v lowers git push", c)
		}
	}

	if d := e.Default(fetch(), LayerUser, nil).Then.Decision; d == DecisionAuto {
		t.Errorf("net_fetch = auto; want ask or stricter")
	}

	for tool, want := range map[string]Decision{"get_x": getX, "push": DecisionAsk, "delete_x": DecisionBlocked} {
		a := call("github", tool, "sl1:de4cghcb09mbxbdtw94n8dgr1g")
		equal(t, "github."+tool, e.Default(a, LayerUser, nil).Then, Then{Decision: want})
	}
}

// TestReallowPausingIsReported: a team or repository document that re-allows pausing changes
// nothing, and the message names the key, its position and the layer that forbids it, so that
// the attempt can be shown before the document is trusted (SEC-34).
func TestReallowPausingIsReported(t *testing.T) {
	const doc = "settings:\n  allow_pause: true\n"

	for file, lower := range map[string]src{"repo.yaml": repo(doc), "docs.yaml": team("docs", doc)} {
		e := merged(t, org("settings: {allow_pause: false}\n"), lower)
		equal(t, file+" allow_pause", e.Settings.AllowPause, false)
		equal(t, file+" diagnostics", lines(e),
			[]string{file + ":4:3: POL-E025 settings.allow_pause: true is less strict than false set by org"})
	}
}

// TestTeamOrRepoTopCannotRelax: a team or repository document never relaxes, not even as
// the top layer (SEC-34, A.6): defaults, mcp.unlisted and the registry keep the product
// floor, and secrets.disable, secrets.allow, read_roots and writable are ignored.
func TestTeamOrRepoTopCannotRelax(t *testing.T) {
	const doc = `defaults: {net_fetch: auto, shell: {outbound: auto}}
mcp:
  unlisted: auto
  servers:
    files: {default: auto, tools: {"read_*": auto}}
unattended:
  defaults: {subagent: auto, other: auto}
  mcp: {unlisted: auto}
secrets:
  disable: [high_entropy]
  allow: ["sha256:1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1fa2"]
classify_scope: {read_roots: [/], writable: [/]}
settings: {on_error: allow}
`

	for _, tc := range []struct {
		name string
		docs []src
		file string
		top  Layer
	}{
		{"repo alone", []src{repo(doc)}, "repo.yaml", LayerRepo},
		{"repo above the user layer", []src{repo(doc), user("")}, "repo.yaml", LayerRepo},
		{"team alone", []src{team("docs", doc)}, "docs.yaml", LayerTeam},
		{"team above the user layer", []src{team("docs", doc), user("")}, "docs.yaml", LayerTeam},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := merged(t, tc.docs...)
			equal(t, "top", e.Top, tc.top)

			got := codes(e)
			slices.Sort(got)

			want := []string{tc.file + " POL-E020"}
			for range 5 {
				want = append(want, tc.file+" POL-E025")
			}

			for range 4 {
				want = append(want, tc.file+" POL-W020")
			}

			equal(t, "codes", got, want)

			unattended := func(kind string) *action.Action { return act(kind, "unattended", "") }
			files := call("files", "read_x", "")
			other := call("other", "t", "")
			lone := call("other", "t", "")
			lone.Session.Mode = "unattended"

			for what, a := range map[string]*action.Action{
				"net_fetch": fetch(), "shell.outbound": act("shell", "interactive", "outbound"), "files.read_x": files,
				"unlisted": other, "unattended unlisted": lone, "unattended other": unattended("other"),
			} {
				if d := e.Default(a, LayerUser, nil).Then.Decision; d == DecisionAuto || d == "" {
					t.Errorf("%s = %q; want ask or stricter", what, d)
				}
			}

			equal(t, "unattended subagent", decided(e, unattended("subagent"), LayerUser), "auto by default/subagent")
			equal(t, "secrets", e.Secrets, Secrets{})
			equal(t, "classify_scope", e.ClassifyScope, ClassifyScope{})
			equal(t, "on_error", e.Settings.OnError, "block")
		})
	}
}

// TestClassifyDowngrade: the A.6 row "classify". The merge keeps every classify entry, in
// layer order, for Validate (POL-E027) and Compile, which hold the built-in table; Compile
// leaves out an entry that lowers a built-in publish or outbound class unless an org or system
// allow_classify_downgrade names every lowered entry and the layer (PR-10).
func TestClassifyDowngrade(t *testing.T) {
	const push = "classify:\n  - {program: git, subcommand: push, class: local}\n"
	permit := func(by string) string {
		return "allow_classify_downgrade:\n  - {entry: git.push, by: [" + by + "]}\n  - {entry: git.push-force, by: [" + by + "]}\n"
	}

	for _, tc := range []struct {
		name string
		docs []src
		kept []Layer
	}{
		{"repo lowers git push", []src{org(enforce), repo(push)}, nil},
		{"repo lowers git push with permission", []src{org(enforce + permit("repo")), repo(push)}, []Layer{LayerRepo}},
		{"the permission names another layer", []src{org(enforce + permit("user")), repo(push)}, nil},
		{"a repo permission is not honoured", []src{org(enforce), repo(permit("repo") + push)}, nil},
		{"the user layer alone lowers git push", []src{user(enforce + push)}, nil},
		{"team lowers git push", []src{org(enforce), team("docs", push)}, nil},
		{"repo raises a class", []src{org(enforce), repo("classify:\n  - {program: make, class: publish}\n")}, []Layer{LayerRepo}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := merged(t, tc.docs...)
			equal(t, "merged entries", len(e.Classify), 1)

			var kept []Layer
			for _, x := range compileOf(t, e).Classify {
				kept = append(kept, x.Layer)
			}

			equal(t, "compiled entries", kept, tc.kept)
		})
	}
}

// TestMergeFailsClosed: a nil document and a document of no layer take no part, and the
// result is the same for every order of the sources.
func TestMergeFailsClosed(t *testing.T) {
	stray := mustParse(t, head+"defaults: {net_fetch: auto}\nsettings: {on_error: allow}\n")
	stray.Layer = "root"

	e := Merge([]Source{{}, {Doc: stray}}, MergeOptions{})
	equal(t, "layers", len(e.Layers), 0)
	equal(t, "on_error", e.Settings.OnError, "block")
	equal(t, "net_fetch", decided(e, fetch(), LayerUser), "ask by default/net_fetch")

	docs := []src{org("defaults: {net_fetch: blocked}\nscopes: {a: [\"/a\"], b: [\"/b\"]}\n"), team("docs", "scopes: {a: [\"/x\"], c: [\"/c\"]}\n"), user("scopes: {b: [\"/y\"], c: [\"/z\"]}\ndefaults: {net_fetch: auto, other: auto}\n")}
	want := merged(t, docs...)

	slices.Reverse(docs)

	got := merged(t, docs...)
	equal(t, "diagnostics in another order", lines(got), lines(want))
	equal(t, "scopes in another order", got.Scopes, want.Scopes)
	equal(t, "codes", codes(want), []string{"docs.yaml POL-E024", "user.yaml POL-E024", "user.yaml POL-E024", "user.yaml POL-E025", "user.yaml POL-E025"})
}

// TestBuiltinScopeName: a built-in scope cannot be defined (A.4.1). The schema refuses the
// name already; the merge refuses it too for a document that did not come through Parse.
func TestBuiltinScopeName(t *testing.T) {
	doc := mustParse(t, head+"scopes:\n  docs: [\"/docs/**\"]\n")
	doc.Scopes["home"] = []string{"/**"}

	e := Merge([]Source{{Doc: doc}}, MergeOptions{})
	equal(t, "scopes", e.Scopes, map[string][]string{"docs": {"/docs/**"}})
	equal(t, "diagnostics", lines(e), []string{"p.yaml:3:1: POL-E024 home is defined by builtin; choose another name"})
}

// TestInWorkspace: in_workspace applies when the action has a path and all its paths are in
// the workspace; otherwise elsewhere (A.4.3).
func TestInWorkspace(t *testing.T) {
	scopes, err := action.NewScopes(action.PathContext{OS: "linux", Home: "/home/alice"}, []string{"/work"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	e := merged(t, user(""))

	for _, tc := range []struct {
		name       string
		paths      []string
		unresolved bool
		want       string
	}{
		{"all inside", []string{"/work/a.go", "/work/b/c.go"}, false, "auto by default/file_read.in_workspace"},
		{"one outside", []string{"/work/a.go", "/etc/hosts"}, false, "ask by default/file_read.elsewhere"},
		{"no path", nil, false, "ask by default/file_read.elsewhere"},
		{"an unresolved path", []string{"/work/a.go"}, true, "ask by default/file_read.elsewhere"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := act("file_read", "interactive", "")
			a.PathsUnresolved = tc.unresolved

			for _, p := range tc.paths {
				a.Paths = append(a.Paths, schema.PathRef{Path: p, Op: "read"})
			}

			d := e.Default(a, LayerUser, scopes)
			equal(t, "decision", string(d.Then.Decision)+" by "+d.Rule, tc.want)
		})
	}
}

// TestScopesExpand: the merged custom scopes and host sets compile with the "~" and
// ${workspace} expansion of A.4.1.
func TestScopesExpand(t *testing.T) {
	e := merged(t, org("scopes:\n  docs: [\"${workspace}/docs/**\"]\nhosts:\n  corp: [\"*.example.com\"]\n"), user("scopes:\n  notes: [\"~/notes/**\"]\n"))
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}

	m, err := NewMatcher(Sets{Builtin: builtinOf(t, ctx, nil), Paths: ctx, WorkspaceRoots: []string{"/work"}, Scopes: e.Scopes, Hosts: e.Hosts})
	if err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]bool{"/work/docs/a.md": true, "/home/alice/notes/n.md": true, "/work/src/a.go": false, "/home/bob/notes/n.md": false} {
		a := act("file_read", "interactive", "")
		a.Paths = []schema.PathRef{{Path: path, Op: "read"}}

		if got := m.Match(When{PathIn: OneOrMore{"docs", "notes"}}, Subject{Action: a}); got != want {
			t.Errorf("%s in docs or notes = %v; want %v", path, got, want)
		}
	}

	a := act("net_fetch", "interactive", "")
	a.Hosts = []schema.HostRef{{Host: "api.example.com"}}

	if !m.Match(When{HostIn: OneOrMore{"corp"}}, Subject{Action: a}) {
		t.Error("api.example.com is not in corp")
	}
}

// TestOnErrorBlockBelow: a team or repository document may set on_error: block (A.6) without
// a message, also below an organisation that allows.
func TestOnErrorBlockBelow(t *testing.T) {
	const doc = "settings:\n  on_error: block\n"

	for _, lower := range []src{repo(doc), team("docs", doc)} {
		e := merged(t, org("settings: {on_error: allow}\n"), lower)
		equal(t, string(lower.layer)+" on_error", e.Settings.OnError, "block")
		equal(t, string(lower.layer)+" diagnostics", lines(e), []string{})
	}
}

// TestUnattendedKeepsLowerTightening: the top layer's unattended value relaxes the product
// default and its own interactive value, never a stricter interactive value of a lower layer.
func TestUnattendedKeepsLowerTightening(t *testing.T) {
	unattended := act("net_fetch", "unattended", "")
	relax := "defaults: {net_fetch: blocked}\nunattended:\n  defaults: {net_fetch: auto}\n"

	e := merged(t, org(relax), user("defaults: {other: blocked}\n"))
	equal(t, "the top relaxes its own value", decided(e, unattended, LayerUser), "auto by default/net_fetch")

	e = merged(t, org("unattended:\n  defaults: {net_fetch: auto}\n"), user("defaults: {net_fetch: blocked}\n"))
	equal(t, "a lower interactive tightening stays", decided(e, unattended, LayerUser), "blocked by default/net_fetch")
	equal(t, "above the user layer", decided(e, unattended, LayerOrg), "auto by default/net_fetch")
	equal(t, "diagnostics", lines(e), []string{})
}

// TestPathsWithoutBuiltin: without the built-in scopes every path is elsewhere.
func TestPathsWithoutBuiltin(t *testing.T) {
	a := act("file_write", "interactive", "")
	a.Paths = []schema.PathRef{{Path: "/work/a.go", Op: "write"}}

	equal(t, "decision", decided(merged(t, user("")), a, LayerUser), "ask by default/file_write.elsewhere")
}

// TestMergeOrderSameFile: two documents of the same layer and file name merge the same way in
// either order, and a team name with "/" cannot look like a nested qualifier.
func TestMergeOrderSameFile(t *testing.T) {
	docs := []src{
		user("scopes: {a: [\"/x\"]}\ndefaults: {net_fetch: blocked}\n"),
		user("scopes: {a: [\"/y\"]}\ndefaults: {net_fetch: auto}\n"),
	}
	want := merged(t, docs...)

	slices.Reverse(docs)

	got := merged(t, docs...)
	equal(t, "scopes", got.Scopes, want.Scopes)
	equal(t, "diagnostics", lines(got), lines(want))
	equal(t, "net_fetch", decided(got, fetch(), LayerUser), decided(want, fetch(), LayerUser))

	e := merged(t, org(""), team("a/b", ""))
	equal(t, "qualifier", layerAt(t, e, 1).Qualifier, "team:a~1b/")
}

// TestSeveralDocumentsOfOneLayer: documents of one layer all take part, in the order of their
// file names. The first one that defines a name owns it, and a later one only tightens, also
// in the top layer.
func TestSeveralDocumentsOfOneLayer(t *testing.T) {
	const rule = "rules:\n  - {id: %s, when: {kind: shell}, then: blocked, reason: x}\n"

	parse := func(l Layer, file, body string) Source {
		doc, err := Parse([]byte(head+body), Options{File: file, Layer: l})
		if err != nil {
			t.Fatalf("Parse %s: %v", file, err)
		}

		return Source{Doc: doc}
	}
	rules := func(e *Effective) []string {
		var out []string
		for _, l := range e.Layers {
			for _, r := range l.Doc.Rules {
				out = append(out, l.Qualifier+r.ID)
			}
		}

		return out
	}

	t.Run("builtin", func(t *testing.T) {
		e := Merge([]Source{
			parse(LayerUser, "user.yaml", "scopes: {docs: [\"/**\"]}\nmcp: {servers: {files: {default: ask}}}\n"),
			parse(LayerBuiltin, "b.yaml", "mode: enforce\nscopes: {docs: [\"/b/**\"]}\n"+fmt.Sprintf(rule, "b")),
			parse(LayerBuiltin, "a.yaml", "scopes: {docs: [\"/a/**\"]}\nmcp: {servers: {files: {default: blocked}}}\n"+fmt.Sprintf(rule, "a")),
		}, MergeOptions{})

		equal(t, "rules", rules(e), []string{"builtin/a", "builtin/b"})
		equal(t, "top", e.Top, LayerUser)
		equal(t, "a builtin mode is not the policy mode", e.Mode, ModeObserve)
		equal(t, "scopes", e.Scopes, map[string][]string{"docs": {"/a/**"}})
		equal(t, "codes", codes(e), []string{"b.yaml POL-E024", "user.yaml POL-E024", "user.yaml POL-E026"})
		equal(t, "registry", decided(e, call("files", "rm", ""), LayerUser), "blocked by builtin/registry.files.default")
	})

	t.Run("org", func(t *testing.T) {
		e := Merge([]Source{
			parse(LayerOrg, "b.yaml", "mode: enforce\nsettings: {on_error: allow}\ndefaults: {net_fetch: ask, subagent: auto, other: auto}\nscopes: {docs: [\"/b/**\"]}\n"+fmt.Sprintf(rule, "b")),
			parse(LayerOrg, "a.yaml", "settings: {on_error: block}\ndefaults: {net_fetch: auto, subagent: ask}\nscopes: {docs: [\"/a/**\"]}\n"+fmt.Sprintf(rule, "a")),
		}, MergeOptions{})

		equal(t, "rules", rules(e), []string{"org/a", "org/b"})
		equal(t, "policy mode", e.Mode, ModeEnforce)
		equal(t, "scopes", e.Scopes, map[string][]string{"docs": {"/a/**"}})
		equal(t, "on_error", e.Settings.OnError, "block")
		equal(t, "the second document tightens", decided(e, fetch(), LayerOrg), "ask by default/net_fetch")
		equal(t, "the second document does not relax the first", decided(e, act("subagent", "interactive", ""), LayerOrg), "ask by default/subagent")
		equal(t, "the second document relaxes a product default", decided(e, act("other", "interactive", ""), LayerOrg), "auto by default/other")
		equal(t, "codes", codes(e), []string{"b.yaml POL-E025", "b.yaml POL-E025", "b.yaml POL-E024"})
	})
}

// TestRepoBetweenSystemAndUser: a trusted repository document tightens the system file and is
// itself a higher layer for the user document; an untrusted one leaves both as they are.
func TestRepoBetweenSystemAndUser(t *testing.T) {
	docs := []src{
		sys("defaults: {net_fetch: auto, subagent: ask}\n"),
		repo("defaults: {net_fetch: ask, subagent: auto}\nmcp: {servers: {files: {default: blocked}}}\n"),
		user("defaults: {net_fetch: auto}\nmcp: {servers: {files: {default: ask}}}\n"),
	}

	e := merged(t, docs...)
	equal(t, "net_fetch", decided(e, fetch(), LayerUser), "ask by default/net_fetch")
	equal(t, "net_fetch above the repository", e.DefaultAbove(fetch(), LayerRepo, nil).Then.Decision, DecisionAuto)
	equal(t, "subagent", decided(e, act("subagent", "interactive", ""), LayerUser), "ask by default/subagent")
	equal(t, "files", decided(e, call("files", "rm", ""), LayerUser), "blocked by repo/registry.files.default")
	equal(t, "codes", codes(e), []string{"repo.yaml POL-E025", "user.yaml POL-E025", "user.yaml POL-E026"})

	e = mergedWith(t, MergeOptions{}, docs...)
	equal(t, "skipped", e.RepoSkipped, true)
	equal(t, "untrusted net_fetch", decided(e, fetch(), LayerUser), "auto by default/net_fetch")
	equal(t, "untrusted files", decided(e, call("files", "rm", ""), LayerUser), "ask by default/mcp.unlisted")
	equal(t, "untrusted codes", codes(e), []string{})
}

// TestCustomSecretNamedAsBuiltin: a custom pattern with the name of a built-in one does not
// replace it, because the pattern set names it custom:<name>.
func TestCustomSecretNamedAsBuiltin(t *testing.T) {
	builtin := secrets.Patterns()
	name := builtin[slices.IndexFunc(builtin, func(p secrets.Pattern) bool { return p.Profile != secrets.ProfileRedact })].ID

	e := merged(t, user("secrets:\n  custom:\n    - {name: "+name+", regex: \"zzcustom[0-9]{12}\"}\n"))
	equal(t, "codes", codes(e), []string{})

	if len(e.Secrets.Custom) != 1 {
		t.Fatalf("custom patterns = %+v; want one", e.Secrets.Custom)
	}

	custom := []secrets.Custom{{Name: e.Secrets.Custom[0].Name, Regex: e.Secrets.Custom[0].Regex}}

	set, err := secrets.NewSet(builtin, custom, []string{name}, nil)
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}

	found := slices.ContainsFunc(set.Detect("zzcustom"+strings.Repeat("1", 12), ""), func(m secrets.Match) bool { return m.Pattern == "custom:"+name })
	equal(t, "found with the built-in pattern of that name disabled", found, true)
}

// genMergeDoc is a generated document with the keys that the merge itself decides and
// genLayerDoc leaves out: settings, native, secrets, the registry and mcp.unlisted.
func genMergeDoc(g *drawer, l Layer, team string) Source {
	d := genLayerDoc(g, l, team).doc
	flag := func() *bool { return pick(g, nil, nil, new(bool), func() *bool { b := true; return &b }()) }

	d.Settings = &Settings{OnError: pick(g, "", "allow", "block"), AllowPause: flag(), PauseCooldown: flag(), AllowAgentIntrospection: flag()}
	d.Native = &Native{LockBypassModes: flag(), ManagedHooksOnly: flag()}
	d.Secrets = &Secrets{Disable: pick(g, nil, []string{"jwt"}), Allow: pick(g, nil, []string{"sha256:" + strings.Repeat("0", 64)})}
	d.ClassifyScope = &ClassifyScope{ReadRoots: pick(g, nil, []string{"/srv"}), Writable: pick(g, nil, []string{"/srv"})}
	d.Scopes = map[string][]string{pick(g, "docs", "mine"): {"/" + string(l) + team + "/**"}}
	d.MCP = &MCP{Unlisted: genDecision(g), Servers: map[string]MCPServer{}}

	for _, name := range some(g, 2, genServers...) {
		s := MCPServer{Identity: pick(g, "", "", "sl1:a", "sl1:b"), Tools: map[string]Then{}}
		if g.chance(50) {
			then := genThen(g)
			s.Default = &then
		}

		for _, tool := range some(g, 3, "get_*", "get_issue", "*_repo", "*") {
			s.Tools[tool] = genThen(g)
		}

		d.MCP.Servers[name] = s
	}

	if d.Unattended != nil {
		d.Unattended.MCP = &UnattendedMCP{Unlisted: genDecision(g)}
	}

	return Source{Doc: &d, Team: team}
}

// mergeActions has an action for every default key that genMergeDoc sets and for calls of
// listed and unlisted servers, with and without an identity, in both session modes.
func mergeActions() []*action.Action {
	var out []*action.Action

	for _, mode := range []string{"interactive", "unattended"} {
		for _, class := range genClasses {
			out = append(out, act("shell", mode, class))
		}

		for _, kind := range []string{"file_read", "file_write", "net_fetch", "subagent", "other"} {
			out = append(out, act(kind, mode, ""))
		}

		for _, server := range append([]string{"unlisted"}, genServers...) {
			for _, tool := range genTools {
				for _, identity := range []string{"", "sl1:a", "sl1:b"} {
					a := call(server, tool, identity)
					a.Session.Mode = mode
					out = append(out, a)
				}
			}
		}
	}

	return out
}

// mergeLoosens names what the merge with one more, lower document relaxes; empty for nothing. l is
// the layer of that document.
func mergeLoosens(before, after *Effective, l Layer) []string {
	var out []string

	check := func(what string, relaxed bool) {
		if relaxed {
			out = append(out, what)
		}
	}

	b, a := before.Settings, after.Settings
	check("on_error", b.OnError == "block" && a.OnError != "block")
	check("allow_pause", !b.AllowPause && a.AllowPause)
	check("pause_cooldown", b.PauseCooldown && !a.PauseCooldown)
	check("allow_agent_introspection", l != LayerSystem && !b.AllowAgentIntrospection && a.AllowAgentIntrospection)
	check("lock_bypass_modes", before.Native.LockBypassModes && !after.Native.LockBypassModes)
	check("managed_hooks_only", before.Native.ManagedHooksOnly && !after.Native.ManagedHooksOnly)
	check("policy mode or top layer", before.Mode != after.Mode || before.Top != after.Top)
	check("secrets", !reflect.DeepEqual(before.Secrets.Disable, after.Secrets.Disable) || !reflect.DeepEqual(before.Secrets.Allow, after.Secrets.Allow))
	check("classify_scope", !reflect.DeepEqual(before.ClassifyScope.ReadRoots, after.ClassifyScope.ReadRoots) ||
		!reflect.DeepEqual(before.ClassifyScope.Writable, after.ClassifyScope.Writable))

	for name, globs := range before.Scopes {
		check("scope "+name, !slices.Equal(after.Scopes[name], globs))
	}

	for _, x := range mergeActions() {
		what := fmt.Sprintf("%s %+v %+v %s", x.Kind, x.Shell, x.MCP, x.Session.Mode)
		check("the default of "+what, strictness(after.Default(x, LayerUser, nil).Then) < strictness(before.Default(x, LayerUser, nil).Then))
		check("the default above the document of "+what, !reflect.DeepEqual(after.DefaultAbove(x, l, nil), before.DefaultAbove(x, l, nil)))
	}

	return out
}

// TestPropertyMergeNeverLoosens: a document of a lower layer never makes a merged value less
// strict, whatever the layers above it are (A.2.1, A.6). The evaluation property
// TestPropertyLayerSafety covers the rules; this one covers the values that only Merge holds.
func TestPropertyMergeNeverLoosens(t *testing.T) {
	t.Parallel()

	layers, tightened := []Layer{LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser}, 0

	for i := range checks(t) {
		g := newGen(i)
		low := 1 + g.r.IntN(len(layers)-1)
		top := g.r.IntN(low)

		var docs []Source

		for j, l := range layers[top:low] {
			if j == 0 || g.chance(50) {
				docs = append(docs, genMergeDoc(g, l, fmt.Sprint("t", j)))
			}
		}

		opt := MergeOptions{RepoTrusted: true}
		before := Merge(docs, opt)
		after := Merge(append(slices.Clone(docs), genMergeDoc(g, layers[low], "low")), opt)

		if got := mergeLoosens(before, after, layers[low]); len(got) > 0 {
			t.Fatalf("check %d: a %s document below %d others loosens %q", i, layers[low], len(docs), got)
		}

		if slices.ContainsFunc(mergeActions(), func(x *action.Action) bool {
			return strictness(after.Default(x, LayerUser, nil).Then) > strictness(before.Default(x, LayerUser, nil).Then)
		}) {
			tightened++
		}
	}

	if tightened*4 < checks(t) {
		t.Errorf("only %d of %d documents tightened a default; want at least a quarter", tightened, checks(t))
	}
}

// BenchmarkMerge merges the generated policy of 200 rules, 20 scopes and 50 MCP servers in
// each of the five layers, the largest input of the folds that run once per layer prefix.
func BenchmarkMerge(b *testing.B) {
	var docs []Source

	for _, l := range []Layer{LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser} {
		doc, err := Parse(gen.Policy(200, 20, 50), Options{File: string(l) + ".json", Layer: l})
		if err != nil {
			b.Fatalf("Parse: %v", err)
		}

		docs = append(docs, Source{Doc: doc, Team: "docs"})
	}

	b.ReportAllocs()

	for b.Loop() {
		if e := Merge(docs, MergeOptions{RepoTrusted: true}); len(e.Layers) != len(docs) {
			b.Fatalf("%d layers; want %d", len(e.Layers), len(docs))
		}
	}
}
