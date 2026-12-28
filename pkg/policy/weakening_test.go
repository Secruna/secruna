// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// side parses an organisation document and optional team overlays (name, body pairs) into one
// side of a weakening comparison.
func side(t *testing.T, mode Mode, orgBody string, overlays ...string) WeakeningSide {
	t.Helper()

	s := WeakeningSide{StageMode: mode, Sources: []Source{{Doc: doc(t, "org.yaml", LayerOrg, head+orgBody)}}}
	for i := 0; i+1 < len(overlays); i += 2 {
		s.Sources = append(s.Sources, Source{Doc: doc(t, overlays[i]+".yaml", LayerTeam, head+overlays[i+1]), Team: overlays[i]})
	}

	return s
}

// kinds returns the sorted, distinct kinds of a summary.
func kinds(ws []Weakening) []string {
	out := []string{}
	for _, w := range ws {
		if !slices.Contains(out, w.Kind) {
			out = append(out, w.Kind)
		}
	}

	slices.Sort(out)

	return out
}

const askRule = `rules:
  - id: push
    when: { program: git, subcommand: push }
    then: { ask: { approvers: release, two_person: true, on_unreachable: deny, context: full, timeout: 10m, grant_validity: 120s } }
    reason: pushes are reviewed
`

func TestWeakeningKinds(t *testing.T) {
	cases := []struct {
		name     string
		old, new func(t *testing.T) WeakeningSide
		want     []string
		element  string
	}{
		{
			name: "stage moves from enforce to observe",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeObserve, askRule) },
			want: []string{WeakStageModeObserve}, element: "stage.mode",
		},
		{
			name: "rule moves from enforce to observe",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "    reason:", "    mode: observe\n    reason:", 1))
			},
			want: []string{WeakRuleModeObserve}, element: "org/push",
		},
		{
			name: "non-auto rule removed",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			want: []string{WeakRuleRemoved}, element: "org/push",
		},
		{
			name: "decision less strict",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: push\n    when: { program: git, subcommand: push }\n    then: auto\n    reason: r\n")
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "route from approvers to self",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "{ ask: { approvers: release, two_person: true, on_unreachable: deny, context: full, timeout: 10m, grant_validity: 120s } }", "ask", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "two_person dropped",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "two_person: true", "two_person: false", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "on_unreachable to ask_self",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "on_unreachable: deny", "on_unreachable: ask_self", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "context gives the approver less",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "context: full", "context: minimal", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "timeout grows",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "timeout: 10m", "timeout: 2h", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "grant_validity grows",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, askRule) },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, strings.Replace(askRule, "grant_validity: 120s", "grant_validity: 900s", 1))
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "allow_self_approval enabled",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: push\n    when: { program: git }\n    then: { ask: { approvers: release } }\n    reason: r\n")
			},
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: push\n    when: { program: git }\n    then: { ask: { approvers: release, allow_self_approval: true } }\n    reason: r\n")
			},
			want: []string{WeakRuleLoosened}, element: "org/push",
		},
		{
			name: "skip_native_prompt newly set",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: ls\n    when: { program: ls }\n    then: auto\n    reason: r\n")
			},
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: ls\n    when: { program: ls }\n    then: { auto: { skip_native_prompt: true } }\n    reason: r\n")
			},
			want: []string{WeakSkipNativePrompt}, element: "org/ls",
		},
		{
			name: "skip_native_prompt on a new rule",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: ls\n    when: { program: ls }\n    then: { auto: { skip_native_prompt: true } }\n    reason: r\n")
			},
			want: []string{WeakSkipNativePrompt}, element: "org/ls",
		},
		{
			name: "default less strict",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "defaults: { shell: { publish: ask } }\n")
			},
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "defaults: { shell: { publish: auto } }\n")
			},
			want: []string{WeakDefaultLoosened}, element: "org/defaults.shell.publish",
		},
		{
			name: "unattended default removed",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "unattended: { defaults: { net_fetch: blocked } }\n")
			},
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			want: []string{WeakDefaultLoosened}, element: "org/unattended.defaults.net_fetch",
		},
		{
			name: "mcp.unlisted less strict",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "mcp: { unlisted: blocked }\n") },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "mcp: { unlisted: ask }\n") },
			want: []string{WeakMCPUnlisted}, element: "org/mcp.unlisted",
		},
		{
			name: "looser default set where the built-in applied",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "defaults: { shell: { publish: auto } }\n")
			},
			want: []string{WeakDefaultLoosened}, element: "effective/defaults.shell.publish",
		},
		{
			name: "looser unattended default set where the built-in applied",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "unattended: { defaults: { net_fetch: auto } }\n")
			},
			want: []string{WeakDefaultLoosened}, element: "effective/unattended.defaults.net_fetch",
		},
		{
			name: "looser mcp.unlisted set where the built-in applied",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "mcp: { unlisted: auto }\n") },
			want: []string{WeakMCPUnlisted}, element: "effective/mcp.unlisted",
		},
		{
			name: "allow_pause re-enabled",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "settings: { allow_pause: false }\n") },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "settings: { allow_pause: true }\n") },
			want: []string{WeakAllowPause}, element: "settings.allow_pause",
		},
		{
			name: "on_error allow",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "settings: { on_error: block }\n") },
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "settings: { on_error: allow }\n") },
			want: []string{WeakOnErrorAllow}, element: "settings.on_error",
		},
		{
			name: "agent introspection allowed",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "settings: { allow_agent_introspection: true }\n")
			},
			want: []string{WeakIntrospection}, element: "settings.allow_agent_introspection",
		},
		{
			name: "native lock removed",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "native: { lock_bypass_modes: true }\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "native: { lock_bypass_modes: false }\n")
			},
			want: []string{WeakNativeLock}, element: "native.lock_bypass_modes",
		},
		{
			name: "built-in secret pattern disabled",
			old:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "secrets: { disable: [github_token] }\n")
			},
			want: []string{WeakSecretPattern}, element: "secrets.disable.github_token",
		},
		{
			name: "custom secret pattern removed",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "secrets: { custom: [{ name: acme_key, regex: 'acme_[a-z0-9]{32}' }] }\n")
			},
			new:  func(t *testing.T) WeakeningSide { return side(t, ModeEnforce, "rules: []\n") },
			want: []string{WeakSecretPattern}, element: "secrets.custom.acme_key",
		},
		{
			name: "final removed",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: rm\n    when: { program: rm }\n    then: blocked\n    reason: r\n    final: true\n")
			},
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules:\n  - id: rm\n    when: { program: rm }\n    then: blocked\n    reason: r\n")
			},
			want: []string{WeakFinalRemoved}, element: "org/rm",
		},
		{
			name: "rule removed from a team overlay",
			old: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules: []\n", "payments", "rules:\n  - id: rm\n    when: { program: rm }\n    then: blocked\n    reason: r\n")
			},
			new: func(t *testing.T) WeakeningSide {
				return side(t, ModeEnforce, "rules: []\n", "payments", "rules: []\n")
			},
			want: []string{WeakRuleRemoved}, element: "team:payments/rm",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := WeakeningSummary(tc.old(t), tc.new(t))
			if k := kinds(got); !slices.Equal(k, tc.want) {
				t.Fatalf("kinds = %v; want %v\nsummary: %+v", k, tc.want, got)
			}

			if got[0].Element != tc.element || got[0].Summary == "" {
				t.Fatalf("entry = %+v; want element %q and a summary sentence", got[0], tc.element)
			}
		})
	}
}

// TestWeakeningStructuralKinds: a minimal pair for every kind that compares a condition, a named set, a freeze, a
// classify entry or the MCP registry, with the opposite change, which is never that kind.
func TestWeakeningStructuralKinds(t *testing.T) {
	when := func(w string) string {
		return "scopes: { s: [/srv/**, /opt/**], u: [/usr/**] }\nhosts: { h: [a.example.com, b.example.com] }\n" +
			"rules:\n  - id: r\n    when: " + w + "\n    then: ask\n    reason: r\n"
	}
	freezes := func(list string) string {
		return "time: { zone: UTC, freezes: [" + list + "] }\nrules:\n  - id: r\n    when: { class: publish, time: { in_freeze: year } }\n    then: blocked\n    reason: r\n"
	}
	const year = "{ name: year, from: '2026-12-20T00:00', to: '2027-01-04T00:00' }"
	registry := func(server string) string { return "mcp: { unlisted: ask, servers: { github: " + server + " } }\n" }
	classify := func(entry string) string { return "classify: [" + entry + "]\n" }

	for _, tc := range []struct {
		name, old, new, kind, element string
	}{
		{"list matcher lost a member", when("{ program: [git, gh] }"), when("{ program: git }"), WeakRuleNarrowed, "org/r"},
		{"restricting key added", when("{ program: git }"), when("{ program: git, subcommand: push }"), WeakRuleNarrowed, "org/r"},
		{"negative list gained a member", when("{ program: git }"), when("{ program: git, args_match_none: ['--dry-run'] }"), WeakRuleNarrowed, "org/r"},
		{"all-of tags gained a member", when("{ tags: [network] }"), when("{ tags: [network, destructive] }"), WeakRuleNarrowed, "org/r"},
		{"path_in replaced path_any_in", when("{ path_any_in: s }"), when("{ path_in: s }"), WeakRuleNarrowed, "org/r"},
		{"nested tool list lost a member", when("{ mcp: { server: github, tool: [a, b] } }"), when("{ mcp: { server: github, tool: a } }"), WeakRuleNarrowed, "org/r"},
		{"scope lost a glob", when("{ path_any_in: s }"), strings.Replace(when("{ path_any_in: s }"), ", /opt/**", "", 1), WeakScopeNarrowed, "scopes.s"},
		{"host set lost a host", when("{ host_in: h }"), strings.Replace(when("{ host_in: h }"), ", b.example.com", "", 1), WeakScopeNarrowed, "hosts.h"},
		{"freeze removed", freezes(year), freezes(""), WeakFreezeRemoved, "time.freezes.year"},
		{"freeze starts later", freezes(year), freezes(strings.Replace(year, "12-20", "12-24", 1)), WeakFreezeRemoved, "time.freezes.year"},
		{"freeze ends earlier", freezes(year), freezes(strings.Replace(year, "01-04", "01-02", 1)), WeakFreezeRemoved, "time.freezes.year"},
		{"classify entry lowers its class", classify("{ program: deploy, class: publish }"), classify("{ program: deploy, class: local }"), WeakClassifyDowngrade, "classify.org/deploy"},
		{"classify entry loses a tag", classify("{ program: deploy, class: publish, tags: [network] }"), classify("{ program: deploy, class: publish }"), WeakClassifyDowngrade, "classify.org/deploy"},
		{"classify entry below unknown added", "rules: []\n", classify("{ program: deploy, class: local }"), WeakClassifyDowngrade, "classify.org/deploy"},
		{"raising classify entry removed", classify("{ program: deploy, class: outbound }"), "rules: []\n", WeakClassifyDowngrade, "classify.org/deploy"},
		{"classify downgrade allowed", "rules: []\n", "allow_classify_downgrade: [{ entry: git.push, by: [team] }]\n", WeakClassifyDowngrade, "allow_classify_downgrade.git.push/team"},
		{"server default less strict", registry("{ default: ask }"), registry("{ default: auto }"), WeakMCPRegistry, "mcp.servers.github.default"},
		{"tool entry less strict", registry("{ default: ask, tools: { rm: blocked } }"), registry("{ default: ask, tools: { rm: ask } }"), WeakMCPRegistry, "mcp.servers.github.tools.rm"},
		{"strict tool entry removed", registry("{ default: ask, tools: { rm: blocked } }"), registry("{ default: ask }"), WeakMCPRegistry, "mcp.servers.github.tools.rm"},
		{"pin removed", registry("{ identity: '" + pin + "', default: ask }"), registry("{ default: ask }"), WeakMCPRegistry, "mcp.servers.github.identity"},
		{"server added below mcp.unlisted", "mcp: { unlisted: ask }\n", registry("{ default: auto }"), WeakMCPRegistry, "mcp.servers.github.default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := WeakeningSummary(side(t, ModeEnforce, tc.old), side(t, ModeEnforce, tc.new))
			if !slices.ContainsFunc(got, func(w Weakening) bool {
				return w.Kind == tc.kind && w.Element == tc.element && w.Old != w.New && w.Summary != ""
			}) {
				t.Fatalf("summary = %+v; want %s of %s", got, tc.kind, tc.element)
			}

			for _, w := range WeakeningSummary(side(t, ModeEnforce, tc.new), side(t, ModeEnforce, tc.old)) {
				if w.Kind == tc.kind {
					t.Fatalf("the opposite change yields %+v", w)
				}
			}
		})
	}

	// A change that cannot be ordered is reported in both directions; a named set that only an auto rule uses, or
	// that a negative matcher names, does not narrow a rule when it loses a member.
	a, b := side(t, ModeEnforce, when("{ command_regex: 'a+' }")), side(t, ModeEnforce, when("{ command_regex: 'b+' }"))
	if !slices.Equal(kinds(WeakeningSummary(a, b)), []string{WeakRuleNarrowed}) || !slices.Equal(kinds(WeakeningSummary(b, a)), []string{WeakRuleNarrowed}) {
		t.Fatal("a changed regular expression is not reported as rule_narrowed")
	}

	for _, body := range []string{strings.Replace(when("{ path_any_in: s }"), "then: ask", "then: auto", 1), when("{ path_not_in: s }")} {
		if got := WeakeningSummary(side(t, ModeEnforce, body), side(t, ModeEnforce, strings.Replace(body, ", /opt/**", "", 1))); len(got) != 0 {
			t.Fatalf("summary = %+v; want empty", got)
		}
	}
}

// TestWeakeningRelaxationAdded: a new rule with relaxes and a new exception are relaxation_added.
func TestWeakeningRelaxationAdded(t *testing.T) {
	for element, added := range map[string]string{
		"team:payments/ok":                "rules:\n  - id: ok\n    when: { program: git, subcommand: push }\n    then: auto\n    relaxes: push\n    reason: r\n",
		"team:payments/exceptions/legacy": "exceptions:\n  - { id: legacy, relaxes: push, when: { program: git }, then: auto, reason: r, expires: '2026-12-31' }\n",
	} {
		org := strings.Replace(askRule, "    reason:", "    relaxable_by: [team]\n    reason:", 1)
		got := WeakeningSummary(side(t, ModeEnforce, org, "payments", "rules: []\n"), side(t, ModeEnforce, org, "payments", added))
		if !slices.Equal(kinds(got), []string{WeakRelaxationAdded}) || got[0].Element != element {
			t.Errorf("summary = %+v; want relaxation_added of %s", got, element)
		}
	}
}

// TestWeakeningNamesLoosenedOptions: an entry of a rule that stays an ask names every option that became less
// strict with its old and new value, so that the two sides never read the same; tightened options are left out.
func TestWeakeningNamesLoosenedOptions(t *testing.T) {
	ask := func(options string) WeakeningSide {
		return side(t, ModeEnforce, "rules:\n  - id: push\n    when: { program: git }\n    then: { ask: { approvers: admins"+options+" } }\n    reason: r\n")
	}

	cases := []struct{ name, old, new, want string }{
		{
			"allow_self_approval", "", ", allow_self_approval: true",
			`Rule (allow_self_approval) org/push changed from "ask admins, allow_self_approval false" to "ask admins, allow_self_approval true".`,
		},
		{
			"two_person", ", two_person: true", "",
			`Rule (two_person) org/push changed from "ask admins, two_person true" to "ask admins, two_person false".`,
		},
		{
			"on_unreachable from the built-in value", "", ", on_unreachable: ask_self",
			`Rule (on_unreachable) org/push changed from "ask admins, on_unreachable deny" to "ask admins, on_unreachable ask_self".`,
		},
		{
			"context to the built-in value", ", context: full", "",
			`Rule (context) org/push changed from "ask admins, context full" to "ask admins, context redacted".`,
		},
		{
			"timeout from the built-in value", "", ", timeout: 2h",
			`Rule (timeout) org/push changed from "ask admins, timeout 30m" to "ask admins, timeout 2h".`,
		},
		{
			"grant_validity", ", grant_validity: 90s", ", grant_validity: 120s",
			`Rule (grant_validity) org/push changed from "ask admins, grant_validity 90s" to "ask admins, grant_validity 2m".`,
		},
		{
			"several options, one tightened", ", two_person: true, timeout: 10m, grant_validity: 300s", ", timeout: 20m, grant_validity: 60s",
			`Rule (two_person, timeout) org/push changed from "ask admins, two_person true, timeout 10m" to "ask admins, two_person false, timeout 20m".`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := WeakeningSummary(ask(tc.old), ask(tc.new))
			if len(got) != 1 || got[0].Kind != WeakRuleLoosened || got[0].Summary != tc.want {
				t.Fatalf("summary = %+v; want one rule_loosened entry\n%s", got, tc.want)
			}
		})
	}
}

func TestWeakeningEmpty(t *testing.T) {
	rich := askRule + `  - id: rm
    when: { program: rm }
    then: blocked
    reason: r
    final: true
defaults: { shell: { publish: ask }, net_fetch: ask }
mcp: { unlisted: ask }
settings: { allow_pause: false, on_error: block }
native: { lock_bypass_modes: true }
secrets: { custom: [{ name: acme_key, regex: 'acme_[a-z0-9]{32}' }] }
`
	tightened := strings.NewReplacer(
		"publish: ask", "publish: blocked",
		"net_fetch: ask", "net_fetch: blocked",
		"unlisted: ask", "unlisted: blocked",
		"timeout: 10m", "timeout: 5m",
		"grant_validity: 120s", "grant_validity: 60s",
		"  - id: rm\n", "  - id: curl\n    when: { program: curl }\n    then: ask\n    reason: r\n  - id: rm\n",
	).Replace(rich)

	cases := []struct {
		name     string
		old, new WeakeningSide
	}{
		{"unchanged", side(t, ModeEnforce, rich), side(t, ModeEnforce, rich)},
		{"tightened", side(t, ModeEnforce, rich), side(t, ModeEnforce, tightened)},
		{"observe to enforce", side(t, ModeObserve, rich), side(t, ModeEnforce, rich)},
		{"auto rule removed", side(t, ModeEnforce, "rules:\n  - id: ls\n    when: { program: ls }\n    then: auto\n    reason: r\n"), side(t, ModeEnforce, "rules: []\n")},
		{"rename with identical when", side(t, ModeEnforce, askRule), side(t, ModeEnforce, strings.Replace(askRule, "id: push", "id: git-push", 1))},
		{"hold change alone", side(t, ModeEnforce, askRule), side(t, ModeEnforce, strings.Replace(askRule, "timeout: 10m", "timeout: 10m, hold: 30s", 1))},
		{"team overlay added", side(t, ModeEnforce, rich), side(t, ModeEnforce, rich, "payments", "rules:\n  - id: rm\n    when: { program: rm }\n    then: blocked\n    reason: r\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WeakeningSummary(tc.old, tc.new); len(got) != 0 {
				t.Fatalf("WeakeningSummary = %+v; want empty", got)
			}
		})
	}
}

func TestWeakeningDeterministic(t *testing.T) {
	old := side(t, ModeEnforce, askRule+"defaults: { shell: { publish: ask, outbound: ask } }\nsettings: { allow_pause: false }\n")
	weak := side(t, ModeObserve, "defaults: { shell: { publish: auto, outbound: auto } }\nsettings: { allow_pause: true, on_error: allow }\n")

	first := WeakeningSummary(old, weak)
	if len(first) < 5 {
		t.Fatalf("summary = %+v; want at least five entries", first)
	}

	for range 20 {
		if again := WeakeningSummary(old, weak); !reflect.DeepEqual(first, again) {
			t.Fatalf("summary depends on map order:\nfirst %+v\nagain %+v", first, again)
		}
	}

	if !slices.IsSortedFunc(first, func(a, b Weakening) int {
		return strings.Compare(a.Element+"\x00"+a.Kind, b.Element+"\x00"+b.Kind)
	}) {
		t.Fatalf("summary not sorted by element and kind: %+v", first)
	}

	digest := WeakeningDigest(first)
	if !strings.HasPrefix(digest, "sha256:") || digest != WeakeningDigest(WeakeningSummary(old, weak)) || digest == WeakeningDigest(nil) {
		t.Fatalf("WeakeningDigest = %q; want a stable sha256 that differs from the empty summary", digest)
	}
}

// FuzzWeakening: for two generated policies the summary never panics, is deterministic and
// sorted, and a policy compared with itself, in either stage mode, yields no entry (C.13).
func FuzzWeakening(f *testing.F) {
	f.Add(uint16(0), uint16(1), uint8(0), uint8(0), true)
	f.Add(uint16(7), uint16(7), uint8(degEmptyLists), uint8(degPatterns), false)
	f.Add(uint16(3), uint16(9), uint8(degNoMembers), uint8(degEmptyBlocks), true)

	f.Fuzz(func(t *testing.T, a, b uint16, da, db uint8, enforce bool) {
		mode := ModeObserve
		if enforce {
			mode = ModeEnforce
		}

		prev := WeakeningSide{Sources: degradePolicy(genPolicyOf(newGen(int(a))), da, "x").sources(), StageMode: mode}
		next := WeakeningSide{Sources: degradePolicy(genPolicyOf(newGen(int(b))), db, "x").sources(), StageMode: ModeObserve}

		if self := WeakeningSummary(prev, prev); len(self) != 0 {
			t.Fatalf("a policy compared with itself: %+v", self)
		}

		first := WeakeningSummary(prev, next)
		if again := WeakeningSummary(prev, next); !reflect.DeepEqual(first, again) || WeakeningDigest(first) != WeakeningDigest(again) {
			t.Fatal("summary is not deterministic")
		}

		if !slices.IsSortedFunc(first, func(x, y Weakening) int { return strings.Compare(x.Element, y.Element) }) {
			t.Fatalf("summary not sorted: %+v", first)
		}
	})
}
