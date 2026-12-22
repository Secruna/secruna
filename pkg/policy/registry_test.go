// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// pin and otherPin are launch_id values in the form of mcpid; they name no real server.
const (
	pin      = "sl1:de4cghcb09mbxbdtw94n8dgr1g"
	otherPin = "sl1:3cjv6sjz56dem6j3wamgf1w3t3"
)

// registry is the registry of example 4 with two overlapping globs added.
const registry = `mcp:
  unlisted: blocked
  servers:
    github:
      identity: "` + pin + `"
      default: ask
      tools:
        "get_*": auto
        "*_secret": ask
        "create_*": blocked
        "create_pull_request": ask
        "merge_pull_request": {ask: {approvers: leads}}
        "delete_*": blocked
    docs-search:
      default: auto
    bare:
      tools: {"read": auto}
    closed:
      default: blocked
`

// call is an MCP call in an interactive session.
func call(server, tool, identity string) *action.Action {
	a := act("mcp_call", "interactive", "")
	a.MCP = &schema.ActionMCP{Server: server, Tool: tool, ServerIdentity: identity}

	return a
}

// TestRegistryResolution covers the resolution steps 1 to 3 of A.4.4 and the implicit final
// rule of a blocked entry.
func TestRegistryResolution(t *testing.T) {
	e := merged(t, org(registry))
	equal(t, "diagnostics", lines(e), []string{})

	leads := Then{Decision: DecisionAsk, Ask: AskOptions{Approvers: "leads"}}
	word := func(d Decision) Then { return Then{Decision: d} }
	mismatch := []string{"identity_mismatch"}

	for _, tc := range []struct {
		name string
		a    *action.Action
		want DefaultDecision
	}{
		{
			"step 1: unknown server", call("slack", "post_message", ""),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted"},
		},
		{
			"step 1: the name is exact", call("GitHub", "get_issue", pin),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted"},
		},
		{
			"step 2: another identity", call("github", "get_issue", otherPin),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted", Notes: mismatch},
		},
		{
			"step 2: no identity", call("github", "get_issue", ""),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted", Notes: mismatch},
		},
		{
			"step 3: one glob", call("github", "get_issue", pin),
			DefaultDecision{Then: word(DecisionAuto), Key: "mcp.github.get_*", Rule: "default/mcp.github.get_*"},
		},
		{
			"step 3: the strictest of the matching globs", call("github", "get_secret", pin),
			DefaultDecision{Then: word(DecisionAsk), Key: "mcp.github.*_secret", Rule: "default/mcp.github.*_secret"},
		},
		{
			"step 3: the exact key before the globs", call("github", "create_pull_request", pin),
			DefaultDecision{Then: word(DecisionAsk), Key: "mcp.github.create_pull_request", Rule: "default/mcp.github.create_pull_request"},
		},
		{
			"step 3: ask options are kept", call("github", "merge_pull_request", pin),
			DefaultDecision{Then: leads, Key: "mcp.github.merge_pull_request", Rule: "default/mcp.github.merge_pull_request"},
		},
		{
			"step 3: no tool entry, the server default", call("github", "push_files", pin),
			DefaultDecision{Then: word(DecisionAsk), Key: "mcp.github.default", Rule: "default/mcp.github.default"},
		},
		{
			"step 3: an unpinned server", call("docs-search", "search", ""),
			DefaultDecision{Then: word(DecisionAuto), Key: "mcp.docs-search.default", Rule: "default/mcp.docs-search.default"},
		},
		{
			"step 3: no tool entry and no server default", call("bare", "write", ""),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted"},
		},
		{
			"a blocked glob is an implicit final rule", call("github", "delete_repository", pin),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.github.delete_*", Rule: "org/registry.github.delete_*", Final: true, Layer: LayerOrg},
		},
		{
			"a blocked glob beside an exact key", call("github", "create_issue", pin),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.github.create_*", Rule: "org/registry.github.create_*", Final: true, Layer: LayerOrg},
		},
		{
			"a blocked server default is an implicit final rule", call("closed", "anything", ""),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.closed.default", Rule: "org/registry.closed.default", Final: true, Layer: LayerOrg},
		},
		{
			"an action without the mcp member", act("mcp_call", "interactive", ""),
			DefaultDecision{Then: word(DecisionBlocked), Key: "mcp.unlisted", Rule: "default/mcp.unlisted"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			equal(t, "Default", e.Default(tc.a, LayerUser, nil), tc.want)
		})
	}
}

// TestRegistryIdentity: acceptance criterion 2.
func TestRegistryIdentity(t *testing.T) {
	pinned := "mcp:\n  unlisted: blocked\n  servers:\n    github: {identity: \"" + pin + "\", default: auto}\n"
	unpinned := "mcp:\n  unlisted: blocked\n  servers:\n    github: {default: auto}\n"
	lower := func(id string) string { return "mcp:\n  servers:\n    github:\n      identity: \"" + id + "\"\n" }

	t.Run("a different pin in a lower layer", func(t *testing.T) {
		e := merged(t, org(pinned), user(lower(otherPin)))
		equal(t, "diagnostics", lines(e),
			[]string{"user.yaml:6:7: POL-E026 mcp.servers.github: identity differs from the pin set by org"})
		equal(t, "the higher pin is used", e.Default(call("github", "t", pin), LayerUser, nil).Then.Decision, DecisionAuto)
		equal(t, "the lower pin is unlisted", e.Default(call("github", "t", otherPin), LayerUser, nil),
			DefaultDecision{Then: Then{Decision: DecisionBlocked}, Key: "mcp.unlisted", Rule: "default/mcp.unlisted", Notes: []string{"identity_mismatch"}})
	})

	t.Run("the same pin in a lower layer", func(t *testing.T) {
		e := merged(t, org(pinned), user(lower(pin)))
		equal(t, "diagnostics", lines(e), []string{})
	})

	t.Run("a lower layer adds a pin where none exists", func(t *testing.T) {
		e := merged(t, org(unpinned), user(lower(pin)))
		equal(t, "diagnostics", lines(e), []string{})
		equal(t, "pinned identity", e.Default(call("github", "t", pin), LayerUser, nil).Then.Decision, DecisionAuto)
		equal(t, "another identity", e.Default(call("github", "t", otherPin), LayerUser, nil).Notes, []string{"identity_mismatch"})
		equal(t, "another identity", e.Default(call("github", "t", otherPin), LayerUser, nil).Then.Decision, DecisionBlocked)
		equal(t, "above the user layer there is no pin", e.Default(call("github", "t", otherPin), LayerOrg, nil).Then.Decision, DecisionAuto)
	})
}

// TestRegistryFloors: acceptance criterion 3 and the merge per server of A.4.4.
func TestRegistryFloors(t *testing.T) {
	const files = `mcp:
  servers:
    files:
      default: auto
      tools: {"read_*": auto, "stat": {auto: {skip_native_prompt: true}}, "write": {ask: {approvers: leads}}, "rm": blocked}
`

	t.Run("first listed in the user layer under mcp.unlisted ask", func(t *testing.T) {
		for _, higher := range []string{"mcp: {unlisted: ask}\n", ""} { // set, and left at the product default
			e := merged(t, org(higher), user(files))
			equal(t, "diagnostics", lines(e), []string{})

			for _, tool := range []string{"read_x", "stat", "other", "write", "rm", "*", "read_*", "default"} {
				if d := e.Default(call("files", tool, ""), LayerUser, nil); d.Then.Decision == DecisionAuto || d.Then.Decision == "" {
					t.Errorf("files.%s = %+v; want ask or stricter", tool, d)
				}
			}

			equal(t, "floored tool", e.Default(call("files", "read_x", ""), LayerUser, nil),
				DefaultDecision{Then: Then{Decision: DecisionAsk}, Key: "mcp.unlisted", Rule: "default/mcp.unlisted"})
			equal(t, "stricter tool", e.Default(call("files", "write", ""), LayerUser, nil).Then.Ask.Approvers, "leads")
			equal(t, "blocked tool", e.Default(call("files", "rm", ""), LayerUser, nil),
				DefaultDecision{Then: Then{Decision: DecisionBlocked}, Key: "mcp.files.rm", Rule: "user/registry.files.rm", Final: true, Layer: LayerUser})
			equal(t, "above the user layer", decided(e, call("files", "rm", ""), LayerOrg), "ask by default/mcp.unlisted")
		}
	})

	t.Run("first listed below mcp.unlisted blocked", func(t *testing.T) {
		e := merged(t, org("mcp: {unlisted: blocked}\n"), team("docs", files))
		equal(t, "tool", e.Default(call("files", "read_x", ""), LayerUser, nil),
			DefaultDecision{Then: Then{Decision: DecisionBlocked}, Key: "mcp.unlisted", Rule: "default/mcp.unlisted"})
	})

	t.Run("the top layer lists a server without a floor", func(t *testing.T) {
		e := merged(t, user("mcp:\n  unlisted: blocked\n"+files[len("mcp:\n"):]))
		equal(t, "tool", decided(e, call("files", "read_x", ""), LayerUser), "auto by default/mcp.files.read_*")
		equal(t, "default", decided(e, call("files", "other", ""), LayerUser), "auto by default/mcp.files.default")
	})

	t.Run("the repository or team document as top layer is floored by the product default", func(t *testing.T) {
		for _, docs := range [][]src{{repo(files)}, {repo(files), user("")}, {team("docs", files)}} {
			e := merged(t, docs...)
			equal(t, "tool", decided(e, call("files", "read_x", ""), LayerUser), "ask by default/mcp.unlisted")
			equal(t, "default", decided(e, call("files", "other", ""), LayerUser), "ask by default/mcp.unlisted")
			equal(t, "stricter tool", e.Default(call("files", "write", ""), LayerUser, nil).Then.Ask.Approvers, "leads")
			equal(t, "blocked tool", e.Default(call("files", "rm", ""), LayerUser, nil).Final, true)
		}
	})

	t.Run("skip_native_prompt is removed from a server that the team or repository lists first", func(t *testing.T) {
		for file, docs := range map[string][]src{"docs.yaml": {org("mcp: {unlisted: auto}\n"), team("docs", files)}, "repo.yaml": {repo(files)}} {
			e := merged(t, docs...)
			stat := e.registry[ranks]["files"].values["tools.stat"]
			equal(t, "stat", stat.then, Then{Decision: DecisionAuto})
			equal(t, "codes", codes(e), []string{file + " POL-E020"})
		}
	})

	t.Run("an unattended session uses the unattended value for unlisted servers", func(t *testing.T) {
		e := merged(t, org("unattended:\n  mcp: {unlisted: blocked}\n"), user(files))
		a := call("files", "read_x", "")
		a.Session.Mode = "unattended"
		equal(t, "unattended", decided(e, a, LayerUser), "blocked by default/mcp.unlisted")
		equal(t, "interactive", decided(e, call("files", "read_x", ""), LayerUser), "ask by default/mcp.unlisted")
	})

	t.Run("per server: the strictest value across layers", func(t *testing.T) {
		const higher = "mcp:\n  unlisted: blocked\n  servers:\n    github: {default: ask, tools: {\"get_*\": auto, \"merge_*\": ask}}\n"
		const lower = `mcp:
  servers:
    github:
      default: auto
      tools: {"get_*": ask, "merge_*": auto, "merge_pull_request": auto, "push": auto, "drop": blocked}
`

		e := merged(t, org(higher), team("payments", lower))
		equal(t, "diagnostics", lines(e), []string{
			"payments.yaml:6:7: POL-E026 mcp.servers.github: default is less strict than the decision of org",
			"payments.yaml:7:29: POL-E026 mcp.servers.github: tools.merge_* is less strict than the decision of org",
		})

		for tool, want := range map[string]string{
			"get_issue":          "ask by default/mcp.github.get_*",                   // tightened by the lower layer
			"merge_branch":       "ask by default/mcp.github.merge_*",                 // the looser value is ignored
			"merge_pull_request": "ask by default/mcp.github.merge_*",                 // a new exact key cannot loosen a glob above
			"push":               "ask by default/mcp.github.default",                 // nor the server default above
			"drop":               "blocked by team:payments/registry.github.drop",     // a lower layer may block
			"other":              "ask by default/mcp.github.default",                 // the higher default stays
			"get_x_above":        "auto by default/mcp.github.get_*",                  // resolved over the org layer only
			"drop_above":         "ask by default/mcp.github.default",                 // resolved over the org layer only
			"unlisted/tool":      "blocked by default/mcp.unlisted",                   // another server
			"payments_floor":     "blocked by default/mcp.unlisted",                   // a server of the lower layer only
			"skip_native_prompt": "auto by default/mcp.github.get_* without the flag", // team and repo cannot skip the prompt
		} {
			var got string

			switch tool {
			case "get_x_above":
				got = decided(e, call("github", "get_x", ""), LayerOrg)
			case "drop_above":
				got = decided(e, call("github", "drop", ""), LayerSystem)
			case "unlisted/tool":
				got = decided(e, call("gitlab", "tool", ""), LayerUser)
			case "payments_floor":
				f := merged(t, org(higher), team("payments", "mcp:\n  servers:\n    pay: {default: auto}\n"))
				got = decided(f, call("pay", "x", ""), LayerUser)
			case "skip_native_prompt":
				f := merged(t, org(higher), team("payments", "mcp:\n  servers:\n    github: {tools: {\"get_*\": {auto: {skip_native_prompt: true}}}}\n"))
				d := f.Default(call("github", "get_x", ""), LayerUser, nil)
				got = string(d.Then.Decision) + " by " + d.Rule + map[bool]string{false: " without the flag", true: " with the flag"}[d.Then.SkipNativePrompt]
				equal(t, "skip_native_prompt diagnostics", lines(f), []string{"payments.yaml:5:22: POL-E020 skip_native_prompt cannot be set in the team layer"})
			default:
				got = decided(e, call("github", tool, ""), LayerUser)
			}

			equal(t, tool, got, want)
		}
	})
}

// TestStrictnessTwoPerson: two_person ranks 3 with or without approvers (A.3.1), so that a
// lower layer's single approver never replaces it.
func TestStrictnessTwoPerson(t *testing.T) {
	ask := func(o AskOptions) Then { return Then{Decision: DecisionAsk, Ask: o} }

	equal(t, "two_person without approvers", strictness(ask(AskOptions{TwoPerson: true})), 3)
	equal(t, "two_person with approvers", strictness(ask(AskOptions{Approvers: "leads", TwoPerson: true})), 3)
	equal(t, "approvers", strictness(ask(AskOptions{Approvers: "leads"})), 2)
	equal(t, "self", strictness(ask(AskOptions{})), 1)
}

// TestRegistryGlobToolName: a tool whose name contains glob characters is resolved by the
// strictest matching glob; a glob key is never its exact entry.
func TestRegistryGlobToolName(t *testing.T) {
	e := merged(t, org("mcp:\n  servers:\n    files: {tools: {\"*\": blocked, \"read_*\": auto, \"stat\": auto}}\n"))
	equal(t, "read_*", decided(e, call("files", "read_*", ""), LayerUser), "blocked by org/registry.files.*")
	equal(t, "read_x", decided(e, call("files", "read_x", ""), LayerUser), "blocked by org/registry.files.*")
	equal(t, "stat", decided(e, call("files", "stat", ""), LayerUser), "auto by default/mcp.files.stat")
}

// TestRegistryNoteAndFinal: the identity_mismatch note belongs to the prefix that decided, and
// the implicit final rule of a blocked entry wins over an equally strict default.
func TestRegistryNoteAndFinal(t *testing.T) {
	e := merged(t, org("mcp:\n  unlisted: blocked\n  servers:\n    github: {tools: {drop: blocked}}\n"),
		user("mcp:\n  servers:\n    github: {identity: \""+pin+"\"}\n"))
	equal(t, "drop", e.Default(call("github", "drop", otherPin), LayerUser, nil), DefaultDecision{
		Then: Then{Decision: DecisionBlocked}, Key: "mcp.github.drop", Rule: "org/registry.github.drop", Final: true, Layer: LayerOrg,
	})

	e = merged(t, org("mcp: {unlisted: blocked}\n"), team("docs", "mcp:\n  servers:\n    files: {tools: {rm: blocked}}\n"))
	equal(t, "rm", e.Default(call("files", "rm", ""), LayerUser, nil), DefaultDecision{
		Then: Then{Decision: DecisionBlocked}, Key: "mcp.files.rm", Rule: "team:docs/registry.files.rm", Final: true, Layer: LayerTeam,
	})
}
