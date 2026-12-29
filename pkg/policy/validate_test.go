// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"slices"
	"strings"
	"testing"
)

// orgInput is a document of the organisation layer with the head of parse_test.go.
func orgInput(body string) Input {
	return Input{Data: []byte(head + body), File: "org.yaml", Layer: LayerOrg}
}

// counts are the numbers of a Result that the CLI prints, and the exit code.
type counts struct {
	SchemaOK                 bool
	Errors, Warnings, Infos  int
	TestsPassed, TestsFailed int
	Valid                    bool
	ExitCode                 int
}

func countsOf(r Result) counts {
	return counts{r.SchemaOK, r.Errors, r.Warnings, r.Infos, r.TestsPassed, r.TestsFailed, r.Valid, r.ExitCode}
}

// codesOf are the codes of the messages of r, in order.
func codesOf(r Result) []string {
	out := []string{}
	for _, d := range r.Diagnostics {
		out = append(out, d.Code)
	}

	return out
}

// TestValidateBaseline: acceptance criterion 2. Example 1 is schema-valid, draws no error and
// passes its eleven embedded tests.
func TestValidateBaseline(t *testing.T) {
	t.Parallel()

	in := Input{Data: readFile(t, examplesDir+"/01-baseline.yaml"), File: "01-baseline.yaml", Layer: LayerOrg}
	r := Validate([]Input{in}, CheckOptions{Builtin: doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile)))})

	equal(t, "counts", countsOf(r), counts{SchemaOK: true, TestsPassed: 11, Valid: true})
	equal(t, "stages", r.Stages, []string{StageSchema, StageSemantic, StageLint, StageTests})
}

// TestValidateUnknownMatcher: acceptance criterion 3 (US-3.10 row 3). An unknown matcher is a
// schema error that fails validation, never a warning, and the later stages do not run.
func TestValidateUnknownMatcher(t *testing.T) {
	t.Parallel()

	r := Validate([]Input{orgInput("rules:\n  - { id: a, when: { kind: shell, colour: red }, then: blocked, reason: r }\n")}, CheckOptions{})

	equal(t, "counts", countsOf(r), counts{Errors: 1, ExitCode: 1})
	equal(t, "codes", codesOf(r), []string{CodeSchema})
	equal(t, "stages", r.Stages, []string{StageSchema})
}

// TestValidateUnknownLayer: Parse refuses a document of no known layer without a diagnostic of
// its own; the result still shows and counts one error for it, also beside a valid document.
func TestValidateUnknownLayer(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		layer Layer
		valid []Input
	}{
		{"no layer", "", nil},
		{"unknown layer", "unknown", nil},
		{"beside a valid document", "galaxy", []Input{orgInput("")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := append(slices.Clone(tc.valid), Input{Data: []byte(head), File: "lost.yaml", Layer: tc.layer})
			r := Validate(in, CheckOptions{})
			equal(t, "counts", countsOf(r), counts{Errors: 1, ExitCode: 1})
			equal(t, "stages", r.Stages, []string{StageSchema})
			equal(t, "diagnostics", r.Diagnostics, []Diagnostic{{
				File: "lost.yaml", Line: 1, Column: 1, Code: CodeParse,
				Message: "cannot parse: unknown policy layer",
			}})
		})
	}
}

// TestValidateRepository checks supplied documents even before repository trust is granted.
func TestValidateRepository(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, body string
		want       counts
		codes      []string
	}{
		{
			"semantic", "rules:\n  - { id: a, when: { kind: shell, program: '{' }, then: ask, reason: r }\n",
			counts{SchemaOK: true, Errors: 1, ExitCode: 1},
			[]string{CodeGlob},
		},
		{
			"lint", "rules:\n  - { id: a, when: { kind: shell, program: git, native_tool: Bash }, then: ask, reason: r }\n",
			counts{SchemaOK: true, Warnings: 1, Valid: true},
			[]string{CodeNativeTool},
		},
		{
			"test fails", "tests:\n  - { action: { shell: 'git status' }, expect: blocked }\n",
			counts{SchemaOK: true, TestsFailed: 1, ExitCode: 1},
			[]string{CodeTest},
		},
		{
			"test passes", "tests:\n  - { action: { shell: 'git status' }, expect: auto }\n",
			counts{SchemaOK: true, TestsPassed: 1, Valid: true},
			[]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := Input{Data: []byte(head + tc.body), File: "repo.yaml", Layer: LayerRepo}
			opt := CheckOptions{Builtin: doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile)))}
			r := Validate([]Input{in}, opt)
			equal(t, "counts", countsOf(r), tc.want)
			equal(t, "codes", codesOf(r), tc.codes)
			opt.Merge.RepoTrusted = true
			equal(t, "trust does not change validation", Validate([]Input{in}, opt), r)

			d := doc(t, "repo.yaml", LayerRepo, string(in.Data))
			e := Merge([]Source{{Doc: d}}, MergeOptions{})
			equal(t, "runtime still skips untrusted repository", e.RepoSkipped, true)
			equal(t, "runtime layers", len(e.Layers), 0)
		})
	}
}

// TestValidateNativeTools covers the second condition of POL-W013 (A.9): a literal
// native tool name unknown for the stated client. Globs and dynamic MCP names are
// not enumerated; absence of client retains POL-W012 instead.
func TestValidateNativeTools(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, when string
		warnings   int
	}{
		{"claude unknown", "client: claude-code, native_tool: UnknownTool", 1},
		{"cursor unknown", "client: cursor, native_tool: UnknownTool", 1},
		{"codex unknown", "client: codex, native_tool: UnknownTool", 1},
		{"claude known", "client: claude-code, native_tool: [Bash, WebSearch, Monitor]", 0},
		{"cursor known", "client: cursor, native_tool: [Shell, Read, Delete]", 0},
		{"codex known", "client: codex, native_tool: [Bash, apply_patch, spawn_agent, view_image]", 0},
		{"case sensitive", "client: claude-code, native_tool: bash", 1},
		{"wrong client", "client: cursor, native_tool: Bash", 1},
		{"mixed tools", "client: claude-code, native_tool: [Read, UnknownTool]", 1},
		{"mixed clients", "client: [claude-code, cursor], native_tool: Bash", 1},
		{"both clients unknown", "client: [claude-code, cursor], native_tool: UnknownTool", 2},
		{"claude mcp", "client: claude-code, native_tool: mcp__acme__read", 0},
		{"codex mcp", "client: codex, native_tool: mcp__acme__read", 0},
		{"cursor mcp", "client: cursor, native_tool: 'MCP:read'", 0},
		{"wrong mcp namespace", "client: cursor, native_tool: mcp__acme__read", 1},
		{"glob", "client: claude-code, native_tool: 'Read*'", 0},
		{"dynamic glob", "client: codex, native_tool: 'custom_*'", 0},
		{"no native tool", "client: cursor", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput("rules:\n  - { id: native, when: { " + tc.when + " }, then: blocked, reason: r }\n")}, CheckOptions{})
			equal(t, "counts", countsOf(r), counts{SchemaOK: true, Warnings: tc.warnings, Valid: true})
			positioned(t, r.Diagnostics)

			for _, d := range r.Diagnostics {
				equal(t, "code", d.Code, CodeKindNever)
				if !strings.Contains(d.Message, "native") || strings.Contains(d.Message, "UnknownTool") {
					t.Errorf("diagnostic must name the rule without echoing the tool: %s", d.Message)
				}
			}
		})
	}
}

// TestValidateKindNamesEveryKey: POL-W013 gives one message for each kind that can never match,
// and the message names every key that excludes the kind, not only the first.
func TestValidateKindNamesEveryKey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, when string
		want       []string
	}{
		{"one key", "kind: [net_fetch, shell], program: git", []string{
			"a never matches kind net_fetch: program applies to shell only",
		}},
		{"two keys", "kind: [net_fetch, shell], program: git, path_any_in: workspace", []string{
			"a never matches kind net_fetch: program applies to shell only; path_any_in applies to shell, file_read, file_write only",
		}},
		{"each kind names its own keys", "kind: [file_read, net_fetch, shell], program: git, path_any_in: workspace", []string{
			"a never matches kind file_read: program applies to shell only",
			"a never matches kind net_fetch: program applies to shell only; path_any_in applies to shell, file_read, file_write only",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput("rules:\n  - { id: a, when: { " + tc.when + " }, then: ask, reason: r }\n")}, CheckOptions{})
			equal(t, "counts", countsOf(r), counts{SchemaOK: true, Warnings: len(tc.want), Valid: true})
			positioned(t, r.Diagnostics)

			got := []string{}
			for _, d := range r.Diagnostics {
				equal(t, "code", d.Code, CodeKindNever)
				got = append(got, d.Message)
			}

			equal(t, "messages", got, tc.want)
		})
	}
}

// TestValidateConflict: acceptance criterion 4. Two rules of one layer with the same when and
// different decisions give POL-W016 naming both ids, a warning that does not fail.
func TestValidateConflict(t *testing.T) {
	t.Parallel()

	r := Validate([]Input{orgInput("rules:\n" +
		"  - { id: first, when: { kind: shell, program: git }, then: ask, reason: r }\n" +
		"  - { id: second, when: { kind: shell, program: git }, then: blocked, reason: r }\n")}, CheckOptions{})

	equal(t, "codes", codesOf(r), []string{CodeConflict})
	equal(t, "counts", countsOf(r), counts{SchemaOK: true, Warnings: 1, Valid: true})

	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool {
		return d.Code == CodeConflict && strings.Contains(d.Message, "first") && strings.Contains(d.Message, "second")
	}) {
		t.Errorf("no POL-W016 names both rules: %v", r.Diagnostics)
	}
}

// TestValidateUnattendedObserve: acceptance criterion 5 (guard-runtime §9.1). An unattended
// section with a rule whose effective mode is observe is warned about, even when another
// unattended rule enforces. §9.1 names mode: enforce on the unattended rules as the remedy,
// so an observe document is not warned about only when every unattended rule enforces.
func TestValidateUnattendedObserve(t *testing.T) {
	t.Parallel()

	const section = "unattended:\n  rules:\n" +
		"    - { id: u, when: { kind: shell, class: publish }, then: blocked, reason: r%s }\n" +
		"    - { id: v, when: { kind: shell, class: outbound }, then: blocked, reason: r%s }\n"

	for _, tc := range []struct {
		name, mode, u, v string
		want             []string
	}{
		{"mode absent", "", "", "", []string{CodeObserveUnattended}},
		{"mode observe", "mode: observe\n", "", "", []string{CodeObserveUnattended}},
		{"mode enforce", "mode: enforce\n", "", "", []string{}},
		{"every rule enforce", "mode: observe\n", ", mode: enforce", ", mode: enforce", []string{}},
		{"one rule of two enforce", "mode: observe\n", ", mode: enforce", "", []string{CodeObserveUnattended}},
		{"one rule observe under enforce", "mode: enforce\n", "", ", mode: observe", []string{CodeObserveUnattended}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := strings.Replace(strings.Replace(section, "%s", tc.u, 1), "%s", tc.v, 1)
			r := Validate([]Input{orgInput(tc.mode + body)}, CheckOptions{})
			equal(t, "codes", codesOf(r), tc.want)
			equal(t, "exit code", r.ExitCode, 0)
		})
	}
}

// TestValidateStages: the stages run in the order schema, semantic, lint, tests; a schema
// error stops after the schema; a semantic error does not stop lint and tests.
func TestValidateStages(t *testing.T) {
	t.Parallel()

	all := []string{StageSchema, StageSemantic, StageLint, StageTests}

	for _, tc := range []struct {
		name  string
		in    []Input
		want  []string
		codes []string
	}{
		{"clean", []Input{orgInput("")}, all, []string{}},
		{"not parsable", []Input{orgInput("rules: [\n")}, []string{StageSchema}, []string{CodeParse}},
		{
			"one of two not parsable",
			[]Input{orgInput(""), {Data: []byte("version: 7\nname: t\n"), File: "user.yaml", Layer: LayerUser}},
			[]string{StageSchema},
			[]string{CodeVersion},
		},
		{
			"semantic error",
			[]Input{orgInput("rules:\n" +
				"  - { id: a, when: { kind: shell, command_regex: \"(?=x)\" }, then: blocked, reason: r }\n" +
				"tests:\n  - { action: { shell: \"ls\" }, expect: blocked }\n")},
			all,
			[]string{CodeRegex, CodeRegexMatcher, CodeTest},
		},
		{
			// The failed test comes first in the file, the lint warning next, the semantic error
			// last: only the order of the stages puts them as error, warning, failed test.
			"messages in stage order",
			[]Input{orgInput("tests:\n  - { action: { shell: \"ls\" }, expect: blocked }\n" +
				"rules:\n  - { id: a, when: { native_tool: Bash }, then: ask, reason: r }\n" +
				"  - { id: b, when: { kind: shell, program: ls }, then: ask, reason: r }\n" +
				"  - { id: b, when: { kind: file_read }, then: ask, reason: r }\n")},
			all,
			[]string{CodeDuplicateID, CodeNativeTool, CodeTest},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate(tc.in, CheckOptions{})
			equal(t, "stages", r.Stages, tc.want)
			equal(t, "codes", codesOf(r), tc.codes)
		})
	}
}

// TestValidateExitMapping: errors and failed tests give exit code 1; warnings and infos do not
// fail; no document at all is not valid.
func TestValidateExitMapping(t *testing.T) {
	t.Parallel()

	builtin := doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile)))

	for _, tc := range []struct {
		name string
		in   []Input
		want counts
	}{
		{"no document", nil, counts{ExitCode: 1}},
		{"clean", []Input{orgInput("")}, counts{SchemaOK: true, Valid: true}},
		{
			"warning",
			[]Input{orgInput("rules:\n  - { id: a, when: { native_tool: Bash }, then: ask, reason: r }\n")},
			counts{SchemaOK: true, Warnings: 1, Valid: true},
		},
		{
			"info",
			[]Input{orgInput("rules:\n  - { id: a, when: { kind: shell, program: ls }, then: { auto: { skip_native_prompt: true } }, reason: r }\n")},
			counts{SchemaOK: true, Infos: 1, Valid: true},
		},
		{"schema error", []Input{orgInput("colour: red\n")}, counts{Errors: 1, ExitCode: 1}},
		{
			"semantic error",
			[]Input{orgInput("rules:\n  - { id: a, when: { kind: shell }, then: ask, reason: r }\n  - { id: a, when: { kind: file_read }, then: ask, reason: r }\n")},
			counts{SchemaOK: true, Errors: 1, ExitCode: 1},
		},
		{
			"test passed",
			[]Input{orgInput("tests:\n  - { action: { shell: \"git status\" }, expect: auto }\n")},
			counts{SchemaOK: true, TestsPassed: 1, Valid: true},
		},
		{
			"test failed",
			[]Input{orgInput("tests:\n  - { action: { shell: \"git status\" }, expect: blocked }\n")},
			counts{SchemaOK: true, TestsFailed: 1, ExitCode: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate(tc.in, CheckOptions{Builtin: builtin})
			equal(t, "counts", countsOf(r), tc.want)
		})
	}
}

// TestValidateBase: the embedded tests of a lower layer run on top of the documents of the
// higher layers (A.8, --base), and a higher layer's tests do not see a lower layer.
func TestValidateBase(t *testing.T) {
	t.Parallel()

	r := Validate([]Input{
		orgInput("rules:\n  - { id: git, when: { kind: shell, program: git }, then: blocked, reason: r }\n" +
			"tests:\n  - { action: { shell: \"git status\" }, expect: blocked }\n"),
		{Data: []byte(head + "tests:\n  - { action: { shell: \"git status\" }, expect: blocked }\n"), File: "user.yaml", Layer: LayerUser},
	}, CheckOptions{Builtin: builtinOptions(t).Builtin})

	equal(t, "counts", countsOf(r), counts{SchemaOK: true, TestsPassed: 2, Valid: true})

	// A lower layer blocks an action that the higher layer's test expects to allow: the
	// organisation's test passes only without the user rule.
	r = Validate([]Input{
		orgInput("tests:\n  - { action: { shell: \"git status\" }, expect: auto }\n"),
		{
			Data: []byte(head + "rules:\n  - { id: git, when: { kind: shell, program: git }, then: blocked, reason: r }\n" +
				"tests:\n  - { action: { shell: \"git status\" }, expect: blocked }\n"),
			File: "user.yaml", Layer: LayerUser,
		},
	}, CheckOptions{Builtin: builtinOptions(t).Builtin})

	equal(t, "counts with a stricter lower layer", countsOf(r), counts{SchemaOK: true, TestsPassed: 2, Valid: true})
}

// TestValidateUntrustedRepository: trust decides whether a repository document takes part in
// decisions, not whether it is checked. Without RepoTrusted its errors, warnings and failed
// tests are reported all the same, instead of a valid result over nothing.
func TestValidateUntrustedRepository(t *testing.T) {
	t.Parallel()

	in := []Input{{
		Data: []byte(head + "rules:\n  - { id: a, when: { kind: shell, command_regex: \"(?=x)\" }, then: blocked, reason: r }\n" +
			"tests:\n  - { action: { shell: \"ls\" }, expect: blocked }\n"),
		File: "repo.yaml", Layer: LayerRepo,
	}}

	r := Validate(in, CheckOptions{})

	equal(t, "counts", countsOf(r), counts{SchemaOK: true, Errors: 1, Warnings: 1, TestsFailed: 1, ExitCode: 1})
	equal(t, "codes", codesOf(r), []string{CodeRegex, CodeRegexMatcher, CodeTest})
	equal(t, "trusted", Validate(in, CheckOptions{Merge: MergeOptions{RepoTrusted: true}}), r)
}

// TestValidateUnknownLayerAmongDocuments: Parse refuses a document of no known layer without a
// diagnostic of its own; next to a valid document the result still shows and counts one error,
// at the refused file.
func TestValidateUnknownLayerAmongDocuments(t *testing.T) {
	t.Parallel()

	r := Validate([]Input{orgInput(""), {Data: []byte(head), File: "lost.yaml", Layer: "galaxy"}}, CheckOptions{})

	equal(t, "counts", countsOf(r), counts{Errors: 1, ExitCode: 1})
	equal(t, "stages", r.Stages, []string{StageSchema})
	equal(t, "diagnostics", r.Diagnostics, []Diagnostic{
		{File: "lost.yaml", Line: 1, Column: 1, Code: CodeParse, Message: "cannot parse: unknown policy layer"},
	})
}

// TestValidateDeterministic: the result does not depend on the order of the inputs.
func TestValidateDeterministic(t *testing.T) {
	t.Parallel()

	in := []Input{
		orgInput("rules:\n  - { id: a, when: { native_tool: Bash }, then: ask, reason: r }\n"),
		{Data: []byte(head + "rules:\n  - { id: b, when: { kind: shell, command_regex: x }, then: ask, reason: r }\n"), File: "user.yaml", Layer: LayerUser},
	}

	first := Validate(in, CheckOptions{})
	second := Validate([]Input{in[1], in[0]}, CheckOptions{})
	equal(t, "result", second, first)

	if len(first.Diagnostics) != 2 {
		t.Errorf("want two warnings, got %v", first.Diagnostics)
	}
}

// TestLintStructural: POL-W015 and POL-W016 compare matcher sets by list inclusion only, and
// say nothing where inclusion cannot be shown (sound, not complete).
func TestLintStructural(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, rules string
		want        []string
	}{
		{"list inclusion shadows", "" +
			"  - { id: a, when: { kind: shell, program: [git, hg] }, then: blocked, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: git }, then: ask, reason: r }\n", []string{CodeShadowed}},
		{"a wider list does not shadow", "" +
			"  - { id: a, when: { kind: shell, program: git }, then: blocked, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: [git, hg] }, then: ask, reason: r }\n", []string{}},
		{"globs are not compared", "" +
			"  - { id: a, when: { kind: shell, program: \"g*\" }, then: blocked, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: git }, then: ask, reason: r }\n", []string{}},
		{"less strict does not shadow", "" +
			"  - { id: a, when: { kind: shell }, then: ask, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: git }, then: blocked, reason: r }\n", []string{}},
		{"same decision, same when", "" +
			"  - { id: a, when: { kind: shell, program: git }, then: ask, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: git }, then: ask, reason: r }\n", []string{CodeShadowed}},
		{"list order does not matter", "" +
			"  - { id: a, when: { kind: shell, program: [git, hg] }, then: ask, reason: r }\n" +
			"  - { id: b, when: { kind: shell, program: [hg, git] }, then: blocked, reason: r }\n", []string{CodeConflict}},
		{
			"equal ask with other options does not shadow", "" +
				"  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads, timeout: 10m } }, reason: r }\n" +
				"  - { id: b, when: { kind: shell, program: git }, then: { ask: { approvers: leads, timeout: 60m } }, reason: r }\n",
			[]string{CodeNotEnrolled, CodeNotEnrolled},
		},
		{
			"same when, equal ask with other options", "" +
				"  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads, hold: 10s } }, reason: r }\n" +
				"  - { id: b, when: { kind: shell }, then: { ask: { approvers: leads, hold: 20s } }, reason: r }\n",
			[]string{CodeNotEnrolled, CodeNotEnrolled},
		},
		{
			"equal ask with the same options shadows", "" +
				"  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads, timeout: 10m } }, reason: r }\n" +
				"  - { id: b, when: { kind: shell, program: git }, then: { ask: { approvers: leads, timeout: 10m } }, reason: r }\n",
			[]string{CodeNotEnrolled, CodeShadowed, CodeNotEnrolled},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput("rules:\n" + tc.rules)}, CheckOptions{})
			equal(t, "codes", codesOf(r), tc.want)
		})
	}
}

// TestLintHigherLayerShadows: a rule of a higher layer shadows a rule of a lower layer; a rule
// that relaxes is not reported, and neither is a rule shadowed only by one that is relaxed.
func TestLintHigherLayerShadows(t *testing.T) {
	t.Parallel()

	const orgRules = "rules:\n  - { id: git, when: { kind: shell, program: git }, then: blocked, reason: r, relaxable_by: [user] }\n"

	for _, tc := range []struct {
		name, user string
		want       []string
	}{
		{
			"shadowed", "rules:\n  - { id: mine, when: { kind: shell, program: git, branch: [main] }, then: ask, reason: r }\n",
			[]string{CodeShadowed},
		},
		{
			"relaxing rule", "rules:\n  - { id: mine, relaxes: git, when: { kind: shell, program: git }, then: ask, reason: r }\n",
			[]string{},
		},
		{
			"relaxed rule cannot shadow another rule", "rules:\n" +
				"  - { id: relax, relaxes: git, when: { kind: shell, program: git }, then: auto, reason: r }\n" +
				"  - { id: mine, when: { kind: shell, program: git, branch: [main] }, then: ask, reason: r }\n",
			[]string{},
		},
		{
			// The matcher of git covers that of other, but git does not decide where mine relaxes it.
			"shadowed only by a relaxed rule", "rules:\n" +
				"  - { id: mine, relaxes: git, when: { kind: shell, program: git, branch: [main] }, then: ask, reason: r }\n" +
				"  - { id: other, when: { kind: shell, program: git }, then: ask, reason: r }\n",
			[]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := Validate([]Input{orgInput(orgRules), {Data: []byte(head + tc.user), File: "user.yaml", Layer: LayerUser}}, CheckOptions{})
			equal(t, "codes", codesOf(r), tc.want)

			if slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.File != "user.yaml" }) {
				t.Errorf("a message outside the user document: %v", r.Diagnostics)
			}
		})
	}
}

// TestLintAppliesToDoesNotShadow: a rule of a team overlay limited by applies_to does not
// decide everywhere, so it shadows no rule of another document. Outside a team overlay Merge
// drops applies_to (POL-E020), so there the rule applies everywhere and does shadow.
func TestLintAppliesToDoesNotShadow(t *testing.T) {
	t.Parallel()

	const rule = "rules:\n  - { id: git, when: { kind: shell, program: git }, then: blocked, reason: r }\n"

	user := Input{Data: []byte(head + "rules:\n  - { id: mine, when: { kind: shell, program: git }, then: ask, reason: r }\n"), File: "user.yaml", Layer: LayerUser}
	team := Input{Data: []byte(head + "applies_to: { repos: [\"example.com/acme/*\"] }\n" + rule), File: "team.yaml", Layer: LayerTeam, Team: "web"}

	equal(t, "team overlay", codesOf(Validate([]Input{orgInput(""), team, user}, CheckOptions{})), []string{})
	equal(t, "org layer", codesOf(Validate([]Input{orgInput("applies_to: { repos: [\"example.com/acme/*\"] }\n" + rule), user}, CheckOptions{})),
		[]string{CodeLayerKey, CodeShadowed})
}

// TestLintExpiredFreezeUnreachable: a rule that matches only inside a freeze that ended before
// the validation date can never match (POL-W014); without the date nothing is said.
func TestLintExpiredFreezeUnreachable(t *testing.T) {
	t.Parallel()

	body := "time:\n  freezes:\n    - { name: f, from: \"2026-01-01T00:00\", to: \"2026-01-10T00:00\" }\n" +
		"rules:\n  - { id: a, when: { kind: shell, time: { in_freeze: f } }, then: blocked, reason: r }\n"

	equal(t, "with date", codesOf(Validate([]Input{orgInput(body)}, CheckOptions{Checks: ValidateOptions{Today: "2026-11-24"}})),
		[]string{CodeExpired, CodeUnreachable})
	equal(t, "without date", codesOf(Validate([]Input{orgInput(body)}, CheckOptions{})), []string{})
}

// TestLintUnmatchedNotes: a compile note that names no rule of the validated documents (an
// unknown id or qualifier, no id at all) is reported with its full id at the start of the highest
// document; a note that names a rule is reported once, at the rule. Only the notes for built-in
// rules and defaults, which the compile report lists, are left out.
func TestLintUnmatchedNotes(t *testing.T) {
	t.Parallel()

	org := orgInput("rules:\n  - { id: a, when: { kind: shell, program: git }, then: ask, reason: r }\n")
	team := Input{
		Data: []byte(head + "rules:\n  - { id: b, when: { kind: shell, program: hg }, then: ask, reason: r }\n"),
		File: "team.yaml", Layer: LayerTeam, Team: "web",
	}
	start := func(message string) Diagnostic {
		return Diagnostic{File: "org.yaml", Line: 1, Column: 1, Code: CodeCompileNote, Message: message}
	}

	for _, tc := range []struct {
		name, id string
		want     Diagnostic
	}{
		{"id that only starts like a built-in", "builtins/x", start("builtins/x: codex: not enforceable")},
		{"built-in without a slash", "builtin", start("builtin: codex: not enforceable")},
		{"unknown rule of a known layer", "org/gone", start("org/gone: codex: not enforceable")},
		{"rule of another layer", "org/b", start("org/b: codex: not enforceable")},
		{"unknown team", "team:api/b", start("team:api/b: codex: not enforceable")},
		{"team without its name", "team/b", start("team/b: codex: not enforceable")},
		{"no qualifier", "a", start("a: codex: not enforceable")},
		{"no id", "", start("(no rule): codex: not enforceable")},
		{"unprintable id", "org/x\ny", start("org/x?y: codex: not enforceable")},
		{"matched team rule", "team:web/b", Diagnostic{
			File: "team.yaml", Line: 4, Column: 7, Code: CodeCompileNote, Message: "b: codex: not enforceable",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opt := CheckOptions{Notes: []CompileNote{{RuleID: tc.id, Client: "codex", Note: "not enforceable"}}}
			r := Validate([]Input{team, org}, opt)
			equal(t, "diagnostics", r.Diagnostics, []Diagnostic{tc.want})
			equal(t, "counts", countsOf(r), counts{SchemaOK: true, Infos: 1, Valid: true})
		})
	}

	for _, id := range []string{"builtin/guard-state", "default/net_fetch"} {
		r := Validate([]Input{team, org}, CheckOptions{Notes: []CompileNote{{RuleID: id, Client: "codex", Note: "n"}}})
		equal(t, id, r.Diagnostics, []Diagnostic(nil))
	}
}

// TestLintNoteWithoutDocument: Lint keeps a compile note even when there is no document to
// report it at.
func TestLintNoteWithoutDocument(t *testing.T) {
	t.Parallel()

	got := Lint(&Effective{}, CheckOptions{Notes: []CompileNote{{RuleID: "org/a", Client: "codex", Note: "n"}}})
	equal(t, "diagnostics", got, []Diagnostic{{Line: 1, Column: 1, Code: CodeCompileNote, Message: "org/a: codex: n"}})
}

// TestCountDiagnosticsUnknownCode: only a warning or info code of A.9 is counted as one; a code
// of any other shape counts as an error, so that it cannot leave a policy valid.
func TestCountDiagnosticsUnknownCode(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		code string
		want [3]int
	}{
		{CodeSchema, [3]int{1, 0, 0}},
		{CodeRegexMatcher, [3]int{0, 1, 0}},
		{CodeAllInside, [3]int{0, 1, 0}},
		{CodeNativeTool, [3]int{0, 1, 0}},
		{CodeKindNever, [3]int{0, 1, 0}},
		{CodeUnreachable, [3]int{0, 1, 0}},
		{CodeShadowed, [3]int{0, 1, 0}},
		{CodeConflict, [3]int{0, 1, 0}},
		{CodeRouteTie, [3]int{0, 1, 0}},
		{CodeTopOnly, [3]int{0, 1, 0}},
		{CodeExpired, [3]int{0, 1, 0}},
		{CodeNotEnrolled, [3]int{0, 1, 0}},
		{CodeObserveUnattended, [3]int{0, 1, 0}},
		{CodeDuplicateTitle, [3]int{0, 1, 0}},
		{CodeApproversCLI, [3]int{0, 1, 0}},
		{CodeSkipPrompt, [3]int{0, 0, 1}},
		{CodeCompileNote, [3]int{0, 0, 1}},
		{CodeTest, [3]int{0, 0, 0}},
		{"", [3]int{1, 0, 0}},
		{"POL-", [3]int{1, 0, 0}},
		{"POL-X001", [3]int{1, 0, 0}},
		{"POL-W", [3]int{1, 0, 0}},
		{"POL-I", [3]int{1, 0, 0}},
		{"POL-W010-extra", [3]int{1, 0, 0}},
		{"POL-I002-extra", [3]int{1, 0, 0}},
		{"POL-W999", [3]int{1, 0, 0}},
		{"POL-I999", [3]int{1, 0, 0}},
		{"POL-w010", [3]int{1, 0, 0}},
		{"POLICY-W010", [3]int{1, 0, 0}},
		{"ABC-W010", [3]int{1, 0, 0}},
		{"E010", [3]int{1, 0, 0}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()

			errs, warns, infos := countDiagnostics([]Diagnostic{{Code: tc.code}})
			equal(t, "errors, warnings, infos", [3]int{errs, warns, infos}, tc.want)
		})
	}
}
