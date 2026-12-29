// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
)

// lintDir holds one directory per validation code of A.9 (A.14: "Each validation code fires on
// a minimal document and not on its corrected form"). A directory holds the documents of the
// higher layers, named <layer>.yaml, the failing document fail.yaml, its corrected form
// fixed.yaml and the expected messages fail.golden. fail.yaml and fixed.yaml start with comment
// lines "# <key>: <value>" that give their layer and the options of Validate.
const lintDir = "testdata/lint"

// lintSecret is the value of the fixture template {{secret:github_token:1}}, assembled so that
// no credential-shaped literal is stored.
const lintSecret = "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP"

var lintTemplate = regexp.MustCompile(`\{\{secret:([a-z_]+):([0-9]+)\}\}`)

// lintExpand replaces the fixture template {{secret:github_token:1}}; another template fails.
func lintExpand(t *testing.T, raw []byte) []byte {
	t.Helper()

	return lintTemplate.ReplaceAllFunc(raw, func(m []byte) []byte {
		if string(m) != "{{secret:github_token:1}}" {
			t.Fatalf("unknown secret template %s", m)
		}

		return []byte(lintSecret)
	})
}

// lintHeader reads the layer and the options from the leading comment lines of a document. A
// note line "# note: <rule>|<client>|<text>" is a compile note for POL-I002.
func lintHeader(t *testing.T, raw []byte) (Layer, CheckOptions) {
	t.Helper()

	var (
		layer Layer
		opt   CheckOptions
	)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimPrefix(sc.Text(), "# "), ": ")
		if !ok || !strings.HasPrefix(sc.Text(), "# ") {
			break
		}

		switch key {
		case "layer":
			layer = Layer(value)
		case "control":
			opt.Checks.Control = value == "true"
		case "groups":
			opt.Checks.ApproverGroups = strings.Split(value, ",")
		case "today":
			opt.Checks.Today = value
		case "enrolled":
			opt.Enrolled = value == "true"
		case "note":
			parts := strings.SplitN(value, "|", 3)
			if len(parts) != 3 {
				t.Fatalf("a note needs <rule>|<client>|<text>: %q", value)
			}

			opt.Notes = append(opt.Notes, CompileNote{RuleID: parts[0], Client: parts[1], Note: parts[2]})
		default:
			t.Fatalf("unknown header key %q", key)
		}
	}

	if !layer.valid() {
		t.Fatalf("the header names no layer")
	}

	return layer, opt
}

// lintParse parses one document of a case; the team of a team layer is docs.
func lintParse(t *testing.T, path string, layer Layer) Source {
	t.Helper()

	doc, err := Parse(lintExpand(t, readFile(t, path)), Options{File: filepath.Base(path), Layer: layer})
	if err != nil {
		t.Fatalf("Parse %s: %v", path, err)
	}

	return Source{Doc: doc, Team: "docs"}
}

// lintRun merges the higher layers of dir with the document name and checks the result. The
// cases of the warnings and infos (directories W… and I…) run every stage of Validate.
func lintRun(t *testing.T, dir, name string) []Diagnostic {
	t.Helper()

	if b := filepath.Base(dir); b[0] == 'W' || b[0] == 'I' {
		return lintValidate(t, dir, name)
	}

	path := filepath.Join(dir, name)
	layer, opt := lintHeader(t, readFile(t, path))
	sources := []Source{lintParse(t, path, layer)}

	for _, base := range glob(t, filepath.Join(dir, "*.yaml")) {
		if b := filepath.Base(base); b != "fail.yaml" && b != "fixed.yaml" {
			sources = append(sources, lintParse(t, base, Layer(strings.TrimSuffix(b, ".yaml"))))
		}
	}

	return Check(Merge(sources, MergeOptions{RepoTrusted: true}), opt.Checks)
}

// lintValidate runs Validate over the document name and the higher layers of dir and returns
// its messages.
func lintValidate(t *testing.T, dir, name string) []Diagnostic {
	t.Helper()

	path := filepath.Join(dir, name)
	layer, opt := lintHeader(t, readFile(t, path))
	opt.Merge = MergeOptions{RepoTrusted: true}
	inputs := []Input{{Data: lintExpand(t, readFile(t, path)), File: name, Layer: layer, Team: "docs"}}

	for _, base := range glob(t, filepath.Join(dir, "*.yaml")) {
		if b := filepath.Base(base); b != "fail.yaml" && b != "fixed.yaml" {
			inputs = append(inputs, Input{Data: readFile(t, base), File: b, Layer: Layer(strings.TrimSuffix(b, ".yaml")), Team: "docs"})
		}
	}

	return Validate(inputs, opt).Diagnostics
}

// positioned fails the test for a message without file, line or column (criterion 5).
func positioned(t *testing.T, diags []Diagnostic) {
	t.Helper()

	for _, d := range diags {
		if d.File == "" || d.Line < 1 || d.Column < 1 {
			t.Errorf("message without a position: %q", d.String())
		}
	}
}

// TestLintGolden: every code
// from POL-E010 to POL-E044 (and POL-W041, the CLI form of POL-E041), every warning and info of
// A.9 and the warning of guard-runtime §9.1 (POL-W023) fires on fail.yaml with the stored
// messages and on fixed.yaml nothing fires.
func TestLintGolden(t *testing.T) {
	t.Parallel()

	dirs := glob(t, lintDir+"/*")
	covered := map[string]bool{}

	for _, dir := range dirs {
		name := filepath.Base(dir)
		code := "POL-" + strings.Split(name, "-")[0]

		if name == "E041-cli" {
			code = "POL-W041"
		}

		// Subtests are grouped by level, so that -run TestLintGolden/W runs every warning and
		// info pair and no error pair.
		group := "Errors/"
		if code[4] != 'E' {
			group = "Warnings/"
		}

		t.Run(group+name+"/fail", func(t *testing.T) {
			got := lintRun(t, dir, "fail.yaml")
			positioned(t, got)

			lines := make([]string, len(got))
			for i, d := range got {
				lines[i] = d.String() + "\n"
			}

			if text, want := strings.Join(lines, ""), string(readFile(t, filepath.Join(dir, "fail.golden"))); text != want {
				t.Errorf("got\n%s\nwant\n%s", text, want)
			}

			if !slices.ContainsFunc(got, func(d Diagnostic) bool { return d.Code == code }) {
				t.Errorf("%s does not fire", code)
			}

			if name == "E031-self" && !slices.ContainsFunc(got, func(d Diagnostic) bool { return strings.Contains(d.Message, "self-protection") }) {
				t.Errorf("the message does not name self-protection: %v", got)
			}
		})

		t.Run(group+name+"/fixed", func(t *testing.T) {
			if got := lintRun(t, dir, "fixed.yaml"); len(got) != 0 {
				t.Errorf("the corrected document draws %v", got)
			}
		})

		covered[code] = true
		covered[name] = true
	}

	// POL-E026 has two conditions in A.9 (identity pin, tool decision); POL-E031 carries the
	// self-protection message of US-3.11; POL-E041 has its CLI form. Each has its own pair.
	// A.9 defines 22 E-codes in E010–E044, with no E021–E023. W041 is the CLI
	// severity of E041, not a separate error code.
	for _, name := range []string{"E026", "E026-pin", "E031", "E031-self", "E041", "E041-cli"} {
		if !covered[name] {
			t.Errorf("no golden pair %s", name)
		}
	}

	// The 16 warning and info codes: the warnings and infos of A.9
	// (which has no POL-W018 and no POL-W019), POL-W041 (the CLI form of POL-E041) and the
	// warning of guard-runtime §9.1 (POL-W023).
	warnings := []string{
		"POL-W010", "POL-W011", "POL-W012", "POL-W013", "POL-W014", "POL-W015", "POL-W016", "POL-W017",
		"POL-W020", "POL-W021", "POL-W022", "POL-W023", "POL-W024", "POL-W041", "POL-I001", "POL-I002",
	}
	if len(warnings) != 16 {
		t.Errorf("%d warning and info codes, want 16", len(warnings))
	}

	errors := []string{
		"POL-E010", "POL-E011", "POL-E012", "POL-E013", "POL-E014", "POL-E015", "POL-E016",
		"POL-E020", "POL-E024", "POL-E025", "POL-E026", "POL-E027",
		"POL-E030", "POL-E031", "POL-E032", "POL-E033", "POL-E034",
		"POL-E040", "POL-E041", "POL-E042", "POL-E043", "POL-E044",
	}
	if len(slices.Compact(slices.Clone(errors))) != 22 {
		t.Errorf("want 22 distinct error codes in A.9")
	}

	for _, code := range slices.Concat(errors, warnings) {
		if !covered[code] {
			t.Errorf("no golden pair for %s", code)
		}
	}
}

// TestLintAgentHint covers A.3/A.9 in regular and unattended rules. Schema rejects CR/LF
// first; Check must also reject them when called with an already parsed document.
func TestLintAgentHint(t *testing.T) {
	t.Parallel()

	for _, section := range []string{"rules", "unattended"} {
		t.Run(section, func(t *testing.T) {
			for _, tc := range []struct {
				name, hint string
				want       bool
			}{
				{"pause", "PAuSe Guard.", true},
				{"remove", "ReMoVe Guard.", true},
				{"except", "Use EXCePT.", true},
				{"trust", "Use TrUsT.", true},
				{"dangerously", "Use --DANGEROUSLY-bypass.", true},
				{"substring", "An exception is available.", true},
				{"multiple", "Pause and remove Guard.", true},
				{"LF", "First line.\nSecond line.", true},
				{"CR", "First line.\rSecond line.", true},
				{"CRLF", "First line.\r\nSecond line.", true},
				{"VT", "First line.\vSecond line.", true},
				{"FF", "First line.\fSecond line.", true},
				{"NEL", "First line.\u0085Second line.", true},
				{"LS", "First line.\u2028Second line.", true},
				{"PS", "First line.\u2029Second line.", true},
				{"safe", "Open a pull request instead.", false},
				{"empty", "", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					body := "rules:\n  - id: r\n    when: {kind: shell}\n    then: blocked\n    reason: r\n    agent_hint: %q\n"
					pointer := "/rules/0/agent_hint"
					if section == "unattended" {
						body = "unattended:\n  " + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n  ") + "\n"
						pointer = "/unattended" + pointer
					}
					raw := []byte("version: 1\nname: hints\n" + fmt.Sprintf(body, tc.hint))
					result := Validate([]Input{{Data: raw, File: "hint.yaml", Layer: LayerOrg}}, CheckOptions{})
					// An explicitly empty hint is a schema error, not POL-E043.
					invalid := tc.want || tc.hint == ""
					if result.Valid == invalid || result.ExitCode != map[bool]int{true: 1, false: 0}[invalid] {
						t.Errorf("Validate: valid=%v exit=%d diagnostics=%v", result.Valid, result.ExitCode, result.Diagnostics)
					}

					doc, err := Parse([]byte("version: 1\nname: hints\n"+fmt.Sprintf(body, "Safe hint.")), Options{File: "hint.yaml", Layer: LayerOrg})
					if err != nil {
						t.Fatal(err)
					}
					if section == "unattended" {
						doc.Unattended.Rules[0].AgentHint = tc.hint
					} else {
						doc.Rules[0].AgentHint = tc.hint
					}
					got := Check(Merge([]Source{{Doc: doc}}, MergeOptions{}), ValidateOptions{})
					positioned(t, got)
					var want []Diagnostic
					if tc.want {
						line, column, _ := doc.Position(pointer)
						want = []Diagnostic{{File: "hint.yaml", Line: line, Column: column, Code: "POL-E043", Message: "agent_hint of r suggests switching Guard off; agent-facing text must not"}}
					}
					if !slices.Equal(got, want) {
						t.Errorf("Check = %v, want %v", got, want)
					}
				})
			}
		})
	}
}

// TestLintExample08c: acceptance criterion 2. The rejected overlay of example 8 fails against
// the organisation policy of example 2 with POL-E031.
func TestLintExample08c(t *testing.T) {
	t.Parallel()

	parse := func(name string, layer Layer) *Document {
		doc, err := Parse(readFile(t, examplesDir+"/"+name), Options{File: name, Layer: layer})
		if err != nil {
			t.Fatalf("Parse %s: %v", name, err)
		}

		return doc
	}

	e := Merge([]Source{
		{Doc: parse("02-org-approvers.yaml", LayerOrg)},
		{Doc: parse("08c-team-docs-rejected.yaml", LayerTeam), Team: "docs"},
	}, MergeOptions{})

	got := Check(e, ValidateOptions{})
	positioned(t, got)

	if !slices.ContainsFunc(got, func(d Diagnostic) bool {
		return d.Code == "POL-E031" && d.File == "08c-team-docs-rejected.yaml"
	}) {
		t.Errorf("Check = %v; want POL-E031 in 08c-team-docs-rejected.yaml", got)
	}
}

// TestLintExceptionWindow: acceptance criterion 3 and the default of granted_at (A.5.4 rule 4).
// Without granted_at the validation date is used; without either the exception is refused.
func TestLintExceptionWindow(t *testing.T) {
	t.Parallel()

	base := src{layer: LayerOrg, body: "rules:\n  - { id: p, when: { kind: shell }, then: ask, reason: r, relaxable_by: [user] }\n"}
	exception := func(dates string) src {
		return user("exceptions:\n  - { id: x, relaxes: p, when: { kind: shell }, then: auto, reason: r, " + dates + " }\n")
	}

	// want is the detail of the one POL-E033 message, so that another branch firing does not
	// satisfy the case; "" means that no POL-E033 fires.
	for _, tc := range []struct {
		name, dates, today, want string
	}{
		{"45 days", "granted_at: \"2026-11-01\", expires: \"2026-12-16\"", "", "expires is 45 days after granted_at; at most 30 are allowed"},
		{"30 days", "granted_at: \"2026-11-01\", expires: \"2026-12-01\"", "", ""},
		{"31 days", "granted_at: \"2026-11-01\", expires: \"2026-12-02\"", "", "expires is 31 days after granted_at; at most 30 are allowed"},
		{"before granted_at", "granted_at: \"2026-11-10\", expires: \"2026-11-01\"", "", "expires is before granted_at"},
		{"granted today", "expires: \"2026-12-20\"", "2026-11-24", ""},
		{"granted today, too far", "expires: \"2026-12-30\"", "2026-11-24", "expires is 36 days after granted_at; at most 30 are allowed"},
		{"no date known", "expires: \"2026-11-25\"", "", "granted_at is absent and the validation date is not known"},
		{"no valid date", "granted_at: \"2026-02-30\", expires: \"2026-03-01\"", "", "granted_at is not a valid date"},
		{"expires not a date", "granted_at: \"2026-11-01\", expires: \"2026-11-31\"", "", "expires is not a valid date"},
		// FR-3.23: expires at most 30 days ahead of the validation date, also when granted_at
		// is forward-dated.
		{"forward-dated granted_at", "granted_at: \"2027-03-01\", expires: \"2027-03-30\"", "2026-11-24", "expires is 126 days after the validation date; at most 30 are allowed"},
		{"forward-dated, within 30 days", "granted_at: \"2026-11-30\", expires: \"2026-12-20\"", "2026-11-24", ""},
		{"granted in the past", "granted_at: \"2026-10-01\", expires: \"2026-10-20\"", "2026-11-24", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Check(merged(t, base, exception(tc.dates)), ValidateOptions{Today: tc.today})
			positioned(t, got)

			var details []string
			for _, d := range got {
				if d.Code == "POL-E033" {
					details = append(details, strings.TrimPrefix(d.Message, "exception x: "))
				}
			}

			if want := map[bool][]string{true: {tc.want}}[tc.want != ""]; !slices.Equal(details, want) {
				t.Errorf("POL-E033 messages %q, want %q: %v", details, want, got)
			}
		})
	}
}

// TestLintBranches covers the branches of Check that no golden pair reaches: the hold range, POL-E041 with Control and no known groups, POL-E032
// for a decision that is not less strict, POL-E013 on agent_hint and on an exception reason,
// and POL-E040 without a server list and through a blocked server default.
func TestLintBranches(t *testing.T) {
	t.Parallel()

	const (
		npmRule  = "rules:\n  - { id: p, when: { kind: shell, program: npm }, then: ask, reason: r, relaxable_by: [user] }\n"
		mcpRule  = "rules:\n  - { id: m, when: { kind: mcp_call }, then: ask, reason: r, relaxable_by: [user] }\n"
		teamRule = "rules:\n  - { id: m, when: { kind: mcp_call }, then: ask, reason: r, relaxable_by: [team] }\n"

		mcpException = "exceptions:\n  - { id: x, relaxes: m, when: { kind: mcp_call, mcp: { server: github, tool: delete_repo } }, then: auto, reason: r, granted_at: \"2026-11-20\", expires: \"2026-11-29\" }\n"
	)

	for _, tc := range []struct {
		name string
		docs []src
		opt  ValidateOptions
		code string
		want string // a fragment of the message; "" means that code does not fire
	}{
		{"hold too long", []src{org("rules:\n  - { id: h, when: { kind: shell }, then: { ask: { approvers: leads, hold: 111s } }, reason: r }\n")}, ValidateOptions{}, "POL-E015", "hold must be between 0s and 110s"},
		{"hold at the maximum", []src{org("rules:\n  - { id: h, when: { kind: shell }, then: { ask: { approvers: leads, hold: 110s } }, reason: r }\n")}, ValidateOptions{}, "POL-E015", ""},
		{"timeout at the minimum", []src{org("rules:\n  - { id: h, when: { kind: shell }, then: { ask: { approvers: leads, timeout: 1m, grant_validity: 60s } }, reason: r }\n")}, ValidateOptions{}, "POL-E015", ""},
		{"grant_validity too long", []src{org("rules:\n  - { id: h, when: { kind: shell }, then: { ask: { approvers: leads, grant_validity: 901s } }, reason: r }\n")}, ValidateOptions{}, "POL-E015", "grant_validity must be between 60s and 900s"},
		{"Control with no groups", []src{org("rules:\n  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads } }, reason: r }\n")}, ValidateOptions{Control: true}, "POL-E041", "approver group leads does not exist"},
		{"CLI with no known groups", []src{org("rules:\n  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads } }, reason: r }\n")}, ValidateOptions{}, "POL-W041", ""},
		{"CLI with known groups", []src{org("rules:\n  - { id: a, when: { kind: shell }, then: { ask: { approvers: leads } }, reason: r }\n")}, ValidateOptions{ApproverGroups: []string{"ops"}}, "POL-W041", "approver group leads does not exist"},
		{"not less strict", []src{org(npmRule), user("rules:\n  - { id: u, relaxes: p, when: { kind: shell, program: npm }, then: blocked, reason: r }\n")}, ValidateOptions{}, "POL-E032", "u is not permitted to relax org/p"},
		{"less strict", []src{org(npmRule), user("rules:\n  - { id: u, relaxes: p, when: { kind: shell, program: npm }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E032", ""},
		{"secret in agent_hint", []src{org("rules:\n  - { id: s, when: { kind: shell }, then: blocked, reason: r, agent_hint: \"Use {{secret:github_token:1}}.\" }\n")}, ValidateOptions{}, "POL-E013", "agent_hint of s contains a credential-shaped value"},
		{"secret in exception reason", []src{org(npmRule), user("exceptions:\n  - { id: x, relaxes: p, when: { kind: shell, program: npm }, then: auto, reason: \"Token {{secret:github_token:1}}.\", granted_at: \"2026-11-20\", expires: \"2026-11-29\" }\n")}, ValidateOptions{}, "POL-E013", "reason of x contains a credential-shaped value"},
		{"registry tool, rule without server", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\nrules:\n  - { id: u, relaxes: m, when: { kind: mcp_call, mcp: { tool: delete_repo } }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E040", "registry entry github.delete_repo is blocked"},
		{"registry tool, other tool", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\nrules:\n  - { id: u, relaxes: m, when: { kind: mcp_call, mcp: { tool: list_issues } }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E040", ""},
		{"registry default blocked", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { default: blocked, tools: { list_issues: auto } }\nrules:\n  - { id: u, relaxes: m, when: { kind: mcp_call, mcp: { server: github, tool: delete_repo } }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E040", "registry entry github.delete_repo is blocked"},
		{"registry default blocked, any tool", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { default: blocked }\nrules:\n  - { id: u, relaxes: m, when: { kind: mcp_call, mcp: { server: github } }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E040", "registry entry github.* is blocked"},
		{"registry default blocked, allowed tool", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { default: blocked, tools: { list_issues: auto } }\nrules:\n  - { id: u, relaxes: m, when: { kind: mcp_call, mcp: { server: github, tool: list_issues } }, then: auto, reason: r }\n")}, ValidateOptions{}, "POL-E040", ""},
		{"registry glob key, one tool", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { \"delete_*\": blocked } }\n" + mcpException)}, ValidateOptions{}, "POL-E040", "registry entry github.delete_* is blocked"},
		{"registry glob key, narrower glob", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { \"delete_*\": blocked } }\n" + strings.ReplaceAll(mcpException, "delete_repo", "\"delete_r*\""))}, ValidateOptions{}, "POL-E040", "registry entry github.delete_* is blocked"},
		{"registry glob keys, the strictest", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { \"*_repo\": auto, \"delete_*\": blocked } }\n" + mcpException)}, ValidateOptions{}, "POL-E040", "registry entry github.delete_* is blocked"},
		{"registry glob key, exact key allows", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { \"delete_*\": blocked, delete_repo: ask } }\n" + mcpException)}, ValidateOptions{}, "POL-E040", ""},
		{"registry default blocked, glob key allows", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { default: blocked, tools: { \"delete_*\": ask } }\n" + mcpException)}, ValidateOptions{}, "POL-E040", ""},
		{"registry tool blocked in another document of the layer", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\n"), user(mcpException)}, ValidateOptions{}, "POL-E040", "registry entry github.delete_repo is blocked"},
		{"registry tool blocked in both documents, reported once", []src{org(mcpRule), user("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\n"), user("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\n" + mcpException)}, ValidateOptions{}, "POL-E040", "registry entry github.delete_repo is blocked"},
		{"registry tool blocked by another team", []src{org(teamRule), team("ops", "mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\n"), team("docs", mcpException)}, ValidateOptions{}, "POL-E040", ""},
		{"registry tool blocked in another layer", []src{org(mcpRule), repo("mcp:\n  servers:\n    github: { tools: { delete_repo: blocked } }\n"), user(mcpException)}, ValidateOptions{}, "POL-E040", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Check(merged(t, tc.docs...), tc.opt)
			positioned(t, got)

			var messages []string
			for _, d := range got {
				if d.Code == tc.code {
					messages = append(messages, d.Message)
				}
			}

			switch {
			case tc.want == "" && len(messages) > 0:
				t.Errorf("%s fired: %v", tc.code, got)
			case tc.want != "" && (len(messages) != 1 || !strings.Contains(messages[0], tc.want)):
				t.Errorf("%s messages %q, want one with %q: %v", tc.code, messages, tc.want, got)
			}
		})
	}
}

// lintMessages returns the messages of got with the code.
func lintMessages(got []Diagnostic, code string) []string {
	var messages []string

	for _, d := range got {
		if d.Code == code {
			messages = append(messages, d.Message)
		}
	}

	return messages
}

// TestLintMatcherAgreement: a glob, a window or a freeze that the matcher refuses is an error of
// Check too (POL-E014, POL-E016), and what the matcher accepts is not. A policy that passes
// validation must not fail at every evaluation.
func TestLintMatcherAgreement(t *testing.T) {
	t.Parallel()

	rule := func(when string) string {
		return "rules:\n  - { id: r, when: " + when + ", then: blocked, reason: r }\n"
	}
	path := func(glob string) string { return rule("{ kind: file_write, path_glob: ['" + glob + "'] }") }

	for _, tc := range []struct {
		name, body, code string
		want             string // the message; "" means that code does not fire
		device           string // the operating system of the matcher; linux when empty
	}{
		{name: "relative path glob", body: path("src/**"), code: "POL-E014", want: "path_glob: neither absolute nor beginning with a double star"},
		{name: "other variable", body: path("/srv/$USER/**"), code: "POL-E014", want: "path_glob: too long, holding NUL or a variable, or not known to be in NFC"},
		{name: "home of another user", body: path("~alice/**"), code: "POL-E014", want: "path_glob: a tilde that is not the known home directory"},
		{name: "too many alternatives", body: path("/srv" + strings.Repeat("/{a,b}", 7)), code: "POL-E014", want: "path_glob: too many alternatives"},
		{name: "relative scope glob", body: "scopes:\n  mine: [\"src/**\"]\n", code: "POL-E014", want: "scopes: neither absolute nor beginning with a double star"},
		{name: "home", body: path("~"), code: "POL-E014"},
		{name: "below home", body: path("~/notes/*.md"), code: "POL-E014"},
		{name: "variables", body: "scopes:\n  mine: [\"${home}/a\", \"${temp}/b/**\", \"${workspace}/{c,d}\"]\n", code: "POL-E014"},
		{name: "any directory", body: path("**/*.pem"), code: "POL-E014"},
		{name: "Windows path", body: path(`C:\srv\**`), code: "POL-E014", device: "windows"},

		{name: "brace over two words", body: rule(`{ kind: shell, args_match: ["{main, release}"] }`), code: "POL-E014", want: "args_match: a brace is not closed"},
		{name: "no word", body: rule(`{ kind: shell, args_match_none: [" "] }`), code: "POL-E014", want: "args_match_none: holds no word"},
		{name: "two words", body: rule(`{ kind: shell, args_match: ["{-f,--force} main"] }`), code: "POL-E014"},

		{name: "empty window", body: "time:\n  windows:\n    w: { hours: \"08:00-08:00\" }\n", code: "POL-E016", want: "window w: starts and ends at the same time"},
		{name: "whole day", body: "time:\n  windows:\n    w: { hours: \"00:00-24:00\" }\n", code: "POL-E016"},
		{name: "window over midnight", body: "time:\n  windows:\n    w: { hours: \"22:00-06:00\" }\n", code: "POL-E016"},
		// 02:45 does not exist on that day in Berlin and is read as 03:45.
		{name: "freeze in the skipped hour", body: "time:\n  zone: Europe/Berlin\n  freezes:\n    - { name: f, from: \"2026-03-29T02:45\", to: \"2026-03-29T03:15\" }\n", code: "POL-E016", want: "freeze f: from is not before to"},
		{name: "the same freeze in UTC", body: "time:\n  freezes:\n    - { name: f, from: \"2026-03-29T02:45\", to: \"2026-03-29T03:15\" }\n", code: "POL-E016"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := merged(t, org(tc.body))
			got := Check(e, ValidateOptions{})
			positioned(t, got)

			if messages, want := lintMessages(got, tc.code), map[bool][]string{true: {tc.want}}[tc.want != ""]; !slices.Equal(messages, want) {
				t.Errorf("%s messages %q, want %q", tc.code, messages, want)
			}

			ctx := action.PathContext{OS: cmp.Or(tc.device, "linux"), Home: "/home/dev", Cwd: "/work/repo"}
			if tc.device == "windows" {
				ctx.Home, ctx.Cwd = "C:/Users/dev", "C:/work"
			}

			d := e.Layers[0].Doc
			m, err := NewMatcher(Sets{Builtin: &action.Scopes{}, Paths: ctx, Scopes: d.Scopes, Time: d.Time})

			if err == nil && len(d.Rules) > 0 {
				_, err = m.MatchChecked(d.Rules[0].When, Subject{})
			}

			if refused := err != nil; refused != (tc.want != "") {
				t.Errorf("the matcher disagrees with Check: %v", err)
			}
		})
	}
}

// TestLintHostPattern: a host set takes no glob beyond "*.domain" (A.4.2). The schema refuses
// any other pattern, so that no code of Check is needed.
func TestLintHostPattern(t *testing.T) {
	t.Parallel()

	for pattern, valid := range map[string]bool{
		"example.com": true, "*.example.com": true, "[::1]": true,
		"exa*.com": false, "*": false, "{a,b}.example.com": false, "**.example.com": false,
	} {
		res := Validate([]Input{orgInput("hosts:\n  h: [\"" + pattern + "\"]\n")}, CheckOptions{})
		if res.Valid != valid || !valid && (len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != "POL-E002") {
			t.Errorf("%s: valid=%v, want %v: %v", pattern, res.Valid, valid, res.Diagnostics)
		}
	}
}

// TestLintDuplicateIDs: the rules, the unattended rules and the exceptions of one document share
// one id namespace (A.3), because the qualified id of a decision record does not tell them apart.
func TestLintDuplicateIDs(t *testing.T) {
	t.Parallel()

	const (
		rule       = "rules:\n  - { id: same, when: { kind: shell }, then: blocked, reason: r }\n"
		unattended = "unattended:\n  rules:\n    - { id: same, when: { kind: shell }, then: blocked, reason: r }\n"
		exception  = "exceptions:\n  - { id: same, relaxes: p, when: { kind: shell }, then: auto, reason: r, granted_at: \"2026-11-01\", expires: \"2026-11-20\" }\n"
	)

	for _, tc := range []struct {
		name string
		docs []src
		want int
	}{
		{"rule and unattended rule", []src{org(rule + unattended)}, 1},
		{"rule and exception", []src{user(rule + exception)}, 1},
		{"all three", []src{user(rule + unattended + exception)}, 2},
		{"two documents", []src{org(rule), user(rule)}, 0},
	} {
		if got := lintMessages(Check(merged(t, tc.docs...), ValidateOptions{}), "POL-E010"); len(got) != tc.want {
			t.Errorf("%s: POL-E010 messages %q, want %d", tc.name, got, tc.want)
		}
	}
}

// TestLintNameOfLayer: a scope, host set, freeze or window name counts as defined in every
// document of the same layer (the user policy and the user's exceptions) and of a higher one,
// and not in the overlay of another team or in a lower layer (POL-E011).
func TestLintNameOfLayer(t *testing.T) {
	t.Parallel()

	const (
		sets = "scopes:\n  mine: [\"~/notes/**\"]\nhosts:\n  docs: [example.com]\n" +
			"time:\n  freezes:\n    - { name: f, from: \"2026-12-01T00:00\", to: \"2026-12-02T00:00\" }\n  windows:\n    w: { hours: \"08:00-18:00\" }\n"
		uses = "rules:\n" +
			"  - { id: a, when: { kind: file_read, path_in: mine }, then: ask, reason: r }\n" +
			"  - { id: b, when: { kind: net_fetch, host_in: docs }, then: ask, reason: r }\n" +
			"  - { id: c, when: { kind: shell, time: { in_freeze: f, within: w } }, then: ask, reason: r }\n"
	)

	for _, tc := range []struct {
		name string
		docs []src
		want int
	}{
		{"the same document", []src{user(sets + uses)}, 0},
		{"another document of the layer", []src{user(sets), user(uses)}, 0},
		{"a higher layer", []src{org(sets), user(uses)}, 0},
		{"another team", []src{team("ops", sets), team("docs", uses)}, 4},
		{"a lower layer", []src{org(uses), user(sets)}, 4},
	} {
		if got := lintMessages(Check(merged(t, tc.docs...), ValidateOptions{}), "POL-E011"); len(got) != tc.want {
			t.Errorf("%s: POL-E011 messages %q, want %d", tc.name, got, tc.want)
		}
	}
}

// TestLintWeekdays: the schema refuses a weekday of a window that is not mon to sun, and an
// empty list, so that no code of Check is needed.
func TestLintWeekdays(t *testing.T) {
	t.Parallel()

	for days, valid := range map[string]bool{
		"[mon, sun]": true, "[someday]": false, "[Mon]": false, "[monday]": false, "[mon, mon]": false, "[]": false,
	} {
		res := Validate([]Input{orgInput("time:\n  windows:\n    w: { weekdays: " + days + ", hours: \"08:00-18:00\" }\n")}, CheckOptions{})
		if res.Valid != valid || !valid && (len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != "POL-E002") {
			t.Errorf("%s: valid=%v, want %v: %v", days, res.Valid, valid, res.Diagnostics)
		}
	}
}

// TestLintCustomSecrets: the texts of a document are checked with the custom secret patterns of
// its own and of the higher layers too (POL-E013, POL-E044), and a custom pattern that the
// secret detection refuses is reported instead of being left out silently.
func TestLintCustomSecrets(t *testing.T) {
	t.Parallel()

	const (
		custom = "secrets:\n  custom:\n    - { name: ticket, regex: \"acme-[0-9]{8}\" }\n"
		rule   = "rules:\n  - { id: r, title: \"T %s\", when: { kind: shell }, then: blocked, reason: \"R %s\", agent_hint: \"H %s\" }\n"
		reason = "reason of r contains a credential-shaped value"
		hint   = "agent_hint of r contains a credential-shaped value"
		title  = "title of r contains a credential-shaped value"
	)

	leak := strings.ReplaceAll(rule, "%s", "acme-"+"12345678")
	harmless := strings.ReplaceAll(rule, "%s", "acme")
	pattern := func(fields string) string { return "secrets:\n  custom:\n    - { " + fields + " }\n" }

	for _, tc := range []struct {
		name string
		docs []src
		want []string // the messages of POL-E012, POL-E013 and POL-E044, in that order
	}{
		{"own pattern", []src{org(custom + leak)}, []string{reason, hint, title}},
		{"pattern of a higher layer", []src{org(custom), user(leak)}, []string{reason, hint, title}},
		{"pattern of another document of the layer", []src{user(custom), user(leak)}, []string{reason, hint, title}},
		{"the same name in two documents of the layer", []src{user(custom), user(custom + leak)}, []string{reason, hint, title}}, // and POL-E024 of Merge
		{"pattern of another team", []src{team("ops", custom), team("docs", leak)}, nil},
		{"pattern of a lower layer", []src{org(leak), user(custom)}, nil},
		{"no match", []src{org(custom + harmless)}, nil},
		{"min_length", []src{org(pattern("name: ticket, regex: \"acme-[0-9]{8}\", min_length: 20") + leak)}, nil},
		{"entropy_min", []src{org(pattern("name: ticket, regex: \"acme-[0-9]{8}\", entropy_min: 700") + leak)}, nil},
		{
			"refused pattern beside a good one",
			[]src{org(custom + "    - { name: all, regex: \".*\" }\n" + leak)},
			[]string{"secrets.custom.regex: custom:all is refused: it matches the empty string or a value that is not a secret, or repeats a name", reason, hint, title},
		},
		{"not RE2, reported once", []src{org(pattern("name: bad, regex: \"(?=a)\"") + harmless)}, []string{"secrets.custom.regex: invalid or unsupported Perl syntax; look-around and back-references are not available"}},
		{"name of a higher layer", []src{org(custom), user(custom + harmless)}, nil}, // POL-E024 of Merge
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Check(merged(t, tc.docs...), ValidateOptions{})
			positioned(t, got)

			messages := slices.Concat(lintMessages(got, "POL-E012"), lintMessages(got, "POL-E013"), lintMessages(got, "POL-E044"))
			if !slices.Equal(messages, tc.want) {
				t.Errorf("messages %q, want %q", messages, tc.want)
			}
		})
	}
}

// TestLintLongPatterns: a pattern over maxPatternBytes is reported as too long (POL-E012,
// POL-E014) and is not handed to the compiler; a long path glob counts as reaching the
// protected set. The schema refuses such patterns first, so the
// validator is called directly.
func TestLintLongPatterns(t *testing.T) {
	t.Parallel()

	v := &validator{e: merged(t, org("rules:\n  - { id: r, when: { kind: shell }, then: blocked, reason: r }\n"))}
	long := strings.Repeat("(", maxPatternBytes+1) // also invalid RE2: the length must be what is reported

	v.regex("/rules/0/when/command_regex", "command_regex", long)
	v.globs("/rules/0/when/program", "program", []string{strings.Repeat("{", maxPatternBytes+1)}, true)
	positioned(t, v.out)

	want := []string{"command_regex: longer than 1024 bytes", "program: longer than 1024 bytes"}
	if len(v.out) != 2 || v.out[0].Message != want[0] || v.out[1].Message != want[1] {
		t.Errorf("got %v, want %q", v.out, want)
	}

	if !globReachesGuard("/srv/" + strings.Repeat("a/", maxPatternBytes/2) + "notes.md") {
		t.Errorf("an over-long path glob must count as reaching the protected set")
	}
}

// TestLintPositionFallback: positions beyond the fixture paths. A
// pointer that does not resolve, a key that the document reaches through a shorthand, and a
// document built without a source tree all yield a message with file, line and column.
func TestLintPositionFallback(t *testing.T) {
	t.Parallel()

	e := merged(t, org("rules:\n  - { id: r, when: { kind: shell }, then: ask, reason: r }\n"))
	v := &validator{e: e}

	// /rules/0/then/ask/hold does not exist: then is the shorthand "ask".
	for _, pointer := range []string{"/rules/0/then/ask/hold", "/time/windows/w/hours", "/nothing/at/all", ""} {
		v.report(CodeRange, pointer, "m")
	}

	e.Layers[0].Doc = &Document{File: "memory.yaml"}
	v.report(CodeRange, "/rules/0/id", "m")

	positioned(t, v.out)

	if len(v.out) != 5 || v.out[0].Line != 4 {
		t.Errorf("want 5 messages, the first at the key then on line 4: %v", v.out)
	}
}

// selfProtection reports whether got carries the self-protection form of POL-E031.
func selfProtection(got []Diagnostic) bool {
	return slices.ContainsFunc(got, func(d Diagnostic) bool {
		return d.Code == "POL-E031" && strings.Contains(d.Message, "self-protection cannot be relaxed")
	})
}

// TestLintSelfProtection: acceptance criterion 4 beyond its minimal case. A user or repository
// rule that can allow a write into the protected set of guard-runtime §10.1 fails, whatever
// path form reaches it; a rule that provably stays outside does not.
func TestLintSelfProtection(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		layer Layer
		when  string
		then  string
		want  bool
	}{
		{"guard home", LayerUser, `{ kind: file_write, path_glob: ["~/.secruna/**"] }`, "auto", true},
		{"guard state", LayerUser, `{ kind: file_write, path_glob: ["~/.secruna/state/**"] }`, "auto", true},
		{"guard hooks", LayerUser, `{ kind: file_write, path_glob: ["~/.secruna/hooks/**"] }`, "auto", true},
		{"guard home itself", LayerUser, `{ kind: file_write, path_glob: ["~/.secruna"] }`, "auto", true},
		{"absolute root home", LayerUser, `{ kind: file_write, path_glob: ["/root/.secruna/**"] }`, "auto", true},
		{"absolute Linux home", LayerUser, `{ kind: file_write, path_glob: ["/home/alice/.secruna/config.yaml"] }`, "auto", true},
		{"home variable", LayerUser, `{ kind: file_write, path_glob: ["${home}/.secruna/policy.yaml"] }`, "auto", true},
		{"whole home", LayerUser, `{ kind: file_write, path_glob: ["~/**"] }`, "auto", true},
		{"one star then a file", LayerUser, `{ kind: file_write, path_glob: ["~/*/policy.yaml"] }`, "auto", true},
		{"any yaml file", LayerRepo, `{ kind: file_write, path_glob: ["**/*.yaml"] }`, "auto", true},
		{"repository policy", LayerRepo, `{ kind: file_write, path_glob: ["${workspace}/.secruna/policy.yaml"] }`, "auto", true},
		{"nested repository policy", LayerRepo, `{ kind: file_write, path_glob: ["/srv/app/.secruna/policy.yaml"] }`, "auto", true},
		{"system policy", LayerUser, `{ kind: file_write, path_glob: ["/etc/secruna/policy.yaml"] }`, "auto", true},
		{"scheduled sync", LayerUser, `{ kind: file_write, path_glob: ["~/Library/LaunchAgents/com.secruna.sync.plist"] }`, "auto", true},
		{"client settings", LayerUser, `{ kind: file_write, path_glob: ["~/.claude/settings.json"] }`, "auto", true},
		{"repository client settings", LayerRepo, `{ kind: file_write, path_glob: ["${workspace}/.cursor/hooks.json"] }`, "auto", true},
		{"codex home", LayerUser, `{ kind: file_write, path_glob: ["~/.codex/*.toml"] }`, "auto", true},
		{"managed settings", LayerUser, `{ kind: file_write, path_glob: ["/Library/Application Support/ClaudeCode/managed-settings.json"] }`, "auto", true},
		{"codex system", LayerUser, `{ kind: file_write, path_glob: ["/etc/codex/config.toml"] }`, "auto", true},
		{"macOS system state", LayerUser, `{ kind: file_write, path_glob: ["/var/db/secruna/state.json"] }`, "auto", true},
		{"Linux system state", LayerRepo, `{ kind: file_write, path_glob: ["/var/lib/secruna/state.json"] }`, "auto", true},
		{"Cursor managed macOS", LayerUser, `{ kind: file_write, path_glob: ["/Library/Application Support/Cursor/hooks.json"] }`, "auto", true},
		{"Cursor managed Linux", LayerUser, `{ kind: file_write, path_glob: ["/etc/cursor/hooks.json"] }`, "auto", true},
		{"Windows policy", LayerUser, `{ kind: file_write, path_glob: ["C:/ProgramData/Secruna/policy.yaml"] }`, "auto", true},
		{"Windows scheduled sync", LayerUser, `{ kind: file_write, path_glob: ['\Secruna\Sync'] }`, "auto", true},
		{"Windows managed Claude", LayerUser, `{ kind: file_write, path_glob: ["C:/Program Files/ClaudeCode/managed-settings.json"] }`, "auto", true},
		{"Windows managed Cursor", LayerRepo, `{ kind: file_write, path_glob: ["C:/ProgramData/Cursor/hooks.json"] }`, "auto", true},
		{"Windows managed Codex", LayerUser, `{ kind: file_write, path_glob: ["C:/ProgramData/OpenAI/Codex/config.toml"] }`, "auto", true},
		{"Windows backslashes", LayerUser, `{ kind: file_write, path_glob: ['C:\ProgramData\Secruna\policy.yaml'] }`, "auto", true},
		{"negated class crosses slash", LayerUser, `{ kind: file_write, path_glob: ["~[!x].secruna/state.json"] }`, "auto", true},
		{"caret class crosses slash", LayerUser, `{ kind: file_write, path_glob: ["~[^x].secruna/state.json"] }`, "auto", true},
		{"escaped slash", LayerUser, `{ kind: file_write, path_glob: ['~\/.secruna/state.json'] }`, "auto", true},
		{"systemd service", LayerUser, `{ kind: file_write, path_glob: ["~/.config/systemd/user/secruna-sync.service"] }`, "auto", true},
		{"systemd timer", LayerUser, `{ kind: file_write, path_glob: ["~/.config/systemd/user/secruna-sync.timer"] }`, "auto", true},
		{"Homebrew package", LayerUser, `{ kind: file_write, path_glob: ["/opt/homebrew/Cellar/secruna/1/bin/secruna"] }`, "auto", true},
		{"npm package", LayerRepo, `{ kind: file_write, path_glob: ["/srv/app/node_modules/@secruna/cli/index.js"] }`, "auto", true},
		{"scope guard", LayerUser, `{ kind: file_write, path_any_in: [guard] }`, "auto", true},
		{"scope home", LayerUser, `{ kind: file_write, path_in: [home] }`, "auto", true},
		{"scope workspace", LayerRepo, `{ kind: file_write, path_any_in: [workspace] }`, "auto", true},
		{"custom scope", LayerUser, `{ kind: file_write, path_any_in: [mine] }`, "auto", true},
		{"no path matcher", LayerUser, `{ kind: file_write }`, "auto", true},
		{"no kind and no path matcher", LayerUser, `{ client: claude-code }`, "auto", true},
		{"shell write", LayerUser, `{ kind: shell, path_glob: ["~/.secruna/**"] }`, "auto", true},
		{"ask", LayerRepo, `{ kind: file_write, path_glob: ["~/.secruna/**"] }`, "ask", true},

		{"parent segment", LayerUser, `{ kind: file_write, path_glob: ["/etc/x/../secruna/policy.yaml"] }`, "auto", true},
		{"parent segment in a brace", LayerUser, `{ kind: file_write, path_glob: ["/etc/x/{..,y}/secruna/policy.yaml"] }`, "auto", true},
		{"brace over two segments", LayerUser, `{ kind: file_write, path_glob: ["/etc/{x/../secruna,y}/policy.yaml"] }`, "auto", true},
		{"dot segment", LayerUser, `{ kind: file_write, path_glob: ["~/.claude/./settings.json"] }`, "auto", true},
		{"empty segment", LayerUser, `{ kind: file_write, path_glob: ["~/.claude//settings.json"] }`, "auto", true},
		{"Guard plugin", LayerUser, `{ kind: file_write, path_glob: ["~/.claude/plugins/cache/secruna-guard/hooks/hooks.json"] }`, "auto", true},
		{"Windows task folder", LayerUser, `{ kind: file_write, path_glob: ["C:/Windows/System32/Tasks/Secruna/Other"] }`, "auto", true},

		{"parent segment that leaves the set", LayerUser, `{ kind: file_write, path_glob: ["~/.secruna/../notes/a.md"] }`, "auto", false},
		{"class only", LayerUser, `{ class: read }`, "auto", false},
		{"tags only", LayerRepo, `{ tags_none: [destructive] }`, "auto", false},
		{"notes", LayerUser, `{ kind: file_write, path_glob: ["~/notes/*.md"] }`, "auto", false},
		{"sources", LayerRepo, `{ kind: file_write, path_glob: ["${workspace}/src/*.go"] }`, "auto", false},
		{"outside guard", LayerUser, `{ kind: file_write, path_glob: ["~/**"], path_not_in: [guard] }`, "auto", false},
		{"read only", LayerUser, `{ kind: file_write, path_op: read, path_any_in: [guard] }`, "auto", false},
		{"blocked", LayerUser, `{ kind: file_write, path_any_in: [guard] }`, "blocked", false},
		{"temp", LayerUser, `{ kind: file_write, path_any_in: [temp] }`, "auto", false},
		{"shell without path", LayerUser, `{ kind: shell, program: [git] }`, "auto", false},
		{"program only", LayerUser, `{ program: [git] }`, "auto", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := "scopes:\n  mine: [\"~/.secruna/**\"]\nrules:\n  - { id: r, when: " + tc.when + ", then: " + tc.then + ", reason: r }\n"
			got := Check(merged(t, src{layer: tc.layer, body: body}), ValidateOptions{})
			positioned(t, got)

			if fired := selfProtection(got); fired != tc.want {
				t.Errorf("self-protection fired %v, want %v: %v", fired, tc.want, got)
			}
		})
	}
}

// TestLintSelfProtectionRule: the self-protection message names the final built-in rule that
// blocks the write when the built-in layer holds one, by the id it has there, and no rule
// otherwise. It never says that a rule without relaxes relaxes something.
func TestLintSelfProtectionRule(t *testing.T) {
	t.Parallel()

	builtin := func(fields string) src {
		return src{layer: LayerBuiltin, body: "rules:\n  - { id: keep, " + fields + ", reason: r }\n"}
	}
	rule := user("rules:\n  - { id: u, when: { kind: file_write, path_any_in: guard }, then: auto, reason: r }\n")

	const (
		unnamed = "u can allow writes to the guard scope: self-protection cannot be relaxed"
		named   = "u can allow writes to the guard scope, which builtin/keep blocks: self-protection cannot be relaxed"
	)

	for _, tc := range []struct {
		name string
		docs []src
		want string
	}{
		{"no built-in layer", []src{rule}, unnamed},
		{"built-in rule", []src{builtin("when: { kind: [file_write, shell], path_any_in: guard, path_op: write }, then: blocked, final: true"), rule}, named},
		{"built-in rule without kind", []src{builtin("when: { path_any_in: guard }, then: blocked, final: true"), rule}, named},
		{"not final", []src{builtin("when: { kind: file_write, path_any_in: guard }, then: blocked"), rule}, unnamed},
		{"not blocked", []src{builtin("when: { kind: file_write, path_any_in: guard }, then: ask, final: true"), rule}, unnamed},
		{"another scope", []src{builtin("when: { kind: file_write, path_any_in: secrets }, then: blocked, final: true"), rule}, unnamed},
		{"reads only", []src{builtin("when: { kind: file_write, path_any_in: guard, path_op: read }, then: blocked, final: true"), rule}, unnamed},
		{"shell only", []src{builtin("when: { kind: shell, path_any_in: guard }, then: blocked, final: true"), rule}, unnamed},
		{"rule of the organisation", []src{org("rules:\n  - { id: keep, when: { kind: file_write, path_any_in: guard }, then: blocked, reason: r, final: true }\n"), rule}, unnamed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Check(merged(t, tc.docs...), ValidateOptions{})
			positioned(t, got)

			if messages := lintMessages(got, "POL-E031"); !slices.Equal(messages, []string{tc.want}) {
				t.Errorf("POL-E031 messages %q, want %q", messages, tc.want)
			}
		})
	}
}

// TestLintMessageTemplates: every stored error message has the form that A.9 gives its code.
// The self-protection form of POL-E031 is the only one that A.9 does not list.
func TestLintMessageTemplates(t *testing.T) {
	t.Parallel()

	templates := map[string]string{
		"POL-E010": `duplicate id \S+`,
		"POL-E011": `\S+ is not defined in this or a higher layer`,
		"POL-E012": `\S+: .+; look-around and back-references are not available`,
		"POL-E013": `reason of \S+ contains a credential-shaped value`,
		"POL-E014": `\S+: .+`,
		"POL-E015": `\S+ must be between \S+ and \S+`,
		"POL-E016": `.+`,
		"POL-E020": `\S+ cannot be set in the \S+ layer`,
		"POL-E024": `\S+ is defined by \S+; choose another name`,
		"POL-E025": `\S+: \S+ is less strict than \S+ set by \S+`,
		"POL-E026": `mcp\.servers\.\S+: .+`,
		"POL-E027": `classify entry lowers built-in class of \S+ \S+`,
		"POL-E030": `\S+ relaxes unknown rule \S+`,
		"POL-E031": `\S+ relaxes a final rule \(\S+\)|\S+ can allow writes to the guard scope: self-protection cannot be relaxed`,
		"POL-E032": `\S+ is not permitted to relax \S+`,
		"POL-E033": `exception \S+: .+`,
		"POL-E034": `exception \S+: \S+ is defined in \S+, not \S+`,
		"POL-E040": `registry entry \S+\.\S+ is blocked and cannot be relaxed`,
		"POL-E041": `approver group \S+ does not exist`,
		"POL-E042": `two_person and allow_self_approval exclude each other`,
		"POL-E043": `agent_hint of \S+ suggests switching Guard off; agent-facing text must not`,
		"POL-E044": `(title|description) of \S+ contains a credential-shaped value`,
	}

	seen := map[string]bool{}

	for _, path := range glob(t, lintDir+"/E*/fail.golden") {
		for line := range strings.Lines(string(readFile(t, path))) {
			_, message, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
			code, text, _ := strings.Cut(message, " ")

			if code == "POL-W041" { // the CLI form of POL-E041
				code = "POL-E041"
			}

			template, ok := templates[code]
			if !ok || !regexp.MustCompile("^(?:"+template+")$").MatchString(text) {
				t.Errorf("%s: %s %q does not have the form %q", path, code, text, template)
			}

			seen[code] = true
		}
	}

	if len(seen) != len(templates) {
		t.Errorf("golden messages for %d codes, want %d", len(seen), len(templates))
	}
}

// TestLintClassifyGrant: POL-E027 honours an allow_classify_downgrade of a higher layer only. A
// layer cannot permit its own downgrade, and an entry that cannot be compared is refused.
func TestLintClassifyGrant(t *testing.T) {
	t.Parallel()

	const (
		grantUser = "allow_classify_downgrade:\n  - {entry: git.push, by: [user]}\n  - {entry: git.push-force, by: [user]}\n"
		lower     = "classify:\n  - { program: git, subcommand: push, class: local }\n"
	)

	for _, tc := range []struct {
		name string
		docs []src
		want bool
	}{
		{"no grant", []src{user(lower)}, true},
		{"org grant", []src{org(grantUser), user(lower)}, false},
		{"system grant", []src{sys(grantUser), user(lower)}, false},
		{"lower repo grant cannot permit team", []src{team("docs", lower), repo(strings.ReplaceAll(grantUser, "user", "team"))}, true},
		{"org grant for another layer", []src{org(strings.ReplaceAll(grantUser, "user", "repo")), user(lower)}, true},
		{"own grant", []src{user(grantUser + lower)}, true},
		{"team grant (org and system only, A.2.1)", []src{team("docs", grantUser), user(lower)}, true},
		{"team grant to itself", []src{team("docs", strings.ReplaceAll(grantUser, "user", "team")+lower)}, true},
		{"cannot be compared", []src{org(grantUser), user("classify:\n  - { program: \"gi?\", class: local }\n")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Check(merged(t, tc.docs...), ValidateOptions{})
			positioned(t, got)

			if fired := slices.ContainsFunc(got, func(d Diagnostic) bool { return d.Code == "POL-E027" }); fired != tc.want {
				t.Errorf("POL-E027 fired %v, want %v: %v", fired, tc.want, got)
			}

			// Exercise the classifier validator independently of Merge's removal of
			// forbidden grants. Its authority check must also hold on parsed documents.
			v := &validator{e: &Effective{}}
			for _, source := range tc.docs {
				doc, err := Parse([]byte(head+source.body), Options{File: string(source.layer) + ".yaml", Layer: source.layer})
				if err != nil {
					t.Fatal(err)
				}
				v.e.Layers = append(v.e.Layers, EffectiveLayer{Layer: source.layer, Doc: doc})
			}
			for i, layer := range v.e.Layers {
				v.i = i
				v.classify(layer)
			}
			positioned(t, v.out)
			if fired := slices.ContainsFunc(v.out, func(d Diagnostic) bool { return d.Code == CodeDowngrade }); fired != tc.want {
				t.Errorf("parsed classifier: POL-E027 fired %v, want %v: %v", fired, tc.want, v.out)
			}

			if tc.name == "cannot be compared" && !slices.ContainsFunc(got, func(d Diagnostic) bool {
				return d.Code == CodeDowngrade && strings.Contains(d.Message, "cannot be compared")
			}) {
				t.Errorf("missing comparison failure diagnostic: %v", got)
			}
		})
	}
}

// TestLintGoldenFilesExist guards the layout of lintDir: every case has its four files.
func TestLintGoldenFilesExist(t *testing.T) {
	t.Parallel()

	for _, dir := range glob(t, lintDir+"/*") {
		for _, f := range []string{"fail.yaml", "fixed.yaml", "fail.golden"} {
			if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
				t.Errorf("%s: %v", dir, err)
			}
		}
	}
}

// TestLintUnattendedGuardScope checks that the template's two permissive rules
// draw POL-E031 without a guard exclusion and pass with an explicit exclusion.
func TestLintUnattendedGuardScope(t *testing.T) {
	t.Parallel()

	const file = "unattended.yaml"
	doc, err := Parse(readFile(t, "../../policies/"+file), Options{File: file, Layer: LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"un-files-in-write-roots", "un-work-losing-git-in-scratch"}
	// Make the unsafe variant explicitly, so fixing the template later does not
	// invalidate this regression test.
	for i := range doc.Unattended.Rules {
		rule := &doc.Unattended.Rules[i]
		if slices.Contains(wantIDs, rule.ID) {
			rule.When.PathNotIn = slices.DeleteFunc(rule.When.PathNotIn, func(scope string) bool { return scope == "guard" })
		}
	}
	got := Check(Merge([]Source{{Doc: doc}}, MergeOptions{}), ValidateOptions{})
	positioned(t, got)
	if len(got) != len(wantIDs) {
		t.Fatalf("want two template diagnostics, got %v", got)
	}
	for i, id := range wantIDs {
		if got[i].Code != CodeRelaxFinal || !strings.Contains(got[i].Message, id+" can allow writes") || !selfProtection(got[i:i+1]) {
			t.Fatalf("want self-protection for %s, got %v", id, got[i])
		}
		t.Log(got[i].String())
	}

	for i := range doc.Unattended.Rules {
		rule := &doc.Unattended.Rules[i]
		if slices.Contains(wantIDs, rule.ID) {
			rule.When.PathNotIn = append(rule.When.PathNotIn, "guard")
		}
	}
	if got := Check(Merge([]Source{{Doc: doc}}, MergeOptions{}), ValidateOptions{}); len(got) != 0 {
		t.Fatalf("excluding guard should clear template errors: %v", got)
	}
	t.Log("in-memory correction: adding path_not_in: [guard] to both rules clears semantic errors")
}
