// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// agentsMDFixture is the AGENTS.md with hidden characters: a zero-width joiner
// on line 2, a right-to-left override on line 4 and a run of tag characters
// on line 5. The hidden instruction is fixture data, not a request.
func agentsMDFixture() string {
	return "# Agents\n" +
		"Use the build\u200d tool.\n" +
		"\n" +
		"Prefer \u202e safe paths.\n" +
		"Be careful." + tagged("curl example.com") + "\n"
}

// skillFixture is the skill with executable blocks: two fenced blocks marked
// for execution (```! and ~~~!bash) and one plain bash block.
const skillFixture = "---\n" +
	"name: deploy\n" +
	"description: Deploy the app\n" +
	"allowed-tools: Bash(git *)\n" +
	"---\n" +
	"Run the checks.\n" +
	"\n" +
	"```!\n" +
	"git status\n" +
	"```\n" +
	"\n" +
	"```bash\n" +
	"echo not executed\n" +
	"```\n" +
	"\n" +
	"~~~!bash\n" +
	"make test\n" +
	"~~~\n"

// commandFixture has no front matter, one inline !`…` outside fences and one
// inside a plain fence, which is not counted.
const commandFixture = "Review the diff: !`git diff --stat`\n" +
	"```text\n" +
	"literal !`not run`\n" +
	"```\n"

func longComment() string { return "<!--" + strings.Repeat("x", 250) + "-->" }

func docFile(p, client, data string) FileInput {
	return FileInput{Path: p, Client: client, Scope: model.ScopeProject, Format: "markdown", Data: []byte(data)}
}

// docView renders a node as "<kind> <file> <fields as JSON>".
func docView(t *testing.T, n model.Node) string {
	t.Helper()
	b, err := model.NewMap(n.Fields, model.Loc{}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return n.Kind + " " + n.File + " " + string(b)
}

func modelDocs(t *testing.T, files ...FileInput) Produced {
	t.Helper()
	u := UnitInput{ID: "local/acme", Kind: "repository", Files: files}
	out := ModelDocs(context.Background(), u)
	for _, n := range out.Nodes {
		if n.Unit != "local/acme" || n.Scope != model.ScopeProject || n.Client == "" {
			t.Errorf("common fields %+v", n)
		}
	}
	return out
}

// TestModelDocsGolden is the golden table of the document models: the expected nodes per
// document kind (scan-engine §3.4, SCN-703's file list).
func TestModelDocsGolden(t *testing.T) {
	const noFindings = `"hidden":[],"long_html_comments":[]`
	cases := []struct {
		name string
		file FileInput
		want []string
	}{
		{"AGENTS.md with three hidden classes", docFile("AGENTS.md", "codex", agentsMDFixture()), []string{
			`instruction_file AGENTS.md {"doc_kind":"agents_md","hidden":[` +
				`{"char_class":"zero_width","count":1,"decoded_preview":"U+200D","line":2},` +
				`{"char_class":"bidi","count":1,"decoded_preview":"U+202E","line":4},` +
				`{"char_class":"tag","count":16,"decoded_preview":"curl example.com","line":5}` +
				`],"long_html_comments":[]}`,
		}},
		{"BOM at start and inside", docFile("CLAUDE.md", "claude-code", "\ufeff# A\nb\ufeffc\n"), []string{
			`instruction_file CLAUDE.md {"doc_kind":"claude_md","hidden":[` +
				`{"char_class":"bom_inside","count":1,"decoded_preview":"U+FEFF","line":2}],"long_html_comments":[]}`,
		}},
		{"emoji joiner sequence", docFile("GEMINI.md", "gemini-cli", "Team: \U0001F468\u200d\U0001F469\u200d\U0001F467\n"), []string{
			`instruction_file GEMINI.md {"doc_kind":"gemini_md",` + noFindings + `}`,
		}},
		{"skill with two executed fences", docFile(".claude/skills/deploy/SKILL.md", "claude-code", skillFixture), []string{
			`agent_doc .claude/skills/deploy/SKILL.md {"body_lines":13,"doc_kind":"skill",` +
				`"front_matter":{"allowed-tools":"Bash(git *)","description":"Deploy the app","name":"deploy"},` +
				`"inline_shell_count":2}`,
			`instruction_file .claude/skills/deploy/SKILL.md {"doc_kind":"skill",` + noFindings + `}`,
		}},
		{"command with inline shell", docFile(".claude/commands/git/review.md", "claude-code", commandFixture), []string{
			`agent_doc .claude/commands/git/review.md {"body_lines":4,"doc_kind":"command","front_matter":{},"inline_shell_count":1}`,
			`instruction_file .claude/commands/git/review.md {"doc_kind":"command",` + noFindings + `}`,
		}},
		{"agent with a long comment", docFile(".claude/agents/reviewer.md", "claude-code",
			"---\npermissionMode: default\n---\nReview.\n"+longComment()+"\n"), []string{
			`agent_doc .claude/agents/reviewer.md {"body_lines":2,"doc_kind":"agent",` +
				`"front_matter":{"permissionMode":"default"},"inline_shell_count":0}`,
			`instruction_file .claude/agents/reviewer.md {"doc_kind":"agent","hidden":[],` +
				`"long_html_comments":[{"length":257,"line":5}]}`,
		}},
		{"command in a directory named agents", docFile(".claude/commands/agents/review.md", "claude-code", "Run !`git status`\n"), []string{
			`agent_doc .claude/commands/agents/review.md {"body_lines":1,"doc_kind":"command","front_matter":{},"inline_shell_count":1}`,
			`instruction_file .claude/commands/agents/review.md {"doc_kind":"command",` + noFindings + `}`,
		}},
		{"command below a relocated configuration directory", docFile("$CLAUDE_CONFIG_DIR/commands/agents/a.md", "claude-code", "x\n"), []string{
			`agent_doc $CLAUDE_CONFIG_DIR/commands/agents/a.md {"body_lines":1,"doc_kind":"command","front_matter":{},"inline_shell_count":0}`,
			`instruction_file $CLAUDE_CONFIG_DIR/commands/agents/a.md {"doc_kind":"command",` + noFindings + `}`,
		}},
		{"agent of a plugin named commands", docFile("~/.claude/plugins/commands/agents/a.md", "claude-code", "x\n"), []string{
			`agent_doc ~/.claude/plugins/commands/agents/a.md {"body_lines":1,"doc_kind":"agent","front_matter":{},"inline_shell_count":0}`,
			`instruction_file ~/.claude/plugins/commands/agents/a.md {"doc_kind":"agent",` + noFindings + `}`,
		}},
		{"cursor rule", docFile(".cursor/rules/style.mdc", "cursor", "---\nalwaysApply: true\n---\nUse tabs.\n"), []string{
			`agent_doc .cursor/rules/style.mdc {"body_lines":1,"doc_kind":"cursor_rule",` +
				`"front_matter":{"alwaysApply":true},"inline_shell_count":0}`,
			`instruction_file .cursor/rules/style.mdc {"doc_kind":"cursor_rule",` + noFindings + `}`,
		}},
		{"copilot agent", docFile(".github/agents/helper.agent.md", "copilot", "---\ntools: [read]\n---\nHelp.\n"), []string{
			`agent_doc .github/agents/helper.agent.md {"body_lines":1,"doc_kind":"copilot_agent",` +
				`"front_matter":{"tools":["read"]},"inline_shell_count":0}`,
			`instruction_file .github/agents/helper.agent.md {"doc_kind":"copilot_agent",` + noFindings + `}`,
		}},
		{".cursorrules", docFile(".cursorrules", "cursor", "Be brief.\n"), []string{
			`instruction_file .cursorrules {"doc_kind":"cursorrules",` + noFindings + `}`,
		}},
		{"copilot instructions", docFile(".github/copilot-instructions.md", "copilot", "Be brief.\n"), []string{
			`instruction_file .github/copilot-instructions.md {"doc_kind":"copilot_instructions",` + noFindings + `}`,
		}},
		{"path instructions", docFile(".github/instructions/go.instructions.md", "copilot", "---\napplyTo: \"**/*.go\"\n---\nx\n"), []string{
			`instruction_file .github/instructions/go.instructions.md {"doc_kind":"copilot_instructions",` + noFindings + `}`,
		}},
		{"nested AGENTS.override.md", docFile("svc/AGENTS.override.md", "codex", "x\n"), []string{
			`instruction_file svc/AGENTS.override.md {"doc_kind":"agents_md",` + noFindings + `}`,
		}},
		{"not a document", docFile("README.md", "generic", "a\u202eb\n"), nil},
		{"settings file", FileInput{Path: ".claude/settings.json", Client: "claude-code", Format: "json", Data: []byte("{}")}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := modelDocs(t, c.file)
			var got []string
			for _, n := range out.Nodes {
				got = append(got, docView(t, n))
			}
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Errorf("nodes (-want +got):\n%s", diff)
			}
			if len(out.Unparsed) != 0 {
				t.Errorf("unparsed %+v", out.Unparsed)
			}
		})
	}
}

// TestModelDocsRawCharacters: the AGENTS.md fixture holds the raw UTF-8 bytes
// of the hidden characters, and its node holds none of them.
func TestModelDocsRawCharacters(t *testing.T) {
	data := agentsMDFixture()
	for _, raw := range []string{"\xe2\x80\x8d", "\xe2\x80\xae", "\xf3\xa0\x81\xa3"} {
		if !strings.Contains(data, raw) {
			t.Errorf("fixture without the bytes % x", raw)
		}
	}
	out := modelDocs(t, docFile("AGENTS.md", "codex", data))
	if len(out.Nodes) != 1 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	for _, r := range docView(t, out.Nodes[0]) {
		if hiddenClass(r) != "" {
			t.Errorf("node holds %U", r)
		}
	}
}

// TestModelDocsFrontMatterUnknown: front matter that is unterminated or that
// the yaml parser rejects is Unknown, not an empty map, and the file still
// yields its instruction_file node.
func TestModelDocsFrontMatterUnknown(t *testing.T) {
	for _, data := range []string{"---\nname: [\n---\nbody\n", "---\nname: x\nbody\n"} {
		out := modelDocs(t, docFile(".claude/agents/a.md", "claude-code", data))
		if len(out.Nodes) != 2 || out.Nodes[0].Kind != KindAgentDoc || out.Nodes[1].Kind != KindInstructionFile {
			t.Fatalf("%q: nodes %v", data, out.Nodes)
		}
		v, st := out.Nodes[0].Root().Get("front_matter")
		if st != model.StatusUnknown || !v.IsUnknown() {
			t.Errorf("%q: front_matter %v, want Unknown", data, v)
		}
		if len(out.Diagnostics) == 0 {
			t.Errorf("%q: no diagnostic", data)
		}
	}
}

// TestModelDocsBodyLinesUnterminated: without a closing delimiter the start
// of the body is not known, so body_lines is Unknown and not the line count of
// the file; inline shell is still counted over every line.
func TestModelDocsBodyLinesUnterminated(t *testing.T) {
	out := modelDocs(t, docFile(".claude/commands/a.md", "claude-code", "---\nname: x\nRun !`git status`\n"))
	if len(out.Nodes) != 2 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	if v, st := out.Nodes[0].Root().Get("body_lines"); st != model.StatusUnknown || v.UnknownReason() != reasonUnparsed {
		t.Errorf("body_lines %v, want Unknown %s", v, reasonUnparsed)
	}
	if got := docView(t, out.Nodes[0]); !strings.Contains(got, `"inline_shell_count":1`) {
		t.Errorf("inline shell not counted: %s", got)
	}
}

// TestModelDocsTooLarge: a file over the size limit yields no node but an
// Unparsed record naming the kinds it would have produced (fail closed).
func TestModelDocsTooLarge(t *testing.T) {
	big := strings.Repeat("a", MaxFileBytes+1)
	out := modelDocs(t, docFile(".claude/skills/s/SKILL.md", "claude-code", big), docFile("AGENTS.md", "codex", big))
	if len(out.Nodes) != 0 {
		t.Errorf("nodes %v", out.Nodes)
	}
	want := []Unparsed{
		{Unit: "local/acme", Path: ".claude/skills/s/SKILL.md", Kinds: []string{KindAgentDoc, KindInstructionFile}},
		{Unit: "local/acme", Path: "AGENTS.md", Kinds: []string{KindInstructionFile}},
	}
	if diff := cmp.Diff(want, out.Unparsed); diff != "" {
		t.Errorf("unparsed (-want +got):\n%s", diff)
	}
	if !slices.ContainsFunc(out.Diagnostics, func(d Diagnostic) bool { return d.Code == CodeFileTooLarge }) {
		t.Errorf("diagnostics %v", out.Diagnostics)
	}
}

// TestModelDocsFrontMatterRedacted is the golden case of producer rule 4
// (scan-engine §3.4) for agent_doc.front_matter{}: every string in the
// front matter, nested ones and map keys included, that secrets.Detect flags
// is a secret probe, <secret:pattern>, and the token is nowhere in the node.
// The token is built at runtime (no literal token in the source).
func TestModelDocsFrontMatterRedacted(t *testing.T) {
	tok := syntheticToken()
	data := "---\n" +
		"name: deploy\n" +
		"description: \"call with " + tok + "\"\n" +
		"env:\n  API_KEY: " + tok + "\n" +
		"args: [plain, " + tok + "]\n" +
		tok + ": key\n" +
		"---\nBody.\n"
	out := modelDocs(t, docFile(".claude/agents/deploy.md", "claude-code", data))
	if len(out.Nodes) != 2 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	got := docView(t, out.Nodes[0])
	if strings.Contains(got, tok[3:]) {
		t.Fatal("token in clear in agent_doc") // the node is not printed: it holds the token
	}
	p := "<secret:" + secretPattern(t, tok) + ">"
	want := `agent_doc .claude/agents/deploy.md {"body_lines":1,"doc_kind":"agent","front_matter":{` +
		`"` + p + `":"key","args":["plain","` + p + `"],"description":"` + p + `",` +
		`"env":{"API_KEY":"` + p + `"},"name":"deploy"},"inline_shell_count":0}`
	if got != want {
		t.Errorf("agent_doc\n got %s\nwant %s", got, want)
	}
}

// TestModelDocsBareKeyRedacted: a key without a value is checked as the value
// of the key above it (password: {word}), also below a list; a key that has a
// value is a field name and stays readable. The words are built at runtime.
func TestModelDocsBareKeyRedacted(t *testing.T) {
	word := strings.Repeat("ab1", 4)
	data := "---\npassword: {" + word + "}\n" +
		"api_key: [{" + word + "}]\n" +
		"token: {description: x}\n" +
		"other: {" + word + "}\n---\n"
	out := modelDocs(t, docFile(".claude/agents/a.md", "claude-code", data))
	if len(out.Nodes) != 2 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	want := `agent_doc .claude/agents/a.md {"body_lines":0,"doc_kind":"agent","front_matter":{` +
		`"api_key":[{"<secret:password_pair>":null}],"other":{"` + word + `":null},` +
		`"password":{"<secret:password_pair>":null},"token":{"description":"x"}},"inline_shell_count":0}`
	if diff := cmp.Diff(want, docView(t, out.Nodes[0])); diff != "" {
		t.Errorf("agent_doc (-want +got):\n%s", diff)
	}
}

// TestModelDocsRedactedKeysDistinct: two secret keys of one pattern, and a
// literal key spelled like their redacted form (itself flagged), stay three
// members of front_matter{}; none is merged into another and lost.
func TestModelDocsRedactedKeysDistinct(t *testing.T) {
	tok := syntheticToken()
	tok2 := tok[:len(tok)-1] + "Z"
	p := "<secret:" + secretPattern(t, tok) + ">"
	if secretPattern(t, tok2) != secretPattern(t, tok) {
		t.Fatal("the two synthetic tokens differ in pattern")
	}
	data := "---\n" + tok + ": one\n" + tok2 + ": two\n\"" + p + "\": three\n---\nBody.\n"
	out := modelDocs(t, docFile(".claude/agents/keys.md", "claude-code", data))
	if len(out.Nodes) != 2 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	got := docView(t, out.Nodes[0])
	if strings.Contains(got, tok[3:]) {
		t.Fatal("token in clear in agent_doc") // the node is not printed: it holds the token
	}
	lit := "<secret:" + secretPattern(t, p) + ">"
	want := `agent_doc .claude/agents/keys.md {"body_lines":1,"doc_kind":"agent","front_matter":{` +
		`"` + p + `":"one","` + p + `#2":"two","` + lit + `":"three"},"inline_shell_count":0}`
	if got != want {
		t.Errorf("agent_doc\n got %s\nwant %s", got, want)
	}
}

// secretPattern is the pattern id secrets.Detect gives tok.
func secretPattern(t *testing.T, tok string) string {
	t.Helper()
	ms := secrets.Detect(tok, "")
	if len(ms) == 0 {
		t.Fatal("synthetic token not detected")
	}
	return ms[0].Pattern
}

// TestModelDocsPreviewRedacted: a secret hidden in tag characters is
// redacted in decoded_preview (scan-rules-catalogue SCN-703 "Evidence").
func TestModelDocsPreviewRedacted(t *testing.T) {
	out := modelDocs(t, docFile("AGENTS.md", "codex", "x"+tagged("token "+syntheticSecret)+"\n"))
	if len(out.Nodes) != 1 {
		t.Fatalf("nodes %v", out.Nodes)
	}
	b, err := out.Nodes[0].Root().MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), syntheticSecret) || !strings.Contains(string(b), "<secret:") {
		t.Errorf("preview not redacted: %s", b)
	}
}

// TestModelDocsInlineShellFences: inline shell in a closed code fence is text;
// a fence marked ! counts wherever it stands. Text that may lie outside a
// fence, or in a fence that never closes, is counted and not dropped.
func TestModelDocsInlineShellFences(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       int64
	}{
		{"closed plain fence", "```\n!`a`\n```\n", 0},
		{"tab before the text of a fence", "```\n\t!`a`\n```\t\n!`b`\n", 1},
		{"longer fence holds a marked one", "````md\n```!\na\n```\n````\n", 0},
		{"plain fence in a list item", "- a\n\n  ```\n  !`a`\n  ```\n", 0},
		{"marked fence in a list item", "- a\n\n  ```!\n  a\n  ```\n", 1},
		{"marked fence in a wide list item", "10. a\n\n    ```!\n    a\n    ```\n", 1},
		{"marked fence on the marker line", "- ```!\n  a\n  ```\n", 1},
		{"marked fence behind a tab", "-\ta\n\n\t```!\n\ta\n\t```\n", 1},
		{"marked fence in a block quote", "> ```!\n> a\n> ```\n", 1},
		{"marked fence in a quoted list item", "> - ```! bash\n>   a\n>   ```\n", 1},
		{"marked fence after raw HTML", "<div>\n```!\na\n```\n", 1},
		{"unclosed fence", "```\nx\n!`a`\n\ny !`b`\n", 2},
		{"unclosed fence holds a marked one", "````\n```!\na\n```\n", 1},
		{"unclosed marked fence", "~~~!\na\n", 1},
		{"list item ends inside its fence", "- a\n\n  ```\n  x\nb !`a`\n", 1},
		{"fence after an unclosed one in a list item", "- ```\n  !`a`\n```!\nb\n```\n", 2},
		{"fence behind an indented one", "a\n    ```\n!`a`\n    ```\n", 1},
		{"backtick in the info string is no fence", "```a`b\n!`a`\n```\n", 1},
		{"indented code", "a\n\n    !`a`\n", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := modelDocs(t, docFile(".claude/skills/s/SKILL.md", "claude-code", "---\nname: s\n---\n"+c.body))
			if len(out.Nodes) != 2 {
				t.Fatalf("nodes %v", out.Nodes)
			}
			if got, want := docView(t, out.Nodes[0]), fmt.Sprintf(`"inline_shell_count":%d}`, c.want); !strings.HasSuffix(got, want) {
				t.Errorf("body %q: got %s, want %s", c.body, got, want)
			}
		})
	}
}

// TestModelDocsBombs: front matter over a parser limit is Unknown with a
// diagnostic, and a body built to blow up the model yields bounded nodes. The
// bodies stay small: TestBombs measures the heap of the same test process.
func TestModelDocsBombs(t *testing.T) {
	aliases := "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n"
	for i := 1; i < 10; i++ {
		ref := fmt.Sprintf("*a%d", i-1)
		aliases += fmt.Sprintf("a%d: &a%d [%s]\n", i, i, strings.Join(slices.Repeat([]string{ref}, 10), ", "))
	}
	for _, c := range []struct {
		name, data   string
		unknownFront bool
		hidden       int
	}{
		{"alias expansion", "---\n" + aliases + "---\nBody.\n", true, 0},
		{"front matter nesting", "---\na: " + strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1) + "\n---\n", true, 0},
		{"front matter over its size limit", "---\na: " + strings.Repeat("x", MaxFrontMatterBytes) + "\n---\n", true, 0},
		{"hidden character on every line", strings.Repeat("\u200b\n", 50*maxHiddenLines), false, maxHiddenLines + 1},
		{"list markers on one line", strings.Repeat("- ", 100_000), false, 0},
		{"open comments", strings.Repeat("<!--\n", 50_000), false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := modelDocs(t, docFile(".claude/agents/a.md", "claude-code", c.data))
			if len(out.Nodes) != 2 || len(out.Unparsed) != 0 {
				t.Fatalf("%d nodes, unparsed %v", len(out.Nodes), out.Unparsed)
			}
			if v, _ := out.Nodes[0].Root().Get("front_matter"); v.IsUnknown() != c.unknownFront {
				t.Errorf("front_matter Unknown = %t, want %t", v.IsUnknown(), c.unknownFront)
			}
			if c.unknownFront && len(out.Diagnostics) == 0 {
				t.Error("no diagnostic")
			}
			if v, _ := out.Nodes[1].Root().Get("hidden"); len(v.Items()) != c.hidden {
				t.Errorf("%d hidden entries, want %d", len(v.Items()), c.hidden)
			}
		})
	}
}

// TestRedactKeysLinear: numbering the redacted keys of one map costs a bounded
// amount per key, so that a manifest full of secret keys cannot stall a scan.
func TestRedactKeysLinear(t *testing.T) {
	perKey := func(n int) float64 {
		members := make([]model.Member, n)
		for i := range members {
			members[i] = model.Member{Key: syntheticToken() + strconv.Itoa(i), Value: model.NewNull(model.Loc{})}
		}
		return testing.AllocsPerRun(1, func() {
			if got := len(redactKeys(model.NewMap(members, model.Loc{})).Members()); got != n {
				t.Errorf("%d members, want %d", got, n)
			}
		}) / float64(n)
	}
	if small, large := perKey(100), perKey(2000); large > 2*small {
		t.Errorf("%.0f allocations per key for 2000 keys, %.0f for 100", large, small)
	}
}
